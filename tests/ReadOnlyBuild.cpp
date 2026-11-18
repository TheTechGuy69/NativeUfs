// SPDX-License-Identifier: BSD-2-Clause-Patent
// NATIVE_UFS_READ_ONLY host check: the real command path against a fixture that records every command the driver rings.
//
//   clang++ -std=c++17 -Wall -Wextra -Werror -DNATIVE_UFS_READ_ONLY=1 -fsanitize=address,undefined tests/ReadOnlyBuild.cpp -lcrypto -o ro && ./ro
//   clang++ -std=c++17 -Wall -Wextra -Werror -DNATIVE_UFS_READ_ONLY=0 ...                                                             (control)
//
// Read-only build: no window can open, WRITE(10) and SYNCHRONIZE CACHE are refused before any MMIO or DMA activity, and every
// command that does reach the controller is device -> host or has no data. The control build proves the check is not vacuous:
// there the same calls open windows and ring a host -> device WRITE(10).
#include "RootCommandsBridge.cpp"
#include <array>
#include <vector>

struct Ring { uint8_t type, opcode, flags; uint32_t direction; };
static std::vector<Ring> rings;
static std::array<uint8_t, kDmaBytes> device;
static std::array<uint32_t, 64> registers;
static uint64_t now;
static unsigned mmioWrites;
static bool released;

static uint64_t io(unsigned op, uint64_t address, uint64_t value, void *bytes)
{
  if (op == 0) return registers.at(address / 4);
  if (op == 1) {
    ++mmioWrites;
    if (address == 0x20) registers[address / 4] &= ~uint32_t(value);
    else registers.at(address / 4) = uint32_t(value);
    if (address == 0x58) {
      assert(released); released = false;
      registers[0x58 / 4] = 0;
      uint8_t *cmd = device.data() + kUcdOffset, *rsp = cmd + kRspOffset;
      uint32_t utrd0 = *reinterpret_cast<uint32_t *>(device.data());
      rings.push_back({cmd[0], cmd[0] == 1 ? cmd[16] : uint8_t(0), cmd[1], (utrd0 >> 25) & 3});
      std::fill(rsp, rsp + 512, 0);
      memset(device.data() + kDataOffset, 0x7b, kDataMax);
      *reinterpret_cast<uint32_t *>(device.data() + 8) = 0;
      memcpy(rsp, cmd, 32); rsp[0] = cmd[0] + 0x20; rsp[1] = 0;
      if (cmd[0] == 1) putBe32(rsp + 12, 0);
      if (cmd[0] == 0x16) putBe32(rsp + 20, 0x11);
    }
  }
  if (op == 2 || op == 3) {
    auto at = device.data() + (address - gHost.phys);
    if (op == 2) { memcpy(at, bytes, value); released = true; }
    else memcpy(bytes, at, value);
  }
  if (op == 4) return now;
  if (op == 5) now += value;
  return 0;
}

static void reset()
{
  rings.clear(); device.fill(0); registers.fill(0); now = 0; mmioWrites = 0; released = false;
  registers[0x34 / 4] = 1; registers[0x30 / 4] = 15; registers[0x60 / 4] = 1;
  ufs_test_reset(io, 0x8cb5e9000);
}

int main()
{
  static uint8_t block[4096 * 8];
  memset(block, 0xc3, sizeof block);
  std::array<uint8_t, 131072> out;
  // 1. The read path and the non-data commands work in both builds, and are never host -> device.
  reset();
  assert(ufs_test_nop() == 0);
  uint32_t value = 0; assert(ufs_test_query(3, 2, &value) == 0 && value == 0x11);
  assert(ufs_test_read(0, 1, 32, out.data()) == 0);
  uint8_t tur[6] = {}; uint32_t scsi = 0;
  assert(ufs_test_scsi(0, tur, 6, false, 0, &scsi) == 0);
  assert(rings.size() == 4);
  for (const Ring &r : rings) assert(r.direction != 1 && !(r.flags & 0x20));
  assert(rings[2].type == 1 && rings[2].opcode == 0x28 && rings[2].direction == 2);
  // 2. The driver's own refusal of a data-out SCSI request (both builds).
  reset();
  uint8_t cdb[10] = {0x2a};
  assert(ufs_test_scsi(0, cdb, 10, false, 4096, &scsi) == kIOReturnBadArgument);
  assert(mmioWrites == 0 && rings.empty());
#if NATIVE_UFS_READ_ONLY
  // 3. Read-only build: windows never open; writes and cache sync are refused with no MMIO, no DMA buffer release, no ring.
  reset();
  assert(ufs_test_store_open(448, 32) == 0 && ufs_test_log_open(480, 16) == 0);
  assert(ufs_test_write(0, 448, 1, block) == kIOReturnBadArgument);
  assert(ufs_test_write(0, 449, 5, block) == kIOReturnBadArgument);
  assert(ufs_test_sync() == kIOReturnBadArgument);
  assert(mmioWrites == 0 && rings.empty() && !released);
  assert(!gStoreOpen && !gLogOpen);
  // reads still work after all of that
  assert(ufs_test_read(0, 1, 1, out.data()) == 0 && rings.size() == 1 && rings[0].opcode == 0x28);
  puts("PASS (read-only build): no window opens, WRITE(10)/SYNC refused before any MMIO/DMA, only READ/NOP/query/TUR reach the controller");
#else
  // 3. Control build: the same calls open windows and ring a host -> device WRITE(10), then SYNCHRONIZE CACHE.
  reset();
  assert(ufs_test_write(0, 448, 1, block) != 0 && rings.empty());           // refused until a window opens
  assert(ufs_test_store_open(448, 32) == 1 && ufs_test_log_open(480, 16) == 1);
  (void) ufs_test_write(0, 448, 1, block);
  assert(!rings.empty() && rings.back().opcode == 0x2a && rings.back().direction == 1 && (rings.back().flags & 0x20));
  (void) ufs_test_sync();
  assert(rings.size() == 2);
  puts("PASS (control build): windows open and WRITE(10) is rung host -> device; the read-only build differs");
#endif
  return 0;
}
