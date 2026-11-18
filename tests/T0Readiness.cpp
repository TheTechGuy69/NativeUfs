// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host check of the T0 readiness probe (RootReadiness.h) with the production command path against a simulated 61,997,056-sector
// disk (the phone's geometry) that records every command the driver rings.
//   (cd tests && clang++ -std=c++17 -Wall -Wextra -Werror -Wno-deprecated-declarations -Wno-unused-function -I.. -DNATIVE_UFS_READ_ONLY=1 -fsanitize=address,undefined T0Readiness.cpp -lcrypto -lz -o t0 && ./t0)
// Asserts: the report matches the fixture; only READ CAPACITY(10) and READ(10) are rung; none is host->device; a corrupted backup
// GPT and a read failure are reported, not hidden.
#include <openssl/sha.h>
#include <zlib.h>
#include "RootCommandsBridge.cpp"
#include <array>
#include <vector>
#include <map>

static bool hostBringUp (const char **) { return gHost.ready; }
#include "../RootLayout.h"
#include "../RootReadiness.h"

static constexpr uint64_t kSectors = 61997056, kUdFirst = 2539520, kUdLast = 61997050;
static std::map<uint64_t, std::array<uint8_t, 4096>> fixture;   // everything else reads as zeros
static std::vector<uint8_t> rings, ringDirs;
static uint64_t failLba = ~0ULL;
static std::array<uint8_t, kDmaBytes> device;
static std::array<uint32_t, 64> registers;
static uint64_t now;
static bool released;

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static void buildDisk(bool breakBackup)
{
  fixture.clear();
  std::array<uint8_t, 4 * 4096> ent{};
  uint64_t cursor = 6;
  for (unsigned i = 0; i < 33; ++i) {
    uint8_t *e = ent.data() + i * 128;
    memset(e, 0x11 + i, 16); memset(e + 16, 0x77, 16);
    uint64_t first = i == 32 ? kUdFirst : cursor, last = i == 32 ? kUdLast : cursor + 99;
    if (i != 32) cursor = last + 1;
    put64(e + 32, first); put64(e + 40, last);
    const char *name = i == 32 ? "userdata" : "part";
    for (unsigned c = 0; name[c]; ++c) e[56 + 2 * c] = uint8_t(name[c]);
  }
  uint32_t ecrc = crc32(0, ent.data(), 128 * 128);
  for (int w = 0; w < 2; ++w) {
    std::array<uint8_t, 4096> h{};
    uint64_t lba = w ? kSectors - 1 : 1, entLba = w ? kSectors - 5 : 2;
    memcpy(h.data(), "EFI PART", 8); put32(h.data() + 8, 0x10000); put32(h.data() + 12, 92);
    put64(h.data() + 24, lba); put64(h.data() + 32, w ? 1 : kSectors - 1);
    put64(h.data() + 40, 6); put64(h.data() + 48, kUdLast); put64(h.data() + 72, entLba);
    put32(h.data() + 80, 128); put32(h.data() + 84, 128); put32(h.data() + 88, ecrc);
    put32(h.data() + 16, crc32(0, h.data(), 92));
    fixture[lba] = h;
    for (unsigned b = 0; b < 4; ++b) { std::array<uint8_t, 4096> blk; memcpy(blk.data(), ent.data() + b * 4096, 4096); fixture[entLba + b] = blk; }
  }
  if (breakBackup) fixture[kSectors - 5][0] ^= 0xff;
  for (unsigned b = 0; b < 8; ++b) { std::array<uint8_t, 4096> blk; blk.fill(b == 7 ? 0 : 0xa5); fixture[kUdFirst + b] = blk; }
}

static uint64_t io(unsigned op, uint64_t address, uint64_t value, void *bytes)
{
  if (op == 0) return registers.at(address / 4);
  if (op == 1) {
    if (address == 0x20) registers[address / 4] &= ~uint32_t(value); else registers.at(address / 4) = uint32_t(value);
    if (address == 0x58) {
      assert(released); released = false; registers[0x58 / 4] = 0;
      uint8_t *cmd = device.data() + kUcdOffset, *rsp = cmd + kRspOffset;
      uint32_t utrd0 = *reinterpret_cast<uint32_t *>(device.data());
      uint8_t opcode = cmd[0] == 1 ? cmd[16] : 0;
      if (cmd[0] == 1) { rings.push_back(opcode); ringDirs.push_back((utrd0 >> 25) & 3); }
      std::fill(rsp, rsp + 512, 0);
      uint8_t *data = device.data() + kDataOffset;
      memset(data, 0, kDataMax);
      *reinterpret_cast<uint32_t *>(device.data() + 8) = 0;
      memcpy(rsp, cmd, 32); rsp[0] = cmd[0] + 0x20; rsp[1] = 0;
      if (cmd[0] == 1) {
        putBe32(rsp + 12, 0);
        if (opcode == 0x25) { putBe32(data, kSectors - 1); putBe32(data + 4, 4096); }
        if (opcode == 0x28) {
          uint64_t lba = loadBe32(cmd + 18); uint32_t n = (cmd[23] << 8) | cmd[24];
          for (uint32_t i = 0; i < n; ++i) { auto f = fixture.find(lba + i); if (f != fixture.end()) memcpy(data + i * 4096, f->second.data(), 4096); }
          if (lba <= failLba && failLba < lba + n) rsp[7] = 2;   // CHECK CONDITION
        }
      }
      if (cmd[0] == 0x16) putBe32(rsp + 20, 0x11);
    }
  }
  if (op == 2 || op == 3) {
    auto at = device.data() + (address - gHost.phys);
    if (op == 2) { memcpy(at, bytes, value); released = true; } else memcpy(bytes, at, value);
  }
  if (op == 4) return now;
  if (op == 5) now += value;
  return 0;
}

static UfsT0Report run()
{
  rings.clear(); ringDirs.clear(); device.fill(0); registers.fill(0); now = 0; released = false;
  ufs_test_reset(io, 0x8cb5e9000);
  uint32_t words[64] = {};
  t0Run(words);
  UfsT0Report r; memcpy(&r, words, sizeof r);
  for (uint8_t o : rings) assert(o == 0x25 || o == 0x28);            // nothing else is ever rung
  for (uint8_t d : ringDirs) assert(d != 1);                          // nothing host -> device
  return r;
}

int main()
{
  buildDisk(false); failLba = ~0ULL;
  UfsT0Report r = run();
  assert(r.stage == 3 && r.version == 1 && !r.why[0] && r.readErrors == 0);
  assert(r.flags == (1 | 2 | 4 | 8 | 16 | 32));
  assert(r.sectorSize == 4096 && r.capLastLba == kSectors - 1);
  assert(r.partCount == 33 && r.entryCount == 128 && r.firstUsable == 6 && r.lastUsable == kUdLast);
  assert(r.udFirst == kUdFirst && r.udLast == kUdLast && r.lastUsedLba == kUdLast);
  assert(r.freeAfterUserdata == 0 && r.freeAfterLastUsed == 0);
  assert(r.userdataBlocksRead == 8 && r.userdataBlocksNonZero == 7 && r.head[0] == 0xa5a5a5a5);
  // backup GPT damaged: reported, primary still fine
  buildDisk(true); r = run();
  assert(!(r.flags & 4) && (r.flags & 2) && !(r.flags & 8) && strstr(r.why, "backup"));
  // a failing read is counted and named
  buildDisk(false); failLba = kUdFirst + 3; r = run();
  assert(r.readErrors >= 1 && r.userdataBlocksRead == 7 && !(r.flags & 32) && !strcmp(r.why, "userdata read"));
  puts("PASS: T0 report matches the 61,997,056-sector fixture; only READ CAPACITY(10) and READ(10) rung; none host->device; damage and read errors reported");
  return 0;
}
