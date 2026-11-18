// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// T0 UFS readiness report (native-ufs-probe=20). READ-ONLY: uses only hostBringUp (see its header for the non-medium commands it
// issues), READ CAPACITY(10) and hostRead4k (READ(10)). It never opens a store/log window and never calls hostWrite4k or
// hostSyncCache. Results go into native_ufs_t0 (read by the kernel's hw.ufs_t0 sysctl); nothing is persisted, nothing panics.
// Requires RootLayout.h helpers (le32, le64, rootCrc32, rootEntryUsed, gScratch) and hostRead4k / hostScsi.
struct UfsT0Report {
  uint32_t version;        // 1
  uint32_t stage;          // 0 not run, 1 started, 2 host up, 3 finished
  uint32_t flags;          // bit0 capacity, 1 primary GPT ok, 2 backup GPT ok, 3 primary==backup entries, 4 userdata found, 5 userdata read ok
  uint32_t readErrors;     // failed READ/READ CAPACITY commands
  uint32_t sectorSize;
  uint32_t partCount;      // used GPT entries (primary)
  uint32_t entryCount;     // GPT entry slots (primary)
  uint32_t lastScsi, lastSense, userdataBlocksRead, userdataBlocksNonZero;
  uint32_t crc[4];         // primary header, primary entries, backup header, backup entries (as stored)
  uint32_t head[4];        // first 16 bytes of userdata block 0
  uint64_t capLastLba, firstUsable, lastUsable, backupHeaderLba, udFirst, udLast, lastUsedLba, freeAfterUserdata, freeAfterLastUsed;
  char why[64];            // first failure reason, or empty
};

static_assert (sizeof (UfsT0Report) <= 256, "native_ufs_t0_words is 256 bytes");

static void t0Fail (UfsT0Report &r, const char *why)
{
  if (!r.why[0]) for (unsigned i = 0; i < sizeof (r.why) - 1 && why[i]; ++i) r.why[i] = why[i];
}

// Parse one GPT header block in gScratch. Returns false if signature/CRC are wrong.
static bool t0Header (const uint8_t *h, uint64_t expectLba, uint32_t *hdrCrc, uint32_t *entCrc, uint64_t *entLba, uint32_t *count,
                      uint64_t *first, uint64_t *last, uint64_t *other)
{
  if (le32 (h) != 0x20494645U || le32 (h + 4) != 0x54524150U || le32 (h + 84) != 128) return false;
  uint32_t hb = le32 (h + 12);
  if (hb < 92 || hb > 4096 || rootCrc32 (h, hb, true) != le32 (h + 16) || le64 (h + 24) != expectLba) return false;
  *hdrCrc = le32 (h + 16); *entCrc = le32 (h + 88); *entLba = le64 (h + 72); *count = le32 (h + 80);
  *other = le64 (h + 32); *first = le64 (h + 40); *last = le64 (h + 48);
  return *count && *count <= 128 && *entLba >= 2;
}

static void t0Run (uint32_t *words)
{
  UfsT0Report r = {};
  auto publish = [&] () { memcpy (words, &r, sizeof (r)); };
  r.version = 1; r.stage = 1;
  publish ();
  const char *why = "";
  if (!hostBringUp (&why)) { t0Fail (r, why); r.stage = 3; r.lastScsi = gRootDiagnostic.scsi; publish (); return; }
  r.stage = 2; publish ();
  // READ CAPACITY(10): last LBA and block length of LUN 0.
  {
    uint8_t cap[10] = { 0x25 };
    uint32_t scsi = 0;
    IOLockLock (gHost.lock);
    IOReturn st = hostScsi (0, cap, 10, true, 8, 1000000, &scsi);
    if (st == kIOReturnSuccess) {
      const uint8_t *d = gHost.virt + kDataOffset;
      r.capLastLba = loadBe32 (d); r.sectorSize = loadBe32 (d + 4); r.flags |= 1;
    } else { ++r.readErrors; r.lastScsi = scsi; r.lastSense = gRootDiagnostic.sense; t0Fail (r, "READ CAPACITY"); }
    IOLockUnlock (gHost.lock);
  }
  if (r.sectorSize != 4096) { t0Fail (r, "sector size not 4096"); r.stage = 3; publish (); return; }
  static uint8_t ent[2][128 * 128];
  uint64_t first[2] = {}, last[2] = {}, other[2] = {}, entLba[2] = {};
  uint32_t count[2] = {}, hcrc[2] = {}, ecrc[2] = {};
  bool ok[2] = { false, false };
  for (unsigned w = 0; w < 2; ++w) {
    uint64_t lba = w ? r.capLastLba : 1;
    if (w && !(r.flags & 1)) break;
    if (hostRead4k (0, lba, 1, gScratch) != kIOReturnSuccess) { ++r.readErrors; t0Fail (r, w ? "backup GPT header read" : "primary GPT header read"); continue; }
    if (!t0Header (gScratch, lba, &hcrc[w], &ecrc[w], &entLba[w], &count[w], &first[w], &last[w], &other[w])) {
      t0Fail (r, w ? "backup GPT header bad" : "primary GPT header bad"); continue;
    }
    r.crc[2 * w] = hcrc[w]; r.crc[2 * w + 1] = ecrc[w];
    uint32_t blocks = (count[w] * 128 + 4095) / 4096;
    bool read = true;
    for (uint32_t b = 0; b < blocks && read; ++b)
      if (hostRead4k (0, entLba[w] + b, 1, gScratch) == kIOReturnSuccess) memcpy (ent[w] + b * 4096, gScratch, 4096);
      else { ++r.readErrors; read = false; t0Fail (r, "GPT entries read"); }
    if (!read) continue;
    if (rootCrc32 (ent[w], count[w] * 128) != ecrc[w]) { t0Fail (r, w ? "backup GPT entries CRC" : "primary GPT entries CRC"); continue; }
    ok[w] = true; r.flags |= 2U << w;
  }
  if (ok[0] && ok[1] && count[0] == count[1] && !memcmp (ent[0], ent[1], count[0] * 128)) r.flags |= 8;
  if (ok[0]) {
    r.entryCount = count[0]; r.firstUsable = first[0]; r.lastUsable = last[0]; r.backupHeaderLba = other[0];
    static const char kUserdata[] = "userdata";
    uint64_t nextAfterUd = last[0] + 1;
    for (uint32_t i = 0; i < count[0]; ++i) {
      const uint8_t *e = ent[0] + i * 128;
      if (!rootEntryUsed (e)) continue;
      ++r.partCount;
      uint64_t f = le64 (e + 32), l = le64 (e + 40);
      if (l > r.lastUsedLba) r.lastUsedLba = l;
      bool ud = true;
      for (unsigned c = 0; c < 9 && ud; ++c) ud = e[56 + 2 * c] == uint8_t (kUserdata[c]) && e[57 + 2 * c] == 0;
      if (ud) { r.udFirst = f; r.udLast = l; r.flags |= 16; }
    }
    if (r.flags & 16) {
      for (uint32_t i = 0; i < count[0]; ++i) {
        const uint8_t *e = ent[0] + i * 128;
        if (rootEntryUsed (e) && le64 (e + 32) > r.udLast && le64 (e + 32) < nextAfterUd) nextAfterUd = le64 (e + 32);
      }
      r.freeAfterUserdata = nextAfterUd - r.udLast - 1;
    }
    r.freeAfterLastUsed = r.lastUsable - r.lastUsedLba;
  }
  publish ();
  if (r.flags & 16) {
    // First blocks of userdata (sda33). Only counts and the first 16 bytes are kept; the contents are not stored or printed.
    for (unsigned b = 0; b < 8; ++b) {
      if (hostRead4k (0, r.udFirst + b, 1, gScratch) != kIOReturnSuccess) { ++r.readErrors; t0Fail (r, "userdata read"); continue; }
      ++r.userdataBlocksRead;
      uint8_t any = 0;
      for (unsigned i = 0; i < 4096; ++i) any |= gScratch[i];
      if (any) ++r.userdataBlocksNonZero;
      if (b == 0) for (unsigned i = 0; i < 4; ++i) r.head[i] = le32 (gScratch + 4 * i);
    }
    if (r.userdataBlocksRead == 8) r.flags |= 32;
  }
  r.lastScsi = gRootDiagnostic.scsi;
  r.stage = 3;
  publish ();
}
