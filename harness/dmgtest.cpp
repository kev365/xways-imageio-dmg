// dmgtest — offline console harness for the ImageIO_DMG reader (no X-Ways).
//
//   dmgtest map     <file.dmg>                       koly, partitions, chunk table, type histogram
//                                                    (ASIF: header, geometry, directories, chunk entries)
//   dmgtest extract <file.dmg> <out.raw> [--sector S --count N] [--bufsize BYTES] [--scatter SEED [--passes K]]
//   dmgtest verify  <file.dmg> [--scatter SEED | --reverse] [--passes K]
//                                                    decode every chunk, check lengths
//                                                    (ASIF: read every sector, list what had to be zero-filled)
//                                                    --scatter reads the same bytes as unaligned pieces of
//                                                    random size in random order, --reverse from the end to
//                                                    the front: the result must not change
//
// Test hooks, for the reader's failure paths:
//   --fail LO,HI,N[,SKIP]   reads of the container file that touch bytes [LO,HI) fail: the first N of them
//                           (N = 0: all), after letting SKIP such reads through
//   --oom SKIP,COUNT        (extract --scatter) during the first pass, after SKIP allocations the next
//                           COUNT allocations fail
//   DMGTEST_ASIF_LIMIT=I[,L] (environment) lowers the ASIF limits to I remembered ranges and L itemized
//                           ranges (0 = leave), so that coarser reporting and the end of itemizing set
//                           in on a small image
//   dmgtest checksums <file.dmg>                     verify the partition / data-fork / master CRC32s the image carries
//   dmgtest bench   <file.dmg> [--bufsize BYTES] [--random N]
//   dmgtest probe   <file.dmg> [--reads N]           open as the plugin does, read the head, the tail and N
//                                                    random spots - bounded whatever size the image claims
//   dmgtest stress  <file.dmg> [--threads N] [--reads M]   N threads read one image at once (random spots, then
//                                                    every byte in scattered order); bytes and reported ranges
//                                                    must equal a single-threaded pass (images up to 1 GiB)
//   dmgtest decrypt <file.dmg> <out.bin>             dump the decrypted plaintext of an encrypted image
//   dmgtest adc     <in.adc> <out.bin> <outLen>      decode one raw ADC stream (tests)
//
// Encrypted images: add --password <p> (or set IMAGEIO_DMG_PASSWORD).
// Built by harness\build_harness.bat from the same sources as the DLL.

#include <windows.h>
#include <shellapi.h>
#pragma comment(lib, "shell32.lib")
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <random>
#include <string>
#include <vector>

#include "asif_source.h"
#include "byte_source.h"
#include "dmg_decoder.h"
#include "dmg_open.h"
#include "dmg_util.h"
#include "dmg_verify.h"
#include "udif_source.h"

using namespace dmg;

// --oom: every allocation of the harness goes through here, so that chosen
// ones can be made to fail while the reader is at work.
static volatile LONG   g_oomArmed = 0;
static volatile LONG64 g_oomSkip = 0, g_oomFail = 0;
static void* HarnessAlloc(size_t n) {
    if (g_oomArmed && InterlockedDecrement64(&g_oomSkip) < 0 && InterlockedDecrement64(&g_oomFail) >= 0) throw std::bad_alloc();
    void* p = std::malloc(n ? n : 1);
    if (!p) throw std::bad_alloc();
    return p;
}
void* operator new(size_t n) { return HarnessAlloc(n); }
void* operator new[](size_t n) { return HarnessAlloc(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }
void operator delete[](void* p, size_t) noexcept { std::free(p); }

static std::wstring ToW(const char* s) { return Utf8ToUtf16(s); }

static std::string g_password;
static bool g_havePassword = false;
static bool g_openAsPlugin = false;   // probe: the same open-time budget as IIO_Init
static bool g_reverse = false;        // verify --reverse
static bool g_oomEnabled = false;     // extract --oom
static LONG64 g_oomSkipArg = 0, g_oomFailArg = 0;
static int  g_passes = 1;             // verify / extract --passes
static bool HasReverse() { return g_reverse; }
static std::vector<Substitution> g_substitutions;   // every range (and notice) the reader reported
static CRITICAL_SECTION g_substitutionsLock;        // the reader reports from whichever thread hit the range

// --fail: a container file whose reads over one byte range fail on demand.
static bool     g_failEnabled = false;
static uint64_t g_failLo = 0, g_failHi = 0;
static volatile LONG64 g_failLeft = 0;     // reads still to fail (ignored when g_failAll)
static volatile LONG64 g_failSkip = 0;     // reads to let through first
static bool     g_failAll = false;

class FaultySource : public IByteSource {
public:
    explicit FaultySource(std::shared_ptr<IByteSource> inner) : inner_(std::move(inner)) {}
    uint64_t Size() const override { return inner_->Size(); }
    bool ReadAt(uint64_t ofs, void* buf, size_t len) override {
        if (len && ofs < g_failHi && ofs + len > g_failLo) {
            if (InterlockedDecrement64(&g_failSkip) < 0) {
                if (g_failAll || InterlockedDecrement64(&g_failLeft) >= 0) return false;
            }
        }
        return inner_->ReadAt(ofs, buf, len);
    }
private:
    std::shared_ptr<IByteSource> inner_;
};

static void PrintTotals(const IImageReader& r) {
    if (const UdifStats* st = r.Stats())
        std::printf("totals: %lld range(s), %lld sector(s) zero-filled, %lld not listed, %lld report(s) lost, %lld read(s) failed for lack of memory\n",
                    st->substitutedChunks, st->substitutedSectors, st->unlistedRanges, st->lostReports, st->memoryFailures);
}

// X-Ways asks again after a short read (seven more times, observed), so the
// harness does the same: a read the reader failed for lack of memory is the
// reader working as designed, not an error, as long as a retry gets the bytes.
static uint64_t ReadLikeXWays(IImageReader& r, uint64_t ofs, void* buf, uint64_t want, std::string& err) {
    uint64_t got = 0;
    for (int attempt = 0; attempt < 8; ++attempt) {
        got = r.Read(ofs, buf, want, false, nullptr, &err);
        if (got == want) break;
    }
    return got;
}

static void PrintReports() {
    std::vector<Substitution> subs = g_substitutions;
    std::stable_sort(subs.begin(), subs.end(), [](const Substitution& x, const Substitution& y) { return x.sector < y.sector; });
    for (const Substitution& sb : subs) {
        if (sb.notice) std::printf("notice: %s\n", sb.reason.c_str());
        else std::printf("zero-filled: sectors %llu..%llu (512-byte) logical chunk %zu: %s\n", (unsigned long long)sb.sector,
                         (unsigned long long)(sb.sector + sb.count - 1), sb.chunk, sb.reason.c_str());
    }
}

// The byte range [ofs, end) cut into pieces of 1 byte to 256 KiB, in random order.
static std::vector<std::pair<uint64_t, uint64_t>> ScatterPlan(uint64_t ofs, uint64_t end, uint64_t seed) {
    std::mt19937_64 rng(seed);
    std::vector<std::pair<uint64_t, uint64_t>> pieces;
    while (ofs < end) {
        const uint64_t len = std::min<uint64_t>(end - ofs, 1 + rng() % (256u << 10));
        pieces.emplace_back(ofs, len);
        ofs += len;
    }
    std::shuffle(pieces.begin(), pieces.end(), rng);
    return pieces;
}

static bool OpenImage(const char* path, OpenedImage& img) {
    OpenOptions opts;
    opts.asifFullSurvey = !g_openAsPlugin;   // no IIO_Init budget here: walk every table
    opts.udif.onSubstitution = [](const Substitution& sb) {
        EnterCriticalSection(&g_substitutionsLock);
        g_substitutions.push_back(sb);
        LeaveCriticalSection(&g_substitutionsLock);
    };
    if (g_failEnabled) opts.wrapFile = [](std::shared_ptr<IByteSource> f) { return std::shared_ptr<IByteSource>(new FaultySource(std::move(f))); };
    if (g_havePassword) {
        opts.passwordProvider = [](const EncHeader&, int attempt, const std::string& lastErr, std::string& pw) {
            if (attempt > 1) { std::fprintf(stderr, "password rejected: %s\n", lastErr.c_str()); return false; }
            pw = g_password;
            return true;
        };
    }
    std::string message;
    OpenStatus st = OpenDmg(ToW(path).c_str(), opts, img, message);
    if (st != OpenStatus::Ok) {
        std::fprintf(stderr, "%s: %s%s\n", st == OpenStatus::NotDmg ? "not a DMG" : "cannot open", message.c_str(),
                     (img.encrypted && !g_havePassword) ? " (use --password)" : "");
        return false;
    }
    if (img.encrypted) std::printf("encrypted: %s; uuid=%s; plaintext=%s\n", EncSummary(img.enc).c_str(), UuidString(img.enc.uuid).c_str(),
                                   img.udif ? "UDIF" : img.plaintextKind.c_str());
    for (const auto& w : img.warnings) std::printf("warning: %s\n", w.c_str());
    // The harness is where an examiner or a developer goes for the complete
    // list, so it itemizes without limit - except when it stands in for the
    // plugin (probe), or a test lowers the limits.
    if (img.asif && !g_openAsPlugin) img.asif->SetReportLimits(0, ~0ull);
    char limit[64] = {0};
    if (img.asif && GetEnvironmentVariableA("DMGTEST_ASIF_LIMIT", limit, 63) > 0) {
        char* comma = nullptr;
        const size_t intervals = static_cast<size_t>(std::strtoull(limit, &comma, 10));
        const uint64_t listed = (comma && *comma == ',') ? std::strtoull(comma + 1, nullptr, 10) : 0;
        img.asif->SetReportLimits(intervals, listed);
    }
    return true;
}

// --- ASIF ---------------------------------------------------------------------

static const char* AsifStatusName(uint8_t s) {
    switch (s & 3) { case 0: return "00 never-written"; case 1: return "01 full"; case 2: return "10 unmapped"; default: return "11 partial"; }
}

static void PrintDirectory(const AsifSource& a, int i) {
    const AsifInfo& in = a.Info();
    if (!in.dirValid[i]) { std::printf("directory %d @0x%llX: NOT inside the file\n", i, (unsigned long long)in.dirOffset[i]); return; }
    std::printf("directory %d @0x%llX sequence=%llu%s tables:", i, (unsigned long long)in.dirOffset[i], (unsigned long long)in.dirSequence[i],
                i == in.activeDir ? " (live)" : "");
    const std::vector<uint64_t>& d = a.Directory(i);
    size_t shown = 0, present = 0;
    for (size_t t = 0; t < d.size(); ++t) {
        if (!d[t]) continue;
        ++present;
        if (shown < 32) { std::printf(" [%zu]->chunk %llu", t, (unsigned long long)d[t]); ++shown; }
    }
    if (present > shown) std::printf(" ... (%zu more)", present - shown);
    if (!present) std::printf(" (none)");
    std::printf("\n");
}

static void PrintAsifEntry(AsifSource& a, uint64_t lc, uint64_t lastLc, const AsifEntry& e, uint64_t lastChunk) {
    if (lastLc > lc) std::printf("  logical %llu..%llu", (unsigned long long)lc, (unsigned long long)lastLc);
    else             std::printf("  logical %llu", (unsigned long long)lc);
    if (!e.tablePresent) { std::printf("  (no table: never written)\n"); return; }
    std::printf("  %s", AsifStatusName(e.status));
    if (e.chunk) {
        if (lastChunk > e.chunk) std::printf("  phys %llu..%llu", (unsigned long long)e.chunk, (unsigned long long)lastChunk);
        else                     std::printf("  phys %llu", (unsigned long long)e.chunk);
    }
    if (e.reserved) std::printf("  RESERVED BITS 0x%02X", e.reserved);
    if (e.status == 3) {
        std::printf("  bitmap entry 0x%llX", (unsigned long long)e.bitmapRaw);
        std::vector<uint8_t> st;
        if (a.SectorStates(lc, st)) {
            uint64_t n[4] = {}, unreadable = 0;
            for (uint8_t v : st) { if (v == 0xFF) ++unreadable; else ++n[v & 3]; }
            std::printf("  sectors: %llu written, %llu unmapped, %llu untouched, %llu invalid", (unsigned long long)n[1], (unsigned long long)n[2],
                        (unsigned long long)n[0], (unsigned long long)n[3]);
            if (unreadable) std::printf(", %llu with an unreadable bitmap", (unsigned long long)unreadable);
        } else {
            std::printf("  (not readable as a partly written chunk)");
        }
    }
    std::printf("\n");
}

static int CmdMapAsif(OpenedImage& img) {
    AsifSource& a = *img.asif;
    const AsifInfo& in = a.Info();
    const AsifSurvey& sv = a.Survey();
    std::printf("asif: version=%u header_size=0x%X flags=0x%X uuid=%s sectors=%llu (%.1f MiB) max_sectors=%llu block=%u chunk=%u total_segments=%u metadata_chunk=0x%llX\n",
                in.version, in.headerSize, in.flags, UuidString(in.uuid).c_str(), (unsigned long long)in.sectorCount,
                a.Size() / 1048576.0, (unsigned long long)in.maxSectorCount, in.blockSize, in.chunkSize, in.totalSegments,
                (unsigned long long)in.metadataChunk);
    std::printf("header 0x50..0x6B:");
    for (size_t i = 0x50; i < 0x6C; ++i) std::printf("%s%02X", (i % 4) ? "" : " ", in.header[i]);
    bool tail = false;
    for (size_t i = 0x6C; i < kAsifHeaderSize; ++i) if (in.header[i]) tail = true;
    std::printf("  rest of header %s\n", tail ? "NOT all zero" : "all zero");
    std::printf("geometry: %llu chunks/group, %llu bytes/group, %llu groups/table, %.1f GiB/table, %llu tables (%llu cover the disk); presented sector size %u\n",
                (unsigned long long)in.chunksPerGroup, (unsigned long long)in.groupBytes, (unsigned long long)in.groupsPerTable,
                in.bytesPerTable / 1073741824.0, (unsigned long long)in.tableCount, (unsigned long long)in.tablesInRange, a.SectorSize());
    std::printf("file: %llu bytes = %llu physical chunks", (unsigned long long)in.fileSize, (unsigned long long)sv.physicalChunks);
    if (in.fileSize % in.chunkSize) std::printf(" (the last holds %llu bytes)", (unsigned long long)(in.fileSize % in.chunkSize));
    std::printf("\n");
    PrintDirectory(a, 0);
    PrintDirectory(a, 1);
    if (in.directoryDoubt) std::printf("directories: LIVE COPY IN DOUBT: %s\n", in.directoryNote.c_str());
    std::printf("survey: %s; tables present=%llu examined=%llu unreadable=%llu (+%llu beyond the disk); chunks on the disk=%llu: full=%llu partial=%llu unmapped=%llu never-written=%llu unsupported=%llu beyond-eof=%llu bitmap-unreadable=%llu; mapped beyond the disk=%llu\n",
                sv.complete ? "complete" : "PARTIAL", (unsigned long long)sv.tablesPresent, (unsigned long long)sv.tablesExamined,
                (unsigned long long)sv.unreadableTables, (unsigned long long)sv.unreadableTablesBeyond, (unsigned long long)sv.chunksInRange,
                (unsigned long long)sv.full, (unsigned long long)sv.partial,
                (unsigned long long)sv.unmapped, (unsigned long long)sv.neverWritten, (unsigned long long)sv.unsupported, (unsigned long long)sv.beyondEof,
                (unsigned long long)sv.bitmapUnreadable, (unsigned long long)sv.mappedBeyondSize);
    std::printf("open-time verdict: %s\n", a.Damaged() ? "DAMAGED OR IN DOUBT - the plugin flags this image at open" : "nothing wrong found at open");
    if (sv.referencesCounted)
        std::printf("container: %llu physical chunks, %llu referenced by the header or the live mapping, %llu unreferenced, %llu multiply referenced\n",
                    (unsigned long long)sv.physicalChunks, (unsigned long long)sv.referenced, (unsigned long long)sv.Unreferenced(),
                    (unsigned long long)sv.multiplyReferenced);
    else
        std::printf("container: %llu physical chunks (references not counted: too many chunks)\n", (unsigned long long)sv.physicalChunks);
    if (sv.firstProblemChunk != ~0ull) std::printf("first problem: logical chunk %llu: %s\n", (unsigned long long)sv.firstProblemChunk, sv.firstProblem.c_str());
    if (in.metadataRead) {
        std::printf("metadata: meta version=%u header_size=0x%X field@0x0C=0x%llX field@0x14=0x%llX plist=%zu bytes stable_uuid=%s\n", in.metaVersion,
                    in.metaHeaderSize, (unsigned long long)in.metaField0C, (unsigned long long)in.metaField14, in.metadataPlist.size(),
                    in.stableUuid.empty() ? "(none)" : in.stableUuid.c_str());
    } else {
        std::printf("metadata: not read (%s)\n", in.metadataNote.c_str());
    }

    // Chunk entries of the disk, runs of the same state collapsed, then the meta block's entry.
    std::printf("entries:\n");
    const uint64_t total = sv.chunksInRange;
    size_t lines = 0;
    const size_t kMaxLines = 4000;
    uint64_t lc = 0;
    while (lc < total) {
        AsifEntry e;
        std::string why;
        const int r = a.EntryAt(lc, e, &why);
        if (r < 0) {
            // The whole table is unreadable: skip to the next table.
            const uint64_t next = std::min<uint64_t>(total, (lc / in.chunksPerTable + 1) * in.chunksPerTable);
            if (lines++ < kMaxLines) std::printf("  logical %llu..%llu  UNREADABLE TABLE: %s\n", (unsigned long long)lc, (unsigned long long)(next - 1), why.c_str());
            lc = next;
            continue;
        }
        // Extend the run: same status and flags; consecutive physical chunks for
        // full ones; partly written chunks are listed one by one for their sector counts.
        uint64_t end = lc + 1, lastChunk = e.chunk;
        if (r == 0) {
            end = std::min<uint64_t>(total, (lc / in.chunksPerTable + 1) * in.chunksPerTable);
        } else if (e.status != 3) {
            while (end < total && (end % in.chunksPerTable) != 0) {
                AsifEntry n;
                if (a.EntryAt(end, n, nullptr) != 1 || n.status != e.status || n.reserved != e.reserved) break;
                if (e.chunk ? n.chunk != lastChunk + 1 : n.chunk != 0) break;
                lastChunk = n.chunk;
                ++end;
            }
        }
        if (lines++ < kMaxLines) PrintAsifEntry(a, lc, end - 1, e, lastChunk);
        lc = end;
    }
    if (lines > kMaxLines) std::printf("  ... %zu more line(s) not shown\n", lines - kMaxLines);
    AsifEntry me;
    std::string why;
    const int mr = a.EntryAt(in.metadataChunk, me, &why);
    std::printf("meta block entry:\n");
    if (mr == 1) PrintAsifEntry(a, in.metadataChunk, in.metadataChunk, me, me.chunk);
    else std::printf("  logical %llu  %s\n", (unsigned long long)in.metadataChunk, mr == 0 ? "(no table)" : why.c_str());
    return 0;
}

// Read every sector and list what could not be delivered: front to back, or
// (the same bytes) as unaligned pieces in random order, or from the end to the
// front. What is reported must be the same ranges whichever way it is read.
enum class ReadOrder { Forward, Scatter, Reverse };

static int CmdVerifyAsif(OpenedImage& img, ReadOrder order, uint64_t seed, int passes) {
    AsifSource& a = *img.asif;
    const uint64_t size = a.Size();
    std::vector<uint8_t> buf(4u << 20);
    ULONGLONG t0 = GetTickCount64();
    std::vector<std::pair<uint64_t, uint64_t>> pieces;
    if (order == ReadOrder::Scatter) pieces = ScatterPlan(0, size, seed);
    else {
        const uint64_t step = order == ReadOrder::Reverse ? (1u << 20) : buf.size();
        for (uint64_t ofs = 0; ofs < size; ofs += step) pieces.emplace_back(ofs, std::min<uint64_t>(step, size - ofs));
        if (order == ReadOrder::Reverse) std::reverse(pieces.begin(), pieces.end());
    }
    for (int pass = 0; pass < passes; ++pass) {
        for (const auto& pc : pieces) {
            std::string err;
            const uint64_t got = ReadLikeXWays(a, pc.first, buf.data(), pc.second, err);
            if (got != pc.second) { std::fprintf(stderr, "short read at %llu: %llu of %llu bytes\n", (unsigned long long)pc.first, (unsigned long long)got, (unsigned long long)pc.second); return 3; }
        }
    }
    const UdifStats* st = a.Stats();
    PrintReports();
    PrintTotals(a);
    std::printf("read %llu bytes in %zu request(s)%s x %d pass(es), %llu ms: %lld range(s) / %lld sectors zero-filled because they could not be read\n",
                (unsigned long long)size, pieces.size(), order == ReadOrder::Scatter ? " (scattered)" : order == ReadOrder::Reverse ? " (back to front)" : "",
                passes, GetTickCount64() - t0, st->substitutedChunks, st->substitutedSectors);
    return st->substitutedChunks ? 3 : 0;
}

static int CmdMap(const char* path) {
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    if (img.asif) return CmdMapAsif(img);
    if (!img.udif) {
        std::printf("kind=%s size=%llu bytes (%llu sectors) — no UDIF block map (bare plaintext)\n", img.kind.c_str(),
                    (unsigned long long)img.reader->Size(), (unsigned long long)img.reader->Size() / 512);
        return 0;
    }
    UdifSource* u = img.udif;
    const Koly& k = u->Trailer();
    const BlockMap& bm = u->Map();
    std::printf("koly: version=%u flags=0x%X dataFork=[%llu+%llu] rsrcFork=[%llu+%llu] xml=[%llu+%llu] segment=%u/%u variant=%u sectors=%llu (%.1f MiB) blockmap=%s\n",
                k.version, k.flags, (unsigned long long)k.dataForkOffset, (unsigned long long)k.dataForkLength,
                (unsigned long long)k.rsrcForkOffset, (unsigned long long)k.rsrcForkLength,
                (unsigned long long)k.xmlOffset, (unsigned long long)k.xmlLength, k.segmentNumber, k.segmentCount,
                k.imageVariant, (unsigned long long)k.sectorCount, k.sectorCount * 512.0 / 1048576.0, u->Source().c_str());
    std::printf("image: %llu sectors, %zu chunks (max chunk %llu bytes)\n", (unsigned long long)bm.totalSectors, bm.chunks.size(), (unsigned long long)bm.maxChunkBytes);
    std::printf("partitions (%zu):\n", bm.partitions.size());
    for (size_t i = 0; i < bm.partitions.size(); ++i) {
        const Partition& p = bm.partitions[i];
        std::printf("  [%zu] id=%lld sector=%llu count=%llu (%llu bytes) chunks=%zu cksum=%u attrs=%s name=\"%s\"\n",
                    i, (long long)p.id, (unsigned long long)p.firstSector, (unsigned long long)p.sectorCount,
                    (unsigned long long)p.sectorCount * 512, p.chunkCount, p.checksumType, p.attributes.c_str(), p.name.c_str());
    }
    std::printf("chunk types:\n");
    for (const auto& kv : bm.typeCounts)
        std::printf("  %-8s (0x%08X): %llu chunks, %llu bytes\n", ChunkTypeName(kv.first), kv.first,
                    (unsigned long long)kv.second, (unsigned long long)bm.typeBytes.at(kv.first));
    std::printf("chunks:\n");
    for (size_t i = 0; i < bm.chunks.size(); ++i) {
        const Chunk& c = bm.chunks[i];
        std::printf("  %6zu %-8s sector=%-10llu count=%-8llu fileOfs=%-12llu compLen=%-10llu part=%d%s\n",
                    i, ChunkTypeName(c.type), (unsigned long long)c.sector, (unsigned long long)c.count,
                    (unsigned long long)c.fileOfs, (unsigned long long)c.compLen, c.partition, c.synthetic ? " (synthetic)" : "");
    }
    return 0;
}

static int DumpRange(IImageReader& r, const char* outPath, uint64_t ofs, uint64_t end, size_t bufSize, const char* what,
                     bool scatter = false, uint64_t seed = 1) {
    HANDLE h = CreateFileW(ToW(outPath).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { std::fprintf(stderr, "cannot create %s\n", outPath); return 2; }
    std::vector<uint8_t> buf(std::max<size_t>(bufSize, 256u << 10));
    uint64_t done = 0;
    ULONGLONG t0 = GetTickCount64();
    if (scatter) {
        // The same bytes, requested as unaligned pieces in random order and
        // written to their own place in the output.
        const uint64_t base = ofs;
        const auto plan = ScatterPlan(ofs, end, seed);
        for (int pass = 0; pass < g_passes; ++pass) {
        // Allocation failures are injected during the first pass only: the
        // passes after it show what the reader is left presenting.
        if (pass == 0 && g_oomEnabled) { g_oomSkip = g_oomSkipArg; g_oomFail = g_oomFailArg; InterlockedExchange(&g_oomArmed, 1); }
        for (const auto& pc : plan) {
            std::string err;
            const uint64_t got = ReadLikeXWays(r, pc.first, buf.data(), pc.second, err);
            if (got != pc.second) { std::fprintf(stderr, "read at %llu failed: %s\n", (unsigned long long)pc.first, err.c_str()); CloseHandle(h); return 3; }
            LARGE_INTEGER pos;
            pos.QuadPart = static_cast<LONGLONG>(pc.first - base);
            DWORD w = 0;
            if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) || !WriteFile(h, buf.data(), static_cast<DWORD>(got), &w, nullptr) || w != got) {
                std::fprintf(stderr, "write failed\n"); CloseHandle(h); return 3;
            }
            if (pass == 0) done += got;
        }
        InterlockedExchange(&g_oomArmed, 0);
        }
        ofs = end;
    }
    while (ofs < end) {
        uint64_t want = std::min<uint64_t>(bufSize, end - ofs);
        std::string err;
        uint64_t got = ReadLikeXWays(r, ofs, buf.data(), want, err);
        if (got != want) { std::fprintf(stderr, "read at %llu failed: %s\n", (unsigned long long)ofs, err.c_str()); CloseHandle(h); return 3; }
        DWORD w = 0;
        if (!WriteFile(h, buf.data(), static_cast<DWORD>(got), &w, nullptr) || w != got) { std::fprintf(stderr, "write failed\n"); CloseHandle(h); return 3; }
        ofs += got; done += got;
    }
    CloseHandle(h);
    ULONGLONG ms = GetTickCount64() - t0;
    std::printf("%s %llu bytes to %s in %llu ms (%.1f MiB/s)", what, (unsigned long long)done, outPath, ms, ms ? done / 1048576.0 / (ms / 1000.0) : 0.0);
    if (const UdifStats* st = r.Stats())
        std::printf("; reads=%lld hits=%lld misses=%lld direct=%lld errors=%lld", st->reads, st->cacheHits, st->cacheMisses, st->directDecodes, st->decodeErrors);
    std::printf("\n");
    return 0;
}

static int CmdExtract(const char* path, const char* outPath, uint64_t sector, uint64_t count, size_t bufSize, bool scatter, uint64_t seed) {
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    // --sector / --count are in 512-byte units whatever sector size the image presents.
    const uint64_t total = img.reader->Size() / 512;
    if (sector >= total) { std::fprintf(stderr, "sector %llu beyond image (%llu)\n", (unsigned long long)sector, (unsigned long long)total); return 2; }
    if (count == 0 || sector + count > total) count = total - sector;
    const int rc = DumpRange(*img.reader, outPath, sector * 512, (sector + count) * 512, bufSize, "extracted", scatter, seed);
    InterlockedExchange(&g_oomArmed, 0);
    PrintReports();
    if (img.asif) {
        // What the reader has on its books, whether or not a line could be delivered for it.
        for (const auto& pr : img.asif->PinnedRanges(100000))
            std::printf("recorded: sectors %llu..%llu\n", (unsigned long long)pr.first, (unsigned long long)pr.second);
    }
    PrintTotals(*img.reader);
    return rc;
}

static int CmdDecrypt(const char* path, const char* outPath) {
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    if (!img.plaintext) { std::fprintf(stderr, "%s is not encrypted\n", path); return 2; }
    RawImageReader r(img.plaintext);
    return DumpRange(r, outPath, 0, img.plaintext->Size(), 1u << 20, "decrypted");
}

static int CmdChecksums(const char* path) {
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    if (!img.udif) { std::printf("no UDIF checksums to verify (kind=%s)\n", img.kind.c_str()); return 0; }
    // The koly offsets refer to the container the reader parsed: the plain
    // file, the decrypted plaintext, or the concatenated segment fork.
    IByteSource& container = img.plaintext ? static_cast<IByteSource&>(*img.plaintext) : *img.file;
    uint64_t lastPct = 100;
    VerifyReport r = VerifyAll(container, *img.udif, [&](uint64_t done, uint64_t total) {
        uint64_t pct = total ? done * 100 / total : 100;
        if (pct / 10 != lastPct / 10) { std::fprintf(stderr, "%llu%%..", (unsigned long long)pct); lastPct = pct; }
        return true;
    });
    std::fprintf(stderr, "\n");
    std::printf("%s%s\n", r.Detail().c_str(), r.Summary().c_str());
    return r.AnyMismatch() ? 3 : 0;
}

static int CmdVerify(const char* path, bool scatter, uint64_t seed) {
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    if (img.asif) return CmdVerifyAsif(img, HasReverse() ? ReadOrder::Reverse : scatter ? ReadOrder::Scatter : ReadOrder::Forward, seed, g_passes);
    if (!img.udif) { std::printf("no chunk table to verify (bare plaintext of %llu bytes)\n", (unsigned long long)img.reader->Size()); return 0; }
    UdifSource* u = img.udif;
    const BlockMap& bm = u->Map();
    std::vector<uint8_t> buf;
    size_t bad = 0;
    ULONGLONG t0 = GetTickCount64();
    for (size_t i = 0; i < bm.chunks.size(); ++i) {
        const Chunk& c = bm.chunks[i];
        if (ChunkTypeIsZero(c.type)) continue;
        buf.resize(static_cast<size_t>(c.Bytes()));
        std::string err;
        uint64_t got = u->Read(c.sector * 512, buf.data(), c.Bytes(), false, nullptr, &err);
        if (got != c.Bytes()) { ++bad; std::printf("chunk %zu (%s @%llu): FAIL %s\n", i, ChunkTypeName(c.type), (unsigned long long)c.sector, err.c_str()); }
    }
    std::printf("verified %zu chunks in %llu ms: %zu failed\n", bm.chunks.size(), GetTickCount64() - t0, bad);
    return bad ? 3 : 0;
}

static int CmdBench(const char* path, size_t bufSize, int randomReads) {
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    IImageReader& r = *img.reader;
    const uint64_t size = r.Size();
    std::vector<uint8_t> buf(bufSize);
    ULONGLONG t0 = GetTickCount64();
    uint64_t done = 0;
    for (uint64_t ofs = 0; ofs < size; ofs += bufSize) {
        std::string err;
        uint64_t got = r.Read(ofs, buf.data(), std::min<uint64_t>(bufSize, size - ofs), false, nullptr, &err);
        if (!got) { std::fprintf(stderr, "read failed at %llu: %s\n", (unsigned long long)ofs, err.c_str()); return 3; }
        done += got;
    }
    ULONGLONG seqMs = GetTickCount64() - t0;
    std::printf("sequential: %llu bytes in %llu ms (%.1f MiB/s) buf=%zu\n", (unsigned long long)done, seqMs, seqMs ? done / 1048576.0 / (seqMs / 1000.0) : 0.0, bufSize);
    std::mt19937_64 rng(42);
    t0 = GetTickCount64();
    for (int i = 0; i < randomReads; ++i) {
        uint64_t ofs = (rng() % (size / 512)) * 512;
        std::string err;
        if (!r.Read(ofs, buf.data(), std::min<uint64_t>(bufSize, size - ofs), false, nullptr, &err)) { std::fprintf(stderr, "random read failed: %s\n", err.c_str()); return 3; }
    }
    ULONGLONG rndMs = GetTickCount64() - t0;
    std::printf("random: %d reads in %llu ms", randomReads, rndMs);
    if (const UdifStats* st = r.Stats()) std::printf("; reads=%lld hits=%lld misses=%lld direct=%lld", st->reads, st->cacheHits, st->cacheMisses, st->directDecodes);
    std::printf("\n");
    return 0;
}

// Open exactly as IIO_Init would, then read the way X-Ways starts on an image:
// the head, the tail, and a spread of sector-aligned requests, half of them
// asking for sparse detection. Bounded work whatever size the header claims,
// which is what a fuzzer needs.
static int CmdProbe(const char* path, int reads) {
    g_openAsPlugin = true;
    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    IImageReader& r = *img.reader;
    const uint64_t size = r.Size(), ss = r.SectorSize();
    if (size < ss) { std::printf("probe: image smaller than one sector\n"); return 0; }
    std::vector<uint8_t> buf(1u << 20);
    uint64_t bytes = 0, sparse = 0;
    auto one = [&](uint64_t ofs, uint64_t len, bool checkSparse) {
        std::string err;
        bool sp = false;
        const uint64_t want = std::min<uint64_t>(len, size - ofs);
        const uint64_t got = r.Read(ofs, buf.data(), want, checkSparse, &sp, &err);
        if (got != want) { std::fprintf(stderr, "short read at %llu: %llu of %llu\n", (unsigned long long)ofs, (unsigned long long)got, (unsigned long long)want); return false; }
        bytes += got;
        if (sp) ++sparse;
        return true;
    };
    const uint64_t edge = std::min<uint64_t>(size, buf.size());
    if (!one(0, edge, false) || !one(size - edge, edge, false)) return 3;
    std::mt19937_64 rng(1234);
    for (int i = 0; i < reads; ++i) {
        const uint64_t ofs = (rng() % (size / ss)) * ss;
        const uint64_t len = ((rng() % 128) + 1) * ss;
        if (!one(ofs, std::min<uint64_t>(len, buf.size()), (i & 1) != 0)) return 3;
    }
    const UdifStats* st = r.Stats();
    std::printf("probe: kind=%s size=%llu sector=%llu; %d+2 reads, %llu bytes, %llu sparse answers, %lld range(s) zero-filled\n", img.kind.c_str(),
                (unsigned long long)size, (unsigned long long)ss, reads, (unsigned long long)bytes, (unsigned long long)sparse,
                st ? st->substitutedChunks : 0);
    return 0;
}

// --- stress: many threads on one reader ----------------------------------------

// Inclusive 512-byte sector ranges, merged where they touch or overlap.
static std::vector<std::pair<uint64_t, uint64_t>> ReportedUnion(const std::vector<Substitution>& subs) {
    std::vector<std::pair<uint64_t, uint64_t>> r;
    for (const Substitution& sb : subs) if (!sb.notice && sb.count) r.emplace_back(sb.sector, sb.sector + sb.count - 1);
    std::sort(r.begin(), r.end());
    std::vector<std::pair<uint64_t, uint64_t>> out;
    for (const auto& x : r) {
        if (!out.empty() && x.first <= out.back().second + 1) out.back().second = std::max<uint64_t>(out.back().second, x.second);
        else out.push_back(x);
    }
    return out;
}

struct StressJob {
    IImageReader* reader = nullptr;
    const std::vector<uint8_t>* reference = nullptr;
    uint64_t seed = 0;
    int reads = 0;
    volatile LONG64* mismatches = nullptr;
    volatile LONG64* shortReads = nullptr;
};

static DWORD WINAPI StressThread(LPVOID param) {
    const StressJob& job = *static_cast<const StressJob*>(param);
    const uint64_t size = job.reference->size();
    std::vector<uint8_t> buf(256u << 10);
    std::mt19937_64 rng(job.seed);
    auto one = [&](uint64_t ofs, uint64_t len, bool checkSparse) {
        std::string err;
        bool sparse = false;
        const uint64_t got = job.reader->Read(ofs, buf.data(), len, checkSparse, &sparse, &err);
        if (got != len) { InterlockedIncrement64(job.shortReads); return; }
        if (sparse) {
            for (uint64_t i = 0; i < len; ++i) if ((*job.reference)[static_cast<size_t>(ofs + i)]) { InterlockedIncrement64(job.mismatches); return; }
        } else if (std::memcmp(buf.data(), job.reference->data() + ofs, static_cast<size_t>(len)) != 0) {
            InterlockedIncrement64(job.mismatches);
        }
    };
    for (int i = 0; i < job.reads; ++i) {
        const uint64_t ofs = rng() % size;
        one(ofs, std::min<uint64_t>(size - ofs, 1 + rng() % buf.size()), (i & 3) == 3);
    }
    for (const auto& pc : ScatterPlan(0, size, job.seed)) one(pc.first, pc.second, false);
    return 0;
}

static int CmdStress(const char* path, int threads, int reads) {
    // Reference: one thread, front to back.
    std::vector<uint8_t> reference;
    std::vector<std::pair<uint64_t, uint64_t>> wantReports;
    {
        OpenedImage img;
        if (!OpenImage(path, img)) return 2;
        const uint64_t size = img.reader->Size();
        if (size > (1ull << 30)) { std::fprintf(stderr, "stress keeps the image in memory: at most 1 GiB\n"); return 2; }
        reference.resize(static_cast<size_t>(size));
        for (uint64_t ofs = 0; ofs < size;) {
            std::string err;
            const uint64_t want = std::min<uint64_t>(4u << 20, size - ofs);
            if (img.reader->Read(ofs, reference.data() + ofs, want, false, nullptr, &err) != want) { std::fprintf(stderr, "reference read failed at %llu\n", (unsigned long long)ofs); return 3; }
            ofs += want;
        }
        wantReports = ReportedUnion(g_substitutions);
    }
    g_substitutions.clear();

    OpenedImage img;
    if (!OpenImage(path, img)) return 2;
    volatile LONG64 mismatches = 0, shortReads = 0;
    std::vector<StressJob> jobs(static_cast<size_t>(threads));
    std::vector<HANDLE> handles;
    const ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < threads; ++i) {
        jobs[static_cast<size_t>(i)] = StressJob{ img.reader.get(), &reference, static_cast<uint64_t>(1000 + i), reads, &mismatches, &shortReads };
        handles.push_back(CreateThread(nullptr, 0, StressThread, &jobs[static_cast<size_t>(i)], 0, nullptr));
    }
    for (HANDLE h : handles) { WaitForSingleObject(h, INFINITE); CloseHandle(h); }
    const std::vector<std::pair<uint64_t, uint64_t>> gotReports = ReportedUnion(g_substitutions);
    size_t notices = 0;
    for (const Substitution& sb : g_substitutions) if (sb.notice) ++notices;
    if (notices) {
        // Once reporting has turned coarse, which sectors end up zeroed depends
        // on the order the damage was met in; the two passes are not comparable.
        std::printf("stress: not conclusive on this image: reporting became coarser (%zu notice(s)); use the fault-tolerance checks of tools/test-asif.py instead\n", notices);
        return 0;
    }
    const bool sameReports = gotReports == wantReports;
    std::printf("stress: %d threads x (%d random reads + every byte scattered) in %llu ms; byte mismatches=%lld short reads=%lld; reported ranges %s (%zu merged range(s), %zu report line(s), %zu notice(s))\n",
                threads, reads, GetTickCount64() - t0, mismatches, shortReads, sameReports ? "identical to the single-threaded pass" : "DIFFER from the single-threaded pass",
                gotReports.size(), g_substitutions.size() - notices, notices);
    if (!sameReports) {
        for (size_t i = 0; i < std::max<size_t>(gotReports.size(), wantReports.size()) && i < 8; ++i)
            std::printf("  range %zu: got %llu..%llu, expected %llu..%llu\n", i,
                        i < gotReports.size() ? (unsigned long long)gotReports[i].first : 0ull, i < gotReports.size() ? (unsigned long long)gotReports[i].second : 0ull,
                        i < wantReports.size() ? (unsigned long long)wantReports[i].first : 0ull, i < wantReports.size() ? (unsigned long long)wantReports[i].second : 0ull);
    }
    return (mismatches || shortReads || !sameReports) ? 3 : 0;
}

static int CmdAdc(const char* inPath, const char* outPath, size_t outLen) {
    std::string err;
    auto f = RawFileSource::Open(ToW(inPath).c_str(), err);
    if (!f) { std::fprintf(stderr, "%s\n", err.c_str()); return 2; }
    std::vector<uint8_t> in(static_cast<size_t>(f->Size())), out(outLen);
    f->ReadAt(0, in.data(), in.size());
    size_t produced = 0;
    bool ok = AdcDecode(in.data(), in.size(), out.data(), out.size(), produced);
    std::printf("adc: ok=%d produced=%zu\n", ok ? 1 : 0, produced);
    HANDLE h = CreateFileW(ToW(outPath).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD w = 0;
    WriteFile(h, out.data(), static_cast<DWORD>(produced), &w, nullptr);
    CloseHandle(h);
    return ok ? 0 : 3;
}

static bool HasArg(int argc, char** argv, const char* name) {
    for (int i = 0; i < argc; ++i) if (std::strcmp(argv[i], name) == 0) return true;
    return false;
}

static uint64_t ArgU64(int argc, char** argv, const char* name, uint64_t def) {
    for (int i = 0; i + 1 < argc; ++i) if (std::strcmp(argv[i], name) == 0) return std::strtoull(argv[i + 1], nullptr, 10);
    return def;
}

int main(int, char**) {
    InitializeCriticalSection(&g_substitutionsLock);
    DecoderGlobalInit();
    // Take the arguments from the wide command line and convert them to UTF-8,
    // so a non-ASCII passphrase reaches the decryptor byte-for-byte (the ANSI
    // argv would mangle anything outside the console code page). This mirrors
    // what the DLL does with the password dialog's UTF-16 text.
    int argc = 0;
    wchar_t** wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::string> a8;
    std::vector<char*> av;
    for (int i = 0; i < argc; ++i) a8.push_back(Utf16ToUtf8(wargv[i]));
    for (auto& s : a8) av.push_back(const_cast<char*>(s.c_str()));
    av.push_back(nullptr);
    char** argv = av.data();
    LocalFree(wargv);
    for (int i = 0; i + 1 < argc; ++i) if (std::strcmp(argv[i], "--password") == 0) { g_password = argv[i + 1]; g_havePassword = true; }
    if (!g_havePassword) {
        char env[1025] = {0};
        if (GetEnvironmentVariableA("IMAGEIO_DMG_PASSWORD", env, 1024) > 0) { g_password = env; g_havePassword = true; }
    }
    if (argc < 3) {
        std::fprintf(stderr, "usage: dmgtest map|extract|verify|checksums|bench|probe|stress|decrypt|adc ... [--password p] (see header comment)\n");
        return 1;
    }
    std::string cmd = argv[1];
    if (cmd == "map")     return CmdMap(argv[2]);
    g_reverse = HasArg(argc, argv, "--reverse");
    g_passes = static_cast<int>(std::max<uint64_t>(1, ArgU64(argc, argv, "--passes", 1)));
    for (int i = 0; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--fail") != 0) continue;
        // LO,HI,N[,SKIP]
        char* p = argv[i + 1];
        g_failLo = std::strtoull(p, &p, 10);
        if (*p == ',') g_failHi = std::strtoull(p + 1, &p, 10);
        uint64_t n = 0, skip = 0;
        if (*p == ',') n = std::strtoull(p + 1, &p, 10);
        if (*p == ',') skip = std::strtoull(p + 1, &p, 10);
        g_failAll = n == 0;
        g_failLeft = static_cast<LONG64>(n);
        g_failSkip = static_cast<LONG64>(skip);
        g_failEnabled = g_failHi > g_failLo;
    }
    for (int i = 0; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--oom") != 0) continue;
        char* p = argv[i + 1];
        g_oomSkipArg = static_cast<LONG64>(std::strtoull(p, &p, 10));
        g_oomFailArg = *p == ',' ? static_cast<LONG64>(std::strtoull(p + 1, nullptr, 10)) : 1;
        g_oomEnabled = true;
    }
    const bool scatter = HasArg(argc, argv, "--scatter");
    const uint64_t scatterSeed = ArgU64(argc, argv, "--scatter", 1);
    if (cmd == "verify")  return CmdVerify(argv[2], scatter, scatterSeed);
    if (cmd == "checksums") return CmdChecksums(argv[2]);
    if (cmd == "bench")   return CmdBench(argv[2], static_cast<size_t>(ArgU64(argc, argv, "--bufsize", 65536)), static_cast<int>(ArgU64(argc, argv, "--random", 2000)));
    if (cmd == "probe")   return CmdProbe(argv[2], static_cast<int>(ArgU64(argc, argv, "--reads", 256)));
    if (cmd == "stress")  return CmdStress(argv[2], static_cast<int>(ArgU64(argc, argv, "--threads", 18)), static_cast<int>(ArgU64(argc, argv, "--reads", 2000)));
    if (cmd == "extract") {
        if (argc < 4) { std::fprintf(stderr, "extract needs <file.dmg> <out.raw>\n"); return 1; }
        return CmdExtract(argv[2], argv[3], ArgU64(argc, argv, "--sector", 0), ArgU64(argc, argv, "--count", 0), static_cast<size_t>(ArgU64(argc, argv, "--bufsize", 1u << 20)),
                          scatter, scatterSeed);
    }
    if (cmd == "decrypt") {
        if (argc < 4) { std::fprintf(stderr, "decrypt needs <file.dmg> <out.bin>\n"); return 1; }
        return CmdDecrypt(argv[2], argv[3]);
    }
    if (cmd == "adc") {
        if (argc < 5) { std::fprintf(stderr, "adc needs <in.adc> <out.bin> <outLen>\n"); return 1; }
        return CmdAdc(argv[2], argv[3], static_cast<size_t>(std::strtoull(argv[4], nullptr, 10)));
    }
    std::fprintf(stderr, "unknown command %s\n", cmd.c_str());
    return 1;
}
