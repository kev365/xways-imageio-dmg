#include "asif_source.h"
#include "dmg_util.h"

#include <algorithm>
#include <cstring>
#include <new>

namespace dmg {

namespace {

constexpr uint64_t kChunkIndexMask  = 0x007FFFFFFFFFFFFFull;   // bits 54-0
constexpr uint64_t kAsifMaxTables   = 1ull << 22;              // 32 MiB per directory; Apple's default is 33,289
constexpr uint64_t kAsifMaxBytes    = 1ull << 62;              // keeps every product below 2^64
constexpr uint32_t kAsifMaxChunk    = 64u << 20;               // Apple writes 1 MiB; two tables of the largest size fit the cache
constexpr uint64_t kSurveyMaxBytes  = 64ull << 20;             // IIO_Init budget: 64 tables = 8 TiB of disk at the default geometry
constexpr uint64_t kSurveyMaxPhys   = 1ull << 26;              // reference bitmap: at most 8 MiB (64 TiB of file at 1 MiB chunks)
constexpr size_t   kTableCacheBytes = 128u << 20;
constexpr size_t   kMetaReadCap     = 64u << 10;
constexpr uint64_t kExtendMaxChunks = 16384;                   // how far one report may run on, in each direction
constexpr size_t   kMaxIntervals    = 1000000;                 // disjoint reported ranges per image before reporting coarsens (memory)
constexpr uint64_t kMaxListedRanges = 100000;                  // ranges itemized per image before the listing stops (report and log size)
constexpr int      kTableReadTries  = 3;                       // a table maps up to 126 GiB: do not give it up on one glitch

bool MulU64(uint64_t a, uint64_t b, uint64_t& out) {
    if (a != 0 && b > UINT64_MAX / a) return false;
    out = a * b;
    return true;
}

const char* StatusName(uint8_t s) {
    switch (s & 3) {
        case 0:  return "00 (never written)";
        case 1:  return "01 (fully written)";
        case 2:  return "10 (unmapped)";
        default: return "11 (partly written)";
    }
}

AsifEntry DecodeEntry(uint64_t raw, uint64_t bitmapRaw) {
    AsifEntry e;
    e.tablePresent = true;
    e.raw = raw;
    e.status = static_cast<uint8_t>(raw >> 62);
    e.reserved = static_cast<uint8_t>((raw >> 55) & 0x7F);
    e.chunk = raw & kChunkIndexMask;
    e.bitmapRaw = bitmapRaw;
    return e;
}

struct Lock {
    explicit Lock(CRITICAL_SECTION& cs) : cs_(cs) { EnterCriticalSection(&cs_); }
    ~Lock() { LeaveCriticalSection(&cs_); }
    CRITICAL_SECTION& cs_;
};

} // namespace

bool IsAsifHeader(const uint8_t* p, size_t n) { return p && n >= 4 && std::memcmp(p, "shdw", 4) == 0; }

AsifSource::AsifSource(std::shared_ptr<IByteSource> inner, size_t tableCacheBytes)
    : inner_(std::move(inner)), tables_(tableCacheBytes), maxIntervals_(kMaxIntervals), maxListed_(kMaxListedRanges) {
    InitializeCriticalSection(&subsLock_);
}

void AsifSource::SetReportLimits(size_t intervals, uint64_t listedRanges) {
    Lock l(subsLock_);
    if (intervals) maxIntervals_ = intervals;
    if (listedRanges) maxListed_ = listedRanges;
}

std::vector<std::pair<uint64_t, uint64_t>> AsifSource::PinnedRanges(size_t maxCount, bool* more) const {
    std::vector<std::pair<uint64_t, uint64_t>> out;
    if (more) *more = false;
    Lock l(subsLock_);
    if (wholeDisk_) {
        if (size_) out.emplace_back(0, (size_ - 1) / 512);
        return out;
    }
    for (const auto& iv : reported_) {
        if (out.size() >= maxCount) { if (more) *more = true; break; }
        out.emplace_back(iv.first / 512, (iv.second - 1) / 512);
    }
    return out;
}

AsifSource::~AsifSource() { DeleteCriticalSection(&subsLock_); }

std::vector<Substitution> AsifSource::Substitutions() const {
    Lock l(subsLock_);
    return subs_;
}

// ---------------------------------------------------------------------------
//  Open: header, geometry, directories
// ---------------------------------------------------------------------------

std::unique_ptr<AsifSource> AsifSource::Open(std::shared_ptr<IByteSource> inner, const UdifOptions& opts,
                                             std::string& err, std::vector<std::string>& warnings, bool fullSurvey) {
    if (!inner) { err = "no inner source"; return nullptr; }
    const uint64_t fileSize = inner->Size();
    std::unique_ptr<AsifSource> s(new AsifSource(inner, kTableCacheBytes));
    s->onSubstitution_ = opts.onSubstitution;
    AsifInfo& in = s->info_;
    in.fileSize = fileSize;

    if (fileSize < kAsifHeaderSize || !inner->ReadAt(0, in.header, kAsifHeaderSize)) { err = "file is too small to hold an ASIF header"; return nullptr; }
    const uint8_t* h = in.header;
    if (!IsAsifHeader(h, 4)) { err = "no shdw magic"; return nullptr; }
    in.version        = be32(h + 0x04);
    in.headerSize     = be32(h + 0x08);
    in.flags          = be32(h + 0x0C);
    in.dirOffset[0]   = be64(h + 0x10);
    in.dirOffset[1]   = be64(h + 0x18);
    std::memcpy(in.uuid, h + 0x20, 16);
    in.sectorCount    = be64(h + 0x30);
    in.maxSectorCount = be64(h + 0x38);
    in.chunkSize      = be32(h + 0x40);
    in.blockSize      = be16(h + 0x44);
    in.totalSegments  = be16(h + 0x46);
    in.metadataChunk  = be64(h + 0x48);

    if (in.version != 1) { err = Format("header version %u is not supported (this reader knows version 1)", in.version); return nullptr; }
    if (in.blockSize == 0 || in.blockSize % 512) { err = Format("block size %u is not a non-zero multiple of 512", in.blockSize); return nullptr; }
    if (in.chunkSize == 0 || in.chunkSize % in.blockSize) { err = Format("chunk size %u is not a non-zero multiple of the block size %u", in.chunkSize, in.blockSize); return nullptr; }
    if (in.chunkSize > kAsifMaxChunk) { err = Format("chunk size %u is implausible (this reader accepts up to %u; Apple writes 1048576)", in.chunkSize, kAsifMaxChunk); return nullptr; }
    if (in.totalSegments != 0) {
        err = Format("total_segments is %u; Apple's own reader rejects anything but 0 and its meaning is not documented", in.totalSegments);
        return nullptr;
    }

    in.chunksPerGroup  = 4ull * in.blockSize;
    in.groupBytes      = 8ull * (in.chunksPerGroup + 1);
    in.groupsPerTable  = in.chunkSize / in.groupBytes;
    in.sectorsPerChunk = in.chunkSize / in.blockSize;
    if (in.groupsPerTable == 0) {
        err = Format("chunk size %u cannot hold one chunk-group (%llu bytes at block size %u)", in.chunkSize, (unsigned long long)in.groupBytes, in.blockSize);
        return nullptr;
    }
    in.chunksPerTable = in.groupsPerTable * in.chunksPerGroup;
    uint64_t maxBytes = 0, size = 0;
    if (!MulU64(in.chunksPerTable, in.chunkSize, in.bytesPerTable) || in.bytesPerTable > kAsifMaxBytes) { err = "geometry overflows (bytes per table)"; return nullptr; }
    if (!MulU64(in.maxSectorCount, in.blockSize, maxBytes) || maxBytes > kAsifMaxBytes) { err = Format("maximum sector count %llu is implausible", (unsigned long long)in.maxSectorCount); return nullptr; }
    if (!MulU64(in.sectorCount, in.blockSize, size)) { err = Format("sector count %llu is implausible", (unsigned long long)in.sectorCount); return nullptr; }
    if (in.sectorCount == 0) { err = "sector count is zero"; return nullptr; }
    if (in.sectorCount > in.maxSectorCount) {
        err = Format("sector count %llu exceeds the maximum sector count %llu", (unsigned long long)in.sectorCount, (unsigned long long)in.maxSectorCount);
        return nullptr;
    }
    in.tableCount = maxBytes / in.bytesPerTable + ((maxBytes % in.bytesPerTable) ? 1 : 0);
    if (in.tableCount == 0 || in.tableCount > kAsifMaxTables) {
        err = Format("the directory would need %llu entries (at most %llu are accepted)", (unsigned long long)in.tableCount, (unsigned long long)kAsifMaxTables);
        return nullptr;
    }
    in.tablesInRange = size / in.bytesPerTable + ((size % in.bytesPerTable) ? 1 : 0);
    s->size_ = size;
    s->chunksInRange_ = size / in.chunkSize + ((size % in.chunkSize) ? 1 : 0);

    // --- Directories: u64 sequence + T x u64 table chunk numbers -------------
    const uint64_t dirBytes = 8 + 8 * in.tableCount;
    for (int i = 0; i < 2; ++i) {
        const uint64_t off = in.dirOffset[i];
        if (off < 0x50 || off > fileSize || dirBytes > fileSize - off) continue;   // not inside the file
        std::vector<uint8_t> raw(static_cast<size_t>(dirBytes));
        if (!inner->ReadAt(off, raw.data(), raw.size())) continue;
        in.dirSequence[i] = be64(raw.data());
        s->dirs_[i].resize(static_cast<size_t>(in.tableCount));
        for (uint64_t t = 0; t < in.tableCount; ++t) s->dirs_[i][static_cast<size_t>(t)] = be64(raw.data() + 8 + 8 * t);
        in.dirValid[i] = true;
    }
    if (!in.dirValid[0] && !in.dirValid[1]) {
        err = Format("neither directory lies inside the file (offsets 0x%llX and 0x%llX, %llu bytes each, file %llu bytes) - truncated image?",
                     (unsigned long long)in.dirOffset[0], (unsigned long long)in.dirOffset[1], (unsigned long long)dirBytes, (unsigned long long)fileSize);
        return nullptr;
    }
    // The higher sequence is the live copy. When that cannot be established
    // the image still opens - refusing would withhold data that may well be
    // the current state - but it is flagged as loudly as a damaged one.
    if (in.dirValid[0] && in.dirValid[1]) {
        in.activeDir = in.dirSequence[1] > in.dirSequence[0] ? 1 : 0;
        if (in.dirSequence[0] == in.dirSequence[1] && s->dirs_[0] != s->dirs_[1]) {
            in.directoryDoubt = true;
            in.directoryNote = Format("both directories carry sequence %llu but map different tables, so the live one cannot be told apart; directory 0 is used and the disk may be shown in an older state",
                                      (unsigned long long)in.dirSequence[0]);
        }
    } else {
        in.activeDir = in.dirValid[0] ? 0 : 1;
        in.directoryDoubt = true;
        in.directoryNote = Format("directory %d (offset 0x%llX) does not lie inside the file, so its sequence is unknown; the disk is presented from directory %d (sequence %llu) and may be shown in an older state",
                                  1 - in.activeDir, (unsigned long long)in.dirOffset[1 - in.activeDir], in.activeDir, (unsigned long long)in.dirSequence[in.activeDir]);
    }
    if (in.directoryDoubt) warnings.push_back(in.directoryNote);

    if (in.headerSize != kAsifHeaderSize) warnings.push_back(Format("header size field is 0x%X (0x200 on every image seen so far)", in.headerSize));
    if (in.flags != 0) warnings.push_back(Format("header flags are 0x%08X (0 on every image seen so far; meaning unknown)", in.flags));

    switch (in.blockSize) {
        case 512: case 1024: case 2048: case 4096: case 8192:
            s->presentedSectorSize_ = in.blockSize;
            break;
        default:
            s->presentedSectorSize_ = 512;
            warnings.push_back(Format("block size %u is not a sector size X-Ways accepts; the disk is presented with 512-byte sectors", in.blockSize));
    }

    s->RunSurvey(fullSurvey, warnings);
    s->ReadMetadata();
    return s;
}

// ---------------------------------------------------------------------------
//  Mapping
// ---------------------------------------------------------------------------

uint64_t AsifSource::AvailableInChunk(uint64_t physChunk) const {
    const uint64_t cs = info_.chunkSize;
    if (physChunk > info_.fileSize / cs) return 0;
    const uint64_t start = physChunk * cs;          // <= fileSize, cannot overflow
    return std::min<uint64_t>(cs, info_.fileSize - start);
}

// A sector cut in two by the end of the file is not presented.
uint64_t AsifSource::PresentInChunk(uint64_t physChunk) const {
    const uint64_t avail = AvailableInChunk(physChunk);
    return avail - avail % info_.blockSize;
}

ChunkCache::Data AsifSource::Table(uint64_t tableIndex, uint64_t tableChunk) {
    // A table whose read failed stays unreadable for the session, even if
    // another thread got it into the cache at the same moment: its whole
    // range has been reported as zeros and must not turn into data again.
    if (anyBadTables_) {
        Lock l(subsLock_);
        if (badTables_.count(tableIndex)) return nullptr;
    }
    ChunkCache::Data d = tables_.Get(static_cast<size_t>(tableIndex));
    if (d) { InterlockedIncrement64(&stats_.cacheHits); return d; }
    const uint64_t need = info_.groupsPerTable * info_.groupBytes;   // <= chunk size
    if (AvailableInChunk(tableChunk) < need) return nullptr;         // cut off by, or past, the end of the file
    InterlockedIncrement64(&stats_.cacheMisses);
    // Running out of memory here is not the table's fault: let it reach the
    // caller, which reports exactly the sectors it could not serve.
    d = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(need));
    bool ok = false;
    for (int attempt = 0; attempt < kTableReadTries && !ok; ++attempt)
        ok = inner_->ReadAt(tableChunk * info_.chunkSize, d->data(), d->size());
    if (!ok) {
        Lock l(subsLock_);
        badTables_.insert(tableIndex);
        InterlockedExchange(&anyBadTables_, 1);
        return nullptr;
    }
    tables_.Put(static_cast<size_t>(tableIndex), d);
    return d;
}

// Why Table() returned nothing. Kept apart so that no text is built on the read path.
std::string AsifSource::TableProblem(uint64_t tableIndex) const {
    const uint64_t tableChunk = dirs_[info_.activeDir][static_cast<size_t>(tableIndex)];
    const uint64_t need = info_.groupsPerTable * info_.groupBytes;
    const uint64_t avail = AvailableInChunk(tableChunk);
    if (avail == 0)
        return Format("table %llu is in physical chunk %llu, which lies past the end of the file", (unsigned long long)tableIndex, (unsigned long long)tableChunk);
    if (avail < need)
        return Format("table %llu (physical chunk %llu) is cut off by the end of the file: %llu of %llu bytes", (unsigned long long)tableIndex,
                      (unsigned long long)tableChunk, (unsigned long long)avail, (unsigned long long)need);
    return Format("table %llu (physical chunk %llu) could not be read from the container", (unsigned long long)tableIndex, (unsigned long long)tableChunk);
}

int AsifSource::EntryAt(uint64_t logicalChunk, AsifEntry& e, std::string* why) {
    e = AsifEntry();
    const uint64_t tidx = logicalChunk / info_.chunksPerTable;
    if (tidx >= info_.tableCount) {
        if (why) *why = Format("logical chunk %llu is beyond the maximum size of the image", (unsigned long long)logicalChunk);
        return -1;
    }
    const uint64_t tableChunk = dirs_[info_.activeDir][static_cast<size_t>(tidx)];
    if (tableChunk == 0) return 0;                  // no table: the whole range is sparse
    ChunkCache::Data t = Table(tidx, tableChunk);
    if (!t) {
        if (why) *why = TableProblem(tidx);
        return -1;
    }
    const uint64_t rem = logicalChunk % info_.chunksPerTable;
    const uint64_t group = rem / info_.chunksPerGroup, inner = rem % info_.chunksPerGroup;
    const uint8_t* g = t->data() + group * info_.groupBytes;
    e = DecodeEntry(be64(g + inner * 8), be64(g + info_.chunksPerGroup * 8));
    return 1;
}

// Turns a stored entry into what the reader does with it. Every state the
// specification leaves undefined becomes Bad - zeros plus a report - rather
// than a guess.
void AsifSource::Classify(const AsifEntry& e, Plan& p) {
    p = Plan();
    p.entry = e;
    if (e.reserved != 0) { p.kind = Kind::Bad; p.why = Why::Reserved; return; }
    switch (e.status) {
        case 0:
        case 2:
            if (e.chunk == 0) { p.kind = Kind::Zero; return; }
            p.kind = Kind::Bad; p.why = Why::StatusWithChunk;
            return;
        case 1:
            if (e.chunk == 0) { p.kind = Kind::Bad; p.why = Why::FullAtChunk0; return; }
            p.kind = Kind::Full;
            p.chunk = e.chunk;
            return;
        default: {
            if (e.chunk == 0) { p.kind = Kind::Bad; p.why = Why::PartialAtChunk0; return; }
            if (e.bitmapRaw & ~kChunkIndexMask) { p.kind = Kind::Bad; p.why = Why::BitmapFlags; return; }
            if ((e.bitmapRaw & kChunkIndexMask) == 0) { p.kind = Kind::Bad; p.why = Why::NoBitmap; return; }
            p.kind = Kind::Partial;
            p.chunk = e.chunk;
            p.bitmapChunk = e.bitmapRaw & kChunkIndexMask;
            return;
        }
    }
}

std::string AsifSource::Reason(const Plan& p, uint64_t logicalChunk) const {
    const AsifEntry& e = p.entry;
    switch (p.why) {
        case Why::Reserved:
            return Format("chunk entry 0x%016llX has reserved bits set (0x%02X); their meaning is not documented", (unsigned long long)e.raw, e.reserved);
        case Why::StatusWithChunk:
            return Format("chunk entry 0x%016llX: status %s together with physical chunk %llu is not a documented state", (unsigned long long)e.raw,
                          StatusName(e.status), (unsigned long long)e.chunk);
        case Why::FullAtChunk0:
            return "fully written chunk points at physical chunk 0, which holds the header";
        case Why::PartialAtChunk0:
            return "partly written chunk points at physical chunk 0, which holds the header";
        case Why::BitmapFlags:
            return Format("partly written chunk, but the group's bitmap entry 0x%016llX has flag bits set (not seen on genuine images)", (unsigned long long)e.bitmapRaw);
        case Why::NoBitmap:
            return "partly written chunk, but its group has no bitmap chunk";
        case Why::Table:
            return TableProblem(logicalChunk / info_.chunksPerTable) + "; every sector it maps is presented as zeros";
        default:
            return "unreadable";
    }
}

AsifSource::Plan AsifSource::MakePlan(uint64_t logicalChunk) {
    Plan p;
    AsifEntry e;
    const int r = EntryAt(logicalChunk, e, nullptr);
    if (r == 0) return p;                           // Zero
    if (r < 0) {
        p.kind = Kind::Bad;
        p.why = Why::Table;
        return p;
    }
    Classify(e, p);
    return p;
}

// What becomes of sectors [s0, s1) of a partly written chunk, one byte each.
// The bitmap is indexed by sector within the chunk-GROUP, two bits a sector,
// least significant pair first. Bitmap bytes that lie past the end of the
// file leave their sectors unvouched for (kSecNoBitmap); a written sector
// whose bytes are past the end of the file is kSecBeyond.
bool AsifSource::PartialVerdicts(uint64_t lc, const Plan& p, uint64_t s0, uint64_t s1, std::vector<uint8_t>& v) const {
    v.clear();
    if (s1 <= s0) return true;
    const uint64_t bs = info_.blockSize;
    const uint64_t firstSig = (lc % info_.chunksPerGroup) * info_.sectorsPerChunk + s0;
    const uint64_t count = s1 - s0;
    const uint64_t byte0 = firstSig / 4, byteN = (firstSig + count - 1) / 4;
    const uint64_t bmAvail = AvailableInChunk(p.bitmapChunk);
    const uint64_t have = bmAvail > byte0 ? std::min<uint64_t>(byteN - byte0 + 1, bmAvail - byte0) : 0;
    std::vector<uint8_t> raw(static_cast<size_t>(have));
    if (have && !inner_->ReadAt(p.bitmapChunk * info_.chunkSize + byte0, raw.data(), raw.size())) return false;
    const uint64_t present = PresentInChunk(p.chunk);
    v.resize(static_cast<size_t>(count));
    for (uint64_t k = 0; k < count; ++k) {
        const uint64_t sig = firstSig + k, b = sig / 4 - byte0, s = s0 + k;
        uint8_t verdict;
        if (b >= have) {
            verdict = kSecNoBitmap;
        } else {
            switch ((raw[static_cast<size_t>(b)] >> ((sig % 4) * 2)) & 3) {
                case 1:  verdict = ((s + 1) * bs <= present) ? kSecData : kSecBeyond; break;
                case 3:  verdict = kSecInvalid; break;
                default: verdict = kSecZero;                                           // 00 untouched, 10 unmapped
            }
        }
        v[static_cast<size_t>(k)] = verdict;
    }
    return true;
}

bool AsifSource::SectorStates(uint64_t logicalChunk, std::vector<uint8_t>& states) {
    states.clear();
    Plan p = MakePlan(logicalChunk);
    if (p.kind != Kind::Partial) return false;
    const uint64_t spc = info_.sectorsPerChunk;
    const uint64_t firstSig = (logicalChunk % info_.chunksPerGroup) * spc;
    const uint64_t byte0 = firstSig / 4, bytes = (firstSig + spc - 1) / 4 - byte0 + 1;
    const uint64_t bmAvail = AvailableInChunk(p.bitmapChunk);
    const uint64_t have = bmAvail > byte0 ? std::min<uint64_t>(bytes, bmAvail - byte0) : 0;
    std::vector<uint8_t> raw(static_cast<size_t>(have));
    states.assign(static_cast<size_t>(spc), 0xFF);
    if (have && !inner_->ReadAt(p.bitmapChunk * info_.chunkSize + byte0, raw.data(), raw.size())) return true;
    for (uint64_t k = 0; k < spc; ++k) {
        const uint64_t sig = firstSig + k, b = sig / 4 - byte0;
        if (b < have) states[static_cast<size_t>(k)] = static_cast<uint8_t>((raw[static_cast<size_t>(b)] >> ((sig % 4) * 2)) & 3);
    }
    return true;
}

// True when nothing of this chunk can be delivered for a reason that needs no
// bitmap: an undefined entry state, or a chunk whose data lies past the end
// of the file altogether.
bool AsifSource::WhollyUnreadable(uint64_t lc) {
    const Plan p = MakePlan(lc);
    if (p.kind == Kind::Bad) return p.why != Why::Table;
    return p.kind == Kind::Full && PresentInChunk(p.chunk) == 0;
}

// The run of wholly unreadable chunks that `lc` belongs to (or, with
// `forwardOnly`, that starts right after it), inside its table and the disk.
// One report then covers the run, in whichever direction the image is read:
// a truncated image yields a line per damaged run, not a line per chunk.
void AsifSource::UnreadableRun(uint64_t lc, bool forwardOnly, uint64_t& first, uint64_t& end) {
    const uint64_t tableStart = (lc / info_.chunksPerTable) * info_.chunksPerTable;
    const uint64_t tableEnd = std::min<uint64_t>(tableStart + info_.chunksPerTable, chunksInRange_);
    first = forwardOnly ? lc + 1 : lc;
    end = lc + 1;
    const uint64_t forwardLimit = std::min<uint64_t>(tableEnd, lc + 1 + kExtendMaxChunks);
    while (end < forwardLimit && WhollyUnreadable(end)) ++end;
    if (forwardOnly) return;
    const uint64_t backwardLimit = lc - tableStart > kExtendMaxChunks ? lc - kExtendMaxChunks : tableStart;
    while (first > backwardLimit && WhollyUnreadable(first - 1)) --first;
}

// ---------------------------------------------------------------------------
//  Reporting: every zero-filled range once, by exact range
// ---------------------------------------------------------------------------

void AsifSource::Notice(const std::string& text) {
    if (!onSubstitution_) return;
    Substitution sb;
    sb.typeName = "ASIF";
    sb.notice = true;
    sb.reason = text;
    onSubstitution_(sb);
}

// True when some part of the range has not been reported yet.
bool AsifSource::NeedReport(uint64_t firstByte, uint64_t byteCount) {
    if (byteCount == 0) return false;
    if (!anyReported_) return true;
    Lock l(subsLock_);
    if (wholeDisk_) return false;
    auto it = reported_.upper_bound(firstByte);
    if (it == reported_.begin()) return true;
    --it;
    return !(it->first <= firstByte && it->second >= firstByte + byteCount);
}

// Records [firstByte, firstByte + byteCount) as zero-filled and tells the
// examiner about whatever part of it is new. The range is pinned: it reads as
// zeros from now on.
//
// Two limits, neither of which lets a zero-filled sector go unrecorded:
//   - past maxListed_ itemized ranges, further ranges are still recorded,
//     pinned and counted, but no longer handed to the callback one by one;
//   - past maxIntervals_ remembered ranges, the range is widened to its chunk,
//     then its table, then the whole disk, so the set stays small.
//
// Recording comes first and is all or nothing: if it cannot be done for lack
// of memory, std::bad_alloc leaves this function with the set unchanged, and
// Read fails the request instead of delivering zeros nobody recorded. Telling
// the examiner comes second and cannot undo the recording: a failure there
// is counted, and the range can still be named at close.
void AsifSource::Report(uint64_t lc, uint64_t firstByte, uint64_t byteCount, const std::string& reason, bool ioError, std::string* err) {
    if (byteCount == 0) return;
    {
        std::vector<std::pair<uint64_t, uint64_t>> fresh;  // the parts not reported before
        size_t toList = 0;                                 // how many of them are itemized
        bool listingJustStopped = false, wholeDiskNow = false;
        int coarserNow = 0;                                // the granularity this call switched to, if any
        int widened = 0;                                   // the granularity this range was recorded at
        uint64_t rangeStart = firstByte, rangeEnd = firstByte + byteCount;
        {
            Lock l(subsLock_);
            if (wholeDisk_) return;                        // everything is reported already
            const uint64_t cs = info_.chunkSize, D = info_.bytesPerTable;
            widened = granularity_;
            if (widened >= 1) { rangeStart -= rangeStart % cs; rangeEnd = std::min<uint64_t>(((rangeEnd + cs - 1) / cs) * cs, size_); }
            if (widened >= 2) { rangeStart -= rangeStart % D;  rangeEnd = std::min<uint64_t>(((rangeEnd + D - 1) / D) * D, size_); }
            if (widened >= 3) { rangeStart = 0; rangeEnd = size_; }
            // Subtract what is already reported. (The only allocation before
            // the set is changed: if it fails, nothing has been recorded.)
            uint64_t pos = rangeStart;
            auto it = reported_.upper_bound(pos);
            if (it != reported_.begin()) { auto pv = std::prev(it); if (pv->second > pos) pos = pv->second; }
            while (pos < rangeEnd) {
                const uint64_t nextStart = it != reported_.end() ? it->first : UINT64_MAX;
                if (nextStart >= rangeEnd) { fresh.emplace_back(pos, rangeEnd); break; }
                if (nextStart > pos) fresh.emplace_back(pos, nextStart);
                pos = std::max<uint64_t>(pos, it->second);
                ++it;
            }
            if (fresh.empty()) return;
            // Record the range, merged with whatever it touches. An existing
            // interval is grown in place, so the set is never left without a
            // range that was in it; only a brand-new interval allocates, and
            // that happens before anything else is changed.
            auto lo = reported_.lower_bound(rangeStart);
            if (lo != reported_.begin()) { auto pv = std::prev(lo); if (pv->second >= rangeStart) lo = pv; }
            if (lo == reported_.end() || lo->first > rangeEnd) {
                reported_.emplace(rangeStart, rangeEnd);
            } else {
                const uint64_t ns = std::min<uint64_t>(rangeStart, lo->first);
                uint64_t ne = std::max<uint64_t>(rangeEnd, lo->second);
                for (auto nx = std::next(lo); nx != reported_.end() && nx->first <= ne;) {
                    ne = std::max<uint64_t>(ne, nx->second);
                    nx = reported_.erase(nx);
                }
                if (ns == lo->first) {
                    lo->second = ne;
                } else {
                    auto node = reported_.extract(lo);     // re-keyed without allocating
                    node.key() = ns;
                    node.mapped() = ne;
                    reported_.insert(std::move(node));
                }
            }
            InterlockedExchange(&anyReported_, 1);
            if (widened == 3) { wholeDisk_ = true; wholeDiskNow = true; }
            else if (reported_.size() > maxIntervals_ * static_cast<size_t>(granularity_ + 1)) coarserNow = ++granularity_;
            for (const auto& f : fresh) {
                InterlockedIncrement64(&stats_.substitutedChunks);
                InterlockedAdd64(&stats_.substitutedSectors, static_cast<LONG64>((f.second - f.first + 511) / 512));
                if (listed_ < maxListed_) {
                    ++listed_;
                    ++toList;
                } else {
                    InterlockedIncrement64(&stats_.unlistedRanges);
                    if (!listingStopped_) { listingStopped_ = true; listingJustStopped = true; }
                }
            }
        }
        // From here on the range is recorded and pinned. What follows tells the
        // examiner; it runs outside the lock because it writes files and talks
        // to X-Ways, and a failure in it is counted, not propagated.
        InterlockedAdd64(&stats_.decodeErrors, static_cast<LONG64>(fresh.size()));
        try {
            // A widened range is mostly sectors that were readable: say so, and
            // keep the cause of the few that were not.
            const std::string text = widened == 0 ? reason
                : Format("presented as zeros as a whole (%s) because this image has too many separate unreadable ranges to track each one; what set it off: %s",
                         widened == 1 ? "the chunk" : widened == 2 ? "the table" : "the disk", reason.c_str());
            for (size_t i = 0; i < toList; ++i) {
                Substitution sb;
                sb.chunk = static_cast<size_t>(lc);
                sb.sector = fresh[i].first / 512;
                sb.count = (fresh[i].second - fresh[i].first + 511) / 512;
                sb.typeName = "ASIF";
                sb.reason = text;
                sb.ioError = ioError && widened == 0;
                {
                    Lock l(subsLock_);
                    if (subs_.size() < 256) subs_.push_back(sb);
                }
                if (onSubstitution_) onSubstitution_(sb);
            }
            if (listingJustStopped)
                Notice("too many separate unreadable ranges in this image to list each one; further ranges are still presented as zeros, pinned and counted, but no longer listed here (dmgtest verify lists every one)");
            if (coarserNow == 1)
                Notice("too many separate unreadable ranges in this image to keep track of each; from here on a chunk with any unreadable sector is presented as zeros in full and reported as one range");
            else if (coarserNow == 2)
                Notice("still too many separate unreadable ranges; from here on a whole table of the image with any unreadable sector in it is presented as zeros and reported as one range");
            else if (coarserNow == 3)
                Notice("this image is damaged beyond what can be itemized; the next unreadable sector will make the whole disk be presented as zeros");
            if (wholeDiskNow)
                Notice("too many separate unreadable ranges; the whole disk is presented as zeros from here on");
            // The caller logs `err` once per request. Past the itemizing limit
            // that would be the unbounded line the limit exists to prevent.
            if (err && toList > 0)
                *err = Format("ASIF: 512-byte sectors %llu..%llu presented as zeros: %s", (unsigned long long)(fresh.front().first / 512),
                              (unsigned long long)((fresh[toList - 1].second - 1) / 512), text.c_str());
        } catch (...) {
            InterlockedIncrement64(&stats_.lostReports);   // recorded and pinned, but the examiner was not told here
        }
    }
}

// Whatever has been reported reads as zeros, whoever asks and whenever. For
// damage that is in the file this changes nothing; for a read error that has
// since passed, or a range widened by coarser reporting, it is what keeps the
// report true.
void AsifSource::ApplyPins(uint64_t ofs, uint8_t* out, uint64_t len) {
    if (!anyReported_ || len == 0) return;
    Lock l(subsLock_);
    if (wholeDisk_) { std::memset(out, 0, static_cast<size_t>(len)); return; }
    const uint64_t end = ofs + len;
    auto it = reported_.upper_bound(ofs);
    if (it != reported_.begin()) --it;
    for (; it != reported_.end() && it->first < end; ++it) {
        const uint64_t a = std::max<uint64_t>(it->first, ofs), b = std::min<uint64_t>(it->second, end);
        if (a < b) std::memset(out + (a - ofs), 0, static_cast<size_t>(b - a));
    }
}

// The damage a partly written chunk carries in its bitmap is the same on
// every read, so it is reported for the whole chunk at once, each run of bad
// sectors as its own exact range. `seen` holds the verdicts the current
// request got for sectors s0..: the fallback when the bitmap cannot be read
// again for the whole chunk.
void AsifSource::ReportPartialChunk(uint64_t lc, const Plan& p, uint64_t s0, const std::vector<uint8_t>& seen, std::string* err) {
    const uint64_t cs = info_.chunkSize, bs = info_.blockSize;
    const uint64_t chunkStart = lc * cs;
    const uint64_t chunkEnd = std::min<uint64_t>(chunkStart + cs, size_);
    const uint64_t sectorsInChunk = (chunkEnd - chunkStart + bs - 1) / bs;
    std::vector<uint8_t> all;
    const std::vector<uint8_t>* v = &all;
    uint64_t base = 0;
    if (!PartialVerdicts(lc, p, 0, sectorsInChunk, all)) { v = &seen; base = s0; }
    const uint64_t n = v->size();
    for (uint64_t a = 0; a < n;) {
        const uint8_t verdict = (*v)[static_cast<size_t>(a)];
        uint64_t b = a + 1;
        while (b < n && (*v)[static_cast<size_t>(b)] == verdict) ++b;
        if (verdict == kSecInvalid || verdict == kSecBeyond || verdict == kSecNoBitmap) {
            const uint64_t first = chunkStart + (base + a) * bs;
            const uint64_t last = std::min<uint64_t>(chunkStart + (base + b) * bs, chunkEnd);
            std::string reason;
            if (verdict == kSecInvalid)
                reason = "the sector bitmap marks these sectors with the invalid state 11";
            else if (verdict == kSecBeyond)
                reason = Format("written sectors lie past the end of the file (physical chunk %llu holds %llu bytes) - truncated image?",
                                (unsigned long long)p.chunk, (unsigned long long)AvailableInChunk(p.chunk));
            else
                reason = Format("the sector bitmap for these sectors (physical chunk %llu, %llu bytes in the file) lies past the end of the file - truncated image?",
                                (unsigned long long)p.bitmapChunk, (unsigned long long)AvailableInChunk(p.bitmapChunk));
            if (first < last) Report(lc, first, last - first, reason, verdict != kSecInvalid, err);
        }
        a = b;
    }
}

// ---------------------------------------------------------------------------
//  Reading
// ---------------------------------------------------------------------------

void AsifSource::ReadSpan(uint64_t lc, uint64_t within, uint8_t* out, size_t span, bool record, std::string* err) {
    const uint64_t cs = info_.chunkSize, bs = info_.blockSize;
    const uint64_t chunkStart = lc * cs;
    // The part of this chunk that belongs to the disk (the last chunk may be short).
    const uint64_t chunkEnd = (record && chunkStart < size_) ? std::min<uint64_t>(chunkStart + cs, size_) : chunkStart + cs;
    const uint64_t chunkLen = chunkEnd - chunkStart;
    const Plan p = MakePlan(lc);

    switch (p.kind) {
        case Kind::Zero:
            std::memset(out, 0, span);
            return;

        case Kind::Bad: {
            std::memset(out, 0, span);
            if (!record) return;
            if (p.why == Why::Table) {
                const uint64_t tidx = lc / info_.chunksPerTable;
                const uint64_t tStart = tidx * info_.bytesPerTable;
                const uint64_t tEnd = std::min<uint64_t>(tStart + info_.bytesPerTable, size_);
                if (NeedReport(chunkStart, chunkLen)) Report(lc, tStart, tEnd - tStart, Reason(p, lc), true, err);
                return;
            }
            if (!NeedReport(chunkStart, chunkLen)) return;
            uint64_t firstChunk = lc, endChunk = lc + 1;
            UnreadableRun(lc, false, firstChunk, endChunk);
            const uint64_t start = firstChunk * cs, end = std::min<uint64_t>(endChunk * cs, size_);
            std::string reason = Reason(p, lc);
            if (endChunk - firstChunk > 1) reason += "; reported together with the neighboring chunks, which are unreadable as well";
            Report(lc, start, end - start, reason, false, err);
            return;
        }

        case Kind::Full: {
            const uint64_t present = PresentInChunk(p.chunk);
            const size_t readable = within < present ? static_cast<size_t>(std::min<uint64_t>(span, present - within)) : 0;
            if (readable && !inner_->ReadAt(p.chunk * cs + within, out, readable)) {
                // A read error, not a mapping fault: exactly the sectors this read covered.
                std::memset(out, 0, readable);
                if (record) {
                    const uint64_t a = within - within % bs;
                    const uint64_t b = std::min<uint64_t>(((within + readable + bs - 1) / bs) * bs, chunkLen);
                    Report(lc, chunkStart + a, b - a, Format("read of %zu bytes at %llu failed", readable, (unsigned long long)(p.chunk * cs + within)), true, err);
                }
            }
            if (readable < span) {
                std::memset(out + readable, 0, span - readable);
                if (record && present < chunkLen && NeedReport(chunkStart + present, chunkLen - present)) {
                    // A chunk with nothing in the file belongs to a run in either
                    // direction; one that is cut off part-way only runs on forward.
                    uint64_t firstChunk = lc, endChunk = lc + 1;
                    UnreadableRun(lc, present != 0, firstChunk, endChunk);
                    const uint64_t start = present != 0 ? chunkStart + present : firstChunk * cs;
                    const uint64_t end = std::min<uint64_t>(endChunk * cs, size_);
                    std::string reason = Format("fully written chunk is cut off by the end of the file (physical chunk %llu holds %llu of %llu bytes) - truncated image?",
                                                (unsigned long long)p.chunk, (unsigned long long)AvailableInChunk(p.chunk), (unsigned long long)cs);
                    if (end > chunkEnd || start < chunkStart) reason += "; reported together with the neighboring chunks, which are unreadable as well";
                    Report(lc, start, end - start, reason, true, err);
                }
            }
            return;
        }

        case Kind::Partial: {
            const uint64_t s0 = within / bs, s1 = (within + span + bs - 1) / bs;      // sectors [s0, s1) of this chunk
            const uint64_t reqEnd = within + span;
            std::vector<uint8_t> v;
            if (!PartialVerdicts(lc, p, s0, s1, v)) {
                // The bitmap bytes are in the file but would not read: nothing in
                // this request can be vouched for, and nothing beyond it is claimed.
                std::memset(out, 0, span);
                if (record) {
                    const uint64_t a = s0 * bs, b = std::min<uint64_t>(s1 * bs, chunkLen);
                    Report(lc, chunkStart + a, b - a, Format("the sector bitmap (physical chunk %llu) could not be read from the container", (unsigned long long)p.bitmapChunk), true, err);
                }
                return;
            }
            bool describe = false;                    // some bad run of this request is not reported yet
            for (uint64_t i = s0; i < s1;) {
                const uint8_t verdict = v[static_cast<size_t>(i - s0)];
                uint64_t j = i + 1;
                while (j < s1 && v[static_cast<size_t>(j - s0)] == verdict) ++j;
                const uint64_t a = std::max<uint64_t>(i * bs, within), b = std::min<uint64_t>(j * bs, reqEnd);   // this run, inside the request
                uint8_t* dst = out + (a - within);
                if (verdict == kSecData) {
                    if (!inner_->ReadAt(p.chunk * cs + a, dst, static_cast<size_t>(b - a))) {
                        std::memset(dst, 0, static_cast<size_t>(b - a));
                        if (record) {
                            const uint64_t ra = a - a % bs, rb = std::min<uint64_t>(((b + bs - 1) / bs) * bs, chunkLen);
                            Report(lc, chunkStart + ra, rb - ra, Format("read of %llu bytes at %llu failed", (unsigned long long)(b - a), (unsigned long long)(p.chunk * cs + a)), true, err);
                        }
                    }
                } else {
                    std::memset(dst, 0, static_cast<size_t>(b - a));
                    // Every bad run is checked on its own: an earlier report (a
                    // read error, say) may cover one of them and not the next.
                    if (verdict != kSecZero && record && !describe && i * bs < chunkLen)
                        describe = NeedReport(chunkStart + i * bs, std::min<uint64_t>(j * bs, chunkLen) - i * bs);
                }
                i = j;
            }
            if (describe) ReportPartialChunk(lc, p, s0, v, err);
            return;
        }
    }
}

uint64_t AsifSource::Read(uint64_t ofs, void* buf, uint64_t len, bool checkSparse, bool* sparse, std::string* err) {
    if (sparse) *sparse = false;
    if (ofs >= size_ || len == 0) return 0;
    if (len > size_ - ofs) len = size_ - ofs;
    InterlockedIncrement64(&stats_.reads);
    const uint64_t cs = info_.chunkSize;

    // Pass 1: is every chunk in the range unbacked? Partly written chunks are
    // answered by a real read; a wrong "sparse" would hide data.
    if (checkSparse) {
        bool allZero = true;
        try {
            for (uint64_t lc = ofs / cs, last = (ofs + len - 1) / cs; lc <= last; ++lc) {
                if (MakePlan(lc).kind != Kind::Zero) { allZero = false; break; }
            }
        } catch (const std::bad_alloc&) {
            allZero = false;                          // answer with a real read instead
        }
        if (allZero) {
            if (sparse) *sparse = true;
            InterlockedIncrement64(&stats_.sparseAnswers);
            InterlockedAdd64(&stats_.bytesOut, static_cast<LONG64>(len));
            return len;
        }
    }

    uint8_t* out = static_cast<uint8_t*>(buf);
    uint64_t done = 0;
    while (done < len) {
        const uint64_t pos = ofs + done;
        const uint64_t lc = pos / cs, within = pos % cs;
        const size_t span = static_cast<size_t>(std::min<uint64_t>(len - done, cs - within));
        try {
            ReadSpan(lc, within, out + done, span, true, err);
        } catch (const std::bad_alloc&) {
            // Out of memory, either while reading or while recording what had
            // to be zero-filled. The data is not at fault and a retry can
            // succeed, so the request ends here as a short read - X-Ways asks
            // again - instead of being answered with zeros. Nothing of this
            // span is delivered, so nothing unrecorded reaches X-Ways.
            InterlockedIncrement64(&stats_.memoryFailures);
            if (err) { try { err->assign("out of memory"); } catch (...) {} }      // short enough to need no allocation
            break;
        }
        done += span;
    }
    ApplyPins(ofs, out, done);
    InterlockedAdd64(&stats_.bytesOut, static_cast<LONG64>(done));
    return done;
}

// ---------------------------------------------------------------------------
//  Survey: what the live mapping holds, without reading data or bitmaps
// ---------------------------------------------------------------------------

void AsifSource::RunSurvey(bool full, std::vector<std::string>& warnings) {
    AsifSurvey& sv = survey_;
    const AsifInfo& in = info_;
    const uint64_t cs = in.chunkSize, bs = in.blockSize, spc = in.sectorsPerChunk;
    sv.physicalChunks = in.fileSize / cs + ((in.fileSize % cs) ? 1 : 0);
    sv.chunksInRange = chunksInRange_;

    // One bit per physical chunk, to count what the mapping refers to. Skipped
    // for very large chunk counts: IIO_Init must stay cheap.
    sv.referencesCounted = sv.physicalChunks <= kSurveyMaxPhys;
    std::vector<bool> used;
    if (sv.referencesCounted) used.assign(static_cast<size_t>(sv.physicalChunks), false);
    auto claim = [&](uint64_t c) {
        if (!sv.referencesCounted || c >= sv.physicalChunks) return;
        if (used[static_cast<size_t>(c)]) ++sv.multiplyReferenced;
        else { used[static_cast<size_t>(c)] = true; ++sv.referenced; }
    };
    // Only the first problem is described; building text for each would cost
    // seconds on a badly damaged image, at every case reopen.
    auto first = [&](uint64_t lc) { if (sv.firstProblemChunk != ~0ull) return false; sv.firstProblemChunk = lc; return true; };

    // The header and both directories.
    uint64_t metaEnd = std::max<uint64_t>(in.headerSize, kAsifHeaderSize);
    const uint64_t dirBytes = 8 + 8 * in.tableCount;
    for (int i = 0; i < 2; ++i) if (in.dirValid[i]) metaEnd = std::max<uint64_t>(metaEnd, in.dirOffset[i] + dirBytes);
    for (uint64_t c = 0; c <= (metaEnd - 1) / cs && c < sv.physicalChunks; ++c) {
        if (sv.referencesCounted && !used[static_cast<size_t>(c)]) { used[static_cast<size_t>(c)] = true; ++sv.referenced; }
    }

    const std::vector<uint64_t>& dir = dirs_[in.activeDir];
    for (uint64_t t = 0; t < in.tableCount; ++t) if (dir[static_cast<size_t>(t)]) ++sv.tablesPresent;
    // Ranges with no table at all were never written.
    for (uint64_t t = 0; t < in.tablesInRange; ++t) {
        if (dir[static_cast<size_t>(t)]) continue;
        sv.neverWritten += std::min<uint64_t>(in.chunksPerTable, sv.chunksInRange - t * in.chunksPerTable);
    }

    sv.complete = true;
    const uint64_t N = in.chunksPerGroup;
    const uint64_t tableBytes = in.groupsPerTable * in.groupBytes;
    uint64_t tried = 0;
    for (uint64_t t = 0; t < in.tableCount; ++t) {
        const uint64_t tableChunk = dir[static_cast<size_t>(t)];
        if (!tableChunk) continue;
        // IIO_Init runs again on every case reopen: stop once the budget is spent.
        if (!full && tried > 0 && ((sv.tablesExamined + 1) * tableBytes > kSurveyMaxBytes || tried >= 4096)) { sv.complete = false; break; }
        ++tried;
        ChunkCache::Data table;
        try {
            table = Table(t, tableChunk);
        } catch (const std::bad_alloc&) {
            sv.complete = false;                      // not examined is not the same as unreadable
            break;
        }
        if (!table) {
            if (t < in.tablesInRange) {
                ++sv.unreadableTables;
                if (first(t * in.chunksPerTable)) sv.firstProblem = TableProblem(t);
            } else {
                ++sv.unreadableTablesBeyond;
            }
            continue;
        }
        ++sv.tablesExamined;
        claim(tableChunk);
        const uint64_t firstChunk = t * in.chunksPerTable;
        for (uint64_t g = 0; g < in.groupsPerTable; ++g) {
            const uint8_t* grp = table->data() + g * in.groupBytes;
            const uint64_t bitmapRaw = be64(grp + N * 8);
            const uint64_t bitmapChunk = bitmapRaw & kChunkIndexMask;
            if (bitmapChunk) claim(bitmapChunk);
            const uint64_t bitmapAvail = bitmapChunk ? AvailableInChunk(bitmapChunk) : 0;
            for (uint64_t i = 0; i < N; ++i) {
                const uint64_t raw = be64(grp + i * 8);
                const uint64_t lc = firstChunk + g * N + i;
                const bool inRange = lc < sv.chunksInRange;
                if (raw == 0) { if (inRange) ++sv.neverWritten; continue; }
                Plan p;
                Classify(DecodeEntry(raw, bitmapRaw), p);
                if (!inRange) {
                    if (p.kind == Kind::Full || p.kind == Kind::Partial) {
                        claim(p.chunk);
                        if (lc != in.metadataChunk) ++sv.mappedBeyondSize;
                    }
                    continue;
                }
                const uint64_t need = std::min<uint64_t>(cs, size_ - lc * cs);     // bytes of this chunk the disk uses
                switch (p.kind) {
                    case Kind::Zero:
                        if (p.entry.status == 2) ++sv.unmapped; else ++sv.neverWritten;
                        break;
                    case Kind::Full:
                        ++sv.full;
                        claim(p.chunk);
                        if (PresentInChunk(p.chunk) < need) {
                            ++sv.beyondEof;
                            if (first(lc)) sv.firstProblem = Format("fully written, but physical chunk %llu holds %llu of the %llu bytes needed", (unsigned long long)p.chunk,
                                                                    (unsigned long long)AvailableInChunk(p.chunk), (unsigned long long)need);
                        }
                        break;
                    case Kind::Partial: {
                        ++sv.partial;
                        claim(p.chunk);
                        if (AvailableInChunk(p.chunk) == 0) {
                            ++sv.beyondEof;
                            if (first(lc)) sv.firstProblem = Format("partly written, but physical chunk %llu lies past the end of the file", (unsigned long long)p.chunk);
                            break;
                        }
                        // The bitmap bytes for this chunk's sectors must be in the file.
                        const uint64_t lastSig = i * spc + (need + bs - 1) / bs - 1;
                        if (lastSig / 4 + 1 > bitmapAvail) {
                            ++sv.bitmapUnreadable;
                            if (first(lc)) sv.firstProblem = Format("partly written, but its sector bitmap (physical chunk %llu, %llu bytes in the file) does not reach it",
                                                                    (unsigned long long)bitmapChunk, (unsigned long long)bitmapAvail);
                        }
                        break;
                    }
                    case Kind::Bad:
                        ++sv.unsupported;
                        if (first(lc)) sv.firstProblem = Reason(p, lc);
                        break;
                }
            }
        }
    }

    if (!sv.complete)
        warnings.push_back(Format("only %llu of %llu tables were examined at open; the chunk counts are partial", (unsigned long long)sv.tablesExamined,
                                  (unsigned long long)sv.tablesPresent));
    if (sv.unreadableTables)
        warnings.push_back(Format("%llu table(s) the disk needs cannot be read; the ranges they map are presented as zeros and reported when read",
                                  (unsigned long long)sv.unreadableTables));
    if (sv.beyondEof)
        warnings.push_back(Format("%llu chunk(s) point at data that lies at least partly past the end of the file - the image looks truncated or incomplete; written sectors that are missing are presented as zeros and reported when read",
                                  (unsigned long long)sv.beyondEof));
    if (sv.bitmapUnreadable)
        warnings.push_back(Format("%llu partly written chunk(s) have no readable sector bitmap - the image looks truncated or incomplete; the sectors it would vouch for are presented as zeros and reported when read",
                                  (unsigned long long)sv.bitmapUnreadable));
    if (sv.unsupported)
        warnings.push_back(Format("%llu chunk(s) are in a state the ASIF specification does not define; they are presented as zeros and reported when read",
                                  (unsigned long long)sv.unsupported));
    if (sv.AnyProblem() && sv.firstProblemChunk != ~0ull)
        warnings.push_back(Format("first affected: logical chunk %llu: %s", (unsigned long long)sv.firstProblemChunk, sv.firstProblem.c_str()));
    if (sv.unreadableTablesBeyond)
        warnings.push_back(Format("%llu table(s) beyond the disk's own range cannot be read; nothing that is presented depends on them", (unsigned long long)sv.unreadableTablesBeyond));
    if (sv.multiplyReferenced)
        warnings.push_back(Format("%llu reference(s) point at a physical chunk that is already in use (not seen on genuine images)", (unsigned long long)sv.multiplyReferenced));
    if (sv.mappedBeyondSize)
        warnings.push_back(Format("%llu chunk(s) are mapped beyond the logical size of the disk; they are not part of what is presented", (unsigned long long)sv.mappedBeyondSize));
}

// ---------------------------------------------------------------------------
//  Metadata block ("meta" header + XML property list) - informational
// ---------------------------------------------------------------------------

void AsifSource::ReadMetadata() {
    AsifInfo& in = info_;
    const uint64_t lc = in.metadataChunk;
    if (lc / in.chunksPerTable >= in.tableCount) { in.metadataNote = "the metadata chunk index is beyond the maximum size"; return; }
    size_t cap = static_cast<size_t>(std::min<uint64_t>(kMetaReadCap, in.chunkSize));
    cap -= cap % in.blockSize;
    if (cap < 0x20) { in.metadataNote = "chunk too small"; return; }
    std::vector<uint8_t> buf(cap);
    try {
        ReadSpan(lc, 0, buf.data(), cap, false, nullptr);
    } catch (const std::bad_alloc&) {
        in.metadataNote = "out of memory while reading the metadata block";
        return;
    }
    if (std::memcmp(buf.data(), "meta", 4) != 0) {
        bool any = false;
        for (uint8_t b : buf) if (b) { any = true; break; }
        in.metadataNote = any ? "no meta magic at the metadata chunk" : "the metadata chunk is not allocated or not readable";
        return;
    }
    in.metadataRead = true;
    in.metaVersion    = be32(buf.data() + 0x04);
    in.metaHeaderSize = be32(buf.data() + 0x08);
    in.metaField0C    = be64(buf.data() + 0x0C);     // unaligned on purpose: that is how it is stored
    in.metaField14    = be64(buf.data() + 0x14);

    // The plist is located by its own markup, so the reader does not depend on
    // whether the field at 0x0C is an offset or a length (sources disagree and
    // every image seen so far has 0x200 there).
    const std::string text(reinterpret_cast<const char*>(buf.data()), buf.size());
    size_t start = text.find("<plist");
    if (start == std::string::npos) { in.metadataNote = "meta block holds no property list"; return; }
    const size_t xml = text.rfind("<?xml", start);
    if (xml != std::string::npos) start = xml;
    const size_t end = text.find("</plist>", start);
    if (end == std::string::npos) { in.metadataNote = "property list is not terminated within the first 64 KiB"; return; }
    in.metadataPlist = text.substr(start, end + 8 - start);

    const size_t key = in.metadataPlist.find("<key>stable uuid</key>");
    if (key == std::string::npos) return;
    const size_t open = in.metadataPlist.find("<string>", key);
    const size_t close = open == std::string::npos ? std::string::npos : in.metadataPlist.find("</string>", open);
    if (open == std::string::npos || close == std::string::npos || close - (open + 8) > 64) return;
    std::string v = in.metadataPlist.substr(open + 8, close - (open + 8));
    for (char c : v) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-';
        if (!ok) return;
    }
    in.stableUuid = v;
}

} // namespace dmg
