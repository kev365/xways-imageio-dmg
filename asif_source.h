// asif_source.h — Apple Sparse Image Format (ASIF), the sparse disk-image
// container introduced with macOS 26 (`diskutil image create ... --format ASIF`).
//
// Apple publishes no specification. This reader is written from the CC0
// community specification at https://github.com/huven/asif-format (header
// version 1) and was verified on a genuine macOS 26 image through the
// checksums carried inside its payload (GPT header and partition-array
// CRC-32s, the APFS container superblock's Fletcher-64).
//
// Layout, big-endian throughout:
//
//   header "shdw"  ->  two directories: u64 sequence + one u64 per table
//                      (the copy with the higher sequence is the live one)
//   table          ->  one chunk holding C chunk-groups
//   chunk-group    ->  N data-chunk entries + 1 bitmap-chunk entry, u64 each
//
//   entry bits 63-62   00 never written      01 fully written
//                      10 unmapped           11 partly written: ask the bitmap
//         bits 61-55   reserved
//         bits 54-0    physical chunk index (x chunk size = file offset)
//   bitmap (2 bits per sector, LSB first)
//                      00 untouched  01 written  10 unmapped  11 invalid
//
//   N = 4 x block size      S = 8 x (N + 1)      C = floor(chunk size / S)
//   one table maps C x N chunks; T = ceil(max bytes / (C x N x chunk size))
//
// Reading policy. Never-written and unmapped ranges read as zeros, as they do
// through Apple's own stack - including sectors marked unmapped whose old
// bytes are still in the container. Anything the specification does not
// define (reserved bits set, a chunk index next to a "no data" status, bitmap
// state 11, a written sector whose bytes lie past the end of the file, an
// unreadable table or bitmap) is NOT guessed at: those sectors are presented
// as zeros and reported through the same substitution channel the UDIF
// reader uses, so the examiner is told exactly which sectors are not evidence.
//
// Reporting is by exact sector range. Every range that was zero-filled
// because it could not be read is reported once, whatever the order and size
// of the requests that touch it, and a reported range reads as zeros for the
// rest of the session - also when the cause was a passing read error - so
// what the report says and what X-Ways sees cannot drift apart.
//
// Two bounds keep a hostile image from exhausting the examiner's machine, and
// neither lets a zero-filled sector go unrecorded:
//   - lines: after 100,000 itemized ranges further ranges are still pinned and
//     counted, but no longer listed one by one (announced once);
//   - memory: past 1,000,000 remembered ranges reporting becomes coarser - a
//     chunk with any unreadable sector is presented as zeros in full and
//     reported as one range, then a whole table, and as a last resort the
//     whole disk. Each step is announced.
// Running out of memory is not damage, and is never answered with zeros. A
// read that cannot be served for lack of memory - including one whose
// zero-filled range could not be recorded - is failed (a short read): the
// data is fine and X-Ways asks again. So every zero-filled sector X-Ways
// ever receives is inside a recorded range. A range that was recorded but
// could not be delivered to the callback at that moment is counted
// (UdifStats::lostReports) and can be named later (PinnedRanges).
#pragma once

#include <windows.h>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "byte_source.h"
#include "image_reader.h"
#include "udif_source.h"

namespace dmg {

constexpr size_t kAsifHeaderSize = 0x200;

bool IsAsifHeader(const uint8_t* p, size_t n);   // "shdw"

struct AsifInfo {
    uint8_t  header[kAsifHeaderSize] = {};   // raw, for diagnostics
    uint32_t version = 0;
    uint32_t headerSize = 0;
    uint32_t flags = 0;
    uint64_t dirOffset[2] = {};
    uint64_t dirSequence[2] = {};
    bool     dirValid[2] = {};       // lies inside the file and was read
    int      activeDir = -1;
    // Set when the live directory could not be established: one of the two
    // lies outside the file (its sequence is unknown), or both carry the same
    // sequence yet map different tables. The disk may then be an older state.
    bool        directoryDoubt = false;
    std::string directoryNote;
    uint8_t  uuid[16] = {};
    uint64_t sectorCount = 0;        // logical size, in blocks
    uint64_t maxSectorCount = 0;
    uint32_t chunkSize = 0;
    uint32_t blockSize = 0;
    uint32_t totalSegments = 0;
    uint64_t metadataChunk = 0;      // logical chunk index of the "meta" block

    // Derived geometry (the specification's "Definitions").
    uint64_t chunksPerGroup = 0;     // N
    uint64_t groupBytes = 0;         // S
    uint64_t groupsPerTable = 0;     // C
    uint64_t chunksPerTable = 0;     // C x N
    uint64_t bytesPerTable = 0;      // D
    uint64_t tableCount = 0;         // T
    uint64_t tablesInRange = 0;      // tables covering [0, logical size)
    uint64_t sectorsPerChunk = 0;    // chunk size / block size
    uint64_t fileSize = 0;

    // The "meta" block, when it could be read (informational only).
    bool        metadataRead = false;
    std::string metadataNote;        // why not, when it could not
    uint32_t    metaVersion = 0;
    uint32_t    metaHeaderSize = 0;
    uint64_t    metaField0C = 0;     // "offset to the property list" per the spec; 0x200 on every image seen
    uint64_t    metaField14 = 0;
    std::string stableUuid;
    std::string metadataPlist;       // raw XML, capped at 64 KiB
};

// What a walk over the live mapping found. Sector bitmaps are not read here,
// so a partly written chunk counts as `partial` whatever its sectors say, and
// written sectors that lie past the end of the file inside such a chunk only
// show up when they are read.
struct AsifSurvey {
    bool     complete = false;       // every present table was examined
    uint64_t tablesPresent = 0;      // non-zero entries in the live directory
    uint64_t tablesExamined = 0;
    uint64_t unreadableTables = 0;   // tables the disk needs that are cut off by, or beyond, the end of the file
    uint64_t unreadableTablesBeyond = 0;   // the same, for tables past the disk's own range (nothing presented depends on them)
    uint64_t chunksInRange = 0;      // logical chunks in [0, logical size)
    uint64_t full = 0;               // status 01
    uint64_t partial = 0;            // status 11
    uint64_t unmapped = 0;           // status 10, chunk index 0
    uint64_t neverWritten = 0;       // status 00, chunk index 0 (or no table)
    uint64_t unsupported = 0;        // a state the specification does not define
    uint64_t beyondEof = 0;          // data lies (partly, for fully written chunks) past the end of the file
    uint64_t bitmapUnreadable = 0;   // partly written chunks whose sector bitmap is not in the file
    uint64_t mappedBeyondSize = 0;   // data entries past the logical size (the meta block is expected)
    uint64_t physicalChunks = 0;     // chunks in the file, a trailing partial one included
    bool     referencesCounted = false;
    uint64_t referenced = 0;         // of those, used by the header or the live mapping
    uint64_t multiplyReferenced = 0; // references to a chunk that was already claimed
    uint64_t firstProblemChunk = ~0ull;
    std::string firstProblem;

    uint64_t Unreferenced() const { return physicalChunks > referenced ? physicalChunks - referenced : 0; }
    // Sectors of the disk that are known at open to be unreadable.
    bool AnyProblem() const { return unsupported || beyondEof || unreadableTables || bitmapUnreadable; }
    uint64_t ProblemChunks() const { return unsupported + beyondEof + bitmapUnreadable; }
};

// One chunk entry as stored, for diagnostics.
struct AsifEntry {
    bool     tablePresent = false;
    uint64_t raw = 0;
    uint8_t  status = 0;             // bits 63-62
    uint8_t  reserved = 0;           // bits 61-55
    uint64_t chunk = 0;              // bits 54-0
    uint64_t bitmapRaw = 0;          // the group's bitmap entry, as stored
};

class AsifSource : public IImageReader {
public:
    // `inner` holds the ASIF container. `opts.onSubstitution` receives every
    // range presented as zeros because it could not be read. With
    // `fullSurvey` the mapping walk is not capped; without it the walk stops
    // after 64 MiB of tables (the DLL keeps IIO_Init cheap; the harness wants
    // the whole picture).
    static std::unique_ptr<AsifSource> Open(std::shared_ptr<IByteSource> inner, const UdifOptions& opts,
                                            std::string& err, std::vector<std::string>& warnings,
                                            bool fullSurvey = false);
    ~AsifSource() override;

    uint64_t Size() const override { return size_; }
    uint32_t SectorSize() const override { return presentedSectorSize_; }
    uint64_t Read(uint64_t ofs, void* buf, uint64_t len, bool checkSparse, bool* sparse, std::string* err) override;
    const UdifStats* Stats() const override { return &stats_; }

    const AsifInfo& Info() const { return info_; }
    const AsifSurvey& Survey() const { return survey_; }
    // True when the examiner must be told at open that the disk cannot be
    // presented in full, or that it may not be the latest state.
    bool Damaged() const { return survey_.AnyProblem() || info_.directoryDoubt; }
    const std::vector<uint64_t>& Directory(int i) const { return dirs_[i]; }
    std::vector<Substitution> Substitutions() const;   // the first 256; Stats() counts all

    // Overrides the reporting limits (0 = leave as is). The harness itemizes
    // without limit, and lowers both to exercise coarser reporting and the end
    // of itemizing on small images. Call before the first read.
    void SetReportLimits(size_t intervals, uint64_t listedRanges);
    // Every range recorded as zero-filled so far, merged, as inclusive 512-byte
    // sector ranges; at most `maxCount` of them (`more` says whether there were more).
    std::vector<std::pair<uint64_t, uint64_t>> PinnedRanges(size_t maxCount, bool* more = nullptr) const;

    // Diagnostics. EntryAt: 1 = entry read, 0 = no table for that range,
    // -1 = the table could not be read (`why` says so).
    int  EntryAt(uint64_t logicalChunk, AsifEntry& e, std::string* why = nullptr);
    // One byte per sector of a partly written chunk: 0-3, or 0xFF where the
    // bitmap itself could not be read.
    bool SectorStates(uint64_t logicalChunk, std::vector<uint8_t>& states);

private:
    AsifSource(std::shared_ptr<IByteSource> inner, size_t tableCacheBytes);

    enum class Kind : uint8_t { Zero, Full, Partial, Bad };
    enum class Why : uint8_t { None, Reserved, StatusWithChunk, FullAtChunk0, PartialAtChunk0, BitmapFlags, NoBitmap, Table };
    // What the reader does with one logical chunk. No text here: the reason
    // is only formatted when a report is actually made.
    struct Plan {
        Kind     kind = Kind::Zero;
        Why      why = Why::None;
        uint64_t chunk = 0;           // physical chunk of the data
        uint64_t bitmapChunk = 0;     // physical chunk of the group's bitmap (Partial)
        AsifEntry entry;
    };
    Plan MakePlan(uint64_t logicalChunk);
    static void Classify(const AsifEntry& e, Plan& p);
    std::string Reason(const Plan& p, uint64_t logicalChunk) const;
    std::string TableProblem(uint64_t tableIndex) const;

    ChunkCache::Data Table(uint64_t tableIndex, uint64_t tableChunk);
    uint64_t AvailableInChunk(uint64_t physChunk) const;   // bytes of that chunk present in the file
    uint64_t PresentInChunk(uint64_t physChunk) const;     // the same, in whole blocks

    // What becomes of sectors [s0, s1) of a partly written chunk. False when
    // the bitmap bytes are in the file but the read itself failed.
    enum : uint8_t { kSecZero = 0, kSecData = 1, kSecInvalid = 2, kSecBeyond = 3, kSecNoBitmap = 4 };
    bool PartialVerdicts(uint64_t logicalChunk, const Plan& p, uint64_t s0, uint64_t s1, std::vector<uint8_t>& v) const;
    bool WhollyUnreadable(uint64_t logicalChunk);
    // The run of wholly unreadable chunks around (or, with `forwardOnly`,
    // after) a chunk, within its table: [first, end).
    void UnreadableRun(uint64_t logicalChunk, bool forwardOnly, uint64_t& first, uint64_t& end);

    // Fills out[0..span) with the logical bytes of `logicalChunk` from byte
    // `within`. Unreadable sectors become zeros; with `record` each such
    // range is also reported, once.
    void ReadSpan(uint64_t logicalChunk, uint64_t within, uint8_t* out, size_t span, bool record, std::string* err);
    bool NeedReport(uint64_t firstByte, uint64_t byteCount);
    void Report(uint64_t logicalChunk, uint64_t firstByte, uint64_t byteCount, const std::string& reason, bool ioError, std::string* err);
    void ReportPartialChunk(uint64_t logicalChunk, const Plan& p, uint64_t s0, const std::vector<uint8_t>& seen, std::string* err);
    void ApplyPins(uint64_t ofs, uint8_t* out, uint64_t len);
    void Notice(const std::string& text);
    void RunSurvey(bool full, std::vector<std::string>& warnings);
    void ReadMetadata();

    std::shared_ptr<IByteSource> inner_;
    AsifInfo   info_;
    AsifSurvey survey_;
    std::vector<uint64_t> dirs_[2];           // table chunk numbers, sequence stripped
    uint64_t size_ = 0;
    uint64_t chunksInRange_ = 0;
    uint32_t presentedSectorSize_ = 512;
    ChunkCache tables_;
    UdifStats  stats_;
    std::function<void(const Substitution&)> onSubstitution_;

    // Lock-free hints, so that a healthy image never takes subsLock_ on a read.
    volatile LONG anyReported_ = 0;
    volatile LONG anyBadTables_ = 0;

    // Everything below is guarded by subsLock_.
    mutable CRITICAL_SECTION subsLock_;
    std::map<uint64_t, uint64_t> reported_;   // logical byte ranges reported, and zero from then on: start -> end, disjoint
    std::set<uint64_t> badTables_;            // tables whose read failed: unreadable for the session
    std::vector<Substitution> subs_;
    size_t   maxIntervals_;                   // disjoint ranges remembered before reporting becomes coarser
    uint64_t maxListed_;                      // ranges itemized before the listing stops
    uint64_t listed_ = 0;                     // ranges handed to the callback so far
    bool listingStopped_ = false;             // from here on: pinned and counted, not itemized
    int  granularity_ = 0;                    // 0 exact ranges, 1 whole chunks, 2 whole tables, 3 the whole disk
    bool wholeDisk_ = false;                  // granularity 3 was reached and used: all zeros
};

} // namespace dmg
