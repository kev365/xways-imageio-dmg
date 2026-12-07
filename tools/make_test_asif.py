#!/usr/bin/env python3
"""make_test_asif.py - synthesize an ASIF image from a raw disk image.

Builds an Apple Sparse Image Format container (header "shdw", two directories,
tables of chunk-groups, 2-bit-per-sector bitmaps, a "meta" block) following the
CC0 community specification at https://github.com/huven/asif-format, so the
reader's mapping logic can be exercised without macOS 26:

    python make_test_asif.py image.raw out.asif
    python make_test_asif.py image.raw out.asif --partial --truncate-tail --shuffle
    python make_test_asif.py image.raw out.asif --block 4096 --active-dir 1
    python make_test_asif.py image.raw out.asif --chunk 32768 --max-size 64G
    python make_test_asif.py image.raw out.asif --partial --hostile bitmap-11

--block          block size in bytes (default 512; a multiple of 512)
--chunk          chunk size in bytes (default 1 MiB; a multiple of the block size)
--max-size       maximum disk size recorded in the header (default 4P, as Apple
                 writes). Small chunk sizes need a smaller value: the directory
                 holds one entry per table.
--zero-as        how an all-zero chunk is recorded: never (status 00, default),
                 unmap (status 10), or mixed (alternating)
--partial        chunks holding at least one all-zero sector become "partly
                 written" (status 11): their zero sectors alternate, run by run,
                 between bitmap states 10 and 00, and under every such sector
                 the container carries stale filler bytes (a different byte
                 for each state). A reader that reads through either state
                 therefore produces a different image.
--truncate-tail  end the file after the last written sector of the final
                 physical chunk, as Apple's own writer does
--shuffle        place data chunks in random physical order
--active-dir     which directory carries the higher sequence (default 0); the
                 other one holds only the metadata table, the state before any
                 data was written
--no-metadata    leave out the meta block
--hostile KIND   plant exactly one fault (see HOSTILE below)
--seed           seed for --shuffle

Every run also writes <out>.expect.json: whether the image should open, whether
the reader should already call it damaged at open, which byte ranges of the raw
image a correct reader must present as zeros, and which 512-byte sector ranges
it must report as unreadable - exactly those, in whatever order and size the
requests arrive. The raw image with those ranges zeroed is the oracle.

These are *synthetic* images: they prove the reader against the specification,
not against Apple's writer. Keep genuine macOS 26 samples for that.
"""
import argparse
import json
import os
import random
import struct
import sys
import uuid

NEVER, FULL, UNMAP, PARTIAL = 0, 1, 2, 3
INDEX_MASK = 0x007FFFFFFFFFFFFF
STALE = 0xDE          # filler under unmapped (10) sectors and in unreferenced chunks
STALE_UNTOUCHED = 0xA5   # filler under untouched (00) sectors of a partly written chunk

HOSTILE = {
    # kind: what a correct reader does
    'reserved-bits':       'a fully written entry with a reserved bit set: zeros + report',
    'never-with-chunk':    'status 00 next to a chunk index: zeros + report',
    'unmapped-with-chunk': 'status 10 next to a chunk index: zeros + report',
    'bitmap-11':           'three written sectors marked with the invalid state 11: zeros + report',
    'bitmap-noise':        'every eighth written sector of every partly written chunk marked invalid: many small ranges',
    'full-chunk-0':        'a fully written entry pointing at chunk 0 (the header): zeros + report',
    'partial-chunk-0':     'a partly written entry pointing at chunk 0: zeros + report',
    'beyond-eof':          'a fully written entry pointing past the end of the file: zeros + report',
    'beyond-eof-run':      'up to three neighbouring fully written entries pointing past the end of the file: one report',
    'truncated-full':      'the file ends inside a fully written chunk: the tail is zeros + report',
    'written-beyond-eof':  'the file ends before the last written sectors of a partly written chunk',
    'no-bitmap':           'partly written chunks whose group has no bitmap chunk: zeros + report',
    'bitmap-beyond-eof':   'the bitmap chunk lies past the end of the file: zeros + report',
    'bitmap-flags':        'the bitmap entry has flag bits set: zeros + report',
    'bitmap-cut':          'the file ends inside a bitmap chunk: the sectors it no longer vouches for are zeros + report',
    'table-beyond-eof':    'the directory points at a table past the end of the file: one report for the range',
    'one-dir-outside':     'the stale directory lies outside the file: opens, flagged as in doubt',
    'dir-tie':             'both directories carry the same sequence but differ: opens from directory 0, flagged as in doubt',
    'stray-table':         'a directory entry beyond the disk points past the end of the file: opens clean, nothing to report',
    'bad-version':         'header version 2: refused',
    'segments':            'total_segments 1: refused',
    'block-odd':           'block size 500: refused',
    'chunk-odd':           'chunk size not a multiple of the block size: refused',
    'tiny-chunk':          'chunk size too small for one chunk-group: refused',
    'huge-chunk':          'chunk size of 128 MiB, beyond what the reader accepts: refused',
    'zero-sectors':        'sector count 0: refused',
    'sectors-over-max':    'sector count above the maximum: refused',
    'dirs-outside':        'both directories outside the file: refused',
}
REFUSED = {'bad-version', 'segments', 'block-odd', 'chunk-odd', 'tiny-chunk', 'huge-chunk', 'zero-sectors', 'sectors-over-max', 'dirs-outside'}


def parse_size(text):
    units = {'k': 10, 'm': 20, 'g': 30, 't': 40, 'p': 50}
    t = text.strip().lower()
    if t and t[-1] in units:
        return int(t[:-1]) << units[t[-1]]
    return int(t)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('raw')
    ap.add_argument('out')
    ap.add_argument('--block', type=int, default=512)
    ap.add_argument('--chunk', type=parse_size, default=1 << 20)
    ap.add_argument('--max-size', type=parse_size, default=4 << 50)
    ap.add_argument('--zero-as', choices=['never', 'unmap', 'mixed'], default='never')
    ap.add_argument('--partial', action='store_true')
    ap.add_argument('--truncate-tail', action='store_true')
    ap.add_argument('--shuffle', action='store_true')
    ap.add_argument('--active-dir', type=int, choices=[0, 1], default=0)
    ap.add_argument('--no-metadata', action='store_true')
    ap.add_argument('--hostile', choices=sorted(HOSTILE), default=None)
    ap.add_argument('--seed', type=int, default=1)
    a = ap.parse_args()

    block, chunk = a.block, a.chunk
    if block <= 0 or block % 512 or block > 0xFFFF:
        sys.exit('--block must be a multiple of 512 below 65536')
    if chunk <= 0 or chunk % block or chunk > 0xFFFFFFFF:
        sys.exit('--chunk must be a multiple of the block size below 4 GiB')
    raw = open(a.raw, 'rb').read()
    size = len(raw)
    if size == 0 or size % block:
        sys.exit('raw image size must be a non-zero multiple of the block size')
    if a.max_size % chunk or a.max_size < size:
        sys.exit('--max-size must be a multiple of the chunk size and at least the image size')

    n = 4 * block                       # data chunks per chunk-group
    s = 8 * (n + 1)                     # bytes per chunk-group
    c = chunk // s                      # chunk-groups per table
    if c == 0:
        sys.exit('chunk size %d cannot hold one chunk-group of %d bytes' % (chunk, s))
    per_table = c * n
    t = -(-a.max_size // (per_table * chunk))
    if t > 1 << 22:
        sys.exit('this geometry needs %d directory entries; pass a smaller --max-size' % t)
    spc = chunk // block                # sectors per chunk
    dir_bytes = 8 + 8 * t
    dir_off = [0x200, (0x200 + dir_bytes + 0x3FF) & ~0x3FF]
    head_chunks = -(-(dir_off[1] + dir_bytes) // chunk)
    rng = random.Random(a.seed)

    phys = [None] * head_chunks         # physical chunks; the header area is filled last
    tables = {}                         # table index -> (physical chunk, bytearray)
    bitmaps = {}                        # (table index, group) -> (physical chunk, bytearray)

    def alloc(data):
        phys.append(data)
        return len(phys) - 1

    def locate(lc):
        tidx, rem = divmod(lc, per_table)
        g, i = divmod(rem, n)
        return tidx, g, i

    def table(tidx):
        if tidx not in tables:
            buf = bytearray(c * s)
            tables[tidx] = (alloc(buf), buf)
        return tables[tidx][1]

    def bitmap(tidx, g):
        if (tidx, g) not in bitmaps:
            buf = bytearray(chunk)
            bitmaps[(tidx, g)] = (alloc(buf), buf)
            struct.pack_into('>Q', table(tidx), g * s + n * 8, bitmaps[(tidx, g)][0])
        return bitmaps[(tidx, g)][1]

    def set_entry(lc, value):
        tidx, g, i = locate(lc)
        struct.pack_into('>Q', table(tidx), g * s + i * 8, value)

    def get_entry(lc):
        tidx, g, i = locate(lc)
        return struct.unpack_from('>Q', table(tidx), g * s + i * 8)[0]

    def set_state(lc, sector, state):
        tidx, g, i = locate(lc)
        bm = bitmap(tidx, g)
        sig = i * spc + sector
        shift = (sig % 4) * 2
        bm[sig // 4] = (bm[sig // 4] & ~(3 << shift) & 0xFF) | (state << shift)

    # --- metadata block: last chunk of the maximum range, partly written ------
    meta_chunk = a.max_size // chunk - 1
    stable = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    if not a.no_metadata:
        plist = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                 '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                 '<plist version="1.0">\n<dict>\n\t<key>internal metadata</key>\n\t<dict>\n\t\t<key>stable uuid</key>\n'
                 '\t\t<string>%s</string>\n\t</dict>\n\t<key>user metadata</key>\n\t<dict/>\n</dict>\n</plist>\n' % stable).encode()
        meta = bytearray(chunk)
        meta[0:4] = b'meta'
        struct.pack_into('>II', meta, 4, 1, 0x200)
        struct.pack_into('>Q', meta, 0x0C, 0x200)
        meta[0x200:0x200 + len(plist)] = plist
        table(meta_chunk // per_table)
        mp = alloc(meta)
        set_entry(meta_chunk, (PARTIAL << 62) | mp)
        for sec in range(-(-(0x200 + len(plist)) // block)):
            set_state(meta_chunk, sec, 1)

    # --- classify every logical chunk of the disk --------------------------------
    zero_block = bytes(block)
    zero_chunk = bytes(chunk)
    total_chunks = -(-size // chunk)
    plan = []                           # (lc, kind, states or None)
    zero_seen = 0
    zero_runs = 0
    for lc in range(total_chunks):
        data = raw[lc * chunk:(lc + 1) * chunk]
        short = len(data) < chunk
        if data == zero_chunk[:len(data)]:
            kind = {'never': NEVER, 'unmap': UNMAP, 'mixed': (NEVER, UNMAP)[zero_seen % 2]}[a.zero_as]
            zero_seen += 1
            plan.append((lc, kind, None))
            continue
        states = None
        if a.partial or short:
            states = [1 if data[k * block:(k + 1) * block] != zero_block else 0 for k in range(len(data) // block)]
            if short or 0 in states:
                # Zero runs alternate between "unmapped" (10) and "untouched" (00),
                # counted across the whole image so both occur at any chunk size.
                k = 0
                while k < len(states):
                    if states[k] == 1:
                        k += 1
                        continue
                    j = k
                    while j < len(states) and states[j] == 0:
                        j += 1
                    if zero_runs % 2 == 0:
                        for m in range(k, j):
                            states[m] = 2
                    zero_runs += 1
                    k = j
                states += [0] * (spc - len(states))       # past the logical size: untouched
            else:
                states = None
        plan.append((lc, PARTIAL if states else FULL, states))

    def first(kind):
        for lc, k, _ in plan:
            if k == kind:
                return lc
        sys.exit('--hostile %s needs a chunk of kind %d in the image; this one has none' % (a.hostile, kind))

    def first_zero():
        for lc, k, _ in plan:
            if k in (NEVER, UNMAP):
                return lc
        sys.exit('--hostile %s needs an all-zero chunk in the image' % a.hostile)

    # Tables and bitmaps first, so that data chunks (and the truncated tail) come last.
    for lc, kind, states in plan:
        tidx, g, _ = locate(lc)
        table(tidx)
        if kind == PARTIAL:
            bitmap(tidx, g)

    # --- place the data chunks ------------------------------------------------------
    order = [p for p in plan if p[1] in (FULL, PARTIAL)]
    if a.shuffle:
        rng.shuffle(order)
    tail_lc = None                      # logical chunk that must be the last physical chunk
    if a.hostile == 'truncated-full':
        tail_lc = first(FULL)
    elif a.hostile == 'written-beyond-eof' or a.truncate_tail:
        for lc, kind, states in order:
            # a partly written chunk whose last written sector is not its last sector
            if kind == PARTIAL and 1 in states and max(k for k, v in enumerate(states) if v == 1) < spc - 1:
                tail_lc = lc
                break
        if tail_lc is None and a.hostile == 'written-beyond-eof':
            sys.exit('--hostile written-beyond-eof needs a partly written chunk (use --partial)')
    if tail_lc is not None:
        order = [p for p in order if p[0] != tail_lc] + [p for p in order if p[0] == tail_lc]

    phys_of = {}
    for lc, kind, states in order:
        data = raw[lc * chunk:(lc + 1) * chunk]
        buf = bytearray(data) + bytearray(chunk - len(data))
        if kind == PARTIAL:
            for k, v in enumerate(states):
                if v != 1:      # stale bytes a reader must not present, whichever "no data" state the sector is in
                    buf[k * block:(k + 1) * block] = bytes([STALE if v == 2 else STALE_UNTOUCHED]) * block
                if v:
                    set_state(lc, k, v)
        p = alloc(buf)
        phys_of[lc] = p
        set_entry(lc, (kind << 62) | p)
    for lc, kind, _ in plan:
        if kind == UNMAP:
            set_entry(lc, UNMAP << 62)

    # --- truncation of the final physical chunk ------------------------------------
    cut = None                          # file length, when the last chunk is cut short
    if tail_lc is not None and a.hostile != 'truncated-full':
        states = plan[tail_lc][2]
        last_written = max(k for k, v in enumerate(states) if v == 1)
        cut = (len(phys) - 1) * chunk + (last_written + 1) * block

    # --- expectation, and the one planted fault ---------------------------------------
    expect = {'expect': 'ok', 'damaged_at_open': False, 'zero_ranges': [], 'report_sectors': [], 'hostile': a.hostile,
              'size': size, 'block': block, 'chunk': chunk, 'stable_uuid': None if a.no_metadata else stable}
    stray_entries = {}

    def runs(sectors):
        """Maximal runs of consecutive sector numbers."""
        out = []
        for k in sectors:
            if out and out[-1][1] == k:
                out[-1][1] = k + 1
            else:
                out.append([k, k + 1])
        return out

    def report_sector_runs(lc, sectors):
        """Exact expectation for bad sectors of one chunk: each run is zeroed and reported on its own."""
        for a0, b0 in runs(sectors):
            start, length = lc * chunk + a0 * block, (b0 - a0) * block
            length = min(start + length, size) - start
            if length > 0:
                report(start, length)
    version, total_segments, hdr_block, hdr_chunk, hdr_sectors = 1, 0, block, chunk, size // block
    dir_entry_patch = {}

    def chunk_range(lc):
        start = lc * chunk
        return start, min(start + chunk, size) - start

    def report(start, length, zero=True):
        if zero:
            expect['zero_ranges'].append([start, length])
        expect['report_sectors'].append([start // 512, (start + length - 1) // 512])

    def group_partials(lc):
        tidx, g, _ = locate(lc)
        return [p[0] for p in plan if p[1] == PARTIAL and locate(p[0])[:2] == (tidx, g)]

    h = a.hostile
    if h in REFUSED:
        expect['expect'] = 'giveup'
        if h == 'bad-version':
            version = 2
        elif h == 'segments':
            total_segments = 1
        elif h == 'block-odd':
            hdr_block = 500
        elif h == 'chunk-odd':
            hdr_chunk = chunk + 1
        elif h == 'tiny-chunk':
            hdr_chunk = 16 * block
        elif h == 'huge-chunk':
            hdr_chunk = 128 << 20
        elif h == 'zero-sectors':
            hdr_sectors = 0
        elif h == 'sectors-over-max':
            hdr_sectors = a.max_size // block + 1
        elif h == 'dirs-outside':
            dir_off = [1 << 40, (1 << 40) + (1 << 20)]
    elif h == 'reserved-bits':
        lc = first(FULL)
        set_entry(lc, get_entry(lc) | (1 << 55))
        report(*chunk_range(lc))
        expect['damaged_at_open'] = True
    elif h in ('never-with-chunk', 'unmapped-with-chunk'):
        lc = first_zero()
        stale = alloc(bytes([STALE]) * chunk)
        set_entry(lc, ((NEVER if h == 'never-with-chunk' else UNMAP) << 62) | stale)
        report(*chunk_range(lc))
        expect['damaged_at_open'] = True
    elif h == 'bitmap-11':
        lc = first(PARTIAL)
        states = plan[lc][2]
        written = [k for k, v in enumerate(states) if v == 1]
        if len(written) < 3:
            sys.exit('--hostile bitmap-11 needs three written sectors in the first partly written chunk')
        bad = written[:3]
        for k in bad:
            set_state(lc, k, 3)
        report_sector_runs(lc, bad)             # found on read, not at open: it takes the bitmap to see it
    elif h == 'bitmap-noise':
        if not any(k == PARTIAL for _, k, _ in plan):
            sys.exit('--hostile bitmap-noise needs partly written chunks (use --partial)')
        for lc, kind, states in plan:
            if kind != PARTIAL:
                continue
            bad = [k for k, v in enumerate(states) if v == 1][::8]
            for k in bad:
                set_state(lc, k, 3)
            report_sector_runs(lc, bad)
    elif h == 'full-chunk-0':
        lc = first(FULL)
        set_entry(lc, FULL << 62)
        report(*chunk_range(lc))
        expect['damaged_at_open'] = True
    elif h == 'partial-chunk-0':
        lc = first(PARTIAL)
        set_entry(lc, PARTIAL << 62)
        report(*chunk_range(lc))
        expect['damaged_at_open'] = True
    elif h == 'beyond-eof':
        lc = first(FULL)
        set_entry(lc, (FULL << 62) | (len(phys) + 1000))
        report(*chunk_range(lc))
        expect['damaged_at_open'] = True
    elif h == 'beyond-eof-run':
        # the first run of neighbouring fully written chunks, up to three of them
        lc = None
        for cand in range(total_chunks - 1):
            if plan[cand][1] == FULL and plan[cand + 1][1] == FULL:
                lc = cand
                break
        if lc is None:
            sys.exit('--hostile beyond-eof-run needs two neighbouring fully written chunks')
        victims = [lc, lc + 1] + ([lc + 2] if lc + 2 < total_chunks and plan[lc + 2][1] == FULL else [])
        for n_, v_ in enumerate(victims):
            set_entry(v_, (FULL << 62) | (len(phys) + 1000 + n_))
        start = victims[0] * chunk
        report(start, min((victims[-1] + 1) * chunk, size) - start)
        expect['max_reports'] = 1               # one line for the run when it is read front to back
        expect['damaged_at_open'] = True
    elif h == 'truncated-full':
        # five whole sectors and a fragment of the sixth survive
        cut = (len(phys) - 1) * chunk + 5 * block + 100
        start, length = chunk_range(tail_lc)
        report(start + 5 * block, length - 5 * block)
        expect['damaged_at_open'] = True
    elif h == 'written-beyond-eof':
        states = plan[tail_lc][2]
        written = [k for k, v in enumerate(states) if v == 1]
        keep = written[len(written) // 2]           # the file ends before this written sector
        cut = (len(phys) - 1) * chunk + keep * block
        lost = [k for k in written if k >= keep]
        report_sector_runs(tail_lc, lost)       # found on read, not at open: it takes the bitmap to see it
    elif h in ('no-bitmap', 'bitmap-beyond-eof', 'bitmap-flags'):
        lc = first(PARTIAL)
        tidx, g, _ = locate(lc)
        old = bitmaps[(tidx, g)][0]
        new = {'no-bitmap': 0, 'bitmap-beyond-eof': len(phys) + 1000, 'bitmap-flags': old | (1 << 62)}[h]
        struct.pack_into('>Q', table(tidx), g * s + n * 8, new)
        for victim in group_partials(lc):
            report(*chunk_range(victim))
        expect['damaged_at_open'] = True
    elif h == 'bitmap-cut':
        # The group's bitmap becomes the last physical chunk and the file ends inside it,
        # halfway through the bytes that describe the first partly written chunk.
        lc = first(PARTIAL)
        tidx, g, i0 = locate(lc)
        moved = alloc(bytearray(bitmaps[(tidx, g)][1]))
        struct.pack_into('>Q', table(tidx), g * s + n * 8, moved)
        keep_bytes = (i0 * spc) // 4 + (spc // 4) // 2 + 1
        cut = moved * chunk + keep_bytes
        for victim in group_partials(lc):
            i = locate(victim)[2]
            in_chunk = (chunk_range(victim)[1] + block - 1) // block
            report_sector_runs(victim, [k for k in range(in_chunk) if (i * spc + k) // 4 >= keep_bytes])
        expect['damaged_at_open'] = True
    elif h == 'table-beyond-eof':
        dir_entry_patch[0] = len(phys) + 1000
        report(0, min(per_table * chunk, size))
        expect['damaged_at_open'] = True
    elif h == 'one-dir-outside':
        dir_off[1 - a.active_dir] = 1 << 40
        expect['damaged_at_open'] = True        # in doubt: the other directory's sequence is unknown
    elif h == 'dir-tie':
        if a.active_dir != 0:
            sys.exit('--hostile dir-tie expects directory 0 to be the complete one')
        expect['damaged_at_open'] = True
    elif h == 'stray-table':
        stray = -(-size // (per_table * chunk)) + 1
        if stray >= t or stray == meta_chunk // per_table:
            sys.exit('--hostile stray-table needs a spare directory entry beyond the disk; use a larger --max-size')
        stray_entries[stray] = len(phys) + 1000

    # --- header and directories ----------------------------------------------------------
    head = bytearray(head_chunks * chunk)
    head[0:4] = b'shdw'
    struct.pack_into('>III', head, 4, version, 0x200, 0)
    struct.pack_into('>QQ', head, 0x10, dir_off[0], dir_off[1])
    head[0x20:0x30] = uuid.UUID(int=rng.getrandbits(128), version=4).bytes
    struct.pack_into('>QQ', head, 0x30, hdr_sectors, a.max_size // block)
    struct.pack_into('>IHH', head, 0x40, hdr_chunk, hdr_block, total_segments)
    struct.pack_into('>Q', head, 0x48, meta_chunk)
    meta_table = meta_chunk // per_table
    for i in (0, 1):
        if dir_off[i] + dir_bytes > len(head):
            continue                    # deliberately outside the file
        live = i == a.active_dir
        struct.pack_into('>Q', head, dir_off[i], 2 if live or h == 'dir-tie' else 1)
        for tidx, (p, _) in tables.items():
            if live or (tidx == meta_table and not a.no_metadata):
                struct.pack_into('>Q', head, dir_off[i] + 8 + 8 * tidx, dir_entry_patch.get(tidx, p) if live else p)
        if live:
            for tidx, value in stray_entries.items():
                struct.pack_into('>Q', head, dir_off[i] + 8 + 8 * tidx, value)
    for k in range(head_chunks):
        phys[k] = head[k * chunk:(k + 1) * chunk]

    with open(a.out, 'wb') as f:
        for p in phys:
            f.write(p)
            if len(p) < chunk:
                f.write(bytes(chunk - len(p)))
        if cut is not None:
            f.truncate(cut)
    # Where things are in the file, for tests that make reads of them fail.
    full_lc = next((lc for lc, k, _ in plan if k == FULL), None)
    part_lc = next((lc for lc, k, _ in plan if k == PARTIAL), None)
    expect['layout'] = {
        'tables': {str(tidx): pc for tidx, (pc, _) in tables.items()},
        'first_full': None if full_lc is None else [full_lc, phys_of[full_lc]],
        'first_partial': None if part_lc is None else [part_lc, phys_of[part_lc], bitmaps[locate(part_lc)[:2]][0]],
    }
    kinds = [k for _, k, _ in plan]
    expect['chunks'] = {'full': kinds.count(FULL), 'partial': kinds.count(PARTIAL), 'unmapped': kinds.count(UNMAP), 'never': kinds.count(NEVER)}
    expect['tables'] = len(tables)
    expect['file_size'] = os.path.getsize(a.out)
    with open(a.out + '.expect.json', 'w', newline='\n') as f:
        json.dump(expect, f, indent=1)
        f.write('\n')
    print('%s: %d bytes, %d physical chunks%s, %d table(s), %d bitmap(s); chunks %s%s' % (
        a.out, expect['file_size'], len(phys), ' (last one cut short)' if cut is not None else '', len(tables), len(bitmaps),
        expect['chunks'], '; planted: ' + h if h else ''))


if __name__ == '__main__':
    main()
