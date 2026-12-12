GWR1/GWR2 capture archive format and recovery results
=====================================================

This document is the public description of (a) the archive/capture wire
format that the recovery reader consumes, and (b) how the result of a
recovery run is laid out and read.

1. Capture stream
-----------------

The gateway produces a single byte stream that must be read strictly
sequentially (a file or stdin; the reader never seeks).  The stream is a
sequence of frames, each padded to the next multiple of 8 bytes.  All
integers are little-endian.

Two wire versions share an identical 40-byte header layout:

  * version 1, magic `GWR1` (version byte 1) — the original format,
  * version 2, magic `GWR2` (version byte 2) — the current format.

The reader accepts both, in any mixture, and existing intact GWR1 volumes
remain readable without conversion.  `gwgen` writes GWR2 by default; pass
`--version 1` to emit the old format.  For any fixed set of fragments the
two formats produce byte-for-byte identically sized volumes (the version
byte, magic byte and the repurposed reserved dword reuse existing header
space), so a new volume is never larger than the old one.

Frame header (40 bytes):

  off  size  field
  0    4     magic       ASCII "GWR1" or "GWR2"
  4    1     version     1 or 2
  5    1     type        1 = FRAG, 2 = END, 3 = ABORT,
                         4 = RETR, 5 = RETREND (version 2 only)
  6    1     flags       must be 0
  7    1     header_len  must be 40
  8    4     header_crc  CRC-32 (IEEE, the zlib polynomial) over bytes [12,40)
  12   4     payload_len length of the payload that follows the header
  16   8     record_id   1 .. 2^64-2
  24   8     seq         see per-type rules below
  32   4     payload_crc CRC-32 over the payload bytes
  36   4     retr_id     GWR1: reserved, must be 0.  GWR2: 0 for FRAG/END/
                         ABORT; the numbered retransmission id for RETR/
                         RETREND (1 .. 2^32-1)
  40   payload_len        payload
       pad                 zero bytes to the next 8-byte boundary

CRC-32 is the ordinary "zlib" CRC-32 (polynomial 0xEDB88320, reflected,
init 0xFFFFFFFF, xor-out 0xFFFFFFFF).

Frame types:

FRAG
    payload is `payload_len` bytes of the record's content starting at
    record offset `seq`.  Fragments of a record may arrive in any order and
    may be interleaved with fragments of other records.  A fragment may
    retransmit a range already received; that is accepted as long as every
    overlapping byte is identical.  Fragments may not leave holes in a record
    that is declared finished.

END
    payload is exactly 44 bytes: u64 record_len, u32 record_crc32, and the
    32-byte SHA-256 of the whole record.  `seq` must equal record_len.
    END carries no content.  Receiving it is the commit point: if the record's
    content covers [0, record_len) and the assembled bytes match both the
    CRC-32 and the SHA-256, the record is complete and is published.

ABORT
    payload is optional diagnostic text.  The record is discarded; nothing
    of it is published.

RETR (GWR2 only)
    one chunk of a *numbered retransmission*.  The frame layout is identical
    to FRAG; `retr_id` (header dword at offset 36) names the retransmission
    and `seq`/payload carry record bytes exactly as a FRAG would.  Chunks of
    one retransmission may be interleaved with frames of other records but
    not with ordinary FRAG frames of the same record.  Overlapping bytes must
    still be identical.

RETREND (GWR2 only)
    payload is exactly 16 bytes: u32 retr_id, u32 status, u64 seq.
    status 0 means the retransmission is complete; status 1 means the
    gateway cut it short (the second half was never sent).  The marker is a
    small, independently framed frame: a cut retransmission therefore only
    fails the record that owns it, and the reader never has to wait for a
    payload whose declared length will not arrive.  In particular, a complete
    record arriving after the marker is published while the input stream is
    still open.

Why GWR2 exists.  In GWR1 the only frame boundary is the header's declared
payload length.  When the gateway omitted the second half of a large
retransmission, a reader consuming a live pipe could not tell the cut frame
apart from a slow one: it blocked inside the input window until the stream
closed, and the only recovery was to scan payload bytes for another magic,
which can misinterpret record content that happens to contain a valid frame
encoding.  GWR2 makes the cut explicit with RETREND, and the GWR2 reader
never inspects payload bytes for headers — a frame body containing another
record's complete encoding is always treated as opaque content.

A frame header is self-identifying: magic + version + type + flags +
header_len + reserved/retr_id + header_crc.  A GWR1 reader that cannot
verify a header searches forward for the next valid header, so damage is
contained to the frames that are damaged.  A GWR2 reader instead advances by
the damaged frame's declared length (the length is authoritative), so
payload bytes are never interpreted as frames.  In particular a fragment
whose payload is shorter than its declared length costs only that record
(which is reported as failed); every later record in the stream is still
delivered.

2. What the reader guarantees
-----------------------------

  * Sequential input only.  The input is read with read(2); no seeking.
  * Per-record isolation.  Bytes of a record are assembled in a private
    staging area (mode 0700) and never appear in the result directory before
    the record is verified and committed.
  * Streaming delivery.  As soon as a record's END frame is seen and the
    record verifies, its file appears in the result directory, even though
    the input stream is still open and other records are still arriving.
  * Invisible until finished.  A record without END is never published,
    whatever content it has.
  * Failures are located by record id.  Content conflict, incomplete
    content, damaged fragments, digest mismatch, an abort, or end-of-stream
    without an END all produce a manifest entry naming the record id and the
    reason.  No content of a failed record is visible in the public result.
  * Bounded memory.  The resident set of the reader is independent of
    record size, fragment size, fragment count and retransmission count: one
    input window (8 MiB + 64 KiB), one 1 MiB hashing buffer, and 320 KiB of
    merge buffers.  Requirement scenario (two 96 MiB records in flight,
    fragments of at most 1 MiB interleaved, an aborted numbered
    retransmission, read through stdin while the pipe stays open) runs at
    ~7 MiB peak resident (the hard ceiling is 64 MiB; see `make bench`).

3. Result directory
-------------------

A run writes two kinds of files into the directory given by `--out`:

  rec-<record_id:016x>.bin
      The original bytes of one delivered record, file name keyed by the
      64-bit record id in lowercase hex, zero padded to 16 digits.
      Zero-length records produce zero-length files.

  manifest.jsonl
      One JSON object per line, in stream order of the events:

      {"event":"record","record_id":43,"record_id_hex":"0x000000000000002b",
       "status":"ok","bytes":812,"crc32":"a1b2c3d4",
       "sha256":"<hex digest of the delivered file>",
       "file":"rec-000000000000002b.bin"}

      {"event":"record","record_id":42,"record_id_hex":"0x000000000000002a",
       "status":"failed","reason":"conflict","bytes":0}

      {"event":"summary","records_ok":2,"records_failed":1,
       "frames_ok":57,"frames_damaged":0,"frames_ignored":1,
       "input_bytes":918273,"peak_rss_kib":6048}

      `reason` is one of:
        conflict              overlapping fragments disagree
        incomplete_content    END arrived but the content does not cover the
                              whole record
        content_mismatch      the assembled bytes disagree with the END
                              digest / crc
        damaged_fragment      a frame's payload was truncated or failed its
                              payload crc
        invalid_header        a header was recognisably damaged
        offset_out_of_range   a fragment named an offset outside the limits
        end_len_mismatch      END's seq and record_len disagree
        content_overrun       fragments extend past the length END declares
        record_too_large      END's length exceeds --max-record-bytes
        aborted               the gateway sent an ABORT frame
        end_marker_missing    input ended with the record still open
        retransmit_truncated  a GWR2 numbered retransmission ended with the
                              abort status (or the stream ended mid-retransmit)
        retransmit_unterminated an END arrived while the record still had an
                              open numbered retransmission
        retransmit_interleaved a plain FRAG/END arrived while the record had
                              an open numbered retransmission, or a second
                              retransmission started before the first ended
        retransmit_orphan     a RETREND named a retransmission that was never
                              opened for that record

      The summary line is always last and reports the reader's own peak
      resident set (VmHWM), so the memory bound is observable per run.

  Delivered files are immutable and keyed by record id, so a re-run into the
  same directory replaces the manifest (it is truncated at start) and
  re-delivers files atomically (rename into place).

4. Reading a recovery result from a local analysis program
---------------------------------------------------------

Read `manifest.jsonl` line by line, keep the entries with
`"status":"ok"`, and open the file named by `"file"` in the same directory.
Each such file is exactly the original record, `bytes` long, and is
guaranteed to have the `sha256` and `crc32` recorded in its line.  Failed
entries name the record id and the reason; they have no file and no bytes.

A delivered file is already complete when it appears in the directory:
files are moved into place with rename(2) only after they have been verified,
so a live consumer may watch the directory and read new `rec-*.bin` files as
they arrive without waiting for the input stream to end.

Example (C++): see `examples/read_results.cpp` (`make example`), which walks
the manifest, opens every delivered record, and re-checks its length and
SHA-256.  The core of it is:

    // Minimal consumer: iterate manifest, open each delivered record.
    FILE* m = fopen("manifest.jsonl", "r");
    char line[4096];
    while (fgets(line, sizeof line, m)) {
        unsigned long long id, bytes;
        if (sscanf(line, "{\"event\":\"record\",\"record_id\":%llu", &id) == 1 &&
            strstr(line, "\"status\":\"ok\"")) {
            // extract "file" with your JSON parser and open it
        }
    }

Example (shell):

    jq -r 'select(.status=="ok") | .file' manifest.jsonl | while read f; do
        sha256sum "$f"
    done

5. Reproducing the experiments
------------------------------

    make                 # builds build/gwread and build/gwgen
    make test            # 32 experiments: stories, streaming visibility,
                         # one-byte fragments, GWR2 retransmissions,
                         # 96 MiB x 2 scenario
    make san             # same suite under ASan/UBSan plus 200 mutated streams
    make bench           # requirement scenarios through stdin, prints peak RSS

`build/gwgen` is the local stream generator (the "造卷" entry point).  It
writes deterministic original bytes (splitmix64 keyed by record id and
offset), so a fixture's expected bytes can be recomputed independently:

    # record 1: 96 MiB open, record 2: 96 MiB open, record 3: 8 MiB closed,
    # all fragments <= 1 MiB, interleaved round-robin (GWR2 by default):
    build/gwgen make --out stream.bin --seed 2024 --interleave \
        --fragment-max 1M --open-ids 1,2 96M 96M 8M:rec3.orig
    build/gwread --out results --in stream.bin
    # results: rec-0000000000000003.bin + manifest.jsonl
    build/gwread --out results --in - < stream.bin   # same, via stdin

`gwgen dump FILE` prints one JSON line per frame (including the wire version
and retransmission id) for inspection.  The individual frame emitters
(`gwgen frag|retr|retrend|end|abort`) are used by the fault-injection
fixtures; `gwgen selftest` checks that fragment payloads are exact slices of
the whole-record stream and that the END digest matches it.  Every emitter
accepts `--version 1` to produce GWR1 frames; `retr` and `retrend` exist
only for GWR2:

    # first chunk of numbered retransmission 7, then its abort marker
    gwgen retr --out s.bin --id 3 --retr-id 7 --seq 0 --len 512K --seed 2024
    gwgen retrend --out s.bin --id 3 --retr-id 7 --abort

`tests/data/weave.bin` is a checked-in stream with three records in an
adversarial delivery order, overlaps and retransmissions; its expected
digests are in `tests/data/weave_expected.json`, so the basic interleaving
semantics are pinned independently of the generator.

6. Limits
---------

  * One frame payload: at most 8 MiB.  Records: at most 4 GiB
    (`--max-record-bytes` may lower the accepted ceiling).
  * Staging space: a record's assembled bytes plus 1 bit per record byte
    for exact coverage; both live on disk under `--staging` (default: a
    private directory beside `--out`).  The staging area is removed when the
    run ends; it never contains a record that was delivered.
