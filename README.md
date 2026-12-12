GWR1 capture archive format and recovery results
================================================

This document is the public description of (a) the archive/capture wire
format that the recovery reader consumes, and (b) how the result of a
recovery run is laid out and read.

1. Capture stream
-----------------

The gateway produces a single byte stream that must be read strictly
sequentially (a file or stdin; the reader never seeks).  The stream is a
sequence of frames, each padded to the next multiple of 8 bytes.  All
integers are little-endian.

Frame header (40 bytes):

  off  size  field
  0    4     magic       ASCII "GWR1"
  4    1     version     1
  5    1     type        1 = FRAG, 2 = END, 3 = ABORT
  6    1     flags       must be 0
  7    1     header_len  must be 40
  8    4     header_crc  CRC-32 (IEEE, the zlib polynomial) over bytes [12,40)
  12   4     payload_len length of the payload that follows the header
  16   8     record_id   1 .. 2^64-2  (0 is reserved)
  24   8     seq         see per-type rules below
  32   4     payload_crc CRC-32 over the payload bytes
  36   4     reserved    must be 0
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

A frame header is self-identifying: magic + version + type + flags +
header_len + reserved + header_crc.  A reader that cannot verify a header
searches forward for the next valid header, so damage is contained to the
frames that are damaged.  In particular a fragment whose payload is shorter
than its declared length costs only that record (which is reported as failed);
every later record in the stream is still delivered.

2. What the reader guarantees
-----------------------------

  * Sequential input only.  The input is read with read(2); no seeking.
  * Per-record isolation.  Bytes of a record are assembled in a private,
    unnamed staging file (an anonymous inode created inside the result
    directory, mode 0600) and acquire their public name only after the record
    is verified and committed.  Nothing is written outside `--out`, and no
    separate scratch volume or temporary-file space is needed: a read-only
    capture volume plus a writable result directory is enough.
  * No scratch space on the capture volume.  A record's staged bytes occupy
    anonymous inodes in the output filesystem.  A failed record's inode is
    dropped the moment the failure is seen, so its bytes never gain a name.
  * Streaming delivery.  As soon as a record's END frame is seen and the
    record verifies, its file appears in the result directory, even though
    the input stream is still open and other records are still arriving.
  * Invisible until finished.  A record without END is never published,
    whatever content it has.
  * Failures are located by record id.  Content conflict, incomplete
    content, damaged fragments, digest mismatch, an abort, or end-of-stream
    without an END all produce a manifest entry naming the record id and the
    reason.  No content of a failed record is visible in the public result.
  * Conflicts are located in the volume.  When overlapping fragments of the
    same record disagree, the failure entry also names the earliest record
    byte on which they disagree, the capture-volume offset at which that byte
    first arrived, and the capture-volume offset at which the disagreeing
    fragment carries it (section 3.1).  The entry is written as soon as the
    disagreeing fragment arrives, i.e. before that record's END marker; the
    record is isolated and every other record is still delivered.
  * Bounded memory.  The resident set of the reader is independent of record
    size and fragment size: one input window (8 MiB + 64 KiB), one 1 MiB
    hashing buffer, and one 256 KiB compare buffer.  Per open record it keeps
    a sorted first-arrival index (record span -> volume offset) whose size is
    O(number of distinct fragments that delivered new bytes), not O(record
    size) and not O(bytes); retransmissions of already-covered ranges merge
    into existing entries.  Exact coverage is the union of the index spans, so
    no per-byte bitmap is kept.  Requirement scenario (two 96 MiB records in
    flight, fragments of at most 1 MiB interleaved and repeatedly overwritten,
    read through stdin) runs at ~9.5 MiB peak resident for both `gwread` and
    `gwgen dump` (the hard ceiling is 64 MiB; see `make bench`).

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
       "status":"failed","reason":"conflict","bytes":0,
       "record_offset":350,"record_offset_hex":"0x000000000000015e",
       "conflict_offset":350,
       "first_volume_offset":41728,"current_volume_offset":90310,
       "first_arrival_volume_offset":41728,
       "current_arrival_volume_offset":90310,
       "conflict":{"record_offset":350,"record_offset_hex":"0x000000000000015e",
                   "first_volume_offset":41728,"current_volume_offset":90310}}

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

      The summary line is always last and reports the reader's own peak
      resident set (VmHWM), so the memory bound is observable per run.

      Only `conflict` entries carry the location fields.  `record_offset` /
      `record_offset_hex` is the position inside the record; the two volume
      offsets are absolute byte positions on the input volume (see 3.1).  The
      same three values are also nested under `conflict`, and
      `conflict_offset` / `first_arrival_volume_offset` /
      `current_arrival_volume_offset` are aliases, for consumers that prefer
      those spellings.

  Delivered files are immutable and keyed by record id, so a re-run into the
  same directory replaces the manifest (it is truncated at start) and
  re-delivers files atomically (link into place, replacing an older name
  in one rename).

3.1 Locating a conflict in the original volume
----------------------------------------------

A retransmitted fragment that disagrees with bytes already delivered for the
same record fails that record.  Two positions identify the disagreement:

  * inside the record: the smallest record offset at which this fragment's
    bytes differ from the bytes that first arrived (not merely the start of
    the overlap -- the reported byte is the first one that actually differs);

  * on the volume: two absolute byte offsets.  `first_volume_offset` points
    at the byte that arrived first (inside the earlier fragment's payload) and
    `current_volume_offset` points at the disagreeing byte inside this
    fragment's payload.  Reading those two offsets from the original capture
    volume shows exactly the two bytes that disagree.

Positions are absolute from the start of the volume, so they can be used with
`dd`, `xxd`, `od`, or any offset-addressed reader.  The reported frame is the
first fragment of that record that disagrees with bytes already received, and
its `record_offset` is the earliest disagreeing byte in that fragment, so it is
also the earliest disagreement the record has produced up to that point.  A
fragment is reported whole: every overlap it has with earlier bytes is
examined and the smallest mismatching offset wins, not the first overlap
encountered.

`gwgen dump` reports the same three positions on the first conflicting frame of
a record, with `"conflict":true` and the same field names, so an inventory run
can locate the conflict in the volume without performing a recovery.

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
    make test            # 27 experiments: stories, conflict location (also
                         # before END), streaming visibility, one-byte
                         # fragments, 96 MiB x 2 and RSS for both commands
    make san             # same suite under ASan/UBSan plus 200 mutated streams
    make bench           # requirement scenario through stdin, prints peak RSS

`build/gwgen` is the local stream generator (the "造卷" entry point).  It
writes deterministic original bytes (splitmix64 keyed by record id and
offset), so a fixture's expected bytes can be recomputed independently:

    # record 1: 96 MiB open, record 2: 96 MiB open, record 3: 8 MiB closed,
    # all fragments <= 1 MiB, interleaved round-robin:
    build/gwgen make --out stream.bin --seed 2024 --interleave \
        --fragment-max 1M --open-ids 1,2 96M 96M 8M:rec3.orig
    build/gwread --out results --in stream.bin
    # results: rec-0000000000000003.bin + manifest.jsonl
    build/gwread --out results --in - < stream.bin   # same, via stdin

`gwgen dump FILE` prints one JSON line per frame for inspection.  It walks the
volume sequentially with a bounded window and keeps only the same O(#fragments)
first-arrival index as the reader; bytes of earlier fragments are re-read from
the volume with pread(2), never copied, so its peak resident set is independent
of record size (the 96 MiB x 2 scenario stays under 64 MiB).  On a fragment
that conflicts with an earlier one, the frame's line gains
`"conflict":true` plus `record_offset`, `first_volume_offset` and
`current_volume_offset` (section 3.1).  Because comparisons re-read the volume,
conflict checking needs a seekable input; on a pipe dump still lists frames but
does not check overlaps.  The individual frame emitters (`gwgen
frag|end|abort`) are used by the fault-injection fixtures; `gwgen selftest`
checks that fragment payloads are exact slices of the whole-record stream and
that the END digest matches it.

`tests/data/weave.bin` is a checked-in stream with three records in an
adversarial delivery order, overlaps and retransmissions; its expected
digests are in `tests/data/weave_expected.json`, so the basic interleaving
semantics are pinned independently of the generator.

6. Limits
---------

  * One frame payload: at most 8 MiB.  Records: at most 4 GiB
    (`--max-record-bytes` may lower the accepted ceiling).
  * Staging space: a record's assembled bytes live in an unnamed (anonymous)
    file in the `--out` filesystem, so no scratch directory or separate
    temporary volume is required.  Coverage is derived from the in-memory
    first-arrival index (O(#fragments)), not from a per-byte bitmap.  A
    delivered record's inode is linked to its public name; a failed record's
    inode is released when the failure is seen.  `--staging` is accepted for
    compatibility but ignored.
