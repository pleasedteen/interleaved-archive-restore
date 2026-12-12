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

A frame is valid only when it is complete: its payload and the trailing zero
padding that carries it to the next 8-byte boundary must both be present.
Neither tool accepts a frame whose tail has not arrived.  This matters while
the input is still open (`gwgen dump` and `gwread` reading a growing file or
pipe): a frame that is still being written is not listed and cannot commit a
record, while a frame whose payload stops short of its declared length plus
padding fails only the record it names — later complete records are still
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
    record size, fragment size, and fragment count: one 256 KiB input
    window, a 256 KiB verify buffer, and 64 KiB of spill/merge buffers.
    Payloads (and trailing padding) larger than the input window are streamed
    through those fixed buffers rather than buffered whole, spilling to
    staging while the payload CRC is computed, so a frame of up to 8 MiB
    never has to be resident.  Peak resident set of a run stays under 8 MiB,
    including when frames of near-maximum payload are processed back to back
    (see `make bench` and the `rss_limit_8mib` experiment).  `gwgen dump`
    reads with the same bounded window and has the same ceiling.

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

      `frames_ok` counts exactly the frames `gwgen dump` lists for the same
      stream, so the two tools can be compared frame by frame.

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
    make test            # 28 experiments: stories, streaming visibility,
                         # dump/delivery agreement, one-byte fragments,
                         # the 8 MiB RSS ceiling, 96 MiB x 2 scenario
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

`gwgen dump FILE` (or `gwgen dump -` for stdin) prints one JSON line per
valid frame for inspection.  It reads strictly sequentially with a bounded
window, so it can be pointed at a stream that is still being written: frames
that are not yet complete, padding included, are not printed.  Every frame it
prints is a frame `gwread` accepts, so an operator can compare the dump frame
list against the records in `manifest.jsonl`.  The individual frame emitters
(`gwgen frag|end|abort`) are used by the fault-injection fixtures;
`gwgen selftest` checks that fragment payloads are exact slices of the
whole-record stream and that the END digest matches it.

`tests/data/weave.bin` is a checked-in stream with three records in an
adversarial delivery order, overlaps and retransmissions; its expected
digests are in `tests/data/weave_expected.json`, so the basic interleaving
semantics are pinned independently of the generator.

6. Limits
---------

  * One frame payload: at most 8 MiB.  Records: at most 4 GiB
    (`--max-record-bytes` may lower the accepted ceiling).
  * Resident set: at most 8 MiB for `gwread` and `gwgen dump`, including
    while frames of near-maximum payload are processed sequentially.  Large
    payloads are spilled to a private staging file while their CRC is
    checked, then merged, so peak memory is independent of frame size.
    (The `make san` build is exempt: ASan/UBSan shadow memory inflates RSS.)
  * Staging space: a record's assembled bytes plus 1 bit per record byte
    for exact coverage; both live on disk under `--staging` (default: a
    private directory beside `--out`).  The staging area is removed when the
    run ends; it never contains a record that was delivered.
