#!/usr/bin/env python3
"""Story streams for the gwread acceptance experiments.

Each story is a self-contained capture stream plus the manifest of what a
correct reader must do with it.  The byte content of each record is a pure
function of (record id, offset), so fixtures can be checked independently.

Run `story.py build DIR` to write every story into DIR/streams and their
expectations into DIR/expected.json.  The test driver (run_tests.py) uses
these to check gwread end to end.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import zlib

MAGIC = b"GWR1"


def hdr(typ, rec, seq, payload_len, payload_crc, bad_header_crc=False):
    h = bytearray(40)
    h[0:4] = MAGIC
    h[4] = 1
    h[5] = typ
    h[7] = 40
    struct.pack_into("<I", h, 12, payload_len)
    struct.pack_into("<Q", h, 16, rec)
    struct.pack_into("<Q", h, 24, seq)
    struct.pack_into("<I", h, 32, payload_crc)
    hc = zlib.crc32(bytes(h[12:40])) & 0xFFFFFFFF
    if bad_header_crc:
        hc ^= 0x5A5A5A5A
    struct.pack_into("<I", h, 8, hc)
    return bytes(h)


def frag(rec, seq, data, bad_crc=False):
    c = zlib.crc32(data) & 0xFFFFFFFF
    if bad_crc:
        c ^= 0xDEADBEEF
    return hdr(1, rec, seq, len(data), c) + data + b"\0" * ((8 - len(data) % 8) % 8)


def end(rec, length, data, bad_hash=False, bad_crc=False):
    crc = zlib.crc32(data) & 0xFFFFFFFF
    sha = hashlib.sha256(data).digest()
    if bad_hash:
        sha = bytes((b ^ 0x01) for b in sha)
    if bad_crc:
        crc ^= 0x11111111
    p = struct.pack("<Q", length) + struct.pack("<I", crc) + sha
    return hdr(2, rec, length, len(p), zlib.crc32(p) & 0xFFFFFFFF) + p + b"\0" * (
        (8 - len(p) % 8) % 8)


def end_frame(rec, length, payload):
    """Wrap an END payload in a frame."""
    return hdr(2, rec, length, len(payload),
               zlib.crc32(payload) & 0xFFFFFFFF) + payload + b"\0" * (
        (8 - len(payload) % 8) % 8)


def abort(rec, text=b"gateway abort"):
    return hdr(3, rec, 0, len(text), zlib.crc32(text) & 0xFFFFFFFF) + text + b"\0" * (
        (8 - len(text) % 8) % 8)


def content(rec, n, off=0):
    """Per-byte deterministic content: pure function of (record, offset)."""
    return bytes((i * 7 + rec * 31) % 251 for i in range(off, off + n))


def stream_frag(rec, seq, n, start=0, bad_crc=False):
    return frag(rec, seq, content(rec, n, start), bad_crc=bad_crc)


def write_stream(path, parts):
    with open(path, "wb") as f:
        for p in parts:
            f.write(p)


def story_interleave_clean():
    """Two closed records, fragments interleaved, arriving out of order."""
    a, b = 6, 7
    la, lb = 400, 700
    fa, fb = [], []
    off = 0
    while off < la:
        n = min(la - off, 64 + (off % 100))
        fa.append((off, n, stream_frag(a, off, n, start=off)))
        off += n
    off = 0
    while off < lb:
        n = min(lb - off, 32 + (off * 3) % 90)
        fb.append((off, n, stream_frag(b, off, n, start=off)))
        off += n
    parts = []
    ia = ib = 0
    order = list(range(len(fa))) + [-1]
    for i in order:
        if i >= 0:
            parts.append(fa[i][2])
        if ib < len(fb):
            parts.append(fb[ib][2])
            ib += 1
    while ib < len(fb):
        parts.append(fb[ib][2])
        ib += 1
    parts.append(end(a, la, content(a, la)))
    parts.append(end(b, lb, content(b, lb)))
    return parts, {
        "deliver": {a: (la, content(a, la)), b: (lb, content(b, lb))},
        "fail": {},
    }


def story_retransmit_ok():
    """Overlapping retransmissions with identical bytes are accepted."""
    a = 8
    la = 300
    data = content(a, la)
    parts = [
        stream_frag(a, 0, 120, 0),
        stream_frag(a, 90, 120, 90),      # overlaps 90..120, identical
        stream_frag(a, 0, 300, 0),        # full retransmission
        end(a, la, data),
    ]
    return parts, {"deliver": {a: (la, data)}, "fail": {}}


def story_conflict():
    """Overlapping fragments whose bytes differ poison that record only."""
    bad, good = 9, 10
    d = content(bad, 200)
    wrong = bytes((x ^ 0xFF) for x in content(bad, 20, 100))
    parts = [
        frag(bad, 0, d[:100]),
        frag(bad, 100, wrong),
        frag(bad, 90, d[90:150]),         # overlaps 90..100 identical, 100..120 conflict
        end(bad, 200, d),
        stream_frag(good, 0, 150, 0),
        end(good, 150, content(good, 150)),
    ]
    return parts, {
        "deliver": {good: (150, content(good, 150))},
        "fail": {bad: "conflict"},
    }


def story_missing_end():
    """A record with complete content but no END marker stays invisible."""
    a, b = 11, 12
    parts = [
        stream_frag(a, 0, 100, 0),
        stream_frag(b, 0, 50, 0),
        end(b, 50, content(b, 50)),
    ]
    return parts, {"deliver": {b: (50, content(b, 50))},
                   "fail": {a: "end_marker_missing"}}


def story_incomplete():
    """END arrives but a hole remains in the content."""
    a, b = 13, 14
    d = content(a, 200)
    parts = [
        frag(a, 0, d[:80]),
        frag(a, 120, d[120:200]),         # gap 80..120
        end(a, 200, d),
        stream_frag(b, 0, 60, 0),
        end(b, 60, content(b, 60)),
    ]
    return parts, {"deliver": {b: (60, content(b, 60))},
                   "fail": {a: "incomplete_content"}}


def story_hash_mismatch():
    """END digest disagrees with the assembled bytes."""
    a, b = 15, 16
    d = content(a, 120)
    parts = [
        stream_frag(a, 0, 120, 0),
        end(a, 120, d, bad_hash=True),
        stream_frag(b, 0, 90, 0),
        end(b, 90, content(b, 90)),
    ]
    return parts, {"deliver": {b: (90, content(b, 90))},
                   "fail": {a: "content_mismatch"}}


def story_hash_bad_crc():
    """END digest and crc both disagree."""
    a, b = 25, 26
    d = content(a, 120)
    parts = [
        stream_frag(a, 0, 120, 0),
        end(a, 120, d, bad_crc=True),
        stream_frag(b, 0, 90, 0),
        end(b, 90, content(b, 90)),
    ]
    return parts, {"deliver": {b: (90, content(b, 90))},
                   "fail": {a: "content_mismatch"}}


def story_short_payload():
    """A fragment payload is cut short; later records still arrive intact."""
    a, b = 17, 18
    d = content(a, 120)
    short = hdr(1, a, 120, 60, zlib.crc32(content(a, 60, 120)) & 0xFFFFFFFF)
    parts = [
        frag(a, 0, d[:120]),
        short + content(a, 10, 120),      # declared 60, delivered 10
        stream_frag(b, 0, 80, 0),
        end(b, 80, content(b, 80)),
    ]
    return parts, {"deliver": {b: (80, content(b, 80))},
                   "fail": {a: "damaged_fragment"}}


def story_damaged_payload():
    """A fragment's payload crc fails: that record is poisoned, the next one in
    the stream is still delivered."""
    a, b = 19, 20
    parts = [
        stream_frag(a, 0, 40, 0, bad_crc=True),
        stream_frag(b, 0, 40, 0),
        end(b, 40, content(b, 40)),
    ]
    return parts, {"deliver": {b: (40, content(b, 40))},
                   "fail": {a: "damaged_fragment"}}


def story_abort():
    a, b = 21, 22
    parts = [
        stream_frag(a, 0, 50, 0),
        abort(a),
        stream_frag(b, 0, 50, 0),
        end(b, 50, content(b, 50)),
    ]
    return parts, {"deliver": {b: (50, content(b, 50))},
                   "fail": {a: "aborted"}}


def story_damaged_header():
    """A header whose crc fails; the stream must resync and continue."""
    a, b = 23, 24
    good = content(b, 60)
    parts = [
        hdr(1, a, 0, 40, zlib.crc32(b"junk") & 0xFFFFFFFF, bad_header_crc=True)
        + b"junk" * 10,
        stream_frag(b, 0, 60, 0),
        end(b, 60, good),
    ]
    return parts, {"deliver": {b: (60, good)}, "fail": {}}


def story_conflict_then_end():
    """A conflict followed by the record's own END: record still poisoned."""
    a, b = 27, 28
    d = content(a, 300)
    wrong = bytes((x ^ 0x80) for x in d[50:80])
    parts = [
        frag(a, 0, d[:100]),
        frag(a, 50, wrong),
        frag(a, 100, d[100:]),
        end(a, 300, d),
        stream_frag(b, 0, 50, 0),
        end(b, 50, content(b, 50)),
    ]
    return parts, {"deliver": {b: (50, content(b, 50))},
                   "fail": {a: "conflict"}}


def story_zero_length():
    """An empty record is complete the moment its END arrives."""
    a = 29
    parts = [end(a, 0, b"")]
    return parts, {"deliver": {a: (0, b"")}, "fail": {}}


STORIES = {
    "interleave_clean": story_interleave_clean,
    "retransmit_ok": story_retransmit_ok,
    "conflict": story_conflict,
    "missing_end": story_missing_end,
    "incomplete": story_incomplete,
    "hash_mismatch": story_hash_mismatch,
    "hash_bad_crc": story_hash_bad_crc,
    "short_payload": story_short_payload,
    "damaged_payload": story_damaged_payload,
    "abort": story_abort,
    "damaged_header": story_damaged_header,
    "conflict_then_end": story_conflict_then_end,
    "zero_length": story_zero_length,
}


def build(dest):
    os.makedirs(dest, exist_ok=True)
    expected = {}
    for name, fn in STORIES.items():
        parts, exp = fn()
        path = os.path.join(dest, name + ".bin")
        write_stream(path, parts)
        entry = {"stream": path, "deliver": {}, "fail": {}}
        for rec, (n, data) in exp["deliver"].items():
            entry["deliver"][str(rec)] = {
                "bytes": n, "sha256": hashlib.sha256(data).hexdigest()}
        entry["fail"] = {str(rec): why for rec, why in exp["fail"].items()}
        expected[name] = entry
    with open(os.path.join(dest, "expected.json"), "w") as f:
        json.dump(expected, f, indent=2, sort_keys=True)
    print("wrote %d stories to %s" % (len(STORIES), dest))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["build"])
    ap.add_argument("dest")
    args = ap.parse_args(argv)
    if args.cmd == "build":
        build(args.dest)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))


# ---------------------------------------------------------------------------
# Frame-tail (padding) and recovery behaviours
# ---------------------------------------------------------------------------

def story_truncated_padding():
    """The last frame's payload is complete but its padding was cut short.

    Such a frame is not complete: gwread must not deliver its record, but it
    also must not damage any other record, and a later complete record is
    still delivered."""
    a, b = 55, 56
    d = content(a, 7)          # 7 bytes -> 1 byte of padding
    good = content(b, 40)
    frame = frag(a, 0, d)      # 40 + 7 + 1 = 48 bytes
    parts = [
        frame[:-1],            # drop the single padding byte
        stream_frag(b, 0, 40, 0),
        end(b, 40, good),
    ]
    return parts, {"deliver": {b: (40, good)},
                   "fail": {a: "damaged_fragment"}}


def story_frame_inside_payload():
    """A fragment's payload legitimately contains a byte-identical, complete
    GWR1 frame for another record.  The payload of record 60 must be read back
    verbatim (the embedded frame is data, not a frame delimiter)."""
    outer, inner = 60, 61
    inner_data = content(inner, 16)
    inner_frame = end(inner, 16, inner_data)
    # Record 60's content is the raw bytes of that whole END frame.
    payload = inner_frame
    parts = [
        frag(outer, 0, payload),
        end(outer, len(payload), payload),
    ]
    return parts, {"deliver": {outer: (len(payload), payload)}, "fail": {}}


def story_tail_then_complete():
    """A record whose fragment tail never arrives must fail, while a second
    record whose frames are all complete is delivered.  The truncated record's
    header sits before the complete record so the reader must resynchronise
    inside the truncated tail and still recover the later record."""
    bad, good = 62, 63
    d = content(bad, 100)
    g = content(good, 300)
    badhdr = hdr(1, bad, 0, 100, zlib.crc32(d) & 0xFFFFFFFF)
    parts = [
        badhdr + d[:64],              # declared 100, only 64 arrived
        stream_frag(good, 0, 300, 0),
        end(good, 300, g),
    ]
    return parts, {"deliver": {good: (300, g)},
                   "fail": {bad: "damaged_fragment"}}


STORIES["truncated_padding"] = story_truncated_padding
STORIES["frame_inside_payload"] = story_frame_inside_payload
STORIES["tail_then_complete"] = story_tail_then_complete
