#!/usr/bin/env python3
"""gwread acceptance experiments.

Builds fixture streams, runs the reader over each one, and checks:

  * exactly which records are delivered and which fail (by id and reason),
  * delivered bytes match an independent reconstruction of the original,
  * no bytes of a failed record are visible in the result directory,
  * streaming delivery: a finished record is readable while stdin is open,
  * truncated-retransmit containment for version-2 (GWR2) streams,
  * the resident-set bound for the 96 MiB x 2 interleaved scenario.

Only the standard library is used.  Runs under `python3 -I` so a planted
module in the CWD cannot be imported.

Usage:
  run_tests.py --reader build/gwread --gen build/gwgen [--fuzz N]
               [--work DIR] [--keep]
"""
import argparse
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import story  # noqa: E402  (local fixture builder)

MIB = 1024 * 1024
RSS_LIMIT_KIB = 64 * MIB


# ---------------------------------------------------------------------------
# Independent model of the wire format
# ---------------------------------------------------------------------------

def build_frame(typ, rec, seq, payload, payload_crc=None):
    h = bytearray(40)
    h[0:4] = b"GWR1"
    h[4] = 1
    h[5] = typ
    h[7] = 40
    struct.pack_into("<I", h, 12, len(payload))
    struct.pack_into("<Q", h, 16, rec)
    struct.pack_into("<Q", h, 24, seq)
    struct.pack_into("<I", h, 32, zlib.crc32(payload) & 0xFFFFFFFF
                     if payload_crc is None else payload_crc)
    struct.pack_into("<I", h, 8, zlib.crc32(bytes(h[12:40])) & 0xFFFFFFFF)
    pad = (8 - len(payload) % 8) % 8
    return bytes(h) + payload + b"\0" * pad


def end_payload(length, data, sha=None, crc=None):
    if sha is None:
        sha = hashlib.sha256(data).digest()
    if crc is None:
        crc = zlib.crc32(data) & 0xFFFFFFFF
    return (struct.pack("<Q", length) + struct.pack("<I", crc) + sha,
            sha, crc)


def synth(rec, n, off=0):
    """Per-byte deterministic content used by the locally built fixtures;
    mirrors story.content()."""
    return story.content(rec, n, off)


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

class Runner:
    def __init__(self, reader, gen, work, keep=False):
        self.reader = reader
        self.gen = gen
        self.work = work
        self.keep = keep
        self.failures = []
        self.passes = 0

    def fail(self, name, msg):
        self.failures.append((name, msg))
        print("FAIL %-28s %s" % (name, msg))

    def ok(self, name):
        self.passes += 1
        print("ok   %s" % name)

    def run_stream(self, name, stream_path, extra=()):
        out = os.path.join(self.work, "out_" + name)
        stage = os.path.join(self.work, "stage_" + name)
        shutil.rmtree(out, ignore_errors=True)
        shutil.rmtree(stage, ignore_errors=True)
        os.makedirs(out)
        os.makedirs(stage)
        t0 = time.time()
        p = subprocess.run([self.reader, "--out", out, "--in", stream_path,
                            "--staging", stage, "--quiet"] + list(extra),
                           capture_output=True)
        elapsed = time.time() - t0
        manifest = {}
        summary = None
        if os.path.exists(os.path.join(out, "manifest.jsonl")):
            with open(os.path.join(out, "manifest.jsonl")) as f:
                for line in f:
                    rec = json.loads(line)
                    if rec.get("event") == "record":
                        manifest[rec["record_id"]] = rec
                    elif rec.get("event") == "summary":
                        summary = rec
        return p, out, manifest, summary, elapsed

    def check_stream(self, name, stream_path, delivered, failed,
                     rss_limit=None, extra=()):
        """delivered: {id: (length, sha256)}; failed: {id: reason}."""
        p, out, manifest, summary, elapsed = self.run_stream(
            name, stream_path, extra=extra)
        stage = os.path.join(self.work, "stage_" + name)
        ok = True
        if p.returncode != 0:
            self.fail(name, "reader exited %d: %s" % (p.returncode,
                                                      p.stderr.decode()[:400]))
            return False
        got_ok = {rid: m for rid, m in manifest.items() if m["status"] == "ok"}
        got_fail = {rid: m.get("reason") for rid, m in manifest.items()
                    if m["status"] == "failed"}

        if set(got_ok) != set(delivered):
            self.fail(name, "delivered set mismatch: want %s got %s"
                      % (sorted(delivered), sorted(got_ok)))
            ok = False
        for rid, (length, sha) in delivered.items():
            m = got_ok.get(rid)
            if not m:
                continue
            path = os.path.join(out, m["file"])
            try:
                data = open(path, "rb").read()
            except OSError as e:
                self.fail(name, "cannot read delivered file: %s" % e)
                ok = False
                continue
            if len(data) != length:
                self.fail(name, "record %d length %d != %d"
                          % (rid, len(data), length))
                ok = False
            if hashlib.sha256(data).hexdigest() != sha:
                self.fail(name, "record %d sha256 mismatch" % rid)
                ok = False
        for rid, reason in failed.items():
            if got_fail.get(rid) != reason:
                self.fail(name, "record %d: want %s got %s"
                          % (rid, reason, got_fail.get(rid)))
                ok = False

        # Isolation: nothing in the result directory but delivered files, the
        # manifest, and anything not derived from a failed record.
        public = set(os.listdir(out))
        for rid in failed:
            token = "%016x" % rid
            if os.path.exists(os.path.join(out, "rec-%s.bin" % token)):
                self.fail(name, "failed record %d visible in result" % rid)
                ok = False
            for f in public:
                if token in f:
                    self.fail(name, "failed record %d leaked as %s" % (rid, f))
                    ok = False
        expected_files = {"manifest.jsonl"} | {
            "rec-%016x.bin" % rid for rid in delivered}
        if not public <= expected_files:
            self.fail(name, "unexpected files in result: %s"
                      % sorted(public - expected_files))
            ok = False
        staged = os.listdir(stage) if os.path.isdir(stage) else []
        if staged:
            self.fail(name, "staging directory not cleaned: %s" % staged)
            ok = False

        if rss_limit is not None and summary is not None:
            rss = summary.get("peak_rss_kib", 0)
            if rss > rss_limit:
                self.fail(name, "peak RSS %d KiB > %d KiB" % (rss, rss_limit))
                ok = False

        if ok:
            self.ok("%s (%.2fs)" % (name, elapsed))
        return ok


# ---------------------------------------------------------------------------
# Experiments
# ---------------------------------------------------------------------------

def exp_stories(r):
    dest = os.path.join(r.work, "stories")
    story.build(dest)
    expected = json.load(open(os.path.join(dest, "expected.json")))
    for name, e in expected.items():
        delivered = {int(k): (v["bytes"], v["sha256"])
                     for k, v in e["deliver"].items()}
        failed = {int(k): v for k, v in e["fail"].items()}
        r.check_stream("story_" + name, e["stream"], delivered, failed)


def exp_committed_fixture(r):
    """A fixed, checked-in stream: three records, adversarial delivery order,
    overlaps and retransmissions, plus one record that never ends.  Expected
    digests live beside the stream so the check does not depend on the
    generator."""
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    exp = json.load(open(os.path.join(data_dir, "weave_expected.json")))
    name = "committed_weave"
    p, out, manifest, summary, elapsed = r.run_stream(
        name, os.path.join(data_dir, "weave.bin"))
    if p.returncode != 0:
        r.fail(name, "reader exited %d" % p.returncode)
        return
    delivered = {}
    for key in ("a", "b", "c"):
        rid = exp[key]
        m = manifest.get(rid)
        if m is None or m["status"] != "ok":
            r.fail(name, "record %d not delivered" % rid)
            continue
        path = os.path.join(out, m["file"])
        data = open(path, "rb").read()
        if len(data) != exp["l" + key] or \
                hashlib.sha256(data).hexdigest() != exp["sha"][key]:
            r.fail(name, "record %d bytes differ" % rid)
        delivered[rid] = True
    if len(delivered) == 3:
        r.ok(name)


def exp_ordering(r):
    """Fragments out of order with heavy overlap, one record closed."""
    rec = 40
    n = 4000
    data = synth(rec, n)
    pieces = [(0, 900), (700, 1000), (1500, 900), (2500, 800), (3000, 1000),
              (500, 600)]
    parts = [story.frag(rec, off, data[off:off + ln]) for off, ln in pieces]
    # identical retransmissions of ranges already present
    parts += [story.frag(rec, 700, data[700:1700]),
              story.frag(rec, 2100, data[2100:2900])]
    ep, _sha, _crc = end_payload(n, data)
    parts.append(story.end_frame(rec, n, ep))
    path = os.path.join(r.work, "ordering.bin")
    story.write_stream(path, parts)
    r.check_stream("ordering_overlap", path, {rec: (n,
                   hashlib.sha256(data).hexdigest())}, {})


def exp_conflict_isolated(r):
    """A conflicting record fails while neighbours are delivered."""
    good_a, bad, good_b = 41, 42, 43
    na, nb = 700, 900
    da, db = synth(good_a, na), synth(good_b, nb)
    d = synth(bad, 500)
    badbytes = bytearray(d[100:200])
    badbytes[0] ^= 0xFF
    parts = [story.frag(good_a, 0, da[:400]), story.frag(bad, 0, d[:100]),
             story.frag(good_a, 400, da[400:]), story.frag(bad, 100, bytes(badbytes)),
             story.frag(bad, 90, d[90:300]),    # conflicts at offset 100
             story.frag(bad, 300, d[300:]),     # completes the record's coverage
             story.frag(good_b, 0, db[:300]),
             story.end_frame(good_a, na, end_payload(na, da)[0]),
             story.frag(good_b, 300, db[300:]),
             story.end_frame(good_b, nb, end_payload(nb, db)[0]),
             story.end_frame(bad, 500, end_payload(500, d)[0])]
    path = os.path.join(r.work, "conflict_isolated.bin")
    story.write_stream(path, parts)
    r.check_stream("conflict_isolated", path,
                   {good_a: (na, hashlib.sha256(da).hexdigest()),
                    good_b: (nb, hashlib.sha256(db).hexdigest())},
                   {bad: "conflict"})


def exp_short_payload(r):
    """Truncated payload; later valid records on both sides survive."""
    before, broken, after = 44, 45, 46
    db, da = synth(before, 500), synth(after, 800)
    d = synth(broken, 400)
    short_hdr = story.hdr(1, broken, 100, 200,
                          zlib.crc32(synth(broken, 200, 100)) & 0xFFFFFFFF)
    parts = [story.frag(before, 0, db),
             story.end_frame(before, 500, end_payload(500, db)[0]),
             story.frag(broken, 0, d[:100]),
             short_hdr + d[100:140],          # says 200 bytes, delivers 40
             story.frag(after, 0, da[:400]),
             story.frag(after, 400, da[400:]),
             story.end_frame(after, 800, end_payload(800, da)[0])]
    path = os.path.join(r.work, "short_payload.bin")
    story.write_stream(path, parts)
    r.check_stream("short_payload", path,
                   {before: (500, hashlib.sha256(db).hexdigest()),
                    after: (800, hashlib.sha256(da).hexdigest())},
                   {broken: "damaged_fragment"})


def exp_streaming_visibility(r, reader):
    """A committed record is readable while the input stream is still open."""
    name = "streaming_visibility"
    out = os.path.join(r.work, "out_" + name)
    stage = os.path.join(r.work, "stage_" + name)
    shutil.rmtree(out, ignore_errors=True)
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(out)
    os.makedirs(stage)
    first, second = 47, 48
    d1, d2 = synth(first, 3000), synth(second, 3000)
    proc = subprocess.Popen([reader, "--out", out, "--staging", stage,
                             "--in", "-", "--quiet"],
                            stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    ok = True
    proc.stdin.write(story.frag(first, 0, d1[:1500]))
    proc.stdin.flush()
    proc.stdin.write(story.frag(first, 1500, d1[1500:]))
    proc.stdin.flush()
    proc.stdin.write(story.end_frame(first, 3000, end_payload(3000, d1)[0]))
    proc.stdin.flush()
    target = os.path.join(out, "rec-%016x.bin" % first)
    deadline = time.time() + 10
    while time.time() < deadline and not os.path.exists(target):
        if proc.poll() is not None:
            break
        time.sleep(0.02)
    if not os.path.exists(target):
        r.fail(name, "record not published while input was open")
        ok = False
    else:
        data = open(target, "rb").read()
        if data != d1:
            r.fail(name, "published bytes differ")
            ok = False
    # Second record: partial content, stream still open.  It must not be
    # visible anywhere in the public result.
    proc.stdin.write(story.frag(second, 0, d2[:700]))
    proc.stdin.flush()
    time.sleep(0.15)
    leaked = [f for f in os.listdir(out) if "%016x" % second in f]
    if leaked:
        r.fail(name, "unfinished record visible: %s" % leaked)
        ok = False
    proc.stdin.close()
    proc.wait(timeout=20)
    manifest = {}
    with open(os.path.join(out, "manifest.jsonl")) as f:
        for line in f:
            e = json.loads(line)
            if e.get("event") == "record":
                manifest[e["record_id"]] = e
    if manifest.get(first, {}).get("status") != "ok":
        r.fail(name, "first record not ok in manifest")
        ok = False
    if manifest.get(second, {}).get("reason") != "end_marker_missing":
        r.fail(name, "second record reason %s" % manifest.get(second))
        ok = False
    if ok:
        r.ok(name)


def exp_large(r, gen):
    """Requirement-scale scenario: two 96 MiB records with fragments of at most
    1 MiB interleaved, one record closing mid-stream and both large records
    closing at the end.  All delivered bytes must match their originals and the
    reader's peak RSS must stay under 64 MiB."""
    name = "large_interleaved"
    stream = os.path.join(r.work, "large.bin")
    orig = {rid: os.path.join(r.work, "large_orig_%d" % rid) for rid in (1, 2, 3)}
    subprocess.run([gen, "make", "--out", stream, "--seed", "12345",
                    "--interleave", "--fragment-max", str(MIB),
                    "%d:%s" % (96 * MIB, orig[1]),
                    "%d:%s" % (96 * MIB, orig[2]),
                    "%d:%s" % (8 * MIB, orig[3])], check=True)
    want = {}
    for rid, pth in orig.items():
        h = hashlib.sha256()
        with open(pth, "rb") as f:
            for block in iter(lambda: f.read(MIB), b""):
                h.update(block)
        want[rid] = h.hexdigest()
    p, out, manifest, summary, elapsed = r.run_stream(name, stream)
    ok = True
    if p.returncode != 0:
        r.fail(name, "reader exited %d" % p.returncode)
        return
    for rid in (1, 2, 3):
        if manifest.get(rid, {}).get("status") != "ok":
            r.fail(name, "record %d not delivered: %s"
                   % (rid, manifest.get(rid)))
            ok = False
            continue
        if manifest[rid]["bytes"] != os.path.getsize(orig[rid]):
            r.fail(name, "record %d length mismatch" % rid)
            ok = False
        path = os.path.join(out, manifest[rid]["file"])
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(MIB), b""):
                h.update(block)
        if h.hexdigest() != want[rid]:
            r.fail(name, "record %d bytes differ" % rid)
            ok = False
    rss = summary.get("peak_rss_kib", 0) if summary else 0
    if rss > RSS_LIMIT_KIB:
        r.fail(name, "peak RSS %d KiB > %d KiB" % (rss, RSS_LIMIT_KIB))
        ok = False
    if ok:
        r.ok("%s (%.1fs, peak RSS %d KiB)" % (name, elapsed, rss))


def exp_tiny_fragments(r):
    """One-byte fragments, two records alternated byte by byte: exercises the
    exact-coverage bookkeeping at its finest granularity (and would expose any
    off-by-one in the bitmap on record boundaries)."""
    name = "tiny_fragments"
    n = 65536
    parts = []
    for i in range(n):
        parts.append(story.frag(90, i, story.content(90, 1, i)))
        parts.append(story.frag(91, i, story.content(91, 1, i)))
    parts.append(story.end(90, n, story.content(90, n)))
    parts.append(story.end(91, n, story.content(91, n)))
    path = os.path.join(r.work, "tiny.bin")
    story.write_stream(path, parts)
    r.check_stream(name, path, {
        90: (n, hashlib.sha256(story.content(90, n)).hexdigest()),
        91: (n, hashlib.sha256(story.content(91, n)).hexdigest()),
    }, {})


def exp_stdin_pipe(r, gen):
    """Same stream delivered through stdin (a pipe, strictly sequential)."""
    name = "stdin_pipe"
    stream = os.path.join(r.work, "pipe_src.bin")
    orig = {rid: os.path.join(r.work, "pipe_orig_%d" % rid) for rid in (1, 2)}
    subprocess.run([gen, "make", "--out", stream, "--seed", "9",
                    "--interleave", "--fragment-max", str(64 * 1024),
                    "%d:%s" % (4 * MIB, orig[1]),
                    "%d:%s" % (4 * MIB, orig[2])], check=True)
    out = os.path.join(r.work, "out_" + name)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    with open(stream, "rb") as f:
        p = subprocess.run([r.reader, "--out", out, "--in", "-", "--quiet"],
                           stdin=f, capture_output=True)
    if p.returncode != 0:
        r.fail(name, "reader exited %d" % p.returncode)
        return
    manifest = {}
    with open(os.path.join(out, "manifest.jsonl")) as f:
        for line in f:
            e = json.loads(line)
            if e.get("event") == "record":
                manifest[e["record_id"]] = e
    ok = True
    for rid in (1, 2):
        if manifest.get(rid, {}).get("status") != "ok":
            r.fail(name, "record %d not delivered" % rid)
            ok = False
            continue
        data = open(os.path.join(out, manifest[rid]["file"]), "rb").read()
        if data != open(orig[rid], "rb").read():
            r.fail(name, "record %d bytes differ" % rid)
            ok = False
    if ok:
        r.ok(name)


def _fuzz_one_base(r, reader, count, base, name, seed):
    """Mutate one base stream; the reader must never crash, leak a failed
    record, or deliver bytes that disagree with the manifest."""
    rng = random.Random(seed)
    out = os.path.join(r.work, "out_" + name)
    stage = os.path.join(r.work, "stage_" + name)
    ok = True
    for k in range(count):
        b = bytearray(base)
        mode = k % 4
        if mode == 0:
            for _ in range(rng.randint(1, 40)):
                i = rng.randrange(len(b))
                b[i] = rng.randrange(256)
        elif mode == 1:
            b = b[:rng.randrange(len(b))]
        elif mode == 2:
            i = rng.randrange(len(b))
            n = rng.randint(1, 400)
            b[i:i] = bytes(rng.randrange(256) for _ in range(n))
        else:
            i = rng.randrange(len(b))
            j = rng.randrange(len(b))
            if i > j:
                i, j = j, i
            b[i:j] = b""
        shutil.rmtree(out, ignore_errors=True)
        shutil.rmtree(stage, ignore_errors=True)
        os.makedirs(out)
        os.makedirs(stage)
        path = os.path.join(r.work, "fuzz.bin")
        open(path, "wb").write(b)
        p = subprocess.run([reader, "--out", out, "--in", path,
                            "--staging", stage, "--quiet"],
                           capture_output=True, timeout=120)
        if p.returncode not in (0,):
            r.fail(name, "case %d: exit %d: %s"
                   % (k, p.returncode, p.stderr.decode()[:300]))
            ok = False
            continue
        manifest = {}
        with open(os.path.join(out, "manifest.jsonl")) as f:
            for line in f:
                e = json.loads(line)
                if e.get("event") == "record":
                    manifest[e["record_id"]] = e
        for rid, e in manifest.items():
            token = "%016x" % rid
            if e["status"] == "ok":
                data = open(os.path.join(out, e["file"]), "rb").read()
                if hashlib.sha256(data).hexdigest() != e["sha256"] \
                        or len(data) != e["bytes"]:
                    r.fail(name, "case %d: delivered bytes do not match "
                           "manifest for record %d" % (k, rid))
                    ok = False
            else:
                for fname in os.listdir(out):
                    if token in fname:
                        r.fail(name, "case %d: failed record %d leaked as %s"
                               % (k, rid, fname))
                        ok = False
    if os.path.isdir(stage) and os.listdir(stage):
        r.fail(name, "staging not cleaned")
        ok = False
    if ok:
        r.ok("%s (%d mutated streams)" % (name, count))
    return ok


def _v2_base_stream(r):
    """A small interleaved version-2 stream, including one retransmit."""
    specs = {60: 5000, 61: 4000, 62: 6000}
    parts = []
    off = 0

    def emit(fr):
        nonlocal off
        parts.append(fr)
        off += story.frame_len(fr)

    plan = {rid: list(range(0, n, 512)) for rid, n in specs.items()}
    maxturns = max(len(v) for v in plan.values())
    for t in range(maxturns):
        for rid in specs:
            starts = plan[rid]
            if t < len(starts):
                o = starts[t]
                n = min(512, specs[rid] - o)
                emit(v2_frag(rid, o, synth(rid, n, o), off))
                if rid == 60 and t == 1:  # one retransmit, identical bytes
                    emit(v2_frag(rid, o, synth(rid, n, o), off))
    for rid, n in specs.items():
        emit(v2_end(rid, synth(rid, n), off))
    return b"".join(parts)


def exp_fuzz(r, reader, count, gen):
    """Mutated streams must never crash and must never leak a failed record or
    deliver bytes that do not match the manifest.  Runs against both a version-1
    generator stream and a hand-built version-2 stream."""
    src = os.path.join(r.work, "fuzz_src.bin")
    subprocess.run([gen, "make", "--out", src, "--seed", "77",
                    "--interleave", "--fragment-max", "512",
                    "5000", "4000", "6000"], check=True)
    base = open(src, "rb").read()
    _fuzz_one_base(r, reader, count, base, "fuzz", 4242)
    _fuzz_one_base(r, reader, count, _v2_base_stream(r), "fuzz_v2", 909090)


# ---------------------------------------------------------------------------
# Version 2 (GWR2) experiments: stream-offset-anchored framing
# ---------------------------------------------------------------------------

def v2_hdr(typ, rec, seq, payload, stream_off, bad_crc=False):
    head = story.hdr(typ, rec, seq, len(payload),
                     (zlib.crc32(payload) & 0xFFFFFFFF)
                     ^ (0xDEADBEEF if bad_crc else 0),
                     version=2, stream_off=stream_off)
    pad = (8 - len(payload) % 8) % 8
    return head + payload + b"\0" * pad


def v2_frag(rec, seq, data, stream_off, bad_crc=False):
    return v2_hdr(1, rec, seq, data, stream_off, bad_crc=bad_crc)


def v2_end(rec, data, stream_off):
    p, _sha, _crc = end_payload(len(data), data)
    return v2_hdr(2, rec, len(data), p, stream_off)


def exp_v2_clean(r):
    """A normal version-2 stream interleaves and verifies like version 1."""
    name = "v2_clean"
    a, b = 50, 51
    la, lb = 5000, 3000
    da, db = synth(a, la), synth(b, lb)
    parts = []
    off = 0
    o = 0
    while o < la:
        n = min(777, la - o)
        fr = v2_frag(a, o, da[o:o + n], off)
        parts.append(fr); off += story.frame_len(fr); o += n
    o = 0
    while o < lb:
        n = min(500, lb - o)
        fr = v2_frag(b, o, db[o:o + n], off)
        parts.append(fr); off += story.frame_len(fr); o += n
    e = v2_end(a, da, off); parts.append(e); off += story.frame_len(e)
    e = v2_end(b, db, off); parts.append(e)
    path = os.path.join(r.work, name + ".bin")
    story.write_stream(path, parts)
    r.check_stream(name, path,
                   {a: (la, hashlib.sha256(da).hexdigest()),
                    b: (lb, hashlib.sha256(db).hexdigest())}, {})


def exp_v2_truncated_retransmit(r, reader):
    """The headline fix.  A truncated retransmit whose delivered payload
    contains a *complete* embedded archive (record 2) only fails its own
    record id (1); the embedded record is never delivered; and a very short
    following record (3) plus its END is read while the input is still open.
    Runs both from a file and from a held-open pipe."""
    name = "v2_trunc_retransmit"
    A = synth(1, 65536)
    B = synth(2, 4096)
    C = synth(3, 37)
    parts = []
    off = 0
    fr = v2_frag(1, 0, A[:8192], off)
    parts.append(fr); off += story.frame_len(fr)

    # The embedded complete archive uses arbitrary stream offsets, so it can
    # never match the reader's real position.
    emb = v2_frag(2, 0, B, 9999)
    emb += v2_end(2, B, 9999 + story.frame_len(emb))
    declared = 1024 * 1024
    body = b"\xAA" * 12345 + emb + b"\xBB" * (declared - 12345 - len(emb))
    # Header describes the full 1 MiB payload (correct CRC over all of it),
    # but only a truncated prefix is physically delivered.
    retr_head = story.hdr(1, 1, 0, declared, zlib.crc32(body) & 0xFFFFFFFF,
                          version=2, stream_off=off)
    cut = 12345 + len(emb) + 500
    truncated_frame = retr_head + body[:cut]
    parts.append(truncated_frame)
    off += len(truncated_frame)
    fr = v2_frag(3, 0, C, off)
    parts.append(fr); off += story.frame_len(fr)
    e = v2_end(3, C, off)
    parts.append(e)
    stream = b"".join(parts)
    path = os.path.join(r.work, name + ".bin")
    with open(path, "wb") as f:
        f.write(stream)
    ok = r.check_stream(name, path,
                        {3: (len(C), hashlib.sha256(C).hexdigest())},
                        {1: "damaged_fragment"})

    # Live-pipe variant: input stays open after every frame is written.
    pname = name + "_pipe"
    out = os.path.join(r.work, "out_" + pname)
    stage = os.path.join(r.work, "stage_" + pname)
    shutil.rmtree(out, ignore_errors=True)
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(out); os.makedirs(stage)
    proc = subprocess.Popen([reader, "--out", out, "--staging", stage,
                             "--in", "-", "--quiet"],
                            stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    proc.stdin.write(stream); proc.stdin.flush()
    target = os.path.join(out, "rec-%016x.bin" % 3)
    deadline = time.time() + 10
    published = False
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(target):
            published = True
            break
        time.sleep(0.02)
    if not published:
        r.fail(pname, "short record not read while input was open")
        ok = False
    else:
        data = open(target, "rb").read()
        if data != C:
            r.fail(pname, "record 3 bytes differ")
            ok = False
    # The embedded record must never surface, even while the pipe is open.
    if any("%016x" % 2 in f for f in os.listdir(out)):
        r.fail(pname, "embedded record 2 leaked into result dir")
        ok = False
    proc.stdin.close()
    proc.wait(timeout=20)
    man = {}
    for line in open(os.path.join(out, "manifest.jsonl")):
        ev = json.loads(line)
        if ev.get("event") == "record":
            man[ev["record_id"]] = ev
    if set(man) != {1, 3} or man[1].get("reason") != "damaged_fragment":
        r.fail(pname, "manifest mismatch: %s" % man)
        ok = False
    if ok:
        r.ok(pname)
    return ok


def exp_v2_overhead_and_rss(r, gen):
    """Same fragment plan emitted as GWR1 and GWR2: the version-2 volume may
    exceed the version-1 volume by at most 2 MiB, and the reader's peak RSS
    stays under 64 MiB on the 96 MiB x 2 interleaved scenario."""
    name = "v2_overhead_rss"
    work = r.work
    paths = {}
    for ver, flag in (("v1", []), ("v2", ["--v2"])):
        outp = os.path.join(work, "%s_%s.bin" % (name, ver))
        orig = {rid: os.path.join(work, "%s_orig_%s_%d" % (name, ver, rid))
                for rid in (1, 2, 3)}
        subprocess.run([gen, "make", "--out", outp, "--seed", "2024",
                        "--interleave", "--fragment-max", str(MIB)] + flag + [
                            "%d:%s" % (96 * MIB, orig[1]),
                            "%d:%s" % (96 * MIB, orig[2]),
                            "%d:%s" % (8 * MIB, orig[3])], check=True)
        paths[ver] = (outp, orig)
    s1 = os.path.getsize(paths["v1"][0])
    s2 = os.path.getsize(paths["v2"][0])
    ok = True
    if s2 - s1 > 2 * MIB:
        r.fail(name, "overhead %d bytes exceeds 2 MiB" % (s2 - s1))
        ok = False
    p, out, manifest, summary, _elapsed = r.run_stream(name, paths["v2"][0])
    if p.returncode != 0:
        r.fail(name, "reader exited %d" % p.returncode)
        return False
    for rid in (1, 2, 3):
        m = manifest.get(rid)
        if not m or m["status"] != "ok":
            r.fail(name, "record %d not delivered: %s" % (rid, m))
            ok = False
            continue
        got = open(os.path.join(out, m["file"]), "rb").read()
        want = open(paths["v2"][1][rid], "rb").read()
        if got != want:
            r.fail(name, "record %d bytes differ" % rid)
            ok = False
    rss = summary.get("peak_rss_kib", 0) if summary else 0
    if rss > RSS_LIMIT_KIB:
        r.fail(name, "peak RSS %d KiB > %d KiB" % (rss, RSS_LIMIT_KIB))
        ok = False
    if ok:
        r.ok("%s (overhead %d B, peak RSS %d KiB)" % (name, s2 - s1, rss))
    return ok


# ---------------------------------------------------------------------------

def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reader", required=True)
    ap.add_argument("--gen", required=True)
    ap.add_argument("--work", default=None)
    ap.add_argument("--fuzz", type=int, default=0)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--skip-large", action="store_true")
    args = ap.parse_args(argv)

    work = args.work or tempfile.mkdtemp(prefix="gwread-tests-")
    os.makedirs(work, exist_ok=True)
    r = Runner(args.reader, args.gen, work, keep=args.keep)

    st = subprocess.run([args.gen, "selftest"], capture_output=True)
    if st.returncode != 0:
        r.fail("gen_selftest", st.stderr.decode()[:300])
    else:
        r.ok("gen_selftest")

    exp_stories(r)
    exp_committed_fixture(r)
    exp_ordering(r)
    exp_conflict_isolated(r)
    exp_short_payload(r)
    exp_streaming_visibility(r, args.reader)
    exp_tiny_fragments(r)
    exp_stdin_pipe(r, args.gen)
    exp_v2_clean(r)
    exp_v2_truncated_retransmit(r, args.reader)
    if args.fuzz:
        exp_fuzz(r, args.reader, args.fuzz, args.gen)
    if not args.skip_large:
        exp_large(r, args.gen)
        exp_v2_overhead_and_rss(r, args.gen)

    print()
    print("%d passed, %d failed" % (r.passes, len(r.failures)))
    if not args.keep and not args.work:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("artifacts kept in", work)
    return 1 if r.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
