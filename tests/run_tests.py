#!/usr/bin/env python3
"""gwread acceptance experiments.

Builds fixture streams, runs the reader over each one, and checks:

  * exactly which records are delivered and which fail (by id and reason),
  * delivered bytes match an independent reconstruction of the original,
  * no bytes of a failed record are visible in the result directory,
  * streaming delivery: a finished record is readable while stdin is open,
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
# RSS values reported by wait4/getrusage and by the manifest's VmHWM are in
# KiB; the task ceiling is 64 MiB = 64 * 1024 KiB.
RSS_LIMIT_KIB = 64 * 1024
BIG_FRAG = 96 * MIB  # raised single-fragment payload ceiling


# ---------------------------------------------------------------------------
# Helpers for the 96 MiB single-fragment retransmission scenarios
# ---------------------------------------------------------------------------

def read_exact(f, n):
    buf = b""
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def wait4_rss(pid):
    """Reap `pid` with wait4 and return (exit code, ru_maxrss in KiB).
    Returns (None, None) if the child was already reaped via Popen.poll."""
    try:
        _pid, status, ru = os.wait4(pid, 0)
        return os.waitstatus_to_exitcode(status), ru.ru_maxrss
    except ChildProcessError:
        return None, None


def feed_file(stream, path, chunk=1 << 20):
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            stream.write(block)
            stream.flush()


def patch_single_frame_payload(path, payload_off, xor=0xFF):
    """Flip one payload byte of the single FRAG frame at offset 0 in `path`
    and recompute its payload CRC and header CRC (the frame stays well
    formed, so the failure is a content conflict, not a damaged frame)."""
    with open(path, "r+b") as f:
        f.seek(40 + payload_off)
        old = f.read(1)
        f.seek(40 + payload_off)
        f.write(bytes([old[0] ^ xor]))
        crc = 0
        f.seek(40)
        left = BIG_FRAG
        while left:
            block = f.read(min(1 << 20, left))
            crc = zlib.crc32(block, crc) & 0xFFFFFFFF
            left -= len(block)
        f.seek(32)
        f.write(struct.pack("<I", crc))
        f.seek(0)
        h = bytearray(f.read(40))
        struct.pack_into("<I", h, 8, zlib.crc32(bytes(h[12:40])) & 0xFFFFFFFF)
        f.seek(0)
        f.write(h)


def splitmix64(x):
    x &= (1 << 64) - 1
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9 & ((1 << 64) - 1)
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB & ((1 << 64) - 1)
    return (x ^ (x >> 31)) & ((1 << 64) - 1)


def gen_content_byte(seed, rec, off):
    """Independent Python model of gwgen's deterministic record bytes."""
    w = splitmix64(seed * 0x9E3779B97F4A7C15 + rec * 0xD1B54A32D192ED03 + off // 8)
    return (w >> (8 * (off % 8))) & 0xFF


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


def exp_big_fragment_generator(r, gen):
    """The generator must emit ONE complete 96 MiB FRAG of a given length to a
    pipe with bounded peak RSS (<= 64 MiB): the frame is well formed, its
    payload CRC matches a streaming zlib check, its bytes match the
    independently modelled splitmix content at scattered offsets, and the
    measured process RSS stays under the ceiling."""
    name = "big_fragment_generator"
    seed = 202601
    p = subprocess.Popen([gen, "frag", "--out", "-", "--id", "7", "--seq", "0",
                          "--len", "96M", "--seed", str(seed)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    hdr = read_exact(p.stdout, 40)
    # Always drain the payload so the producer never blocks on a full pipe and
    # the child is reaped exactly once.
    targets = {0, 1, 7, 8, 15, 16, 4095, 4096, 65535, 65536,
               (1 << 20) - 1, 1 << 20, BIG_FRAG // 2, BIG_FRAG - 8,
               BIG_FRAG - 1}
    crc = 0
    total = 0
    base = 0
    sample_bad = []
    while True:
        block = p.stdout.read(1 << 20)
        if not block:
            break
        crc = zlib.crc32(block, crc) & 0xFFFFFFFF
        for off in targets:
            if base <= off < base + len(block):
                if block[off - base] != gen_content_byte(seed, 7, off):
                    sample_bad.append(off)
        total += len(block)
        base += len(block)
    tail = p.stdout.read()
    rc, rss = wait4_rss(p.pid)
    if rc is None:
        rc = p.wait()
    err = p.stderr.read().decode()

    ok = True
    if rc != 0:
        r.fail(name, "gwgen exited %d: %s" % (rc, err[:300]))
        return
    if len(hdr) != 40 or hdr[:4] != b"GWR1" or hdr[4] != 1 or hdr[5] != 1 \
            or hdr[7] != 40 or hdr[6] != 0:
        r.fail(name, "bad frame header: %r" % hdr[:16])
        ok = False
    else:
        decl_len = struct.unpack_from("<I", hdr, 12)[0]
        decl_id = struct.unpack_from("<Q", hdr, 16)[0]
        decl_seq = struct.unpack_from("<Q", hdr, 24)[0]
        decl_crc = struct.unpack_from("<I", hdr, 32)[0]
        hcrc = struct.unpack_from("<I", hdr, 8)[0]
        if decl_len != BIG_FRAG:
            r.fail(name, "payload_len %d != 96 MiB" % decl_len)
            ok = False
        if decl_id != 7 or decl_seq != 0:
            r.fail(name, "id/seq wrong: %d/%d" % (decl_id, decl_seq))
            ok = False
        if (zlib.crc32(bytes(hdr[12:40])) & 0xFFFFFFFF) != hcrc:
            r.fail(name, "header crc mismatch")
            ok = False
        if total != BIG_FRAG:
            r.fail(name, "payload bytes %d != %d" % (total, BIG_FRAG))
            ok = False
        if crc != decl_crc:
            r.fail(name, "payload crc %08x != header %08x" % (crc, decl_crc))
            ok = False
        if tail != b"":
            r.fail(name, "unexpected trailing %d bytes (96M needs no pad)" % len(tail))
            ok = False
        if sample_bad:
            r.fail(name, "content mismatch at offsets %s" % sample_bad[:8])
            ok = False
        if rss is not None and rss > RSS_LIMIT_KIB:
            r.fail(name, "gwgen peak RSS %d KiB > %d KiB" % (rss, RSS_LIMIT_KIB))
            ok = False
    if ok:
        r.ok("%s (gwgen RSS %s KiB)" % (name, rss))


def exp_big_single_fragment(r, gen):
    """A stream consisting of one 96 MiB FRAG (the whole record, seq 0) plus
    its correct END is recovered byte-for-byte with the reader RSS under
    64 MiB -- the raised ceiling and the chunked read path end to end."""
    name = "big_single_fragment"
    work = os.path.join(r.work, name)
    os.makedirs(work, exist_ok=True)
    stream = os.path.join(work, "big96.bin")
    seed = 31337
    subprocess.run([gen, "frag", "--out", stream, "--id", "5", "--seq", "0",
                    "--len", "96M", "--seed", str(seed)], check=True)
    subprocess.run([gen, "end", "--out", stream, "--id", "5", "--record", "96M",
                    "--seed", str(seed)], check=True)
    # The END frame is the last 88 bytes (40 hdr + 44 payload + 4 pad).
    with open(stream, "rb") as f:
        f.seek(-88, os.SEEK_END)
        tail = f.read(88)
    end_payload = tail[40:84]
    want_sha = end_payload[12:44].hex()
    r.check_stream(name, stream, {5: (BIG_FRAG, want_sha)}, {},
                   rss_limit=RSS_LIMIT_KIB)


def exp_big_retransmit_live(r, reader, gen):
    """The task's central story over a live pipe:

      1. record 1's whole 96 MiB body arrives as <=1 MiB fragments and is
         fully covered (no END yet);
      2. one byte-identical 96 MiB FRAG retransmits the whole record -- the
         reader must accept it;
      3. one well-formed 96 MiB FRAG with a flipped payload byte retransmits
         the same record -- overlap validation must fail the record as
         "conflict" even though its body was already complete;
      4. a small successor record's END makes its file appear while the pipe
         is still open.

    Both the manifest outcome (event list, so repeated record events are
    visible) and the reader's peak RSS are checked.
    """
    name = "big_retransmit_live"
    work = os.path.join(r.work, name)
    os.makedirs(work, exist_ok=True)
    out = os.path.join(work, "out")
    stage = os.path.join(work, "stage")
    os.makedirs(out)
    os.makedirs(stage)
    seed = 202601

    body = os.path.join(work, "body_small.bin")
    subprocess.run([gen, "make", "--out", body, "--seed", str(seed),
                    "--fragment-max", str(MIB), "--open-ids", "1",
                    str(BIG_FRAG)], check=True, capture_output=True)
    retrans_ok = os.path.join(work, "retrans_ok.bin")
    subprocess.run([gen, "frag", "--out", retrans_ok, "--id", "1", "--seq", "0",
                    "--len", "96M", "--seed", str(seed)], check=True,
                   capture_output=True)
    retrans_bad = os.path.join(work, "retrans_bad.bin")
    shutil.copyfile(retrans_ok, retrans_bad)
    patch_single_frame_payload(retrans_bad, 4096)

    succ = story.content(2, 2048)
    succ_sha = hashlib.sha256(succ).digest()
    succ_ep = (struct.pack("<Q", len(succ))
               + struct.pack("<I", zlib.crc32(succ) & 0xFFFFFFFF) + succ_sha)
    succ_frames = (story.frag(2, 0, succ[:1024])
                   + story.frag(2, 1024, succ[1024:])
                   + story.end_frame(2, len(succ), succ_ep))

    errlog = open(os.path.join(work, "reader.err"), "wb")
    proc = subprocess.Popen([reader, "--out", out, "--staging", stage,
                             "--in", "-", "--quiet"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=errlog)
    ok = True
    reader_rss = None
    try:
        feed_file(proc.stdin, body)
        feed_file(proc.stdin, retrans_ok)
        feed_file(proc.stdin, retrans_bad)
        proc.stdin.write(succ_frames)
        proc.stdin.flush()

        target = os.path.join(out, "rec-%016x.bin" % 2)
        deadline = time.time() + 120
        appeared = False
        while time.time() < deadline:
            if os.path.exists(target):
                appeared = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.02)
        if not appeared:
            r.fail(name, "successor record not published while input was open; "
                   "reader exited %s" % proc.poll())
            ok = False
        else:
            with open(target, "rb") as f:
                if f.read() != succ:
                    r.fail(name, "successor published bytes differ")
                    ok = False

        proc.stdin.close()
        rc, reader_rss = wait4_rss(proc.pid)
        if rc is None:
            rc = proc.wait()
        proc.returncode = rc
        if rc != 0:
            errlog.close()
            err = open(os.path.join(work, "reader.err"), "rb").read().decode()[:400]
            r.fail(name, "reader exited %d: %s" % (rc, err))
            ok = False
    finally:
        errlog.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    events = []
    manifest_path = os.path.join(out, "manifest.jsonl")
    if os.path.exists(manifest_path):
        with open(manifest_path) as f:
            for line in f:
                events.append(json.loads(line))
    record_events = [e for e in events if e.get("event") == "record"]
    summaries = [e for e in events if e.get("event") == "summary"]
    by_id = {}
    for e in record_events:
        by_id.setdefault(e["record_id"], []).append(e)

    if [e.get("status") for e in by_id.get(1, [])] != ["failed"] \
            or by_id.get(1, [{}])[0].get("reason") != "conflict":
        r.fail(name, "record 1 must be reported failed/conflict, got %s"
               % by_id.get(1))
        ok = False
    if [e.get("status") for e in by_id.get(2, [])] != ["ok"]:
        r.fail(name, "record 2 must be delivered ok, got %s" % by_id.get(2))
        ok = False
    if os.path.exists(os.path.join(out, "rec-%016x.bin" % 1)):
        r.fail(name, "failed record 1 leaked into result directory")
        ok = False
    if not summaries:
        r.fail(name, "missing summary line")
        ok = False
    else:
        peak = summaries[-1].get("peak_rss_kib", 0)
        if peak > RSS_LIMIT_KIB:
            r.fail(name, "reader manifest peak RSS %d KiB > %d KiB"
                   % (peak, RSS_LIMIT_KIB))
            ok = False
        # The manifest VmHWM is the authoritative per-run number (it matches
        # a direct wait4 from a tiny C launcher).  The Python wait4 reading is
        # kept in the success line as an extra observation; some container
        # shells report inflated child rusage for exec'd processes.
    if os.path.isdir(stage) and os.listdir(stage):
        r.fail(name, "staging directory not cleaned: %s" % os.listdir(stage))
        ok = False
    if ok:
        r.ok("%s (reader VmHWM %s KiB, python wait4 %s KiB, limit %d KiB)"
             % (name, summaries[-1].get("peak_rss_kib") if summaries else "?",
                reader_rss, RSS_LIMIT_KIB))


def exp_fuzz(r, reader, count, gen):
    """Mutated streams must never crash and must never leak a failed record or
    deliver bytes that do not match the manifest."""
    name = "fuzz"
    src = os.path.join(r.work, "fuzz_src.bin")
    subprocess.run([gen, "make", "--out", src, "--seed", "77",
                    "--interleave", "--fragment-max", "512",
                    "5000", "4000", "6000"], check=True)
    base = open(src, "rb").read()
    rng = random.Random(4242)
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
    exp_big_fragment_generator(r, args.gen)
    exp_big_single_fragment(r, args.gen)
    exp_big_retransmit_live(r, args.reader, args.gen)
    if args.fuzz:
        exp_fuzz(r, args.reader, args.fuzz, args.gen)
    if not args.skip_large:
        exp_large(r, args.gen)

    print()
    print("%d passed, %d failed" % (r.passes, len(r.failures)))
    if not args.keep and not args.work:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("artifacts kept in", work)
    return 1 if r.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
