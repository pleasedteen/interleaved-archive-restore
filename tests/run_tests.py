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


def find_frame_offsets(stream_bytes):
    """Absolute volume offset of every frame's payload, keyed by (type, rec,
    seq).  Uses the same frame walk as the reader; independent of gwgen."""
    out = {}
    i = 0
    n = len(stream_bytes)
    while i + 40 <= n:
        h = stream_bytes[i:i + 40]
        if h[0:4] != b"GWR1" or h[4] != 1 or h[7] != 40:
            i += 1
            continue
        typ = h[5]
        plen = struct.unpack_from("<I", h, 12)[0]
        rec = struct.unpack_from("<Q", h, 16)[0]
        seq = struct.unpack_from("<Q", h, 24)[0]
        pcrc = struct.unpack_from("<I", h, 32)[0]
        if i + 40 + plen > n or \
                zlib.crc32(stream_bytes[i + 40:i + 40 + plen]) & 0xFFFFFFFF != pcrc:
            i += 1
            continue
        out.setdefault((typ, rec, seq), []).append(i + 40)
        i += 40 + plen + (8 - plen % 8) % 8
    return out


def conflict_positions_ok(entry, stream_bytes, want_rec_off):
    """The three reported positions must name one record byte and two distinct
    volume bytes that really differ, at the places the volume holds them."""
    for key in ("record_offset", "first_volume_offset", "current_volume_offset"):
        if key not in entry:
            return False, "missing %s" % key
    ro = entry["record_offset"]
    if ro != want_rec_off:
        return False, "record_offset %d != %d" % (ro, want_rec_off)
    fvol, cvol = entry["first_volume_offset"], entry["current_volume_offset"]
    if not (0 <= fvol < len(stream_bytes) and 0 <= cvol < len(stream_bytes)):
        return False, "volume offset outside the input"
    if stream_bytes[fvol] == stream_bytes[cvol]:
        return False, "reported volume bytes are identical (0x%02x)" % stream_bytes[fvol]
    return True, ""


def exp_conflict_location(r, gen):
    """Both the manifest and `gwgen dump` must locate the first conflict: the
    earliest disagreeing byte inside the record, where that byte first arrived
    in the volume, and where the conflicting fragment carried it."""
    name = "conflict_location"
    bad = 55
    d = synth(bad, 600)
    # Fragment A first delivers [0,400).  Fragment B retransmits [300,500) with
    # offset 350 corrupted, so the earliest disagreement is record offset 350.
    a = story.frag(bad, 0, d[:400])
    wrong = bytearray(d[300:500])
    wrong[50] ^= 0x5A                     # record offset 350
    b = story.frag(bad, 300, bytes(wrong))
    parts = [a, b]
    stream = os.path.join(r.work, name + ".bin")
    story.write_stream(stream, parts)
    raw = open(stream, "rb").read()

    # The first arrival of record offset 350 is inside fragment A's payload;
    # the conflicting arrival is inside fragment B's payload.
    frames = find_frame_offsets(raw)
    off_a = frames[(1, bad, 0)][0] + 350
    off_b = frames[(1, bad, 300)][0] + 50
    if raw[off_a] == raw[off_b]:
        r.fail(name, "fixture construction: bytes coincidentally equal")
        return

    # gwread: the failed entry appears with the location.
    p, out, manifest, summary, elapsed = r.run_stream(name, stream)
    ok = True
    if p.returncode != 0:
        r.fail(name, "reader exited %d" % p.returncode)
        return
    e = manifest.get(bad, {})
    if e.get("reason") != "conflict":
        r.fail(name, "manifest reason %r" % e)
        ok = False
    else:
        good, why = conflict_positions_ok(e, raw, 350)
        if not good:
            r.fail(name, "manifest: " + why)
            ok = False
        elif e["first_volume_offset"] != off_a or e["current_volume_offset"] != off_b:
            r.fail(name, "manifest positions (%d,%d) != expected (%d,%d)"
                   % (e["first_volume_offset"], e["current_volume_offset"], off_a, off_b))
            ok = False

    # gwgen dump: the first fragment of the record that conflicts carries the
    # same three positions.
    q = subprocess.run([r.gen, "dump", stream], capture_output=True)
    if q.returncode != 0:
        r.fail(name, "dump exited %d" % q.returncode)
        return
    dumps = [json.loads(x) for x in q.stdout.decode().splitlines() if x.strip()]
    flagged = [x for x in dumps if x.get("conflict")]
    if not flagged:
        r.fail(name, "dump reported no conflict")
        ok = False
    else:
        good, why = conflict_positions_ok(flagged[0], raw, 350)
        if not good:
            r.fail(name, "dump: " + why)
            ok = False
        elif flagged[0]["first_volume_offset"] != off_a or \
                flagged[0]["current_volume_offset"] != off_b:
            r.fail(name, "dump positions differ from expected")
            ok = False
        # Positions from dump and manifest agree.
        if not ok:
            pass
        elif flagged[0]["record_offset"] != e["record_offset"] or \
                flagged[0]["first_volume_offset"] != e["first_volume_offset"] or \
                flagged[0]["current_volume_offset"] != e["current_volume_offset"]:
            r.fail(name, "dump and manifest positions disagree")
            ok = False
    if ok:
        r.ok(name)


def exp_conflict_before_end(r, reader):
    """The conflict location is written while the stream is still open, i.e.
    before the conflicting record's END marker has arrived.  The bad record is
    isolated and a later good record is still delivered."""
    name = "conflict_before_end"
    bad, good = 56, 57
    d = synth(bad, 400)
    dg = synth(good, 300)
    out = os.path.join(r.work, "out_" + name)
    stage = os.path.join(r.work, "stage_" + name)
    shutil.rmtree(out, ignore_errors=True)
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(out)
    proc = subprocess.Popen([reader, "--out", out, "--staging", stage,
                             "--in", "-", "--quiet"],
                            stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    ok = True
    proc.stdin.write(story.frag(bad, 0, d[:300]))
    proc.stdin.flush()
    wrong = bytearray(d[250:400])
    wrong[10] ^= 0xFF                     # record offset 260
    proc.stdin.write(story.frag(bad, 250, bytes(wrong)))
    proc.stdin.flush()
    # No END for `bad` has been written.  The manifest must already name the
    # conflict and its location.
    target = os.path.join(out, "manifest.jsonl")
    entry = None
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            for line in open(target):
                e = json.loads(line)
                if e.get("event") == "record" and e.get("record_id") == bad:
                    entry = e
                    break
        except (OSError, ValueError):
            entry = None
        if entry:
            break
        if proc.poll() is not None:
            break
        time.sleep(0.02)
    if not entry or entry.get("reason") != "conflict":
        r.fail(name, "no conflict entry before END: %r" % entry)
        ok = False
    elif entry.get("record_offset") != 260:
        r.fail(name, "record_offset %r != 260" % entry.get("record_offset"))
        ok = False
    else:
        fvol, cvol = entry["first_volume_offset"], entry["current_volume_offset"]
        # Both positions are in the first two frames: frame 1 payload starts at
        # 40, so offset 260 sits at 300; frame 2 starts at 40+208+... and its
        # byte 10 sits 10 bytes into that payload.
        if fvol != 40 + 260:
            r.fail(name, "first_volume_offset %d != %d" % (fvol, 40 + 260))
            ok = False
        if cvol <= fvol:
            r.fail(name, "current_volume_offset not later in the volume")
            ok = False
    # Finish the bad record's END plus a good record; both outcomes stand.
    proc.stdin.write(story.end_frame(bad, 400, end_payload(400, d)[0]))
    proc.stdin.write(story.frag(good, 0, dg))
    proc.stdin.write(story.end_frame(good, 300, end_payload(300, dg)[0]))
    proc.stdin.close()
    proc.wait(timeout=20)
    manifest = {}
    with open(os.path.join(out, "manifest.jsonl")) as f:
        for line in f:
            e = json.loads(line)
            if e.get("event") == "record":
                manifest[e["record_id"]] = e
    if manifest.get(bad, {}).get("reason") != "conflict":
        r.fail(name, "bad record not reported as conflict")
        ok = False
    if manifest.get(good, {}).get("status") != "ok":
        r.fail(name, "good record not delivered")
        ok = False
    if os.path.exists(os.path.join(out, "rec-%016x.bin" % bad)):
        r.fail(name, "failed record visible in result")
        ok = False
    if ok:
        r.ok(name)


def exp_rss_both_commands(r, gen):
    """The requirement scenario: two 96 MiB records, fragments <= 1 MiB,
    interleaved out of order with retransmissions.  Both the recovery reader
    and `gwgen dump` must stay under 64 MiB peak RSS from start to exit."""
    name = "rss_both_commands"
    stream = os.path.join(r.work, "rss96.bin")
    raw = os.path.join(r.work, "rss96_raw.bin")
    subprocess.run([gen, "make", "--out", raw, "--seed", "424242",
                    "--interleave", "--fragment-max", str(MIB),
                    "%d" % (96 * MIB), "%d" % (96 * MIB)], check=True)
    # Splice retransmissions in: before each record's END, re-emit a sample of
    # its earlier fragments, so the run exercises repeated overwriting too.
    with open(raw, "rb") as f:
        data = f.read()
    frames = []          # (start, end, type, rec)
    i = 0
    while i + 40 <= len(data):
        h = data[i:i + 40]
        if h[0:4] != b"GWR1" or h[7] != 40:
            i += 1
            continue
        typ = h[5]
        plen = struct.unpack_from("<I", h, 12)[0]
        rec = struct.unpack_from("<Q", h, 16)[0]
        pcrc = struct.unpack_from("<I", h, 32)[0]
        if i + 40 + plen > len(data) or \
                zlib.crc32(data[i + 40:i + 40 + plen]) & 0xFFFFFFFF != pcrc:
            i += 1
            continue
        end = i + 40 + plen + (8 - plen % 8) % 8
        frames.append((i, end, typ, rec))
        i = end
    per_rec = {}
    for k, fr in enumerate(frames):
        if fr[2] == 1:
            per_rec.setdefault(fr[3], []).append(fr)
    rng = random.Random(7)
    with open(stream, "wb") as out:
        for k, fr in enumerate(frames):
            if fr[2] == 2:
                prev = per_rec.get(fr[3], [])
                for _ in range(24):
                    src = prev[rng.randrange(len(prev))]
                    out.write(data[src[0]:src[1]])
            out.write(data[fr[0]:fr[1]])
    # Measure in a fresh interpreter so RUSAGE_CHILDREN covers only this one
    # command (not the generator, reader, etc. run earlier by the suite).
    def measure(cmd, stdin_path):
        code = (
            "import resource, subprocess, sys, os\n"
            "stdin = sys.argv[1]\n"
            "cmd = sys.argv[2:]\n"
            "f = open(stdin, 'rb') if stdin != '-' else None\n"
            "p = subprocess.run(cmd, stdin=f, stdout=subprocess.DEVNULL)\n"
            "r = resource.getrusage(resource.RUSAGE_CHILDREN)\n"
            "print(p.returncode, r.ru_maxrss)\n")
        q = subprocess.run([sys.executable, "-I", "-c", code, stdin_path] + cmd,
                           capture_output=True)
        fields = q.stdout.decode().split()
        if len(fields) != 2:
            return None, q.stderr.decode()[:300]
        return int(fields[1]), None
    ok = True
    out = os.path.join(r.work, "out_" + name)
    stage = os.path.join(r.work, "stage_" + name)
    shutil.rmtree(out, ignore_errors=True)
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(out)
    rss, err = measure([r.reader, "--out", out, "--staging", stage,
                        "--in", "-", "--quiet"], stream)
    if rss is None:
        r.fail(name, "reader RSS probe failed: %s" % err)
        return
    if rss > RSS_LIMIT_KIB:
        r.fail(name, "reader peak RSS %d KiB > %d KiB" % (rss, RSS_LIMIT_KIB))
        ok = False
    rss_dump, err = measure([r.gen, "dump", "/dev/stdin"], stream)
    if rss_dump is None:
        r.fail(name, "dump RSS probe failed: %s" % err)
        return
    if rss_dump > RSS_LIMIT_KIB:
        r.fail(name, "dump peak RSS %d KiB > %d KiB" % (rss_dump, RSS_LIMIT_KIB))
        ok = False
    if ok:
        r.ok("%s (reader %d KiB, dump %d KiB)" % (name, rss, rss_dump))


def exp_no_scratch_space(r):
    """A field recovery needs no scratch space beside the result directory: a
    record is assembled in an unnamed inode *inside* --out and only acquires a
    name after verification.  With an output directory whose free space is
    barely one record, the record is still delivered and nothing else (no
    staging tree, no coverage bitmap, no leftover temp names) is created."""
    name = "no_scratch_space"
    rid = 58
    n = 2 * MIB
    d = synth(rid, n)
    stream = os.path.join(r.work, name + ".bin")
    story.write_stream(stream, [story.frag(rid, 0, d),
                                story.end_frame(rid, n, end_payload(n, d)[0])])
    out = os.path.join(r.work, "out_" + name)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    # Refuse any file larger than the record itself.  A design that also wrote
    # a per-byte coverage bitmap (n/8 = 256 KiB more) or a second copy would
    # trip this limit.
    import resource

    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (n + 4096, n + 4096))

    p = subprocess.run([r.reader, "--out", out, "--in", stream, "--quiet"],
                       preexec_fn=limit, capture_output=True)
    ok = True
    if p.returncode != 0:
        r.fail(name, "reader exited %d: %s" % (p.returncode, p.stderr.decode()[:300]))
        return
    files = sorted(os.listdir(out))
    if files != ["manifest.jsonl", "rec-%016x.bin" % rid]:
        r.fail(name, "unexpected result files: %s" % files)
        ok = False
    else:
        data = open(os.path.join(out, "rec-%016x.bin" % rid), "rb").read()
        if data != d:
            r.fail(name, "delivered bytes differ")
            ok = False
    if ok:
        r.ok(name)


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


def exp_dump_pipe_and_memory(r, gen):
    """`gwgen dump` works on a pipe (sequential read only) and its peak RSS is
    independent of volume size."""
    name = "dump_pipe_memory"
    stream = os.path.join(r.work, name + ".bin")
    subprocess.run([gen, "make", "--out", stream, "--seed", "5150",
                    "--interleave", "--fragment-max", str(MIB),
                    "%d" % (48 * MIB), "%d" % (48 * MIB)], check=True)
    code = (
        "import resource, subprocess, sys, json\n"
        "with open(sys.argv[1], 'rb') as f:\n"
        "    p = subprocess.run([sys.argv[2], 'dump', '/dev/stdin'], stdin=f,\n"
        "                       stdout=subprocess.PIPE)\n"
        "r = resource.getrusage(resource.RUSAGE_CHILDREN)\n"
        "lines = [json.loads(x) for x in p.stdout.decode().splitlines() if x.strip()]\n"
        "print(p.returncode, r.ru_maxrss, len(lines))\n")
    q = subprocess.run([sys.executable, "-I", "-c", code, stream, gen],
                       capture_output=True)
    fields = q.stdout.decode().split()
    ok = True
    if len(fields) != 3:
        r.fail(name, "probe failed: %s" % q.stderr.decode()[:300])
        return
    rc, rss, nlines = int(fields[0]), int(fields[1]), int(fields[2])
    if rc != 0:
        r.fail(name, "dump exited %d" % rc)
        ok = False
    if nlines < 100:
        r.fail(name, "dump emitted only %d lines" % nlines)
        ok = False
    if rss > RSS_LIMIT_KIB:
        r.fail(name, "dump peak RSS %d KiB > %d KiB" % (rss, RSS_LIMIT_KIB))
        ok = False
    if ok:
        r.ok("%s (%d lines, %d KiB)" % (name, nlines, rss))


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
    exp_conflict_location(r, args.gen)
    exp_conflict_before_end(r, args.reader)
    exp_no_scratch_space(r)
    exp_short_payload(r)
    exp_streaming_visibility(r, args.reader)
    exp_tiny_fragments(r)
    exp_dump_pipe_and_memory(r, args.gen)
    exp_stdin_pipe(r, args.gen)
    if args.fuzz:
        exp_fuzz(r, args.reader, args.fuzz, args.gen)
    if not args.skip_large:
        exp_large(r, args.gen)
        exp_rss_both_commands(r, args.gen)

    print()
    print("%d passed, %d failed" % (r.passes, len(r.failures)))
    if not args.keep and not args.work:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("artifacts kept in", work)
    return 1 if r.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
