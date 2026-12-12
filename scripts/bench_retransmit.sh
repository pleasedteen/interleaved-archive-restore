#!/usr/bin/env bash
# Requirement scenario with the gateway fault fixed by the GWR2 format:
# two 96 MiB records in flight (<= 1 MiB fragments, interleaved, through a
# pipe that stays OPEN), a numbered retransmission for record 1 whose second
# half the gateway never sends (explicit RETREND abort), and a small record 3
# that finishes afterwards.  The small record must be readable while the pipe
# is still open; the reader's peak RSS must stay under 64 MiB.
set -eu
cd "$(dirname "$0")/.."
READER=${1:-build/gwread}
GEN=${2:-build/gwgen}
WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/gwbench2.XXXXXX")}
echo "work dir: $WORK"

MIB=$((1024*1024))
BIG=$((96*MIB))
SMALL=$((1*MIB))

# Records 1 and 2 stay open (no END); record 3 closes after 1 MiB.
"$GEN" make --out "$WORK/stream.bin" --seed 2024 --interleave \
    --fragment-max "$MIB" --open-ids 1,2 \
    "$BIG" "$BIG" "$SMALL:$WORK/rec3.orig"

# Numbered retransmission 777 for record 1: only the first 512 KiB chunk is
# ever sent; the RETREND marker aborts it.
"$GEN" retr --out "$WORK/rt.bin" --id 1 --retr-id 777 --seq 0 \
    --len $((512*1024)) --seed 2024
python3 -I - "$WORK/rt.bin" <<'PY'
import struct, sys, zlib
path = sys.argv[1]
p = struct.pack("<IIQ", 777, 1, 512 * 1024)  # retr_id, status=abort, seq
h = bytearray(40)
h[0:4] = b"GWR2"
h[4], h[5], h[7] = 2, 5, 40
struct.pack_into("<I", h, 12, len(p))
struct.pack_into("<Q", h, 16, 1)
struct.pack_into("<Q", h, 24, 512 * 1024)
struct.pack_into("<I", h, 32, zlib.crc32(p) & 0xFFFFFFFF)
struct.pack_into("<I", h, 36, 777)
struct.pack_into("<I", h, 8, zlib.crc32(bytes(h[12:40])) & 0xFFFFFFFF)
with open(path, "ab") as f:
    f.write(h)
    f.write(p)
PY

mkdir -p "$WORK/out"
python3 -I - "$READER" "$GEN" "$WORK" <<'PY'
import hashlib, json, os, resource, subprocess, sys, time

reader, gen, work = sys.argv[1:4]
mib = 1024 * 1024
out = os.path.join(work, "out")
target = os.path.join(out, "rec-%016x.bin" % 3)

proc = subprocess.Popen([reader, "--out", out, "--in", "-", "--quiet"],
                        stdin=subprocess.PIPE, stderr=subprocess.PIPE)
with open(os.path.join(work, "stream.bin"), "rb") as f:
    while True:
        b = f.read(4 * mib)
        if not b:
            break
        proc.stdin.write(b)
proc.stdin.flush()
with open(os.path.join(work, "rt.bin"), "rb") as f:
    proc.stdin.write(f.read())
proc.stdin.flush()

# The pipe stays open here: record 3 must already be visible.
t0 = time.time()
deadline = t0 + 30
while time.time() < deadline and not os.path.exists(target):
    if proc.poll() is not None:
        break
    time.sleep(0.05)
visible = os.path.exists(target)
print("record 3 visible while pipe open: %s (%.2fs)" % (visible, time.time() - t0))
assert visible, "small record blocked until stream close"
assert proc.poll() is None, "reader exited while the pipe was open"

got = open(target, "rb").read()
want = open(os.path.join(work, "rec3.orig"), "rb").read()
assert hashlib.sha256(got).digest() == hashlib.sha256(want).digest()

proc.stdin.close()
proc.wait(timeout=60)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print("reader peak RSS (rusage): %d KiB (%.1f MiB)" % (ru.ru_maxrss,
                                                       ru.ru_maxrss / 1024.0))
manifest = {}
summary = None
for line in open(os.path.join(out, "manifest.jsonl")):
    e = json.loads(line)
    if e.get("event") == "record":
        manifest[e["record_id"]] = e
    elif e.get("event") == "summary":
        summary = e
print("record 1:", manifest.get(1, {}).get("status"),
      manifest.get(1, {}).get("reason"))
print("record 2:", manifest.get(2, {}).get("status"),
      manifest.get(2, {}).get("reason"))
print("record 3:", manifest.get(3, {}).get("status"))
assert manifest[1]["reason"] == "retransmit_truncated"
assert manifest[2]["reason"] == "end_marker_missing"
assert manifest[3]["status"] == "ok"
assert summary["peak_rss_kib"] < 64 * 1024, summary
print("PASS: live delivery with aborted retransmission, RSS under 64 MiB")
PY
echo "artifacts: $WORK"
