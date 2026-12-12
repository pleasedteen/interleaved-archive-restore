#!/usr/bin/env bash
# Large streaming experiment: two 96 MiB records in flight, fragments of at
# most 1 MiB interleaved, stream read sequentially through stdin.  Reports the
# reader's peak resident set (must stay under 8 MiB) and checks the bytes of
# a record that closes mid-stream.
set -eu
cd "$(dirname "$0")/.."
READER=${1:-build/gwread}
GEN=${2:-build/gwgen}
WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/gwbench.XXXXXX")}
echo "work dir: $WORK"

MIB=$((1024*1024))
BIG=$((96*MIB))
SMALL=$((8*MIB))

# Record 1 and 2 stay open (no END); record 3 closes after 8 MiB.  Scramble
# the delivery order too: fragment plan already interleaves round-robin.
"$GEN" make --out "$WORK/stream.bin" --seed 2024 --interleave \
    --fragment-max "$MIB" --open-ids 1,2 \
    "$BIG" "$BIG" "$SMALL:$WORK/rec3.orig"
ls -l "$WORK/stream.bin"

mkdir -p "$WORK/out"
python3 - "$READER" "$WORK" <<'PY'
import resource, subprocess, sys, time, json, os, hashlib
reader, work = sys.argv[1], sys.argv[2]
# Wait for the child only (RUSAGE_CHILDREN is per-process and would include
# anything this script ran before the reader).
t0 = time.time()
# stdin, not a file argument: the reader must never seek or rewind.  Sample
# the child's own VmHWM from /proc: it is a kernel-maintained high-water mark
# for the whole process lifetime, so a fork's shared pages cannot inflate it.
with open(os.path.join(work, "stream.bin"), "rb") as f:
    p = subprocess.Popen([reader, "--out", os.path.join(work, "out"),
                          "--in", "-", "--quiet"], stdin=f,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
peak = 0
status_path = "/proc/%d/status" % p.pid
while p.poll() is None:
    try:
        with open(status_path) as st:
            for line in st:
                if line.startswith("VmHWM:"):
                    peak = max(peak, int(line.split()[1]))
                    break
    except OSError:
        pass
    time.sleep(0.001)
code = p.returncode
dt = time.time() - t0
print("exit: %d   elapsed: %.2fs   reader peak RSS: %d KiB (%.1f MiB)"
      % (code, dt, peak, peak / 1024.0))
if code != 0:
    raise SystemExit("reader exited %d" % code)
m = {}
for line in open(os.path.join(work, "out", "manifest.jsonl")):
    e = json.loads(line)
    if e.get("event") == "record":
        m[e["record_id"]] = e
    elif e.get("event") == "summary":
        print("reader-reported peak: %d KiB" % e["peak_rss_kib"])
print("record 3 (closed, 8 MiB):", m.get(3, {}).get("status"))
for rid in (1, 2):
    print("record %d (still open):" % rid, m.get(rid, {}).get("status"),
          m.get(rid, {}).get("reason"))
if m.get(3, {}).get("status") == "ok":
    got = open(os.path.join(work, "out", m[3]["file"]), "rb").read()
    want = open(os.path.join(work, "rec3.orig"), "rb").read()
    print("record 3 bytes identical to original:", hashlib.sha256(got).digest()
          == hashlib.sha256(want).digest())
assert peak < 8 * 1024, "RSS over 8 MiB"
print("PASS: peak RSS under 8 MiB")
PY
echo "artifacts: $WORK"
