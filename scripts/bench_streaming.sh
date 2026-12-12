#!/usr/bin/env bash
# Large streaming experiment: two 96 MiB records in flight, fragments of at
# most 1 MiB interleaved, stream read sequentially through stdin.  Reports the
# peak resident set of both commands (each must stay under 64 MiB) and checks
# the bytes of a record that closes mid-stream.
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
python3 - "$READER" "$GEN" "$WORK" <<'PY'
import resource, subprocess, sys, time, json, os, hashlib
reader, gen, work = sys.argv[1], sys.argv[2], sys.argv[3]
# Wait for the child only (RUSAGE_CHILDREN is per-process and would include
# anything this script ran before the reader).
t0 = time.time()
# stdin, not a file argument: the reader must never seek or rewind.
with open(os.path.join(work, "stream.bin"), "rb") as f:
    p = subprocess.run([reader, "--out", os.path.join(work, "out"),
                        "--in", "-", "--quiet"], stdin=f, capture_output=True)
# The generator's dump must inspect the same volume within the same bound.
with open(os.path.join(work, "stream.bin"), "rb") as f:
    g = subprocess.run([gen, "dump", "/dev/stdin"], stdin=f,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
dt = time.time() - t0
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print("gwread exit: %d   elapsed: %.2fs   combined peak RSS: %d KiB (%.1f MiB)"
      % (p.returncode, dt, ru.ru_maxrss, ru.ru_maxrss / 1024.0))
print("gwgen dump exit: %d" % g.returncode)
if p.returncode != 0:
    print(p.stderr.decode()[:500])
if g.returncode != 0:
    print("dump failed:", g.stderr.decode()[:500])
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
assert ru.ru_maxrss < 64 * 1024, "RSS over 64 MiB (reader or dump)"
print("PASS: peak RSS under 64 MiB")
PY
echo "artifacts: $WORK"
