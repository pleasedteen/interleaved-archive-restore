#!/usr/bin/env bash
# 96 MiB single-fragment experiment:
#
#   * `gwgen frag --len 96M` writes ONE complete GWR1 FRAG of exactly 96 MiB
#     to a pipe (--out -); the generator must stay under 64 MiB peak RSS.
#   * Appending the matching END and feeding the stream to `gwread` (through
#     stdin) delivers the whole record; the reader must stream the oversized
#     fragment in bounded chunks and also stay under 64 MiB peak RSS.
#
# Both processes' peak RSS is taken from wait4 rusage (KiB) and cross-checked
# against the reader's manifest VmHWM.  This is the regression guard for the
# 8 MiB -> 96 MiB fragment ceiling raise.
set -eu
cd "$(dirname "$0")/.."
READER=${1:-build/gwread}
GEN=${2:-build/gwgen}
WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/gwbig.XXXXXX")}
echo "work dir: $WORK"

MIB=$((1024*1024))
BIG=$((96*MIB))
SEED=${SEED:-202601}

# Build the stream: one 96 MiB FRAG (to a file for the file-based read and,
# separately, straight through a pipe for the generator RSS check) plus END.
"$GEN" frag --out "$WORK/big96.bin" --id 1 --seq 0 --len 96M --seed "$SEED"
"$GEN" end  --out "$WORK/big96.bin" --id 1 --record 96M --seed "$SEED"
ls -l "$WORK/big96.bin"

mkdir -p "$WORK/out"
python3 -I - "$READER" "$GEN" "$WORK" "$BIG" "$SEED" <<'PY'
import hashlib, json, os, struct, subprocess, sys, zlib

reader, gen, work, big, seed = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
LIMIT_KIB = 64 * 1024

def wait4_rss(pid):
    _pid, status, ru = os.wait4(pid, 0)
    return os.waitstatus_to_exitcode(status), ru.ru_maxrss

# --- 1) generator: one complete 96 MiB fragment written to a pipe -----------
p = subprocess.Popen([gen, "frag", "--out", "-", "--id", "1", "--seq", "0",
                     "--len", "96M", "--seed", str(seed)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
hdr = b""
while len(hdr) < 40:
    chunk = p.stdout.read(40 - len(hdr))
    if not chunk:
        raise SystemExit("short generator header")
    hdr += chunk
assert hdr[:4] == b"GWR1" and hdr[5] == 1 and hdr[7] == 40
assert struct.unpack_from("<I", hdr, 12)[0] == big
decl_crc = struct.unpack_from("<I", hdr, 32)[0]
crc, total = 0, 0
while True:
    block = p.stdout.read(1 << 20)
    if not block:
        break
    crc = zlib.crc32(block, crc) & 0xFFFFFFFF
    total += len(block)
gen_rc, gen_rss = wait4_rss(p.pid)
gen_err = p.stderr.read().decode()
assert gen_rc == 0, gen_err
assert total == big and crc == decl_crc, (total, crc, decl_crc)
print("generator 96M pipe fragment: %d bytes, crc ok, peak RSS %d KiB (%.1f MiB)"
      % (total, gen_rss, gen_rss / 1024))
assert gen_rss < LIMIT_KIB, "generator RSS over 64 MiB: %d KiB" % gen_rss

# --- 2) reader: the 96 MiB single-fragment stream through stdin -----------
out = os.path.join(work, "out")
stage = os.path.join(work, "stage")
os.makedirs(out, exist_ok=True)
os.makedirs(stage, exist_ok=True)
with open(os.path.join(work, "big96.bin"), "rb") as f:
    rp = subprocess.Popen([reader, "--out", out, "--staging", stage,
                           "--in", "-", "--quiet"], stdin=f,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    r_rc, reader_rss = wait4_rss(rp.pid)
    r_err = rp.stderr.read().decode()
assert r_rc == 0, r_err

manifest = {}
summary = None
for line in open(os.path.join(out, "manifest.jsonl")):
    e = json.loads(line)
    if e.get("event") == "record":
        manifest[e["record_id"]] = e
    elif e.get("event") == "summary":
        summary = e
m = manifest.get(1)
assert m and m["status"] == "ok", m
assert m["bytes"] == big
h = hashlib.sha256()
with open(os.path.join(out, m["file"]), "rb") as d:
    for block in iter(lambda: d.read(1 << 20), b""):
        h.update(block)
assert h.hexdigest() == m["sha256"]
vhm = summary["peak_rss_kib"]
print("reader 96M single fragment: record ok, sha256 %s" % m["sha256"][:16])
print("reader peak RSS: wait4 %d KiB (%.1f MiB), manifest VmHWM %d KiB (%.1f MiB)"
      % (reader_rss, reader_rss / 1024, vhm, vhm / 1024))
assert reader_rss < LIMIT_KIB, "reader wait4 RSS over 64 MiB: %d KiB" % reader_rss
assert vhm < LIMIT_KIB, "reader VmHWM over 64 MiB: %d KiB" % vhm
assert not os.path.isdir(stage) or not os.listdir(stage)
print("PASS: both processes under 64 MiB RSS; 96 MiB single fragment recovered")
PY
echo "artifacts: $WORK"
