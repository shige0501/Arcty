#!/usr/bin/env bash
# Reproducible many-small-files benchmark for Arcty.
# Requires Python 3 (fixture generation only) and a Rust toolchain.
# ARCTY_BENCH_CHECK=1 enables generous smoke-regression ceilings for CI.
# ARCTY_BENCH_EXTRACT_100K=1 additionally measures the 100,000-file extract.
# ARCTY_BENCH_RUNS=N repeats each measurement N times and reports median/min/max.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
BENCH_DIR="${ARCTY_BENCH_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/arcty-bench.XXXXXX")}"
OWN_DIR=0
if [ -z "${ARCTY_BENCH_DIR:-}" ]; then OWN_DIR=1; fi
cleanup() { if [ "$OWN_DIR" = 1 ] && [ -z "${ARCTY_BENCH_KEEP:-}" ]; then rm -rf "$BENCH_DIR"; fi; }
trap cleanup EXIT
mkdir -p "$BENCH_DIR"

python3 - "$BENCH_DIR" <<'PY'
import sys, zipfile
from pathlib import Path
base = Path(sys.argv[1])
for count, name in [(10_000, "small10k.zip"), (100_000, "small100k.zip")]:
    with zipfile.ZipFile(base / name, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
        for i in range(count):
            zf.writestr(f"d{i % 100:02d}/f{i:06d}.txt", b"x")
with zipfile.ZipFile(base / "deflate10k.zip", "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
    for i in range(10_000):
        payload = (f"deflate-entry-{i:06d}:" + "abcdefghij" * 100).encode()
        zf.writestr(f"d{i % 100:02d}/f{i:06d}.txt", payload)
with zipfile.ZipFile(base / "large32m.zip", "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
    pattern = b"large-store-benchmark-payload\n"
    payload = (pattern * ((32 * 1024 * 1024) // len(pattern) + 1))[:32 * 1024 * 1024]
    zf.writestr("large/payload.bin", payload)
with zipfile.ZipFile(base / "large_deflate32m.zip", "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
    pattern = b"large-deflate-benchmark-payload-0123456789\n"
    payload = (pattern * ((32 * 1024 * 1024) // len(pattern) + 1))[:32 * 1024 * 1024]
    zf.writestr("large-deflate/payload.bin", payload)
PY

cargo build --release -p arcty-cli >/dev/null
BIN="$ROOT/target/release/arcty"
printf 'host=%s\n' "$(uname -srm)"
"$BIN" --help >/dev/null

run_timed() {
    local label="$1"; shift
    python3 - "$label" "$@" <<'PY'
import os, shutil, statistics, subprocess, sys, time
label, *cmd = sys.argv[1:]
runs = max(1, int(os.environ.get("ARCTY_BENCH_RUNS", "1")))
times = []
returncode = 0
for _ in range(runs):
    if label.startswith("extract-"):
        for flag in ("--output", "--work-dir"):
            if flag in cmd:
                directory = cmd[cmd.index(flag) + 1]
                if os.path.isdir(directory):
                    for entry in os.scandir(directory):
                        if entry.is_dir(follow_symlinks=False):
                            shutil.rmtree(entry.path)
                        else:
                            os.unlink(entry.path)
    start = time.perf_counter()
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    elapsed = time.perf_counter() - start
    returncode = proc.returncode
    if returncode != 0:
        sys.stderr.write(proc.stderr.decode(errors="replace"))
        break
    times.append(elapsed)
if runs == 1 or len(times) == 1:
    print(f"{label}: {times[0]:.3f}s (exit {returncode})")
else:
    median = statistics.median(times)
    print(f"{label}: {median:.3f}s median (min {min(times):.3f}s, max {max(times):.3f}s, n={len(times)}; exit {returncode})")
metric = statistics.median(times) if times else float("inf")
if os.environ.get("ARCTY_BENCH_CHECK") == "1":
    # Generous smoke-regression ceilings, not hardware-independent targets.
    limits = {
        "probe-10k": 5.0, "probe-100k": 10.0,
        "list-10k": 5.0, "list-100k": 15.0,
        "verify-10k-jobs0": 10.0, "verify-100k-jobs0": 30.0,
        "verify-10k-jobs1": 10.0, "verify-100k-jobs1": 30.0,
        "extract-10k-jobs0": 90.0,
        "verify-deflate10k-jobs0": 30.0, "verify-deflate10k-jobs1": 30.0,
        "extract-deflate10k-jobs0": 120.0,
        "probe-large32m": 10.0, "verify-large32m-jobs0": 30.0,
        "extract-large32m-jobs0": 60.0,
        "probe-large-deflate32m": 10.0, "verify-large-deflate32m-jobs0": 30.0,
        "extract-large-deflate32m-jobs0": 60.0,
    }
    limit = limits.get(label)
    if limit is not None and metric > limit:
        sys.stderr.write(f"benchmark regression: {label} median took {metric:.3f}s > {limit:.1f}s\n")
        sys.exit(3)
sys.exit(returncode)
PY
}


for spec in "10000:small10k.zip:10k" "100000:small100k.zip:100k"; do
    IFS=: read -r count archive label <<<"$spec"
    path="$BENCH_DIR/$archive"
    bytes=$(stat -f%z "$path" 2>/dev/null || stat -c%s "$path")
    echo "== $label entries=$count bytes=$bytes =="
    run_timed "probe-$label" "$BIN" probe --max-entries 200000 "$path"
    run_timed "list-$label" "$BIN" list --max-entries 200000 --page-size 500 "$path"
    run_timed "verify-$label-jobs0" "$BIN" verify --max-entries 200000 --max-total-output 2G --jobs 0 "$path"
    run_timed "verify-$label-jobs1" "$BIN" verify --max-entries 200000 --max-total-output 2G --jobs 1 "$path"
    if [ "$count" = "10000" ] || [ "${ARCTY_BENCH_EXTRACT_100K:-0}" = "1" ]; then
        out="$BENCH_DIR/out-$label"
        work="$BENCH_DIR/work-$label"
        mkdir -p "$out" "$work"
        run_timed "extract-$label-jobs0" "$BIN" extract --max-entries 200000 --max-total-output 2G --jobs 0 --work-dir "$work" --output "$out" "$path"
        files=$(find "$out" -type f | wc -l | tr -d ' ')
        echo "extract-$label-files=$files"
    fi
done
deflate="$BENCH_DIR/deflate10k.zip"
bytes=$(stat -f%z "$deflate" 2>/dev/null || stat -c%s "$deflate")
echo "== deflate10k entries=10000 bytes=$bytes (ZIP_DEFLATED) =="
run_timed "verify-deflate10k-jobs0" "$BIN" verify --max-entries 200000 --max-total-output 2G --jobs 0 "$deflate"
run_timed "verify-deflate10k-jobs1" "$BIN" verify --max-entries 200000 --max-total-output 2G --jobs 1 "$deflate"
out="$BENCH_DIR/out-deflate10k"
work="$BENCH_DIR/work-deflate10k"
mkdir -p "$out" "$work"
run_timed "extract-deflate10k-jobs0" "$BIN" extract --max-entries 200000 --max-total-output 2G --jobs 0 --work-dir "$work" --output "$out" "$deflate"
files=$(find "$out" -type f | wc -l | tr -d ' ')
echo "extract-deflate10k-files=$files"

large="$BENCH_DIR/large32m.zip"
bytes=$(stat -f%z "$large" 2>/dev/null || stat -c%s "$large")
echo "== large32m entries=1 bytes=$bytes (ZIP_STORED, 32 MiB payload) =="
run_timed "probe-large32m" "$BIN" probe --max-entries 200000 "$large"
run_timed "verify-large32m-jobs0" "$BIN" verify --max-entries 200000 --max-total-output 2G --jobs 0 "$large"
out="$BENCH_DIR/out-large32m"
work="$BENCH_DIR/work-large32m"
mkdir -p "$out" "$work"
run_timed "extract-large32m-jobs0" "$BIN" extract --max-entries 200000 --max-total-output 2G --jobs 0 --work-dir "$work" --output "$out" "$large"
extracted_bytes=$(stat -f%z "$out/large/payload.bin" 2>/dev/null || stat -c%s "$out/large/payload.bin")
echo "extract-large32m-bytes=$extracted_bytes"

large_deflate="$BENCH_DIR/large_deflate32m.zip"
bytes=$(stat -f%z "$large_deflate" 2>/dev/null || stat -c%s "$large_deflate")
echo "== large-deflate32m entries=1 bytes=$bytes (ZIP_DEFLATED, 32 MiB payload) =="
run_timed "probe-large-deflate32m" "$BIN" probe --max-entries 200000 "$large_deflate"
run_timed "verify-large-deflate32m-jobs0" "$BIN" verify --max-entries 200000 --max-total-output 2G --jobs 0 "$large_deflate"
out="$BENCH_DIR/out-large-deflate32m"
work="$BENCH_DIR/work-large-deflate32m"
mkdir -p "$out" "$work"
run_timed "extract-large-deflate32m-jobs0" "$BIN" extract --max-entries 200000 --max-total-output 2G --jobs 0 --work-dir "$work" --output "$out" "$large_deflate"
extracted_bytes=$(stat -f%z "$out/large-deflate/payload.bin" 2>/dev/null || stat -c%s "$out/large-deflate/payload.bin")
echo "extract-large-deflate32m-bytes=$extracted_bytes"
