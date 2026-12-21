#!/usr/bin/env bash
# Reproducible many-small-files benchmark for Arcty.
# Requires Python 3 (fixture generation only) and a Rust toolchain.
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
PY

cargo build --release -p arcty-cli >/dev/null
BIN="$ROOT/target/release/arcty"
printf 'host=%s\n' "$(uname -srm)"
"$BIN" --help >/dev/null

run_timed() {
    local label="$1"; shift
    python3 - "$label" "$@" <<'PY'
import subprocess, sys, time
label, *cmd = sys.argv[1:]
start = time.perf_counter()
proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
elapsed = time.perf_counter() - start
if proc.returncode != 0:
    sys.stderr.write(proc.stderr.decode(errors="replace"))
print(f"{label}: {elapsed:.3f}s (exit {proc.returncode})")
sys.exit(proc.returncode)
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
