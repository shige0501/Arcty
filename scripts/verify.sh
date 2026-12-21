#!/usr/bin/env bash
# Reproduce the local verification recorded in docs/verification.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR" "$ROOT/_apalache-out"' EXIT
ALLOW_MISSING_FORMAL="${ARCTY_ALLOW_MISSING_FORMAL:-0}"

step() {
    printf '\n==> %s\n' "$*"
}

step "Rust formatting"
cargo fmt --all -- --check

step "Rust clippy (all targets, warnings denied)"
cargo clippy --workspace --all-targets -- -D warnings

step "Rust workspace tests"
cargo test --workspace

step "Store-only feature build and tests"
cargo clippy -p arcty-archive --all-targets --no-default-features -- -D warnings
cargo test -p arcty-archive --no-default-features
cargo check -p arcty-cli --no-default-features

step "WebAssembly core compile check (if target installed)"
if rustup target list --installed 2>/dev/null | grep -qx 'wasm32-unknown-unknown'; then
    cargo check -p arcty-codecs -p arcty-formats -p arcty-extract --target wasm32-unknown-unknown
else
    echo "skipped: rustup target add wasm32-unknown-unknown"
fi

if command -v quint >/dev/null 2>&1; then
    step "Quint typecheck"
    quint typecheck spec/quint/job_phases.qnt
    quint typecheck spec/quint/job.qnt
    quint typecheck spec/quint/job_control_bad.qnt
    quint typecheck spec/quint/ranges.qnt
    quint typecheck spec/quint/batch.qnt
    quint typecheck spec/quint/batch_multiprocess.qnt

    step "Quint deterministic tests (safe job, ranges, intentional bad control)"
    quint test spec/quint/job.qnt --backend=typescript --seed=42
    quint test spec/quint/ranges.qnt --backend=typescript --seed=42
    quint test spec/quint/job_control_bad.qnt --backend=typescript --seed=42
    quint test spec/quint/batch.qnt --backend=typescript --seed=42
    quint test spec/quint/batch_multiprocess.qnt --backend=typescript --seed=42

    step "Quint seeded simulations (seed 42, 1000 traces, up to 8 steps)"
    quint run spec/quint/job.qnt --backend=typescript --seed=42 \
        --max-samples=1000 --max-steps=8 --invariant=safe
    quint run spec/quint/job_phases.qnt --backend=typescript --seed=42 \
        --max-samples=1000 --max-steps=8 --invariant=safe
    quint run spec/quint/ranges.qnt --backend=typescript --seed=42 \
        --max-samples=1000 --max-steps=8 --invariant=safe
    quint run spec/quint/batch.qnt --backend=typescript --seed=42 \
        --max-samples=1000 --max-steps=8 --invariant=safe
    quint run spec/quint/batch_multiprocess.qnt --backend=typescript --seed=42 \
        --max-samples=1000 --max-steps=8 --invariant=safe

    step "Quint exhaustive verification with Apalache (all executions up to 8 steps)"
    quint verify spec/quint/job.qnt --invariant=safe --max-steps=8 --verbosity=1
    quint verify spec/quint/job_phases.qnt --invariant=safe --max-steps=8 --verbosity=1
    quint verify spec/quint/ranges.qnt --invariant=safe --max-steps=8 --verbosity=1
    quint verify spec/quint/batch.qnt --invariant=safe --max-steps=8 --verbosity=1
    quint verify spec/quint/batch_multiprocess.qnt --invariant=safe --max-steps=8 --verbosity=1

    step "Quint exhaustive reachability observations (Q01)"
    for observation in reachesDone reachesCancelled reachesFailed reachesAccepted reachesTooLate; do
        quint verify spec/quint/job.qnt --max-steps=8 \
            --observation "$observation" --verbosity=1 \
            >"$TMP_DIR/quint-observation-${observation}.log" 2>&1
        if ! grep -q "\\[observed\\]" "$TMP_DIR/quint-observation-${observation}.log"; then
            cat "$TMP_DIR/quint-observation-${observation}.log" >&2
            echo "ERROR: observation $observation was not reached" >&2
            exit 1
        fi
        echo "observed: $observation"
    done

    step "Quint bad control must expose a violation (expected non-zero exit)"
    if quint run spec/quint/job_control_bad.qnt --backend=typescript --seed=42 \
        --max-samples=1000 --max-steps=1 --invariant=safe \
        >"$TMP_DIR/quint-bad.log" 2>&1; then
        echo "ERROR: bad control unexpectedly satisfied the safety invariant" >&2
        exit 1
    fi
    if ! grep -q "violation" "$TMP_DIR/quint-bad.log"; then
        cat "$TMP_DIR/quint-bad.log" >&2
        echo "ERROR: bad control failed without reporting a violation" >&2
        exit 1
    fi
    echo "bad control produced the expected safety violation"

    step "Quint bad control under Apalache must expose a counterexample"
    if quint verify spec/quint/job_control_bad.qnt --invariant=safe \
        --max-steps=1 --verbosity=1 >"$TMP_DIR/quint-bad-verify.log" 2>&1; then
        echo "ERROR: Apalache unexpectedly accepted the bad control" >&2
        exit 1
    fi
    if ! grep -q "violation" "$TMP_DIR/quint-bad-verify.log"; then
        cat "$TMP_DIR/quint-bad-verify.log" >&2
        echo "ERROR: Apalache failed without reporting a violation" >&2
        exit 1
    fi
    echo "bad control produced the expected Apalache counterexample"
else
    if [ "$ALLOW_MISSING_FORMAL" = "1" ]; then
        echo "skipped Quint: quint not installed (ARCTY_ALLOW_MISSING_FORMAL=1)"
    else
        echo "ERROR: quint is required; install Quint 0.35.0 or set ARCTY_ALLOW_MISSING_FORMAL=1" >&2
        exit 1
    fi
fi

if command -v lake >/dev/null 2>&1; then
    step "Lean 4 reference-model build and axiom audit"
    (
        cd proofs/lean
        lake build
        lake env lean CheckAxioms.lean >"$TMP_DIR/lean-axioms.log"
        grep -q "axiom audit passed" "$TMP_DIR/lean-axioms.log"
        echo "Lean axiom audit passed (only propext, Classical.choice, Quot.sound)."
    )
else
    if [ "$ALLOW_MISSING_FORMAL" = "1" ]; then
        echo "skipped Lean: lake not installed (ARCTY_ALLOW_MISSING_FORMAL=1)"
    else
        echo "ERROR: lake is required; install Lean 4.37.1 via elan or set ARCTY_ALLOW_MISSING_FORMAL=1" >&2
        exit 1
    fi
fi

step "Verification complete"
echo "See docs/verification.md for the scope and the unimplemented proof obligations."
