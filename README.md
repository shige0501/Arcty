# Arcty

[English](README.md) | [日本語](README.ja.md)

A Rust library and CLI for listing archive entries, verifying selected entries in memory, and extracting them transactionally on the local machine. The original design notes are in [archive-design.md](archive-design.md), the implementation boundaries and dependency direction are in [docs/architecture.md](docs/architecture.md), specification IDs and acceptance criteria are in [docs/specifications.md](docs/specifications.md), and measured verification scope and remaining work are in [docs/verification.md](docs/verification.md).

> **Status: 0.1.0 early public preview.** The archive extraction paths below are implemented and tested locally, but this is not a complete archive suite. See [CHANGELOG.md](CHANGELOG.md) for release notes and [TODO.md](TODO.md) for the consolidated backlog and known limitations. Detailed verification and specification documents are currently maintained in Japanese.

## What works in this release

| Area | Status |
| --- | --- |
| Containers | ZIP32/ZIP64 (`.zip` / `.jar` / `.apk`), TAR, GZIP / TAR.GZ, LHA/LZH, single-volume 7z, RAR5/RAR4 (plaintext headers, Store, LZSS/PPMd compression), Unix ar (`.ar` / `.deb` / `.a`), CPIO newc/crc/odc/binary, LZ4 / TAR.LZ4, XZ / TAR.XZ, bzip2 / TAR.BZ2, Unix compress `.Z` / TAR.Z, Zstandard `.zst` / TAR.ZST, legacy LZMA1, CAB (Store, MSZIP, LZX, Quantum) |
| Codecs | Store, raw DEFLATE (including parallel copying of multiple stored blocks), Deflate64, GZIP, LZMA/LZMA2, bzip2, XZ (LZMA2/Delta/BCJ), LZ4, Unix compress LZW, LHA `-lh0-` / `-lh1-` / `-lh2-` / `-lh3-` / `-lh4-` / `-lh5-` / `-lh6-` / `-lh7-` / `-lz5-` / `-lzs-`, 7z Copy/LZMA/LZMA2/PPMd/bzip2/Deflate/Zstd/BCJ/BCJ2/Delta, ZIP methods 9/12/14/93/95, and RAR5/RAR4 Store. RAR compression, solid streams, filters and BLAKE2sp use the pure-Rust `rar-reader`; Zstandard uses pure-Rust `ruzstd`; CAB LZX uses `lzxd`; CAB Quantum and LHA `-lh2-` use `compcol`. |
| Use cases | probe, paginated list, selected/all-entry plan, verify without writing files, transactional extract, cancellation during verify/extract/export, non-overwriting export of a completed result, and resuming an incomplete export from another process with CLI `export --workspace` |
| Names and safety | UTF-8 flags, Info-ZIP Unicode Path validation, explicit Windows-31J decoding, rejection of control characters, parent traversal, absolute paths, drive letters and reserved names, NFKC + lowercase collision detection, and exclusive file creation |
| Distribution | Rust library (five crates) and CLI. The core is OS-independent and has been compile-checked for WebAssembly, Windows and Linux. |
| Formal verification | Quint safety models are exhaustively checked with Apalache (Q01), with counterexample checks on control models and range models. Lean 4 proofs cover the LZ77 reference model. **Charon/Aeneas refinement proofs for the product Rust code are not implemented.** |

Out of scope (rejected explicitly with a reason when encountered): encryption other than 7zAES, combining split ZIP/7z archives, RAR 1.5/2.x old compression, RAR4 solid streams, RAR7 compression algorithm version 1, unsupported 7z coders, unsupported LHA methods, archive creation/update/repair, executing self-extracting EXEs, and mobile FFI bindings.

## Supported formats and extensions

| Extension | Container / method | Scope of this release | Explicitly unsupported |
| --- | --- | --- | --- |
| `.zip` | ZIP32/ZIP64, Store / Deflate / Deflate64 (9) / bzip2 (12) / LZMA (14) / Zstd (93, legacy 20) / XZ (95) | EOCD/ZIP64 EOCD, 64-bit sizes/offsets/counts, extra field 0x0001, 32/64-bit data descriptors (with/without signature), CRC-32, checked ranges. Deflate64 supports 64 KiB history, distance codes 30/31, length code 285 with 16 extra bits (max length 65,538), and 32 dynamic Huffman distance codes. | Encryption, split/multi-disk archives, other methods, SFX leading garbage |
| `.jar` | ZIP32/ZIP64 container | ZIPs with `META-INF/MANIFEST.MF` at the root are classified as JAR; listing, verification and selected extraction are the same as ZIP. | Encryption, signature verification (signature files are treated as ordinary entries) |
| `.apk` | ZIP32/ZIP64 container | ZIPs with `AndroidManifest.xml` at the root are classified as APK. Non-overlapping gaps between local records and the central directory, such as APK v2 signature blocks, are tolerated. | Encryption, signature verification, semantic parsing of binary XML / `resources.arsc`, unsupported methods |
| `.tar` | ustar / GNU / pax | Regular files, directories and symlinks; ustar prefix, GNU longname/longlink, pax `path`/`size`, non-negative GNU base-256 numbers, GNU sparse (old GNU `S` and pax 0.0/0.1/1.0; the adapter exposes holes as zero-filled virtual ranges and reads stored extents directly from the original input without expanding the whole logical size into memory or a spool), header checksum. | Restoring links, compound filters |
| `.gz` / `.cpio.gz` | GZIP (RFC 1952) | One logical output per file. Concatenated members, FEXTRA/FNAME/FCOMMENT/FHCRC, CRC-32/ISIZE verification. If the contents are CPIO `newc`/`crc`, `.cpio.gz` initramfs entries are indexed lazily. | Encryption and splitting are unsupported. Compressed input is read incrementally from `Read` (`gunzip_reader_to_sink`). |
| `.tar.gz` / `.tgz` / `.taz` | GZIP + TAR | GZIP is verified and decompressed, then indexed and extracted as TAR. | Same as above, plus unsupported TAR features |
| `.lzh` / `.lha` | LHA header levels 0–3 | `-lh0-` (stored), `-lh1-` (4 KiB dictionary, legacy LHarc adaptive Huffman), `-lh2-` (8 KiB dictionary, adaptive Huffman for both literal/length and position, `compcol` 0.7.0), `-lh3-` (8 KiB dictionary, static Huffman literal/length and high-position tables plus 6-bit low position), `-lh4-` (same static Huffman layout as `-lh5-`), `-lh5-` (8 KiB), `-lh6-` (32 KiB), `-lh7-` (64 KiB), `-lz5-` (legacy LArc 4 KiB ring), `-lzs-` (legacy LArc 2 KiB ring), CRC-16, directory/symlink listing. Level 3 supports the 32-byte fixed header, extended-header chain with 4-byte next pointers, and common header CRC. | Split archives, SFX |
| `.7z` | Single-volume 7z | Copy, LZMA, LZMA2, PPMd (pure-Rust `ppmd-rust`), bzip2, Deflate, Zstd, BCJ x86/ARM/ARMThumb/PowerPC/SPARC/IA64, BCJ2 x86, Delta, plain/encoded headers, solid folders, simple multi-coder chains, four-input BCJ2 folders (main plus CALL/JUMP/range-coder packed streams), CRC-32, 7zAES (AES-256-CBC + SHA-256 key derivation via `IndexLimits.password` / CLI `--password`) | Split archives (`.7z.001`), complex multi-input/multi-output coders other than BCJ2 |
| `.rar` (RAR5) / `.partNN.rar` | RAR5 plaintext headers | Listing, header CRC, lazy Store (method 0) extraction. Compression methods 1–5, solid streams, Delta/x86/ARM filters, and CRC32/BLAKE2sp verification are decoded to a spool via `rar-reader`. Multiple volumes can be joined in order with `Archive::open_rar_files` / `Archive::open_rar_parts` or CLI `--rar-part`. | Reserved methods 6–7, RAR7 compression algorithm version 1, encryption, unknown filters/hashes, RAR 1.5/2.x old compression |
| `.rar` / `.r00` (RAR4) | RAR4 | Plaintext headers (CRC16) and Store (method 0x30) listing/lazy extraction. LZSS/PPMd compression (methods 0x31–0x35) and standard filters are decoded to a spool via `rar-reader`; SFX prefixes are detected. Multiple volumes can be joined in order. | RAR 1.5/2.x old compression, RAR4 solid, encryption, unknown VM programs |
| `.ar` / `.a` | Unix ar (SysV/GNU/BSD) | Regular members, GNU `//` long-name table, `/offset` names, BSD `#1/length` names, symbol-table skipping. Store-equivalent, no CRC. | Special member kinds, encryption, malformed numeric fields; `.a` is not interpreted as a linker input |
| `.deb` | Debian ar container | ar archives with a `debian-binary` member are classified as Deb. `control.tar.*` / `data.tar.*` are listed as members and can be selected. With `--deb-data` / `--deb-control`, `data.tar` / `control.tar` members in `.gz` / `.xz` / `.bz2` / `.lzma` / `.zst` / `.lz4` / `.Z` are read incrementally from the original input and written chunk-by-chunk to a spool (no whole-input or whole-output `Vec`), then TAR entries are indexed lazily. | Unsupported ar structures, automatic nested expansion, signature verification |
| `.cpio` / `.newc` / `.cpio.gz` / `.cpio.xz` / `.cpio.bz2` / `.cpio.lz4` / `.cpio.lzma` / `.cpio.Z` / `.cpio.zst` | SVR4 newc / crc / POSIX odc / old binary | Regular files, directories and symlinks, 4-byte/2-byte alignment, `TRAILER!!!`. CRC variant checksum verification. Automatic compound extraction of compressed initramfs variants. | Encryption, special-node restoration, nested archives inside CPIO |
| `.lz4` / `.tar.lz4` / `.tlz4` | LZ4 frame (including legacy) | Independent and linked blocks, stored/compressed blocks, header/block/content xxHash32, concatenated and skippable frames, parallel independent-block decoding, legacy multi-block linked history. Compressed input is read incrementally from `Read`. If the contents are TAR, they are exposed as TAR.LZ4 entries. | Preset dictionary IDs, corrupted checksums, non-TAR compound contents inside `.lz4` |
| `.xz` / `.tar.xz` / `.txz` | XZ single/concatenated streams | LZMA2 / Delta+LZMA2 / x86/ARM/ARMThumb/ARM64/RISC-V/PowerPC/SPARC/IA64 BCJ+LZMA2, None/CRC32/CRC64/SHA-256, header/index/footer verification, parallel block decoding, concatenated streams, range reads for both single and concatenated streams. Single-block streams with LZMA2 or any chain of supported Delta/BCJ filters are streamed directly to the sink while checking integrity. Multi-block streams also stream each block directly to a temporary spool in parallel and forward them to the sink in order. `.tar.xz` is indexed lazily as TAR. | Unsupported filters (legacy `.lzma` is supported as a separate format) |
| `.bz2` / `.tar.bz2` / `.tbz2` | bzip2 | Huffman groups, MTF/RLE2, inverse BWT, RLE1, block/combined CRC32, concatenated streams. `.tar.bz2` is indexed lazily from a spool. Compressed input is read incrementally from `Read`. | Randomized blocks |
| `.Z` / `.tar.Z` | Unix compress LZW | LZW 9..16-bit variable-width codes, block-mode CLEAR, lazy TAR indexing for `.tar.Z`. Compressed input is read incrementally from `Read`. | Some non-standard old compress variants, parallel decoding |
| `.zst` / `.zstd` / `.tar.zst` / `.cpio.zst` | Zstandard | Decoded with pure-Rust `ruzstd` 0.9.1 (MIT, locally patched version in `vendor/ruzstd`). 64 MiB window limit, concatenated frames, incremental `Read` input, single-file/lazy-TAR/lazy-CPIO output. `--zstd-dict <FILE>` supports both formatted dictionaries (magic `0xEC30A437`) and raw content dictionaries (history bytes without magic). Multiple Raw/RLE blocks within one frame are decoded in parallel and checked with XXH64. | Parallel decoding of history-dependent compressed blocks (type 2) within a single frame (dictionaries propagate to single/batch extraction, ZIP methods 93/20 and `.deb` `.zst` members) |
| `.cab` | Microsoft Cabinet | Single cabinets; multiple folders (2+ decoded in parallel); stored folders; MSZIP (`CK` + raw Deflate with previous-block dictionary); LZX (15–25-bit windows with E8 translation, using the locally patched `vendor/lzxd`); Quantum (10–21 window bits, `compcol` 0.7.0); CFDATA checksum verification; directory attribute classification; backslash-to-`/` normalization. Multiple cabinets can be opened with `Archive::open_cab_files` / `Archive::open_cab_parts` or CLI `--cab-part`; libmspack-compatible continued-folder merging and cross-cabinet CFDATA fragment reassembly (`cbUncomp=0`) join split files into one entry. | Unsupported LZX/Quantum window settings |
| `.lzma` / `.tlzma` | Legacy LZMA1-alone | 5-byte LZMA properties + 8-byte unpacked size (EOS marker when unknown), incremental `Read` input, output written incrementally from a dictionary-sized history ring to a spool (both known and unknown sizes), single-file/lazy TAR spool references. | No automatic discrimination from `.xz` (selected by extension), some special forms of known-size headers, encryption |

`.cab`, `.tar.xz`, `.tar.bz2` and `.tar.zst`, originally listed as candidates in the design, are supported in this release (CAB includes Store, MSZIP, LZX, Quantum and multiple cabinets). `.iso`, `.wim`, `.dmg` and parallel decoding of history-dependent Zstandard blocks within a single frame remain future candidates.

See [TODO.md](TODO.md) for the consolidated, priority-ordered backlog of unimplemented and unverified items.

## Quick start

Requires Rust 1.88 or newer (MSRV; primary verification is with 1.98.0). The normal test suite requires no external tools.

```sh
cargo test --workspace

cargo run -p arcty-cli -- probe  archive-design-examples.zip
cargo run -p arcty-cli -- list   archive-design-examples.zip
cargo run -p arcty-cli -- verify archive-design-examples.zip
cargo run -p arcty-cli -- extract archive-design-examples.zip --output /tmp/arcty-out
```

To extract only selected entries, pass an ID from `list`. Legacy Japanese filenames are never guessed; they are decoded only when `--legacy windows-31j` is specified explicitly.

```sh
cargo run -p arcty-cli -- verify  archive-design-examples.zip --entry 4
cargo run -p arcty-cli -- extract archive-design-examples.zip --entry 4 --output /tmp/arcty-out
```

Formats are detected from contents rather than extensions. For example, the TAR/GZIP/LHA/7z/RAR fixtures can be checked with the same CLI:

```sh
cargo run -p arcty-cli -- probe  tests/corpus/sevenz/copy_unencoded.7z
cargo run -p arcty-cli -- verify tests/corpus/rar/rar5_store.rar
cargo run -p arcty-cli -- list   crates/formats/tests/fixtures/lha/level2_lh7.lzh
```

Legacy Japanese filenames can also be explicitly decoded during listing:

```sh
cargo run -p arcty-cli -- list legacy.zip --legacy windows-31j
```

### Multiple inputs and directory inputs (batch mode)

`extract` accepts `-o` as an alias for `--output`. For a single file input, `-o DIR` is the extraction destination directly. When multiple files or a directory are supplied, **batch mode** is used: `DIR` is the batch root and each archive gets a unique subdirectory.

```sh
# Single file: extract directly under DIR
cargo run -p arcty-cli -- extract archive.zip -o /tmp/out

# Multiple files: extract in parallel under /tmp/out/<archive-name>/
cargo run -p arcty-cli -- extract a.zip b.tar.gz --jobs 4 -o /tmp/out

# Directory: recursively collect regular files and process them in parallel
cargo run -p arcty-cli -- extract archives/ --jobs 0 -o /tmp/out
```

- Directory inputs recursively collect regular files while excluding the output and work directories; symlinks are not followed.
- Batch mode assigns workers per archive and processes entries within each archive sequentially to avoid nested parallelism.
- `--jobs N` caps the total worker count; `0` selects automatic mode (up to 8). For a single file, it also controls parallelism inside the archive.
- Output subdirectory names are derived from the archive's relative path without its extension; collisions get `-2`, `-3`, and so on.
- A failed archive does not stop the others; the final `batch summary: X succeeded, Y failed` and exit status report the aggregate result.
- These shared rules for input expansion, worker limits, output namespaces and non-overwriting are intended to serve both one-command batch runs and multi-process GUI launches in the future.

For full CLI options, run `cargo run -p arcty-cli -- --help`. Exit codes: `0` success, `1` verification mismatch/processing failure/incomplete export, `2` argument error, `130` cancellation by Ctrl-C during verification, extraction or export. `extract` creates verified files in a private work directory under the OS temporary area and copies them to the destination without overwriting.

On a terminal, `verify` and `extract` print current entry number, name, byte count and progress percentage to stderr (updated every 100 ms, with a finalized line per entry). When stderr is not a terminal, progress lines are suppressed to preserve output format for pipes and tests.

Limits can be changed from the CLI for large archives. With `--entry`, the central directory is fully indexed and only the selected entry's stored range is decoded.

```sh
cargo run -p arcty-cli -- list big.zip --max-entries 200000
cargo run -p arcty-cli -- extract big.zip --entry 12345 --output /tmp/one \
  --max-entries 200000 --max-file-size 8G --max-total-output 20G
```

`--max-entries`, `--max-file-size`, `--max-total-output` and `--max-normalized-bytes` accept byte counts or K/M/G/T suffixes (binary 1024 units). `--max-normalized-bytes` bounds normalized non-ZIP buffers; virtual overlay and incremental spool paths such as TAR sparse entries do not materialize the entire logical size in memory.

- If a destination already has a **file with different contents**, that entry is not saved; the remaining entries continue and exit status is 1. Existing files are never modified.
- If an existing destination file **exactly matches the completed result**, it is treated as already saved without rewriting. This lets a retry from another process safely skip previously saved entries.
- If saving is incomplete or cancelled, the private work directory is retained and `retry: arcty export --workspace <DIR> --output <DIR>` is printed. After resolving conflicts, re-running copies only unsaved entries without re-extracting and releases the work directory on success. If not retrying, delete the displayed directory manually.
- `export` also supports Ctrl-C cancellation. Partially written destination files are removed when possible; if removal fails, the entry is reported as `Unknown`.

## Using as a library

```rust
use arcty_archive::{
    Archive, EntryId, ExtractionControl, PlanOptions, Selection,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let archive = Archive::open_file("archive-design-examples.zip")?;

    // List entries. IDs are valid only within this session.
    let page = archive.list(0, 50);
    for entry in &page.entries {
        println!("{} {} {:?} {:?}", entry.id.0, entry.name, entry.method, entry.uncompressed_size);
    }

    // Plan only selected entries. Safe paths, collisions, limits and
    // unsupported methods are checked here.
    let plan = archive.plan(
        Selection::single(EntryId(4)),
        &PlanOptions::default(),
    )?;

    // Verify CRC-32 and sizes for all entries without writing files.
    let report = archive.verify(&plan)?;
    assert!(report.is_all_verified());

    // Transactional extraction in an application-managed area. The result is
    // returned only after verification and close complete.
    let control = ExtractionControl::for_plan(&plan);
    let result = archive.extract_with_control(&plan, "/tmp/arcty-work", &control)?;

    // Export is a separate operation; retry copies only unsaved entries
    // without extracting again.
    let export = result.export_to("/tmp/arcty-out");
    println!("saved {}/{}", export.saved_count(), export.items.len());
    Ok(())
}
```

Calling `control.cancel()` from another thread cancels at read/write boundaries during verification and extraction. If commit already succeeded, `CancelOutcome::TooLate` is returned and the completed result is not discarded. To cancel saving, use `result.export_to_with_cancel(destination, &token)`; `export_to` is the simple non-cancellable variant. If saving is incomplete, `result.preserve()` retains the work area and `ExtractionResult::from_existing_workspace` can resume from another process. Dropping `result` removes the private work directory. To deliver completed output to a custom temporary area or test memory, implement `Workspace` / `OutputFile` and use `Archive::extract_into`.

## Architecture and dependencies

```text
crates/cli       Arguments, display, exit codes (Ctrl-C via ctrlc)
    │
crates/archive   Public facade, FileInput, FsWorkspace, export
    ├──────────────┐
crates/extract   Planning, safe paths, name resolution, Job/Workspace contracts, verify/extract engines
    ├──────────────┤
crates/formats   ZIP32/JAR/APK, TAR, LHA, 7z, RAR5 indexing/headers/checked ranges
    │
crates/codecs    CRC-32 (crc32fast SIMD backend)/CRC-16, DEFLATE/Deflate64, GZIP, LZMA/LZMA2, LHA LH1–7/LZ5/LZS, XZ, Zstd, bzip2, LZ4 (OS-independent)

spec/quint       Finite job and range models (no runtime dependency)
proofs/lean      LZ77 reference-model theorems (no runtime dependency)
tests/corpus     Real-data regression tests
```

- `unsafe` is forbidden in Arcty's own crates. The `arcty-codecs` core is OS-independent and uses the standard library plus pure-Rust helper crates.
- File I/O is isolated behind the outer `ArchiveInput` (re-readable range reads) and `Workspace` (exclusive output) adapters; decoders never receive filesystem creation authority or archive entry names.
- Format parsing is primarily self-implemented, with helper crates `encoding_rs`, `unicode-normalization`, `ctrlc`, `crc32fast`, `ruzstd`, `rar-reader`, `ppmd-rust`, `compcol`, `lzxd`, `aes`, `cbc`, `sha2` and `twox-hash`. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details and licenses.
- Disabling the `deflate` feature makes ZIP Store-only and disables GZIP; Deflate/GZIP entries fail explicitly. TAR, LHA, 7z and RAR5 readers remain available.
- **Streaming scope for non-ZIP formats**: GZIP, LZ4, Zstandard, bzip2, Unix compress, legacy LZMA1 and XZ process compressed input through `Read` or range reads; TAR indexes metadata incrementally. GNU sparse TAR entries use `SparseOverlayInput`, synthesizing holes on read and reading stored extents directly from the original input without expanding the full logical size in memory. LHA, 7z and compressed RAR decode folders/entries to a spool when opened, so they are not selective lazy decoding; Ctrl-C during opening, progress reporting during opening, and complete low-memory handling of very large archives are not guaranteed.

## Verification

```sh
./scripts/verify.sh
```

Individual checks:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p arcty-archive --no-default-features

quint typecheck spec/quint/job.qnt
quint test spec/quint/job.qnt --backend=typescript --seed=42
quint run spec/quint/job.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe

# Exhaustive check: Apalache explores all executions up to 8 steps
# (Q01 has at most 5 state-changing steps).
quint verify spec/quint/job.qnt --invariant=safe --max-steps=8
quint verify spec/quint/job.qnt --max-steps=8 --observation reachesTooLate

(cd proofs/lean && lake build)
```

As measured on 2026-12-22, 440 Rust tests pass (Rust 1.98.0 and declared MSRV 1.88.0), along with Quint safety/range/batch model checks, Apalache exhaustive exploration and reachability observations, and the 49 audited Lean theorems. The provided sample ZIP matches system `unzip` output file-for-file. Additional formats are verified with real fixtures (TAR/GZIP generated in tests, LHA from LHa for Unix, 7z from 7-Zip 23.01/25.01, RAR5 from RAR 7.12, RAR4 from RAR 6.24). Detailed support matrices, Quint trace statistics and coverage, Lean theorems/axioms, cross-compilation results and remaining work are in [docs/verification.md](docs/verification.md).

**Note on proofs**: Lean currently proves the LZ77 reference model; it has not been formally proven that the distributed Rust `HistoryWindow` or decoders match that model. Quint Q01 is exhaustively explored by Apalache for up to 8 steps; because state changes take at most 5 steps this covers all reachable states, but it is not an unbounded inductive proof or a temporal proof, nor a refinement proof against Rust. Charon/Aeneas integration, D05, product-code proofs and Quint Connect remain future work.

Benchmarks can be reproduced with `./scripts/benchmark.sh` (synthesizes 10,000/100,000 small-file ZIPs and measures probe/list/verify/extract; details and measurements are in [docs/verification.md](docs/verification.md)).

## License

Arcty is dual-licensed under **MIT OR Apache-2.0**; users may choose either license.

- [LICENSE-MIT](LICENSE-MIT): concise MIT terms, easy to adopt for MIT-friendly users and projects.
- [LICENSE-APACHE](LICENSE-APACHE): Apache-2.0 with explicit patent grants and modification notices, easier for corporate legal review.
- This is a common Rust ecosystem combination and reduces adoption friction compared with choosing only one license. Contributions are expected under the same dual license.

Dependency licenses and redistribution conditions should be finally reviewed before publication (for example with `cargo license`). The current dependency list and notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
