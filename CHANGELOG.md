# Changelog

[English](CHANGELOG.md) | [日本語](CHANGELOG.ja.md)

## [0.1.0] - 2026-12-22

**Early public preview.** This is the first tagged release of Arcty, a Rust
library and CLI for inspecting and extracting archives locally. It is usable
for the supported formats below, but it is not a complete archive suite. See
[Known limitations](#known-limitations) and [TODO.md](TODO.md).

### Highlights

- **Library and CLI**: probe, paginated listing, selected/all-entry planning,
  verification without writing files, transactional extraction, non-overwriting
  export, retry from another process, and cancellation during verify/extract/export.
- **Archives and codecs**:
  - ZIP32/ZIP64: Store, Deflate, Deflate64, bzip2, LZMA, Zstd (method 93 and
    legacy 20), XZ; JAR/APK structural classification.
  - TAR: ustar/GNU/pax, long names/links, pax metadata, base-256 numbers, and
    GNU sparse files exposed through a zero-copy virtual overlay.
  - GZIP, bzip2, XZ (single/concatenated, Delta/BCJ filters, multi-block
    parallel decoding and streaming through temporary spools), LZ4 (including
    legacy linked frames), Unix compress `.Z`, Zstandard (formatted/raw
    dictionaries, concatenated-frame parallelism, single-frame Raw/RLE block
    parallelism), legacy LZMA1.
  - LHA/LZH header levels 0–3 and `-lh0-` through `-lh7-`, `-lz5-`, `-lzs-`.
  - 7z: Copy, LZMA, LZMA2, PPMd, bzip2, Deflate, Zstd, BCJ/BCJ2/Delta, solid
    folders, encoded headers, 7zAES data/header encryption with `--password`.
  - RAR5/RAR4: Store, compressed/solid entries through `rar-reader`, filters,
    CRC32/BLAKE2sp verification, multi-volume joining (`--rar-part` /
    `open_rar_parts`).
  - CAB: Store, MSZIP, LZX, Quantum, multiple folders, multiple cabinets,
    continued-folder merging and split CFDATA block reassembly.
  - Unix ar/`.deb`, CPIO (newc/crc/odc/binary), and compressed `.deb` members
    streamed from input ranges to disk spools.
- **Performance**: CRC-32 uses the `crc32fast` SIMD-capable backend; parallel
  decoding is available for independent ZIP entries, XZ blocks, LZ4 independent
  blocks, Zstandard concatenated frames and single-frame Raw/RLE blocks, CAB
  folders, DEFLATE stored blocks, and TAR sparse extraction avoids materializing
  logical holes in memory.
- **Safety and verification**: path traversal/absolute path/drive/reserved-name
  rejection, NFKC collision checks, exclusive output creation, bounded decoder
  limits, corruption resilience tests, and formal reference models (Quint with
  Apalache and Lean 4).

### Verification

At release preparation time: `./scripts/verify.sh` passed with **440 Rust
tests** (codecs 148, formats 129, extract 41, archive 78, CLI 44), **66**
store-only archive tests, **440** tests on Rust 1.88.0 MSRV, Linux/Windows/WASM
compile checks, Quint/Apalache checks, and the Lean axiom audit. A fresh clone
from the private GitHub repository was also tested with `cargo test --workspace`
and CLI probe/verify/extract on the bundled design example.

### Known limitations

- Not implemented: RAR 1.5/2.x old compression, RAR4 solid streams, RAR7
  compression algorithm version 1, RAR5 reserved methods 6–7, and encrypted
  RAR archives.
- Not implemented: split/multi-volume ZIP or 7z (`.7z.001`) joining, encrypted
  ZIP/APK/JAR handling, ZIP SFX leading-garbage skipping, and ZIP methods other
  than Store/Deflate/Deflate64/bzip2/LZMA/Zstd/XZ.
- Not implemented: LHA split archives/SFX and methods other than the supported
  `-lh0-`…`-lh7-`, `-lz5-`, `-lzs-`; 7z complex multi-input/multi-output coders
  other than BCJ2; `.iso`, `.wim`, `.dmg`.
- History-dependent DEFLATE compressed blocks and Zstandard type-2 compressed
  blocks are not parallelized within a single stream/frame. Raw/RLE Zstandard
  blocks and DEFLATE stored blocks are parallelized.
- LHA, 7z and compressed RAR decode to a spool when opened; they do not provide
  selective lazy decoding. Other non-ZIP formats outside the incremental
  streaming list still use bounded in-memory normalization. Opening-stage
  Ctrl-C/progress and complete low-memory handling of very large archives are
  not guaranteed.
- Not implemented: TAR link restoration, compound TAR filters, CPIO special
  nodes/nested archives, bzip2 randomized blocks, LZ4 preset dictionary IDs,
  automatic `.deb` nested extraction, `.deb` signature verification.
- Mobile FFI (UniFFI/Swift/Kotlin/Flutter), real-device testing, Miri,
  long-running fuzzing, systematic external differential testing, and
  multi-host/storage benchmarks are not implemented. Formal proofs cover the
  reference models, not the product Rust code (no Charon/Aeneas refinement
  proof).
- GitHub Actions is currently disabled on the private repository; verification
  is primarily local (`./scripts/verify.sh`). The workflow file is included but
  has not been run on GitHub.
- License notices and fixture provenance have been documented in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and corpus READMEs, but a
  final human legal review is recommended before public redistribution.

[0.1.0]: https://github.com/shige0501/Arcty/releases/tag/v0.1.0
