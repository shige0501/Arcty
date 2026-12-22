# Third-party notices

Arcty itself is distributed under MIT OR Apache-2.0 (see `LICENSE-MIT` and
`LICENSE-APACHE`). The Rust build also uses the following crates from
crates.io. The license identifiers below come from `cargo metadata` for the
locked dependency graph; consult each crate's distribution for its complete
license text.

| Crate | Version | License (SPDX expression as declared) |
| --- | --- | --- |
| aes | 0.8.4 | MIT OR Apache-2.0 |
| bitflags | 2.13.2 | MIT OR Apache-2.0 |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 |
| block-padding | 0.3.3 | MIT OR Apache-2.0 |
| block2 | 0.6.2 | MIT |
| cbc | 0.1.2 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| cipher | 0.4.4 | MIT OR Apache-2.0 |
| compcol | 0.7.0 | MIT |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 |
| cfg_aliases | 0.2.2 | MIT |
| core_detect | 1.0.0 | MIT/Apache-2.0 |
| ctrlc | 3.5.4 | MIT OR Apache-2.0 |
| digest | 0.10.7 | MIT OR Apache-2.0 |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT |
| encoding_rs | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| generic-array | 0.14.7 | MIT |
| inout | 0.1.4 | MIT OR Apache-2.0 |
| libc | 0.2.192 | MIT OR Apache-2.0 |
| lzxd | 0.2.7（`vendor/lzxd` にローカルパッチ版） | MIT OR Apache-2.0 |
| multiversion_no_op | 1.0.0 | Apache-2.0 OR MIT |
| nix | 0.32.0 | MIT |
| objc2 | 0.6.5 | MIT |
| objc2-encode | 4.1.0 | MIT |
| rustversion | 1.0.23 | MIT OR Apache-2.0 |
| ppmd-rust | 1.6.0 | CC0-1.0 OR MIT-0 |
| rar-reader | 0.1.0 | BSD-2-Clause |
| ruzstd | 0.9.1（`vendor/ruzstd` にローカルパッチ版） | MIT |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT |
| twox-hash | 2.1.5 | MIT |
| typenum | 1.20.1 | MIT OR Apache-2.0 |
| unicode-normalization | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| version_check | 0.9.5 | MIT/Apache-2.0 |
| windows-link | 0.2.1 | MIT OR Apache-2.0 |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 |

## ruzstd

Zstandard decoding uses `ruzstd` 0.9.1, licensed under the MIT License:

The source is vendored under `vendor/ruzstd` and carries a small local patch
that adds `Dictionary::from_raw_content` and lets `FrameDecoder` use a
registered raw content dictionary (ID 0) when a frame does not name a
dictionary ID. The license text below is reproduced from the vendored crate.

```
MIT License

Copyright (c) 2019 Moritz Borcherding

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## lzxd

CAB LZX folder decoding uses `lzxd` 0.2.7, licensed under MIT OR
Apache-2.0. The source is vendored under `vendor/lzxd`; the local patch fixes
E8 translation for an absolute offset of zero (matching CAB LZX / libmspack
behavior). The upstream license texts are included as `vendor/lzxd/LICENSE-MIT`
and `vendor/lzxd/LICENSE-APACHE`.


## rar-reader

RAR4/RAR5 compressed, solid, filtered and BLAKE2sp entries are decoded with
`rar-reader` 0.1.0 (pure Rust, no runtime dependencies beyond std), a port of
libarchive's RAR readers. It is distributed under the BSD-2-Clause license:

```text
Copyright (c) 2003-2007 Tim Kientzle
Copyright (c) 2011 Andres Mejia
Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
Copyright (c) 2026 Josh Lambert
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE.
```


## ppmd-rust

7z PPMd variant H folders are decoded with `ppmd-rust` 1.6.0 (pure Rust,
`#![forbid(unsafe_code)]`, MSRV 1.82). It is a port of the public-domain PPMd
code by Igor Pavlov / Dmitry Shkarin and is licensed under CC0-1.0 or MIT-0,
at the user's option.


## compcol

CAB Quantum folders and LHA `-lh2-` entries are decoded with `compcol` 0.7.0
(no_std, MIT, MSRV 1.88; only the `alloc`, `quantum` and `lha` features are
enabled). The crate is used at runtime and is not vendored.

The CAB Quantum regression fixture `tests/corpus/cab/quantum_mixed.cab` is the
unmodified `libmspack/test/test_files/cabd/mszip_lzx_qtm.cab` file from
libmspack's test data (LGPL-2.1; used only as a test fixture, not linked into
Arcty). The split multi-volume fixtures `tests/corpus/cab/split_mszip.part1.cab`
through `split_mszip.part5.cab` are the unmodified
`cabextract/test/cabs/split-1.cab` through `split-5.cab` files from the same
repository (LGPL-2.1; test fixtures only).


## crc32fast

CRC-32 checksums are computed through `crc32fast` 1.5.6 (MIT OR Apache-2.0,
MSRV 1.63), which selects SIMD / PCLMULQDQ accelerated implementations at
runtime where available and otherwise uses a portable table backend.


## Test fixture provenance

All synthetic corpus data created for Arcty (including LZMA, Zstandard, LZ4,
Unix compress, synthetic CAB files, LHA synthetic wrappers, 7z/PPmd/BCJ2 and
RAR generation outputs) is distributed under the repository's MIT OR
Apache-2.0 license unless noted below.

- `tests/corpus/cab/quantum_mixed.cab`, `split_mszip.part1.cab` through
  `split_mszip.part5.cab`, and the libarchive LZX fixtures are third-party
  test data as described in `tests/corpus/cab/README.md` (libmspack/cabextract
  LGPL-2.1 test data; libarchive BSD-2-Clause test fixtures). They are used
  only as test inputs and are not linked into Arcty.
- `archive-design-examples.zip` (and its copy under `tests/corpus/`) contains
  project-generated design verification examples (`Backref.lean`,
  `extraction.qnt`, `backref.rs`, `overlap.zip`, README) created for Arcty.
- RAR, 7z and LHA archives were generated with RARLAB RAR 7.12/6.24,
  7-Zip 23.01/25.01, and LHa for Unix respectively, using only synthetic
  payloads; those tools are not redistributed in this repository. See the
  individual corpus README files for commands, tools and SHA-256 hashes.
