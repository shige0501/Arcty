# Third-party notices

Arcty itself is distributed under MIT OR Apache-2.0 (see `LICENSE-MIT` and
`LICENSE-APACHE`). The Rust build also uses the following crates from
crates.io. The license identifiers below come from `cargo metadata` for the
locked dependency graph; consult each crate's distribution for its complete
license text.

| Crate | Version | License (SPDX expression as declared) |
| --- | --- | --- |
| bitflags | 2.13.2 | MIT OR Apache-2.0 |
| block2 | 0.6.2 | MIT |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| cfg_aliases | 0.2.2 | MIT |
| core_detect | 1.0.0 | MIT/Apache-2.0 |
| ctrlc | 3.5.4 | MIT OR Apache-2.0 |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT |
| encoding_rs | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| libc | 0.2.192 | MIT OR Apache-2.0 |
| lzxd | 0.2.7（`vendor/lzxd` にローカルパッチ版） | MIT OR Apache-2.0 |
| multiversion_no_op | 1.0.0 | Apache-2.0 OR MIT |
| nix | 0.32.0 | MIT |
| objc2 | 0.6.5 | MIT |
| objc2-encode | 4.1.0 | MIT |
| rustversion | 1.0.23 | MIT OR Apache-2.0 |
| ruzstd | 0.9.1（`vendor/ruzstd` にローカルパッチ版） | MIT |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT |
| unicode-normalization | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 |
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
