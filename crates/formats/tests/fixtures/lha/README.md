# LHA/LZH test fixtures

These archives and payloads are test-only data. They are not linked into the
library, and no code from any LHA implementation is vendored or copied into
Arcty.

## How the archives were produced

All archives were generated with an unmodified build of **LHa for Unix**
`1.14i-ac20261125` (upstream `jca02266/lha`, commit
`a1df017f297c4092dfab1deaf76340d014b765c7`), built from source in `/tmp` and
used only as an external fixture generator:

```sh
git clone https://github.com/jca02266/lha.git /tmp/lha-src
cd /tmp/lha-src
autoreconf -fi && ./configure --prefix=/tmp/lha-install && make -j4 && make install
```

The payload files were written by the small deterministic Python script below
and stamped with `2026-01-02T03:04:05Z` (`1767323045`). Archives were created
with `TZ=UTC`, so DOS timestamps and Unix timestamps are reproducible:

```sh
cd /tmp/lha-fixture-src
LHA=/tmp/lha-install/bin/lha; OUT=../lha-fixtures; export TZ=UTC
$LHA aq -o5 -0 $OUT/level0_lh5.lzh hello.txt empty.txt repeat.txt sub/random.bin
$LHA aq -o5 -1 $OUT/level1_lh5.lzh hello.txt empty.txt repeat.txt sub/random.bin
$LHA aq -o5 -2 $OUT/level2_lh5.lzh hello.txt empty.txt repeat.txt sub/random.bin
$LHA aq -z  -0 $OUT/level0_lh0.lzh hello.txt empty.txt repeat.txt
$LHA aq -z  -1 $OUT/level1_lh0.lzh hello.txt empty.txt repeat.txt
$LHA aq -z  -2 $OUT/level2_lh0.lzh hello.txt empty.txt repeat.txt
$LHA aq -o6 -2 $OUT/level2_lh6.lzh hello.txt empty.txt repeat.txt sub/random.bin
$LHA aq -o7 -2 $OUT/level2_lh7.lzh hello.txt empty.txt repeat.txt sub/random.bin
$LHA aq -o5 -2 $OUT/level2_meta.lzh hello.txt emptydir sub link.txt
$LHA aq -o5 -0 $OUT/level0_meta.lzh hello.txt emptydir sub link.txt
$LHA aq -o5 -2 $OUT/level2_dict_lh5.lzh dict.bin
$LHA aq -o1 -2 $OUT/level2_lh1.lzh hello.txt empty.txt repeat.txt
```

`-z` stores without compression (`-o0` is not a valid LHa option and falls back
to another method). `-o1` is used deliberately for `level2_lh1.lzh` to exercise
the legacy LHarc adaptive-Huffman `-lh1-` decoder on a real archive. `link.txt` is a
symbolic link to `hello.txt`; `emptydir` and `sub` are directories. `dict.bin`
is 8,191 deterministic pseudo-random bytes followed by a copy of the first
2,048 bytes, so the `-lh5-` encoder emits a long-distance back-reference.

Payload generation (Python 3; `random.Random` uses the standard MT19937
implementation):

```python
import os, random
os.makedirs('sub', exist_ok=True)
os.makedirs('emptydir', exist_ok=True)
open('hello.txt','wb').write(b'Hello, LHA world!\n')
open('empty.txt','wb').write(b'')
open('repeat.txt','wb').write((b'The quick brown fox jumps over the lazy dog. 0123456789\n'*60)+b'END\n')
r = random.Random(1234)
open('random.bin','wb').write(bytes(r.randrange(256) for _ in range(1500)))
open('sub/random.bin','wb').write(bytes(r.randrange(256) for _ in range(1500)))
r2 = random.Random(9191)
prefix = bytes(r2.randrange(256) for _ in range(8191))
open('dict.bin','wb').write(prefix + prefix[:2048])
stamp = 1767323045
for root, dirs, files in os.walk('.'):
    for name in files + dirs:
        p = os.path.join(root, name)
        if not os.path.islink(p):
            os.utime(p, (stamp, stamp))
os.symlink('hello.txt', 'link.txt')
os.utime('link.txt', (stamp, stamp), follow_symlinks=False)
```

(The symlink mode recorded in the archive is `0120755`, and its mtime is the
same fixed stamp as the regular files.)

## Fixture list

| Archive | Level | Methods inside | Bytes | SHA-256 |
| --- | --- | --- | --- | --- |
| `level0_lh0.lzh` | 0 | `-lh0-` | 3519 | `b5b62ff073f88142112bce482a5a6a520443707fab82cfeeae57ebea0b3337d8` |
| `level0_lh5.lzh` | 0 | `-lh5-`, `-lh0-` | 1792 | `6e846310cdfb2403904dff10a35378507f4dcb3b6fbb58e63832ccd54006c4da` |
| `level0_meta.lzh` | 0 | `-lh5-`, `-lhd-` | 1753 | `426bfa4717faf5426a09c1a26aba3b71ca5605b3d2edcc0dcaef3f7837ca5608` |
| `level1_lh0.lzh` | 1 | `-lh0-` | 3549 | `0a44e1c9cc0733c4ab7bcf8f4e312046b00f790911babf2b46d12ddd42b9aadf` |
| `level1_lh5.lzh` | 1 | `-lh5-`, `-lh0-` | 1835 | `83d1a8ffde62fb076de2110d3bfb2d8a277cbdda4e8180d66eed56373608ca24` |
| `level2_dict_lh5.lzh` | 2 | `-lh5-` | 8313 | `c6e96e682dd06aedc8ba4810752afed0496ff71cf7d76a31acf4f67d47e2a0bf` |
| `level2_lh0.lzh` | 2 | `-lh0-` | 3549 | `1889d31609fdc8fae46d451cd2f05863ba9b3d1b9fc6e5181b3a9e4ce3eb3e2b` |
| `level2_lh1.lzh` | 2 | `-lh1-`, `-lh0-` | 340 | `e92dc6272d03a0996878767c6547467a1378da6540da7f20426f137b575114bb` |
| `level2_lh5.lzh` | 2 | `-lh5-`, `-lh0-` | 1835 | `311fbb2aa3701403a4fbf2ce9b5773a9fc07af571e7f9f1b164befabd8ac4cae` |
| `level2_lh6.lzh` | 2 | `-lh6-`, `-lh0-` | 1835 | `3539ffea864d1cca368dd38ac8e521d33800dade3c10471a9ca82fe3efaf215c` |
| `level2_lh7.lzh` | 2 | `-lh7-`, `-lh0-` | 1835 | `65f5f20f11ca410dfc8f2ab47c8a55744802ff6e633b66f8aece9c2b3cb69ee4` |
| `level2_meta.lzh` | 2 | `-lh5-`, `-lh0-`, `-lhd-` | 1812 | `b9349d9ceb875f3dbdf3aea8fd4b3275b027da3e06721484ca1c47423a733c44` |

`level2_lh1.lzh` and `level2_dict_lh5.lzh` were added after the first batch;
their generation uses the same script and options shown above.

Expected payloads live in `payload/`:

| Payload | Bytes | SHA-256 |
| --- | --- | --- |
| `hello.txt` | 18 | `c125dc66a2934250f5800739aec3d3740571871299251c3d777595c8e8a4d292` |
| `empty.txt` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `repeat.txt` | 3364 | `16ee7a24b7715d977bb6319635c5b85dc66968ca2335c5f8da15133ec511ccdc` |
| `random.bin` | 1500 | `816e332022813bdd0539fe3d1351c7a96c9f274633635deb604b0ba489c3bfbd` |
| `sub_random.bin` | 1500 | `67513549167c9373471b53934358bcdcec2a569e9d66a25438b0f28bfde96ee8` |
| `dict.bin` | 10239 | `3cff41892d378f738e5dd4f6669f398f4351fe1af259ea9664af34ad65957441` |

## Independent verification

Every archive was checked with **Lhasa 0.6.0** (`brew install lhasa`,
upstream `fragglet/lhasa`, commit
`75ed83559f23e9538e0045c62f53f77ab03d03d6`), which tests every member's
compressed stream and CRC-16:

```sh
for f in *.lzh; do /opt/homebrew/bin/lha t "$f" || echo "FAILED $f"; done
```

All twelve archives pass. As a second independent check, Python `lhafile`
0.4.1 (PyPI, BSD license) decoded the `-lh5-`/`-lh6-`/`-lh7-` members of
`level1_lh5.lzh`, `level2_lh5.lzh`, `level2_lh6.lzh`, `level2_lh7.lzh` and
`level2_dict_lh5.lzh` to bytes equal to the payloads above. `lhafile` 0.4.1
cannot open these level-0 archives or stored-only archives because of its own
format limitations; it was not used as the acceptance oracle.

During development the decoders were also compared against larger archives
generated the same way (about 4.2 MB of decoded output across `-lh5-`, `-lh6-`
and `-lh7-` at levels 0, 1 and 2, including long-distance matches and
incompressible stored members). Those temporary archives are not committed.

## Sources consulted and license constraints

* [LHa for Unix `header.doc.md`](https://github.com/jca02266/lha/blob/master/header.doc.md)
  — public description of header levels 0, 1 and 2, method IDs, OS IDs and
  extended header types. Used for the field layout and extended-header
  semantics.
* LHa for Unix source (`src/header.c`, `src/huf.c`, `src/dhuf.c`,
  `src/slide.c`, `src/bitio.c`, `src/lha_macro.h`) and Lhasa source
  (`lib/lha_file_header.c`, `lib/ext_header.c`, `lib/lh_new_decoder.c`,
  `lib/lh5_decoder.c`, `lib/lh6_decoder.c`, `lib/lh7_decoder.c`,
  `lib/tree_decode.c`, `lib/crc16.c`) — consulted as behavioral references
  for framing, CRC parameters, bit order, table alphabets and dictionary
  parameters. Arcty's implementation is a separate Rust rewrite; no C code,
  tables or data files were copied into the repository.
* Lhasa's manual and source are ISC licensed. LHa for Unix's README states
  that most sources follow the terms in `man/lha.man`, while the license for
  `src/header.c` is still undecided. For that reason the generator is built
  and run only from `/tmp`; neither project is a runtime, build or vendored
  dependency of Arcty. The archive bytes in this directory contain only the
  synthetic payloads above.
* Python `lhafile` 0.4.1 is BSD licensed and was installed only in a temporary
  `/tmp` virtual environment for independent verification.

## Parser/decoder scope notes

* Supported header levels: 0, 1, 2, 3. Split/multi-volume archives are not
  supported. `level2_lh3.lzh` is a synthetic level-2 archive with a 404-byte
  `-lh3-` payload produced by a small test-side MSB-first bit writer: block 1
  uses a 9-bit literal/length tree (symbols 0..256), the fixed lh3 offset
  table, literal `A` and a length-3/distance-1 match; block 2 uses the same
  literal tree, a dynamic 7-bit offset table, literal `B` and a length-3/
  distance-1 match. The decoded output is `AAAABBBB` (CRC-16 0x1ba3).
  `level2_lh2.lzh` is a synthetic level-2 archive whose `-lh2-`
  payload was generated from `payload/repeat.txt` with the `compcol` 0.7.0
  encoder (88 bytes, CRC-16 0xf6bf). `level3_lh5.lzh` is a synthetic level-3 wrapper around the real
  LH5 compressed bytes of `repeat.txt` from `level2_lh5.lzh`, with extended
  type-1 filename `repeat.txt` and type-2 directory `dir` blocks (so the
  resolved name is `dir/repeat.txt`); it has no common-CRC extended header.
* Decodable methods: `-lh0-` (stored), `-lh1-` (4 KiB dictionary, legacy
  adaptive Huffman), `-lh2-` (8 KiB dictionary, adaptive literal/length and
  position Huffman through `compcol` 0.7.0), `-lh3-` (8 KiB dictionary,
  static literal/length and position Huffman), `-lh4-` (same static-Huffman layout as `-lh5-`),
  `-lh5-` (8 KiB dictionary), `-lh6-`
  (32 KiB dictionary), `-lh7-` (64 KiB dictionary), `-lz5-` (legacy LArc
  4 KiB ring) and `-lzs-` (legacy LArc 2 KiB ring). Other methods such as
  Other methods such as `-lh8-` are listed with their raw five-byte ID and fail decoding with
  `UnsupportedMethod`; they are never skipped. LHA has no standard encrypted
  method ID, so any non-standard/encrypted method likewise remains unsupported
  and fails explicitly (or fails the CRC check if it masquerades as a known
  method).
* Names are never character-set decoded. Level-0/1 base pathnames are kept as
  stored (including `0xFF` path separators); a single trailing NUL is removed.
  Level-2 `0x02` directory headers use `0xFF` as a structural separator and it
  is rendered as `/` when joined with the `0x01` filename. Symlink names keep
  `|target` as stored.
* Header level 2 requires a zero-size terminator; zero padding after it is
  accepted and non-zero trailing bytes are rejected. Level-0/1 accept clean
  EOF after the last member. Bytes after an explicit end marker must all be
  zero.
* The compressed decoders ignore bytes after the command that produces the
  declared original size, matching reference behavior; `LhaEntry::decode`
  checks the supplied compressed length, decoded size and CRC-16.
