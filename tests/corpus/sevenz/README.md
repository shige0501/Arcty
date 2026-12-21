# 7z test fixtures

All `.7z` files in this directory were created for Arcty's 7z reader tests with
the official 7-Zip 23.01 console binary for macOS arm64 (`7zz`, Copyright (c)
1999-2023 Igor Pavlov), downloaded from
<https://www.7-zip.org/a/7z2301-mac.tar.xz> into `/tmp/arcty-7z-tools` and
used only as a fixture generator/verifier. No 7-Zip code is linked or shipped.
The archives contain only the trivial test payloads described below and are
distributed under the repository's MIT OR Apache-2.0 license, like the rest of
`tests/corpus`.

## Payloads

`payload/` (all timestamps set with `find payload -exec touch -t 202401020304.05 {} +`,
which is 2024-01-02 03:04:05 Asia/Tokyo = 2024-01-01 18:04:05 UTC, FILETIME
`133486058450000000`):

- `alpha.txt`: `hello, 7z! Copy method stores these bytes verbatim.\n` (52 bytes)
- `beta.txt`: two copies of `The quick brown fox jumps over the lazy dog.\n`
  followed by `0123456789 0123456789 0123456789\n` (123 bytes)
- `gamma.bin` (7493 bytes): for `i in range(64)`, append `bytes([i % 251]) * (i + 1)`,
  then `b'Arcty seven-z payload block %02d: ' % i`, then `b'abc123XYZ' * (i % 7 + 1)`,
  then `b'\n'`; finally append `bytes(range(256)) * 4`.
- `empty.txt`: empty file.
- `日本語ファイル.txt`: UTF-8 text `日本語のファイル名と内容。\n` (40 bytes).
- `dir/nested.txt`: `nested file\n`.
- `dir/subdir/deep.txt`: `deep file\n`.

`payload2/` (same timestamp):

- `random.bin` (16384 bytes): `random.Random(20261221).randbytes(16384)`; the
  same bytes are committed at `tests/corpus/sevenz_payload/random.bin`.
- `large_repeat.bin` (4,526,500 bytes): with
  `block = bytes((i * 73 + (i >> 5) * 19 + 11) & 0xff for i in range(4096))`,
  for `j in range(1100)` append `block` then `b'chunk-marker-%05d-' % j`.

## Commands (run from the payload directory)

```
FILES="alpha.txt beta.txt gamma.bin empty.txt 日本語ファイル.txt dir"
7zz a -t7z -m0=Copy   -mhc=off -bd -y ../out/copy_unencoded.7z $FILES
7zz a -t7z -m0=Copy   -mhc=on  -bd -y ../out/copy_encoded.7z   $FILES
7zz a -t7z -m0=LZMA   -mhc=off -ms=off -bd -y ../out/lzma_unencoded.7z  $FILES
7zz a -t7z -m0=LZMA   -mhc=on  -ms=off -bd -y ../out/lzma_encoded.7z    $FILES
7zz a -t7z -m0=LZMA2  -mhc=off -ms=off -bd -y ../out/lzma2_unencoded.7z $FILES
7zz a -t7z -m0=LZMA2  -mhc=on  -ms=off -bd -y ../out/lzma2_encoded.7z   $FILES
7zz a -t7z -m0=LZMA2  -mhc=on  -ms=on  -bd -y ../out/lzma2_solid.7z     $FILES
7zz a -t7z -m0=LZMA   -mhc=on  -ms=on  -bd -y ../out/lzma_solid.7z      $FILES
7zz a -t7z -m0=LZMA2  -mhc=off -ms=off -md=1m -mfb=64 -mlc=0 -mlp=2 -mpb=1 -mmf=bt4 \
    -bd -y ../out/lzma2_props.7z alpha.txt beta.txt gamma.bin
7zz a -t7z -m0=LZMA   -mhc=off -ms=off -md=1m -mfb=64 -mlc=1 -mlp=2 -mpb=3 -mmf=bt4 \
    -bd -y ../out/lzma_props.7z alpha.txt beta.txt gamma.bin
7zz a -t7z -m0=BCJ -m1=LZMA2 -mhc=off -bd -y ../out/bcj.7z alpha.txt beta.txt gamma.bin
7zz a -t7z -m0=LZMA2 -psecret -mhe=off -bd -y ../out/encrypted_data.7z alpha.txt beta.txt
7zz a -t7z -m0=LZMA2 -psecret -mhe=on  -bd -y ../out/encrypted_header.7z alpha.txt beta.txt
7zz a -t7z -m0=Copy -mhc=off -v4k -bd -y ../out/split.7z alpha.txt beta.txt gamma.bin
# only the first volume is committed, as split_first_volume.7z.001

# from payload2/
7zz a -t7z -m0=LZMA2 -mhc=off -ms=off -bd -y ../out/lzma2_random.7z random.bin
7zz a -t7z -m0=LZMA2 -mhc=on  -ms=off -bd -y ../out/lzma2_large.7z large_repeat.bin

# from an empty directory, with no input files
7zz a -t7z -bd -y /absolute/path/empty_archive.7z
```

Notes:

- `-mhc=off` writes a plain `kHeader`; `-mhc=on` writes `kEncodedHeader` with
  the packed header compressed by the archive's default method (Copy for
  `copy_encoded.7z`, LZMA/LZMA2 for the others).
- `-ms=on` makes one solid folder with six substreams for the streamed files.
- `lzma2_random.7z` starts with an uncompressed LZMA2 chunk (`0x01` reset then
  `0x02` continuation chunks); `lzma2_large.7z` has multiple compressed chunks
  (`0xFF` dictionary/properties reset followed by a `0x80` continuation chunk).
- `bcj.7z` must fail with `UnsupportedMethod([03 03 01 03])`; the encrypted
  fixtures must fail with `Encrypted`; `split_first_volume.7z.001` must fail
  with `MissingVolume`.

## SHA-256

```
4346bde162d1c1e9fb1acdb2caf51e95503bb9bf172243c4f034a78318330a22  sevenz/bcj.7z
04b2aca24a24b44201dd074cc29c834fb43a41dab58da08c1a3c1639733c01e9  sevenz/copy_encoded.7z
7c8ac2bd479fe3630f08f76c5535b7153935ee681005481c9466cf3b88e44300  sevenz/copy_unencoded.7z
5bc3a0638e7c9286a5b28dd5f32cd096bf5dd9c56e2c45afbd5e27d5353ce4ba  sevenz/empty_archive.7z
95a10f06fb0d78c4c3723ffaab6610bca86fd77690a45afaa7dc4c63f4ee6ea4  sevenz/encrypted_data.7z
6ec16f506d4b56253b0b0a551d4cd97171c6d8f4199db8b994ea3c51f1b5ab78  sevenz/encrypted_header.7z
b8357ed2ad89f7edd807b4e3132f582d71d4204424afdd3e8e5c9c6a82e9427e  sevenz/lzma_encoded.7z
27c666dd672e2d81e328c74bb9a60012f32f582b44b17437601d645b22a88b86  sevenz/lzma_props.7z
7a4c3fa7a0985e5d6231daf4299b409cbc25794eeff33d9a974aaea21c265900  sevenz/lzma_solid.7z
750024ef0e533c378e8537c8886532d899143fc946524b4b689c144c4a0358c0  sevenz/lzma_unencoded.7z
a508ab3e52f33dbf0c980322d754a59fb6e5075f978ae16414aca22759f4ec43  sevenz/lzma2_encoded.7z
e422c049542fa9ed02c500030c46c2ce8ff6f772041d636c9e557656b6dbe37b  sevenz/lzma2_large.7z
637dff1a1ed8ed1ed90bd626e5ab1bcaf563857acad8b310353ecaab98034456  sevenz/lzma2_props.7z
d0219028e7ab19eadf1aa473529792f61d6b327eeaa359f8ec37ebe90768979b  sevenz/lzma2_random.7z
7f7a538e3de07b71e84ef3a114e695d11467726cc21d87eda45023fb4dde54b8  sevenz/lzma2_solid.7z
af7d4cfc61476fc4c9119221153f4c5c059e85c7761dd9f72cb4263481a4f9af  sevenz/lzma2_unencoded.7z
51bb7ae1c193c4accb02e946bf5d351cfad0b0ab009d86fd00632c443dfe9d45  sevenz/split_first_volume.7z.001
c52a6bd2e368088011fc8083d187449948cd3c1da515abc019a12f817b06d493  sevenz_payload/random.bin
```
