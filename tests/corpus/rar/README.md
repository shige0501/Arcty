# RAR fixtures

These archives are small real fixtures for the RAR reader in
`crates/formats/src/rar.rs`. They are test data only; no RAR/UnRAR/7-Zip code
is linked into Arcty or used at runtime.

## Sources and tools

* **Format documentation:** RARLAB, "RAR 5.0 archive format",
  <https://www.rarlab.com/technote.htm> (retrieved 2026-12-21). The
  implementation is an independent reader of the documented structures; no
  UnRAR source was copied or ported.
* **Fixture generation:** RARLAB `rar` 7.12 for macOS arm64
  (<https://www.rarlab.com/rar/rarmacos-arm-712.tar.gz>), and `rar` 6.24 for
  the RAR4 archive (<https://www.rarlab.com/rar/rarmacos-arm-624.tar.gz>).
  The RAR trial is used only in `/tmp` to create and verify these fixtures and
  is not redistributed in this repository.
* **Independent verification:** `unrar` 7.12 (bundled with the RAR download),
  7-Zip `7zz` 25.01 for macOS arm64
  (<https://www.7-zip.org/a/7z2501-mac.tar.xz>), and `bsdtar` 3.5.3 /
  libarchive 3.7.4 (system tool).

## Staging tree and generation

The files were created in a temporary staging directory so archive member
names, contents, attributes, and mtimes are known. All regular files were
touched to `2024-01-02 03:04:05` local time (`touch -t 202401020304.05`);
RAR stores that instant as Unix time `1704132245`.

```text
hello.txt              "hello rar5\n" (11 bytes)
dir/nested.bin         bytes 0x00..=0xff followed by 00 ff "binary\r\n" (266 bytes)
empty.txt              empty (0 bytes)
unicode/日本語.txt      "日本語の内容\n" (UTF-8, 19 bytes)
empty-dir/             empty directory
repeat.txt             "arcty rar5 compression fixture line\n" x 200 (7200 bytes)
random.bin             2048 deterministic pseudo-random bytes (incompressible)
solid_a.txt            "solid stream shared prefix alpha beta gamma\n" x 150 (6600 bytes)
solid_b.txt            solid_a.txt + "second file suffix\n" (6619 bytes)
big.bin                3000 bytes: (i * 37 + 11) & 0xff
comment.txt            "Arcty RAR5 fixture comment.\n" (28 bytes)
links/target.txt       "link target contents\n" (21 bytes)
links/symlink.txt      symlink to target.txt
links/hardlink.txt     hard link to links/target.txt
```

Commands run from that staging directory (`FIX` is the fixture output
directory):

```sh
RAR712=/tmp/arcty-rar-tools/rar/rar/rar
RAR624=/tmp/arcty-rar-tools/rar624/rar/rar

$RAR712 a -ma5 -m0 -r -idq "$FIX/rar5_store.rar" \
    hello.txt dir/nested.bin empty.txt unicode/日本語.txt empty-dir
for m in 1 2 3 4 5; do
  $RAR712 a -ma5 -m$m -idq "$FIX/rar5_method$m.rar" repeat.txt
done
$RAR712 a -ma5 -m3 -idq "$FIX/rar5_mixed.rar" repeat.txt random.bin
$RAR712 a -ma5 -m3 -s -idq "$FIX/rar5_solid.rar" solid_a.txt solid_b.txt
$RAR712 a -ma5 -m0 -idq "$FIX/rar5_quickopen.rar" solid_a.txt solid_b.txt
$RAR712 a -ma5 -m0 -psecret -idq "$FIX/rar5_encrypted_entry.rar" hello.txt
$RAR712 a -ma5 -m0 -hpsecret -idq "$FIX/rar5_encrypted_headers.rar" hello.txt
$RAR712 a -ma5 -m0 -zcomment.txt -rr5 -idq "$FIX/rar5_services.rar" hello.txt
$RAR712 a -ma5 -m0 -ol -oh -idq "$FIX/rar5_links.rar" \
    links/target.txt links/symlink.txt links/hardlink.txt
$RAR712 a -ma5 -m0 -v2k -idq "$FIX/rar5_multi.rar" big.bin
$RAR624 a -ma4 -m0 -idq "$FIX/rar4_store.rar" hello.txt
```

RAR 6.24 (the last line) is used because RAR 7.12 no longer creates `-ma4`
archives. The passwords in the two encrypted fixtures are test-only
(`secret` for both the entry password and the header password).

`rar5_quickopen.rar` contains an automatically added quick-open service header
(`QO`) after the two stored files; it is used to exercise service-header data
skipping and larger Store extraction. `rar5_multi.part1.rar` and
`rar5_multi.part2.rar` are both kept so volume-number and split-before/after
flags can be checked.

## Fixture inventory

| File | Bytes | SHA-256 | Purpose |
| --- | ---: | --- | --- |
| `rar5_store.rar` | 527 | `afa1692c1f00a51ffc3323eb3d6c7301f94fad5b6dde5443284d81e66e9eb11f` | RAR5 Store: ASCII, nested binary, empty, UTF-8, directory; main locator extra record; time extra record on the directory |
| `rar5_method1.rar` | 132 | `27be2db48203da71d31ac5d4f36b6ba438bea67b88018329c6c562eabf17c348` | RAR5 compression method 1 (fastest) |
| `rar5_method2.rar` | 131 | `e87cb1d752e481512ddb5f1c899664f77c674cf7a52c6128750bea33f36ecaf0` | RAR5 compression method 2 |
| `rar5_method3.rar` | 131 | `6959c4d592f1cb7fedfa58aa923d22912faa594b1b42007b3389d63557496cea` | RAR5 compression method 3 (normal) |
| `rar5_method4.rar` | 131 | `7c1c46e1c1341cb16b30d2e48c489fc111e2201962efb5a77c244ece795b6ae5` | RAR5 compression method 4 |
| `rar5_method5.rar` | 131 | `93c7370396e2d51611c3bcef24e49d41faa7df0fc3089af59af8c08099b97df2` | RAR5 compression method 5 (maximum) |
| `rar5_mixed.rar` | 2216 | `34daf06c220cf0fc3d6f9eaea825f315e81b26cf985b294d5d27ab9bea05d615` | Method 3 entry (`repeat.txt`) followed by automatically stored method 0 entry (`random.bin`) |
| `rar5_solid.rar` | 201 | `575472ad14e6d088c5540ce17f776bd40c13e842ad6ef4a2d431a7ce40918d6e` | Solid archive: main solid flag and second entry's solid compression bit; methods 3 |
| `rar5_quickopen.rar` | 13440 | `9bfb218e1877f8b7ad9f290f1066fbcc78c42c466c5726b6f001ff4d4130b427` | Two 6.6 KB Store entries plus a `QO` service header |
| `rar5_encrypted_entry.rar` | 133 | `9b5498e841ae79a3ae90c5a02fbe65ef599f4cb298469a1f41bf62b368f8aa41` | Plaintext headers, encrypted Store entry (`-psecret`), file encryption extra record, 16-byte padded data |
| `rar5_encrypted_headers.rar` | 238 | `9e5ab71d385b7778670b8a3937718f4e7b2ef2bddecf3739e0281ee04b7938ed` | Archive encryption header first (`-hpsecret`); headers cannot be listed without decryption |
| `rar5_services.rar` | 362 | `3cce9c60ff9467fd73465e0bb875993a75393b3d663f96c104436d076e55bf4c` | `CMT` comment service header, `RR` recovery service header with service-data extra record and 206-byte data area, main recovery flag |
| `rar5_links.rar` | 240 | `726f6b1d1815492c1cb4b15ed23de6118196485d845672e1a129c1bad28a3c46` | Regular file plus Unix symlink and hard link, each with a file-system redirection extra record and no data |
| `rar5_multi.part1.rar` | 2048 | `b485e4a50119dc685a75bbfbbcfe845863a232af7f9004c63fc0ed25ccfd47f6` | First volume: volume flag, split-after entry, end header points to next volume, 71 bytes of trailing volume padding |
| `rar5_multi.part2.rar` | 1156 | `fe160d4a8710e2e95d457910391c7aa6dee9a827cbd2894fb9679e91b78f1a1a` | Second volume: volume + volume-number flags (number 1), split-before entry |
| `rar4_store.rar` | 81 | `745767b0021a39403268be1ca90b886de6c043c094eff888818ed0cdb2422b28` | Real RAR4 Store archive used to check explicit RAR4 rejection |
| `rar4_method3.rar` | 144 | `362982378043036a3fa87befb0cb018e2e281a775678956190101ebc65b4fc3d` | RAR4 LZSS compressed (`-ma4 -m3`) copy of `repeat.txt`; generated with RAR 6.24 and verified with `unrar t` |

All fixtures are stored in the repository as-is. SFX rejection is tested in
`crates/formats/tests/rar.rs` by prepending synthetic bytes to the real RAR5
and RAR4 fixtures; no executable SFX sample is committed.

## Verification evidence

Recorded 2026-12-21 on macOS arm64:

* `unrar t` (7.12): **OK** for all RAR5 fixtures (including solid, services,
  links, quick-open, and the multi-volume set from either part) and the RAR4
  fixture. The encrypted-entry fixture passes with `-psecret`, and the
  encrypted-headers fixture passes with `-psecret`.
* `7zz t` (25.01): **OK** for every single-volume fixture except
  `rar5_links.rar`, where `7zz l -slt` lists all three entries and their
  `Symbolic Link` / `Hard Link` targets but `7zz t` reports
  `Data Error : links/symlink.txt` (7-Zip's integrity test expects data for
  the link entry, while RAR stores the link target only in the redirection
  record and gives the entry zero data bytes). For the split set,
  `7zz t rar5_multi.part1.rar` passes; `7zz t rar5_multi.part2.rar` alone
  fails because a continuation volume cannot be tested without part 1.
  `7zz l -slt` was also used to confirm declared methods, sizes, CRC values,
  solid/volume flags, and UTF-8 names.
* `bsdtar -tf` (libarchive 3.7.4): lists `rar5_store.rar`, `rar5_method3.rar`,
  `rar5_solid.rar`, `rar5_services.rar`, `rar5_links.rar`,
  `rar5_quickopen.rar`, and `rar4_store.rar`. `bsdtar -xf rar5_store.rar`
  extracted all four files and one directory; extracted SHA-256 values:
  `hello.txt` `daeaaf6d6737a31367bc93ddcbbcbd649b249a9caa39334cc33a8327c12e604c`,
  `dir/nested.bin` `f06fa707d11cec370642aabcab1bbd0eebb92951ca11acd810969afca846f54d`,
  `empty.txt` `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
  `unicode/日本語.txt` `1f06c4462778e16d84ec28f021875dbff3352d5c7d2534c0039d39ef8a3e559b`.
* The Rust tests in `crates/formats/tests/rar.rs` re-check every stored byte
  and CRC32 for the Store fixtures, exact methods/sizes/flags for the
  compressed and solid fixtures, service headers, redirection targets, and
  multi-volume flags. Header corruption, data corruption, truncation, vint
  truncation/overflow, limit handling, and extra-record edge cases are tested
  with mutated fixtures and spec-derived synthetic archives.


## Compressed multi-volume fixture

`multi_compressed.part1.rar` (20,480 bytes, SHA-256
`11eee5bfd68b92b91f103eb8a7caa4538783528ffcbbe9e59a96f4ec9383e3b7`) and
`multi_compressed.part2.rar` (20,077 bytes, SHA-256
`4de1a1f20f62d713fcc478c9cf8194e80488cc3abc399c9414c818881e21d44d`)
were generated with RAR 7.12:

```sh
rar a -ma5 -m3 -v20k multi_compressed.rar payload.bin
```

`payload.bin` is 50,000 bytes produced by a 32-bit LCG starting at
`0x12345678` (`x = x * 1664525 + 1013904223`), emitting `(i * 7) & 0xff`
when `i % 5 == 0` and `x >> 24` otherwise. It exercises compressed RAR5
data split across two volumes.
