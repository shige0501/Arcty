# CAB test fixtures

The `plain.cab`, `mszip*.cab`, and `multi_folder*.cab` fixtures are synthetic
cabinets used by the existing Arcty CAB tests.

`quantum_mixed.cab` (379 bytes) is the unmodified
`libmspack/test/test_files/cabd/mszip_lzx_qtm.cab` fixture from libmspack
(used only as test data, LGPL-2.1). It contains three single-block folders:
MSZIP `mszip.txt` (57 bytes), LZX `lzx.txt` (187 bytes), and Quantum
`qtm.txt` (59 bytes). Expected contents were checked with 7-Zip 25.01
(`Method = MSZip Quantum:18 LZX:18`).

SHA-256: `0ce0b55fe705b744d41bb361170c0467db30da0c7f9bdd386d5dade71a78e171`.

## LZX fixtures from libarchive

`lzx.cab` and `lzx_e8.cab` are the unmodified decoded files corresponding to
libarchive's test fixtures `test_read_format_cab_3.cab.uu` and
`test_read_format_cab_lzx_e8.cab.uu`, downloaded from
<https://github.com/libarchive/libarchive/tree/master/libarchive/test> on
2026-12-22. They are used only as test data; no libarchive code is linked or
shipped. libarchive is distributed under the BSD-2-Clause license, and its
test fixtures are covered by the same notice.

- `lzx.cab` (289 bytes): LZX window bits 18 (256 KiB), two CFDATA blocks,
  entries `empty` (0 bytes), `dir1/file1` (60 bytes), `dir2/file2` (78 bytes),
  and `zero` (33,000 zero bytes).
- `lzx_e8.cab` (125 bytes): LZX window bits 15 (32 KiB), one CFDATA block,
  entry `e8.bin` (30 bytes) exercising E8 CALL translation including the
  absolute offset zero case.

Both archives were independently extracted with 7-Zip 25.01 during fixture
preparation and the expected bytes are reconstructed in the Arcty facade test.

`multi_volume.p1.cab` (512 bytes) and `multi_volume.p2.cab` (216 bytes) are
libarchive's `test_read_format_cab_multi.p1.cab.uu` and
`test_read_format_cab_multi.p2.cab.uu` fixtures (same libarchive origin and
BSD-2-Clause notice). The two cabinets share set ID 437 and contain the
512-byte uncompressed file `ones` (all bytes `0x01`), split across the two
parts. The facade test opens them in order with `Archive::open_cab_files` and
compares the combined output with 7-Zip 25.01's extraction result.

SHA-256:

```text
e0e679fc38b64ee633dd9d162518f498f70252a10b7670ec7932dfe750cbcea8  lzx.cab
94e940b88b42e83f62847e728c47e4fa86bebed7f34913d8822279f618f248f8  lzx_e8.cab
0dad014b11a122d08a4cb7aca1c76f8bd07cc730f0f7733bc1a885464d5ba33f  multi_volume.p1.cab
4f92ee4ff26d063fd99c28b62f638982d8c6c9d9f82fabef52e8607a8ffa038d  multi_volume.p2.cab
```


## Split multi-volume MSZip fixtures

`split_mszip.part1.cab` through `split_mszip.part5.cab` are the unmodified
`cabextract/test/cabs/split-1.cab` through `split-5.cab` fixtures from
libmspack (LGPL-2.1; test data only). They contain six files
(`small1.bin` 2000, `small2.bin` 8000, `medium1.bin` 40000, `medium2.bin`
50000, `small3.bin` 128, `medium3.bin` 40000), MSZip folders merged across
cabinet boundaries, and CFDATA blocks split across cabinets with `cbUncomp=0`
continuation fragments. Expected lengths/CRC-32 values were checked against
7-Zip 25.01 extraction.

```text
802de38233dbdeb5ff006c14e62c504740320385f16f1db63bcef4811c768413  split_mszip.part1.cab
e364408c0549b8845d929e1d5b85cd8ae53dc7216382fd935f8adad9a1e5f55f  split_mszip.part2.cab
567fff7f7029129643072f62b9ef1256dbfd1e45f8707936cd30f8b735571a71  split_mszip.part3.cab
a3589cdf11e420c39b3e32162d7b59135bb0863dab54eb19a2abb987a7c1f266  split_mszip.part4.cab
fc9ed6b84b2d766019cc8b314ce0199d06f907225fe3604fbfbfafafdb449447  split_mszip.part5.cab
```
