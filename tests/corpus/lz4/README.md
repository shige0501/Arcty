# LZ4 test fixtures

All files in this directory are synthetic test data generated for Arcty's
tests and are distributed under the repository's MIT OR Apache-2.0 license.
They contain no third-party content.

- `multiblock.lz4` (2,115 bytes): an LZ4 frame generated with the `lz4` CLI
  v1.11.1 from `b"multiblock-lz4-payload-".repeat(20000)`. It uses independent
  64 KiB blocks and a content checksum, exercising parallel independent-block
  decoding.
- `multiblock_legacy.lz4` (43,636 bytes): a legacy LZ4 frame generated from
  `b"legacy-multiblock-payload-0123456789\n".repeat(300000)`, exercising
  linked multi-block legacy decoding.
- `deb_data.tar.lz4` (157 bytes): synthetic `.deb` `data.tar.lz4` member
  containing one regular file `z.txt` with `hello lz4 deb tar\n`.

SHA-256:

```text
89cadb12d12af48d17ca1a9116b95054ccf1269238404e5af4fe46ae77c643e6  multiblock.lz4
61f95ea5ced1e92499f563e1234ac7fca9a242c0cf95169bd79a55d450b0a281  multiblock_legacy.lz4
aab64bf7c7fa05a5fbb2d0d24886d8bcb30c8e7f299f3c05f7c8ca58cfc1bdea  deb_data.tar.lz4
```
