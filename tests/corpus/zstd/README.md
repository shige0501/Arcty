# Zstandard test fixtures

All files here are synthetic test data generated for Arcty's tests and are
distributed under the repository's MIT OR Apache-2.0 license. They contain no
third-party content.

## Raw content dictionary fixtures

`raw_dict` (5,180 bytes) and `raw_dict_payload.zst` (410 bytes) were generated
with the Zstandard CLI 1.6.0 (`zstd`, 64-bit). `raw_dict` has no formatted
dictionary magic; it is used as a raw content dictionary.

```sh
python3 - <<'PY'
dict_data = (b"raw content dictionary phrase: Arcty zstandard history window. 0123456789\n" * 70)
open("raw_dict", "wb").write(dict_data)
payload = b"".join(
    [dict_data[i:i+128] + b"payload marker %03d\n" % i for i in range(0, len(dict_data), 128)]
)
payload += dict_data[:1000] + b"end of raw dictionary payload\n"
open("raw_payload", "wb").write(payload)
PY
zstd -q -f -D raw_dict -o raw_dict_payload.zst raw_payload
```

The expected decoded payload is 7,022 bytes. `zstd -q -f -d -D raw_dict
raw_dict_payload.zst` reproduces it, while decompression without the dictionary
fails with `Data corruption detected`.

SHA-256:

```text
8f634f475cabd6448900a98cf78ed9297a4d84e95683aef790241a2418e0fbfb  raw_dict
7b533a7c3fe4f635f33f4b9a2e3bb27714857c9b9ca496b671bd77bb8b354d5c  raw_dict_payload.zst
```


## Formatted dictionary and `.deb` fixtures

`dict` (1,636 bytes), `dict_payload.zst` (46 bytes), `dict_payload.zip`
(153 bytes), and `deb_data.tar.zst` (108 bytes) are synthetic fixtures
generated for Arcty tests with Zstandard CLI 1.6.0 and standard ZIP tooling:

- `dict_payload.zst` decompresses with `dict` to
  `b"dictionary payload from zstd with dictionary\n".repeat(20)`.
- `dict_payload.zip` is a synthetic ZIP using method 93 (Zstd) with the same
  dictionary payload.
- `deb_data.tar.zst` is a synthetic `.deb` `data.tar.zst` member compressed
  with `dict`, containing `z.txt` with `hello dict zstd deb tar\n`.
