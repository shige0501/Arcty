# Unix compress (`.Z`) test fixtures

All files in this directory are synthetic test data generated for Arcty's
tests and are distributed under the repository's MIT OR Apache-2.0 license.
They contain no third-party content.

- `deb_data.tar.Z` (227 bytes): synthetic `.deb` `data.tar.Z` member containing
  one regular file `z.txt` with `hello Z deb tar\n`, compressed with the system
  Unix `compress` tool (16-bit LZW, block mode).

SHA-256:

```text
d8c1dfe3845a5a1f267115d8127e956ebba21203e13fd049b76cb19fe753a335  deb_data.tar.Z
```
