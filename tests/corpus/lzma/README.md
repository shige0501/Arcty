# Legacy LZMA fixtures

`deb_data.tar.lzma` is a synthetic `.deb` `data.tar.lzma` member used to test
streaming of legacy LZMA1 members directly into the TAR spool. It contains one
regular file `z.txt` with the 20 bytes `hello lzma deb tar\n`. The archive is
generated test data distributed under the repository's MIT OR Apache-2.0
license.

Generated with XZ Utils 5.8.5 (`xz --format=lzma -c deb_data.tar`); the TAR
member was built with Python 3.15 `tarfile` (`USTAR_FORMAT`, mode 0644, mtime 0,
empty owner names).

SHA-256:

```text
a4be2e6ae0303a2d0e872a133186863bc64dea9a79f2d1b5cab59b8792cd3f10  deb_data.tar.lzma
```
