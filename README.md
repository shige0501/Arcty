# Arcty

マルチフォーマット解凍ライブラリの Rust 実装。基本設計は [archive-design.md](archive-design.md)、実装方針は [docs/architecture.md](docs/architecture.md)、仕様と検証状況は [docs/specifications.md](docs/specifications.md) と [docs/verification.md](docs/verification.md) を参照。

## 現在の到達範囲

- ZIP32・単一ボリューム・非暗号化の Store / Deflate を対象とする。
- EOCD・中央ディレクトリ・ローカルヘッダー・データ記述子（署名あり／なし）を検証し、格納範囲の重複や入力外を拒否する。
- raw DEFLATE（非圧縮・固定・動的ブロック、複数ブロック、32 KiB 履歴、ストリーム分割再開）を自前実装する。
- 一覧、選択／全件計画、ファイルを書かない検査、完成結果の確定、キャンセル、外部保存先への非上書きコピーを提供する。
- ZIP64、暗号化、分割書庫、Store/Deflate 以外の方式、TAR/GZIP/LZH/7z/RAR、モバイル FFI はこの版の対象外。遭遇したら理由を明示して失敗する。

## クイックスタート

```sh
cargo test --workspace
cargo run -p arcty-cli -- list archive-design-examples.zip
cargo run -p arcty-cli -- verify archive-design-examples.zip
cargo run -p arcty-cli -- extract archive-design-examples.zip --output /tmp/arcty-out
```

CLI の詳しい使い方は `cargo run -p arcty-cli -- --help` を参照。

## 検証

```sh
./scripts/verify.sh
```

このスクリプトは Rust の整形・lint・テスト、Quint の型検査とシミュレーション、Lean のビルドと公理検査を実行する。形式検証の範囲は [docs/verification.md](docs/verification.md) の台帳どおりであり、Rust 製品コードの Charon/Aeneas 対応証明は未実施である。

## ライセンス

未決（基本設計では MIT OR Apache-2.0 を候補としている）。

