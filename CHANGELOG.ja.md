# 変更履歴

[English](CHANGELOG.md) | 日本語

## [0.1.0] - 2026-12-22

**早期公開プレビュー。** Arcty の最初のタグ付きリリースです。書庫を端末内で一覧・検査・展開する Rust ライブラリと CLI を提供します。下記の対応形式では利用できますが、完全なアーカイブスイートではありません。既知の制限は[既知の制限](#既知の制限)と [TODO.md](TODO.md) を参照してください。

### ハイライト

- **ライブラリと CLI**: probe、ページ単位 list、選択／全件 plan、ファイルを書かない verify、トランザクション extract、非上書き export、別プロセスからの再試行、検証・展開・保存中のキャンセル。
- **書庫とコーデック**:
  - ZIP32/ZIP64: Store、Deflate、Deflate64、bzip2、LZMA、Zstd（方法 93 と旧 20）、XZ。JAR/APK の構造分類。
  - TAR: ustar/GNU/pax、longname/longlink、pax メタデータ、base-256 数値、GNU sparse（ゼロコピー仮想オーバーレイ）。
  - GZIP、bzip2、XZ（単一・連結、Delta/BCJ フィルター、複数ブロック並列・一時スプール経由ストリーミング）、LZ4（legacy linked 含む）、Unix compress `.Z`、Zstandard（標準／raw 辞書、連結フレーム並列、単一フレーム内 Raw/RLE ブロック並列）、legacy LZMA1。
  - LHA/LZH ヘッダーレベル 0〜3、`-lh0-`〜`-lh7-`、`-lz5-`、`-lzs-`。
  - 7z: Copy、LZMA、LZMA2、PPMd、bzip2、Deflate、Zstd、BCJ/BCJ2/Delta、ソリッド、圧縮ヘッダー、7zAES データ・ヘッダー暗号化（`--password`）。
  - RAR5/RAR4: Store、`rar-reader` による圧縮・ソリッド、フィルター、CRC32/BLAKE2sp 検証、複数ボリューム結合（`--rar-part` / `open_rar_parts`）。
  - CAB: Store、MSZIP、LZX、Quantum、複数フォルダー、複数キャビネット、フォルダー継続マージ、分割 CFDATA ブロック再結合。
  - Unix ar/`.deb`、CPIO（newc/crc/odc/binary）、圧縮 `.deb` メンバーの範囲読みスプール。
- **性能**: CRC-32 に `crc32fast` の SIMD バックエンドを利用。独立 ZIP 項目、XZ ブロック、LZ4 独立ブロック、Zstandard 連結フレームと単一フレーム内 Raw/RLE ブロック、CAB フォルダー、DEFLATE stored ブロックを並列化。TAR sparse は論理穴をメモリへ展開しない。
- **安全・検証**: パストラバーサル・絶対パス・ドライブ・予約名の拒否、NFKC 衝突検出、排他的出力作成、デコーダー上限、破損入力耐性テスト、Quint/Apalache と Lean 4 の参照モデル。

### 検証

リリース準備時点で `./scripts/verify.sh` 成功。**Rust テスト 440 件**（codecs 148、formats 129、extract 41、archive 78、CLI 44）、Store-only archive テスト **66 件**、MSRV Rust 1.88.0 で **440 件**、Linux/Windows/WASM コンパイル確認、Quint/Apalache、Lean 公理監査を通過。private GitHub リポジトリからの fresh clone でも `cargo test --workspace` と同梱サンプルに対する CLI の probe/verify/extract を確認済みです。

### 既知の制限

- 未実装: RAR 1.5/2.x 旧圧縮、RAR4 ソリッド、RAR7 圧縮アルゴリズム版1、RAR5 予約方式 6〜7、暗号化 RAR。
- 未実装: 分割 ZIP/7z（`.7z.001`）の結合、暗号化 ZIP/APK/JAR、SFX ZIP 先頭ゴミのスキップ、Store/Deflate/Deflate64/bzip2/LZMA/Zstd/XZ 以外の ZIP 方式。
- 未実装: LHA 分割書庫・SFX と上記以外の方式、BCJ2 以外の複雑な多入出力 7z コーダー、`.iso` / `.wim` / `.dmg`。
- 履歴を共有する DEFLATE 圧縮ブロックと Zstandard type2 圧縮ブロックは単一ストリーム／フレーム内で並列化していません。Zstandard Raw/RLE ブロックと DEFLATE stored ブロックは並列化済みです。
- LHA / 7z / 圧縮 RAR は開く段階でスプールへ復号するため、選択項目だけの遅延復号ではありません。増分ストリーミング対象外の非 ZIP 形式は上限付きメモリ正規化経路が残ります。開く段階の Ctrl-C・進捗表示・巨大書庫の完全な低メモリ処理は未保証です。
- 未実装: TAR リンク復元、TAR 複合フィルター、CPIO 特殊ノード／ネスト、bzip2 ランダム化ブロック、LZ4 プリセット辞書 ID、`.deb` 自動ネスト展開、`.deb` 署名検証。
- モバイル FFI（UniFFI/Swift/Kotlin/Flutter）、実機検証、Miri、長時間ファジング、体系的外部差分テスト、複数ホスト／実ストレージのベンチマークは未実施です。形式証明は参照モデルに対するもので、製品 Rust の Charon/Aeneas 対応証明はありません。
- private リポジトリでは GitHub Actions を無効化中です。検証は主にローカルの `./scripts/verify.sh` で行い、workflow ファイルは含まれますが GitHub 上では未実行です。
- 依存ライセンスとフィクスチャ由来は [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) と各コーパス README に記録済みですが、public 化前に人間による最終確認を推奨します。

[0.1.0]: https://github.com/shige0501/Arcty/releases/tag/v0.1.0
