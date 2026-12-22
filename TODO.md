# Arcty TODO / バックログ

最終更新: 2026-12-22（0.1.0 公開準備時点）

このファイルを残課題の **単一の入口** とする。詳細な検証記録は
[`docs/verification.md`](docs/verification.md)、形式ごとの対応表は
[`README.md`](README.md) と [`docs/specifications.md`](docs/specifications.md) を参照。
過去のラウンド記録や設計メモには当時のスナップショットが残っているため、
現在の未達・未検証項目はこのファイルを優先する。

基準状態: `version = "0.1.0"`、検証基準コミット `c5a9233`、
Rust テスト 440 件成功（codecs 148 / formats 129 / extract 41 / archive 78 / CLI 44）、
Store-only archive テスト 66 件、MSRV 1.88.0、Linux / Windows / WASM コンパイル確認、
`./scripts/verify.sh` 成功（Quint/Apalache、Lean 49 定理の監査を含む）。

---

## P0: 0.1.0 公開前に確認・実施する

- [x] **公開用ドキュメントの整備**
  - [x] README の英語版を用意し、日本語版と 2 言語構成にする（英語を既定、日本語を併記。他の言語は需要を見て追加）
  - [x] 英語版・日本語版で対応形式、既知の制限、テスト件数、ライセンス表記を同期する
  - [x] 0.1.0 リリースノート（`CHANGELOG.md` / `CHANGELOG.ja.md`）に「早期公開プレビュー」であることと主要な未対応機能を明記する
- [x] **ライセンス・由来の確認（文書・記録の監査）**
  - [x] `THIRD_PARTY_NOTICES.md` と `Cargo.lock` の依存ライセンス一覧を再照合する
  - [x] vendored な `vendor/ruzstd`（MIT、ローカルパッチ）と `vendor/lzxd`（MIT OR Apache-2.0、ローカルパッチ）の通知・差分を確認する
  - [x] libmspack / cabextract 由来のテストフィクスチャ（`tests/corpus/cab/quantum_mixed.cab`、`split_mszip.part1..5.cab`。LGPL-2.1 の test data として notice 済み）の由来を記録する
  - [x] RAR 7.12 / RAR 6.24 で生成したテストフィクスチャ、LHA / 7z / LZ4 / Unix compress / Zstandard / LZMA コーパスの由来 README を整備する
  - [x] `rar-reader`（BSD-2-Clause）、`ppmd-rust`（CC0-1.0 OR MIT-0）、`compcol`（MIT）、`crc32fast`（MIT OR Apache-2.0）などの notice が最新の依存関係と一致していることを確認する
  - [ ] 人間による法務・再配布条件の最終確認（記録と由来は整備済み。公開前に確認する）
- [ ] **リリース作業（人間の確認後）**
  - [x] 公開前の最終 `./scripts/verify.sh` と clean な working tree を確認する（検証基準コミット `c5a9233`）
  - [x] private GitHub リポジトリ `shige0501/Arcty` へ `main` を push する（Actions は無効化済み）
  - [x] fresh clone で `cargo test --workspace` と CLI の probe/verify/extract を確認する
  - [x] public への切り替え、0.1.0 のタグ・GitHub prerelease（早期公開プレビュー）を作成する
- [ ] 必要なら crates.io 公開手順を決める
  - [ ] GitHub 上の CI 実走を確認する（現在 Actions 無効・ローカル CI 中心）
- [x] **公開時の注意書き**
  - [x] 長時間ファジング・第三者セキュリティ監査は未実施であることをリリースノートに明記する
  - [x] 重要なデータはバックアップしたうえで試すよう案内する

---

## P1: 形式別の未実装・未検証（優先的に埋めたいもの）

### ZIP / JAR / APK
- [ ] 暗号化 ZIP の復号（従来方式・AES とも）
- [ ] 分割・複数ディスク ZIP の結合
- [ ] Store / Deflate / Deflate64(9) / bzip2(12) / LZMA(14) / Zstd(93, 旧20) / XZ(95) 以外の圧縮方式
- [ ] SFX ZIP 先頭の実行ファイル部分（先頭ゴミ）の自動スキップ
- [ ] JAR / APK の署名検証、バイナリ XML / `resources.arsc` の意味解析
- [ ] 4 GiB 超の実ファイルを使ったフル展開テスト（現状は ZIP64 構造・小データ・外部生成物のスモークまで）

### RAR
- [ ] RAR 1.5 / 2.x の旧圧縮方式
- [ ] RAR4 ソリッド圧縮
- [ ] RAR7 の圧縮アルゴリズム版1
- [ ] RAR5 の予約圧縮方式 6〜7
- [ ] 暗号化エントリー・暗号化ヘッダーの復号（現在は明示エラー）
- [ ] 未知のフィルター、未知のハッシュ、未知の RAR4 VM プログラム
- [ ] 注記: 複数ボリューム RAR は `Archive::open_rar_files` / `Archive::open_rar_parts` / CLI `--rar-part` で順次指定して結合可能。Store・圧縮・ソリッドの実フィクスチャで検証済み

### 7z
- [ ] 分割・複数ボリューム 7z（`.7z.001` など）の結合
- [ ] BCJ2 以外の複雑な多入出力コーダー / 非標準コーダー
- [ ] 注記: Copy / LZMA / LZMA2 / PPMd / bzip2 / Deflate / Zstd / BCJ / BCJ2 / Delta、ソリッド、圧縮ヘッダー、7zAES（データ・ヘッダー暗号化）は対応済み

### CAB
- [ ] 対応外の LZX ウィンドウ設定（現在 15〜25 bit が対象）
- [ ] 対応外の Quantum ウィンドウ設定（現在 10〜21 bit が対象）
- [ ] 注記: 非圧縮 / MSZIP / LZX / Quantum、複数フォルダー並列、複数キャビネット、フォルダー継続マージ、キャビネットをまたぐ分割 CFDATA ブロックは対応済み

### LHA
- [ ] 分割 LHA 書庫の結合
- [ ] SFX の先頭実行ファイル部分の自動スキップ
- [ ] `-lh0-`〜`-lh7-` / `-lz5-` / `-lzs-` 以外の方式（`-lh8-` などの未対応・非標準方式）
- [ ] 注記: ヘッダーレベル 0〜3、`-lh2-` / `-lh3-` を含む上記方式は対応済み

### TAR / GZIP 系 / CPIO / ar / deb
- [ ] TAR のシンボリックリンク・ハードリンクの復元（一覧・分類まで。リンク復元は未対応）
- [ ] TAR の複合フィルター
- [ ] 注記: TAR の GNU sparse（旧 GNU `S`・pax 0.0/0.1/1.0）は、アーカイブアダプターではゼロコピーの仮想オーバーレイで読み取り、論理サイズ全体をメモリ展開しない。`TarEntry::expand_sparse` の直接 API は一括 `Vec` を返す
- [ ] GZIP の暗号化・分割対応
- [ ] CPIO の暗号化、特殊ノードの復元、CPIO 内のネスト展開
- [ ] `.deb` の自動ネスト展開（現在は `--deb-data` / `--deb-control` の明示指定）、署名検証、ar の未対応構造

### bzip2 / Unix compress / LZ4 / XZ / legacy LZMA1
- [ ] bzip2 のランダム化ブロック
- [ ] Unix compress `.Z` の非標準変種、並列復号
- [ ] LZ4 のプリセット辞書 ID の復号、`.lz4` 内の非 tar 複合形式
- [ ] XZ の未対応フィルター
- [ ] legacy `.lzma` の `.xz` との自動判別（現在は拡張子などで選択）、既知サイズヘッダーの一部特殊形、暗号化
- [ ] 注記: GZIP / LZ4 / Zstandard / bzip2 / Unix compress / legacy LZMA1 / XZ の圧縮入力は `Read` またはレンジ読みへ移行済み。legacy LZMA1 は既知・未知サイズとも sink へ逐次出力。`.deb` のネストメンバーも範囲読みでスプールへ直接書き込む

### Zstandard
- [ ] 単一フレーム内の **履歴を共有する圧縮ブロック（type 2）** の並列復号（現在は順次復号。Raw/RLE ブロックの単一フレーム内並列と XXH64 検証は対応済み）
- [ ] 注記: 標準辞書形式と raw content dictionary、連結フレーム並列は対応済み

### DEFLATE / Deflate64
- [ ] 単一ストリーム内の **履歴を共有する通常の DEFLATE 圧縮ブロック** の並列化（現在は stored ブロックのみ並列。圧縮ブロックは逐次）
- [ ] 注記: ZIP の独立項目並列、CAB 複数フォルダー並列などは対応済み

### 未実装の形式候補
- [ ] `.iso`
- [ ] `.wim`
- [ ] `.dmg`

---

## P2: エンジン・進捗・安全性・移植性

### ストリーミングとメモリ
- [ ] 非 ZIP 形式のうち、GZIP / LZ4 / Zstandard / bzip2 / Unix compress / legacy LZMA1 / XZ 以外は、圧縮入力を `read_all_bounded` でメモリへ読み込む経路が残る
- [ ] LHA / 7z / 圧縮 RAR は開く段階でフォルダー／全項目をスプールへ復号するため、選択項目だけの遅延復号ではない
- [ ] 7z のソリッド／非ソリッド復号、開く段階での Ctrl-C・進捗通知、巨大書庫の完全な低メモリ処理は未保証
- [ ] ZIP LZMA エントリーの入力ストリーミングは対応済みだが、出力は現状 `Vec` 経由（完全な出力ストリーミングは未実装）
- [ ] `TarEntry::expand_sparse` 直接 API の一括展開は `Vec` を返す（アダプター経由の抽出は仮想オーバーレイ済み）

### 進捗・キャンセル・バッチ
- [ ] セッションの `close` 中 `Busy` 状態（設計上の将来枠）
- [ ] 並列デコード中の進捗表示
- [ ] 複数項目にまたがるジョブの Quint モデル
- [ ] CLI バッチの進捗集約表示、キャンセルの一括伝播
- [ ] CLI バッチのライブラリ API 公開（現在は CLI 内モジュールのみ）
- [ ] `export_to` のキャンセル対応（現在は `export_to_with_cancel` がキャンセル対応）
- [ ] 公開 `Job::finish_verification` / `Job::commit` の型システム上の誤用防止（現在は `Archive` / `extract_into` 経由の利用を前提）

### 会計・作業領域・永続性
- [ ] 実読取量・実デコード量・一時領域消費の独立会計、時間制限、スキップ走査の計上
- [ ] 作業領域削除失敗の次回起動時の回収台帳・ログ（現在は `Drop` で無視）
- [ ] 同一ユーザー権限の別プロセスによる作業領域・保存先の能動的な書き換え（TOCTOU）への `openat` / `O_NOFOLLOW` 相当の保証
- [ ] 保存中一時ファイル掃除失敗時の `Unknown` 状態と、手動削除までの `NotSaved` の扱い改善
- [ ] 電源断・ネットワークファイルシステム上の完全な永続性・クローズ時エラー回収（現在 `sync_all` は呼ぶが保証範囲外）
- [ ] CLI バッチロックの PID 再利用・クラッシュ直後・非 Unix stale ロックの扱い（現在は一部手動削除が必要）

### 品質・検証・移植
- [ ] 長時間ファジング、Miri、体系的な外部実装との差分テスト
- [ ] 複数ホスト・実ストレージ別・長時間のベンチマーク統計（現在は単一ホストの合成データによる複数回スモーク）
- [ ] 製品 Rust の Charon / Aeneas 対応形式証明
- [ ] D05 / Z01 / P01 の形式証明、Quint Connect
- [ ] モバイル FFI（UniFFI / Swift / Kotlin / Flutter）と実機検証（現在は交差コンパイル確認のみ）
- [ ] Linux / Windows / WASM の実機・実ファイル権限・リンク・文書プロバイダー結合テスト
- [ ] 依存ライセンス条件の最終確認（P0 の項目と連動）

---

## 参考: 現在の検証範囲で「完了」としているもの

- ZIP32/ZIP64 単一ディスクの Store / Deflate / Deflate64 / bzip2 / LZMA / Zstd / XZ
- 7z の上記コーデック・BCJ2・PPMd・7zAES・ソリッド・圧縮ヘッダー
- RAR5/RAR4 の対応圧縮方式・ソリッド・複数ボリューム（順次指定）
- CAB の非圧縮 / MSZIP / LZX / Quantum・複数フォルダー・複数キャビネット・分割 CFDATA
- LHA ヘッダーレベル 0〜3 と `-lh0-`〜`-lh7-` / `-lz5-` / `-lzs-`
- TAR GNU sparse のゼロコピーオーバーレイ、XZ の単一・複数ブロックストリーミング
- Zstandard raw content dictionary、連結フレーム並列、単一フレーム内 Raw/RLE ブロック並列
- DEFLATE の複数 stored ブロック並列
- CRC-32 の `crc32fast` による SIMD バックエンド
- `.deb` のネストメンバー範囲読みストリーミング

詳細なテスト名・件数・ラウンドごとの変更履歴は
[`docs/verification.md`](docs/verification.md) を参照。
