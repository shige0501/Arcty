# Arcty 実装アーキテクチャ

本書は [基本設計](../archive-design.md) を、実装・テスト・形式検証へ落とすための設計判断を記録する。基本設計の用語（書庫、項目、展開計画、ジョブ、確定、格納範囲）をそのまま使う。

## 1. 配布単位と依存方向

```text
                 ┌──────────────────────────────┐
                 │ crates/cli (arcty)           │
                 │ 端末の引数・表示・終了コード   │
                 └───────────────┬──────────────┘
                                 │ 公開窓口だけ
                 ┌───────────────▼──────────────┐
                 │ crates/archive               │
                 │ Archive / FsWorkspace / export│
                 │ 標準ファイル I/O アダプター    │
                 └───────┬──────────────┬───────┘
                         │              │
          ┌──────────────▼────┐  ┌──────▼──────────────────┐
          │ crates/extract    │  │ crates/formats          │
          │ 計画・ジョブ・予算  │─▶│ ZIP/TAR/LHA/7z/RAR5 索引 │
          │ 安全パス・ユースケース│  └──────────┬──────────────┘
          └─────────┬─────────┘             │
                    └───────────┬───────────┘
                                ▼
                      crates/codecs
                      CRC-32/16 / DEFLATE / GZIP / LZMA/LZMA2 / LHA
                      標準ライブラリのみ・OS 操作なし

spec/quint      … ジョブと予算の有限状態モデル（実行時依存なし）
proofs/lean     … LZ77 参照モデルの定理（実行時依存なし）
tests/corpus    … 実データ回帰テスト
```

- `arcty-codecs` はファイル、パス、スレッド、時刻、乱数を知らない。入出力はスライスと明示的な状態だけ。
- `arcty-formats` は入力アダプターから読んだバイト列を「位置と長さ」に変換する。OS のパスや展開先を持たない。名前は生バイトとエンコード情報のまま保持する。
- `arcty-extract` は名前解決、安全な相対パス、衝突、制限、検査、確定可否を所有する。engine は `engine/{mod,verify,extract}.rs` に分け、公開型・共通ストリーム処理と検証・逐次／並列抽出を分離している。圧縮ビット表現には依存するが、ファイルを作る権限は持たない。出力先は `Workspace` 抽象越し。
- `arcty-archive` だけが `std::fs::File` を開き、アプリ管理領域に作業ディレクトリを作り、完成結果を外部保存先へコピーする。
- `arcty-cli` は `arcty-archive` の公開型だけを使う。
- すべてのコアクレートで `unsafe` を禁止する（`[workspace.lints.rust] unsafe_code = "forbid"`）。FFI を追加する場合は、このワークスペースとは別パッケージで境界を監査する。

### モジュール構成（整理後）

- `arcty-formats`: 共通の `model.rs`（`ArchiveEntry` / `ArchiveIndex` / `CompressionMethod` / `EntryId` 等）と形式別モジュール（`zip.rs`、`tar.rs`、`ar.rs`、`cpio.rs`、`lha/{mod,parser,levels}.rs`、`sevenz/{mod,parser,streams,decode}.rs`、`rar/{mod,parser,types}.rs`）に分離。公開型・公開処理は `mod.rs`（または `types.rs`）、解析補助は `parser.rs`、7z のストリーム情報とフォルダー復号は `streams.rs` / `decode.rs` に置く。
- `arcty-codecs`: `deflate/{mod,bit,huffman,tests}.rs`、`lzma/{mod,lzma2,tests}.rs`、`lha.rs`、`gzip.rs`、`lz4.rs`、`lz77.rs`、`crc16.rs`、`crc32.rs`。コーデックは OS や書庫メタデータを知らない。
- `arcty-archive`: `archive.rs`（セッションとユースケース）、`normalized.rs`（非 ZIP の正規化インデックス構築）、`adapters/{mod,gzip,tar,lha,sevenz,rar,ar,cpio,lz4}.rs`（形式検出・変換）、`input.rs`、`workspace.rs`、`export.rs`。
- `arcty-cli`: `main.rs`（起動とコマンド振り分け）、`args.rs`（引数・ヘルプ）、`manifest.rs`（再試行用マニフェスト）、`commands/{mod,query,extract,export}.rs`。

Ports & Adapters の現状評価と次の境界は [ADR 0002](adr/0002-selective-ports-and-adapters.md) を参照。全面 hexagonal 化はせず、ストリーミング／FFI に進む段階で `ArchiveBackend` / `EntrySource` の 1 組だけを導入する方針。

## 2. 境界づけられたコンテキストの写像

| コンテキスト | 実装 | 所有する値 | 明示的に知らないこと |
| --- | --- | --- | --- |
| 書庫の解釈 | `arcty-formats::{zip,tar,lha,sevenz,rar}`、`arcty-archive::adapters` | ZIP の EOCD・中央・ローカルヘッダーと記述子、TAR の ustar/GNU/pax、LHA レベル 0〜2、7z のフォルダー・コーダー・ヘッダー、RAR5 の vint ヘッダー・extra 記録、生の項目名と方式 | 保存名、展開先、ユーザー選択、ファイル作成 |
| データの復元 | `arcty-codecs::{deflate,gzip,lzma,lha,lz77}`、`BitReader`、`HuffmanTable`、`HistoryWindow` | DEFLATE のビットカーソル・Huffman・履歴、GZIP ヘッダーと CRC/ISIZE、LZMA/LZMA2、LHA の静的 Huffman LZSS、出力上限 | 項目名、ディレクトリ、選択、パス、OS |
| 展開と検査 | `arcty-extract::{plan, job, path, engine}` | `ExtractionPlan`, `Job`, `Budget`, `CancelToken`, `SafeRelativePath`, 検証結果、`Workspace` 契約 | DEFLATE のビット表現、Android/iOS の権限 API |
| 実行アダプター | `arcty-archive::{input, workspace, export}`、`arcty-cli` | 読み取り専用ファイル、作業ディレクトリ、保存先、表示 | ドメインの判断を迂回する操作 |

### 不変条件

1. `ArchiveIndex` の全項目は、ローカルヘッダーからデータ記述子末尾までが入力内にあり、中央ディレクトリ・EOCD・他の項目の記録領域と重ならない。
2. デコーダーは出力先のファイルやパスを受け取らない。出力は `&mut [u8]` と `HistoryWindow` だけ。
3. `ExtractionPlan` は選択済みの通常ファイルだけを含み、全パスが安全で、衝突がなく、宣言サイズ・深さ・パス長・予算の検査を通過している。
4. 抽出エンジン経由では、`Job` の `Done` かつ `visible == true` は全項目の復元・サイズ・CRC 検査とワークスペースのクローズが終わった後だけ成立し、`Cancelled` / `Failed` から完成結果は見えない。`Job` 自身の公開遷移は書込量と `checked` フラグを管理し、検査・クローズの実行はエンジンが所有する（公開 `Job` API の誤用を型システムで禁止してはいない）。
5. キャンセル受理と確定は同じ `Job` のロックで直列化される。確定が先ならキャンセルは `TooLate` を返し、成功を取り消さない。キャンセルが先なら確定は失敗する。
6. 完成結果の外部保存は別操作。保存に失敗しても完成結果と作業領域は残り、再展開せず未保存項目だけ再試行できる。

## 3. 公開契約とユースケース

```rust
// crates/archive の概略。詳細は rustdoc を正とする。
let archive = arcty_archive::Archive::open_file("sample.zip")?;
let page = archive.list(0, 50);
let plan = archive.plan(
    arcty_archive::Selection::single(page.entries[0].id),
    &arcty_archive::PlanOptions::default(),
)?;
let report = archive.verify(&plan)?;
let control = arcty_archive::ExtractionControl::for_plan(&plan);
let result = archive.extract_with_control(&plan, work_base, &control)?;
let export = result.export_to(destination);
```

- **probe**: 末尾の EOCD 候補をコメント長まで照合し、中央ディレクトリ範囲と件数を確認できたときだけ ZIP と報告する。拡張子や先頭シグネチャだけでは成功にしない。
- **open / list**: 索引全体を検証する。一覧はセッション内 ID と表示名、方式、サイズ、CRC、暗号化有無、ディレクトリ有無を返す。サイズ不明は `Option<u64>` で `0` と区別する（ZIP32 では常に判明するが、公開型は将来に備える）。
- **plan**: `Selection::All` または明示 ID。暗号化・未対応方式・リンク等は黙って除外せず、その項目 ID 付きで失敗する。ディレクトリ項目は全件選択では構造として扱い、明示選択時は通常ファイルでない旨を返す。
- **verify**: ファイルを書かずに復元する。結果は項目ごとに `Verified` / `Mismatch` / `NoIntegrityInformation` / `NotChecked` を区別する。キャンセルと入出力 I/O 失敗は全体エラー。
- **extract**: 計画を一度だけ実行する。書き込み前にジョブ予算を加算し、全ファイルの検査とクローズ後にだけ確定する。成功結果は完成した作業領域のハンドル。
- **export**: 完成結果を再展開せず外部保存先へコピーする。保存先ルートや内部親のシンボリックリンクを拒否し、上書きせず、項目ごとに `Saved` / `NotSaved` / `Unknown` / `Cancelled` を返す。`export_to_with_cancel` は項目境界とコピーチャンク境界でキャンセルを確認する。内容が完成結果と完全一致する既存ファイルは書き込まず保存済みとして扱い、異なる既存ファイルは拒否する。成功キャッシュは対象ファイルの存在・サイズ・更新時刻を再確認する。未完了時は `preserve()` と `from_existing_workspace` で別プロセス再試行できる。
- **close**: 完成結果を破棄すると専用領域を削除する。ジョブ実行中のセッション破棄は未実装（設計上の `Busy` は将来のセッションロック導入時）。

## 4. マルチプラットフォーム戦略

### コア

- 32/64 ビット幅やエンディアンに依存しない。ZIP の多バイト値は明示的にリトルエンディアンで読む。
- 位置と長さは最初から `u64`。加算は `checked_add`、スライス添字への変換は `usize::try_from` と範囲検査を経る。
- メモリ確保は、件数・名前長・メタデータ長・出力上限を検査した後。ZIP は中央ディレクトリだけでなくローカルヘッダーの extra も同じ累積メタデータ予算に計上し、入力全体を `Vec` に読み込まず格納範囲をチャンク単位で読む。
- **非 ZIP 形式の初期正規化パイプライン**: TAR/GZIP/LHA/7z/RAR5 は `arcty-archive::adapters` が形式別に検証・復号し、上限付きの正規化バッファ（`IndexLimits.max_normalized_bytes`、既定 512 MiB）へ入れてから、ZIP と同じ計画・ジョブ・安全パス・検証／展開エンジンへ渡す。`tar.gz` は GZIP 全体を復号してから TAR を解析し、7z はソリッドフォルダー単位で復号する。このため現段階では非 ZIP の巨大書庫はメモリ上限の対象であり、開く段階の逐次処理・進捗・キャンセルは ZIP より制約が大きい。将来は `ArchiveInput` の範囲読み取りとストリーム／一時ファイルのスプールへ置き換える。
- ファイル I/O は `ArchiveInput`（ランダムアクセス読み取り）と `Workspace`（排他的ファイル作成）に隔離する。将来のシーク不能入力はアダプターが許可された上限付き一時ファイルへスプールする。コアは再読可能性だけを要求する。
- モバイル文書プロバイダーの security-scoped URL、Android の ContentResolver、権限失効、リンク・再解析ポイントは OS アダプターの責務。コアの `SafeRelativePath` と相対操作はその前提を提供する。

### アダプター

- `FileInput` は読み取り専用ファイルを排他ロック付き `Mutex<File>` で保持し、任意位置から正確に読む。Unix/Windows で同じ標準 API を使う。
- `FsWorkspace` はアプリが指定した信頼できる基底ディレクトリ配下に、プロセス ID・単調カウンタ・時刻から作る一意な作業ディレクトリを `create_dir` で排他作成する。ファイルは `create_new`、親ディレクトリは一段ずつ作成し、既存のリンクを追わない。
- `export_to` / `export_to_with_cancel` は保存先ルート自体がシンボリックリンクなら拒否し、内部の親ディレクトリも一段ずつ `create_dir` して既存リンクを拒否し、最終ファイルを `create_new` で作る。内容が完全一致する既存ファイルは読み取り比較だけで保存済みとして扱い、異なるファイルは拒否する。成功キャッシュは正規化した保存先とサイズ・更新時刻を記録し、削除・変更されたファイルは再試行する。保存中の一時ファイル削除に失敗した場合は `Unknown` を返す。
- 完成ディレクトリは `Drop` で再帰的に削除する。削除失敗はログに残せないため、利用側が明示的に管理できるよう `FinishedDirectory::path()` を公開する（次段階で回収台帳を追加）。
- CLI は標準入出力とファイルシステムだけに依存し、同じ `Archive` API を使う。
- 将来の UniFFI / Flutter バインディングは `archive` の公開窓口だけを包み、ジョブ ID・項目ページ・進捗・結果ハンドルを渡す。ファイル全体を往復させない。本コミット時点では Rust ライブラリと CLI まで。

### 機能フラグ

- `deflate` は既定で有効。無効にすると ZIP は Store のみ、GZIP は無効になり、方式 8 と GZIP は明示的に失敗する。TAR/LHA/7z/RAR5 のリーダーは引き続きビルドされる。
- コアの `unsafe` は禁止。ライブラリの実行時依存は `encoding_rs`（Windows-31J 名の変換）と `unicode-normalization`（衝突検査）だけ。CLI は Ctrl-C 通知に `ctrlc` を使う。圧縮・書庫解析の既存ライブラリは実行時依存に含めない。

## 5. エラーと観測

エラーは `stage`（Probe/Open/Plan/Verify/Extract/Export）、`entry`、`offset`、`kind` を持つ。主な原因:

- 構造: `InvalidHeader`, `InvalidData`, `UnsupportedZip64`, `MultiDiskUnsupported`, `UnsupportedMethod`（7z の生 ID）, `UnsupportedFeature`, `MissingVolume`, `LimitExceeded`
- 項目: `UnsupportedMethod(u16)` / `UnsupportedMethodName`, `Encrypted`, `UnsupportedEntryKind`, `AmbiguousNameEncoding`, `UnsafePath`, `NameConflict`
- データ: `InvalidCompressedData(CodecError)`, `ChecksumMismatch`, `SizeMismatch`
- 制御: `Cancelled`, `TooLate`, `Io`, `Output`

`verify` は CRC 不一致や不正な圧縮データを項目結果として返す。`extract` は同じ原因を全体エラーとして返し、完成結果を渡さない。

進捗通知は初版ではコールバックを持たず、`Job::written()` と `Job::phase()` で観測可能にしている。次の段階でチャンク境界のイベントとスロットリングを追加する。

予算は現在、計画時の宣言 `uncompressed_size` 合計（`max_file_size` / `max_total_output` / `max_decoded_bytes`）、デコーダーの宣言サイズ上限、`Job::record_written` の実出力受領量で検査する。ZIP の直接範囲では別項目を読み飛ばしてデコードする経路がないため出力量とデコード量が一致するが、実入力読取量・一時領域消費・時間制限を独立に会計する仕組みはまだない。

## 6. 形式追加のための拡張点

1. `ArchiveInput` を実装するアダプターを追加してもドメインは変わらない。
2. 新形式は `arcty-formats` に独自の索引型を追加する。現在の TAR/GZIP/LHA/7z/RAR5 は `arcty-archive::adapters` が上限付き正規化バッファへ変換し、`PlannedEntry` の `decoded` フラグで共通エンジンへ渡す。次の段階では「直接範囲」「順次走査」「ソリッドブロック」のストリーミング源へ置き換え、公開の `Selection` / `Verify` / `Extract` は維持する。
3. 新方式は `arcty-codecs` に状態機械として追加し、同じ `DecodeStatus`（入力待ち・出力待ち・完了）を守る。
4. 保存名ポリシーは `arcty-extract::name` に追加し、パス衝突検査を再実行する。
5. 各機能は仕様 ID と検証台帳（[verification.md](verification.md)）の行を追加してから実装する。
