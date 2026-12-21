# ADR 0002: 全面 hexagonal 化ではなく、選択的な Ports & Adapters

- 状態: 採用（現行構成の評価と次の境界）
- 日付: 2026-12-21

## 背景

現行ワークスペースは `codecs → formats → extract → archive → cli` の一方向依存で、
OS 操作を `archive` に集めている。一方で、`extract` は `formats` の
`ArchiveIndex` / `ByteRange` / `CompressionMethod` と `codecs` の具象型を直接知り、
`ArchiveInput` trait は `formats` に置かれている。また非 ZIP 形式は
`archive::adapters` が正規化バッファを作ってから共通エンジンへ渡している。

## 判断

**モジュラーモノリスを維持し、境界をまたぐ依存だけを port にする。**
全型・全モジュールを trait の裏へ置く全面 hexagonal 化はしない。

すでに port として機能しているもの:

- `ArchiveInput`: ランダムアクセス読み取り能力。`FileInput` / `BytesInput` が adapter。
- `Workspace` / `OutputFile`: 作業領域と出力先の能力。`FsWorkspace` / `MemoryWorkspace` が adapter。
- `archive::Archive` は application service かつ composition root、`cli` は driving adapter。
- `codecs` は OS・パス・ファイルを知らない純粋な driven component。

## 今のままでよい点

- 形式パーサーは純粋な関数群で、I/O は `ArchiveInput` 越し。テストしやすく、CLI とライブラリで共有できる。
- 出力先を trait にしたことで、検査・ジョブ・安全パスがファイルシステムから独立している。
- `Archive` の公開窓口が内部型を隠しているため、利用側はクレート構成を意識しない。
- 形式ごとに trait を作ると、実装が 1 つしかない抽象が増え、エラー型とライフタイムの変換ばかりになる。

## 弱い点と次の境界

1. `extract` が `formats` / `codecs` の具象型に依存し、`stream_entry` が
   `CompressionMethod::Store/Deflate` を直接分岐している。形式追加のたびに
   application 層を変更する必要がある。
2. 非 ZIP は正規化バッファへ全展開するため、逐次・ソリッド・大容量書庫では
   application 層までデータが来る前にメモリ上限へ当たる。
3. `ArchiveInput` は formats にあるが、本質的には application が要求する port。
4. エラーが `FormatError` / `PlanError` / `ExtractError` / `ArchiveError` に分かれ、
   adapter ごとの変換が増えやすい。

次の拡張（ストリーミング展開、複数ボリューム、FFI）に進むときは、
**`EntrySource` / `ArchiveBackend` という 1 組の port だけ**を application 層に置く。

- 入力: `ArchiveBackend::open(input, limits) -> ArchiveIndex`（形式非依存の項目記述）
- データ: `EntrySource::open(entry_id) -> Decoder`（逐次 byte/chunk と上限、キャンセル）
- ZIP / TAR / LHA / 7z / RAR は formats/adapters 側でこの port を実装する。
- モバイル FFI は `archive` の公開窓口だけを包む別クレート（UniFFI / Flutter 等）にする。

これにより、いまのクレート境界を壊さずに、application 層から圧縮方式の分岐を
adapter 側へ移せる。trait を増やすのは、実装が 2 つ以上になるか、
テスト・プラットフォーム差し替えの実際の必要がある port に限る。

## 現時点の結論

**今の構成は「完全な ports & adapters」ではないが、全面書き換えは不要。**
公開 API とテストを維持したまま、次にストリーミング／FFI へ進むタイミングで
`ArchiveBackend` / `EntrySource` を導入するのが費用対効果が高い。
