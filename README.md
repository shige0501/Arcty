# Arcty

書庫を一覧表示し、選んだ項目を端末内で検査・展開するための Rust ライブラリと CLI。基本設計は [archive-design.md](archive-design.md)、実装上の境界と依存方向は [docs/architecture.md](docs/architecture.md)、仕様 ID と受け入れ条件は [docs/specifications.md](docs/specifications.md)、実測した検証範囲と未達事項は [docs/verification.md](docs/verification.md) を参照。

## この版で動くこと

| 領域 | 状態 |
| --- | --- |
| コンテナ | ZIP32・単一ディスク・非暗号。EOCD、中央ディレクトリ、ローカルヘッダー、データ記述子（署名あり／なし）、重複・管理領域・入力外の範囲を検証 |
| 方式 | Store、raw DEFLATE（非圧縮・固定・動的 Huffman、複数ブロック、32 KiB 履歴、重複コピー、分割入力・分割出力の再開）を自前実装 |
| ユースケース | probe、ページ単位 list、選択／全件 plan、ファイルを書かない verify、トランザクション extract、検証／展開／保存のキャンセル、完成結果の非上書き export、CLI の `export --workspace` による別プロセス再試行 |
| 名前・安全 | UTF-8 フラグ、Info-ZIP Unicode Path の検証、Windows-31J の明示デコード、制御文字・親参照・絶対パス・ドライブ・予約名の拒否、NFKC＋小文字化による衝突検出、排他的ファイル作成 |
| 配布 | Rust ライブラリ（5 クレート）と CLI。コアは OS 非依存で、WebAssembly／Windows／Linux 向けにコンパイル確認済み |
| 形式検証 | Quint の安全モデルを **Apalache で全実行・全到達状態まで網羅**（Q01）、対照モデルで反例検出、範囲モデルも検証。Lean 4 の LZ77 参照モデル証明。**製品 Rust の Charon/Aeneas 対応証明は未実施** |

対象外（遭遇時は理由を明示して失敗）: ZIP64、暗号化、分割書庫、Store/Deflate 以外の方式、TAR/GZIP/LZH/7z/RAR、書庫の作成・更新・修復、自己解凍 EXE の実行、モバイル FFI バインディング。

## クイックスタート

Rust 1.88 以上（MSRV。主検証は 1.98.0）。通常のテストは外部ツールを必要としない。

```sh
cargo test --workspace

cargo run -p arcty-cli -- probe  archive-design-examples.zip
cargo run -p arcty-cli -- list   archive-design-examples.zip
cargo run -p arcty-cli -- verify archive-design-examples.zip
cargo run -p arcty-cli -- extract archive-design-examples.zip --output /tmp/arcty-out
```

一部だけ展開する場合は `list` の ID を指定する。日本語名の旧書庫は推測せず、`--legacy windows-31j` を明示した場合だけデコードする。

```sh
cargo run -p arcty-cli -- verify  archive-design-examples.zip --entry 4
cargo run -p arcty-cli -- extract archive-design-examples.zip --entry 4 --output /tmp/arcty-out
```

旧日本語名は一覧でも明示的にデコードできる。

```sh
cargo run -p arcty-cli -- list legacy.zip --legacy windows-31j
```

CLI の詳細は `cargo run -p arcty-cli -- --help`。終了コードは 0=成功、1=検証不一致・処理失敗・保存未完了、2=引数エラー、130=検証・展開・保存中の Ctrl-C によるキャンセル。`extract` は OS 一時領域の専用作業ディレクトリに検査済みファイルを作り、指定出力先へ上書きせずコピーする。

- 出力先に **内容が異なる既存ファイル**があれば、その項目は保存せず他の項目を続け、終了コード 1 を返す。既存ファイルは変更しない。
- 内容が完成結果と **完全に一致する既存ファイル**は、書き込み直さず保存済みとして扱う。別プロセスからの再試行で、前回保存済みの項目を安全に読み飛ばすため。
- 保存が未完了またはキャンセルされた場合、専用作業ディレクトリを削除せず残し、`retry: arcty export --workspace <DIR> --output <DIR>` を表示する。競合を解消してから再実行すると、再展開せず未保存項目だけをコピーし、成功後に作業ディレクトリを解放する。再試行しない場合は表示されたディレクトリを手動で削除する。
- `export` 中も Ctrl-C でキャンセルできる。書きかけのコピー先ファイルは削除を試み、削除に失敗した場合は `Unknown` と表示する。

## ライブラリとして使う

```rust
use arcty_archive::{
    Archive, EntryId, ExtractionControl, PlanOptions, Selection,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let archive = Archive::open_file("archive-design-examples.zip")?;

    // 一覧。ID はこのセッション内だけで有効。
    let page = archive.list(0, 50);
    for entry in &page.entries {
        println!("{} {} {:?} {:?}", entry.id.0, entry.name, entry.method, entry.uncompressed_size);
    }

    // 選んだ項目だけの計画。安全パス・衝突・上限・未対応方式をここで検査する。
    let plan = archive.plan(
        Selection::single(EntryId(4)),
        &PlanOptions::default(),
    )?;

    // ファイルを書かずに全項目の CRC-32 とサイズを検査。
    let report = archive.verify(&plan)?;
    assert!(report.is_all_verified());

    // アプリ管理領域でトランザクション展開。全検査とクローズ後にだけ結果が返る。
    let control = ExtractionControl::for_plan(&plan);
    let result = archive.extract_with_control(&plan, "/tmp/arcty-work", &control)?;

    // 外部保存は別操作。再展開せず、未保存項目だけ再試行できる。
    let export = result.export_to("/tmp/arcty-out");
    println!("saved {}/{}", export.saved_count(), export.items.len());
    Ok(())
}
```

別スレッドから `control.cancel()` を呼ぶと、検証・展開の読み書き境界でキャンセルする。確定が先に成功していれば `CancelOutcome::TooLate` を返し、完成結果を取り消さない。保存をキャンセルしたい場合は `result.export_to_with_cancel(destination, &token)` を使う。`export_to` はキャンセルなしの簡易版。保存が未完了なら `result.preserve()` で作業領域を残し、`ExtractionResult::from_existing_workspace` で別プロセスから再開できる。`result` を破棄すると専用作業ディレクトリを削除する。完成結果を独自の一時領域やテスト用メモリへ渡す場合は `Workspace` / `OutputFile` を実装し `Archive::extract_into` を使う。

## 設計と依存関係

```text
crates/cli       引数・表示・終了コード（ctrlc でキャンセル通知）
    │
crates/archive   公開窓口、FileInput、FsWorkspace、export
    ├──────────────┐
crates/extract   計画・安全パス・名前解決・Job・Workspace 契約・検証／展開エンジン
    ├──────────────┤
crates/formats   ZIP32 索引、ByteRange、項目メタデータ
    │
crates/codecs    CRC-32、BitReader、Huffman、HistoryWindow、raw DEFLATE（OS 非依存）

spec/quint       ジョブと範囲の有限モデル（実行時依存なし）
proofs/lean      LZ77 参照モデルの定理（実行時依存なし）
tests/corpus     実データ回帰テスト
```

- 全クレートで `unsafe` を禁止。コアの `arcty-codecs` は標準ライブラリだけで、ファイル・パス・時計・スレッド・乱数を知らない。
- ファイル I/O は `ArchiveInput`（再読可能な範囲読み取り）と `Workspace`（排他出力）の外側アダプターに隔離する。デコーダーへファイル作成権限や項目名を渡さない。
- コーデックと形式解析は実行時外部依存なし。名前変換に `encoding_rs`、衝突検査に `unicode-normalization`、CLI の Ctrl-C に `ctrlc` を使う。既存の圧縮・書庫解析ライブラリは実行時依存に含めない。
- 各方式は Cargo feature で個別ビルド可能。`--no-default-features` では Store のみ有効になり、Deflate 項目は `UnsupportedMethod(8)` を返す。

## 検証

```sh
./scripts/verify.sh
```

個別に実行する場合:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p arcty-archive --no-default-features

quint typecheck spec/quint/job.qnt
quint test spec/quint/job.qnt --backend=typescript --seed=42
quint run spec/quint/job.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe

# 網羅検証: 最大8ステップの全実行を Apalache が探索（Q01 は状態変化が最大5ステップ）
quint verify spec/quint/job.qnt --invariant=safe --max-steps=8
quint verify spec/quint/job.qnt --max-steps=8 --observation reachesTooLate

(cd proofs/lean && lake build)
```

2026-12-21 の実測では Rust 109 テスト（1.98.0 と宣言 MSRV の 1.88.0）、Quint の安全ジョブ 11 テスト・範囲 6 テスト・対照モデル 1 テスト、Apalache による Q01 の全実行探索と 5 つの到達可能性観測、Lean の監査対象 42 定理が通過。提供サンプル ZIP の展開結果はシステムの `unzip` と全ファイル一致した。詳細な対応表、Quint のトレース統計と網羅範囲、Lean の定理・公理、交差コンパイル結果、未達事項は [docs/verification.md](docs/verification.md) にまとめている。

**証明についての注意**: Lean が証明しているのは LZ77 参照モデルであり、配布 Rust の `HistoryWindow` やデコーダー全体が Lean モデルと一致することはまだ形式証明されていない。Quint の Q01 は Apalache により最大8ステップの全実行を探索し、状態変化が最大5ステップであることから全到達状態を網羅するが、非有界の帰納証明や時間的性質の証明ではなく、Rust とのリファインメント証明でもない。Charon/Aeneas の導入、D05、製品コード対応証明、Quint Connect は次の段階の作業。

## ライセンス

**MIT OR Apache-2.0 のデュアルライセンス**を採用する。利用者はどちらかを選択できる。

- [LICENSE-MIT](LICENSE-MIT): 簡潔で、MIT を好む利用者・プロジェクトに合わせやすい。
- [LICENSE-APACHE](LICENSE-APACHE): 特許許諾と変更表示の条件を明示する Apache-2.0。企業の法務確認を通しやすい。
- Rust エコシステムで広く使われる組み合わせであり、片方だけを選ぶより採用時の摩擦が小さい。コントリビューションも同じデュアルライセンスで受け入れる想定。

依存クレートのライセンス一覧と配布条件の最終確認は、公開前に `cargo license` 等で別途行う。
