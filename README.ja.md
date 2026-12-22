# Arcty

[English](README.md) | 日本語

> **状態: 0.1.0 早期公開プレビュー。** 以下の展開機能は実装・ローカル検証済みですが、完全なアーカイブスイートではありません。リリースノートは [CHANGELOG.ja.md](CHANGELOG.ja.md)、残課題と既知の制限は [TODO.md](TODO.md) を参照してください。

書庫を一覧表示し、選んだ項目を端末内で検査・展開するための Rust ライブラリと CLI。基本設計は [archive-design.md](archive-design.md)、実装上の境界と依存方向は [docs/architecture.md](docs/architecture.md)、仕様 ID と受け入れ条件は [docs/specifications.md](docs/specifications.md)、実測した検証範囲と未達事項は [docs/verification.md](docs/verification.md) を参照。

## この版で動くこと

| 領域 | 状態 |
| --- | --- |
| コンテナ | ZIP32/ZIP64（`.zip` / `.jar` / `.apk`）、TAR、GZIP / TAR.GZ、LHA/LZH、単一ボリューム 7z、RAR5/RAR4（平文ヘッダー、Store、LZSS/PPMd 圧縮）、Unix ar（`.ar` / `.deb` / `.a`）、CPIO newc/crc/odc/binary、LZ4 / TAR.LZ4、XZ / TAR.XZ、bzip2 / TAR.BZ2、Unix compress `.Z` / TAR.Z、Zstandard `.zst` / TAR.ZST、legacy LZMA1、CAB（非圧縮・MSZIP・LZX・Quantum） |
| 方式 | Store / raw DEFLATE（複数 stored ブロック並列対応）/ Deflate64、GZIP、LZMA/LZMA2、bzip2、XZ（LZMA2/Delta/BCJ）、LZ4、Unix compress LZW、LHA `-lh0-` / `-lh1-` / `-lh2-` / `-lh3-` / `-lh4-` / `-lh5-` / `-lh6-` / `-lh7-` / `-lz5-` / `-lzs-`、7z Copy/LZMA/LZMA2/PPMd/bzip2/Deflate/Zstd/BCJ/BCJ2/Delta、ZIP 方法 9/12/14/93/95、RAR5/RAR4 Store を自前実装し、RAR の圧縮・ソリッド・フィルター・BLAKE2sp は pure Rust `rar-reader`、Zstandard は pure Rust `ruzstd`、CAB の LZX は `lzxd`、Quantum と LHA `-lh2-` は `compcol` を利用 |
| ユースケース | probe、ページ単位 list、選択／全件 plan、ファイルを書かない verify、トランザクション extract、検証／展開／保存のキャンセル、完成結果の非上書き export、CLI の `export --workspace` による別プロセス再試行 |
| 名前・安全 | UTF-8 フラグ、Info-ZIP Unicode Path の検証、Windows-31J の明示デコード、制御文字・親参照・絶対パス・ドライブ・予約名の拒否、NFKC＋小文字化による衝突検出、排他的ファイル作成 |
| 配布 | Rust ライブラリ（5 クレート）と CLI。コアは OS 非依存で、WebAssembly／Windows／Linux 向けにコンパイル確認済み |
| 形式検証 | Quint の安全モデルを **Apalache で全実行・全到達状態まで網羅**（Q01）、対照モデルで反例検出、範囲モデルも検証。Lean 4 の LZ77 参照モデル証明。**製品 Rust の Charon/Aeneas 対応証明は未実施** |

対象外（遭遇時は理由を明示して失敗）: RAR/ZIP 等の未対応暗号化、ZIP/7z の分割書庫の結合、RAR 1.5/2.x の旧圧縮・RAR4 ソリッド・RAR7 の圧縮アルゴリズム版1、7z の未対応コーダー、LHA の未対応方式、書庫の作成・更新・修復、自己解凍 EXE の実行、モバイル FFI バインディング。

## 対応形式と拡張子

| 拡張子 | コンテナ / 方式 | この版の範囲 | 明示的に失敗する範囲 |
| --- | --- | --- | --- |
| `.zip` | ZIP32 / ZIP64、Store / Deflate / Deflate64 (9) / bzip2 (12) / LZMA (14) / Zstd (93, 旧 20) / XZ (95) | EOCD/ZIP64 EOCD、64bitサイズ・オフセット・件数、extra 0x0001、32/64bitデータ記述子（署名あり／なし）、CRC-32、検査付き範囲。Deflate64 は 64 KiB 履歴、距離コード 30/31、長さコード 285 の 16 拡張ビット（最大長 65,538）、動的 Huffman の距離コード 32 個に対応 | 暗号化、分割・複数ディスク、上記以外の方式、SFX の先頭ゴミ |
| `.jar` | ZIP32 / ZIP64 コンテナ | ルートに `META-INF/MANIFEST.MF` がある ZIP を JAR と構造分類。一覧・検査・選択展開は ZIP と同じ | 暗号化、署名検証（署名は単なるエントリとして扱う） |
| `.apk` | ZIP32 / ZIP64 コンテナ | ルートに `AndroidManifest.xml` がある ZIP を APK と構造分類。APK v2 署名ブロックのような「ローカル記録と中央ディレクトリの間の非重複領域」を許容 | 暗号化、署名検証、バイナリ XML / `resources.arsc` の意味解析、未対応方式 |
| `.tar` | ustar / GNU / pax | 通常ファイル・ディレクトリ・シンボリックリンクの列挙、ustar prefix、GNU longname/longlink、pax `path`/`size`、GNU base-256 数値（非負）、GNU sparse（旧 GNU `S` と pax 0.0 / 0.1 / 1.0。アダプターは穴をゼロ合成し、格納済み extent は元入力から直接読む仮想オーバーレイとして公開し、論理サイズ全体をメモリやスプールへ展開しない）、ヘッダーチェックサム | リンクの復元、複合フィルター |
| `.gz` / `.cpio.gz` | GZIP (RFC 1952) | 1 ファイルを 1 論理出力として展開。複数メンバー連結、FEXTRA/FNAME/FCOMMENT/FHCRC、CRC-32/ISIZE 検査。中身が CPIO `newc`/`crc` なら `.cpio.gz` initramfs として CPIO 項目を遅延索引化 | 暗号化・分割は未対応。圧縮入力は `Read` から逐次読み（`gunzip_reader_to_sink`） |
| `.tar.gz` / `.tgz` / `.taz` | GZIP + TAR | GZIP を検証展開して TAR として一覧・検査・選択展開 | 同上。TAR の未対応機能も同様 |
| `.lzh` / `.lha` | LHA ヘッダーレベル 0〜3 | `-lh0-`（無圧縮）、`-lh1-`（4 KiB 辞書の旧 LHarc 適応 Huffman）、`-lh2-`（8 KiB 辞書・リテラル/長さと位置の両方を適応 Huffman、`compcol` 0.7.0）、`-lh3-`（8 KiB 辞書・静的 Huffman のリテラル/長さ表と上位位置表＋6bit 下位位置）、`-lh4-`（`-lh5-` と同じ静的 Huffman レイアウト）、`-lh5-`（8 KiB）、`-lh6-`（32 KiB）、`-lh7-`（64 KiB）、`-lz5-`（旧 LArc 4 KiB リング）、`-lzs-`（旧 LArc 2 KiB リング）、CRC-16、ディレクトリ・シンボリックリンクの列挙。レベル3は32バイト固定ヘッダー・拡張ヘッダー連鎖（4バイト次ポインタ）・共通ヘッダーCRCに対応 | 分割・SFX |
| `.7z` | 単一ボリューム 7z | Copy、LZMA、LZMA2、PPMd（pure Rust `ppmd-rust`）、bzip2、Deflate、Zstd、BCJ x86/ARM/ARMThumb/PowerPC/SPARC/IA64・BCJ2 x86・Delta フィルター、平文・圧縮ヘッダー、ソリッドフォルダ、単純なマルチコーダー連鎖、BCJ2 の4入力フォルダ（main＋CALL/JUMP/range coder の複数パックストリーム）、CRC-32、7zAES（AES-256-CBC + SHA-256鍵導出、`IndexLimits.password` / CLI `--password`） | 分割（`.7z.001`）、BCJ2 以外の複雑な多入出力コーダー |
| `.rar`（RAR5） / `.partNN.rar` | RAR5 平文ヘッダー | 一覧、ヘッダー CRC、Store（方式 0）の遅延展開。圧縮方式 1〜5・ソリッド・Delta/x86/ARM フィルター・CRC32/BLAKE2sp 検証は `rar-reader` でスプール展開。複数ボリュームは `Archive::open_rar_files` / `Archive::open_rar_parts` または CLI `--rar-part` で順に指定し、分割ファイルを1項目へ結合 | 予約方式 6〜7、RAR7 の圧縮アルゴリズム版1、暗号化、未知フィルター、未知ハッシュ、RAR 1.5/2.x の旧圧縮 |
| `.rar` / `.r00`（RAR4） | RAR4 | 平文ヘッダー（CRC16）と Store（method 0x30）の一覧・遅延展開。LZSS/PPMd 圧縮（method 0x31〜0x35）・標準フィルターは `rar-reader` でスプール展開、SFX プレフィックス検出にも対応。複数ボリュームは順次指定で結合 | RAR 1.5/2.x の旧圧縮、RAR4 ソリッド、暗号化、未知 VM プログラム |
| `.ar` / `.a` | Unix ar（SysV/GNU/BSD） | 通常メンバー、GNU `//` 長名テーブル、`/offset` 名、BSD `#1/length` 名、記号表のスキップ。Store 相当で CRC なし | 特殊なメンバー種別・暗号化・壊れた数値フィールド。`.a` のリンカ解釈はしない |
| `.deb` | Debian ar コンテナ | `debian-binary` メンバーを持つ ar を Deb と構造分類。`control.tar.*` / `data.tar.*` はメンバーとして一覧・選択展開。`--deb-data` / `--deb-control` 指定時は `data.tar` / `control.tar` の `.gz` / `.xz` / `.bz2` / `.lzma` / `.zst` / `.lz4` / `.Z` を元入力の範囲から逐次読みし、復号チャンクごとにスプールへ直接書き込み（圧縮入力・展開結果全体の `Vec` を保持しない）、TAR 項目を遅延索引化 | ar の未対応構造、自動ネスト展開、署名検証 |
| `.cpio` / `.newc` / `.cpio.gz` / `.cpio.xz` / `.cpio.bz2` / `.cpio.lz4` / `.cpio.lzma` / `.cpio.Z` / `.cpio.zst` | SVR4 newc / crc / POSIX odc / old binary | 通常ファイル・ディレクトリ・シンボリックリンク、4 バイト／2 バイト整列、`TRAILER!!!`。crc 形式はバイトサムを検証。各種圧縮 initramfs の自動複合展開 | 暗号化、特殊ノードの復元、CPIO 内のネスト展開 |
| `.lz4` / `.tar.lz4` / `.tlz4` | LZ4 frame（legacy 含む） | 独立・連鎖ブロック、Store/圧縮ブロック、ヘッダー・ブロック・コンテンツの xxHash32、複数フレーム・スキップ可能フレーム、独立ブロックの並列復号、legacy 形式（複数ブロックの linked 履歴）。圧縮入力は `Read` から逐次読み。tar を含めば TAR.LZ4 として項目展開 | プリセット辞書 ID、壊れた checksum、`.lz4` 内の非 tar 複合形式 |
| `.xz` / `.tar.xz` / `.txz` | XZ single/concatenated stream | LZMA2 / Delta+LZMA2 / x86/ARM/ARMThumb/ARM64/RISC-V/PowerPC/SPARC/IA64 BCJ+LZMA2、None/CRC32/CRC64/SHA-256、ヘッダー・index・footer 検証、複数ブロック並列復号、連結ストリーム、単一・連結ともレンジ読み、単一ブロックで LZMA2 のみ、または対応する Delta/BCJ（x86/ARM/ARMThumb/ARM64/RISC-V/PowerPC/SPARC/IA64）の任意の連鎖+LZMA2 のストリーム（None/CRC32/CRC64/SHA-256）は展開チャンクを検証しながら sink へ直接転送。`.tar.xz` は TAR を遅延索引化。複数ブロックも各ブロックを対応フィルター付きで並列に一時スプールへ直接ストリーミングし、順に sink へ転送 | 未対応フィルター（legacy `.lzma` は別形式として対応） |
| `.bz2` / `.tar.bz2` / `.tbz2` | bzip2 | Huffman グループ、MTF/RLE2、逆 BWT、RLE1、ブロック／結合 CRC32、連結ストリーム。`.tar.bz2` はスプールから遅延 TAR 索引化 | ランダム化ブロック。圧縮入力は `Read` から逐次読み |
| `.Z` / `.tar.Z` | Unix compress LZW | LZW 9..16bit 可変幅コード、block mode CLEAR、`.tar.Z` は遅延 TAR 索引化 | 旧 compress の一部非標準変種、並列復号。圧縮入力は `Read` から逐次読み |
| `.zst` / `.zstd` / `.tar.zst` / `.cpio.zst` | Zstandard | pure Rust `ruzstd` 0.9.1（MIT、ローカルパッチ版を `vendor/ruzstd` に格納）で復号。64MiB ウィンドウ上限、連結フレーム、圧縮入力は `Read` から逐次読み、単一ファイル／遅延 TAR／遅延 CPIO。`--zstd-dict <FILE>` は標準辞書形式（magic `0xEC30A437`）と raw content dictionary（magic なしの履歴バイト列）の両方に対応。単一フレーム内の Raw/RLE ブロックが複数ある場合はブロックを並列展開し、XXH64 チェックサムを検証 | 履歴を共有する圧縮ブロック（type 2）の単一フレーム内並列復号（辞書は単一・バッチ・ZIP 方法93/20・`.deb` の `.zst` メンバーへ伝播） |
| `.cab` | Microsoft Cabinet | 単一キャビネット、複数フォルダー（2以上は並列復号）、非圧縮フォルダー、MSZIP（`CK` + raw Deflate、前ブロック辞書含む）、LZX（15〜25 bit ウィンドウ、E8 翻訳付き。`vendor/lzxd` のローカルパッチ版を使用）、Quantum（ウィンドウ bits 10〜21、`compcol` 0.7.0）、CFDATA チェックサム検証、ディレクトリ属性分類、バックスラッシュを `/` に正規化。複数キャビネットは `Archive::open_cab_files(&paths, &limits)` / `Archive::open_cab_parts(&parts, &limits)` または CLI `--cab-part <FILE>`（主パートの後に順次指定）で開き、libmspack 互換のフォルダー継続マージとキャビネットをまたぐ CFDATA ブロックの断片結合（`cbUncomp=0` の継続）を行い、分割ファイルを1項目へ結合 | 対応外の LZX/Quantum ウィンドウ設定 |
| `.lzma` / `.tlzma` | legacy LZMA1-alone | 5 バイト LZMA プロパティ + 8 バイト unpacked size（未知は EOS マーカー）、圧縮入力は `Read` から逐次読み、出力は辞書サイズ以下の履歴リングからスプールへ逐次書き込み（既知・未知サイズとも）、単一ファイル／TAR をスプール遅延参照 | `.xz` との自動判別なし（拡張子で選択）、既知サイズヘッダーの一部特殊形、暗号化 |

基本設計の「候補」にあった `.cab`、`.tar.xz`、`.tar.bz2`、`.tar.zst` はこの版で対応しました（CAB は非圧縮・MSZIP・LZX・Quantum・複数キャビネット対応）。`.iso`、`.wim`、`.dmg`、Zstandard の履歴共有圧縮ブロックの単一フレーム内並列復号などは今後の候補です。

未実装・未検証の残課題を形式別・優先度別に集約したバックログは [TODO.md](TODO.md) を参照してください。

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

形式は拡張子ではなく内容から判定する。例えば次のように、TAR・GZIP・LHA・7z・RAR5 のフィクスチャも同じ CLI で確認できる。

```sh
cargo run -p arcty-cli -- probe  tests/corpus/sevenz/copy_unencoded.7z
cargo run -p arcty-cli -- verify tests/corpus/rar/rar5_store.rar
cargo run -p arcty-cli -- list   crates/formats/tests/fixtures/lha/level2_lh7.lzh
```

旧日本語名は一覧でも明示的にデコードできる。

```sh
cargo run -p arcty-cli -- list legacy.zip --legacy windows-31j
```

### 複数入力・ディレクトリ入力（バッチ）

`extract` は `-o` を `--output` の別名として受け付けます。単一ファイル入力では従来どおり `-o DIR` がそのまま展開先です。複数ファイル、またはディレクトリを渡した場合は **バッチモード** になり、`DIR` をバッチルートとして各アーカイブに一意なサブディレクトリを作ります。

```sh
# 単一ファイル: DIR 直下へ展開（従来と同じ）
cargo run -p arcty-cli -- extract archive.zip -o /tmp/out

# 複数ファイル: /tmp/out/<アーカイブ名>/ へ並列展開
cargo run -p arcty-cli -- extract a.zip b.tar.gz --jobs 4 -o /tmp/out

# ディレクトリ: 通常ファイルを再帰的にソートして並列処理
cargo run -p arcty-cli -- extract archives/ --jobs 0 -o /tmp/out
```

- ディレクトリ入力は通常ファイルを再帰的に集め、出力先・作業ディレクトリ配下を除外します。シンボリックリンクはたどりません
- バッチではアーカイブごとに worker を割り当て、各アーカイブ内の展開は逐次です（入れ子の並列過剰を避けるため）
- `--jobs N` は総 worker 数の上限、`0` は自動（最大 8）です。単一ファイルでは従来どおりアーカイブ内の並列度にも使います
- 出力サブディレクトリ名はアーカイブ名から拡張子を除いた相対パスで、衝突時は `-2`, `-3` を付けます
- 1 アーカイブが失敗しても他のアーカイブは続行し、最後に `batch summary: X succeeded, Y failed` と終了コードで示します
- これは将来の GUI が「1 コマンドで複数ジョブ」と「複数プロセス起動」の両方を扱えるよう、入力展開・worker 上限・出力名前空間・非上書きを共通規則にしています

CLI の詳細は `cargo run -p arcty-cli -- --help`。終了コードは 0=成功、1=検証不一致・処理失敗・保存未完了、2=引数エラー、130=検証・展開・保存中の Ctrl-C によるキャンセル。`extract` は OS 一時領域の専用作業ディレクトリに検査済みファイルを作り、指定出力先へ上書きせずコピーする。

端末で実行すると `verify` と `extract` は stderr に現在の項目番号・名前・バイト数・進捗率を表示する（100ms 間隔で更新し、完了時に項目ごとの行を確定）。パイプやテストなど stderr が端末でない場合は、既存の出力形式を保つため進捗行を抑止する。

巨大書庫向けに上限を CLI から変更できる。`--entry` を指定した選択展開では、中央ディレクトリ全体を索引化した後、選んだ項目の格納範囲だけを復号する。

```sh
cargo run -p arcty-cli -- list big.zip --max-entries 200000
cargo run -p arcty-cli -- extract big.zip --entry 12345 --output /tmp/one \
  --max-entries 200000 --max-file-size 8G --max-total-output 20G
```

`--max-entries`、`--max-file-size`、`--max-total-output`、`--max-normalized-bytes` はバイト数または K/M/G/T（1024 進）接尾辞で指定する。非 ZIP 形式は正規化バッファへ全体を展開するため、`--max-normalized-bytes` を上げるとその分メモリを使う。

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
crates/formats   ZIP32/JAR/APK、TAR、LHA、7z、RAR5 の索引・ヘッダー・検査付き範囲
    │
crates/codecs    CRC-32（crc32fast のSIMDバックエンド）/CRC-16、DEFLATE / Deflate64、GZIP、LZMA/LZMA2、LHA LH1〜7・LZ5/LZS、XZ、Zstd、bzip2、LZ4（OS 非依存）

spec/quint       ジョブと範囲の有限モデル（実行時依存なし）
proofs/lean      LZ77 参照モデルの定理（実行時依存なし）
tests/corpus     実データ回帰テスト
```

- 自前クレートで `unsafe` を禁止。コアの `arcty-codecs` は OS 非依存で、pure Rust の補助クレート以外は標準ライブラリを利用する。
- ファイル I/O は `ArchiveInput`（再読可能な範囲読み取り）と `Workspace`（排他出力）の外側アダプターに隔離する。デコーダーへファイル作成権限や項目名を渡さない。
- 形式解析は自前実装を基本とし、補助的に `encoding_rs`、`unicode-normalization`、`ctrlc`、`crc32fast`、`ruzstd`、`rar-reader`、`ppmd-rust`、`compcol`、`lzxd`、`aes`、`cbc`、`sha2`、`twox-hash` を利用する。詳細とライセンスは [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) を参照。
- `deflate` feature を無効にすると ZIP は Store のみ、GZIP は無効になり、Deflate/GZIP 項目は明示エラーになる。TAR・LHA・7z・RAR5 のリーダーは引き続きビルドされる。
- **非 ZIP 形式のストリーミング範囲**: GZIP / LZ4 / Zstandard / bzip2 / Unix compress / legacy LZMA1 / XZ は圧縮入力を `Read` またはレンジ読みで処理し、TAR はメタデータだけを逐次索引化する。TAR の GNU sparse は `SparseOverlayInput` により、穴を読み取り時にゼロ合成し格納済み extent を元入力から直接読む仮想範囲として共通エンジンへ渡す（論理サイズ全体をメモリへ展開しない）。LHA / 7z / 圧縮 RAR は開く段階でフォルダー／全項目をスプールへ復号するため、選択項目だけの遅延復号ではなく、開く段階の Ctrl-C・進捗通知・巨大書庫の完全な低メモリ処理は未保証。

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

2026-12-22 の実測では Rust 440 テスト（1.98.0 と宣言 MSRV の 1.88.0）、Quint の安全ジョブ・範囲・バッチモデル検査、Apalache による網羅探索と到達可能性観測、Lean の監査対象 49 定理が通過。提供サンプル ZIP の展開結果はシステムの `unzip` と全ファイル一致した。追加形式は各形式の実フィクスチャ（TAR/GZIP はテスト内生成、LHA は LHa for Unix 生成物、7z は 7-Zip 23.01/25.01 生成物、RAR5 は RAR 7.12 生成物、RAR4 は RAR 6.24 生成物）で検証している。詳細な対応表、Quint のトレース統計と網羅範囲、Lean の定理・公理、交差コンパイル結果、未達事項は [docs/verification.md](docs/verification.md) にまとめている。

**証明についての注意**: Lean が証明しているのは LZ77 参照モデルであり、配布 Rust の `HistoryWindow` やデコーダー全体が Lean モデルと一致することはまだ形式証明されていない。Quint の Q01 は Apalache により最大8ステップの全実行を探索し、状態変化が最大5ステップであることから全到達状態を網羅するが、非有界の帰納証明や時間的性質の証明ではなく、Rust とのリファインメント証明でもない。Charon/Aeneas の導入、D05、製品コード対応証明、Quint Connect は次の段階の作業。

性能の再現計測は `./scripts/benchmark.sh` で実行できます（10,000件・100,000件の小ファイル ZIP を合成し、probe/list/verify/extract を計測。詳細と実測値は [docs/verification.md](docs/verification.md)）。

## ライセンス

**MIT OR Apache-2.0 のデュアルライセンス**を採用する。利用者はどちらかを選択できる。

- [LICENSE-MIT](LICENSE-MIT): 簡潔で、MIT を好む利用者・プロジェクトに合わせやすい。
- [LICENSE-APACHE](LICENSE-APACHE): 特許許諾と変更表示の条件を明示する Apache-2.0。企業の法務確認を通しやすい。
- Rust エコシステムで広く使われる組み合わせであり、片方だけを選ぶより採用時の摩擦が小さい。コントリビューションも同じデュアルライセンスで受け入れる想定。

依存クレートのライセンス一覧と配布条件の最終確認は、公開前に `cargo license` 等で別途行う。現在の依存クレート一覧と notice は [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) を参照してください。
