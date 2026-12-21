# Arcty セッション引継ぎメモ（ラウンド120時点）

## 現在地

- 作業ディレクトリ: `/Users/shige0501/Work/buildbox/Arcty`
- ブランチ: `main`
- 作業ツリー: clean
- 最新コミット: `ed37168` `docs: record round-120 residual task audit`
- ゴール ID: `goal-03cf8de4-0716-4f4b-b78d-7c973db039d1`
  - 状態: **active のまま**
  - `roundsStarted: 120 / maxGoalRounds: 120`
  - タスク1〜12には未達項目が残るため、**完了扱いにはしていません**
- git push は未実行。ローカルコミットのみ

## 直近の主な実装

### Zstandard 辞書対応

- コーデック、`Archive` API、CLI `--zstd-dict <FILE>`
- ZIP 方法 93/20、7z Zstd、`.deb` の `.tar.zst` へ伝播
- 標準 Zstandard 辞書形式（magic 付き）のみ対応。raw content dictionary は未対応

### Read／レンジベースの圧縮入力ストリーミング

- GZIP: `gunzip_reader_to_sink`
- LZ4: `decompress_lz4_reader_to_sink`
- Zstandard: `decompress_zstd_reader_to_sink`
- bzip2: `decompress_bzip2_reader_to_sink`
- Unix compress `.Z`: `decompress_compress_reader_to_sink`
- legacy LZMA1: `decompress_lzma_reader` / `decompress_lzma_unknown_size_reader`
- XZ: `XzInput` による単一・連結ストリームのレンジ読み

### ZIP エントリーのストリーミング展開

- 方法 93/20 Zstd、方法 12 bzip2、方法 95 XZ は圧縮範囲の逐次読み＋出力ストリーミング
- 方法 14 LZMA は圧縮範囲の逐次読み（出力は `Vec` 経由）

### 並列化

- Zstandard 連結フレームの並列復号（順序保持）
- CAB 複数フォルダーの並列復号（順序保持）

### 形式拡張

- RAR4 Store（method `0x30`）と SFX プレフィックス検出
- CAB ディレクトリ属性分類
- ZIP 旧 Zstd 方法 20 エイリアス
- `.deb` の `.tar.lz4` / `.tar.Z` メンバー対応

### 品質保証

- CAB 複数フォルダー非圧縮／MSZIP 参照フィクスチャ
- CAB 破損入力テストで検出したフォルダー記述子 `unwrap()` panic を修正
- RAR4・CAB・Zstandard・LZ4・bzip2・Unix compress・legacy LZMA1 の破損入力耐性テスト追加
- Zstandard 不正辞書拒否テスト追加

## 現在の検証状態

- `./scripts/verify.sh` 成功
- Rust テスト **368 件**
  - codecs 124、formats 112、extract 41、archive 63、CLI 28
- Store のみビルドの archive テスト **55 件**
- MSRV 1.88.0 全テスト **368 件成功**
- Linux / Windows / WASM のコンパイル確認成功
- Quint の Apalache 網羅検証成功
- Lean 49 定理の監査成功
- 直近ベンチマーク: `ARCTY_BENCH_RUNS=3 ARCTY_BENCH_CHECK=1 ./scripts/benchmark.sh` 成功
  - 数値は `docs/verification.md` に記録済み

## 残タスク・既知の制約

詳細は `docs/verification.md` の「8. ラウンド120時点の残課題」に記載済み。

### タスク1

- RAR5 圧縮方式 1〜5、RAR4 圧縮方式（`0x31`〜`0x35`）は未実装
- legacy LZMA1・XZ の出力側は一部メモリ経由が残る
- LHA / 7z は開く段階でフォルダーを復号する

### タスク3

- 単一ブロック／単一巨大 DEFLATE、単一 Zstandard フレーム内ブロックの並列化は未実施

### タスク4

- 明示的な SIMD 実装は未着手

### タスク6

- 複数ホスト・実ストレージ別・長時間の性能統計は未整備

### タスク9

- CAB の LZX / Quantum / 複数キャビネット未対応
- Zstandard 単一フレーム内ブロック並列、raw content dictionary 未対応

### タスク10

- 7z BCJ2 等の複数入出力コーダー
- TAR sparse
- RAR4 圧縮
- LHA レベル3 / lh1〜lh4 / lzs
- ZIP Deflate64 等

### タスク11・12

- 製品 Rust の Charon/Aeneas 対応証明
- D05 / Z01 / P01 の形式証明、Quint Connect
- モバイル FFI、実機検証
- 長時間ファジング、Miri、体系的な外部差分テスト
- 複数ホストでの性能検証
- 依存ライセンス条件の最終確認

## 重要な注意点

- `docs/verification.md` と `README.md` の件数・制約記述は更新済み。今後の変更時は再確認する
- `scripts/verify.sh` は Quint / Lean を含むため、実行に約2分程度かかる
- git push はガード付き。ユーザー確認なしで push しない
- テスト追加時は `docs/verification.md` と `README.md` のテスト件数、および Store-only 件数を更新する
- 新規テストで参照フィクスチャを追加した場合は、ライセンス・出典の扱いにも注意する
- 追加済みライセンス文書: `THIRD_PARTY_NOTICES.md`

## 次セッションの開始手順

```bash
cd /Users/shige0501/Work/buildbox/Arcty
git status --short --branch
git log --oneline -5
./scripts/verify.sh
```

まず `docs/verification.md` の末尾「ラウンド120時点の残課題」を確認し、残タスク1〜12のうち次に進める項目を選ぶ。
