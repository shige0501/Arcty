# 検証台帳

この台帳は「何を、どの方法で、どこまで確認したか」を誇張せずに記録する。状態は **実装・テスト済み**、**参照モデル証明済み**（Lean）、**有限モデルを網羅検査済み**（Quint + Apalache）、**シミュレーション／単体遷移テスト済み**、**未着手** を区別する。2026-12-21 時点の結果。

## 1. 形式手法の現在地

| ID | 参照モデル | Rust 製品実装 | 製品コードとの対応証明 |
| --- | --- | --- | --- |
| D01–D03 | Lean 4.37.1 で証明。履歴への重複参照コピーが周期列の先頭 n バイトになること、不正距離・長さ・上限超過で出力が増えないこと、成功時の長さ上限 | `arcty_codecs::lz77::copy_match` と `HistoryWindow` の単体・生成テスト | **未着手**。Charon/Aeneas は未導入で、翻訳後の製品関数に定理を適用していない |
| D04 | Lean の 32 KiB リングモデルで、読み戻し・論理履歴・コピー後履歴が参照モデルと一致することを証明 | `HistoryWindow` の折り返し・最大距離・全長・生成テスト | **未着手**。参照モデルと Rust のテスト結果が一致するだけで、形式対応証明ではない |
| J01 | Quint 0.35.0 の安全モデルを **Apalache で最大8ステップの全実行について網羅検査**（状態変化は最大5ステップなので全到達状態を含む）。5つの到達可能性観測も成立。加えて 11 単体テスト、seed 42 のシミュレーション、壊した対照モデル | `Job` の状態遷移テストと 300 回の確定／キャンセル競合テスト | **未着手**。Quint Connect による操作列再生や細分化関係の証明はない |
| Z01 | Quint `ranges.qnt` の抽象範囲モデルを Apalache で固定有限領域について網羅検査（6 テスト、seed 42 のシミュレーションも併用）。Lean では参照コピーとリングの範囲を扱う | `ByteRange`・ZIP 索引の検査付き算術と異常系テスト | **未着手**（Quint モデルと Rust の対応証明なし） |
| P01 | Rust のポリシーテストと OS 結合テストのみ | `SafeRelativePath`・衝突検査・`FsWorkspace` | **未着手**（形式証明なし） |

基本設計の決定事項 01（配布 Rust を Charon/Aeneas で Lean に翻訳し、参照仕様との対応を証明する）は、今回の実装ではまだ満たしていない。README・本台帳では「参照モデルを証明済み」と「製品コードを証明済み」を混同しない。D05（Huffman 表の一意復号・ビットカーソル境界・分割入力の一致）と部品結合の形式証明も未着手であり、テストで補っている。

## 2. 自動テストの対応

### codecs（146 件）

| 仕様 ID | テスト |
| --- | --- |
| B01 | `deflate::bit::tests::reads_fields_lsb_first_across_byte_boundaries`, `failed_read_leaves_cursor_unchanged_and_alignment_discards_only_padding`, `reads_full_32_bit_lsb_field_without_overflow` |
| C01 | `crc32_known_vector_and_incremental_updates`, `crc32_bytewise_equals_oneshot_for_varied_lengths` |
| D01–D04（Rust 側） | `rfc1951_overlap_copies_newly_written_bytes`, `maximum_distance_and_boundary_history`, `every_legal_length_for_every_small_history_distance`, `ring_window_matches_logical_history_after_wraparound`, `history_window_matches_unbounded_vector_model_for_generated_matches` |
| D02 | `rejected_match_leaves_history_and_output_unchanged`, `rejected_match_reports_specific_cause` |
| H01 | `deflate::huffman::tests::*`、`deflate::tests::dynamic_header_rejects_*`、`dynamic_literal_only_stream_needs_no_distance_codes` |
| H02 | `dynamic_header_rejects_first_repeat_16_and_excessive_repeat`, `dynamic_header_rejects_incomplete_code_length_tree`, `dynamic_header_rejects_excessive_hlit_and_hdist`, `dynamic_header_rejects_missing_end_of_block`, `dynamic_header_rejects_oversubscribed_literal_tree` |
| E01 | `one_shot_decodes_all_supported_block_kinds`（zlib が生成した非圧縮・固定・動的・複数ブロックの raw DEFLATE）、`rejects_reserved_block_type`, `rejects_stored_length_complement_mismatch`, `rejects_missing_final_block_and_truncated_streams`, `rejects_extra_complete_bytes_but_accepts_padding_bits`, `rejects_invalid_distance_without_panicking` |
| E02 | `streaming_matches_one_shot_for_many_input_and_output_partitions`（入力 1/2/3/5/17/全長 × 出力 1/2/3/7/31/257 バイト）、`decoder_waits_for_input_and_resumes_after_output_buffer_is_full` |
| E03 | `output_limit_is_checked_for_literals_and_matches`、`dynamic_literal_only_stream_needs_no_distance_codes` の上限 0 |
| E04 | `corrupt_and_generated_inputs_never_panic`（全テストベクタの全切り詰め・全 1 バイト反転、決定的生成 400 入力） |
| F03（GZIP） | `crates/codecs/tests/gzip.rs` の 13 テスト（ヘッダーフラグ、FHCRC、複数メンバー、CRC/ISIZE、切り詰め、上限） |
| F04（LHA） | `crates/codecs/tests/lha.rs` の 14 テスト（stored、literal-only、重複参照、全 skip、最大距離 lh5/6/7、出力超過、不正表、終端、上限、lh1 の出力上限・切り詰め、lh4 の lh5 レイアウト互換、lzs のリテラル・コピー・初期履歴、lz5 の 8 コマンドランビットマップ・初期履歴・エラー）、CRC-16/ARC 単体テスト |
| F05（LZMA/LZMA2） | `crates/codecs/tests/lzma.rs` の 13 テスト（liblzma 生成 raw ベクター、辞書/状態/プロパティリセット、継続チャンク、非圧縮チャンク、出力上限、不正距離、切り詰め） |
| F08（Deflate64） | `crates/codecs/tests/deflate64.rs` の 7 テスト（固定 Huffman のリテラル・出力上限・切り詰め・余剰データ、長さコード 285 の 16 拡張ビットと最大長 65,538、距離コード 30 の 40,000 バイト参照、距離コード 31 の 65,536 バイト参照、動的 Huffman の距離コード 32 個、不正シンボル／距離、デコーダー再利用） |
| F09（BCJ2） | `crates/codecs/tests/bcj2.rs` の 3 テスト（マーカーなしのパススルーと 0f 8x 重複マーカー、CALL/JUMP の絶対アドレスから相対オフセット復元、切り詰め・不正 RC 先頭・長さ不一致・分岐ストリーム不足の拒否） |
| F10（Zstandard raw content dictionary） | `crates/codecs/tests/zstd.rs` の 9 テストのうち `decodes_raw_content_dictionary_frames_slice_reader_and_concatenated`（zstd 1.6.0 `-D raw_dict` 生成の 7,022 バイト出力をスライス・Read ストリーミング・連結フレーム並列経路で一致、辞書なし・出力上限超過の拒否） |
| F11（LZMA1 sink streaming） | `crates/codecs/tests/lzma_alone.rs` の `sink_streaming_matches_buffered_decoding_and_propagates_failures`（既知サイズ・未知サイズの `Read`→sink 復号が一括結果と一致、出力上限超過と sink 失敗の伝播を確認） |

### formats（126 件）

| 仕様 ID | テスト |
| --- | --- |
| Z01 | `byte_range_uses_checked_arithmetic_and_half_open_overlap`, `rejects_truncated_and_overlapping_ranges_and_management_overlap`, `descriptor_must_not_extend_into_central_directory` |
| Z02 | `parses_the_design_corpus_without_trusting_extensions_or_prefixes`, `empty_archive_is_valid_and_a_comment_is_included_in_the_eocd_search`, `rejects_ambiguous_eocd_candidates_and_comment_length_mismatch`, `rejects_eocd_counts_ranges_and_gaps` |
| Z03 | `identifies_zip64_and_multi_disk_as_unsupported`, `rejects_zip64_extra_fields_and_entry_size_sentinels` |
| Z04 | `rejects_local_header_name_method_flags_and_size_mismatches` |
| Z05 | `data_descriptors_with_and_without_signature_are_fully_checked`, `descriptor_signature_coinciding_with_crc_and_signature_bytes_in_data_are_handled_at_known_end`, `zip::tests::data_descriptor_matching_both_candidate_shapes_is_rejected_as_ambiguous` |
| Z06 | `parses_store_and_directory_entries_and_classifies_unix_modes`, `store_requires_equal_compressed_and_uncompressed_sizes`, `preserves_unknown_methods_and_encryption_flags_for_planning_to_reject` |
| Z07 | `parses_utf8_names_and_classifies_unknown_legacy_names_without_decoding`, `parses_and_marks_unicode_path_extra_fields`, `rejects_malformed_extra_structure_and_enforces_index_limits` |
| Z08 | `rejects_malformed_extra_structure_and_enforces_index_limits`（中央メタデータに加え、ローカルヘッダーの extra も累積メタデータ予算へ計上）、`input_failures_are_reported_as_io_errors` |
| F02（TAR） | `crates/formats/tests/tar.rs` の 17 テスト（ustar/prefix、チェックサム、GNU longname/longlink、pax path/size、空アーカイブ、リンク分類、切り詰め、上限） |
| F04（LHA） | `crates/formats/tests/lha.rs` の 18 テスト（レベル 0/1/2、lh0/lh1/lh4/lh5/lh6/lh7/lz5/lzs、拡張ヘッダー、CRC-16、64-bit サイズ、未対応 lh2/lh3、ヘッダー破損、上限、デコードエラー。lh1 は実フィクスチャの repeat.txt を CRC-16 付きで復号し、出力超過と全切り詰めを拒否。lzs/lz5/lh4 は合成 level-0 アーカイブから復号） |
| F05（7z） | `crates/formats/tests/sevenz.rs` の 22 テスト（Copy/LZMA/LZMA2、平文/圧縮ヘッダー、ソリッド、ランダム LZMA2、4.5 MiB、BCJ/ARM/ARMThumb/PowerPC/SPARC/IA64/Delta/BCJ2、bzip2/Deflate/Zstd、暗号化、分割、CRC、上限） |
| F06（RAR5） | `crates/formats/tests/rar.rs` の 23 テスト（RAR5 Store、混在、方法 1〜5 の列挙と拒否、暗号化、ソリッド、複数ボリューム、リンク、サービス、vint/CRC/extra 破損、上限、RAR4） |

### extract（39 件）

| 仕様 ID | テスト |
| --- | --- |
| P01 | `safe_paths_normalize_separators_and_dot_components_after_decoding`, `safe_paths_reject_absolute_parent_device_and_windows_forms`, `safe_paths_enforce_depth_path_and_component_limits`, `plan_rejects_unsafe_names_and_applies_path_limits_after_resolution` |
| P02 | `collision_keys_normalize_unicode_and_ascii_case_but_distinct_names_differ`, `plan_detects_duplicate_case_normalization_and_file_directory_conflicts` |
| N01 | `name_resolution_honours_utf8_and_rejects_invalid_flagged_bytes`, `legacy_cp932_names_require_an_explicit_choice_and_trail_backslashes_are_not_separators`, `unicode_path_must_be_valid_and_consistent_with_the_utf8_flag`（ASCII の生名と Unicode Path が異なる改名も拒否）、`plan_resolves_unicode_path_and_rechecks_legacy_collisions`（ASCII 名のなりすまし拡張を拒否し、非 UTF-8 の旧名だけを翻訳可能） |
| J01 | `job_becomes_visible_only_after_budgeted_writes_verification_and_commit`, `writes_beyond_expected_or_limit_are_rejected_before_state_changes`, `cancel_before_commit_is_absorbing_and_never_visible`, `failure_is_absorbing_and_cannot_be_committed_or_cancelled_into_visibility`, `zero_length_job_can_finish_and_commit_without_writes`, `cancellation_token_is_shared_across_clones`, `control_cancel_sets_token_only_when_cancel_is_accepted`, `concurrent_commit_and_cancel_are_serialized_to_exactly_one_winner` |
| J02 | `verify_reports_checksum_mismatch_and_extract_aborts_without_result`, `verify_reports_size_mismatch_and_extract_aborts_without_result`, `verify_reports_invalid_compressed_data_and_extract_aborts`, `verify_rejects_trailing_complete_bytes_after_the_deflate_stream`, `workspace_create_write_and_finish_failures_fail_job_and_clean_up`, `cancellation_before_start_and_during_write_aborts_without_publishing`, `cancellation_during_finalization_is_classified_as_cancelled_for_success_and_failure`, `read_failure_is_reported_and_extract_aborts_workspace`, `control_for_another_plan_is_rejected_and_workspace_is_aborted` |
| J03 | `verify_corpus_all_and_selected_entries_without_writing_files`, `verify_reports_checksum_mismatch_and_extract_aborts_without_result`, `verify_reports_size_mismatch_and_extract_aborts_without_result`, `verify_reports_invalid_compressed_data_and_extract_aborts`, `verify_rejects_trailing_complete_bytes_after_the_deflate_stream`, `already_cancelled_token_stops_verification`, `empty_plan_finishes_workspace_and_commits_zero_output_job` |
| J04 | `plans_the_corpus_all_or_selected_and_rejects_unknown_ids`, `plans_skip_structural_directories_for_all_but_reject_explicit_or_unsupported_entries`, `plan_rejects_encrypted_unknown_method_and_unrecognized_flags`, `plan_enforces_file_and_total_budgets_before_extraction`, `plan_budget_is_recomputed_for_the_actual_selection` |
| I01 | `extract_corpus_all_into_memory_workspace_commits_only_after_verification`, `extract_selected_overlap_entry_writes_only_that_entry`, `extract_store_and_deflate_entries_with_multiple_output_files`, `cancel_after_commit_is_toolate_and_committed_workspace_remains_readable` |

### archive / CLI（116 件。archive 75、CLI 41）

| 仕様 ID | テスト |
| --- | --- |
| I01 | `workspace::tests::workspace_is_private_exclusive_and_cleaned_on_drop`, `workspace::tests::symlinked_parent_inside_workspace_is_rejected_without_touching_target`, `archive::tests::list_entry_info_prefers_valid_unicode_path_and_keeps_raw_name`, `archive::tests::list_entry_info_can_show_explicitly_decoded_legacy_name`, `archive::tests::display_name_escapes_bidi_and_zero_width_format_characters`, `facade::file_input_is_read_only_range_addressed_and_reports_short_reads`, `facade::probe_list_verify_extract_export_and_close_the_corpus_end_to_end`（deflate 有効時）, `cli::probe_list_help_and_usage_exit_codes`, `cli::extract_selected_all_and_refuses_to_overwrite_existing_output`（競合時に作業領域を残し、別プロセスの `arcty export --workspace` で再開して解放するところまで確認） |
| I02 | `facade::export_refuses_to_overwrite_and_retries_only_unsaved_items_without_reextracting`, `facade::export_to_an_unusable_destination_reports_every_item_as_not_saved`, `facade::export_cache_rechecks_targets_and_normalizes_destination_aliases`, `facade::export_rejects_symlinked_destination_root_and_internal_parents`, `facade::export_with_cancelled_token_writes_nothing_and_can_be_retried_with_a_fresh_token`, `cli::extract_selected_all_and_refuses_to_overwrite_existing_output`（既存の同一内容ファイルの読み飛ばしと、内容が異なるファイルの非上書きを含む） |
| エラー段階 | `facade::facade_reports_plan_verify_and_extract_errors_with_stage_and_entry`, `facade::invalid_archives_report_probe_or_open_stage`, `cli::verify_reports_success_selection_and_corruption_with_exit_status` |
| 名前・キャンセル | `facade::archive_control_can_cancel_and_memory_workspace_is_supported_through_the_facade`（deflate 有効時）, `cli::legacy_cp932_names_require_explicit_cli_opt_in_and_extract_after_decoding`（`list --legacy windows-31j` を含む） |
| feature 分離 | `facade::store_only_build_identifies_deflate_entries_as_unsupported`（`--no-default-features` 時） |
| F01（JAR/APK） | `facade::classifies_and_extracts_jar_and_apk_zip_containers`、`cli::recognizes_and_extracts_jar_and_apk_zip_containers`（署名ブロック模擬ギャップを含む） |
| F02/F03（TAR/GZIP） | `facade::supports_tar_archives_and_distinguishes_missing_per_entry_integrity`、`facade::tar_gnu_sparse_members_are_listed_expanded_verified_and_extracted`、`facade::tar_gz_sparse_member_expands_through_the_spool_path`、`facade::supports_single_gzip_with_header_name_and_path_derived_name`、`facade::supports_tar_gz_as_a_composite_archive`、`facade::corrupt_gzip_crc_is_rejected_before_an_archive_is_opened`、`cli::supports_tar_gzip_and_tar_gz_through_the_cli` |
| F04（LHA） | `facade::supports_lha_levels_0_to_2_and_lh0_lh1_lh5_lh6_lh7`、`facade::lha_links_directories_and_unsupported_methods_are_explicit`、`facade::legacy_lha_lzs_and_lz5_members_extract_through_the_facade`、`cli::supports_lha_levels_and_lh7_through_the_cli`、`cli::extract_lha_lh1_fixture_through_cli` |
| F05（7z） | `facade::supports_7z_copy_lzma2_and_solid_archives`、`facade::supports_7z_large_lzma2_and_lzma_variants`、`facade::supports_7z_bcj2_four_input_folder`、`facade::unsupported_7z_filters_encryption_and_split_volumes_fail_explicitly`、`cli::supports_7z_and_rar5_store_through_the_cli`、`cli::extracts_7z_bcj2_fixture_through_cli` |
| F06（RAR5） | `facade::supports_rar5_store_listing_verification_and_extraction`、`facade::rar5_and_rar4_compressed_entries_extract_and_encrypted_cases_fail_explicitly`、`cli::supports_7z_and_rar5_store_through_the_cli` |
| F08（ZIP Deflate64） | `facade::zip_method9_deflate64_is_listed_verified_and_extracted`、`cli::extract_and_verify_zip_deflate64_entry_through_cli`、Store のみビルドの `facade::store_only_build_rejects_deflate64_entries_explicitly` |
| F10（Zstd raw content dictionary） | `cli::extract_zstd_with_raw_content_dictionary_option`（`--zstd-dict` に magic なしの raw content dictionary を渡し、辞書なし verify の失敗と probe/extract の一致を確認） |
| F11（legacy LZMA1 の deb メンバー streaming） | `cli::extract_deb_data_legacy_lzma_member_streams_to_tar`（`data.tar.lzma` を probe/extract し、1項目の TAR として抽出結果を確認） |
| F12（CAB LZX） | `facade::supports_cab_lzx_folders_with_e8_and_multiple_blocks`（libarchive 由来の `lzx.cab` 4項目・33,000バイト零データ・複数 CFDATA ブロック、`lzx_e8.cab` の E8 翻訳を検証）、`facade::supports_multi_cabinet_sets_across_parts`（`multi_volume.p1/p2.cab` を順に開き、512バイトの `ones` を結合抽出、逆順を拒否）、`cli::extract_multi_cabinet_set_with_cab_part_option`（`--cab-part` で verify/extract し、逆順の拒否を確認） |
| 構造リファクタ後の単体テスト | `model::tests::*`、`error::tests::*`、`adapters::tests::*`、`adapters::{gzip,tar,lha,sevenz}::tests::*`、`archive::tests::normalized_builder_*`、`cli::args::tests::*`、`cli::manifest::tests::*` |

既定機能での Rust テスト合計は **429 件**（codecs 146、formats 126、extract 41、archive 75、CLI 41）。`--no-default-features` の Store のみビルドでも archive の 64 件が通過し、Deflate/Deflate64/GZIP 項目が明示的に失敗することを確認する。

## 3. 実データ・相互運用の確認

- 提供された `archive-design-examples.zip`（4,249 バイト、SHA-256 `ee4879f585ae326ca75f8d2611b59e286d648cb3754bf29bca17a694898eba4e`）を、5 項目すべて Deflate・単一ディスク・非暗号・フラグ 0 として索引化。README は 1,791 バイト、`overlap.zip` は 113 バイト、CRC-32 `B18EE14F`。
- サンプル全件を CLI で展開し、システムの `unzip` が展開した 5 ファイルと `diff -r` で完全一致。作業領域は終了後に残っていない。
- `overlap.zip` の `a.txt` は `XYXYXYX`（CRC-32 `74D7A560`）で、raw DEFLATE `8B 88 04 43 00` を自作デコーダーで復元。距離 3 の不正列 `8B 88 04 23 00` を `InvalidDistance(3)` で拒否。
- 追加テストベクタは Python 3 の zlib で生成した raw DEFLATE（非圧縮、固定、動的、SYNC_FLUSH を含む複数ブロック）。zlib を実行時依存には含めない。

### 独立レビューで行った追加検証（一時ハーネス、リポジトリ未収録）

- codecs の読み取り専用レビューでは、Python zlib が生成した 788 本の raw DEFLATE ストリーム（空列、1 バイト、反復、乱数、32 KiB 超、圧縮レベル 0–9、`Z_FIXED`／`Z_HUFFMAN_ONLY`／`Z_RLE`／`Z_FILTERED`、窓サイズ −9、`Z_SYNC_FLUSH`／`Z_FULL_FLUSH` の複数ブロック）と 300 本の小規模乱択ストリームを比較し、一括結果と消費バイト数がすべて一致した。ストリーミング版も入力分割 11 種 × 出力分割 8 種で一致した。RFC 1951 上の確認済み不具合は報告されなかった。
- security の読み取り専用レビューでは、サンプルに対する 400,000 回の変異入力で parse → plan → verify → extract（メモリ出力）を実行し、panic は発生しなかった。指摘された保存先リンク追従、ASCII 名と Unicode Path の不一致、ローカル extra の予算漏れ、削除済み export のキャッシュ誤報告、確定終盤のキャンセル分類は回帰テストを追加して修正済み。
- これらは一時ディレクトリの外部ハーネスで得た追加証拠であり、`scripts/verify.sh` の一部ではない。恒久的な差分テスト／長時間ファジングの CI 化は未実施。

### 追加形式の実データ・相互運用の確認

- **JAR / APK**: ZIP32 の Store コンテナで分類・一覧・検査・展開を確認。APK はローカル記録と中央ディレクトリ間に模擬署名ブロックを置いたレイアウトを受理。実機 APK の署名検証やバイナリ XML 解析は行わない。
- **TAR / GZIP**: テスト内で生成した ustar、GNU longname、pax path/size、複数メンバー GZIP、tar.gz を検証。TAR は `NoIntegrityInformation` を返し、GZIP の CRC/ISIZE 不一致は開く前に拒否。`crates/formats/tests/tar.rs` と `crates/codecs/tests/gzip.rs` が仕様別の境界を網羅する。bsdtar 3.5.3 と gzip/Python による外部照合もサブエージェントが実施した（テストは外部ツール非依存）。
- **LHA/LZH**: 実フィクスチャ 12 本（LHa for Unix 生成）でレベル 0/1/2、lh0/lh1/lh5/lh6/lh7、拡張ヘッダー、64-bit サイズ、メタデータを検証。全フィクスチャは独立に Lhasa 0.6.0 の `lha t` で合格し、Python `lhafile` でも lh5/lh6/lh7 の内容一致を確認。lh1 の実フィクスチャ復号、lzs/lz5/lh4 の合成アーカイブと Lhasa テストアーカイブ照合は後述のラウンド124で追加した。出典とライセンスは `crates/formats/tests/fixtures/lha/README.md` に記録。
- **7z**: 7-Zip 23.01 生成の実フィクスチャ 16 本＋分割第 1 ボリュームで、Copy/LZMA/LZMA2、平文・圧縮ヘッダー、ソリッド、ランダム LZMA2 チャンク、4.5 MiB 出力、BCJ x86 展開成功、暗号化拒否、分割拒否、CRC 破損を検証。コーデックの raw ベクターは Python 3.15 の liblzma で独立生成。フィクスチャ生成コマンドと SHA-256 は `tests/corpus/sevenz/README.md` に記録。
- **追加ニッチ形式**: `crates/formats/tests/ar_cpio.rs` で Unix ar の GNU/BSD 長名・記号表スキップ・壊れたヘッダー、CPIO newc/crc のファイル/ディレクトリ/シンボリックリンク・CRC サム・旧形式拒否を検証。`crates/codecs/tests/lz4.rs` で LZ4 frame の Store/圧縮ブロック・checksum・連結/スキップフレーム・上限・辞書拒否を検証。`crates/archive/tests/facade.rs` と CLI テストで `.ar` / `.deb` / `.cpio` / `.lz4` / `.tar.lz4` の probe・verify・選択展開を確認した。さらに macOS の `ar rcs` が生成した実静的ライブラリ（`__.SYMDEF SORTED` スキップと Mach-O オブジェクト取得）、`cpio -o -H newc` 生成物、`lz4` コマンド生成 frame の probe / extract スモークテストも通過した。
- **RAR5**: RAR 7.12 生成の実フィクスチャ（Store、方法 1〜5、混在、ソリッド、quick-open、暗号化、サービス、リンク、複数ボリューム）と RAR 6.24 の RAR4 フィクスチャを検証。Store のみ展開し、圧縮・暗号化・ソリッド・分割は列挙と展開拒否を区別。全 RAR5 フィクスチャは独立に `unrar t` 7.12 で合格し、`7zz t` 25.01 と `bsdtar` でも単一ボリュームを確認（リンクは 7-Zip 側の既知の扱いの差あり）。生成元とライセンスは `tests/corpus/rar/README.md` に記録。

## 4. Quint の実行結果

詳細と全コマンドは [spec/quint/README.md](../spec/quint/README.md)。

| モデル | コマンド（要約） | 実測 |
| --- | --- | --- |
| `job.qnt`（安全モデル） | `quint typecheck`、`quint test --backend=typescript --seed=42` | 型検査成功、11 テスト成功 |
| `job.qnt`（安全モデル） | `quint run --backend=typescript --seed=42 --max-samples=1000 --max-steps=8 --invariant=safe` | 違反なし、1,000 トレース。Done 13、Cancelled 472、Failed 515、TooLate 12、Accepted 472、visible 13 |
| `job_control_bad.qnt`（対照） | 同条件の `run` および `--max-steps=1`、`quint test` | 安全不変条件の違反を検出。1 ステップの反例は未検査のまま Done/visible。テスト 1 件成功 |
| `job_phases.qnt`（段階 1） | 同条件の `run` | 違反なし。Done 12、Cancelled 491、Failed 497（付録の記録と一致） |
| `ranges.qnt`（抽象範囲） | `quint typecheck`、`quint test`、`run --max-samples=1000 --max-steps=8 --invariant=safe` | 型検査成功、6 テスト成功、違反なし |
| `job.qnt`（Q01 網羅） | `quint verify --invariant=safe --max-steps=8`（Apalache 0.62.4） | `[ok] No violation found`。最大8ステップの全実行を探索。状態変化は最大5ステップなので全到達状態を網羅 |
| `job.qnt`（到達可能性） | `quint verify --max-steps=8 --observation reachesDone` ほか 4 観測 | `reachesDone`、`reachesCancelled`、`reachesFailed`、`reachesAccepted`、`reachesTooLate` をすべて `[observed]` |
| `job_phases.qnt` / `ranges.qnt`（網羅） | `quint verify --invariant=safe --max-steps=8` | 両方とも `[ok] No violation found` |
| `job_control_bad.qnt`（対照・網羅） | `quint verify --invariant=safe --max-steps=1` | `[violation] Found an issue` / `error: found a counterexample`（終了コード1） |
| `batch.qnt` / `batch_multiprocess.qnt`（網羅） | `quint typecheck`、`quint test`、`quint run --max-samples=1000 --max-steps=8 --invariant=safe`、`quint verify --invariant=safe --max-steps=8` | 型検査・単体テスト成功。batch は3スロット/2worker、multiprocess は2プロセス×2ルート×2スロット。両モデルとも Apalache で `[ok] No violation found` |

Q01 の安全不変条件は、乱択ではなく Apalache の記号的有界モデル検査で全実行を網羅した。`job.qnt` の状態変化遷移は `write` 最大2回、`checkOk` 最大1回、`publish` 最大1回、`cancel` 最大1回（`Done` 後の `TooLate` 記録を含む）、`abortJob` 最大1回で、最長は `write, write, checkOk, publish, cancel(TooLate)` の5遷移。終端後の `stay` や反復キャンセルは状態を変えないため、全到達状態は5ステップ以内に現れ、8ステップの全探索で全到達状態を覆う。これは非有界の帰納証明や時間的性質の証明ではなく、Rust とのリファインメントや Quint Connect 再生も未実施。モデルは 1 項目・抽象 2 単位で、スレッドや実 I/O を含まない。

## 5. Lean の実行結果

詳細・定理対応・公理出力は [proofs/lean/README.md](../proofs/lean/README.md) を参照。

```sh
cd proofs/lean
lake build
```

Lean 4.37.1、外部依存なし（core Lean + bundled Std）。`Arcty.Backref` は D01–D03（周期列との一致、拒否時の不変、上限）を、`Arcty.RingModel` は 32 KiB リングの読み戻し・履歴保存・コピー後履歴の一致（D04 参照性質）を、`Arcty.Examples` は設計書の具体例を `decide` で検査する。`sorry` / `admit` / 追加公理なし。主要定理の `#print axioms` は標準の `propext`、`Classical.choice`、`Quot.sound` のみ。

**未達**: Charon/Aeneas による製品 Rust 関数の翻訳、翻訳結果への定理適用、部品結合、ターゲット別再生成、D05 の形式証明。Lean が検査しているのは参照モデルであって、配布 Rust バイナリの正しさではない。

### 10,000件／100,000件規模の実測ベンチマーク

`scripts/benchmark.sh` は Python の `zipfile` で合成した 1 バイトの Store 項目を 10,000 個（ZIP32、1,070,022 bytes）と 100,000 個（ZIP64、10,700,098 bytes）含む書庫を作り、release ビルドの CLI を計測する。2026-12-21 に Darwin 27.2.0 arm64 上で 1 回実行した実測値（秒、exit 0）:

| 操作 | 10,000 件 | 100,000 件 |
| --- | ---: | ---: |
| probe（`--max-entries 200000`） | 0.030 | 0.235 |
| list（500 件ページ） | 0.044 | 0.408 |
| verify（`--jobs 0` 自動並列） | 0.073 | 0.687 |
| verify（`--jobs 1` 逐次） | 0.053 | 0.481 |
| extract（`--jobs 0`、workspace 展開＋export、100,000 件は `ARCTY_BENCH_EXTRACT_100K=1`） | 2.364 | 25.302 |

抽出後のファイル数はそれぞれ 10,000 / 100,000 を確認した。合成項目は極端に小さく Store 方式のため、verify では 1 項目あたりの固定費とスレッド起動費が支配的だった。そこで `--jobs 0` の自動選択に「全項目が 4KiB 未満の Store かつ合計 4MiB 未満なら逐次」というヒューリスティックを追加し、再計測では 10k verify が auto 0.070s / jobs1 0.061s、100k verify が auto 0.504s / jobs1 0.493s と自動選択が逐次に近づいた。extract はファイルシステム操作が支配的で、ディレクトリキャッシュ・fsync バッチ・並列復号を含む実装で 100,000 件を約 25 秒で完了した。

追加で 10,000 件の ZIP_DEFLATED 項目（各約 1KiB の反復テキスト、約 1.47MB）を計測した: verify auto 0.089s / jobs1 0.101s、extract auto 2.507s（10,000 ファイル）。DEFLATE では自動並列が逐次よりわずかに速い結果だった。これは単一実行のスモーク計測であり、DEFLATE 圧縮項目中心・大容量ファイル中心・異なるストレージでのベンチマークはまだない。数値は環境依存であるため、CI では `ARCTY_BENCH_CHECK=1` の緩い上限（probe/list/verify は 5〜30 秒、10k extract は 90 秒）だけをスモーク回帰チェックとして使い、厳密な性能目標にはしていない。

**複数回統計と大容量単一ファイル（タスク6の拡張）**: `ARCTY_BENCH_RUNS=N` で各計測を N 回繰り返し、中央値・最小・最大を出力する（抽出は各回前に出力/work ディレクトリを掃除）。`ARCTY_BENCH_RUNS=3 ARCTY_BENCH_CHECK=1` の Darwin 27.2.0 arm64 実測（release、中央値、2026-12-21 再計測）は、10k Store: probe 0.029s / list 0.044s / verify auto 0.053s / jobs1 0.052s / extract auto 2.429s、100k Store: probe 0.237s / list 0.433s / verify auto 0.539s / jobs1 0.508s、10k DEFLATE: verify auto 0.085s / jobs1 0.080s / extract auto 2.358s、32MiB 単一 Store 項目（33,554,564 bytes ZIP）: probe 0.007s / verify auto 0.074s / extract auto 0.111s（展開 33,554,432 bytes 一致）。前回計測より DEFLATE verify/extract が改善したが、同一ホストでも他負荷により実行間のばらつきが大きく、これは単一ホストのスモーク計測であり、複数ホスト・実ストレージ別の統計は引き続き未整備。 さらに 32MiB 単一 DEFLATE 項目（ZIP 97,849 bytes、反復テキスト）を追加計測: probe 0.005s / verify auto 0.078s / extract auto 0.114s（展開 33,554,432 bytes 一致、中央値3回）。

**ラウンド104 再計測（ストリーミング入力追加後）**: `ARCTY_BENCH_RUNS=3 ARCTY_BENCH_CHECK=1` が成功（Darwin 27.2.0 arm64、release、中央値）: 10k Store probe 0.034s / list 0.050s / verify auto 0.054s / extract auto 2.597s、100k Store probe 0.247s / list 0.419s / verify auto 0.483s、10k DEFLATE verify auto 0.082s / extract auto 2.652s、32MiB Store probe 0.005s / verify 0.079s / extract 0.146s、32MiB DEFLATE probe 0.006s / verify 0.076s / extract 0.120s。

## 6. プラットフォーム検証

| 対象 | コマンド | 結果 |
| --- | --- | --- |
| ネイティブ（aarch64-apple-darwin） | `cargo test --workspace`（Rust 1.98.0） | 429 件成功 |
| 宣言 MSRV（Rust 1.88.0） | `cargo +1.88.0 test --workspace` | 429 件成功（2026-12-22、CAB 分割CFDATA・フォルダー継続マージ対応後。ruzstd 0.9.1 は MSRV 1.87、lzxd 0.2.7 はローカルパッチ版）。`encoding_rs` 0.8.44 の MSRV に合わせて 1.88 以上を宣言 |
| Linux（x86_64-unknown-linux-gnu） | `cargo check --workspace --target x86_64-unknown-linux-gnu` | 成功（コンパイル確認、2026-12-21 `.deb` メンバー対応後再確認） |
| Windows（x86_64-pc-windows-gnu） | `cargo check --workspace --target x86_64-pc-windows-gnu` | 成功（コンパイル確認、2026-12-21 `.deb` メンバー対応後再確認） |
| WebAssembly（wasm32-unknown-unknown） | `cargo check -p arcty-codecs -p arcty-formats -p arcty-extract --target wasm32-unknown-unknown` | 成功（コアのコンパイル確認、2026-12-21 再確認） |

Linux/Windows/WASM は交差コンパイル確認であり、実機でのファイル権限・リンク・文書プロバイダー・モバイル FFI の結合テストではない。UniFFI / Swift / Kotlin / Flutter バインディングは未実装。実機性能とキャンセル遅延も未測定。

## 7. 既知の制約・未実施

- ZIP は ZIP32/ZIP64 単一ディスク・非暗号の Store/Deflate に加え、方法 9 (Deflate64) / 12 (bzip2) / 14 (LZMA) / 93 (Zstd) / 95 (XZ) を復号する。ZIP64 EOCD・locator・extra・32/64bitデータ記述子に対応し、中央ディレクトリ索引化後に選択項目の格納範囲だけを復号する。分割・複数ディスク、暗号化、その他の方式は明示エラー。JAR/APK はこの範囲を共有し、署名検証・バイナリ XML/`resources.arsc` の解釈はしない。4GiB を超える実ファイルのフル展開テストは未実施（64bit extra の単体テスト、小データの ZIP64 構造・選択展開テスト、外部 `zip -fz` 生成物のスモークテストまで）。
- RAR は RAR5/RAR4 の平文ヘッダー一覧と Store を自前アダプターで遅延展開し、圧縮項目を含む場合は pure Rust `rar-reader` 0.1.0（BSD-2-Clause、std のみ）でアーカイブ順にスプールへ復号する。RAR5 圧縮方式 1〜5・RAR4 LZSS/PPMd・ソリッド・Delta/x86/ARM フィルター・CRC32/BLAKE2sp 検証に対応。暗号化エントリーは一覧後に `Encrypted` で拒否、暗号化ヘッダーは open で明示エラー、RAR 1.5/2.x 旧圧縮・RAR4 ソリッド・RAR7 圧縮版1は未対応。複数ボリュームは `Archive::open_rar_files` / `open_rar_parts` と CLI `--rar-part` で順次指定して結合する。7z は Copy/LZMA/LZMA2/PPMd（`ppmd-rust` 1.6.0、CC0-1.0 OR MIT-0）・bzip2/Deflate/Zstd・BCJ x86/ARM/ARMThumb/PowerPC/SPARC/IA64・Delta・BCJ2 x86（4入力フォルダ、複数パックストリーム）・単一ボリューム・一般の有向非巡回コーダーグラフまで対応。BCJ2 以外の複雑な多入出力コーダー、複数ボリュームは未実装。7zAES（データ・ヘッダー暗号化）は `IndexLimits.password` / CLI `--password` で対応。LHA はヘッダーレベル 0〜3 の `-lh0-`/`-lh1-`/`-lh4-`/`-lh5-`/`-lh6-`/`-lh7-`/`-lz5-`/`-lzs-` までで、lh2/lh3・分割は未実装。
- 非 ZIP 形式は GZIP / LZ4 / Zstandard / bzip2 / Unix compress / legacy LZMA1（圧縮入力も逐次読み）/ XZ（単一・連結ともレンジ読み）をディスクスプールへ復号し、TAR/CPIO を遅延索引化する。GZIP / LZ4 / Zstandard / bzip2 / Unix compress / legacy LZMA1 / XZ 以外では圧縮入力自体を `read_all_bounded` によりメモリへ読み込む経路が残り、開く段階の Ctrl-C・進捗通知・巨大書庫の完全な低メモリ処理は保証しない。7z の遅延スプールはフォルダー単位で復号する。
- `.cab`（非圧縮・MSZIP・LZX・単一キャビネット）、`.tar.xz`、`.tar.bz2`、`.tar.zst`、`.xz` / `.bz2` / `.zst` 単体、`.Z` は実装済み。Zstandard の単一フレーム内ブロック並列復号、`.iso` / `.wim` / `.dmg` は未実装。Zstandard 辞書は `--zstd-dict <FILE>` で標準辞書形式と raw content dictionary の両方に対応。
- `.deb` は既定で ar メンバーを一覧・選択展開し、`--deb-data` / `--deb-control` 指定時のみ `data.tar` / `control.tar` の `.gz` / `.xz` / `.bz2` / `.lzma` / `.zst` / `.lz4` / `.Z` を復号チャンクごとにスプールへ直接書き込んで遅延 TAR 索引化する（展開結果全体の `Vec` は保持しない）。`.cpio` は newc/crc/odc/binary と `.cpio.gz` / `.cpio.xz` / `.cpio.bz2` / `.cpio.lz4` / `.cpio.lzma` / `.cpio.Z` / `.cpio.zst` の複合展開に対応。LZ4 は通常フレームの独立ブロック並列と legacy の linked 複数ブロックに対応し、プリセット辞書 ID は拒否する。
- 製品 Rust の形式証明（Charon/Aeneas）、D05、Z01/P01 の形式証明、Quint Connect は未着手。
- `ProgressEvent` と CLI の 100ms スロットリング表示は実装済み（`verify` / `extract`、非TTYでは抑止）。セッションの `close` 中 Busy 状態、並列デコード中の進捗表示、複数項目にまたがるジョブの Quint モデルは未実装。
- 予算は宣言 `uncompressed_size` の合計による事前検査、デコーダーの宣言サイズ上限、`Job::record_written` の実出力受領量で運用している。設計 §9 が求める実読取量・実デコード量・一時領域消費の独立会計、時間制限、スキップ走査の計上は未実装。ZIP の直接範囲では別項目を先行デコードしないため出力・デコード量は一致するが、将来の順次／ソリッド形式では拡張が必要。
- キャンセルは検証・展開中の読み書き境界、および `export_to_with_cancel` の項目・チャンク境界で有効。CLI は保存中も Ctrl-C を受け付ける。`export_to` はキャンセルなしの簡易版。
- `Job::finish_verification` と `Job::commit` は公開されている。エンジンは検査・クローズ完了後にしか呼ばないが、呼び出し側が公開 API を誤用して未検査のまま確定することを型システム上は禁止していない。安全性の保証は `Archive` / `extract_into` のユースケース経由に限る。
- `verify` は TAR / TAR.GZ 項目で `NoIntegrityInformation` を返す（構造・サイズは検査し、項目単位 CRC がないため）。7z の空ファイルなど CRC 情報のない項目も同様。CLI は不一致がなければ終了コード 0 のまま、この区別を表示する。
- `FsWorkspace` は新規の 0700 作業ディレクトリ内で、アーカイブ由来のリンクを作らず、既存のシンボリックリンクを拒否する。`export_to` も保存先ルート自体のシンボリックリンクを拒否し、保存先内部の親ディレクトリを一段ずつ作成して既存リンクを拒否し、最終ファイルは `create_new` で作成する。成功キャッシュは正規化した保存先とサイズ・更新時刻を記録し、削除・変更されたファイルは `Saved` と誤報告せず再試行する。ただし同じユーザー権限の別プロセスが作業領域や保存先を能動的に書き換える競合（TOCTOU）まで `openat`/`O_NOFOLLOW` 相当で排除する保証はない。信頼できる親ディレクトリと排他所有が前提。
- 保存中の一時ファイル掃除に失敗した項目は `Unknown` となり、部分ファイルが残る。再試行時に利用者がそのファイルを削除するまで `NotSaved` になる場合がある。`sync_all` は呼ぶが、電源断・ネットワークファイルシステム上の完全な永続性やクローズ時エラーの回収は保証しない。
- 作業領域の削除失敗は `Drop` で無視される。次回起動時の回収台帳・ログは未実装。
- `scripts/verify.sh` は Quint／Lean が未導入の場合に明示エラーで終了する（`ARCTY_ALLOW_MISSING_FORMAL=1` を明示した場合のみスキップ）。Apalache は Quint のサーバーが自動取得するため、初回は Java とネットワークが必要。WASM ターゲット未導入時のコンパイル確認はスキップする。CI は Rust 1.88.0／stable の Linux・macOS・Windows、fmt、clippy、feature 分離、WASM コンパイル、Quint（シミュレーションと Apalache 網羅）、Lean を実行する設定だが、GitHub 上の実走は本環境では未確認。
- 大量のランダム入力による長時間ファジング、Miri、モバイル実機検証、外部実装との体系的な差分テストは未実施。ベンチマークは `scripts/benchmark.sh` の合成10k/100k件・10k DEFLATE・32MiB Store/DEFLATE の複数回統計スモーク（CIでは緩い上限のみ）で、複数ホスト・実ストレージ別の統計は未整備。ランダム生成テストは決定的な小規模ものに限る。
- CLI バッチは単一プロセス内の worker pool・決定的な出力名前空間・出力ルートのクロスプロセスロック（stale PID 回収含む）を実装済み。進捗の集約表示・キャンセルの一括伝播は未実装。`Archive` の単一実行 API は既存、バッチのライブラリ API は未公開（CLI 内モジュールのみ）。
- **CLI バッチ入力**: 複数ファイル・ディレクトリ入力、`-o` エイリアス、アーカイブごとの一意出力サブディレクトリ、`--jobs` によるアーカイブ単位並列、失敗を隔離した集計を実装。単一ファイルの従来動作と非上書きを維持。Rust 結合テストで複数入力・ネストディレクトリ・出力先除外・破損を含むバッチの継続を確認。
- **バッチの形式モデル**: `spec/quint/batch.qnt` は 3 スロット・2 worker の有限モデルで、worker 上限、実行中スロットの出力名前空間一意性、worker の単一実行、終了状態からの不変性を検査し、Apalache で安全不変条件を網羅検査（`scripts/verify.sh` に組み込み）。`spec/quint/batch_multiprocess.qnt` は 2 プロセス×2出力ルート×2スロットの有限モデルで、同一 `(root, slot)` への同時開始をガードが拒否し、実行中の出力名前空間が常に相異なることを検査する（3 単体テスト、seed 42 シミュレーション、Apalache 最大8ステップで違反なし）。これは複数プロセスが**異なる出力ルートを使うか、同一ルートでは同一スロットを同時使用しない**という契約のモデルである。Rust CLI のバッチ抽出は出力ルートに `.arcty-batch.lock` を `create_new` で原子的に作成し、別プロセスが保持中なら終了コード1で拒否し、正常終了時に Drop で削除する（CLI テスト `batch_extract_rejects_concurrent_process_lock_and_releases_it`）。ロックファイルの PID が存在しない場合は古いロックを除去して再取得する（Unix の `kill -0` が「No such process」を返した場合のみ。権限エラー等はロック維持）。PID 再利用・クラッシュ直後・非 Unix の stale ロックは手動削除が必要。`proofs/lean/BatchScheduler.lean` は `Valid`（実行中ペアのスロット・worker 重複なし）が `startGuarded` と `finish` で保存され、容量上限 `active.length ≤ jobs` が開始で保存されることを証明し、`CheckAxioms.lean` の監査対象に追加。 `proofs/lean/MultiProcess.lean` は実行中ジョブを `(process, root, slot)` として、`Valid`（プロセス重複なし・出力名前空間 `(root, slot)` 重複なし）がガード付き開始と `finish` で保存され、`finish` が実行数を増やさないことを証明し、監査対象に追加（合計49定理）。
- 性能改善として CRC-32 をテーブル駆動化し、7z アダプターはソリッドフォルダーを 1 回だけ復号してキャッシュする。CLI は `verify` / `extract` の実行中に端末向け進捗（項目・バイト・割合）を stderr へ表示し、非 TTY では抑止する。上限は CLI の `--max-entries` / `--max-file-size` / `--max-total-output` / `--max-normalized-bytes` で変更できる。
- 追加の性能改善: DEFLATE の固定 Huffman 表をプロセス内で 1 回だけ構築して共有し、`HistoryWindow` と入出力バッファを項目間で再利用する。さらに最大 9bit のコードを直接引く Huffman ルックアップ表を追加し、長いコードだけ従来の正準木探索へフォールバックする。`--jobs 0` の自動選択は、全項目が 4KiB 未満の Store かつ合計 4MiB 未満なら逐次へ寄せ、それ以外は上限付き並列を使う。`--jobs` により `verify` は全サイズで、`extract` は上限付きバッチ（CLI 既定 64MiB）で独立項目を並列復号してから順次トランザクション書き込みする。合計出力が上限を超えてもバッチを繰り返すため、多数の小ファイルは全体サイズにかかわらず並列化され、単一項目だけが上限を超える場合はその項目を逐次ストリーミングする。`FsWorkspace` と export は作成済み／検証済みディレクトリをキャッシュし、Unix ではコピー後に保存先ディレクトリごとに 1 回だけ fsync する。
- 非ZIPの直接入力化: 平文 TAR、Unix ar/deb/a、CPIO newc/crc/odc/binary、RAR5/RAR4 Store は、ペイロードを正規化バッファへコピーせず元 `ArchiveInput` の検査済み `ByteRange` を直接参照する。ar / CPIO / RAR5 / RAR4 は `probe` と `open` がヘッダーだけを読み、選択項目の展開時にその範囲だけを読む。TAR は `parse_input` で 512 バイトヘッダーとメタデータだけを読む逐次索引化を行う。CPIO `crc` のバイトサムは索引作成時に検証するが、遅延 Store 項目の `verify` は CRC-32 を持たないため `NoIntegrityInformation` を返す。
- **GZIP スプールストリーミング（タスク1の第一歩）**: 単一 GZIP は `gunzip_with_sink` でデコードしながら一意な一時ファイルへ書き、`ArchiveInput` の範囲読み取りとして選択項目だけをストリームする。`max_normalized_bytes` を超える展開結果もディスク容量の範囲で扱える（テストで 4KiB 出力・上限 128B を確認）。`tar.gz` もデコード結果をスプールしてから TAR 索引を作るため正規化バッファへの二重コピーをなくした。一時ファイルは Archive の Drop で削除する。
- **GZIP 圧縮入力の逐次読み（タスク1）**: `gunzip_reader_to_sink` を追加し、`std::io::Read` からヘッダー・DEFLATE データ・トレーラーを逐次読みしてスプールへ出力する。`open_gzip_spooled` は `read_all_bounded` をやめ、`ArchiveInput` を `SequentialReader` でラップして渡す。3バイト刻みの `Read` による連結メンバー一致テストと既存 GZIP facade テストを通過。
- **LZ4 圧縮入力の逐次読み（タスク1）**: `decompress_lz4_reader_to_sink` を追加し、`Read` からフレームヘッダー・ブロック・チェックサムを逐次読みして既存 `StreamOutput`/`decode_block_stream` へ渡す。通常フレーム（独立・連鎖）と legacy の linked ブロック、スキップ可能フレームに対応。`open_lz4_spooled` は `read_all_bounded` をやめ `SequentialReader` を使用。7バイト刻みの `Read` で複数ブロック・legacy 参照フレームの一致を確認。
- **Zstandard 圧縮入力の逐次読み（タスク1）**: `decompress_zstd_reader_to_sink` を追加し、`Read` ソースからフレームごとに `ruzstd::StreamingDecoder` を生成して復号する。辞書登録・連結フレーム・出力上限を維持し、`open_zstd_spooled` は `read_all_bounded` をやめ `SequentialReader` を使用。5バイト刻みの `Read` で辞書付きフレームと連結フレームの一致を確認。
- **bzip2 圧縮入力の逐次読み（タスク1）**: bzip2 の `Bits` をスライス／`Read` 両対応へ一般化し、`decompress_bzip2_reader_to_sink` を追加。`open_bzip2_spooled` は `read_all_bounded` をやめ `SequentialReader` を使用。3バイト刻みの `Read` で参照 bzip2 の一致を確認。
- **Unix compress 圧縮入力の逐次読み（タスク1）**: `ChunkReader` をスライス／`Read` 両対応へ一般化し、`decompress_compress_reader_to_sink` を追加。`open_compress_spooled` は `read_all_bounded` をやめ `SequentialReader` を使用。3バイト刻みの `Read` で参照 `.Z` の一致を確認。
- **legacy LZMA1 圧縮入力の逐次読み（タスク1）**: `RangeDecoder` の入力源をスライス／`Read` 両対応へ一般化し、`decompress_lzma_reader` / `decompress_lzma_unknown_size_reader` を追加。`open_lzma_spooled` は13バイトヘッダーだけを先読みし、本体を `SequentialReader` から逐次読みする。3バイト刻みの `Read` で既知サイズ・未知サイズ（EOS）両経路の一致を確認。
- **XZ のレンジ読み取り（タスク1）**: `XzInput` トレイトと `decompress_xz_input_to_sink` を追加し、footer・index・ブロックヘッダー・圧縮ブロック・チェックを必要範囲だけ読む単一ストリーム経路を実装。XZ アダプターはレンジ経路を先に試し、失敗時は連結ストリーム対応のスライス経路へフォールバックする。参照 CRC64/CRC32/None ストリームで一致を確認。
- **連結 XZ のレンジ読み取り（タスク1）**: `decompress_xz_input_streams_to_sink` を追加。末尾フッターの backward size と index の unpadded サイズから各ストリーム境界を逆算し、`SubXzInput` でストリームごとにレンジ読みして元順に出力する。XZ アダプターはこの API を直接使用し、連結時の全読みフォールバックを廃止。CRC64/CRC32/None を連結した参照データで一致を確認。
- **ZIP Zstd エントリーの出力ストリーミング（タスク1）**: `stream_zstd` が ZIP エントリーの圧縮範囲を `RangeReader`（`Read`）として読み、`decompress_zstd_reader_to_sink` で展開チャンクを直接 `on_output` へ渡すよう変更。圧縮範囲全体・展開結果全体をメモリに保持しない（辞書は `PlanOptions.zstd_dictionary` から渡す）。既存 ZIP Zstd facade / CLI テスト通過。
- **ZIP bzip2 エントリーの出力ストリーミング（タスク1）**: `stream_bzip2` が ZIP 方法12の圧縮範囲を `RangeReader` として読み、`decompress_bzip2_reader_to_sink` の展開チャンクを直接 `on_output` へ渡すよう変更。圧縮範囲・展開結果全体をメモリに保持しない。既存 ZIP bzip2 facade テスト通過。
- **ZIP LZMA エントリーの入力ストリーミング（タスク1）**: `stream_lzma` が9バイトの ZIP LZMA ヘッダーだけを読み、本体を `RangeReader` から `decompress_lzma_reader` へ逐次供給するよう変更。展開結果の出力は現状 `Vec` 経由（出力側の完全ストリーミングは未実装）。既存 ZIP bzip2/LZMA facade テスト通過。
- **ZIP XZ エントリーのレンジ読み・出力ストリーミング（タスク1）**: `stream_xz` が ZIP 方法95の圧縮範囲を `RangeXzInput`（`XzInput` 実装）として読み、`decompress_xz_input_streams_to_sink` のブロック出力を直接 `on_output` へ渡すよう変更。圧縮範囲全体・展開結果全体をメモリに保持しない。既存 ZIP XZ facade テスト通過。
- **LZ4 frame スプールストリーミング**: `decompress_lz4_to_sink` を追加し、64KiB の履歴リングだけで LZ4 ブロックを復号してスプールへ書く。単一 `.lz4` は `max_normalized_bytes` を超える出力も扱え、`.tar.lz4` はスプールから遅延 TAR 索引を作る。コード側テストでストリーミング結果が一括デコーダーと一致し、出力上限が効くことを確認。
- **TAR 逐次索引（タスク2）**: `TarArchive::parse_input` を追加し、`ArchiveInput` から 512 バイトのヘッダーと GNU/pax メタデータだけを読んで索引化する。平文 TAR はファイル全体を読まず、選択項目のペイロードだけをストリームする。`tar.gz` / `tar.lz4` もスプールを `ArchiveInput` として直接索引化するため、索引段階で `max_normalized_bytes` を超える（4KiB TAR を上限 128B で展開するテストを追加）。
- **LHA / 7z スプール遅延化**: LHA は `LhaArchive::parse` を元入力に対して行い、項目ごとに圧縮範囲だけを読んで復号し、結果をディスクスプールへ書く。7z は `SevenZArchive::open` を元入力に対して行い、フォルダーを一度だけ復号してスプールへ書き、各項目はスプール内の遅延範囲になる。LHA は合計ペイロードが `max_normalized_bytes` を超えても項目単位上限内なら展開可能（4KiB 超のテストを追加）。7z はフォルダー単位の上限は維持するが、複数フォルダーの合計はメモリに保持しない。
- **XZ / TAR.XZ 対応（タスク9）**: `crates/codecs/src/xz.rs` で単一 XZ ストリームのヘッダー・footer・index・ブロックヘッダー・LZMA2 ブロック・None/CRC32/CRC64/SHA-256 チェックを自前実装。`.xz` はスプールされた単一ファイル、`.tar.xz` はスプールから遅延 TAR 索引として扱う。参照 liblzma 生成ベクター（CRC64/CRC32/None/SHA-256、Delta(dist 1/4)+LZMA2 のフィルターチェーン）で一致を確認し、破損 CRC・SHA-256 不一致・切り詰め・出力上限の拒否をテスト。x86 BCJ（`0x04`、保護バイト付き CALL/JMP 列）、ARM BCJ（`0x07`）、ARMThumb BCJ（`0x08`）、PowerPC BCJ（`0x05`）、SPARC BCJ（`0x09`）、IA64 BCJ（`0x06`）も liblzma 参照ベクターで検証。未対応フィルター、legacy `.lzma` は明示エラー。連結 XZ ストリーム（CRC64+CRC32 混在）の参照ベクターも復号でき、出力上限が連結後の合計に効くことを確認。
- **bzip2 / TAR.BZ2 対応（タスク9）**: `crates/codecs/src/bzip2.rs` で bzip2 の Huffman グループ、MTF/RLE2、逆 BWT、RLE1、ブロック CRC・結合 CRC を自前実装。`.bz2` はスプールされた単一ファイル、`.tar.bz2` / `.tbz2` はスプールから遅延 TAR 索引として扱う。libbz2 生成の参照ベクターで通常・空ストリーム・CRC 破損・切り詰め・出力上限を検証。ランダム化ブロックは未対応/明示エラー。連結 bzip2 ストリームも復号でき、出力上限は連結後の合計に適用。
- **legacy `.lzma` 対応（タスク9）**: `decompress_lzma_unknown_size` を追加し、ヘッダーの unpacked size が `0xFFFFFFFFFFFFFFFF` の LZMA1-alone ストリームを EOS マーカーまで上限付きで復号する。`.lzma` は拡張子で選択し、スプール経由で単一ファイル／TAR.LZMA の遅延範囲として扱う。liblzma `FORMAT_ALONE` 参照ベクターで内容一致と出力上限をテスト。
- **`.cpio.gz` 自動複合展開（タスク10）**: GZIP スプールの先頭が CPIO `newc`/`crc` マジックなら、追加展開なしで CPIO 項目として遅延索引化し `ArchiveFormat::GzipCpio` を返す。`.cpio.gz` initramfs の facade テストを追加。
- **他の圧縮 CPIO initramfs（タスク10）**: XZ / bzip2 / LZ4 / legacy LZMA のスプール先頭が CPIO `newc`/`crc` マジックなら、それぞれ `cpio.xz` / `cpio.bz2` / `cpio.lz4` / `cpio.lzma` として遅延 CPIO 索引化する。参照ベクターと facade テストを追加。
- **旧 POSIX `odc` CPIO（タスク10）**: `070707` の 76 バイト ASCII octal ヘッダーを解析し、`CpioFormat::Odc` としてファイル/ディレクトリ/リンクを遅延索引化。バイナリ CPIO は引き続き明示エラー。odc の参照テストを追加。
- **バイナリ CPIO（タスク10）**: 26 バイトの旧 binary CPIO ヘッダーをリトル／ビッグエンディアンで解析し、2 バイト境界の名前・データパディングを扱う。`CpioFormat::Binary` と facade 抽出テストを追加。
- **ZIP 方法 12 (bzip2) / 14 (LZMA)（タスク10）**: `CompressionMethod::Bzip2` / `Lzma` を追加し、計画で許可、展開エンジンで bzip2 / ZIP LZMA ヘッダー（version + props size 5 + props + raw LZMA1）を復号する。Python zipfile 生成の参照 ZIP で verify / extract 一致を確認。ZIP LZMA の辞書上限は 64MiB。
- **ZIP 方法 95 (XZ)（タスク10）**: `CompressionMethod::Xz` を追加し、ZIP エントリーの圧縮範囲を既存の XZ デコーダーで復号する。手組みの方法95参照 ZIP で verify / extract 一致を確認。
- **`.deb` の opt-in ネスト展開 `--deb-data`（タスク10）**: 既存の `.deb` 一覧は維持し、`--deb-data` 指定時のみ `data.tar` / `data.tar.gz` / `.xz` / `.bz2` / `.lzma` を復号して TAR 項目を遅延索引化する（`ArchiveFormat::DebData`）。CLI テストで data.tar.gz 内の `usr/bin/hello` 抽出を確認。バッチ抽出でも `--deb-data` を利用可能（`batch::run_one` が共通 `open_archive` 経由で開封、複数 `.deb` を並列ネスト展開する CLI テストを追加）。
- **`--deb-control` / `probe --deb-data`（タスク10）**: `open_deb_member` を共通化し `control.tar` / `.gz` / `.xz` / `.bz2` / `.lzma` を `DebControl` として展開する `--deb-control` を追加。`probe --deb-data` / `--deb-control` は展開後 TAR の形式・項目数を報告する。CLI テストを追加。
- **7z BCJ x86 コーダー（タスク10）**: 7z コーダー ID `03 03 01 03` を `SevenZMethod::BcjX86` として解析し、LZMA2 復号後のフォルダー出力へ x86 BCJ 変換を適用する。既存の `bcj.7z` 実フィクスチャで alpha/beta/gamma の展開一致を確認。
- **7z 追加フィルター（タスク10）**: 7z コーダー ID `03 03 05 01` (ARM)、`03 03 07 01` (ARMThumb)、`03 03 02 05` (PowerPC)、`03 03 08 05` (SPARC)、`03` (Delta) を解析・適用する。py7zr 1.1.4 生成の `arm.7z` / `armthumb.7z` / `powerpc.7z` / `sparc.7z` / `delta.7z` 参照フィクスチャで展開一致を確認（formats テスト）。
- **7z bzip2 / Deflate コーダー（タスク10）**: 7z コーダー ID `04 02 02` (bzip2) と `04 01 08` (Deflate) を解析・復号する。py7zr 1.1.4 生成の `bzip2.7z` / `deflate.7z` 参照フィクスチャで展開一致を確認。
- **7z IA64 BCJ コーダー（タスク10）**: 7z コーダー ID `03 03 04 01` を解析し、XZ と共有する IA64 変換を適用する。liblzma の IA64 フィルターで生成した `ia64.7z` 参照フィクスチャで展開一致を確認。
- **Unix compress `.Z` / `TAR.Z` 対応（タスク9）**: `crates/codecs/src/compress.rs` で `.Z` の LZW（9..16bit コード、block mode の CLEAR、可変幅チャンク再読込）を自前実装。`.Z` はスプールされた単一ファイル、`.tar.Z` は遅延 TAR 索引として扱う。macOS `/usr/bin/compress` 生成の参照ベクターで内容一致・出力上限・不正ヘッダを検証。
- **`.cpio.Z` 自動複合展開（タスク10）**: `.Z` スプール先頭が CPIO `newc`/`crc`/`odc`/binary マジックなら `cpio.Z` として遅延 CPIO 索引化する。facade テストを追加。
- **TAR GNU base-256 数値フィールド（タスク10）**: 先頭バイトの高位ビットで識別する base-256 数値を size/uid/gid/mtime 等で解析し、負値と u64 オーバーフローは `InvalidOctal` として拒否する。テストを追加。
- **plain TAR の probe 直読み（タスク1）**: `probe_input` が plain TAR を `read_all_bounded` で全読みしていた経路を修正し、先頭512バイトのヘッダー確認後 `TarArchive::parse_input` で直接索引を数えるようにした。`max_normalized_bytes=128` の TAR 4KiB で probe が成功する facade テストを追加。
- **LHA / 7z の probe スプール経路（タスク1）**: `probe_input` が LHA / 7z を `read_all_bounded` で全読みしていた経路を修正し、`open_lha_spooled` / `open_sevenz_spooled` を直接使うようにした。
- **DEFLATE 動的 Huffman 表の再利用（タスク4）**: `HuffmanTable::rebuild_from_lengths` / `clear_reusable` を追加し、シンボル配列と 9bit 高速ルックアップ表のバッファを動的ブロック・項目間で再利用する（固定表キャッシュと共有中の場合は新しいバッファへフォールバック）。不正なヘッダーでは既存表を変更しない。ポインタ再利用の単体テストを追加。SIMD 化は未実施。
- **DEFLATE マッチのチャンクコピー（タスク4/6）**: `HistoryWindow::copy_match_to` を追加し、DEFLATE の保留マッチをバイトごとの `byte_at_distance` + `push`（剰余演算付き）から、非重複はリングからの一括コピー、重複は `copy_within` による周期展開＋リングへのチャンク追加へ変更。既存の DEFLATE/GZIP/ZIP/7z 全 codecs テスト通過。SIMD 化は未実施。
- **LZ4 マッチのチャンクコピー（タスク4/6）**: `decode_block` のバイトごとの `push` ループを、非重複は `copy_within` 一括コピー、重複は元パターンの繰り返しコピーへ変更。既存の LZ4 フレーム・並列独立ブロック・legacy テスト通過。SIMD 化は未実施。
- **LZ4 ストリーミング経路のマッチコピー最適化（タスク4/6）**: `StreamOutput::copy_match` を追加し、`decode_block_stream` のバイト単位コピーをパターンチャンクの `extend_from_within` とリングへの一括追記へ変更。既存の LZ4 テスト通過。SIMD 化は未実施。
- **履歴リング `copy_match_to` の境界テスト（タスク4/12）**: 重複マッチ（distance 3, length 10）、不正距離（0・履歴長超過）、リング折り返し、distance=32768 の長距離コピーを検証する単体テストを追加。
- **LZ4 / Zstandard の破損入力耐性テスト（タスク12）**: LZ4 複数ブロック参照フレームの全先頭切り詰めと先頭64バイトの全ビット反転、Zstd 参照フレームの全切り詰めと全ビット反転を実行し、panic せず出力上限内であることを確認。
- **辞書付き Zstd / legacy LZ4 の破損入力耐性テスト（タスク12）**: 辞書付き `dict_payload.zst` の全切り詰め・全ビット反転、legacy 複数ブロック LZ4 の97バイト刻み切り詰めと先頭16バイトの全ビット反転で panic せず出力上限内であることを確認。
- **Read ベース bzip2 / Unix compress の破損入力耐性テスト（タスク12）**: 参照ストリームの全切り詰めと先頭16バイトの全ビット反転を `decompress_bzip2_reader_to_sink` / `decompress_compress_reader_to_sink` に与え、panic しないことを確認。
- **Read ベース legacy LZMA1 / Zstandard の破損入力耐性テスト（タスク12）**: legacy LZMA の全切り詰めと先頭16バイトの全ビット反転（既知サイズ・未知サイズ両経路）、Zstd 辞書付き参照ストリームの全切り詰め・全ビット反転を reader 系 API に与え、panic しないことを確認。
- **不正 Zstandard 辞書の拒否テスト（タスク12）**: 空・不正マジック・8バイトゼロの辞書をスライス版／Read 版の辞書付き Zstd API に与え、panic せず `Err` を返すことを確認。
- **複数フォルダー CAB の破損入力耐性テスト（タスク12）**: `malformed_and_truncated_cab_inputs_never_panic` を `plain.cab` / `multi_folder.cab` / `multi_folder_mszip.cab` の全先頭切り詰めと全バイトの単一ビット反転へ拡張。
- **CAB パーサーの破損入力耐性テスト（タスク12）**: plain.cab の全先頭切り詰めと先頭96バイトの全ビット反転で `Archive::open_bytes` が panic しないことを確認。
- **7z / LHA パーサーの破損入力耐性テスト（タスク12）**: `lzma2_encoded.7z` と `level2_lh5.lzh` の全先頭切り詰めと先頭96バイトの全ビット反転で `Archive::open_bytes` が panic しないことを確認。
- **XZ 複数ブロックの並列復号（タスク3/9）**: 単一 XZ ストリーム内の独立した LZMA2 ブロックをメタデータ検証後に `available_parallelism` に応じて並列デコードし、元の順序でチェック・sink 出力する経路を追加。`xz --block-size=256` 生成の4ブロック参照ベクターで順序・内容・出力上限を検証。
- **XZ ARM64 BCJ フィルター（タスク9）**: `xz` 5.8.5 の `--arm64` で生成した参照ベクター（BL 命令 40 個）で、ARM64 の BL/ADRP 分岐先復元を検証。フィルター ID `0x0A`、開始オフセット 0 または 4 バイトに対応。
- **XZ RISC-V BCJ フィルター（タスク9）**: `xz --riscv` 生成の参照ベクター（JAL と AUIPC+inst2 ペア）で、RISC-V の 32bit 命令復元を検証。フィルター ID `0x0B`、開始オフセット 0 または 4 バイトに対応。
- **破損入力の決定的耐性テスト（タスク12）**: bzip2 / Unix compress / XZ の参照ベクターについて、全先頭切り詰めと全単一ビット反転を実行し、panic せず出力上限内に収まることを確認するテストを追加。
- **LZ4 独立ブロックの並列復号（タスク3/9）**: フレームの block independence フラグが立っている場合、複数ブロックを `available_parallelism` に応じて並列デコードし、元の順序で出力・コンテンツハッシュを更新する。lz4 CLI 生成の 64KiB ブロック複数フレーム（`tests/corpus/lz4/multiblock.lz4`）で一括・sink 両経路の一致を確認。
- **LZ4 legacy フレーム（タスク9）**: 旧 `lz4 -l` 形式のマジック `0x184C2102` と 4 バイト長ブロック列を `decompress_lz4` / `decompress_lz4_to_sink` で復号できるようにした。参照ベクターで一括・sink の一致を確認。
- **Zstandard `.zst` / `.tar.zst` / `.cpio.zst` 対応（タスク9）**: pure Rust `ruzstd` 0.9.1（MIT、MSRV 1.87）を `arcty-codecs` の依存に追加し、`decompress_zstd_to_sink` で 64MiB ウィンドウ上限付き・出力上限付きのストリーミング復号を実装。`.zst` はスプール単一ファイル、`.tar.zst` は遅延 TAR、`.cpio.zst` は遅延 CPIO として扱う。`zstd --check` 生成の参照ベクターで content 一致・出力上限・切り詰めを検証し、facade で3形態を確認。
- **Zstandard の ZIP / 7z / `.deb` 接続（タスク9/10）**: ZIP 方法 93 (`CompressionMethod::Zstd`) を展開エンジンで復号、7z コーダー `04 f7 11 01` を `SevenZMethod::Zstd` として受理、`.deb` の `data.tar.zst` / `control.tar.zst` を `open_deb_member` で復号する。手組み ZIP・py7zr 生成 7z・CLI の `.deb` zst テストを追加。
- **Zstandard 連結フレーム（タスク9）**: `decompress_zstd_to_sink` が `StreamingDecoder::into_parts` の残りスライスを次フレームへ渡し、連結された複数 Zstd フレームを順に出力するよう対応。2フレーム連結参照ベクターで内容一致を確認。
- **Zstandard 連結フレームの並列復号（タスク3/9）**: フレームヘッダー・ブロックヘッダーを走査して独立した連結フレーム境界を求め、複数フレームを `available_parallelism` に応じて並列デコードし、元の順序で合計出力上限を確認して sink へ出力する経路を追加。既存の連結・辞書・破損入力テスト通過。
- **Zstandard 辞書対応（タスク9）**: `decompress_zstd_with_dictionary_to_sink` で `ruzstd::Dictionary` をフレーム初期化前に `FrameDecoder::add_dict` へ登録。`--zstd-dict <FILE>` を CLI の open / probe / batch 経路へ接続し、`Archive::open_file_with_zstd_dictionary` / `probe_file_with_zstd_dictionary` を追加。`zstd --train` 生成辞書と `-D` 圧縮参照データで codec と CLI 抽出・probe を確認。
- **`.deb` の `.zst` メンバーへの辞書伝播（タスク9）**: `open_deb_data_with_zstd_dictionary` / `open_deb_control_with_zstd_dictionary` を追加し、`--zstd-dict` を `.deb` の data/control `.tar.zst` 復号へ渡す。辞書圧縮した `deb_data.tar.zst` を使った CLI 抽出テストに加え、同じ `.tar.zst` を単一アーカイブとして `extract --zstd-dict` する経路も検証。
- **`.deb` の `.tar.lz4` メンバー対応（タスク9）**: `open_deb_member` の対応サフィックスに `.lz4` を追加し、`decompress_lz4` で展開。`tests/corpus/lz4/deb_data.tar.lz4` と CLI 抽出・probe テスト `extract_deb_data_lz4_member` を追加。
- **`.deb` の `.tar.Z` メンバー対応（タスク9）**: `open_deb_member` の対応サフィックスに `.Z` を追加し、`decompress_compress` で展開。`tests/corpus/compress/deb_data.tar.Z` と CLI 抽出・probe テスト `extract_deb_data_unix_compress_member` を追加。
- **ZIP Zstd エントリーへの辞書伝播（タスク9）**: `PlanOptions.zstd_dictionary` と `PlannedEntry.zstd_dictionary` を追加し、CLI の `plan_options` が `--zstd-dict` を読み込んで計画へ保持、展開エンジンの `stream_zstd` が辞書付きで ZIP 方法 93/20 を復号する。辞書圧縮した method 93 ZIP 参照データで CLI 抽出を確認。
- **7z Zstd コーダーへの辞書伝播（タスク9）**: `SevenZLimits.zstd_dictionary` を追加し、`open_sevenz_spooled` が `--zstd-dict` の内容を 7z Zstd フォルダー復号へ渡すようにした。辞書付き 7z Zstd 実フィクスチャ `tests/corpus/sevenz/zstd_dict.7z`（`compression.zstd` 辞書圧縮で生成）を追加し、CLI の `extract --zstd-dict` で `a.bin` の一致を確認。
- **ZIP 方法 20（旧 Zstd）エイリアス（タスク10）**: `CompressionMethod::from_u16(20)` を `Zstd` にマップし、ZIP のローカルヘッダー検証で中央ディレクトリの正準 method 93 と旧 method 20 の一致を許可。同一参照 ZIP の method を 93/20 に差し替えて verify / extract を確認。
- **LZ4 legacy 複数ブロックの linked 履歴（タスク9）**: legacy フレームのブロックを独立履歴ではなく同一フレームの履歴を共有して復号するよう修正（一括経路は `decode_block` に frame_start、sink 経路は `decode_block_stream(..., false, ...)`）。`lz4 -l -B4` 生成の複数ブロック legacy 参照フレームで一括・sink 両経路の一致を確認。
- **CAB ディレクトリ属性（タスク9）**: CFFILE の attribs に 0x10 が立つ場合は `EntryKind::Directory` として分類し、通常ファイルと区別する。既存の plain.cab / mszip.cab テスト通過。
- **CAB 複数フォルダーの並列復号（タスク3）**: フォルダー記述子を先に解析し、2 フォルダー以上では `available_parallelism` に応じて `decode_cab_folder` を並列実行して元のフォルダー順に結果を回収する経路を追加。単一フォルダーは従来どおり逐次。2 フォルダーの非圧縮 CAB `multi_folder.cab` と MSZIP CAB `multi_folder_mszip.cab` を追加し、並列復号・フォルダー順・verify / extract を確認。既存 CAB facade テストも通過。
- **RAR4 Store 対応（タスク10）**: `open_rar4` で RAR4 の平文ヘッダー（CRC16 検証）を解析し、method 0x30 の Store 項目を入力の遅延範囲として公開する。圧縮項目は `CompressionMethod::Rar(method)` で計画時に拒否、暗号化・分割・ソリッド・複数ボリュームは明示エラー。既存の `rar4_store.rar` フィクスチャで probe / extract（hello.txt）を確認。
- **RAR4 SFX プレフィックス（タスク10）**: `locate_rar4` が先頭1MiB以内の RAR4 署名と main header の CRC16 を検証し、見つかったオフセットから遅延 Store 範囲を構築する。`MZ` + 510バイトのダミープレフィックス付き rar4_store.rar で probe / extract を確認。
- **RAR4 Store の CRC 検証テスト（タスク10/12）**: rar4_store.rar のデータバイト改変で `verify` が不一致を報告し、ヘッダー CRC 改変で `open_bytes` がエラーになることを facade テストに追加。
- **RAR4 パーサーの破損入力耐性テスト（タスク12）**: `rar4_store.rar` の全先頭切り詰めと全ビット反転で `Archive::open_bytes` が panic しないことを確認。
- **CAB（Microsoft Cabinet）対応（タスク9）**: `crates/archive/src/adapters/cab.rs` で `MSCF` ヘッダー、フォルダー、CFFILE、CFDATA を解析し、非圧縮フォルダーと独立 MSZIP ブロック（`CK` + raw Deflate）をスプールへ展開する。複数キャビネット・LZX/Quantum 等は明示エラー。cabarchive 生成の plain.cab / mszip.cab 参照フィクスチャで facade 抽出を確認。
- **CAB CFDATA チェックサム検証（タスク9）**: 非ゼロの CFDATA チェックサムをヘッダー（cbData/cbUncomp）を seed とするワード XOR で検証し、不一致を明示エラーにする。plain.cab のチェックサム破損テストを追加。
- **CAB MSZIP の前ブロック辞書（タスク9）**: raw Deflate に `decompress_with_dictionary` を追加し、MSZIP の各ブロックを前ブロックの非圧縮 32KiB を履歴辞書として復号する。cabarchive 生成の複数ブロック `mszip_multi.cab`（約70KB）で抽出一致を確認。
- **legacy LZ4 のアーカイブ検出（タスク9）**: `looks_like_lz4` に legacy マジック `0x184C2102` を追加し、`.lz4` 単一ファイル・`.tar.lz4` をスプール経由で遅延範囲／TAR 索引として扱えるようにした。facade テストで両方を確認。
- **バッチロックの stale 回収（タスク1/12）**: ロックファイルの `pid=` を読み、Unix で `kill -0` が明示的に No such process を返した場合のみ古いロックを除去して再取得する。生存 PID では拒否、死んだ PID では回収して成功する CLI テストを追加。
- 残る性能上の制約: LHA / 7z / 圧縮 RAR はスプール遅延化したが、開く段階で全項目／全フォルダーを復号してスプールへ書くため、選択項目だけを遅延復号するわけではない。GZIP/LZ4/Zstandard/bzip2/Unix compress/legacy LZMA1/XZ の圧縮入力は Read／レンジ読みへ移行したが、legacy LZMA1 と XZ の展開結果は一部メモリ経由が残る。単一の巨大項目（並列バッファ上限超）は逐次ストリーミングで、並列化されない。CI のベンチマークは合成 1 バイト Store 項目に対する緩いスモーク回帰チェックであり、複数ホスト・実機ストレージ別の性能基準は未整備。
- ライセンスは MIT OR Apache-2.0 のデュアルライセンスに決定（[LICENSE-MIT](../LICENSE-MIT)、[LICENSE-APACHE](../LICENSE-APACHE)）。依存クレート（`encoding_rs`、`unicode-normalization`、CLI の `ctrlc` と推移依存）のライセンス一覧・配布条件の最終確認は公開前に別途必要。

- **CAB 複数キャビネット（タスク9）**: `Archive::open_cab_files(&paths, &limits)` を追加し、同一セットのキャビネットを順に読み込んで検証・抽出できるようにした。各パートのヘッダー、前後キャビネット名／ディスク名の NUL 終端、setID、iCabinet の連番、フォルダー数・圧縮設定の一致を検証し、パートをまたぐ CFDATA ブロックをフォルダー単位で連結して非圧縮・MSZIP・LZX を復号する。ファイル表中の folder index 0xFFFE（次キャビネットへ継続）と 0xFFFD（前キャビネットから継続）を扱い、継続ファイルを1項目としてスプールする。libarchive の `test_read_format_cab_multi.p1/p2.cab` 由来の `multi_volume.p1.cab`（512バイト）・`multi_volume.p2.cab`（216バイト）を追加し、facade テストで512バイトの `ones` が全バイト `0x01` として抽出されることと逆順指定の拒否を確認した。CLI では `--cab-part <FILE>` を繰り返し指定して主パートの後に順次渡せるようにし、`probe` / `list` / `verify` / `extract` で利用可能（`--deb-data` / `--deb-control` / `--zstd-dict` / バッチモードとの併用は拒否）。CLI テスト `extract_multi_cabinet_set_with_cab_part_option` で verify・extract と逆順拒否を確認した。インメモリ版 `Archive::open_cab_parts(&parts, &limits)` も追加し、`malformed_multi_cabinet_parts_never_panic` で両パートの全先頭切り詰め・全ビット反転を実行して、発見したキャビネット名オフセットと CFDATA／ファイルエントリーの範囲チェック漏れを修正した。CLI テスト `cab_part_option_lists_set_and_rejects_invalid_combinations` で `list --cab-part` の一覧表示と、`--deb-data`・複数主入力・`export` との不正な組み合わせが終了コード2で拒否されることを確認した。
- **CAB LZX フォルダー対応（タスク9）**: `crates/archive/src/adapters/cab.rs` で CAB フォルダー圧縮方式3（LZX）を受理し、ウィンドウ bits 15〜25 を `lzxd::WindowSize` へ対応付けて、CFDATA ブロックごとに `Lzxd::decompress_next` で展開する。LZX の E8 翻訳は `vendor/lzxd` のローカルパッチで絶対オフセット0を正しく非負として扱うよう修正した。Quantum（方式2）と複数キャビネット、範囲外のウィンドウ bits は明示エラー。libarchive のテストフィクスチャ由来 `tests/corpus/cab/lzx.cab`（LZX:18、2 CFDATA ブロック、empty/dir1/file1/dir2/file2/zero の4項目・33,000バイト零データ）と `lzx_e8.cab`（LZX:15、E8 翻訳の6パターン30バイト）を追加し、facade テストで probe・verify・extract を確認した。期待内容は 7-Zip 25.01 の抽出結果と照合した。出典・ライセンス・SHA-256 は `tests/corpus/cab/README.md` と `THIRD_PARTY_NOTICES.md` に記録。
- **CAB 複数ボリュームの一般フォルダー継続・分割 CFDATA 対応（タスク9）**: `crates/archive/src/adapters/cab.rs` の複数キャビネット処理を libmspack 互換のモデルへ書き換えた。各キャビネットのファイル表中の folder index `0xFFFE`（次へ継続）・`0xFFFD`（前から継続）・`0xFFFF`（前後へ継続）から、前キャビネット末尾フォルダーと次キャビネット先頭フォルダーの継続マージを判定し、継続フォルダーの CFDATA 断片（`cbUncomp=0`）を次キャビネット先頭のブロックへ連結して、非圧縮・MSZIP・LZX・Quantum の各デコーダーへ1ブロックとして渡す。継続マージ時に右側キャビネットの重複ファイルエントリーを除去し、ファイルの uoff/サイズを論理フォルダー全体へ解決する。libmspack/cabextract の `split-1.cab`〜`split-5.cab` を `split_mszip.part1..5.cab` として追加し、MSZip 5ボリューム・6ファイル（合計140,128バイト、8ブロック）を facade テスト `supports_split_cdata_blocks_and_merged_folders_across_cabinet_parts` と CLI テスト `extract_split_mszip_cabinet_parts_with_repeated_cab_part` で抽出し、7-Zip 25.01 の抽出結果と全件一致を確認した。既存の2ボリューム非圧縮フィクスチャ・逆順拒否・破損入力耐性テストも通過した。
- **CAB Quantum フォルダー対応（タスク9）**: `crates/archive/Cargo.toml` に `compcol` 0.7.0（MIT、MSRV 1.88、`default-features = false`、`alloc` + `quantum`）を追加し、`crates/archive/src/adapters/cab.rs` で方式2（Quantum）を単一キャビネット・複数キャビネットの両経路で受理した。ウィンドウ bits は10〜21のみ受理し、`compcol::quantum::Decoder::with_window_bits` の状態をフォルダー内の複数 CFDATA ブロック・キャビネット間に保持、各ブロックの宣言展開サイズへ正確に復号して失敗時は明示エラーにする。libmspack の `mszip_lzx_qtm.cab` を `tests/corpus/cab/quantum_mixed.cab` として追加し、MSZIP/LZX/Quantum の3フォルダ混在を facade テスト `supports_cab_quantum_with_mszip_and_lzx_folders` で verify/extract し、7-Zip 25.01 の抽出結果と全件一致を確認した。
- **7zAES（データ・ヘッダー暗号化）対応（タスク9/10）**: `SevenZLimits.password`（UTF-16LE バイト列）と `IndexLimits.password`、CLI `--password <TEXT>` を追加した。`SevenZMethod::Aes`（method ID `06 f1 07 01`）を実装し、`aes` 0.8.4 / `cbc` 0.1.2 / `sha2` 0.10.9（いずれも MIT OR Apache-2.0、MSRV 1.56〜）で AES-256-CBC 復号と SHA-256 反復鍵導出（最大2^24ラウンド、salt/IV長・プロパティ長検証、raw-key cycles=0x3F対応）を行う。データ暗号化・ヘッダー暗号化の両方で、宣言サイズへ切り詰めた平文を返し、CRC検証は既存のフォルダ検証経路が行う。パスワード未指定時は従来どおり `Encrypted` で拒否し、誤パスワードはエラーになる。既存の `encrypted_data.7z` / `encrypted_header.7z` をパスワード `secret` で復号する formats テスト `decrypts_7z_aes_data_and_header_with_password` と CLI テスト `extract_7z_aes_data_and_header_with_password` を追加し、alpha/beta の内容一致・誤パスワード拒否を確認した。
- **新形式の破損入力耐性テスト（タスク12）**: LHA レベル3フィクスチャの全先頭切り詰めと先頭64バイトの全ビット反転（`malformed_level3_headers_never_panic`）、7z PPMd フィクスチャの全先頭切り詰めと全バイトの単一ビット反転（`malformed_ppmd_7z_inputs_never_panic`）、複数ボリューム RAR の両パートの全先頭切り詰めと各先頭64バイトの全ビット反転（`malformed_multi_volume_rar_parts_never_panic`）を追加し、いずれも panic せずエラーまたは代替解析結果を返すことを確認した。
- **LHA ヘッダーレベル3対応（タスク9/10）**: `crates/formats/src/lha/levels.rs` に `parse_level3` を追加し、32バイト固定ヘッダー（word size 4、method、u32圧縮/展開サイズ、Unix時刻、CRC-16、OS ID、u32総ヘッダー長、u32次拡張ヘッダー長）と、末尾4バイトの次ポインタを持つ拡張ヘッダー連鎖（type 0/1/2 など既存の `apply_extra_header` を再利用）を解析する。共通ヘッダーCRC検証・メタデータ上限・範囲検証も既存経路を適用。`looks_like_lha` と CLI help の対応レベルを0〜3へ更新した。実LH5圧縮データを合成レベル3ヘッダー（filename `repeat.txt` + dirname `dir` の2拡張ブロック）で包んだ `level3_lh5.lzh` を追加し、formats テスト `level3_header_with_extended_filename_and_directory_decodes` と CLI テスト `extract_lha_level3_member` で `dir/repeat.txt` の3364バイト復号一致を確認した。
- **RAR 複数ボリューム対応（タスク1/9）**: `crates/archive/src/adapters/rar.rs` で `rar-reader::Archive::with_volumes` を使う `open_rar_multi_spooled` を実装し、`Archive::open_rar_files` / `Archive::open_rar_parts` を追加した。ボリュームを順に指定すると分割・圧縮・ソリッドのエントリーを1項目へ結合してディスクスプールへ復号する。CLI には `--rar-part <FILE>` を追加し、`probe` / `list` / `verify` / `extract` で主ボリュームの後に順次指定可能（`--cab-part` / `--deb-data` / `--deb-control` / `--zstd-dict` / バッチとの併用は拒否）。RAR 7.12 生成の `rar5_multi.part1.rar` / `part2.rar` で3000バイトの `big.bin` を結合抽出し、facade テスト `supports_multi_volume_rar_sets_across_parts` と CLI テスト `extract_multi_volume_rar_with_rar_part_option` で内容一致・逆順拒否・不正オプション組み合わせを確認した。
- **7z PPMd コーダー対応（タスク9/10）**: `crates/formats/Cargo.toml` に pure Rust の `ppmd-rust` 1.6.0（CC0-1.0 OR MIT-0、MSRV 1.82、`#![forbid(unsafe_code)]`）を追加し、`SevenZMethod::Ppmd`（method ID `03 04 01`）を実装した。5バイトのプロパティ（order 2〜64、memory size 2KiB以上、`max_dictionary_size` 上限）を検証し、`Ppmd7Decoder` で宣言 unpacked size ちょうどの出力を読み出して `is_finished_ok()` で range coder の終端状態を確認する。7-Zip 25.01 生成の `tests/corpus/sevenz/ppmd.7z`（`repeat.txt` 8100バイトと `binary.bin` 2000バイトの2項目）を追加し、formats テスト `decodes_7z_ppmd_folder` と CLI テスト `extract_7z_ppmd_member` で probe/verify/extract と内容一致を確認した。
- **RAR5/RAR4 圧縮・ソリッド展開（タスク1/10）**: `crates/archive/Cargo.toml` に pure Rust の `rar-reader` 0.1.0（BSD-2-Clause、MSRV 1.75、std のみ）を追加し、`crates/archive/src/adapters/rar.rs` に `open_rar_spooled` / `open_rar_auto` を実装した。Store のみの RAR は従来の遅延範囲参照を維持し、圧縮・ソリッド・暗号化フラグ付きなど `CompressionMethod::Rar` を含むファイルがある場合だけ `rar-reader::Archive::with_limits` でアーカイブ順に抽出し、ハッシュ更新付きライターでディスクスプールへ書き出す。`rar-reader` は RAR5 圧縮方式 1〜5・ソリッド・Delta/x86/ARM フィルター・CRC32/BLAKE2sp、RAR4 の LZSS/PPMd と標準フィルターを検証付きで復号する。暗号化エントリーは `Encrypted` フラグを立てて一覧し計画時に拒否、暗号化ヘッダーは open で明示エラーにする。既存の RAR5 method1〜5・mixed・solid・quickopen・services と新規に RAR 6.24 で生成した `rar4_method3.rar`（`repeat.txt` 7200 バイト）を facade/CLI で検証・抽出し、内容と CRC の一致を確認した。旧来の「RAR 圧縮は明示的に失敗」テストは成功期待へ更新した。
- **CRC-32 の slicing-by-8 実装（タスク4/6）**: `crates/codecs/src/crc32.rs` のバイト単位テーブル更新を、8段の派生テーブル（`[[u32; 256]; 8]`、const fn で生成）を使う8バイト一括りの更新へ変更し、端数は従来のテーブル参照で処理する。安全な Rust のみで実装し、`slicing_by_eight_matches_bitwise_reference_across_boundaries` で長さ0〜1031の境界と分割更新をビット単位参照実装と照合した。既存の CRC-32 利用箇所（ZIP/GZIP/CAB/7z/Zstd など）は同じ `Crc32`/`crc32` API を通じて高速化される。
- **LZMA2 の sink ストリーミングと XZ 単一ブロック直接転送（タスク1）**: `crates/codecs/src/lzma/lzma2.rs` のチャンク処理を `LzmaOutput` 抽象へ一般化し、`decompress_lzma2_to_sink` を公開。辞書リセット時は履歴リングをクリアし、非圧縮チャンクと圧縮チャンクの出力を 65,536 バイトごとに sink へ転送する。`crates/codecs/src/xz.rs` の `decompress_xz_single_to_sink` は、単一ブロックで LZMA2 のみ、または対応する Delta/BCJ（x86/ARM/ARMThumb/ARM64/RISC-V/PowerPC/SPARC/IA64）の任意の連鎖+LZMA2 のストリーム（チェック種別 None/CRC32/CRC64/SHA-256）の場合に限り LZMA2 展開チャンクを直接 sink へ転送する。Delta は距離ごとの履歴リングをチャンク間で保持し、固定幅BCJは4バイト（IA64は16バイト）境界の未処理端数を `StreamingWordFilter` に持ち越してチャンク間の `now_pos` を維持する。ARMThumb は2バイト境界と4バイト先読みを `StreamingArmThumb` の持ち越しバッファで維持し、最終端数にもフィルターを適用してからチェック・sink へ渡す。RISC-V は `riscv_bcj_process` が返す確定済みプレフィックス長を使い、可変ステップと最大8バイトの先読み端数を `StreamingRiscV` に持ち越す。x86 は `x86_bcj_process` が返す確定済みプレフィックス長と、チャンク間の `prev_mask` / `prev_pos` を `StreamingX86` に保持し、5バイト先読み端数を持ち越す。CRC32/CRC64 と SHA-256（インクリメンタル `Sha256` 実装）を更新して既存のチェック検証・出力上限・sink 失敗伝播を維持する。フィルターは `StreamFilterStep` のパイプラインとして逆順に適用し、終端では各段の持ち越しを後続段へ流して順序を保つ。複数ブロックは従来のブロック単位 `Vec` 経路（並列ブロック復号を含む）。既存 XZ/LZMA テスト、`single_block_lzma2_streaming_propagates_sink_failure`、および xz CLI 5.8.5 生成の Delta+x86+LZMA2 連鎖フィクスチャを追加した `decodes_multi_filter_delta_and_x86_chain` が通過した。
- **`.deb` ストリーミングの上限境界テスト（タスク1/12）**: `extract_deb_data_gzip_member_streams_beyond_normalized_limit` を追加し、展開後 TAR が `--max-normalized-bytes 128` を大きく超える `.deb` の `data.tar.gz` を probe/extract して内容一致を確認した。`extract_deb_data_legacy_lzma_member_streams_to_tar` も `--max-normalized-bytes 128` で probe/extract するよう強化し、圧縮入力・展開結果を一括 `Vec` に保持しない streaming 経路が正規化バッグ上限を超えて動作することを確認した。
- **新規コーデックの決定的破損入力耐性テスト（タスク12）**: Deflate64 の固定リテラル・最大長マッチ・動的32距離コードストリームの全切り詰めと全単一ビット反転（`corrupt_and_truncated_streams_never_panic`）、旧 LHA の lzs/lz5/lh4 合成ストリームの切り詰め・ビット反転（`corrupt_legacy_lha_streams_never_panic`）、実フィクスチャ `level2_lh1.lzh` の lh1 ストリームの全切り詰め・全ビット反転（`corrupt_lh1_fixture_streams_never_panic`）、raw content dictionary 付き Zstd フレームの全切り詰め・全ビット反転（`corrupt_raw_dictionary_frames_never_panic`）、7-Zip 25.01 の BCJ2 フィクスチャの全先頭切り詰めとヘッダー・パックストリームのサンプルビット反転（`corrupt_bcj2_fixture_never_panics`）を追加し、panic せず出力上限内または明示エラーになることを確認した。
- **legacy LZMA1 の sink ストリーミングと `.deb` メンバーの直接スプール（タスク1）**: `crates/codecs/src/lzma/mod.rs` の `decode_chunk` を出力抽象 `LzmaOutput` に対して一般化し、既存の `Vec<u8>` 出力に加えて辞書サイズ以下の履歴リング（`StreamingOutput`）へ復号バイトを書き、65,536 バイトごとに sink へ転送する経路を追加した。`decompress_lzma_reader_to_sink`（既知サイズ）と `decompress_lzma_unknown_size_reader_to_sink`（EOS 終端・上限付き）を公開し、展開結果全体をメモリへ保持しない。ZIP 方法14 の `stream_lzma` は圧縮範囲の `RangeReader` から sink へ直接出力・キャンセル・進捗を伝播し、`.lzma` / `.tar.lzma` / `.cpio.lzma` アダプターは復号チャンクを直接ディスクスプールへ書きながら CRC-32 を更新する。`open_deb_member` も `.gz` / `.xz` / `.bz2` / `.lzma` / `.zst` / `.lz4` / `.Z` の全メンバーを元 `ArchiveInput` の範囲を読む `Read`／`XzInput` アダプターから各コーデックの reader-to-sink API へ渡し、圧縮入力・展開結果全体の `Vec` を保持せずスプールへ直接書き込むよう変更し、`.deb` の `data.tar.lzma` 用に `tests/corpus/lzma/deb_data.tar.lzma`（XZ Utils 5.8.5 生成）と CLI テスト `extract_deb_data_legacy_lzma_member_streams_to_tar` を追加した。codecs テストで既知・未知サイズの一括結果一致、出力上限、sink 失敗伝播を確認し、既存の ZIP LZMA / legacy LZMA / `.deb` 全形式 / `.cpio.lzma` テストが通過した。
- **Zstandard raw content dictionary（タスク9）**: `vendor/ruzstd` に ruzstd 0.9.1（MIT）をローカルパッチ版として格納し、`Dictionary::from_raw_content`（magic なしの履歴バイト列、ID 0、初期 repeat offset `[1,4,8]`）と、フレームヘッダーが辞書 ID を持たない場合に登録済み ID 0 の raw content dictionary を `FrameDecoder` へ適用する処理を追加した。`crates/codecs/src/zstd.rs` は先頭4バイトが標準辞書 magic `0x37 0xA4 0x30 0xEC` なら従来どおり `decode_dict`、それ以外は raw content dictionary として扱い、スライス・Read ストリーミング・連結フレーム並列の全経路で同じ辞書構築を使う。zstd CLI 1.6.0 の `-D raw_dict` で生成した `tests/corpus/zstd/raw_dict_payload.zst`（7,022バイト出力、410バイト）と `raw_dict`（5,180バイト）を追加し、codecs テストでスライス・Read・連結フレームの一致、辞書なしと出力上限超過の拒否、CLI テストで `--zstd-dict` による probe/extract と辞書なし verify の失敗を確認した。標準辞書形式の既存テストと破損辞書拒否テストも通過。単一フレーム内ブロック並列は引き続き未実装。
- **7z BCJ2 x86 コンバーター（タスク10）**: `crates/codecs/src/bcj2.rs` に BCJ2 の単発デコーダーを追加。4入力（main、CALL、JUMP、range coder）を読み、`0xE8`/`0xE9` と重複マーカー `0x0F 0x8x` を 258 エントリの確率モデルと 32bit レンジデコーダーで判定し、CALL/JUMP ストリームの4バイト絶対アドレスから出力位置に基づく相対オフセットを復元する。宣言出力サイズが main+CALL+JUMP の合計と一致すること、分岐ストリームが4バイト境界であること、切り詰め・不正な RC 先頭/初期コード・出力超過を拒否する。`SevenZMethod::Bcj2` を追加し、7z パーサーを単純な一本鎖から coder ごとの入力ベースを持つ有向非巡回グラフへ一般化して、複数パックストリーム（BCJ2 の main を LZMA2 で圧縮し、CALL/JUMP/range coder を生パックストリームとして格納する構成）と BCJ2 の4入力を処理できるようにした。`decode_folder` は coder 出力を依存関係に沿って再帰復号し、全 coder 出力の合計を予算へ計上し、各パックストリームの CRC-32 と最終フォルダ CRC-32 を検証する。7-Zip 25.01 生成の `tests/corpus/sevenz/bcj2.7z`（合成 x86 CALL/JUMP データ48,900バイト、3,184バイトの書庫）で codecs 3テスト、formats・archive facade・CLI 各1テストを追加し、追加開発時には5段の LZMA2 連鎖を含む 7-Zip 生成アーカイブ（326,000バイト）でも抽出内容の一致を確認した。BCJ2 以外の複雑な多入出力コーダーは未実装。
- **LHA 旧方式 `-lh1-` / `-lh4-` / `-lz5-` / `-lzs-`（タスク10）**: `crates/codecs/src/lha.rs` に4方式のデコーダーを追加。`-lh1-` は4 KiBの空白初期化リング、314コード（リテラル256＋コピー長3〜60）、64種のオフセットコード（先頭3〜8ビットの可変長＋下位6ビット）、復号ごとのノード頻度更新・グループ組み替え、ルート頻度32,768到達時のツリー再構築を実装した。`-lh4-` は Lhasa の記述に合わせて `-lh5-` と同じ静的 Huffman レイアウトで復号する。`-lz5-` は4 KiBリング（値ごとの13バイト連続・昇順・降順・ゼロ・空白の初期履歴）と8コマンドのビットマップ（リテラルまたは12ビット開始位置＋4ビット長のコピー）、`-lzs-` は2 KiBの空白初期化リングと1ビットコマンド（リテラルまたは11ビット位置＋4ビット長のコピー）を実装した。全方式で出力上限を復号前に適用し、コピーが宣言サイズを越える場合は `OutputOverrun`、途中終端は `UnexpectedEof` を返す。`LhaCodec` / `LhaMethod` に Lh4/Lz5/Lzs を追加し、LHa for Unix 生成の実フィクスチャ `level2_lh1.lzh` の `repeat.txt`（3,364バイト）を CRC-16 付きで復号、formats の合成 level-0 アーカイブで lzs/lz5/lh4 の復号と出力上限を確認し、archive facade の一括検証・抽出と CLI の lh1 抽出テストを追加した。さらに開発時の一時照合として Lhasa 0.6.0 のテストアーカイブ（larc333 の lzs/lz5、generated/lzs、lengths/lz5-64k、lha_amiga_122 の lh4/lh4_long）を本 CLI と Lhasa で展開し、最大1.2 MiBの出力内容が全件一致することを確認した（Lhasa 自体は実行時・ビルド時依存に含めない）。lh2/lh3は引き続き未対応（ヘッダーレベル3は後のラウンドで対応）。
- **ZIP 方法 9 / Deflate64（タスク10）**: `crates/codecs/src/deflate64.rs` で raw Deflate64 のストリーミングデコーダーを自前実装。64 KiB 履歴リング、距離コード 30/31（各 14 拡張ビット、最大距離 65,536）、長さコード 285 の 16 拡張ビット（基準長 3、最大長 65,538）、動的 Huffman ヘッダーの距離コード 32 個に対応する。`CompressionMethod::Deflate64` を追加し、計画で deflate feature 有効時に許可（無効時は `UnsupportedMethod(9)`）、展開エンジンの `stream_deflate64` が圧縮範囲を 16 KiB ずつ読み、展開チャンクを直接出力・進捗へ渡す。ZIP 方法 9 の参照 ZIP はテスト内のビットライターで生成し、codecs 7 テスト（固定／動的 Huffman、最大長、64 KiB 距離、出力上限、切り詰め、不正シンボル、再利用）、facade 1 テスト（一覧・verify・extract・破損ペイロード）、CLI 1 テスト（list/verify/extract）、Store のみビルドの明示拒否テストを追加。テスト生成ストリームは独立実装の `deflate64` 0.1.12 クレート（MIT、一時ハーネスのみで実行時依存には追加しない）でも復号一致を確認した。
- **TAR GNU sparse（タスク10）**: `crates/formats/src/tar.rs` で旧 GNU `S`（ヘッダー内4件＋拡張ヘッダー）、pax 0.0（`GNU.sparse.offset` / `numbytes` の反復）、pax 0.1（`GNU.sparse.map`）、pax 1.0（データ先頭のブロック境界パディング付きマップ）を解析し、`TarSparseInfo` として正規化する。範囲の重複・逆順・実サイズ超過・格納長不一致・ブロック数不一致・非対応バージョン・切り詰め・非ゼロパディング・メタデータ上限超過は `InvalidSparse` / `LimitExceeded` で拒否する。`TarEntry::expand_sparse` は穴をゼロ埋めして論理内容を返し、アーカイブアダプターは sparse 項目だけを `max_normalized_bytes` 上限付きで追加バッファへ展開して通常の Store エンジンへ渡す（非 sparse 項目は元入力の遅延範囲を維持）。formats の単体テスト5件と facade の抽出・tar.gz 経由テスト2件を追加し、テスト内生成の4形式を独立実装の Python `tarfile` でも照合した。論理サイズが大きく展開結果がメモリに載らない sparse のストリーミングは未実装。

## 8. ラウンド154時点の残課題（完了扱いにしない項目）

2026-12-22 のラウンド154時点で、`./scripts/verify.sh` は成功し、Rust テスト **429 件**（codecs 146、formats 126、extract 41、archive 75、CLI 41）、Store のみビルドの archive テスト 64 件、MSRV 1.88.0 の 429 件、Linux / Windows / WASM のコンパイル確認、Quint の Apalache 網羅検査、Lean 49 定理の監査が通過している。一方で、元のタスク1〜12には次の未達・未検証項目が残るため、全体を完了とはしていない。

- **タスク1**: RAR5 圧縮方式 1〜5、RAR4 LZSS/PPMd 圧縮（0x31〜0x35）は `rar-reader` により復号可能になった（RAR 1.5/2.x 旧圧縮・RAR4 ソリッド・RAR7 圧縮版1は未対応。複数ボリュームは順次指定で結合可能）。GZIP / LZ4 / Zstandard / bzip2 / Unix compress / legacy LZMA1 / XZ の圧縮入力は Read／レンジ読みへ移行し、legacy LZMA1 は既知・未知サイズとも sink への逐次出力、`.lzma` アダプターと `.deb` の全メンバーは圧縮入力の範囲読みとスプールへの直接書き込みへ移行した。XZ は単一ブロックで LZMA2 のみ、または対応する Delta/BCJ（x86/ARM/ARMThumb/ARM64/RISC-V/PowerPC/SPARC/IA64）の任意の連鎖+LZMA2 のストリーム（None/CRC32/CRC64/SHA-256）の出力を履歴リングから sink へ直接転送する（複数ブロックはブロック単位の `Vec` 経路）。LHA / 7z は開く段階でフォルダーを復号する。
- **タスク3**: 単一ブロック／単一巨大 DEFLATE 項目や、履歴を共有する単一 Zstandard フレーム内ブロックはチャンク並列化していない。並列化は独立 ZIP 項目、XZ ブロック、LZ4 独立ブロック、Zstandard 連結フレーム、CAB 複数フォルダーに限られる。
- **タスク4**: 明示的な SIMD 実装は未着手（DEFLATE / LZ4 はチャンクコピー最適化のみ）。
- **タスク6**: ベンチマークは単一ホスト（Darwin arm64）の合成データによる複数回スモークまで。複数ホスト・実ストレージ別・長時間統計は未整備。
- **タスク9**: Zstandard の単一フレーム内ブロック並列は未対応。CAB の分割 CFDATA ブロック・フォルダー継続マージは対応済み。CAB 複数キャビネットは `Archive::open_cab_files` で対応。CAB LZX は15〜25 bit ウィンドウ・E8 翻訳・複数 CFDATA ブロックに対応（`vendor/lzxd` のローカルパッチ版、MIT OR Apache-2.0）。CAB Quantum は `compcol` 0.7.0（MIT、MSRV 1.88）でウィンドウ bits 10〜21・複数 CFDATA ブロック・複数キャビネット連結に対応。Zstandard 辞書は標準辞書形式と raw content dictionary に対応し、raw content dictionary 用に `vendor/ruzstd` のローカルパッチ（MIT）を利用する。
- **タスク10**: 7z の BCJ2 以外の複雑な多入出力コーダー、LHA lh2 / lh3 は未実装。LHA ヘッダーレベル3は対応。7z PPMd は `ppmd-rust` 1.6.0 で対応。7z BCJ2 x86 は4入力フォルダ・複数パックストリーム・LZMA2 圧縮 main ストリームと生の CALL/JUMP/range coder ストリームの復号、CRC 検証、予算計上まで対応し、7-Zip 25.01 生成の実フィクスチャと codecs/formats/facade/CLI テストを追加した。LHA `-lh1-`（4 KiB 辞書・適応 Huffman）、`-lh4-`（`-lh5-` と同じ静的 Huffman）、`-lz5-` / `-lzs-`（旧 LArc）は実フィクスチャ・合成アーカイブ・Lhasa のテストアーカイブ照合まで対応した。ZIP の Deflate64（方法 9）は 64 KiB 履歴・距離コード 30/31・長さコード 285 の 16 拡張ビット・動的 Huffman の距離コード 32 個に対応し、単体・facade・CLI テストと独立実装での照合を追加した。TAR sparse は旧 GNU `S`（拡張ヘッダー含む）と pax 0.0 / 0.1 / 1.0 を実装し、`TarEntry::expand_sparse` とアーカイブアダプターでゼロ穴を展開する。ただし展開結果は `max_normalized_bytes` 上限付きでメモリに保持するため、巨大な sparse ファイルの逐次ストリーミングは未実装。
- **タスク11・12**: 製品 Rust の Charon/Aeneas 対応証明、D05/Z01/P01 の形式証明、Quint Connect、モバイル FFI、実機検証、長時間ファジング、Miri、体系的な外部差分テスト、複数ホストでの性能検証、依存ライセンス条件の最終確認は未達。Lean の 49 定理と Quint/Apalache の結果は参照モデル／有限モデルに対するものであり、製品 Rust の実装との対応証明ではない。
