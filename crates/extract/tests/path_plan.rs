mod common;

use std::path::PathBuf;

use arcty_extract::{
    plan_extraction, resolve_entry_name, LegacyNameEncoding, Limits, NameResolutionError,
    PathError, PathLimits, PlanError, PlanErrorKind, PlanOptions, SafeRelativePath, Selection,
};
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ByteRange, CompressionMethod, DescriptorKind, EntryId, EntryKind,
    NameEncoding, UnicodePathIssue, UnicodePathState,
};
use common::{build_zip, parse_zip, unicode_path_extra, Entry};

fn corpus_index() -> ArchiveIndex {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/archive-design-examples.zip");
    parse_zip(std::fs::read(path).expect("read corpus fixture"))
}

fn parse_path(name: &str, limits: &PathLimits) -> Result<SafeRelativePath, PathError> {
    SafeRelativePath::parse(name, limits)
}

#[test]
fn safe_paths_normalize_separators_and_dot_components_after_decoding() {
    let limits = PathLimits::default();
    let path = parse_path("./a/b.txt", &limits).unwrap();
    assert_eq!(path.as_str(), "a/b.txt");
    assert_eq!(path.components(), ["a", "b.txt"]);
    let path = parse_path("dir\\予定表.csv", &limits).unwrap();
    assert_eq!(path.as_str(), "dir/予定表.csv");
    assert_eq!(path.components(), ["dir", "予定表.csv"]);
    let path = parse_path("a//b", &limits).unwrap();
    assert_eq!(path.as_str(), "a/b");
    assert_eq!(path.to_string(), "a/b");
    assert_eq!(path.as_ref(), "a/b");
}

#[test]
fn safe_paths_reject_absolute_parent_device_and_windows_forms() {
    let limits = PathLimits::default();
    let cases: &[(&str, PathError)] = &[
        ("", PathError::Empty),
        ("/etc/passwd", PathError::Absolute),
        ("\\server\\share\\x", PathError::Absolute),
        ("C:\\temp\\x", PathError::DriveOrStream),
        ("C:relative", PathError::DriveOrStream),
        ("../escape", PathError::ParentReference),
        ("a/../../b", PathError::ParentReference),
        ("a:stream", PathError::ForbiddenCharacter(':')),
        ("a\0b", PathError::ControlCharacter),
        ("a\nb", PathError::ControlCharacter),
        ("a<b", PathError::ForbiddenCharacter('<')),
        ("a>b", PathError::ForbiddenCharacter('>')),
        ("a|b", PathError::ForbiddenCharacter('|')),
        ("a?b", PathError::ForbiddenCharacter('?')),
        ("a*b", PathError::ForbiddenCharacter('*')),
        ("a\"b", PathError::ForbiddenCharacter('"')),
        ("CON", PathError::ReservedName),
        ("con.txt", PathError::ReservedName),
        ("dir/NUL.tar.gz", PathError::ReservedName),
        ("COM1", PathError::ReservedName),
        ("lpt9.log", PathError::ReservedName),
        ("a./b", PathError::TrailingDotOrSpace),
        ("a /b", PathError::TrailingDotOrSpace),
        ("a/b.", PathError::TrailingDotOrSpace),
    ];
    for (input, expected) in cases {
        assert_eq!(
            parse_path(input, &limits),
            Err(expected.clone()),
            "input={input:?}"
        );
    }
}

#[test]
fn safe_paths_enforce_depth_path_and_component_limits() {
    let limits = PathLimits::default();
    let allowed_depth = vec!["d"; 32].join("/");
    assert!(parse_path(&allowed_depth, &limits).is_ok());
    let too_deep = vec!["d"; 33].join("/");
    assert_eq!(
        parse_path(&too_deep, &limits),
        Err(PathError::TooDeep { limit: 32 })
    );
    let short_limits = PathLimits {
        max_path_bytes: 10,
        ..PathLimits::default()
    };
    assert_eq!(
        parse_path("abcdef/ghijkl", &short_limits),
        Err(PathError::TooLong { limit: 10 })
    );
    let component_limits = PathLimits {
        max_component_bytes: 4,
        ..PathLimits::default()
    };
    assert_eq!(
        parse_path("abcde", &component_limits),
        Err(PathError::ComponentTooLong { limit: 4 })
    );
    let long_component = "x".repeat(256);
    assert_eq!(
        parse_path(&long_component, &limits),
        Err(PathError::ComponentTooLong { limit: 255 })
    );
}

#[test]
fn collision_keys_normalize_unicode_and_ascii_case_but_distinct_names_differ() {
    let limits = PathLimits::default();
    let composed = parse_path("Café.txt", &limits).unwrap();
    let decomposed = parse_path("Cafe\u{301}.txt", &limits).unwrap();
    assert_eq!(composed.collision_key(), decomposed.collision_key());
    assert_eq!(
        parse_path("A/B", &limits).unwrap().collision_key(),
        parse_path("a/b", &limits).unwrap().collision_key()
    );
    assert_eq!(
        parse_path("Ａ.txt", &limits).unwrap().collision_key(),
        parse_path("a.txt", &limits).unwrap().collision_key()
    );
    assert_ne!(
        parse_path("a.txt", &limits).unwrap().collision_key(),
        parse_path("b.txt", &limits).unwrap().collision_key()
    );
}

fn name_entry(raw: &[u8], flags: u16, unicode_path: UnicodePathState) -> ArchiveEntry {
    let name_encoding = if flags & 0x0800 != 0 {
        NameEncoding::Utf8
    } else if raw.is_ascii() {
        NameEncoding::Ascii
    } else {
        NameEncoding::Unknown
    };
    ArchiveEntry {
        id: EntryId(0),
        raw_name: raw.to_vec(),
        name_encoding,
        unicode_path,
        method: CompressionMethod::Store,
        flags,
        crc32: 0,
        compressed_size: 0,
        uncompressed_size: 0,
        local_header_offset: 0,
        data_range: ByteRange::new(0, 0).unwrap(),
        descriptor_kind: DescriptorKind::None,
        kind: EntryKind::File,
        external_attributes: 0,
        version_made_by: 0,
        decoded: false,
        has_integrity: true,
        zip64: false,
    }
}

const CP932_NAME: &[u8] = &[0x97, 0x5C, 0x92, 0xE8, 0x95, 0x5C, b'.', b'c', b's', b'v'];

#[test]
fn name_resolution_honours_utf8_and_rejects_invalid_flagged_bytes() {
    assert_eq!(
        resolve_entry_name(&name_entry(b"hello.txt", 0, UnicodePathState::Absent), None),
        Ok("hello.txt".to_owned())
    );
    assert_eq!(
        resolve_entry_name(
            &name_entry("日本語.txt".as_bytes(), 0x0800, UnicodePathState::Absent),
            None
        ),
        Ok("日本語.txt".to_owned())
    );
    assert_eq!(
        resolve_entry_name(&name_entry(&[0xFF], 0x0800, UnicodePathState::Absent), None),
        Err(NameResolutionError::InvalidUtf8)
    );
}

#[test]
fn legacy_cp932_names_require_an_explicit_choice_and_trail_backslashes_are_not_separators() {
    let entry = name_entry(CP932_NAME, 0, UnicodePathState::Absent);
    assert_eq!(
        resolve_entry_name(&entry, None),
        Err(NameResolutionError::AmbiguousEncoding)
    );
    let decoded = resolve_entry_name(&entry, Some(LegacyNameEncoding::Windows31J)).unwrap();
    assert_eq!(decoded, "予定表.csv");
    let path = parse_path(&decoded, &PathLimits::default()).unwrap();
    assert_eq!(path.components(), ["予定表.csv"]);
    assert_eq!(path.as_str(), "予定表.csv");

    let invalid = name_entry(&[0x81], 0, UnicodePathState::Absent);
    assert_eq!(
        resolve_entry_name(&invalid, Some(LegacyNameEncoding::Windows31J)),
        Err(NameResolutionError::DecodeFailed)
    );
}

#[test]
fn unicode_path_must_be_valid_and_consistent_with_the_utf8_flag() {
    let raw = b"legacy.txt";
    let unicode = "日本語.txt".as_bytes();
    let valid = UnicodePathState::Valid(unicode.to_vec());
    assert_eq!(
        resolve_entry_name(&name_entry(CP932_NAME, 0, valid.clone()), None),
        Ok("日本語.txt".to_owned())
    );
    // An ASCII raw name cannot be silently renamed by the extra field, even
    // when the UTF-8 flag is absent.
    assert_eq!(
        resolve_entry_name(&name_entry(raw, 0, valid.clone()), None),
        Err(NameResolutionError::ContradictoryUnicodePath)
    );
    assert_eq!(
        resolve_entry_name(&name_entry(raw, 0x0800, valid.clone()), None),
        Err(NameResolutionError::ContradictoryUnicodePath)
    );
    assert_eq!(
        resolve_entry_name(&name_entry(unicode, 0x0800, valid.clone()), None),
        Ok("日本語.txt".to_owned())
    );
    assert_eq!(
        resolve_entry_name(
            &name_entry(
                raw,
                0,
                UnicodePathState::Invalid(UnicodePathIssue::NameCrcMismatch {
                    expected: 1,
                    actual: 2
                })
            ),
            None
        ),
        Err(NameResolutionError::InvalidUnicodePath(
            UnicodePathIssue::NameCrcMismatch {
                expected: 1,
                actual: 2
            }
        ))
    );
}

fn run_plan(
    entries: &[Entry],
    selection: Selection,
    options: &PlanOptions,
) -> Result<arcty_extract::ExtractionPlan, PlanError> {
    let index = parse_zip(build_zip(entries));
    plan_extraction(&index, selection, options)
}

#[test]
fn plans_the_corpus_all_or_selected_and_rejects_unknown_ids() {
    let index = corpus_index();
    let options = PlanOptions::default();
    let all = plan_extraction(&index, Selection::All, &options).unwrap();
    assert_eq!(all.entries().len(), 5);
    assert_eq!(all.total_output(), 7961);
    assert_eq!(all.total_compressed(), 3495);
    for (position, entry) in all.entries().iter().enumerate() {
        assert_eq!(entry.id, EntryId(position as u32));
        assert_eq!(
            entry.uncompressed_size,
            index.entries()[position].uncompressed_size
        );
        assert_eq!(entry.method, CompressionMethod::Deflate);
        assert_eq!(
            entry.save_path.as_str(),
            std::str::from_utf8(&index.entries()[position].raw_name).unwrap()
        );
    }
    let one = plan_extraction(&index, Selection::ids([EntryId(4), EntryId(4)]), &options).unwrap();
    assert_eq!(one.entries().len(), 1);
    assert_eq!(one.entries()[0].id, EntryId(4));
    assert_eq!(
        one.entries()[0].save_path.as_str(),
        "archive-design-examples/overlap.zip"
    );
    assert_eq!(one.total_output(), 113);
    assert_eq!(one.total_compressed(), 61);

    let empty = plan_extraction(&index, Selection::ids([]), &options).unwrap();
    assert!(empty.entries().is_empty());
    assert_eq!(empty.total_output(), 0);

    let unknown = plan_extraction(&index, Selection::single(EntryId(99)), &options).unwrap_err();
    assert_eq!(
        unknown,
        PlanError {
            entry: Some(EntryId(99)),
            kind: PlanErrorKind::UnknownEntry(EntryId(99)),
        }
    );
}

#[test]
fn plans_skip_structural_directories_for_all_but_reject_explicit_or_unsupported_entries() {
    let dir = Entry::store("folder/", b"").directory();
    let file = Entry::store("folder/a.txt", b"a");
    let options = PlanOptions::default();
    let plan = run_plan(&[dir.clone(), file.clone()], Selection::All, &options).unwrap();
    assert_eq!(plan.entries().len(), 1);
    assert_eq!(plan.entries()[0].save_path.as_str(), "folder/a.txt");

    let error = run_plan(
        &[dir.clone(), file.clone()],
        Selection::single(EntryId(0)),
        &options,
    )
    .unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::UnsupportedEntryKind(EntryKind::Directory),
        }
    );

    let symlink = Entry::store("link", b"target").symlink();
    let error = run_plan(&[file.clone(), symlink], Selection::All, &options).unwrap_err();
    assert_eq!(error.entry, Some(EntryId(1)));
    assert!(matches!(
        error.kind,
        PlanErrorKind::UnsupportedEntryKind(EntryKind::Symlink)
    ));
}

#[test]
fn plan_rejects_encrypted_unknown_method_and_unrecognized_flags() {
    let options = PlanOptions::default();
    for flags in [0x0001u16, 0x0040, 0x1000] {
        let mut entry = Entry::store("secret.txt", b"cipher");
        entry.flags = flags;
        let error = run_plan(&[entry], Selection::All, &options).unwrap_err();
        assert_eq!(
            error,
            PlanError {
                entry: Some(EntryId(0)),
                kind: PlanErrorKind::Encrypted
            }
        );
    }
    let mut patched = Entry::store("patched.txt", b"x");
    patched.flags = 0x0020;
    assert_eq!(
        run_plan(&[patched], Selection::All, &options).unwrap_err(),
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::UnsupportedFlags(0x0020)
        }
    );
    let mut unknown = Entry::store("opaque", b"x").deflated();
    unknown.method = 12;
    assert_eq!(
        run_plan(&[unknown], Selection::All, &options).unwrap_err(),
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::UnsupportedMethod(12)
        }
    );
}

#[test]
fn plan_rejects_unsafe_names_and_applies_path_limits_after_resolution() {
    let options = PlanOptions::default();
    let error = run_plan(
        &[Entry::store("../evil.txt", b"x")],
        Selection::All,
        &options,
    )
    .unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::UnsafePath(PathError::ParentReference),
        }
    );

    let options = PlanOptions {
        limits: Limits {
            max_depth: 2,
            ..Limits::default()
        },
        ..PlanOptions::default()
    };
    let error = run_plan(&[Entry::store("a/b/c.txt", b"x")], Selection::All, &options).unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::UnsafePath(PathError::TooDeep { limit: 2 }),
        }
    );

    let error = run_plan(
        &[Entry::store("a\0b.txt", b"x")],
        Selection::All,
        &PlanOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::UnsafePath(PathError::ControlCharacter),
        }
    );
}

#[test]
fn plan_resolves_unicode_path_and_rechecks_legacy_collisions() {
    let raw = CP932_NAME;
    let unicode = "日本語.txt".as_bytes();
    let mut unicode_entry = Entry::store(raw.to_vec(), b"x");
    unicode_entry.central_extra = unicode_path_extra(raw, unicode);
    let plan = run_plan(&[unicode_entry], Selection::All, &PlanOptions::default()).unwrap();
    assert_eq!(plan.entries()[0].save_path.as_str(), "日本語.txt");

    let ascii_raw = b"invoice.txt";
    let mut spoof_entry = Entry::store(ascii_raw.to_vec(), b"x");
    spoof_entry.central_extra = unicode_path_extra(ascii_raw, b"invoice.txt.exe");
    let error = run_plan(&[spoof_entry], Selection::All, &PlanOptions::default()).unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::NameResolution(NameResolutionError::ContradictoryUnicodePath),
        }
    );

    let cp932 = Entry::store(CP932_NAME.to_vec(), b"legacy");
    let error = run_plan(
        std::slice::from_ref(&cp932),
        Selection::All,
        &PlanOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::NameResolution(NameResolutionError::AmbiguousEncoding),
        }
    );
    let options = PlanOptions {
        legacy_name_encoding: Some(LegacyNameEncoding::Windows31J),
        ..PlanOptions::default()
    };
    let plan = run_plan(std::slice::from_ref(&cp932), Selection::All, &options).unwrap();
    assert_eq!(plan.entries()[0].save_path.as_str(), "予定表.csv");

    let mut utf8_same = Entry::store("予定表.csv".as_bytes().to_vec(), b"utf8");
    utf8_same.flags = 0x0800;
    let error = run_plan(&[cp932, utf8_same], Selection::All, &options).unwrap_err();
    assert!(matches!(
        error,
        PlanError {
            entry: Some(EntryId(1)),
            kind: PlanErrorKind::NameConflict {
                first: EntryId(0),
                second: EntryId(1),
                ..
            }
        }
    ));
}

#[test]
fn plan_detects_duplicate_case_normalization_and_file_directory_conflicts() {
    let options = PlanOptions::default();
    let mut composed = Entry::store("Café.txt".as_bytes().to_vec(), b"1");
    composed.flags = 0x0800;
    let mut decomposed = Entry::store("Cafe\u{301}.txt".as_bytes().to_vec(), b"2");
    decomposed.flags = 0x0800;
    let mut fullwidth = Entry::store("Ａ.txt".as_bytes().to_vec(), b"1");
    fullwidth.flags = 0x0800;
    let conflict_cases: Vec<(Entry, Entry)> = vec![
        (Entry::store("a.txt", b"1"), Entry::store("a.txt", b"2")),
        (
            Entry::store("Readme.md", b"1"),
            Entry::store("readme.md", b"2"),
        ),
        (composed, decomposed),
        (fullwidth, Entry::store("a.txt", b"2")),
        (Entry::store("a", b"1"), Entry::store("a/b", b"2")),
        (Entry::store("a/b", b"1"), Entry::store("a", b"2")),
    ];
    for (first, second) in conflict_cases {
        let error =
            run_plan(&[first.clone(), second.clone()], Selection::All, &options).unwrap_err();
        assert!(
            matches!(
                error.kind,
                PlanErrorKind::NameConflict {
                    first: EntryId(0),
                    second: EntryId(1),
                    ..
                }
            ),
            "entries {:?} and {:?}: {error:?}",
            first.name,
            second.name
        );
    }
    let plan = run_plan(
        &[Entry::store("a/b", b"1"), Entry::store("a/c", b"2")],
        Selection::All,
        &options,
    )
    .unwrap();
    assert_eq!(plan.entries().len(), 2);
}

#[test]
fn plan_enforces_file_and_total_budgets_before_extraction() {
    let big = Entry::store("big.bin", b"x")
        .deflated()
        .with_sizes(1, 1024)
        .crc32_override(0);
    let options = PlanOptions {
        limits: Limits {
            max_file_size: 1023,
            ..Limits::default()
        },
        ..PlanOptions::default()
    };
    let error = run_plan(std::slice::from_ref(&big), Selection::All, &options).unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(0)),
            kind: PlanErrorKind::LimitExceeded {
                resource: "file_size",
                limit: 1023,
                requested: 1024
            },
        }
    );

    let entry = Entry::store("data.bin", b"x")
        .deflated()
        .with_sizes(1, 600)
        .crc32_override(0);
    let options = PlanOptions {
        limits: Limits {
            max_total_output: 1000,
            ..Limits::default()
        },
        ..PlanOptions::default()
    };
    let error = run_plan(&[entry.clone(), entry.clone()], Selection::All, &options).unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(1)),
            kind: PlanErrorKind::LimitExceeded {
                resource: "total_output",
                limit: 1000,
                requested: 1200
            },
        }
    );

    let options = PlanOptions {
        limits: Limits {
            max_decoded_bytes: 1000,
            ..Limits::default()
        },
        ..PlanOptions::default()
    };
    let error = run_plan(&[entry.clone(), entry], Selection::All, &options).unwrap_err();
    assert_eq!(
        error,
        PlanError {
            entry: Some(EntryId(1)),
            kind: PlanErrorKind::LimitExceeded {
                resource: "decoded_bytes",
                limit: 1000,
                requested: 1200
            },
        }
    );
}

#[test]
fn plan_budget_is_recomputed_for_the_actual_selection() {
    let entries = [
        Entry::store("a.bin", b"x")
            .deflated()
            .with_sizes(1, 600)
            .crc32_override(0),
        Entry::store("b.bin", b"y")
            .deflated()
            .with_sizes(1, 600)
            .crc32_override(0),
    ];
    let options = PlanOptions {
        limits: Limits {
            max_total_output: 1000,
            ..Limits::default()
        },
        ..PlanOptions::default()
    };
    let plan = run_plan(&entries, Selection::single(EntryId(1)), &options).unwrap();
    assert_eq!(plan.entries().len(), 1);
    assert_eq!(plan.total_output(), 600);
    assert_eq!(plan.limits().max_total_output, 1000);
}
