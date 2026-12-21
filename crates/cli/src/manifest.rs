//! Persistent export manifest for cross-process retries.

use std::fs;

use arcty_archive::{CompletedFile, EntryId, SafeRelativePath};

const MANIFEST_DIR_PREFIX: &str = ".arcty-export-manifest-";
const MANIFEST_FILE: &str = "manifest.tsv";

pub(crate) fn write_manifest(
    root: &std::path::Path,
    files: &[CompletedFile],
) -> std::io::Result<()> {
    let top_level: std::collections::BTreeSet<&str> = files
        .iter()
        .filter_map(|file| file.path.components().first().map(String::as_str))
        .collect();
    let mut suffix = 0usize;
    let directory = loop {
        let candidate = root.join(format!("{MANIFEST_DIR_PREFIX}{suffix}"));
        let name = format!("{MANIFEST_DIR_PREFIX}{suffix}");
        if !top_level.contains(name.as_str()) {
            break candidate;
        }
        suffix += 1;
    };
    fs::create_dir(&directory)?;
    let mut manifest = String::from("arcty-export-manifest-v1\n");
    for file in files {
        manifest.push_str(&format!(
            "{}\t{}\t{:08x}\t{}\n",
            file.id.0,
            file.bytes,
            file.crc32,
            file.path.as_str()
        ));
    }
    fs::write(directory.join(MANIFEST_FILE), manifest)
}

pub(crate) fn read_manifest(root: &std::path::Path) -> Result<Vec<CompletedFile>, String> {
    let mut found = None;
    let entries = fs::read_dir(root)
        .map_err(|error| format!("cannot read workspace {}: {error}", root.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read workspace entry: {error}"))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(MANIFEST_DIR_PREFIX)
            && entry
                .file_type()
                .map_err(|error| format!("cannot inspect workspace entry: {error}"))?
                .is_dir()
        {
            let candidate = entry.path().join(MANIFEST_FILE);
            if candidate.is_file() {
                if found.is_some() {
                    return Err("multiple retained export manifests found in workspace".to_owned());
                }
                found = Some(candidate);
            }
        }
    }
    let manifest_path =
        found.ok_or_else(|| "no retained export manifest found in workspace".to_owned())?;
    let text = fs::read_to_string(&manifest_path)
        .map_err(|error| format!("cannot read manifest {}: {error}", manifest_path.display()))?;
    let mut lines = text.lines();
    if lines.next() != Some("arcty-export-manifest-v1") {
        return Err("unsupported or corrupt export manifest header".to_owned());
    }
    let mut files = Vec::new();
    for (line_number, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let parse_error = || format!("corrupt manifest line {}", line_number + 2);
        let id: u32 = parts
            .next()
            .ok_or_else(parse_error)?
            .parse()
            .map_err(|_| parse_error())?;
        let bytes: u64 = parts
            .next()
            .ok_or_else(parse_error)?
            .parse()
            .map_err(|_| parse_error())?;
        let crc32 = u32::from_str_radix(parts.next().ok_or_else(parse_error)?, 16)
            .map_err(|_| parse_error())?;
        let path_text = parts.next().ok_or_else(parse_error)?;
        let path = SafeRelativePath::parse(path_text, &Default::default()).map_err(|error| {
            format!("corrupt manifest path on line {}: {error}", line_number + 2)
        })?;
        files.push(CompletedFile {
            id: EntryId(id),
            path,
            bytes,
            crc32,
        });
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "arcty-manifest-{label}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn file(id: u32, path: &str, bytes: u64) -> CompletedFile {
        CompletedFile {
            id: EntryId(id),
            path: SafeRelativePath::parse(path, &Default::default()).unwrap(),
            bytes,
            crc32: 0x1234_5678 ^ id,
        }
    }

    #[test]
    fn writes_and_reads_manifest_round_trip() {
        let root = temp_root("roundtrip");
        let files = vec![file(0, "a.txt", 5), file(1, "dir/日本語.txt", 19)];
        write_manifest(&root, &files).unwrap();
        assert_eq!(read_manifest(&root).unwrap(), files);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn manifest_directory_avoids_collision_with_archive_paths() {
        let root = temp_root("collision");
        let files = vec![file(0, ".arcty-export-manifest-0", 1)];
        write_manifest(&root, &files).unwrap();
        assert!(root.join(".arcty-export-manifest-1/manifest.tsv").is_file());
        assert_eq!(read_manifest(&root).unwrap(), files);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_missing_and_corrupt_manifests() {
        let root = temp_root("corrupt");
        assert!(read_manifest(&root)
            .unwrap_err()
            .contains("no retained export manifest"));
        write_manifest(&root, &[file(0, "a.txt", 1)]).unwrap();
        let manifest = root.join(".arcty-export-manifest-0/manifest.tsv");
        fs::write(&manifest, "not-a-manifest\n").unwrap();
        assert!(read_manifest(&root).unwrap_err().contains("header"));
        fs::write(&manifest, "arcty-export-manifest-v1\nbad\tline\n").unwrap();
        assert!(read_manifest(&root)
            .unwrap_err()
            .contains("corrupt manifest line"));
        let _ = fs::remove_dir_all(root);
    }
}
