//! Private file-system workspace and completed-directory cleanup.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arcty_extract::{OutputError, OutputFile, SafeRelativePath, Workspace};

static NEXT_WORKSPACE: AtomicU64 = AtomicU64::new(0);

/// Host file-system workspace rooted in a newly created private directory.
///
/// All file and parent creation is relative to this fresh root. Files are
/// created exclusively (`create_new`), parent directories are created one
/// component at a time, and existing symlinks are rejected rather than followed.
pub struct FsWorkspace {
    root: PathBuf,
    /// Directories already created or validated under `root`. The workspace is
    /// private and never exposes mutable directory handles, so repeated files
    /// in one directory can skip redundant `create_dir`/`symlink_metadata`.
    known_dirs: HashSet<PathBuf>,
}

impl std::fmt::Debug for FsWorkspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsWorkspace")
            .field("root", &self.root)
            .finish()
    }
}

impl FsWorkspace {
    /// Allocate a unique job directory under `base`. `base` is created if
    /// missing and is expected to be an application-managed location.
    pub fn create_in(base: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(base)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for _ in 0..32 {
            let sequence = NEXT_WORKSPACE.fetch_add(1, Ordering::Relaxed);
            let name = format!("arcty-{}-{nanos}-{sequence}", std::process::id());
            let root = base.join(name);
            match create_private_directory(&root) {
                Ok(()) => {
                    return Ok(Self {
                        root,
                        known_dirs: HashSet::new(),
                    })
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a unique workspace directory",
        ))
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    fn full_path(&self, path: &SafeRelativePath) -> PathBuf {
        let mut full = self.root.clone();
        for component in path.components() {
            full.push(component);
        }
        full
    }

    fn create_parents(&mut self, path: &SafeRelativePath) -> std::io::Result<()> {
        let components = path.components();
        let mut current = self.root.clone();
        for component in &components[..components.len() - 1] {
            current.push(component);
            if self.known_dirs.contains(&current) {
                continue;
            }
            match fs::create_dir(&current) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&current)?;
                    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "workspace parent exists but is not a plain directory",
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
            self.known_dirs.insert(current.clone());
        }
        Ok(())
    }
}

impl Workspace for FsWorkspace {
    type Finished = FinishedDirectory;

    fn create_file(
        &mut self,
        path: &SafeRelativePath,
    ) -> Result<Box<dyn OutputFile + '_>, OutputError> {
        self.create_parents(path)
            .map_err(|error| OutputError::io("create_directory", error))?;
        let full = self.full_path(path);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&full)
            .map_err(|error| OutputError::io("create_file", error))?;
        Ok(Box::new(FsFile { file }))
    }

    fn finish(mut self) -> Result<Self::Finished, OutputError> {
        let root = std::mem::take(&mut self.root);
        if root.as_os_str().is_empty() {
            return Err(OutputError::Rejected(
                "workspace was already consumed".to_owned(),
            ));
        }
        Ok(FinishedDirectory { root })
    }

    fn abort(mut self) {
        let root = std::mem::take(&mut self.root);
        if !root.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&root);
        }
    }
}

impl Drop for FsWorkspace {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

/// Completed private directory. Dropping it closes the extraction result and
/// releases the dedicated workspace; exported copies are unaffected.
#[derive(Debug)]
pub struct FinishedDirectory {
    root: PathBuf,
}

impl FinishedDirectory {
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Relinquish automatic cleanup and return the private workspace path.
    /// The caller becomes responsible for deleting it after a later export.
    pub fn keep(self) -> PathBuf {
        let kept = std::mem::ManuallyDrop::new(self);
        kept.root.clone()
    }

    pub(crate) fn adopt(root: PathBuf) -> std::io::Result<Self> {
        let metadata = fs::symlink_metadata(&root)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "workspace path is not a plain directory",
            ));
        }
        Ok(Self { root })
    }

    pub(crate) fn resolve(&self, path: &SafeRelativePath) -> PathBuf {
        let mut full = self.root.clone();
        for component in path.components() {
            full.push(component);
        }
        full
    }
}

impl Drop for FinishedDirectory {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

struct FsFile {
    file: File,
}

impl OutputFile for FsFile {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), OutputError> {
        self.file
            .write_all(bytes)
            .map_err(|error| OutputError::io("write", error))
    }

    fn finish(self: Box<Self>) -> Result<(), OutputError> {
        let mut file = self.file;
        file.flush()
            .map_err(|error| OutputError::io("flush", error))
    }
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_base(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arcty-ws-unit-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn workspace_is_private_exclusive_and_cleaned_on_drop() {
        let base = temp_base("private");
        let mut workspace = FsWorkspace::create_in(&base).unwrap();
        let root = workspace.root_path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let path = SafeRelativePath::parse("dir/file.txt", &Default::default()).unwrap();
        let mut file = workspace.create_file(&path).unwrap();
        file.write_chunk(b"data").unwrap();
        file.finish().unwrap();
        assert_eq!(fs::read(root.join("dir/file.txt")).unwrap(), b"data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(root.join("dir/file.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(
            workspace.create_file(&path).is_err(),
            "exclusive creation must reject an existing file"
        );
        let finished = workspace.finish().unwrap();
        let root = finished.path().to_path_buf();
        assert!(root.is_dir());
        drop(finished);
        assert!(!root.exists());
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_inside_workspace_is_rejected_without_touching_target() {
        use std::os::unix::fs::symlink;

        let base = temp_base("symlink");
        let outside = temp_base("outside");
        let mut workspace = FsWorkspace::create_in(&base).unwrap();
        let root = workspace.root_path().to_path_buf();
        symlink(&outside, root.join("link")).unwrap();
        let path = SafeRelativePath::parse("link/escape.txt", &Default::default()).unwrap();
        assert!(workspace.create_file(&path).is_err());
        assert!(!outside.join("escape.txt").exists());
        drop(workspace);
        assert!(!root.exists());
        let _ = fs::remove_dir_all(base);
        let _ = fs::remove_dir_all(outside);
    }
}
