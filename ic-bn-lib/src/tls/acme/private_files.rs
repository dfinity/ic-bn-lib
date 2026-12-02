//! Helpers to store ACME secrets (certificate private keys, account keys) on disk so that
//! they're accessible only by the owner of the process, regardless of the process umask.

use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use nix::libc;
use tracing::warn;

/// Permission bits that give some access to the group or others
const MODE_GROUP_OTHER: u32 = 0o077;
/// Permission bit that allows others to write
const MODE_OTHER_WRITE: u32 = 0o002;
/// Mode for the directories that we create
const MODE_DIR: u32 = 0o700;
/// Mode for the files that we create
const MODE_FILE: u32 = 0o600;

/// Path with an empty one replaced by the current directory
fn non_empty(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

/// Makes sure that the given directory exists, creating it (and any missing parents)
/// with owner-only permissions if needed.
/// Refuses a world-writable directory & warns if it's otherwise accessible by group or others.
fn ensure_private_dir_sync(path: &Path) -> io::Result<()> {
    let path = non_empty(path);
    DirBuilder::new()
        .recursive(true)
        .mode(MODE_DIR)
        .create(path)?;

    let mode = fs::metadata(path)?.permissions().mode();
    if mode & MODE_OTHER_WRITE != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "directory '{}' is world-writable (mode {:o}), refusing to store private keys in it",
                path.display(),
                mode & 0o7777
            ),
        ));
    }

    if mode & MODE_GROUP_OTHER != 0 {
        warn!(
            "ACME: directory '{}' is accessible by group or others (mode {:o}), it should be accessible only by its owner (chmod 700)",
            path.display(),
            mode & 0o7777
        );
    }

    Ok(())
}

/// Atomically writes `data` to the file at `path` so that only the owner can access it.
///
/// The data is written to a temporary file in the same directory, which is created
/// with owner-only permissions, and that file is then renamed over `path`.
/// This way the data is never accessible by others, an existing file with broader
/// permissions gets replaced & a crash can't leave a partially written file behind.
fn write_private_sync(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = non_empty(path.parent().unwrap_or_else(|| Path::new(".")));

    let mut file = tempfile::Builder::new()
        .prefix(".tmp-")
        .permissions(Permissions::from_mode(MODE_FILE))
        .tempfile_in(dir)?;

    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;

    Ok(())
}

/// Reads the file at `path` that contains secrets.
///
/// If it's a regular file that is accessible by group or others (e.g. it was written by
/// an older version) then its permissions are restricted to the owner first.
/// A symlink is followed, but its target is never changed, we only warn about it.
fn read_private_sync(path: &Path) -> io::Result<Vec<u8>> {
    // Do not follow symlinks so that we never change permissions of some unrelated file
    let (mut file, symlink) = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(v) => (v, false),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => (File::open(path)?, true),
        Err(e) => return Err(e),
    };

    let meta = file.metadata()?;
    let mode = meta.permissions().mode();

    if meta.is_file() && mode & MODE_GROUP_OTHER != 0 {
        if symlink {
            warn!(
                "ACME: file '{}' is a symlink to a file that is accessible by group or others (mode {:o}), it should be accessible only by its owner",
                path.display(),
                mode & 0o7777
            );
        } else {
            warn!(
                "ACME: file '{}' was accessible by group or others (mode {:o}), restricting it to the owner",
                path.display(),
                mode & 0o7777
            );

            // This is done on the opened file descriptor, not on the path
            file.set_permissions(Permissions::from_mode(mode & 0o700))
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "unable to restrict permissions of '{}' to the owner: {e}",
                            path.display()
                        ),
                    )
                })?;
        }
    }

    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Runs a blocking filesystem operation on a thread where blocking is acceptable
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(io::Error::other)?
}

/// Async version of [`ensure_private_dir_sync`]
pub async fn ensure_private_dir(path: PathBuf) -> io::Result<()> {
    blocking(move || ensure_private_dir_sync(&path)).await
}

/// Async version of [`write_private_sync`]
pub async fn write_private(path: PathBuf, data: Vec<u8>) -> io::Result<()> {
    blocking(move || write_private_sync(&path, &data)).await
}

/// Async version of [`read_private_sync`]
pub async fn read_private(path: PathBuf) -> io::Result<Vec<u8>> {
    blocking(move || read_private_sync(&path)).await
}

#[cfg(test)]
mod test {
    use std::os::unix::fs::symlink;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn test_ensure_private_dir() {
        let tmp = tempfile::tempdir().unwrap();

        // Missing directories are created owner-only, including the parents
        let dir = tmp.path().join("foo").join("bar");
        ensure_private_dir_sync(&dir).unwrap();
        assert!(dir.is_dir());
        assert_eq!(mode(&dir) & MODE_GROUP_OTHER, 0);
        assert_eq!(mode(&tmp.path().join("foo")) & MODE_GROUP_OTHER, 0);

        // Existing directory is accepted
        ensure_private_dir_sync(&dir).unwrap();

        // Existing directory accessible by others is accepted with a warning & is not changed
        chmod(&dir, 0o755);
        ensure_private_dir_sync(&dir).unwrap();
        assert_eq!(mode(&dir), 0o755);

        // World-writable directories are refused, also with a sticky bit
        for m in [0o777, 0o1777] {
            chmod(&dir, m);
            let err = ensure_private_dir_sync(&dir).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
        chmod(&dir, 0o700);

        // Path that is a file is refused
        let file = tmp.path().join("file");
        fs::write(&file, b"foo").unwrap();
        assert!(ensure_private_dir_sync(&file).is_err());
    }

    #[test]
    fn test_write_private() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("key.pem");

        // New file is created owner-only
        write_private_sync(&path, b"secret1").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret1");
        assert_eq!(mode(&path) & MODE_GROUP_OTHER, 0);

        // Existing file with broader permissions is replaced with an owner-only one
        chmod(&path, 0o666);
        write_private_sync(&path, b"secret2").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret2");
        assert_eq!(mode(&path) & MODE_GROUP_OTHER, 0);

        // Symlink is replaced, not followed
        let target = tmp.path().join("target");
        fs::write(&target, b"target").unwrap();
        chmod(&target, 0o644);
        let link = tmp.path().join("link.pem");
        symlink(&target, &link).unwrap();
        write_private_sync(&link, b"secret3").unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_file());
        assert_eq!(fs::read(&link).unwrap(), b"secret3");
        assert_eq!(mode(&link) & MODE_GROUP_OTHER, 0);
        assert_eq!(fs::read(&target).unwrap(), b"target");
        assert_eq!(mode(&target), 0o644);

        // No temporary files are left behind
        let mut names = fs::read_dir(tmp.path())
            .unwrap()
            .map(|x| x.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, vec!["key.pem", "link.pem", "target"]);

        // Missing directory is an error
        assert!(write_private_sync(&tmp.path().join("missing").join("key.pem"), b"x").is_err());
    }

    #[test]
    fn test_read_private() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("key.pem");

        // Missing file
        assert_eq!(
            read_private_sync(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // Owner-only file is read as-is
        fs::write(&path, b"secret").unwrap();
        chmod(&path, 0o400);
        assert_eq!(read_private_sync(&path).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o400);

        // File accessible by others is restricted to the owner
        chmod(&path, 0o644);
        assert_eq!(read_private_sync(&path).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o600);

        // Symlink is followed, but its target is not changed
        let link = tmp.path().join("link.pem");
        symlink(&path, &link).unwrap();
        chmod(&path, 0o644);
        assert_eq!(read_private_sync(&link).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o644);
    }

    #[tokio::test]
    async fn test_async() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("cache");
        let path = dir.join("key.pem");

        ensure_private_dir(dir.clone()).await.unwrap();
        write_private(path.clone(), b"secret".to_vec())
            .await
            .unwrap();
        assert_eq!(read_private(path.clone()).await.unwrap(), b"secret");
        assert_eq!(mode(&dir) & MODE_GROUP_OTHER, 0);
        assert_eq!(mode(&path) & MODE_GROUP_OTHER, 0);
    }
}
