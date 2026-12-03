//! Helpers to store ACME secrets (certificate private keys, account keys) on disk so that
//! they're accessible only by the owner of the process, regardless of the process umask.

use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use nix::libc;
use tempfile::NamedTempFile;
use tracing::warn;

/// Permission bits that give some access to the group or others
const MODE_GROUP_OTHER: u32 = 0o077;
/// Mode for the directories that we create
const MODE_DIR: u32 = 0o700;
/// Mode for the missing parent directories that we create:
/// group & others must not be able to write to them, otherwise they could replace our directory
const MODE_PARENT_DIR: u32 = 0o755;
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

/// Creates an owner-only temporary file in the directory `dir`
fn temp_file_in(dir: &Path) -> io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix(".tmp-")
        .permissions(Permissions::from_mode(MODE_FILE))
        .tempfile_in(dir)
}

/// Creates a temporary file in the directory at `path` to check that files can be created in it
fn probe_dir(path: &Path) -> io::Result<NamedTempFile> {
    temp_file_in(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "unable to create files in directory '{}', it must be writable to store new files: {e}",
                path.display()
            ),
        )
    })
}

/// Checks that new files can be stored in the directory at `path`.
///
/// Files are stored by replacing them (see [`write_private_sync`]), so being able to write
/// to an existing file is not enough: it must be possible to create files in the directory.
fn check_writable_dir_sync(path: &Path) -> io::Result<()> {
    probe_dir(non_empty(path)).map(drop)
}

/// Makes sure that the given directory exists, creating it with owner-only permissions if needed
/// (missing parents are created without write access for group & others).
/// Warns if an existing directory is accessible by group or others,
/// if it's owned by a user other than us or root, or if files can't be created in it.
///
/// Such a directory is not refused: the secrets are protected by the permissions of the files
/// themselves (see [`write_private_sync`] & [`read_private_sync`]), and the files that are
/// already stored can be used even if new ones can't be (see [`check_writable_dir_sync`]).
fn ensure_private_dir_sync(path: &Path) -> io::Result<()> {
    let path = non_empty(path);

    if let Some(parent) = path.parent().filter(|x| !x.as_os_str().is_empty()) {
        DirBuilder::new()
            .recursive(true)
            .mode(MODE_PARENT_DIR)
            .create(parent)?;
    }

    if let Err(e) = DirBuilder::new().mode(MODE_DIR).create(path)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }

    let meta = fs::metadata(path)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("'{}' is not a directory", path.display()),
        ));
    }

    let mode = meta.permissions().mode();
    if mode & MODE_GROUP_OTHER != 0 {
        warn!(
            "ACME: directory '{}' is accessible by group or others (mode {:o}), it should be accessible only by its owner (chmod 700)",
            path.display(),
            mode & 0o7777
        );
    }

    let probe = match probe_dir(path) {
        Ok(v) => v,
        Err(e) => {
            warn!("ACME: {e}");
            return Ok(());
        }
    };

    // The new file is owned by the user that we act as (as the storage sees it,
    // e.g. NFS can map it to another one), so compare the directory owner with it
    let uid = probe.as_file().metadata()?.uid();
    if meta.uid() != uid && meta.uid() != 0 {
        warn!(
            "ACME: directory '{}' is owned by another user (uid {}) who can replace the files in it, it should be owned by uid {uid}",
            path.display(),
            meta.uid()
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

    let mut file = temp_file_in(dir)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;

    Ok(())
}

/// Reads the file at `path` that contains secrets. It must be a regular file or a symlink to one.
///
/// If the file is accessible by group or others (e.g. it was written by an older version)
/// then it's replaced with an owner-only copy using [`write_private_sync`].
/// A new file is used instead of changing the permissions of the existing one so that
/// the file descriptors that others might have opened already can't be used to access it,
/// and so that a file that is hard-linked from elsewhere is never changed.
///
/// A symlink is never replaced. In that case, or if the file can't be replaced
/// (e.g. read-only storage), only a warning is logged.
fn read_private_sync(path: &Path) -> io::Result<Vec<u8>> {
    let open = |flags| OpenOptions::new().read(true).custom_flags(flags).open(path);

    // Do not follow symlinks at first, so that we can tell if it's a symlink without races.
    // Non-blocking mode avoids hanging on e.g. FIFOs and doesn't affect regular files.
    let (mut file, symlink) = match open(libc::O_NOFOLLOW | libc::O_NONBLOCK) {
        Ok(v) => (v, false),
        Err(_) if fs::symlink_metadata(path).is_ok_and(|x| x.is_symlink()) => {
            (open(libc::O_NONBLOCK)?, true)
        }
        Err(e) => return Err(e),
    };

    // Check the opened file, not the path
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }

    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;

    let mode = meta.permissions().mode() & 0o7777;
    if mode & MODE_GROUP_OTHER != 0 {
        if symlink {
            warn!(
                "ACME: '{}' is a symlink to a file that is accessible by group or others (mode {mode:o}), it should be accessible only by its owner",
                path.display()
            );
        } else if let Err(e) = write_private_sync(path, &buf) {
            warn!(
                "ACME: '{}' is accessible by group or others (mode {mode:o}) and it could not be replaced with an owner-only copy: {e}",
                path.display()
            );
        } else {
            warn!(
                "ACME: '{}' was accessible by group or others (mode {mode:o}), replaced it with an owner-only copy",
                path.display()
            );
        }
    }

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

/// Async version of [`check_writable_dir_sync`]
pub async fn check_writable_dir(path: PathBuf) -> io::Result<()> {
    blocking(move || check_writable_dir_sync(&path)).await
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

        // Missing directory is created owner-only, together with the parents
        // that group & others can't write to
        let dir = tmp.path().join("foo").join("bar");
        ensure_private_dir_sync(&dir).unwrap();
        assert!(dir.is_dir());
        assert_eq!(mode(&dir) & MODE_GROUP_OTHER, 0);
        assert!(tmp.path().join("foo").is_dir());
        assert_eq!(mode(&tmp.path().join("foo")) & 0o022, 0);

        // Existing directory is accepted
        ensure_private_dir_sync(&dir).unwrap();

        // Existing directory accessible by others is accepted with a warning & is not changed
        for m in [0o755, 0o777, 0o1777] {
            chmod(&dir, m);
            ensure_private_dir_sync(&dir).unwrap();
            assert_eq!(mode(&dir), m);
        }
        chmod(&dir, 0o700);

        // Directory where files can be created passes the check
        check_writable_dir_sync(&dir).unwrap();

        // No temporary files are left behind
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        // Directory where files can't be created is accepted with a warning, so that the files
        // already stored can be used, but it fails the check (root can create files anyway)
        chmod(&dir, 0o500);
        let ensured = ensure_private_dir_sync(&dir);
        let checked = check_writable_dir_sync(&dir);
        chmod(&dir, 0o700);
        ensured.unwrap();
        if fs::metadata(tmp.path()).unwrap().uid() != 0 {
            assert_eq!(checked.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }

        // Path that is a file is refused
        let file = tmp.path().join("file");
        fs::write(&file, b"foo").unwrap();
        assert_eq!(
            ensure_private_dir_sync(&file).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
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
        use std::os::unix::fs::MetadataExt;

        let ino = |p: &Path| fs::metadata(p).unwrap().ino();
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
        let inode = ino(&path);
        assert_eq!(read_private_sync(&path).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o400);
        assert_eq!(ino(&path), inode);

        // File accessible by others is replaced with an owner-only copy,
        // so a file descriptor opened before can't be used to change it
        chmod(&path, 0o666);
        let mut old = OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(read_private_sync(&path).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o600);
        assert_ne!(ino(&path), inode);
        old.write_all(b"attacker").unwrap();
        assert_eq!(read_private_sync(&path).unwrap(), b"secret");

        // Hard link to a file accessible by others gets an owner-only copy,
        // the file that it was linked to is not changed
        let other = tmp.path().join("other");
        fs::write(&other, b"shared").unwrap();
        chmod(&other, 0o644);
        let hardlink = tmp.path().join("hardlink.pem");
        fs::hard_link(&other, &hardlink).unwrap();
        assert_eq!(read_private_sync(&hardlink).unwrap(), b"shared");
        assert_eq!(mode(&hardlink), 0o600);
        assert_ne!(ino(&hardlink), ino(&other));
        assert_eq!(mode(&other), 0o644);

        // Symlink is followed but never replaced, its target is not changed
        let link = tmp.path().join("link.pem");
        symlink(&other, &link).unwrap();
        assert_eq!(read_private_sync(&link).unwrap(), b"shared");
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(mode(&other), 0o644);

        // File that can't be replaced (here: in a read-only directory) is still read
        let ro = tmp.path().join("ro");
        fs::create_dir(&ro).unwrap();
        let ro_file = ro.join("key.pem");
        fs::write(&ro_file, b"secret").unwrap();
        chmod(&ro_file, 0o644);
        chmod(&ro, 0o500);
        let res = read_private_sync(&ro_file);
        chmod(&ro, 0o700);
        assert_eq!(res.unwrap(), b"secret");

        // Things other than regular files are refused, also FIFOs without hanging
        let fifo = tmp.path().join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let dir_link = tmp.path().join("dir.pem");
        symlink(tmp.path(), &dir_link).unwrap();
        for p in [tmp.path(), &dir_link, &fifo] {
            assert_eq!(
                read_private_sync(p).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    const UMASK_CHILD_ENV: &str = "IC_BN_LIB_TEST_UMASK_CHILD";

    /// Files & directories must be owner-only regardless of the umask.
    /// The umask is per-process, so [`umask_000_child`] is run in a separate process.
    #[test]
    fn test_umask_000() {
        let out = std::process::Command::new("sh")
            .args(["-c", "umask 000 && exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args([
                "tls::acme::private_files::test::umask_000_child",
                "--exact",
                "--include-ignored",
            ])
            .env(UMASK_CHILD_ENV, "1")
            .output()
            .unwrap();

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        // Make sure that the test was actually run
        assert!(stdout.contains("1 passed"), "{stdout}\n{stderr}");
    }

    #[test]
    #[ignore = "run by test_umask_000"]
    fn umask_000_child() {
        if std::env::var_os(UMASK_CHILD_ENV).is_none() {
            return;
        }

        // Make sure that the umask is really 000
        let tmp = tempfile::tempdir().unwrap();
        let probe = tmp.path().join("probe");
        fs::write(&probe, b"").unwrap();
        assert_eq!(mode(&probe), 0o666);

        let parent = tmp.path().join("parent");
        let dir = parent.join("cache");
        ensure_private_dir_sync(&dir).unwrap();
        assert_eq!(mode(&parent), MODE_PARENT_DIR);
        assert_eq!(mode(&dir), 0o700);

        let path = dir.join("key.pem");
        write_private_sync(&path, b"secret").unwrap();
        assert_eq!(mode(&path), 0o600);

        chmod(&path, 0o644);
        assert_eq!(read_private_sync(&path).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o600);
    }

    #[tokio::test]
    async fn test_async() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("cache");
        let path = dir.join("key.pem");

        ensure_private_dir(dir.clone()).await.unwrap();
        check_writable_dir(dir.clone()).await.unwrap();
        write_private(path.clone(), b"secret".to_vec())
            .await
            .unwrap();
        assert_eq!(read_private(path.clone()).await.unwrap(), b"secret");
        assert_eq!(mode(&dir) & MODE_GROUP_OTHER, 0);
        assert_eq!(mode(&path) & MODE_GROUP_OTHER, 0);
    }
}
