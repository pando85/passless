use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};

/// Quote `text` as a single POSIX shell word, so a command Passless suggests stays safe to paste
/// whatever the text holds (RP IDs may contain quotes, `$` or `;`).
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Whether two secrets are equal, in a time that does not tell where they differ.
#[cfg(any(feature = "agent", feature = "sync"))]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let byte = |bytes: &[u8], at: usize| bytes.get(at).copied().unwrap_or(0);
    let longest = a.len().max(b.len());
    (0..longest).fold(a.len() ^ b.len(), |differs, at| {
        differs | usize::from(byte(a, at) ^ byte(b, at))
    }) == 0
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

fn validate_regular_file_fd(fd: i32) -> io::Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    let uid = current_uid();
    if stat.st_uid != uid && stat.st_uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file owned by unexpected user",
        ));
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file has insecure permissions",
        ));
    }
    Ok(())
}

pub fn create_secure_file<P: AsRef<Path>>(path: P) -> io::Result<File> {
    let path = path.as_ref();
    let c_path = path_to_cstring(path)?;

    // Without O_TRUNC: a file that is refused below must keep its contents.
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o600u32 as libc::mode_t) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    if let Err(e) = validate_regular_file_fd(fd) {
        unsafe { libc::close(fd) };
        return Err(e);
    }

    let file = unsafe { File::from_raw_fd(fd) };
    file.set_len(0)?;
    Ok(file)
}

#[allow(dead_code)]
pub fn write_secure_file<P: AsRef<Path>>(path: P, data: &[u8]) -> io::Result<()> {
    let mut file = create_secure_file(path)?;
    file.write_all(data)
}

pub fn open_dir_fd<P: AsRef<Path>>(path: P) -> io::Result<i32> {
    let path = path.as_ref();
    let c_path = path_to_cstring(path)?;

    let mut lstat_buf: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c_path.as_ptr(), &mut lstat_buf) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (lstat_buf.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is a symbolic link",
        ));
    }

    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a directory",
        ));
    }
    let uid = current_uid();
    if stat.st_uid != uid && stat.st_uid != 0 {
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory owned by unexpected user",
        ));
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o077 != 0 {
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory has insecure permissions",
        ));
    }

    Ok(fd)
}

const TEMP_PREFIX: &str = ".tmp.";

/// Replace `filename` in the private directory `dir` as a whole: a full disk, a crash or a power
/// loss leaves the old file or the new one, never a part. The new file has mode 0600.
///
/// An error means that the old file is still there.
pub fn atomic_write_in_dir<P: AsRef<Path>>(dir: P, filename: &str, data: &[u8]) -> io::Result<()> {
    // SAFETY: `open_dir_fd` returns a descriptor that nothing else owns.
    let dir = unsafe { File::from_raw_fd(open_dir_fd(dir)?) };
    replace_in_dir(&dir, filename, data, File::sync_all)
}

/// [`atomic_write_in_dir`] for a file in a directory that may be readable by others, as the root of
/// an older store is.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid path");
    let dir = path.parent().ok_or_else(invalid)?;
    let filename = path.file_name().and_then(|name| name.to_str());
    replace_in_dir(
        &File::open(dir)?,
        filename.ok_or_else(invalid)?,
        data,
        File::sync_all,
    )
}

fn replace_in_dir(
    dir: &File,
    filename: &str,
    data: &[u8],
    sync_dir: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    // Random: in a container the process ID is the same on every start, and a leftover of an
    // interrupted write must not block the next one.
    let tmp_name = format!(
        "{TEMP_PREFIX}{}.{:08x}.{}",
        std::process::id(),
        rand::random::<u32>(),
        filename
    );
    let c_tmp = CString::new(tmp_name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid temp filename"))?;
    let c_final = CString::new(filename.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid filename"))?;

    let dir_fd = dir.as_raw_fd();
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let tmp_fd = unsafe { libc::openat(dir_fd, c_tmp.as_ptr(), flags, 0o600u32 as libc::mode_t) };
    if tmp_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let result = (|| -> io::Result<()> {
        let mut file = unsafe { File::from_raw_fd(tmp_fd) };
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        match unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_final.as_ptr()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    })();
    if let Err(e) = result {
        unsafe { libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0) };
        return Err(e);
    }

    // The rename itself must survive a power loss too. The new file is in place whatever happens
    // here, so a failure is no error: the caller would go on with the old contents. Some file
    // systems cannot sync a directory.
    if let Err(e) = sync_dir(dir)
        && !matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP))
    {
        log::warn!("{filename} was written, but its directory could not be synced: {e}");
    }
    Ok(())
}

/// Delete what interrupted [`atomic_write_in_dir`] calls left in `dir`. Nothing may be writing there.
pub fn remove_interrupted_writes(dir: &Path) -> io::Result<usize> {
    remove_temp_files(dir, "")
}

/// Delete what interrupted [`atomic_write`] calls left of the file `path`. Nothing may be writing it.
pub fn remove_interrupted_writes_of(path: &Path) {
    if let (Some(dir), Some(name)) = (path.parent(), path.file_name()) {
        // No directory yet: nothing to delete.
        let _ = remove_temp_files(dir, &format!(".{}", name.to_string_lossy()));
    }
}

fn remove_temp_files(dir: &Path, suffix: &str) -> io::Result<usize> {
    let mut removed = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_file() && name.starts_with(TEMP_PREFIX) && name.ends_with(suffix) {
            std::fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    let bytes = path.as_os_str().as_encoded_bytes();
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains null byte"))
}

fn validate_existing_dir(path: &Path, require_private: bool) -> io::Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let c_path = path_to_cstring(path)?;
    if unsafe { libc::lstat(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("symlink detected at {}", path.display()),
        ));
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path component {} is not a directory", path.display()),
        ));
    }
    let uid = current_uid();
    if stat.st_uid != uid && stat.st_uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "path component {} owned by uid {} but current uid is {}",
                path.display(),
                stat.st_uid,
                uid
            ),
        ));
    }
    let mode = stat.st_mode & 0o7777;
    let disallowed_mode = if require_private { 0o077 } else { 0o022 };
    if uid == stat.st_uid && mode & disallowed_mode != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "path component {} has insecure permissions {:o}",
                path.display(),
                mode
            ),
        ));
    }
    Ok(())
}

fn create_single_dir(path: &Path, require_private: bool) -> io::Result<()> {
    let c_path = path_to_cstring(path)?;
    let ret = unsafe { libc::mkdir(c_path.as_ptr(), 0o700) };
    if ret != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists {
            validate_existing_dir(path, require_private)?;
            return Ok(());
        }
        return Err(err);
    }
    validate_existing_dir(path, require_private)
}

pub fn create_secure_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    create_dir_all(path.as_ref(), true)
}

/// For files that are encrypted before they are written, as in a password store: other users may read
/// an existing directory, but not write to it. New ones are private.
pub fn create_dir_all_for_encrypted(path: &Path) -> io::Result<()> {
    create_dir_all(path, false)
}

/// The directories on the way to `path`, itself included, that keep
/// [`create_dir_all_for_encrypted`] from using it, because other users can write to them.
pub fn dirs_others_can_write(path: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let uid = current_uid();
    let mut dirs: Vec<PathBuf> = path
        .ancestors()
        .filter(|dir| dir.parent().is_some())
        .filter(|dir| {
            fs::symlink_metadata(dir)
                .is_ok_and(|meta| meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 != 0)
        })
        .map(Path::to_path_buf)
        .collect();
    dirs.reverse();
    dirs
}

/// Whether `dir` is meant for all users, as `/tmp`.
pub fn is_sticky(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    fs::symlink_metadata(dir).is_ok_and(|meta| meta.mode() & libc::S_ISVTX != 0)
}

fn create_dir_all(path: &Path, private: bool) -> io::Result<()> {
    let mut current = PathBuf::new();

    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        current.push(component);
        let require_private = private && components.peek().is_none();

        if current == Path::new("/") {
            continue;
        }

        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("symlink detected at {}", current.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("path component {} is not a directory", current.display()),
                    ));
                }
                validate_existing_dir(&current, require_private)?;
            }
            Err(_) => {
                create_single_dir(&current, require_private)?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::tempdir;

    #[cfg(any(feature = "agent", feature = "sync"))]
    #[test]
    fn secrets_are_equal_only_if_all_of_them_is() {
        for equal in [&b""[..], b"x", b"hello"] {
            assert!(constant_time_eq(equal, equal));
        }
        // The lengths of the last two differ by more than a byte can hold.
        let (short, long) = ([0; 43], [0; 299]);
        for (a, b) in [
            (&b"hello"[..], &b"world"[..]),
            (b"hello", b"hellp"),
            (b"hello", b"hell"),
            (b"", b"x"),
            (b"", b"\0"),
            (&short, &long),
        ] {
            assert!(
                !constant_time_eq(a, b) && !constant_time_eq(b, a),
                "{a:?} {b:?}"
            );
        }
    }

    #[test]
    fn test_bytes_to_hex() {
        assert_eq!(bytes_to_hex(&[]), "");
        assert_eq!(bytes_to_hex(&[0x00]), "00");
        assert_eq!(bytes_to_hex(&[0xff]), "ff");
        assert_eq!(bytes_to_hex(&[0x01, 0x23, 0x45, 0x67]), "01234567");
        assert_eq!(bytes_to_hex(&[0xab, 0xcd, 0xef]), "abcdef");
    }

    #[test]
    fn test_create_secure_file() {
        let dir = tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test_file");

        let file = create_secure_file(&file_path).expect("Failed to create secure file");
        drop(file);

        assert!(file_path.exists());

        let metadata = fs::metadata(&file_path).expect("Failed to get metadata");
        let mode = metadata.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "File should have 0o600 permissions");
    }

    #[test]
    fn test_write_secure_file() {
        let dir = tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("test_file");

        write_secure_file(&file_path, b"test data").expect("Failed to write secure file");

        assert!(file_path.exists());

        let metadata = fs::metadata(&file_path).expect("Failed to get metadata");
        let mode = metadata.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "File should have 0o600 permissions");

        let contents = fs::read(&file_path).expect("Failed to read file");
        assert_eq!(contents, b"test data");
    }

    #[test]
    fn a_file_that_create_secure_file_refuses_keeps_its_contents() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test_file");
        fs::write(&path, b"previous").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        write_secure_file(&path, b"new").unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), b"previous");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        write_secure_file(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn test_create_secure_dir_all() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let nested_path = dir.path().join("a/b/c");

        create_secure_dir_all(&nested_path).expect("Failed to create secure directories");

        assert!(nested_path.exists());

        let metadata = fs::metadata(&nested_path).expect("Failed to get metadata");
        assert!(metadata.is_dir());
        let mode = metadata.permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "Directory a/b/c should have 0o700 permissions"
        );
    }

    #[test]
    fn test_create_secure_dir_all_existing_secure() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("existing_dir");

        fs::create_dir(&path).expect("Failed to create directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("Failed to set permissions");

        create_secure_dir_all(&path).expect("Should succeed for secure existing dir");
    }

    #[test]
    fn test_create_secure_dir_all_accepts_non_writable_ancestor() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ancestor = dir.path().join("ancestor");
        let target = ancestor.join("passless");
        fs::create_dir(&ancestor).unwrap();
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o755)).unwrap();

        create_secure_dir_all(&target).expect("non-writable ancestors should be accepted");

        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn test_create_secure_file_rejects_symlink() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let real_file = dir.path().join("real_file");
        let link_file = dir.path().join("link_file");

        fs::write(&real_file, b"original").unwrap();
        symlink(&real_file, &link_file).unwrap();

        let result = create_secure_file(&link_file);
        assert!(result.is_err(), "create_secure_file must reject symlinks");
    }

    #[test]
    fn test_create_secure_dir_all_rejects_symlink_component() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let real_sub = dir.path().join("real_sub");
        let link_sub = dir.path().join("link_sub");
        fs::create_dir(&real_sub).unwrap();
        fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real_sub, &link_sub).unwrap();

        let target = link_sub.join("nested");
        let result = create_secure_dir_all(&target);
        assert!(result.is_err(), "must reject symlink in path components");
        assert!(result.unwrap_err().to_string().contains("symlink"));
    }

    #[test]
    fn test_create_secure_dir_all_rejects_insecure_existing_dir() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let insecure = dir.path().join("insecure");
        fs::create_dir(&insecure).unwrap();
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o755)).unwrap();

        let result = create_secure_dir_all(&insecure);
        assert!(
            result.is_err(),
            "must reject existing dir with insecure permissions"
        );
        assert!(result.unwrap_err().to_string().contains("insecure"));
    }

    #[test]
    fn others_may_read_but_not_write_a_directory_for_encrypted_files() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        let target = store.join("fido2");
        create_dir_all_for_encrypted(&target).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&store), mode(&target)), (0o700, 0o700));

        for (of_store, of_target, refused) in [
            (0o755, 0o755, vec![]),
            (0o700, 0o750, vec![]),
            (0o700, 0o775, vec![&target]),
            (0o777, 0o755, vec![&store]),
            (0o775, 0o775, vec![&store, &target]),
        ] {
            fs::set_permissions(&store, fs::Permissions::from_mode(of_store)).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(of_target)).unwrap();
            let case = format!("{of_store:o} {of_target:o}");
            let result = create_dir_all_for_encrypted(&target);
            assert_eq!(result.is_ok(), refused.is_empty(), "{case}");
            assert_eq!(
                dirs_others_can_write(&target).iter().collect::<Vec<_>>(),
                refused
            );
            assert_eq!(mode(&target), of_target, "not changed");
        }
    }

    #[test]
    fn test_create_secure_dir_all_rejects_concurrent_symlink_replacement() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let real_a = dir.path().join("real_a");
        let real_b = dir.path().join("real_b");
        fs::create_dir(&real_a).unwrap();
        fs::set_permissions(&real_a, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&real_b).unwrap();
        fs::set_permissions(&real_b, fs::Permissions::from_mode(0o700)).unwrap();

        let target = dir.path().join("target");
        symlink(&real_b, &target).unwrap();

        let result = create_secure_dir_all(&target);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("symlink"));
    }

    #[test]
    fn test_atomic_write_in_dir() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        atomic_write_in_dir(dir.path(), "test.bin", b"credential data")
            .expect("atomic write should succeed");

        let contents = fs::read(dir.path().join("test.bin")).unwrap();
        assert_eq!(contents, b"credential data");

        let meta = fs::metadata(dir.path().join("test.bin")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn test_atomic_write_overwrites_existing() {
        let dir = tempdir().expect("Failed to create temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        atomic_write_in_dir(dir.path(), "test.bin", b"first").unwrap();
        atomic_write_in_dir(dir.path(), "test.bin", b"second").unwrap();

        let contents = fs::read(dir.path().join("test.bin")).unwrap();
        assert_eq!(contents, b"second");
    }

    #[test]
    fn test_open_dir_fd_rejects_symlink() {
        let dir = tempdir().expect("Failed to create temp dir");
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();

        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();

        let result = open_dir_fd(&link);
        assert!(result.is_err());
    }

    #[test]
    fn test_open_dir_fd_rejects_insecure() {
        let dir = tempdir().expect("Failed to create temp dir");
        let insecure = dir.path().join("insecure");
        fs::create_dir(&insecure).unwrap();
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o755)).unwrap();

        let result = open_dir_fd(&insecure);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("insecure"));
    }

    #[test]
    fn a_failed_directory_sync_does_not_fail_a_completed_replacement() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.bin");
        atomic_write(&path, b"first").unwrap();

        replace_in_dir(
            &File::open(dir.path()).unwrap(),
            "test.bin",
            b"second",
            |_| Err(io::Error::from_raw_os_error(libc::EIO)),
        )
        .expect("the new file is in place");

        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn atomic_write_accepts_a_readable_directory_and_cleans_up() {
        let dir = tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("test.bin");

        atomic_write(&path, b"data").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // A directory in the way makes the rename fail.
        let blocked = dir.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        atomic_write(&blocked, b"data").unwrap_err();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);

        let leftover = dir.path().join(".tmp.1.00000000.test.bin");
        let other = dir.path().join(".tmp.1.00000000.other.bin");
        fs::write(&leftover, b"").unwrap();
        fs::write(&other, b"").unwrap();
        remove_interrupted_writes_of(&path);
        assert!(!leftover.exists() && other.exists() && path.exists());
    }
}
