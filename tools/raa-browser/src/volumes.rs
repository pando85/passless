//! The slot's volumes: all that a session can write to. Each is a file system of its own in memory
//! with a size, so that a browser fills up nothing but its own slot, and is empty before a session.

use std::fs::{self, File, FileTimes, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::container::TERMINATION_LOG;
use crate::mounts::{self, Mount};

use passless_core::slot::{self, Volume};

/// Where the volumes are.
pub const PATHS: [&str; 3] = [BROWSER, TMP, SHM];
const BROWSER: &str = "/browser";
const TMP: &str = "/tmp";
const SHM: &str = "/dev/shm";
/// POSIX message queues are files here. The containers of a pod can share it, and it outlives a
/// session.
const QUEUES: &str = "/dev/mqueue";

/// What a file takes of the kernel's memory besides its content.
const FILE_COST: u64 = 1024;

/// How long emptying one volume may take.
const EMPTY_WITHIN: Duration = Duration::from_secs(60);

pub struct Volumes {
    pub info: slot::Volumes,
    /// Locked for the launcher's life.
    _locks: [File; 3],
}

impl Volumes {
    /// Check that every volume is what it has to be, and empty them.
    pub fn open() -> Result<Self, String> {
        let mounts = mounts::read()?;
        let check = |path: &str| {
            check_mount(&mounts, path)?;
            volume(path).map_err(|e| format!("cannot read the size of {path}: {e}"))
        };
        let volumes = Self {
            info: slot::Volumes {
                browser: check(BROWSER)?,
                tmp: check(TMP)?,
                shm: check(SHM)?,
            },
            _locks: [lock(BROWSER)?, lock(TMP)?, lock(SHM)?],
        };
        volumes.empty()?;
        Ok(volumes)
    }

    /// Remove all that a session left, and say how many files that were. Nothing of it may run any more.
    pub fn empty(&self) -> Result<u64, String> {
        let mut files = 0;
        for path in PATHS {
            let deadline = Instant::now() + EMPTY_WITHIN;
            files += empty_dir(Path::new(path), deadline)
                .and_then(|files| reset_dir(Path::new(path)).map(|()| files))
                .map_err(|e| format!("cannot empty {path}: {e}"))?;
        }
        remove_queues(Path::new(QUEUES)).map_err(|e| format!("cannot empty {QUEUES}: {e}"))?;
        empty_file(Path::new(TERMINATION_LOG))
            .map_err(|e| format!("cannot empty {TERMINATION_LOG}: {e}"))?;
        Ok(files)
    }

    /// How much a session put into `/browser`, as one question to the kernel. That is all that takes memory:
    /// also deleted files that are still open, and the files themselves, of which each takes about 1 KiB
    /// even if it is empty.
    pub fn browser_used(&self) -> io::Result<u64> {
        let stat = statvfs(BROWSER)?;
        let blocks = stat.f_blocks.saturating_sub(stat.f_bfree);
        let files = stat.f_files.saturating_sub(stat.f_ffree);
        Ok(blocks * stat.f_frsize + files * FILE_COST)
    }

    pub fn total(&self) -> u64 {
        self.info.browser.size + self.info.tmp.size + self.info.shm.size
    }

    /// The largest file that fits in one of the volumes.
    pub fn largest(&self) -> u64 {
        let info = &self.info;
        info.browser.size.max(info.tmp.size).max(info.shm.size)
    }
}

/// Whether `path` is a whole tmpfs with a size of its own. The kernel shows the size only if somebody
/// set it. A size of 0 means none.
fn check_mount(mounts: &[Mount], path: &str) -> Result<(), String> {
    let Some(mount) = mounts.iter().find(|mount| mount.path == Path::new(path)) else {
        return Err(format!(
            "{path} is not a volume: mount a memory volume (tmpfs) with a size there"
        ));
    };
    if mount.kind != "tmpfs" {
        return Err(format!(
            "{path} is not a memory volume: only a tmpfs has a size that a browser cannot pass"
        ));
    }
    if mount.root != "/" {
        return Err(format!(
            "{path} is a part of a volume: it needs one of its own, without subPath"
        ));
    }
    let size = mount.options.iter().find_map(|o| o.strip_prefix("size="));
    if size.is_none_or(|size| size.starts_with('0')) {
        return Err(format!(
            "{path} has no size limit: set `size=` (compose) or `sizeLimit` (Kubernetes)"
        ));
    }
    Ok(())
}

fn volume(path: &str) -> io::Result<Volume> {
    let device = fs::metadata(path)?.dev();
    let stat = statvfs(path)?;
    let size = stat.f_blocks * stat.f_frsize;
    Ok(Volume { size, device })
}

fn statvfs(path: &str) -> io::Result<libc::statvfs> {
    let path = std::ffi::CString::new(path)?;
    // SAFETY: a zeroed statvfs is valid, and both pointers outlive the call.
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        match libc::statvfs(path.as_ptr(), &mut stat) {
            0 => Ok(stat),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Lock a volume, so that two slots with the same one are noticed.
fn lock(path: &str) -> Result<File, String> {
    let dir = File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    // SAFETY: a plain call on an owned descriptor.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "{path} is used by another slot: each needs volumes of its own"
        ));
    }
    Ok(dir)
}

/// Remove everything in `root`, however deep and whatever its modes. Directories inside others are
/// moved up into `root` first, so depth costs neither stack nor descriptors nor long paths. Returns how
/// many files there were.
pub fn empty_dir(root: &Path, deadline: Instant) -> io::Result<u64> {
    make_usable(root)?;
    let mut moved = 0u64;
    let mut files = 0u64;
    loop {
        let mut found = false;
        for entry in fs::read_dir(root)? {
            found = true;
            let path = entry?.path();
            if fs::symlink_metadata(&path)?.is_dir() {
                make_usable(&path)?;
                for inner in fs::read_dir(&path)? {
                    let inner = inner?.path();
                    if fs::symlink_metadata(&inner)?.is_dir() {
                        // The kernel changes `..` in it, for which it has to be writable.
                        make_usable(&inner)?;
                        move_up(&inner, root, &mut moved, deadline)?;
                    } else {
                        fs::remove_file(&inner)?;
                        files += 1;
                    }
                    in_time(deadline)?;
                }
                match fs::remove_dir(&path) {
                    // Listing it while it changed can miss an entry: the next round finds it.
                    Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => {}
                    result => result?,
                }
            } else {
                fs::remove_file(&path)?;
                files += 1;
            }
            in_time(deadline)?;
        }
        if !found {
            return Ok(files);
        }
    }
}

fn in_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(())
}

/// Give the owner of a directory all rights to it, if that is this user.
fn make_usable(dir: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(dir)?;
    // SAFETY: a plain getter.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o700 == 0o700 {
        return Ok(());
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700))
}

/// Move `dir` into `root` under a name that is free.
fn move_up(dir: &Path, root: &Path, moved: &mut u64, deadline: Instant) -> io::Result<()> {
    loop {
        *moved += 1;
        let to: PathBuf = root.join(format!("moved-{moved}"));
        match fs::rename(dir, to) {
            // The session can have made this name.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOTEMPTY | libc::EEXIST | libc::ENOTDIR | libc::EINVAL)
                ) =>
            {
                in_time(deadline)?
            }
            result => return result,
        }
    }
}

/// Give a volume's own directory, which stays when all in it is gone, the same mode and times after each
/// session. Only its owner can have set others.
fn reset_dir(dir: &Path) -> io::Result<()> {
    // SAFETY: a plain getter.
    if fs::symlink_metadata(dir)?.uid() != unsafe { libc::geteuid() } {
        return Ok(());
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    let now = SystemTime::now();
    File::open(dir)?.set_times(FileTimes::new().set_accessed(now).set_modified(now))
}

/// Empty a file that everybody may write to, if there is one.
fn empty_file(path: &Path) -> io::Result<()> {
    // A session can have taken the rights away, if the file belongs to this user.
    // SAFETY: a plain getter.
    if fs::symlink_metadata(path).is_ok_and(|m| m.uid() == unsafe { libc::geteuid() }) {
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
    }
    let opened = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    match opened {
        Ok(_) => Ok(()),
        // What this user cannot write to has nothing of a session.
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Remove this user's message queues. Others belong to other slots.
fn remove_queues(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    // SAFETY: a plain getter.
    let own = unsafe { libc::geteuid() };
    for entry in entries {
        let path = entry?.path();
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.uid() == own => fs::remove_file(&path)?,
            // Another slot's, or it is gone meanwhile.
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::symlink;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn only_a_whole_tmpfs_with_a_size_is_a_volume() {
        let check_mount = |text: &str, path: &str| check_mount(&mounts::parse(text), path);
        let line = |root: &str, system: &str| {
            format!("1 2 0:3 {root} /tmp rw,nosuid master:4 - {system}\n")
        };
        let good = line("/", "tmpfs tmpfs rw,size=65536k,mode=755");
        check_mount(&good, "/tmp").unwrap();
        for (mounts, why) in [
            (String::new(), "is not a volume"),
            (good.replace("/tmp", "/tmp2"), "is not a volume"),
            (line("/", "tmpfs tmpfs rw,nr_inodes=5"), "has no size"),
            (line("/", "tmpfs size=5 rw"), "has no size"),
            (line("/", "tmpfs tmpfs rw,size=0k"), "has no size"),
            (line("/slot-1", "tmpfs tmpfs rw,size=5k"), "is a part of"),
            (
                line("/", "ext4 /dev/sda1 rw,size=5k"),
                "not a memory volume",
            ),
            // The one on top counts.
            (
                good.clone() + &line("/", "ext4 /dev/sda1 rw"),
                "not a memory volume",
            ),
        ] {
            let error = check_mount(&mounts, "/tmp").unwrap_err();
            assert!(error.contains(why), "{error}");
        }
    }

    #[test]
    fn a_directory_is_emptied_whatever_is_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "stays").unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        // Names that are used for moving, as a file and as a directory with something in it.
        fs::write(root.join("moved-1"), "").unwrap();
        fs::create_dir_all(root.join("moved-2/x")).unwrap();
        fs::write(root.join("moved-2/x/y"), "").unwrap();
        fs::write(root.join("moved-2/z"), "").unwrap();
        symlink(&outside, root.join("link")).unwrap();
        symlink(dir.path(), root.join("moved-2/link")).unwrap();
        fs::create_dir_all(root.join("locked/a/b")).unwrap();
        for locked in ["locked/a/b", "locked/a", "locked"] {
            fs::set_permissions(root.join(locked), Permissions::from_mode(0o0)).unwrap();
        }
        fs::set_permissions(&root, Permissions::from_mode(0o0)).unwrap();
        assert_eq!(empty_dir(&root, soon()).unwrap(), 5);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        assert_eq!(fs::read_to_string(&outside).unwrap(), "stays");
    }

    #[test]
    fn a_very_deep_directory_is_emptied() {
        let dir = tempfile::tempdir().unwrap();
        // Each step puts the tree so far into a new directory: no path gets long.
        let (tree, next) = (dir.path().join("tree"), dir.path().join("next"));
        fs::create_dir(&tree).unwrap();
        for _ in 0..20_000 {
            fs::create_dir(&next).unwrap();
            fs::rename(&tree, next.join("tree")).unwrap();
            fs::rename(&next, &tree).unwrap();
        }
        empty_dir(dir.path(), soon()).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_directory_of_a_volume_tells_nothing_of_a_session() {
        let dir = tempfile::tempdir().unwrap();
        let old = FileTimes::new().set_modified(SystemTime::UNIX_EPOCH);
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        File::open(dir.path()).unwrap().set_times(old).unwrap();
        reset_dir(dir.path()).unwrap();
        let metadata = fs::metadata(dir.path()).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        assert!(metadata.modified().unwrap().elapsed().unwrap() < Duration::from_secs(60));
    }

    #[test]
    fn a_file_is_emptied_whatever_its_mode() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), "left").unwrap();
        fs::set_permissions(file.path(), Permissions::from_mode(0o400)).unwrap();
        empty_file(file.path()).unwrap();
        assert_eq!(fs::metadata(file.path()).unwrap().len(), 0);
        // Root's, and none at all.
        empty_file(Path::new("/etc/passwd")).unwrap();
        empty_file(Path::new("/no/such/file")).unwrap();
        assert!(fs::metadata("/etc/passwd").unwrap().len() > 0);
    }

    #[test]
    fn emptying_ends_at_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a"), "").unwrap();
        fs::write(dir.path().join("b"), "").unwrap();
        let error = empty_dir(dir.path(), Instant::now()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }
}
