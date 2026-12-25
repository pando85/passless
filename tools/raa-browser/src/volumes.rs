//! The slot's volumes: all that a session can write to. Each is a file system of its own in memory
//! with a size, so that a browser fills up nothing but its own slot, and is empty before a session.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use passless_core::slot::VolumeSizes;

const BROWSER: &str = "/browser";
const TMP: &str = "/tmp";
const SHM: &str = "/dev/shm";
/// POSIX message queues are files here. The containers of a pod can share it, and it outlives a
/// session.
const QUEUES: &str = "/dev/mqueue";

/// How long emptying one volume may take.
const EMPTY_WITHIN: Duration = Duration::from_secs(60);

pub struct Volumes {
    pub sizes: VolumeSizes,
    /// Locked for the launcher's life.
    _locks: [File; 3],
}

impl Volumes {
    /// Check that every volume is what it has to be, and empty them.
    pub fn open() -> Result<Self, String> {
        let mounts = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("cannot read the list of mounts: {e}"))?;
        let check = |path: &str| {
            check_mount(&mounts, path)?;
            size_of(path).map_err(|e| format!("cannot read the size of {path}: {e}"))
        };
        let volumes = Self {
            sizes: VolumeSizes {
                browser: check(BROWSER)?,
                tmp: check(TMP)?,
                shm: check(SHM)?,
            },
            _locks: [lock(BROWSER)?, lock(TMP)?, lock(SHM)?],
        };
        volumes.empty()?;
        Ok(volumes)
    }

    /// Remove all that a session left. Nothing of it may run any more.
    pub fn empty(&self) -> Result<(), String> {
        for path in [BROWSER, TMP, SHM] {
            empty_dir(Path::new(path), Instant::now() + EMPTY_WITHIN)
                .map_err(|e| format!("cannot empty {path}: {e}"))?;
        }
        remove_queues(Path::new(QUEUES)).map_err(|e| format!("cannot empty {QUEUES}: {e}"))
    }

    /// The largest file that fits in one of the volumes.
    pub fn largest(&self) -> u64 {
        self.sizes.browser.max(self.sizes.tmp).max(self.sizes.shm)
    }
}

/// Whether `path` is a whole tmpfs with a size of its own, by `/proc/self/mountinfo`. The kernel
/// shows the size there only if somebody set it.
fn check_mount(mounts: &str, path: &str) -> Result<(), String> {
    // ID PARENT MAJOR:MINOR ROOT MOUNTPOINT OPTIONS [FIELD...] - TYPE SOURCE SUPEROPTIONS
    let mount = mounts
        .lines()
        .filter_map(|line| line.split_once(" - "))
        // The last one covers those before.
        .rfind(|(mount, _)| mount.split(' ').nth(4) == Some(path));
    let Some((mount, system)) = mount else {
        return Err(format!(
            "{path} is not a volume: mount a memory volume (tmpfs) with a size there"
        ));
    };
    let mut system = system.split(' ');
    if system.next() != Some("tmpfs") {
        return Err(format!(
            "{path} is not a memory volume: only a tmpfs has a size that a browser cannot pass"
        ));
    }
    if mount.split(' ').nth(3) != Some("/") {
        return Err(format!(
            "{path} is a part of a volume: it needs one of its own, without subPath"
        ));
    }
    if !system
        .nth(1)
        .is_some_and(|options| options.split(',').any(|option| option.starts_with("size=")))
    {
        return Err(format!(
            "{path} has no size limit: set `size=` (compose) or `sizeLimit` (Kubernetes)"
        ));
    }
    Ok(())
}

fn size_of(path: &str) -> io::Result<u64> {
    let path = std::ffi::CString::new(path)?;
    // SAFETY: a zeroed statvfs is valid, and both pointers outlive the call.
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut stat) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat.f_blocks * stat.f_frsize)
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
/// moved up into `root` first, so depth costs neither stack nor descriptors nor long paths.
pub fn empty_dir(root: &Path, deadline: Instant) -> io::Result<()> {
    make_usable(root)?;
    let mut moved = 0u64;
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
            }
            in_time(deadline)?;
        }
        if !found {
            return Ok(());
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
        empty_dir(&root, soon()).unwrap();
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
    fn emptying_ends_at_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a"), "").unwrap();
        fs::write(dir.path().join("b"), "").unwrap();
        let error = empty_dir(dir.path(), Instant::now()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }
}
