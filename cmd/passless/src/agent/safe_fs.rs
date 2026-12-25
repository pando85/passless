//! Pinned directory handles for the daemon's writes into lease and runtime directories.
//!
//! A root daemon writes into directories whose ancestors may belong to a browser user (the
//! browser runtime root must be owned by that user). A path-based `open`, `chown` or
//! `create_dir_all` would follow a symlink that user planted at any component, and let them make
//! root truncate, write or chown an arbitrary file (security review H1). Every daemon write
//! therefore goes through a [`Dir`]:
//!
//! - a directory is reached component by component with `openat(O_DIRECTORY | O_NOFOLLOW)`, so no
//!   symlink is followed anywhere, and is then used through its descriptor, which a later rename or
//!   symlink swap of its path cannot redirect;
//! - a directory the daemon creates is `mkdirat` + `openat(O_NOFOLLOW)` + `fstat`, and must be a
//!   directory owned by the daemon's effective UID (otherwise someone replaced it in between);
//! - a file is created with `openat(O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`: an existing entry,
//!   symlink or not, is refused; a rewrite is `unlinkat` and then a fresh exclusive create;
//! - a file the daemon reads from a browser-owned directory is opened with `O_NOFOLLOW`, must be a
//!   regular file owned by the expected user, and is read up to a bound.
//!
//! Directories the daemon writes into stay owned by the daemon; only the browser profile is handed
//! to the browser user, after the daemon's writes into it and before the browser starts.

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path};
use std::time::{Duration, Instant};

use super::capacity::RESERVED_DESCRIPTORS;

use passless_core::metrics::Volume;

/// How deep a tree is walked to remove it: each level takes a descriptor and a part of the stack, and a
/// browser decides how deep its profile is. Directories below are moved up.
const MAX_REMOVE_DEPTH: usize = 16;
/// How deep the space of a tree is counted, where nothing can be moved. This only protects the daemon,
/// so nothing that is meant to work may get there: Chromium itself needs 7 levels, however deep a site
/// nests its own, but the directories of an extension are as deep as its author made them. Each level
/// takes a descriptor here too, and one more lists the last: about half of those that are kept for
/// administrative requests, so that these still work.
pub const MAX_COUNT_DEPTH: usize = 64;
const _: () = assert!(MAX_COUNT_DEPTH as u64 <= RESERVED_DESCRIPTORS / 2);
/// How many directories below [`MAX_REMOVE_DEPTH`] are removed at most. More than a profile may have files, so
/// only a process that adds them all the time gets there.
const MOST_DEEP: usize = 128 << 10;
/// How long a removal may take. Long enough for a full profile on a slow disk, but not endless: a process
/// that adds files all the time can hold it up.
const REMOVE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long it may take from the first directory that is moved up: then all is looked through again, so
/// added files hold it up the most. Milliseconds are normal, and Chromium's own directories never get there.
const MOVE_UP_TIMEOUT: Duration = Duration::from_secs(5);

/// What a file or directory counts at least: an empty one takes space too.
const SPACE_OF_AN_ENTRY: u64 = 4096;

/// Space on a disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Space {
    pub bytes: u64,
    /// Files and directories.
    pub entries: u64,
}

impl Space {
    /// Add a file or directory that has `blocks` (`st_blocks`).
    pub fn add(&mut self, blocks: u64) {
        self.bytes += (blocks * 512).max(SPACE_OF_AN_ENTRY);
        self.entries += 1;
    }

    pub fn is_over(&self, limit: &Space) -> bool {
        self.bytes > limit.bytes || self.entries > limit.entries
    }
}

/// What [`Dir::space_used`] found.
#[derive(Debug, Default)]
pub struct SpaceUsed {
    pub space: Space,
    /// What the filesystem counts for it, in bytes: without the least that [`Space`] has for each.
    pub on_disk: u64,
    /// Why a part of it could not be read, which does not count.
    pub unread: Option<io::Error>,
    /// It is deeper than [`MAX_COUNT_DEPTH`].
    pub too_deep: bool,
}

impl SpaceUsed {
    /// What is gone before it was read is no error.
    pub fn not_read(&mut self, error: io::Error) {
        if error.kind() != io::ErrorKind::NotFound {
            self.unread.get_or_insert(error);
        }
    }
}

/// An open directory, reached without following symlinks.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
}

/// One [`Dir::remove_tree`].
struct Removal {
    started: Instant,
    timeout: Duration,
    /// How many directories were moved up, and when the first one was.
    moved: Cell<usize>,
    moving_since: Cell<Option<Instant>>,
}

impl Removal {
    fn is_late(&self) -> bool {
        let moving_since = self.moving_since.get();
        self.started.elapsed() >= self.timeout
            || moving_since.is_some_and(|since| since.elapsed() >= MOVE_UP_TIMEOUT)
            || self.moved.get() >= MOST_DEEP
    }
}

/// An open directory that the caller reached safely.
impl From<OwnedFd> for Dir {
    fn from(fd: OwnedFd) -> Self {
        Self { fd }
    }
}

fn cstr(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{name}' is not a single path component"),
        ));
    }
    CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains a NUL byte"))
}

fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: `stat` is plain data; `fd` is a valid descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn open_dir_at(dirfd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated; the result is checked.
    let fd = unsafe {
        libc::openat(
            dirfd,
            name.as_ptr(),
            libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_RDONLY,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor this function owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn effective_uid() -> u32 {
    // SAFETY: no preconditions.
    unsafe { libc::geteuid() }
}

impl Dir {
    /// Open the absolute `path` from `/`, one component at a time, following no symlink.
    pub fn open_path(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not an absolute path", path.display()),
            ));
        }
        let root = CString::new("/").expect("no NUL");
        // SAFETY: a constant path; the result is checked.
        let fd = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_RDONLY,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor this function owns.
        let mut dir = Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        };
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => {
                    let name = CString::new(name.as_bytes()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte")
                    })?;
                    dir = Self {
                        fd: open_dir_at(dir.fd.as_raw_fd(), &name).map_err(|e| {
                            io::Error::new(
                                e.kind(),
                                format!("open {} without following symlinks: {e}", path.display()),
                            )
                        })?,
                    };
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a normalized path", path.display()),
                    ));
                }
            }
        }
        Ok(dir)
    }

    /// Open `path`, an absolute path below `trusted_prefix`, creating what is missing, without
    /// following a symlink anywhere. `trusted_prefix` itself is only opened (it is the system's:
    /// `/tmp`, `/run/user/0`). Every component below it must be a directory owned by the daemon's
    /// effective UID: a missing one is created (mode 0700), a pre-existing one that someone else
    /// owns, or that is a symlink or not a directory, is refused rather than used or chmodded.
    /// The last component is set to exactly `mode`.
    pub fn open_or_create_path(path: &Path, mode: u32, trusted_prefix: &Path) -> io::Result<Self> {
        let relative = path.strip_prefix(trusted_prefix).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is not below {}",
                    path.display(),
                    trusted_prefix.display()
                ),
            )
        })?;
        let owner = effective_uid();
        let mut dir = Self::open_path(trusted_prefix)?;
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a normalized path", path.display()),
                ));
            };
            let name = name.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
            })?;
            let opened = match dir.open_dir(name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    match dir.create_dir_owned_by(name, 0o700, owner) {
                        // Someone else created it meanwhile: it is judged as any existing one.
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => dir.open_dir(name),
                        created => created,
                    }
                }
                opened => opened,
            };
            let next = match opened {
                Ok(existing) => {
                    let st = existing.stat()?;
                    if st.st_uid != owner {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "{} already exists and is owned by uid {}, not by the daemon \
                                 (uid {owner}); refusing to use it",
                                trusted_prefix.join(relative).display(),
                                st.st_uid
                            ),
                        ));
                    }
                    existing
                }
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "open {} below {} without following symlinks: {e}",
                            name,
                            trusted_prefix.display()
                        ),
                    ));
                }
            };
            dir = next;
        }
        dir.chmod(mode)?;
        Ok(dir)
    }

    /// Open the existing subdirectory `name`, not following a symlink.
    pub fn open_dir(&self, name: &str) -> io::Result<Self> {
        Ok(Self {
            fd: open_dir_at(self.fd.as_raw_fd(), &cstr(name)?)?,
        })
    }

    /// Create the subdirectory `name` with `mode` and open it. It must not exist; the opened
    /// directory must be the daemon's (a replacement between `mkdirat` and `openat` is refused).
    pub fn create_dir(&self, name: &str, mode: u32) -> io::Result<Self> {
        self.create_dir_owned_by(name, mode, effective_uid())
    }

    /// [`Dir::create_dir`] with the owner the new directory must have (the daemon's effective UID
    /// outside tests).
    fn create_dir_owned_by(&self, name: &str, mode: u32, owner: u32) -> io::Result<Self> {
        let c_name = cstr(name)?;
        // SAFETY: `c_name` is NUL-terminated; the result is checked.
        if unsafe { libc::mkdirat(self.fd.as_raw_fd(), c_name.as_ptr(), mode as libc::mode_t) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let dir = Self {
            fd: open_dir_at(self.fd.as_raw_fd(), &c_name)?,
        };
        let st = fstat(dir.fd.as_raw_fd())?;
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR || st.st_uid != owner {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{name} was replaced after it was created"),
            ));
        }
        // `mkdirat` applies the umask; set the mode exactly.
        dir.chmod(mode)?;
        Ok(dir)
    }

    /// Create the file `name` (it must not exist; a symlink in its place is refused) with
    /// `mode`, write `contents` and return it, so the caller can `fchown` it.
    pub fn create_file(&self, name: &str, mode: u32, contents: &[u8]) -> io::Result<File> {
        let c_name = cstr(name)?;
        // SAFETY: `c_name` is NUL-terminated; the result is checked.
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor this function owns.
        let mut file = unsafe { File::from_raw_fd(fd) };
        // `openat` applies the umask; set the mode exactly.
        // SAFETY: plain syscall on a descriptor this function owns.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        file.write_all(contents)?;
        Ok(file)
    }

    /// Replace the file `name`: remove whatever entry has that name (never following it), then
    /// create it afresh as [`Dir::create_file`] does.
    pub fn replace_file(&self, name: &str, mode: u32, contents: &[u8]) -> io::Result<File> {
        self.remove_file(name)?;
        self.create_file(name, mode, contents)
    }

    /// Remove the entry `name` if it exists (a symlink is removed itself, never followed).
    pub fn remove_file(&self, name: &str) -> io::Result<()> {
        let c_name = cstr(name)?;
        // SAFETY: `c_name` is NUL-terminated; the result is checked.
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Remove the entry `name` below this directory, recursively when it is a directory, without
    /// following a symlink anywhere (a symlink is unlinked itself) and without leaving the
    /// filesystem of this directory. A missing entry is not an error.
    ///
    /// The tree can have any depth: a directory below [`MAX_REMOVE_DEPTH`] is moved up to `name` first.
    /// What takes longer than [`REMOVE_TIMEOUT`] is an error, and the rest stays.
    pub fn remove_tree(&self, name: &str) -> io::Result<()> {
        self.remove_tree_within(name, REMOVE_TIMEOUT)
    }

    fn remove_tree_within(&self, name: &str, timeout: Duration) -> io::Result<()> {
        let c_name = cstr(name)?;
        let dev = self.stat()?.st_dev;
        let removal = Removal {
            started: Instant::now(),
            timeout,
            moved: Cell::new(0),
            moving_since: Cell::new(None),
        };
        self.remove_entry(&c_name, dev, 0, None, &removal)
    }

    /// `top` is the directory at depth 0 that this entry is in.
    fn remove_entry(
        &self,
        name: &CStr,
        dev: libc::dev_t,
        depth: usize,
        top: Option<&Self>,
        removal: &Removal,
    ) -> io::Result<()> {
        // SAFETY: `stat` is plain data; `name` is NUL-terminated; the result is checked.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                self.fd.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(err)
            };
        }
        let flags = if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            if st.st_dev != dev {
                return Err(io::Error::other(
                    "refusing to remove across a filesystem boundary",
                ));
            }
            if depth >= MAX_REMOVE_DEPTH
                && let Some(top) = top
            {
                return self.move_up(name, top, removal);
            }
            let child = match open_dir_at(self.fd.as_raw_fd(), name) {
                Ok(fd) => Self { fd },
                // Another thread can remove the same leftovers.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
            loop {
                let before = removal.moved.get();
                for entry in child.entry_names(usize::MAX, || !removal.is_late())? {
                    if removal.is_late() {
                        break;
                    }
                    let top = Some(top.unwrap_or(&child));
                    child.remove_entry(&entry, dev, depth + 1, top, removal)?;
                }
                if removal.is_late() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "it took too long to remove all files",
                    ));
                }
                // What was moved up is in the directory at depth 0.
                if depth > 0 || removal.moved.get() == before {
                    break;
                }
            }
            libc::AT_REMOVEDIR
        } else {
            0
        };
        // SAFETY: `name` is NUL-terminated; the result is checked.
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), name.as_ptr(), flags) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Move the directory `name` to `top`, which is looked through again then.
    fn move_up(&self, name: &CStr, top: &Self, removal: &Removal) -> io::Result<()> {
        // Whoever fills the tree must not know the name, and have something there already.
        let to = cstr(&format!("deep-{:032x}", rand::random::<u128>()))?;
        // SAFETY: NUL-terminated names and open directories; the result is checked.
        let renamed = unsafe {
            libc::renameat(
                self.fd.as_raw_fd(),
                name.as_ptr(),
                top.fd.as_raw_fd(),
                to.as_ptr(),
            )
        };
        if renamed != 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(err)
            };
        }
        removal.moved.set(removal.moved.get() + 1);
        if removal.moving_since.get().is_none() {
            removal.moving_since.set(Some(Instant::now()));
        }
        Ok(())
    }

    /// The space that everything below this directory takes, or a part of it that is over `limit`, so
    /// that the time this takes is bounded. It follows no symlink and does not leave the filesystem of
    /// this directory. A tree that is deeper than [`MAX_COUNT_DEPTH`] is `too_deep` and over every
    /// limit: what is below is not counted.
    pub fn space_used(&self, limit: &Space) -> SpaceUsed {
        let mut used = SpaceUsed::default();
        match self.stat() {
            Ok(st) => self.add_space_used(st.st_dev, limit, 0, &mut used),
            Err(e) => used.not_read(e),
        }
        used
    }

    fn add_space_used(&self, dev: libc::dev_t, limit: &Space, depth: usize, used: &mut SpaceUsed) {
        let most = usize::try_from(limit.entries - used.space.entries).unwrap_or(usize::MAX);
        let names = match self.entry_names(most.saturating_add(1), || true) {
            Ok(names) => names,
            Err(e) => return used.not_read(e),
        };
        for name in names {
            // SAFETY: `stat` is plain data; `name` is NUL-terminated; the result is checked.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.fd.as_raw_fd(),
                    name.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                used.not_read(io::Error::last_os_error());
                continue;
            }
            let directory = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
            if directory && st.st_dev != dev {
                continue;
            }
            used.space.add(st.st_blocks as u64);
            used.on_disk += st.st_blocks as u64 * 512;
            if used.space.is_over(limit) {
                return;
            }
            if directory {
                if depth >= MAX_COUNT_DEPTH {
                    used.too_deep = true;
                    used.space.entries = u64::MAX;
                    return;
                }
                match open_dir_at(self.fd.as_raw_fd(), &name) {
                    Ok(fd) => Self { fd }.add_space_used(dev, limit, depth + 1, used),
                    Err(e) => used.not_read(e),
                }
                if used.space.is_over(limit) {
                    return;
                }
            }
        }
    }

    /// What is used of the filesystem of this directory, in bytes.
    pub fn filesystem_used(&self) -> io::Result<u64> {
        Ok(self.filesystem()?.used)
    }

    /// What unprivileged users can still store on the filesystem of this directory, in bytes.
    pub fn filesystem_free(&self) -> io::Result<u64> {
        let st = self.statvfs()?;
        Ok(st.f_bavail * st.f_frsize)
    }

    /// The filesystem of this directory.
    pub fn filesystem(&self) -> io::Result<Volume> {
        let st = self.statvfs()?;
        Ok(Volume {
            used: st.f_blocks.saturating_sub(st.f_bfree) * st.f_frsize,
            size: st.f_blocks * st.f_frsize,
        })
    }

    fn statvfs(&self) -> io::Result<libc::statvfs> {
        // SAFETY: `statvfs` is plain data; the descriptor is this handle's; the result is checked.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(self.fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if st.f_blocks == 0 {
            // A tmpfs with `size=0`.
            return Err(io::Error::other("the filesystem has no size"));
        }
        Ok(st)
    }

    /// The names of the entries of this directory (not `.` and `..`), `most` of them, and only as long as
    /// `go_on` says so.
    fn entry_names(&self, most: usize, go_on: impl Fn() -> bool) -> io::Result<Vec<CString>> {
        // SAFETY: a plain syscall; the result is checked.
        let dup = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a fresh descriptor; `fdopendir` takes it over on success.
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `dup` is still ours when `fdopendir` failed.
            unsafe { libc::close(dup) };
            return Err(err);
        }
        // The duplicate shares the file offset of the original.
        // SAFETY: `dirp` is a valid stream.
        unsafe { libc::rewinddir(dirp) };
        let mut names = Vec::new();
        while names.len() < most && go_on() {
            // SAFETY: `dirp` is a valid stream; the entry is read before the next call.
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated name.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name.to_bytes() != b"." && name.to_bytes() != b".." {
                names.push(name.to_owned());
            }
        }
        // SAFETY: `dirp` is valid and closed once (this also closes `dup`).
        unsafe { libc::closedir(dirp) };
        Ok(names)
    }

    /// Rename `from` to `to` inside this directory.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (cstr(from)?, cstr(to)?);
        let fd = self.fd.as_raw_fd();
        // SAFETY: NUL-terminated names; the result is checked.
        if unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Read the regular file `name`, owned by `owner`, up to `limit` bytes. A symlink, another
    /// file type or another owner (for example a hard link to someone else's file) is refused, so
    /// a file planted in a browser-owned directory cannot make the daemon read anything else.
    pub fn read_owned_file(&self, name: &str, owner: u32, limit: u64) -> io::Result<Vec<u8>> {
        let file = self.open_regular_file(name, &[owner])?;
        let mut contents = Vec::new();
        file.take(limit).read_to_end(&mut contents)?;
        Ok(contents)
    }

    /// Read the regular file `name`, owned by one of `owners`, and refuse (`InvalidData`) a file
    /// longer than `limit` bytes instead of truncating it: for files whose whole content matters.
    /// The same refusals as [`Dir::read_owned_file`]: no symlink, and only a regular file, so a
    /// device such as `/dev/zero` is never read.
    pub fn read_whole_file(&self, name: &str, owners: &[u32], limit: u64) -> io::Result<Vec<u8>> {
        let file = self.open_regular_file(name, owners)?;
        let mut contents = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut contents)?;
        if contents.len() as u64 > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} is longer than {limit} bytes"),
            ));
        }
        Ok(contents)
    }

    /// Open `name` read-only without following a symlink (`ELOOP`) or blocking. The caller checks
    /// the file type, owner and mode with `fstat` on the descriptor.
    pub fn open_nofollow(&self, name: &str) -> io::Result<File> {
        let c_name = cstr(name)?;
        // SAFETY: `c_name` is NUL-terminated; the result is checked.
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor this function owns.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Open `name` read-only without following a symlink or blocking, and check that it is a
    /// regular file owned by one of `owners`.
    fn open_regular_file(&self, name: &str, owners: &[u32]) -> io::Result<File> {
        let file = self.open_nofollow(name)?;
        let st = fstat(file.as_raw_fd())?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || !owners.contains(&st.st_uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{name} is not a regular file owned by uid {owners:?}"),
            ));
        }
        Ok(file)
    }

    /// `fchown` this directory.
    pub fn chown(&self, uid: u32, gid: u32) -> io::Result<()> {
        // SAFETY: plain syscall on a descriptor this handle owns.
        if unsafe { libc::fchown(self.fd.as_raw_fd(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `fchmod` this directory.
    pub fn chmod(&self, mode: u32) -> io::Result<()> {
        // SAFETY: plain syscall on a descriptor this handle owns.
        if unsafe { libc::fchmod(self.fd.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `fsync` this directory.
    pub fn sync(&self) -> io::Result<()> {
        // SAFETY: plain syscall on a descriptor this handle owns.
        if unsafe { libc::fsync(self.fd.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `stat` what each entry of this directory is, or leads to. One that is gone is left out.
    pub fn stat_entries(self) -> io::Result<impl Iterator<Item = libc::stat>> {
        let names = self.entry_names(usize::MAX, || true)?;
        Ok(names.into_iter().filter_map(move |name| {
            // SAFETY: `stat` is plain data; `name` is NUL-terminated; the result is checked.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::fstatat(self.fd.as_raw_fd(), name.as_ptr(), &mut st, 0) };
            (r == 0).then_some(st)
        }))
    }

    /// `fstat` this directory.
    pub fn stat(&self) -> io::Result<libc::stat> {
        fstat(self.fd.as_raw_fd())
    }
}

/// `fchown` a file the daemon created.
pub fn chown_file(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: plain syscall on a descriptor the caller owns.
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A file outside the tree an attacker would like the daemon to clobber.
    fn victim(dir: &Path) -> std::path::PathBuf {
        let victim = dir.join("victim");
        fs::write(&victim, b"precious").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        victim
    }

    fn untouched(victim: &Path) {
        assert_eq!(
            fs::read(victim).unwrap(),
            b"precious",
            "the target is untouched"
        );
        let meta = fs::metadata(victim).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o644, "its mode too");
        assert_eq!(meta.uid(), unsafe { libc::geteuid() }, "and its owner");
    }

    #[test]
    fn the_space_of_a_tree_is_counted_without_following_links() {
        const MIB: u64 = 1 << 20;
        // In memory, where a file takes its space at once.
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let path = tmp.path().canonicalize().unwrap();
        let path_of = |name: &str| path.join(name);
        fs::create_dir_all(path.join("tree/a/b")).unwrap();
        fs::write(path.join("tree/a/b/file"), vec![1; MIB as usize]).unwrap();
        fs::write(path.join("large"), vec![1; 4 * MIB as usize]).unwrap();
        symlink(&path, path.join("tree/a/up")).unwrap();
        symlink(path.join("large"), path.join("tree/link")).unwrap();
        // It takes no space until something is written to it.
        let sparse = File::create(path.join("tree/sparse")).unwrap();
        sparse.set_len(100 * MIB).unwrap();

        const ALL: Space = Space {
            bytes: u64::MAX,
            entries: u64::MAX,
        };
        let space = |path: &str, limit| {
            let used = Dir::open_path(&path_of(path)).unwrap().space_used(&limit);
            assert!(used.unread.is_none(), "{used:?}");
            used.space
        };
        let used = space("tree", ALL);
        assert!((MIB..MIB + MIB / 2).contains(&used.bytes), "{used:?}");
        assert_eq!(used.entries, 6);

        // Enough is enough.
        fs::write(path.join("tree/a/more"), vec![1; MIB as usize]).unwrap();
        let half = Space {
            bytes: MIB / 2,
            ..ALL
        };
        let used = space("tree", half);
        assert!(used.is_over(&half) && used.bytes < 2 * MIB, "{used:?}");

        fs::create_dir(path.join("empty")).unwrap();
        for i in 0..100 {
            File::create(path.join(format!("empty/{i}"))).unwrap();
        }
        let hundred = Space {
            bytes: 100 * SPACE_OF_AN_ENTRY,
            entries: 100,
        };
        assert_eq!(space("empty", ALL), hundred);
        assert!(!hundred.is_over(&hundred));
        let few = Space { entries: 9, ..ALL };
        assert_eq!(space("empty", few).entries, 10);
    }

    #[test]
    fn a_tree_that_is_too_deep_to_count_is_over_the_limit() {
        let limit = Space {
            bytes: 1 << 30,
            entries: 1000,
        };
        for (levels, over) in [(MAX_COUNT_DEPTH, false), (MAX_COUNT_DEPTH + 1, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().canonicalize().unwrap();
            let mut deep = path.clone();
            deep.extend(std::iter::repeat_n("d", levels));
            fs::create_dir_all(&deep).unwrap();
            fs::write(path.join("d").join("file"), b"x").unwrap();
            let used = Dir::open_path(&path).unwrap().space_used(&limit);
            assert!(used.unread.is_none());
            assert_eq!(used.space.is_over(&limit), over, "{levels} levels");
            assert_eq!(used.too_deep, over);
        }
    }

    /// `levels` directories in each other below `path`, with a file in every hundredth.
    pub(crate) fn nest(path: &Path, levels: usize) {
        let mut dir = Dir::open_path(&path.canonicalize().unwrap()).unwrap();
        for level in 0..levels {
            if level % 100 == 0 {
                dir.create_file("file", 0o600, b"x").unwrap();
            }
            dir = dir.create_dir("d", 0o700).unwrap();
        }
    }

    /// How long the removal of a tree of `levels` takes while others add files at its top.
    fn removed_while_files_are_added(levels: usize, timeout: Duration) -> Duration {
        // In memory: there the files get more the fastest.
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let tree = tmp.path().join("tree");
        fs::create_dir(&tree).unwrap();
        nest(&tree, levels);
        let end = AtomicBool::new(false);
        let parent = Dir::open_path(&tmp.path().canonicalize().unwrap()).unwrap();
        let took = std::thread::scope(|scope| {
            for i in 0..4 {
                let (tree, end) = (&tree, &end);
                scope.spawn(move || {
                    for n in 0.. {
                        if end.load(Ordering::Relaxed) {
                            break;
                        }
                        // There is no directory any more once it is removed.
                        let _ = File::create(tree.join(format!("{i}-{n}")));
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(200));
            let started = Instant::now();
            let _ = parent.remove_tree_within("tree", timeout);
            let took = started.elapsed();
            end.store(true, Ordering::Relaxed);
            took
        });
        parent.remove_tree("tree").unwrap();
        assert!(!tree.exists());
        took
    }

    #[test]
    fn a_process_that_adds_files_does_not_hold_up_a_removal() {
        let deep = removed_while_files_are_added(60, REMOVE_TIMEOUT);
        assert!(deep < 2 * MOVE_UP_TIMEOUT, "{deep:?}");
        let flat = removed_while_files_are_added(1, Duration::from_secs(1));
        assert!(flat < Duration::from_secs(5), "{flat:?}");
    }

    #[test]
    fn one_of_two_threads_finishes_the_removal_of_a_tree() {
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let path = tmp.path().canonicalize().unwrap();
        for _ in 0..100 {
            fs::create_dir(path.join("tree")).unwrap();
            nest(&path.join("tree"), 300);
            let remove = || Dir::open_path(&path).unwrap().remove_tree("tree");
            std::thread::scope(|scope| {
                let other = scope.spawn(remove);
                let (this, other) = (remove(), other.join().unwrap());
                // One may find what the other just moved up, and leaves the rest to it.
                assert!(this.is_ok() || other.is_ok(), "{this:?}, {other:?}");
            });
            assert!(!path.join("tree").exists());
        }
    }

    /// Nothing is moved up here, so nobody finds a directory that is not empty.
    #[test]
    fn two_threads_that_remove_the_same_files_do_not_fail() {
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let path = tmp.path().canonicalize().unwrap();
        for _ in 0..50 {
            for branch in 0..200 {
                fs::create_dir_all(path.join(format!("tree/{branch}/below"))).unwrap();
            }
            let remove = || Dir::open_path(&path).unwrap().remove_tree("tree");
            std::thread::scope(|scope| {
                let other = scope.spawn(remove);
                remove().unwrap();
                other.join().unwrap().unwrap();
            });
            assert!(!path.join("tree").exists());
        }
    }

    #[test]
    fn a_removal_that_takes_too_long_leaves_the_rest_for_another_one() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap();
        fs::create_dir_all(path.join("tree/a")).unwrap();
        fs::write(path.join("tree/a/file"), b"x").unwrap();
        let parent = Dir::open_path(&path).unwrap();
        let late = parent.remove_tree_within("tree", Duration::ZERO);
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(path.join("tree/a/file").exists());
        parent.remove_tree("tree").unwrap();
        assert!(!path.join("tree").exists());
    }

    #[test]
    fn a_tree_of_any_depth_is_removed_with_few_descriptors_and_a_small_stack() {
        // In memory: that many directories take long on a disk.
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let tree = tmp.path().join("tree");
        fs::create_dir(&tree).unwrap();
        // Two of them, and more than fit into the stack of a thread with one call for each.
        for branch in ["a", "b"] {
            fs::create_dir(tree.join(branch)).unwrap();
            nest(&tree.join(branch), 20_000);
        }
        let dir = Dir::open_path(&tmp.path().canonicalize().unwrap()).unwrap();
        let removed = std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(move || dir.remove_tree("tree"));
        removed.unwrap().join().unwrap().unwrap();
        assert!(!tree.exists());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_symlink_at_the_leaf_is_refused_and_its_target_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = victim(tmp.path());
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        symlink(&victim, root.join("Preferences")).unwrap();
        let dir = Dir::open_path(&root).unwrap();
        let err = dir.create_file("Preferences", 0o600, b"x").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST), "{err}");
        untouched(&victim);
        let before = fs::metadata(&victim).unwrap();

        // A rewrite removes the symlink itself and creates a fresh file in its place.
        dir.replace_file("Preferences", 0o600, b"fresh").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert_eq!(fs::metadata(&victim).unwrap().ino(), before.ino());
        let meta = fs::symlink_metadata(root.join("Preferences")).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Reading follows no symlink either.
        symlink(&victim, root.join("DevToolsActivePort")).unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(dir.read_owned_file("DevToolsActivePort", uid, 64).is_err());
    }

    #[test]
    fn a_symlink_at_an_intermediate_component_is_refused_and_its_target_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = victim(tmp.path());
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        // `profile` is a symlink to a directory the attacker chose.
        symlink(&elsewhere, root.join("profile")).unwrap();
        let err = Dir::open_path(&root.join("profile")).unwrap_err();
        assert!(
            err.to_string().contains("without following symlinks"),
            "{err}"
        );
        let dir = Dir::open_path(&root).unwrap();
        assert!(dir.open_dir("profile").is_err());
        assert!(dir.create_dir("profile", 0o700).is_err(), "exists");
        assert_eq!(
            fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "nothing written there"
        );
        untouched(&victim);

        // A swap after the directory was opened does not redirect writes through its handle.
        let real = dir.create_dir("lease", 0o700).unwrap();
        fs::rename(root.join("lease"), root.join("moved")).unwrap();
        symlink(&elsewhere, root.join("lease")).unwrap();
        real.create_file("cdp-endpoint", 0o600, b"ws://x").unwrap();
        assert!(root.join("moved").join("cdp-endpoint").is_file());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    #[test]
    fn a_symlink_in_the_middle_of_a_multi_component_path_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(elsewhere.join("sub")).unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        // `root/profile` is a symlink, and the path goes through it to `sub`, a real directory
        // there: a path-based open would succeed, `open_path` refuses at `profile`.
        symlink(&elsewhere, root.join("profile")).unwrap();
        let err = Dir::open_path(&root.join("profile").join("sub")).unwrap_err();
        assert!(
            err.to_string().contains("without following symlinks"),
            "{err}"
        );
        // The same path with a real `profile` opens.
        fs::remove_file(root.join("profile")).unwrap();
        fs::create_dir_all(root.join("profile").join("sub")).unwrap();
        Dir::open_path(&root.join("profile").join("sub")).unwrap();
    }

    #[test]
    fn open_or_create_path_creates_owned_directories_and_refuses_strangers_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let trusted = tmp.path();
        let uid = unsafe { libc::geteuid() };

        // Missing components are created, 0700, and the last one gets the exact mode.
        let leaf = trusted.join("base").join("agent").join("sign");
        let dir = Dir::open_or_create_path(&leaf, 0o700, trusted).unwrap();
        assert_eq!(dir.stat().unwrap().st_uid, uid);
        assert_eq!(
            fs::metadata(&leaf).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Idempotent; the mode is re-applied to a pre-existing directory the daemon owns.
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o755)).unwrap();
        Dir::open_or_create_path(&leaf, 0o700, trusted).unwrap();
        assert_eq!(
            fs::metadata(&leaf).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // A symlink at any owned component is refused, and nothing is written through it.
        let elsewhere = trusted.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&elsewhere, trusted.join("linked")).unwrap();
        assert!(Dir::open_or_create_path(&trusted.join("linked"), 0o700, trusted).is_err());
        let through = trusted.join("linked").join("agent").join("sign");
        assert!(Dir::open_or_create_path(&through, 0o700, trusted).is_err());
        symlink(&elsewhere, trusted.join("base").join("agent").join("link")).unwrap();
        let below = trusted.join("base").join("agent").join("link").join("sign");
        assert!(Dir::open_or_create_path(&below, 0o700, trusted).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        assert_eq!(
            fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777,
            0o755,
            "the symlink target was not chmodded"
        );

        // A file in the way is refused; a path outside the trusted prefix is too.
        fs::write(trusted.join("file"), b"x").unwrap();
        assert!(Dir::open_or_create_path(&trusted.join("file"), 0o700, trusted).is_err());
        assert!(Dir::open_or_create_path(Path::new("/tmp/x"), 0o700, trusted).is_err());
    }

    #[test]
    fn open_or_create_path_can_create_the_same_path_at_the_same_time() {
        for _ in 0..50 {
            let tmp = tempfile::tempdir().unwrap();
            let trusted = fs::canonicalize(tmp.path()).unwrap();
            let start = std::sync::Barrier::new(8);
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        start.wait();
                        Dir::open_or_create_path(&trusted.join("a/b"), 0o700, &trusted).unwrap();
                    });
                }
            });
        }
    }

    /// A pre-existing directory owned by another user is refused, not used. Needs a second UID
    /// that owns a directory the test can open: `/` is root's, so this runs for a non-root user.
    #[test]
    fn open_or_create_path_refuses_a_pre_existing_directory_of_another_owner() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // `/proc` and `/sys` are root-owned directories every user can open.
        let err = Dir::open_or_create_path(Path::new("/proc/sys"), 0o700, Path::new("/proc"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("not by the daemon"), "{err}");
    }

    #[test]
    fn create_dir_refuses_a_directory_the_daemon_does_not_own() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let uid = unsafe { libc::geteuid() };
        // As if another user had swapped the directory between `mkdirat` and `openat`.
        let err = dir
            .create_dir_owned_by("swapped", 0o700, uid.wrapping_add(1))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("replaced"), "{err}");
        // The real owner passes, and an existing entry is still refused.
        dir.create_dir_owned_by("mine", 0o700, uid).unwrap();
        assert!(dir.create_dir("mine", 0o700).is_err());
    }

    #[test]
    fn whole_file_reads_refuse_devices_symlinks_oversize_and_strangers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let uid = unsafe { libc::geteuid() };
        fs::write(tmp.path().join("ok"), b"12345").unwrap();
        assert_eq!(dir.read_whole_file("ok", &[uid], 5).unwrap(), b"12345");
        let err = dir.read_whole_file("ok", &[uid], 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(
            dir.read_whole_file("ok", &[uid.wrapping_add(1)], 64)
                .is_err()
        );
        assert!(
            dir.read_whole_file("ok", &[uid.wrapping_add(1), uid], 64)
                .is_ok()
        );
        // A planted symlink to an endless device is refused, never read.
        symlink("/dev/zero", tmp.path().join("zero")).unwrap();
        assert!(dir.read_whole_file("zero", &[uid], u64::MAX).is_err());
        // So is a FIFO nobody writes to (it would block a plain read).
        let fifo = std::ffi::CString::new(tmp.path().join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(dir.read_whole_file("fifo", &[uid], 64).is_err());
    }

    #[test]
    fn remove_tree_removes_a_tree_and_never_follows_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = victim(tmp.path());
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("keep"), b"keep").unwrap();
        let tree = tmp.path().join("tree");
        fs::create_dir_all(tree.join("a").join("b")).unwrap();
        fs::write(tree.join("a").join("b").join("f"), b"x").unwrap();
        fs::write(tree.join("top"), b"x").unwrap();
        // A symlink to a directory and to a file: removed as links, targets untouched.
        symlink(&elsewhere, tree.join("a").join("dirlink")).unwrap();
        symlink(&victim, tree.join("filelink")).unwrap();
        fs::create_dir(tree.join("sibling")).unwrap();
        fs::write(tree.join("sibling").join("f"), b"x").unwrap();

        let dir = Dir::open_path(tmp.path()).unwrap();
        dir.remove_tree("tree").unwrap();
        assert!(!tree.exists());
        assert_eq!(fs::read(elsewhere.join("keep")).unwrap(), b"keep");
        untouched(&victim);

        // Missing is fine; a symlink or file at the name is unlinked itself; bad names refused.
        dir.remove_tree("tree").unwrap();
        symlink(&elsewhere, tmp.path().join("link")).unwrap();
        dir.remove_tree("link").unwrap();
        assert!(fs::symlink_metadata(tmp.path().join("link")).is_err());
        assert!(elsewhere.join("keep").exists());
        assert!(dir.remove_tree("../x").is_err());
    }

    #[test]
    fn created_directories_and_files_get_the_exact_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let sub = dir.create_dir("sub", 0o710).unwrap();
        assert_eq!(
            fs::metadata(tmp.path().join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o710
        );
        let file = sub.create_file("f", 0o644, b"data").unwrap();
        drop(file);
        assert_eq!(
            fs::metadata(tmp.path().join("sub/f"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(sub.create_file("f", 0o644, b"again").is_err(), "exclusive");
        let uid = unsafe { libc::geteuid() };
        assert_eq!(sub.read_owned_file("f", uid, 2).unwrap(), b"da");
        assert!(
            sub.read_owned_file("f", uid.wrapping_add(1), 64).is_err(),
            "another owner is refused"
        );
        for bad in ["", ".", "..", "a/b"] {
            assert!(sub.create_file(bad, 0o600, b"").is_err(), "{bad:?}");
        }
        assert!(Dir::open_path(Path::new("relative")).is_err());
    }
}
