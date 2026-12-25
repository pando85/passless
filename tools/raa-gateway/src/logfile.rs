//! A log file that is rotated by size: `audit.jsonl` becomes `audit.jsonl.1`, which becomes
//! `audit.jsonl.2`, and so on; the oldest of [`KEEP`] is replaced.
//!
//! - Before a file is replaced, a line about it is written, so that nothing goes silently.
//! - Each line is one append to a file. Another process may append to the same file and rotate it: the
//!   one that holds the file's lock rotates, the others find that the path has another file and go on
//!   there.
//! - A rotation that was interrupted leaves a number free. The next one fills it, and so replaces nothing.
//! - When rotation fails, lines go on to the file in use.

use std::ffi::OsString;
use std::fs::{File, Metadata, OpenOptions, Permissions, TryLockError};
use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Rotated files kept besides the one in use.
pub const KEEP: usize = 3;
/// How long to wait after a rotation that failed.
const RETRY: Duration = Duration::from_secs(600);
/// How long another process may hold the lock before that is an error: a rotation takes no time.
const LOCK_PATIENCE: Duration = Duration::from_secs(60);

pub struct LogFile {
    path: PathBuf,
    file: File,
    /// 0: not rotated.
    max_bytes: u64,
    /// A symbolic link or a device, such as `/dev/stderr`, is only written to.
    regular: bool,
    /// The file ends in the middle of a line.
    torn: bool,
    retry_at: Option<Instant>,
    /// Since when another process holds the lock.
    locked_since: Option<Instant>,
}

impl LogFile {
    /// Append to `path`, created with mode 0600 if missing. Rotate it before it gets larger than
    /// `max_bytes`, unless that is 0.
    pub fn open(path: &Path, max_bytes: u64) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        let regular = path.symlink_metadata()?.is_file();
        Ok(Self::new(path, file, regular, max_bytes))
    }

    fn new(path: &Path, file: File, regular: bool, max_bytes: u64) -> Self {
        Self {
            path: path.to_path_buf(),
            file,
            max_bytes,
            regular,
            torn: regular && ends_in_a_line(path).unwrap_or(false),
            retry_at: None,
            locked_since: None,
        }
    }

    pub fn set_max_bytes(&mut self, max_bytes: u64) {
        self.max_bytes = max_bytes;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append `line`, which ends with a newline. If the oldest file has to go for it, first append
    /// what `farewell` says about that file.
    pub fn append(
        &mut self,
        line: &[u8],
        farewell: &mut dyn FnMut(&Path) -> Vec<u8>,
    ) -> Result<()> {
        if self.max_bytes > 0
            && self.regular
            && self.retry_at.is_none_or(|at| Instant::now() >= at)
            && let Err(e) = self.make_room(line.len() as u64, farewell)
        {
            log::error!(
                "cannot rotate {}, which goes on growing: {e}",
                self.path.display()
            );
            self.retry_at = Some(Instant::now() + RETRY);
        }
        self.write_line(line)
    }

    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let before = self.file.metadata()?.len();
        let result = if self.torn {
            self.file.write_all(&[b"\n", line].concat())
        } else {
            self.file.write_all(line)
        };
        // A full disk can take a part of a line: the next one must not continue it.
        self.torn = result.is_err() && (self.torn || self.file.metadata()?.len() != before);
        result
    }

    fn make_room(&mut self, line: u64, farewell: &mut dyn FnMut(&Path) -> Vec<u8>) -> Result<()> {
        if !self.is_current()? {
            return self.reopen();
        }
        let size = self.file.metadata()?.len();
        if size == 0 || size + line <= self.max_bytes {
            return Ok(());
        }
        self.rotate(farewell)
    }

    fn rotate(&mut self, farewell: &mut dyn FnMut(&Path) -> Vec<u8>) -> Result<()> {
        match self.file.try_lock() {
            Ok(()) => self.locked_since = None,
            // Another process rotates it now, or one that this one is starting still shares the lock.
            Err(TryLockError::WouldBlock) => {
                let since = *self.locked_since.get_or_insert_with(Instant::now);
                return if since.elapsed() < LOCK_PATIENCE {
                    Ok(())
                } else {
                    Err(Error::other("another process holds its lock"))
                };
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }
        // What could not be written into the file that is rotated.
        let mut unsaid = None;
        // It may have been rotated just before the lock.
        let rotated = self.is_current().and_then(|current| match current {
            true => {
                // In the file that is rotated now, which gets a little larger than the limit.
                if let Some(oldest) = replaced(&self.path) {
                    let line = farewell(&oldest);
                    unsaid = self.write_line(&line).is_err().then_some(line);
                }
                shift(&self.path)
            }
            false => Ok(()),
        });
        // Closing the old file unlocks it.
        rotated.and_then(|()| self.reopen()).inspect_err(|_| {
            let _ = self.file.unlock();
        })?;
        // On a full disk there is space now.
        if let Some(line) = unsaid
            && let Err(e) = self.write_line(&line)
        {
            log::error!(
                "lines of {} were deleted, and the line about it could not be written: {e}: {}",
                self.path.display(),
                String::from_utf8_lossy(&line)
            );
        }
        Ok(())
    }

    /// Whether the path still has the file in use.
    fn is_current(&self) -> Result<bool> {
        let used = self.file.metadata()?;
        match self.path.symlink_metadata() {
            Ok(found) => Ok((found.dev(), found.ino()) == (used.dev(), used.ino())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Go on in the file that the path has now, or a new one. Only in a regular file: whoever may write to
    /// the directory could otherwise lead the lines elsewhere with a link, or block them with a pipe.
    fn reopen(&mut self) -> Result<()> {
        let old = self.file.metadata()?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)?;
        let new = file.metadata()?;
        if !new.is_file() {
            return Err(Error::other("it is not a regular file any more"));
        }
        if new.len() == 0
            && let Err(e) = copy_access(&old, &file)
        {
            log::warn!(
                "{} is readable by its owner only, unlike the file before it: {e}",
                self.path.display()
            );
        }
        *self = Self::new(&self.path, file, true, self.max_bytes);
        Ok(())
    }
}

/// Give `new` the group and mode of the file before it, which the operator may have changed so that
/// others can read the log.
fn copy_access(old: &Metadata, new: &File) -> Result<()> {
    if new.metadata()?.gid() != old.gid() {
        fchown(new, None, Some(old.gid()))?;
    }
    new.set_permissions(Permissions::from_mode(old.mode() & 0o777))
}

fn ends_in_a_line(path: &Path) -> Result<bool> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    let mut last = [0];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last)?;
    Ok(last != *b"\n")
}

/// `path` with the number of a rotated file; 0 is the one in use.
fn numbered(path: &Path, number: usize) -> PathBuf {
    if number == 0 {
        return path.to_path_buf();
    }
    let mut name = OsString::from(path);
    name.push(format!(".{number}"));
    name.into()
}

/// The number that the next rotation fills.
fn next_number(path: &Path) -> usize {
    let mut free = 1;
    while free < KEEP && numbered(path, free).symlink_metadata().is_ok() {
        free += 1;
    }
    free
}

/// The file that the next rotation replaces.
fn replaced(path: &Path) -> Option<PathBuf> {
    let oldest = numbered(path, next_number(path));
    oldest
        .symlink_metadata()
        .is_ok_and(|found| found.is_file())
        .then_some(oldest)
}

/// The file in use and the rotated ones, newest first.
pub fn files(path: &Path) -> impl Iterator<Item = PathBuf> {
    (0..=KEEP).map(|number| numbered(path, number))
}

/// Free `path`. Oldest first, so that an interruption loses nothing.
fn shift(path: &Path) -> Result<()> {
    let free = next_number(path);
    for number in (0..free).rev() {
        std::fs::rename(numbered(path, number), numbered(path, number + 1))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;

    fn silent(_: &Path) -> Vec<u8> {
        Vec::new()
    }

    fn read(path: &Path, number: usize) -> String {
        std::fs::read_to_string(numbered(path, number)).unwrap_or_default()
    }

    #[test]
    fn keeps_three_rotated_files_of_whole_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = LogFile::open(&path, 10).unwrap();
        for n in 0..11 {
            log.append(format!("{n:03}\n").as_bytes(), &mut silent)
                .unwrap();
        }
        // Two lines of four bytes fit in ten.
        assert_eq!(read(&path, 0), "010\n");
        assert_eq!(read(&path, 1), "008\n009\n");
        assert_eq!(read(&path, 2), "006\n007\n");
        assert_eq!(read(&path, 3), "004\n005\n");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), KEEP + 1);
        for number in 0..=KEEP {
            let mode = numbered(&path, number).metadata().unwrap().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A line that does not fit in any file has one of its own.
        log.append(b"longer than ten bytes\n", &mut silent).unwrap();
        log.append(b"011\n", &mut silent).unwrap();
        assert_eq!(read(&path, 1), "longer than ten bytes\n");
        assert_eq!(read(&path, 0), "011\n");
    }

    #[test]
    fn a_line_says_which_file_goes_before_it_goes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = LogFile::open(&path, 4).unwrap();
        let mut asked = Vec::new();
        for n in 0..6 {
            log.append(format!("{n:03}\n").as_bytes(), &mut |oldest| {
                let content = std::fs::read_to_string(oldest).unwrap();
                asked.push((oldest.to_path_buf(), content.clone()));
                format!("bye {content}").into_bytes()
            })
            .unwrap();
        }
        let oldest = numbered(&path, KEEP);
        assert_eq!(
            asked,
            [(oldest.clone(), "000\n".into()), (oldest, "001\n".into())]
        );
        assert_eq!(read(&path, 0), "005\n");
        assert_eq!(read(&path, 1), "004\nbye 001\n");
        assert_eq!(read(&path, 2), "003\nbye 000\n");
        assert_eq!(read(&path, 3), "002\n");
    }

    #[test]
    fn a_restart_goes_on_and_0_turns_rotation_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        for _ in 0..3 {
            LogFile::open(&path, 8)
                .unwrap()
                .append(b"abc\n", &mut silent)
                .unwrap();
        }
        assert_eq!(
            (read(&path, 0), read(&path, 1)),
            ("abc\n".into(), "abc\nabc\n".into())
        );
        let mut log = LogFile::open(&path, 0).unwrap();
        for _ in 0..10 {
            log.append(b"abc\n", &mut silent).unwrap();
        }
        assert_eq!(read(&path, 0).len(), 11 * 4);
    }

    /// Several writers, half of them with a file handle of their own, as in another process.
    #[test]
    fn writers_lose_no_line_while_the_file_is_rotated() {
        const WRITERS: usize = 8;
        const LINES: usize = 500;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        // So that everything fits in the files that are kept.
        let max = (WRITERS * LINES * 8 * 2 / 5) as u64;
        let logs = [(); 2].map(|()| Mutex::new(LogFile::open(&path, max).unwrap()));
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let log = &logs[writer % 2];
                scope.spawn(move || {
                    for line in 0..LINES {
                        let line = format!("{writer:03}{line:04}\n");
                        log.lock()
                            .unwrap()
                            .append(line.as_bytes(), &mut silent)
                            .unwrap();
                    }
                });
            }
        });
        assert!(!read(&path, 2).is_empty(), "rotated twice");
        let text: String = (0..=KEEP).map(|number| read(&path, number)).collect();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort_unstable();
        let expected: Vec<String> = (0..WRITERS)
            .flat_map(|writer| (0..LINES).map(move |line| format!("{writer:03}{line:04}")))
            .collect();
        assert_eq!(lines, expected);
    }

    #[test]
    fn a_file_that_another_process_rotated_is_not_rotated_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let [mut one, mut other] = [(); 2].map(|()| LogFile::open(&path, 4).unwrap());
        one.append(b"abc\n", &mut silent).unwrap();
        one.append(b"def\n", &mut silent).unwrap();
        // A process that another test starts just now shares the lock of the file that `one` has closed, until its
        // exec.
        other.file.lock().unwrap();
        other.file.unlock().unwrap();
        // It found the file full just before that.
        other.rotate(&mut silent).unwrap();
        assert_eq!(
            (read(&path, 0), read(&path, 1)),
            ("def\n".into(), "abc\n".into())
        );
        assert!(other.is_current().unwrap());
    }

    #[test]
    fn a_restart_in_the_middle_of_a_rotation_loses_nothing() {
        // The numbers in use when the process ended: after no rename, after one, two, three and all.
        for files in [
            &[0, 1, 2][..],
            &[0, 1, 3],
            &[0, 2, 3],
            &[1, 2, 3],
            &[0, 1],
            &[0, 2],
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.jsonl");
            for number in files {
                std::fs::write(numbered(&path, *number), format!("old {number}\n")).unwrap();
            }
            let mut log = LogFile::open(&path, 6).unwrap();
            log.append(b"new\n", &mut silent).unwrap();
            assert_eq!(read(&path, 0), "new\n", "{files:?}");
            let kept: String = (1..=KEEP).map(|number| read(&path, number)).collect();
            let expected: String = files.iter().map(|n| format!("old {n}\n")).collect();
            assert_eq!(kept, expected, "{files:?}");
        }
    }

    #[test]
    fn goes_on_in_the_same_file_when_it_cannot_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        // Directories with something in them cannot be replaced.
        for number in 1..=KEEP {
            std::fs::create_dir_all(numbered(&path, number).join("x")).unwrap();
        }
        let mut log = LogFile::open(&path, 8).unwrap();
        for _ in 0..5 {
            log.append(b"abc\n", &mut silent).unwrap();
        }
        assert_eq!(read(&path, 0).len(), 5 * 4);
        File::open(&path).unwrap().try_lock().expect("unlocked");
        for number in 1..=KEEP {
            std::fs::remove_dir_all(numbered(&path, number)).unwrap();
        }
        log.append(b"abc\n", &mut silent).unwrap();
        assert_eq!(read(&path, 0).len(), 6 * 4, "not tried again at once");
        log.retry_at = Some(Instant::now());
        log.append(b"abc\n", &mut silent).unwrap();
        assert_eq!((read(&path, 0).len(), read(&path, 1).len()), (4, 6 * 4));
    }

    #[test]
    fn a_line_never_continues_a_torn_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "abc\nto").unwrap();
        let mut log = LogFile::open(&path, 100).unwrap();
        log.append(b"def\n", &mut silent).unwrap();
        log.append(b"ghi\n", &mut silent).unwrap();
        assert_eq!(read(&path, 0), "abc\nto\ndef\nghi\n");
    }

    #[test]
    fn a_lock_held_for_long_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = LogFile::open(&path, 4).unwrap();
        let other = File::open(&path).unwrap();
        other.lock().unwrap();
        for _ in 0..3 {
            log.append(b"abc\n", &mut silent).unwrap();
        }
        assert!(log.retry_at.is_none(), "it may be a rotation");
        log.locked_since = Some(Instant::now() - LOCK_PATIENCE);
        log.append(b"abc\n", &mut silent).unwrap();
        assert!(log.retry_at.is_some());
        assert_eq!(read(&path, 0).len(), 4 * 4);

        // Not only closed: a process that another test starts just now shares the lock until its exec.
        other.unlock().unwrap();
        log.retry_at = None;
        log.append(b"abc\n", &mut silent).unwrap();
        assert_eq!((read(&path, 0).len(), read(&path, 1).len()), (4, 4 * 4));
    }

    /// Also when the path was free for a moment, after a rename.
    #[test]
    fn goes_on_in_the_old_file_when_the_path_gets_a_link_or_a_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let old = dir.path().join("old");
        let target = dir.path().join("target");
        std::fs::write(&target, "").unwrap();
        std::fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
        let link = || std::os::unix::fs::symlink(&target, &path).unwrap();
        // No `mkfifo` process: while it starts, it shares the locks of the tests that run meanwhile.
        let pipe = || {
            let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: the path is a valid C string.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        };
        for put in [&link as &dyn Fn(), &pipe] {
            let mut log = LogFile::open(&path, 100).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
            std::fs::rename(&path, &old).unwrap();
            put();
            log.append(b"abc\n", &mut silent).unwrap();
            assert_eq!(std::fs::read_to_string(&old).unwrap(), "abc\n");
            // A reader lets the pipe be opened.
            if !path.is_symlink() {
                let _reader = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .unwrap();
                log.reopen().unwrap_err();
            }
            std::fs::remove_file(&path).unwrap();
            log.retry_at = None;
            log.append(b"def\n", &mut silent).unwrap();
            assert_eq!(read(&path, 0), "def\n");
            std::fs::remove_file(&path).unwrap();
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"");
        assert_eq!(target.metadata().unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn the_next_file_is_readable_by_whom_the_last_one_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = LogFile::open(&path, 4).unwrap();
        log.append(b"abc\n", &mut silent).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        // Another group of this user, if there is one.
        let mut groups = [0; 64];
        // SAFETY: it writes at most as many groups as there is room for.
        let count = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
        let own = path.metadata().unwrap().gid();
        let groups = &groups[..usize::try_from(count).unwrap_or(0)];
        let group = *groups.iter().find(|group| **group != own).unwrap_or(&own);
        std::os::unix::fs::chown(&path, None, Some(group)).unwrap();
        log.append(b"abc\n", &mut silent).unwrap();
        for number in 0..=1 {
            let file = numbered(&path, number).metadata().unwrap();
            assert_eq!((file.mode() & 0o777, file.gid()), (0o640, group));
        }
    }

    #[test]
    fn follows_the_path_and_leaves_links_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = LogFile::open(&path, 100).unwrap();
        std::fs::remove_file(&path).unwrap();
        log.append(b"abc\n", &mut silent).unwrap();
        assert_eq!(read(&path, 0), "abc\n");

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let mut log = LogFile::open(&link, 4).unwrap();
        log.append(b"def\n", &mut silent).unwrap();
        assert!(link.is_symlink());
        assert_eq!(read(&path, 0), "abc\ndef\n");
    }
}
