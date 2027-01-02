//! The temporary files of the sessions, and the volume they are on.
//!
//! Each session has a directory of its own ([`crate::session::Session::spawn`]), in which its MCP server
//! writes screenshots, snapshots and logs. Agents cannot open them, so the oldest go when a session has more
//! than its share.

use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use passless_core::metrics::Volume;
use serde_json::{Value, json};
use tempfile::TempDir;

/// What the files of one session may take, and how many there may be. A page of 1200 x 3000 pixels takes 11 MB
/// at most as a screenshot.
const MAX_BYTES: u64 = 32 << 20;
const MAX_FILES: usize = 1000;
/// A file that changed so recently stays: a call may still write it, or the gateway still read it.
const RECENT: Duration = Duration::from_secs(10);
/// The MCP servers use two levels.
const MAX_DEPTH: usize = 8;
/// What the names of the directories start with. Older gateways took `raa-session-` and no lock, so
/// [`remove_leftovers`] must not take their directories for abandoned ones.
const PREFIX: &str = "raa-tmp-";
/// How often to look for a directory that is not locked, if another gateway locks each to delete it.
const ATTEMPTS: usize = 5;
/// With less than this left, the volume is full.
const FULL_VOLUME_LEFT: u64 = 1 << 20;

/// Added to a call that failed while the volume was full.
const NO_SPACE: &str = "Note from the gateway: the space for temporary files, which all sessions share, is full. Calls may \
    fail until other sessions end. Try again later. If that does not help, the operator has to make the volume larger.";

/// The private directory of a session. It is locked for as long as the gateway lives, however it ends.
pub struct SessionDir {
    dir: TempDir,
    _lock: fs::File,
}

impl SessionDir {
    pub fn new() -> io::Result<Self> {
        Self::new_in(&std::env::temp_dir())
    }

    fn new_in(parent: &Path) -> io::Result<Self> {
        let mut attempt = 1;
        loop {
            let dir = tempfile::Builder::new()
                .prefix(PREFIX)
                .permissions(Permissions::from_mode(0o700))
                .tempdir_in(parent)?;
            // Right now another gateway may take it for a leftover: it has the lock then, or has deleted it.
            match lock(dir.path()) {
                Ok(lock) => return Ok(Self { dir, _lock: lock }),
                Err(e) if attempt == ATTEMPTS => return Err(e),
                Err(_) => attempt += 1,
            }
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn remove(self) -> io::Result<()> {
        self.dir.close()
    }
}

/// Lock the directory `dir`, if nobody else has.
fn lock(dir: &Path) -> io::Result<fs::File> {
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    file.try_lock()?;
    Ok(file)
}

/// Delete the directories of sessions whose gateway was killed, and those that could not be deleted when
/// their session ended. `/tmp` of a pod outlives its containers.
pub fn remove_leftovers() {
    remove_leftovers_in(&std::env::temp_dir());
}

fn remove_leftovers_in(parent: &Path) {
    // SAFETY: it has no arguments and cannot fail.
    let user = unsafe { libc::geteuid() };
    for entry in fs::read_dir(parent).into_iter().flatten().flatten() {
        if !entry.file_name().as_bytes().starts_with(PREFIX.as_bytes()) {
            continue;
        }
        let dir = entry.path();
        let Ok(_lock) = lock(&dir) else {
            continue;
        };
        if entry.metadata().is_ok_and(|dir| dir.uid() == user) {
            match fs::remove_dir_all(&dir) {
                Ok(()) => log::info!("removed {}, left by an earlier session", dir.display()),
                Err(e) => log::warn!("cannot remove {}: {e}", dir.display()),
            }
        }
    }
}

struct File {
    changed: SystemTime,
    bytes: u64,
    path: PathBuf,
}

/// Delete the oldest files below `dir` if they are more than a session may have. The newest one stays,
/// however large, and so do [`RECENT`] ones.
pub fn trim(dir: &Path) {
    trim_to(dir, MAX_BYTES, MAX_FILES);
}

/// Half is left, so that not every call has to delete something.
fn trim_to(dir: &Path, max_bytes: u64, max_files: usize) {
    let mut files = Vec::new();
    collect(dir, MAX_DEPTH, &mut files);
    let mut bytes: u64 = files.iter().map(|file| file.bytes).sum();
    let mut count = files.len();
    if bytes <= max_bytes && count <= max_files {
        return;
    }
    files.sort_by_key(|file| file.changed);
    files.pop();
    let recent = SystemTime::now() - RECENT;
    for file in files {
        if file.changed > recent || bytes <= max_bytes / 2 && count <= max_files / 2 {
            break;
        }
        // One that cannot be deleted still counts.
        if fs::remove_file(&file.path).is_ok() {
            bytes -= file.bytes;
            count -= 1;
            // chrome-devtools-mcp makes a directory for each screenshot. One with other files stays.
            if let Some(parent) = file.path.parent().filter(|parent| *parent != dir) {
                let _ = fs::remove_dir(parent);
            }
        }
    }
}

/// The files below `dir`, without following symlinks. Hidden ones, such as Playwright MCP's `.gitignore`, are
/// written once and stay.
fn collect(dir: &Path, depth: usize, files: &mut Vec<File>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        // Of the entry itself, not of what a symlink points to.
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            if depth > 0 {
                collect(&entry.path(), depth - 1, files);
            }
        } else if !entry.file_name().as_bytes().starts_with(b".") {
            files.push(File {
                changed: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                bytes: metadata.len(),
                path: entry.path(),
            });
        }
    }
}

/// How full the volume of the temporary files is, and what unprivileged users can still store there.
fn space(dir: &Path) -> io::Result<(Volume, u64)> {
    let path = CString::new(dir.as_os_str().as_bytes())?;
    // SAFETY: `statvfs` is plain data, the path ends with a NUL, and the result is checked.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let volume = Volume {
        used: st.f_blocks.saturating_sub(st.f_bfree) * st.f_frsize,
        size: st.f_blocks * st.f_frsize,
    };
    Ok((volume, st.f_bavail * st.f_frsize))
}

/// How full the volume of the temporary files is.
pub fn volume() -> Option<Volume> {
    space(&std::env::temp_dir()).ok().map(|(volume, _)| volume)
}

/// Tells agents and the log that the volume is full.
#[derive(Default)]
pub struct FullVolume {
    /// The log has it already.
    logged: AtomicBool,
}

impl FullVolume {
    /// Add a note to the answer `response` of a tool, if it failed and there is no space.
    pub fn explain(&self, response: &mut Value) {
        let dir = std::env::temp_dir();
        let left = space(&dir).map_or(u64::MAX, |(_, left)| left);
        self.explain_with(response, &dir, left);
    }

    fn explain_with(&self, response: &mut Value, dir: &Path, left: u64) {
        if left >= FULL_VOLUME_LEFT {
            self.logged.store(false, Ordering::Relaxed);
            return;
        }
        if !self.logged.swap(true, Ordering::Relaxed) {
            log::warn!(
                "{} is full: calls of all sessions fail until some of them end; give it more space",
                dir.display()
            );
        }
        if response.pointer("/result/isError") == Some(&Value::Bool(true))
            && let Some(Value::Array(content)) = response.pointer_mut("/result/content")
        {
            content.push(json!({ "type": "text", "text": NO_SPACE }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::symlink;

    const KIB: usize = 1024;

    /// A file of `kib` that was changed `age` seconds ago.
    fn file(path: &Path, kib: usize, age: u64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![1; kib * KIB]).unwrap();
        let changed = SystemTime::now() - Duration::from_secs(age);
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(changed).unwrap();
    }

    #[test]
    fn the_oldest_files_of_a_session_go_first() {
        let session = tempfile::tempdir().unwrap();
        let dir = session.path();
        let output = dir.join(".playwright-mcp");
        file(&output.join(".gitignore"), 1, 100);
        file(&dir.join("chrome-devtools-mcp-a/screenshot.png"), 64, 90);
        file(&output.join("page-1.png"), 64, 80);
        file(&output.join("page-2.png"), 64, 70);
        file(&output.join("page-3.png"), 64, 60);

        trim_to(dir, 1 << 20, 10);
        assert!(output.join("page-1.png").exists(), "below the limit");

        trim_to(dir, 200 << 10, 10);
        assert!(
            !dir.join("chrome-devtools-mcp-a").exists(),
            "nor its directory"
        );
        assert!(!output.join("page-1.png").exists());
        assert!(output.join("page-3.png").exists());
        assert!(output.join(".gitignore").exists());
    }

    #[test]
    fn many_small_files_go_too() {
        let session = tempfile::tempdir().unwrap();
        for age in 0..20 {
            file(&session.path().join(format!("page-{age}.yml")), 1, 60 + age);
        }
        trim_to(session.path(), 1 << 30, 19);
        let left = fs::read_dir(session.path()).unwrap().count();
        assert_eq!(left, 9);
        assert!(session.path().join("page-0.yml").exists());
        assert!(!session.path().join("page-19.yml").exists());
    }

    #[test]
    fn nothing_outside_the_directory_of_the_session_is_deleted() {
        let (session, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        file(&other.path().join("other.png"), 64, 100);
        symlink(other.path(), session.path().join("directory")).unwrap();
        symlink(other.path().join("other.png"), session.path().join("link")).unwrap();
        file(&session.path().join("own.png"), 64, 90);
        trim_to(session.path(), 1, 0);
        assert!(other.path().join("other.png").exists());
        assert!(!session.path().join("own.png").exists());
    }

    #[test]
    fn the_newest_file_and_recent_ones_stay() {
        let session = tempfile::tempdir().unwrap();
        let path = |name: &str| session.path().join(name);
        file(&path("old.png"), 64, 90);
        file(&path("newest.heapsnapshot"), 64, 80);
        trim_to(session.path(), 1, 0);
        assert!(!path("old.png").exists());
        assert!(path("newest.heapsnapshot").exists());

        file(&path("being-written.png"), 64, 2);
        file(&path("written.png"), 64, 1);
        trim_to(session.path(), 1, 0);
        assert!(!path("newest.heapsnapshot").exists());
        assert!(path("being-written.png").exists());
        assert!(path("written.png").exists());
    }

    #[test]
    fn directories_go_when_their_gateway_is_gone() {
        let parent = tempfile::tempdir().unwrap();
        let live = SessionDir::new_in(parent.path()).unwrap();
        let ended = SessionDir::new_in(parent.path()).unwrap();
        // As after SIGKILL: nothing deletes the directory, and the lock is gone.
        let SessionDir { dir, _lock } = ended;
        let killed = dir.keep();
        drop(_lock);
        file(&killed.join(".playwright-mcp/page.png"), 1, 0);
        let older = parent.path().join("raa-session-1");
        fs::create_dir(&older).unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        file(&elsewhere.path().join("other.png"), 1, 0);
        symlink(elsewhere.path(), killed.join("link")).unwrap();
        symlink(
            elsewhere.path(),
            parent.path().join(format!("{PREFIX}link")),
        )
        .unwrap();

        remove_leftovers_in(parent.path());
        assert!(!killed.exists());
        assert!(live.path().exists());
        assert!(older.exists(), "an older gateway has no locks");
        assert!(elsewhere.path().join("other.png").exists());

        let path = live.path().to_path_buf();
        live.remove().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_full_volume_is_explained_to_a_call_that_failed() {
        let failed = json!({ "result": { "isError": true, "content": [{ "type": "text", "text": "ENOSPC" }] } });
        let worked = json!({ "result": { "content": [{ "type": "text", "text": "### Page" }] } });
        let full = FullVolume::default();
        let explain = |answer: &Value, left| {
            let mut answer = answer.clone();
            full.explain_with(&mut answer, Path::new("/tmp"), left);
            answer
        };
        assert_eq!(explain(&failed, FULL_VOLUME_LEFT), failed);
        assert_eq!(explain(&worked, 0), worked);
        assert!(full.logged.load(Ordering::Relaxed));
        let explained = explain(&failed, 0);
        assert_eq!(explained["result"]["content"][0]["text"], "ENOSPC");
        assert_eq!(explained["result"]["content"][1]["text"], NO_SPACE);
        explain(&failed, FULL_VOLUME_LEFT);
        assert!(!full.logged.load(Ordering::Relaxed), "it is logged again");
    }

    #[test]
    fn the_volume_has_a_size() {
        let volume = volume().unwrap();
        assert!(volume.size > 0 && volume.used <= volume.size);
    }
}
