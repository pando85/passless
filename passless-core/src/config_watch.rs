//! When a changed configuration file is to be applied: that of the daemon (`agents.reload_on_change`), and
//! that of raa-gateway (`reload_on_change`).

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

/// How often the file is read. A change is applied after the second look that finds it.
pub const INTERVAL: Duration = Duration::from_secs(5);

/// The text of the file at `path`. A pipe, for which this could wait forever, is an error.
pub fn read(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        let message = "it is not a regular file";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
    }
    io::read_to_string(file)
}

/// What a look at the file found.
#[derive(Debug)]
pub enum Look {
    /// Nothing to do.
    Nothing,
    /// The file has this content now, which was not returned before.
    Changed(String),
    /// It cannot be read, also not at the last look. Returned once; when it can be read again, its
    /// content counts as a change.
    Unreadable(io::Error),
}

/// Remembers what the last look found. The content at the first look counts as a change: the file may
/// have changed since it was read at the start.
#[derive(Debug, Default)]
pub struct ConfigWatch {
    /// The content that was returned or [tried](Self::tried) last, whether it could be applied or not.
    last: Option<String>,
    /// The content at the last look, if it was another one. An editor may have written a part of it
    /// only, so it has to be the same twice.
    seen: Option<String>,
    failures: u32,
}

impl ConfigWatch {
    pub fn look(&mut self, content: io::Result<String>) -> Look {
        let content = match content {
            Ok(content) => content,
            Err(e) => {
                self.seen = None;
                self.failures = self.failures.saturating_add(1);
                return if self.failures == 2 {
                    self.last = None;
                    Look::Unreadable(e)
                } else {
                    Look::Nothing
                };
            }
        };
        self.failures = 0;
        if self.last.as_ref() == Some(&content) {
            self.seen = None;
            return Look::Nothing;
        }
        if self.seen.as_ref() != Some(&content) {
            self.seen = Some(content);
            return Look::Nothing;
        }
        self.last = self.seen.take();
        Look::Changed(content)
    }

    /// The file was read without a look, to apply it: this was its content, if that worked. Only
    /// another one is a change from now on.
    pub fn tried(&mut self, content: Option<&str>) {
        self.last = content.map(str::to_string);
        self.seen = None;
    }

    /// Whether `content` is what was returned or tried last.
    pub fn is_last(&self, content: &str) -> bool {
        self.last.as_deref() == Some(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn look(watch: &mut ConfigWatch, content: &str) -> Option<String> {
        match watch.look(Ok(content.to_string())) {
            Look::Changed(content) => Some(content),
            Look::Nothing => None,
            Look::Unreadable(e) => panic!("{e}"),
        }
    }

    #[test]
    fn a_change_is_returned_once_after_two_equal_looks() {
        let mut watch = ConfigWatch::default();
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "a").as_deref(), Some("a"));
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "b"), None);
        assert_eq!(look(&mut watch, "b and more"), None, "it is still written");
        assert_eq!(
            look(&mut watch, "b and more").as_deref(),
            Some("b and more")
        );
        assert_eq!(look(&mut watch, "b and more"), None);
        // Back to an earlier one is a change too, but not a short look at another one.
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "b and more"), None);
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "a").as_deref(), Some("a"));
    }

    #[test]
    fn what_was_applied_without_a_look_counts() {
        let mut watch = ConfigWatch::default();
        look(&mut watch, "a");
        assert_eq!(look(&mut watch, "a").as_deref(), Some("a"));
        watch.tried(Some("b"));
        assert!(watch.is_last("b") && !watch.is_last("a"));
        assert_eq!(look(&mut watch, "b"), None);
        assert_eq!(look(&mut watch, "b"), None);
        // Back to what a look returned before.
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "a").as_deref(), Some("a"));
        // Nobody knows what is in force after a read that failed.
        watch.tried(None);
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "a").as_deref(), Some("a"));
    }

    #[test]
    fn a_pipe_is_refused_without_waiting_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pipe");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let error = read(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let path = dir.path().join("file");
        std::fs::write(&path, "text").unwrap();
        assert_eq!(read(&path).unwrap(), "text");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_reported_once_and_returned_when_it_is_back() {
        let mut watch = ConfigWatch::default();
        look(&mut watch, "a");
        look(&mut watch, "a");
        let gone = || Err(io::Error::from(io::ErrorKind::NotFound));
        assert!(
            matches!(watch.look(gone()), Look::Nothing),
            "replaced just now"
        );
        assert_eq!(look(&mut watch, "a"), None, "it was away for a moment only");
        assert!(matches!(watch.look(gone()), Look::Nothing));
        assert!(matches!(watch.look(gone()), Look::Unreadable(_)));
        assert!(matches!(watch.look(gone()), Look::Nothing));
        assert_eq!(look(&mut watch, "a"), None);
        assert_eq!(look(&mut watch, "a").as_deref(), Some("a"));
        // The two equal looks are not split by a failure.
        assert_eq!(look(&mut watch, "b"), None);
        assert!(matches!(watch.look(gone()), Look::Nothing));
        assert_eq!(look(&mut watch, "b"), None);
        assert_eq!(look(&mut watch, "b").as_deref(), Some("b"));
    }
}
