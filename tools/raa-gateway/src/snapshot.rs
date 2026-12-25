//! The snapshots that Playwright MCP leaves in the working directory of its session
//! ([`passless_core::snapshot`]). There are none if it runs in a browser slot: its wrapper has replaced the
//! links already.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use passless_core::slot::{MAX_SNAPSHOT, SNAPSHOT_DIR, snapshot_file};
use passless_core::snapshot::inline_snapshot;
use serde_json::Value;

/// Replace the snapshot link in a `tools/call` response with the content of the file under `workdir`. A
/// larger one than [`MAX_SNAPSHOT`] stays a link (`browser_snapshot` returns it).
pub fn inline_snapshots(response: &mut Value, workdir: &Path) {
    inline_snapshot(response, |stamp| {
        read(&workdir.join(SNAPSHOT_DIR).join(snapshot_file(stamp)?))
    });
}

/// A regular file of at most [`MAX_SNAPSHOT`], not reached through a symlink.
fn read(path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SNAPSHOT {
        return None;
    }
    let mut content = String::new();
    file.take(MAX_SNAPSHOT).read_to_string(&mut content).ok()?;
    Some(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn response(text: &str) -> Value {
        json!({ "result": { "content": [{ "type": "text", "text": text }] } })
    }

    #[test]
    fn inlines_the_snapshot_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".playwright-mcp")).unwrap();
        std::fs::write(
            dir.path().join(".playwright-mcp/page-1Z.yml"),
            "- button [ref=e1]\n",
        )
        .unwrap();
        let mut got =
            response("### Snapshot r1\n- [Snapshot](.playwright-mcp/page-1Z.yml)\n### Events");
        inline_snapshots(&mut got, dir.path());
        assert_eq!(
            got,
            response("### Snapshot r1\n```yaml\n- button [ref=e1]\n```\n### Events")
        );
    }

    #[test]
    fn keeps_other_links() {
        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().join("session");
        std::fs::create_dir_all(workdir.join(".playwright-mcp")).unwrap();
        std::fs::write(dir.path().join("secret"), "secret").unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("secret"),
            workdir.join(".playwright-mcp/page-link.yml"),
        )
        .unwrap();
        std::fs::write(workdir.join(".playwright-mcp/page-1.yml"), "yaml").unwrap();
        for text in [
            "### Snapshot\n- [Snapshot](.playwright-mcp/page-link.yml)",
            "### Snapshot\n- [Snapshot](.playwright-mcp/page-../../secret.yml)",
            "### Snapshot\n- [Snapshot](../secret)",
            "### Snapshot\n- [Snapshot](.playwright-mcp/page-missing.yml)",
            "### Page\n- [Snapshot](.playwright-mcp/page-1.yml)",
        ] {
            let mut got = response(text);
            inline_snapshots(&mut got, &workdir);
            assert_eq!(got, response(text), "{text}");
        }
    }
}
