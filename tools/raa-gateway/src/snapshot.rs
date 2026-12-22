//! Playwright MCP writes the snapshot taken after an action (`browser_navigate`,
//! `browser_click`, ...) to a file in its working directory and answers with a link to it, which
//! a remote client cannot open. The gateway puts the file's content in the place of the link.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde_json::Value;

/// Largest snapshot put in a response; a larger one stays a link (`browser_snapshot` returns it).
const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;

/// Replace the snapshot links in a `tools/call` response with the content of the files under
/// `workdir`.
pub fn inline_snapshots(response: &mut Value, workdir: &Path) {
    let Some(content) = response
        .pointer_mut("/result/content")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for item in content {
        if let Some(Value::String(text)) = item.get_mut("text")
            && let Some(inlined) = inline(text, workdir)
        {
            *text = inlined;
        }
    }
}

/// `text` with its snapshot links inlined, or `None` if there is none to inline. Only the line
/// under a `### Snapshot` heading counts.
fn inline(text: &str, workdir: &Path) -> Option<String> {
    let mut changed = false;
    let mut heading = false;
    let lines: Vec<String> = text
        .split('\n')
        .map(|line| {
            let snapshot = heading
                .then(|| linked_file(line))
                .flatten()
                .and_then(|file| read(&workdir.join(file)));
            heading = line == "### Snapshot" || line.starts_with("### Snapshot r");
            match snapshot {
                Some(snapshot) => {
                    changed = true;
                    format!("```yaml\n{}\n```", snapshot.trim_end())
                }
                None => line.to_string(),
            }
        })
        .collect();
    changed.then(|| lines.join("\n"))
}

/// The file of a `- [Snapshot](.playwright-mcp/page-<timestamp>.yml)` line. No other name is
/// read, so a link cannot reach outside that directory.
fn linked_file(line: &str) -> Option<&str> {
    let file = line.strip_prefix("- [Snapshot](")?.strip_suffix(')')?;
    let stamp = file
        .strip_prefix(".playwright-mcp/page-")?
        .strip_suffix(".yml")?;
    stamp
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
        .then_some(file)
}

/// A regular file of at most [`MAX_SNAPSHOT_BYTES`], not reached through a symlink.
fn read(path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SNAPSHOT_BYTES {
        return None;
    }
    let mut content = String::new();
    file.take(MAX_SNAPSHOT_BYTES)
        .read_to_string(&mut content)
        .ok()?;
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
