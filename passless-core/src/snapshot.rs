//! Playwright MCP writes the snapshot taken after an action (`browser_navigate`, `browser_click`, ...) to a
//! file in its working directory and answers with a link to it, which a client elsewhere cannot open. This
//! puts the file's content in the place of the link.

use serde_json::Value;

use crate::slot::{SNAPSHOT_DIR, snapshot_file};

/// Replace the snapshot link in a `tools/call` response with what `read` finds for its stamp, of which
/// [`snapshot_file`] makes the file's name. There is one snapshot after an action, so only the first link
/// counts: what a response grows by has a limit.
pub fn inline_snapshot(response: &mut Value, read: impl FnOnce(&str) -> Option<String>) {
    let Some(content) = response
        .pointer_mut("/result/content")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let link = content.iter_mut().find_map(|item| {
        let Some(Value::String(text)) = item.get_mut("text") else {
            return None;
        };
        let (start, end) = find_link(text)?;
        Some((text, start, end))
    });
    let Some((text, start, end)) = link else {
        return;
    };
    let snapshot = linked_stamp(&text[start..end]).and_then(read);
    if let Some(snapshot) = snapshot {
        text.replace_range(
            start..end,
            &format!("```yaml\n{}\n```", snapshot.trim_end()),
        );
    }
}

/// Where the first line with a snapshot link is. Only the line under a `### Snapshot` heading counts.
fn find_link(text: &str) -> Option<(usize, usize)> {
    let mut start = 0;
    let mut heading = false;
    for line in text.split('\n') {
        let end = start + line.len();
        if heading && linked_stamp(line).is_some() {
            return Some((start, end));
        }
        heading = line == "### Snapshot" || line.starts_with("### Snapshot r");
        start = end + 1;
    }
    None
}

/// The stamp of a `- [Snapshot](.playwright-mcp/page-<stamp>.yml)` line. No other name counts, so a link
/// cannot reach outside that directory.
fn linked_stamp(line: &str) -> Option<&str> {
    let stamp = line
        .strip_prefix("- [Snapshot](")?
        .strip_prefix(SNAPSHOT_DIR)?
        .strip_prefix("/page-")?
        .strip_suffix(".yml)")?;
    snapshot_file(stamp).map(|_| stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn response(texts: &[&str]) -> Value {
        let content: Vec<_> = texts
            .iter()
            .map(|text| json!({ "type": "text", "text": text }))
            .collect();
        json!({ "result": { "content": content } })
    }

    #[test]
    fn the_first_link_is_replaced() {
        let link = "### Snapshot r1\n- [Snapshot](.playwright-mcp/page-1Z.yml)\n### Events";
        let mut got = response(&["### Page", link, link]);
        inline_snapshot(&mut got, |stamp| {
            assert_eq!(stamp, "1Z");
            Some("- button [ref=e1]\n".to_string())
        });
        let inlined = "### Snapshot r1\n```yaml\n- button [ref=e1]\n```\n### Events";
        assert_eq!(got, response(&["### Page", inlined, link]));

        let mut got = response(&[link]);
        inline_snapshot(&mut got, |_| None);
        assert_eq!(got, response(&[link]));
    }

    #[test]
    fn no_other_link_is_read() {
        for text in [
            "### Snapshot\n- [Snapshot](.playwright-mcp/page-../../secret.yml)",
            "### Snapshot\n- [Snapshot](../secret)",
            "### Snapshot\n- [Snapshot](.playwright-mcp/page-.yml)",
            "### Page\n- [Snapshot](.playwright-mcp/page-1.yml)",
        ] {
            let mut got = response(&[text]);
            inline_snapshot(&mut got, |stamp| panic!("{text}: {stamp}"));
            assert_eq!(got, response(&[text]));
        }
    }
}
