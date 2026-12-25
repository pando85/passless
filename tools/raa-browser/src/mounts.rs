//! The mounts of the container, from `/proc/self/mountinfo`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub path: PathBuf,
    /// Which directory of the file system is mounted: `/` for all of it.
    pub root: String,
    pub read_only: bool,
    pub kind: String,
    /// The options of the file system, which the kernel shows if somebody set them.
    pub options: Vec<String>,
}

pub fn read() -> Result<Vec<Mount>, String> {
    let text = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("cannot read the list of mounts: {e}"))?;
    Ok(parse(&text))
}

/// The mounts that can be seen: a later one at the same path covers those before.
pub fn parse(text: &str) -> Vec<Mount> {
    let mut mounts: Vec<Mount> = Vec::new();
    for line in text.lines() {
        // ID PARENT MAJOR:MINOR ROOT PATH OPTIONS [FIELD...] - KIND SOURCE OPTIONS
        let Some((mount, system)) = line.split_once(" - ") else {
            continue;
        };
        let mount: Vec<&str> = mount.split(' ').collect();
        let system: Vec<&str> = system.split(' ').collect();
        let ([_, _, _, root, path, options, ..], [kind, _, system_options, ..]) =
            (mount.as_slice(), system.as_slice())
        else {
            continue;
        };
        let path = unescape(path);
        mounts.retain(|mount| mount.path != path);
        mounts.push(Mount {
            path,
            root: root.to_string(),
            read_only: options.split(',').any(|option| option == "ro"),
            kind: kind.to_string(),
            options: system_options.split(',').map(String::from).collect(),
        });
    }
    mounts
}

/// The kernel writes a space, a tab, a line end and a backslash as `\` and three octal digits.
fn unescape(path: &str) -> PathBuf {
    let mut bytes = Vec::new();
    let mut rest = path.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        let digits = after
            .get(..3)
            .and_then(|digits| str::from_utf8(digits).ok());
        match digits.and_then(|digits| u8::from_str_radix(digits, 8).ok()) {
            Some(byte) if *first == b'\\' => {
                bytes.push(byte);
                rest = &after[3..];
            }
            _ => {
                bytes.push(*first);
                rest = after;
            }
        }
    }
    OsString::from_vec(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_are_read_as_the_kernel_writes_them() {
        let mounts = parse(
            "36 35 98:0 /mnt1 /mnt\\0402 ro,noatime master:1 - ext3 /dev/root rw,errors=continue\n\
             garbage\n\
             40 35 0:5 / /tmp rw - tmpfs tmpfs rw\n\
             41 40 0:6 / /tmp rw shared:2 master:4 - tmpfs tmpfs rw,size=1k\n",
        );
        assert_eq!(mounts.len(), 2);
        let first = &mounts[0];
        assert_eq!(first.path, PathBuf::from("/mnt 2"));
        assert_eq!(
            (first.root.as_str(), first.kind.as_str()),
            ("/mnt1", "ext3")
        );
        assert!(first.read_only && !mounts[1].read_only);
        assert_eq!(mounts[1].options, ["rw", "size=1k"]);
        assert!(!read().unwrap().is_empty());
    }
}
