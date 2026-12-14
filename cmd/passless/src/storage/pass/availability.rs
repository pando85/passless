//! Read-only availability probes for externally managed password stores.
//!
//! Availability is independent of recipient-policy initialization. An open
//! store can be uninitialized, and a closed coffin can retain its .gpg-id.
//! No probe executes extensions, reads credentials or changes the store.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Explicit, per-store policy. The default does no filesystem I/O.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AvailabilityPolicy {
    #[default]
    Standard,
    Coffin,
    Tomb,
    Mounted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Ready,
    /// The root directory changes when a coffin is created or removed.
    /// Track its identity to catch a close/open between two observations.
    /// The change time also moves for any other top-level entry change (for
    /// example `pass insert` at the root or a pull adding a folder). That only
    /// costs a reindex, and Git sync keeps pending commits when the inode is
    /// unchanged. Missing a close/open would leave stale credentials cached.
    CoffinReady {
        device: u64,
        inode: u64,
        changed: i64,
        changed_ns: i64,
    },
    /// The mount ID can also be used to invalidate state on remount.
    Mounted(u64),
    Locked,
    Unavailable,
}

impl std::str::FromStr for AvailabilityPolicy {
    type Err = passless_core::error::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "standard" => Ok(Self::Standard),
            "coffin" => Ok(Self::Coffin),
            "tomb" => Ok(Self::Tomb),
            "mounted" => Ok(Self::Mounted),
            _ => Err(passless_core::error::Error::Config(format!(
                "Unknown pass availability policy '{value}'; expected standard, coffin, tomb, or mounted"
            ))),
        }
    }
}

impl Availability {
    pub fn is_ready(self) -> bool {
        matches!(
            self,
            Self::Ready | Self::CoffinReady { .. } | Self::Mounted(_)
        )
    }
}

impl AvailabilityPolicy {
    /// An I/O error is not evidence that the store is ready. Callers must fail
    /// closed on errors rather than treating them as initialization requests.
    pub fn probe(self, root: &Path) -> io::Result<Availability> {
        match self {
            Self::Standard => Ok(Availability::Ready),
            Self::Coffin => probe_coffin(root),
            Self::Tomb | Self::Mounted => {
                let root = match fs::canonicalize(root) {
                    Ok(root) => root,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Ok(Availability::Unavailable);
                    }
                    Err(error) => return Err(error),
                };
                let mountinfo = fs::read("/proc/self/mountinfo")?;
                match mount_id(&mountinfo, root.as_os_str().as_bytes(), self == Self::Tomb)? {
                    Some(id) => Ok(Availability::Mounted(id)),
                    None => Ok(Availability::Locked),
                }
            }
        }
    }
}

fn probe_coffin(root: &Path) -> io::Result<Availability> {
    // pass-coffin 1.2.x retains .gpg-id and removes the archive only after
    // extraction. Treat the archive as a lock even if files are visible.
    let coffin = root.join(".coffin");
    match fs::symlink_metadata(&coffin) {
        Ok(_) => {
            // The extension creates this directory before encryption and
            // removes it after extraction. An incomplete transition must
            // not look like an open store.
            return match fs::symlink_metadata(coffin.join("coffin.tar.gpg")) {
                Ok(_) => Ok(Availability::Locked),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Ok(Availability::Unavailable)
                }
                Err(error) => Err(error),
            };
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => Ok(Availability::CoffinReady {
            device: metadata.dev(),
            inode: metadata.ino(),
            changed: metadata.ctime(),
            changed_ns: metadata.ctime_nsec(),
        }),
        Ok(_) => Ok(Availability::Unavailable),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Availability::Unavailable),
        Err(error) => Err(error),
    }
}

/// Look for an exact mount point, not just a filesystem containing the store.
/// mountinfo encodes space, tab, newline and backslash using octal escapes.
/// Reject ambiguous stacked mounts instead of choosing an arbitrary identity.
fn mount_id(mountinfo: &[u8], root: &[u8], require_tomb: bool) -> io::Result<Option<u64>> {
    let mut matched = None;
    for line in mountinfo.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|byte| *byte == b' ');
        let id = fields.next().ok_or_else(invalid_mountinfo)?;
        let device = fields.nth(1).ok_or_else(invalid_mountinfo)?;
        let point = fields.nth(1).ok_or_else(invalid_mountinfo)?;
        if decode_mount_point(point)? != root {
            continue;
        }
        let id = std::str::from_utf8(id)
            .ok()
            .and_then(|id| id.parse::<u64>().ok())
            .ok_or_else(invalid_mountinfo)?;
        let is_tomb = if require_tomb {
            fields
                .find(|field| *field == b"-")
                .ok_or_else(invalid_mountinfo)?;
            let source = fields.nth(1).ok_or_else(invalid_mountinfo)?;
            tomb_device(source, device)?
        } else {
            true
        };
        if matched.replace((id, is_tomb)).is_some() {
            return Err(invalid_mountinfo());
        }
    }
    Ok(matched.and_then(|(id, is_tomb)| is_tomb.then_some(id)))
}

// Tomb creates a device-mapper name starting with "tomb.". Some mount
// implementations report /dev/dm-N rather than /dev/mapper/<name>.
// In that case resolve the name through the kernel's sysfs metadata.
// Do not mistake a systemd bind mount or a normal encrypted home for a tomb.
fn tomb_device(source: &[u8], device: &[u8]) -> io::Result<bool> {
    if source.starts_with(b"/dev/mapper/tomb.") {
        return Ok(true);
    }
    if !source.starts_with(b"/dev/dm-") && !source.starts_with(b"/dev/block/") {
        return Ok(false);
    }
    let device = std::str::from_utf8(device).map_err(|_| invalid_mountinfo())?;
    let (major, minor) = device.split_once(':').ok_or_else(invalid_mountinfo)?;
    if major.parse::<u32>().is_err() || minor.parse::<u32>().is_err() {
        return Err(invalid_mountinfo());
    }
    match fs::read(format!("/sys/dev/block/{device}/dm/name")) {
        Ok(name) => Ok(name.starts_with(b"tomb.")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn invalid_mountinfo() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or ambiguous mountinfo")
}

fn decode_mount_point(mut input: &[u8]) -> io::Result<Vec<u8>> {
    let mut decoded = Vec::with_capacity(input.len());
    while let Some((&first, rest)) = input.split_first() {
        if first != b'\\' {
            decoded.push(first);
            input = rest;
            continue;
        }
        let escape = rest.get(..3).ok_or_else(invalid_mountinfo)?;
        decoded.push(match escape {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err(invalid_mountinfo()),
        });
        input = &rest[3..];
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_policy_does_not_require_a_directory_or_git() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(
            AvailabilityPolicy::Standard
                .probe(&temp.path().join("missing"))
                .unwrap(),
            Availability::Ready
        );
    }

    #[test]
    fn coffin_archive_overrides_visible_recipient_policy_and_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join(".gpg-id"), "recipient").unwrap();
        fs::create_dir(root.join("fido2")).unwrap();
        let coffin = root.join(".coffin");
        let marker = coffin.join("coffin.tar.gpg");

        assert!(AvailabilityPolicy::Coffin.probe(root).unwrap().is_ready());
        fs::create_dir(&coffin).unwrap();
        assert_eq!(
            AvailabilityPolicy::Coffin.probe(root).unwrap(),
            Availability::Unavailable
        );
        fs::write(&marker, "archive").unwrap();
        assert_eq!(
            AvailabilityPolicy::Coffin.probe(root).unwrap(),
            Availability::Locked
        );
        fs::remove_file(marker).unwrap();
        assert_eq!(
            AvailabilityPolicy::Coffin.probe(root).unwrap(),
            Availability::Unavailable
        );
        fs::remove_dir(coffin).unwrap();
        assert!(AvailabilityPolicy::Coffin.probe(root).unwrap().is_ready());
    }

    #[test]
    fn missing_coffin_root_is_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(
            AvailabilityPolicy::Coffin
                .probe(&temp.path().join("missing"))
                .unwrap(),
            Availability::Unavailable
        );
    }

    #[test]
    fn missing_managed_mount_is_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(
            AvailabilityPolicy::Mounted
                .probe(&temp.path().join("missing"))
                .unwrap(),
            Availability::Unavailable
        );
    }

    #[test]
    fn mount_probe_requires_exact_point_and_decodes_escaped_paths() {
        let info = b"10 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     42 10 253:0 / /home/user/my\\040vault rw - ext4 /dev/mapper/tomb rw\n";
        assert_eq!(
            mount_id(info, b"/home/user/my vault", false).unwrap(),
            Some(42)
        );
        assert_eq!(
            mount_id(info, b"/home/user/my vault/fido2", false).unwrap(),
            None
        );
        assert_eq!(mount_id(info, b"/home/user", false).unwrap(), None);
    }

    #[test]
    fn changed_mount_id_can_invalidate_cached_state() {
        let old = b"42 10 253:0 / /vault rw - ext4 /dev/mapper/tomb rw\n";
        let new = b"43 10 253:0 / /vault rw - ext4 /dev/mapper/tomb rw\n";
        assert_ne!(
            mount_id(old, b"/vault", false).unwrap(),
            mount_id(new, b"/vault", false).unwrap()
        );
    }

    #[test]
    fn strict_tomb_rejects_an_unrelated_mount_at_the_store_root() {
        let bind = b"42 10 8:1 /home/user/vault /vault rw - ext4 /dev/sda1 rw\n";
        let tomb = b"43 10 253:0 / /vault rw - ext4 /dev/mapper/tomb.password.hash.loop0 rw\n";
        let other = b"44 10 253:1 / /vault rw - ext4 /dev/mapper/cryptroot rw\n";

        assert_eq!(mount_id(bind, b"/vault", false).unwrap(), Some(42));
        assert_eq!(mount_id(bind, b"/vault", true).unwrap(), None);
        assert_eq!(mount_id(tomb, b"/vault", true).unwrap(), Some(43));
        assert_eq!(mount_id(other, b"/vault", true).unwrap(), None);
    }

    // Use an ephemeral dm-crypt mapper to verify the kernel reports the
    // identity expected by the strict Tomb policy. No real secrets are used.
    #[test]
    #[ignore = "requires cryptsetup and passwordless sudo on an isolated Linux runner"]
    fn tomb_dm_crypt_mount_lifecycle() {
        use std::process::Command;

        struct MapperGuard {
            name: String,
            mount: std::path::PathBuf,
        }

        impl Drop for MapperGuard {
            fn drop(&mut self) {
                let _ = Command::new("sudo")
                    .args(["-n", "umount"])
                    .arg(&self.mount)
                    .status();
                let _ = Command::new("sudo")
                    .args(["-n", "cryptsetup", "close", &self.name])
                    .status();
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let image = temp.path().join("vault.img");
        let key = temp.path().join("test-key");
        let root = temp.path().join("vault");
        fs::File::create(&image)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        fs::write(&key, [0x42; 32]).unwrap();
        fs::create_dir(&root).unwrap();

        let name = format!("tomb.passless-ci.{}", std::process::id());
        let mapper = format!("/dev/mapper/{name}");
        let open = |format: bool| {
            assert!(
                Command::new("sudo")
                    .args([
                        "-n",
                        "cryptsetup",
                        "open",
                        "--type",
                        "plain",
                        "--cipher",
                        "aes-xts-plain64",
                        "--key-size",
                        "256",
                        "--key-file",
                    ])
                    .arg(&key)
                    .arg(&image)
                    .arg(&name)
                    .status()
                    .unwrap()
                    .success()
            );
            let guard = MapperGuard {
                name: name.clone(),
                mount: root.clone(),
            };
            if format {
                assert!(
                    Command::new("sudo")
                        .args(["-n", "mkfs.ext4", "-q", &mapper])
                        .status()
                        .unwrap()
                        .success()
                );
            }
            assert!(
                Command::new("sudo")
                    .args(["-n", "mount", &mapper])
                    .arg(&root)
                    .status()
                    .unwrap()
                    .success()
            );
            guard
        };

        assert_eq!(
            AvailabilityPolicy::Tomb.probe(&root).unwrap(),
            Availability::Locked
        );
        let guard = open(true);
        assert!(AvailabilityPolicy::Tomb.probe(&root).unwrap().is_ready());
        drop(guard);
        assert_eq!(
            AvailabilityPolicy::Tomb.probe(&root).unwrap(),
            Availability::Locked
        );
        let _guard = open(false);
        assert!(AvailabilityPolicy::Tomb.probe(&root).unwrap().is_ready());
    }

    #[test]
    fn ambiguous_mounts_fail_closed() {
        let info = b"42 10 253:0 / /vault rw - ext4 /dev/mapper/tomb rw\n\
                     43 42 253:1 / /vault rw - ext4 /dev/mapper/other rw\n";
        assert!(mount_id(info, b"/vault", false).is_err());
    }
}
