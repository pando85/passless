//! Reads a password store for the sync of the user's passkeys, beside the adapter: no Git pull, no
//! notification, no GnuPG prompt. Only when the user asked for it, a smartcard may ask for a touch.

use super::availability::{Availability, AvailabilityPolicy};
use super::{decrypt_with_gnupg_binary, gpg_id, parse_recipient_key_ids, run_gpg};

use crate::storage::credential::Credential;
use crate::storage::index::{get_credential_path, scan_credentials};
use crate::storage::{ReadError, ScanError, Stamp, StoredFile, SyncReader, ValidatedRpId};

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// GnuPG fails where it would ask for a passphrase: it can only use a key that gpg-agent holds unlocked.
const NEVER_ASK: [&str; 3] = ["--batch", "--pinentry-mode", "error"];
/// Nobody touches the card, or gpg-agent hangs.
const LIMIT: Duration = Duration::from_secs(60);
/// For what needs no touch.
const SHORT_LIMIT: Duration = Duration::from_secs(20);
/// The recipient of a message that does not tell its recipients.
const HIDDEN_RECIPIENT: &str = "0000000000000000";

pub struct PassReader {
    store_path: PathBuf,
    credentials: PathBuf,
    policy: AvailabilityPolicy,
    gpg: PathBuf,
    /// How long GnuPG can take, with a key and without.
    limits: (Duration, Duration),
}

impl PassReader {
    pub fn new(store_path: PathBuf, path: &Path, policy: AvailabilityPolicy) -> Self {
        Self {
            credentials: store_path.join(path),
            store_path,
            policy,
            gpg: PathBuf::from("gpg"),
            limits: (LIMIT, SHORT_LIMIT),
        }
    }

    /// The identity of the open store. A closed one can look like an empty directory.
    fn open_store(&self) -> Result<Availability, ScanError> {
        let store = self
            .policy
            .probe(&self.store_path)
            .map_err(|e| ScanError::Failed(e.to_string()))?;
        if !store.is_ready() {
            return Err(ScanError::Closed(format!("the store is {store:?}")));
        }
        match gpg_id::find_nearest_gpg_id_for_dir(&self.store_path, &self.credentials) {
            Ok(Some(_)) => Ok(store),
            Ok(None) => Err(ScanError::Closed("the store has no .gpg-id".to_string())),
            Err(e) => Err(ScanError::Failed(e.to_string())),
        }
    }

    /// Whether a key that could open `ciphertext` is on a smartcard, which may ask for a touch.
    fn needs_card(&self, ciphertext: &[u8]) -> Result<bool, String> {
        let packets = self.gpg(&["--list-only", "--list-packets"], ciphertext)?;
        let recipients = parse_recipient_key_ids(&packets);
        if recipients.is_empty() {
            return Err("the file names no recipient".to_string());
        }
        let keys = self.gpg(&["--with-colons", "--list-secret-keys"], &[])?;
        let on_card = keys_on_cards(&keys);
        Ok(on_card.iter().any(|key| {
            recipients
                .iter()
                .any(|recipient| recipient == key || recipient == HIDDEN_RECIPIENT)
        }))
    }

    fn gpg(&self, arguments: &[&str], input: &[u8]) -> Result<String, String> {
        let arguments: Vec<_> = NEVER_ASK.iter().chain(arguments).map(OsStr::new).collect();
        run_gpg(&self.gpg, &arguments, input, Some(self.limits.1)).map_err(|e| e.to_string())
    }
}

/// The secret keys that are on smartcards, by key ID, from `gpg --with-colons --list-secret-keys`.
/// Field 15 is the serial number of the card, `+` for a key on disk and `#` for one that is not here.
fn keys_on_cards(listing: &str) -> Vec<&str> {
    listing
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let secret = matches!(fields[0], "sec" | "ssb");
            let place = fields.get(14).copied().unwrap_or_default();
            (secret && !matches!(place, "" | "+" | "#")).then(|| fields[4])
        })
        .collect()
}

impl SyncReader for PassReader {
    fn scan(&self) -> Result<Option<Vec<StoredFile>>, ScanError> {
        let before = self.open_store()?;
        let files = scan_credentials(&self.credentials, "gpg");
        // Checked first: a store that was closed meanwhile explains an error.
        if self.open_store()? != before {
            return Err(ScanError::Closed("the store was opened again".to_string()));
        }
        files.map_err(|e| ScanError::Failed(e.to_string()))
    }

    fn read(
        &self,
        rp_id: &str,
        id: &[u8],
        card: bool,
    ) -> Result<(soft_fido2::Credential, Stamp), ReadError> {
        self.open_store().map_err(|e| format!("{e:?}"))?;
        let rp_id = rp_id.parse::<ValidatedRpId>().map_err(|e| e.to_string())?;
        let path = get_credential_path(&self.credentials, &rp_id, id, "gpg");
        let stamp = Stamp::of(&path).map_err(|e| e.to_string())?;
        let ciphertext = std::fs::read(&path).map_err(|e| e.to_string())?;
        if self.needs_card(&ciphertext)? && !card {
            return Err(ReadError::OnCard);
        }
        let decrypted =
            decrypt_with_gnupg_binary(&self.gpg, &NEVER_ASK, &ciphertext, Some(self.limits.0))
                .map_err(|e| e.to_string())?;
        let credential =
            Credential::from_bytes(&decrypted.plaintext).map_err(|e| format!("{e:?}"))?;
        Ok((credential.to_soft_fido2(), stamp))
    }

    fn locked_file(&self, rp_id: &str, id: &[u8]) -> Option<PathBuf> {
        let rp_id = rp_id.parse::<ValidatedRpId>().ok()?;
        Some(get_credential_path(&self.credentials, &rp_id, id, "gpg"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::sync::test_support::in_isolated_git_process;
    use super::super::tests::write_fake_gpg;
    use super::*;

    use crate::storage::local::tests::credential;

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    fn store(policy: AvailabilityPolicy) -> (tempfile::TempDir, PassReader) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("fido2/example.com")).unwrap();
        fs::write(dir.path().join(".gpg-id"), "t@example.invalid\n").unwrap();
        fs::write(dir.path().join("fido2/example.com/01010101.gpg"), "x").unwrap();
        let reader = PassReader::new(dir.path().to_path_buf(), Path::new("fido2"), policy);
        (dir, reader)
    }

    fn found(reader: &PassReader) -> Option<usize> {
        reader.scan().unwrap().map(|files| files.len())
    }

    #[test]
    fn a_closed_store_is_not_an_empty_one() {
        let (dir, reader) = store(AvailabilityPolicy::Coffin);
        assert_eq!(found(&reader), Some(1));
        let coffin = dir.path().join(".coffin");
        fs::create_dir(&coffin).unwrap();
        fs::remove_dir_all(dir.path().join("fido2")).unwrap();
        assert!(matches!(reader.scan(), Err(ScanError::Closed(_))));
        fs::write(coffin.join("coffin.tar.gpg"), "x").unwrap();
        assert!(matches!(reader.scan(), Err(ScanError::Closed(_))));
        assert!(reader.read("example.com", &[1; 4], false).is_err());

        // A tomb that nobody declared leaves an empty directory, or none.
        let (dir, reader) = store(AvailabilityPolicy::Standard);
        assert_eq!(found(&reader), Some(1));
        fs::remove_file(dir.path().join(".gpg-id")).unwrap();
        assert!(matches!(reader.scan(), Err(ScanError::Closed(_))));
        fs::remove_dir_all(dir.path().join("fido2")).unwrap();
        assert!(matches!(reader.scan(), Err(ScanError::Closed(_))));

        // Not mounted.
        let (_dir, reader) = store(AvailabilityPolicy::Mounted);
        assert!(matches!(reader.scan(), Err(ScanError::Closed(_))));
    }

    #[test]
    fn only_an_open_store_can_have_no_directory() {
        let (dir, reader) = store(AvailabilityPolicy::Standard);
        fs::remove_dir_all(dir.path().join("fido2")).unwrap();
        assert_eq!(found(&reader), None);
    }

    #[test]
    fn keys_on_cards_are_told_from_keys_on_disk() {
        let listing = "sec:u:2048:1:AAAAAAAAAAAAAAAA:1:2::u:::scSC:::+:::23::0:\n\
                       ssb:u:2048:1:BBBBBBBBBBBBBBBB:1:2:::::e:::D2760001240102010006055532110000::::\n\
                       ssb:u:2048:1:CCCCCCCCCCCCCCCC:1:2:::::e:::#:::23:\n\
                       fpr:::::::::0123:\n\
                       ssb\n";
        assert_eq!(keys_on_cards(listing), ["BBBBBBBBBBBBBBBB"]);
    }

    /// Everything GnuPG is asked, with a key that is on a card.
    #[test]
    fn a_card_is_never_asked() {
        let (dir, mut reader) = store(AvailabilityPolicy::Standard);
        let log = dir.path().join("log");
        reader.gpg = dir.path().join("gpg");
        for recipient in ["BBBBBBBBBBBBBBBB", HIDDEN_RECIPIENT] {
            write_fake_gpg(
                &reader.gpg,
                &format!(
                    "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in\n\
                     *--list-packets*) /bin/cat > /dev/null; echo ':pubkey enc packet: version 3, algo 1, keyid {recipient}';;\n\
                     *--list-secret-keys*) echo 'ssb:u:2048:1:BBBBBBBBBBBBBBBB:1:2:::::e:::D27600:::23:';;\n\
                     esac\n",
                    log.display()
                ),
            );
            let error = reader.read("example.com", &[1; 4], false).unwrap_err();
            assert!(matches!(error, ReadError::OnCard), "{error:?}");
        }
        let asked = fs::read_to_string(&log).unwrap();
        assert_eq!(asked.lines().count(), 4, "{asked}");
        assert!(!asked.contains("--decrypt"), "{asked}");
        assert!(
            asked
                .lines()
                .all(|line| line.starts_with("--batch --pinentry-mode error"))
        );
    }

    #[test]
    fn a_gnupg_that_hangs_is_ended_at_each_step() {
        let (dir, mut reader) = store(AvailabilityPolicy::Standard);
        reader.gpg = dir.path().join("gpg");
        reader.limits = (Duration::from_millis(300), Duration::from_millis(300));
        for step in ["--list-packets", "--list-secret-keys", "--decrypt"] {
            // It has a child that keeps the output open.
            write_fake_gpg(
                &reader.gpg,
                &format!(
                    "#!/bin/sh\ncase \"$*\" in\n\
                     *{step}*) sleep 30; exit 1;;\n\
                     *--list-packets*) echo ':pubkey enc packet: version 3, algo 1, keyid AAAAAAAAAAAAAAAA';;\n\
                     esac\n"
                ),
            );
            let start = std::time::Instant::now();
            assert!(reader.read("example.com", &[1; 4], false).is_err());
            assert!(start.elapsed() < Duration::from_secs(10), "{step}");
        }
    }

    /// With the real GnuPG, a key with a passphrase, and a pinentry that records its calls.
    #[test]
    fn a_locked_key_is_not_asked_for_and_an_unlocked_one_is_used() {
        if !in_isolated_git_process(
            "storage::pass::reader::tests::a_locked_key_is_not_asked_for_and_an_unlocked_one_is_used",
        ) {
            return;
        }
        let (dir, mut reader) = store(AvailabilityPolicy::Standard);
        let home = dir.path().join("gnupg");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        let asked = dir.path().join("asked");
        let pinentry = dir.path().join("pinentry");
        let script = format!("#!/bin/sh\necho x >> '{}'\nexit 1\n", asked.display());
        write_fake_gpg(&pinentry, &script);
        let agent = format!("pinentry-program {}\n", pinentry.display());
        fs::write(home.join("gpg-agent.conf"), agent).unwrap();
        // Only this GnuPG uses the keyring of the test.
        reader.gpg = dir.path().join("gpg");
        let script = format!(
            "#!/bin/sh\nexport GNUPGHOME='{}'\nexec gpg \"$@\"\n",
            home.display()
        );
        write_fake_gpg(&reader.gpg, &script);

        struct Agent(PathBuf);
        impl Drop for Agent {
            fn drop(&mut self) {
                self.stop();
                self.run("--remove-socketdir", &[]);
            }
        }
        impl Agent {
            fn stop(&self) {
                self.run("--kill", &["all"]);
                // It ends a little later, and until then it still takes requests.
                for _ in 0..200 {
                    let answer = Command::new("gpg-connect-agent")
                        .arg("--homedir")
                        .arg(&self.0)
                        .args(["--no-autostart", "GETINFO pid", "/bye"])
                        .output();
                    if answer.is_ok_and(|output| output.stdout.is_empty()) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }

            fn run(&self, command: &str, arguments: &[&str]) {
                let _ = Command::new("gpgconf")
                    .arg("--homedir")
                    .arg(&self.0)
                    .arg(command)
                    .args(arguments)
                    .status();
            }
        }
        let agent = Agent(home);
        let unlock = ["--pinentry-mode", "loopback", "--passphrase", "secret"];
        let create = [
            "--quick-generate-key",
            "t@example.invalid",
            "rsa2048",
            "encr",
            "1d",
        ];
        reader.gpg(&[&unlock[..], &create].concat(), &[]).unwrap();

        let original = credential(1);
        let bytes = Credential::from_soft_fido2(&original).to_bytes().unwrap();
        let file = dir.path().join("fido2/example.com/01010101.gpg");
        let recipients = ["t@example.invalid".to_string()];
        super::super::encrypt_with_gnupg_binary(&reader.gpg, &recipients, &bytes, &file).unwrap();

        agent.stop();
        let error = reader.read("example.com", &original.id, false).unwrap_err();
        assert!(
            matches!(&error, ReadError::Failed(why) if why.contains("decryption failed")),
            "{error:?}"
        );
        assert!(!asked.exists(), "GnuPG asked for the passphrase");

        let ciphertext = fs::read(&file).unwrap();
        decrypt_with_gnupg_binary(
            &reader.gpg,
            &[&["--batch"][..], &unlock].concat(),
            &ciphertext,
            None,
        )
        .unwrap();
        let (read, stamp) = reader.read("example.com", &original.id, false).unwrap();
        assert!(read == original);
        assert_eq!(stamp, Stamp::of(&file).unwrap());
        assert!(!asked.exists());

        // The pinentry does work: without the options it is asked.
        agent.stop();
        let result = decrypt_with_gnupg_binary(&reader.gpg, &["--batch"], &ciphertext, None);
        let error = result.err().unwrap();
        assert!(asked.exists(), "{error}");
    }
}
