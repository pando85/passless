//! Offline, bounded and non-mutating inventory of the configured human software store.
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use passless_core::{AppConfig, Args, BackendConfig, Error, OutputFormat, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAX_FILE: usize = 1024 * 1024;
const MAX_PLAINTEXT: usize = 64 * 1024;
const MAX_ENTRIES: usize = 10_000;

#[derive(Default, Debug, Serialize)]
struct Counts {
    total: usize,
    signatures: BTreeMap<String, usize>,
    storage: BTreeMap<String, usize>,
}

impl Counts {
    fn record(&mut self, signature: &str, storage: &str) {
        self.total += 1;
        *self.signatures.entry(signature.into()).or_default() += 1;
        *self.storage.entry(storage.into()).or_default() += 1;
    }
}

#[derive(Debug, Serialize)]
struct Report {
    scope: &'static str,
    backend: &'static str,
    inspect_credentials: bool,
    scan_complete: bool,
    skipped_entries: usize,
    scan_limit: usize,
    p384_compiled: bool,
    p384_registration_enabled: bool,
    ml_dsa_compiled: bool,
    ml_dsa_registration_enabled: bool,
    historical_git_exposure: &'static str,
    core_dumps_disabled_config: bool,
    mlock_check_enabled_config: bool,
    counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    by_rp: Option<BTreeMap<String, Counts>>,
    recommendations: Vec<&'static str>,
}

#[derive(Deserialize)]
struct CredentialMetadata {
    rp: RpMetadata,
    alg: i32,
}
#[derive(Deserialize)]
struct RpMetadata {
    id: String,
}

fn signature_label(bytes: &[u8], rp: &str) -> &'static str {
    // Deserialize only the fields we report. Private keys and account details
    // are ignored, never materialized in a credential object.
    let Ok(meta) = serde_cbor::from_slice::<CredentialMetadata>(bytes) else {
        return "unreadable";
    };
    if meta.rp.id != rp {
        return "unreadable";
    }
    match meta.alg {
        -7 => "ES256",
        -9 => "ESP256",
        -8 => "EdDSA (curve not verified)",
        -19 => "Ed25519",
        -35 => "ES384",
        -51 => "ESP384",
        -257 => "RS256 (modulus strength unknown)",
        -48 => "ML-DSA-44",
        -49 => "ML-DSA-65",
        -50 => "ML-DSA-87",
        _ => "unknown_algorithm",
    }
}

// Read only regular files, never follow a final-component symlink or block on a FIFO.
fn open_regular(path: &Path) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

fn read_limited(file: File, max: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(std::io::Error::other("audit size limit exceeded"));
    }
    Ok(bytes)
}

// Only explicitly requested inspection uses GnuPG. Keep plaintext in memory,
// suppress subprocess diagnostics, disable automatic key retrieval, and bound
// decompressed output. GPG may prompt and update its own agent cache.
fn decrypt(ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut child = Command::new("gpg")
        .args([
            "--quiet",
            "--no-auto-key-retrieve",
            "--no-auto-key-import",
            "--no-auto-check-trustdb",
            "--max-output",
            "65536",
            "--output",
            "-",
            "--decrypt",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let (written, output) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(ciphertext));
        let output = child.wait_with_output();
        (writer.join().ok(), output)
    });
    let output = output.ok()?;
    let plaintext = Zeroizing::new(output.stdout);
    if !matches!(written, Some(Ok(())))
        || !output.status.success()
        || plaintext.len() > MAX_PLAINTEXT
    {
        return None;
    }
    Some(plaintext)
}

// Conservative inspection of binary OpenPGP packet framing (RFC 9580 section 4.2).
// This is an informational hint, not a validator or a claim of PQ protection.
// Partial/indeterminate lengths, armor and unfamiliar layouts remain unknown.
fn packet(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&header, rest) = input.split_first()?;
    if header & 0x80 == 0 {
        return None;
    }
    let (tag, len, data) = if header & 0x40 != 0 {
        let (&first, tail) = rest.split_first()?;
        let (len, data) = match first {
            0..=191 => (usize::from(first), tail),
            192..=223 => {
                let (&second, data) = tail.split_first()?;
                (
                    ((usize::from(first) - 192) << 8) + usize::from(second) + 192,
                    data,
                )
            }
            255 => (
                u32::from_be_bytes(tail.get(..4)?.try_into().ok()?) as usize,
                tail.get(4..)?,
            ),
            _ => return None,
        };
        (header & 0x3f, len, data)
    } else {
        let n = match header & 3 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return None,
        };
        let len = rest
            .get(..n)?
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        ((header >> 2) & 15, len, rest.get(n..)?)
    };
    Some((tag, data.get(..len)?, data.get(len..)?))
}

fn pkesk_algorithm(body: &[u8]) -> Option<u8> {
    match *body.first()? {
        3 => body.get(9).copied(),
        6 => {
            let recipient_len = usize::from(*body.get(1)?);
            if recipient_len != 0
                && !matches!(
                    (recipient_len, body.get(2).copied()),
                    (21, Some(4)) | (33, Some(6))
                )
            {
                return None;
            }
            body.get(2 + recipient_len).copied()
        }
        _ => None,
    }
}

fn storage_hint(mut bytes: &[u8]) -> &'static str {
    let mut classical = false;
    let mut hybrid = false;
    let mut unknown = false;
    while let Some((tag, body, rest)) = packet(bytes) {
        match tag {
            1 => match pkesk_algorithm(body) {
                Some(1 | 2 | 16 | 18 | 25 | 26) => classical = true,
                Some(35) => hybrid = true,
                _ => unknown = true,
            },
            3 => unknown = true, // symmetric recipient: no strength claim
            9 | 18 | 20 => {
                if classical {
                    return "classical_recipient_observed";
                }
                if hybrid && !unknown && tag == 18 && rest.is_empty() && !body.is_empty() {
                    return "hybrid_candidate_unverified";
                }
                return "openpgp_unknown";
            }
            _ => return "openpgp_unknown",
        }
        bytes = rest;
    }
    "openpgp_unknown"
}

fn record_file(report: &mut Report, path: &Path, rp: &str, encrypted: bool) {
    let mut signature = "not_inspected";
    let mut storage = if encrypted {
        "openpgp_unknown"
    } else {
        "local_plaintext"
    };
    // Without an explicit inspection only a local file's first bytes are read, never a plaintext key.
    let max = if encrypted || report.inspect_credentials {
        MAX_FILE
    } else {
        crate::storage::envelope::MAGIC.len()
    };
    match open_regular(path).and_then(|file| {
        if max == MAX_FILE {
            return read_limited(file, max);
        }
        let mut prefix = Zeroizing::new(Vec::new());
        file.take(max as u64).read_to_end(&mut prefix)?;
        Ok(prefix)
    }) {
        Ok(bytes) => {
            if encrypted {
                storage = storage_hint(&bytes);
            } else if crate::storage::envelope::is_envelope(&bytes) {
                // Not opened here: the audit does not load the encryption key.
                storage = "local_encrypted";
            }
            if report.inspect_credentials && storage != "local_encrypted" {
                signature = if encrypted {
                    decrypt(&bytes).map_or("unreadable", |plain| signature_label(&plain, rp))
                } else if bytes.len() <= MAX_PLAINTEXT {
                    signature_label(&bytes, rp)
                } else {
                    "unreadable"
                };
            }
        }
        Err(_) => {
            storage = "unreadable";
            if report.inspect_credentials {
                signature = "unreadable";
            }
        }
    }
    report.counts.record(signature, storage);
    if let Some(by_rp) = &mut report.by_rp {
        by_rp
            .entry(rp.into())
            .or_default()
            .record(signature, storage);
    }
}

fn scan(report: &mut Report, root: &Path, encrypted: bool) -> Result<()> {
    let extension = if encrypted { "gpg" } else { "bin" };
    let dirs = fs::read_dir(root).map_err(|_| Error::Storage("Cannot read audit store".into()))?;
    let mut visited = 0;
    for dir in dirs {
        visited += 1;
        if visited > MAX_ENTRIES {
            report.scan_complete = false;
            break;
        }
        let Ok(dir) = dir else {
            report.skipped_entries += 1;
            continue;
        };
        let Ok(kind) = dir.file_type() else {
            report.skipped_entries += 1;
            continue;
        };
        if kind.is_symlink() {
            report.skipped_entries += 1;
            continue;
        }
        if !kind.is_dir() {
            continue;
        }
        let name = dir.file_name();
        let Some(rp) = name.to_str() else {
            report.skipped_entries += 1;
            continue;
        };
        if rp.starts_with('.') {
            continue;
        }
        if rp != rp.trim()
            || rp.chars().any(char::is_control)
            || rp.parse::<crate::storage::rp_id::ValidatedRpId>().is_err()
        {
            report.skipped_entries += 1;
            continue;
        }
        let Ok(files) = fs::read_dir(dir.path()) else {
            report.skipped_entries += 1;
            continue;
        };
        for file in files {
            visited += 1;
            if visited > MAX_ENTRIES {
                report.scan_complete = false;
                break;
            }
            let Ok(file) = file else {
                report.skipped_entries += 1;
                continue;
            };
            let path = file.path();
            if path.extension().and_then(|s| s.to_str()) != Some(extension) {
                continue;
            }
            let valid_name = path.file_stem().and_then(|s| s.to_str()).is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 2046
                    && s.len() % 2 == 0
                    && s.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if !valid_name || !file.file_type().is_ok_and(|t| t.is_file()) {
                report.skipped_entries += 1;
                continue;
            }
            record_file(report, &path, rp, encrypted);
        }
        if !report.scan_complete {
            break;
        }
    }
    report.scan_complete &= report.skipped_entries == 0
        && !report.counts.signatures.contains_key("unreadable")
        && !report.counts.storage.contains_key("unreadable");
    Ok(())
}

fn guidance(report: &Report) -> Vec<&'static str> {
    let mut notes = Vec::new();
    if !report.scan_complete {
        notes.push("[Check first] Some entries were skipped or unreadable. Resolve access errors and rerun before treating this report as complete.");
    }
    if !report.inspect_credentials {
        notes.push("[Check first] Run passless crypto audit --inspect-credentials to inventory signature algorithms; this may unlock your GPG key.");
    }
    if report.counts.signatures.contains_key("unknown_algorithm") {
        notes.push("[Check first] Unknown signature metadata found. Verify client compatibility and credential provenance before changing or deleting anything.");
    }
    let storage = |kind| report.counts.storage.contains_key(kind);
    if report.backend == "local"
        && storage("local_encrypted")
        && !storage("local_plaintext")
        && !storage("unreadable")
    {
        notes.push("[Storage] Local credential files are encrypted with encryption_key_file. Keep a copy of that key apart from the store and its backups.");
    } else if report.backend == "local" {
        notes.push("[Storage] Some local credential files are not encrypted by Passless, or could not be checked. Set encryption_key_file under [security], or prefer the pass backend with a protected OpenPGP key; use full-disk encryption and secure backups.");
    } else {
        if report
            .counts
            .storage
            .contains_key("classical_recipient_observed")
        {
            notes.push("[Storage] Classical OpenPGP recipient observed. Protect the current GPG key; migrate only after verified hybrid-recipient write support is available.");
        }
        if report.counts.storage.contains_key("openpgp_unknown") {
            notes.push("[Storage] Unknown OpenPGP packet layout: verify recipients and encryption with a trusted OpenPGP implementation.");
        }
        notes.push("[Storage] Packet hints are not a security guarantee. Effective recipients and RFC 9980 write interoperability are not validated; hybrid candidates are not proof of PQ protection.");
    }
    notes.push("[Exposure] If a private key may have been exposed, revoke its credential at the RP and replace it using a trusted device. Review Git clones, remotes and backups; re-encryption cannot protect historical copies.");
    if !report.core_dumps_disabled_config {
        notes.push("[Host] Set disable_core_dumps = true under [security] to reduce credential leakage through process dumps.");
    }
    if !report.mlock_check_enabled_config {
        notes.push("[Host] Set check_mlock = true under [security] to check memory-lock capability; this is a probe, not proof that all secret buffers are locked.");
    }
    notes.push("[Host] Restrict store and GPG key access to trusted users, protect swap and backups, and keep credential backup/export disabled unless needed.");
    if !report.p384_registration_enabled {
        notes.push("[Classical upgrade] Set enable_p384 = true under [security] in config.toml and restart Passless (systemctl --user restart passless).");
    }
    if report.counts.signatures.keys().any(|name| {
        matches!(
            name.as_str(),
            "ES256"
                | "ESP256"
                | "Ed25519"
                | "EdDSA (curve not verified)"
                | "RS256 (modulus strength unknown)"
        )
    }) {
        notes.push("[Classical upgrade] Prioritize privileged accounts for replacement with P-384 when supported. Existing classical credentials are not automatically compromised.");
    }
    if !report.ml_dsa_compiled {
        notes.push("[Experimental PQ] Use an official all-features release binary or build with experimental-ml-dsa to test post-quantum signatures.");
    } else if !report.ml_dsa_registration_enabled {
        notes.push("[Experimental PQ] For testing only, set enable_ml_dsa = true under [security] and restart Passless. Keep a working recovery credential.");
    }
    notes.push("[Algorithms] P-384 is classical; ML-DSA remains experimental. Browser and RP support is required. Enabling an algorithm does not override the RP preference order.");
    notes.push("[Replacement] Update all shared-store clients first. Register a new passkey at the website, verify its algorithm and sign-in, then revoke the old key at the website. Never delete the only working credential.");
    notes.push("[Scope] This audit does not cover PIN state, separate agent stores, TPM, backups or Git history. See docs/security/crypto-audit.md for the safe upgrade procedure.");
    notes
}

pub fn audit(
    args: &mut Args,
    inspect_credentials: bool,
    by_rp: bool,
    output: OutputFormat,
) -> Result<()> {
    let config = AppConfig::load(args)
        .map_err(|_| Error::Config("Cannot load audit configuration".into()))?;
    let backend = config
        .backend()
        .map_err(|_| Error::Config("Invalid audit backend configuration".into()))?;
    backend
        .validate()
        .map_err(|_| Error::Config("Invalid audit backend configuration".into()))?;
    let (name, encrypted) = match &backend {
        BackendConfig::Local { .. } => ("local", false),
        BackendConfig::Pass { .. } => ("pass", true),
        #[cfg(feature = "tpm")]
        BackendConfig::Tpm { .. } => {
            return Err(Error::Config(
                "Crypto audit currently supports only pass and local stores".into(),
            ));
        }
    };
    let root = backend.state_path();
    if !root.is_dir() {
        return Err(Error::Storage(
            "Audit store does not exist or is not a directory".into(),
        ));
    }
    // Offline store audit: share the existing exclusive daemon lock, never
    // construct an adapter that might initialize or clean up the store.
    let _lock = crate::instance_lock::InstanceLock::acquire(&backend).map_err(|_| {
        Error::Other(
            "Cannot lock audit store; stop Passless and other writers before auditing".into(),
        )
    })?;
    if inspect_credentials {
        config
            .apply_security_hardening()
            .map_err(|_| Error::Other("Cannot apply configured security hardening".into()))?;
    }
    let mut report = Report {
        scope: "configured_human_store_only",
        backend: name,
        inspect_credentials,
        scan_complete: true,
        skipped_entries: 0,
        scan_limit: MAX_ENTRIES,
        p384_compiled: true,
        p384_registration_enabled: config.security.enable_p384,
        ml_dsa_compiled: cfg!(feature = "experimental-ml-dsa"),
        ml_dsa_registration_enabled: cfg!(feature = "experimental-ml-dsa")
            && config.security.enable_ml_dsa,
        historical_git_exposure: "not_assessed",
        core_dumps_disabled_config: config.security.disable_core_dumps,
        mlock_check_enabled_config: config.security.check_mlock,
        counts: Counts::default(),
        by_rp: by_rp.then(BTreeMap::new),
        recommendations: Vec::new(),
    };
    scan(&mut report, &root, encrypted)?;
    report.recommendations = guidance(&report);
    match output {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|_| Error::Serialization("Cannot serialize audit report".into()))?
        ),
        OutputFormat::Plain => {
            println!("Crypto audit (configured human store only)");
            println!(
                "Backend: {} | Entries: {} | Scan complete: {} | Skipped: {}",
                report.backend, report.counts.total, report.scan_complete, report.skipped_entries
            );
            println!(
                "P-384 registration enabled: {}",
                report.p384_registration_enabled
            );
            println!(
                "ML-DSA compiled: {} | Registration enabled: {}",
                report.ml_dsa_compiled, report.ml_dsa_registration_enabled
            );
            println!("Signature algorithm metadata:");
            for (name, count) in &report.counts.signatures {
                println!("  {name}: {count}");
            }
            println!("Storage protection hints (not cryptographic verification):");
            for (name, count) in &report.counts.storage {
                println!("  {name}: {count}");
            }
            println!(
                "Core dumps disabled (config): {} | Memory-lock check enabled (config): {}",
                report.core_dumps_disabled_config, report.mlock_check_enabled_config
            );
            println!("Historical Git exposure: not assessed");
            if let Some(by_rp) = &report.by_rp {
                println!("By RP (sensitive metadata):");
                for (rp, counts) in by_rp {
                    println!(
                        "  {rp}: {} entries; signatures {:?}; storage {:?}",
                        counts.total, counts.signatures, counts.storage
                    );
                }
            }
            println!("How to improve security:");
            for note in &report.recommendations {
                println!("  - {note}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(inspect: bool, by_rp: bool) -> Report {
        Report {
            scope: "configured_human_store_only",
            backend: "local",
            inspect_credentials: inspect,
            scan_complete: true,
            skipped_entries: 0,
            scan_limit: MAX_ENTRIES,
            p384_compiled: true,
            p384_registration_enabled: false,
            ml_dsa_compiled: false,
            ml_dsa_registration_enabled: false,
            historical_git_exposure: "not_assessed",
            core_dumps_disabled_config: true,
            mlock_check_enabled_config: true,
            counts: Counts::default(),
            by_rp: by_rp.then(BTreeMap::new),
            recommendations: Vec::new(),
        }
    }

    #[test]
    fn cli_requires_explicit_inspection_and_rp_output() {
        use clap::Parser;
        use passless_core::config::{Commands, CryptoAction};

        let args = Args::try_parse_from(["passless", "crypto", "audit"]).unwrap();
        assert!(matches!(
            args.command,
            Some(Commands::Crypto {
                action: CryptoAction::Audit {
                    inspect_credentials: false,
                    by_rp: false,
                    output: OutputFormat::Plain,
                },
            })
        ));
        let args = Args::try_parse_from([
            "passless",
            "crypto",
            "audit",
            "--inspect-credentials",
            "--by-rp",
            "--output",
            "json",
        ])
        .unwrap();
        assert!(matches!(
            args.command,
            Some(Commands::Crypto {
                action: CryptoAction::Audit {
                    inspect_credentials: true,
                    by_rp: true,
                    output: OutputFormat::Json,
                },
            })
        ));
    }

    #[test]
    fn guidance_preserves_recovery_and_explains_pq_limits() {
        let mut audit = report(true, false);
        audit.counts.record("ES256", "local_plaintext");
        let text = guidance(&audit).join(" ");
        assert!(text.contains("enable_p384 = true under [security]"));
        assert!(text.contains("ML-DSA remains experimental"));
        assert!(text.contains("verify its algorithm and sign-in"));
        assert!(text.contains("Never delete the only working credential"));
        assert!(text.contains("not encrypted by Passless"));
    }

    #[test]
    fn audit_is_redacted_and_does_not_inspect_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let rp = dir.path().join("example.com");
        fs::create_dir(&rp).unwrap();
        let path = rp.join("01.bin");
        let fixture = serde_cbor::to_vec(&serde_json::json!({
            "rp": {"id": "example.com"},
            "alg": -48,
            "private_key": "SECRET_FIXTURE",
            "user": {"name": "ACCOUNT_FIXTURE"}
        }))
        .unwrap();
        fs::write(&path, &fixture).unwrap();
        fs::write(rp.join("02.bin"), b"invalid").unwrap();
        let mut metadata = report(false, false);
        scan(&mut metadata, dir.path(), false).unwrap();
        assert_eq!(metadata.counts.signatures["not_inspected"], 2);
        let mut inspected = report(true, false);
        scan(&mut inspected, dir.path(), false).unwrap();
        assert_eq!(inspected.counts.signatures["ML-DSA-44"], 1);
        assert_eq!(inspected.counts.signatures["unreadable"], 1);
        assert!(!inspected.scan_complete);
        let json = serde_json::to_string(&inspected).unwrap();
        for secret in ["SECRET_FIXTURE", "ACCOUNT_FIXTURE", "example.com", "01.bin"] {
            assert!(!json.contains(secret));
        }
        assert_eq!(fs::read(path).unwrap(), fixture);
        let mut grouped = report(true, true);
        scan(&mut grouped, dir.path(), false).unwrap();
        assert_eq!(grouped.by_rp.unwrap()["example.com"].total, 2);
    }

    #[test]
    fn unsafe_rp_names_are_skipped_even_in_grouped_output() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["secret\\invalid", "secret\x1b[31m", " secret"] {
            let rp = dir.path().join(name);
            fs::create_dir(&rp).unwrap();
            fs::write(rp.join("01.bin"), b"invalid").unwrap();
        }
        let mut audit = report(false, true);
        scan(&mut audit, dir.path(), false).unwrap();
        assert_eq!(audit.skipped_entries, 3);
        assert!(!audit.scan_complete);
        assert!(!serde_json::to_string(&audit).unwrap().contains("secret"));
    }

    #[test]
    fn guidance_reports_unknown_algorithms_and_disabled_host_hardening() {
        let mut audit = report(true, false);
        audit.core_dumps_disabled_config = false;
        audit.mlock_check_enabled_config = false;
        audit.counts.record("unknown_algorithm", "local_plaintext");
        let text = guidance(&audit).join(" ");
        assert!(text.contains("Unknown signature metadata"));
        assert!(text.contains("disable_core_dumps = true"));
        assert!(text.contains("check_mlock = true"));
    }

    #[test]
    fn packet_hints_never_claim_hybrid_security() {
        fn message(algorithms: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            for &algorithm in algorithms {
                out.extend([0xc1, 11, 3, 0, 0, 0, 0, 0, 0, 0, 0, algorithm, 1]);
            }
            out.extend([0xd2, 1, 2]);
            out
        }
        assert_eq!(storage_hint(&message(&[35])), "hybrid_candidate_unverified");
        assert_eq!(
            storage_hint(&message(&[35, 18])),
            "classical_recipient_observed"
        );
        assert_eq!(storage_hint(&message(&[35, 0])), "openpgp_unknown");
        assert_eq!(storage_hint(&[0xc1, 255, 0]), "openpgp_unknown");
        assert_eq!(
            storage_hint(&[0xc1, 4, 6, 0, 35, 1, 0xd2, 1, 2]),
            "hybrid_candidate_unverified"
        );
        assert_eq!(
            storage_hint(&[0xc1, 4, 6, 0, 25, 1, 0xd2, 1, 2]),
            "classical_recipient_observed"
        );
        assert_eq!(
            storage_hint(b"-----BEGIN PGP MESSAGE-----"),
            "openpgp_unknown"
        );
    }

    #[test]
    #[ignore = "requires disposable GnuPG keyring from tests/crypto/p384-pass-roundtrip.sh"]
    fn real_gpg_crypto_audit() {
        use soft_fido2::{CredentialKeyProvider, SoftwareCredentialKeyProvider};

        let home = std::env::var("GNUPGHOME").expect("isolated GNUPGHOME");
        assert!(Path::new(&home).join("passless-p384-test").is_file());
        let recipient = std::env::var("PASSLESS_P384_TEST_RECIPIENT").expect("test recipient");
        let dir = tempfile::tempdir().unwrap();
        let rp = dir.path().join("example.com");
        fs::create_dir(&rp).unwrap();
        let generated = SoftwareCredentialKeyProvider.generate(-35).unwrap();
        let credential = soft_fido2::Credential {
            id: vec![1],
            rp: soft_fido2_ctap::types::RelyingParty {
                id: "example.com".into(),
                name: None,
            },
            user: soft_fido2_ctap::types::User {
                id: vec![2],
                name: Some("ACCOUNT_FIXTURE".into()),
                display_name: None,
            },
            sign_count: 7,
            alg: -35,
            key: generated.key,
            created: 0,
            discoverable: true,
            backup_state: soft_fido2::CredentialBackupState::NotEligible,
            extensions: soft_fido2::Extensions::default(),
        };
        let encoded = Zeroizing::new(
            crate::storage::credential::Credential::from_soft_fido2(&credential)
                .to_bytes()
                .unwrap(),
        );
        let path = rp.join("01.gpg");
        let mut gpg = Command::new("gpg")
            .args(["--batch", "--yes", "--trust-model", "always", "--recipient"])
            .arg(recipient)
            .arg("--output")
            .arg(&path)
            .arg("--encrypt")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        gpg.stdin.take().unwrap().write_all(&encoded).unwrap();
        assert!(gpg.wait().unwrap().success());
        let before = fs::read(&path).unwrap();

        let mut metadata = report(false, false);
        scan(&mut metadata, dir.path(), true).unwrap();
        assert_eq!(metadata.counts.signatures["not_inspected"], 1);
        assert_eq!(metadata.counts.storage["classical_recipient_observed"], 1);
        let mut inspected = report(true, false);
        scan(&mut inspected, dir.path(), true).unwrap();
        assert_eq!(inspected.counts.signatures["ES384"], 1);
        assert_eq!(inspected.counts.storage["classical_recipient_observed"], 1);
        assert!(
            !serde_json::to_string(&inspected)
                .unwrap()
                .contains("ACCOUNT_FIXTURE")
        );
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn symlinks_are_not_followed_and_mark_scan_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let rp = dir.path().join("example.com");
        fs::create_dir(&rp).unwrap();
        std::os::unix::fs::symlink("/dev/zero", rp.join("01.bin")).unwrap();
        let mut audit = report(true, false);
        scan(&mut audit, dir.path(), false).unwrap();
        assert_eq!(audit.counts.total, 0);
        assert_eq!(audit.skipped_entries, 1);
        assert!(!audit.scan_complete);
    }
}
