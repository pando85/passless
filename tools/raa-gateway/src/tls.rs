//! The certificate of the port for clients ([`ServerTls`]), and what the peers' certificate ([`crate::peer::PeerTls`])
//! needs too: reading PEM files, and following them while they change.

use crate::audit::rfc3339_seconds;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, Error, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How often the certificate files are looked at.
pub const DEFAULT_RELOAD: Duration = Duration::from_secs(10);
/// The log tells of a certificate that ends this soon, or in the last third of its time if that is shorter,
const EXPIRY_NOTICE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// so often.
const EXPIRY_REPEAT: Duration = Duration::from_secs(24 * 60 * 60);

/// PEM files: the certificate with its chain, and its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// The certificate that clients see, as last read.
#[derive(Clone)]
pub struct ServerTls {
    files: Arc<CertFiles>,
    current: Arc<Mutex<Loaded>>,
}

#[derive(Clone)]
struct Loaded {
    digest: [u8; 32],
    valid: Validity,
    config: Arc<ServerConfig>,
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ServerTls").field(&self.files).finish()
    }
}

impl ServerTls {
    /// Read the files. A certificate that every client would refuse is an error: one that is not for the key, or
    /// not valid now. Whether clients trust its CA is not known here. [`Self::watch`] looks at them again.
    pub fn load(files: CertFiles) -> Result<Self, String> {
        let loaded = Loaded::read(&files, None)?.expect("nothing to be equal to");
        Ok(Self {
            files: Arc::new(files),
            current: Arc::new(Mutex::new(loaded)),
        })
    }

    fn current(&self) -> Loaded {
        let current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        current.clone()
    }

    /// For the next connection.
    pub fn config(&self) -> Arc<ServerConfig> {
        self.current().config
    }

    /// Read the files again. New connections use what changed; an error leaves all as it was.
    pub fn reload(&self) -> Result<bool, String> {
        let before = self.current().digest;
        let Some(loaded) = Loaded::read(&self.files, Some(before))? else {
            return Ok(false);
        };
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = loaded;
        Ok(true)
    }

    /// Keep the certificate current, and tell in the log when it needs a new one.
    pub async fn watch(&self) {
        let notice = |now| {
            let valid = self.current().valid;
            valid.notice(now, &self.files.cert, "clients refuse it")
        };
        let tls = self.clone();
        watch("tls", DEFAULT_RELOAD, move || tls.reload(), notice).await;
    }
}

impl Loaded {
    /// `None` if the files' content has the digest `known`.
    fn read(files: &CertFiles, known: Option<[u8; 32]>) -> Result<Option<Self>, String> {
        let (cert, key) = (read(&files.cert)?, read(&files.key)?);
        let digest = digest(&[&cert, &key]);
        if known == Some(digest) {
            return Ok(None);
        }
        let chain = certificates(&files.cert, &cert)?;
        let valid = Validity::of(&chain).map_err(|e| format!("{}: {e}", files.cert.display()))?;
        let key = private_key(&files.key, &key)?;
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .and_then(|config| config.with_no_client_auth().with_single_cert(chain, key))
            .map_err(|e| format!("{}: {e}", files.key.display()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Some(Self {
            digest,
            valid,
            config: Arc::new(config),
        }))
    }
}

/// From when and until when a certificate is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Validity {
    pub begins: SystemTime,
    pub ends: SystemTime,
}

impl Validity {
    /// The dates in the first certificate of `chain`, if it is valid now.
    fn of(chain: &[CertificateDer<'static>]) -> Result<Self, String> {
        // The verifier looks at the dates before all else, and its errors have them. So any CA will do.
        let mut roots = RootCertStore::empty();
        roots.add(chain[0].clone()).map_err(|e| e.to_string())?;
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|e| e.to_string())?;
        let name = ServerName::from(std::net::Ipv4Addr::LOCALHOST);
        let verify = |at| {
            let verified = verifier.verify_server_cert(&chain[0], &[], &name, &[], at);
            verified.err()
        };
        let at = |time: UnixTime| SystemTime::UNIX_EPOCH + Duration::from_secs(time.as_secs());
        let begins = match verify(UnixTime::since_unix_epoch(Duration::ZERO)) {
            Some(Error::InvalidCertificate(CertificateError::NotValidYetContext {
                not_before,
                ..
            })) => at(not_before),
            _ => SystemTime::UNIX_EPOCH,
        };
        let ends = match verify(UnixTime::since_unix_epoch(Duration::from_secs(u64::MAX))) {
            Some(Error::InvalidCertificate(CertificateError::ExpiredContext {
                not_after, ..
            })) => at(not_after),
            // Such as an extension that nobody knows.
            Some(e) => return Err(e.to_string()),
            None => return Err("it never ends".into()),
        };
        let now = SystemTime::now();
        if ends < now {
            return Err(format!("it has expired ({})", rfc3339_seconds(ends)));
        }
        if now < begins {
            return Err(format!("not valid before {}", rfc3339_seconds(begins)));
        }
        Ok(Self { begins, ends })
    }

    /// What the log should say at `now` about the end of the certificate `cert`; `then` is what its end means.
    pub fn notice(&self, now: SystemTime, cert: &Path, then: &str) -> Option<(log::Level, String)> {
        let Self { begins, ends } = *self;
        let lifetime = ends.duration_since(begins).unwrap_or_default();
        let (cert, at) = (cert.display(), rfc3339_seconds(ends));
        if ends <= now {
            let notice = format!("{cert} has expired ({at}), and {then}");
            Some((log::Level::Error, notice))
        } else if ends <= now + EXPIRY_NOTICE.min(lifetime / 3) {
            Some((log::Level::Warn, format!("{cert} expires soon: {at}")))
        } else {
            None
        }
    }
}

/// Look every `interval` whether the certificate files changed, with `reload`, and tell in the log of errors and of
/// what `notice` says. `whose` begins each line.
pub(crate) async fn watch(
    whose: &str,
    interval: Duration,
    reload: impl Fn() -> Result<bool, String> + Clone + Send + 'static,
    notice: impl Fn(SystemTime) -> Option<(log::Level, String)>,
) {
    let mut problem = None;
    let mut told = None;
    loop {
        tokio::time::sleep(interval).await;
        let reloaded = tokio::task::spawn_blocking(reload.clone())
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        match reloaded {
            Ok(changed) => {
                if changed {
                    log::info!("{whose}: read the changed certificate files");
                    told = None;
                }
                problem = None;
            }
            // Perhaps in the middle of a change: the next look finds the rest.
            Err(e) => {
                if problem.as_ref() != Some(&e) {
                    log::error!("{whose}: still using the previous certificate: {e}");
                }
                problem = Some(e);
            }
        }
        if let Some((level, notice)) = notice(SystemTime::now())
            && is_due(told, level, Instant::now())
        {
            log::log!(level, "{whose}: {notice}");
            told = Some((level, Instant::now()));
        }
    }
}

/// Whether to say something at `now` that was last said as in `told`.
fn is_due(told: Option<(log::Level, Instant)>, level: log::Level, now: Instant) -> bool {
    told.is_none_or(|(before, at)| before != level || now.duration_since(at) >= EXPIRY_REPEAT)
}

/// Named, since another crate in the process may bring a second one.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

pub(crate) fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Of the files' content, to see a change.
pub(crate) fn digest(files: &[&[u8]]) -> [u8; 32] {
    files
        .iter()
        .fold(Sha256::new(), |all, content| {
            all.chain_update(Sha256::digest(content))
        })
        .finalize()
        .into()
}

/// At least one.
pub(crate) fn certificates(
    path: &Path,
    pem: &[u8],
) -> Result<Vec<CertificateDer<'static>>, String> {
    let all: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        // Without its text, as for the key: that may be in the wrong file.
        .unwrap_or_default();
    if all.is_empty() {
        return Err(format!(
            "{}: no certificates in PEM format, with their line breaks",
            path.display()
        ));
    }
    Ok(all)
}

pub(crate) fn private_key(path: &Path, pem: &[u8]) -> Result<PrivateKeyDer<'static>, String> {
    // The parser's error has a line of the file in it, and with lost line breaks that is the key.
    PrivateKeyDer::from_pem_slice(pem).map_err(|_| {
        format!(
            "{}: no private key in PEM format, with its line breaks",
            path.display()
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use rcgen::{CertificateParams, CustomExtension, KeyPair};
    use tokio_rustls::TlsConnector;

    /// Write a certificate for `gateway.test` as `change` makes it, and its key.
    pub(crate) fn issue(dir: &Path, change: impl FnOnce(&mut CertificateParams)) -> CertFiles {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["gateway.test".to_string()]).unwrap();
        change(&mut params);
        let files = CertFiles {
            cert: dir.join("tls.crt"),
            key: dir.join("tls.key"),
        };
        std::fs::write(&files.cert, params.self_signed(&key).unwrap().pem()).unwrap();
        std::fs::write(&files.key, key.serialize_pem()).unwrap();
        files
    }

    /// A client that trusts only the certificate that is in `files` now.
    pub(crate) fn client(files: &CertFiles) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(&files.cert).unwrap())
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    fn load(files: &CertFiles) -> Result<ServerTls, String> {
        ServerTls::load(files.clone())
    }

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    #[test]
    fn files_that_clients_would_refuse_are_an_error_and_change_nothing() {
        let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let files = issue(dir.path(), |_| {});
        let tls = load(&files).unwrap();
        assert!(!tls.reload().unwrap());
        let (before, good) = (tls.config(), std::fs::read(&files.cert).unwrap());
        let refused = |expected: &str| {
            let error = load(&files).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
            assert_eq!(tls.reload().unwrap_err(), error);
            assert!(Arc::ptr_eq(&before, &tls.config()));
        };
        // One of the two files has changed already.
        let next = issue(other.path(), |_| {});
        std::fs::copy(&next.cert, &files.cert).unwrap();
        refused("tls.key: ");
        std::fs::write(&files.cert, "").unwrap();
        refused("tls.crt: no certificates in PEM format");
        std::fs::remove_file(&files.cert).unwrap();
        refused("cannot read ");
        std::fs::write(&files.cert, &good).unwrap();
        // The errors end up in the log.
        let key = std::fs::read_to_string(&files.key).unwrap();
        std::fs::write(&files.key, key.replace('\n', " ")).unwrap();
        refused("tls.key: no private key in PEM format, with its line breaks");
        issue(dir.path(), |params| {
            params.not_after = rcgen::date_time_ymd(2020, 1, 1);
        });
        refused("tls.crt: it has expired (2020-01-01");
        issue(dir.path(), |params| {
            params.not_before = (SystemTime::now() + DAY).into();
        });
        refused("tls.crt: not valid before ");
        issue(dir.path(), |params| {
            let mut unknown = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 1], vec![5, 0]);
            unknown.set_criticality(true);
            params.custom_extensions = vec![unknown];
        });
        refused("UnsupportedCriticalExtension");

        issue(dir.path(), |_| {});
        assert!(tls.reload().unwrap());
        assert!(!Arc::ptr_eq(&before, &tls.config()));
    }

    /// Also of one that its owner made with `openssl req -x509`, which is a CA by itself.
    #[test]
    fn the_end_of_a_certificate_is_told_before_it_comes() {
        for is_ca in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (begins, ends) = ((2024, 2, 29), (2090, 5, 17));
            let files = issue(dir.path(), |params| {
                params.not_before = rcgen::date_time_ymd(begins.0, begins.1, begins.2);
                params.not_after = rcgen::date_time_ymd(ends.0, ends.1, ends.2);
                if is_ca {
                    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                }
            });
            let valid = load(&files).unwrap().current().valid;
            let date = |(year, month, day)| rcgen::date_time_ymd(year, month, day).into();
            let (begins, ends) = (date(begins), date(ends));
            assert_eq!(valid, Validity { begins, ends });
            let notice = |now| valid.notice(now, &files.cert, "clients refuse it");
            assert_eq!(notice(SystemTime::now()), None);
            assert_eq!(notice(ends - DAY * 8), None);
            let (level, text) = notice(ends - DAY * 6).unwrap();
            assert_eq!(level, log::Level::Warn);
            assert!(text.contains("tls.crt expires soon: 2090-05-17"), "{text}");
            let (level, text) = notice(ends + DAY).unwrap();
            assert_eq!(level, log::Level::Error);
            assert!(text.contains("has expired (2090-05-17"), "{text}");
            assert!(text.ends_with("and clients refuse it"), "{text}");
        }
        let now = Instant::now();
        let (warn, error) = (log::Level::Warn, log::Level::Error);
        assert!(is_due(None, warn, now));
        assert!(!is_due(Some((warn, now)), warn, now + DAY / 2));
        assert!(is_due(Some((warn, now)), warn, now + DAY));
        // The end itself is not news from yesterday.
        assert!(is_due(Some((warn, now)), error, now));
    }
}
