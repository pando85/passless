//! HashiCorp Vault (KV version 2) credential storage for agent profiles, unlocked by the user's own
//! access token.
//!
//! The store starts locked. [`CredentialStorage::unlock`] logs in to Vault's JWT auth method with the
//! token the user's MCP client presented to the gateway, so Vault itself verifies it and its policy
//! limits the session to that user's folder; the daemon has no Vault credential of its own. The Vault
//! token is kept in memory only and revoked when the store locks: on [`CredentialStorage::lock`], or
//! [`UNLOCK_TTL`] after the last unlock. The gateway presents the user's current token again while they
//! are active, so a user removed at the identity provider or in Vault loses the store within that time.
//!
//! A credential is one secret, `<prefix>/<subject>/<RP ID>:<credential ID>`, holding an
//! [`envelope`](crate::storage::envelope): Vault, its administrators and its backups see which sites a
//! user has passkeys for, not the keys.
//!
//! What is cached while unlocked: the list of names, and the envelopes as Vault returned them. A cached
//! envelope is as safe in memory as in Vault, so a repeated sign-in needs no read from Vault while a
//! private key is only decrypted for the operation that uses it. The list is read again after
//! [`LIST_TTL`], which bounds how long a passkey deleted, or an access revoked, in Vault still works.

use crate::storage::credential::Credential;
use crate::storage::envelope::{KeyRing, Record, StoreCipher};
use crate::storage::rp_id::validate_rp_id_for_storage;
use crate::storage::{CredentialFilter, CredentialStorage};
use crate::util::bytes_to_hex;

use passless_core::agent::config::VaultConfig;

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use log::{debug, error, info, warn};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

/// How long one unlock lasts at most; the Vault token's own TTL may end it earlier.
pub const UNLOCK_TTL: Duration = Duration::from_secs(15 * 60);
/// How long names and envelopes are cached. A sign-in that writes the counter also notices a deletion or
/// a revocation at once; with `constant_signature_counter` nothing is written.
pub const LIST_TTL: Duration = Duration::from_secs(60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SUBJECT_LEN: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    /// No user token has unlocked the store, or its Vault token ended.
    Locked,
    NotFound,
    /// Vault refused: 403, or 400 with its reason (a login that fails the role's checks).
    Refused(String),
    /// Someone else wrote the secret since it was read.
    Changed,
    Unavailable(String),
    Invalid(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("the Vault store is locked: no user token has unlocked it"),
            Self::NotFound => f.write_str("not found in Vault"),
            Self::Refused(reason) => write!(f, "Vault refused the request: {reason}"),
            Self::Changed => f.write_str("the secret was changed in Vault meanwhile"),
            Self::Unavailable(reason) => write!(f, "Vault is unavailable: {reason}"),
            Self::Invalid(reason) => f.write_str(reason),
        }
    }
}

type Result<T> = std::result::Result<T, VaultError>;

/// The Vault token of one user.
struct Session {
    token: Zeroizing<String>,
    subject: String,
    cipher: StoreCipher,
    expires_at: Instant,
}

struct CachedEnvelope {
    bytes: Vec<u8>,
    version: u64,
    read_at: Instant,
}

pub struct VaultStorage {
    client: Client,
    keys: Arc<KeyRing>,
    session: Option<Session>,
    /// Credential ID to RP ID.
    names: HashMap<Vec<u8>, String>,
    listed_at: Instant,
    envelopes: HashMap<Vec<u8>, CachedEnvelope>,
    iteration: std::vec::IntoIter<Vec<u8>>,
}

impl VaultStorage {
    pub fn new(config: VaultConfig, keys: Arc<KeyRing>) -> passless_core::Result<Self> {
        Ok(Self {
            client: Client::new(config)?,
            keys,
            session: None,
            names: HashMap::new(),
            listed_at: Instant::now(),
            envelopes: HashMap::new(),
            iteration: Vec::new().into_iter(),
        })
    }

    /// Log in with `user_token`. Unlocking again as the same user, with a refreshed token, extends
    /// the session and keeps the cache; if that fails the current session goes on until it ends.
    fn log_in(&mut self, user_token: &str) -> Result<usize> {
        let subject = subject(user_token, &self.client.config.user_claim)?;
        self.end_if_expired();
        if self.session.as_ref().is_some_and(|s| s.subject != subject) {
            return Err(VaultError::Invalid(
                "the store is in use by another user: give each user their own profile".to_string(),
            ));
        }
        let auth = self.client.log_in(user_token)?;
        let token = Zeroizing::new(
            auth["client_token"]
                .as_str()
                .ok_or_else(|| VaultError::Unavailable("no token in the login response".into()))?
                .to_string(),
        );
        let names = match self.client.list(&token, &subject) {
            Ok(names) => names,
            Err(e) => {
                self.client.revoke(&token);
                return Err(e);
            }
        };
        let session = Session {
            token,
            cipher: StoreCipher::new(self.keys.clone(), format!("vault:{subject}")),
            subject,
            expires_at: Instant::now() + lifetime(&auth),
        };
        if let Some(previous) = self.session.replace(session) {
            self.client.revoke(&previous.token);
        }
        self.set_names(names);
        Ok(self.names.len())
    }

    fn set_names(&mut self, names: HashMap<Vec<u8>, String>) {
        self.envelopes.retain(|id, _| names.contains_key(id));
        self.names = names;
        self.listed_at = Instant::now();
    }

    fn log_out(&mut self) {
        if let Some(session) = self.session.take() {
            self.client.revoke(&session.token);
            info!("Vault store of {} is locked", session.subject);
        }
        self.names.clear();
        self.envelopes.clear();
        self.iteration = Vec::new().into_iter();
    }

    fn end_if_expired(&mut self) {
        let expired = self
            .session
            .as_ref()
            .is_some_and(|session| Instant::now() >= session.expires_at);
        if expired {
            debug!("the Vault session ended");
            self.log_out();
        }
    }

    /// Run `request` with the session's token. A 403 means the token was revoked or the user lost
    /// access, so the store locks and forgets what it cached.
    fn with_session<T>(
        &mut self,
        request: impl FnOnce(&Client, &Session) -> Result<T>,
    ) -> Result<T> {
        self.end_if_expired();
        let session = self.session.as_ref().ok_or(VaultError::Locked)?;
        let result = request(&self.client, session);
        if let Err(VaultError::Refused(reason)) = &result {
            warn!("Vault refused {}: {reason}", session.subject);
            self.log_out();
        }
        result
    }

    fn refresh_names(&mut self) -> Result<()> {
        if self.session.is_some() && self.listed_at.elapsed() < LIST_TTL {
            self.end_if_expired();
            return Ok(());
        }
        let names =
            self.with_session(|client, session| client.list(&session.token, &session.subject))?;
        self.set_names(names);
        Ok(())
    }

    /// The current envelope of a listed credential, from the cache or Vault.
    fn envelope(&mut self, id: &[u8]) -> Result<&CachedEnvelope> {
        let fresh = self
            .envelopes
            .get(id)
            .is_some_and(|envelope| envelope.read_at.elapsed() < LIST_TTL);
        if !fresh {
            let rp_id = self.names.get(id).ok_or(VaultError::NotFound)?.clone();
            let read = self.with_session(|client, session| {
                client.read(&session.token, &session.subject, &secret_name(&rp_id, id))
            });
            match read {
                Ok(envelope) => {
                    self.envelopes.insert(id.to_vec(), envelope);
                }
                Err(e) => {
                    self.envelopes.remove(id);
                    if e == VaultError::NotFound {
                        self.names.remove(id);
                    }
                    return Err(e);
                }
            }
        }
        self.envelopes.get(id).ok_or(VaultError::NotFound)
    }

    fn load(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
        self.refresh_names()?;
        let rp_id = self.names.get(id).ok_or(VaultError::NotFound)?.clone();
        self.envelope(id)?;
        let session = self.session.as_ref().ok_or(VaultError::Locked)?;
        let envelope = self.envelopes.get(id).ok_or(VaultError::NotFound)?;
        let record = Record::Credential { rp_id: &rp_id, id };
        let plaintext = session
            .cipher
            .open(record, &envelope.bytes)
            .map_err(|e| VaultError::Invalid(format!("{}: {e}", secret_name(&rp_id, id))))?;
        Credential::from_bytes(&plaintext)
            .map(|credential| credential.to_soft_fido2())
            .map_err(|_| VaultError::Invalid("the stored credential is malformed".to_string()))
    }

    fn store(&mut self, credential: &soft_fido2::Credential) -> Result<()> {
        let known = self.names.contains_key(&credential.id);
        self.refresh_names()?;
        // Deleted in Vault since it was read: an update must not create it again.
        if known && !self.names.contains_key(&credential.id) {
            return Err(VaultError::NotFound);
        }
        let rp_id = validate_rp_id_for_storage(&credential.rp.id)
            .map_err(|e| VaultError::Invalid(e.to_string()))?;
        let id = &credential.id;
        // Check-and-set: 0 only creates, a version only replaces that version.
        let version = if self.names.contains_key(id) {
            self.envelope(id)?.version
        } else {
            0
        };
        let plaintext = Zeroizing::new(
            Credential::from_soft_fido2(credential)
                .to_bytes()
                .map_err(|_| VaultError::Invalid("the credential cannot be encoded".into()))?,
        );
        let record = Record::Credential {
            rp_id: rp_id.as_str(),
            id,
        };
        let name = secret_name(rp_id.as_str(), id);
        let written = self.with_session(|client, session| {
            let bytes = session.cipher.seal(record, &plaintext);
            let version = client.write(&session.token, &session.subject, &name, &bytes, version)?;
            Ok(CachedEnvelope {
                bytes,
                version,
                read_at: Instant::now(),
            })
        });
        match written {
            Ok(envelope) => {
                self.names.insert(id.clone(), rp_id.to_string());
                self.envelopes.insert(id.clone(), envelope);
                Ok(())
            }
            Err(e) => {
                // Whether it was written is unknown: read it again next time.
                self.envelopes.remove(id);
                if e == VaultError::NotFound {
                    self.names.remove(id);
                }
                Err(e)
            }
        }
    }

    fn remove(&mut self, id: &[u8]) -> Result<()> {
        self.refresh_names()?;
        let rp_id = self.names.get(id).ok_or(VaultError::NotFound)?.clone();
        self.with_session(|client, session| {
            client.delete(&session.token, &session.subject, &secret_name(&rp_id, id))
        })?;
        self.names.remove(id);
        self.envelopes.remove(id);
        Ok(())
    }

    fn select(&self, filter: &CredentialFilter) -> Vec<Vec<u8>> {
        let mut ids: Vec<Vec<u8>> = self
            .names
            .iter()
            .filter(|(id, rp_id)| match filter {
                CredentialFilter::None => true,
                CredentialFilter::ById(wanted) => *id == wanted,
                CredentialFilter::ByRp(wanted) => *rp_id == wanted,
                CredentialFilter::ByHash(hash) => {
                    <[u8; 32]>::from(Sha256::digest(rp_id.as_bytes())) == *hash
                }
            })
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }
}

impl Drop for VaultStorage {
    fn drop(&mut self) {
        self.log_out();
    }
}

fn reported(e: VaultError) -> soft_fido2::Error {
    match e {
        VaultError::NotFound => soft_fido2::Error::DoesNotExist,
        e => {
            error!("Vault store: {e}");
            soft_fido2::Error::Other
        }
    }
}

impl CredentialStorage for VaultStorage {
    fn read_first(
        &mut self,
        filter: CredentialFilter,
    ) -> soft_fido2::Result<soft_fido2::Credential> {
        self.refresh_names().map_err(reported)?;
        self.iteration = self.select(&filter).into_iter();
        self.read_next()
    }

    fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
        loop {
            let id = self
                .iteration
                .next()
                .ok_or(soft_fido2::Error::DoesNotExist)?;
            match self.load(&id) {
                // Deleted since it was listed.
                Err(VaultError::NotFound) => continue,
                result => return result.map_err(reported),
            }
        }
    }

    fn read(&mut self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
        self.load(id).map_err(reported)
    }

    fn write(&mut self, credential: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
        self.store(&credential.to_owned()).map_err(reported)
    }

    fn delete(&mut self, id: &[u8]) -> soft_fido2::Result<()> {
        self.remove(id).map_err(reported)
    }

    fn count_credentials(&self) -> usize {
        self.names.len()
    }

    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        self.session.as_ref()?;
        let rp_id = rp_id.trim();
        Some(
            self.names
                .values()
                .filter(|stored| stored.eq_ignore_ascii_case(rp_id))
                .count(),
        )
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        self.session.as_ref()?;
        let mut all: Vec<_> = self
            .names
            .iter()
            .map(|(id, rp_id)| (rp_id.clone(), id.clone()))
            .collect();
        all.sort();
        Some(all)
    }

    fn cleanup_expired_cache(&mut self) {
        self.end_if_expired();
        self.envelopes
            .retain(|_, envelope| envelope.read_at.elapsed() < LIST_TTL);
    }

    fn unlock(&mut self, user_token: &str) -> std::result::Result<usize, String> {
        self.log_in(user_token).map_err(|e| e.to_string())
    }

    fn lock(&mut self) {
        self.log_out();
    }
}

fn lifetime(auth: &Value) -> Duration {
    match auth["lease_duration"].as_u64() {
        // 0: the token itself never expires.
        None | Some(0) => UNLOCK_TTL,
        Some(seconds) => UNLOCK_TTL.min(Duration::from_secs(seconds)),
    }
}

fn secret_name(rp_id: &str, id: &[u8]) -> String {
    format!("{rp_id}:{}", bytes_to_hex(id))
}

fn parse_secret_name(name: &str) -> Option<(Vec<u8>, String)> {
    let (rp_id, id) = name.rsplit_once(':')?;
    let id = hex::decode(id).ok().filter(|id| !id.is_empty())?;
    validate_rp_id_for_storage(rp_id).ok()?;
    Some((id, rp_id.to_string()))
}

/// The user's folder: the claim Vault names the user after. Read without verifying the token, as Vault
/// verifies it at login and its policy opens only that user's folder. Characters that mean something
/// in a Vault path or policy are refused.
fn subject(user_token: &str, claim: &str) -> Result<String> {
    let invalid = |reason: &str| VaultError::Invalid(format!("the user's token {reason}"));
    let payload = user_token
        .split('.')
        .nth(1)
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok())
        .and_then(|payload| serde_json::from_slice::<Value>(&payload).ok())
        .ok_or_else(|| invalid("is not a JWT"))?;
    let subject = payload[claim]
        .as_str()
        .ok_or_else(|| invalid(&format!("has no '{claim}' claim")))?;
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-_.@|:=".contains(&b);
    if subject.is_empty()
        || subject.len() > MAX_SUBJECT_LEN
        || !subject.bytes().all(safe)
        || subject.bytes().all(|b| b == b'.')
    {
        return Err(invalid(&format!(
            "has a '{claim}' claim that cannot name a Vault folder"
        )));
    }
    Ok(subject.to_string())
}

struct Client {
    agent: ureq::Agent,
    base: Url,
    config: VaultConfig,
}

impl Client {
    fn new(config: VaultConfig) -> passless_core::Result<Self> {
        config.validate()?;
        let base = Url::parse(&config.address)
            .map_err(|e| passless_core::Error::Config(format!("vault address: {e}")))?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            // A redirect would carry the token to another host.
            .max_redirects(0)
            .http_status_as_error(false)
            // The system's certificates, or those of `SSL_CERT_FILE`, as for the other services.
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        Ok(Self {
            agent,
            base,
            config,
        })
    }

    /// `<address>/v1/<mount>/<rest>`; `mount` may have several segments, each of `rest` is one.
    fn url(&self, mount: &str, rest: &[&str]) -> Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| VaultError::Invalid("invalid Vault address".to_string()))?
            .pop_if_empty()
            .push("v1")
            .extend(mount.split('/'))
            .extend(rest);
        Ok(url)
    }

    fn secret(&self, kind: &str, subject: &str, name: Option<&str>) -> Result<Url> {
        let mut rest = vec![kind];
        rest.extend(self.config.prefix.split('/'));
        rest.push(subject);
        rest.extend(name);
        self.url(&self.config.kv_mount, &rest)
    }

    fn call(
        &self,
        method: &str,
        url: &Url,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let body = Zeroizing::new(body.map(Value::to_string).unwrap_or_default());
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .header("X-Vault-Request", "true");
        if method == "PATCH" {
            request = request.header("Content-Type", "application/merge-patch+json");
        }
        if let Some(token) = token {
            request = request.header("X-Vault-Token", token);
        }
        if let Some(namespace) = &self.config.namespace {
            request = request.header("X-Vault-Namespace", namespace);
        }
        let request = request
            .body(body.as_str())
            .map_err(|e| VaultError::Invalid(e.to_string()))?;
        let unavailable = |e: ureq::Error| VaultError::Unavailable(e.to_string());
        let mut response = self.agent.run(request).map_err(unavailable)?;
        let status = response.status().as_u16();
        let text = Zeroizing::new(response.body_mut().read_to_string().map_err(unavailable)?);
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let reason = || {
            let errors = value["errors"].as_array().into_iter().flatten();
            let reasons: Vec<&str> = errors.filter_map(Value::as_str).collect();
            let reason = reasons.join("; ").replace(char::is_control, " ");
            match reason.trim() {
                "" => format!("status {status}"),
                reason => reason.chars().take(300).collect(),
            }
        };
        match status {
            200..=299 => Ok(value),
            404 => Err(VaultError::NotFound),
            400 if reason().contains("check-and-set") => Err(VaultError::Changed),
            400 | 403 => Err(VaultError::Refused(reason())),
            _ => Err(VaultError::Unavailable(reason())),
        }
    }

    fn log_in(&self, user_token: &str) -> Result<Value> {
        let url = self.url("auth", &[])?;
        let url = {
            let mut url = url;
            url.path_segments_mut()
                .map_err(|()| VaultError::Invalid("invalid Vault address".to_string()))?
                .extend(self.config.auth_mount.split('/'))
                .push("login");
            url
        };
        let body = json!({ "role": self.config.role, "jwt": user_token });
        self.call("POST", &url, None, Some(&body))
            .map(|mut response| response["auth"].take())
    }

    /// Best effort: an unreachable Vault lets the token expire by itself.
    fn revoke(&self, token: &str) {
        let revoked = self
            .url("auth/token", &["revoke-self"])
            .and_then(|url| self.call("POST", &url, Some(token), None));
        match revoked {
            // Refused: it had already ended.
            Ok(_) | Err(VaultError::Refused(_)) => {}
            Err(e) => warn!("cannot revoke the Vault token, which ends when it expires: {e}"),
        }
    }

    fn list(&self, token: &str, subject: &str) -> Result<HashMap<Vec<u8>, String>> {
        let mut url = self.secret("metadata", subject, None)?;
        url.set_query(Some("list=true"));
        let response = match self.call("GET", &url, Some(token), None) {
            // A user without credentials.
            Err(VaultError::NotFound) => return Ok(HashMap::new()),
            result => result?,
        };
        let keys = response["data"]["keys"].as_array().into_iter().flatten();
        Ok(keys
            .filter_map(Value::as_str)
            .filter_map(|name| {
                let parsed = parse_secret_name(name);
                if parsed.is_none() {
                    warn!("ignoring a Vault secret that is not a credential");
                }
                parsed
            })
            .collect())
    }

    fn read(&self, token: &str, subject: &str, name: &str) -> Result<CachedEnvelope> {
        let url = self.secret("data", subject, Some(name))?;
        let response = self.call("GET", &url, Some(token), None)?;
        let data = &response["data"];
        let bytes = data["data"]["envelope"]
            .as_str()
            .and_then(|text| STANDARD.decode(text).ok())
            .ok_or_else(|| VaultError::Invalid(format!("{name}: not a passless envelope")))?;
        Ok(CachedEnvelope {
            bytes,
            version: data["metadata"]["version"].as_u64().unwrap_or(0),
            read_at: Instant::now(),
        })
    }

    /// Create a secret (`cas` 0), or replace the version `cas` of an existing one.
    ///
    /// Replacing is a PATCH: a plain write would bring back a secret deleted meanwhile with
    /// `vault kv delete`, which keeps its version number.
    fn write(
        &self,
        token: &str,
        subject: &str,
        name: &str,
        envelope: &[u8],
        cas: u64,
    ) -> Result<u64> {
        let url = self.secret("data", subject, Some(name))?;
        let body = json!({
            "options": { "cas": cas },
            "data": { "envelope": STANDARD.encode(envelope) },
        });
        let method = if cas == 0 { "POST" } else { "PATCH" };
        self.call(method, &url, Some(token), Some(&body))?["data"]["version"]
            .as_u64()
            .ok_or_else(|| VaultError::Unavailable("no version in the write response".into()))
    }

    /// Every version, with the metadata.
    fn delete(&self, token: &str, subject: &str, name: &str) -> Result<()> {
        let url = self.secret("metadata", subject, Some(name))?;
        self.call("DELETE", &url, Some(token), None).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::storage::envelope::tests::keyring;
    use crate::storage::local::tests::credential;

    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// Enough of Vault: JWT login (the token is the subject's), a KV store with check-and-set, and
    /// tokens that open only their subject's folder.
    #[derive(Default)]
    struct FakeVault {
        secrets: HashMap<String, (u64, Value)>,
        tokens: Vec<String>,
        requests: Vec<String>,
        down: bool,
    }

    impl FakeVault {
        fn start() -> (Arc<Mutex<Self>>, VaultConfig) {
            let vault = Arc::new(Mutex::new(Self::default()));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let config = VaultConfig {
                address: format!("http://{}", listener.local_addr().unwrap()),
                role: "passless".into(),
                auth_mount: "jwt".into(),
                kv_mount: "secret".into(),
                prefix: "passless".into(),
                user_claim: "sub".into(),
                namespace: None,
            };
            let state = vault.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = BufReader::new(stream.unwrap());
                    let mut head = Vec::new();
                    loop {
                        let mut line = String::new();
                        stream.read_line(&mut line).unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                        head.push(line.trim().to_string());
                    }
                    let header = |name: &str| {
                        head.iter().find_map(|line| {
                            let (key, value) = line.split_once(": ")?;
                            key.eq_ignore_ascii_case(name).then(|| value.to_string())
                        })
                    };
                    let length = header("content-length").map_or(0, |n| n.parse().unwrap());
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).unwrap();
                    let (method, path) = head[0]
                        .trim_end_matches(" HTTP/1.1")
                        .split_once(' ')
                        .unwrap();
                    let token = header("x-vault-token").unwrap_or_default();
                    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let (status, answer) =
                        state.lock().unwrap().answer(method, path, &token, &body);
                    let answer = answer.to_string();
                    let _ = write!(
                        stream.get_mut(),
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                }
            });
            (vault, config)
        }

        fn answer(&mut self, method: &str, path: &str, token: &str, body: &Value) -> (u16, Value) {
            let path = path.strip_prefix("/v1/").unwrap();
            self.requests.push(format!("{method} {path}"));
            if self.down {
                return (503, json!({ "errors": ["Vault is sealed"] }));
            }
            if path == "auth/jwt/login" {
                let token = subject(body["jwt"].as_str().unwrap(), "sub").unwrap();
                if token == "stranger" {
                    return (400, json!({ "errors": ["error validating token"] }));
                }
                self.tokens.push(token.clone());
                let auth = json!({ "client_token": token, "lease_duration": 900 });
                return (200, json!({ "auth": auth }));
            }
            let Some(at) = self.tokens.iter().position(|known| known == token) else {
                return (403, json!({ "errors": ["permission denied"] }));
            };
            if path == "auth/token/revoke-self" {
                self.tokens.remove(at);
                return (204, Value::Null);
            }
            let path = path.trim_end_matches("?list=true");
            let folder = format!("/passless/{token}");
            let Some((_, name)) = path.split_once(&folder) else {
                return (403, json!({ "errors": ["permission denied"] }));
            };
            let name = name.trim_start_matches('/').to_string();
            let key = format!("{token}/{name}");
            match (method, name.is_empty()) {
                ("GET", true) => {
                    let keys: Vec<&str> = self
                        .secrets
                        .keys()
                        .filter_map(|key| key.strip_prefix(&format!("{token}/")))
                        .collect();
                    match keys.is_empty() {
                        true => (404, json!({ "errors": [] })),
                        false => (200, json!({ "data": { "keys": keys } })),
                    }
                }
                ("GET", false) => match self.secrets.get(&key) {
                    Some((version, data)) => (
                        200,
                        json!({ "data": { "data": data, "metadata": { "version": version } } }),
                    ),
                    None => (404, json!({ "errors": [] })),
                },
                ("PATCH", _) if !self.secrets.contains_key(&key) => (404, json!({ "errors": [] })),
                ("POST" | "PATCH", _) => {
                    let version = self.secrets.get(&key).map_or(0, |(version, _)| *version);
                    if body["options"]["cas"] != version {
                        let error = "check-and-set parameter did not match the current version";
                        return (400, json!({ "errors": [error] }));
                    }
                    self.secrets
                        .insert(key, (version + 1, body["data"].clone()));
                    (200, json!({ "data": { "version": version + 1 } }))
                }
                ("DELETE", _) => {
                    self.secrets.remove(&key);
                    (204, Value::Null)
                }
                _ => (405, Value::Null),
            }
        }
    }

    fn jwt(subject: &str) -> String {
        let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!(
            "{}.{}.sig",
            part(json!({})),
            part(json!({ "sub": subject }))
        )
    }

    fn store(config: &VaultConfig) -> VaultStorage {
        VaultStorage::new(config.clone(), keyring(1, None)).unwrap()
    }

    fn requests(vault: &Mutex<FakeVault>) -> Vec<String> {
        std::mem::take(&mut vault.lock().unwrap().requests)
    }

    #[test]
    fn stays_locked_without_a_token_and_forgets_everything_when_locked_again() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::Locked);
        assert_eq!(store.store(&credential(1)), Err(VaultError::Locked));
        assert!(requests(&vault).is_empty(), "nothing is asked of Vault");

        assert_eq!(store.unlock(&jwt("alice")), Ok(0));
        store.store(&credential(1)).unwrap();
        assert!(store.load(&[1; 4]).is_ok());
        store.lock();
        assert!(vault.lock().unwrap().tokens.is_empty(), "token revoked");
        assert!(store.names.is_empty() && store.envelopes.is_empty());
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::Locked);
        assert!(store.unlock(&jwt("stranger")).is_err());
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::Locked);
    }

    #[test]
    fn repeated_sign_ins_read_nothing_and_vault_holds_only_ciphertext() {
        let (vault, config) = FakeVault::start();
        let original = credential(1);
        let mut writer = store(&config);
        writer.unlock(&jwt("alice")).unwrap();
        writer.store(&original).unwrap();
        drop(writer);
        {
            let vault = vault.lock().unwrap();
            let (_, secret) = &vault.secrets["alice/example.com:01010101"];
            let envelope = STANDARD
                .decode(secret["envelope"].as_str().unwrap())
                .unwrap();
            assert!(crate::storage::envelope::is_envelope(&envelope));
        }

        let mut store = store(&config);
        assert_eq!(store.unlock(&jwt("alice")), Ok(1));
        requests(&vault);
        for _ in 0..3 {
            let read = store
                .read_first(CredentialFilter::ByRp("example.com".into()))
                .unwrap();
            assert!(read.key.material == original.key.material);
        }
        let path = "secret/data/passless/alice/example.com:01010101";
        assert_eq!(requests(&vault), [format!("GET {path}")]);
        // Our own write replaces the cached copy.
        let mut used = original.clone();
        used.sign_count = 7;
        store.store(&used).unwrap();
        assert_eq!(store.load(&original.id).unwrap().sign_count, 7);
        assert_eq!(requests(&vault), [format!("PATCH {path}")]);

        // Deleted in Vault while cached: the counter write of the next sign-in fails.
        vault.lock().unwrap().secrets.clear();
        assert_eq!(store.store(&used), Err(VaultError::NotFound));
        assert!(vault.lock().unwrap().secrets.is_empty(), "not brought back");
        assert_eq!(store.load(&used.id).unwrap_err(), VaultError::NotFound);
    }

    #[test]
    fn a_store_serves_one_user_and_never_anothers_record() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        assert!(
            store
                .unlock(&jwt("bob"))
                .unwrap_err()
                .contains("another user")
        );
        assert_eq!(store.unlock(&jwt("alice")), Ok(1), "a refreshed token");

        // Someone with write access to Vault copies alice's secret into bob's folder.
        {
            let mut vault = vault.lock().unwrap();
            let secret = vault.secrets["alice/example.com:01010101"].clone();
            vault
                .secrets
                .insert("bob/example.com:01010101".into(), secret);
        }
        let mut bob = super::tests::store(&config);
        assert_eq!(bob.unlock(&jwt("bob")), Ok(1));
        assert!(matches!(bob.load(&[1; 4]), Err(VaultError::Invalid(_))));
    }

    #[test]
    fn a_deletion_or_revocation_in_vault_takes_effect_when_the_list_is_due() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        store.store(&credential(2)).unwrap();
        let due = |store: &mut VaultStorage| {
            store.listed_at = Instant::now().checked_sub(LIST_TTL).unwrap();
        };
        vault
            .lock()
            .unwrap()
            .secrets
            .remove("alice/example.com:01010101");
        due(&mut store);
        assert_eq!(store.store(&credential(1)), Err(VaultError::NotFound));
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::NotFound);
        assert!(store.load(&[2; 4]).is_ok());

        vault.lock().unwrap().down = true;
        due(&mut store);
        assert!(matches!(
            store.load(&[2; 4]),
            Err(VaultError::Unavailable(_))
        ));
        vault.lock().unwrap().down = false;
        assert!(store.load(&[2; 4]).is_ok(), "an outage does not lock it");

        vault.lock().unwrap().tokens.clear();
        due(&mut store);
        assert!(matches!(store.load(&[2; 4]), Err(VaultError::Refused(_))));
        assert!(store.envelopes.is_empty() && store.session.is_none());
    }

    #[test]
    fn a_write_never_replaces_a_version_it_has_not_seen() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        vault
            .lock()
            .unwrap()
            .secrets
            .get_mut("alice/example.com:01010101")
            .unwrap()
            .0 = 5;
        assert_eq!(store.store(&credential(1)), Err(VaultError::Changed));
        assert_eq!(
            store.store(&credential(1)),
            Ok(()),
            "after reading it again"
        );
    }

    #[test]
    fn an_unlock_ends_by_itself() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.session.as_mut().unwrap().expires_at = Instant::now();
        store.cleanup_expired_cache();
        assert!(store.session.is_none());
        assert!(vault.lock().unwrap().tokens.is_empty());
        assert_eq!(lifetime(&json!({ "lease_duration": 60 })).as_secs(), 60);
        assert_eq!(lifetime(&json!({ "lease_duration": 86400 })), UNLOCK_TTL);
    }

    #[test]
    fn subjects_that_could_leave_their_folder_are_refused() {
        for good in ["alice", "auth0|5f7c", "a@example.com", "3f2b-11"] {
            assert_eq!(subject(&jwt(good), "sub").unwrap(), good);
        }
        for bad in ["", ".", "..", "a/b", "a*", "+", "a b", "é", "a%2fb", "a?b"] {
            assert!(subject(&jwt(bad), "sub").is_err(), "{bad}");
        }
        assert!(subject("static-token", "sub").is_err());
        assert!(subject(&jwt("alice"), "email").is_err());
    }
}
