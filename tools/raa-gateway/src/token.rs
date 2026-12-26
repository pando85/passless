//! Static bearer tokens (ADR 0015 "Remote principal identity", MVP).
//!
//! A token is 256 random bits, URL-safe base64 without padding, shown once. The token file stores
//! only its SHA-256 with an ID and the profile it is bound to. The file is TOML, mode 0600, and is
//! replaced atomically on every change. The server reads it again on each authentication, so a
//! revoked token stops working without a restart.

use crate::allowlist::McpServer;
use crate::rules::Claims;

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Random bytes in a token.
pub const TOKEN_BYTES: usize = 32;
/// Longest accepted token ID or profile name.
const MAX_NAME_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("cannot read token file {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("cannot write token file {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("token file {path} is invalid: {message}")]
    Parse { path: String, message: String },
    #[error("a token with id '{0}' already exists")]
    Duplicate(String),
    #[error("no token with id '{0}'")]
    NotFound(String),
    #[error(
        "invalid {what} '{value}': use 1 to {MAX_NAME_LEN} characters from A-Z, a-z, 0-9, '.', '_' \
         and '-'"
    )]
    InvalidName { what: &'static str, value: String },
}

/// One stored token: never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenEntry {
    pub id: String,
    /// Lower-case hex SHA-256 of the token string.
    pub sha256: String,
    pub profile: String,
    /// RFC 3339 UTC creation time.
    pub created: String,
    /// The browser MCP server of this token's sessions; the gateway's `server` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<McpServer>,
}

/// The token file format this version writes, and the only one it reads.
const FILE_VERSION: u32 = 1;

fn file_version() -> u32 {
    FILE_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenFile {
    /// Older files have none, and are version 1.
    #[serde(default = "file_version")]
    version: u32,
    #[serde(default, rename = "token")]
    pub tokens: Vec<TokenEntry>,
}

/// Who authenticated a request, as the server keeps it. A session belongs to an equal principal.
#[derive(Debug, Clone)]
pub struct Principal {
    /// A static token's ID, or `oidc:<issuer name>:<subject>` (a token ID has no `:`).
    pub token_id: String,
    pub profile: String,
    /// The token's own server, if it names one.
    pub server: Option<McpServer>,
    pub credential: Credential,
    /// The number of the claim rule that chose the profile, for the log.
    pub rule: Option<usize>,
    /// Live sessions that they may have, if fewer than others.
    pub max_sessions: Option<usize>,
    /// Of the token that this is from, if a provider signed it.
    pub claims: TokenClaims,
}

/// The verified claims of a token, to look at its user again when the configuration changed. They can hold
/// personal data, and are never written anywhere.
#[derive(Clone, Default)]
pub struct TokenClaims(Option<Arc<Claims>>);

impl TokenClaims {
    pub fn new(claims: Claims) -> Self {
        Self(Some(Arc::new(claims)))
    }

    pub fn get(&self) -> Option<&Claims> {
        self.0.as_deref()
    }
}

impl std::fmt::Debug for TokenClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("..")
    }
}

/// Without the rule: if a new token matches another one with the same profile, the user keeps their session. Nor
/// with the number of sessions, and the claims, which differ from token to token.
impl PartialEq for Principal {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            token_id,
            profile,
            server,
            credential,
            rule: _,
            max_sessions: _,
            claims: _,
        } = self;
        *token_id == other.token_id
            && *profile == other.profile
            && *server == other.server
            && *credential == other.credential
    }
}

impl Eq for Principal {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// The stored digest; a session is bound to the ID and this digest, so re-creating a token
    /// with the same ID does not inherit the old token's sessions.
    Token { sha256: String },
    /// An identity provider's user. Not bound to one access token: a client refreshes it every few
    /// minutes and keeps its session. With `unlock_store` the token also opens the profile's store.
    Oidc { unlock_store: bool },
}

impl Principal {
    /// Which rule chose the profile, as an addition to it in a log line.
    pub fn chosen_by(&self) -> String {
        self.rule
            .map(|number| format!(" by rule {number}"))
            .unwrap_or_default()
    }

    /// Whether this user's access token opens their passkey store.
    pub fn unlocks_store(&self) -> bool {
        matches!(self.credential, Credential::Oidc { unlock_store: true })
    }

    /// The external principal the gateway asserts to the daemon: `token:<id>` or
    /// `oidc:<issuer name>:<subject>`.
    pub fn external(&self) -> String {
        match self.credential {
            Credential::Token { .. } => format!("token:{}", self.token_id),
            Credential::Oidc { .. } => self.token_id.clone(),
        }
    }
}

impl Default for TokenFile {
    fn default() -> Self {
        Self {
            version: FILE_VERSION,
            tokens: Vec::new(),
        }
    }
}

impl TokenFile {
    /// Read a token file. A missing file is an empty store.
    pub fn load(path: &Path) -> Result<Self, TokenError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(TokenError::Read {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        Self::parse(&text).map_err(|message| TokenError::Parse {
            path: path.display().to_string(),
            message,
        })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let file: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if file.version != FILE_VERSION {
            return Err(format!(
                "version {} is not supported (expected {FILE_VERSION}): it was written by another \
                 version of raa-gateway",
                file.version
            ));
        }
        for entry in &file.tokens {
            if decode_digest(&entry.sha256).is_none() {
                return Err(format!("token '{}' has an invalid sha256", entry.id));
            }
        }
        Ok(file)
    }

    /// Write the file atomically (temporary file in the same directory, then rename), mode 0600.
    pub fn store(&self, path: &Path) -> Result<(), TokenError> {
        let error = |source| TokenError::Write {
            path: path.display().to_string(),
            source,
        };
        let text = toml::to_string(self).map_err(|e| error(std::io::Error::other(e)))?;
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        // tempfile creates the file with mode 0600; set it explicitly regardless of the umask.
        let mut file = tempfile::NamedTempFile::new_in(dir).map_err(error)?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(error)?;
        file.write_all(text.as_bytes()).map_err(error)?;
        file.as_file().sync_all().map_err(error)?;
        file.persist(path).map_err(|e| error(e.error))?;
        Ok(())
    }

    /// Add a token for `profile` and return the token string (the only time it exists).
    pub fn create(
        &mut self,
        id: &str,
        profile: &str,
        created: String,
    ) -> Result<String, TokenError> {
        self.create_for(id, profile, None, created)
    }

    /// Add a token for `profile` whose sessions run `server` (the gateway's default when `None`).
    pub fn create_for(
        &mut self,
        id: &str,
        profile: &str,
        server: Option<McpServer>,
        created: String,
    ) -> Result<String, TokenError> {
        validate_name("token id", id)?;
        validate_name("profile", profile)?;
        if self.tokens.iter().any(|entry| entry.id == id) {
            return Err(TokenError::Duplicate(id.to_string()));
        }
        let token = generate_token();
        self.tokens.push(TokenEntry {
            id: id.to_string(),
            sha256: hex::encode(digest(&token)),
            profile: profile.to_string(),
            created,
            server,
        });
        Ok(token)
    }

    pub fn revoke(&mut self, id: &str) -> Result<TokenEntry, TokenError> {
        let index = self
            .tokens
            .iter()
            .position(|entry| entry.id == id)
            .ok_or_else(|| TokenError::NotFound(id.to_string()))?;
        Ok(self.tokens.remove(index))
    }

    /// Find the entry whose digest matches `token`.
    ///
    /// Every entry is compared, in constant time, whatever matches: the time taken depends only on
    /// the number of entries.
    pub fn verify(&self, token: &str) -> Option<Principal> {
        let presented = digest(token);
        let mut found = None;
        for entry in &self.tokens {
            let Some(stored) = decode_digest(&entry.sha256) else {
                continue;
            };
            if bool::from(digest_eq(&presented, &stored)) && found.is_none() {
                found = Some(entry);
            }
        }
        found.map(|entry| Principal {
            token_id: entry.id.clone(),
            profile: entry.profile.clone(),
            server: entry.server,
            credential: Credential::Token {
                sha256: entry.sha256.clone(),
            },
            rule: None,
            max_sessions: None,
            claims: TokenClaims::default(),
        })
    }

    /// Whether `principal` came from a static token that is gone (revoked or replaced).
    pub fn revoked(&self, principal: &Principal) -> bool {
        match &principal.credential {
            Credential::Token { sha256 } => !self
                .tokens
                .iter()
                .any(|entry| entry.id == principal.token_id && entry.sha256 == *sha256),
            Credential::Oidc { .. } => false,
        }
    }
}

/// Constant-time equality of two digests.
pub fn digest_eq(a: &[u8; 32], b: &[u8; 32]) -> subtle::Choice {
    a.ct_eq(b)
}

pub fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn decode_digest(hex_digest: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_digest, &mut out).ok()?;
    Some(out)
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn validate_name(what: &'static str, value: &str) -> Result<(), TokenError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_NAME_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(TokenError::InvalidName {
            what,
            value: value.chars().take(MAX_NAME_LEN).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::MetadataExt;

    fn now() -> String {
        "2026-01-01T00:00:00Z".to_string()
    }

    #[test]
    fn token_is_256_bits_url_safe() {
        let token = generate_token();
        assert_eq!(token.len(), 43);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(&token).unwrap().len(), TOKEN_BYTES);
        assert_ne!(token, generate_token());
    }

    #[test]
    fn create_verify_revoke() {
        let mut file = TokenFile::default();
        let token = file.create("agent1", "remote", now()).unwrap();
        let other = file.create("agent2", "coding", now()).unwrap();
        assert_ne!(token, other);

        let principal = file.verify(&token).unwrap();
        assert_eq!(principal.token_id, "agent1");
        assert_eq!(principal.profile, "remote");
        assert_eq!(file.verify(&other).unwrap().token_id, "agent2");
        assert!(file.verify("not-a-token").is_none());
        assert!(file.verify("").is_none());

        // Only the digest is stored.
        let text = toml::to_string(&file).unwrap();
        assert!(!text.contains(&token));
        assert!(text.contains(&hex::encode(digest(&token))));

        assert!(matches!(
            file.create("agent1", "remote", now()),
            Err(TokenError::Duplicate(_))
        ));
        assert_eq!(principal.external(), "token:agent1");
        assert!(!file.revoked(&principal));
        file.revoke("agent1").unwrap();
        assert!(file.verify(&token).is_none());
        assert!(file.revoked(&principal));
        assert!(file.verify(&other).is_some());
        assert!(matches!(
            file.revoke("agent1"),
            Err(TokenError::NotFound(_))
        ));
    }

    #[test]
    fn recreated_id_is_a_different_principal() {
        let mut file = TokenFile::default();
        let first = file.create("agent", "remote", now()).unwrap();
        let old = file.verify(&first).unwrap();
        file.revoke("agent").unwrap();
        let second = file.create("agent", "remote", now()).unwrap();
        assert!(file.verify(&first).is_none());
        assert!(file.revoked(&old));
        assert_ne!(file.verify(&second).unwrap(), old);
    }

    #[test]
    fn a_principal_is_equal_whatever_rule_chose_its_profile() {
        let one = Principal {
            token_id: "oidc:idp:dave".into(),
            profile: "team".into(),
            server: None,
            credential: Credential::Oidc {
                unlock_store: false,
            },
            rule: Some(1),
            max_sessions: None,
            claims: TokenClaims::default(),
        };
        let with = |change: fn(&mut Principal)| {
            let mut other = one.clone();
            change(&mut other);
            other
        };
        assert_eq!(with(|p| p.rule = Some(2)), one);
        assert_ne!(with(|p| p.token_id = "oidc:idp:erin".into()), one);
        assert_ne!(with(|p| p.profile = "guests".into()), one);
        assert_ne!(with(|p| p.server = Some(McpServer::ChromeDevtools)), one);
        let unlocks = Credential::Oidc { unlock_store: true };
        assert_ne!(
            Principal {
                credential: unlocks,
                ..one.clone()
            },
            one
        );
    }

    #[test]
    fn names_are_validated() {
        let mut file = TokenFile::default();
        for bad in ["", "a b", "x/y", "é", &"a".repeat(65)] {
            assert!(matches!(
                file.create(bad, "remote", now()),
                Err(TokenError::InvalidName { .. })
            ));
            assert!(matches!(
                file.create("ok", bad, now()),
                Err(TokenError::InvalidName { .. })
            ));
        }
        assert!(file.create("ok.id_1-2", "remote", now()).is_ok());
    }

    #[test]
    fn constant_time_comparison() {
        let a = digest("token");
        let mut first = a;
        first[0] ^= 1;
        let mut last = a;
        last[31] ^= 1;
        assert!(bool::from(digest_eq(&a, &a)));
        assert!(!bool::from(digest_eq(&a, &first)));
        assert!(!bool::from(digest_eq(&a, &last)));

        // A malformed stored digest is rejected at parse time and skipped by verify.
        let bad = "[[token]]\nid = \"x\"\nsha256 = \"zz\"\nprofile = \"p\"\ncreated = \"c\"\n";
        assert!(TokenFile::parse(bad).is_err());
        let file = TokenFile {
            version: FILE_VERSION,
            tokens: vec![TokenEntry {
                id: "x".into(),
                sha256: "zz".into(),
                profile: "p".into(),
                created: now(),
                server: None,
            }],
        };
        assert!(file.verify("anything").is_none());
    }

    #[test]
    fn tokens_may_name_a_server() {
        let mut file = TokenFile::default();
        let plain = file.create("plain", "remote", now()).unwrap();
        let devtools = file
            .create_for("dt", "remote", Some(McpServer::ChromeDevtools), now())
            .unwrap();
        assert_eq!(file.verify(&plain).unwrap().server, None);
        assert_eq!(
            file.verify(&devtools).unwrap().server,
            Some(McpServer::ChromeDevtools)
        );
        let text = toml::to_string(&file).unwrap();
        assert_eq!(
            text.matches("server = \"chrome-devtools\"").count(),
            1,
            "{text}"
        );
        assert_eq!(TokenFile::parse(&text).unwrap(), file);
        // Files written before `server` existed still load; unknown servers do not.
        let old = format!(
            "[[token]]\nid = \"x\"\nsha256 = \"{}\"\nprofile = \"p\"\ncreated = \"c\"\n",
            "0".repeat(64)
        );
        assert_eq!(TokenFile::parse(&old).unwrap().tokens[0].server, None);
        let unknown = old.replace("created", "server = \"firefox\"\ncreated");
        assert!(TokenFile::parse(&unknown).is_err());
    }

    #[test]
    fn store_is_atomic_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        assert_eq!(TokenFile::load(&path).unwrap(), TokenFile::default());

        let mut file = TokenFile::default();
        let token = file.create("agent", "remote", now()).unwrap();
        file.store(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Replacing an existing, more open file leaves it 0600 too.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let loaded = TokenFile::load(&path).unwrap();
        assert_eq!(loaded, file);
        loaded.store(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(!fs::read_to_string(&path).unwrap().contains(&token));

        // No temporary files are left behind.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_file_has_a_version_and_an_unknown_one_is_refused() {
        let mut file = TokenFile::default();
        file.create("a", "p", "2026-01-01T00:00:00Z".into())
            .unwrap();
        let text = toml::to_string(&file).unwrap();
        assert!(text.starts_with("version = 1\n"), "{text}");
        assert_eq!(TokenFile::parse(&text).unwrap(), file);
        let older = text.replace("version = 1\n", "");
        assert_eq!(TokenFile::parse(&older).unwrap(), file);
        let newer = text.replace("version = 1", "version = 2");
        assert!(TokenFile::parse(&newer).unwrap_err().contains("version 2"));
    }
}
