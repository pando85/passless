//! Access tokens (JWT) of external identity providers (ADR 0015 "Remote principal identity").
//!
//! A client, or an MCP gateway in front of this one, sends the user's own access token. It is
//! verified here whatever the sender already checked: signature against the provider's published
//! keys, exact issuer, audience, lifetime and required scopes. No header other than
//! `Authorization` ever names a user. The token's subject then has to be assigned to a profile, by
//! itself or by a claim rule ([`crate::rules`]): being known to the provider gives no access by
//! itself.
//!
//! Tokens for the sync of passkeys (`[sync]`) are checked in the same way, but are good for nothing else, and
//! no other token is good for the sync.
//!
//! Who the users are, and the rules, can change while the gateway runs ([`Oidc::follow`]). Everything else about
//! a provider is as it was at the start.
//!
//! Only asymmetric algorithms are accepted, and only with a key of the matching type, so a public
//! key can never serve as an HMAC secret.

use crate::allowlist::McpServer;
use crate::lookup;
use crate::public_issuer;
use crate::resource::Resource;
use crate::rules::{self, Claims, RuleSettings};
use crate::token::{Credential, Principal, TokenClaims};

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

/// Clock difference tolerated between the provider and this host.
const LEEWAY_SECS: u64 = 30;
/// Age after which the keys are fetched again.
const KEYS_REFRESH: Duration = Duration::from_secs(600);
/// Age up to which fetched keys are used while the provider does not answer.
const KEYS_MAX_AGE: Duration = Duration::from_secs(3600);
/// Least time between two fetches, so that made-up key IDs cannot flood the provider.
const FETCH_INTERVAL: Duration = Duration::from_secs(10);
/// The same for a request whose key is in hand.
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// How long a request waits for newer keys while there are some.
const REFRESH_WAIT: Duration = Duration::from_secs(2);
/// Wait after the first failed fetch at start, doubled up to `START_RETRY_MAX`.
const START_RETRY: Duration = Duration::from_secs(1);
const START_RETRY_MAX: Duration = Duration::from_secs(30);
/// Least time between two log lines about a provider that keeps failing.
const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(600);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_MAX_BYTES: u64 = 256 * 1024;
/// The daemon's bound on an external principal, `oidc:<name>:<subject>`.
const MAX_PRINCIPAL_LEN: usize = 128;

const ALGORITHMS: &[Algorithm] = &[
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
];

/// The usual audiences of the tokens with which every pod calls the Kubernetes API.
const KUBERNETES_API: [&str; 2] = [
    "https://kubernetes.default.svc",
    "https://kubernetes.default.svc.cluster.local",
];

/// One `[[oidc]]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerSettings {
    /// Short name used in the audit logs: `oidc:<name>:<subject>`.
    pub name: String,
    /// The exact `iss` of its tokens.
    pub issuer: String,
    /// Accepted `aud` values; a token needs one of them.
    pub audiences: Vec<String>,
    /// Refuse a token that also names another audience: whoever that is could send it here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sole_audience: bool,
    /// Scopes a token needs, all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_scopes: Vec<String>,
    /// Where its keys are; found through OIDC discovery when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// The URL at which clients reach this server. Those without a token are then told to get one from this
    /// provider ([`crate::resource`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// What those clients ask the provider for, if its tokens name the `required_scopes` differently.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_scopes: Vec<String>,
    /// Pass the user's access token to the daemon to open their passkey store: needed when their
    /// profiles have `storage.vault`, and wrong otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlock_store: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserSettings>,
    /// For users who are not in `users`: the first that matches decides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleSettings>,
}

/// One `[[oidc.users]]` table: who may use which profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSettings {
    /// The exact `sub` of the user's tokens.
    pub subject: String,
    /// Needed unless `blocked`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<McpServer>,
    /// Refused, whatever the rules say.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
}

/// The `[sync]` table: which access tokens a user's own passless sends passkeys with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSettings {
    /// The exact `iss` of the tokens.
    pub issuer: String,
    /// Accepted `aud` values; a token needs one of them.
    pub audiences: Vec<String>,
    /// Scopes a token needs, all of them. One that has them is refused at `/mcp`.
    #[serde(default = "sync_scopes")]
    pub required_scopes: Vec<String>,
    /// Where the issuer's keys are; found through OIDC discovery when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// The `name` of the `[[oidc]]` table whose `users` can sync. Never those of its `rules`: they share a
    /// profile.
    pub users_of: String,
}

fn sync_scopes() -> Vec<String> {
    vec!["passless_sync".into()]
}

/// Who sends passkeys. All of it comes from one verified token: nothing else in a request says whose it is.
pub struct SyncUser {
    /// `oidc:<issuer name>:<subject>`, as at `/mcp`.
    pub principal: String,
    pub profile: String,
    /// The token itself, with which the daemon opens the user's folder in Vault.
    pub token: String,
}

/// Without the token.
impl fmt::Debug for SyncUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SyncUser({}, {})", self.principal, self.profile)
    }
}

/// Why an access token was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Not a valid token of this provider for this gateway; the reason, for the logs.
    Invalid(&'static str),
    /// Valid, without a required scope.
    Scope { principal: String, scope: String },
    /// Valid, but its subject has no profile, and no rule matches.
    Unassigned { principal: String, subject: String },
    /// Valid, but its subject cannot be a principal, so nobody can assign it either.
    Unusable { principal: String, subject: String },
    /// Valid, but the operator has blocked its subject.
    Blocked { principal: String },
    /// Valid at `/mcp`, but it is one for the sync.
    ForSync { principal: String },
    /// Valid for the sync, but it could be used at `/mcp` too.
    MixedScopes { principal: String },
    /// Valid for the sync, but the user shares the profile: others would get their passkeys.
    SharedProfile { principal: String },
    /// The provider's keys could not be fetched.
    Unavailable(String),
}

impl Refused {
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::Invalid(reason) => reason,
            Self::Scope { .. } => "insufficient_scope",
            Self::Unassigned { .. } => "unassigned_subject",
            Self::Unusable { .. } => "unusable_subject",
            Self::Blocked { .. } => "blocked_subject",
            Self::ForSync { .. } => "sync_token",
            Self::MixedScopes { .. } => "mixed_scopes",
            Self::SharedProfile { .. } => "shared_profile",
            Self::Unavailable(_) => "issuer_unavailable",
        }
    }

    /// The user, when the token proved who it is.
    pub fn principal(&self) -> Option<&str> {
        match self {
            Self::Scope { principal, .. }
            | Self::Unassigned { principal, .. }
            | Self::Unusable { principal, .. }
            | Self::Blocked { principal }
            | Self::ForSync { principal }
            | Self::MixedScopes { principal }
            | Self::SharedProfile { principal } => Some(principal),
            Self::Invalid(_) | Self::Unavailable(_) => None,
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid token ({reason})"),
            Self::Scope { scope, .. } => write!(f, "the access token has no scope '{scope}'"),
            Self::Unassigned { subject, .. } => write!(
                f,
                "signed in, but no Passless profile is assigned to subject '{subject}'; ask the \
                 operator to add it"
            ),
            Self::Unusable { subject, .. } => write!(
                f,
                "signed in, but the subject '{subject}' cannot be used: it is empty, too long, or has a \
                 space or a character outside ASCII (shown as '?'); the identity provider must issue \
                 another one"
            ),
            Self::Blocked { .. } => write!(f, "signed in, but the operator has blocked this user"),
            Self::ForSync { .. } => write!(f, "the access token is for the sync of passkeys only"),
            Self::MixedScopes { .. } => {
                write!(
                    f,
                    "the access token for the sync could also be used at /mcp"
                )
            }
            Self::SharedProfile { .. } => {
                write!(
                    f,
                    "the user's profile is also somebody else's, so it gets no passkeys of theirs"
                )
            }
            Self::Unavailable(error) => write!(f, "cannot fetch the issuer's keys: {error}"),
        }
    }
}

/// The configured providers. All clones have the same users and rules.
#[derive(Debug, Clone, Default)]
pub struct Oidc {
    /// Replaced as a whole, so that nobody sees the users of one file with the rules of another.
    now: Arc<RwLock<Arc<Providers>>>,
    /// Advertised to clients without a token.
    resource: Option<Resource>,
}

#[derive(Debug, Clone, Default)]
struct Providers {
    issuers: Vec<Issuer>,
    sync: Option<Sync>,
}

/// The login for the sync of passkeys.
#[derive(Debug, Clone)]
struct Sync {
    provider: Issuer,
    /// Whose users these are, as an index of `issuers`.
    users_of: usize,
}

#[derive(Debug, Clone)]
struct Issuer {
    settings: IssuerSettings,
    keys: Arc<KeyCache>,
    /// Places for requests that wait for its keys: anyone can name a key that is not in hand. Each provider has
    /// its own.
    waiting: Arc<Semaphore>,
}

/// A listed user who is not in the changed configuration any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlisted {
    /// As text for a log.
    pub user: String,
    /// `oidc:<issuer name>:<subject>`.
    pub principal: String,
    /// Whether their provider has rules, one of which may match them.
    pub has_rules: bool,
}

/// A provider's keys. Fetched in a task of its own, so that a client that disconnects cannot throw
/// the result away.
#[derive(Debug, Default)]
struct KeyCache {
    keys: StdMutex<Keys>,
    /// Held while fetching: concurrent requests wait for one fetch.
    fetching: Mutex<()>,
}

#[derive(Debug, Default)]
struct Keys {
    set: Option<(Arc<JwkSet>, Instant)>,
    last_attempt: Option<Instant>,
    /// Why the last attempt failed.
    failure: Option<String>,
    /// When a failure was last logged, unless a fetch has worked since.
    failure_logged: Option<Instant>,
}

impl Oidc {
    pub fn new(issuers: Vec<IssuerSettings>) -> Result<Self, String> {
        let mut names = BTreeSet::new();
        let mut urls = BTreeSet::new();
        for issuer in &issuers {
            issuer.validate()?;
            if !names.insert(&issuer.name) {
                return Err(format!("oidc: two issuers are named '{}'", issuer.name));
            }
            if !urls.insert(&issuer.issuer) {
                return Err(format!("oidc: issuer {} is listed twice", issuer.issuer));
            }
        }
        // An open store serves its profile, so nobody else may use that profile. One who is blocked may
        // have none.
        let users = || issuers.iter().flat_map(|issuer| &issuer.users);
        for user in issuers
            .iter()
            .filter(|i| i.unlock_store)
            .flat_map(|i| &i.users)
            .filter(|user| !user.profile.is_empty())
        {
            if users()
                .filter(|other| other.profile == user.profile)
                .count()
                > 1
            {
                return Err(format!(
                    "oidc: profile '{}' has more than one user: with unlock_store each needs their own",
                    user.profile
                ));
            }
        }
        // Or everyone who matches would get that person's passkeys.
        for issuer in &issuers {
            for (index, rule) in issuer.rules.iter().enumerate() {
                if users().any(|user| user.profile == rule.profile) {
                    return Err(format!(
                        "oidc '{}': rule {}: the profile '{}' belongs to a listed user",
                        issuer.name,
                        index + 1,
                        rule.profile
                    ));
                }
            }
        }
        let mut resource = None;
        for issuer in &issuers {
            let Some(url) = &issuer.resource else {
                continue;
            };
            if resource.is_some() {
                return Err(
                    "oidc: only one issuer can have a resource: clients would not know which one \
                            to ask for its scopes"
                        .into(),
                );
            }
            let scopes = match issuer.advertised_scopes.as_slice() {
                [] => &issuer.required_scopes,
                _ => &issuer.advertised_scopes,
            };
            let checked = check_url(url)
                .and_then(|()| Resource::new(url, &issuer.issuer, scopes))
                .map_err(|e| format!("oidc '{}': resource: {e}", issuer.name))?;
            resource = Some(checked);
        }
        for issuer in &issuers {
            for warning in issuer.warnings() {
                log::warn!("oidc '{}': {warning}", issuer.name);
            }
        }
        let issuers = issuers
            .into_iter()
            .map(|settings| Issuer::new(settings, 1))
            .collect();
        let providers = Providers {
            issuers,
            sync: None,
        };
        Ok(Self {
            now: Arc::new(RwLock::new(Arc::new(providers))),
            resource,
        })
    }

    /// Accept tokens for the sync of passkeys too.
    pub fn with_sync(self, settings: SyncSettings) -> Result<Self, String> {
        let now = self.now();
        let name = &settings.users_of;
        let users_of = now.issuers.iter().position(|i| i.settings.name == *name);
        let users_of = users_of.ok_or(format!("sync: users_of: no [[oidc]] is named '{name}'"))?;
        // As one more provider, which has no users of its own.
        let provider = IssuerSettings {
            name: "sync".into(),
            issuer: settings.issuer,
            audiences: settings.audiences,
            sole_audience: false,
            required_scopes: settings.required_scopes,
            jwks_url: settings.jwks_url,
            resource: None,
            advertised_scopes: Vec::new(),
            unlock_store: false,
            users: Vec::new(),
            rules: Vec::new(),
        };
        let checked = provider.validate();
        checked.map_err(|e| e.replacen("oidc 'sync'", "sync", 1))?;
        if provider.required_scopes.is_empty() {
            return Err("sync: required_scopes must name at least one: it tells its tokens from those of agents".into());
        }
        for (index, issuer) in now.issuers.iter().enumerate() {
            let agents = &issuer.settings;
            let name = &agents.name;
            let includes = |all: &[String], some: &[String]| some.iter().all(|s| all.contains(s));
            if includes(&agents.required_scopes, &provider.required_scopes) {
                return Err(format!(
                    "sync: oidc '{name}' requires the scopes of the sync, whose tokens are refused at /mcp"
                ));
            }
            if agents.issuer != provider.issuer {
                continue;
            }
            if index != users_of {
                return Err(format!(
                    "sync: its issuer is that of oidc '{name}', so users_of must be '{name}'"
                ));
            }
            let shares_audience = agents
                .audiences
                .iter()
                .any(|a| provider.audiences.contains(a));
            if shares_audience && includes(&provider.required_scopes, &agents.required_scopes) {
                return Err(format!(
                    "sync: its tokens would be good for oidc '{name}' too, which must require another scope"
                ));
            }
        }
        for warning in now.sync_warnings(&provider, &now.issuers[users_of].settings) {
            log::warn!("sync: {warning}");
        }
        let sync = Sync {
            provider: Issuer::new(provider, 1),
            users_of,
        };
        Ok(self.replaced(Providers {
            sync: Some(sync),
            issuers: now.issuers.clone(),
        }))
    }

    /// Let so many requests wait for the providers' keys at once: each provider has an equal part of the places, and
    /// at least one. Without this it has one.
    pub fn with_waiting(self, most: usize) -> Self {
        let mut providers = Providers::clone(&self.now());
        let count = providers.issuers.len() + usize::from(providers.sync.is_some());
        let each = (most / count.max(1)).max(1);
        let sync = providers.sync.iter_mut().map(|sync| &mut sync.provider);
        for issuer in providers.issuers.iter_mut().chain(sync) {
            issuer.waiting = Arc::new(Semaphore::new(each));
        }
        self.replaced(providers)
    }

    fn now(&self) -> Arc<Providers> {
        let now = self.now.read().unwrap_or_else(PoisonError::into_inner);
        now.clone()
    }

    /// With these providers, apart from the clones that there are.
    fn replaced(self, providers: Providers) -> Self {
        Self {
            now: Arc::new(RwLock::new(Arc::new(providers))),
            ..self
        }
    }

    /// Put the users and the rules of `next` in force, for all clones. Its providers must be the same ones, in the
    /// same order: their keys stay as they are. Returns the listed users whom `next` does not have.
    ///
    /// Sessions of users who may not have them any more ([`Self::keeps`]) are left to the caller.
    pub fn follow(&self, next: &Self) -> Vec<Unlisted> {
        let next = next.now();
        let mut now = self.now.write().unwrap_or_else(PoisonError::into_inner);
        let before = now.clone();
        let mut after = Providers::clone(&before);
        for (issuer, next) in after.issuers.iter_mut().zip(&next.issuers) {
            debug_assert_eq!(issuer.settings.issuer, next.settings.issuer);
            issuer.settings.users.clone_from(&next.settings.users);
            issuer.settings.rules.clone_from(&next.settings.rules);
        }
        let unlisted = before.unlisted_in(&after);
        *now = Arc::new(after);
        unlisted
    }

    /// What would lose its access with `next`, as text for a log.
    pub fn losing_access(&self, next: &[IssuerSettings]) -> Vec<String> {
        self.now().losing_access(next)
    }

    /// Whether the user of a session would get the same one now. A user of a provider is looked at with the claims
    /// of the token that opened it.
    pub fn keeps(&self, principal: &Principal) -> bool {
        let now = self.now();
        match principal.credential {
            // Whoever else has a session on the profile could use this user's passkeys.
            Credential::Token { .. } => !now.is_personal(&principal.profile),
            Credential::Oidc { .. } => now.again(principal).as_ref() == Some(principal),
        }
    }

    /// Who the user of a session would be now, if they still have access.
    pub fn again(&self, principal: &Principal) -> Option<Principal> {
        self.now().again(principal)
    }

    /// Every listed user and every rule, as text for a log, with their profile.
    pub fn profiles(&self) -> Vec<(String, String)> {
        owned(self.now().profiles())
    }

    /// Every rule, as text for a log, with its profile.
    pub fn rule_profiles(&self) -> Vec<(String, String)> {
        owned(self.now().rule_profiles())
    }

    /// The users of the sync, as text for a log, with their profile. Also those who are blocked: their passkeys
    /// stay.
    pub fn sync_profiles(&self) -> Vec<(String, String)> {
        owned(self.now().sync_profiles())
    }

    /// Whether `profile` belongs to one user, whose access token opens its store or who syncs passkeys to it.
    pub fn is_personal(&self, profile: &str) -> bool {
        self.now().is_personal(profile)
    }

    pub fn has_sync(&self) -> bool {
        self.now().sync.is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.now().issuers.is_empty()
    }

    /// What clients without a token are told, if anything.
    pub fn resource(&self) -> Option<&Resource> {
        self.resource.as_ref()
    }

    /// Fetch every provider's keys, each until it has answered once. After that, tokens keep them
    /// current.
    pub async fn fetch_first_keys(&self) {
        let mut fetches = JoinSet::new();
        let now = self.now();
        let sync = now.sync.iter().map(|sync| &sync.provider);
        for issuer in now.issuers.iter().chain(sync) {
            let (keys, settings) = (issuer.keys.clone(), issuer.settings.clone());
            fetches.spawn(async move {
                let mut wait = START_RETRY;
                loop {
                    keys.refresh(settings.clone(), START_RETRY).await;
                    if keys.fetched() {
                        return;
                    }
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(START_RETRY_MAX);
                }
            });
        }
        while fetches.join_next().await.is_some() {}
    }

    /// The names of the providers whose keys were never fetched.
    pub fn without_keys(&self) -> Vec<String> {
        self.unfetched(|_| true)
    }

    /// Whether the keys of a provider were fetched, so that its tokens can be checked.
    pub fn has_keys(&self) -> bool {
        self.now()
            .issuers
            .iter()
            .any(|issuer| issuer.keys.fetched())
    }

    /// Those of [`Self::without_keys`] that were asked already.
    pub fn failing(&self) -> Vec<String> {
        self.unfetched(|keys| keys.lock().failure.is_some())
    }

    fn unfetched(&self, and: impl Fn(&KeyCache) -> bool) -> Vec<String> {
        let now = self.now();
        let issuers = now.issuers.iter();
        let without = issuers.filter(|issuer| !issuer.keys.fetched() && and(&issuer.keys));
        without.map(|issuer| issuer.settings.name.clone()).collect()
    }

    /// As if the provider `name` had answered, or failed to.
    #[cfg(test)]
    pub fn pretend_asked(&self, name: &str, answered: bool) {
        let now = self.now();
        let issuer = now.issuers.iter().find(|i| i.settings.name == name);
        let mut keys = issuer.unwrap().keys.lock();
        if answered {
            keys.set = Some((Arc::new(JwkSet { keys: Vec::new() }), Instant::now()));
            keys.failure = None;
        } else {
            keys.failure = Some("down".into());
        }
    }

    /// `None` if `token` is not a JWT or no provider is configured: it may be a static token.
    pub async fn verify(&self, token: &str) -> Option<Result<Principal, Refused>> {
        if self.is_empty() || token.split('.').count() != 3 {
            return None;
        }
        // Unverified, to choose the keys; `decode` requires the same issuer again.
        let issuer = unverified_issuer(token);
        let now = self.now();
        let Some(issuer) = issuer.and_then(|issuer| now.issuer(&issuer)) else {
            return Some(Err(Refused::Invalid("unknown_issuer")));
        };
        Some(match issuer.claims(token).await {
            // With the users and rules of now: that may have taken a while.
            Ok(claims) => self.now().assign(claims),
            Err(refused) => Err(refused),
        })
    }

    /// Who sends passkeys with `token`: one of the listed users, with a profile that is theirs alone.
    pub async fn verify_sync(&self, token: &str) -> Result<SyncUser, Refused> {
        let now = self.now();
        let sync = now.sync.as_ref().ok_or(Refused::Invalid("sync_off"))?;
        if unverified_issuer(token).as_ref() != Some(&sync.provider.settings.issuer) {
            return Err(Refused::Invalid("unknown_issuer"));
        }
        let claims = sync.provider.claims(token).await?;
        // The users of now: that may have taken a while.
        let now = self.now();
        let sub = subject(&claims)?;
        let agents = &now.issuers[sync.users_of].settings;
        let subject = printable(sub);
        let principal = agents.principal(&subject);
        let user = agents.users.iter().find(|user| user.subject == *sub);
        if user.is_some_and(|user| user.blocked) {
            return Err(Refused::Blocked { principal });
        }
        if let Some(scope) = sync.provider.settings.missing_scope(&claims) {
            let scope = scope.clone();
            return Err(Refused::Scope { principal, scope });
        }
        if now.issuers.iter().any(|i| i.settings.would_accept(&claims)) {
            return Err(Refused::MixedScopes { principal });
        }
        let Some(user) = user else {
            return Err(Refused::Unassigned { principal, subject });
        };
        if now.shares_profile(user) {
            return Err(Refused::SharedProfile { principal });
        }
        Ok(SyncUser {
            principal,
            profile: user.profile.clone(),
            token: token.to_string(),
        })
    }
}

impl Providers {
    /// Every listed user and every rule, as text for a log, with their profile.
    fn profiles(&self) -> impl Iterator<Item = (String, &str)> {
        self.issuers.iter().flat_map(|issuer| {
            let name = &issuer.settings.name;
            let users = issuer.settings.users.iter().filter(|user| !user.blocked);
            let users = users.map(move |user| {
                (
                    format!("user '{}' of '{name}'", user.subject),
                    user.profile.as_str(),
                )
            });
            users.chain(issuer.settings.rule_profiles())
        })
    }

    /// Every rule, as text for a log, with its profile.
    fn rule_profiles(&self) -> impl Iterator<Item = (String, &str)> {
        self.issuers
            .iter()
            .flat_map(|issuer| issuer.settings.rule_profiles())
    }

    /// The users of the sync, as text for a log, with their profile. Also those who are blocked: their passkeys
    /// stay.
    fn sync_profiles(&self) -> impl Iterator<Item = (String, &str)> {
        let issuer = self
            .sync
            .iter()
            .map(|sync| &self.issuers[sync.users_of].settings);
        issuer.flat_map(|issuer| {
            issuer.users.iter().map(|user| {
                let text = format!("user '{}' of '{}'", user.subject, issuer.name);
                (text, user.profile.as_str())
            })
        })
    }

    /// What is allowed, but may not be meant, if the users of `agents` sync with tokens of `provider`.
    fn sync_warnings(&self, provider: &IssuerSettings, agents: &IssuerSettings) -> Vec<String> {
        let name = &agents.name;
        let mut warnings = Vec::new();
        if agents.users.iter().all(|user| user.blocked) {
            warnings.push(format!("oidc '{name}' has no users, so nobody can sync"));
        }
        // Not the port: two clients of one provider may have an issuer each.
        let host = |issuer: &str| url::Url::parse(issuer).ok()?.host_str().map(str::to_string);
        if host(&provider.issuer) != host(&agents.issuer) {
            warnings.push(format!(
                "its issuer is on another host than that of oidc '{name}': whoever can choose their subject \
                 there can sync as any user"
            ));
        }
        // Also for one who is blocked: what they sent before is still there.
        for user in agents.users.iter().filter(|user| !user.profile.is_empty()) {
            let (subject, profile) = (&user.subject, &user.profile);
            if self.shares_profile(user) {
                warnings.push(format!(
                    "user '{subject}' of oidc '{name}' cannot sync: another entry has the profile '{profile}' \
                     too. Whoever uses it can sign in with the passkeys that are already in its store"
                ));
            }
        }
        warnings
    }

    /// Whether another entry has the profile of `user`, one of these users. Also one with the same subject: at another
    /// provider that may be somebody else.
    fn shares_profile(&self, user: &UserSettings) -> bool {
        let users = self.issuers.iter().flat_map(|i| &i.settings.users);
        let with_profile = users.filter(|other| other.profile == user.profile);
        with_profile.count() > 1
    }

    /// Whether `profile` belongs to one user, whose access token opens its store or who syncs passkeys to it.
    fn is_personal(&self, profile: &str) -> bool {
        let unlocks = self.issuers.iter().filter(|i| i.settings.unlock_store);
        let mut unlocked = unlocks.flat_map(|i| &i.settings.users);
        unlocked.any(|user| user.profile == profile)
            || self.sync_profiles().any(|(_, synced)| synced == profile)
    }

    fn issuer(&self, url: &str) -> Option<&Issuer> {
        self.issuers.iter().find(|i| i.settings.issuer == url)
    }

    /// The principal of the verified claims of a token at `/mcp`.
    fn assign(&self, claims: Claims) -> Result<Principal, Refused> {
        let issuer = claims.get("iss").and_then(Value::as_str);
        let issuer = issuer.and_then(|issuer| self.issuer(issuer));
        let issuer = &issuer.ok_or(Refused::Invalid("unknown_issuer"))?.settings;
        if let Some(sync) = &self.sync
            && sync.provider.settings.missing_scope(&claims).is_none()
        {
            let principal = issuer.principal(&printable(subject(&claims)?));
            return Err(Refused::ForSync { principal });
        }
        let mut principal = issuer.assign(&claims)?;
        principal.claims = TokenClaims::new(claims);
        Ok(principal)
    }

    fn again(&self, principal: &Principal) -> Option<Principal> {
        self.assign(principal.claims.get()?.clone()).ok()
    }

    /// The listed users whom `next` does not have, whether blocked or not.
    fn unlisted_in(&self, next: &Self) -> Vec<Unlisted> {
        let mut unlisted = Vec::new();
        for (issuer, next) in self.issuers.iter().zip(&next.issuers) {
            let (settings, next) = (&issuer.settings, &next.settings);
            let has = |subject: &str| next.users.iter().any(|user| user.subject == subject);
            let users = settings.users.iter().filter(|user| !user.blocked);
            unlisted.extend(
                users
                    .filter(|user| !has(&user.subject))
                    .map(|user| Unlisted {
                        user: settings.user(&user.subject),
                        principal: settings.principal(&user.subject),
                        has_rules: !next.rules.is_empty(),
                    }),
            );
        }
        unlisted
    }

    /// The listed users whom `next` blocks, changes or does not have, whom else it blocks, and the rules that it does
    /// not have.
    fn losing_access(&self, next: &[IssuerSettings]) -> Vec<String> {
        let mut losing = Vec::new();
        for issuer in &self.issuers {
            let settings = &issuer.settings;
            let next = next.iter().find(|n| n.issuer == settings.issuer);
            let next = next.map_or((&[][..], &[][..]), |n| (&n.users[..], &n.rules[..]));
            let (users, rules) = next;
            for user in settings.users.iter().filter(|user| !user.blocked) {
                if !users.contains(user) {
                    losing.push(settings.user(&user.subject));
                }
            }
            for user in users.iter().filter(|user| user.blocked) {
                // Whom a rule may let in.
                if !settings.users.iter().any(|u| u.subject == user.subject) {
                    losing.push(settings.user(&user.subject));
                }
            }
            for (number, rule) in (1..).zip(&settings.rules) {
                if !rules.contains(rule) {
                    losing.push(format!("rule {number} of '{}'", settings.name));
                }
            }
        }
        losing
    }
}

fn owned<'a>(profiles: impl Iterator<Item = (String, &'a str)>) -> Vec<(String, String)> {
    profiles
        .map(|(owner, profile)| (owner, profile.to_string()))
        .collect()
}

impl IssuerSettings {
    fn validate(&self) -> Result<(), String> {
        let name = &self.name;
        let valid_name = !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if !valid_name {
            return Err(format!(
                "oidc: invalid name '{name}': use 1 to 32 characters from A-Z, a-z, 0-9, '_', '-'"
            ));
        }
        check_url(&self.issuer).map_err(|e| format!("oidc '{name}': issuer: {e}"))?;
        if let Some(url) = &self.jwks_url {
            check_url(url).map_err(|e| format!("oidc '{name}': jwks_url: {e}"))?;
        }
        if self.audiences.is_empty() || self.audiences.iter().any(|a| a.trim().is_empty()) {
            return Err(format!("oidc '{name}': audiences must name at least one"));
        }
        if self.sole_audience && self.audiences.len() != 1 {
            return Err(format!(
                "oidc '{name}': sole_audience needs exactly one of audiences, the name of this server"
            ));
        }
        // A rule lets in people whom nobody listed, so the audience must be this server.
        if self.sole_audience || !self.rules.is_empty() {
            for audience in &self.audiences {
                if *audience == self.issuer {
                    return Err(format!(
                        "oidc '{name}': the audience {audience} is the issuer itself, not this server"
                    ));
                }
                if KUBERNETES_API.contains(&audience.trim_end_matches('/')) {
                    return Err(format!(
                        "oidc '{name}': the audience {audience} is the Kubernetes API, not this server: \
                         every pod has a token for it"
                    ));
                }
            }
        }
        for (key, scopes) in [
            ("required_scopes", &self.required_scopes),
            ("advertised_scopes", &self.advertised_scopes),
        ] {
            if scopes
                .iter()
                .any(|scope| scope.is_empty() || scope.contains(char::is_whitespace))
            {
                return Err(format!("oidc '{name}': {key}: one scope each"));
            }
        }
        if !self.advertised_scopes.is_empty() && self.resource.is_none() {
            return Err(format!(
                "oidc '{name}': advertised_scopes needs resource: nothing is advertised without it"
            ));
        }
        let mut subjects = BTreeSet::new();
        for user in &self.users {
            let subject = &user.subject;
            if !self.usable(subject) {
                return Err(format!("oidc '{name}': invalid subject '{subject}'"));
            }
            if user.profile.is_empty() && !user.blocked {
                return Err(format!("oidc '{name}': subject '{subject}' has no profile"));
            }
            if !subjects.insert(subject) {
                return Err(format!(
                    "oidc '{name}': subject '{subject}' is listed twice"
                ));
            }
        }
        rules::validate(&self.rules, self.unlock_store)
            .map_err(|e| format!("oidc '{name}': {e}"))?;
        let allowed = self.users.iter().filter(|user| !user.blocked);
        let subjects = allowed.map(|user| user.subject.as_str());
        public_issuer::check(&self.issuer, &self.rules, subjects)
            .map_err(|e| format!("oidc '{name}': {e}"))?;
        Ok(())
    }

    /// One of its users, as text for a log.
    fn user(&self, subject: &str) -> String {
        format!("user '{subject}' of '{}'", self.name)
    }

    fn rule_profiles(&self) -> impl Iterator<Item = (String, &str)> {
        self.rules.iter().enumerate().map(|(index, rule)| {
            (
                format!("rule {} of '{}'", index + 1, self.name),
                rule.profile.as_str(),
            )
        })
    }

    /// What is allowed, but may not be meant.
    fn warnings(&self) -> Vec<String> {
        let has_users = self.users.iter().any(|user| !user.blocked);
        let mut warnings = Vec::new();
        if self.required_scopes.is_empty() {
            if !self.sole_audience {
                warnings.push(
                    "no required_scopes; a token issued for another service with the same audience \
                     is accepted"
                        .into(),
                );
            } else if has_users {
                // Workloads have no scopes, and are matched by rules.
                warnings.push(
                    "no required_scopes; every client that gets a token for this server is accepted \
                     for the listed users"
                        .into(),
                );
            }
        }
        if self.rules.is_empty() && !has_users {
            warnings.push("no users; every token is refused".into());
        }
        warnings.extend(rules::warnings(&self.rules));
        warnings
    }

    fn is_audience(&self, claim: &Value) -> bool {
        let audience = claim.as_str();
        audience.is_some_and(|audience| self.audiences.iter().any(|a| a == audience))
    }

    /// Whether the token is for this server and for nobody else.
    fn is_sole_audience(&self, claims: &Claims) -> bool {
        match claims.get("aud") {
            Some(Value::Array(all)) => !all.is_empty() && all.iter().all(|a| self.is_audience(a)),
            Some(one) => self.is_audience(one),
            None => false,
        }
    }

    /// The first of the `required_scopes` that a token does not have.
    fn missing_scope(&self, claims: &Claims) -> Option<&String> {
        // `scp`: Entra ID and Okta.
        let granted = scopes(&[claims.get("scope"), claims.get("scp")]);
        let mut required = self.required_scopes.iter();
        required.find(|scope| !granted.contains(scope.as_str()))
    }

    /// Whether a token that is verified elsewhere has the issuer, an audience and the scopes for this one.
    fn would_accept(&self, claims: &Claims) -> bool {
        let for_us = match claims.get("aud") {
            Some(Value::Array(all)) => all.iter().any(|a| self.is_audience(a)),
            Some(one) => self.is_audience(one),
            None => false,
        };
        let issuer = claims.get("iss").and_then(Value::as_str);
        issuer == Some(&self.issuer) && for_us && self.missing_scope(claims).is_none()
    }

    /// Whether `subject` can be a principal as it is, so that two users never become one.
    fn usable(&self, subject: &str) -> bool {
        !subject.is_empty()
            && subject.bytes().all(|b| (0x21..=0x7e).contains(&b))
            && self.principal(subject).len() <= MAX_PRINCIPAL_LEN
    }

    fn principal(&self, subject: &str) -> String {
        format!("oidc:{}:{subject}", self.name)
    }

    /// The principal of verified claims.
    fn assign(&self, claims: &Claims) -> Result<Principal, Refused> {
        let sub = subject(claims)?;
        let subject = printable(sub);
        let principal = self.principal(&subject);
        let user = self.users.iter().find(|user| user.subject == *sub);
        if user.is_some_and(|user| user.blocked) {
            return Err(Refused::Blocked { principal });
        }
        if let Some(scope) = self.missing_scope(claims) {
            return Err(Refused::Scope {
                principal,
                scope: scope.clone(),
            });
        }
        let assigned = match user {
            Some(user) => Some((&user.profile, user.server, None, None)),
            None if !self.usable(sub) => {
                return Err(Refused::Unusable { principal, subject });
            }
            None => {
                let decided = rules::first_match(&self.rules, claims);
                decided.map(|(number, rule)| {
                    (&rule.profile, rule.server, Some(number), rule.max_sessions)
                })
            }
        };
        let Some((profile, server, rule, max_sessions)) = assigned else {
            return Err(Refused::Unassigned { principal, subject });
        };
        Ok(Principal {
            token_id: principal,
            profile: profile.clone(),
            server,
            credential: Credential::Oidc {
                unlock_store: self.unlock_store,
            },
            rule,
            max_sessions,
            claims: TokenClaims::default(),
        })
    }
}

/// The user, as the provider names them.
fn subject(claims: &Claims) -> Result<&String, Refused> {
    match claims.get("sub") {
        Some(Value::String(sub)) => Ok(sub),
        _ => Err(Refused::Invalid("malformed_token")),
    }
}

impl Issuer {
    /// With places for so many requests that wait for its keys.
    fn new(settings: IssuerSettings, waiting: usize) -> Self {
        Self {
            settings,
            keys: Arc::default(),
            waiting: Arc::new(Semaphore::new(waiting)),
        }
    }

    /// The claims of a valid token of this provider for this server.
    async fn claims(&self, token: &str) -> Result<Claims, Refused> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| Refused::Invalid("malformed_token"))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(Refused::Invalid("algorithm_not_allowed"));
        }
        let key = self.key(header.kid.as_deref(), header.alg).await?;
        let mut validation = Validation::new(header.alg);
        validation.leeway = LEEWAY_SECS;
        validation.validate_nbf = true;
        validation.set_issuer(&[&self.settings.issuer]);
        validation.set_audience(&self.settings.audiences);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|e| Refused::Invalid(reason(e.kind())))?
            .claims;
        if self.settings.sole_audience && !self.settings.is_sole_audience(&claims) {
            return Err(Refused::Invalid("other_audience"));
        }
        Ok(claims)
    }

    /// The provider's key for a token. If it is among those in hand, it is returned at once, and old keys are
    /// fetched again meanwhile. Otherwise (the provider may have a new one) the request waits for a fetch, if one of
    /// the places for those that do is free.
    async fn key(&self, kid: Option<&str>, algorithm: Algorithm) -> Result<DecodingKey, Refused> {
        let in_hand = || {
            let found = self.keys.find(kid, algorithm);
            found.filter(|(_, age)| *age < KEYS_MAX_AGE)
        };
        let refresh = |interval| {
            let (cache, settings) = (self.keys.clone(), self.settings.clone());
            tokio::spawn(async move { cache.refresh(settings, interval).await })
        };
        if let Some((key, age)) = in_hand() {
            if age >= KEYS_REFRESH && self.keys.is_due(REFRESH_INTERVAL) {
                refresh(REFRESH_INTERVAL);
            }
            return Ok(key);
        }
        let mut answered = true;
        if self.keys.is_due(FETCH_INTERVAL) || self.keys.is_fetching() {
            let Ok(_place) = self.waiting.try_acquire() else {
                let reason = "too many requests wait for them";
                return Err(Refused::Unavailable(reason.to_string()));
            };
            let has_keys = self.keys.age().is_some_and(|age| age < KEYS_MAX_AGE);
            let refreshed = refresh(FETCH_INTERVAL);
            answered = if has_keys {
                tokio::time::timeout(REFRESH_WAIT, refreshed).await.is_ok()
            } else {
                refreshed.await.is_ok()
            };
        }
        if let Some((key, _)) = in_hand() {
            return Ok(key);
        }
        let keys = self.keys.lock();
        // Otherwise the key may be a new one, and the client must not give up its login.
        let complete = answered && keys.failure.is_none();
        match &keys.set {
            Some((_, at)) if complete && at.elapsed() < KEYS_MAX_AGE => {
                Err(Refused::Invalid("unknown_key"))
            }
            _ => Err(Refused::Unavailable(
                keys.failure
                    .clone()
                    .unwrap_or_else(|| "no answer in time".to_string()),
            )),
        }
    }
}

impl Keys {
    /// Whether to log a failure now: the first one, and then rarely.
    fn log_failure(&mut self, now: Instant) -> bool {
        let log = self
            .failure_logged
            .is_none_or(|at| now.duration_since(at) >= FAILURE_LOG_INTERVAL);
        if log {
            self.failure_logged = Some(now);
        }
        log
    }
}

impl KeyCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, Keys> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the provider has answered once. Its keys are kept for good, though not used for ever.
    fn fetched(&self) -> bool {
        self.lock().set.is_some()
    }

    /// Whether the last fetch began `interval` ago or more.
    fn is_due(&self, interval: Duration) -> bool {
        let last = self.lock().last_attempt;
        last.is_none_or(|at| at.elapsed() >= interval)
    }

    fn is_fetching(&self) -> bool {
        self.fetching.try_lock().is_err()
    }

    /// How long ago the keys were fetched.
    fn age(&self) -> Option<Duration> {
        self.lock().set.as_ref().map(|(_, at)| at.elapsed())
    }

    /// The key and how long ago it was fetched.
    fn find(&self, kid: Option<&str>, algorithm: Algorithm) -> Option<(DecodingKey, Duration)> {
        let (set, at) = self.lock().set.clone()?;
        Some((select(&set, kid, algorithm)?, at.elapsed()))
    }

    /// Fetch the keys, unless that was tried less than `interval` ago.
    async fn refresh(&self, settings: IssuerSettings, interval: Duration) {
        let _fetching = self.fetching.lock().await;
        {
            let mut keys = self.lock();
            if keys.last_attempt.is_some_and(|at| at.elapsed() < interval) {
                return;
            }
            keys.last_attempt = Some(Instant::now());
        }
        let name = settings.name.clone();
        let fetched = tokio::task::spawn_blocking(move || fetch_keys(&settings))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        let mut keys = self.lock();
        match fetched {
            Ok(set) => {
                keys.set = Some((Arc::new(set), Instant::now()));
                keys.failure = None;
                keys.failure_logged = None;
            }
            Err(e) => {
                if keys.log_failure(Instant::now()) {
                    log::error!("oidc '{name}': {e}");
                }
                keys.failure = Some(e);
            }
        }
    }
}

/// The signing key named by `kid`; without one, the only key that fits the algorithm.
fn select(set: &JwkSet, kid: Option<&str>, algorithm: Algorithm) -> Option<DecodingKey> {
    let mut fitting = set.keys.iter().filter(|jwk| {
        (kid.is_none() || jwk.common.key_id.as_deref() == kid) && fits(jwk, algorithm)
    });
    let key = fitting.next()?;
    if fitting.next().is_some() {
        return None;
    }
    DecodingKey::from_jwk(key).ok()
}

fn fits(jwk: &Jwk, algorithm: Algorithm) -> bool {
    let signs = !matches!(
        jwk.common.public_key_use,
        Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))
    );
    let named = |wanted: KeyAlgorithm| jwk.common.key_algorithm.is_none_or(|alg| alg == wanted);
    // `decode` checks that the key's type matches the algorithm's family.
    signs
        && match algorithm {
            Algorithm::ES256 => named(KeyAlgorithm::ES256),
            Algorithm::ES384 => named(KeyAlgorithm::ES384),
            Algorithm::EdDSA => named(KeyAlgorithm::EdDSA),
            Algorithm::RS256 => named(KeyAlgorithm::RS256),
            Algorithm::RS384 => named(KeyAlgorithm::RS384),
            Algorithm::RS512 => named(KeyAlgorithm::RS512),
            Algorithm::PS256 => named(KeyAlgorithm::PS256),
            Algorithm::PS384 => named(KeyAlgorithm::PS384),
            Algorithm::PS512 => named(KeyAlgorithm::PS512),
            _ => false,
        }
}

fn reason(kind: &ErrorKind) -> &'static str {
    match kind {
        ErrorKind::ExpiredSignature => "expired_token",
        ErrorKind::ImmatureSignature => "token_not_yet_valid",
        ErrorKind::InvalidSignature => "bad_signature",
        ErrorKind::InvalidIssuer => "wrong_issuer",
        ErrorKind::InvalidAudience => "wrong_audience",
        ErrorKind::MissingRequiredClaim(_) => "missing_claim",
        _ => "malformed_token",
    }
}

/// `scope` is a space-separated string (RFC 9068) or, from some providers, an array.
fn scopes<'a>(claims: &[Option<&'a Value>]) -> BTreeSet<&'a str> {
    let mut scopes = BTreeSet::new();
    for claim in claims.iter().flatten() {
        match claim {
            Value::String(text) => scopes.extend(text.split_ascii_whitespace()),
            Value::Array(items) => scopes.extend(items.iter().filter_map(Value::as_str)),
            _ => {}
        }
    }
    scopes
}

/// A subject as it can be logged and shown: printable ASCII, bounded.
fn printable(subject: &str) -> String {
    subject
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .take(MAX_PRINCIPAL_LEN)
        .collect()
}

fn unverified_issuer(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Issuer {
        iss: String,
    }
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    Some(serde_json::from_slice::<Issuer>(&payload).ok()?.iss)
}

/// `https`, or `http` to this host only: whoever can change the keys in transit can sign tokens.
fn check_url(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
    let loopback = match parsed.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match parsed.scheme() {
        "https" if parsed.host().is_some() => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(format!("{url} must be an https URL")),
    }
}

fn fetch_keys(settings: &IssuerSettings) -> Result<JwkSet, String> {
    #[derive(Deserialize)]
    struct Discovery {
        issuer: String,
        jwks_uri: String,
    }
    let url = match &settings.jwks_url {
        Some(url) => url.clone(),
        None => {
            let url = format!(
                "{}/.well-known/openid-configuration",
                settings.issuer.trim_end_matches('/')
            );
            let found: Discovery = fetch(&url)?;
            if found.issuer != settings.issuer {
                return Err(format!("{url} is for issuer '{}'", found.issuer));
            }
            check_url(&found.jwks_uri)?;
            found.jwks_uri
        }
    };
    // Key by key: one of a type this gateway does not know must not hide the others.
    #[derive(Deserialize)]
    struct Set {
        keys: Vec<Value>,
    }
    let set: Set = fetch(&url)?;
    let keys: Vec<Jwk> = set
        .keys
        .into_iter()
        .filter_map(|key| serde_json::from_value(key).ok())
        .collect();
    if keys.is_empty() {
        return Err(format!("{url} has no usable key"));
    }
    Ok(JwkSet { keys })
}

fn fetch<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, String> {
    fetch_with(&agent(), url)
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_resolve(Some(lookup::RETRY))
        // A redirect could leave https.
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}

fn fetch_with<T: serde::de::DeserializeOwned>(agent: &ureq::Agent, url: &str) -> Result<T, String> {
    let deadline = Instant::now() + FETCH_TIMEOUT;
    let mut response = loop {
        let answer = agent
            .get(url)
            .config()
            .timeout_global(Some(deadline.saturating_duration_since(Instant::now())))
            .build()
            // The second is what keys are served as (RFC 7517), and all that the API of Kubernetes offers them as.
            .header("accept", "application/json, application/jwk-set+json")
            .call();
        match answer {
            // The question may be lost, and the system's resolver repeats it too late.
            Err(ureq::Error::Timeout(ureq::Timeout::Resolve)) => {}
            answer => break answer.map_err(|e| format!("{url}: {e}"))?,
        }
    };
    if response.status() != 200 {
        return Err(format!("{url} answered {}", response.status()));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(FETCH_MAX_BYTES)
        .read_to_vec()
        .map_err(|e| format!("{url}: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;
    use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

    #[test]
    fn a_profile_whose_store_is_unlocked_has_one_user() {
        let user = |subject: &str| UserSettings {
            subject: subject.into(),
            profile: "shared".into(),
            server: None,
            blocked: false,
        };
        let mut first = settings();
        first.users = vec![user("a")];
        let mut second = settings();
        second.name = "other".into();
        second.issuer = "https://other.example".into();
        second.users = vec![user("b")];
        let new = |unlock_store| {
            let first = IssuerSettings {
                unlock_store,
                ..first.clone()
            };
            Oidc::new(vec![first, second.clone()])
        };
        assert!(new(false).is_ok());
        assert!(new(true).unwrap_err().contains("more than one user"));
        first.users.push(user("c"));
        second.users.clear();
        assert!(
            Oidc::new(vec![IssuerSettings {
                unlock_store: true,
                ..first
            }])
            .is_err()
        );
    }

    fn settings() -> IssuerSettings {
        toml::from_str(
            "name = \"idp\"\nissuer = \"https://idp.example/oauth2\"\naudiences = [\"mcp\"]\n\
             required_scopes = [\"mcp_passless\"]\n\
             [[users]]\nsubject = \"alice-id\"\nprofile = \"alice\"\n",
        )
        .unwrap()
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_settings() {
        assert!(Oidc::new(vec![settings()]).is_ok());
        let refused = |change: fn(&mut IssuerSettings), expected: &str| {
            let mut changed = settings();
            change(&mut changed);
            let error = Oidc::new(vec![changed]).unwrap_err();
            assert!(error.contains(expected), "{error}");
        };
        refused(|s| s.issuer = "http://idp.example".into(), "https");
        refused(
            |s| s.jwks_url = Some("http://idp.example/keys".into()),
            "https",
        );
        refused(|s| s.name = "a:b".into(), "invalid name");
        refused(|s| s.audiences.clear(), "audiences");
        refused(
            |s| s.required_scopes = vec!["a b".into()],
            "required_scopes",
        );
        refused(|s| s.users.push(s.users[0].clone()), "listed twice");
        refused(|s| s.users[0].subject = "x".repeat(200), "invalid subject");
        refused(|s| s.users[0].subject = "a b".into(), "invalid subject");
        refused(|s| s.users[0].profile.clear(), "no profile");
        refused(
            |s| s.resource = Some("http://raa.example/mcp".into()),
            "https",
        );
        refused(
            |s| s.resource = Some("https://raa.example/mcp?x".into()),
            "'idp': resource: ",
        );
        refused(
            |s| s.advertised_scopes = vec!["api://mcp/x".into()],
            "needs resource",
        );
        refused(
            |s| {
                s.resource = Some("https://raa.example/mcp".into());
                s.advertised_scopes = vec!["a b".into()];
            },
            "advertised_scopes: one scope each",
        );
        refused(
            |s| {
                s.sole_audience = true;
                s.audiences.push("other".into());
            },
            "exactly one",
        );
        refused(
            |s| {
                s.sole_audience = true;
                s.audiences = vec![s.issuer.clone()];
            },
            "the issuer itself",
        );
        // Also of a cluster whose issuer has another name.
        for other in ["https://idp.example/oauth2"]
            .into_iter()
            .chain(KUBERNETES_API)
        {
            let not_this_server = |mut settings: IssuerSettings| {
                settings.audiences.push(other.into());
                if settings.sole_audience {
                    settings.audiences.remove(0);
                }
                Oidc::new(vec![settings])
            };
            let mut sole = settings();
            sole.sole_audience = true;
            for settings in [sole, settings_with_rules()] {
                let error = not_this_server(settings).unwrap_err();
                assert!(error.contains("not this server"), "{error}");
            }
            // Accepted before there were rules, and only for those who are listed.
            assert!(not_this_server(settings()).is_ok());
        }
        assert!(
            Oidc::new(vec![settings(), settings()])
                .unwrap_err()
                .contains("two issuers")
        );
        // Only the first of them would ever be asked.
        let mut twice = settings();
        twice.name = "other".into();
        let error = Oidc::new(vec![settings(), twice]).unwrap_err();
        assert!(error.contains("is listed twice"), "{error}");
        assert!(check_url("http://127.0.0.1:1/x").is_ok());
        assert!(check_url("http://localhost.example/x").is_err());
    }

    /// Whoever answers in the provider's place must not choose the keys.
    #[test]
    fn keys_come_only_from_the_provider_that_is_configured() {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let keys = format!("{issuer}/keys");
        let answers = [
            json!({ "issuer": "https://other.example", "jwks_uri": keys }),
            json!({ "issuer": format!("{issuer}/"), "jwks_uri": keys }),
            json!({ "issuer": issuer, "jwks_uri": "http://other.example/keys" }),
            json!({ "issuer": issuer, "jwks_uri": keys }),
            json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k",
                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" }] }),
        ];
        let server = std::thread::spawn(move || {
            answers.map(|answer| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let request = lines.next().unwrap().unwrap();
                while !lines.next().unwrap().unwrap().is_empty() {}
                let body = answer.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                request.split(' ').nth(1).unwrap().to_string()
            })
        });
        let settings: IssuerSettings = toml::from_str(&format!(
            "name = \"idp\"\nissuer = \"{issuer}\"\naudiences = [\"raa\"]\n"
        ))
        .unwrap();
        for expected in [
            "is for issuer 'https://other.example'",
            "is for issuer",
            "http://other.example/keys must be an https URL",
        ] {
            let error = fetch_keys(&settings).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        assert_eq!(fetch_keys(&settings).unwrap().keys.len(), 1);
        let discovery = "/.well-known/openid-configuration";
        assert_eq!(
            server.join().unwrap(),
            [discovery, discovery, discovery, discovery, "/keys"]
        );
    }

    #[test]
    fn a_rule_for_a_public_issuer_names_the_owner() {
        let new = |claims: &str| {
            let settings = format!(
                "name = \"ci\"\nissuer = \"https://gitlab.com\"\naudiences = [\"raa\"]\nsole_audience = true\n\
                 [[rules]]\nclaims = {{ {claims} }}\nprofile = \"ci\"\nshared = true\n"
            );
            Oidc::new(vec![toml::from_str(&settings).unwrap()])
        };
        let error = new("ref = \"main\"").unwrap_err();
        assert!(
            error.starts_with("oidc 'ci': rule 1 does not say"),
            "{error}"
        );
        assert!(new("ref = \"main\", project_id = \"1\"").is_ok());
    }

    #[test]
    fn a_user_at_a_public_issuer_is_known_by_a_subject_of_their_own() {
        let new = |user: &str| {
            let settings = format!(
                "name = \"ci\"\nissuer = \"https://token.actions.githubusercontent.com\"\n\
                 audiences = [\"raa\"]\nsole_audience = true\n[[users]]\n{user}\n"
            );
            Oidc::new(vec![toml::from_str(&settings).unwrap()])
        };
        let error = new("subject = \"environment:production\"\nprofile = \"ci\"").unwrap_err();
        assert!(error.starts_with("oidc 'ci': subject 'env"), "{error}");
        // To block one is safe whoever has it.
        assert!(new("subject = \"environment:production\"\nblocked = true").is_ok());
        assert!(
            new("subject = \"repo:octo-org/octo:environment:production\"\nprofile = \"ci\"")
                .is_ok()
        );
    }

    #[test]
    fn warns_of_what_may_not_be_meant() {
        let warned = |change: fn(&mut IssuerSettings), expected: &[&str]| {
            let mut settings = settings();
            change(&mut settings);
            let warnings = settings.warnings();
            assert_eq!(warnings.len(), expected.len(), "{warnings:?}");
            for (warning, expected) in warnings.iter().zip(expected) {
                assert!(warning.contains(expected), "{warning}");
            }
        };
        warned(|_| {}, &[]);
        warned(|s| s.sole_audience = true, &[]);
        warned(|s| s.required_scopes.clear(), &["another service"]);
        warned(
            |s| {
                s.required_scopes.clear();
                s.sole_audience = true;
            },
            &["every client"],
        );
        warned(
            |s| {
                *s = settings_with_rules();
                s.required_scopes.clear();
                s.sole_audience = true;
                s.users.retain(|user| user.blocked);
            },
            &[],
        );
        warned(|s| s.users.clear(), &["no users"]);
    }

    #[test]
    fn one_issuer_is_advertised() {
        let mut idp = settings();
        assert_eq!(Oidc::new(vec![idp.clone()]).unwrap().resource(), None);
        idp.resource = Some("https://raa.example/mcp".into());
        let mut ci = settings();
        ci.name = "ci".into();
        ci.issuer = "https://ci.example".into();
        ci.users.clear();
        let oidc = Oidc::new(vec![ci.clone(), idp.clone()]).unwrap();
        let expected = Resource::new("https://raa.example/mcp", &idp.issuer, &idp.required_scopes);
        assert_eq!(oidc.resource(), Some(&expected.unwrap()));
        // As with Entra ID, whose tokens hold the last part only.
        let mut entra = idp.clone();
        entra.advertised_scopes = vec!["api://mcp/mcp_passless".into()];
        let oidc = Oidc::new(vec![entra.clone()]).unwrap();
        let expected = Resource::new(
            "https://raa.example/mcp",
            &idp.issuer,
            &entra.advertised_scopes,
        );
        assert_eq!(oidc.resource(), Some(&expected.unwrap()));
        ci.resource = idp.resource.clone();
        let error = Oidc::new(vec![ci, idp]).unwrap_err();
        assert!(error.contains("only one issuer"), "{error}");
    }

    fn sync_settings() -> SyncSettings {
        toml::from_str(
            "issuer = \"https://idp.example/oauth2\"\naudiences = [\"passless-sync\"]\nusers_of = \"idp\"",
        )
        .unwrap()
    }

    #[test]
    fn refuses_a_sync_whose_tokens_are_not_apart_from_those_of_agents() {
        let with = |agents: Vec<IssuerSettings>, sync| Oidc::new(agents).unwrap().with_sync(sync);
        let oidc = with(vec![settings()], sync_settings()).unwrap();
        let profiles = oidc.sync_profiles();
        assert_eq!(
            profiles,
            [("user 'alice-id' of 'idp'".to_string(), "alice".to_string())]
        );

        let refused = |change: fn(&mut IssuerSettings, &mut SyncSettings), expected: &str| {
            let (mut agents, mut sync) = (settings(), sync_settings());
            change(&mut agents, &mut sync);
            let error = with(vec![agents], sync).unwrap_err();
            assert!(
                error.starts_with("sync: ") && error.contains(expected),
                "{error}"
            );
        };
        refused(|_, s| s.users_of = "it".into(), "no [[oidc]] is named 'it'");
        refused(|_, s| s.required_scopes.clear(), "required_scopes must");
        refused(
            |_, s| s.required_scopes = vec!["a b".into()],
            "one scope each",
        );
        refused(|_, s| s.audiences.clear(), "audiences must");
        refused(|_, s| s.issuer = "http://idp.example".into(), "https");
        refused(
            |_, s| s.jwks_url = Some("http://idp.example".into()),
            "https",
        );
        // Every token of the sync would be one for `/mcp`, and is refused then.
        refused(
            |agents, sync| {
                sync.audiences = vec!["mcp".into()];
                agents.required_scopes.clear();
            },
            "must require another scope",
        );
        // Every token of an agent would be one for the sync.
        refused(
            |agents, _| agents.required_scopes.push("passless_sync".into()),
            "requires the scopes of the sync",
        );
        // One audience is fine if the scopes differ, as with one API of Entra ID.
        let mut sync = sync_settings();
        sync.audiences = vec!["mcp".into()];
        assert!(with(vec![settings()], sync).is_ok());

        // The subjects of one provider are not those of another.
        let mut other = settings();
        other.name = "other".into();
        other.issuer = "https://other.example".into();
        let mut sync = sync_settings();
        sync.users_of = "other".into();
        let error = with(vec![settings(), other], sync).unwrap_err();
        assert!(error.contains("users_of must be 'idp'"), "{error}");
    }

    #[test]
    fn warns_of_a_sync_that_may_reach_somebody_else() {
        let warnings = |change: fn(&mut Vec<IssuerSettings>, &mut IssuerSettings)| {
            let (mut agents, mut provider) = (vec![settings()], settings());
            change(&mut agents, &mut provider);
            let users_of = agents[0].clone();
            let oidc = Oidc::new(agents).unwrap();
            oidc.now().sync_warnings(&provider, &users_of).join("\n")
        };
        // Kanidm and authentik have an issuer for each client.
        let own_issuer = |_: &mut _, provider: &mut IssuerSettings| {
            provider.issuer = "https://idp.example:8443/sync".into();
        };
        assert_eq!(warnings(own_issuer), "");
        let elsewhere = warnings(|_, sync| sync.issuer = "https://login.example/oauth2".into());
        assert!(
            elsewhere.contains("on another host than that of oidc 'idp'"),
            "{elsewhere}"
        );
        let nobody = warnings(|agents, _| agents[0].users.clear());
        assert_eq!(nobody, "oidc 'idp' has no users, so nobody can sync");

        let second = warnings(|agents, _| {
            let mut bob = agents[0].users[0].clone();
            bob.subject = "bob-id".into();
            agents[0].users.push(bob);
        });
        assert!(
            second.contains("user 'alice-id' of oidc 'idp' cannot sync"),
            "{second}"
        );
        assert!(
            second.contains("user 'bob-id' of oidc 'idp' cannot sync"),
            "{second}"
        );
        let same_subject = warnings(|agents, _| {
            let mut other = settings();
            other.name = "other".into();
            other.issuer = "https://other.example".into();
            agents.push(other);
        });
        assert!(
            same_subject.contains("another entry has the profile 'alice'"),
            "{same_subject}"
        );
        let blocked = warnings(|agents, _| {
            let mut other = settings();
            other.name = "other".into();
            other.issuer = "https://other.example".into();
            agents[0].users[0].blocked = true;
            agents[0].users.push(UserSettings {
                subject: "mallory-id".into(),
                profile: String::new(),
                server: None,
                blocked: true,
            });
            agents[0].users.push(UserSettings {
                subject: "eve-id".into(),
                profile: String::new(),
                server: None,
                blocked: true,
            });
            agents.push(other);
        });
        assert!(
            blocked.contains("user 'alice-id' of oidc 'idp' cannot sync"),
            "{blocked}"
        );
        assert!(!blocked.contains("mallory-id"), "{blocked}");
    }

    #[test]
    fn the_sync_has_a_part_of_the_places_for_waiting_requests() {
        let oidc = Oidc::new(vec![settings()]).unwrap();
        let oidc = oidc.with_sync(sync_settings()).unwrap().with_waiting(8);
        let now = oidc.now();
        let sync = &now.sync.as_ref().unwrap().provider;
        let places = [&now.issuers[0], sync].map(|issuer| issuer.waiting.available_permits());
        assert_eq!(places, [4, 4]);
    }

    #[test]
    fn a_user_of_the_sync_is_shown_without_the_token() {
        let user = SyncUser {
            principal: "oidc:idp:a".into(),
            profile: "alice".into(),
            token: "secret".into(),
        };
        assert_eq!(format!("{user:?}"), "SyncUser(oidc:idp:a, alice)");
    }

    /// `settings()` with rules for a group and a scope, and a user who is blocked.
    fn settings_with_rules() -> IssuerSettings {
        let rules = "[[users]]\nsubject = \"mallory-id\"\nblocked = true\n\
                     [[rules]]\nclaims = { groups = \"staff\" }\nprofile = \"team\"\nshared = true\n\
                     server = \"chrome-devtools\"\n\
                     [[rules]]\nclaims = { scope = \"guest\" }\nprofile = \"guests\"\nshared = true\n";
        toml::from_str(&(toml::to_string(&settings()).unwrap() + rules)).unwrap()
    }

    #[test]
    fn rules_apply_to_users_who_are_not_listed() {
        let assign = |claims: Value| {
            let oidc = Oidc::new(vec![settings_with_rules()]).unwrap();
            let assigned = oidc.now().issuers[0]
                .settings
                .assign(claims.as_object().unwrap());
            assigned.map(|user| (user.token_id, user.profile, user.server))
        };
        let staff = |sub: &str| json!({ "sub": sub, "scope": "mcp_passless", "groups": ["staff"] });
        let user = |sub: &str, profile: &str, server| {
            Ok((format!("oidc:idp:{sub}"), profile.to_string(), server))
        };
        let devtools = Some(McpServer::ChromeDevtools);
        assert_eq!(assign(staff("dave")), user("dave", "team", devtools));
        assert_eq!(assign(staff("erin")), user("erin", "team", devtools));
        // Their own entry comes first.
        assert_eq!(assign(staff("alice-id")), user("alice-id", "alice", None));
        let guest = json!({ "sub": "dave", "scope": "guest mcp_passless" });
        assert_eq!(assign(guest), user("dave", "guests", None));

        // No rule replaces the required scope or an operator's block.
        let outcome = |claims| assign(claims).unwrap_err().outcome();
        let unscoped = json!({ "sub": "dave", "scope": "guest", "groups": "staff" });
        assert_eq!(outcome(unscoped), "insufficient_scope");
        assert_eq!(outcome(staff("mallory-id")), "blocked_subject");
        let neither = json!({ "sub": "mallory-id" });
        assert_eq!(outcome(neither), "blocked_subject");
        let none = json!({ "sub": "dave", "scope": "mcp_passless", "groups": "dev" });
        assert_eq!(outcome(none), "unassigned_subject");
        assert_eq!(outcome(json!({ "groups": "staff" })), "malformed_token");
        assert_eq!(
            outcome(json!({ "sub": 1, "groups": "staff" })),
            "malformed_token"
        );
    }

    #[tokio::test]
    async fn a_key_is_unknown_only_after_a_fetch_without_it() {
        let oidc = Oidc::new(vec![settings()]).unwrap();
        oidc.pretend_asked("idp", true);
        let now = oidc.now();
        let issuer = &now.issuers[0];
        issuer.keys.lock().last_attempt = Some(Instant::now());
        // It needs no place.
        let _taken = issuer.waiting.try_acquire().unwrap();
        let refused = async || {
            issuer
                .key(Some("new"), Algorithm::ES256)
                .await
                .err()
                .unwrap()
        };
        assert_eq!(refused().await.outcome(), "unknown_key");
        issuer.keys.lock().failure = Some("down".to_string());
        assert_eq!(refused().await.outcome(), "issuer_unavailable");
    }

    #[tokio::test]
    async fn only_a_key_that_is_not_in_hand_is_waited_for() {
        // Nobody listens there. The key is the example of RFC 7517.
        let oidc = Oidc::new(vec![IssuerSettings {
            jwks_url: Some("http://127.0.0.1:1/keys".into()),
            ..settings()
        }])
        .unwrap();
        let keys: JwkSet =
            serde_json::from_value(json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" }] }))
            .unwrap();
        let now = oidc.now();
        let issuer = &now.issuers[0];
        let old = Instant::now().checked_sub(KEYS_REFRESH).unwrap();
        issuer.keys.lock().set = Some((Arc::new(keys), old));
        // A provider that hangs.
        let fetching = issuer.keys.fetching.lock().await;
        let key = async |kid| {
            let key = issuer.key(Some(kid), Algorithm::ES256);
            tokio::time::timeout(REFRESH_WAIT / 2, key).await
        };
        assert!(key("k").await.expect("at once").is_ok());
        let (waits, refused) = tokio::join!(key("new"), key("other"));
        assert!(waits.is_err());
        let refused = refused.expect("at once").err().unwrap();
        assert_eq!(refused.outcome(), "issuer_unavailable");
        // The place is free again.
        assert!(key("new").await.is_err());
        drop(fetching);
    }

    /// DNS that loses the first `lost` questions, as a resolver sees it: no answer until the time is up.
    #[derive(Debug)]
    struct LossyDns {
        lost: StdMutex<usize>,
        resolver: DefaultResolver,
    }

    impl Resolver for LossyDns {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            config: &ureq::config::Config,
            timeout: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let mut lost = self.lost.lock().unwrap();
            if *lost > 0 {
                *lost -= 1;
                std::thread::sleep(*timeout.after);
                return Err(ureq::Error::Timeout(timeout.reason));
            }
            self.resolver.resolve(uri, config, timeout)
        }
    }

    #[tokio::test]
    async fn keys_are_fetched_although_a_dns_question_is_lost() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/keys", listener.local_addr().unwrap());
        let app = axum::Router::new().route("/keys", axum::routing::get(|| async { "[1]" }));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let fetch = async |lost| {
            let dns = LossyDns {
                lost: StdMutex::new(lost),
                resolver: DefaultResolver::default(),
            };
            let config = agent().config().clone();
            let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), dns);
            let url = url.clone();
            let started = Instant::now();
            let fetched = tokio::task::spawn_blocking(move || fetch_with::<Value>(&agent, &url));
            (fetched.await.unwrap(), started.elapsed())
        };
        assert_eq!(fetch(1).await.0, Ok(json!([1])));
        // Without any answer it still ends in time.
        let (fetched, took) = fetch(usize::MAX).await;
        assert!(fetched.is_err());
        assert!(took < FETCH_TIMEOUT + Duration::from_secs(2), "{took:?}");
    }

    #[tokio::test]
    async fn requests_that_wait_for_one_provider_take_no_places_of_another() {
        use p256::pkcs8::EncodePrivateKey;
        let secret = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let point = secret.public_key().to_sec1_bytes();
        let text = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let keys = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "new",
            "x": text(&point[1..33]), "y": text(&point[33..65]) }] })
        .to_string();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_url = Some(format!("http://{}/keys", listener.local_addr().unwrap()));
        let app = axum::Router::new().route("/keys", axum::routing::get(|| async { keys }));
        tokio::spawn(async move { axum::serve(listener, app).await });

        let provider = |name: &str| IssuerSettings {
            name: name.into(),
            issuer: format!("https://{name}.example"),
            jwks_url: jwks_url.clone(),
            ..settings()
        };
        let mut hanging = provider("hanging");
        hanging.users.clear();
        let oidc = Oidc::new(vec![hanging, provider("other")]).unwrap();
        let oidc = oidc.with_waiting(4);
        let token = |name: &str| {
            let exp = jsonwebtoken::get_current_timestamp() + 60;
            let claims = json!({ "iss": format!("https://{name}.example"), "aud": "mcp",
                "sub": "alice-id", "scope": "mcp_passless", "exp": exp });
            let header = jsonwebtoken::Header {
                kid: Some("new".into()),
                ..jsonwebtoken::Header::new(Algorithm::ES256)
            };
            let der = secret.to_pkcs8_der().unwrap();
            let key = jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes());
            jsonwebtoken::encode(&header, &claims, &key).unwrap()
        };
        // Both had keys, but not this one.
        oidc.pretend_asked("hanging", true);
        oidc.pretend_asked("other", true);
        let now = oidc.now();
        let _fetching = now.issuers[0].keys.fetching.lock().await;
        let (of_hanging, of_other) = (token("hanging"), token("other"));
        let ask = async || {
            let answer = oidc.verify(&of_hanging);
            tokio::time::timeout(REFRESH_WAIT / 2, answer).await
        };
        let ask_other = async {
            // Once the places are taken.
            tokio::time::sleep(REFRESH_WAIT / 10).await;
            assert_eq!(oidc.now().issuers[0].waiting.available_permits(), 0);
            let accepted = tokio::time::timeout(REFRESH_WAIT / 2, oidc.verify(&of_other));
            accepted.await.expect("in time").unwrap()
        };
        let (first, second, third, accepted) = tokio::join!(ask(), ask(), ask(), ask_other);
        assert!(first.is_err() && second.is_err(), "they wait");
        let refused = third.expect("at once").unwrap().unwrap_err();
        assert_eq!(refused.outcome(), "issuer_unavailable");
        assert_eq!(accepted.unwrap().token_id, "oidc:other:alice-id");
    }

    #[test]
    fn the_providers_share_the_places_equally() {
        let places = |count: usize, most| {
            let provider = |n| IssuerSettings {
                name: format!("idp-{n}"),
                issuer: format!("https://idp-{n}.example"),
                users: Vec::new(),
                ..settings()
            };
            let oidc = Oidc::new((0..count).map(provider).collect()).unwrap();
            let now = oidc.with_waiting(most).now();
            let issuers = &now.issuers;
            let places = issuers.iter().map(|i| i.waiting.available_permits());
            places.collect::<Vec<_>>()
        };
        assert_eq!(places(1, 8), [8]);
        assert_eq!(places(3, 8), [2, 2, 2]);
        assert_eq!(places(3, 2), [1, 1, 1], "nobody is without one");
        assert!(places(0, 8).is_empty());
    }

    #[test]
    fn sessions_are_looked_at_with_their_own_claims_when_users_and_rules_change() {
        let oidc = Oidc::new(vec![settings_with_rules()]).unwrap();
        let running = oidc.clone().with_waiting(8);
        let user = |sub: &str, groups: &str| {
            let claims = json!({ "iss": "https://idp.example/oauth2", "sub": sub, "scope": "mcp_passless",
                "groups": groups });
            running.now().assign(claims.as_object().unwrap().clone())
        };
        let (alice, dave) = (
            user("alice-id", "staff").unwrap(),
            user("dave", "staff").unwrap(),
        );
        let token = Principal {
            token_id: "ci".into(),
            profile: "erin".into(),
            server: None,
            credential: Credential::Token { sha256: "x".into() },
            rule: None,
            max_sessions: None,
            claims: TokenClaims::default(),
        };
        let kept = || [&alice, &dave, &token].map(|principal| running.keeps(principal));
        assert_eq!(kept(), [true; 3]);
        running.pretend_asked("idp", true);

        let change = |change: fn(&mut IssuerSettings)| {
            let mut next = settings_with_rules();
            change(&mut next);
            let losing = running.losing_access(std::slice::from_ref(&next));
            (losing, running.follow(&Oidc::new(vec![next]).unwrap()))
        };
        // Another order, another rule and another user change nothing for them.
        let (losing, unlisted) = change(|s| {
            s.users.reverse();
            s.rules.reverse();
            s.users.push(UserSettings {
                subject: "erin-id".into(),
                profile: "erin".into(),
                server: None,
                blocked: false,
            });
        });
        assert_eq!((losing, unlisted), (vec![], vec![]));
        assert_eq!(kept(), [true; 3]);
        assert!(running.has_keys(), "the keys stay");
        assert!(user("erin-id", "").is_ok());

        let (losing, unlisted) = change(|s| s.users.retain(|user| user.blocked));
        assert_eq!(
            losing,
            ["user 'alice-id' of 'idp'", "user 'erin-id' of 'idp'"]
        );
        let expected = ["alice-id", "erin-id"].map(|sub| Unlisted {
            user: format!("user '{sub}' of 'idp'"),
            principal: format!("oidc:idp:{sub}"),
            has_rules: true,
        });
        assert_eq!(unlisted, expected);
        // The rule lets her in, but with another profile.
        assert_eq!(kept(), [false, true, true]);
        let now = running.again(&alice).unwrap();
        assert_eq!((now.profile.as_str(), now.rule), ("team", Some(1)));

        let (losing, _) = change(|s| {
            s.users.push(UserSettings {
                subject: "dave".into(),
                profile: String::new(),
                server: None,
                blocked: true,
            });
            s.rules.remove(1);
        });
        assert_eq!(losing, ["user 'dave' of 'idp'", "rule 2 of 'idp'"]);
        assert_eq!(kept(), [true, false, true]);
        assert_eq!(running.again(&dave), None);
        // Another profile is another access.
        let (losing, _) = change(|s| s.users[0].profile = "other".into());
        assert_eq!(losing[0], "user 'alice-id' of 'idp'");
        change(|_| ());
        // A file without the provider: refused before, and the log names everybody.
        let all = running.losing_access(&[]);
        assert_eq!(
            all,
            [
                "user 'alice-id' of 'idp'",
                "rule 1 of 'idp'",
                "rule 2 of 'idp'"
            ]
        );

        // The profile of a static token becomes that of one user.
        let unlocking = |profile: &str| {
            let mut settings = settings();
            settings.unlock_store = true;
            settings.users[0].profile = profile.into();
            Oidc::new(vec![settings]).unwrap()
        };
        let oidc = unlocking("alice");
        assert!(oidc.keeps(&token));
        oidc.follow(&unlocking("erin"));
        assert!(!oidc.keeps(&token));
    }

    #[test]
    fn claims_are_not_shown() {
        let claims = json!({ "email": "alice@example.com" });
        let claims = TokenClaims::new(claims.as_object().unwrap().clone());
        assert_eq!(format!("{claims:?}"), "..");
    }

    #[test]
    fn a_subject_that_would_be_changed_in_a_log_gets_no_rule() {
        let oidc = Oidc::new(vec![settings_with_rules()]).unwrap();
        let assign = |sub: &str| {
            let claims = json!({ "sub": sub, "scope": "mcp_passless", "groups": "staff" });
            oidc.now().issuers[0]
                .settings
                .assign(claims.as_object().unwrap())
        };
        let longest = "x".repeat(MAX_PRINCIPAL_LEN - "oidc:idp:".len());
        assert_eq!(
            assign(&longest).unwrap().token_id,
            format!("oidc:idp:{longest}")
        );
        for sub in ["", "a b", "a\nb", "é", &format!("{longest}x")] {
            let refused = assign(sub).unwrap_err();
            assert_eq!(refused.outcome(), "unusable_subject", "{sub:?}");
            assert!(refused.principal().unwrap().starts_with("oidc:idp:"));
            let text = refused.to_string();
            assert!(!text.contains("ask the operator"), "{text}");
            assert!(text.is_ascii() && !text.contains('\n'), "{text}");
        }
    }

    #[test]
    fn several_users_may_be_blocked_beside_stores() {
        let mut settings = settings();
        settings.unlock_store = true;
        for subject in ["mallory-id", "trudy-id"] {
            settings.users.push(UserSettings {
                subject: subject.into(),
                profile: String::new(),
                server: None,
                blocked: true,
            });
        }
        assert!(Oidc::new(vec![settings.clone()]).is_ok());
        // A blocked user's own profile stays theirs.
        settings.users[1].profile = "alice".into();
        let error = Oidc::new(vec![settings.clone()]).unwrap_err();
        assert!(error.contains("'alice' has more than one user"), "{error}");
        settings.users[1].profile = "mallory".into();
        assert!(Oidc::new(vec![settings.clone()]).is_ok());
        settings.users[2].profile = "mallory".into();
        assert!(Oidc::new(vec![settings]).is_err());
    }

    #[test]
    fn a_log_line_names_the_rule_that_decided() {
        let settings: IssuerSettings = toml::from_str(
            "name = \"idp\"\nissuer = \"https://idp.example\"\naudiences = [\"raa\"]\n\
             [[users]]\nsubject = \"alice\"\nprofile = \"alice\"\n\
             [[rules]]\nclaims = { role = \"lead\", team = \"a\" }\nprofile = \"leads\"\nshared = true\n\
             [[rules]]\nclaims = { team = \"a\" }\nprofile = \"team\"\nshared = true\n",
        )
        .unwrap();
        for (claims, profile, by) in [
            (json!({ "sub": "alice", "team": "a" }), "alice", ""),
            (
                json!({ "sub": "dave", "team": "a", "role": "lead" }),
                "leads",
                " by rule 1",
            ),
            (json!({ "sub": "dave", "team": "a" }), "team", " by rule 2"),
        ] {
            let principal = settings.assign(claims.as_object().unwrap()).unwrap();
            assert_eq!(principal.profile, profile);
            assert_eq!(principal.chosen_by(), by);
        }
    }

    #[test]
    fn a_rule_gives_nobody_the_profile_of_a_listed_user() {
        assert!(Oidc::new(vec![settings_with_rules()]).is_ok());
        let mut own = settings_with_rules();
        own.rules[1].profile = "alice".into();
        let error = Oidc::new(vec![own.clone()]).unwrap_err();
        assert!(
            error.contains("rule 2") && error.contains("'alice'"),
            "{error}"
        );
        // Also while that user is blocked: the passkeys are still theirs.
        own.users[0].blocked = true;
        assert!(Oidc::new(vec![own]).is_err());

        let mut other = settings_with_rules();
        other.name = "ci".into();
        other.issuer = "https://ci.example".into();
        other.users.clear();
        // Two providers may share a profile that is shared.
        assert!(Oidc::new(vec![settings_with_rules(), other.clone()]).is_ok());
        other.rules[0].profile = "alice".into();
        let mut vault = settings();
        vault.unlock_store = true;
        let error = Oidc::new(vec![vault, other]).unwrap_err();
        assert!(error.contains("'ci': rule 1"), "{error}");

        let mut unlocking = settings_with_rules();
        unlocking.unlock_store = true;
        assert!(
            Oidc::new(vec![unlocking])
                .unwrap_err()
                .contains("unlock_store")
        );
    }

    #[test]
    fn lists_the_profiles_that_the_daemon_needs() {
        let mut settings = settings_with_rules();
        settings.users[1].profile = "gone".into();
        let oidc = Oidc::new(vec![settings]).unwrap();
        let profiles = oidc.profiles();
        assert_eq!(
            profiles,
            [
                ("user 'alice-id' of 'idp'".to_string(), "alice".to_string()),
                ("rule 1 of 'idp'".to_string(), "team".to_string()),
                ("rule 2 of 'idp'".to_string(), "guests".to_string()),
            ]
        );
    }

    #[test]
    fn reads_scopes_as_text_or_list() {
        let text = json!("openid mcp_passless");
        let list = json!(["a", "b"]);
        assert_eq!(
            scopes(&[Some(&text), Some(&list)]),
            BTreeSet::from(["openid", "mcp_passless", "a", "b"])
        );
        assert!(!scopes(&[Some(&json!("mcp_passless_admin"))]).contains("mcp_passless"));
        assert!(scopes(&[None, Some(&json!(1))]).is_empty());
    }

    #[test]
    fn a_shown_subject_cannot_forge_log_lines() {
        assert_eq!(printable("a\nb c"), "a?b?c");
    }

    #[test]
    fn a_provider_that_stays_down_is_logged_rarely() {
        let mut keys = Keys::default();
        let start = Instant::now();
        let logged = (0..=1200)
            .step_by(30)
            .filter(|secs| keys.log_failure(start + Duration::from_secs(*secs)))
            .collect::<Vec<_>>();
        assert_eq!(logged, [0, 600, 1200]);
    }

    #[tokio::test]
    async fn static_tokens_are_not_taken_for_jwts() {
        let oidc = Oidc::new(vec![settings()]).unwrap();
        assert_eq!(oidc.verify("Zm9v-static").await, None);
        assert_eq!(Oidc::default().verify("a.b.c").await, None);
        assert_eq!(
            oidc.verify("a.b.c").await,
            Some(Err(Refused::Invalid("unknown_issuer")))
        );
    }
}
