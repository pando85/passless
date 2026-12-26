use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;

use passless_config_doc::ConfigDoc;
use serde::{Deserialize, Serialize};

use super::ids::{CredentialRef, ProfileId};
use super::resolve::{GrantSource, MatchedRule, resolve_rules};
use crate::error::{Error, Result};
use crate::slot::Network;

const MAX_DURATION_SECS: u64 = 86_400 * 365;
const MIN_DURATION_SECS: u64 = 1;

pub const ANY_RP_ID: &str = "*";
/// The one single-label RP ID that is valid, for exact rules only (plan R15).
pub const LOCALHOST_RP_ID: &str = "localhost";
/// The most RP IDs one browser session grant can cover (see `AgentProfileConfig::rule_rp_ids`).
pub const MAX_GRANT_RP_IDS: usize = 32;

/// Default cap on a profile's persistent granted rules (ADR 0014 section 8.4).
pub const DEFAULT_MAX_GRANTED_RULES: u16 = 64;
/// Upper bound for `max_granted_rules`; it keeps a full store under the 256 KiB file cap.
pub const MAX_GRANTED_RULES_LIMIT: u16 = 256;
/// Default `agents.escalation_cooldown` in seconds.
pub const DEFAULT_ESCALATION_COOLDOWN_SECS: u64 = 600;
/// Smallest `agents.escalation_cooldown`: 1 s is accepted by debug builds only, for tests.
pub const MIN_ESCALATION_COOLDOWN_SECS: u64 = if cfg!(debug_assertions) { 1 } else { 60 };
/// Largest `agents.escalation_cooldown` in seconds.
pub const MAX_ESCALATION_COOLDOWN_SECS: u64 = 86_400;
/// Largest `agents.escalation_timeout`: Chromium's 20 hour ceremony maximum.
pub const MAX_ESCALATION_TIMEOUT_SECS: u64 = 72_000;
/// Default `agents.state_dir` of a root (system unit) daemon.
pub const SYSTEM_STATE_DIR: &str = "/var/lib/passless-agent";
/// Default `max_wildcard_registrations`: wildcard registration grants one profile may hold
/// (ADR 0014 amendment section 2.2 item 4).
pub const DEFAULT_MAX_WILDCARD_REGISTRATIONS: u16 = 4;
/// Upper bound for `max_wildcard_registrations`.
pub const MAX_WILDCARD_REGISTRATIONS_LIMIT: u16 = 32;
/// Default `wildcard_registration_prompts_per_day`: wildcard registration prompts per profile in
/// any rolling 24 hours (ADR 0014 amendment section 2.2 item 5).
pub const DEFAULT_WILDCARD_REGISTRATION_PROMPTS_PER_DAY: u16 = 3;
/// Upper bound for `wildcard_registration_prompts_per_day`.
pub const MAX_WILDCARD_REGISTRATION_PROMPTS_PER_DAY: u16 = 24;

const DEFAULT_MAX_OPERATIONS: u16 = 64;
const MAX_OPERATIONS: u16 = 4096;
const DEFAULT_MAX_CONCURRENT_SESSIONS: u16 = MAX_CONCURRENT_SESSIONS;
const MAX_CONCURRENT_SESSIONS: u16 = 64;
/// Default concurrent session grants (browser signing authorities) per profile.
const DEFAULT_MAX_CONCURRENT_GRANTS: u16 = 5;
/// Upper bound for `max_concurrent_grants` (matches the policy engine's limit).
pub const MAX_CONCURRENT_GRANTS_LIMIT: u16 = 1000;

fn default_max_operations() -> u16 {
    DEFAULT_MAX_OPERATIONS
}

fn default_max_concurrent_grants() -> u16 {
    DEFAULT_MAX_CONCURRENT_GRANTS
}

fn default_max_concurrent_sessions() -> u16 {
    DEFAULT_MAX_CONCURRENT_SESSIONS
}

fn default_max_granted_rules() -> u16 {
    DEFAULT_MAX_GRANTED_RULES
}

/// Default `agents.browser_profile_mib`.
const DEFAULT_BROWSER_PROFILE_MIB: u32 = 512;
/// Smallest and largest `agents.browser_profile_mib`: less than the smallest is not enough for large
/// sites.
const BROWSER_PROFILE_MIB: std::ops::RangeInclusive<u32> = 64..=65_536;

fn default_browser_profile_mib() -> u32 {
    DEFAULT_BROWSER_PROFILE_MIB
}

fn default_escalation_cooldown() -> u64 {
    DEFAULT_ESCALATION_COOLDOWN_SECS
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CredentialSelection {
    #[default]
    Single,
    FirstMatching,
    Newest,
    Credential(CredentialRef),
}

impl fmt::Display for CredentialSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single => f.write_str("single"),
            Self::FirstMatching => f.write_str("first-matching"),
            Self::Newest => f.write_str("newest"),
            Self::Credential(reference) => write!(f, "credential:{reference}"),
        }
    }
}

impl Serialize for CredentialSelection {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let value = match self {
            Self::Single => "single".to_string(),
            Self::FirstMatching => "first-matching".to_string(),
            Self::Newest => "newest".to_string(),
            Self::Credential(reference) => format!("credential:{reference}"),
        };
        serializer.serialize_str(&value)
    }
}

impl<'de> Deserialize<'de> for CredentialSelection {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "single" => Ok(Self::Single),
            "first-matching" | "first_matching" => Ok(Self::FirstMatching),
            "newest" => Ok(Self::Newest),
            _ => value
                .strip_prefix("credential:")
                .ok_or_else(|| serde::de::Error::custom(
                    "credential_selection must be single, first-matching, newest, or credential:<ref>",
                ))
                .and_then(|reference| {
                    CredentialRef::from_hex(reference)
                        .map(Self::Credential)
                        .map_err(serde::de::Error::custom)
                }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentMode {
    #[serde(rename = "same-user", alias = "same_user")]
    SameUser,
    #[serde(rename = "isolated")]
    Isolated,
}

impl fmt::Display for AgentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentMode::SameUser => write!(f, "same-user"),
            AgentMode::Isolated => write!(f, "isolated"),
        }
    }
}

impl std::str::FromStr for AgentMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "same-user" | "same_user" => Ok(AgentMode::SameUser),
            "isolated" => Ok(AgentMode::Isolated),
            _ => Err(format!(
                "Invalid agent mode '{}'. Must be: same-user, isolated",
                s
            )),
        }
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CdpExposeMode {
    #[default]
    Pipe,
    Port,
}

impl fmt::Display for CdpExposeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pipe => f.write_str("pipe"),
            Self::Port => f.write_str("port"),
        }
    }
}

impl std::str::FromStr for CdpExposeMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "pipe" => Ok(CdpExposeMode::Pipe),
            "port" => Ok(CdpExposeMode::Port),
            _ => Err(format!(
                "Invalid CDP expose mode '{}'. Must be: pipe, port",
                s
            )),
        }
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserScope {
    #[default]
    Session,
    Profile,
}

impl fmt::Display for BrowserScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session => f.write_str("session"),
            Self::Profile => f.write_str("profile"),
        }
    }
}

impl std::str::FromStr for BrowserScope {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "session" => Ok(BrowserScope::Session),
            "profile" => Ok(BrowserScope::Profile),
            _ => Err(format!(
                "Invalid browser scope '{}'. Must be: session, profile",
                s
            )),
        }
    }
}

/// What a rule does for one action (ADR 0014 section 6.1).
///
/// * `deny`: reject before credential enumeration or key access; never prompts.
/// * `allow`: authorize autonomously. UP and UV come from validated agent-session evidence; rules
///   carry no evidence fields.
/// * `request`: not authorized yet; the ceremony raises an escalation (ADR 0014 section 8): a
///   notification asks the operator, and approval persists a granted rule. Without a usable
///   notification server the request is denied with `escalation_unavailable`.
///
/// A missing action denies.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    #[default]
    Deny,
    Allow,
    Request,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
            Self::Request => "request",
        }
    }
}

impl fmt::Display for RuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An action the agent may ask for in advance (`pre_request_actions`; ADR 0014 amendment
/// section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreRequestAction {
    Authenticate,
    Register,
}

impl PreRequestAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authenticate => "authenticate",
            Self::Register => "register",
        }
    }
}

impl fmt::Display for PreRequestAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The two ceremonies a rule governs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyAction {
    Authenticate,
    Register,
}

impl PolicyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authenticate => "authenticate",
            Self::Register => "register",
        }
    }
}

impl fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ConfigDoc)]
#[serde(deny_unknown_fields)]
pub struct AgentRpRule {
    pub rp_id: String,
    #[serde(default)]
    pub register: RuleAction,
    #[serde(default)]
    pub authenticate: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_selection: Option<CredentialSelection>,
}

impl AgentRpRule {
    pub fn action(&self, action: PolicyAction) -> RuleAction {
        match action {
            PolicyAction::Authenticate => self.authenticate,
            PolicyAction::Register => self.register,
        }
    }

    pub fn is_wildcard(&self) -> bool {
        normalize_rp_id(&self.rp_id) == ANY_RP_ID
    }
}

/// Deprecated config vocabulary found while parsing a profile (ADR 0014 section 6.4, plan R8).
///
/// Legacy rule vocabulary is mapped at parse time and each mapping is recorded in `warnings`;
/// removed profile keys are recorded in `removed_keys`, and rule values that cannot be mapped safely
/// in `errors`. The latter two fail `AgentProfileConfig::validate` with a migration message, which
/// runs only when `agents.enabled = true`: parsing never fails on legacy vocabulary, so a bad legacy
/// rule cannot break the human authenticator's config load (invariant 23). The unmappable action is
/// parsed as `deny`. Nothing here is serialized.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LegacyConfigUse {
    pub warnings: Vec<String>,
    pub removed_keys: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum LegacyAuthorization {
    Deny,
    Confirm,
    Allow,
}

#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
enum LegacyEvidence {
    #[serde(rename = "human")]
    Human,
    #[serde(rename = "agent", alias = "policy")]
    Agent,
    #[serde(rename = "none")]
    None,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyCeremonyFields {
    authorization: LegacyAuthorization,
    user_presence: LegacyEvidence,
    user_verification: LegacyEvidence,
}

/// A rule action as written in a config file: the new words, or the legacy aliases and evidence
/// tables that are still accepted until the release after next (plan R8).
#[derive(Deserialize)]
#[serde(untagged)]
enum RuleActionRepr {
    Word(String),
    Legacy(LegacyCeremonyFields),
    /// Anything else (a number, an array, a table with unknown evidence values): reported by
    /// `validate`, never at parse time.
    Other(toml::Value),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentRpRuleRepr {
    rp_id: String,
    #[serde(default)]
    register: Option<RuleActionRepr>,
    #[serde(default)]
    authenticate: Option<RuleActionRepr>,
    #[serde(default)]
    credential_selection: Option<CredentialSelection>,
}

/// The legacy-to-new mapping of ADR 0014 section 6.4. Returns the new action and, for a legacy
/// spelling, the deprecation warning. Anything that cannot be mapped safely is an error.
fn map_rule_action(
    repr: Option<RuleActionRepr>,
    rp_id: &str,
    field: &str,
) -> std::result::Result<(RuleAction, Option<String>), String> {
    let Some(repr) = repr else {
        return Ok((RuleAction::Deny, None));
    };
    let deprecated = |what: String, new: RuleAction| {
        Some(format!(
            "rule '{rp_id}': {what} is deprecated and was mapped to `{field} = \"{new}\"`; \
             update the config (legacy rule vocabulary is removed in the release after next)"
        ))
    };
    match repr {
        RuleActionRepr::Word(word) => match word.as_str() {
            "deny" => Ok((RuleAction::Deny, None)),
            "allow" => Ok((RuleAction::Allow, None)),
            "request" => Ok((RuleAction::Request, None)),
            "autonomous" => Ok((
                RuleAction::Allow,
                deprecated(format!("`{field} = \"autonomous\"`"), RuleAction::Allow),
            )),
            "supervised" => Ok((
                RuleAction::Request,
                deprecated(format!("`{field} = \"supervised\"`"), RuleAction::Request),
            )),
            other => Err(format!(
                "rule '{rp_id}': unknown `{field}` value '{other}'; expected \"deny\", \"allow\" or \"request\""
            )),
        },
        RuleActionRepr::Other(value) => Err(format!(
            "rule '{rp_id}': `{field}` has an unrecognized value ({value}); expected \"deny\", \"allow\" or \"request\""
        )),
        RuleActionRepr::Legacy(fields) => {
            let table = || format!("the `{field}` evidence table");
            match (
                fields.authorization,
                fields.user_presence,
                fields.user_verification,
            ) {
                (LegacyAuthorization::Deny, LegacyEvidence::None, LegacyEvidence::None) => {
                    Ok((RuleAction::Deny, deprecated(table(), RuleAction::Deny)))
                }
                (LegacyAuthorization::Deny, _, _) => Err(format!(
                    "rule '{rp_id}': `{field}` is a legacy `deny` evidence table with UP or UV evidence, \
                     which cannot be mapped safely; write `{field} = \"deny\"`"
                )),
                (LegacyAuthorization::Confirm, _, _) => Ok((
                    RuleAction::Request,
                    deprecated(table(), RuleAction::Request),
                )),
                (LegacyAuthorization::Allow, LegacyEvidence::Agent, LegacyEvidence::Agent) => {
                    Ok((RuleAction::Allow, deprecated(table(), RuleAction::Allow)))
                }
                (LegacyAuthorization::Allow, up, uv) => {
                    let describe = |source: LegacyEvidence| match source {
                        LegacyEvidence::Human => "human",
                        LegacyEvidence::Agent => "agent",
                        LegacyEvidence::None => "none",
                    };
                    Err(format!(
                        "rule '{rp_id}': `{field}` is a legacy `allow` table with user_presence = {}, user_verification = {}, \
                         which cannot be mapped safely: agent rules carry no evidence fields and `allow` always uses \
                         agent evidence (ADR 0014 sections 6.4 and 7). Use `{field} = \"allow\"` for autonomous use \
                         or `{field} = \"request\"` to require human approval",
                        describe(up),
                        describe(uv),
                    ))
                }
            }
        }
    }
}

fn convert_rule(repr: AgentRpRuleRepr, legacy: &mut LegacyConfigUse) -> AgentRpRule {
    let mut action = |value: Option<RuleActionRepr>, field: &str| match map_rule_action(
        value,
        &repr.rp_id,
        field,
    ) {
        Ok((action, warning)) => {
            legacy.warnings.extend(warning);
            action
        }
        Err(message) => {
            legacy.errors.push(message);
            RuleAction::Deny
        }
    };
    let register = action(repr.register, "register");
    let authenticate = action(repr.authenticate, "authenticate");
    AgentRpRule {
        rp_id: repr.rp_id,
        register,
        authenticate,
        credential_selection: repr.credential_selection,
    }
}

fn default_gpg_backend() -> String {
    "gnupg-bin".to_string()
}

fn default_git_enabled() -> bool {
    true
}

#[cfg(feature = "tpm")]
fn default_tcti() -> String {
    "device:/dev/tpmrm0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum AgentStorageConfig {
    Local {
        path: PathBuf,
        pin_path: PathBuf,
    },
    Pass {
        store_path: PathBuf,
        path: String,
        #[serde(default = "default_gpg_backend")]
        gpg_backend: String,
        pin_path: PathBuf,
        /// Synchronize this isolated agent's pass store (independent of [pass]).
        #[serde(default = "default_git_enabled")]
        git_sync: bool,
        /// Push this isolated agent's Git commits (independent of [pass]).
        #[serde(default = "default_git_enabled")]
        git_auto_push: bool,
    },
    #[cfg(feature = "tpm")]
    Tpm {
        path: PathBuf,
        #[serde(default = "default_tcti")]
        tcti: String,
        pin_path: PathBuf,
        #[serde(default)]
        portable: bool,
        #[serde(default)]
        device_bound: bool,
    },
    /// The user's folder in the Vault of `[agents.vault]`, opened with the user's own token.
    Vault {},
}

/// `[agents.vault]`: where the profiles with `storage.vault` keep their passkeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    /// `https://host[:port]`, or `http://` on loopback only.
    pub address: String,
    /// Role of the JWT auth method.
    pub role: String,
    /// Mount path of the JWT auth method.
    #[serde(default = "default_vault_auth_mount")]
    pub auth_mount: String,
    /// Mount path of the KV version 2 secrets engine.
    #[serde(default = "default_vault_kv_mount")]
    pub kv_mount: String,
    /// Folder of the users' folders.
    #[serde(default = "default_vault_prefix")]
    pub prefix: String,
    /// The role's `user_claim`: names the user's folder.
    #[serde(default = "default_vault_user_claim")]
    pub user_claim: String,
    /// Vault Enterprise namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// How a user's passkeys are synced into these stores. Without it they are not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<VaultSyncConfig>,
}

/// `[agents.vault.sync]`: the login for a user's sync token, which no agent has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSyncConfig {
    /// Role of the JWT auth method that takes sync tokens only.
    pub role: String,
    /// Mount path of the JWT auth method, if it is not `auth_mount` of `[agents.vault]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mount: Option<String>,
}

fn default_vault_auth_mount() -> String {
    "jwt".to_string()
}

fn default_vault_kv_mount() -> String {
    "secret".to_string()
}

fn default_vault_prefix() -> String {
    "passless".to_string()
}

fn default_vault_user_claim() -> String {
    "sub".to_string()
}

impl VaultConfig {
    pub fn validate(&self) -> Result<()> {
        let error = |message: String| Error::Config(format!("[agents.vault] {message}"));
        let (scheme, rest) = self.address.split_once("://").unwrap_or(("", ""));
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host = match authority.strip_prefix('[') {
            Some(ipv6) => ipv6.split(']').next().unwrap_or_default(),
            None => authority.split(':').next().unwrap_or_default(),
        };
        let loopback = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if host.is_empty()
            || authority.contains('@')
            || !(scheme == "https" || scheme == "http" && loopback)
        {
            return Err(error(format!(
                "address '{}' must be an https URL (http only on loopback)",
                self.address
            )));
        }
        let sync_mount = self.sync.as_ref().and_then(|sync| sync.auth_mount.as_ref());
        for (name, path) in [
            ("auth_mount", &self.auth_mount),
            ("kv_mount", &self.kv_mount),
            ("prefix", &self.prefix),
            ("sync.auth_mount", sync_mount.unwrap_or(&self.auth_mount)),
        ] {
            let valid = path.split('/').all(|segment| {
                !segment.is_empty()
                    && segment.bytes().any(|b| b != b'.')
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            });
            if !valid {
                return Err(error(format!("{name} '{path}' is not a valid path")));
            }
        }
        if self.role.is_empty() || self.user_claim.is_empty() {
            return Err(error("role and user_claim must not be empty".to_string()));
        }
        if let Some(login) = self.for_sync() {
            if login.role.is_empty() {
                return Err(error("sync.role must not be empty".to_string()));
            }
            // An agent's token would open the store for sync too.
            if login.role == self.role && login.auth_mount == self.auth_mount {
                return Err(error(
                    "sync needs a role of its own, which refuses the tokens of agents".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// The same stores with the login of `[agents.vault.sync]`.
    pub fn for_sync(&self) -> Option<Self> {
        let sync = self.sync.as_ref()?;
        Some(Self {
            role: sync.role.clone(),
            auth_mount: sync
                .auth_mount
                .clone()
                .unwrap_or_else(|| self.auth_mount.clone()),
            sync: None,
            ..self.clone()
        })
    }
}

impl AgentStorageConfig {
    pub fn credential_state_path(&self) -> PathBuf {
        match self {
            Self::Local { path, .. } => crate::config::BackendConfig::canonicalize_path(path),
            Self::Pass {
                store_path, path, ..
            } => crate::config::BackendConfig::canonicalize_path(&store_path.join(path)),
            #[cfg(feature = "tpm")]
            Self::Tpm { path, .. } => crate::config::BackendConfig::canonicalize_path(path),
            // Not a directory: `all_paths` leaves it out.
            Self::Vault {} => PathBuf::new(),
        }
    }

    pub fn pin_state_path(&self) -> PathBuf {
        match self {
            Self::Local { pin_path, .. } => {
                crate::config::BackendConfig::canonicalize_path(pin_path)
            }
            Self::Pass {
                store_path,
                pin_path,
                ..
            } => crate::config::BackendConfig::canonicalize_path(&store_path.join(pin_path)),
            #[cfg(feature = "tpm")]
            Self::Tpm { pin_path, .. } => crate::config::BackendConfig::canonicalize_path(pin_path),
            Self::Vault {} => PathBuf::new(),
        }
    }

    /// The backend to lock against other processes; `None` for a store that is not on this machine.
    pub fn to_backend_config(&self) -> Option<crate::config::BackendConfig> {
        Some(match self {
            Self::Vault {} => return None,
            Self::Local { path, .. } => crate::config::BackendConfig::Local {
                path: path.display().to_string(),
            },
            Self::Pass {
                store_path,
                path,
                gpg_backend,
                ..
            } => crate::config::BackendConfig::Pass {
                store_path: store_path.display().to_string(),
                path: path.clone(),
                gpg_backend: gpg_backend.clone(),
            },
            #[cfg(feature = "tpm")]
            Self::Tpm {
                path,
                tcti,
                portable,
                device_bound,
                ..
            } => crate::config::BackendConfig::Tpm {
                path: path.display().to_string(),
                tcti: tcti.clone(),
                portable: *portable,
                device_bound: *device_bound,
            },
        })
    }

    /// The directories of the store on this machine.
    pub fn all_paths(&self) -> Vec<(String, PathBuf)> {
        if matches!(self, Self::Vault {}) {
            return Vec::new();
        }
        vec![
            ("credential".to_string(), self.credential_state_path()),
            ("pin".to_string(), self.pin_state_path()),
        ]
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Pass {
                store_path,
                path,
                pin_path,
                ..
            } => {
                if pin_path.is_absolute() {
                    return Err(Error::Config(format!(
                        "pass pin_path must be a relative subpath within the password store, got absolute path: {}",
                        pin_path.display()
                    )));
                }
                for component in pin_path.components() {
                    match component {
                        std::path::Component::ParentDir => {
                            return Err(Error::Config(format!(
                                "pass pin_path must not contain path traversal ('..'): {}",
                                pin_path.display()
                            )));
                        }
                        std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                            return Err(Error::Config(format!(
                                "pass pin_path must be a relative subpath: {}",
                                pin_path.display()
                            )));
                        }
                        _ => {}
                    }
                }
                let cred_canon =
                    crate::config::BackendConfig::canonicalize_path(&store_path.join(path));
                let pin_canon =
                    crate::config::BackendConfig::canonicalize_path(&store_path.join(pin_path));
                if cred_canon.starts_with(&pin_canon) || pin_canon.starts_with(&cred_canon) {
                    return Err(Error::Config(format!(
                        "pass pin_path '{}' overlaps with credential path '{}'",
                        pin_path.display(),
                        path
                    )));
                }
            }
            Self::Local { .. } | Self::Vault {} => {}
            #[cfg(feature = "tpm")]
            Self::Tpm {
                portable: true,
                device_bound: true,
                ..
            } => {
                return Err(Error::Config(
                    "TPM options 'portable' and 'device_bound' exclude each other".to_string(),
                ));
            }
            #[cfg(feature = "tpm")]
            Self::Tpm { .. } => {}
        }
        Ok(())
    }
}

impl fmt::Display for AgentStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local { .. } => write!(f, "local"),
            Self::Pass { .. } => write!(f, "pass"),
            #[cfg(feature = "tpm")]
            Self::Tpm { .. } => write!(f, "tpm"),
            Self::Vault {} => write!(f, "vault"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedDuration {
    secs: u64,
}

impl BoundedDuration {
    pub const MIN_SECS: u64 = MIN_DURATION_SECS;
    pub const MAX_SECS: u64 = MAX_DURATION_SECS;

    pub fn new(secs: u64) -> Result<Self> {
        if secs < MIN_DURATION_SECS {
            return Err(Error::Config(format!(
                "duration must be at least {} seconds, got {}",
                MIN_DURATION_SECS, secs
            )));
        }
        if secs > MAX_DURATION_SECS {
            return Err(Error::Config(format!(
                "duration must be at most {} seconds, got {}",
                MAX_DURATION_SECS, secs
            )));
        }
        Ok(Self { secs })
    }

    pub fn as_secs(&self) -> u64 {
        self.secs
    }

    pub fn as_duration(&self) -> Duration {
        Duration::from_secs(self.secs)
    }
}

impl Serialize for BoundedDuration {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.secs.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BoundedDuration {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let secs = u64::deserialize(deserializer)?;
        BoundedDuration::new(secs).map_err(serde::de::Error::custom)
    }
}

/// Legacy per-profile UHID identity.
///
/// Agents have no UHID or hidraw device of their own (ADR 0014 section 5): the isolated route was
/// removed, so a `[agents.profiles.<id>.device]` table is parsed only so that old configs keep
/// loading. Its contents are ignored and a deprecation warning is logged by
/// `AgentProfileConfig::validate`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceIdentity {}

#[derive(Debug, Clone, Serialize, Deserialize, ConfigDoc)]
#[serde(from = "AgentProfileConfigRepr")]
pub struct AgentProfileConfig {
    pub mode: AgentMode,
    pub principal_user: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_refs: Option<Vec<CredentialRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_grant_ttl: Option<BoundedDuration>,
    #[serde(
        default,
        alias = "session_ttl",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_session_ttl: Option<BoundedDuration>,
    #[serde(default = "default_max_operations")]
    pub max_operations: u16,
    /// Maximum number of live principal runtime sessions allowed for this profile.
    /// A value of 0 means unlimited and is only valid when browser_scope is "profile".
    #[serde(default = "default_max_concurrent_sessions")]
    pub max_concurrent_sessions: u16,
    /// Maximum number of concurrent session grants (browser signing authorities) this profile
    /// may hold, 1 to 1000 (default 5). Expired grants free their slot on the next approval;
    /// closing a browser lease revokes its grant immediately.
    #[serde(default = "default_max_concurrent_grants")]
    pub max_concurrent_grants: u16,
    #[serde(default)]
    pub browser_scope: BrowserScope,
    /// Most persistent granted rules this profile may hold; escalations beyond it are denied.
    #[serde(default = "default_max_granted_rules")]
    pub max_granted_rules: u16,
    /// Profile default selection; a rule may override it, and the wildcard rule is always `single`.
    #[serde(default)]
    pub credential_selection: CredentialSelection,
    /// Most wildcard registration grants (`kind = "registration"`, `rule = "*"`) this profile may
    /// hold, 1 to 32 (default 4). At the cap a registration through the `*` rule is refused
    /// without a prompt. Only meaningful with a `*` rule that has `register = "request"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wildcard_registrations: Option<u16>,
    /// Registration prompts through the `*` rule per rolling 24 hours, 1 to 24 (default 3).
    /// Beyond it such a registration is refused without a prompt. Only meaningful with a `*`
    /// rule that has `register = "request"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard_registration_prompts_per_day: Option<u16>,
    /// Actions the agent may ask for in advance with `passless agent request-access` or the MCP
    /// access tool (ADR 0014 amendment section 2.3). Default empty: pre-requests are off. Each
    /// action must also resolve to `request` at the site for a pre-request to prompt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_request_actions: Vec<PreRequestAction>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<AgentStorageConfig>,

    #[serde(default)]
    pub rules: Vec<AgentRpRule>,

    /// Deprecated and ignored: agents no longer use a UHID device.
    #[serde(default, skip_serializing)]
    pub device: Option<DeviceIdentity>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_runtime_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_cdp_expose: Option<CdpExposeMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_cdp_port: Option<u16>,

    /// Deprecated vocabulary seen while parsing (not part of the config schema).
    #[serde(default, skip_serializing)]
    pub legacy: LegacyConfigUse,
}

/// The profile as written in a config file. It carries the removed profile keys so that a config
/// that still uses them fails with a migration message instead of "unknown field", and the rules
/// in their legacy spelling (ADR 0014 section 6.4).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentProfileConfigRepr {
    mode: AgentMode,
    principal_user: String,
    #[serde(default)]
    credential_refs: Option<Vec<CredentialRef>>,
    #[serde(default)]
    max_grant_ttl: Option<BoundedDuration>,
    #[serde(default, alias = "session_ttl")]
    max_session_ttl: Option<BoundedDuration>,
    #[serde(default = "default_max_operations")]
    max_operations: u16,
    #[serde(default = "default_max_concurrent_sessions")]
    max_concurrent_sessions: u16,
    #[serde(default = "default_max_concurrent_grants")]
    max_concurrent_grants: u16,
    #[serde(default)]
    browser_scope: BrowserScope,
    #[serde(default = "default_max_granted_rules")]
    max_granted_rules: u16,
    #[serde(default)]
    credential_selection: CredentialSelection,
    #[serde(default)]
    max_wildcard_registrations: Option<u16>,
    #[serde(default)]
    wildcard_registration_prompts_per_day: Option<u16>,
    #[serde(default)]
    pre_request_actions: Vec<PreRequestAction>,
    #[serde(default)]
    storage: Option<AgentStorageConfig>,
    #[serde(default)]
    rules: Vec<AgentRpRuleRepr>,
    #[serde(default)]
    device: Option<DeviceIdentity>,
    #[serde(default)]
    start_url: Option<String>,
    #[serde(default)]
    browser_command: Option<Vec<String>>,
    #[serde(default)]
    browser_user: Option<String>,
    #[serde(default)]
    browser_runtime_root: Option<PathBuf>,
    #[serde(default)]
    browser_cdp_expose: Option<CdpExposeMode>,
    #[serde(default)]
    browser_cdp_port: Option<u16>,

    // Removed profile keys (ADR 0014 section 6.4): detected only to produce a migration message.
    #[serde(default)]
    rp_ids: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    require_uv: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    registration_allowed: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    human_verification_prompt: Option<serde::de::IgnoredAny>,
}

impl From<AgentProfileConfigRepr> for AgentProfileConfig {
    fn from(repr: AgentProfileConfigRepr) -> Self {
        let mut legacy = LegacyConfigUse::default();
        for (key, present) in [
            ("rp_ids", repr.rp_ids.is_some()),
            ("require_uv", repr.require_uv.is_some()),
            ("registration_allowed", repr.registration_allowed.is_some()),
            (
                "human_verification_prompt",
                repr.human_verification_prompt.is_some(),
            ),
        ] {
            if present {
                legacy.removed_keys.push(key.to_string());
            }
        }

        let mut rules = Vec::with_capacity(repr.rules.len());
        for rule in repr.rules {
            rules.push(convert_rule(rule, &mut legacy));
        }

        Self {
            mode: repr.mode,
            principal_user: repr.principal_user,
            credential_refs: repr.credential_refs,
            max_grant_ttl: repr.max_grant_ttl,
            max_session_ttl: repr.max_session_ttl,
            max_operations: repr.max_operations,
            max_concurrent_sessions: repr.max_concurrent_sessions,
            max_concurrent_grants: repr.max_concurrent_grants,
            browser_scope: repr.browser_scope,
            max_granted_rules: repr.max_granted_rules,
            credential_selection: repr.credential_selection,
            max_wildcard_registrations: repr.max_wildcard_registrations,
            wildcard_registration_prompts_per_day: repr.wildcard_registration_prompts_per_day,
            pre_request_actions: repr.pre_request_actions,
            storage: repr.storage,
            rules,
            device: repr.device,
            start_url: repr.start_url,
            browser_command: repr.browser_command,
            browser_user: repr.browser_user,
            browser_runtime_root: repr.browser_runtime_root,
            browser_cdp_expose: repr.browser_cdp_expose,
            browser_cdp_port: repr.browser_cdp_port,
            legacy,
        }
    }
}

impl AgentProfileConfig {
    /// Whether an MCP server can drive the profile's browser: over its CDP port, or through the
    /// daemon's relay in pipe mode, which serves one client and so no browser that sessions share.
    pub fn serves_mcp(&self) -> bool {
        self.browser_cdp_expose == Some(CdpExposeMode::Port)
            || self.browser_scope == BrowserScope::Session
    }

    /// The coarse RP scope of a browser session and its grant (at most [`MAX_GRANT_RP_IDS`]).
    ///
    /// A denied RP must still reach the daemon so that the deny is resolved and audited there, and
    /// a profile whose rules are all `deny` still has a scope (B4), so `deny` rules are included.
    /// With a wildcard rule the scope collapses to `*` (plus `localhost` when an exact `localhost`
    /// rule exists, since `*` never matches it); resolution stays the authority. Without a wildcard
    /// `validate` enforces the limit, so the grant request cannot fail at runtime.
    pub fn rule_rp_ids(&self) -> Vec<String> {
        if self.rules.iter().any(|rule| rule.is_wildcard()) {
            let mut scope = vec![ANY_RP_ID.to_string()];
            if self
                .rules
                .iter()
                .any(|rule| normalize_rp_id(&rule.rp_id) == LOCALHOST_RP_ID)
            {
                scope.push(LOCALHOST_RP_ID.to_string());
            }
            return scope;
        }
        self.rules.iter().map(|rule| rule.rp_id.clone()).collect()
    }

    /// RP IDs of every rule that is not `deny` for both actions (including the wildcard).
    pub fn allowed_rp_ids(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter(|rule| {
                rule.register != RuleAction::Deny || rule.authenticate != RuleAction::Deny
            })
            .map(|rule| rule.rp_id.clone())
            .collect()
    }

    /// Resolve `(action, rp_id)` against this configuration alone, with no granted rules
    /// (ADR 0014 section 6.2). Runtime ceremonies resolve through `PolicyRuntime::resolve`, which
    /// also consults the granted-rules store.
    pub fn resolve(&self, action: PolicyAction, rp_id: &str) -> MatchedRule {
        resolve_rules(
            &self.rules,
            &self.credential_selection,
            action,
            rp_id,
            |_, _| false,
        )
    }

    /// Like [`Self::resolve`], upgrading a `request` through `grants`.
    pub fn resolve_with(
        &self,
        profile_id: &ProfileId,
        action: PolicyAction,
        rp_id: &str,
        grants: &dyn GrantSource,
    ) -> MatchedRule {
        resolve_rules(
            &self.rules,
            &self.credential_selection,
            action,
            rp_id,
            |rp_id, rule| grants.is_granted(profile_id, rp_id, rule),
        )
    }

    pub fn credential_selection_for_rp(&self, rp_id: &str) -> CredentialSelection {
        self.resolve(PolicyAction::Authenticate, rp_id).selection
    }

    pub fn allows_registration(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.register != RuleAction::Deny)
    }

    pub fn allows_authentication(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.authenticate != RuleAction::Deny)
    }

    /// Whether the `*` rule asks for registration at unlisted sites (`register = "request"`;
    /// ADR 0014 amendment section 2.2).
    pub fn has_wildcard_registration(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.is_wildcard() && rule.register == RuleAction::Request)
    }

    /// The `max_wildcard_registrations` in force (the default when unset).
    pub fn effective_max_wildcard_registrations(&self) -> u16 {
        self.max_wildcard_registrations
            .unwrap_or(DEFAULT_MAX_WILDCARD_REGISTRATIONS)
    }

    /// The `wildcard_registration_prompts_per_day` in force (the default when unset).
    pub fn effective_wildcard_registration_prompts_per_day(&self) -> u16 {
        self.wildcard_registration_prompts_per_day
            .unwrap_or(DEFAULT_WILDCARD_REGISTRATION_PROMPTS_PER_DAY)
    }

    /// Whether `action` is listed in `pre_request_actions`.
    pub fn pre_request_allows(&self, action: PreRequestAction) -> bool {
        self.pre_request_actions.contains(&action)
    }

    /// Advice about a valid configuration that probably does not do what the operator meant:
    /// the wildcard registration keys set on a profile whose `*` rule never requests
    /// registration have no effect. Logged by `validate`, reported by `passless config check`.
    pub fn advisory_warnings(&self, profile_id: &ProfileId) -> Vec<String> {
        let mut warnings = Vec::new();
        if !self.has_wildcard_registration() {
            for (key, set) in [
                (
                    "max_wildcard_registrations",
                    self.max_wildcard_registrations.is_some(),
                ),
                (
                    "wildcard_registration_prompts_per_day",
                    self.wildcard_registration_prompts_per_day.is_some(),
                ),
            ] {
                if set {
                    warnings.push(format!(
                        "agent profile '{}': {} has no effect without a `*` rule with \
                         register = \"request\"",
                        profile_id, key
                    ));
                }
            }
        }
        for (action, has_request_rule) in [
            (
                PreRequestAction::Register,
                self.rules
                    .iter()
                    .any(|rule| rule.register == RuleAction::Request),
            ),
            (
                PreRequestAction::Authenticate,
                self.rules
                    .iter()
                    .any(|rule| rule.authenticate == RuleAction::Request),
            ),
        ] {
            if self.pre_request_allows(action) && !has_request_rule {
                warnings.push(format!(
                    "agent profile '{}': pre_request_actions lists \"{}\" but no rule has {} = \
                     \"request\"; it has no effect",
                    profile_id, action, action
                ));
            }
        }
        warnings
    }

    /// Deprecation warnings for legacy keys and vocabulary that are still accepted.
    pub fn deprecation_warnings(&self, profile_id: &ProfileId) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.device.is_some() {
            warnings.push(format!(
                "agent profile '{}': the [device] table is deprecated and ignored: agents have no \
                 UHID device (ADR 0014 section 5); remove it",
                profile_id
            ));
        }
        for warning in &self.legacy.warnings {
            warnings.push(format!("agent profile '{}': {}", profile_id, warning));
        }
        warnings
    }

    pub fn validate(&self, profile_id: &ProfileId) -> Result<()> {
        if !self.legacy.errors.is_empty() {
            return Err(Error::Config(format!(
                "agent profile '{}': {}",
                profile_id,
                self.legacy.errors.join("; ")
            )));
        }
        if !self.legacy.removed_keys.is_empty() {
            return Err(Error::Config(format!(
                "agent profile '{}': the profile keys {} were removed (ADR 0014 section 6.4). \
                 Replace `rp_ids`, `registration_allowed` and `require_uv` with explicit \
                 [[agents.profiles.{}.rules]] entries (rp_id, authenticate = \"allow\" | \"request\" | \"deny\", \
                 register = \"allow\" | \"request\" | \"deny\"), and delete `human_verification_prompt`: \
                 agent ceremonies never prompt for human UP or UV",
                profile_id,
                self.legacy
                    .removed_keys
                    .iter()
                    .map(|key| format!("`{key}`"))
                    .collect::<Vec<_>>()
                    .join(", "),
                profile_id,
            )));
        }
        for warning in self.deprecation_warnings(profile_id) {
            log::warn!("{}", warning);
        }
        for warning in self.advisory_warnings(profile_id) {
            log::warn!("{}", warning);
        }
        if self.principal_user.is_empty() {
            return Err(Error::Config(format!(
                "agent profile '{}': principal_user must not be empty",
                profile_id
            )));
        }
        if self.max_operations == 0 || self.max_operations > MAX_OPERATIONS {
            return Err(Error::Config(format!(
                "agent profile '{}': max_operations must be between 1 and {}",
                profile_id, MAX_OPERATIONS
            )));
        }
        if self.max_granted_rules == 0 || self.max_granted_rules > MAX_GRANTED_RULES_LIMIT {
            return Err(Error::Config(format!(
                "agent profile '{}': max_granted_rules must be between 1 and {}",
                profile_id, MAX_GRANTED_RULES_LIMIT
            )));
        }
        if self.max_concurrent_grants == 0
            || self.max_concurrent_grants > MAX_CONCURRENT_GRANTS_LIMIT
        {
            return Err(Error::Config(format!(
                "agent profile '{}': max_concurrent_grants must be between 1 and {}",
                profile_id, MAX_CONCURRENT_GRANTS_LIMIT
            )));
        }
        if let Some(max) = self.max_wildcard_registrations
            && (max == 0 || max > MAX_WILDCARD_REGISTRATIONS_LIMIT)
        {
            return Err(Error::Config(format!(
                "agent profile '{}': max_wildcard_registrations must be between 1 and {}",
                profile_id, MAX_WILDCARD_REGISTRATIONS_LIMIT
            )));
        }
        if let Some(per_day) = self.wildcard_registration_prompts_per_day
            && (per_day == 0 || per_day > MAX_WILDCARD_REGISTRATION_PROMPTS_PER_DAY)
        {
            return Err(Error::Config(format!(
                "agent profile '{}': wildcard_registration_prompts_per_day must be between 1 and {}",
                profile_id, MAX_WILDCARD_REGISTRATION_PROMPTS_PER_DAY
            )));
        }
        let mut seen_pre_requests = std::collections::BTreeSet::new();
        for action in &self.pre_request_actions {
            if !seen_pre_requests.insert(*action) {
                return Err(Error::Config(format!(
                    "agent profile '{}': pre_request_actions lists '{}' twice",
                    profile_id, action
                )));
            }
        }
        if self.browser_scope == BrowserScope::Session {
            if self.max_concurrent_sessions == 0
                || self.max_concurrent_sessions > MAX_CONCURRENT_SESSIONS
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': max_concurrent_sessions must be between 1 and {} for session browser scope",
                    profile_id, MAX_CONCURRENT_SESSIONS
                )));
            }
            if self.max_concurrent_sessions > 1
                && self.browser_cdp_expose == Some(CdpExposeMode::Port)
                && self.browser_cdp_port.unwrap_or(0) != 0
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': browser_cdp_port must be 0 (or omitted) when max_concurrent_sessions > 1 in port mode with session browser scope",
                    profile_id
                )));
            }
        }
        if self.browser_scope == BrowserScope::Profile
            && self.max_concurrent_sessions > MAX_CONCURRENT_SESSIONS
        {
            return Err(Error::Config(format!(
                "agent profile '{}': max_concurrent_sessions must be 0 (unlimited) or between 1 and {} for profile browser scope",
                profile_id, MAX_CONCURRENT_SESSIONS
            )));
        }
        if let CredentialSelection::Credential(reference) = &self.credential_selection
            && self
                .credential_refs
                .as_ref()
                .is_some_and(|refs| !refs.contains(reference))
        {
            return Err(Error::Config(format!(
                "agent profile '{}': credential_selection reference must be included in credential_refs",
                profile_id
            )));
        }

        let mut normalized_rules = std::collections::BTreeSet::new();
        for rule in &self.rules {
            validate_agent_rp_rule_id(&rule.rp_id)?;
            let normalized = rule.rp_id.trim().to_ascii_lowercase();
            if !normalized_rules.insert(normalized) {
                return Err(Error::Config(format!(
                    "agent profile '{}': duplicate RP rule for '{}'",
                    profile_id, rule.rp_id,
                )));
            }
            if rule.register == RuleAction::Request && rule.authenticate == RuleAction::Deny {
                return Err(Error::Config(format!(
                    "agent profile '{}': rule '{}' has register = \"request\" with authenticate = \"deny\": \
                     a registration escalation persists authenticate = allow for the new credential \
                     (ADR 0014 section 8.3); set authenticate to \"allow\" or \"request\", or register to \"deny\"",
                    profile_id, rule.rp_id,
                )));
            }
            if let Some(CredentialSelection::Credential(reference)) = &rule.credential_selection
                && self
                    .credential_refs
                    .as_ref()
                    .is_some_and(|refs| !refs.contains(reference))
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': credential_selection reference for RP '{}' must be included in credential_refs",
                    profile_id, rule.rp_id,
                )));
            }
        }

        if self.rule_rp_ids().len() > MAX_GRANT_RP_IDS {
            return Err(Error::Config(format!(
                "agent profile '{}': {} RP rules exceed the limit of {} (every rule's RP is in the \
                 browser session grant scope); remove rules, or use a `*` rule (same-user only), \
                 which collapses the scope",
                profile_id,
                self.rules.len(),
                MAX_GRANT_RP_IDS,
            )));
        }

        if let Some(wildcard_rule) = self.rules.iter().find(|rule| rule.is_wildcard()) {
            if self.mode != AgentMode::SameUser {
                return Err(Error::Config(format!(
                    "agent profile '{}': wildcard RP scope '*' is only supported in same-user mode",
                    profile_id
                )));
            }
            // Profile `credential_refs` may coexist with `*`: the pins constrain exact-rule
            // matches only, and RPs matched by `*` use discovery (ADR 0014 amendment 2.1).
            //
            // Registration through `*` is only ever requested, never allowed: one human-approved
            // registration at a time, behind `acknowledge_global_registration` (checked by
            // `AgentConfig::validate`) and the cap, daily limit and cooldown (amendment 2.2).
            // `register = "request"` with `authenticate = "deny"` is refused for every rule above.
            if wildcard_rule.register == RuleAction::Allow {
                return Err(Error::Config(format!(
                    "agent profile '{}': wildcard RP scope '*' must not have register = \"allow\": \
                     a wildcard never registers without a human; use register = \"request\" \
                     (one approved registration at a time, acknowledged in \
                     agents.acknowledge_global_registration) or \"deny\"",
                    profile_id
                )));
            }
            if wildcard_rule
                .credential_selection
                .as_ref()
                .is_some_and(|selection| *selection != CredentialSelection::Single)
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': wildcard RP scope '*' always selects with `single`; \
                     a wildcard never chooses between several accounts (ADR 0014 section 6.3)",
                    profile_id
                )));
            }
        }

        if let Some(ref cmd) = self.browser_command {
            if cmd.is_empty() {
                return Err(Error::Config(format!(
                    "agent profile '{}': browser_command must not be empty",
                    profile_id
                )));
            }
            for (i, arg) in cmd.iter().enumerate() {
                if arg.contains('\0') {
                    return Err(Error::Config(format!(
                        "agent profile '{}': browser_command[{}] must not contain NUL bytes",
                        profile_id, i,
                    )));
                }
            }
        }

        match self.mode {
            // A store of its own is valid only in an agents-only daemon, which this table does not
            // know about: see `AgentConfig::validate_profile_stores`.
            AgentMode::SameUser => {
                if let Some(ref storage) = self.storage {
                    storage.validate()?;
                }
            }
            AgentMode::Isolated => {
                if self.storage.is_none() {
                    return Err(Error::Config(format!(
                        "agent profile '{}': isolated mode requires storage backend configuration",
                        profile_id
                    )));
                }
                if let Some(ref storage) = self.storage {
                    storage.validate()?;
                }
                if self.browser_user.is_some() {
                    return Err(Error::Config(format!(
                        "agent profile '{}': isolated mode must not specify browser_user",
                        profile_id
                    )));
                }
            }
        }

        if let Some(ref url) = self.start_url {
            if url.is_empty() {
                return Err(Error::Config(format!(
                    "agent profile '{}': start_url must not be empty",
                    profile_id
                )));
            }
            if !url.starts_with("https://") && !url.starts_with("http://") {
                return Err(Error::Config(format!(
                    "agent profile '{}': start_url must use http or https scheme, got '{}'",
                    profile_id, url
                )));
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ConfigDoc)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default)]
    pub profiles: BTreeMap<String, AgentProfileConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_path: Option<PathBuf>,

    /// Profile IDs for which the operator explicitly accepts same-user catch-all RP authority.
    #[serde(default)]
    pub acknowledge_global_same_user: Vec<String>,

    /// Profile IDs for which the operator explicitly accepts writes to the human credential backend.
    #[serde(default)]
    pub acknowledge_same_user_registration: Vec<String>,

    /// Profile IDs for which the operator explicitly accepts human-approved registration at sites
    /// that have no exact rule, through a `*` rule with `register = "request"` (ADR 0014
    /// amendment section 2.2). The profile must also be in `acknowledge_global_same_user` and
    /// `acknowledge_same_user_registration`.
    #[serde(default)]
    pub acknowledge_global_registration: Vec<String>,

    /// Concurrency caps of the agent ceremony server (plan R11). Read when the daemon starts.
    #[serde(default)]
    pub limits: AgentRequestLimits,

    /// User whose session bus receives escalation prompts (ADR 0014 section 8.2). A root daemon
    /// needs it for escalation; a non-root daemon may only name its own user. Read when the
    /// daemon starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_user: Option<String>,

    /// Directory of persistent agent state such as the granted-rules store (ADR 0014 section
    /// 8.4). Defaults to `$XDG_STATE_HOME/passless/agent`, or `/var/lib/passless-agent` for a
    /// root daemon. Read when the daemon starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,

    /// Optional cap in seconds on how long a ceremony waits for an escalation decision (unset:
    /// the ceremony's own timeout).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_timeout: Option<u64>,

    /// Seconds during which a denied or expired escalation key is denied without a prompt.
    #[serde(default = "default_escalation_cooldown")]
    pub escalation_cooldown: u64,

    /// Accept running agents while `PASSLESS_INTERACTION_MODE=automatic` auto-approves the human
    /// authenticator's prompts (ADR 0014 section 7, R19). Without it, the daemon refuses to start
    /// agents in that mode when any same-user profile has an `allow` or `request` rule, because a
    /// request from a managed browser that reached the native path would be signed silently.
    #[serde(default)]
    pub allow_automatic_human_path: bool,

    /// Browser binary the managed browser runs when a profile sets no `browser_command`
    /// (ADR 0014 section 4.2, R14). Unset: the daemon picks the first supported browser it finds
    /// (Playwright Chromium, then Chrome for Testing, then the distribution's `chromium`). Branded
    /// Google Chrome and `chrome-headless-shell` are refused: neither can load the interception
    /// extension. With a distinct-UID principal the binary must be owned by root and not writable
    /// by the principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_path: Option<PathBuf>,

    /// MiB that the profile of one managed browser may take, with its cache and what websites store
    /// in it. The browser gives each site at most half of it, and the daemon ends a browser that is
    /// over it. The volume of the profiles needs that much for each browser that runs.
    #[serde(default = "default_browser_profile_mib")]
    pub browser_profile_mib: u32,

    /// A Firecrawl server that may read pages with the sessions of the managed browser. Set, it
    /// gives `passless agent mcp playwright` the `passless_scrape` tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecrawl: Option<FirecrawlConfig>,

    /// HashiCorp Vault for the profiles with `storage.vault`. Read when the daemon starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultConfig>,

    /// Unfinished, do not set it: where the launchers of browser slots connect (docs/raa/slots.md).
    /// Read when the daemon starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_socket: Option<PathBuf>,

    /// The group, by name or number, whose members can reach `launcher_socket`: the slots, and nobody
    /// else. The daemon's own group if not set. Read when the daemon starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_group: Option<String>,

    /// Where the browsers in the slots of `launcher_socket` may go beside the public Internet, and where not.
    /// Read when the daemon starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_network: Option<Network>,
}

/// `--proxy-server`, `--no-proxy-server` and the other flags of Chromium that say how it gets to the network.
pub fn is_proxy_flag(arg: &str) -> bool {
    arg.starts_with("--proxy-") || arg.starts_with("--no-proxy-")
}

/// Default seconds a Firecrawl scrape may take.
pub const DEFAULT_FIRECRAWL_TIMEOUT_SECS: u64 = 60;
/// Upper bound of `agents.firecrawl.timeout`.
pub const MAX_FIRECRAWL_TIMEOUT_SECS: u64 = 300;

fn default_firecrawl_timeout() -> u64 {
    DEFAULT_FIRECRAWL_TIMEOUT_SECS
}

/// The Firecrawl server the `passless_scrape` tool uses. It receives the session cookies of the
/// listed sites, so it must be trusted with those accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ConfigDoc)]
#[serde(deny_unknown_fields)]
pub struct FirecrawlConfig {
    /// Base URL of the Firecrawl REST API (not of its MCP server), e.g. `http://firecrawl:3002`.
    /// Plain `http` is accepted only for hosts on the same machine or private network.
    pub url: String,

    /// Domains whose session may be sent to Firecrawl; each covers its subdomains. The profile
    /// also needs a rule that lets it sign in there.
    #[serde(default)]
    pub sites: Vec<String>,

    /// Seconds one scrape may take.
    #[serde(default = "default_firecrawl_timeout")]
    pub timeout: u64,
}

impl FirecrawlConfig {
    pub fn validate(&self) -> Result<()> {
        let bad = |message: String| Err(Error::Config(format!("agents.firecrawl.{message}")));
        let Ok(url) = url::Url::parse(&self.url) else {
            return bad(format!("url: '{}' is not a URL", self.url));
        };
        let plain_allowed = match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback() || ip.is_unique_local(),
            Some(url::Host::Domain(name)) => {
                !name.contains('.')
                    || [".svc", ".cluster.local", ".internal", ".localhost"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix))
            }
            None => false,
        };
        match url.scheme() {
            "https" => {}
            "http" if plain_allowed => {}
            "http" => {
                return bad(
                    "url: session cookies are sent there, so use https (plain http only for a \
                     private address, a container name or a cluster-internal name)"
                        .to_string(),
                );
            }
            _ => return bad("url: the scheme must be https or http".to_string()),
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return bad("url: only a scheme, host, port and path are allowed".to_string());
        }
        for site in &self.sites {
            if let Err(e) = validate_rp_id(site) {
                return bad(format!("sites: '{site}': {e}"));
            }
        }
        if self.timeout == 0 || self.timeout > MAX_FIRECRAWL_TIMEOUT_SECS {
            return bad(format!(
                "timeout must be between 1 and {MAX_FIRECRAWL_TIMEOUT_SECS}"
            ));
        }
        Ok(())
    }

    /// Whether `host` is a listed site or a subdomain of one.
    pub fn covers(&self, host: &str) -> bool {
        self.sites.iter().any(|site| {
            let site = normalize_rp_id(site);
            host == site
                || host
                    .strip_suffix(site.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    }
}

/// Default global cap on concurrent agent ceremony requests.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: u16 = 32;
/// Default cap on concurrent requests of one profile (all its sessions).
pub const DEFAULT_MAX_REQUESTS_PER_PROFILE: u16 = 16;
/// Default cap on concurrent requests carried by one connection.
pub const DEFAULT_MAX_REQUESTS_PER_CONNECTION: u16 = 8;
/// Default cap on concurrent requests of one bearer session.
pub const DEFAULT_MAX_REQUESTS_PER_SESSION: u16 = 8;
/// Upper bound for every request cap.
pub const MAX_REQUEST_LIMIT: u16 = 1024;

fn default_max_concurrent_requests() -> u16 {
    DEFAULT_MAX_CONCURRENT_REQUESTS
}

fn default_max_requests_per_profile() -> u16 {
    DEFAULT_MAX_REQUESTS_PER_PROFILE
}

fn default_max_requests_per_connection() -> u16 {
    DEFAULT_MAX_REQUESTS_PER_CONNECTION
}

fn default_max_requests_per_session() -> u16 {
    DEFAULT_MAX_REQUESTS_PER_SESSION
}

/// Concurrency caps of the agent ceremony server. A request over any cap is answered with an
/// explicit `busy` error instead of being dropped (plan R11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ConfigDoc)]
#[serde(deny_unknown_fields)]
pub struct AgentRequestLimits {
    /// Concurrent ceremony requests across all sessions and connections.
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: u16,
    /// Concurrent ceremony requests of one profile, so that one profile cannot exhaust the global
    /// cap.
    #[serde(default = "default_max_requests_per_profile")]
    pub max_requests_per_profile: u16,
    /// Concurrent ceremony requests carried by one connection.
    #[serde(default = "default_max_requests_per_connection")]
    pub max_requests_per_connection: u16,
    /// Concurrent ceremony requests of one bearer session (one managed browser).
    #[serde(default = "default_max_requests_per_session")]
    pub max_requests_per_session: u16,
}

impl Default for AgentRequestLimits {
    fn default() -> Self {
        Self {
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_requests_per_profile: DEFAULT_MAX_REQUESTS_PER_PROFILE,
            max_requests_per_connection: DEFAULT_MAX_REQUESTS_PER_CONNECTION,
            max_requests_per_session: DEFAULT_MAX_REQUESTS_PER_SESSION,
        }
    }
}

impl AgentRequestLimits {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("max_concurrent_requests", self.max_concurrent_requests),
            ("max_requests_per_profile", self.max_requests_per_profile),
            (
                "max_requests_per_connection",
                self.max_requests_per_connection,
            ),
            ("max_requests_per_session", self.max_requests_per_session),
        ] {
            if value == 0 || value > MAX_REQUEST_LIMIT {
                return Err(Error::Config(format!(
                    "agents.limits.{} must be between 1 and {}",
                    name, MAX_REQUEST_LIMIT
                )));
            }
        }
        Ok(())
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            profiles: BTreeMap::new(),
            audit_path: None,
            acknowledge_global_same_user: Vec::new(),
            acknowledge_same_user_registration: Vec::new(),
            acknowledge_global_registration: Vec::new(),
            limits: AgentRequestLimits::default(),
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: DEFAULT_ESCALATION_COOLDOWN_SECS,
            allow_automatic_human_path: false,
            browser_path: None,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
        }
    }
}

/// Look up a user name's UID; `None` when the user does not exist.
pub type UidLookup<'a> = &'a dyn Fn(&str) -> Option<u32>;

/// Resolve a user name (or a numeric UID) through the system user database.
pub fn lookup_user_uid(name: &str) -> Option<u32> {
    if let Ok(uid) = name.parse::<u32>() {
        return Some(uid);
    }
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|user| user.uid.as_raw())
}

impl AgentConfig {
    /// The state directory in force: `agents.state_dir`, else `/var/lib/passless-agent` for a
    /// root daemon, else `$XDG_STATE_HOME/passless/agent` (`~/.local/state/passless/agent`).
    pub fn effective_state_dir(&self, daemon_uid: u32) -> Option<PathBuf> {
        if let Some(dir) = &self.state_dir {
            return Some(dir.clone());
        }
        if daemon_uid == 0 {
            return Some(PathBuf::from(SYSTEM_STATE_DIR));
        }
        let base = std::env::var_os("XDG_STATE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| dirs::home_dir().map(|home| home.join(".local").join("state")))?;
        Some(base.join("passless").join("agent"))
    }

    /// A same-user profile may have its own `storage` only when the daemon runs agents-only. With a
    /// human authenticator the profile is the human, whose store is the daemon's backend.
    ///
    /// Not part of [`Self::validate`], which does not know how the daemon runs: checked with the
    /// whole configuration and again when the agent runtime starts.
    pub fn validate_profile_stores(&self, agents_only: bool) -> Result<()> {
        if agents_only {
            return Ok(());
        }
        match self
            .profiles
            .iter()
            .find(|(_, profile)| profile.mode == AgentMode::SameUser && profile.storage.is_some())
        {
            Some((name, _)) => Err(Error::Config(format!(
                "agent profile '{name}': a same-user profile uses the human backend and must not \
                 specify storage unless the daemon runs agents-only; remove the profile's storage, \
                 set agents_only = true, or use mode = \"isolated\""
            ))),
            None => Ok(()),
        }
    }

    /// The same-user profiles with an `allow` or `request` rule for either action: with the human
    /// path in automatic interaction mode, a request of theirs that reached the native path would
    /// be signed without anybody approving it (ADR 0014 section 7, R19).
    pub fn profiles_exposed_to_automatic_human_path(&self) -> Vec<&str> {
        self.profiles
            .iter()
            .filter(|(_, profile)| profile.mode == AgentMode::SameUser)
            .filter(|(_, profile)| {
                profile.rules.iter().any(|rule| {
                    [rule.authenticate, rule.register]
                        .iter()
                        .any(|action| matches!(action, RuleAction::Allow | RuleAction::Request))
                })
            })
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// R19: refuse agents while the human path is in automatic interaction mode
    /// (`PASSLESS_INTERACTION_MODE=automatic`) and a same-user profile has an `allow` or
    /// `request` rule, unless `allow_automatic_human_path` acknowledges it.
    pub fn validate_human_path_interaction(&self, human_path_automatic: bool) -> Result<()> {
        if !human_path_automatic || self.allow_automatic_human_path {
            return Ok(());
        }
        let exposed = self.profiles_exposed_to_automatic_human_path();
        if exposed.is_empty() {
            return Ok(());
        }
        Err(Error::Config(format!(
            "PASSLESS_INTERACTION_MODE=automatic approves the human authenticator's prompts \
             without user interaction, and same-user agent profile(s) {} have allow or request \
             rules: a WebAuthn request from a managed browser that reached the native path would \
             be signed silently. Unset PASSLESS_INTERACTION_MODE (or set it to desktop), or set \
             agents.allow_automatic_human_path = true to accept this",
            exposed
                .iter()
                .map(|name| format!("'{name}'"))
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    /// The escalation timeout cap, if configured.
    pub fn escalation_timeout(&self) -> Option<Duration> {
        self.escalation_timeout.map(Duration::from_secs)
    }

    /// The escalation cooldown.
    pub fn escalation_cooldown(&self) -> Duration {
        Duration::from_secs(self.escalation_cooldown)
    }

    /// Why escalation prompts cannot be shown under this configuration, if they cannot: a root
    /// daemon without `agents.notify_user`. Reported by `doctor`; the request is then denied with
    /// `escalation_unavailable`.
    pub fn escalation_unavailable_reason(&self, daemon_uid: u32) -> Option<String> {
        if daemon_uid == 0 && self.notify_user.is_none() {
            return Some(
                "the daemon runs as root and agents.notify_user is not set: escalation prompts \
                 have no session bus, so `request` rules are denied with escalation_unavailable"
                    .to_string(),
            );
        }
        None
    }

    /// Validate the escalation keys (ADR 0014 section 8.2) for a daemon running as `daemon_uid`.
    ///
    /// - `escalation_cooldown` and `escalation_timeout` must be in range;
    /// - a root daemon's `notify_user` must resolve and differ from every `principal_user` and
    ///   `browser_user` (distinct-UID escalation integrity);
    /// - a non-root daemon can only reach its own session bus, so its `notify_user` must be its
    ///   own user.
    pub fn validate_escalation(&self, daemon_uid: u32, lookup: UidLookup<'_>) -> Result<()> {
        if self.escalation_cooldown < MIN_ESCALATION_COOLDOWN_SECS
            || self.escalation_cooldown > MAX_ESCALATION_COOLDOWN_SECS
        {
            return Err(Error::Config(format!(
                "agents.escalation_cooldown must be between {} and {} seconds",
                MIN_ESCALATION_COOLDOWN_SECS, MAX_ESCALATION_COOLDOWN_SECS
            )));
        }
        if let Some(timeout) = self.escalation_timeout
            && (timeout == 0 || timeout > MAX_ESCALATION_TIMEOUT_SECS)
        {
            return Err(Error::Config(format!(
                "agents.escalation_timeout must be between 1 and {} seconds",
                MAX_ESCALATION_TIMEOUT_SECS
            )));
        }
        if let Some(state_dir) = &self.state_dir
            && !state_dir.is_absolute()
        {
            return Err(Error::Config(format!(
                "agents.state_dir must be an absolute path, got '{}'",
                state_dir.display()
            )));
        }
        let Some(notify_user) = self.notify_user.as_deref() else {
            return Ok(());
        };
        if notify_user.is_empty() {
            return Err(Error::Config(
                "agents.notify_user must not be empty".to_string(),
            ));
        }
        let Some(notify_uid) = lookup(notify_user) else {
            return Err(Error::Config(format!(
                "agents.notify_user '{}' does not exist",
                notify_user
            )));
        };
        if daemon_uid != 0 {
            if notify_uid != daemon_uid {
                return Err(Error::Config(format!(
                    "agents.notify_user '{}' (uid {}) differs from the daemon's user (uid {}): a \
                     non-root daemon can only prompt on its own session bus; remove notify_user \
                     or set it to the daemon's user",
                    notify_user, notify_uid, daemon_uid
                )));
            }
            return Ok(());
        }
        if notify_uid == 0 {
            return Err(Error::Config(
                "agents.notify_user must not be root".to_string(),
            ));
        }
        for (name, profile) in &self.profiles {
            let principal_and_browser =
                std::iter::once(("principal_user", &profile.principal_user)).chain(
                    profile
                        .browser_user
                        .iter()
                        .map(|user| ("browser_user", user)),
                );
            for (key, user) in principal_and_browser {
                let same = user == notify_user || lookup(user).is_some_and(|uid| uid == notify_uid);
                if same {
                    return Err(Error::Config(format!(
                        "agent profile '{}': {} '{}' is agents.notify_user: in a distinct-UID \
                         deployment the notification user must differ from every principal and \
                         browser user, or the agent could approve its own escalations (ADR 0014 \
                         section 8.2)",
                        name, key, user
                    )));
                }
            }
        }
        Ok(())
    }

    /// Parse the `[agents]` table of a Passless TOML configuration. A missing table is the default
    /// (disabled) configuration. Validation is separate ([`Self::validate`]).
    pub fn from_toml_str(content: &str, source: &str) -> Result<Self> {
        let table = toml::from_str::<toml::Table>(content).map_err(|e| {
            Error::Config(format!(
                "failed to parse config file {} as TOML: {}",
                source, e
            ))
        })?;
        match table.get("agents") {
            Some(agents_value) => {
                Deserialize::deserialize(agents_value.clone()).map_err(|e: toml::de::Error| {
                    Error::Config(format!(
                        "failed to parse [agents] section in {}: {}",
                        source, e
                    ))
                })
            }
            None => Ok(Self::default()),
        }
    }

    /// Read and parse the `[agents]` table of the configuration file at `path`.
    pub fn from_config_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!(
                "failed to read config file {}: {}",
                path.display(),
                e
            ))
        })?;
        Self::from_toml_str(&content, &path.display().to_string())
    }

    /// Why `next` cannot replace `self` in a running daemon, if it cannot.
    ///
    /// A policy reload applies rules, selection, acknowledgements, budgets and TTLs. It cannot add
    /// or remove profiles or change what was bound when the daemon started (backends, users, modes,
    /// browser scope, session concurrency, audit location, request caps); those need a restart.
    pub fn reload_incompatibility(&self, next: &AgentConfig) -> Option<String> {
        if self.enabled != next.enabled {
            return Some("agents.enabled changed".to_string());
        }
        if self.audit_path != next.audit_path {
            return Some("agents.audit_path changed".to_string());
        }
        if self.limits != next.limits {
            return Some("agents.limits changed".to_string());
        }
        if self.notify_user != next.notify_user {
            return Some("agents.notify_user changed".to_string());
        }
        if self.state_dir != next.state_dir {
            return Some("agents.state_dir changed".to_string());
        }
        if self.firecrawl != next.firecrawl {
            return Some("agents.firecrawl changed".to_string());
        }
        if self.vault != next.vault {
            return Some("agents.vault changed".to_string());
        }
        if self.launcher_socket != next.launcher_socket {
            return Some("agents.launcher_socket changed".to_string());
        }
        if self.launcher_group != next.launcher_group {
            return Some("agents.launcher_group changed".to_string());
        }
        if self.slot_network != next.slot_network {
            return Some("agents.slot_network changed".to_string());
        }
        if !self.profiles.keys().eq(next.profiles.keys()) {
            return Some("the set of agent profiles changed".to_string());
        }
        for (name, current) in &self.profiles {
            let Some(candidate) = next.profiles.get(name) else {
                return Some(format!("agent profile '{}' was removed", name));
            };
            let storage = |p: &AgentProfileConfig| p.storage.as_ref().map(|s| format!("{:?}", s));
            let changed = if current.mode != candidate.mode {
                Some("mode")
            } else if current.principal_user != candidate.principal_user {
                Some("principal_user")
            } else if current.browser_user != candidate.browser_user {
                Some("browser_user")
            } else if storage(current) != storage(candidate) {
                Some("storage")
            } else if current.browser_scope != candidate.browser_scope {
                Some("browser_scope")
            } else if current.max_concurrent_sessions != candidate.max_concurrent_sessions {
                Some("max_concurrent_sessions")
            } else {
                None
            };
            if let Some(field) = changed {
                return Some(format!("agent profile '{}': {} changed", name, field));
            }
        }
        None
    }

    pub fn validate(&self, human_state_path: Option<&std::path::Path>) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        self.limits.validate()?;
        if !BROWSER_PROFILE_MIB.contains(&self.browser_profile_mib) {
            return Err(Error::Config(format!(
                "agents.browser_profile_mib must be between {} and {}",
                BROWSER_PROFILE_MIB.start(),
                BROWSER_PROFILE_MIB.end()
            )));
        }
        if let Some(firecrawl) = &self.firecrawl {
            firecrawl.validate()?;
        }
        if let Some(vault) = &self.vault {
            vault.validate()?;
        } else if let Some((name, _)) = self
            .profiles
            .iter()
            .find(|(_, profile)| matches!(profile.storage, Some(AgentStorageConfig::Vault {})))
        {
            return Err(Error::Config(format!(
                "agent profile '{name}': storage.vault needs an [agents.vault] table"
            )));
        }
        self.validate_escalation(nix::unistd::geteuid().as_raw(), &lookup_user_uid)?;

        if self.audit_path.is_none() {
            return Err(Error::Config(
                "agents.enabled = true requires agents.audit_path".to_string(),
            ));
        }

        for acknowledged in self
            .acknowledge_global_same_user
            .iter()
            .chain(self.acknowledge_same_user_registration.iter())
            .chain(self.acknowledge_global_registration.iter())
        {
            if !self.profiles.contains_key(acknowledged) {
                return Err(Error::Config(format!(
                    "agents dangerous-profile acknowledgement references unknown profile '{}'",
                    acknowledged,
                )));
            }
        }

        let mut validated_profiles: Vec<(ProfileId, &AgentProfileConfig)> = Vec::new();

        for (name, profile) in &self.profiles {
            let pid = ProfileId::new(name.as_str())
                .map_err(|e| Error::Config(format!("invalid profile id '{}': {}", name, e)))?;
            profile.validate(&pid)?;

            let global_same_user = profile.mode == AgentMode::SameUser
                && profile.rules.iter().any(|rule| rule.is_wildcard());
            if global_same_user
                && !self
                    .acknowledge_global_same_user
                    .iter()
                    .any(|ack| ack == name)
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': global same-user authentication requires explicit operator acknowledgement; add '{}' to agents.acknowledge_global_same_user",
                    name, name,
                )));
            }

            let human_backend_registration =
                profile.mode == AgentMode::SameUser && profile.allows_registration();
            if human_backend_registration
                && !self
                    .acknowledge_same_user_registration
                    .iter()
                    .any(|ack| ack == name)
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': same-user registration writes into a person's credential store and requires explicit operator acknowledgement; add '{}' to agents.acknowledge_same_user_registration",
                    name, name,
                )));
            }

            // Registration at unlisted sites is a third, separate risk (ADR 0014 amendment
            // 2.2 item 1). `profile.validate` already restricts `*` to same-user profiles.
            if profile.has_wildcard_registration()
                && !self
                    .acknowledge_global_registration
                    .iter()
                    .any(|ack| ack == name)
            {
                return Err(Error::Config(format!(
                    "agent profile '{}': the `*` rule has register = \"request\", which lets the agent ask to create passkeys in the human credential store at sites that have no exact rule; this requires explicit operator acknowledgement; add '{}' to agents.acknowledge_global_registration",
                    name, name,
                )));
            }

            validated_profiles.push((pid, profile));
        }
        // The profile-level advice was logged by `profile.validate`; a stale acknowledgement is
        // config-level.
        for warning in self.stale_registration_acknowledgements() {
            log::warn!("{}", warning);
        }

        let mut all_roots: Vec<(String, PathBuf)> = Vec::new();

        if let Some(ref audit) = self.audit_path {
            all_roots.push((
                "audit_path".to_string(),
                crate::config::BackendConfig::canonicalize_path(audit),
            ));
        }

        if let Some(ref state_dir) = self.state_dir {
            all_roots.push((
                "state_dir/granted-rules".to_string(),
                crate::config::BackendConfig::canonicalize_path(&state_dir.join("granted-rules")),
            ));
        }

        if self.launcher_socket.is_some() {
            for (name, profile) in &self.profiles {
                let unfit = if profile.browser_cdp_expose == Some(CdpExposeMode::Port) {
                    "browser_cdp_expose = 'port': the browser is in another container, and only the \
                     daemon reaches it, through pipes"
                } else if profile.browser_scope == BrowserScope::Profile {
                    "browser_scope = 'profile': a slot belongs to one session"
                } else if profile
                    .browser_command
                    .iter()
                    .flatten()
                    .any(|arg| is_proxy_flag(arg))
                {
                    "a proxy in browser_command: the slot has a proxy of its own, which connects to websites \
                     directly"
                } else {
                    continue;
                };
                return Err(Error::Config(format!(
                    "agents.launcher_socket: browsers run in slots, so profile '{name}' cannot have \
                     {unfit}"
                )));
            }
        }

        if let Some(ref network) = self.slot_network {
            if self.launcher_socket.is_none() {
                return Err(Error::Config(
                    "agents.slot_network has no effect without agents.launcher_socket: only browsers in slots \
                     have a proxy"
                        .to_string(),
                ));
            }
            network
                .rules()
                .map_err(|e| Error::Config(format!("agents.slot_network: {e}")))?;
        }

        if let Some(ref socket) = self.launcher_socket {
            // The slots mount the directory of the socket, so nothing else may be in it. The daemon
            // looks at what is there when it starts.
            let Some(dir) = socket.parent().filter(|_| socket.is_absolute()) else {
                return Err(Error::Config(format!(
                    "agents.launcher_socket must be the absolute path of a socket, got '{}'",
                    socket.display()
                )));
            };
            all_roots.push((
                "directory of launcher_socket".to_string(),
                crate::config::BackendConfig::canonicalize_path(dir),
            ));
        }

        for (pid, profile) in &validated_profiles {
            if let Some(ref storage) = profile.storage {
                for (suffix, path) in storage.all_paths() {
                    all_roots.push((format!("{}.storage.{}", pid, suffix), path));
                }
            }
        }

        for (i, (name_a, path_a)) in all_roots.iter().enumerate() {
            for (name_b, path_b) in all_roots.iter().skip(i + 1) {
                if path_a.starts_with(path_b) || path_b.starts_with(path_a) {
                    return Err(Error::Config(format!(
                        "agent roots {} ({}) and {} ({}) overlap",
                        name_a,
                        path_a.display(),
                        name_b,
                        path_b.display(),
                    )));
                }
            }
        }

        if let Some(human_path) = human_state_path {
            let canonical_human = crate::config::BackendConfig::canonicalize_path(human_path);
            for (name, agent_root) in &all_roots {
                if agent_root.starts_with(&canonical_human)
                    || canonical_human.starts_with(agent_root)
                {
                    return Err(Error::Config(format!(
                        "agent {} ({}) overlaps with human backend state ({})",
                        name,
                        agent_root.display(),
                        canonical_human.display(),
                    )));
                }
            }
        }

        Ok(())
    }

    /// Deprecation warnings of every profile (legacy rule vocabulary, `[device]` tables). Logged
    /// once per load by `validate` and reported by `passless agent doctor`.
    pub fn deprecation_warnings(&self) -> Vec<String> {
        self.profiles
            .iter()
            .filter_map(|(name, profile)| {
                ProfileId::new(name.as_str())
                    .ok()
                    .map(|id| profile.deprecation_warnings(&id))
            })
            .flatten()
            .collect()
    }

    /// Advice about a valid configuration (ADR 0014 amendment section 3): wildcard registration
    /// keys without effect, and an `acknowledge_global_registration` entry whose profile has no
    /// `*` rule with `register = "request"` (a stale acknowledgement). Reported by
    /// `passless config check`; `validate` logs them.
    pub fn advisory_warnings(&self) -> Vec<String> {
        let mut warnings: Vec<String> = self
            .profiles
            .iter()
            .filter_map(|(name, profile)| {
                ProfileId::new(name.as_str())
                    .ok()
                    .map(|id| profile.advisory_warnings(&id))
            })
            .flatten()
            .collect();
        warnings.extend(self.stale_registration_acknowledgements());
        warnings
    }

    /// `acknowledge_global_registration` entries whose profile has no `*` rule with
    /// `register = "request"`.
    fn stale_registration_acknowledgements(&self) -> Vec<String> {
        self.acknowledge_global_registration
            .iter()
            .filter(|acknowledged| {
                self.profiles
                    .get(acknowledged.as_str())
                    .is_some_and(|profile| !profile.has_wildcard_registration())
            })
            .map(|acknowledged| {
                format!(
                    "agents.acknowledge_global_registration lists profile '{}', which has no `*` \
                     rule with register = \"request\": the acknowledgement is stale",
                    acknowledged
                )
            })
            .collect()
    }

    /// The profiles an MCP server is pointed at when the user names none: those that expose a CDP
    /// port, else those whose pipe-mode browser the daemon can serve to one.
    pub fn mcp_profiles(&self) -> Vec<&str> {
        let named = |usable: &dyn Fn(&AgentProfileConfig) -> bool| -> Vec<&str> {
            self.profiles
                .iter()
                .filter(|(_, profile)| usable(profile))
                .map(|(name, _)| name.as_str())
                .collect()
        };
        let ports = named(&|profile| profile.browser_cdp_expose == Some(CdpExposeMode::Port));
        if ports.is_empty() {
            named(&AgentProfileConfig::serves_mcp)
        } else {
            ports
        }
    }

    pub fn get_profile(&self, name: &str) -> Option<&AgentProfileConfig> {
        self.profiles.get(name)
    }

    pub fn profiles_for_rp_id(&self, rp_id: &str) -> Vec<(&String, &AgentProfileConfig)> {
        let Ok(normalized) = validate_rp_id(rp_id) else {
            return Vec::new();
        };
        self.profiles
            .iter()
            .filter(|(_, profile)| {
                profile.rules.iter().any(|rule| {
                    let rule_rp = normalize_rp_id(&rule.rp_id);
                    rule_rp == normalized || (rule_rp == ANY_RP_ID && normalized != LOCALHOST_RP_ID)
                })
            })
            .collect()
    }
}

fn normalize_rp_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn is_ipv6(s: &str) -> bool {
    let stripped = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'));
    let candidate = stripped.unwrap_or(s);
    candidate.parse::<Ipv6Addr>().is_ok()
}

fn is_ip_address(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok() || is_ipv4(s) || is_ipv6(s)
}

fn is_valid_dns_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    true
}

fn is_public_suffix(domain: &str) -> bool {
    use psl::Psl;
    psl::List.domain(domain.as_bytes()).is_none()
}

pub fn validate_agent_rp_rule_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed == ANY_RP_ID {
        return Ok(ANY_RP_ID.to_string());
    }
    validate_rp_id(trimmed)
}

pub fn validate_rp_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();

    if trimmed.is_empty() {
        return Err(Error::Config("RP ID must not be empty".to_string()));
    }

    if trimmed.contains("://") {
        return Err(Error::Config(format!(
            "RP ID must not contain a scheme: '{}'",
            trimmed
        )));
    }

    if trimmed.contains('/') {
        return Err(Error::Config(format!(
            "RP ID must not contain a path: '{}'",
            trimmed
        )));
    }

    if let Some(colon_pos) = trimmed.rfind(':') {
        let after_colon = &trimmed[colon_pos + 1..];
        if !after_colon.is_empty() && after_colon.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::Config(format!(
                "RP ID must not contain a port: '{}'",
                trimmed
            )));
        }
    }

    if trimmed.starts_with("*.") || trimmed.starts_with('*') {
        return Err(Error::Config(format!(
            "RP ID must not be a wildcard: '{}'",
            trimmed
        )));
    }

    if trimmed.ends_with('.') {
        return Err(Error::Config(format!(
            "RP ID must not have a trailing dot: '{}'",
            trimmed
        )));
    }

    let normalized = normalize_rp_id(trimmed);

    if is_ip_address(&normalized) {
        return Err(Error::Config(format!(
            "RP ID must not be an IP address: '{}'",
            normalized
        )));
    }

    if !is_valid_dns_name(&normalized) {
        return Err(Error::Config(format!(
            "RP ID is not a valid DNS name: '{}'",
            normalized
        )));
    }

    // `localhost` is the one exception to the public-suffix rule (ADR 0014 section 6.1, plan R15):
    // valid for exact rules only (resolution never matches it through the wildcard). Subdomains of
    // `localhost` are never valid.
    if normalized == LOCALHOST_RP_ID {
        return Ok(normalized);
    }
    if normalized.ends_with(".localhost") {
        return Err(Error::Config(format!(
            "RP ID must not be a subdomain of localhost: '{}'",
            normalized
        )));
    }

    if !normalized.contains('.') {
        return Err(Error::Config(format!(
            "RP ID must have at least two labels: '{}'",
            normalized
        )));
    }

    if is_public_suffix(&normalized) {
        return Err(Error::Config(format!(
            "RP ID must not be a public suffix: '{}'",
            normalized
        )));
    }

    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::super::resolve::RuleIdentity;
    use super::*;

    #[test]
    fn test_rp_id_valid() {
        assert_eq!(validate_rp_id("example.com").unwrap(), "example.com");
        assert_eq!(
            validate_rp_id("sub.example.com").unwrap(),
            "sub.example.com"
        );
        assert_eq!(validate_rp_id("EXAMPLE.COM").unwrap(), "example.com");
    }

    #[test]
    fn test_rp_id_reject_scheme() {
        assert!(validate_rp_id("https://example.com").is_err());
        assert!(validate_rp_id("http://example.com").is_err());
    }

    #[test]
    fn test_rp_id_reject_port() {
        assert!(validate_rp_id("example.com:443").is_err());
        assert!(validate_rp_id("example.com:8080").is_err());
    }

    #[test]
    fn test_rp_id_reject_path() {
        assert!(validate_rp_id("example.com/path").is_err());
        assert!(validate_rp_id("example.com/a/b").is_err());
    }

    #[test]
    fn test_rp_id_reject_wildcard() {
        assert!(validate_rp_id("*.example.com").is_err());
        assert!(validate_rp_id("*").is_err());
    }

    #[test]
    fn test_agent_rp_rule_accepts_only_global_wildcard() {
        assert_eq!(validate_agent_rp_rule_id(" * ").unwrap(), ANY_RP_ID);
        assert!(validate_agent_rp_rule_id("*.example.com").is_err());
    }

    #[test]
    fn test_rp_id_reject_trailing_dot() {
        assert!(validate_rp_id("example.com.").is_err());
    }

    #[test]
    fn test_rp_id_reject_ipv4() {
        assert!(validate_rp_id("192.168.1.1").is_err());
        assert!(validate_rp_id("127.0.0.1").is_err());
    }

    #[test]
    fn test_rp_id_reject_ipv6() {
        assert!(validate_rp_id("::1").is_err());
        assert!(validate_rp_id("[::1]").is_err());
        assert!(validate_rp_id("2001:db8::1").is_err());
    }

    #[test]
    fn test_rp_id_reject_empty() {
        assert!(validate_rp_id("").is_err());
        assert!(validate_rp_id("  ").is_err());
    }

    #[test]
    fn test_rp_id_reject_single_label() {
        assert!(validate_rp_id("com").is_err());
        assert!(validate_rp_id("intranet").is_err());
    }

    #[test]
    fn test_rp_id_reject_public_suffix() {
        assert!(validate_rp_id("com").is_err());
        assert!(validate_rp_id("co.uk").is_err());
        assert!(validate_rp_id("github.io").is_err());
    }

    #[test]
    fn test_rp_id_reject_invalid_dns() {
        assert!(validate_rp_id("-example.com").is_err());
        assert!(validate_rp_id("example-.com").is_err());
        assert!(validate_rp_id("exam ple.com").is_err());
    }

    #[test]
    fn test_bounded_duration_valid() {
        let d = BoundedDuration::new(60).unwrap();
        assert_eq!(d.as_secs(), 60);
        assert_eq!(d.as_duration(), Duration::from_secs(60));
    }

    #[test]
    fn test_bounded_duration_zero_rejected() {
        assert!(BoundedDuration::new(0).is_err());
    }

    #[test]
    fn test_bounded_duration_too_large() {
        assert!(BoundedDuration::new(MAX_DURATION_SECS + 1).is_err());
    }

    #[test]
    fn test_bounded_duration_boundary() {
        assert!(BoundedDuration::new(MIN_DURATION_SECS).is_ok());
        assert!(BoundedDuration::new(MAX_DURATION_SECS).is_ok());
    }

    #[test]
    fn test_bounded_duration_serde_roundtrip() {
        let d = BoundedDuration::new(120).unwrap();
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(json, "120");
        let d2: BoundedDuration = serde_json::from_str(&json).unwrap();
        assert_eq!(d, d2);
    }

    #[test]
    fn test_bounded_duration_serde_rejects_zero() {
        let result: std::result::Result<BoundedDuration, _> = serde_json::from_str("0");
        assert!(result.is_err());
    }

    #[test]
    fn test_agent_mode_serde_isolated() {
        let mode = AgentMode::Isolated;
        let json = serde_json::to_string(&mode).unwrap();
        assert_eq!(json, "\"isolated\"");
        let mode2: AgentMode = serde_json::from_str(&json).unwrap();
        assert_eq!(mode, mode2);
    }

    #[test]
    fn test_agent_mode_from_str() {
        assert_eq!(
            "isolated".parse::<AgentMode>().unwrap(),
            AgentMode::Isolated
        );
        assert!("delegated".parse::<AgentMode>().is_err());
        assert!("invalid".parse::<AgentMode>().is_err());
    }

    #[test]
    fn test_agent_mode_serde_same_user() {
        let mode = AgentMode::SameUser;
        let json = serde_json::to_string(&mode).unwrap();
        assert_eq!(json, "\"same-user\"");
        assert_eq!(serde_json::from_str::<AgentMode>(&json).unwrap(), mode);
        assert_eq!("same_user".parse::<AgentMode>().unwrap(), mode);
    }

    #[test]
    fn a_same_user_profile_has_its_own_storage_only_in_an_agents_only_daemon() {
        let mut profile = make_isolated_profile();
        profile.mode = AgentMode::SameUser;
        profile
            .validate(&ProfileId::new("alice").unwrap())
            .expect("the profile alone does not know how the daemon runs");

        let mut config = AgentConfig::default();
        config.profiles.insert("alice".to_string(), profile);
        config.validate_profile_stores(true).unwrap();
        let err = config
            .validate_profile_stores(false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("'alice'"), "{err}");
        assert!(err.contains("agents_only = true"), "{err}");

        // Without storage it uses the human backend, whatever the daemon runs.
        config.profiles.get_mut("alice").unwrap().storage = None;
        config.validate_profile_stores(false).unwrap();
        config.validate_profile_stores(true).unwrap();
    }

    #[test]
    fn same_user_profiles_with_their_own_stores_must_not_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let config = |bob: &str| {
            let profile = |name: &str, store: &str| {
                format!(
                    "[profiles.{name}]\nmode = \"same-user\"\nprincipal_user = \"alice\"\n\
                     [profiles.{name}.storage.local]\npath = \"{0}/{store}/fido2\"\n\
                     pin_path = \"{0}/{store}/pin\"\n\
                     [[profiles.{name}.rules]]\nrp_id = \"example.com\"\n\
                     authenticate = \"allow\"\n",
                    root.display()
                )
            };
            toml::from_str::<AgentConfig>(&format!(
                "enabled = true\naudit_path = \"{}/audit\"\n{}{}",
                root.display(),
                profile("a", "a"),
                profile("b", bob),
            ))
            .unwrap()
        };
        config("b").validate(Some(&root.join("human"))).unwrap();
        let err = config("a").validate(None).unwrap_err().to_string();
        assert!(err.contains("overlap"), "{err}");
        let err = config("b")
            .validate(Some(&root.join("b")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("overlaps with human backend"), "{err}");
    }

    #[test]
    fn test_agent_config_default_disabled() {
        let config = AgentConfig::default();
        assert!(!config.enabled);
        assert!(config.profiles.is_empty());
    }

    #[test]
    fn test_agent_config_validate_disabled_skips_checks() {
        let config = AgentConfig::default();
        assert!(config.validate(None).is_ok());
    }

    fn rule(rp_id: &str, authenticate: RuleAction, register: RuleAction) -> AgentRpRule {
        AgentRpRule {
            rp_id: rp_id.to_string(),
            register,
            authenticate,
            credential_selection: None,
        }
    }

    fn make_isolated_profile() -> AgentProfileConfig {
        AgentProfileConfig {
            max_wildcard_registrations: None,
            wildcard_registration_prompts_per_day: None,
            pre_request_actions: Vec::new(),
            max_granted_rules: 64,
            max_operations: 64,
            max_concurrent_sessions: 1,
            max_concurrent_grants: 5,
            browser_scope: BrowserScope::Session,
            credential_selection: CredentialSelection::Single,
            mode: AgentMode::Isolated,
            principal_user: "test-user".to_string(),
            credential_refs: None,
            max_grant_ttl: None,
            max_session_ttl: None,
            storage: Some(AgentStorageConfig::Local {
                path: PathBuf::from("/tmp/test-agent/creds"),
                pin_path: PathBuf::from("/tmp/test-agent/pin"),
            }),
            rules: vec![rule("example.com", RuleAction::Allow, RuleAction::Deny)],
            legacy: Default::default(),
            device: None,
            start_url: None,
            browser_command: None,
            browser_user: None,
            browser_runtime_root: None,
            browser_cdp_expose: None,
            browser_cdp_port: None,
        }
    }

    fn same_user_profile(rules: Vec<AgentRpRule>) -> AgentProfileConfig {
        let mut profile = make_isolated_profile();
        profile.mode = AgentMode::SameUser;
        profile.storage = None;
        profile.rules = rules;
        profile
    }

    fn pid(name: &str) -> ProfileId {
        ProfileId::new(name).unwrap()
    }

    fn parse_profile(body: &str) -> std::result::Result<AgentProfileConfig, toml::de::Error> {
        toml::from_str(&format!(
            "mode = \"same-user\"\nprincipal_user = \"alice\"\n{body}"
        ))
    }

    #[test]
    fn session_and_operation_defaults_match_the_documentation() {
        // docs/agents/configuration.md states these defaults.
        let profile = parse_profile("").unwrap();
        assert_eq!(profile.max_concurrent_sessions, 64);
        assert_eq!(profile.max_operations, 64);
        assert_eq!(profile.max_granted_rules, 64);
        assert_eq!(profile.max_concurrent_grants, 5);
    }

    /// `max_concurrent_grants` is configurable, defaults to 5, and is bounded to 1..=1000.
    #[test]
    fn max_concurrent_grants_override_and_bounds() {
        assert_eq!(
            parse_profile("max_concurrent_grants = 12")
                .unwrap()
                .max_concurrent_grants,
            12
        );
        for bad in ["max_concurrent_grants = 0", "max_concurrent_grants = 1001"] {
            let profile = parse_profile(bad).unwrap();
            let pid = ProfileId::new("coding").unwrap();
            let err = profile.validate(&pid).unwrap_err();
            assert!(
                err.to_string()
                    .contains("max_concurrent_grants must be between 1 and 1000"),
                "{err}"
            );
        }
    }

    /// A one-profile (`coding`) config acknowledged in `acknowledge_global_same_user`,
    /// `acknowledge_same_user_registration` and `acknowledge_global_registration`, per flag.
    fn agent_config_with(profile: AgentProfileConfig, acks: [bool; 3]) -> AgentConfig {
        let mut config = agent_config(profile, acks[0], acks[1]);
        if acks[2] {
            config.acknowledge_global_registration = vec!["coding".to_string()];
        }
        config
    }

    fn agent_config(
        profile: AgentProfileConfig,
        acknowledge_global: bool,
        acknowledge_registration: bool,
    ) -> AgentConfig {
        let mut profiles = BTreeMap::new();
        profiles.insert("coding".to_string(), profile);
        AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(PathBuf::from("/tmp/passless-agent-audit-p4")),
            acknowledge_global_same_user: if acknowledge_global {
                vec!["coding".to_string()]
            } else {
                vec![]
            },
            acknowledge_same_user_registration: if acknowledge_registration {
                vec!["coding".to_string()]
            } else {
                vec![]
            },
        }
    }

    // B6 regression: an isolated profile no longer needs (or can collide on) a `[device]` identity.
    #[test]
    fn test_isolated_profile_valid_without_device() {
        let profile = make_isolated_profile();
        assert!(profile.device.is_none());
        let pid = ProfileId::new("test").unwrap();
        profile.validate(&pid).unwrap();
        assert!(profile.deprecation_warnings(&pid).is_empty());
    }

    #[test]
    fn test_legacy_device_key_warns_and_is_ignored() {
        let input = r#"
mode = "isolated"
principal_user = "agent"

[storage.local]
path = "/tmp/legacy-device/credentials"
pin_path = "/tmp/legacy-device/pin"

[device]
name = "legacy"
phys = "legacy-phys"
uniq = "legacy-uniq"
vendor_id = 4660
product_id = 22136
"#;
        let profile: AgentProfileConfig = toml::from_str(input).unwrap();
        let pid = ProfileId::new("legacy").unwrap();
        let warnings = profile.deprecation_warnings(&pid);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("[device]") && warnings[0].contains("ignored"));
        profile.validate(&pid).unwrap();
        // The legacy identity is never written back out.
        let rendered = toml::to_string(&profile).unwrap();
        assert!(!rendered.contains("legacy-phys"), "{rendered}");
    }

    #[test]
    fn test_identical_legacy_devices_do_not_collide_across_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let mut profiles = BTreeMap::new();
        for name in ["a", "b"] {
            let mut profile = make_isolated_profile();
            profile.storage = Some(AgentStorageConfig::Local {
                path: dir.path().join(name).join("creds"),
                pin_path: dir.path().join(name).join("pin"),
            });
            // The same legacy identity on two profiles used to be a config error.
            profile.device = Some(DeviceIdentity::default());
            profiles.insert(name.to_string(), profile);
        }
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(dir.path().join("audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        config.validate(None).unwrap();
    }

    #[test]
    fn test_profile_isolated_requires_storage() {
        let mut profile = make_isolated_profile();
        profile.storage = None;
        let pid = ProfileId::new("test").unwrap();
        let err = profile.validate(&pid).unwrap_err();
        assert!(err.to_string().contains("storage"));
    }

    #[test]
    fn test_profile_isolated_valid() {
        let profile = make_isolated_profile();
        let pid = ProfileId::new("test").unwrap();
        assert!(profile.validate(&pid).is_ok());
    }

    /// R19 (ADR 0014 section 7): automatic interaction mode on the human path refuses agents
    /// when a same-user profile has an `allow` or `request` rule, unless acknowledged.
    #[test]
    fn automatic_human_path_refuses_same_user_allow_and_request_rules_unless_acknowledged() {
        let parse = |extra: &str, mode: &str, authenticate: &str, register: &str| -> AgentConfig {
            toml::from_str(&format!(
                r#"
enabled = true
{extra}

[profiles.agent]
mode = "{mode}"
principal_user = "alice"

[[profiles.agent.rules]]
rp_id = "example.com"
authenticate = "{authenticate}"
register = "{register}"
"#
            ))
            .unwrap()
        };
        for (authenticate, register) in [("allow", "deny"), ("request", "deny"), ("deny", "allow")]
        {
            let config = parse("", "same-user", authenticate, register);
            assert_eq!(config.profiles_exposed_to_automatic_human_path(), ["agent"]);
            let err = config
                .validate_human_path_interaction(true)
                .unwrap_err()
                .to_string();
            assert!(err.contains("allow_automatic_human_path"), "{err}");
            assert!(err.contains("'agent'"), "{err}");
            assert!(config.validate_human_path_interaction(false).is_ok());
            let acknowledged = parse(
                "allow_automatic_human_path = true",
                "same-user",
                authenticate,
                register,
            );
            assert!(acknowledged.validate_human_path_interaction(true).is_ok());
        }
        // Deny-only same-user profiles and isolated profiles are not exposed.
        let deny_only = parse("", "same-user", "deny", "deny");
        assert!(deny_only.validate_human_path_interaction(true).is_ok());
        let isolated = parse("", "isolated", "allow", "deny");
        assert!(
            isolated
                .profiles_exposed_to_automatic_human_path()
                .is_empty()
        );
        assert!(isolated.validate_human_path_interaction(true).is_ok());
        assert!(!AgentConfig::default().allow_automatic_human_path);
    }

    #[test]
    fn test_config_deny_unknown_fields() {
        let toml_str = r#"
enabled = true
unknown_field = "bad"
"#;
        let result: std::result::Result<AgentConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_config_profile_deny_unknown_fields() {
        let toml_str = r#"
enabled = true

[profiles.test]
mode = "isolated"
principal_user = "u"
extra_field = "bad"

[profiles.test.device]
name = "n"
phys = "p"
uniq = "u"
vendor_id = 1
product_id = 2

[profiles.test.storage.local]
path = "/tmp/c"
pin_path = "/tmp/p"
"#;
        let result: std::result::Result<AgentConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_profiles_for_rp_id_matches_explicit_rules() {
        let toml_str = r#"
enabled = true

[profiles.release-bot]
mode = "isolated"
principal_user = "passless-release"

[[profiles.release-bot.rules]]
rp_id = "github.com"
register = "deny"
authenticate = "allow"

[profiles.release-bot.device]
name = "passless-agent-release"
phys = "release-phys"
uniq = "release-uniq"
vendor_id = 4660
product_id = 22137

[profiles.release-bot.storage.local]
path = "/var/lib/passless-agent/release/credentials"
pin_path = "/var/lib/passless-agent/release/pin"
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();

        let matches = config.profiles_for_rp_id("GITHUB.COM");

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].0, "release-bot");
    }

    #[test]
    fn test_config_no_agents_section_backward_compatible() {
        let toml_str = r#"
backend_type = "local"
verbose = false
"#;
        let result: std::result::Result<AgentConfig, _> = toml::from_str("");
        assert!(result.is_ok());
        let config = result.unwrap();
        assert!(!config.enabled);
        let _ = toml_str;
    }

    #[test]
    fn test_config_overlapping_roots_rejected() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: PathBuf::from("/tmp/agent/data"),
                    pin_path: PathBuf::from("/tmp/agent/data/sub"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(PathBuf::from("/tmp/agent-audit-roots")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("overlap"));
    }

    #[test]
    fn test_config_agent_root_overlaps_human_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let human_path = dir.path().join("human");
        std::fs::create_dir_all(&human_path).unwrap();

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: human_path.join("creds"),
                    pin_path: dir.path().join("pin"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(dir.path().join("audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(Some(human_path.as_path())).unwrap_err();
        assert!(err.to_string().contains("overlaps with human"));
    }

    #[test]
    fn test_config_unknown_mode_rejected() {
        let toml_str = r#"
enabled = true

[profiles.test]
mode = "delegated"
principal_user = "u"

[profiles.test.device]
name = "n"
phys = "p"
uniq = "u"
vendor_id = 1
product_id = 2
"#;
        let result: std::result::Result<AgentConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_credential_ref_not_raw_id() {
        use super::super::ids::CredentialRef;
        let _cred_ref = CredentialRef::with_default_domain(b"test-credential");
        assert_eq!(_cred_ref.as_bytes().len(), 32);
    }

    #[test]
    fn test_enabled_requires_audit_path() {
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles: BTreeMap::new(),
            audit_path: None,
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("audit_path"));
    }

    #[test]
    fn test_disabled_does_not_require_audit_path() {
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: false,
            profiles: BTreeMap::new(),
            audit_path: None,
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        assert!(config.validate(None).is_ok());
    }

    #[test]
    fn test_path_overlap_labels_include_profile_id() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "myprofile".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: PathBuf::from("/tmp/overlap/data"),
                    pin_path: PathBuf::from("/tmp/overlap/data/sub"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(PathBuf::from("/tmp/overlap-audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("myprofile.storage.credential"));
        assert!(err.to_string().contains("myprofile.storage.pin"));
    }

    #[test]
    fn test_btreemap_profiles_deterministic_order() {
        let mut profiles = BTreeMap::new();
        for name in ["zeta", "alpha", "mu", "beta"] {
            profiles.insert(
                name.to_string(),
                AgentProfileConfig {
                    max_wildcard_registrations: None,
                    wildcard_registration_prompts_per_day: None,
                    pre_request_actions: Vec::new(),
                    max_granted_rules: 64,
                    max_operations: 64,
                    max_concurrent_sessions: 1,
                    max_concurrent_grants: 5,
                    browser_scope: BrowserScope::Session,
                    credential_selection: CredentialSelection::Single,
                    mode: AgentMode::Isolated,
                    principal_user: format!("u-{}", name),
                    credential_refs: None,
                    max_grant_ttl: None,
                    max_session_ttl: None,
                    storage: Some(AgentStorageConfig::Local {
                        path: PathBuf::from(format!("/tmp/{}", name)),
                        pin_path: PathBuf::from(format!("/tmp/{}-pin", name)),
                    }),
                    rules: vec![],
                    legacy: Default::default(),
                    device: None,
                    start_url: None,
                    browser_command: None,
                    browser_user: None,
                    browser_runtime_root: None,
                    browser_cdp_expose: None,
                    browser_cdp_port: None,
                },
            );
        }
        let keys: Vec<String> = profiles.keys().cloned().collect();
        assert_eq!(keys, vec!["alpha", "beta", "mu", "zeta"]);
    }

    #[test]
    fn test_credential_ref_serde_hex_roundtrip() {
        let cred_ref = CredentialRef::with_default_domain(b"test-credential");
        let json = serde_json::to_string(&cred_ref).unwrap();
        assert_eq!(json.len(), 66);
        assert!(json.starts_with('"'));
        assert!(json.ends_with('"'));
        let hex_str = &json[1..65];
        assert!(hex_str.chars().all(|c| c.is_ascii_hexdigit()));
        let parsed: CredentialRef = serde_json::from_str(&json).unwrap();
        assert_eq!(cred_ref, parsed);
    }

    #[test]
    fn test_credential_ref_serde_rejects_short_hex() {
        let json = r#""abcdef01""#;
        let result: std::result::Result<CredentialRef, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_credential_ref_serde_rejects_non_hex() {
        let json = format!(r#""{}""#, "g".repeat(64));
        let result: std::result::Result<CredentialRef, _> = serde_json::from_str(&json);
        assert!(result.is_err());
    }

    #[test]
    fn test_malformed_agents_section_fails_load() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            r#"
backend_type = "local"

[agents]
enabled = "not_a_bool"
"#,
        )
        .unwrap();

        let mut args =
            crate::config::Args::try_parse_from(["passless", "-c", config_path.to_str().unwrap()])
                .unwrap();
        let result = crate::config::AppConfig::load(&mut args);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("[agents]"));
    }

    #[test]
    fn test_no_agents_section_backward_compatible() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            r#"
backend_type = "local"
"#,
        )
        .unwrap();

        let mut args =
            crate::config::Args::try_parse_from(["passless", "-c", config_path.to_str().unwrap()])
                .unwrap();
        let result = crate::config::AppConfig::load(&mut args);
        assert!(result.is_ok());
    }

    #[test]
    fn test_malformed_toml_fails_load() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "this is not valid toml {{{").unwrap();

        let mut args =
            crate::config::Args::try_parse_from(["passless", "-c", config_path.to_str().unwrap()])
                .unwrap();
        let result = crate::config::AppConfig::load(&mut args);
        assert!(result.is_err());
    }

    #[test]
    fn test_symlink_overlap_between_credential_store_and_pin_store() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        let symlink_dir = dir.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &symlink_dir).unwrap();

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: real_dir.clone(),
                    pin_path: symlink_dir.clone(),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(dir.path().join("audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("overlap"));
    }

    #[test]
    fn test_symlink_replacement_credential_store_via_audit_path() {
        let dir = tempfile::tempdir().unwrap();
        let real_audit = dir.path().join("audit_real");
        std::fs::create_dir(&real_audit).unwrap();
        let audit_link = dir.path().join("audit_link");
        std::os::unix::fs::symlink(&real_audit, &audit_link).unwrap();

        let cred_store = dir.path().join("creds");
        std::fs::create_dir(&cred_store).unwrap();
        let cred_link = dir.path().join("creds_link");
        std::os::unix::fs::symlink(&cred_store, &cred_link).unwrap();

        let nested = real_audit.join("sub");
        std::fs::create_dir(&nested).unwrap();

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: nested.clone(),
                    pin_path: dir.path().join("pin"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(audit_link),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("overlap"));
    }

    #[test]
    fn test_symlink_overlap_with_human_state_path() {
        let dir = tempfile::tempdir().unwrap();
        let human_real = dir.path().join("human_real");
        std::fs::create_dir(&human_real).unwrap();
        let human_link = dir.path().join("human_link");
        std::os::unix::fs::symlink(&human_real, &human_link).unwrap();

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: human_real.join("creds"),
                    pin_path: dir.path().join("pin"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(dir.path().join("audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(Some(human_link.as_path())).unwrap_err();
        assert!(err.to_string().contains("overlaps with human"));
    }

    #[test]
    fn test_migration_old_credential_store_field_rejected() {
        let toml_str = r#"
enabled = true

[profiles.bot]
mode = "isolated"
principal_user = "u"
credential_store = "/tmp/creds"
pin_store = "/tmp/pin"

[profiles.bot.device]
name = "n"
phys = "p"
uniq = "u"
vendor_id = 1
product_id = 2
"#;
        let result: std::result::Result<AgentConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("credential_store") || err.contains("unknown field"),
            "expected migration error about old field, got: {}",
            err
        );
    }

    #[test]
    fn test_migration_old_pin_store_field_rejected() {
        let toml_str = r#"
enabled = true

[profiles.bot]
mode = "isolated"
principal_user = "u"
pin_store = "/tmp/pin"

[profiles.bot.storage.local]
path = "/tmp/creds"
pin_path = "/tmp/pin2"

[profiles.bot.device]
name = "n"
phys = "p"
uniq = "u"
vendor_id = 1
product_id = 2
"#;
        let result: std::result::Result<AgentConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("pin_store"));
    }

    #[test]
    fn test_snapshot_toml_local_storage_roundtrip() {
        let toml_str = r#"
enabled = true

[profiles.bot]
mode = "isolated"
principal_user = "bot-user"

[profiles.bot.device]
name = "agent-bot"
phys = "bot-phys"
uniq = "bot-uniq"
vendor_id = 4660
product_id = 22137

[profiles.bot.storage.local]
path = "/var/lib/passless-agent/bot/credentials"
pin_path = "/var/lib/passless-agent/bot/pin"
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();
        let profile = config.profiles.get("bot").unwrap();
        assert_eq!(profile.mode, AgentMode::Isolated);
        match &profile.storage {
            Some(AgentStorageConfig::Local { path, pin_path }) => {
                assert_eq!(
                    path,
                    &PathBuf::from("/var/lib/passless-agent/bot/credentials")
                );
                assert_eq!(pin_path, &PathBuf::from("/var/lib/passless-agent/bot/pin"));
            }
            other => panic!("expected Local storage, got: {:?}", other),
        }
    }

    #[test]
    fn test_snapshot_toml_pass_storage_roundtrip() {
        let toml_str = r#"
enabled = true

[profiles.ci]
mode = "isolated"
principal_user = "ci-user"

[profiles.ci.device]
name = "agent-ci"
phys = "ci-phys"
uniq = "ci-uniq"
vendor_id = 4660
product_id = 22138

[profiles.ci.storage.pass]
store_path = "/home/user/.password-store"
path = "fido2/ci"
gpg_backend = "gpgme"
pin_path = "pin"
git_sync = true
git_auto_push = false
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();
        let profile = config.profiles.get("ci").unwrap();
        match &profile.storage {
            Some(AgentStorageConfig::Pass {
                store_path,
                path,
                gpg_backend,
                pin_path,
                git_sync,
                git_auto_push,
            }) => {
                assert_eq!(store_path, &PathBuf::from("/home/user/.password-store"));
                assert_eq!(path, "fido2/ci");
                assert_eq!(gpg_backend, "gpgme");
                assert_eq!(pin_path, &PathBuf::from("pin"));
                assert!(*git_sync);
                assert!(!*git_auto_push);
            }
            other => panic!("expected Pass storage, got: {:?}", other),
        }
        let serialized = toml::to_string(&config).unwrap();
        let decoded: AgentConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(serialized, toml::to_string(&decoded).unwrap());
    }

    #[test]
    fn test_snapshot_toml_pass_storage_default_gpg_backend() {
        let toml_str = r#"
enabled = true

[profiles.ci]
mode = "isolated"
principal_user = "ci-user"

[profiles.ci.device]
name = "agent-ci"
phys = "ci-phys"
uniq = "ci-uniq"
vendor_id = 4660
product_id = 22138

[profiles.ci.storage.pass]
store_path = "/home/user/.password-store"
path = "fido2"
pin_path = "pin"
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();
        let profile = config.profiles.get("ci").unwrap();
        match &profile.storage {
            Some(AgentStorageConfig::Pass {
                gpg_backend,
                git_sync,
                git_auto_push,
                ..
            }) => {
                assert_eq!(gpg_backend, "gnupg-bin");
                assert!(*git_sync);
                assert!(*git_auto_push);
            }
            other => panic!("expected Pass storage, got: {:?}", other),
        }
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn test_snapshot_toml_tpm_storage_roundtrip() {
        let toml_str = r#"
enabled = true

[profiles.secure]
mode = "isolated"
principal_user = "secure-user"

[profiles.secure.device]
name = "agent-secure"
phys = "secure-phys"
uniq = "secure-uniq"
vendor_id = 4660
product_id = 22139

[profiles.secure.storage.tpm]
path = "/var/lib/passless-agent/secure/tpm"
tcti = "swtpm:path=/tmp/swtpm-sock"
pin_path = "/var/lib/passless-agent/secure/pin"
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();
        let profile = config.profiles.get("secure").unwrap();
        match &profile.storage {
            Some(AgentStorageConfig::Tpm {
                path,
                tcti,
                pin_path,
                portable,
                ..
            }) => {
                assert_eq!(path, &PathBuf::from("/var/lib/passless-agent/secure/tpm"));
                assert_eq!(tcti, "swtpm:path=/tmp/swtpm-sock");
                assert_eq!(
                    pin_path,
                    &PathBuf::from("/var/lib/passless-agent/secure/pin")
                );
                assert!(!portable);
            }
            other => panic!("expected Tpm storage, got: {:?}", other),
        }
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn test_snapshot_toml_tpm_storage_default_tcti() {
        let toml_str = r#"
enabled = true

[profiles.secure]
mode = "isolated"
principal_user = "secure-user"

[profiles.secure.device]
name = "agent-secure"
phys = "secure-phys"
uniq = "secure-uniq"
vendor_id = 4660
product_id = 22139

[profiles.secure.storage.tpm]
path = "/var/lib/passless-agent/secure/tpm"
pin_path = "/var/lib/passless-agent/secure/pin"
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();
        let profile = config.profiles.get("secure").unwrap();
        match &profile.storage {
            Some(AgentStorageConfig::Tpm { tcti, .. }) => {
                assert_eq!(tcti, "device:/dev/tpmrm0");
            }
            other => panic!("expected Tpm storage, got: {:?}", other),
        }
    }

    #[test]
    fn test_storage_backend_config_conversion_local() {
        let storage = AgentStorageConfig::Local {
            path: PathBuf::from("/tmp/creds"),
            pin_path: PathBuf::from("/tmp/pin"),
        };
        let backend = storage.to_backend_config().unwrap();
        match backend {
            crate::config::BackendConfig::Local { path } => {
                assert_eq!(path, "/tmp/creds");
            }
            _ => panic!("expected Local backend"),
        }
    }

    #[test]
    fn test_storage_backend_config_conversion_pass() {
        let storage = AgentStorageConfig::Pass {
            store_path: PathBuf::from("/home/user/.password-store"),
            path: "fido2".to_string(),
            gpg_backend: "gnupg-bin".to_string(),
            pin_path: PathBuf::from("pin"),
            git_sync: true,
            git_auto_push: true,
        };
        let backend = storage.to_backend_config().unwrap();
        match backend {
            crate::config::BackendConfig::Pass {
                store_path,
                path,
                gpg_backend,
            } => {
                assert_eq!(store_path, "/home/user/.password-store");
                assert_eq!(path, "fido2");
                assert_eq!(gpg_backend, "gnupg-bin");
            }
            _ => panic!("expected Pass backend"),
        }
    }

    #[test]
    fn test_storage_all_paths_returns_two_entries() {
        let storage = AgentStorageConfig::Local {
            path: PathBuf::from("/tmp/creds"),
            pin_path: PathBuf::from("/tmp/pin"),
        };
        let paths = storage.all_paths();
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].0, "credential");
        assert_eq!(paths[1].0, "pin");
    }

    #[test]
    fn test_storage_pin_paths_never_shared_across_profiles() {
        let mut profiles = BTreeMap::new();
        let shared_pin = PathBuf::from("/tmp/shared-pin");
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: PathBuf::from("/tmp/a/creds"),
                    pin_path: shared_pin.clone(),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        profiles.insert(
            "b".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u2".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: PathBuf::from("/tmp/b/creds"),
                    pin_path: shared_pin,
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(PathBuf::from("/tmp/audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("overlap"));
    }

    #[test]
    fn test_storage_display() {
        let local = AgentStorageConfig::Local {
            path: PathBuf::from("/tmp/c"),
            pin_path: PathBuf::from("/tmp/p"),
        };
        assert_eq!(format!("{}", local), "local");
        let pass = AgentStorageConfig::Pass {
            store_path: PathBuf::from("/tmp/s"),
            path: "fido2".to_string(),
            gpg_backend: "gnupg-bin".to_string(),
            pin_path: PathBuf::from("pin"),
            git_sync: true,
            git_auto_push: true,
        };
        assert_eq!(format!("{}", pass), "pass");
    }

    #[test]
    fn test_storage_serde_rejects_unknown_variant() {
        let json = r#"{"unknown": {"path": "/tmp/c", "pin_path": "/tmp/p"}}"#;
        let result: std::result::Result<AgentStorageConfig, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_storage_serde_rejects_missing_pin_path() {
        let json = r#"{"local": {"path": "/tmp/c"}}"#;
        let result: std::result::Result<AgentStorageConfig, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_storage_cross_profile_credential_overlap_rejected() {
        let mut profiles = BTreeMap::new();
        let shared_cred = PathBuf::from("/tmp/shared-creds");
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: shared_cred.clone(),
                    pin_path: PathBuf::from("/tmp/a/pin"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        profiles.insert(
            "b".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u2".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: shared_cred,
                    pin_path: PathBuf::from("/tmp/b/pin"),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(PathBuf::from("/tmp/audit")),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("overlap"));
    }

    #[test]
    fn test_storage_audit_overlap_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit");
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "a".to_string(),
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: CredentialSelection::Single,
                mode: AgentMode::Isolated,
                principal_user: "u1".to_string(),
                credential_refs: None,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: Some(AgentStorageConfig::Local {
                    path: dir.path().join("creds"),
                    pin_path: audit.clone(),
                }),
                rules: vec![],
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            },
        );
        let config = AgentConfig {
            acknowledge_global_registration: vec![],
            notify_user: None,
            state_dir: None,
            escalation_timeout: None,
            escalation_cooldown: 600,
            browser_profile_mib: DEFAULT_BROWSER_PROFILE_MIB,
            allow_automatic_human_path: false,
            browser_path: None,
            firecrawl: None,
            vault: None,
            launcher_socket: None,
            launcher_group: None,
            slot_network: None,
            limits: Default::default(),
            enabled: true,
            profiles,
            audit_path: Some(audit),
            acknowledge_global_same_user: vec![],
            acknowledge_same_user_registration: vec![],
        };
        let err = config.validate(None).unwrap_err();
        assert!(err.to_string().contains("overlap"));
    }

    #[test]
    fn test_storage_pass_credential_path_derives_from_store_and_subpath() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();
        let storage = AgentStorageConfig::Pass {
            store_path: store.clone(),
            path: "fido2".to_string(),
            gpg_backend: "gnupg-bin".to_string(),
            pin_path: PathBuf::from("pin"),
            git_sync: true,
            git_auto_push: true,
        };
        let cred_path = storage.credential_state_path();
        let expected = crate::config::BackendConfig::canonicalize_path(&store.join("fido2"));
        assert_eq!(cred_path, expected);
    }

    #[test]
    fn test_storage_pin_path_is_independent() {
        let storage = AgentStorageConfig::Local {
            path: PathBuf::from("/tmp/creds"),
            pin_path: PathBuf::from("/tmp/pin"),
        };
        let cred = storage.credential_state_path();
        let pin = storage.pin_state_path();
        assert_ne!(cred, pin);
    }

    #[test]
    fn test_isolated_mode_rejects_browser_user() {
        let mut profile = make_isolated_profile();
        profile.browser_user = Some("browser-user".to_string());
        let pid = ProfileId::new("test").unwrap();
        let err = profile.validate(&pid).unwrap_err();
        assert!(err.to_string().contains("browser_user"));
    }

    /// Defect B7: an isolated profile could not set `browser_runtime_root`, so its browser was
    /// stuck with the default `$XDG_RUNTIME_DIR/passless/browser`. The runtime root says where the
    /// browser's per-lease directories live; it does not depend on where the credentials are.
    #[test]
    fn test_isolated_mode_accepts_browser_runtime_root() {
        let mut profile = make_isolated_profile();
        profile.browser_runtime_root = Some(PathBuf::from("/var/run/browser"));
        let pid = ProfileId::new("test").unwrap();
        profile.validate(&pid).unwrap();
        // The restrictions that remain: an isolated profile still has no separate browser user.
        profile.browser_user = Some("browser-user".to_string());
        assert!(profile.validate(&pid).is_err());
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn test_storage_backend_config_conversion_tpm_portable_true() {
        let storage = AgentStorageConfig::Tpm {
            path: PathBuf::from("/tmp/tpm-creds"),
            tcti: "swtpm:host=127.0.0.1,port=2321".to_string(),
            pin_path: PathBuf::from("/tmp/tpm-pin"),
            portable: true,
            device_bound: false,
        };
        let backend = storage.to_backend_config().unwrap();
        match backend {
            crate::config::BackendConfig::Tpm {
                path,
                tcti,
                portable,
                ..
            } => {
                assert_eq!(path, "/tmp/tpm-creds");
                assert_eq!(tcti, "swtpm:host=127.0.0.1,port=2321");
                assert!(portable);
            }
            _ => panic!("expected Tpm backend"),
        }
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn test_storage_backend_config_conversion_tpm_portable_false() {
        let storage = AgentStorageConfig::Tpm {
            path: PathBuf::from("/tmp/tpm-creds"),
            tcti: "device:/dev/tpmrm0".to_string(),
            pin_path: PathBuf::from("/tmp/tpm-pin"),
            portable: false,
            device_bound: false,
        };
        let backend = storage.to_backend_config().unwrap();
        match backend {
            crate::config::BackendConfig::Tpm {
                path,
                tcti,
                portable,
                ..
            } => {
                assert_eq!(path, "/tmp/tpm-creds");
                assert_eq!(tcti, "device:/dev/tpmrm0");
                assert!(!portable);
            }
            _ => panic!("expected Tpm backend"),
        }
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_storage_portable_and_device_bound_exclude_each_other() {
        let storage = |portable| AgentStorageConfig::Tpm {
            path: PathBuf::from("/tmp/tpm-creds"),
            tcti: "device:/dev/tpmrm0".to_string(),
            pin_path: PathBuf::from("/tmp/tpm-pin"),
            portable,
            device_bound: true,
        };
        assert!(storage(false).validate().is_ok());
        assert!(storage(true).validate().is_err());
        assert!(matches!(
            storage(false).to_backend_config(),
            Some(crate::config::BackendConfig::Tpm {
                portable: false,
                device_bound: true,
                ..
            })
        ));
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn test_snapshot_toml_tpm_storage_portable_true() {
        let toml_str = r#"
enabled = true

[profiles.secure]
mode = "isolated"
principal_user = "secure-user"

[profiles.secure.device]
name = "agent-secure"
phys = "secure-phys"
uniq = "secure-uniq"
vendor_id = 4660
product_id = 22139

[profiles.secure.storage.tpm]
path = "/var/lib/passless-agent/secure/tpm"
tcti = "swtpm:path=/tmp/swtpm-sock"
pin_path = "/var/lib/passless-agent/secure/pin"
portable = true
"#;
        let config: AgentConfig = toml::from_str(toml_str).unwrap();
        let profile = config.profiles.get("secure").unwrap();
        match &profile.storage {
            Some(AgentStorageConfig::Tpm {
                path,
                tcti,
                pin_path,
                portable,
                ..
            }) => {
                assert_eq!(path, &PathBuf::from("/var/lib/passless-agent/secure/tpm"));
                assert_eq!(tcti, "swtpm:path=/tmp/swtpm-sock");
                assert_eq!(
                    pin_path,
                    &PathBuf::from("/var/lib/passless-agent/secure/pin")
                );
                assert!(*portable);
            }
            other => panic!("expected Tpm storage, got: {:?}", other),
        }
    }

    #[test]
    fn global_same_user_requires_operator_acknowledgement() {
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit"

[profiles.coding]
mode = "same-user"
principal_user = "alice"

[[profiles.coding.rules]]
rp_id = "*"
authenticate = "allow"
register = "deny"
"#;
        let cfg: AgentConfig = toml::from_str(raw).unwrap();
        let err = cfg.validate(None).unwrap_err().to_string();
        assert!(err.contains("acknowledge_global_same_user"));
    }

    #[test]
    fn global_same_user_accepts_operator_acknowledgement() {
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit"
acknowledge_global_same_user = ["coding"]

[profiles.coding]
mode = "same-user"
principal_user = "alice"

[[profiles.coding.rules]]
rp_id = "*"
authenticate = "allow"
register = "deny"
"#;
        let cfg: AgentConfig = toml::from_str(raw).unwrap();
        cfg.validate(None).unwrap();
    }

    #[test]
    fn same_user_registration_requires_operator_acknowledgement() {
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit"

[profiles.coding]
mode = "same-user"
principal_user = "alice"

[[profiles.coding.rules]]
rp_id = "example.com"
authenticate = "allow"
register = "request"
"#;
        let cfg: AgentConfig = toml::from_str(raw).unwrap();
        let err = cfg.validate(None).unwrap_err().to_string();
        assert!(err.contains("acknowledge_same_user_registration"));
    }

    #[test]
    fn dangerous_acknowledgement_rejects_unknown_profile() {
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit"
acknowledge_global_same_user = ["missing"]
"#;
        let cfg: AgentConfig = toml::from_str(raw).unwrap();
        let err = cfg.validate(None).unwrap_err().to_string();
        assert!(err.contains("unknown profile 'missing'"));
    }

    #[test]
    fn credential_selection_for_rp_uses_exact_rule_override() {
        let mut profile = make_isolated_profile();
        profile.credential_selection = CredentialSelection::Single;
        profile.rules = vec![AgentRpRule {
            rp_id: "github.com".to_string(),
            register: RuleAction::Deny,
            authenticate: RuleAction::Allow,
            credential_selection: Some(CredentialSelection::Newest),
        }];
        assert_eq!(
            profile.credential_selection_for_rp("github.com"),
            CredentialSelection::Newest
        );
    }

    #[test]
    fn credential_selection_for_rp_falls_back_to_profile_default() {
        let mut profile = make_isolated_profile();
        profile.credential_selection = CredentialSelection::Newest;
        profile.rules = vec![AgentRpRule {
            rp_id: "github.com".to_string(),
            register: RuleAction::Deny,
            authenticate: RuleAction::Allow,
            credential_selection: None,
        }];
        assert_eq!(
            profile.credential_selection_for_rp("github.com"),
            CredentialSelection::Newest
        );
    }

    #[test]
    fn rule_credential_ref_must_be_in_credential_refs() {
        let cred_ref = CredentialRef::with_default_domain(b"test-cred");
        let mut profile = make_isolated_profile();
        profile.credential_refs = Some(vec![cred_ref.clone()]);
        profile.rules = vec![AgentRpRule {
            rp_id: "github.com".to_string(),
            register: RuleAction::Deny,
            authenticate: RuleAction::Allow,
            credential_selection: Some(CredentialSelection::Credential(cred_ref)),
        }];
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn rule_credential_ref_rejected_when_not_in_credential_refs() {
        let cred_ref = CredentialRef::with_default_domain(b"test-cred");
        let other_ref = CredentialRef::with_default_domain(b"other-cred");
        let mut profile = make_isolated_profile();
        profile.credential_refs = Some(vec![cred_ref]);
        profile.rules = vec![AgentRpRule {
            rp_id: "github.com".to_string(),
            register: RuleAction::Deny,
            authenticate: RuleAction::Allow,
            credential_selection: Some(CredentialSelection::Credential(other_ref)),
        }];
        let err = profile
            .validate(&ProfileId::new("test").unwrap())
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("must be included in credential_refs")
        );
    }

    #[test]
    fn wildcard_rule_cannot_use_credential_ref() {
        let cred_ref = CredentialRef::with_default_domain(b"test-cred");
        let mut profile = make_isolated_profile();
        profile.mode = AgentMode::SameUser;
        profile.rules = vec![AgentRpRule {
            rp_id: "*".to_string(),
            register: RuleAction::Deny,
            authenticate: RuleAction::Allow,
            credential_selection: Some(CredentialSelection::Credential(cred_ref)),
        }];
        let err = profile
            .validate(&ProfileId::new("test").unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("always selects with `single`"));
    }

    #[test]
    fn browser_scope_session_rejects_max_zero() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 0;
        let err = profile
            .validate(&ProfileId::new("test").unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("max_concurrent_sessions"));
    }

    #[test]
    fn browser_scope_session_rejects_max_above_limit() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 65;
        let err = profile
            .validate(&ProfileId::new("test").unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("max_concurrent_sessions"));
    }

    #[test]
    fn browser_scope_session_accepts_max_one() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 1;
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_session_accepts_max_64() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 64;
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_session_rejects_fixed_port_with_max_gt_1() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 2;
        profile.browser_cdp_expose = Some(CdpExposeMode::Port);
        profile.browser_cdp_port = Some(9222);
        let err = profile
            .validate(&ProfileId::new("test").unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("browser_cdp_port"));
    }

    #[test]
    fn browser_scope_session_accepts_fixed_port_with_max_1() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 1;
        profile.browser_cdp_expose = Some(CdpExposeMode::Port);
        profile.browser_cdp_port = Some(9222);
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_session_accepts_ephemeral_port_with_max_gt_1() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Session;
        profile.max_concurrent_sessions = 4;
        profile.browser_cdp_expose = Some(CdpExposeMode::Port);
        profile.browser_cdp_port = Some(0);
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_profile_accepts_max_zero() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Profile;
        profile.max_concurrent_sessions = 0;
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_profile_accepts_max_two() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Profile;
        profile.max_concurrent_sessions = 2;
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_profile_accepts_fixed_port_with_max_gt_1() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Profile;
        profile.max_concurrent_sessions = 4;
        profile.browser_cdp_expose = Some(CdpExposeMode::Port);
        profile.browser_cdp_port = Some(9222);
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_profile_accepts_fixed_port_with_max_zero() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Profile;
        profile.max_concurrent_sessions = 0;
        profile.browser_cdp_expose = Some(CdpExposeMode::Port);
        profile.browser_cdp_port = Some(9222);
        assert!(profile.validate(&ProfileId::new("test").unwrap()).is_ok());
    }

    #[test]
    fn browser_scope_profile_rejects_max_above_limit() {
        let mut profile = make_isolated_profile();
        profile.browser_scope = BrowserScope::Profile;
        profile.max_concurrent_sessions = 65;
        let err = profile
            .validate(&ProfileId::new("test").unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("max_concurrent_sessions"));
    }

    #[test]
    fn browser_scope_serde_roundtrip() {
        let session: BrowserScope = serde_json::from_str("\"session\"").unwrap();
        assert_eq!(session, BrowserScope::Session);
        let profile: BrowserScope = serde_json::from_str("\"profile\"").unwrap();
        assert_eq!(profile, BrowserScope::Profile);
        let default: BrowserScope = serde_json::from_str("null").unwrap_or_default();
        assert_eq!(default, BrowserScope::Session);
    }

    // ---- P4: rule schema, legacy mapping, validation and resolution ----

    #[test]
    fn rule_action_defaults_to_deny_and_roundtrips_lowercase() {
        assert_eq!(RuleAction::default(), RuleAction::Deny);
        for (action, text) in [
            (RuleAction::Deny, "\"deny\""),
            (RuleAction::Allow, "\"allow\""),
            (RuleAction::Request, "\"request\""),
        ] {
            assert_eq!(serde_json::to_string(&action).unwrap(), text);
            assert_eq!(serde_json::from_str::<RuleAction>(text).unwrap(), action);
            assert_eq!(action.to_string(), text.trim_matches('"'));
        }
        assert!(serde_json::from_str::<RuleAction>("\"autonomous\"").is_err());
    }

    #[test]
    fn missing_rule_action_denies() {
        let profile = parse_profile("[[rules]]\nrp_id = \"example.com\"\n").unwrap();
        assert_eq!(profile.rules[0].authenticate, RuleAction::Deny);
        assert_eq!(profile.rules[0].register, RuleAction::Deny);
        assert!(profile.legacy.warnings.is_empty());

        let profile =
            parse_profile("[[rules]]\nrp_id = \"example.com\"\nauthenticate = \"allow\"\n")
                .unwrap();
        assert_eq!(profile.rules[0].authenticate, RuleAction::Allow);
        assert_eq!(profile.rules[0].register, RuleAction::Deny);

        // A profile without any rule resolves everything to deny.
        let profile = parse_profile("").unwrap();
        assert!(profile.rules.is_empty());
        assert_eq!(
            profile
                .resolve(PolicyAction::Authenticate, "example.com")
                .action,
            RuleAction::Deny
        );
    }

    #[test]
    fn rule_rejects_unknown_fields() {
        let err = parse_profile(
            "[[rules]]\nrp_id = \"example.com\"\nauthenticate = \"allow\"\nuser_presence = \"agent\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("user_presence") || err.contains("unknown field"),
            "{err}"
        );
    }

    fn evidence_table(authorization: &str, up: &str, uv: &str) -> String {
        format!(
            "{{ authorization = \"{authorization}\", user_presence = \"{up}\", user_verification = \"{uv}\" }}"
        )
    }

    enum Expect {
        /// Parses to this action; `true` when exactly one deprecation warning is recorded.
        Mapped(RuleAction, bool),
        /// Fails to parse with a message containing this text.
        Rejected(&'static str),
    }

    fn legacy_mapping_rows() -> Vec<(String, Expect)> {
        use Expect::{Mapped, Rejected};
        const UNSAFE: &str = "cannot be mapped safely";
        let table = |a: &str, up: &str, uv: &str| evidence_table(a, up, uv);
        let mut rows: Vec<(String, Expect)> = vec![
            // The new vocabulary: no warning.
            ("\"deny\"".into(), Mapped(RuleAction::Deny, false)),
            ("\"allow\"".into(), Mapped(RuleAction::Allow, false)),
            ("\"request\"".into(), Mapped(RuleAction::Request, false)),
            // Presets.
            ("\"autonomous\"".into(), Mapped(RuleAction::Allow, true)),
            ("\"supervised\"".into(), Mapped(RuleAction::Request, true)),
            ("\"maybe\"".into(), Rejected("unknown")),
            // deny: only with no evidence.
            (
                table("deny", "none", "none"),
                Mapped(RuleAction::Deny, true),
            ),
            (table("deny", "agent", "none"), Rejected(UNSAFE)),
            (table("deny", "none", "agent"), Rejected(UNSAFE)),
            (table("deny", "human", "human"), Rejected(UNSAFE)),
            (table("deny", "policy", "policy"), Rejected(UNSAFE)),
            // confirm: anything maps to request.
            (
                table("confirm", "human", "human"),
                Mapped(RuleAction::Request, true),
            ),
            (
                table("confirm", "agent", "agent"),
                Mapped(RuleAction::Request, true),
            ),
            (
                table("confirm", "none", "none"),
                Mapped(RuleAction::Request, true),
            ),
            (
                table("confirm", "human", "none"),
                Mapped(RuleAction::Request, true),
            ),
            // allow: only agent (or its `policy` alias) evidence maps.
            (
                table("allow", "agent", "agent"),
                Mapped(RuleAction::Allow, true),
            ),
            (
                table("allow", "policy", "policy"),
                Mapped(RuleAction::Allow, true),
            ),
            (
                table("allow", "policy", "agent"),
                Mapped(RuleAction::Allow, true),
            ),
        ];
        // Every other allow combination (human or none evidence) is a parse error.
        for up in ["human", "agent", "none"] {
            for uv in ["human", "agent", "none"] {
                if up == "agent" && uv == "agent" {
                    continue;
                }
                rows.push((table("allow", up, uv), Rejected(UNSAFE)));
            }
        }
        rows
    }

    #[test]
    fn legacy_mapping_table_maps_every_row() {
        for field in ["authenticate", "register"] {
            for (value, expect) in legacy_mapping_rows() {
                let body = format!("[[rules]]\nrp_id = \"example.com\"\n{field} = {value}\n");
                let parsed = parse_profile(&body);
                match expect {
                    Expect::Mapped(action, warns) => {
                        let profile = parsed
                            .unwrap_or_else(|err| panic!("`{field} = {value}` must parse: {err}"));
                        let rule = &profile.rules[0];
                        let (mapped, other) = match field {
                            "authenticate" => (rule.authenticate, rule.register),
                            _ => (rule.register, rule.authenticate),
                        };
                        assert_eq!(mapped, action, "`{field} = {value}`");
                        assert_eq!(other, RuleAction::Deny, "the other action stays deny");
                        if warns {
                            assert_eq!(
                                profile.legacy.warnings.len(),
                                1,
                                "`{field} = {value}`: {:?}",
                                profile.legacy.warnings
                            );
                            let warning = &profile.legacy.warnings[0];
                            assert!(warning.contains(field), "{warning}");
                            assert!(warning.contains("example.com"), "{warning}");
                            assert!(
                                warning.contains(&format!("`{field} = \"{action}\"`")),
                                "warning names the replacement: {warning}"
                            );
                            let reported = profile.deprecation_warnings(&pid("coding"));
                            assert_eq!(reported.len(), 1);
                            assert!(reported[0].contains("coding"), "{}", reported[0]);
                        } else {
                            assert!(
                                profile.legacy.warnings.is_empty(),
                                "`{field} = {value}` is the new vocabulary: {:?}",
                                profile.legacy.warnings
                            );
                            assert!(profile.deprecation_warnings(&pid("coding")).is_empty());
                        }
                        assert!(profile.legacy.removed_keys.is_empty());
                    }
                    Expect::Rejected(needle) => {
                        // Parsing never fails on legacy vocabulary (invariant 23): the unmappable
                        // action parses as `deny` and `validate` reports the problem.
                        let profile = parsed.unwrap_or_else(|e| {
                            panic!("`{field} = {value}` must parse leniently: {e}")
                        });
                        let rule = &profile.rules[0];
                        assert_eq!(
                            if field == "authenticate" {
                                rule.authenticate
                            } else {
                                rule.register
                            },
                            RuleAction::Deny
                        );
                        let err = profile
                            .validate(&pid("coding"))
                            .err()
                            .unwrap_or_else(|| panic!("`{field} = {value}` must fail validate"))
                            .to_string();
                        assert!(err.contains(needle), "`{field} = {value}`: {err}");
                        assert!(err.contains(field), "error names the field: {err}");
                        assert!(err.contains("example.com"), "error names the rule: {err}");
                        if needle == "cannot be mapped safely" {
                            // Actionable: it says what to write instead.
                            assert!(
                                err.contains(&format!("{field} = \"")),
                                "error suggests a replacement: {err}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn legacy_allow_with_human_or_no_evidence_names_the_evidence() {
        let human = parse_profile(&format!(
            "[[rules]]\nrp_id = \"example.com\"\nauthenticate = {}\n",
            evidence_table("allow", "human", "human")
        ))
        .unwrap()
        .validate(&pid("coding"))
        .unwrap_err()
        .to_string();
        assert!(human.contains("cannot be mapped safely"), "{human}");
        assert!(human.contains("user_presence = human"), "{human}");

        let none = parse_profile(&format!(
            "[[rules]]\nrp_id = \"example.com\"\nregister = {}\n",
            evidence_table("allow", "none", "none")
        ))
        .unwrap()
        .validate(&pid("coding"))
        .unwrap_err()
        .to_string();
        assert!(none.contains("cannot be mapped safely"), "{none}");
        assert!(none.contains("user_presence = none"), "{none}");
    }

    #[test]
    fn invalid_legacy_rule_does_not_break_load_when_agents_disabled() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let local = dir.path().join("store");
        std::fs::write(
            &config_path,
            format!(
                r#"
backend_type = "local"

[local]
path = "{}"

[agents]
enabled = false

[agents.profiles.coding]
mode = "same-user"
principal_user = "alice"

[[agents.profiles.coding.rules]]
rp_id = "example.com"
authenticate = {{ authorization = "allow", user_presence = "none", user_verification = "none" }}
register = "maybe"
"#,
                local.display()
            ),
        )
        .unwrap();
        let mut args =
            crate::config::Args::try_parse_from(["passless", "-c", config_path.to_str().unwrap()])
                .unwrap();
        let config = crate::config::AppConfig::load(&mut args)
            .expect("an invalid legacy rule must not break the human config load");
        // The human authenticator config is usable, and agents stay disabled and unvalidated.
        assert_eq!(config.backend_type, "local");
        assert!(config.backend().is_ok());
        assert!(!config.agents.enabled);
        config.validate().expect("validate skips disabled agents");

        // Enabled, the same config fails validation with an actionable message.
        let mut enabled = config.agents.clone();
        enabled.enabled = true;
        enabled.audit_path = Some(dir.path().join("audit"));
        let err = enabled.validate(None).unwrap_err().to_string();
        assert!(err.contains("coding"), "{err}");
        assert!(err.contains("cannot be mapped safely"), "{err}");
        assert!(err.contains("unknown `register` value 'maybe'"), "{err}");
    }

    #[test]
    fn wrongly_typed_legacy_action_is_reported_by_validate_not_parse() {
        let profile = parse_profile("[[rules]]\nrp_id = \"example.com\"\nauthenticate = 7\n")
            .expect("parses leniently");
        assert_eq!(profile.rules[0].authenticate, RuleAction::Deny);
        let err = profile.validate(&pid("coding")).unwrap_err().to_string();
        assert!(err.contains("unrecognized value"), "{err}");
    }

    #[test]
    fn grant_scope_is_capped_without_wildcard_and_collapses_with_one() {
        let denies = |n: usize| -> Vec<AgentRpRule> {
            (0..n)
                .map(|i| {
                    rule(
                        &format!("deny{i}.example.com"),
                        RuleAction::Deny,
                        RuleAction::Deny,
                    )
                })
                .collect()
        };

        // Exactly at the limit: valid, and every rule's RP is in the scope.
        let at_limit = same_user_profile(denies(MAX_GRANT_RP_IDS));
        at_limit.validate(&pid("coding")).unwrap();
        assert_eq!(at_limit.rule_rp_ids().len(), MAX_GRANT_RP_IDS);

        // One over, no wildcard: rejected at config validation with a clear message, never at runtime.
        let over = same_user_profile(denies(MAX_GRANT_RP_IDS + 1));
        let err = over.validate(&pid("coding")).unwrap_err().to_string();
        assert!(err.contains("exceed the limit of 32"), "{err}");
        assert!(err.contains("coding"), "{err}");

        // A wildcard collapses the scope: `*` allow plus many exact denies is valid and the scope is `*`.
        let mut rules = denies(MAX_GRANT_RP_IDS + 20);
        rules.push(rule("*", RuleAction::Allow, RuleAction::Deny));
        let wildcard = same_user_profile(rules.clone());
        wildcard.validate(&pid("coding")).unwrap();
        assert_eq!(wildcard.rule_rp_ids(), vec!["*".to_string()]);

        // `localhost` is never matched by `*`, so an exact localhost rule stays in the scope.
        rules.push(rule("localhost", RuleAction::Allow, RuleAction::Deny));
        let with_localhost = same_user_profile(rules);
        with_localhost.validate(&pid("coding")).unwrap();
        assert_eq!(
            with_localhost.rule_rp_ids(),
            vec!["*".to_string(), "localhost".to_string()]
        );
    }

    #[test]
    fn legacy_rule_with_both_fields_records_one_warning_per_field() {
        let profile = parse_profile(
            "[[rules]]\nrp_id = \"example.com\"\nauthenticate = \"autonomous\"\nregister = \"supervised\"\n",
        )
        .unwrap();
        assert_eq!(profile.rules[0].authenticate, RuleAction::Allow);
        assert_eq!(profile.rules[0].register, RuleAction::Request);
        assert_eq!(profile.legacy.warnings.len(), 2);
    }

    #[test]
    fn config_deprecation_warnings_aggregate_across_profiles() {
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit-p4"

[profiles.alpha]
mode = "same-user"
principal_user = "alice"

[[profiles.alpha.rules]]
rp_id = "a.example.com"
authenticate = "autonomous"
register = "supervised"

[profiles.beta]
mode = "same-user"
principal_user = "alice"

[[profiles.beta.rules]]
rp_id = "b.example.com"
authenticate = { authorization = "confirm", user_presence = "human", user_verification = "human" }

[profiles.gamma]
mode = "same-user"
principal_user = "alice"

[profiles.gamma.device]
name = "legacy"

[[profiles.gamma.rules]]
rp_id = "c.example.com"
authenticate = "allow"
register = "deny"

[profiles.clean]
mode = "same-user"
principal_user = "alice"

[[profiles.clean.rules]]
rp_id = "d.example.com"
authenticate = "request"
"#;
        let cfg: AgentConfig = toml::from_str(raw).unwrap();
        let warnings = cfg.deprecation_warnings();
        let count = |profile: &str| {
            warnings
                .iter()
                .filter(|w| w.contains(&format!("agent profile '{profile}'")))
                .count()
        };
        assert_eq!(count("alpha"), 2, "{warnings:?}");
        assert_eq!(count("beta"), 1, "{warnings:?}");
        assert_eq!(count("gamma"), 1, "device table only: {warnings:?}");
        assert_eq!(count("clean"), 0, "{warnings:?}");
        assert_eq!(warnings.len(), 4, "{warnings:?}");
    }

    #[test]
    fn config_without_legacy_vocabulary_has_no_warnings() {
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit-p4"
acknowledge_global_same_user = ["coding"]

[profiles.coding]
mode = "same-user"
principal_user = "alice"

[[profiles.coding.rules]]
rp_id = "github.com"
authenticate = "allow"
register = "deny"

[[profiles.coding.rules]]
rp_id = "*"
authenticate = "request"
register = "deny"
"#;
        let cfg: AgentConfig = toml::from_str(raw).unwrap();
        assert!(cfg.deprecation_warnings().is_empty());
        cfg.validate(None).unwrap();
    }

    #[test]
    fn removed_profile_keys_parse_but_fail_validation_with_migration_message() {
        for (key, value) in [
            ("rp_ids", "[\"example.com\"]"),
            ("require_uv", "true"),
            ("registration_allowed", "true"),
            ("human_verification_prompt", "\"always\""),
        ] {
            let profile = parse_profile(&format!("{key} = {value}\n")).unwrap();
            assert_eq!(profile.legacy.removed_keys, vec![key.to_string()]);

            let err = profile
                .validate(&pid("legacy-bot"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("legacy-bot"), "{err}");
            assert!(err.contains(&format!("`{key}`")), "{err}");
            assert!(
                err.contains("[[agents.profiles.legacy-bot.rules]]"),
                "{err}"
            );

            // The same failure surfaces through the whole-config validation.
            let cfg = agent_config(profile, false, false);
            let err = cfg.validate(None).unwrap_err().to_string();
            assert!(
                err.contains("coding") && err.contains(&format!("`{key}`")),
                "{err}"
            );
        }
    }

    #[test]
    fn removed_profile_keys_are_all_reported_together() {
        let profile = parse_profile(
            "rp_ids = [\"example.com\"]\nrequire_uv = true\nregistration_allowed = false\nhuman_verification_prompt = \"never\"\n",
        )
        .unwrap();
        assert_eq!(profile.legacy.removed_keys.len(), 4);
        let err = profile.validate(&pid("bot")).unwrap_err().to_string();
        for key in [
            "rp_ids",
            "require_uv",
            "registration_allowed",
            "human_verification_prompt",
        ] {
            assert!(err.contains(&format!("`{key}`")), "{err}");
        }
    }

    #[test]
    fn unknown_profile_keys_are_still_rejected() {
        assert!(parse_profile("extra_field = \"bad\"\n").is_err());
    }

    #[test]
    fn rules_toml_roundtrip_uses_new_vocabulary() {
        let profile = parse_profile(
            r#"
[[rules]]
rp_id = "example.com"
authenticate = "allow"
register = "request"
credential_selection = "newest"

[[rules]]
rp_id = "other.example.com"
authenticate = "request"
"#,
        )
        .unwrap();
        assert_eq!(profile.rules.len(), 2);
        assert!(profile.legacy.warnings.is_empty());
        let rendered = toml::to_string(&profile).unwrap();
        assert!(rendered.contains("authenticate = \"allow\""), "{rendered}");
        assert!(rendered.contains("register = \"request\""), "{rendered}");
        let reparsed: AgentProfileConfig = toml::from_str(&rendered).unwrap();
        assert_eq!(reparsed.rules, profile.rules);
        assert!(reparsed.legacy.warnings.is_empty());
    }

    #[test]
    fn explicit_rules_report_allowed_rps_and_registration() {
        let mut profile = make_isolated_profile();
        profile.rules = vec![
            rule("example.com", RuleAction::Request, RuleAction::Allow),
            rule("denied.example.com", RuleAction::Deny, RuleAction::Deny),
        ];
        profile.validate(&pid("test")).unwrap();
        assert_eq!(profile.allowed_rp_ids(), vec!["example.com"]);
        assert!(profile.allows_registration());
        assert!(profile.allows_authentication());

        profile.rules = vec![rule("example.com", RuleAction::Deny, RuleAction::Deny)];
        assert!(profile.allowed_rp_ids().is_empty());
        assert!(!profile.allows_registration());
        assert!(!profile.allows_authentication());
    }

    #[test]
    fn duplicate_rp_rule_rejected_case_insensitively() {
        let mut profile = make_isolated_profile();
        profile.rules = vec![
            rule("example.com", RuleAction::Allow, RuleAction::Deny),
            rule("Example.COM", RuleAction::Request, RuleAction::Deny),
        ];
        let err = profile.validate(&pid("test")).unwrap_err();
        assert!(err.to_string().contains("duplicate RP rule"));
    }

    // ---- validation: wildcard ----

    #[test]
    fn wildcard_requires_same_user_mode() {
        let mut profile = make_isolated_profile();
        profile.rules = vec![rule("*", RuleAction::Allow, RuleAction::Deny)];
        let err = profile.validate(&pid("test")).unwrap_err();
        assert!(err.to_string().contains("only supported in same-user mode"));

        let profile = same_user_profile(vec![rule("*", RuleAction::Allow, RuleAction::Deny)]);
        profile.validate(&pid("test")).unwrap();
    }

    #[test]
    fn wildcard_requires_global_same_user_acknowledgement() {
        // Allow, request and even deny/deny wildcard rules need the acknowledgement.
        for authenticate in [RuleAction::Allow, RuleAction::Request, RuleAction::Deny] {
            let profile = same_user_profile(vec![rule("*", authenticate, RuleAction::Deny)]);
            let err = agent_config(profile.clone(), false, false)
                .validate(None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("acknowledge_global_same_user"),
                "authenticate = {authenticate}: {err}"
            );
            agent_config(profile, true, false).validate(None).unwrap();
        }
    }

    #[test]
    fn wildcard_register_allow_is_rejected_and_points_to_request() {
        let profile = same_user_profile(vec![rule("*", RuleAction::Allow, RuleAction::Allow)]);
        let err = profile.validate(&pid("test")).unwrap_err().to_string();
        assert!(err.contains("must not have register = \"allow\""), "{err}");
        assert!(err.contains("register = \"request\""), "{err}");
        // No acknowledgement lifts it.
        let err = agent_config_with(profile, [true, true, true])
            .validate(None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must not have register = \"allow\""), "{err}");
    }

    #[test]
    fn wildcard_selection_is_forced_to_single() {
        let cred_ref = CredentialRef::with_default_domain(b"wild");
        for rejected in [
            CredentialSelection::FirstMatching,
            CredentialSelection::Newest,
            CredentialSelection::Credential(cred_ref),
        ] {
            let mut wildcard = rule("*", RuleAction::Allow, RuleAction::Deny);
            wildcard.credential_selection = Some(rejected.clone());
            let err = same_user_profile(vec![wildcard])
                .validate(&pid("test"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("always selects with `single`"),
                "{rejected:?}: {err}"
            );
        }

        for accepted in [None, Some(CredentialSelection::Single)] {
            let mut wildcard = rule("*", RuleAction::Allow, RuleAction::Deny);
            wildcard.credential_selection = accepted.clone();
            same_user_profile(vec![wildcard])
                .validate(&pid("test"))
                .unwrap_or_else(|err| panic!("{accepted:?} must validate: {err}"));
        }
    }

    #[test]
    fn wildcard_accepts_credential_refs() {
        // Amendment change 1: the pins constrain exact rules only; `*` uses discovery.
        let pinned = CredentialRef::with_default_domain(b"restricted");
        let mut profile = same_user_profile(vec![
            rule("*", RuleAction::Request, RuleAction::Deny),
            rule("github.com", RuleAction::Allow, RuleAction::Deny),
        ]);
        profile.credential_refs = Some(vec![pinned.clone()]);
        profile.validate(&pid("test")).unwrap();
        agent_config_with(profile.clone(), [true, false, false])
            .validate(None)
            .unwrap();

        // An empty pin list is valid too (every exact RP is pinned to nothing but what a
        // registration grant adds).
        profile.credential_refs = Some(vec![]);
        profile.validate(&pid("test")).unwrap();

        // `credential:<ref>` on an exact rule must still name a pinned credential.
        let other = CredentialRef::with_default_domain(b"other");
        profile.credential_refs = Some(vec![pinned.clone()]);
        profile.rules[1].credential_selection = Some(CredentialSelection::Credential(other));
        let err = profile.validate(&pid("test")).unwrap_err().to_string();
        assert!(err.contains("must be included in credential_refs"), "{err}");
        profile.rules[1].credential_selection = Some(CredentialSelection::Credential(pinned));
        profile.validate(&pid("test")).unwrap();
    }

    #[test]
    fn wildcard_in_isolated_profile_is_still_rejected_with_pins_or_registration() {
        for register in [RuleAction::Deny, RuleAction::Request] {
            let mut profile = make_isolated_profile();
            profile.credential_refs = Some(vec![CredentialRef::with_default_domain(b"p")]);
            profile.rules = vec![rule("*", RuleAction::Request, register)];
            let err = profile.validate(&pid("test")).unwrap_err().to_string();
            assert!(err.contains("only supported in same-user mode"), "{err}");
        }
    }

    // ---- validation: register = request ----

    #[test]
    fn register_request_accepted_on_exact_rp_with_authenticate_allow_or_request() {
        for authenticate in [RuleAction::Allow, RuleAction::Request] {
            let mut isolated = make_isolated_profile();
            isolated.rules = vec![rule("example.com", authenticate, RuleAction::Request)];
            isolated
                .validate(&pid("test"))
                .unwrap_or_else(|err| panic!("isolated, authenticate = {authenticate}: {err}"));

            let same_user =
                same_user_profile(vec![rule("example.com", authenticate, RuleAction::Request)]);
            agent_config(same_user, false, true)
                .validate(None)
                .unwrap_or_else(|err| panic!("same-user, authenticate = {authenticate}: {err}"));
        }
    }

    #[test]
    fn register_request_rejected_with_authenticate_deny() {
        let mut profile = make_isolated_profile();
        profile.rules = vec![rule("example.com", RuleAction::Deny, RuleAction::Request)];
        let err = profile.validate(&pid("test")).unwrap_err().to_string();
        assert!(
            err.contains("register = \"request\" with authenticate = \"deny\""),
            "{err}"
        );
        assert!(err.contains("example.com"), "{err}");
    }

    #[test]
    fn wildcard_register_request_requires_all_three_acknowledgements() {
        let profile = same_user_profile(vec![rule("*", RuleAction::Request, RuleAction::Request)]);
        profile.validate(&pid("coding")).unwrap();

        // Each missing acknowledgement fails startup with a message naming it.
        for (acks, missing) in [
            ([false, true, true], "acknowledge_global_same_user"),
            ([true, false, true], "acknowledge_same_user_registration"),
            ([true, true, false], "acknowledge_global_registration"),
            ([false, false, false], "acknowledge_global_same_user"),
        ] {
            let err = agent_config_with(profile.clone(), acks)
                .validate(None)
                .unwrap_err()
                .to_string();
            assert!(err.contains(missing), "{acks:?}: {err}");
            assert!(err.contains("'coding'"), "{acks:?}: {err}");
        }
        agent_config_with(profile.clone(), [true, true, true])
            .validate(None)
            .unwrap();

        // `authenticate = "allow"` is accepted as well.
        let allow = same_user_profile(vec![rule("*", RuleAction::Allow, RuleAction::Request)]);
        agent_config_with(allow, [true, true, true])
            .validate(None)
            .unwrap();
    }

    #[test]
    fn wildcard_register_request_needs_authenticate_and_single_selection() {
        let profile = same_user_profile(vec![rule("*", RuleAction::Deny, RuleAction::Request)]);
        let err = profile.validate(&pid("test")).unwrap_err().to_string();
        assert!(
            err.contains("register = \"request\" with authenticate = \"deny\""),
            "{err}"
        );

        let mut wildcard = rule("*", RuleAction::Request, RuleAction::Request);
        wildcard.credential_selection = Some(CredentialSelection::Newest);
        let err = same_user_profile(vec![wildcard.clone()])
            .validate(&pid("test"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("always selects with `single`"), "{err}");
        wildcard.credential_selection = Some(CredentialSelection::Single);
        same_user_profile(vec![wildcard])
            .validate(&pid("test"))
            .unwrap();
    }

    #[test]
    fn global_registration_acknowledgement_rejects_unknown_profile() {
        let mut config = agent_config_with(
            same_user_profile(vec![rule("*", RuleAction::Request, RuleAction::Request)]),
            [true, true, true],
        );
        config
            .acknowledge_global_registration
            .push("missing".to_string());
        let err = config.validate(None).unwrap_err().to_string();
        assert!(err.contains("unknown profile 'missing'"), "{err}");
    }

    #[test]
    fn wildcard_registration_keys_are_bounded() {
        let wildcard =
            || same_user_profile(vec![rule("*", RuleAction::Request, RuleAction::Request)]);
        for (max, ok) in [(0, false), (1, true), (4, true), (32, true), (33, false)] {
            let mut profile = wildcard();
            profile.max_wildcard_registrations = Some(max);
            let result = profile.validate(&pid("test"));
            assert_eq!(result.is_ok(), ok, "max_wildcard_registrations = {max}");
            if let Err(err) = result {
                assert!(
                    err.to_string()
                        .contains("max_wildcard_registrations must be between 1 and 32"),
                    "{err}"
                );
            }
        }
        for (per_day, ok) in [(0, false), (1, true), (3, true), (24, true), (25, false)] {
            let mut profile = wildcard();
            profile.wildcard_registration_prompts_per_day = Some(per_day);
            let result = profile.validate(&pid("test"));
            assert_eq!(result.is_ok(), ok, "per_day = {per_day}");
            if let Err(err) = result {
                assert!(
                    err.to_string()
                        .contains("wildcard_registration_prompts_per_day must be between 1 and 24"),
                    "{err}"
                );
            }
        }
        // Out of range is invalid even where the keys have no effect.
        let mut exact_only = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Allow,
            RuleAction::Deny,
        )]);
        exact_only.max_wildcard_registrations = Some(0);
        assert!(exact_only.validate(&pid("test")).is_err());
    }

    #[test]
    fn wildcard_registration_keys_default_and_parse() {
        let profile = parse_profile("").unwrap();
        assert_eq!(profile.max_wildcard_registrations, None);
        assert_eq!(profile.effective_max_wildcard_registrations(), 4);
        assert_eq!(profile.effective_wildcard_registration_prompts_per_day(), 3);
        let profile = parse_profile(
            "max_wildcard_registrations = 7\nwildcard_registration_prompts_per_day = 2\n",
        )
        .unwrap();
        assert_eq!(profile.effective_max_wildcard_registrations(), 7);
        assert_eq!(profile.effective_wildcard_registration_prompts_per_day(), 2);
    }

    #[test]
    fn wildcard_registration_keys_without_effect_and_stale_acknowledgements_warn() {
        let mut exact_only = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Allow,
            RuleAction::Deny,
        )]);
        exact_only.max_wildcard_registrations = Some(2);
        exact_only.wildcard_registration_prompts_per_day = Some(2);
        let mut config = agent_config_with(exact_only, [false, false, true]);
        // Valid: these are warnings, not errors.
        config.validate(None).unwrap();
        let warnings = config.advisory_warnings();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("max_wildcard_registrations has no effect"));
        assert!(warnings[1].contains("wildcard_registration_prompts_per_day has no effect"));
        assert!(warnings[2].contains("acknowledgement is stale"));

        // A `*` rule that only authenticates does not use the keys either.
        config.profiles.get_mut("coding").unwrap().rules =
            vec![rule("*", RuleAction::Request, RuleAction::Deny)];
        config.acknowledge_global_same_user = vec!["coding".to_string()];
        config.validate(None).unwrap();
        assert_eq!(config.advisory_warnings().len(), 3);

        // With a `*` registration rule, the keys and the acknowledgement are in use.
        let mut wildcard =
            same_user_profile(vec![rule("*", RuleAction::Request, RuleAction::Request)]);
        wildcard.max_wildcard_registrations = Some(2);
        let config = agent_config_with(wildcard, [true, true, true]);
        config.validate(None).unwrap();
        assert!(config.advisory_warnings().is_empty());
    }

    #[test]
    fn pre_request_actions_default_empty_and_parse() {
        let profile = parse_profile("").unwrap();
        assert!(profile.pre_request_actions.is_empty());
        assert!(!profile.pre_request_allows(PreRequestAction::Authenticate));
        assert!(!profile.pre_request_allows(PreRequestAction::Register));

        let profile =
            parse_profile("pre_request_actions = [\"authenticate\", \"register\"]\n").unwrap();
        assert_eq!(
            profile.pre_request_actions,
            vec![PreRequestAction::Authenticate, PreRequestAction::Register]
        );
        assert!(profile.pre_request_allows(PreRequestAction::Authenticate));
        assert!(profile.pre_request_allows(PreRequestAction::Register));

        let profile = parse_profile("pre_request_actions = [\"register\"]\n").unwrap();
        assert!(!profile.pre_request_allows(PreRequestAction::Authenticate));
        assert!(profile.pre_request_allows(PreRequestAction::Register));
        assert_eq!(PreRequestAction::Authenticate.as_str(), "authenticate");
        assert_eq!(PreRequestAction::Register.as_str(), "register");
    }

    #[test]
    fn pre_request_actions_rejects_unknown_value() {
        for value in ["[\"delete\"]", "[\"authenticate\", \"Register\"]", "[1]"] {
            assert!(
                parse_profile(&format!("pre_request_actions = {value}\n")).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn pre_request_actions_rejects_duplicates() {
        let mut profile = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Request,
            RuleAction::Deny,
        )]);
        profile.pre_request_actions = vec![PreRequestAction::Authenticate];
        profile.validate(&pid("test")).unwrap();
        profile.pre_request_actions = vec![
            PreRequestAction::Authenticate,
            PreRequestAction::Register,
            PreRequestAction::Authenticate,
        ];
        let err = profile.validate(&pid("test")).unwrap_err().to_string();
        assert!(
            err.contains("pre_request_actions lists 'authenticate' twice"),
            "{err}"
        );
    }

    #[test]
    fn pre_request_actions_without_a_request_rule_warn() {
        let mut profile = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Allow,
            RuleAction::Deny,
        )]);
        assert!(profile.advisory_warnings(&pid("test")).is_empty());

        profile.pre_request_actions =
            vec![PreRequestAction::Authenticate, PreRequestAction::Register];
        let warnings = profile.advisory_warnings(&pid("test"));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains(
            "agent profile 'test': pre_request_actions lists \"register\" but no rule has register = \"request\"; it has no effect"
        )));
        assert!(warnings.iter().any(|w| w.contains(
            "pre_request_actions lists \"authenticate\" but no rule has authenticate = \"request\"; it has no effect"
        )));
        // Valid: advice only.
        profile.validate(&pid("test")).unwrap();

        // A `request` rule for the action silences its warning (exact or `*`).
        profile.rules = vec![
            rule("example.com", RuleAction::Allow, RuleAction::Request),
            rule("*", RuleAction::Request, RuleAction::Deny),
        ];
        assert!(profile.advisory_warnings(&pid("test")).is_empty());

        // Only one of the two is satisfied.
        profile.rules = vec![rule("example.com", RuleAction::Request, RuleAction::Deny)];
        let warnings = profile.advisory_warnings(&pid("test"));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("lists \"register\""));
    }

    #[test]
    fn amendment_example_configuration_validates() {
        // ADR 0014 amendment section 3, without the Phase 2 key.
        let raw = r#"
enabled = true
audit_path = "/tmp/passless-agent-audit-amendment"
acknowledge_global_same_user = ["coding"]
acknowledge_same_user_registration = ["coding"]
acknowledge_global_registration = ["coding"]

[profiles.coding]
mode = "same-user"
principal_user = "alice"
credential_selection = "single"
credential_refs = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
max_wildcard_registrations = 4
wildcard_registration_prompts_per_day = 3

[[profiles.coding.rules]]
rp_id = "github.com"
authenticate = "allow"
register = "request"

[[profiles.coding.rules]]
rp_id = "*"
authenticate = "request"
register = "request"
"#;
        let config: AgentConfig = toml::from_str(raw).unwrap();
        config.validate(None).unwrap();
        assert!(config.advisory_warnings().is_empty());
        let profile = &config.profiles["coding"];
        assert!(profile.has_wildcard_registration());
        // Without the new acknowledgement the same configuration is refused.
        let mut unacknowledged = config.clone();
        unacknowledged.acknowledge_global_registration.clear();
        let err = unacknowledged.validate(None).unwrap_err().to_string();
        assert!(
            err.contains("agents.acknowledge_global_registration"),
            "{err}"
        );
    }

    #[test]
    fn same_user_register_request_requires_registration_acknowledgement() {
        let profile = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Allow,
            RuleAction::Request,
        )]);
        let err = agent_config(profile.clone(), false, false)
            .validate(None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("acknowledge_same_user_registration"), "{err}");
        agent_config(profile, false, true).validate(None).unwrap();
    }

    #[test]
    fn same_user_register_allow_requires_registration_acknowledgement() {
        let profile = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Allow,
            RuleAction::Allow,
        )]);
        let err = agent_config(profile.clone(), false, false)
            .validate(None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("acknowledge_same_user_registration"), "{err}");
        agent_config(profile, false, true).validate(None).unwrap();
    }

    #[test]
    fn same_user_authenticate_only_needs_no_registration_acknowledgement() {
        let profile = same_user_profile(vec![rule(
            "example.com",
            RuleAction::Request,
            RuleAction::Deny,
        )]);
        agent_config(profile, false, false).validate(None).unwrap();
    }

    // ---- localhost ----

    #[test]
    fn localhost_is_a_valid_exact_rp_id_only() {
        assert_eq!(validate_rp_id("localhost").unwrap(), LOCALHOST_RP_ID);
        assert_eq!(validate_rp_id("LOCALHOST").unwrap(), "localhost");
        assert_eq!(validate_rp_id(" LocalHost ").unwrap(), "localhost");
        assert!(validate_rp_id("foo.localhost").is_err());
        assert!(validate_rp_id("a.b.localhost").is_err());
        assert!(validate_rp_id("*.localhost").is_err());
        assert!(validate_rp_id("localhost:8443").is_err());
        assert!(validate_rp_id("http://localhost").is_err());

        assert_eq!(validate_agent_rp_rule_id("localhost").unwrap(), "localhost");
        assert!(validate_agent_rp_rule_id("foo.localhost").is_err());
        assert!(validate_agent_rp_rule_id("*.localhost").is_err());
    }

    #[test]
    fn exact_localhost_rule_validates() {
        let mut profile = make_isolated_profile();
        profile.rules = vec![rule("localhost", RuleAction::Allow, RuleAction::Deny)];
        profile.validate(&pid("test")).unwrap();

        let profile = same_user_profile(vec![rule(
            "LocalHost",
            RuleAction::Request,
            RuleAction::Deny,
        )]);
        agent_config(profile, false, false).validate(None).unwrap();

        let mut bad = make_isolated_profile();
        bad.rules = vec![rule("foo.localhost", RuleAction::Allow, RuleAction::Deny)];
        assert!(bad.validate(&pid("test")).is_err());
    }

    #[test]
    fn wildcard_does_not_resolve_localhost_but_exact_rule_does() {
        let wildcard_only = same_user_profile(vec![rule("*", RuleAction::Allow, RuleAction::Deny)]);
        for rp_id in ["localhost", "LOCALHOST"] {
            let matched = wildcard_only.resolve(PolicyAction::Authenticate, rp_id);
            assert_eq!(matched.action, RuleAction::Deny, "{rp_id}");
            assert_eq!(matched.rule, RuleIdentity::None, "{rp_id}");
            assert_eq!(matched.audit_rule(), None);
        }
        // The same wildcard still governs an ordinary RP.
        let matched = wildcard_only.resolve(PolicyAction::Authenticate, "github.com");
        assert_eq!(matched.action, RuleAction::Allow);
        assert_eq!(matched.rule, RuleIdentity::Wildcard);

        let with_exact = same_user_profile(vec![
            rule("*", RuleAction::Allow, RuleAction::Deny),
            rule("localhost", RuleAction::Allow, RuleAction::Deny),
        ]);
        let matched = with_exact.resolve(PolicyAction::Authenticate, "localhost");
        assert_eq!(matched.action, RuleAction::Allow);
        assert_eq!(matched.rule, RuleIdentity::Exact("localhost".to_string()));
        assert_eq!(matched.audit_rule(), Some("localhost"));
    }

    #[test]
    fn profiles_for_rp_id_never_matches_localhost_through_wildcard() {
        let profile = same_user_profile(vec![rule("*", RuleAction::Allow, RuleAction::Deny)]);
        let cfg = agent_config(profile, true, false);
        assert_eq!(cfg.profiles_for_rp_id("github.com").len(), 1);
        assert!(cfg.profiles_for_rp_id("localhost").is_empty());

        let exact = same_user_profile(vec![rule("localhost", RuleAction::Allow, RuleAction::Deny)]);
        let cfg = agent_config(exact, false, false);
        assert_eq!(cfg.profiles_for_rp_id("localhost").len(), 1);
    }

    // ---- B4 ----

    // B4 regression: a profile whose rules are all `deny` authorizes nothing and still loads.
    #[test]
    fn all_deny_profile_loads_b4() {
        let same_user = same_user_profile(vec![
            rule("example.com", RuleAction::Deny, RuleAction::Deny),
            rule("other.example.com", RuleAction::Deny, RuleAction::Deny),
        ]);
        let cfg = agent_config(same_user, false, false);
        cfg.validate(None).unwrap();
        let profile = cfg.get_profile("coding").unwrap();
        assert!(profile.allowed_rp_ids().is_empty());
        assert_eq!(
            profile
                .resolve(PolicyAction::Authenticate, "example.com")
                .action,
            RuleAction::Deny
        );

        let dir = tempfile::tempdir().unwrap();
        let mut isolated = make_isolated_profile();
        isolated.storage = Some(AgentStorageConfig::Local {
            path: dir.path().join("creds"),
            pin_path: dir.path().join("pin"),
        });
        isolated.rules = vec![rule("example.com", RuleAction::Deny, RuleAction::Deny)];
        let mut cfg = agent_config(isolated, false, false);
        cfg.audit_path = Some(dir.path().join("audit"));
        cfg.validate(None).unwrap();

        // No rules at all loads too.
        let mut empty = make_isolated_profile();
        empty.storage = cfg.profiles["coding"].storage.clone();
        empty.rules = vec![];
        let mut cfg = agent_config(empty, false, false);
        cfg.audit_path = Some(dir.path().join("audit"));
        cfg.validate(None).unwrap();
    }

    // ---- credential selection ----

    #[test]
    fn credential_selection_for_rp_wildcard_is_always_single() {
        let mut profile = same_user_profile(vec![rule("*", RuleAction::Allow, RuleAction::Deny)]);
        profile.credential_selection = CredentialSelection::Newest;
        assert_eq!(
            profile.credential_selection_for_rp("any-rp.com"),
            CredentialSelection::Single,
            "the wildcard ignores the profile default"
        );

        // Validation rejects an override on the wildcard; resolution still forces `single`
        // for a rule that bypassed validation.
        let mut bypassed = rule("*", RuleAction::Allow, RuleAction::Deny);
        bypassed.credential_selection = Some(CredentialSelection::FirstMatching);
        let mut profile = same_user_profile(vec![bypassed]);
        profile.credential_selection = CredentialSelection::Newest;
        assert_eq!(
            profile.credential_selection_for_rp("any-rp.com"),
            CredentialSelection::Single
        );
    }

    #[test]
    fn credential_selection_for_rp_exact_beats_wildcard_and_default() {
        let mut exact = rule("github.com", RuleAction::Allow, RuleAction::Deny);
        exact.credential_selection = Some(CredentialSelection::Newest);
        let mut profile = same_user_profile(vec![
            rule("*", RuleAction::Allow, RuleAction::Deny),
            exact,
            rule("gitlab.com", RuleAction::Allow, RuleAction::Deny),
        ]);
        profile.credential_selection = CredentialSelection::FirstMatching;
        // Exact override.
        assert_eq!(
            profile.credential_selection_for_rp("github.com"),
            CredentialSelection::Newest
        );
        // Exact rule without an override uses the profile default.
        assert_eq!(
            profile.credential_selection_for_rp("gitlab.com"),
            CredentialSelection::FirstMatching
        );
        // Wildcard match.
        assert_eq!(
            profile.credential_selection_for_rp("other.com"),
            CredentialSelection::Single
        );
    }

    #[test]
    fn credential_selection_for_rp_unmatched_rp_uses_profile_default() {
        let mut profile = make_isolated_profile();
        profile.credential_selection = CredentialSelection::Newest;
        assert_eq!(
            profile.credential_selection_for_rp("unlisted.example.com"),
            CredentialSelection::Newest
        );
    }

    fn escalation_config(principal: &str, browser: Option<&str>) -> AgentConfig {
        let mut profile = make_isolated_profile();
        profile.principal_user = principal.to_string();
        profile.browser_user = browser.map(str::to_string);
        agent_config(profile, false, false)
    }

    fn users(name: &str) -> Option<u32> {
        match name {
            "root" => Some(0),
            "alice" => Some(1000),
            "agent" => Some(1001),
            "browser" => Some(1002),
            "alias-of-alice" => Some(1000),
            _ => None,
        }
    }

    #[test]
    fn escalation_keys_have_defaults_and_parse() {
        let defaults = AgentConfig::from_toml_str("[agents]\nenabled = false\n", "t").unwrap();
        assert_eq!(
            defaults.escalation_cooldown,
            DEFAULT_ESCALATION_COOLDOWN_SECS
        );
        assert_eq!(defaults.escalation_timeout, None);
        assert_eq!(defaults.notify_user, None);
        assert_eq!(defaults.state_dir, None);
        assert_eq!(AgentConfig::default().escalation_cooldown, 600);

        let parsed = AgentConfig::from_toml_str(
            "[agents]\nnotify_user = \"alice\"\nstate_dir = \"/var/lib/x\"\n\
             escalation_timeout = 900\nescalation_cooldown = 120\n",
            "t",
        )
        .unwrap();
        assert_eq!(parsed.notify_user.as_deref(), Some("alice"));
        assert_eq!(parsed.state_dir, Some(PathBuf::from("/var/lib/x")));
        assert_eq!(parsed.escalation_timeout(), Some(Duration::from_secs(900)));
        assert_eq!(parsed.escalation_cooldown(), Duration::from_secs(120));

        let profile = parse_profile("").unwrap();
        assert_eq!(profile.max_granted_rules, DEFAULT_MAX_GRANTED_RULES);
        let profile = parse_profile("max_granted_rules = 8").unwrap();
        assert_eq!(profile.max_granted_rules, 8);
    }

    #[test]
    fn max_granted_rules_is_bounded() {
        for (value, valid) in [(0, false), (1, true), (MAX_GRANTED_RULES_LIMIT, true)] {
            let mut profile = make_isolated_profile();
            profile.max_granted_rules = value;
            assert_eq!(profile.validate(&pid("coding")).is_ok(), valid, "{value}");
        }
        let mut profile = make_isolated_profile();
        profile.max_granted_rules = MAX_GRANTED_RULES_LIMIT + 1;
        let err = profile.validate(&pid("coding")).unwrap_err().to_string();
        assert!(err.contains("max_granted_rules"), "{err}");
    }

    #[test]
    fn the_size_of_a_browser_profile_is_bounded() {
        let mut config: AgentConfig =
            toml::from_str("enabled = true\naudit_path = \"/var/log/passless-agent\"\n").unwrap();
        assert_eq!(config.browser_profile_mib, 512);
        for (mib, valid) in [
            (0, false),
            (63, false),
            (64, true),
            (65_536, true),
            (65_537, false),
        ] {
            config.browser_profile_mib = mib;
            assert_eq!(config.validate(None).is_ok(), valid, "{mib}");
        }
    }

    #[test]
    fn escalation_cooldown_and_timeout_are_bounded() {
        let mut config = escalation_config("alice", None);
        for (cooldown, valid) in [
            (0, false),
            (1, cfg!(debug_assertions)),
            (60, true),
            (MAX_ESCALATION_COOLDOWN_SECS, true),
            (MAX_ESCALATION_COOLDOWN_SECS + 1, false),
        ] {
            config.escalation_cooldown = cooldown;
            assert_eq!(
                config.validate_escalation(1000, &users).is_ok(),
                valid,
                "cooldown {cooldown}"
            );
        }
        config.escalation_cooldown = 600;
        for (timeout, valid) in [
            (0, false),
            (1, true),
            (MAX_ESCALATION_TIMEOUT_SECS, true),
            (MAX_ESCALATION_TIMEOUT_SECS + 1, false),
        ] {
            config.escalation_timeout = Some(timeout);
            assert_eq!(
                config.validate_escalation(1000, &users).is_ok(),
                valid,
                "timeout {timeout}"
            );
        }
        config.escalation_timeout = None;
        config.state_dir = Some(PathBuf::from("relative/state"));
        let err = config
            .validate_escalation(1000, &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("state_dir"), "{err}");
    }

    #[test]
    fn non_root_daemon_may_only_notify_its_own_user() {
        let mut config = escalation_config("agent", None);
        assert!(config.validate_escalation(1000, &users).is_ok());
        config.notify_user = Some("alice".to_string());
        assert!(config.validate_escalation(1000, &users).is_ok());
        config.notify_user = Some("agent".to_string());
        let err = config
            .validate_escalation(1000, &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("differs from the daemon's user"), "{err}");
        config.notify_user = Some("ghost".to_string());
        let err = config
            .validate_escalation(1000, &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "{err}");
        config.notify_user = Some(String::new());
        assert!(config.validate_escalation(1000, &users).is_err());
    }

    #[test]
    fn root_daemon_notify_user_must_differ_from_principal_and_browser_users() {
        let mut config = escalation_config("agent", Some("browser"));
        assert!(config.escalation_unavailable_reason(0).is_some());
        assert!(config.escalation_unavailable_reason(1000).is_none());
        assert!(config.validate_escalation(0, &users).is_ok());

        config.notify_user = Some("alice".to_string());
        assert!(config.validate_escalation(0, &users).is_ok());
        assert!(config.escalation_unavailable_reason(0).is_none());

        config.notify_user = Some("agent".to_string());
        let err = config
            .validate_escalation(0, &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("principal_user"), "{err}");

        config.notify_user = Some("browser".to_string());
        let err = config
            .validate_escalation(0, &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("browser_user"), "{err}");

        // The same UID under another name is the same user.
        let mut aliased = escalation_config("alias-of-alice", None);
        aliased.notify_user = Some("alice".to_string());
        assert!(aliased.validate_escalation(0, &users).is_err());

        config.notify_user = Some("root".to_string());
        let err = config
            .validate_escalation(0, &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must not be root"), "{err}");
    }

    #[test]
    fn notify_user_and_state_dir_are_restart_only() {
        let current = escalation_config("agent", None);
        let mut next = current.clone();
        next.notify_user = Some("alice".to_string());
        assert_eq!(
            current.reload_incompatibility(&next).as_deref(),
            Some("agents.notify_user changed")
        );
        let mut next = current.clone();
        next.state_dir = Some(PathBuf::from("/var/lib/elsewhere"));
        assert_eq!(
            current.reload_incompatibility(&next).as_deref(),
            Some("agents.state_dir changed")
        );
        let mut next = current.clone();
        next.launcher_socket = Some(PathBuf::from("/run/launch/sock"));
        assert_eq!(
            current.reload_incompatibility(&next).as_deref(),
            Some("agents.launcher_socket changed")
        );
        let mut next = current.clone();
        next.launcher_group = Some("slots".to_string());
        assert_eq!(
            current.reload_incompatibility(&next).as_deref(),
            Some("agents.launcher_group changed")
        );
        let mut next = current.clone();
        next.slot_network = Some(Network::default());
        assert_eq!(
            current.reload_incompatibility(&next).as_deref(),
            Some("agents.slot_network changed")
        );
        let mut next = current.clone();
        next.escalation_cooldown = 60;
        next.escalation_timeout = Some(300);
        next.profiles.get_mut("coding").unwrap().max_granted_rules = 8;
        assert_eq!(current.reload_incompatibility(&next), None);
    }

    #[test]
    fn explicit_state_dir_store_must_not_overlap_agent_roots() {
        let mut config = escalation_config("agent", None);
        config.state_dir = Some(PathBuf::from("/tmp/test-agent/creds"));
        let err = config.validate(None).unwrap_err().to_string();
        assert!(err.contains("granted-rules"), "{err}");
    }

    #[test]
    fn the_launcher_socket_has_a_directory_of_its_own() {
        let mut config = escalation_config("agent", None);
        config.launcher_socket = Some(PathBuf::from("/run/launch/sock"));
        config.validate(None).unwrap();
        for (path, why) in [
            ("launch/sock", "absolute"),
            ("/", "absolute"),
            // The slots would see what else is there.
            ("/tmp/test-agent/creds/sock", "overlap"),
            ("/tmp/sock", "overlap"),
        ] {
            config.launcher_socket = Some(PathBuf::from(path));
            let error = config.validate(None).unwrap_err().to_string();
            assert!(error.contains(why), "{path}: {error}");
        }
    }

    #[test]
    fn the_network_of_slots_is_checked_and_needs_slots() {
        let mut config = escalation_config("agent", None);
        let with = |allow_private: &str, blocked: &str| {
            Some(Network {
                allow_private: vec![allow_private.to_string()],
                blocked_networks: vec![blocked.to_string()],
            })
        };
        config.slot_network = with("wiki.corp.example", "203.0.113.0/24");
        let error = config.validate(None).unwrap_err().to_string();
        assert!(error.contains("agents.launcher_socket"), "{error}");
        config.launcher_socket = Some(PathBuf::from("/run/launch/sock"));
        config.validate(None).unwrap();
        for wrong in [
            with("*.corp.example", "10.0.0.0/8"),
            with("10.0.0.0/8", "wiki.corp.example"),
        ] {
            config.slot_network = wrong;
            let error = config.validate(None).unwrap_err().to_string();
            assert!(error.contains("agents.slot_network"), "{error}");
        }
    }

    #[test]
    fn a_profile_whose_browser_runs_in_a_slot_has_pipes_and_no_shared_browser() {
        let mut config = escalation_config("agent", None);
        config.launcher_socket = Some(PathBuf::from("/run/launch/sock"));
        let with = |change: fn(&mut AgentProfileConfig)| {
            let mut config = config.clone();
            change(config.profiles.values_mut().next().unwrap());
            config.validate(None).map_err(|error| error.to_string())
        };
        with(|profile| profile.browser_cdp_expose = Some(CdpExposeMode::Pipe)).unwrap();
        let error = with(|profile| profile.browser_cdp_expose = Some(CdpExposeMode::Port));
        assert!(error.unwrap_err().contains("browser_cdp_expose = 'port'"));
        let error = with(|profile| profile.browser_scope = BrowserScope::Profile);
        assert!(error.unwrap_err().contains("browser_scope = 'profile'"));
        let error = with(|profile| {
            let command = ["/usr/bin/chromium", "--proxy-server=http://proxy:3128"];
            profile.browser_command = Some(command.map(String::from).to_vec());
        });
        assert!(error.unwrap_err().contains("a proxy in browser_command"));
    }

    #[test]
    fn lookup_user_uid_accepts_numeric_uids() {
        assert_eq!(lookup_user_uid("1234"), Some(1234));
        assert_eq!(lookup_user_uid("root"), Some(0));
        assert_eq!(lookup_user_uid("passless-no-such-user-xyz"), None);
    }

    #[test]
    fn effective_state_dir_prefers_the_configured_one() {
        let mut config = AgentConfig::default();
        assert_eq!(
            config.effective_state_dir(0),
            Some(PathBuf::from(SYSTEM_STATE_DIR))
        );
        config.state_dir = Some(PathBuf::from("/srv/passless"));
        assert_eq!(
            config.effective_state_dir(0),
            Some(PathBuf::from("/srv/passless"))
        );
        assert_eq!(
            config.effective_state_dir(1000),
            Some(PathBuf::from("/srv/passless"))
        );
    }

    #[test]
    fn firecrawl_gets_sessions_only_over_a_private_or_encrypted_link() {
        let parse = |extra: &str| toml::from_str::<FirecrawlConfig>(extra).unwrap();
        for url in [
            "https://firecrawl.example.org/base",
            "http://firecrawl:3002",
            "http://127.0.0.1:3002",
            "http://10.1.2.3:3002",
            "http://firecrawl.ai.svc.cluster.local:3002",
        ] {
            let config = parse(&format!("url = '{url}'\nsites = ['example.com']"));
            config.validate().unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(config.timeout, DEFAULT_FIRECRAWL_TIMEOUT_SECS);
        }
        for bad in [
            "url = 'http://firecrawl.example.org'",
            "url = 'http://8.8.8.8:3002'",
            "url = 'ftp://firecrawl'",
            "url = 'firecrawl:3002'",
            "url = 'https://user:key@firecrawl.example.org'",
            "url = 'https://firecrawl.example.org/?key=1'",
            "url = 'http://firecrawl:3002'\nsites = ['https://example.com']",
            "url = 'http://firecrawl:3002'\nsites = ['*']",
            "url = 'http://firecrawl:3002'\ntimeout = 0",
            "url = 'http://firecrawl:3002'\ntimeout = 301",
        ] {
            assert!(parse(bad).validate().is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn vault_sync_logs_in_with_another_role_than_the_agents() {
        let parse = |sync: &str| {
            let text = format!("address = \"https://vault.example\"\nrole = \"passless\"\n{sync}");
            let config: VaultConfig = toml::from_str(&text).unwrap();
            config.validate().map(|()| config.for_sync())
        };
        assert!(parse("").unwrap().is_none());
        let login = parse("[sync]\nrole = \"passless-sync\"").unwrap().unwrap();
        assert_eq!(login.role, "passless-sync");
        assert_eq!(login.auth_mount, default_vault_auth_mount());
        let login = parse("[sync]\nrole = \"passless\"\nauth_mount = \"sync\"");
        assert_eq!(login.unwrap().unwrap().auth_mount, "sync");
        for refused in [
            "[sync]\nrole = \"\"",
            "[sync]\nrole = \"passless\"",
            "[sync]\nrole = \"passless\"\nauth_mount = \"jwt\"",
            "[sync]\nrole = \"other\"\nauth_mount = \"../sys\"",
        ] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }
}
