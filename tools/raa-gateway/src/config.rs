//! `serve` settings: command-line flags, `RAA_GATEWAY_*` environment variables, a TOML file
//! (`--config`) and defaults, in that order of precedence.
//!
//! Every option is one [`Settings`] field. Flags and environment variables are merged by clap into
//! one `Settings`; [`Settings::merge`] lays it over the file's, field by field (for `backoff` and
//! `allowlist`, key by key), and [`Settings::with_defaults`] fills the rest. Relative `tokens` and
//! `audit_log` paths in a file are relative to the file; so is `passless` if it has a `/` (a bare
//! name is looked up in `PATH`).

use crate::allowlist::{Allowlists, McpServer};
use crate::backoff::{BackoffConfig, IpNet, TrustedProxies};
use crate::connections::{MAX, MIN, fitting};
use crate::drain::{self, Drain};
use crate::files::open_files;
use crate::navigation::{AllowPrivate, PrivateSite};
use crate::oidc::{IssuerSettings, Oidc, SyncSettings};
use crate::peer::{self, DEFAULT_PORT, PeerFiles};
use crate::server::normalize_origin;
use crate::session::check_pass_env;
use crate::tls::CertFiles;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
pub const DEFAULT_IDLE_TIMEOUT: u64 = 900;
pub const DEFAULT_SHUTDOWN_GRACE: u64 = 5;
/// An agent and its subagents share a token: each can have a browser.
pub const DEFAULT_MAX_SESSIONS_PER_TOKEN: usize = 4;
pub const DEFAULT_MAX_SESSIONS: usize = 32;
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// A smaller one is a mistake, such as a number of megabytes, and would keep almost nothing.
const MIN_AUDIT_MAX_BYTES: u64 = 1024 * 1024;
const MAX_AUDIT_MIB_PER_DAY: u32 = 1024;

/// All `serve` options, each optional until defaults are applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    /// The certificate of `listen` with its chain, and its key, as PEM files: with them it speaks HTTPS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passless: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<McpServer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sessions_per_token: Option<usize>,
    /// Sessions that each token may start in an hour, after [`crate::starts::AT_ONCE`] in a row; 0: any number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_session_starts_per_hour: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub with_access_tool: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_max_bytes: Option<u64>,
    /// MiB that the requests of each user may write into the audit file in a day ([`crate::audit_share`]); 0: any amount.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_mib_per_day: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_stdout: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics_listen: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shutdown_grace: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_origins: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_proxies: Option<Vec<IpNet>>,
    /// Private sites the browser may open; the others are refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_private: Option<Vec<PrivateSite>>,
    /// Environment variables passed to wrappers besides the built-in list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_env: Option<Vec<String>>,
    /// This gateway's address, as its peers reach it (see [`crate::handle`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<IpAddr>,
    /// The name that stands for all of them, a headless `Service` (see [`crate::peer`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_service: Option<String>,
    /// Where it listens for its peers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_listen: Option<SocketAddr>,
    /// The peers' certificate, its key and the CA made for them, as PEM files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_cert: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_key: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_ca: Option<PathBuf>,
    /// Seconds that sessions may go on when the gateway stops; 0: it does not drain (see [`crate::drain`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drain_timeout: Option<u64>,
    /// Seconds without a request after which a session counts as finished then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drain_idle: Option<u64>,
    #[serde(default, skip_serializing_if = "BackoffSettings::is_empty")]
    pub backoff: BackoffSettings,
    /// Tool allowlist per server name; a listed server's default list is replaced.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allowlist: BTreeMap<String, Vec<String>>,
    /// Identity providers (`[[oidc]]`); config file only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oidc: Vec<IssuerSettings>,
    /// Apply a change of the `users` and `rules` in this file while the gateway runs ([`crate::server`]); config
    /// file only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reload_on_change: bool,
    /// Any text: a file with another one, or without it, applies only with a restart. For a tool that writes this file
    /// together with the daemon's; config file only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_id: Option<String>,
    /// The sync of users' own passkeys, at `/sync/v1` (`[sync]`); config file only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncSettings>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackoffSettings {
    /// Wrong tokens from one client before it must wait; 0 disables the back-off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<u32>,
    /// First wait, in milliseconds; doubles with each further failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_ms: Option<u64>,
    /// Longest wait, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_secs: Option<u64>,
    /// Seconds after its last failure a client is forgotten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
}

impl BackoffSettings {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn merge(self, lower: Self) -> Self {
        Self {
            after: self.after.or(lower.after),
            initial_ms: self.initial_ms.or(lower.initial_ms),
            max_secs: self.max_secs.or(lower.max_secs),
            window_secs: self.window_secs.or(lower.window_secs),
        }
    }
}

/// The resolved settings `serve` runs with.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub tokens: PathBuf,
    pub listen: SocketAddr,
    /// `None`: `listen` speaks plain HTTP.
    pub tls: Option<CertFiles>,
    pub passless: PathBuf,
    pub server: McpServer,
    pub idle_timeout: Duration,
    pub max_sessions_per_token: usize,
    /// 0: no limit.
    pub max_session_starts_per_hour: u32,
    pub max_sessions: usize,
    pub max_connections: usize,
    pub with_access_tool: bool,
    pub audit_log: Option<PathBuf>,
    /// 0: not rotated.
    pub audit_max_bytes: u64,
    pub audit_mib_per_day: u32,
    pub audit_stdout: bool,
    /// Where to serve the metrics; `None`: nowhere.
    pub metrics_listen: Option<SocketAddr>,
    pub shutdown_grace: Duration,
    pub allowed_origins: Vec<String>,
    pub trusted_proxies: TrustedProxies,
    pub pass_env: Vec<String>,
    pub peers: Option<PeerSettings>,
    pub drain: Option<Drain>,
    pub backoff: BackoffConfig,
    pub allowlists: Allowlists,
    pub oidc: Oidc,
}

impl Resolved {
    /// The connections for which there is room if the gateway may have so many open files.
    pub fn fitting_connections(&self, open_files: u64) -> usize {
        let has_peers = self.peers.is_some();
        let peers = peer_files(has_peers, self.max_sessions, self.max_sessions_per_token);
        fitting(open_files, self.max_sessions, peers)
    }
}

/// The open files that a gateway needs for the others, if there are any.
fn peer_files(has_peers: bool, max_sessions: usize, max_sessions_per_token: usize) -> usize {
    if !has_peers {
        return 0;
    }
    peer::files(peer::limits(max_sessions, max_sessions_per_token))
}

/// The `peer_*` settings: all of them, or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSettings {
    pub address: IpAddr,
    pub service: String,
    pub listen: SocketAddr,
    pub files: PeerFiles,
}

impl Settings {
    /// Read a config file, resolving its relative paths against its directory.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse_file(path, &text)
    }

    /// The settings of the config file at `path`, which has this content.
    fn parse_file(path: &Path, text: &str) -> Result<Self, String> {
        let settings = Self::parse(text).map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        Ok(settings.relative_to(base))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    fn relative_to(mut self, base: &Path) -> Self {
        let join = |path: PathBuf| {
            if path.is_relative() {
                base.join(path)
            } else {
                path
            }
        };
        self.tokens = self.tokens.map(join);
        self.tls_cert = self.tls_cert.map(join);
        self.tls_key = self.tls_key.map(join);
        self.audit_log = self.audit_log.map(join);
        self.peer_cert = self.peer_cert.map(join);
        self.peer_key = self.peer_key.map(join);
        self.peer_ca = self.peer_ca.map(join);
        self.passless = self.passless.map(|program| {
            if program.components().count() > 1 {
                join(program)
            } else {
                program
            }
        });
        self
    }

    /// `self` where set, else `lower`.
    pub fn merge(self, lower: Self) -> Self {
        let mut allowlist = lower.allowlist;
        allowlist.extend(self.allowlist);
        Self {
            tokens: self.tokens.or(lower.tokens),
            listen: self.listen.or(lower.listen),
            tls_cert: self.tls_cert.or(lower.tls_cert),
            tls_key: self.tls_key.or(lower.tls_key),
            passless: self.passless.or(lower.passless),
            server: self.server.or(lower.server),
            idle_timeout: self.idle_timeout.or(lower.idle_timeout),
            max_sessions_per_token: self.max_sessions_per_token.or(lower.max_sessions_per_token),
            max_session_starts_per_hour: self
                .max_session_starts_per_hour
                .or(lower.max_session_starts_per_hour),
            max_sessions: self.max_sessions.or(lower.max_sessions),
            max_connections: self.max_connections.or(lower.max_connections),
            with_access_tool: self.with_access_tool.or(lower.with_access_tool),
            audit_log: self.audit_log.or(lower.audit_log),
            audit_max_bytes: self.audit_max_bytes.or(lower.audit_max_bytes),
            audit_mib_per_day: self.audit_mib_per_day.or(lower.audit_mib_per_day),
            audit_stdout: self.audit_stdout.or(lower.audit_stdout),
            metrics_listen: self.metrics_listen.or(lower.metrics_listen),
            shutdown_grace: self.shutdown_grace.or(lower.shutdown_grace),
            allowed_origins: self.allowed_origins.or(lower.allowed_origins),
            trusted_proxies: self.trusted_proxies.or(lower.trusted_proxies),
            allow_private: self.allow_private.or(lower.allow_private),
            pass_env: self.pass_env.or(lower.pass_env),
            peer_address: self.peer_address.or(lower.peer_address),
            peer_service: self.peer_service.or(lower.peer_service),
            peer_listen: self.peer_listen.or(lower.peer_listen),
            peer_cert: self.peer_cert.or(lower.peer_cert),
            peer_key: self.peer_key.or(lower.peer_key),
            peer_ca: self.peer_ca.or(lower.peer_ca),
            drain_timeout: self.drain_timeout.or(lower.drain_timeout),
            drain_idle: self.drain_idle.or(lower.drain_idle),
            backoff: self.backoff.merge(lower.backoff),
            allowlist,
            oidc: if self.oidc.is_empty() {
                lower.oidc
            } else {
                self.oidc
            },
            reload_on_change: self.reload_on_change || lower.reload_on_change,
            restart_id: self.restart_id.or(lower.restart_id),
            sync: self.sync.or(lower.sync),
        }
    }

    /// The keys in which `self` and `next` differ, without what can change while the gateway runs: the users and
    /// rules of the providers.
    fn restart_only_changes(&self, next: &Self) -> Vec<String> {
        let fixed = |settings: &Self| {
            let mut settings = settings.clone().with_defaults();
            for issuer in &mut settings.oidc {
                issuer.users.clear();
                issuer.rules.clear();
            }
            toml::Table::try_from(settings).unwrap_or_default()
        };
        let (now, next) = (fixed(self), fixed(next));
        let keys: BTreeSet<_> = now.keys().chain(next.keys()).collect();
        let changed = keys
            .into_iter()
            .filter(|key| now.get(*key) != next.get(*key));
        changed.cloned().collect()
    }

    /// Every unset option at its default (the allowlist of every server included), so that
    /// printing the result shows exactly what `serve` would run with. `tokens`, `audit_log` and
    /// `metrics_listen` have no default, nor have the `tls_*` ones, and the `peer_*` and `drain_*` options are absent
    /// without peers.
    pub fn with_defaults(self) -> Self {
        let defaults = BackoffConfig::default();
        let max_sessions = self.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS);
        // Never over `max_sessions`: a token at its own limit replaces its idle session, but on a full
        // gateway a client that exited without `DELETE` would lock itself out.
        let max_sessions_per_token = self
            .max_sessions_per_token
            .unwrap_or(max_sessions.clamp(1, DEFAULT_MAX_SESSIONS_PER_TOKEN));
        let has_peers = self.peer_address.is_some();
        let peer_files = peer_files(has_peers, max_sessions, max_sessions_per_token);
        let mut allowlist = self.allowlist;
        for server in McpServer::ALL {
            allowlist
                .entry(server.as_str().to_string())
                .or_insert_with(|| {
                    server
                        .default_tools()
                        .iter()
                        .map(|tool| tool.to_string())
                        .collect()
                });
        }
        Self {
            listen: self.listen.or(DEFAULT_LISTEN.parse().ok()),
            passless: self.passless.or(Some(PathBuf::from("passless"))),
            server: self.server.or(Some(McpServer::default())),
            idle_timeout: self.idle_timeout.or(Some(DEFAULT_IDLE_TIMEOUT)),
            max_sessions_per_token: Some(max_sessions_per_token),
            max_session_starts_per_hour: self.max_session_starts_per_hour.or(Some(0)),
            max_sessions: Some(max_sessions),
            max_connections: self
                .max_connections
                .or_else(|| Some(fitting(open_files(), max_sessions, peer_files).max(MIN))),
            with_access_tool: self.with_access_tool.or(Some(false)),
            audit_max_bytes: self.audit_max_bytes.or(Some(DEFAULT_AUDIT_MAX_BYTES)),
            audit_mib_per_day: self.audit_mib_per_day.or(Some(0)),
            audit_stdout: self.audit_stdout.or(Some(false)),
            shutdown_grace: self.shutdown_grace.or(Some(DEFAULT_SHUTDOWN_GRACE)),
            allowed_origins: self.allowed_origins.or(Some(Vec::new())),
            trusted_proxies: self.trusted_proxies.or(Some(Vec::new())),
            allow_private: self.allow_private.or(Some(Vec::new())),
            pass_env: self.pass_env.or(Some(Vec::new())),
            peer_listen: self.peer_listen.or(self
                .peer_address
                .map(|address| SocketAddr::new(address.to_canonical(), DEFAULT_PORT))),
            drain_timeout: self
                .drain_timeout
                .or(self.peer_address.map(|_| drain::DEFAULT_LIMIT)),
            drain_idle: self
                .drain_idle
                .or(self.peer_address.map(|_| drain::DEFAULT_IDLE)),
            backoff: self.backoff.merge(BackoffSettings {
                after: Some(defaults.after),
                initial_ms: Some(defaults.initial.as_millis() as u64),
                max_secs: Some(defaults.max.as_secs()),
                window_secs: Some(defaults.window.as_secs()),
            }),
            allowlist,
            ..self
        }
    }

    /// Validate and convert (after [`Self::with_defaults`]).
    pub fn resolve(self) -> Result<Resolved, String> {
        let settings = self.with_defaults();
        let tokens = settings
            .tokens
            .ok_or("a token file is required (--tokens, RAA_GATEWAY_TOKENS or `tokens` in the config file)")?;
        let tls = match (settings.tls_cert, settings.tls_key) {
            (Some(cert), Some(key)) => Some(CertFiles { cert, key }),
            (None, None) => None,
            _ => return Err("tls_cert and tls_key are needed together".into()),
        };
        let idle_timeout = settings.idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT);
        if idle_timeout == 0 {
            return Err("idle_timeout must be at least 1".to_string());
        }
        let max_sessions_per_token = settings
            .max_sessions_per_token
            .unwrap_or(DEFAULT_MAX_SESSIONS_PER_TOKEN);
        if max_sessions_per_token == 0 {
            return Err("max_sessions_per_token must be at least 1".to_string());
        }
        let max_sessions = settings.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS);
        if max_sessions == 0 {
            return Err("max_sessions must be at least 1".to_string());
        }
        let max_connections = settings.max_connections.unwrap_or(MIN);
        if !(MIN..=MAX).contains(&max_connections) {
            return Err(format!("max_connections must be from {MIN} to {MAX}"));
        }
        let audit_mib_per_day = settings.audit_mib_per_day.unwrap_or(0);
        if audit_mib_per_day > MAX_AUDIT_MIB_PER_DAY {
            return Err(format!(
                "audit_mib_per_day must be at most {MAX_AUDIT_MIB_PER_DAY}, or 0 for any amount"
            ));
        }
        let audit_max_bytes = settings.audit_max_bytes.unwrap_or(DEFAULT_AUDIT_MAX_BYTES);
        if (1..MIN_AUDIT_MAX_BYTES).contains(&audit_max_bytes) {
            return Err(format!(
                "audit_max_bytes must be at least {MIN_AUDIT_MAX_BYTES}, or 0 to never rotate the audit log"
            ));
        }
        let allowed_origins = settings
            .allowed_origins
            .unwrap_or_default()
            .iter()
            .map(|origin| normalize_origin(origin))
            .collect::<Result<Vec<_>, _>>()?;
        let pass_env = settings.pass_env.unwrap_or_default();
        for name in &pass_env {
            check_pass_env(name)?;
        }
        let peer_address = settings.peer_address.map(own_address).transpose()?;
        let peers = match (
            peer_address,
            settings.peer_service,
            settings.peer_listen,
            settings.peer_cert,
            settings.peer_key,
            settings.peer_ca,
        ) {
            (None, None, None, None, None, None) => None,
            (Some(address), Some(service), Some(listen), Some(cert), Some(key), Some(ca)) => {
                Some(PeerSettings {
                    address,
                    service,
                    listen,
                    files: PeerFiles { cert, key, ca },
                })
            }
            _ => {
                return Err(
                    "peers need peer_address, peer_service, peer_cert, peer_key and peer_ca, all of them"
                        .into(),
                );
            }
        };
        let drain_timeout = settings.drain_timeout.unwrap_or_default();
        let drain_idle = settings.drain_idle.unwrap_or(drain::DEFAULT_IDLE);
        if drain_timeout > drain::MAX_LIMIT {
            return Err(format!(
                "drain_timeout must be at most {} (a day)",
                drain::MAX_LIMIT
            ));
        }
        if drain_timeout > 0 && peers.is_none() {
            return Err(
                "drain_timeout needs peers (peer_address): without them nobody could sign in until \
                 this gateway has stopped"
                    .into(),
            );
        }
        if drain_idle == 0 {
            return Err("drain_idle must be at least 1".into());
        }
        let drain = (drain_timeout > 0).then(|| Drain {
            limit: Duration::from_secs(drain_timeout),
            idle: Duration::from_secs(drain_idle),
            settle: drain::SETTLE,
        });
        let backoff = settings.backoff;
        let defaults = BackoffConfig::default();
        let backoff = BackoffConfig {
            after: backoff.after.unwrap_or(defaults.after),
            initial: Duration::from_millis(
                backoff
                    .initial_ms
                    .unwrap_or(defaults.initial.as_millis() as u64),
            ),
            max: Duration::from_secs(backoff.max_secs.unwrap_or(defaults.max.as_secs())),
            window: Duration::from_secs(backoff.window_secs.unwrap_or(defaults.window.as_secs())),
            capacity: defaults.capacity,
        };
        if backoff.after > 0 && (backoff.initial.is_zero() || backoff.max < backoff.initial) {
            return Err(
                "backoff: initial_ms must be at least 1 and max_secs at least initial_ms".into(),
            );
        }
        let mut overrides = BTreeMap::new();
        for (name, tools) in settings.allowlist {
            let server = McpServer::parse(&name).ok_or_else(|| {
                format!(
                    "allowlist: unknown server '{name}' (expected {})",
                    server_names()
                )
            })?;
            if let Some(tool) = tools.iter().find(|tool| tool.trim().is_empty()) {
                return Err(format!("allowlist.{name}: invalid tool name '{tool}'"));
            }
            overrides.insert(server, tools);
        }
        for issuer in &settings.oidc {
            for (number, rule) in (1..).zip(&issuer.rules) {
                let most = rule.max_sessions;
                if most.is_some_and(|most| !(1..=max_sessions_per_token).contains(&most)) {
                    return Err(format!(
                        "oidc '{}': rule {number}: max_sessions must be from 1 to max_sessions_per_token \
                         ({max_sessions_per_token})",
                        issuer.name
                    ));
                }
            }
        }
        let mut oidc = Oidc::new(settings.oidc)?;
        if let Some(sync) = settings.sync {
            oidc = oidc.with_sync(sync)?;
        }
        Ok(Resolved {
            tokens,
            listen: settings
                .listen
                .unwrap_or_else(|| DEFAULT_LISTEN.parse().expect("valid default")),
            tls,
            passless: settings
                .passless
                .unwrap_or_else(|| PathBuf::from("passless")),
            server: settings.server.unwrap_or_default(),
            idle_timeout: Duration::from_secs(idle_timeout),
            max_sessions_per_token,
            max_session_starts_per_hour: settings.max_session_starts_per_hour.unwrap_or(0),
            max_sessions,
            max_connections,
            with_access_tool: settings.with_access_tool.unwrap_or(false),
            audit_log: settings.audit_log,
            audit_max_bytes,
            audit_mib_per_day,
            audit_stdout: settings.audit_stdout.unwrap_or(false),
            metrics_listen: settings.metrics_listen,
            shutdown_grace: Duration::from_secs(
                settings.shutdown_grace.unwrap_or(DEFAULT_SHUTDOWN_GRACE),
            ),
            allowed_origins,
            trusted_proxies: TrustedProxies::new(settings.trusted_proxies.unwrap_or_default()),
            pass_env,
            peers,
            drain,
            backoff,
            allowlists: Allowlists::new(overrides).allow_private(AllowPrivate::new(
                settings.allow_private.unwrap_or_default(),
            )),
            oidc,
        })
    }
}

/// A config file whose changes are applied (`reload_on_change`), and what the gateway has of it.
#[derive(Debug, Clone)]
pub struct FollowedFile {
    pub path: PathBuf,
    /// Flags and environment, which win over the file.
    pub over: Settings,
    /// What is in force.
    pub settings: Settings,
    /// How often the file is read.
    pub interval: Duration,
}

/// Why a changed config file was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotApplied {
    pub reason: String,
    /// The providers of a file that can be read, as it is.
    pub next: Option<Vec<IssuerSettings>>,
}

impl FollowedFile {
    /// The settings with this content of the file, and their providers, if nothing changed that needs a restart.
    /// `None`: nothing changed at all.
    pub fn next(&self, content: &str) -> Result<Option<(Settings, Oidc)>, NotApplied> {
        let refused = |next| move |reason| NotApplied { reason, next };
        let file = Settings::parse_file(&self.path, content).map_err(refused(None))?;
        let settings = self.over.clone().merge(file);
        if settings == self.settings {
            return Ok(None);
        }
        let changed = self.settings.restart_only_changes(&settings);
        if !changed.is_empty() {
            let reason = format!("a change of {} waits for the restart", changed.join(", "));
            return Err(refused(Some(settings.oidc))(reason));
        }
        let resolved = settings.clone().resolve();
        let resolved = resolved.map_err(refused(Some(settings.oidc.clone())))?;
        Ok(Some((settings, resolved.oidc)))
    }
}

/// `--allow-tool [SERVER:]NAME` values as per-server lists; an unqualified name belongs to
/// `default_server`.
pub fn allow_tool_flags(
    flags: &[String],
    default_server: McpServer,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for flag in flags {
        let (server, tool) = match flag.split_once(':') {
            Some((server, tool)) => (
                McpServer::parse(server).ok_or_else(|| {
                    format!(
                        "--allow-tool {flag}: unknown server '{server}' (expected {})",
                        server_names()
                    )
                })?,
                tool,
            ),
            None => (default_server, flag.as_str()),
        };
        if tool.trim().is_empty() {
            return Err(format!("--allow-tool {flag}: empty tool name"));
        }
        lists
            .entry(server.as_str().to_string())
            .or_default()
            .push(tool.to_string());
    }
    Ok(lists)
}

/// An address that peers can reach this gateway at, in its one canonical form. Only settings are checked:
/// tests with several gateways on loopback give [`crate::handle::Handles::new`] the address themselves.
fn own_address(address: IpAddr) -> Result<IpAddr, String> {
    let address = address.to_canonical();
    let usable = !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address == IpAddr::V4(Ipv4Addr::BROADCAST));
    usable.then_some(address).ok_or_else(|| {
        format!("peer_address must be this gateway's own address for its peers, not {address}")
    })
}

fn server_names() -> String {
    McpServer::ALL.map(McpServer::as_str).join(" or ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
tokens = "tokens.toml"
listen = "0.0.0.0:9000"
passless = "bin/passless"
server = "chrome-devtools"
idle_timeout = 60
max_sessions_per_token = 2
max_session_starts_per_hour = 60
audit_mib_per_day = 8
max_sessions = 8
with_access_tool = true
audit_log = "/var/log/raa/audit.jsonl"
shutdown_grace = 3
allowed_origins = ["https://Claude.ai/"]
trusted_proxies = ["127.0.0.1", "10.0.0.0/8"]
pass_env = ["HTTPS_PROXY"]
peer_address = "10.0.0.7"
peer_service = "raa-peers.raa.svc"
peer_cert = "peers/tls.crt"
peer_key = "peers/tls.key"
peer_ca = "/etc/raa/ca.crt"

[backoff]
after = 3
initial_ms = 500

[allowlist]
chrome-devtools = ["navigate_page", "take_snapshot"]
"#;

    #[test]
    fn only_users_and_rules_change_without_a_restart() {
        const USERS: &str = "[[oidc]]\nname = \"idp\"\nissuer = \"https://idp.example\"\naudiences = [\"mcp\"]\n\
            [[oidc.users]]\nsubject = \"a\"\nprofile = \"a\"\n";
        const RULE: &str =
            "[[oidc.rules]]\nclaims = { role = \"b\" }\nprofile = \"b\"\nshared = true\n";
        let path = Path::new("/etc/raa-gateway/config.toml");
        let top = "tokens = \"t\"\nmax_sessions = 8\nreload_on_change = true\n";
        let over = Settings {
            idle_timeout: Some(60),
            ..Settings::default()
        };
        let file = |text: &str| Settings::parse_file(path, text).unwrap();
        let followed = FollowedFile {
            path: path.into(),
            over: over.clone(),
            settings: over.merge(file(&format!("{top}{USERS}"))),
            interval: Duration::ZERO,
        };
        let same = [
            format!("{top}{USERS}"),
            format!("{top}# a comment\n{USERS}"),
        ];
        for text in same {
            assert!(followed.next(&text).unwrap().is_none(), "{text}");
        }
        let (settings, oidc) = followed
            .next(&format!("{top}{USERS}{RULE}"))
            .unwrap()
            .unwrap();
        assert_eq!(settings.idle_timeout, Some(60), "a flag still wins");
        assert_eq!(settings.oidc[0].rules.len(), 1);
        assert_eq!(oidc.profiles().len(), 2);

        let refused = |text: String| followed.next(&text).unwrap_err();
        for (text, keys) in [
            (
                format!("{}{USERS}{RULE}", top.replace('8', "9")),
                "max_sessions",
            ),
            (format!("{top}audit_stdout = true\n{USERS}"), "audit_stdout"),
            (
                format!("{top}restart_id = \"2\"\n{USERS}{RULE}"),
                "restart_id",
            ),
            (
                format!("tokens = \"other\"\n{USERS}"),
                "max_sessions, reload_on_change, tokens",
            ),
            (format!("{top}{}", USERS.replace("mcp", "other")), "oidc"),
            (top.to_string(), "oidc"),
        ] {
            let why = refused(text.clone());
            // The limits that follow from others are named too.
            assert!(
                why.reason.ends_with(" waits for the restart")
                    && keys.split(", ").all(|key| why.reason.contains(key)),
                "{text}: {}",
                why.reason
            );
            assert_eq!(why.next, Some(file(&text).oidc));
        }
        // What is set to its default is the same as what is not set.
        let default = format!("{top}audit_stdout = false\n{USERS}{RULE}");
        assert!(followed.next(&default).unwrap().is_some());
        let twice = format!("{top}{USERS}[[oidc.users]]\nsubject = \"a\"\nprofile = \"c\"\n");
        assert!(refused(twice).reason.contains("listed twice"));
        let half = refused(format!("{top}{USERS}[[oidc.users]]\nsubj"));
        assert!(
            half.reason.starts_with("/etc/raa-gateway/config.toml: "),
            "{}",
            half.reason
        );
        assert_eq!(half.next, None);
    }

    #[test]
    fn parses_a_file_and_resolves_paths_against_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(&path, EXAMPLE).unwrap();
        let settings = Settings::load(&path).unwrap();
        assert_eq!(settings.tokens, Some(dir.path().join("tokens.toml")));
        assert_eq!(settings.passless, Some(dir.path().join("bin/passless")));
        assert_eq!(
            settings.audit_log,
            Some(PathBuf::from("/var/log/raa/audit.jsonl"))
        );
        let resolved = settings.resolve().unwrap();
        assert_eq!(resolved.listen, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(resolved.server, McpServer::ChromeDevtools);
        assert_eq!(resolved.idle_timeout, Duration::from_secs(60));
        assert_eq!(resolved.max_sessions_per_token, 2);
        assert_eq!(resolved.max_session_starts_per_hour, 60);
        assert_eq!(resolved.audit_mib_per_day, 8);
        assert_eq!(resolved.max_sessions, 8);
        assert_eq!(resolved.fitting_connections(1024), 80, "464 without peers");
        assert!(resolved.with_access_tool);
        assert_eq!(resolved.shutdown_grace, Duration::from_secs(3));
        assert_eq!(resolved.allowed_origins, ["https://claude.ai"]);
        assert_eq!(resolved.pass_env, ["HTTPS_PROXY"]);
        assert_eq!(
            resolved.peers,
            Some(PeerSettings {
                address: "10.0.0.7".parse().unwrap(),
                service: "raa-peers.raa.svc".into(),
                listen: "10.0.0.7:8443".parse().unwrap(),
                files: PeerFiles {
                    cert: dir.path().join("peers/tls.crt"),
                    key: dir.path().join("peers/tls.key"),
                    ca: "/etc/raa/ca.crt".into(),
                },
            })
        );
        assert_eq!(resolved.backoff.after, 3);
        assert_eq!(resolved.backoff.initial, Duration::from_millis(500));
        assert_eq!(resolved.backoff.max, Duration::from_secs(300));
        assert_eq!(
            resolved
                .allowlists
                .get(McpServer::ChromeDevtools)
                .tools()
                .collect::<Vec<_>>(),
            ["navigate_page", "take_snapshot"]
        );
        // Unlisted servers keep their default.
        assert!(
            resolved
                .allowlists
                .get(McpServer::Playwright)
                .allows("browser_navigate")
        );

        // A bare program name is looked up in PATH, not next to the file.
        let bare = Settings::parse("passless = \"passless\"")
            .unwrap()
            .relative_to(dir.path());
        assert_eq!(bare.passless, Some(PathBuf::from("passless")));
    }

    #[test]
    fn rejects_unknown_and_invalid_settings() {
        for (text, expected) in [
            ("tokenz = \"x\"", "unknown field"),
            ("[backoff]\nafterr = 1", "unknown field"),
            ("server = \"firefox\"", "unknown variant"),
            ("listen = \"localhost\"", "invalid socket address"),
            ("trusted_proxies = [\"10.0.0.0/40\"]", "invalid address"),
            ("peer_address = \"raa-0.raa\"", "invalid IP address"),
        ] {
            let error = Settings::parse(text).unwrap_err();
            assert!(error.contains(expected), "{text}: {error}");
        }
        let with_tokens = |text: &str| {
            Settings::parse(text)
                .unwrap()
                .merge(Settings {
                    tokens: Some("t".into()),
                    ..Settings::default()
                })
                .resolve()
        };
        for (text, expected) in [
            ("idle_timeout = 0", "idle_timeout"),
            ("max_sessions_per_token = 0", "max_sessions_per_token"),
            (
                "max_sessions_per_token = 2\n[[oidc]]\nname = \"idp\"\nissuer = \"https://idp.example\"\n\
                 audiences = [\"mcp\"]\n[[oidc.rules]]\nclaims = { role = \"staff\" }\nprofile = \"team\"\n\
                 shared = true\nmax_sessions = 3",
                "rule 1: max_sessions must be from 1 to max_sessions_per_token (2)",
            ),
            ("peer_address = \"0.0.0.0\"", "own address"),
            ("peer_address = \"ff02::1\"", "own address"),
            ("max_sessions = 0", "max_sessions must"),
            ("max_connections = 8", "max_connections must"),
            (
                "max_connections = 2305843009213693952",
                "max_connections must",
            ),
            ("audit_max_bytes = 50", "audit_max_bytes must"),
            ("audit_mib_per_day = 1025", "audit_mib_per_day must"),
            ("allowed_origins = [\"claude.ai\"]", "invalid origin"),
            ("[allowlist]\nfirefox = []", "unknown server"),
            ("[allowlist]\nplaywright = [\"\"]", "invalid tool"),
            ("[backoff]\ninitial_ms = 0", "initial_ms"),
            ("pass_env = [\"A=B\"]", "pass_env"),
            ("peer_address = \"10.0.0.7\"", "all of them"),
            ("drain_timeout = 60", "needs peers"),
            ("drain_timeout = 86401", "at most 86400"),
            ("drain_idle = 0", "drain_idle must"),
            ("peer_listen = \"0.0.0.0:8443\"", "all of them"),
            (
                "peer_cert = \"c\"\npeer_key = \"k\"\npeer_ca = \"a\"",
                "all of them",
            ),
            (
                "pass_env = [\"PASSLESS_AGENT_EXTERNAL_PRINCIPAL\"]",
                "set by the gateway",
            ),
            ("[backoff]\ninitial_ms = 5000\nmax_secs = 1", "max_secs"),
        ] {
            let error = with_tokens(text).unwrap_err();
            assert!(error.contains(expected), "{text}: {error}");
        }
        // The back-off can be turned off.
        assert_eq!(
            with_tokens("[backoff]\nafter = 0\ninitial_ms = 0")
                .unwrap()
                .backoff
                .after,
            0
        );
        let error = Settings::default().resolve().unwrap_err();
        assert!(error.contains("token file is required"), "{error}");
    }

    #[test]
    fn higher_layers_win_field_by_field() {
        let file = Settings::parse(EXAMPLE).unwrap();
        let flags = Settings {
            idle_timeout: Some(5),
            with_access_tool: Some(false),
            backoff: BackoffSettings {
                max_secs: Some(10),
                ..BackoffSettings::default()
            },
            allowlist: BTreeMap::from([("playwright".to_string(), vec!["browser_click".into()])]),
            ..Settings::default()
        };
        let merged = flags.merge(file).resolve().unwrap();
        assert_eq!(merged.idle_timeout, Duration::from_secs(5));
        assert!(!merged.with_access_tool);
        assert_eq!(merged.max_sessions_per_token, 2, "from the file");
        assert_eq!(merged.backoff.after, 3, "from the file");
        assert_eq!(merged.backoff.max, Duration::from_secs(10));
        assert_eq!(
            merged
                .allowlists
                .get(McpServer::Playwright)
                .tools()
                .collect::<Vec<_>>(),
            ["browser_click"]
        );
        assert_eq!(
            merged
                .allowlists
                .get(McpServer::ChromeDevtools)
                .tools()
                .count(),
            2,
            "the file's chrome-devtools list stays"
        );
    }

    #[test]
    fn defaults() {
        let resolved = Settings {
            tokens: Some("t".into()),
            ..Settings::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(resolved.listen, DEFAULT_LISTEN.parse().unwrap());
        assert_eq!(resolved.passless, PathBuf::from("passless"));
        assert_eq!(resolved.server, McpServer::Playwright);
        assert_eq!(resolved.idle_timeout, Duration::from_secs(900));
        assert_eq!(resolved.max_sessions_per_token, 4);
        assert_eq!(resolved.peers, None);
        assert_eq!(resolved.max_sessions, 32);
        assert!(!resolved.with_access_tool);
        assert_eq!(resolved.audit_log, None);
        assert_eq!(resolved.audit_max_bytes, 50 << 20);
        assert!(!resolved.audit_stdout);
        assert_eq!(resolved.metrics_listen, None);
        assert!(resolved.allowed_origins.is_empty());
        assert!(resolved.trusted_proxies.is_empty());
        assert!(resolved.pass_env.is_empty());
        assert_eq!(resolved.backoff, BackoffConfig::default());
        assert_eq!(resolved.allowlists, Allowlists::default());
    }

    #[test]
    fn the_default_sessions_per_token_fit_on_the_gateway() {
        let limits = |text: &str| {
            let settings = Settings::parse(&format!("tokens = \"t\"\n{text}")).unwrap();
            let printed = settings.clone().with_defaults();
            let resolved = settings.resolve().unwrap();
            assert_eq!(
                printed.max_sessions_per_token,
                Some(resolved.max_sessions_per_token)
            );
            (resolved.max_sessions_per_token, resolved.max_sessions)
        };
        for (max_sessions, per_token) in [(1, 1), (2, 2), (3, 3), (4, 4), (5, 4)] {
            assert_eq!(
                limits(&format!("max_sessions = {max_sessions}")),
                (per_token, max_sessions)
            );
        }
        assert_eq!(
            limits("max_sessions = 2\nmax_sessions_per_token = 3"),
            (3, 2),
            "as set"
        );
    }

    #[test]
    fn a_peer_address_is_reachable_and_canonical() {
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "127.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
        ] {
            let address: IpAddr = bad.parse().unwrap();
            let mapped = match address {
                IpAddr::V4(v4) => v4.to_ipv6_mapped().into(),
                v6 => v6,
            };
            for address in [address, mapped] {
                let error = own_address(address).unwrap_err();
                assert!(error.contains(bad), "{error}");
            }
        }
        for (given, canonical) in [
            ("10.0.0.7", "10.0.0.7"),
            ("::ffff:10.0.0.7", "10.0.0.7"),
            ("fd00::7", "fd00::7"),
        ] {
            let peers = Settings {
                tokens: Some("t".into()),
                peer_address: given.parse().ok(),
                peer_cert: Some("c".into()),
                peer_key: Some("k".into()),
                peer_ca: Some("a".into()),
                peer_service: Some("peers.test".into()),
                ..Settings::default()
            }
            .resolve()
            .unwrap()
            .peers
            .unwrap();
            assert_eq!(peers.address, canonical.parse::<IpAddr>().unwrap());
            assert_eq!(peers.listen, SocketAddr::new(peers.address, DEFAULT_PORT));
        }
    }

    #[test]
    fn printed_defaults_are_a_valid_config_file() {
        let full = Settings {
            tokens: Some("/data/tokens.toml".into()),
            ..Settings::default()
        }
        .with_defaults();
        let text = toml::to_string(&full).unwrap();
        assert!(text.contains("[allowlist]"), "{text}");
        assert!(text.contains("chrome-devtools = ["), "{text}");
        assert_eq!(Settings::parse(&text).unwrap(), full);
    }

    #[test]
    fn allow_tool_flags_are_per_server() {
        let lists = allow_tool_flags(
            &[
                "browser_click".into(),
                "chrome-devtools:navigate_page".into(),
                "playwright:browser_type".into(),
            ],
            McpServer::Playwright,
        )
        .unwrap();
        assert_eq!(lists["playwright"], ["browser_click", "browser_type"]);
        assert_eq!(lists["chrome-devtools"], ["navigate_page"]);
        let lists = allow_tool_flags(&["navigate_page".into()], McpServer::ChromeDevtools).unwrap();
        assert_eq!(lists["chrome-devtools"], ["navigate_page"]);
        assert!(allow_tool_flags(&["firefox:x".into()], McpServer::Playwright).is_err());
        assert!(allow_tool_flags(&["playwright:".into()], McpServer::Playwright).is_err());
        assert!(
            allow_tool_flags(&[], McpServer::Playwright)
                .unwrap()
                .is_empty()
        );
    }
}
