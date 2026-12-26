use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::builder::BoolishValueParser;
use clap::{Args, Parser, Subcommand};
use passless_core::addresses::{IpNet, PrivateSite};
use passless_core::audit_stdout::AuditStdout;
use raa_gateway::allowlist::McpServer;
use raa_gateway::audit::{Audit, rfc3339_seconds};
use raa_gateway::config::{BackoffSettings, Resolved, Settings, allow_tool_flags};
use raa_gateway::connections::Limits;
use raa_gateway::daemon::Daemon;
use raa_gateway::files::{open_files, raise_limit, restore_limit};
use raa_gateway::handle::{EnvKeys, Handles, forbid_dumps, take_env_keys};
use raa_gateway::metrics;
use raa_gateway::navigation::LOOKUPS;
use raa_gateway::peer::{DEFAULT_REACH, Members, PeerTls, Peers};
use raa_gateway::ready::daemon_socket;
use raa_gateway::server::{DEFAULT_MAX_LINE, REPLACE_AFTER, START_LIMIT, ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::tls::{CertFiles, DEFAULT_RELOAD, ServerTls};
use raa_gateway::token::TokenFile;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Notify;

/// Authenticated MCP gateway: bridges MCP Streamable HTTP to `passless agent mcp <server>`.
#[derive(Debug, Parser)]
#[command(name = "raa-gateway", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage bearer tokens.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Serve MCP over HTTP.
    Serve(Box<ServeArgs>),
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Create a token bound to a profile and print it (it is shown only once).
    Create {
        #[arg(long, env = "RAA_GATEWAY_TOKENS")]
        tokens: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        profile: String,
        /// The browser MCP server of this token's sessions (default: the gateway's `server`).
        #[arg(long, value_enum)]
        server: Option<McpServer>,
    },
    /// Revoke a token; its live sessions end on their next request.
    Revoke {
        #[arg(long, env = "RAA_GATEWAY_TOKENS")]
        tokens: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// List tokens: ID, profile, creation time and server (`-`: the gateway's default).
    List {
        #[arg(long, env = "RAA_GATEWAY_TOKENS")]
        tokens: PathBuf,
    },
}

/// `serve` options. Each overrides its environment variable, which overrides the config file,
/// which overrides the default.
#[derive(Debug, Args)]
struct ServeArgs {
    /// Config file (TOML) with any of the options below; see the README.
    #[arg(long, env = "RAA_GATEWAY_CONFIG")]
    config: Option<PathBuf>,
    /// Print the resolved settings as a config file and exit.
    #[arg(long)]
    print_config: bool,
    /// Token file (TOML, mode 0600). Required.
    #[arg(long, env = "RAA_GATEWAY_TOKENS")]
    tokens: Option<PathBuf>,
    /// Address to listen on [default: 127.0.0.1:8080]. Plain HTTP, for a reverse proxy in front of the
    /// gateway that terminates TLS, unless there is a `--tls-cert`.
    #[arg(long, env = "RAA_GATEWAY_LISTEN")]
    listen: Option<SocketAddr>,
    /// Speak HTTPS on `--listen`, with this certificate and its chain (PEM). It is read again when it changes.
    #[arg(long, env = "RAA_GATEWAY_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    /// The key of `--tls-cert` (PEM).
    #[arg(long, env = "RAA_GATEWAY_TLS_KEY")]
    tls_key: Option<PathBuf>,
    /// The passless executable each session runs as `agent mcp <server> --profile P`
    /// [default: passless].
    #[arg(long, env = "RAA_GATEWAY_PASSLESS")]
    passless: Option<PathBuf>,
    /// Browser MCP server of tokens that do not name one [default: playwright].
    #[arg(long, env = "RAA_GATEWAY_SERVER", value_enum)]
    server: Option<McpServer>,
    /// Seconds without a request after which a session is ended [default: 900].
    #[arg(long, env = "RAA_GATEWAY_IDLE_TIMEOUT")]
    idle_timeout: Option<u64>,
    /// Live sessions allowed per token [default: 4].
    #[arg(long, env = "RAA_GATEWAY_MAX_SESSIONS_PER_TOKEN")]
    max_sessions_per_token: Option<usize>,
    /// Live sessions allowed on the gateway, all tokens together [default: 32].
    #[arg(long, env = "RAA_GATEWAY_MAX_SESSIONS")]
    max_sessions: Option<usize>,
    /// Connections open at once [default: as many as the open files (`ulimit -n`) allow besides the
    /// sessions, at most 1024].
    #[arg(long, env = "RAA_GATEWAY_MAX_CONNECTIONS")]
    max_connections: Option<usize>,
    /// Allowed tool (repeatable); replaces the default allowlist of SERVER (the default server
    /// when not given).
    #[arg(
        long = "allow-tool",
        value_name = "[SERVER:]NAME",
        env = "RAA_GATEWAY_ALLOW_TOOLS",
        value_delimiter = ','
    )]
    allow_tools: Vec<String>,
    /// Run Playwright wrappers with `--with-access-tool` (adds `passless_request_access`)
    /// [default: false].
    #[arg(
        long,
        env = "RAA_GATEWAY_WITH_ACCESS_TOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new()
    )]
    with_access_tool: Option<bool>,
    /// Audit log file (JSON lines, appended). Standard error when absent.
    #[arg(long, env = "RAA_GATEWAY_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
    /// Rotate the audit log before it gets larger than this many bytes, and keep the last three; 0:
    /// never [default: 52428800].
    #[arg(long, env = "RAA_GATEWAY_AUDIT_MAX_BYTES")]
    audit_max_bytes: Option<u64>,
    /// Write the audit to standard output too, as JSON lines for a log collector [default: false].
    #[arg(
        long,
        env = "RAA_GATEWAY_AUDIT_STDOUT",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new()
    )]
    audit_stdout: Option<bool>,
    /// Address to serve Prometheus metrics on, at /metrics and without a token. None are served when
    /// absent.
    #[arg(long, env = "RAA_GATEWAY_METRICS_LISTEN")]
    metrics_listen: Option<SocketAddr>,
    /// Accepted `Origin` header value (repeatable). Requests without `Origin` are accepted;
    /// requests with any other origin get 403.
    #[arg(
        long = "allow-origin",
        value_name = "ORIGIN",
        env = "RAA_GATEWAY_ALLOWED_ORIGINS",
        value_delimiter = ','
    )]
    allowed_origins: Vec<String>,
    /// Proxy whose `X-Forwarded-For` is believed (repeatable): an address or a network.
    #[arg(
        long = "trusted-proxy",
        value_name = "ADDRESS[/PREFIX]",
        env = "RAA_GATEWAY_TRUSTED_PROXIES",
        value_delimiter = ','
    )]
    trusted_proxies: Vec<IpNet>,
    /// Private site the browser may open (repeatable): an address, a network, or a host name with its
    /// subdomains. Other private addresses are refused.
    #[arg(
        long = "allow-private",
        value_name = "SITE",
        env = "RAA_GATEWAY_ALLOW_PRIVATE",
        value_delimiter = ','
    )]
    allow_private: Vec<PrivateSite>,
    /// Network that is treated as a private one (repeatable): of a cluster's nodes, pods or services, if they
    /// have public addresses.
    #[arg(
        long = "blocked-network",
        value_name = "NETWORK",
        env = "RAA_GATEWAY_BLOCKED_NETWORKS",
        value_delimiter = ','
    )]
    blocked_networks: Vec<IpNet>,
    /// Environment variable passed to the wrappers (repeatable), besides PATH, HOME, the locale,
    /// XDG_* and the PASSLESS_* / browser variables they need; the rest of the gateway's
    /// environment is not.
    #[arg(
        long = "pass-env",
        value_name = "NAME",
        env = "RAA_GATEWAY_PASS_ENV",
        value_delimiter = ','
    )]
    pass_env: Vec<String>,
    /// This gateway's IP address, as its peers reach it, for several gateways behind one address. Session
    /// handles then name it, signed with the key in RAA_GATEWAY_HANDLE_KEY. Needs the certificate options
    /// below.
    #[arg(long, env = "RAA_GATEWAY_PEER_ADDRESS")]
    peer_address: Option<IpAddr>,
    /// DNS name of all these gateways, this one included: a headless Service. Requests for the others'
    /// sessions are sent on to them. The certificate below must have this name.
    #[arg(long, env = "RAA_GATEWAY_PEER_SERVICE")]
    peer_service: Option<String>,
    /// Address to listen on for peers, with the same port on all [default: port 8443 of the peer address].
    #[arg(long, env = "RAA_GATEWAY_PEER_LISTEN")]
    peer_listen: Option<SocketAddr>,
    /// Certificate of the peers, the same on all (PEM, with its chain). It and the next two files are read
    /// again when they change.
    #[arg(long, env = "RAA_GATEWAY_PEER_CERT")]
    peer_cert: Option<PathBuf>,
    /// Its private key (PEM).
    #[arg(long, env = "RAA_GATEWAY_PEER_KEY")]
    peer_key: Option<PathBuf>,
    /// The CA that signed it, made for these peers alone (PEM): whoever has a certificate of this CA is
    /// taken for a peer.
    #[arg(long, env = "RAA_GATEWAY_PEER_CA")]
    peer_ca: Option<PathBuf>,
    /// Seconds that open sessions may go on after SIGTERM, while new ones start on the peers; 0 ends them at
    /// once [default: 600 with peers; needs them].
    #[arg(long, env = "RAA_GATEWAY_DRAIN_TIMEOUT")]
    drain_timeout: Option<u64>,
    /// Seconds without a request after which a session counts as finished then [default: 300].
    #[arg(long, env = "RAA_GATEWAY_DRAIN_IDLE")]
    drain_idle: Option<u64>,
    /// Wrong tokens from one client before it must wait; 0 disables the back-off [default: 5].
    #[arg(long, env = "RAA_GATEWAY_AUTH_BACKOFF_AFTER")]
    auth_backoff_after: Option<u32>,
    /// First wait in milliseconds, doubled after each further failure [default: 1000].
    #[arg(long, env = "RAA_GATEWAY_AUTH_BACKOFF_INITIAL_MS")]
    auth_backoff_initial_ms: Option<u64>,
    /// Longest wait in seconds [default: 300].
    #[arg(long, env = "RAA_GATEWAY_AUTH_BACKOFF_MAX_SECS")]
    auth_backoff_max_secs: Option<u64>,
    /// Seconds after its last failure a client's failures are forgotten [default: 900].
    #[arg(long, env = "RAA_GATEWAY_AUTH_BACKOFF_WINDOW_SECS")]
    auth_backoff_window_secs: Option<u64>,
    /// Seconds a wrapper has to exit after its stdin is closed, before it is killed.
    #[arg(long, env = "RAA_GATEWAY_SHUTDOWN_GRACE", hide = true)]
    shutdown_grace: Option<u64>,
}

fn main() -> ExitCode {
    let undumpable = forbid_dumps();
    // SAFETY: nothing has started a thread yet.
    let handle_keys = unsafe { take_env_keys() };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    if let Err(e) = undumpable {
        log::warn!("cannot forbid core dumps and ptrace: {e}");
    }
    if let Err(e) = raise_limit() {
        log::warn!("cannot raise the limit on open files: {e}");
    }
    match run(Cli::parse(), handle_keys) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("raa-gateway: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli, handle_keys: EnvKeys) -> Result<(), String> {
    match cli.command {
        Command::Token(TokenCommand::Create {
            tokens,
            id,
            profile,
            server,
        }) => {
            let mut file = TokenFile::load(&tokens).map_err(|e| e.to_string())?;
            let token = file
                .create_for(&id, &profile, server, rfc3339_seconds(SystemTime::now()))
                .map_err(|e| e.to_string())?;
            file.store(&tokens).map_err(|e| e.to_string())?;
            let passless = std::env::var_os("RAA_GATEWAY_PASSLESS")
                .map_or_else(|| PathBuf::from("passless"), PathBuf::from);
            if daemon_profiles(&passless).is_some_and(|known| !known.contains(&profile)) {
                eprintln!(
                    "raa-gateway: warning: the passless daemon has no profile '{profile}'; the token \
                     works once it has"
                );
            }
            println!("{token}");
            Ok(())
        }
        Command::Token(TokenCommand::Revoke { tokens, id }) => {
            let mut file = TokenFile::load(&tokens).map_err(|e| e.to_string())?;
            file.revoke(&id).map_err(|e| e.to_string())?;
            file.store(&tokens).map_err(|e| e.to_string())
        }
        Command::Token(TokenCommand::List { tokens }) => {
            let file = TokenFile::load(&tokens).map_err(|e| e.to_string())?;
            for entry in file.tokens {
                println!(
                    "{}\t{}\t{}\t{}",
                    entry.id,
                    entry.profile,
                    entry.created,
                    entry.server.map_or("-", McpServer::as_str)
                );
            }
            Ok(())
        }
        Command::Serve(args) => serve_command(*args, &handle_keys),
    }
}

/// Flags and environment over the config file.
fn settings(args: &ServeArgs) -> Result<Settings, String> {
    let file = match &args.config {
        Some(path) => Settings::load(path)?,
        None => Settings::default(),
    };
    // Unqualified `--allow-tool` names belong to the default server, wherever that is set.
    let default_server = args.server.or(file.server).unwrap_or_default();
    let allowlist: BTreeMap<String, Vec<String>> =
        allow_tool_flags(&args.allow_tools, default_server)?;
    let flags = Settings {
        tokens: args.tokens.clone(),
        listen: args.listen,
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
        passless: args.passless.clone(),
        server: args.server,
        idle_timeout: args.idle_timeout,
        max_sessions_per_token: args.max_sessions_per_token,
        max_sessions: args.max_sessions,
        max_connections: args.max_connections,
        with_access_tool: args.with_access_tool,
        audit_log: args.audit_log.clone(),
        audit_max_bytes: args.audit_max_bytes,
        audit_stdout: args.audit_stdout,
        metrics_listen: args.metrics_listen,
        shutdown_grace: args.shutdown_grace,
        allowed_origins: (!args.allowed_origins.is_empty()).then(|| args.allowed_origins.clone()),
        trusted_proxies: (!args.trusted_proxies.is_empty()).then(|| args.trusted_proxies.clone()),
        allow_private: (!args.allow_private.is_empty()).then(|| args.allow_private.clone()),
        blocked_networks: (!args.blocked_networks.is_empty())
            .then(|| args.blocked_networks.clone()),
        pass_env: (!args.pass_env.is_empty()).then(|| args.pass_env.clone()),
        peer_address: args.peer_address,
        peer_service: args.peer_service.clone(),
        peer_listen: args.peer_listen,
        peer_cert: args.peer_cert.clone(),
        peer_key: args.peer_key.clone(),
        peer_ca: args.peer_ca.clone(),
        drain_timeout: args.drain_timeout,
        drain_idle: args.drain_idle,
        backoff: BackoffSettings {
            after: args.auth_backoff_after,
            initial_ms: args.auth_backoff_initial_ms,
            max_secs: args.auth_backoff_max_secs,
            window_secs: args.auth_backoff_window_secs,
        },
        allowlist,
        // Config file only.
        oidc: Vec::new(),
        sync: None,
    };
    Ok(flags.merge(file))
}

/// The certificate for clients.
fn tls(resolved: &Resolved) -> Result<Option<ServerTls>, String> {
    let load = |files: &CertFiles| {
        warn_if_open(&files.key);
        ServerTls::load(files.clone())
    };
    resolved.tls.as_ref().map(load).transpose()
}

/// The session handles, and what else a gateway with peers needs.
fn peers(resolved: &Resolved, handle_keys: &EnvKeys) -> Result<(Handles, Option<Peers>), String> {
    let settings = resolved.peers.as_ref();
    let handles = Handles::new(settings.map(|peers| peers.address), handle_keys)?;
    let peers = settings
        .map(|settings| {
            warn_if_open(&settings.files.key);
            Ok::<_, String>(Peers {
                listen: settings.listen,
                members: Members::Name(settings.service.clone()),
                tls: PeerTls::load(settings.files.clone(), &settings.service)?,
                reload: DEFAULT_RELOAD,
                reach: DEFAULT_REACH,
                forwards: Arc::default(),
            })
        })
        .transpose()?;
    Ok((handles, peers))
}

fn serve_command(args: ServeArgs, handle_keys: &EnvKeys) -> Result<(), String> {
    let settings = settings(&args)?;
    if args.print_config {
        // Validate first: never print settings `serve` would refuse.
        let resolved = settings.clone().resolve()?;
        peers(&resolved, handle_keys)?;
        tls(&resolved)?;
        let text = toml::to_string(&settings.with_defaults()).map_err(|e| e.to_string())?;
        print!("{text}");
        return Ok(());
    }
    let resolved = settings.resolve()?;
    let (handles, peers) = peers(&resolved, handle_keys)?;
    let tls = tls(&resolved)?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    // Fail early on an unreadable or invalid token file.
    let tokens = TokenFile::load(&resolved.tokens).map_err(|e| e.to_string())?;
    if tokens.tokens.is_empty() && resolved.oidc.is_empty() {
        log::warn!(
            "{} has no tokens: every request is refused until `raa-gateway token create`",
            resolved.tokens.display()
        );
    }
    warn_if_open(&resolved.tokens);
    for (rule, profile) in resolved.oidc.rule_profiles() {
        for token in tokens.tokens.iter().filter(|t| t.profile == profile) {
            log::warn!(
                "token '{}' uses the profile '{profile}' of {rule}: they share its passkeys",
                token.id
            );
        }
    }
    for (user, profile) in resolved.oidc.sync_profiles() {
        for token in tokens.tokens.iter().filter(|t| t.profile == profile) {
            log::warn!(
                "token '{}' is refused: its profile '{profile}' is for the passkeys that {user} syncs",
                token.id
            );
        }
    }
    if let Some(known) = daemon_profiles(&resolved.passless) {
        let owners = tokens
            .tokens
            .iter()
            .map(|token| (format!("token '{}'", token.id), token.profile.as_str()));
        for (owner, profile) in owners.chain(resolved.oidc.profiles()) {
            if !known.contains(profile) {
                log::warn!(
                    "{owner} uses the profile '{profile}', which the passless daemon does not have: \
                     its sessions will fail"
                );
            }
        }
    }
    let mut audit = match &resolved.audit_log {
        Some(path) => Audit::file(path)
            .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?
            .with_max_bytes(resolved.audit_max_bytes),
        None => Audit::stderr(),
    };
    if resolved.audit_stdout {
        let stdout = AuditStdout::start("gateway").map_err(|e| format!("audit_stdout: {e}"))?;
        audit = audit.with_stdout(stdout);
    }
    let (max, files) = (resolved.max_connections, open_files());
    if max > resolved.fitting_connections(files) {
        log::warn!(
            "{files} open files are few for {max} connections and {} sessions: raise the hard limit (`ulimit -Hn`), \
             or the gateway may stop answering",
            resolved.max_sessions
        );
    }
    log::info!("at most {max} connections at once");
    log::info!("default server: {}", resolved.server);
    for server in McpServer::ALL {
        log::info!(
            "allowed tools ({server}): {}",
            resolved
                .allowlists
                .get(server)
                .tools()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if resolved.with_access_tool && resolved.server != McpServer::Playwright {
        log::info!("with_access_tool applies to Playwright sessions only");
    }
    let audit = Arc::new(audit);
    let listen = resolved.listen;
    let cut = Arc::<Notify>::default();
    let config = ServeConfig {
        tokens: resolved.tokens,
        oidc: resolved.oidc,
        wrapper: Wrapper {
            program: resolved.passless,
            with_access_tool: resolved.with_access_tool,
            pass_env: resolved.pass_env,
        },
        handles,
        peers,
        tls,
        drain: resolved.drain,
        cut: cut.clone(),
        daemon_socket: daemon_socket(),
        server: resolved.server,
        idle_timeout: resolved.idle_timeout,
        max_sessions_per_token: resolved.max_sessions_per_token,
        replace_after: REPLACE_AFTER,
        start_limit: START_LIMIT,
        max_sessions: resolved.max_sessions,
        connections: Limits::new(resolved.max_connections),
        lookups: LOOKUPS,
        allowlists: resolved.allowlists,
        allowed_origins: resolved.allowed_origins,
        trusted_proxies: resolved.trusted_proxies,
        backoff: resolved.backoff,
        shutdown_grace: resolved.shutdown_grace,
        max_line: DEFAULT_MAX_LINE,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let served = runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
        // The bound address, not the requested one: `--listen 127.0.0.1:0` picks a free port.
        let local = listener.local_addr().unwrap_or(listen);
        let stop = stop_signal(cut).map_err(|e| e.to_string())?;
        log::info!("listening on {scheme}://{local}/mcp");
        if config.oidc.has_sync() {
            log::info!("sync of passkeys on {scheme}://{local}/sync/v1");
        }
        let daemon = Daemon::new(daemon_socket());
        tokio::spawn(daemon.clone().check_slots(config.max_sessions));
        if let Some(listen) = resolved.metrics_listen {
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| format!("metrics_listen: cannot listen on {listen}: {e}"))?;
            let local = listener.local_addr().unwrap_or(listen);
            log::info!("metrics on http://{local}/metrics");
            tokio::spawn(metrics::serve(
                listener,
                audit.clone(),
                config.peers.as_ref().map(|peers| peers.forwards.clone()),
                daemon,
                config.max_sessions,
            ));
        }
        serve(config, audit, listener, stop)
            .await
            .map_err(|e| e.to_string())
    });
    // Everything has ended but perhaps a fetch from an identity provider that hangs.
    runtime.shutdown_background();
    served
}

/// Completes on SIGTERM and SIGINT (Ctrl+C). SIGINT, or another SIGTERM, also ends sessions and requests that
/// are allowed to go on (`cut`): it is what the container sends when the daemon is gone.
fn stop_signal(cut: Arc<Notify>) -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => cut.notify_one(),
        }
        log::info!("shutting down");
        tokio::spawn(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            cut.notify_one();
        });
    })
}

/// The IDs of the daemon's enabled profiles; `None` when it does not answer.
fn daemon_profiles(passless: &Path) -> Option<BTreeSet<String>> {
    let mut command = Process::new(passless);
    command
        .args(["agent-admin", "profile", "list"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    restore_limit(&mut command);
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let read = stdout.read_to_string(&mut text);
        let _ = sender.send(read.map(|_| text));
    });
    let text = receiver.recv_timeout(Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    let answer: serde_json::Value = serde_json::from_str(&text.ok()?.ok()?).ok()?;
    let profiles = answer.pointer("/data/profiles")?.as_array()?;
    Some(
        profiles
            .iter()
            .filter(|profile| profile["enabled"] == true)
            .filter_map(|profile| Some(profile["profile_id"].as_str()?.to_string()))
            .collect(),
    )
}

/// A Secret mounted in Kubernetes belongs to root and is readable by the gateway's group, which is as
/// private as it gets there; a file of the gateway's own user must be 0600.
fn too_open(mode: u32, owned: bool) -> bool {
    mode & if owned { 0o077 } else { 0o027 } != 0
}

fn warn_if_open(path: &Path) {
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    let user = unsafe { libc::geteuid() };
    if let Ok(metadata) = std::fs::metadata(path)
        && too_open(metadata.mode(), metadata.uid() == user)
    {
        log::warn!(
            "{} is accessible by other users (mode {:o}); expected 0600",
            path.display(),
            metadata.mode() & 0o777
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mounted_secret_may_be_readable_by_the_group() {
        assert!(!too_open(0o100600, true));
        assert!(too_open(0o100640, true), "our own file");
        assert!(!too_open(0o100440, false));
        assert!(!too_open(0o100640, false));
        assert!(too_open(0o100644, false), "anyone can read it");
        assert!(too_open(0o100660, false), "the group can change it");
    }
}
