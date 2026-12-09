use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use clap::{Args, Parser, Subcommand};
use raa_gateway::allowlist::Allowlist;
use raa_gateway::audit::{Audit, rfc3339_seconds};
use raa_gateway::server::{DEFAULT_MAX_LINE, ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::token::TokenFile;

/// Authenticated MCP gateway: bridges MCP Streamable HTTP to `passless agent mcp playwright`.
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
    Serve(ServeArgs),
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
    },
    /// Revoke a token; its live sessions end on their next request.
    Revoke {
        #[arg(long, env = "RAA_GATEWAY_TOKENS")]
        tokens: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// List token IDs and profiles.
    List {
        #[arg(long, env = "RAA_GATEWAY_TOKENS")]
        tokens: PathBuf,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Token file (TOML, mode 0600).
    #[arg(long, env = "RAA_GATEWAY_TOKENS")]
    tokens: PathBuf,
    /// Address to listen on. TLS is terminated by a reverse proxy in front of the gateway.
    #[arg(long, env = "RAA_GATEWAY_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// The passless executable each session runs as `agent mcp playwright --profile P`.
    #[arg(long, env = "RAA_GATEWAY_PASSLESS", default_value = "passless")]
    passless: PathBuf,
    /// Seconds without a request after which a session is ended.
    #[arg(long, env = "RAA_GATEWAY_IDLE_TIMEOUT", default_value_t = 900)]
    idle_timeout: u64,
    /// Live sessions allowed per token.
    #[arg(long, env = "RAA_GATEWAY_MAX_SESSIONS_PER_TOKEN", default_value_t = 1)]
    max_sessions_per_token: usize,
    /// Allowed tool (repeatable); replaces the default allowlist.
    #[arg(long = "allow-tool", value_name = "NAME")]
    allow_tools: Vec<String>,
    /// Run the wrappers with `--with-access-tool` (adds `passless_request_access`).
    #[arg(long)]
    with_access_tool: bool,
    /// Audit log file (JSON lines, appended). Standard error when absent.
    #[arg(long, env = "RAA_GATEWAY_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
    /// Seconds a wrapper has to exit after its stdin is closed, before it is killed.
    #[arg(long, default_value_t = 5, hide = true)]
    shutdown_grace: u64,
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("raa-gateway: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Token(TokenCommand::Create {
            tokens,
            id,
            profile,
        }) => {
            let mut file = TokenFile::load(&tokens).map_err(|e| e.to_string())?;
            let token = file
                .create(&id, &profile, rfc3339_seconds(SystemTime::now()))
                .map_err(|e| e.to_string())?;
            file.store(&tokens).map_err(|e| e.to_string())?;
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
                println!("{}\t{}\t{}", entry.id, entry.profile, entry.created);
            }
            Ok(())
        }
        Command::Serve(args) => serve_command(args),
    }
}

fn serve_command(args: ServeArgs) -> Result<(), String> {
    if args.max_sessions_per_token == 0 {
        return Err("--max-sessions-per-token must be at least 1".to_string());
    }
    if args.idle_timeout == 0 {
        return Err("--idle-timeout must be at least 1".to_string());
    }
    // Fail early on an unreadable or invalid token file.
    let tokens = TokenFile::load(&args.tokens).map_err(|e| e.to_string())?;
    if tokens.tokens.is_empty() {
        log::warn!(
            "{} has no tokens: every request is refused until `raa-gateway token create`",
            args.tokens.display()
        );
    }
    warn_if_open(&args.tokens);
    let audit = match &args.audit_log {
        Some(path) => Audit::file(path)
            .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?,
        None => Audit::stderr(),
    };
    let allowlist = Allowlist::from_flags(args.allow_tools);
    log::info!(
        "allowed tools: {}",
        allowlist.tools().collect::<Vec<_>>().join(", ")
    );
    let config = ServeConfig {
        tokens: args.tokens,
        wrapper: Wrapper {
            program: args.passless,
            with_access_tool: args.with_access_tool,
        },
        idle_timeout: Duration::from_secs(args.idle_timeout),
        max_sessions_per_token: args.max_sessions_per_token,
        allowlist,
        shutdown_grace: Duration::from_secs(args.shutdown_grace),
        max_line: DEFAULT_MAX_LINE,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(args.listen)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", args.listen))?;
        // The bound address, not the requested one: `--listen 127.0.0.1:0` picks a free port.
        let local = listener.local_addr().unwrap_or(args.listen);
        log::info!("listening on http://{local}/mcp");
        serve(config, audit, listener, shutdown_signal())
            .await
            .map_err(|e| e.to_string())
    })
}

/// Ctrl+C or SIGTERM.
async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate => {}
    }
    log::info!("shutting down");
}

fn warn_if_open(path: &Path) {
    if let Ok(metadata) = std::fs::metadata(path)
        && metadata.mode() & 0o077 != 0
    {
        log::warn!(
            "{} is accessible by other users (mode {:o}); expected 0600",
            path.display(),
            metadata.mode() & 0o777
        );
    }
}
