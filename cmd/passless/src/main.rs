#[cfg(feature = "agent")]
pub mod agent;
mod authenticator;
mod commands;
mod credential_backup;
mod credential_protection;
mod human_prompts;
mod instance_lock;
mod logging;
mod notification;
mod pin_storage;
mod storage;
mod util;
mod uv;
mod worker;

use passless_core::{
    AppConfig, Args, BackendConfig, ClientAction, Commands, ConfigAction, Error, PinAction, Result,
    UvAction,
};

use soft_fido2::CredentialKeyProvider;
use soft_fido2::SoftwareCredentialKeyProvider;
use soft_fido2_transport::{Cmd, CommandHandler, CtapHidHandler, UhidDevice};

use std::process;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use authenticator::AuthenticatorService;
use clap::Parser;
use commands::custom::register_yubikey_credential_mgmt;
use log::{debug, error, info, warn};
#[cfg(feature = "tpm")]
use pin_storage::TpmPinStorage;
use pin_storage::{LocalPinStorage, PassPinStorage, PinStorage};
use shadow_rs::shadow;
#[cfg(feature = "tpm")]
use storage::TpmStorageAdapter;
use storage::{CredentialStorage, LocalStorageAdapter, PassStorageAdapter};
use worker::{UhidEndpoint, WorkerConfig, WorkerOutcome};

shadow!(build);

#[cfg(debug_assertions)]
const E2E_AUTO_ACCEPT_STORAGE_ENV: &str = "PASSLESS_E2E_AUTO_ACCEPT_STORAGE";

fn allow_e2e_storage_creation() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var(E2E_AUTO_ACCEPT_STORAGE_ENV).as_deref() == Ok("1")
    }

    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// CLI arguments with custom version string
#[derive(Parser)]
#[command(
    author,
    about,
    long_version = build::CLAP_LONG_VERSION,
    version = build::PKG_VERSION
)]
struct CliArgs {
    #[command(flatten)]
    args: passless_core::Args,
}

/// Take the backend operation lock. It guards no data (`Mutex<()>`), so a poisoned lock is
/// recovered: a thread that panicked while holding it (for example an agent ceremony) must not
/// disable the human authenticator for the rest of the daemon's life.
pub(crate) fn lock_operation(lock: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    lock.lock().unwrap_or_else(|poisoned| {
        warn!("operation lock was poisoned by a panicked thread; recovering");
        lock.clear_poison();
        poisoned.into_inner()
    })
}

/// Wrapper for AuthenticatorService that implements CommandHandler
///
/// Lock order (documented): operation_lock → service (storage).
/// The operation_lock is held across the entire CTAP service dispatch so that
/// human and delegated read-sign-update operations serialize. Never hold the
/// service/storage lock while acquiring the operation_lock.
pub(crate) struct ServiceHandler<
    S: CredentialStorage,
    P: PinStorage,
    K: CredentialKeyProvider = SoftwareCredentialKeyProvider,
> {
    service: std::sync::Mutex<AuthenticatorService<S, P, K>>,
    operation_lock: Arc<Mutex<()>>,
}

impl<S: CredentialStorage, P: PinStorage, K: CredentialKeyProvider + Send + Sync>
    ServiceHandler<S, P, K>
{
    pub(crate) fn new(service: AuthenticatorService<S, P, K>) -> Self {
        Self {
            service: std::sync::Mutex::new(service),
            operation_lock: Arc::new(Mutex::new(())),
        }
    }

    fn with_operation_lock(service: AuthenticatorService<S, P, K>, lock: Arc<Mutex<()>>) -> Self {
        Self {
            service: std::sync::Mutex::new(service),
            operation_lock: lock,
        }
    }
}

impl<
    S: CredentialStorage + 'static,
    P: PinStorage + 'static,
    K: CredentialKeyProvider + Send + Sync + 'static,
> CommandHandler for ServiceHandler<S, P, K>
{
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> soft_fido2_transport::Result<Vec<u8>> {
        if cmd != Cmd::Cbor {
            error!("Invalid command: {:?}", cmd);
            return Err(soft_fido2_transport::Error::InvalidCommand);
        }

        let _op = lock_operation(&self.operation_lock);

        let mut service = self.service.lock().map_err(|e| {
            error!("Failed to lock service: {}", e);
            soft_fido2_transport::Error::Other("Failed to lock service".to_string())
        })?;

        {
            let mut storage = storage::lock_shared_storage(&service.storage);
            storage.begin_operation().map_err(|e| {
                error!("Failed to begin storage operation: {:?}", e);
                soft_fido2_transport::Error::Other("Failed to begin storage operation".to_string())
            })?;
        }

        let mut response = Vec::new();
        let command_result = service.handle(data, &mut response);

        {
            let mut storage = storage::lock_shared_storage(&service.storage);
            if let Err(e) = storage.end_operation() {
                warn!("Failed to end storage operation: {:?}", e);
            }
        }

        command_result.map_err(|e| {
            error!("CTAP command failed: {:?}", e);
            soft_fido2_transport::Error::Other("Command failed".to_string())
        })?;

        debug!("CTAP response: {} bytes", response.len());
        Ok(response)
    }
}

/// Helper function to run the main loop with any storage backend
fn run_with_service<
    S: CredentialStorage + 'static,
    P: PinStorage + 'static,
    K: CredentialKeyProvider + Send + Sync + 'static,
>(
    service: AuthenticatorService<S, P, K>,
    uhid: UhidDevice,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    run_with_service_inner(service, Some(uhid), shutdown, None)
}

/// The agent daemon's main loop. Without a UHID device (agents-only mode, ADR 0015) there is no
/// human CTAP loop: it waits for shutdown while the agent runtime serves.
#[cfg(feature = "agent")]
fn run_with_service_and_lock<
    S: CredentialStorage + 'static,
    P: PinStorage + 'static,
    K: CredentialKeyProvider + Send + Sync + 'static,
>(
    service: AuthenticatorService<S, P, K>,
    uhid: Option<UhidDevice>,
    shutdown: Arc<AtomicBool>,
    operation_lock: Arc<Mutex<()>>,
) -> Result<()> {
    run_with_service_inner(service, uhid, shutdown, Some(operation_lock))
}

#[cfg(feature = "agent")]
#[allow(clippy::too_many_arguments)]
fn spawn_agent_runtime(
    human_storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
    human_pin_storage: Arc<Mutex<Box<dyn PinStorage>>>,
    human_operation_lock: Arc<Mutex<()>>,
    human_key_provider: Arc<dyn CredentialKeyProvider + Send + Sync>,
    human_backend_kind: agent::audit_events::BackendKind,
    agent_config: passless_core::agent::AgentConfig,
    security_config: passless_core::config::SecurityConfig,
    pin_config: passless_core::config::PinConfig,
    uv_config: passless_core::config::UvConfig,
    shutdown: Arc<AtomicBool>,
    config_source: Option<agent::runtime::AgentConfigSource>,
    agents_only: bool,
) -> Option<std::thread::JoinHandle<Result<()>>> {
    let shutdown_for_runtime = shutdown.clone();
    match std::thread::Builder::new()
        .name("agent-runtime-bootstrap".to_string())
        .spawn(move || {
            match agent::runtime::AgentRuntime::start(
                human_storage,
                human_pin_storage,
                human_operation_lock,
                human_key_provider,
                human_backend_kind,
                &agent_config,
                security_config,
                pin_config,
                uv_config,
                shutdown_for_runtime.clone(),
                config_source,
                notification::human_path_is_automatic(),
                agents_only,
            ) {
                Ok(runtime) => {
                    while !shutdown_for_runtime.load(Ordering::Relaxed) {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    runtime.shutdown();
                    Ok(())
                }
                Err(e) if agents_only => {
                    // Nothing else to serve: stop the daemon instead of idling.
                    error!(
                        "Agent subsystem failed to start: {}; agents-only daemon stops",
                        e
                    );
                    shutdown_for_runtime.store(true, Ordering::Relaxed);
                    Err(Error::Other(format!(
                        "agent subsystem failed to start: {}",
                        e
                    )))
                }
                Err(e) => {
                    warn!(
                        "Agent subsystem failed to start: {}; human path remains available",
                        e
                    );
                    Ok(())
                }
            }
        }) {
        Ok(handle) => {
            debug!("Agent runtime initialization started in background");
            Some(handle)
        }
        Err(e) if agents_only => {
            error!("Failed to start agent initialization thread: {}", e);
            shutdown.store(true, Ordering::Relaxed);
            None
        }
        Err(e) => {
            warn!(
                "Failed to start agent initialization thread: {}; human path remains available",
                e
            );
            None
        }
    }
}

/// Join the agent runtime thread. Its error is the agents-only daemon's start failure.
#[cfg(feature = "agent")]
fn join_agent_runtime(handle: Option<std::thread::JoinHandle<Result<()>>>) -> Result<()> {
    match handle.map(|handle| handle.join()) {
        None | Some(Ok(Ok(()))) => Ok(()),
        Some(Ok(Err(e))) => Err(e),
        Some(Err(_)) => {
            warn!("Agent runtime thread panicked during shutdown");
            Ok(())
        }
    }
}

fn run_with_service_inner<
    S: CredentialStorage + 'static,
    P: PinStorage + 'static,
    K: CredentialKeyProvider + Send + Sync + 'static,
>(
    mut service: AuthenticatorService<S, P, K>,
    uhid: Option<UhidDevice>,
    shutdown: Arc<AtomicBool>,
    operation_lock: Option<Arc<Mutex<()>>>,
) -> Result<()> {
    info!("{}", service.storage_info());

    let Some(uhid) = uhid else {
        return wait_agents_only(service, shutdown);
    };

    register_yubikey_credential_mgmt(&mut service);

    info!("Authenticator is running");
    info!("Press Ctrl+C to stop");

    let service_ref = service.storage.clone();

    let handler = match operation_lock {
        Some(lock) => ServiceHandler::with_operation_lock(service, lock),
        None => ServiceHandler::new(service),
    };
    let ctaphid = CtapHidHandler::new(handler);
    let endpoint = UhidEndpoint::new(uhid);

    let config = WorkerConfig::default();

    let handle = worker::spawn(
        endpoint,
        ctaphid,
        config,
        shutdown.clone(),
        Box::new(move || {
            storage::lock_shared_storage(&service_ref).cleanup_expired_cache();
        }),
    );

    while !shutdown.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    info!("Shutdown signal received, cleaning up...");
    handle.cancel();

    let outcome = handle.join();
    match outcome {
        WorkerOutcome::Clean => {
            info!("Authenticator stopped gracefully");
            Ok(())
        }
        WorkerOutcome::Error(e) => {
            error!("Worker exited with error: {}", e);
            Err(Error::Other(format!("Worker error: {}", e)))
        }
        WorkerOutcome::Panicked => {
            error!("Worker thread panicked");
            Err(Error::Other("Worker thread panicked".to_string()))
        }
    }
}

/// Agents-only mode (ADR 0015): no UHID device and no human CTAP loop. The agent runtime serves on
/// its own threads; this keeps the human storage's credential cache cleanup and waits for shutdown.
fn wait_agents_only<
    S: CredentialStorage + 'static,
    P: PinStorage + 'static,
    K: CredentialKeyProvider + Send + Sync + 'static,
>(
    service: AuthenticatorService<S, P, K>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    info!("Agents-only daemon is running: no UHID device, no human authenticator");
    info!("Press Ctrl+C to stop");

    let cleanup_interval = WorkerConfig::default().cache_cleanup_interval;
    let mut last_cleanup = std::time::Instant::now();
    while !shutdown.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(50));
        if last_cleanup.elapsed() >= cleanup_interval {
            storage::lock_shared_storage(&service.storage).cleanup_expired_cache();
            last_cleanup = std::time::Instant::now();
        }
    }

    info!("Shutdown signal received, cleaning up...");
    storage::lock_shared_storage(&service.storage).cleanup_expired_cache();
    info!("Agents-only daemon stopped");
    Ok(())
}

const UHID_ERROR_MESSAGE: &str = "Make sure you have the uhid kernel module loaded and proper permissions.\n\
Run the following commands as root:\n\
  modprobe uhid\n\
  echo uhid > /etc/modules-load.d/fido.conf\n\
  groupadd fido 2>/dev/null || true\n\
  usermod -a -G fido $USER\n\
  echo 'KERNEL==\"uhid\", GROUP=\"fido\", MODE=\"0660\"' > /etc/udev/rules.d/90-uinput.rules\n\
  udevadm control --reload-rules && udevadm trigger";

fn main() {
    // The escalation prompt child (ADR 0014 section 8.2) is this binary re-executed with a hidden
    // first argument. It is dispatched before argument parsing and before any config is loaded.
    #[cfg(feature = "agent")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == agent::escalation_prompt::HIDDEN_ARG)
    {
        process::exit(agent::escalation_prompt::child_main());
    }

    // Run main logic and format errors cleanly
    if let Err(e) = run() {
        eprintln!("Error: {}", e.format_cli());
        process::exit(1);
    }
}

fn run() -> Result<()> {
    // Parse CLI arguments
    let cli_args = CliArgs::parse();
    let mut args = cli_args.args;

    // `doctor` loads the configuration itself (it needs no daemon).
    #[cfg(feature = "agent")]
    if let Some(Commands::Doctor { agents, output }) = &args.command {
        let (agents, output) = (*agents, *output);
        return commands::doctor::dispatch(&mut args, agents, output);
    }

    // `config check` loads the configuration itself, as the daemon does.
    if let Some(Commands::Config {
        action: ConfigAction::Check { config_path },
    }) = &args.command
    {
        let config_path = config_path.clone();
        return commands::config_check::dispatch(&mut args, config_path);
    }

    if let Some(Commands::Crypto {
        action:
            passless_core::config::CryptoAction::Audit {
                inspect_credentials,
                by_rp,
                output,
            },
    }) = &args.command
    {
        let options = (*inspect_credentials, *by_rp, *output);
        return commands::crypto::audit(&mut args, options.0, options.1, options.2);
    }

    // Handle subcommands first
    if let Some(command) = &args.command {
        return match command {
            Commands::Crypto { .. } => unreachable!("handled above"),
            Commands::Config { action } => match action {
                ConfigAction::Check { .. } => unreachable!("handled above"),
                ConfigAction::Print => {
                    // Generate default configuration with helpful comments
                    let mut default_args = Args::parse_from(["passless"]);
                    let default_config = AppConfig::from(&mut default_args.config);
                    println!("{}", default_config.to_toml_with_comments());
                    Ok(())
                }
            },
            Commands::Uv { action } => match action {
                UvAction::FaceEnroll {
                    camera_index,
                    threshold,
                } => {
                    #[cfg(feature = "face")]
                    {
                        if !threshold.is_finite() || *threshold <= 0.0 || *threshold > 1.0 {
                            return Err(Error::Config("Invalid face threshold".into()));
                        }
                        let provider = uv::FaceIdProvider::new(*camera_index, *threshold, None);
                        uv::UserVerificationProvider::enroll(&provider)
                            .map_err(|e| Error::Config(e.to_string()))?;
                        println!("Face template enrolled (experimental; no liveness detection)");
                        Ok(())
                    }
                    #[cfg(not(feature = "face"))]
                    {
                        let _ = (camera_index, threshold);
                        Err(Error::Config(
                            "Face support requires --features face".into(),
                        ))
                    }
                }
                UvAction::FaceVerify {
                    camera_index,
                    threshold,
                } => {
                    #[cfg(feature = "face")]
                    {
                        if !threshold.is_finite() || *threshold <= 0.0 || *threshold > 1.0 {
                            return Err(Error::Config("Invalid face threshold".into()));
                        }
                        let provider = uv::FaceIdProvider::new(*camera_index, *threshold, None);
                        let ctx = uv::VerificationContext::new("local face test");
                        match uv::UserVerificationProvider::verify(&provider, &ctx)
                            .map_err(|e| Error::Config(e.to_string()))?
                        {
                            uv::VerificationResult::Accepted => {
                                println!("Face matched (experimental; no liveness detection)");
                                Ok(())
                            }
                            _ => Err(Error::Config("Face did not match".into())),
                        }
                    }
                    #[cfg(not(feature = "face"))]
                    {
                        let _ = (camera_index, threshold);
                        Err(Error::Config(
                            "Face support requires --features face".into(),
                        ))
                    }
                }
                UvAction::FaceStatus => {
                    #[cfg(feature = "face")]
                    {
                        let provider = uv::FaceIdProvider::new(0, 0.6, None);
                        println!(
                            "Face enrolled: {}",
                            uv::UserVerificationProvider::is_enrolled(&provider)
                        );
                        Ok(())
                    }
                    #[cfg(not(feature = "face"))]
                    {
                        Err(Error::Config(
                            "Face support requires --features face".into(),
                        ))
                    }
                }
            },
            Commands::Client {
                device,
                output,
                action,
            } => match action {
                ClientAction::Devices => commands::client::devices(*output),
                ClientAction::Info => commands::client::info(*output, device.as_deref()),
                ClientAction::Reset { confirm } => {
                    commands::client::reset(*output, device.as_deref(), *confirm)
                }
                ClientAction::List { rp_id } => {
                    commands::client::list(*output, device.as_deref(), rp_id.as_deref())
                }
                ClientAction::Delete { credential_id } => {
                    commands::client::delete(*output, device.as_deref(), credential_id)
                }
                ClientAction::Show { credential_id } => {
                    commands::client::show(*output, device.as_deref(), credential_id)
                }
                ClientAction::Rename {
                    credential_id,
                    user_name,
                    display_name,
                } => commands::client::rename(
                    *output,
                    device.as_deref(),
                    credential_id,
                    user_name.as_deref(),
                    display_name.as_deref(),
                ),
                ClientAction::SetCredProtect {
                    credential_id,
                    rp_id,
                    level,
                    yes,
                } => commands::client::set_cred_protect(
                    *output,
                    device.as_deref(),
                    credential_id.as_deref(),
                    rp_id.as_deref(),
                    *level,
                    *yes,
                ),
                ClientAction::Backup {
                    credential_id,
                    recipient,
                    output_file,
                    confirm,
                } => commands::client::credential_backup(
                    *output,
                    device.as_deref(),
                    credential_id,
                    recipient,
                    output_file,
                    *confirm,
                ),
                ClientAction::Restore {
                    input_file,
                    replace,
                    confirm,
                } => commands::client::credential_restore(
                    *output,
                    device.as_deref(),
                    input_file,
                    *replace,
                    *confirm,
                ),
                ClientAction::Pin { action } => match action {
                    PinAction::Set { pin } => {
                        commands::client::pin_set(*output, device.as_deref(), pin)
                    }
                    PinAction::Change { old_pin, new_pin } => {
                        commands::client::pin_change(*output, device.as_deref(), old_pin, new_pin)
                    }
                    PinAction::UvReset => {
                        commands::client::pin_uv_reset(*output, device.as_deref())
                    }
                },
            },
            #[cfg(feature = "agent")]
            Commands::AgentAdmin { output, action } => {
                commands::agent_admin::dispatch_admin(*output, action)
            }
            #[cfg(feature = "agent")]
            Commands::Doctor { .. } => unreachable!("handled above"),
            #[cfg(feature = "agent")]
            Commands::Agent {
                profile,
                output,
                action,
            } => commands::agent::dispatch(profile.as_deref(), *output, action),
            #[cfg(feature = "tpm")]
            Commands::Tpm { action } => commands::tpm::dispatch(action),
        };
    }

    // Initialize logging with appropriate level
    let log_level = if args.config.verbose == Some(true) {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    };
    logging::init(log_level);

    // Load config: CLI args + config file + defaults (CLI takes precedence)
    let config = AppConfig::load(&mut args).inspect_err(|e| {
        error!("{}", e.format_cli());
    })?;
    // A policy reload re-reads the agent configuration from the same file (ADR 0014 section 6.4).
    #[cfg(feature = "agent")]
    let agent_config_source =
        AppConfig::config_file_path(&args).map(|path| agent::runtime::AgentConfigSource {
            path,
            human_state_path: config.backend().ok().map(|backend| backend.state_path()),
        });

    // Validate configuration
    if let Err(e) = config.validate() {
        error!("{}", e.format_cli());
        return Err(e);
    }

    #[cfg(not(feature = "face"))]
    if config.uv.provider == passless_core::config::UvProviderType::Face {
        return Err(Error::Config(
            "uv.provider=face requires a build with --features face".into(),
        ));
    }

    if config.verbose && log_level != log::LevelFilter::Debug {
        info!("Enabling verbose logging...");
        log::set_max_level(log::LevelFilter::Debug);
        debug!("Verbose logging enabled");
    }

    info!("Applying security hardening...");
    if let Err(e) = config.apply_security_hardening() {
        warn!("Failed to apply security hardening: {}", e);
    }

    let backend = config.backend().map_err(|e| {
        error!("Failed to load backend config: {}", e);
        e
    })?;

    // Validate backend configuration for security
    backend.validate().map_err(|e| {
        error!("Backend configuration validation failed: {}", e);
        e
    })?;

    let pass_git_sync = config.pass.git_sync;
    let pass_git_auto_push = config.pass.git_auto_push;

    #[cfg(feature = "agent")]
    let agent_enabled = config.agents.enabled;
    #[cfg(not(feature = "agent"))]
    let agent_enabled = false;

    if agent_enabled {
        #[cfg(feature = "agent")]
        {
            use instance_lock::DaemonLocks;

            let runtime_dir = dirs::runtime_dir()
                .or_else(|| {
                    let uid = unsafe { libc::getuid() };
                    Some(std::path::PathBuf::from(format!("/tmp/passless-{}", uid)))
                })
                .ok_or_else(|| Error::Other("Failed to resolve runtime directory".to_string()))?;

            let agent_backends: Vec<BackendConfig> = config
                .agents
                .profiles
                .values()
                .filter_map(|profile| profile.storage.as_ref().map(|s| s.to_backend_config()))
                .collect();

            info!(
                "Acquiring daemon locks (human + {} agent backends)...",
                agent_backends.len()
            );
            let _daemon_locks = DaemonLocks::acquire(&backend, &agent_backends, &runtime_dir)?;
            debug!("Daemon locks acquired");

            let shutdown = Arc::new(AtomicBool::new(false));
            let agents_only = config.agents_only;

            let uhid = if agents_only {
                info!("Agents-only mode: no UHID device is created");
                None
            } else {
                info!("Creating UHID device...");

                #[cfg(debug_assertions)]
                let (vendor_id, product_id) = {
                    let vendor_id = std::env::var("PASSLESS_TEST_VENDOR_ID").ok().and_then(|s| {
                        let s = s.strip_prefix("0x").unwrap_or(&s);
                        u16::from_str_radix(s, 16).ok()
                    });
                    let product_id = std::env::var("PASSLESS_TEST_PRODUCT_ID")
                        .ok()
                        .and_then(|s| {
                            let s = s.strip_prefix("0x").unwrap_or(&s);
                            u16::from_str_radix(s, 16).ok()
                        });
                    (vendor_id, product_id)
                };

                #[cfg(not(debug_assertions))]
                let (vendor_id, product_id) = (Some(0x15d9), Some(0x0a37));

                Some(
                    UhidDevice::create_fido_device_with_ids(None, vendor_id, product_id, None)
                        .map_err(|e| Error::Uhid(format!("{:?}", e)))
                        .inspect_err(|_e| {
                            error!("Failed to create UHID device");
                            error!("\n{}", UHID_ERROR_MESSAGE);
                        })?,
                )
            };

            let shutdown_clone = shutdown.clone();
            let ctrlc_pressed = Arc::new(AtomicBool::new(false));

            ctrlc::set_handler(move || {
                if ctrlc_pressed.load(Ordering::Relaxed) {
                    error!("Second interrupt signal received, forcing immediate exit");
                    process::exit(1);
                }
                info!("Received interrupt signal (Ctrl+C)");
                info!("Initiating graceful shutdown... (press Ctrl+C again to force exit)");
                shutdown_clone.store(true, Ordering::Relaxed);
                ctrlc_pressed.store(true, Ordering::Relaxed);
            })
            .map_err(|e| Error::Other(format!("Failed to set Ctrl-C handler: {}", e)))?;

            info!("Creating authenticator service...");

            let security_config = config.security_config();
            let pin_config = config.pin_config();
            let uv_config = config.uv_config();
            let operation_lock = Arc::new(Mutex::new(()));
            let allow_storage_creation = allow_e2e_storage_creation();

            match backend {
                BackendConfig::Local { path } => {
                    let storage = LocalStorageAdapter::new_with_options(
                        path.clone().into(),
                        allow_storage_creation,
                    )?;
                    let boxed: Box<dyn CredentialStorage> = Box::new(storage);
                    let shared_storage = Arc::new(Mutex::new(boxed));
                    let pin_storage_inner = LocalPinStorage::new(path.into());
                    let boxed_pin: Box<dyn crate::pin_storage::PinStorage> =
                        Box::new(pin_storage_inner);
                    let pin_storage = Arc::new(Mutex::new(boxed_pin));
                    let service = AuthenticatorService::with_shared_storage(
                        shared_storage.clone(),
                        Some(pin_storage.clone()),
                        security_config.clone(),
                        pin_config.clone(),
                        uv_config.clone(),
                    )?;

                    let agent_runtime = spawn_agent_runtime(
                        shared_storage.clone(),
                        pin_storage.clone(),
                        operation_lock.clone(),
                        Arc::new(SoftwareCredentialKeyProvider),
                        agent::audit_events::BackendKind::Local,
                        config.agents.clone(),
                        security_config,
                        pin_config,
                        uv_config,
                        shutdown.clone(),
                        agent_config_source.clone(),
                        agents_only,
                    );

                    let result = run_with_service_and_lock(service, uhid, shutdown, operation_lock);
                    result.and(join_agent_runtime(agent_runtime))
                }
                BackendConfig::Pass {
                    store_path,
                    path,
                    gpg_backend,
                } => {
                    let gpg_backend = gpg_backend.parse::<storage::pass::GpgBackend>()?;
                    let storage = PassStorageAdapter::new_with_options_and_git_sync(
                        store_path.clone().into(),
                        path.clone().into(),
                        gpg_backend,
                        allow_storage_creation,
                        pass_git_sync,
                        pass_git_auto_push,
                    )?;
                    let pass_sync = storage.sync_handle();
                    let boxed: Box<dyn CredentialStorage> = Box::new(storage);
                    let shared_storage = Arc::new(Mutex::new(boxed));
                    let pin_storage_inner = PassPinStorage::new_with_sync(
                        store_path.into(),
                        path.into(),
                        gpg_backend,
                        pass_sync,
                    );
                    let boxed_pin: Box<dyn crate::pin_storage::PinStorage> =
                        Box::new(pin_storage_inner);
                    let pin_storage = Arc::new(Mutex::new(boxed_pin));
                    let service = AuthenticatorService::with_shared_storage(
                        shared_storage.clone(),
                        Some(pin_storage.clone()),
                        security_config.clone(),
                        pin_config.clone(),
                        uv_config.clone(),
                    )?;

                    let agent_runtime = spawn_agent_runtime(
                        shared_storage.clone(),
                        pin_storage.clone(),
                        operation_lock.clone(),
                        Arc::new(SoftwareCredentialKeyProvider),
                        agent::audit_events::BackendKind::Pass,
                        config.agents.clone(),
                        security_config,
                        pin_config,
                        uv_config,
                        shutdown.clone(),
                        agent_config_source.clone(),
                        agents_only,
                    );

                    let result = run_with_service_and_lock(service, uhid, shutdown, operation_lock);
                    result.and(join_agent_runtime(agent_runtime))
                }
                #[cfg(feature = "tpm")]
                BackendConfig::Tpm {
                    path,
                    tcti,
                    portable,
                } => {
                    if portable {
                        use storage::tpm::portable::build_portable_bundle;

                        let (provider, storage, pin_storage) = build_portable_bundle(
                            path.clone().into(),
                            Some(tcti.clone()),
                            allow_storage_creation,
                        )?;
                        let boxed: Box<dyn CredentialStorage> = Box::new(storage);
                        let shared_storage = Arc::new(Mutex::new(boxed));
                        let pin_storage: Arc<Mutex<Box<dyn crate::pin_storage::PinStorage>>> =
                            Arc::new(Mutex::new(Box::new(pin_storage)));
                        let agent_key_provider: Arc<dyn CredentialKeyProvider + Send + Sync> =
                            Arc::new(storage::tpm::portable::TpmCredentialKeyProvider::new(
                                path.clone().into(),
                                Some(tcti.clone()),
                            )?);
                        let service = AuthenticatorService::with_shared_storage_and_key_provider(
                            shared_storage.clone(),
                            Some(pin_storage.clone()),
                            provider,
                            security_config.clone(),
                            pin_config.clone(),
                            uv_config.clone(),
                        )?;

                        let agent_runtime = spawn_agent_runtime(
                            shared_storage.clone(),
                            pin_storage.clone(),
                            operation_lock.clone(),
                            agent_key_provider,
                            agent::audit_events::BackendKind::Tpm,
                            config.agents.clone(),
                            security_config,
                            pin_config,
                            uv_config,
                            shutdown.clone(),
                            agent_config_source.clone(),
                            agents_only,
                        );

                        let result =
                            run_with_service_and_lock(service, uhid, shutdown, operation_lock);
                        result.and(join_agent_runtime(agent_runtime))
                    } else {
                        let storage = TpmStorageAdapter::new_with_options(
                            path.clone().into(),
                            Some(tcti.clone()),
                            allow_storage_creation,
                        )?;
                        let boxed: Box<dyn CredentialStorage> = Box::new(storage);
                        let shared_storage = Arc::new(Mutex::new(boxed));
                        let pin_storage = TpmPinStorage::new(path.into(), Some(tcti));
                        let pin_storage: Arc<Mutex<Box<dyn crate::pin_storage::PinStorage>>> =
                            Arc::new(Mutex::new(Box::new(pin_storage)));
                        let service = AuthenticatorService::with_shared_storage(
                            shared_storage.clone(),
                            Some(pin_storage.clone()),
                            security_config.clone(),
                            pin_config.clone(),
                            uv_config.clone(),
                        )?;

                        let agent_runtime = spawn_agent_runtime(
                            shared_storage.clone(),
                            pin_storage.clone(),
                            operation_lock.clone(),
                            Arc::new(SoftwareCredentialKeyProvider),
                            agent::audit_events::BackendKind::Tpm,
                            config.agents.clone(),
                            security_config,
                            pin_config,
                            uv_config,
                            shutdown.clone(),
                            agent_config_source.clone(),
                            agents_only,
                        );

                        let result =
                            run_with_service_and_lock(service, uhid, shutdown, operation_lock);
                        result.and(join_agent_runtime(agent_runtime))
                    }
                }
            }
        }
        #[cfg(not(feature = "agent"))]
        {
            unreachable!()
        }
    } else {
        info!("Acquiring instance lock...");
        let _instance_lock = instance_lock::InstanceLock::acquire(&backend)?;
        debug!(
            "Instance lock acquired at {}",
            _instance_lock.lock_path().display()
        );

        info!("Creating UHID device...");

        #[cfg(debug_assertions)]
        let (vendor_id, product_id) = {
            let vendor_id = std::env::var("PASSLESS_TEST_VENDOR_ID").ok().and_then(|s| {
                let s = s.strip_prefix("0x").unwrap_or(&s);
                u16::from_str_radix(s, 16).ok()
            });
            let product_id = std::env::var("PASSLESS_TEST_PRODUCT_ID")
                .ok()
                .and_then(|s| {
                    let s = s.strip_prefix("0x").unwrap_or(&s);
                    u16::from_str_radix(s, 16).ok()
                });
            (vendor_id, product_id)
        };

        #[cfg(not(debug_assertions))]
        let (vendor_id, product_id) = (Some(0x15d9), Some(0x0a37));

        let uhid = UhidDevice::create_fido_device_with_ids(None, vendor_id, product_id, None)
            .map_err(|e| Error::Uhid(format!("{:?}", e)))
            .inspect_err(|_e| {
                error!("Failed to create UHID device");
                error!("\n{}", UHID_ERROR_MESSAGE);
            })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = shutdown.clone();
        let ctrlc_pressed = Arc::new(AtomicBool::new(false));

        ctrlc::set_handler(move || {
            if ctrlc_pressed.load(Ordering::Relaxed) {
                error!("Second interrupt signal received, forcing immediate exit");
                process::exit(1);
            }
            info!("Received interrupt signal (Ctrl+C)");
            info!("Initiating graceful shutdown... (press Ctrl+C again to force exit)");
            shutdown_clone.store(true, Ordering::Relaxed);
            ctrlc_pressed.store(true, Ordering::Relaxed);
        })
        .map_err(|e| Error::Other(format!("Failed to set Ctrl-C handler: {}", e)))?;

        info!("Creating authenticator service...");

        let security_config = config.security_config();
        let pin_config = config.pin_config();
        let allow_storage_creation = allow_e2e_storage_creation();

        // Get UV config for biometric verification
        let uv_config = config.uv_config();

        match backend {
            BackendConfig::Local { path } => {
                let storage = LocalStorageAdapter::new_with_options(
                    path.clone().into(),
                    allow_storage_creation,
                )?;
                let pin_storage = LocalPinStorage::new(path.into());
                let pin_storage = Arc::new(Mutex::new(pin_storage));
                let service = AuthenticatorService::with_pin_storage(
                    storage,
                    Some(pin_storage),
                    security_config,
                    pin_config,
                    uv_config,
                )?;
                run_with_service(service, uhid, shutdown)
            }
            BackendConfig::Pass {
                store_path,
                path,
                gpg_backend,
            } => {
                let gpg_backend = gpg_backend.parse::<storage::pass::GpgBackend>()?;
                let storage = PassStorageAdapter::new_with_options_and_git_sync(
                    store_path.clone().into(),
                    path.clone().into(),
                    gpg_backend,
                    allow_storage_creation,
                    pass_git_sync,
                    pass_git_auto_push,
                )?;
                let pass_sync = storage.sync_handle();
                let pin_storage = PassPinStorage::new_with_sync(
                    store_path.into(),
                    path.into(),
                    gpg_backend,
                    pass_sync,
                );
                let pin_storage = Arc::new(Mutex::new(pin_storage));
                let service = AuthenticatorService::with_pin_storage(
                    storage,
                    Some(pin_storage),
                    security_config,
                    pin_config,
                    uv_config,
                )?;
                run_with_service(service, uhid, shutdown)
            }
            #[cfg(feature = "tpm")]
            BackendConfig::Tpm {
                path,
                tcti,
                portable,
            } => {
                if portable {
                    use storage::tpm::portable::build_portable_bundle;

                    let (provider, storage, pin_storage) = build_portable_bundle(
                        path.clone().into(),
                        Some(tcti.clone()),
                        allow_storage_creation,
                    )?;
                    let pin_storage = Arc::new(Mutex::new(pin_storage));
                    let service = AuthenticatorService::with_pin_storage_and_key_provider(
                        storage,
                        Some(pin_storage),
                        provider,
                        security_config,
                        pin_config,
                        uv_config,
                    )?;
                    run_with_service(service, uhid, shutdown)
                } else {
                    let storage = TpmStorageAdapter::new_with_options(
                        path.clone().into(),
                        Some(tcti.clone()),
                        allow_storage_creation,
                    )?;
                    let pin_storage = TpmPinStorage::new(path.into(), Some(tcti));
                    let pin_storage = Arc::new(Mutex::new(pin_storage));
                    let service = AuthenticatorService::with_pin_storage(
                        storage,
                        Some(pin_storage),
                        security_config,
                        pin_config,
                        uv_config,
                    )?;
                    run_with_service(service, uhid, shutdown)
                }
            }
        }
    }
}

#[cfg(test)]
mod operation_lock_tests {
    use super::*;

    #[test]
    fn a_panicking_holder_does_not_disable_the_human_path() {
        let lock = Arc::new(Mutex::new(()));
        let holder = lock.clone();
        let panicked = std::thread::spawn(move || {
            let _op = holder.lock().unwrap();
            panic!("agent ceremony panicked while holding the operation lock");
        })
        .join();
        assert!(panicked.is_err());
        assert!(lock.is_poisoned());
        // The human path still gets the lock, and the poison is cleared.
        drop(lock_operation(&lock));
        assert!(!lock.is_poisoned());
        drop(lock_operation(&lock));
    }
}
