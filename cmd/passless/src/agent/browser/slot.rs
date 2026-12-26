//! A managed browser in a slot, a container of its own (docs/raa/slots.md).
//!
//! The daemon has no process and no directory of such a browser. It hands the files, the command line and
//! the CDP pipes to the slot's launcher, and gets back the socket for WebAuthn. The rest is the same as
//! for a browser next to the daemon: the lease, the CDP filter, the relay and the interception gate.

use super::{
    AGENT_EXTENSION_DIR, AgentEndpointMetadata, BLANK_START_URL, BrowserConfig, BrowserExit,
    BrowserLauncher, BrowserLease, BrowserProcess, DaemonCdpEndpoints, EXTENSION_WORKER,
    LaunchError, LeaseParts, NATIVE_MESSAGING_DIR, NATIVE_MESSAGING_HOST_NAME, browser_command,
    clamp_login_timeout, extension_manifest, extension_worker_source, incognito_preferences,
    installed_sign_proxy_path, native_messaging_manifest, simulate_missing_extension,
    validate_start_url, verify_extension_files,
};

use crate::agent::slots::{Exit, Left, Slot, SlotEvent};
use crate::agent::transport::{BrowserSockets, ServedSocket};

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};

use passless_core::agent::config::CdpExposeMode;
use passless_core::agent::{BrowserLeaseId, ProfileId};
use passless_core::slot::{BROWSER_DIR, PROXY_PORT, Part, SlotFile};

/// The profile, below [`BROWSER_DIR`].
const PROFILE: &str = "profile";
/// The part of the slot's volume that stays free: a browser whose volume is full does not say so, but
/// hangs. So its limit has to come first.
const SPARE_PART: u64 = 16;
/// What the browser gets of the daemon's environment, besides its home. All else may be a secret.
const PASSED_ENV: [&str; 4] = ["PATH", "LANG", "LC_ALL", "TZ"];

/// A slot for a browser.
#[derive(Debug)]
pub struct Place {
    slot: Arc<Slot>,
    /// `None`: the slot has the MCP server of the session too, and goes on when the browser ends.
    events: Option<Receiver<SlotEvent>>,
}

impl Place {
    /// A slot that the browser has for itself, and that ends with it.
    pub fn whole((slot, events): (Slot, Receiver<SlotEvent>)) -> Self {
        Self {
            slot: Arc::new(slot),
            events: Some(events),
        }
    }

    /// The slot of an MCP server.
    pub fn beside_server(slot: Arc<Slot>) -> Self {
        Self { slot, events: None }
    }

    pub fn uid(&self) -> u32 {
        self.slot.uid()
    }
}

/// Tells when nothing of a browser runs any more.
pub(super) struct BrowserEnd {
    slot: Arc<Slot>,
    /// Its number, if the slot goes on without it.
    number: Option<u64>,
}

impl BrowserEnd {
    /// Whether the browser is gone, or its slot is lost.
    pub(super) fn is_over(&self) -> bool {
        match self.number.filter(|_| !self.slot.is_gone()) {
            Some(number) => !self.slot.has_browser(number),
            None => self.slot.left().is_some(),
        }
    }

    /// Whether it is known that nothing is left of the browser for another session.
    pub(super) fn is_clean(&self) -> bool {
        match self.number.filter(|_| !self.slot.is_gone()) {
            // Its files go before the next one starts, or with the slot.
            Some(number) => !self.slot.has_browser(number),
            None => matches!(self.slot.left(), Some(Left::Clean | Left::Stopped)),
        }
    }
}

/// The browser of a lease, and the slot that it runs in.
#[derive(Debug)]
pub struct SlotBrowser {
    slot: Arc<Slot>,
    /// Its number, if the slot has the session's MCP server too and goes on without it.
    number: Option<u64>,
    events: Receiver<SlotEvent>,
    /// The sign transport serves it as long as the browser may sign in.
    sign_socket: Option<ServedSocket>,
    /// It ended by itself: with this exit, or with its slot.
    ended: Option<Option<Exit>>,
    over_limit: bool,
}

impl SlotBrowser {
    pub(super) fn when_over(&self) -> BrowserEnd {
        BrowserEnd {
            slot: self.slot.clone(),
            number: self.number,
        }
    }

    /// Whether its slot has the session's MCP server too, which then is its CDP client.
    pub(super) fn is_beside_server(&self) -> bool {
        self.number.is_some()
    }

    pub(super) fn user(&self) -> u32 {
        self.slot.uid()
    }

    /// End it, and the slot unless the MCP server is there too. This does not wait.
    pub(super) fn end(&mut self) {
        self.sign_socket = None;
        match self.number {
            // On an error the slot is gone.
            Some(number) => drop(self.slot.stop_browser(number)),
            None => self.slot.end(),
        }
    }

    /// Take in what the slot said.
    fn listen(&mut self) {
        loop {
            match self.events.try_recv() {
                Ok(SlotEvent::OverLimit) => self.over_limit = true,
                Ok(SlotEvent::Exited(exit)) if exit.part == Part::Browser => {
                    self.ended.get_or_insert(Some(exit));
                }
                Ok(SlotEvent::Exited(_)) => {}
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    self.ended.get_or_insert(None);
                    return;
                }
            }
        }
    }

    /// Whether its files take more than they may.
    pub(super) fn is_over_limit(&mut self) -> bool {
        self.listen();
        self.over_limit
    }

    pub(super) fn is_running(&mut self) -> bool {
        self.listen();
        self.ended.is_none() && !self.over_limit
    }

    /// How it ended by itself. One that was over its limit did not, whatever it did then, nor did one whose
    /// daemon stops.
    pub(super) fn exit(&mut self) -> Option<BrowserExit> {
        self.listen();
        if self.over_limit || self.slot.left() == Some(Left::Stopped) {
            return None;
        }
        Some(match self.ended? {
            Some(Exit { code, signal, .. }) => BrowserExit {
                code,
                text: match (code, signal) {
                    (Some(code), _) => format!("exit code {code}"),
                    (None, Some(signal)) => format!("signal {signal}"),
                    (None, None) => "no exit code".to_string(),
                },
            },
            None => BrowserExit {
                code: None,
                text: "its slot was lost".to_string(),
            },
        })
    }
}

impl Drop for SlotBrowser {
    fn drop(&mut self) {
        self.end();
    }
}

impl BrowserLauncher {
    /// Start a browser at `place`. The caller bound the bearer to the slot's user, and `sockets` accepts it
    /// from there. On an error the browser is ended, and the slot unless it has an MCP server.
    #[allow(clippy::too_many_arguments)]
    pub fn launch_in_slot(
        &self,
        place: Place,
        sockets: &BrowserSockets,
        config: &BrowserConfig,
        profile_id: ProfileId,
        metadata: &AgentEndpointMetadata,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<BrowserLease, LaunchError> {
        if config.cdp_expose != CdpExposeMode::Pipe {
            return Err(LaunchError::InvalidArg(
                "a browser in a slot has no DevTools port: browser_cdp_expose has to be 'pipe'"
                    .into(),
            ));
        }
        if let Some(url) = &config.start_url {
            validate_start_url(url, &config.start_url_rules)
                .map_err(|_| LaunchError::InvalidStartUrl(url.clone()))?;
        }
        // The slot runs the same image, so what is missing here is missing there.
        let sign_proxy = self.sign_proxy()?;
        let files = files(metadata, &sign_proxy)?;
        let Place { slot, events } = place;
        let limit = limit(config.profile_limit, slot.space());
        // The start URL waits for the extension, as in `launch`.
        let start = BrowserConfig {
            start_url: Some(BLANK_START_URL.to_string()),
            profile_limit: limit,
            ..config.clone()
        };
        let args = command_line(&start)?;
        if cancelled() {
            return Err(LaunchError::Cancelled);
        }

        let lease_id = BrowserLeaseId::new();
        let now = self.clock.now();
        let shared = events.is_none();
        let (sender, own_events) = std::sync::mpsc::channel();
        let sender = shared.then_some(sender);
        let running = slot
            .start_browser(args, environment(), files, Some(limit), sender)
            .map_err(|why| match slot.is_gone() {
                true => LaunchError::SlotLost(why),
                false => LaunchError::SpawnFailed(why),
            })?;
        // From here on it ends when this is dropped.
        let mut browser = SlotBrowser {
            slot,
            number: shared.then_some(running.number),
            events: events.unwrap_or(own_events),
            sign_socket: None,
            ended: None,
            over_limit: false,
        };
        let sign_socket = sockets
            .serve(running.listener, &metadata.bearer_token)
            .map_err(|e| LaunchError::SpawnFailed(format!("cannot use its sign socket: {e}")))?;
        browser.sign_socket = Some(sign_socket);
        log::info!(
            "browser lease {lease_id}: runs in the browser slot of user {}",
            browser.user()
        );
        Ok(BrowserLease::new(LeaseParts {
            id: lease_id,
            profile_id,
            process: BrowserProcess::Slot(browser),
            manifest: None,
            runtime_dir_handle: None,
            login_deadline: now + clamp_login_timeout(config.login_timeout),
            cdp: Some(DaemonCdpEndpoints {
                to_browser: running.input.into(),
                from_browser: running.output.into(),
            }),
            cdp_endpoint: None,
            agent_endpoint: Some(metadata),
            config,
        }))
    }

    /// The `sign-proxy` relay that the browser starts.
    fn sign_proxy(&self) -> Result<std::path::PathBuf, LaunchError> {
        self.sign_proxy_path
            .clone()
            .or_else(installed_sign_proxy_path)
            .filter(|path| path.is_file())
            .ok_or_else(|| {
                LaunchError::ExtensionSetupFailed(
                    "the sign-proxy relay is not next to the passless executable; refusing to launch \
                     the managed browser without WebAuthn interception"
                        .into(),
                )
            })
    }
}

/// How much the browser may store of the `space` of its slot: what is configured, if that fits.
fn limit(configured: u64, space: u64) -> u64 {
    configured.min(space - space / SPARE_PART)
}

/// The files that the browser needs from the daemon: the same as [`BrowserLauncher::launch`] writes. The
/// slot's user owns them, so a browser that was taken over can change them. That is so for a browser next to
/// the daemon with the daemon's user too, and it can harm only its own session.
fn files(
    metadata: &AgentEndpointMetadata,
    sign_proxy: &Path,
) -> Result<Vec<SlotFile>, LaunchError> {
    let mut manifest = extension_manifest();
    let worker = extension_worker_source(metadata);
    if simulate_missing_extension() {
        manifest.clear();
    }
    verify_extension_files(
        manifest.as_bytes(),
        worker.as_bytes(),
        Path::new(AGENT_EXTENSION_DIR),
    )?;
    let file = |path: String, content: String| SlotFile { path, content };
    Ok(vec![
        file(format!("{AGENT_EXTENSION_DIR}/manifest.json"), manifest),
        file(format!("{AGENT_EXTENSION_DIR}/{EXTENSION_WORKER}"), worker),
        file(
            format!("{PROFILE}/{NATIVE_MESSAGING_DIR}/{NATIVE_MESSAGING_HOST_NAME}.json"),
            native_messaging_manifest(sign_proxy)?,
        ),
        file(
            format!("{PROFILE}/Default/Preferences"),
            incognito_preferences()?,
        ),
    ])
}

/// `localhost` goes to the proxy as well, which refuses it. Chromium would go there itself.
fn proxy_args() -> [String; 2] {
    [
        format!("--proxy-server=socks5://127.0.0.1:{PROXY_PORT}"),
        "--proxy-bypass-list=<-loopback>".to_string(),
    ]
}

fn command_line(config: &BrowserConfig) -> Result<Vec<String>, LaunchError> {
    let is_of_proxy = |arg: &String| arg.contains("-proxy-") || arg.starts_with("--proxy-");
    if let Some(arg) = config.extra_args.iter().find(|arg| is_of_proxy(arg)) {
        return Err(LaunchError::InvalidArg(format!(
            "{arg}: a browser in a slot reaches the network through the slot's own proxy; remove it from \
             browser_command"
        )));
    }
    let command = browser_command(config, &Path::new(BROWSER_DIR).join(PROFILE))?;
    let proxy = proxy_args().map(OsString::from);
    std::iter::once(command.get_program())
        .chain(proxy.iter().map(OsString::as_os_str))
        .chain(command.get_args())
        .map(|arg| {
            arg.to_str().map(str::to_string).ok_or_else(|| {
                LaunchError::InvalidArg(format!("{} is not UTF-8", arg.to_string_lossy()))
            })
        })
        .collect()
}

fn environment() -> Vec<(String, String)> {
    let passed = PASSED_ENV
        .iter()
        .filter_map(|name| Some((name.to_string(), std::env::var(name).ok()?)));
    std::iter::once(("HOME".to_string(), BROWSER_DIR.to_string()))
        .chain(passed)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::agent::slots::tests::daemon;

    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    fn browser(slot: &Arc<Slot>, events: Receiver<SlotEvent>) -> SlotBrowser {
        SlotBrowser {
            slot: slot.clone(),
            number: None,
            events,
            sign_socket: None,
            ended: None,
            over_limit: false,
        }
    }

    #[test]
    fn the_only_way_to_the_network_is_the_slots_proxy() {
        let config = BrowserConfig {
            executable: "/usr/bin/chromium".into(),
            ..BrowserConfig::default()
        };
        let args = command_line(&config).unwrap();
        assert_eq!(args[0], "/usr/bin/chromium");
        for arg in proxy_args() {
            assert!(args.contains(&arg), "{args:?}");
        }
        for arg in [
            "--proxy-server=http://other",
            "--no-proxy-server",
            "--proxy-pac-url=x",
        ] {
            let config = BrowserConfig {
                extra_args: vec![arg.to_string()],
                ..config.clone()
            };
            let error = command_line(&config).unwrap_err().to_string();
            assert!(error.contains(arg), "{error}");
        }
    }

    #[test]
    fn a_browser_that_the_daemon_ends_did_not_crash() {
        let daemon = daemon();
        let _launcher = daemon.slot(10011);
        let (slot, events) = daemon.pool.take().unwrap();
        let slot = Arc::new(slot);
        let killed = || {
            SlotEvent::Exited(Exit {
                part: Part::Browser,
                code: None,
                signal: Some(9),
            })
        };

        let (slot_says, heard) = channel();
        let mut crashed = browser(&slot, heard);
        assert!(crashed.is_running() && crashed.exit().is_none());
        slot_says.send(killed()).unwrap();
        assert_eq!(crashed.exit().unwrap().text, "signal 9");

        let (slot_says, heard) = channel();
        let mut too_large = browser(&slot, heard);
        slot_says.send(SlotEvent::OverLimit).unwrap();
        slot_says.send(killed()).unwrap();
        assert!(!too_large.is_running());
        assert!(too_large.exit().is_none());

        // The daemon stops, and closes the connection to the slot.
        let mut last = browser(&slot, events);
        daemon.pool.stop();
        let started = Instant::now();
        while last.is_running() {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(last.exit().is_none());
    }
}
