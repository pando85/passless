use soft_fido2_transport::{Cmd, CommandHandler, CtapHidHandler, Packet, UhidDevice};

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use log::{debug, error, info, warn};

#[derive(Debug, Clone)]
pub enum WorkerError {
    Read(String),
    Write(String),
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkerError::Read(msg) => write!(f, "read error: {}", msg),
            WorkerError::Write(msg) => write!(f, "write error: {}", msg),
        }
    }
}

impl std::error::Error for WorkerError {}

pub enum WorkerOutcome {
    Clean,
    Error(WorkerError),
    Panicked,
}

pub trait HidEndpoint: Send {
    fn read_packet(&mut self, buffer: &mut [u8; 64]) -> Result<Option<usize>, WorkerError>;
    fn write_packet(&mut self, data: &[u8; 64]) -> Result<(), WorkerError>;
}

impl HidEndpoint for Box<dyn HidEndpoint> {
    fn read_packet(&mut self, buffer: &mut [u8; 64]) -> Result<Option<usize>, WorkerError> {
        (**self).read_packet(buffer)
    }

    fn write_packet(&mut self, data: &[u8; 64]) -> Result<(), WorkerError> {
        (**self).write_packet(data)
    }
}

pub struct UhidEndpoint(UhidDevice);

impl UhidEndpoint {
    pub fn new(device: UhidDevice) -> Self {
        Self(device)
    }
}

impl HidEndpoint for UhidEndpoint {
    fn read_packet(&mut self, buffer: &mut [u8; 64]) -> Result<Option<usize>, WorkerError> {
        self.0
            .read_packet(buffer)
            .map_err(|e| WorkerError::Read(format!("{:?}", e)))
    }

    fn write_packet(&mut self, data: &[u8; 64]) -> Result<(), WorkerError> {
        self.0
            .write_packet(data)
            .map_err(|e| WorkerError::Write(format!("{:?}", e)))
    }
}

#[derive(Clone)]
pub struct WorkerConfig {
    pub poll_interval: Duration,
    pub cache_cleanup_interval: Duration,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(10),
            cache_cleanup_interval: Duration::from_secs(5),
        }
    }
}

pub struct WorkerHandle {
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), WorkerError>>>,
}

impl WorkerHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn join(mut self) -> WorkerOutcome {
        let thread = match self.thread.take() {
            Some(t) => t,
            None => return WorkerOutcome::Clean,
        };
        match thread.join() {
            Ok(Ok(())) => WorkerOutcome::Clean,
            Ok(Err(e)) => WorkerOutcome::Error(e),
            Err(_) => WorkerOutcome::Panicked,
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct WorkerHooks {
    pub on_response_sent: Option<Box<dyn FnMut() + Send + 'static>>,
    /// Set while a request is handled that the host has cancelled.
    pub cancelled: Arc<AtomicBool>,
}

impl WorkerHooks {
    pub fn noop() -> Self {
        Self {
            on_response_sent: None,
            cancelled: Arc::default(),
        }
    }
}

#[cfg(test)]
fn spawn<E, H>(
    endpoint: E,
    ctaphid: CtapHidHandler<H>,
    config: WorkerConfig,
    cancel: Arc<AtomicBool>,
    cache_cleanup: Box<dyn FnMut() + Send + 'static>,
) -> WorkerHandle
where
    E: HidEndpoint + 'static,
    H: CommandHandler + Send + 'static,
{
    spawn_with_hooks(
        endpoint,
        ctaphid,
        config,
        cancel,
        cache_cleanup,
        WorkerHooks::noop(),
    )
}

pub fn spawn_with_hooks<E, H>(
    endpoint: E,
    ctaphid: CtapHidHandler<H>,
    config: WorkerConfig,
    cancel: Arc<AtomicBool>,
    mut cache_cleanup: Box<dyn FnMut() + Send + 'static>,
    mut hooks: WorkerHooks,
) -> WorkerHandle
where
    E: HidEndpoint + 'static,
    H: CommandHandler + Send + 'static,
{
    let cancel_for_thread = Arc::clone(&cancel);
    let thread = std::thread::spawn(move || {
        run_loop(
            endpoint,
            ctaphid,
            &config,
            &cancel_for_thread,
            &mut cache_cleanup,
            &mut hooks,
        )
    });

    WorkerHandle {
        cancel,
        thread: Some(thread),
    }
}

/// How many packets are kept that come while a request is handled. The kernel keeps some more.
const MAX_WAITING: usize = 256;

/// Whether `packet` ends the request before it on channel `cid`. A host that opens its channel again has
/// also given up.
fn cancels(packet: &[u8; 64], cid: u32) -> bool {
    let packet = Packet::from_bytes(*packet);
    packet.cid() == cid && matches!(packet.cmd(), Some(Cmd::Cancel | Cmd::Init))
}

/// Take what came while a request on channel `cid` is handled, and look whether it was cancelled.
fn take_waiting<E: HidEndpoint>(
    endpoint: &mut E,
    cid: u32,
    cancelled: &AtomicBool,
    waiting: &mut VecDeque<[u8; 64]>,
) {
    let mut buffer = [0u8; 64];
    while waiting.len() < MAX_WAITING && matches!(endpoint.read_packet(&mut buffer), Ok(Some(_))) {
        if cancels(&buffer, cid) {
            info!("The host cancelled the request");
            cancelled.store(true, Ordering::Relaxed);
        }
        waiting.push_back(buffer);
    }
}

fn run_loop<E: HidEndpoint, H: CommandHandler>(
    mut endpoint: E,
    mut ctaphid: CtapHidHandler<H>,
    config: &WorkerConfig,
    cancel: &AtomicBool,
    cache_cleanup: &mut dyn FnMut(),
    hooks: &mut WorkerHooks,
) -> Result<(), WorkerError> {
    let mut buffer = [0u8; 64];
    let mut last_cache_cleanup = Instant::now();
    let mut draining = false;
    let mut waiting = VecDeque::new();

    info!("Worker started");

    'outer: loop {
        if cancel.load(Ordering::Relaxed) && !draining {
            info!("Worker received cancellation, draining...");
            draining = true;
        }

        if last_cache_cleanup.elapsed() >= config.cache_cleanup_interval {
            cache_cleanup();
            last_cache_cleanup = Instant::now();
        }

        let received = match waiting.pop_front() {
            Some(packet) => {
                buffer = packet;
                Ok(Some(buffer.len()))
            }
            None => endpoint.read_packet(&mut buffer),
        };
        match received {
            Ok(Some(_)) => {
                debug!("Worker received packet from host");
                let packet = Packet::from_bytes(buffer);
                let cid = packet.cid();
                // It can be cancelled already, if it came while another request was handled.
                let is_cancelled = waiting.iter().any(|packet| cancels(packet, cid));
                hooks.cancelled.store(is_cancelled, Ordering::Relaxed);

                // Keepalives tell the host that a slow request (user verification prompt,
                // storage write, Git sync) is still being processed; without them Firefox
                // gives up on the request after about two seconds.
                let processed = ctaphid.process_packet_with_keepalive(packet, |keepalive| {
                    take_waiting(&mut endpoint, cid, &hooks.cancelled, &mut waiting);
                    endpoint
                        .write_packet(keepalive.as_bytes())
                        .inspect_err(|e| {
                            warn!("Worker failed to write keepalive packet: {}", e);
                        })
                });

                match processed {
                    Ok(response_packets) => {
                        let batch_len = response_packets.len();
                        if batch_len == 0 {
                            debug!("Worker no response packets to send");
                            continue;
                        }

                        debug!("Worker sending {} response packets", batch_len);
                        for response_packet in &response_packets {
                            if let Err(e) = endpoint.write_packet(response_packet.as_bytes()) {
                                error!("Worker failed to write response packet: {}", e);
                                if draining {
                                    break 'outer;
                                }
                                return Err(e);
                            }
                        }

                        debug!("Worker response sent successfully");
                        if let Some(ref mut cb) = hooks.on_response_sent {
                            cb();
                        }
                    }
                    Err(e) => {
                        error!("Worker CTAP HID processing failed: {:?}", e);
                        if draining {
                            break;
                        }
                    }
                }
            }
            Ok(None) => {
                if draining {
                    info!("Worker drain complete");
                    break;
                }
                std::thread::sleep(config.poll_interval);
            }
            Err(e) => {
                if draining {
                    info!("Worker drain ended on read error: {}", e);
                    break;
                }
                error!("Worker read error: {}", e);
                return Err(e);
            }
        }
    }

    cache_cleanup();
    info!("Worker stopped gracefully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use soft_fido2_transport::{Cmd, KeepaliveStatus, Message};

    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct FakeEndpoint {
        inner: Arc<FakeEndpointInner>,
    }

    struct FakeEndpointInner {
        inbound: Mutex<VecDeque<[u8; 64]>>,
        outbound: Mutex<Vec<[u8; 64]>>,
        read_errors: Mutex<VecDeque<WorkerError>>,
        write_errors: Mutex<VecDeque<WorkerError>>,
    }

    impl FakeEndpoint {
        fn new() -> Self {
            Self {
                inner: Arc::new(FakeEndpointInner {
                    inbound: Mutex::new(VecDeque::new()),
                    outbound: Mutex::new(Vec::new()),
                    read_errors: Mutex::new(VecDeque::new()),
                    write_errors: Mutex::new(VecDeque::new()),
                }),
            }
        }

        fn push_packet(&self, packet: &Packet) {
            self.inner
                .inbound
                .lock()
                .unwrap()
                .push_back(*packet.as_bytes());
        }

        fn outbound_packets(&self) -> Vec<[u8; 64]> {
            self.inner.outbound.lock().unwrap().clone()
        }

        fn push_read_error(&self, err: WorkerError) {
            self.inner.read_errors.lock().unwrap().push_back(err);
        }
    }

    impl HidEndpoint for FakeEndpoint {
        fn read_packet(&mut self, buffer: &mut [u8; 64]) -> Result<Option<usize>, WorkerError> {
            {
                let mut errors = self.inner.read_errors.lock().unwrap();
                if let Some(err) = errors.pop_front() {
                    return Err(err);
                }
            }

            let maybe = self.inner.inbound.lock().unwrap().pop_front();

            match maybe {
                Some(pkt) => {
                    buffer.copy_from_slice(&pkt);
                    Ok(Some(64))
                }
                None => Ok(None),
            }
        }

        fn write_packet(&mut self, data: &[u8; 64]) -> Result<(), WorkerError> {
            {
                let mut errors = self.inner.write_errors.lock().unwrap();
                if let Some(err) = errors.pop_front() {
                    return Err(err);
                }
            }
            self.inner.outbound.lock().unwrap().push(*data);
            Ok(())
        }
    }

    #[derive(Clone)]
    struct FakeHandler {
        inner: Arc<FakeHandlerInner>,
    }

    struct FakeHandlerInner {
        commands: Mutex<Vec<(Cmd, Vec<u8>)>>,
        responses: Mutex<VecDeque<Vec<u8>>>,
    }

    impl FakeHandler {
        fn new() -> Self {
            Self {
                inner: Arc::new(FakeHandlerInner {
                    commands: Mutex::new(Vec::new()),
                    responses: Mutex::new(VecDeque::new()),
                }),
            }
        }

        fn enqueue_response(&self, data: Vec<u8>) {
            self.inner.responses.lock().unwrap().push_back(data);
        }

        fn received_commands(&self) -> Vec<(Cmd, Vec<u8>)> {
            self.inner.commands.lock().unwrap().clone()
        }
    }

    impl CommandHandler for FakeHandler {
        fn handle_command(
            &mut self,
            cmd: Cmd,
            data: &[u8],
        ) -> soft_fido2_transport::Result<Vec<u8>> {
            self.inner
                .commands
                .lock()
                .unwrap()
                .push((cmd, data.to_vec()));

            let response = self
                .inner
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_default();
            Ok(response)
        }
    }

    fn make_cbor_packet(cid: u32, data: &[u8]) -> Packet {
        let msg = Message::new(cid, Cmd::Cbor, data.to_vec(), None);
        let packets = msg.to_packets().unwrap();
        packets.into_iter().next().unwrap()
    }

    fn extract_response_message(packets: &[[u8; 64]]) -> Option<Message> {
        let owned: Vec<Packet> = packets.iter().map(|p| Packet::from_bytes(*p)).collect();
        Message::from_packets(&owned, None).ok()
    }

    #[test]
    fn test_routing_delivers_to_injected_handler() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();
        let handler_ref = handler.clone();

        let payload = vec![0xA1, 0x01, 0x02];
        handler.enqueue_response(vec![0x00]);

        let packet = make_cbor_packet(0x12345678, &payload);
        endpoint.push_packet(&packet);

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint.clone(),
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let outcome = handle.join();

        assert!(matches!(outcome, WorkerOutcome::Clean));

        let cmds = handler_ref.received_commands();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].0, Cmd::Cbor);
        assert_eq!(cmds[0].1, payload);
    }

    #[test]
    fn test_cancellation_stops_worker() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel.clone(),
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(20));

        handle.cancel();
        assert!(cancel.load(Ordering::Relaxed));

        let outcome = handle.join();
        assert!(matches!(outcome, WorkerOutcome::Clean));
    }

    #[test]
    fn test_daemon_shutdown_via_shared_cancel() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let daemon_cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            daemon_cancel.clone(),
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(20));
        daemon_cancel.store(true, Ordering::Relaxed);

        let outcome = handle.join();
        assert!(matches!(outcome, WorkerOutcome::Clean));
    }

    #[test]
    fn test_error_isolation_on_handler_error() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        handler.enqueue_response(vec![0x00]);

        let packet = make_cbor_packet(0xAABBCCDD, &[0x01, 0x02]);
        endpoint.push_packet(&packet);

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let outcome = handle.join();

        assert!(matches!(outcome, WorkerOutcome::Clean));
    }

    #[test]
    fn test_error_isolation_on_read_error() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        endpoint.push_read_error(WorkerError::Read("device disconnected".into()));

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        let outcome = handle.join();
        match outcome {
            WorkerOutcome::Error(WorkerError::Read(msg)) => {
                assert!(msg.contains("device disconnected"));
            }
            _other => panic!("expected Error(Read), got other outcome"),
        }
    }

    #[test]
    fn test_response_completion() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let response_data = vec![0xBE, 0xEF];
        handler.enqueue_response(response_data.clone());

        let packet = make_cbor_packet(0x99999999, &[0xDE, 0xAD]);
        endpoint.push_packet(&packet);

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint.clone(),
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let _ = handle.join();

        let outbound = endpoint.outbound_packets();
        assert!(
            !outbound.is_empty(),
            "expected at least one response packet"
        );

        let msg = extract_response_message(&outbound);
        assert!(
            msg.is_some(),
            "response packets should form a valid message"
        );
        let msg = msg.unwrap();
        assert_eq!(msg.cmd, Cmd::Cbor);
        assert_eq!(msg.data, response_data);
    }

    #[test]
    fn test_drain_before_destroy() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();
        let handler_ref = handler.clone();

        for i in 0u8..3 {
            handler.enqueue_response(vec![i]);
            let pkt = make_cbor_packet(0x11111111, &[i]);
            endpoint.push_packet(&pkt);
        }

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let outcome = handle.join();

        assert!(matches!(outcome, WorkerOutcome::Clean));

        let cmds = handler_ref.received_commands();
        assert_eq!(cmds.len(), 3, "all queued packets should be drained");
    }

    #[test]
    fn test_cache_cleanup_called_periodically() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let cleanup_count = Arc::new(Mutex::new(0u32));
        let cleanup_count_clone = cleanup_count.clone();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_millis(10),
            },
            cancel,
            Box::new(move || {
                *cleanup_count_clone.lock().unwrap() += 1;
            }),
        );

        let start = Instant::now();
        while *cleanup_count.lock().unwrap() < 2 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "cache cleanup should have been called multiple times"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        handle.cancel();
        let _ = handle.join();
    }

    #[test]
    fn test_thread_join_outcome_clean() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(10));
        handle.cancel();

        assert!(matches!(handle.join(), WorkerOutcome::Clean));
    }

    #[test]
    fn test_thread_join_outcome_error() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        endpoint.push_read_error(WorkerError::Read("fatal".into()));

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        assert!(matches!(handle.join(), WorkerOutcome::Error(_)));
    }

    #[test]
    fn test_multiple_packets_routed_sequentially() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();
        let handler_ref = handler.clone();

        let payloads: Vec<Vec<u8>> = (0..5).map(|i| vec![i as u8]).collect();
        for p in &payloads {
            handler.enqueue_response(p.clone());
        }
        for (i, p) in payloads.iter().enumerate() {
            let pkt = make_cbor_packet(0xAAAA0000 + i as u32, p);
            endpoint.push_packet(&pkt);
        }

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint.clone(),
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(100));
        handle.cancel();
        let _ = handle.join();

        let outbound = endpoint.outbound_packets();
        assert!(outbound.len() >= payloads.len());

        let cmds = handler_ref.received_commands();
        assert_eq!(cmds.len(), payloads.len());
        for (i, (cmd, data)) in cmds.iter().enumerate() {
            assert_eq!(*cmd, Cmd::Cbor);
            assert_eq!(*data, payloads[i]);
        }
    }

    #[test]
    fn test_drop_handle_triggers_cancel_and_join() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_check = cancel.clone();

        {
            let _handle = spawn(
                endpoint,
                CtapHidHandler::new(handler),
                WorkerConfig {
                    poll_interval: Duration::from_millis(1),
                    cache_cleanup_interval: Duration::from_secs(3600),
                },
                cancel,
                Box::new(|| {}),
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(cancel_check.load(Ordering::Relaxed));
    }

    #[test]
    fn test_write_error_isolation_during_drain() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        handler.enqueue_response(vec![0x01]);

        let packet = make_cbor_packet(0xBBBBBBBB, &[0x42]);
        endpoint.push_packet(&packet);

        {
            let mut errors = endpoint.inner.write_errors.lock().unwrap();
            errors.push_back(WorkerError::Write("write failed".into()));
        }

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        let outcome = handle.join();
        match outcome {
            WorkerOutcome::Error(WorkerError::Write(msg)) => {
                assert!(msg.contains("write failed"));
            }
            _other => panic!("expected Error(Write), got other outcome"),
        }
    }

    #[test]
    fn test_hook_called_exactly_once_for_multi_packet_batch() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let large_response = vec![0xAA; 120];
        handler.enqueue_response(large_response);

        let packet = make_cbor_packet(0x12345678, &[0x01]);
        endpoint.push_packet(&packet);

        let hook_count = Arc::new(Mutex::new(0u32));
        let hook_count_clone = hook_count.clone();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn_with_hooks(
            endpoint.clone(),
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
            WorkerHooks {
                on_response_sent: Some(Box::new(move || {
                    *hook_count_clone.lock().unwrap() += 1;
                })),
                ..WorkerHooks::noop()
            },
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let _ = handle.join();

        let outbound = endpoint.outbound_packets();
        assert!(
            outbound.len() > 1,
            "expected multi-packet response, got {} packets",
            outbound.len()
        );

        let count = *hook_count.lock().unwrap();
        assert_eq!(count, 1, "hook should be called exactly once");
    }

    #[test]
    fn test_hook_not_called_on_partial_write() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        let large_response = vec![0xBB; 120];
        handler.enqueue_response(large_response);

        let packet = make_cbor_packet(0xAABBCCDD, &[0x02]);
        endpoint.push_packet(&packet);

        {
            let mut errors = endpoint.inner.write_errors.lock().unwrap();
            errors.push_back(WorkerError::Write("write failed mid-batch".into()));
        }

        let hook_count = Arc::new(Mutex::new(0u32));
        let hook_count_clone = hook_count.clone();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn_with_hooks(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
            WorkerHooks {
                on_response_sent: Some(Box::new(move || {
                    *hook_count_clone.lock().unwrap() += 1;
                })),
                ..WorkerHooks::noop()
            },
        );

        let outcome = handle.join();
        assert!(matches!(outcome, WorkerOutcome::Error(_)));

        let count = *hook_count.lock().unwrap();
        assert_eq!(count, 0, "hook should not be called on partial write");
    }

    #[test]
    fn test_hook_called_on_handler_error_response() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        handler.enqueue_response(vec![0x00]);

        let packet = make_cbor_packet(0x99999999, &[0x03]);
        endpoint.push_packet(&packet);

        let hook_count = Arc::new(Mutex::new(0u32));
        let hook_count_clone = hook_count.clone();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn_with_hooks(
            endpoint.clone(),
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
            WorkerHooks {
                on_response_sent: Some(Box::new(move || {
                    *hook_count_clone.lock().unwrap() += 1;
                })),
                ..WorkerHooks::noop()
            },
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let _ = handle.join();

        let outbound = endpoint.outbound_packets();
        assert!(!outbound.is_empty(), "expected response packet");

        let count = *hook_count.lock().unwrap();
        assert_eq!(
            count, 1,
            "hook should be called after successful write of error response"
        );
    }

    #[test]
    fn test_drain_after_hook_callback() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        handler.enqueue_response(vec![0x01]);
        handler.enqueue_response(vec![0x02]);

        let pkt1 = make_cbor_packet(0x11111111, &[0x10]);
        let pkt2 = make_cbor_packet(0x22222222, &[0x20]);
        endpoint.push_packet(&pkt1);
        endpoint.push_packet(&pkt2);

        let hook_count = Arc::new(Mutex::new(0u32));
        let hook_count_clone = hook_count.clone();

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn_with_hooks(
            endpoint,
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel.clone(),
            Box::new(|| {}),
            WorkerHooks {
                on_response_sent: Some(Box::new(move || {
                    *hook_count_clone.lock().unwrap() += 1;
                })),
                ..WorkerHooks::noop()
            },
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let outcome = handle.join();

        assert!(matches!(outcome, WorkerOutcome::Clean));

        let count = *hook_count.lock().unwrap();
        assert_eq!(count, 2, "hook should be called for each successful batch");
    }

    #[test]
    fn test_spawn_without_hooks_works() {
        let endpoint = FakeEndpoint::new();
        let handler = FakeHandler::new();

        handler.enqueue_response(vec![0x55]);

        let packet = make_cbor_packet(0xAAAAAAAA, &[0x04]);
        endpoint.push_packet(&packet);

        let cancel = Arc::new(AtomicBool::new(false));

        let handle = spawn(
            endpoint.clone(),
            CtapHidHandler::new(handler),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            cancel,
            Box::new(|| {}),
        );

        std::thread::sleep(Duration::from_millis(50));
        handle.cancel();
        let outcome = handle.join();

        assert!(matches!(outcome, WorkerOutcome::Clean));

        let outbound = endpoint.outbound_packets();
        assert!(!outbound.is_empty(), "expected response packet");
    }

    /// Answers every command after `delay`, like a request waiting on user verification.
    struct SlowHandler {
        delay: Duration,
        response: Vec<u8>,
    }

    impl CommandHandler for SlowHandler {
        fn handle_command(
            &mut self,
            _cmd: Cmd,
            _data: &[u8],
        ) -> soft_fido2_transport::Result<Vec<u8>> {
            std::thread::sleep(self.delay);
            Ok(self.response.clone())
        }
    }

    fn is_keepalive(packet: &[u8; 64]) -> bool {
        Packet::from_bytes(*packet).cmd() == Some(Cmd::Keepalive)
    }

    fn run_slow_request(delay: Duration) -> Vec<[u8; 64]> {
        let endpoint = FakeEndpoint::new();
        endpoint.push_packet(&make_cbor_packet(0x0BADCAFE, &[0x01]));
        let handler = SlowHandler {
            delay,
            response: vec![0x00, 0xA0],
        };
        let handle = spawn(
            endpoint.clone(),
            CtapHidHandler::new(handler).with_keepalive_interval(Duration::from_millis(20)),
            WorkerConfig {
                poll_interval: Duration::from_millis(1),
                cache_cleanup_interval: Duration::from_secs(3600),
            },
            Arc::new(AtomicBool::new(false)),
            Box::new(|| {}),
        );
        std::thread::sleep(delay + Duration::from_millis(150));
        handle.cancel();
        assert!(matches!(handle.join(), WorkerOutcome::Clean));
        endpoint.outbound_packets()
    }

    #[test]
    fn slow_request_sends_keepalives_on_its_channel_before_the_response() {
        let outbound = run_slow_request(Duration::from_millis(200));

        let keepalives: Vec<_> = outbound.iter().filter(|p| is_keepalive(p)).collect();
        assert!(
            keepalives.len() >= 3,
            "expected keepalives during a 200 ms request, got {}",
            keepalives.len()
        );
        for keepalive in &keepalives {
            assert_eq!(
                Packet::from_bytes(**keepalive),
                Packet::new_keepalive(0x0BADCAFE, KeepaliveStatus::Processing)
            );
        }

        let first_response = outbound
            .iter()
            .position(|p| !is_keepalive(p))
            .expect("a response follows the keepalives");
        assert!(
            outbound[first_response..].iter().all(|p| !is_keepalive(p)),
            "no keepalive may follow the response"
        );
        let msg = extract_response_message(&outbound[first_response..]).expect("response");
        assert_eq!(msg.cmd, Cmd::Cbor);
        assert_eq!(msg.data, vec![0x00, 0xA0]);
    }

    /// Handles requests until they are cancelled, for two seconds at most.
    struct Cancellable {
        cancelled: Arc<AtomicBool>,
        seen: Arc<Mutex<Vec<(u8, bool)>>>,
    }

    impl CommandHandler for Cancellable {
        fn handle_command(&mut self, _: Cmd, data: &[u8]) -> soft_fido2_transport::Result<Vec<u8>> {
            let start = Instant::now();
            let cancelled = || self.cancelled.load(Ordering::Relaxed);
            // The second request is not cancelled, and has nothing to wait for.
            while data[0] == 1 && !cancelled() && start.elapsed() < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.seen.lock().unwrap().push((data[0], cancelled()));
            Ok(vec![data[0]])
        }
    }

    #[test]
    fn a_cancel_reaches_the_request_that_is_handled() {
        const CID: u32 = 0x0BADCAFE;
        const OTHER: u32 = CID + 1;
        let request = |cid: u32, data: u8| make_cbor_packet(cid, &[data]);
        let ends = |cid: u32, cmd: Cmd| {
            let message = Message::new(cid, cmd, vec![0; 8], None);
            message.to_packets().unwrap().remove(0)
        };
        let cancel = |cid: u32| ends(cid, Cmd::Cancel);
        for (packets, expected) in [
            // What came meanwhile is handled after it.
            (
                vec![request(CID, 1), cancel(CID), request(CID, 2)],
                [(1, true), (2, false)],
            ),
            (
                vec![request(CID, 1), ends(CID, Cmd::Init), request(CID, 2)],
                [(1, true), (2, false)],
            ),
            (
                vec![request(CID, 1), cancel(OTHER), request(CID, 2)],
                [(1, false), (2, false)],
            ),
            // Cancelled before its turn.
            (
                vec![request(CID, 1), request(OTHER, 2), cancel(OTHER)],
                [(1, false), (2, true)],
            ),
            (
                vec![request(CID, 1), cancel(CID), request(CID, 1), cancel(CID)],
                [(1, true), (1, true)],
            ),
        ] {
            let endpoint = FakeEndpoint::new();
            for packet in &packets {
                endpoint.push_packet(packet);
            }
            let hooks = WorkerHooks::noop();
            let seen = Arc::<Mutex<Vec<(u8, bool)>>>::default();
            let handler = Cancellable {
                cancelled: Arc::clone(&hooks.cancelled),
                seen: Arc::clone(&seen),
            };
            let handle = spawn_with_hooks(
                endpoint.clone(),
                CtapHidHandler::new(handler).with_keepalive_interval(Duration::from_millis(20)),
                WorkerConfig::default(),
                Arc::default(),
                Box::new(|| {}),
                hooks,
            );
            let start = Instant::now();
            while seen.lock().unwrap().len() < 2 && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
            handle.cancel();
            assert!(matches!(handle.join(), WorkerOutcome::Clean));
            assert_eq!(*seen.lock().unwrap(), expected);
        }
    }

    #[test]
    fn fast_request_sends_no_keepalive() {
        let outbound = run_slow_request(Duration::ZERO);
        assert!(!outbound.is_empty());
        assert!(outbound.iter().all(|p| !is_keepalive(p)), "{outbound:?}");
    }
}
