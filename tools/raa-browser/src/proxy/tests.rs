//! The proxy with a network that the test makes up: every name and address leads to a server of the test, which
//! writes down what the proxy connected to.

use super::*;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

/// What the resolver says, one after the other. The last answer stays.
type Answers = Vec<(Duration, Result<Vec<&'static str>, Refusal>)>;

#[derive(Default)]
struct Net {
    names: Mutex<HashMap<&'static str, Answers>>,
    own: Vec<&'static str>,
    own_unknown: bool,
    /// Addresses that never answer.
    silent: Vec<&'static str>,
    /// Addresses that say no.
    closed: Vec<&'static str>,
    /// Where all others lead.
    server: Option<SocketAddr>,
    connected: Mutex<Vec<SocketAddr>>,
    looking_up: AtomicUsize,
    most_lookups: AtomicUsize,
}

impl Net {
    fn name(self, name: &'static str, answers: Answers) -> Self {
        self.names.lock().unwrap().insert(name, answers);
        self
    }

    fn connected(&self) -> Vec<String> {
        let connected = self.connected.lock().unwrap();
        connected.iter().map(SocketAddr::to_string).collect()
    }
}

fn now(addresses: &[&'static str]) -> Answers {
    vec![(Duration::ZERO, Ok(addresses.to_vec()))]
}

impl Outside for Arc<Net> {
    fn look_up(&self, name: &str) -> Result<Vec<IpAddr>, Refusal> {
        let running = self.looking_up.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_lookups.fetch_max(running, Ordering::SeqCst);
        let (after, answer) = {
            let mut names = self.names.lock().unwrap();
            match names.get_mut(name) {
                Some(answers) if answers.len() > 1 => answers.remove(0),
                Some(answers) => answers[0].clone(),
                None => (Duration::ZERO, Err(Refusal::NoName)),
            }
        };
        std::thread::sleep(after);
        self.looking_up.fetch_sub(1, Ordering::SeqCst);
        Ok(answer?.iter().map(|ip| ip.parse().unwrap()).collect())
    }

    fn own_addresses(&self) -> io::Result<Vec<IpAddr>> {
        if self.own_unknown {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(self.own.iter().map(|ip| ip.parse().unwrap()).collect())
    }

    async fn connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.connected.lock().unwrap().push(address);
        let ip = address.ip().to_string();
        if self.silent.contains(&ip.as_str()) {
            std::future::pending::<()>().await;
        }
        if self.closed.contains(&ip.as_str()) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        TcpStream::connect(self.server.unwrap()).await
    }
}

fn limits() -> Limits {
    Limits {
        connections: 64,
        new_connections: 1000,
        next_connection: Duration::from_millis(1),
        lookups: 4,
        greeting: Duration::from_millis(500),
        lookup: Duration::from_millis(600),
        ask_again: Duration::from_millis(200),
        connect: Duration::from_millis(600),
        next_address: Duration::from_millis(50),
        finish: Duration::from_millis(300),
        quiet: Duration::from_secs(60),
    }
}

struct Setup {
    proxy: SocketAddr,
    net: Arc<Net>,
    /// The connections that reached the server.
    arrived: mpsc::UnboundedReceiver<TcpStream>,
}

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

async fn start(net: Net, network: Network, limits: Limits) -> Setup {
    let (server, address) = listen().await;
    let (sender, arrived) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((connection, _)) = server.accept().await {
            if sender.send(connection).is_err() {
                return;
            }
        }
    });
    let net = Arc::new(Net {
        server: Some(address),
        ..net
    });
    let (listener, proxy) = listen().await;
    let rules = network.rules().unwrap();
    tokio::spawn(Arc::new(Proxy::new(rules, net.clone(), limits)).serve(listener));
    Setup {
        proxy,
        net,
        arrived,
    }
}

fn network(allow_private: &[&str], blocked: &[&str]) -> Network {
    let own = |texts: &[&str]| texts.iter().map(|text| text.to_string()).collect();
    Network {
        allow_private: own(allow_private),
        blocked_networks: own(blocked),
    }
}

/// A request for `host`, an address or a name, at port 443.
fn request(host: &str) -> Vec<u8> {
    let mut bytes = vec![5, 1, 0, 5, 1, 0];
    match host.parse() {
        Ok(IpAddr::V4(ip)) => {
            bytes.push(1);
            bytes.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            bytes.push(4);
            bytes.extend(ip.octets());
        }
        Err(_) => {
            bytes.extend([3, host.len() as u8]);
            bytes.extend(host.as_bytes());
        }
    }
    bytes.extend(443u16.to_be_bytes());
    bytes
}

impl Setup {
    /// Ask for `host`. The code of the answer, and the connection.
    async fn ask(&self, host: &str) -> (u8, TcpStream) {
        let mut client = TcpStream::connect(self.proxy).await.unwrap();
        client.write_all(&request(host)).await.unwrap();
        let mut answer = [0; 12];
        let heard = timeout(Duration::from_secs(10), client.read_exact(&mut answer));
        heard.await.expect(host).unwrap();
        assert_eq!(answer[..3], [5, 0, 5], "{host}");
        // Nothing about the proxy itself.
        assert_eq!(answer[4..], [0, 1, 0, 0, 0, 0, 0, 0], "{host}");
        (answer[3], client)
    }

    async fn code(&self, host: &str) -> u8 {
        self.ask(host).await.0
    }
}

const DONE: u8 = 0;
const UNREACHABLE: u8 = 4;
const CLOSED: u8 = 5;

#[tokio::test]
async fn everything_passes_in_both_directions() {
    let net = Net::default().name("site.example", now(&["8.8.8.8"]));
    let mut setup = start(net, Network::default(), limits()).await;
    let (code, mut client) = setup.ask("site.example").await;
    assert_eq!(code, DONE);
    let mut server = setup.arrived.recv().await.unwrap();
    assert_eq!(setup.net.connected(), ["8.8.8.8:443"]);

    let sent: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    for (from, to) in [(&mut client, &mut server)] {
        let mut received = vec![0; sent.len()];
        let (_, _) = tokio::join!(async { from.write_all(&sent).await.unwrap() }, async {
            to.read_exact(&mut received).await.unwrap()
        });
        assert!(received == sent);
        let (_, _) = tokio::join!(async { to.write_all(&sent).await.unwrap() }, async {
            from.read_exact(&mut received).await.unwrap()
        });
        assert!(received == sent);
    }
    // The server is done and the browser is not.
    server.shutdown().await.unwrap();
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    client.write_all(b"more").await.unwrap();
    drop(client);
    let mut rest = Vec::new();
    server.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"more");
}

#[tokio::test]
async fn private_addresses_are_refused_and_never_connected() {
    let net = Net {
        own: vec!["203.0.113.9", "2001:db8::9"],
        ..Net::default()
    }
    .name("private.example", now(&["10.1.2.3"]))
    .name("one-of-two.example", now(&["8.8.8.8", "192.168.0.1"]))
    .name("metadata.example", now(&["169.254.169.254"]))
    .name("localhost", now(&["127.0.0.1", "::1"]))
    .name("mapped.example", now(&["::ffff:10.0.0.1"]))
    .name("own.example", now(&["203.0.113.9"]))
    .name("cluster.example", now(&["198.51.100.4"]));
    let network = network(&[], &["198.51.100.0/24", "2001:db8:5::/48"]);
    let setup = start(net, network, limits()).await;
    for host in [
        "private.example",
        "one-of-two.example",
        "metadata.example",
        "localhost",
        "mapped.example",
        "own.example",
        "cluster.example",
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "203.0.113.9",
        "198.51.100.4",
        "::1",
        "::",
        "fd00::1",
        "fe80::1",
        "2001:db8::9",
        "2001:db8:5::1",
        "::ffff:127.0.0.1",
        "::ffff:203.0.113.9",
        "64:ff9b::203.0.113.9",
        "64:ff9b::a00:1",
        "2002:a00:1::",
    ] {
        assert_eq!(setup.code(host).await, UNREACHABLE, "{host}");
    }
    assert!(setup.net.connected().is_empty());
}

#[tokio::test]
async fn the_operator_opens_private_sites_but_never_the_slot_itself() {
    let net = Net {
        own: vec!["10.0.0.9"],
        ..Net::default()
    }
    .name("wiki.corp.example", now(&["10.9.0.1"]))
    .name("WIKI.corp.example.", now(&["10.9.0.2"]))
    .name("other.example", now(&["10.9.0.1"]))
    .name("own.wiki.corp.example", now(&["10.0.0.9"]))
    .name("local.wiki.corp.example", now(&["127.0.0.1"]));
    let network = network(&["wiki.corp.example", "10.0.0.0/16"], &[]);
    let setup = start(net, network, limits()).await;
    for (host, code) in [
        ("wiki.corp.example", DONE),
        ("WIKI.corp.example.", DONE),
        ("other.example", UNREACHABLE),
        ("10.0.5.5", DONE),
        ("10.0.0.9", UNREACHABLE),
        ("::ffff:10.0.0.9", UNREACHABLE),
        ("own.wiki.corp.example", UNREACHABLE),
        ("local.wiki.corp.example", UNREACHABLE),
        ("10.9.0.1", UNREACHABLE),
    ] {
        assert_eq!(setup.code(host).await, code, "{host}");
    }
    let connected = ["10.9.0.1:443", "10.9.0.2:443", "10.0.5.5:443"];
    assert_eq!(setup.net.connected(), connected);
}

#[tokio::test]
async fn without_the_slots_own_addresses_nothing_opens() {
    let net = Net {
        own_unknown: true,
        ..Net::default()
    };
    let setup = start(net, Network::default(), limits()).await;
    assert_eq!(setup.code("8.8.8.8").await, UNREACHABLE);
    assert!(setup.net.connected().is_empty());
}

#[tokio::test]
async fn it_connects_to_the_address_that_it_checked() {
    // The name changes with every question.
    let answers = vec![
        (Duration::ZERO, Ok(vec!["8.8.8.8"])),
        (Duration::ZERO, Ok(vec!["10.0.0.1"])),
        (Duration::ZERO, Ok(vec!["1.1.1.1"])),
    ];
    let net = Net::default().name("rebind.example", answers);
    let setup = start(net, Network::default(), limits()).await;
    assert_eq!(setup.code("rebind.example").await, DONE);
    assert_eq!(setup.code("rebind.example").await, UNREACHABLE);
    assert_eq!(setup.code("rebind.example").await, DONE);
    assert_eq!(setup.net.connected(), ["8.8.8.8:443", "1.1.1.1:443"]);
}

#[tokio::test]
async fn no_answer_of_dns_is_no_connection() {
    let slow = Duration::from_secs(1);
    let net = Net::default()
        .name(
            "broken.example",
            vec![(Duration::ZERO, Err(Refusal::NoAnswer))],
        )
        .name("empty.example", now(&[]))
        .name("late.example", vec![(slow, Ok(vec!["8.8.8.8"]))])
        .name(
            "second-try.example",
            vec![
                (slow, Ok(vec!["8.8.4.4"])),
                (Duration::ZERO, Ok(vec!["8.8.8.8"])),
            ],
        );
    let setup = start(net, Network::default(), limits()).await;
    for host in [
        "unknown.example",
        "broken.example",
        "empty.example",
        "late.example",
    ] {
        assert_eq!(setup.code(host).await, UNREACHABLE, "{host}");
    }
    assert!(setup.net.connected().is_empty());
    assert_eq!(setup.code("second-try.example").await, DONE);
    assert_eq!(setup.net.connected(), ["8.8.8.8:443"]);
}

#[tokio::test]
async fn an_address_that_does_not_answer_does_not_hold_up_the_next() {
    let net = Net {
        silent: vec!["2001:4860::1", "9.9.9.9"],
        closed: vec!["1.1.1.1"],
        ..Net::default()
    }
    .name("site.example", now(&["2001:4860::1", "1.1.1.1", "8.8.8.8"]))
    .name("silent.example", now(&["2001:4860::1", "9.9.9.9"]));
    let setup = start(net, Network::default(), limits()).await;
    assert_eq!(setup.code("site.example").await, DONE);
    let tried = ["[2001:4860::1]:443", "1.1.1.1:443", "8.8.8.8:443"];
    assert_eq!(setup.net.connected(), tried);
    assert_eq!(setup.code("silent.example").await, UNREACHABLE);
    assert_eq!(setup.code("1.1.1.1").await, CLOSED);
}

#[tokio::test]
async fn whatever_is_no_request_ends_the_connection() {
    let setup = start(Net::default(), Network::default(), limits()).await;
    let hello = [5, 1, 0].as_slice();
    let with = |request: &[u8]| [hello, request].concat();
    let long = [&[5, 1, 0, 3, 255][..], &[b'a'; 255], &[1, 187]].concat();
    for (what, sent, answer) in [
        ("HTTP", b"GET / HTTP/1.1\r\n\r\n".to_vec(), vec![]),
        ("SOCKS4", vec![4, 1, 1, 187, 8, 8, 8, 8, 0], vec![]),
        ("only with a password", vec![5, 1, 2], vec![5, 0xff]),
        ("no method", vec![5, 0], vec![5, 0xff]),
        (
            "BIND",
            with(&[5, 2, 0, 1, 8, 8, 8, 8, 1, 187]),
            vec![5, 0, 5, 7],
        ),
        (
            "UDP",
            with(&[5, 3, 0, 1, 8, 8, 8, 8, 1, 187]),
            vec![5, 0, 5, 7],
        ),
        (
            "another version",
            with(&[4, 1, 0, 1, 8, 8, 8, 8, 1, 187]),
            vec![5, 0],
        ),
        (
            "another address",
            with(&[5, 1, 0, 2, 8, 8, 8, 8, 1, 187]),
            vec![5, 0, 5, 8],
        ),
        (
            "an empty name",
            with(&[5, 1, 0, 3, 0, 1, 187]),
            vec![5, 0, 5, 8],
        ),
        (
            "a zero byte",
            with(&[5, 1, 0, 3, 3, b'a', 0, b'b', 1, 187]),
            vec![5, 0, 5, 8],
        ),
        (
            "no ASCII",
            with(&[5, 1, 0, 3, 2, 0xc3, 0xa4, 1, 187]),
            vec![5, 0, 5, 8],
        ),
        (
            "a zone",
            with(b"\x05\x01\x00\x03\x0afe80::1%lo\x01\xbb"),
            vec![5, 0, 5, 8],
        ),
        ("a long name", with(&long), vec![5, 0, 5, 4]),
        ("a part of it", vec![5], vec![]),
        ("silence", vec![], vec![]),
    ] {
        let mut client = TcpStream::connect(setup.proxy).await.unwrap();
        client.write_all(&sent).await.unwrap();
        let mut heard = Vec::new();
        // The rest is not read, so the connection may end with an error.
        let _ = timeout(Duration::from_secs(5), client.read_to_end(&mut heard))
            .await
            .expect(what);
        assert!(heard.starts_with(&answer), "{what}: {heard:?}");
        assert_eq!(heard.is_empty(), answer.is_empty(), "{what}: {heard:?}");
        assert!(heard.len() <= 12, "{what}: {heard:?}");
    }
    assert!(setup.net.connected().is_empty());
}

#[tokio::test]
async fn connections_over_the_limit_wait() {
    let limits = Limits {
        connections: 2,
        ..limits()
    };
    let setup = start(Net::default(), Network::default(), limits).await;
    let (_, first) = setup.ask("8.8.8.8").await;
    let (_, _second) = setup.ask("8.8.8.8").await;
    let third = setup.ask("8.8.8.8");
    tokio::pin!(third);
    let early = timeout(Duration::from_millis(300), &mut third).await;
    assert!(early.is_err());
    drop(first);
    let (code, _) = timeout(Duration::from_secs(5), third).await.unwrap();
    assert_eq!(code, DONE);
}

#[tokio::test]
async fn new_connections_come_at_a_limited_rate() {
    let next = Duration::from_millis(500);
    let limits = Limits {
        new_connections: 3,
        next_connection: next,
        ..limits()
    };
    let setup = start(Net::default(), Network::default(), limits).await;
    let begin = Instant::now();
    for _ in 0..3 {
        assert_eq!(setup.code("8.8.8.8").await, DONE);
    }
    // All of them at once, though a busy computer may take its time.
    assert!(begin.elapsed() < 2 * next, "{:?}", begin.elapsed());
    for _ in 0..2 {
        assert_eq!(setup.code("8.8.8.8").await, DONE);
    }
    let least = 2 * next - Duration::from_millis(50);
    assert!(begin.elapsed() >= least, "{:?}", begin.elapsed());
}

#[tokio::test]
async fn a_server_that_does_not_close_keeps_no_place() {
    let limits = Limits {
        connections: 1,
        ..limits()
    };
    let mut setup = start(Net::default(), Network::default(), limits).await;
    let (_, client) = setup.ask("8.8.8.8").await;
    let _server = setup.arrived.recv().await.unwrap();
    drop(client);
    let next = timeout(Duration::from_secs(5), setup.code("8.8.8.8"));
    assert_eq!(next.await.unwrap(), DONE);
}

#[tokio::test]
async fn a_connection_that_broke_does_not_look_finished() {
    let mut setup = start(Net::default(), Network::default(), limits()).await;
    let (_, mut client) = setup.ask("8.8.8.8").await;
    let mut server = setup.arrived.recv().await.unwrap();
    server.write_all(b"half").await.unwrap();
    client.read_exact(&mut [0; 4]).await.unwrap();
    server.set_zero_linger().unwrap();
    drop(server);
    let error = client.read(&mut [0; 1]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn few_names_are_asked_for_at_once() {
    let slow = Duration::from_millis(100);
    let net = Net::default().name("slow.example", vec![(slow, Ok(vec!["8.8.8.8"]))]);
    let setup = Arc::new(start(net, Network::default(), limits()).await);
    let mut clients = JoinSet::new();
    for _ in 0..12 {
        let setup = setup.clone();
        clients.spawn(async move { setup.code("slow.example").await });
    }
    assert!(clients.join_all().await.iter().all(|code| *code == DONE));
    assert_eq!(
        setup.net.most_lookups.load(Ordering::SeqCst),
        limits().lookups
    );
}

#[tokio::test]
async fn the_log_counts_and_names_nothing() {
    let quiet = Duration::from_millis(100);
    let mut log = Log::default();
    assert_eq!(log.note(Refusal::Closed, quiet), None);
    assert_eq!(log.note(Refusal::NoName, quiet), None);
    let first = log.note(Refusal::Address, quiet).unwrap();
    assert!(
        first.contains("refused 1 connections to private"),
        "{first}"
    );
    assert!(first.contains("`allow_private`"), "{first}");
    assert_eq!(log.note(Refusal::Address, quiet), None);
    assert_eq!(log.note(Refusal::NoAnswer, quiet), None);
    sleep(2 * quiet).await;
    let second = log.note(Refusal::NoAnswer, quiet).unwrap();
    assert!(second.contains("refused 1 connections"), "{second}");
    assert!(second.contains("and 2 because DNS"), "{second}");
}

#[test]
fn the_system_resolver_and_its_own_addresses() {
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    // These spellings of an address are no question for DNS, and come out as what they are.
    for name in ["127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1"] {
        assert_eq!(Container.look_up(name), Ok(vec![ip("127.0.0.1")]), "{name}");
    }
    assert_eq!(Container.look_up("fd00::1"), Ok(vec![ip("fd00::1")]));
    assert!(
        Container
            .own_addresses()
            .unwrap()
            .contains(&ip("127.0.0.1"))
    );
}

/// Landlock and the filter hold for the thread that takes them on.
#[test]
fn the_proxy_reads_what_the_resolver_needs_and_no_file_of_the_session() {
    assert!(landlock::active().is_some(), "this kernel has no Landlock");
    let dir = tempfile::tempdir().unwrap();
    let cookies = dir.path().join("cookies");
    std::fs::write(&cookies, "secret").unwrap();
    let confined = std::thread::spawn(move || {
        confine().unwrap();
        std::fs::read("/etc/passwd").unwrap();
        assert_eq!(Container.look_up("127.0.0.1").unwrap().len(), 1);
        let refused = |result: io::Result<()>| {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EACCES));
        };
        refused(std::fs::read(&cookies).map(drop));
        refused(std::fs::write(&cookies, "x"));
        refused(std::fs::read_dir(cookies.parent().unwrap()).map(drop));
        refused(std::fs::remove_file(&cookies));
        refused(std::fs::write(cookies.with_file_name("new"), "x"));
        refused(std::fs::read("/proc/self/environ").map(drop));
        // The proxy's own filter: that of a session allows these.
        let pair = std::os::unix::net::UnixStream::pair().unwrap_err();
        assert_eq!(pair.raw_os_error(), Some(libc::EPERM));
    });
    confined.join().unwrap();
}
