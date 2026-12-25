//! `raa-gateway serve` with a certificate of its own (`tls_cert`, `tls_key`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

struct Ca {
    cert: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap().der().clone();
        let issuer = Issuer::new(params, key);
        Self { cert, issuer }
    }

    /// Put a new certificate into `dir` as the kubelet does it with a Secret: the files are links through `..data`,
    /// which is swapped.
    fn issue(&self, dir: &Path, version: &str) -> CertificateDer<'static> {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["gateway.test".to_string()]).unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        std::fs::create_dir(dir.join(version)).unwrap();
        std::fs::write(dir.join(version).join("tls.crt"), cert.pem()).unwrap();
        std::fs::write(dir.join(version).join("tls.key"), key.serialize_pem()).unwrap();
        symlink(version, dir.join("..new")).unwrap();
        std::fs::rename(dir.join("..new"), dir.join("..data")).unwrap();
        for name in ["tls.crt", "tls.key"] {
            let _ = symlink(Path::new("..data").join(name), dir.join(name));
        }
        cert.der().clone()
    }

    fn client(&self, version: &'static rustls::SupportedProtocolVersion) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }
}

type Stream = StreamOwned<ClientConnection, TcpStream>;

/// Up to the end of the handshake.
fn connect(address: SocketAddr, client: &Arc<ClientConfig>) -> std::io::Result<Stream> {
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let name = "gateway.test".try_into().unwrap();
    let mut tls = ClientConnection::new(client.clone(), name).unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp)?;
    }
    Ok(StreamOwned::new(tls, tcp))
}

fn ask(stream: &mut Stream, request: &str) -> String {
    let request = format!("{request} HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

fn shown(stream: &Stream) -> CertificateDer<'static> {
    stream.conn.peer_certificates().unwrap()[0].clone()
}

struct Gateway(std::process::Child);

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `serve` with `config`, and the address in the log.
fn start(config: &Path) -> (Gateway, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_raa-gateway"))
        .args(["serve", "--config"])
        .arg(config)
        .env("RUST_LOG", "info")
        .env("RUST_LOG_STYLE", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let gateway = Gateway(child);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    loop {
        let line = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("a `listening on` line within 20 s");
        if let Some((_, rest)) = line.split_once("listening on https://") {
            let address = rest.strip_suffix("/mcp").unwrap().parse().unwrap();
            return (gateway, address);
        }
    }
}

const CONFIG: &str = "tokens = \"tokens.toml\"\naudit_log = \"audit.jsonl\"\nlisten = \"127.0.0.1:0\"\n\
                      passless = \"/bin/false\"\ntls_cert = \"tls/tls.crt\"\n";

#[test]
fn clients_connect_over_https_and_see_a_renewed_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("tls");
    std::fs::create_dir(&files).unwrap();
    let ca = Ca::new();
    let first = ca.issue(&files, "1");
    let config = dir.path().join("gateway.toml");
    std::fs::write(&config, format!("{CONFIG}tls_key = \"tls/tls.key\"\n")).unwrap();
    let (mut gateway, address) = start(&config);

    let client = ca.client(&rustls::version::TLS13);
    for client in [&client, &ca.client(&rustls::version::TLS12)] {
        let mut stream = connect(address, client).unwrap();
        assert_eq!(shown(&stream), first);
        assert_eq!(stream.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        let answer = ask(&mut stream, "GET /healthz");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let answer = ask(&mut connect(address, client).unwrap(), "POST /mcp");
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
    }
    let stranger = Ca::new().client(&rustls::version::TLS13);
    assert!(connect(address, &stranger).is_err(), "another CA");

    let mut before = connect(address, &client).unwrap();
    let second = ca.issue(&files, "2");
    let changed = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let next = connect(address, &client).unwrap();
        if shown(&next) == second {
            break;
        }
        assert!(changed.elapsed() < Duration::from_secs(30), "not read");
        before = next;
    }
    assert_eq!(shown(&before), first);
    // One that was open goes on.
    let answer = ask(&mut before, "GET /healthz");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(gateway.0.try_wait().unwrap().is_none(), "no restart");
}

#[test]
fn a_certificate_needs_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.toml");
    let print = |text: &str| {
        std::fs::write(&config, text).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_raa-gateway"))
            .args(["serve", "--print-config", "--config"])
            .arg(&config)
            .output()
            .unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (text(output.stdout), text(output.stderr))
    };
    let (_, error) = print(CONFIG);
    assert!(error.contains("tls_cert and tls_key"), "{error}");
    let both = format!("{CONFIG}tls_key = \"tls/tls.key\"\n");
    let (_, error) = print(&both);
    assert!(error.contains("cannot read "), "{error}");
    std::fs::create_dir(dir.path().join("tls")).unwrap();
    Ca::new().issue(&dir.path().join("tls"), "1");
    let (printed, _) = print(&both);
    let printed: toml::Table = printed.parse().unwrap();
    let path = dir.path().join("tls/tls.key");
    assert_eq!(printed["tls_key"].as_str(), path.to_str());
}
