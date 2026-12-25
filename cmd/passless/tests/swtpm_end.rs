//! The software TPMs of the tests leave nothing behind, whatever happens to the test.

#![cfg(feature = "tpm")]

mod swtpm;

use swtpm::Swtpm;

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tss_esapi::Context;

const WAIT: &str = "WAIT_TO_BE_KILLED";

fn answers(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

#[test]
fn it_ends_with_the_test() {
    for _ in 0..20 {
        let swtpm = Swtpm::new();
        let port = swtpm.port;
        // The connection ends just before swtpm does.
        drop(Context::new(swtpm.tcti().parse().unwrap()).unwrap());
        drop(swtpm);
        assert!(!answers(port));
    }
}

#[test]
#[ignore = "started by another test"]
fn wait_to_be_killed() {
    if std::env::var_os(WAIT).is_none() {
        return;
    }
    let swtpm = Swtpm::new();
    println!("port {}.", swtpm.port);
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn it_ends_when_the_test_is_killed() {
    let mut test = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "wait_to_be_killed", "--ignored", "--nocapture"])
        .env(WAIT, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(test.stdout.take().unwrap()).lines();
    let port = lines.map_while(Result::ok).find_map(|line| {
        let (_, port) = line.split_once("port ")?;
        port.strip_suffix('.')?.parse().ok()
    });
    let port = port.expect("the port");
    assert!(answers(port));
    test.kill().unwrap();
    test.wait().unwrap();
    let killed = Instant::now();
    while answers(port) {
        assert!(killed.elapsed() < Duration::from_secs(10), "it still runs");
        std::thread::sleep(Duration::from_millis(20));
    }
}
