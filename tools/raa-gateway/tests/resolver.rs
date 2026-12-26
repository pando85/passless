//! How sites are checked with the system's resolver and a DNS server that does not answer everything. The test runs in
//! namespaces of its own, with other files in `/etc`: it needs `unshare`, `mount` and `ip`, and user namespaces.

use raa_gateway::lookup::Family;
use raa_gateway::navigation::{UrlRefusal, check_name};

use std::collections::HashSet;
use std::net::UdpSocket;
use std::process::Command;
use std::time::Duration;

use passless_core::addresses::AddressRules;
use tokio::task::JoinSet;

/// Set in the process that has the namespaces.
const INSIDE: &str = "RAA_TEST_RESOLVER_INSIDE";
const A: u8 = 1;

/// The answer to a question. The name says it: `public-lost.example` has a public IPv4 address, and nobody answers
/// the question for its IPv6 addresses. In a domain of `search` its name says it for all: `web.public-lost.search`.
/// `alias.public-none.example` is an alias of `public-none.example`.
fn answer(question: &[u8], first_time: bool) -> Option<Vec<u8>> {
    let mut labels = Vec::new();
    let mut end = 12;
    while question[end] != 0 {
        let next = end + 1 + usize::from(question[end]);
        labels.push(std::str::from_utf8(&question[end + 1..next]).unwrap());
        end = next;
    }
    let is_v4 = question[end + 2] == A;
    let says = labels.iter().rev().find(|label| label.contains('-'));
    let (v4, v6) = says.map_or(("nx", "nx"), |label| label.split_once('-').unwrap());
    let what = if is_v4 { v4 } else { v6 };
    let (code, address): (u8, &[u8]) = match (what, is_v4) {
        ("lost", _) => return None,
        ("late", _) if first_time => return None,
        ("public" | "late", true) => (0, &[1, 1, 1, 1]),
        ("public" | "late", false) => (0, &[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ("private", true) => (0, &[10, 0, 0, 1]),
        ("private", false) => (0, &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ("none", _) => (0, &[]),
        ("servfail", _) => (2, &[]),
        ("nx", _) => (3, &[]),
        _ => panic!("{what}"),
    };
    let is_alias = labels[0] == "alias" && code == 0 && labels.last() != Some(&"search");
    let answers = u8::from(is_alias) + u8::from(!address.is_empty());
    let mut reply = question[..2].to_vec();
    reply.extend([0x81, 0x80 | code, 0, 1, 0, answers, 0, 0, 0, 0]);
    reply.extend(&question[12..end + 5]);
    // Where the name of the answer is: in the question, for an alias after its first label.
    let mut name = 12;
    if is_alias {
        name += 1 + question[12];
        reply.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, name]);
    }
    if !address.is_empty() {
        reply.extend([0xc0, name]);
        reply.extend(&question[end + 1..end + 5]);
        reply.extend([0, 0, 0, 60, 0, address.len() as u8]);
        reply.extend(address);
    }
    Some(reply)
}

fn serve_dns() {
    let socket = UdpSocket::bind("127.0.0.1:53").unwrap();
    let mut known = HashSet::new();
    let mut buffer = [0; 1024];
    std::thread::spawn(move || {
        loop {
            let (length, from) = socket.recv_from(&mut buffer).unwrap();
            let question = &buffer[..length];
            let first_time = known.insert(question[12..].to_vec());
            if let Some(reply) = answer(question, first_time) {
                let socket = socket.try_clone().unwrap();
                std::thread::spawn(move || {
                    // As over a network.
                    std::thread::sleep(Duration::from_millis(50));
                    socket.send_to(&reply, from).unwrap();
                });
            }
        }
    });
}

type Case = (&'static str, Result<(), UrlRefusal>);

const NO_V4: Result<(), UrlRefusal> = Err(UrlRefusal::NoAnswer(Family::V4));
const NO_V6: Result<(), UrlRefusal> = Err(UrlRefusal::NoAnswer(Family::V6));
const PRIVATE: Result<(), UrlRefusal> = Err(UrlRefusal::Private);
const LATE: Result<(), UrlRefusal> = Err(UrlRefusal::LookupTimeout);

const ALL: &[Case] = &[
    ("public-public.example", Ok(())),
    ("public-none.example", Ok(())),
    ("public-nx.example", Ok(())),
    ("public-private.example", PRIVATE),
    ("public-lost.example", NO_V6),
    ("public-servfail.example", NO_V6),
    ("public-late.example", Ok(())),
    ("none-public.example", Ok(())),
    ("nx-public.example", Ok(())),
    ("private-public.example", PRIVATE),
    ("lost-public.example", NO_V4),
    ("servfail-public.example", NO_V4),
    ("servfail-private.example", NO_V4),
    ("late-public.example", Ok(())),
    ("alias.public-public.example", Ok(())),
    ("alias.public-none.example", Ok(())),
    ("alias.none-public.example", Ok(())),
    ("alias.public-private.example", PRIVATE),
    ("alias.public-servfail.example", NO_V6),
    ("alias.servfail-public.example", NO_V4),
    // Without any address.
    ("nx-nx.example", Ok(())),
    ("none-none.example", Ok(())),
    ("servfail-servfail.example", Ok(())),
    ("lost-lost.example", LATE),
    ("none-lost.example", LATE),
    // In the hosts file: no DNS server is asked about the other kind.
    ("lost-lost.v4", Ok(())),
    ("lost-lost.v6", Ok(())),
    ("lost-lost.private", PRIVATE),
];

/// What resolv.conf has besides the server, and the sites that are checked with it.
const SETTINGS: &[(&str, &[Case])] = &[
    ("", ALL),
    ("options timeout:1 attempts:2", ALL),
    // As in a pod of Kubernetes, where the names of the search domains are tried first. One of these has an error.
    ("search nx-servfail.search\noptions ndots:5", ALL),
    ("search servfail-nx.search\noptions ndots:5", ALL),
    ("search servfail-servfail.search\noptions ndots:5", ALL),
    // One that has all names, but no addresses.
    ("search none-none.search\noptions ndots:5", ALL),
    // One that does not answer.
    (
        "search nx-lost.search\noptions ndots:5",
        &[
            ("public-none.example", Ok(())),
            ("public-private.example", PRIVATE),
            ("public-lost.example", NO_V6),
            ("public-servfail.example", NO_V6),
            ("none-none.example", LATE),
        ],
    ),
    // Names that are found only in a search domain.
    (
        "search nx-nx.search public-none.search\noptions ndots:5",
        &[("web", Ok(())), ("web.default.svc", Ok(()))],
    ),
    (
        "search nx-nx.search public-servfail.search\noptions ndots:5",
        &[("web", NO_V6), ("web.default.svc", NO_V6)],
    ),
    (
        "search public-lost.search\noptions ndots:5",
        &[("web.default.svc", NO_V6)],
    ),
    (
        "search public-private.search\noptions ndots:5",
        &[("web.default.svc", PRIVATE)],
    ),
    // Each kind in another one: what is missing about the first is not in the answer of the second.
    (
        "search public-servfail.search nx-public.search\noptions ndots:5",
        &[("web.default.svc", NO_V6)],
    ),
    (
        "search servfail-public.search public-nx.search\noptions ndots:5",
        &[("web.default.svc", NO_V4)],
    ),
];

/// Run this test again in namespaces, with a setting.
fn run_inside(setting: usize) {
    let dir = tempfile::tempdir().unwrap();
    let write = |file: &str, text: &str| std::fs::write(dir.path().join(file), text).unwrap();
    let options = SETTINGS[setting].0;
    write("resolv.conf", &format!("nameserver 127.0.0.1\n{options}\n"));
    write("nsswitch.conf", "hosts: files dns\n");
    write(
        "hosts",
        "127.0.0.1 localhost\n1.1.1.1 lost-lost.v4\n2606:4700::1 lost-lost.v6\n10.0.0.1 lost-lost.private\n",
    );
    let script =
        "set -e; for f in resolv.conf nsswitch.conf hosts; do mount --bind \"$0/$f\" /etc/$f; done
        ip link set lo up; exec \"$@\"";
    let status = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "--net", "sh", "-c"])
        .arg(script)
        .arg(dir.path())
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_site_needs_an_answer_about_both_kinds_of_addresses",
        ])
        .args(["--ignored", "--nocapture"])
        .env(INSIDE, setting.to_string())
        .status()
        .unwrap();
    assert!(status.success(), "{options}");
}

async fn check(cases: &'static [Case]) {
    serve_dns();
    let mut checks = JoinSet::new();
    for (name, expected) in cases {
        checks.spawn(async move {
            let checked = check_name(name, &AddressRules::default(), || Ok(())).await;
            (name, checked, expected)
        });
    }
    let mut wrong = Vec::new();
    while let Some(check) = checks.join_next().await {
        let (name, checked, expected) = check.unwrap();
        if checked != *expected {
            wrong.push(format!("{name}: {checked:?}, not {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
#[ignore = "needs user namespaces"]
fn a_site_needs_an_answer_about_both_kinds_of_addresses() {
    let Some(setting) = std::env::var_os(INSIDE) else {
        // Each has a DNS server of its own.
        std::thread::scope(|scope| {
            for setting in 0..SETTINGS.len() {
                scope.spawn(move || run_inside(setting));
            }
        });
        return;
    };
    let setting: usize = setting.into_string().unwrap().parse().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(check(SETTINGS[setting].1));
    // Not until the resolver gives up on each question.
    runtime.shutdown_timeout(Duration::ZERO);
}
