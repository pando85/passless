#![no_main]

//! `raa-gateway`'s session handles: whatever text a client sends, only a handle that a gateway issued
//! to that user names a session, and only the one it was issued for.

use libfuzzer_sys::fuzz_target;
use raa_gateway::handle::{EnvKeys, Handle, Handles, Place};
use raa_gateway::token::{Credential, Principal, TokenClaims};
use std::io::Read;
use std::net::IpAddr;
use std::sync::LazyLock;

struct Gateway {
    address: Option<IpAddr>,
    handles: Handles,
    issued: Handle,
}

fn user(subject: &str) -> Principal {
    Principal {
        token_id: format!("oidc:idp:{subject}"),
        profile: subject.to_string(),
        server: None,
        credential: Credential::Oidc { unlock_store: true },
        rule: None,
        max_sessions: None,
        claims: TokenClaims::default(),
    }
}

/// One gateway without peers, and two peers that share their keys.
static GATEWAYS: LazyLock<Vec<Gateway>> = LazyLock::new(|| {
    // New in each run: the fuzzer sees the issued handles in comparisons and keeps them in its corpus.
    let keys: [String; 2] = [(); 2].map(|()| {
        let mut key = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut key))
            .unwrap();
        key.iter().map(|b| format!("{b:02x}")).collect()
    });
    [None, Some("10.0.0.7"), Some("fd00::7")]
        .into_iter()
        .map(|address| {
            let address = address.map(|address| address.parse().unwrap());
            let keys: EnvKeys = match address {
                Some(_) => keys.clone().map(|key| Some(key.into())),
                None => [None, None],
            };
            let handles = Handles::new(address, &keys).unwrap();
            let issued = handles.issue(&user("alice"));
            Gateway {
                address,
                handles,
                issued,
            }
        })
        .collect()
});

/// `text` with each byte of `changes` applied: at a position, another character.
fn changed(text: &str, changes: &[u8]) -> String {
    let mut bytes = text.as_bytes().to_vec();
    for change in changes.chunks_exact(2) {
        let at = usize::from(change[0]) % bytes.len();
        bytes[at] = change[1] & 0x7f;
    }
    String::from_utf8(bytes).unwrap()
}

fuzz_target!(|input: &[u8]| {
    let alice = user("alice");
    let raw = String::from_utf8_lossy(input).into_owned();
    for gateway in GATEWAYS.iter() {
        // Arbitrary text. Without peers any 128 bits have the form of a handle, spelled in one way.
        match gateway.handles.locate(&alice, &raw) {
            None => {}
            Some(Place::Here { id }) if gateway.address.is_none() => {
                assert_eq!(id, raw);
                assert_eq!(raw.len(), 22);
            }
            Some(_) if GATEWAYS.iter().any(|issuer| issuer.issued.text == raw) => {}
            Some(place) => panic!("{raw:?} is not signed, but names {place:?}"),
        }

        // A handle of a gateway with peers, changed at will: only the very same text still works.
        for issuer in GATEWAYS.iter().filter(|issuer| issuer.address.is_some()) {
            let text = changed(&issuer.issued.text, input);
            let place = gateway.handles.locate(&alice, &text);
            if gateway.address.is_none() || text != issuer.issued.text {
                assert_eq!(place, None);
            } else {
                let id = issuer.issued.id.clone();
                let expected = match issuer.address {
                    Some(address) if gateway.address != issuer.address => {
                        Place::Peer { address, id }
                    }
                    _ => Place::Here { id },
                };
                assert_eq!(place, Some(expected));
            }
            if gateway.address.is_some() {
                assert_eq!(gateway.handles.locate(&user("bob"), &text), None);
            }
        }
    }
});
