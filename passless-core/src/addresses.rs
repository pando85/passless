//! Which addresses an agent's browser may open: those of the public Internet, and the private ones that the
//! operator names. raa-gateway checks the URL of a tool call with these rules, and the proxy of a browser slot
//! every connection.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::Host;

/// An IP network: an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// The network of `ip` with a prefix of this length, at most that of the whole address.
    pub fn around(ip: IpAddr, prefix: u8) -> Self {
        let (addr, bits) = match ip.to_canonical() {
            IpAddr::V4(ip) => (Ipv4Addr::from(mask_v4(ip, prefix.min(32))).into(), 32),
            IpAddr::V6(ip) => (Ipv6Addr::from(mask_v6(ip, prefix.min(128))).into(), 128),
        };
        Self {
            addr,
            prefix: prefix.min(bits),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask_v4(ip, self.prefix) == mask_v4(net, self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask_v6(ip, self.prefix) == mask_v6(net, self.prefix)
            }
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = String;

    /// `ADDRESS` or `ADDRESS/PREFIX`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("invalid address or network '{text}'");
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr = addr
            .parse::<IpAddr>()
            .map_err(|_| invalid())?
            .to_canonical();
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= bits)
                .ok_or_else(invalid)?,
            None => bits,
        };
        Ok(Self { addr, prefix })
    }
}

impl TryFrom<String> for IpNet {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<IpNet> for String {
    fn from(net: IpNet) -> Self {
        net.to_string()
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bits = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == bits {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> u32 {
    let bits = u32::from(ip);
    if prefix == 0 {
        0
    } else {
        bits & (u32::MAX << (32 - u32::from(prefix)))
    }
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> u128 {
    let bits = u128::from(ip);
    if prefix == 0 {
        0
    } else {
        bits & (u128::MAX << (128 - u32::from(prefix)))
    }
}

/// One `allow_private` entry: an address, a network, or a host name with its subdomains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum PrivateSite {
    Network(IpNet),
    Name(String),
}

impl FromStr for PrivateSite {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(network) = text.parse() {
            return Ok(Self::Network(network));
        }
        // A mistyped address must not become a name that matches nothing.
        match Host::parse(text) {
            Ok(Host::Domain(name)) if !name.contains('*') && !name.starts_with('.') => {
                Ok(Self::Name(name.trim_end_matches('.').to_string()))
            }
            _ => Err(format!(
                "invalid private site '{text}': use an address, a network or a host name (which \
                 includes its subdomains)"
            )),
        }
    }
}

impl TryFrom<String> for PrivateSite {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<PrivateSite> for String {
    fn from(site: PrivateSite) -> Self {
        site.to_string()
    }
}

impl fmt::Display for PrivateSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(network) => network.fmt(f),
            Self::Name(name) => name.fmt(f),
        }
    }
}

/// Why an address is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Loopback, link-local or unspecified: the machine itself. Nothing opens these.
    Local,
    /// Not of the public Internet, or in a network that the operator blocked.
    Private,
}

/// What the operator says about addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRules {
    /// Private or blocked, and open nevertheless.
    networks: Vec<IpNet>,
    names: Vec<String>,
    /// Refused like private ones: a cluster whose nodes, pods or services have public addresses.
    blocked: Vec<IpNet>,
}

impl AddressRules {
    pub fn new(allow_private: Vec<PrivateSite>, blocked: Vec<IpNet>) -> Self {
        let mut rules = Self {
            blocked,
            ..Self::default()
        };
        for site in allow_private {
            match site {
                PrivateSite::Network(network) => rules.networks.push(network),
                PrivateSite::Name(name) => rules.names.push(name),
            }
        }
        rules
    }

    /// Whether `ip` may be opened, for a site called `name` if it has a name.
    pub fn check(&self, ip: IpAddr, name: Option<&str>) -> Result<(), Refused> {
        let given = ip;
        let ip = embedded_v4(ip);
        let is_in = |networks: &[IpNet], ip| networks.iter().any(|network| network.contains(ip));
        if is_local(ip) {
            return Err(Refused::Local);
        }
        let blocked = is_private(ip) || is_in(&self.blocked, ip) || is_in(&self.blocked, given);
        if blocked && !is_in(&self.networks, ip) && !name.is_some_and(|name| self.has_name(name)) {
            return Err(Refused::Private);
        }
        Ok(())
    }

    fn has_name(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.names.iter().any(|name| {
            host.strip_suffix(name.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    }
}

/// The IPv4 address inside an IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`) or 6to4
/// (`2002::/16`) address.
pub fn embedded_v4(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    if v6.is_loopback() || v6.is_unspecified() {
        return ip;
    }
    let [a, b, c, d, e, f, high, low] = v6.segments();
    if [a, b, c, d, e, f] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)).into();
    }
    if a == 0x2002 {
        return Ipv4Addr::from((u32::from(b) << 16) | u32::from(c)).into();
    }
    v6.to_ipv4().map_or(ip, IpAddr::V4)
}

/// `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `::1`, `::` and `fe80::/10`.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.octets()[0] == 0 || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Azure's platform (VM agent, DNS, health probes): only its machines reach it, but it is in a public
/// range. <https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16>
const AZURE_PLATFORM: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// Networks that are not part of the public Internet: private use, shared address space, protocol
/// assignments, benchmarking, multicast and reserved; every IPv6 address that nobody assigns for the Internet; and
/// [`AZURE_PLATFORM`]. Some clusters number their pods from the less usual ones. The metadata services
/// of other clouds are in these networks or link-local.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.is_private()
                || (a == 100 && (b & 0xc0) == 64)
                || [a, b, c] == [192, 0, 0]
                || (a == 198 && (b & 0xfe) == 18)
                || a >= 224
                || ip == AZURE_PLATFORM
        }
        IpAddr::V6(ip) => {
            // All public addresses are in 2000::/3. Those with an IPv4 address inside are not judged here.
            (ip.segments()[0] & 0xe000) != 0x2000
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn rules(allow_private: &[&str], blocked: &[&str]) -> AddressRules {
        AddressRules::new(
            allow_private
                .iter()
                .map(|site| site.parse().unwrap())
                .collect(),
            blocked.iter().map(|net| net.parse().unwrap()).collect(),
        )
    }

    #[test]
    fn a_blocked_network_is_refused_in_every_form_and_can_be_opened_in_part() {
        let blocked = ["203.0.113.0/24", "2001:db8::/32", "64:ff9b::808:0/112"];
        let check = |allow: &[&str], ip: &str, name| {
            rules(allow, &blocked).check(ip.parse().unwrap(), name)
        };
        for ip in [
            "203.0.113.7",
            "::ffff:203.0.113.7",
            "64:ff9b::203.0.113.7",
            "2002:cb00:7107::1",
            "2001:db8::1",
            // Blocked by its own form alone.
            "64:ff9b::8.8.8.8",
        ] {
            assert_eq!(check(&[], ip, None), Err(Refused::Private), "{ip}");
            for other in ["b.example", "aa.example", "a.example.com"] {
                assert_eq!(
                    check(&["a.example"], ip, Some(other)),
                    Err(Refused::Private),
                    "{ip} {other}"
                );
            }
            assert_eq!(
                check(&["a.example"], ip, Some("X.A.example.")),
                Ok(()),
                "{ip}"
            );
        }
        for ip in ["203.0.112.255", "8.8.8.8", "2001:db9::1"] {
            assert_eq!(check(&[], ip, None), Ok(()), "{ip}");
        }
        let part = ["203.0.113.8/29", "2001:db8:5::/48"];
        for (ip, expected) in [
            ("203.0.113.9", Ok(())),
            ("203.0.113.16", Err(Refused::Private)),
            ("2001:db8:5::1", Ok(())),
            ("2001:db8:6::1", Err(Refused::Private)),
        ] {
            assert_eq!(check(&part, ip, None), expected, "{ip}");
        }
    }

    #[test]
    fn only_the_public_part_of_ipv6_is_public() {
        let rules = rules(&["200:db8::/32"], &[]);
        for ip in [
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "ff02::1",
            "64:ff9b:1::a00:1",
            // The translation prefix with more after it.
            "64:ff9b:0:0:1::808:808",
            // Another way to write an IPv4 address (RFC 2765).
            "::ffff:0:10.0.0.1",
            "::ffff:0:127.0.0.1",
            "100::1",
            // Private meshes.
            "200::1",
            "300::1",
            "400::1",
            "1fff::1",
            "4000::1",
            "5f00::1",
            "fe00::1",
        ] {
            assert_eq!(
                rules.check(ip.parse().unwrap(), None),
                Err(Refused::Private),
                "{ip}"
            );
        }
        for ip in [
            "2000::1",
            "2606:4700::1",
            "3fff:ffff::1",
            "64:ff9b::8.8.8.8",
            "::ffff:8.8.8.8",
            "200:db8::1",
        ] {
            assert_eq!(rules.check(ip.parse().unwrap(), None), Ok(()), "{ip}");
        }
    }

    #[test]
    fn nothing_opens_the_machine_itself() {
        let all = rules(&["0.0.0.0/0", "::/0", "a.example"], &[]);
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            assert_eq!(
                all.check(ip.parse().unwrap(), Some("a.example")),
                Err(Refused::Local),
                "{ip}"
            );
        }
    }

    #[test]
    fn parses_networks() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains(ip("10.1.2.3")));
        assert!(net.contains(ip("::ffff:10.9.9.9")));
        assert!(!net.contains(ip("11.0.0.1")));
        assert!(!net.contains(ip("::1")));
        let host: IpNet = "127.0.0.1".parse().unwrap();
        assert!(host.contains(ip("127.0.0.1")));
        assert!(!host.contains(ip("127.0.0.2")));
        assert_eq!(host.to_string(), "127.0.0.1");
        let v6: IpNet = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fdab::1")));
        assert!(!v6.contains(ip("fe80::1")));
        assert_eq!(v6.to_string(), "fd00::/8");
        for (address, prefix, network) in [
            ("203.0.113.77", 24, "203.0.113.0/24"),
            ("203.0.113.77", 99, "203.0.113.77"),
            ("203.0.113.77", 0, "0.0.0.0/0"),
            ("2001:db8:1:2:3::4", 64, "2001:db8:1:2::/64"),
        ] {
            let around = IpNet::around(ip(address), prefix);
            assert_eq!(around.to_string(), network);
        }
        let all: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("203.0.113.1")));
        for bad in ["", "10.0.0.0/33", "::/129", "10.0.0/8", "host", "1.2.3.4/x"] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
        let parsed: Vec<IpNet> = serde_json::from_str(r#"["::1", "10.0.0.0/8"]"#).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(serde_json::from_str::<IpNet>(r#""nope""#).is_err());
    }

    #[test]
    fn parses_private_sites() {
        for site in ["10.0.0.0/8", "10.0.0.1", "fd00::/8", "grafana", "a.example"] {
            assert_eq!(site.parse::<PrivateSite>().unwrap().to_string(), site);
        }
        for site in [
            "",
            "10.0.0.0/33",
            "*.a.example",
            ".a.example",
            "http://a.example",
            "a b",
        ] {
            assert!(site.parse::<PrivateSite>().is_err(), "{site}");
        }
    }
}
