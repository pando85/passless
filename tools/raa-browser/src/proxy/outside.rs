//! What the proxy needs of the container's network. The tests have another one.

use super::Refusal;

use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::ptr;

use tokio::net::TcpStream;

pub trait Outside: Send + Sync + 'static {
    /// The addresses of `name`. Blocks.
    fn look_up(&self, name: &str) -> Result<Vec<IpAddr>, Refusal>;
    /// The addresses of the container itself.
    fn own_addresses(&self) -> io::Result<Vec<IpAddr>>;
    fn connect(&self, address: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

pub struct Container;

impl Outside for Container {
    /// With the system's resolver: `/etc/hosts`, the DNS servers and the search domains of the container.
    fn look_up(&self, name: &str) -> Result<Vec<IpAddr>, Refusal> {
        let name = CString::new(name).map_err(|_| Refusal::NoName)?;
        // SAFETY: a zeroed addrinfo is a valid hint, and everything outlives the call. The list is read before it
        // is freed.
        unsafe {
            let mut hints: libc::addrinfo = std::mem::zeroed();
            hints.ai_family = libc::AF_UNSPEC;
            hints.ai_socktype = libc::SOCK_STREAM;
            let mut list = ptr::null_mut();
            match libc::getaddrinfo(name.as_ptr(), ptr::null(), &hints, &mut list) {
                0 => {}
                libc::EAI_NONAME | libc::EAI_NODATA => return Err(Refusal::NoName),
                _ => return Err(Refusal::NoAnswer),
            }
            let mut addresses = Vec::new();
            let mut entry = list;
            while !entry.is_null() {
                addresses.extend(ip((*entry).ai_addr));
                entry = (*entry).ai_next;
            }
            libc::freeaddrinfo(list);
            Ok(addresses)
        }
    }

    fn own_addresses(&self) -> io::Result<Vec<IpAddr>> {
        let interfaces = interfaces()?.into_iter();
        Ok(interfaces.map(|(address, _)| address).collect())
    }

    async fn connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        let server = TcpStream::connect(address).await?;
        server.set_nodelay(true)?;
        // A server that is gone without a word would keep one of the browser's connections.
        for (level, option, value) in [
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
            (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60),
            (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15),
            (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4),
        ] {
            let value: libc::c_int = value;
            let len = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: a plain call with a valid pointer.
            unsafe {
                libc::setsockopt(
                    server.as_raw_fd(),
                    level,
                    option,
                    (&raw const value).cast(),
                    len,
                )
            };
        }
        Ok(server)
    }
}

/// The addresses of the container, each with the length of its network's prefix.
pub fn interfaces() -> io::Result<Vec<(IpAddr, u8)>> {
    // SAFETY: the list is read before it is freed.
    unsafe {
        let mut list = ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addresses = Vec::new();
        let mut entry = list;
        while !entry.is_null() {
            if let Some(address) = ip((*entry).ifa_addr) {
                let ones = match ip((*entry).ifa_netmask) {
                    Some(IpAddr::V4(mask)) => u32::from(mask).count_ones(),
                    Some(IpAddr::V6(mask)) => u128::from(mask).count_ones(),
                    None => 128,
                };
                let most = if address.is_ipv4() { 32 } else { 128 };
                addresses.push((address, ones.min(most) as u8));
            }
            entry = (*entry).ifa_next;
        }
        libc::freeifaddrs(list);
        Ok(addresses)
    }
}

/// The IP address in a socket address of the C library.
///
/// # Safety
/// `address` is null or points to a socket address that is as long as its family says.
unsafe fn ip(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: see above; the structs may not be aligned.
    unsafe {
        match i32::from((*address).sa_family) {
            libc::AF_INET => {
                let v4 = address.cast::<libc::sockaddr_in>().read_unaligned();
                Some(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)).into())
            }
            libc::AF_INET6 => {
                let v6 = address.cast::<libc::sockaddr_in6>().read_unaligned();
                Some(Ipv6Addr::from(v6.sin6_addr.s6_addr).into())
            }
            _ => None,
        }
    }
}
