//! The part of SOCKS5 that a browser needs (RFC 1928): no password, and `CONNECT`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 5;
const NO_PASSWORD: u8 = 0;
const NO_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;

/// Where the browser wants to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Address(SocketAddr),
    Name(String, u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Done = 0,
    NotAllowed = 2,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    UnknownCommand = 7,
    UnknownAddress = 8,
}

/// An answer to a request. It does not name the proxy's own address, which is nobody's business.
pub fn reply(reply: Reply) -> [u8; 10] {
    [VERSION, reply as u8, 0, IPV4, 0, 0, 0, 0, 0, 0]
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Read what the browser says until it named a target. It reads no byte more: what follows is for the target.
pub async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(client: &mut S) -> io::Result<Target> {
    let [version, methods] = read(client).await?;
    if version != VERSION {
        return Err(invalid("not SOCKS5"));
    }
    let mut offered = vec![0; usize::from(methods)];
    client.read_exact(&mut offered).await?;
    if !offered.contains(&NO_PASSWORD) {
        client.write_all(&[VERSION, NO_METHOD]).await?;
        return Err(invalid("no method without a password"));
    }
    client.write_all(&[VERSION, NO_PASSWORD]).await?;

    let [version, command, _, kind] = read(client).await?;
    if version != VERSION {
        return Err(invalid("not SOCKS5"));
    }
    if command != CONNECT {
        client.write_all(&reply(Reply::UnknownCommand)).await?;
        return Err(invalid("not CONNECT"));
    }
    let ip: IpAddr = match kind {
        IPV4 => Ipv4Addr::from(read::<4, _>(client).await?).into(),
        IPV6 => Ipv6Addr::from(read::<16, _>(client).await?).into(),
        NAME => {
            let [length] = read(client).await?;
            let mut name = vec![0; usize::from(length)];
            client.read_exact(&mut name).await?;
            let port = u16::from_be_bytes(read(client).await?);
            // No host name has other characters. `%` would be the zone of an IPv6 address.
            let fits = |byte: &u8| byte.is_ascii_graphic() && *byte != b'%';
            if name.is_empty() || !name.iter().all(fits) {
                client.write_all(&reply(Reply::UnknownAddress)).await?;
                return Err(invalid("not a host name"));
            }
            let name = String::from_utf8(name).map_err(|_| invalid("not a host name"))?;
            return Ok(Target::Name(name, port));
        }
        _ => {
            client.write_all(&reply(Reply::UnknownAddress)).await?;
            return Err(invalid("not an address"));
        }
    };
    let port = u16::from_be_bytes(read(client).await?);
    Ok(Target::Address(SocketAddr::new(ip, port)))
}

async fn read<const N: usize, S: AsyncRead + Unpin>(client: &mut S) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    client.read_exact(&mut bytes).await?;
    Ok(bytes)
}
