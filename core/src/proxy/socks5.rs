use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::blocker::DomainBlocker;
use crate::dns::DnsResolver;
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::proxy::connect_via_resolver;
use crate::routing::RoutingController;
use crate::stats::RuntimeCounters;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONN_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// Handles a SOCKS5 client connection (RFC 1928, No-Auth, TCP `CONNECT` only).
pub async fn handle(
    mut client: TcpStream,
    resolver: &dyn DnsResolver,
    kill_switch: &KillSwitch,
    blocker: &DomainBlocker,
    routing: &RoutingController,
    counters: &RuntimeCounters,
    connect_timeout: Duration,
) -> Result<(), CoreError> {
    // 1. Greeting: VER | NMETHODS | METHODS...
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(CoreError::InvalidProxyRequest(
            "expected SOCKS5 version 0x05",
        ));
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    if !methods.contains(&AUTH_NONE) {
        let _ = client.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
        return Err(CoreError::InvalidProxyRequest(
            "SOCKS5 no-auth method not offered",
        ));
    }
    client.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;

    // 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != SOCKS_VERSION {
        return Err(CoreError::InvalidProxyRequest(
            "invalid SOCKS5 request version",
        ));
    }
    let cmd = req[1];
    let atyp = req[3];

    if cmd != CMD_CONNECT {
        // Explicitly reject BIND / UDP ASSOCIATE so UDP cannot bypass the fail-closed tunnel.
        send_reply(&mut client, REP_CMD_NOT_SUPPORTED).await;
        return Err(CoreError::UnsupportedCommand(
            "only SOCKS5 CONNECT is supported",
        ));
    }

    let upstream_result = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            let port = read_port(&mut client).await?;
            let ip_str = Ipv4Addr::from(octets).to_string();
            connect_via_resolver(
                resolver,
                kill_switch,
                blocker,
                routing,
                &ip_str,
                port,
                connect_timeout,
            )
            .await
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            client.read_exact(&mut octets).await?;
            let port = read_port(&mut client).await?;
            let ip_str = Ipv6Addr::from(octets).to_string();
            connect_via_resolver(
                resolver,
                kill_switch,
                blocker,
                routing,
                &ip_str,
                port,
                connect_timeout,
            )
            .await
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            if len == 0 {
                send_reply(&mut client, REP_GENERAL_FAILURE).await;
                return Err(CoreError::InvalidProxyRequest("empty SOCKS5 domain"));
            }
            let mut domain_bytes = vec![0u8; len];
            client.read_exact(&mut domain_bytes).await?;
            let port = read_port(&mut client).await?;
            let domain = std::str::from_utf8(&domain_bytes)
                .map_err(|_| CoreError::InvalidProxyRequest("non-UTF-8 SOCKS5 domain"))?;
            connect_via_resolver(
                resolver,
                kill_switch,
                blocker,
                routing,
                domain,
                port,
                connect_timeout,
            )
            .await
        }
        _ => {
            send_reply(&mut client, REP_ATYP_NOT_SUPPORTED).await;
            return Err(CoreError::InvalidProxyRequest("unsupported SOCKS5 ATYP"));
        }
    };

    let mut upstream = match upstream_result {
        Ok(stream) => stream,
        Err(CoreError::KillSwitchEngaged) => {
            send_reply(&mut client, REP_NOT_ALLOWED).await;
            return Err(CoreError::KillSwitchEngaged);
        }
        Err(CoreError::BlockedDomain(cat)) => {
            send_reply(&mut client, REP_NOT_ALLOWED).await;
            return Err(CoreError::BlockedDomain(cat));
        }
        Err(CoreError::UnsupportedCommand(msg)) => {
            send_reply(&mut client, REP_NOT_ALLOWED).await;
            return Err(CoreError::UnsupportedCommand(msg));
        }
        Err(CoreError::DnsFailed(_)) => {
            send_reply(&mut client, REP_HOST_UNREACHABLE).await;
            return Err(CoreError::DnsFailed("SOCKS5 DoH lookup failed"));
        }
        Err(err) => {
            send_reply(&mut client, REP_CONN_REFUSED).await;
            return Err(err);
        }
    };

    send_reply(&mut client, REP_SUCCEEDED).await;
    if let Ok((bytes_in, bytes_out)) =
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await
    {
        counters.record_bytes(bytes_in, bytes_out);
    }
    Ok(())
}

async fn read_port(stream: &mut TcpStream) -> Result<u16, CoreError> {
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    if port == 0 {
        return Err(CoreError::InvalidProxyRequest(
            "SOCKS5 port 0 is not allowed",
        ));
    }
    Ok(port)
}

async fn send_reply(stream: &mut TcpStream, rep: u8) {
    let reply = [SOCKS_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    let _ = stream.write_all(&reply).await;
    if rep != REP_SUCCEEDED {
        let _ = stream.shutdown().await;
    }
}
