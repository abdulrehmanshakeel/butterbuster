use std::net::SocketAddr;

use butterbuster_core::{DohProvider, ProxyConfig, ProxyServer};

fn parse_args() -> Result<ProxyConfig, String> {
    let mut listen: SocketAddr = "127.0.0.1:9050".parse().expect("valid loopback addr");
    let mut provider = DohProvider::Cloudflare;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--listen requires <ip:port>".to_string())?;
                listen = val
                    .parse()
                    .map_err(|e| format!("invalid --listen address '{val}': {e}"))?;
                if !listen.ip().is_loopback() {
                    return Err("listen address must be loopback (e.g. 127.0.0.1:9050)".into());
                }
            }
            "--provider" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--provider requires cloudflare or quad9".to_string())?;
                provider = match val.to_ascii_lowercase().as_str() {
                    "cloudflare" => DohProvider::Cloudflare,
                    "quad9" => DohProvider::Quad9,
                    other => return Err(format!("unknown DoH provider: {other}")),
                };
            }
            "--help" | "-h" => {
                return Err("usage: butterbuster-core [--listen 127.0.0.1:9050] [--provider cloudflare|quad9]".into());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(ProxyConfig::with_provider(listen, provider))
}

fn main() {
    let config = match parse_args() {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(if msg.starts_with("usage:") { 0 } else { 2 });
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("failed to build tokio runtime");

    rt.block_on(async move {
        let server = ProxyServer::start(config)
            .await
            .expect("failed to bind local proxy server");
        println!(
            "butterbuster-core proxy listening on {} (HTTP CONNECT + SOCKS5, fail-closed DoH)",
            server.local_addr()
        );
        server.wait().await;
    });
}
