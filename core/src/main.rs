use std::net::SocketAddr;
use std::sync::Arc;

use butterbuster_core::{ButterBusterEngine, ControlServer, DohProvider, ProxyConfig};

struct CliArgs {
    proxy_config: ProxyConfig,
    control_listen: Option<SocketAddr>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut listen: SocketAddr = "127.0.0.1:9050".parse().expect("valid loopback addr");
    let mut provider = DohProvider::Cloudflare;
    let mut control_listen: Option<SocketAddr> = None;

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
            "--control-listen" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--control-listen requires <ip:port>".to_string())?;
                let addr: SocketAddr = val
                    .parse()
                    .map_err(|e| format!("invalid --control-listen address '{val}': {e}"))?;
                if !addr.ip().is_loopback() {
                    return Err("control listen address must be loopback".into());
                }
                control_listen = Some(addr);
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
                return Err("usage: butterbuster-core [--listen 127.0.0.1:9050] [--control-listen 127.0.0.1:9051] [--provider cloudflare|quad9]".into());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(CliArgs {
        proxy_config: ProxyConfig::with_provider(listen, provider),
        control_listen,
    })
}

fn main() {
    let parsed = match parse_args() {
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
        let engine = Arc::new(
            ButterBusterEngine::new(parsed.proxy_config)
                .expect("failed to initialize ButterBuster engine"),
        );
        let server = engine
            .start_proxy()
            .await
            .expect("failed to bind local proxy server");
        println!(
            "butterbuster-core proxy listening on {} (HTTP CONNECT + SOCKS5, fail-closed DoH)",
            server.local_addr()
        );

        let _ctrl = if let Some(ctrl_addr) = parsed.control_listen {
            let ctrl = ControlServer::start(ctrl_addr, Arc::clone(&engine))
                .await
                .expect("failed to bind control API");
            println!(
                "butterbuster-core control API on {} (Bearer token active)",
                ctrl.local_addr()
            );
            Some(ctrl)
        } else {
            None
        };

        server.wait().await;
    });
}
