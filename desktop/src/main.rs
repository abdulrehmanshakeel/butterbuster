use std::path::PathBuf;

use butterbuster_core::DohProvider;
use butterbuster_desktop::{locate_runtime_binary, DesktopConfig, DesktopSession};

struct CliOptions {
    provider: DohProvider,
    runtime: Option<PathBuf>,
    start_url: Option<String>,
    engine_only: bool,
}

fn parse_args() -> Result<CliOptions, String> {
    let mut provider = DohProvider::Cloudflare;
    let mut runtime: Option<PathBuf> = None;
    let mut start_url: Option<String> = None;
    let mut engine_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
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
            "--runtime" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--runtime requires <path>".to_string())?;
                runtime = Some(PathBuf::from(val));
            }
            "--url" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--url requires <url>".to_string())?;
                start_url = Some(val);
            }
            "--engine-only" => engine_only = true,
            "--help" | "-h" => {
                return Err(
                    "usage: butterbuster-desktop [--provider cloudflare|quad9] [--runtime <path>] [--url <url>] [--engine-only]"
                        .into(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(CliOptions {
        provider,
        runtime,
        start_url,
        engine_only,
    })
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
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
        let mut cfg = DesktopConfig::with_provider(opts.provider);
        cfg.start_url = opts.start_url;
        cfg.runtime_binary = if opts.engine_only {
            None
        } else {
            opts.runtime.or_else(locate_runtime_binary)
        };

        let has_runtime = cfg.runtime_binary.is_some();
        let mut session = DesktopSession::start(cfg)
            .await
            .expect("failed to start ButterBuster Desktop session");

        println!(
            "butterbuster-desktop proxy={} control={} profile={}",
            session.proxy_addr().map(|a| a.to_string()).unwrap_or_default(),
            session.control_addr().map(|a| a.to_string()).unwrap_or_default(),
            session.profile_dir().display()
        );

        if has_runtime {
            let mut last_shred = session.engine().shred_epoch();
            loop {
                match session.try_wait_runtime() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => {}
                }
                let cur_shred = session.engine().shred_epoch();
                if cur_shred != last_shred {
                    if session.shred_and_relaunch().await.is_err() {
                        break;
                    }
                    last_shred = session.engine().shred_epoch();
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            session.shutdown().await;
        } else {
            eprintln!(
                "No portable Gecko runtime found; running engine-only (set BUTTERBUSTER_RUNTIME_PATH or place runtime/firefox/firefox.exe)."
            );
            // Graceful wait until Enter on stdin in interactive engine-only run
            let _ = tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
            })
            .await;
            session.shutdown().await;
        }
    });
}
