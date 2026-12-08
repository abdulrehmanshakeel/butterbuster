use std::net::SocketAddr;

use butterbuster_api::{build_router, ApiState};

#[tokio::main]
async fn main() {
    let addr: SocketAddr = std::env::var("BB_API_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8088".into())
        .parse()
        .expect("invalid BB_API_ADDR");
    let secret = std::env::var("BB_WEBHOOK_SECRET").unwrap_or_else(|_| "dev-secret".into());
    let app = build_router(ApiState::new(secret));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind api listener");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("serve api");
}
