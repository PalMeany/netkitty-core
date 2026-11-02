//! The in-process fake server on a loopback port, for exercising a client by hand and for
//! `scripts/wasm-smoke.mjs`. It keeps everything in memory, and is not `netkitty-server`.
//!
//! ```sh
//! cargo run -p netkitty-sync --features testing --example fake_server
//! ```
//!
//! Prints `listening on http://127.0.0.1:PORT`, then serves until killed.

#[path = "../tests/support/bridge.rs"]
mod bridge;

use netkitty_sync::testing::FakeServer;

#[tokio::main]
async fn main() {
    let url = bridge::serve(FakeServer::new()).await;
    println!("listening on {}", url.as_str());
    std::future::pending::<()>().await;
}
