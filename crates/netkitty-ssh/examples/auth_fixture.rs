//! The in-process test server as a process, so that the Swift smoke test can sign in for
//! real. It serves two keyboard-interactive rounds, keeps a second port that accepts and
//! then says nothing, and prints both ports.

#[path = "../tests/support/mod.rs"]
mod support;

use std::io::Write;

use support::{AuthPolicy, PASSWORD, Round, Tap, TestServer};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let policy = AuthPolicy::interactive(vec![
        Round::asking("Password: ", false, PASSWORD),
        Round::asking("Code: ", true, "123"),
    ]);
    let server = TestServer::start_with("host_a", policy).await;
    let silent = Tap::silent(b"").await;
    println!("{} {}", server.address.port(), silent.port);
    std::io::stdout().flush().unwrap();
    std::future::pending::<()>().await;
}
