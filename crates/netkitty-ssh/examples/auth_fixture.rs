//! The in-process test server as a process, so that the Swift smoke test can sign in for
//! real. It serves two keyboard-interactive rounds and prints its port.

#[path = "../tests/support/mod.rs"]
mod support;

use std::io::Write;

use support::{AuthPolicy, PASSWORD, Round, TestServer};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let policy = AuthPolicy::interactive(vec![
        Round::asking("Password: ", false, PASSWORD),
        Round::asking("Code: ", true, "123"),
    ]);
    let server = TestServer::start_with("host_a", policy).await;
    println!("{}", server.address.port());
    std::io::stdout().flush().unwrap();
    std::future::pending::<()>().await;
}
