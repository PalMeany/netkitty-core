//! What a session sends before a shell starts, and the connection log that reports it.

mod support;

use std::sync::Arc;
use std::time::Duration;

use netkitty_ssh::{
    CancelToken, LogLevel, MemoryKnownHosts, PtyOptions, ShellEvent, ShellSession, connect,
};
use support::{PASSWORD, Prompt, TestServer, Typist, password_options};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

async fn read_until(shell: &mut ShellSession, needle: &[u8]) {
    let mut seen = Vec::new();
    loop {
        match timeout(WAIT, shell.next_event()).await.unwrap() {
            Some(ShellEvent::Output(bytes)) => {
                seen.extend_from_slice(&bytes);
                if seen.windows(needle.len()).any(|window| window == needle) {
                    return;
                }
            }
            other => panic!("shell ended early: {other:?}"),
        }
    }
}

#[tokio::test]
async fn env_goes_before_the_shell_in_order_and_refusals_are_logged() {
    let server = TestServer::start("host_a").await;
    let mut options = password_options(&server, PASSWORD);
    options.env = vec![
        ("LANG".to_owned(), "ru_RU.KOI8-R".to_owned()),
        (
            "REFUSED_TOKEN".to_owned(),
            "do-not-log-this-value".to_owned(),
        ),
        ("bad-name".to_owned(), "x".to_owned()),
        ("TZ".to_owned(), "UTC".to_owned()),
    ];
    let session = connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut shell, b"$ ").await;

    assert_eq!(
        server.observed().requests,
        [
            "pty",
            "env LANG=ru_RU.KOI8-R",
            "env REFUSED_TOKEN=do-not-log-this-value",
            "env TZ=UTC",
            "shell",
        ]
    );
    let log = session.log();
    let warnings: Vec<&str> = log
        .iter()
        .filter(|entry| entry.level == LogLevel::Warning)
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(warnings.len(), 2, "{log:?}");
    assert!(warnings[0].contains("REFUSED_TOKEN"), "{warnings:?}");
    assert!(warnings[1].contains("bad-name"), "{warnings:?}");
    assert!(
        log.iter()
            .all(|entry| !entry.message.contains("do-not-log-this-value"))
    );
    assert!(log[0].message.contains("Connected to 127.0.0.1"), "{log:?}");

    // A second shell sends the same again.
    let mut second = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut second, b"$ ").await;
    assert_eq!(server.observed().requests.len(), 10);
}

#[tokio::test]
async fn without_env_only_pty_and_shell_go_out() {
    let server = TestServer::start("host_a").await;
    let session = support::logged_in(&server).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut shell, b"$ ").await;
    assert_eq!(server.observed().requests, ["pty", "shell"]);
    assert!(
        session
            .log()
            .iter()
            .all(|entry| entry.level == LogLevel::Info)
    );
}

async fn connect_to(
    server: &TestServer,
    agent_forwarding: bool,
    agent_socket: Option<std::path::PathBuf>,
) -> netkitty_ssh::Session {
    let mut options = password_options(server, PASSWORD);
    options.agent_forwarding = agent_forwarding;
    options.agent_socket = agent_socket;
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap()
}

async fn agent_replies(server: &TestServer, count: usize) -> Vec<Result<Vec<u8>, String>> {
    support::wait_until("the agent probe", || {
        server.observed().agent_replies.len() >= count
    })
    .await;
    server.observed().agent_replies
}

#[tokio::test]
async fn agent_forwarding_relays_the_servers_agent_channel_to_the_local_agent() {
    let agent = support::FakeAgent::start();
    let server = TestServer::start("host_a").await;
    let session = connect_to(&server, true, Some(agent.socket.clone())).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut shell, b"$ ").await;
    assert_eq!(server.observed().requests, ["auth-agent", "pty", "shell"]);
    let replies = agent_replies(&server, 1).await;
    assert_eq!(replies, [Ok(support::FakeAgent::ANSWER.to_vec())]);
    assert_eq!(
        agent.connections.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(
        session
            .log()
            .iter()
            .any(|entry| entry.message == "Agent forwarding is on")
    );
}

#[tokio::test]
async fn without_an_agent_forwarding_is_off_and_the_log_says_why() {
    let server = TestServer::start("host_a").await;
    let session = connect_to(&server, true, None).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut shell, b"$ ").await;
    assert_eq!(server.observed().requests, ["pty", "shell"]);
    let warnings: Vec<_> = session
        .log()
        .into_iter()
        .filter(|entry| entry.level == LogLevel::Warning)
        .collect();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].message.contains("SSH_AUTH_SOCK"));
}

#[tokio::test]
async fn a_refused_agent_request_is_a_warning_and_the_shell_still_opens() {
    let agent = support::FakeAgent::start();
    let policy = support::AuthPolicy {
        refuse_agent: true,
        ..support::AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let session = connect_to(&server, true, Some(agent.socket.clone())).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut shell, b"$ ").await;
    assert!(
        session
            .log()
            .iter()
            .any(|entry| entry.level == LogLevel::Warning
                && entry.message.contains("refused agent forwarding"))
    );
}

#[tokio::test]
async fn a_server_cannot_reach_the_agent_of_a_host_without_forwarding() {
    let agent = support::FakeAgent::start();
    let policy = support::AuthPolicy {
        open_agent_unasked: true,
        ..support::AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    // An agent exists, but this host does not forward it.
    let session = connect_to(&server, false, Some(agent.socket.clone())).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    read_until(&mut shell, b"$ ").await;
    let replies = agent_replies(&server, 1).await;
    assert!(replies[0].is_err(), "{replies:?}");
    assert_eq!(
        agent.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}
