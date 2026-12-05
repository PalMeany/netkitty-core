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
