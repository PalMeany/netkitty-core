//! Jump hosts: each hop reached through the one before with `direct-tcpip`, each with its
//! own host key check and sign-in, all against in-process servers.

mod support;

use std::sync::Arc;
use std::time::Duration;

use netkitty_ssh::{
    CancelToken, ConnectOptions, Credentials, JumpHost, KnownHosts, MAX_JUMP_HOSTS,
    MemoryKnownHosts, PtyOptions, ShellEvent, SshError, connect,
};
use support::{PASSWORD, Prompt, TestServer, Typist, USER, saved_password};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

fn jump_to(server: &TestServer, password: &str) -> JumpHost {
    JumpHost::new(
        "127.0.0.1",
        server.address.port(),
        USER,
        saved_password(password),
    )
}

fn through(jumps: Vec<JumpHost>, target: &TestServer) -> ConnectOptions {
    let mut options = ConnectOptions::new(
        "127.0.0.1",
        target.address.port(),
        USER,
        saved_password(PASSWORD),
    );
    options.jump_hosts = jumps;
    options
}

#[tokio::test]
async fn one_jump_host_reaches_the_destination_and_checks_both_keys() {
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let prompt = Prompt::answering(true);
    let session = connect(
        through(vec![jump_to(&jump, PASSWORD)], &target),
        known.clone(),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();

    let asked = prompt.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(
        (asked[0].port, asked[0].jump_index),
        (jump.address.port(), Some(0))
    );
    assert_eq!(
        (asked[1].port, asked[1].jump_index),
        (target.address.port(), None)
    );
    assert_ne!(asked[0].fingerprint_sha256, asked[1].fingerprint_sha256);
    assert_eq!(known.entries().len(), 2);

    // The shell is the destination's, not the jump host's.
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    match timeout(WAIT, shell.next_event()).await.unwrap() {
        Some(ShellEvent::Output(bytes)) => assert_eq!(bytes, b"$ "),
        other => panic!("{other:?}"),
    }
    assert!(target.observed().pty.is_some());
    assert!(jump.observed().pty.is_none());
    let log: Vec<String> = session
        .log()
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert!(log[0].contains("jump host 1 of 1"), "{log:?}");
    assert!(log.iter().any(|line| line.contains("through")), "{log:?}");

    // Known now, so a second connect asks nothing.
    session.close().await.unwrap();
    let again = connect(
        through(vec![jump_to(&jump, PASSWORD)], &target),
        known,
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(prompt.times_asked(), 2);
    again.close().await.unwrap();
}

#[tokio::test]
async fn two_jump_hosts_go_in_order() {
    let first = TestServer::start("host_a").await;
    let second = TestServer::start("host_b").await;
    let target = TestServer::start("host_a").await;
    let prompt = Prompt::answering(true);
    let session = connect(
        through(
            vec![jump_to(&first, PASSWORD), jump_to(&second, PASSWORD)],
            &target,
        ),
        Arc::new(MemoryKnownHosts::default()),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let asked: Vec<_> = prompt
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|key| (key.port, key.jump_index))
        .collect();
    assert_eq!(
        asked,
        [
            (first.address.port(), Some(0)),
            (second.address.port(), Some(1)),
            (target.address.port(), None),
        ]
    );
    session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    assert!(target.observed().pty.is_some());
    assert!(first.observed().pty.is_none() && second.observed().pty.is_none());
}

#[tokio::test]
async fn a_failed_sign_in_on_a_jump_host_names_it() {
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let error = connect(
        through(vec![jump_to(&jump, "wrong")], &target),
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    match &error {
        SshError::JumpHost {
            index, port, error, ..
        } => {
            assert_eq!((*index, *port), (0, jump.address.port()));
            assert!(matches!(**error, SshError::AuthFailed { .. }), "{error}");
        }
        other => panic!("{other}"),
    }
    assert!(error.to_string().starts_with("jump host 1 (127.0.0.1:"));
    assert!(target.observed().passwords.is_empty());
}

#[tokio::test]
async fn a_jump_host_that_cannot_reach_the_next_hop_is_named() {
    let jump = TestServer::start("host_a").await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut options = ConnectOptions::new("127.0.0.1", closed_port, USER, Credentials::default());
    options.jump_hosts = vec![jump_to(&jump, PASSWORD)];
    let error = connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    match &error {
        SshError::JumpHost { index, port, .. } => {
            assert_eq!((*index, *port), (0, jump.address.port()));
        }
        other => panic!("{other}"),
    }
    assert!(
        error.to_string().contains(&format!(":{closed_port}")),
        "{error}"
    );
}

#[tokio::test]
async fn a_changed_key_on_a_jump_host_is_the_usual_error_for_that_host() {
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let known = Arc::new(MemoryKnownHosts::default());
    // Trust host_b's key under the jump host's address.
    let decoy = TestServer::start("host_b").await;
    let mut options = ConnectOptions::new(
        "127.0.0.1",
        decoy.address.port(),
        USER,
        saved_password(PASSWORD),
    );
    options.keepalive_secs = Some(0);
    connect(
        options,
        known.clone(),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let mut pinned = known.entries()[0].clone();
    pinned.port = jump.address.port();
    let known = Arc::new(MemoryKnownHosts::new(vec![pinned]));

    let prompt = Prompt::answering(true);
    let error = connect(
        through(vec![jump_to(&jump, PASSWORD)], &target),
        known.clone(),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    match error {
        SshError::HostKeyChanged(changed) => {
            assert_eq!(changed.port, jump.address.port());
            assert_eq!(changed.presented.jump_index, Some(0));
        }
        other => panic!("{other}"),
    }
    assert_eq!(prompt.times_asked(), 0);
    assert!(
        known
            .lookup("127.0.0.1", target.address.port())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_jump_host_prompt_says_which_hop_it_is() {
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let typist = Typist::typing(vec![Some(vec![PASSWORD])]);
    let mut options = through(
        vec![JumpHost::new(
            "127.0.0.1",
            jump.address.port(),
            USER,
            Credentials::default(),
        )],
        &target,
    );
    options.keepalive_secs = None;
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        typist.clone(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let asked = typist.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].jump_index, Some(0));
    assert_eq!(asked[0].port, jump.address.port());
}

#[tokio::test]
async fn more_jump_hosts_than_the_limit_are_refused_before_dialling() {
    let target = TestServer::start("host_b").await;
    let jumps = (0..=MAX_JUMP_HOSTS)
        .map(|_| JumpHost::new("127.0.0.1", 1, USER, Credentials::default()))
        .collect();
    let prompt = Prompt::answering(true);
    let error = connect(
        through(jumps, &target),
        Arc::new(MemoryKnownHosts::default()),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::JumpChain(_)), "{error}");
    assert_eq!(prompt.times_asked(), 0);
}

#[tokio::test]
async fn cancelling_while_a_jump_host_key_is_being_reviewed_stops_everything() {
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let parked = Arc::new(support::Parked::default());
    let cancel = CancelToken::new();
    let task = tokio::spawn({
        let parked = parked.clone();
        let cancel = cancel.clone();
        let options = through(vec![jump_to(&jump, PASSWORD)], &target);
        async move {
            connect(
                options,
                Arc::new(MemoryKnownHosts::default()),
                parked,
                Typist::silent(),
                &cancel,
            )
            .await
        }
    });
    parked.wait_until_parked().await;
    cancel.cancel();
    let result = timeout(WAIT, task).await.unwrap().unwrap();
    assert!(matches!(result, Err(SshError::Cancelled)));
    parked.wait_until_abandoned().await;
}
