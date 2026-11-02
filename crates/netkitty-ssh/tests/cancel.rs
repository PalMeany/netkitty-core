//! Cancelling a connect at every stage. Each test checks the three things a leak would
//! break: the call returns, the socket closes on the server's side, and everything the
//! attempt held is released.

mod support;

use std::future::Future;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use netkitty_ssh::{
    AuthPrompter, CancelToken, ConnectOptions, Credentials, HostKeyVerifier, MemoryKnownHosts,
    PtyOptions, Result, Session, ShellEvent, SshError, connect,
};
use russh::MethodKind;
use support::{
    AuthPolicy, PASSWORD, Parked, Prompt, Round, Tap, TestServer, Typist, USER, options_with,
    password_options, saved_password, wait_until,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Far under the 20 second connect timeout, so only cancelling can explain a return.
const PROMPTLY: Duration = Duration::from_secs(2);

fn to_port(port: u16) -> ConnectOptions {
    ConnectOptions {
        host: "127.0.0.1".to_owned(),
        port,
        username: USER.to_owned(),
        credentials: Credentials::default(),
        keepalive_secs: None,
        channel_timeout_secs: None,
    }
}

fn via_relay(tap: &Tap, server: &TestServer, credentials: Credentials) -> ConnectOptions {
    let mut options = options_with(server, credentials);
    options.port = tap.port;
    options
}

fn start_with(
    options: ConnectOptions,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
    cancel: &CancelToken,
) -> JoinHandle<Result<Session>> {
    let cancel = cancel.clone();
    tokio::spawn(async move {
        let known = Arc::new(MemoryKnownHosts::default());
        connect(options, known, verifier, prompter, &cancel).await
    })
}

fn start(options: ConnectOptions, cancel: &CancelToken) -> JoinHandle<Result<Session>> {
    start_with(options, Prompt::answering(true), Typist::silent(), cancel)
}

/// Cancels and checks that the call ends right away with the typed error.
async fn cancel_and_expect_return(cancel: &CancelToken, call: JoinHandle<Result<Session>>) {
    let started = Instant::now();
    cancel.cancel();
    let result = timeout(PROMPTLY, call)
        .await
        .expect("the call must return soon after cancelling")
        .unwrap();
    assert!(started.elapsed() < PROMPTLY);
    assert!(
        matches!(result, Err(SshError::Cancelled)),
        "{:?}",
        result.err().map(|error| error.to_string())
    );
}

async fn wait_for_release<T: ?Sized>(arc: &Arc<T>) {
    wait_until("the last other Arc to go", || Arc::strong_count(arc) == 1).await;
}

async fn after(wait: impl Future<Output = ()>) {
    timeout(Duration::from_secs(5), wait).await.unwrap();
}

#[tokio::test]
async fn a_cancelled_token_opens_no_socket() {
    let tap = Tap::silent(b"").await;
    let cancel = CancelToken::new();
    cancel.cancel();

    let result = start(to_port(tap.port), &cancel).await.unwrap();
    assert!(matches!(result, Err(SshError::Cancelled)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(tap.accepted(), 0);
}

/// A listener whose backlog is full leaves new connections in SYN_SENT on Linux. macOS
/// resets them instead, so there this has no way to park a TCP connect on loopback.
async fn port_that_never_completes_tcp() -> Option<(u16, Vec<TcpStream>, TcpListener)> {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let address = listener.local_addr().unwrap();
    let mut filled = Vec::new();
    for _ in 0..64 {
        match timeout(Duration::from_millis(200), TcpStream::connect(address)).await {
            Ok(Ok(stream)) => filled.push(stream),
            Ok(Err(_)) => return None,
            Err(_) => return Some((address.port(), filled, listener)),
        }
    }
    None
}

#[tokio::test]
async fn cancelling_during_the_tcp_connect() {
    let Some((port, _filled, _listener)) = port_that_never_completes_tcp().await else {
        let _ = writeln!(
            std::io::stderr(),
            "\nSKIPPED cancelling_during_the_tcp_connect: this OS does not drop SYNs here.\n"
        );
        return;
    };
    let prompter = Typist::silent();
    let cancel = CancelToken::new();
    let call = start_with(
        to_port(port),
        Prompt::answering(true),
        prompter.clone(),
        &cancel,
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!call.is_finished(), "still connecting");

    cancel_and_expect_return(&cancel, call).await;
    wait_for_release(&prompter).await;
}

#[tokio::test]
async fn cancelling_while_the_server_says_nothing_at_all() {
    let tap = Tap::silent(b"").await;
    let cancel = CancelToken::new();
    let prompter = Typist::silent();
    let call = start_with(
        to_port(tap.port),
        Prompt::answering(true),
        prompter.clone(),
        &cancel,
    );
    tap.wait_for_client().await;

    cancel_and_expect_return(&cancel, call).await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&prompter).await;
}

/// Past the greeting, russh is in its own task, which sees only the socket.
#[tokio::test]
async fn cancelling_during_key_exchange() {
    let tap = Tap::silent(b"SSH-2.0-OpenSSH_9.9\r\n").await;
    let cancel = CancelToken::new();
    let verifier = Prompt::answering(true);
    let call = start_with(
        to_port(tap.port),
        verifier.clone(),
        Typist::silent(),
        &cancel,
    );
    tap.wait_for_client().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    cancel_and_expect_return(&cancel, call).await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&verifier).await;
}

#[tokio::test]
async fn cancelling_when_the_server_goes_silent_after_key_exchange() {
    let policy = AuthPolicy {
        silent_after_key_exchange: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let tap = Tap::relay(server.address).await;
    let cancel = CancelToken::new();
    let verifier = Prompt::answering(true);
    let prompter = Typist::silent();
    let call = start_with(
        via_relay(&tap, &server, saved_password(PASSWORD)),
        verifier.clone(),
        prompter.clone(),
        &cancel,
    );
    wait_until("key exchange", || verifier.times_asked() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    cancel_and_expect_return(&cancel, call).await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&verifier).await;
    wait_for_release(&prompter).await;
}

#[tokio::test]
async fn cancelling_when_the_server_goes_silent_during_an_auth_round() {
    let policy = AuthPolicy {
        silent_after_answer: true,
        ..AuthPolicy::interactive(vec![Round::asking("Password: ", false, PASSWORD)])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let tap = Tap::relay(server.address).await;
    let cancel = CancelToken::new();
    let prompter = Typist::typing(vec![Some(vec![PASSWORD])]);
    let call = start_with(
        via_relay(&tap, &server, Credentials::default()),
        Prompt::answering(true),
        prompter.clone(),
        &cancel,
    );
    wait_until("the prompt", || prompter.asked().len() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    cancel_and_expect_return(&cancel, call).await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&prompter).await;
}

#[tokio::test]
async fn cancelling_while_parked_in_the_host_key_verifier() {
    let server = TestServer::start("host_a").await;
    let tap = Tap::relay(server.address).await;
    let cancel = CancelToken::new();
    let parked = Arc::new(Parked::default());
    let call = start_with(
        via_relay(&tap, &server, saved_password(PASSWORD)),
        parked.clone(),
        Typist::silent(),
        &cancel,
    );
    parked.wait_until_parked().await;

    cancel_and_expect_return(&cancel, call).await;
    parked.wait_until_abandoned().await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&parked).await;
}

#[tokio::test]
async fn cancelling_while_parked_in_a_keyboard_interactive_prompt() {
    let policy = AuthPolicy::interactive(vec![Round::asking("Code: ", false, "123")]);
    let server = TestServer::start_with("host_a", policy).await;
    let tap = Tap::relay(server.address).await;
    let cancel = CancelToken::new();
    let parked = Arc::new(Parked::default());
    let call = start_with(
        via_relay(&tap, &server, Credentials::default()),
        Prompt::answering(true),
        parked.clone(),
        &cancel,
    );
    parked.wait_until_parked().await;

    cancel_and_expect_return(&cancel, call).await;
    parked.wait_until_abandoned().await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&parked).await;
}

#[tokio::test]
async fn cancelling_while_parked_in_a_password_prompt() {
    let policy = AuthPolicy::offering(&[MethodKind::Password]);
    let server = TestServer::start_with("host_a", policy).await;
    let tap = Tap::relay(server.address).await;
    let cancel = CancelToken::new();
    let parked = Arc::new(Parked::default());
    let call = start_with(
        via_relay(&tap, &server, Credentials::default()),
        Prompt::answering(true),
        parked.clone(),
        &cancel,
    );
    parked.wait_until_parked().await;

    cancel_and_expect_return(&cancel, call).await;
    parked.wait_until_abandoned().await;
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&parked).await;
}

/// The timeout had the same leak as cancelling, with nothing to notice it.
#[tokio::test]
async fn the_connect_timeout_releases_everything_too() {
    let tap = Tap::silent(b"SSH-2.0-OpenSSH_9.9\r\n").await;
    let verifier = Prompt::answering(true);
    let call = start_with(
        to_port(tap.port),
        verifier.clone(),
        Typist::silent(),
        &CancelToken::new(),
    );
    let result = timeout(Duration::from_secs(25), call)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(SshError::ConnectTimeout)));
    after(tap.wait_for_hang_up()).await;
    wait_for_release(&verifier).await;
}

#[tokio::test]
async fn cancelling_after_success_leaves_the_connection_alone() {
    let server = TestServer::start("host_a").await;
    let tap = Tap::relay(server.address).await;
    let cancel = CancelToken::new();
    let mut options = password_options(&server, PASSWORD);
    options.port = tap.port;
    let session = start(options, &cancel).await.unwrap().unwrap();

    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(!session.is_closed());
    assert_eq!(tap.hung_up(), 0);
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell.write(b"still alive\n").await.unwrap();
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("still alive") {
        match timeout(PROMPTLY, shell.next_event()).await.unwrap() {
            Some(ShellEvent::Output(bytes)) => seen.extend_from_slice(&bytes),
            other => panic!("{other:?}"),
        }
    }
    session.close().await.unwrap();
}

/// A human reading a fingerprint is not a slow network. Past the 20 second connect timeout.
#[tokio::test]
async fn a_slow_verifier_is_not_timed_out() {
    let server = TestServer::start("host_a").await;
    let verifier = Prompt::answering(true);
    verifier.delay(Duration::from_secs(21));

    let session = start_with(
        options_with(&server, saved_password(PASSWORD)),
        verifier.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(verifier.times_asked(), 1);
    session.close().await.unwrap();
}

#[tokio::test]
async fn cancelling_still_ends_a_slow_verifier_past_the_timeout() {
    let server = TestServer::start("host_a").await;
    let parked = Arc::new(Parked::default());
    let cancel = CancelToken::new();
    let call = start_with(
        options_with(&server, saved_password(PASSWORD)),
        parked.clone(),
        Typist::silent(),
        &cancel,
    );
    parked.wait_until_parked().await;
    tokio::time::sleep(Duration::from_secs(21)).await;
    assert!(!call.is_finished(), "no timeout while a human decides");

    cancel_and_expect_return(&cancel, call).await;
    wait_for_release(&parked).await;
}

#[tokio::test]
async fn a_slow_prompter_is_not_timed_out() {
    let policy = AuthPolicy::interactive(vec![Round::asking("Code: ", false, "123")]);
    let server = TestServer::start_with("host_a", policy).await;
    let prompter = Typist::typing(vec![Some(vec!["123"])]);
    prompter.delay(Duration::from_secs(21));

    let session = start_with(
        options_with(&server, Credentials::default()),
        Prompt::answering(true),
        prompter,
        &CancelToken::new(),
    )
    .await
    .unwrap()
    .unwrap();
    session.close().await.unwrap();
}
