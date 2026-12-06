//! Telnet against an in-process server: negotiation, data both ways, resize and close.

mod support;

use netkitty_ssh::{
    CancelToken, ProxyKind, ProxyOptions, ShellEvent, SshError, TelnetOptions, TelnetSession,
    open_telnet,
};
use support::{TelnetServer, TestProxy, wait_until};

async fn open(server: &TelnetServer) -> TelnetSession {
    open_telnet(
        TelnetOptions::new("127.0.0.1", server.port, 80, 24),
        &CancelToken::new(),
    )
    .await
    .unwrap()
}

/// Reads output until it contains `wanted`.
async fn read_until(session: &mut TelnetSession, seen: &mut Vec<u8>, wanted: &[u8]) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !seen.windows(wanted.len()).any(|window| window == wanted) {
        let event = tokio::time::timeout_at(deadline, session.next_event())
            .await
            .unwrap_or_else(|_| panic!("no {wanted:?} in {seen:?}"));
        match event {
            Some(ShellEvent::Output(bytes)) => seen.extend(bytes),
            other => panic!("ended early: {other:?}, after {seen:?}"),
        }
    }
}

#[tokio::test]
async fn negotiates_type_and_size_and_echoes_through_the_server() {
    let server = TelnetServer::start(true).await;
    let mut session = open(&server).await;
    let mut output = Vec::new();
    read_until(&mut session, &mut output, b"login: ").await;
    wait_until("terminal type and size", || {
        let seen = server.seen();
        seen.term.is_some() && !seen.sizes.is_empty()
    })
    .await;
    let seen = server.seen();
    assert_eq!(seen.term.as_deref(), Some("xterm-256color"));
    assert_eq!(seen.sizes, [(80, 24)]);
    // The client agreed to the server's echo and SGA, and offered type and size.
    assert!(
        seen.negotiation.contains(&(253, 1)),
        "{:?}",
        seen.negotiation
    );
    assert!(seen.negotiation.contains(&(251, 24)));
    assert!(seen.negotiation.contains(&(251, 31)));

    let handle = session.handle();
    handle.write(b"alice\r").await.unwrap();
    read_until(&mut session, &mut output, b"alice\r").await;
    assert!(
        !output.ends_with(b"alice\r\nalice\r"),
        "no local echo while the server echoes"
    );
    handle.write(&[b'x', 0xff, b'\r']).await.unwrap();
    read_until(&mut session, &mut output, &[b'x', 0xff, b'\r']).await;
    handle.write(b"ff\r").await.unwrap();
    read_until(&mut session, &mut output, b"ff\r\xff").await;
    wait_until("the data", || server.seen().data.ends_with(b"ff\r")).await;
    assert_eq!(
        server.seen().data,
        b"alice\rx\xff\rff\r",
        "CR NUL and IAC IAC undone"
    );

    handle.resize(120, 40).await.unwrap();
    wait_until("the new size", || server.seen().sizes.len() == 2).await;
    assert_eq!(server.seen().sizes[1], (120, 40));

    handle.close().await.unwrap();
    loop {
        match session.next_event().await {
            Some(ShellEvent::Closed { exit_status }) => {
                assert_eq!(exit_status, None);
                break;
            }
            Some(ShellEvent::Output(_)) => {}
            None => panic!("no Closed event"),
        }
    }
    assert!(session.next_event().await.is_none());
    wait_until("the server to see the hang-up", || server.seen().hung_up).await;
    assert!(matches!(
        handle.write(b"late").await,
        Err(SshError::SessionClosed)
    ));
}

#[tokio::test]
async fn echoes_locally_while_the_server_does_not() {
    let server = TelnetServer::start(false).await;
    let mut session = open(&server).await;
    let mut output = Vec::new();
    read_until(&mut session, &mut output, b"login: ").await;
    session.handle().write(b"bob\r").await.unwrap();
    read_until(&mut session, &mut output, b"login: bob\r\n").await;
}

#[tokio::test]
async fn a_server_hang_up_ends_the_session() {
    let server = TelnetServer::start(true).await;
    let mut session = open(&server).await;
    session.handle().write(b"quit\r").await.unwrap();
    let mut closed = false;
    while let Some(event) = session.next_event().await {
        closed = matches!(event, ShellEvent::Closed { .. });
    }
    assert!(closed);
}

#[tokio::test]
async fn goes_through_a_socks5_proxy() {
    let server = TelnetServer::start(true).await;
    let proxy = TestProxy::socks5(None).await;
    let mut options = TelnetOptions::new("127.0.0.1", server.port, 80, 24);
    options.proxy = Some(ProxyOptions {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: proxy.port,
        username: None,
        password: None,
    });
    let mut session = open_telnet(options, &CancelToken::new()).await.unwrap();
    let mut output = Vec::new();
    read_until(&mut session, &mut output, b"login: ").await;
    assert_eq!(proxy.targets(), [format!("127.0.0.1:{}", server.port)]);
}

#[tokio::test]
async fn a_cancelled_token_or_a_closed_port_fails_the_open() {
    let cancel = CancelToken::new();
    cancel.cancel();
    let result = open_telnet(TelnetOptions::new("127.0.0.1", 1, 80, 24), &cancel).await;
    assert!(matches!(result, Err(SshError::Cancelled)));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let result = open_telnet(
        TelnetOptions::new("127.0.0.1", port, 80, 24),
        &CancelToken::new(),
    )
    .await;
    assert!(matches!(result, Err(SshError::Connect(_))), "{result:?}");
}
