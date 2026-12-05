//! Connections through a SOCKS5 or HTTP proxy, alone and in front of jump hosts.

mod support;

use std::sync::Arc;

use netkitty_ssh::{
    CancelToken, ConnectOptions, JumpHost, MemoryKnownHosts, ProxyKind, ProxyOptions, Session,
    SshError, connect,
};
use support::{
    PASSWORD, Prompt, TestProxy, TestServer, Typist, USER, password_options, saved_password,
};
use zeroize::Zeroizing;

fn proxy(kind: ProxyKind, port: u16, credentials: Option<(&str, &str)>) -> ProxyOptions {
    ProxyOptions {
        kind,
        host: "127.0.0.1".to_owned(),
        port,
        username: credentials.map(|(username, _)| username.to_owned()),
        password: credentials.map(|(_, password)| Zeroizing::new(password.to_owned())),
    }
}

async fn go(options: ConnectOptions) -> netkitty_ssh::Result<Session> {
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
}

#[tokio::test]
async fn socks5_without_and_with_credentials() {
    let server = TestServer::start("host_a").await;
    let open = TestProxy::socks5(None).await;
    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(proxy(ProxyKind::Socks5, open.port, None));
    let session = go(options).await.unwrap();
    assert_eq!(open.targets(), [server.address.to_string()]);
    let log = session.log();
    assert!(
        log[0].message.contains("through the SOCKS5 proxy"),
        "{log:?}"
    );

    let guarded = TestProxy::socks5(Some(("proxy-user", "proxy-pass"))).await;
    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(proxy(
        ProxyKind::Socks5,
        guarded.port,
        Some(("proxy-user", "proxy-pass")),
    ));
    go(options).await.unwrap();
    assert_eq!(guarded.targets().len(), 1);

    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(proxy(
        ProxyKind::Socks5,
        guarded.port,
        Some(("proxy-user", "wrong-proxy-pass")),
    ));
    let error = go(options).await.unwrap_err();
    assert!(matches!(error, SshError::Proxy(_)), "{error}");
    assert!(!error.to_string().contains("wrong-proxy-pass"));
    assert!(
        server.observed().passwords.len() == 2,
        "only the good ones got through"
    );
}

#[tokio::test]
async fn http_connect_with_and_without_credentials() {
    let server = TestServer::start("host_a").await;
    let guarded = TestProxy::http(Some(("me", "secret"))).await;
    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(proxy(
        ProxyKind::HttpConnect,
        guarded.port,
        Some(("me", "secret")),
    ));
    let session = go(options).await.unwrap();
    assert_eq!(guarded.targets(), [server.address.to_string()]);
    session
        .open_shell(&netkitty_ssh::PtyOptions::new(80, 24))
        .await
        .unwrap();

    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(proxy(ProxyKind::HttpConnect, guarded.port, None));
    let error = go(options).await.unwrap_err();
    assert!(error.to_string().contains("needs a username"), "{error}");
}

#[tokio::test]
async fn the_proxy_carries_only_the_first_hop() {
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let socks = TestProxy::socks5(None).await;
    let mut options = ConnectOptions::new(
        "127.0.0.1",
        target.address.port(),
        USER,
        saved_password(PASSWORD),
    );
    options.jump_hosts = vec![JumpHost::new(
        "127.0.0.1",
        jump.address.port(),
        USER,
        saved_password(PASSWORD),
    )];
    options.proxy = Some(proxy(ProxyKind::Socks5, socks.port, None));
    let session = go(options).await.unwrap();
    assert_eq!(socks.targets(), [jump.address.to_string()]);
    session
        .open_shell(&netkitty_ssh::PtyOptions::new(80, 24))
        .await
        .unwrap();
    assert!(target.observed().pty.is_some());
}

#[tokio::test]
async fn an_unreachable_proxy_is_a_proxy_error_naming_it() {
    let server = TestServer::start("host_a").await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(proxy(ProxyKind::HttpConnect, port, None));
    let error = go(options).await.unwrap_err();
    assert!(matches!(error, SshError::Proxy(_)), "{error}");
    assert!(
        error.to_string().contains(&format!("127.0.0.1:{port}")),
        "{error}"
    );
}

#[test]
fn proxy_debug_output_hides_the_password() {
    let options = proxy(ProxyKind::Socks5, 1, Some(("user", "hunter2-do-not-log")));
    assert!(!format!("{options:?}").contains("hunter2"));
}
