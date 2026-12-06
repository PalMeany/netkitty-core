//! Starting Mosh over SSH against the in-process server's fake `mosh-server`.

mod support;

use std::sync::Arc;

use netkitty_ssh::{
    CancelToken, MemoryKnownHosts, MoshOptions, ProxyKind, ProxyOptions, SshError, connect,
};
use support::{
    MOSH_KEY, PASSWORD, Prompt, TestProxy, TestServer, Typist, logged_in, password_options,
};

#[tokio::test]
async fn starts_the_server_and_reads_port_and_key() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let options = MoshOptions {
        lang: Some("de_DE.UTF-8".to_owned()),
        ..MoshOptions::default()
    };
    let bootstrap = session.start_mosh_server(&options).await.unwrap();
    assert_eq!(bootstrap.ip.to_string(), "127.0.0.1");
    assert_eq!(bootstrap.port, 60007);
    assert_eq!(bootstrap.key.as_str(), MOSH_KEY);
    let requests = server.observed.lock().unwrap().requests.clone();
    assert_eq!(
        requests,
        ["exec mosh-server new -s -c 256 -l 'LANG=de_DE.UTF-8'"]
    );
    let log = format!("{:?}", session.log());
    assert!(!log.contains(MOSH_KEY), "the key is never logged");
    assert!(!format!("{bootstrap:?}").contains(MOSH_KEY));
}

#[tokio::test]
async fn a_missing_or_silent_server_is_explained() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let missing = MoshOptions {
        server_command: Some("missing-mosh".to_owned()),
        ..MoshOptions::default()
    };
    let error = session.start_mosh_server(&missing).await.unwrap_err();
    let text = error.to_string();
    assert!(matches!(error, SshError::Mosh(_)), "{error:?}");
    assert!(
        text.contains("not found") && text.contains("command not found"),
        "{text}"
    );
    let quiet = MoshOptions {
        server_command: Some("quiet".to_owned()),
        ..MoshOptions::default()
    };
    let text = session
        .start_mosh_server(&quiet)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("did not say") || text.contains("status 0"),
        "{text}"
    );
}

#[tokio::test]
async fn through_a_proxy_the_host_name_is_resolved_and_noted() {
    let server = TestServer::start("host_a").await;
    let proxy = TestProxy::socks5(None).await;
    let mut options = password_options(&server, PASSWORD);
    options.proxy = Some(ProxyOptions {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: proxy.port,
        username: None,
        password: None,
    });
    let session = connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let bootstrap = session
        .start_mosh_server(&MoshOptions::default())
        .await
        .unwrap();
    assert_eq!(bootstrap.ip.to_string(), "127.0.0.1");
    let log = session.log();
    assert!(
        log.iter()
            .any(|entry| entry.message.contains("straight to 127.0.0.1")),
        "{log:?}"
    );
}
