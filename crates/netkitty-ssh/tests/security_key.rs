//! FIDO2 security keys against the in-process server, with a software token standing in
//! for the USB one, so no test needs a physical key.

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use netkitty_ssh::{
    AuthKind, CancelToken, GeneratedKey, KeyFormat, MemoryKnownHosts, SecurityKeys, Session,
    SkAlgorithm, SkPurpose, SshError, connect, import_private_key, inspect_private_key,
};
use support::{
    AuthPolicy, PASSWORD, Prompt, SoftwareToken, TestServer, TokenUser, Typist, key_options,
    saved_password,
};

fn keys(token: &Arc<SoftwareToken>, user: &Arc<TokenUser>) -> SecurityKeys {
    SecurityKeys {
        device: token.clone(),
        prompter: Some(user.clone()),
    }
}

async fn made(keys: &SecurityKeys, algorithm: SkAlgorithm, require_pin: bool) -> GeneratedKey {
    keys.generate(algorithm, require_pin, "alice@laptop")
        .await
        .unwrap()
}

/// A server that takes only keys, so a failure is not followed by a password prompt.
async fn server_trusting(key: &GeneratedKey) -> TestServer {
    TestServer::start_with(
        "host_a",
        AuthPolicy {
            extra_authorized: vec![key.info.public_openssh.clone()],
            ..AuthPolicy::offering(&[russh::MethodKind::PublicKey])
        },
    )
    .await
}

async fn sign_in(
    server: &TestServer,
    key: &GeneratedKey,
    keys: Option<SecurityKeys>,
) -> netkitty_ssh::Result<Session> {
    let mut options = key_options(server, &key.private_openssh, None);
    options.security_keys = keys;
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
async fn ed25519_and_ecdsa_keys_sign_in_with_a_touch() {
    for (algorithm, name, prefix) in [
        (
            SkAlgorithm::Ed25519,
            "sk-ed25519",
            "sk-ssh-ed25519@openssh.com ",
        ),
        (
            SkAlgorithm::EcdsaP256,
            "sk-ecdsa",
            "sk-ecdsa-sha2-nistp256@openssh.com ",
        ),
    ] {
        let token = Arc::new(SoftwareToken::default());
        let user = TokenUser::typing(vec![]);
        let keys = keys(&token, &user);
        let key = made(&keys, algorithm, false).await;
        assert_eq!(key.info.algorithm, name);
        assert!(key.info.public_openssh.starts_with(prefix));
        let server = server_trusting(&key).await;
        let session = sign_in(&server, &key, Some(keys)).await.unwrap();
        assert!(!session.is_closed());
        assert_eq!(token.calls(), ["make", "sign"], "{name}");
        assert_eq!(user.touches.load(Ordering::SeqCst), 2);
        assert_eq!(user.finished.load(Ordering::SeqCst), 2);
        assert!(user.asked.lock().unwrap().is_empty(), "no PIN asked");
    }
}

#[tokio::test]
async fn a_token_with_a_pin_asks_for_it_and_again_after_a_wrong_one() {
    let token = SoftwareToken::with_pin("4242");
    let user = TokenUser::typing(vec![Some("4242"), Some("1111"), Some("4242")]);
    let keys = keys(&token, &user);
    let key = made(&keys, SkAlgorithm::Ed25519, true).await;
    let server = server_trusting(&key).await;
    sign_in(&server, &key, Some(keys)).await.unwrap();
    assert_eq!(token.calls(), ["make pin", "sign pin"]);
    let asked = user.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 3);
    assert_eq!(asked[0].0.purpose, SkPurpose::Generate);
    let (notice, retry) = &asked[1];
    assert_eq!(notice.purpose, SkPurpose::SignIn);
    assert_eq!(notice.username.as_deref(), Some("alice"));
    assert_eq!(notice.host.as_deref(), Some("127.0.0.1"));
    assert!(
        notice
            .key_fingerprint
            .as_deref()
            .unwrap()
            .starts_with("SHA256:")
    );
    assert!(!retry);
    assert!(asked[2].1, "asked again after a wrong PIN");
}

#[tokio::test]
async fn the_pin_is_asked_only_when_the_token_wants_it() {
    let token = SoftwareToken::with_pin("4242");
    let user = TokenUser::typing(vec![Some("4242"), Some("4242")]);
    let keys = keys(&token, &user);
    // Made without verify-required, so the PIN is asked only once the token says so.
    let key = made(&keys, SkAlgorithm::EcdsaP256, false).await;
    let server = server_trusting(&key).await;
    sign_in(&server, &key, Some(keys)).await.unwrap();
    assert_eq!(user.asked.lock().unwrap().len(), 2);
    assert_eq!(
        user.touches.load(Ordering::SeqCst),
        4,
        "one failed try each"
    );
}

#[tokio::test]
async fn cancelling_the_pin_cancels_the_sign_in() {
    let token = SoftwareToken::with_pin("4242");
    let user = TokenUser::typing(vec![Some("4242"), None]);
    let keys = keys(&token, &user);
    let key = made(&keys, SkAlgorithm::Ed25519, true).await;
    let server = server_trusting(&key).await;
    let error = sign_in(&server, &key, Some(keys)).await.unwrap_err();
    assert!(matches!(error, SshError::AuthCancelled), "{error:?}");
}

#[tokio::test]
async fn without_a_token_the_key_is_skipped_with_a_reason() {
    let token = Arc::new(SoftwareToken::default());
    let user = TokenUser::typing(vec![]);
    let key = made(&keys(&token, &user), SkAlgorithm::Ed25519, false).await;
    let error = sign_in(&server_trusting(&key).await, &key, None)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, SshError::SecurityKey(reason) if reason.contains("cannot use")),
        "{error:?}"
    );

    // With a password saved too, the password signs in.
    let server = TestServer::start("host_a").await;
    let mut options = key_options(&server, &key.private_openssh, None);
    options.credentials.password = saved_password(PASSWORD).password;
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn another_token_cannot_sign_and_says_so() {
    let first = Arc::new(SoftwareToken::default());
    let user = TokenUser::typing(vec![]);
    let key = made(&keys(&first, &user), SkAlgorithm::Ed25519, false).await;
    let server = server_trusting(&key).await;
    let other = Arc::new(SoftwareToken::default());
    let error = sign_in(&server, &key, Some(keys(&other, &user)))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, SshError::SecurityKey(reason) if reason.contains("does not hold")),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_server_that_does_not_trust_the_key_fails_normally() {
    let token = Arc::new(SoftwareToken::default());
    let user = TokenUser::typing(vec![]);
    let keys = keys(&token, &user);
    let key = made(&keys, SkAlgorithm::Ed25519, false).await;
    let server = TestServer::start_with(
        "host_a",
        AuthPolicy::offering(&[russh::MethodKind::PublicKey]),
    )
    .await;
    let error = sign_in(&server, &key, Some(keys)).await.unwrap_err();
    assert!(
        matches!(&error, SshError::AuthFailed { attempted, .. } if attempted == &[AuthKind::PublicKey]),
        "{error:?}"
    );
}

#[tokio::test]
async fn sk_key_files_import_as_they_are() {
    let token = Arc::new(SoftwareToken::default());
    let user = TokenUser::typing(vec![]);
    let key = made(&keys(&token, &user), SkAlgorithm::EcdsaP256, false).await;
    let imported = import_private_key(&key.private_openssh, None).unwrap();
    assert_eq!(imported.format, KeyFormat::OpenSsh);
    assert_eq!(imported.info, key.info);
    assert_eq!(
        imported.private_openssh.as_str(),
        key.private_openssh.as_str()
    );
    let info = inspect_private_key(&key.private_openssh, None).unwrap();
    assert_eq!(info.algorithm, "sk-ecdsa");
}
