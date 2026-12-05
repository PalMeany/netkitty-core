//! Key types, import formats and certificates.

mod support;

use std::sync::Arc;

use netkitty_ssh::{
    CancelToken, ConnectOptions, Credentials, KeyCredential, KeyFormat, KeyType, MemoryKnownHosts,
    SshError, check_certificate_for_key, connect, generate_key, import_private_key,
    inspect_certificate, inspect_private_key,
};
use russh::MethodKind;
use support::{AuthPolicy, KEY_PASSPHRASE, Prompt, TestServer, Typist, USER, fixture};
use zeroize::Zeroizing;

#[test]
fn every_key_type_generates_and_reads_back() {
    let cases = [
        (KeyType::Ed25519, "ed25519", "ssh-ed25519 "),
        (KeyType::Rsa2048, "rsa", "ssh-rsa "),
        (KeyType::Rsa3072, "rsa", "ssh-rsa "),
        (KeyType::Rsa4096, "rsa", "ssh-rsa "),
        (KeyType::EcdsaP256, "ecdsa", "ecdsa-sha2-nistp256 "),
        (KeyType::EcdsaP384, "ecdsa", "ecdsa-sha2-nistp384 "),
        (KeyType::EcdsaP521, "ecdsa", "ecdsa-sha2-nistp521 "),
    ];
    for (kind, algorithm, prefix) in cases {
        let generated = generate_key(kind, "made here").unwrap();
        assert_eq!(generated.info.algorithm, algorithm, "{kind:?}");
        assert!(
            generated.info.public_openssh.starts_with(prefix),
            "{kind:?}"
        );
        assert!(generated.info.public_openssh.ends_with(" made here"));
        assert!(
            generated
                .private_openssh
                .contains("BEGIN OPENSSH PRIVATE KEY")
        );
        assert_eq!(
            inspect_private_key(&generated.private_openssh, None).unwrap(),
            generated.info
        );
        if kind == KeyType::Rsa4096 {
            let key = russh::keys::decode_secret_key(&generated.private_openssh, None).unwrap();
            let bits = key
                .public_key()
                .key_data()
                .rsa()
                .unwrap()
                .n()
                .as_positive_bytes()
                .unwrap()
                .len()
                * 8;
            assert_eq!(bits, 4096);
        }
    }
}

#[test]
fn pem_formats_import_as_openssh() {
    for (name, passphrase, algorithm) in [
        ("pem_rsa_pkcs1", None, "rsa"),
        ("pem_rsa_pkcs1_encrypted", Some(KEY_PASSPHRASE), "rsa"),
        ("pem_ecdsa_sec1", None, "ecdsa"),
        ("pem_ecdsa_pkcs8", None, "ecdsa"),
        ("pem_ecdsa_pkcs8_encrypted", Some(KEY_PASSPHRASE), "ecdsa"),
        ("pem_rsa_pkcs8", None, "rsa"),
        ("pem_ed25519_pkcs8", None, "ed25519"),
    ] {
        let text = fixture(name);
        let imported =
            import_private_key(&text, passphrase).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(imported.format, KeyFormat::Converted, "{name}");
        assert_eq!(imported.info.algorithm, algorithm, "{name}");
        assert!(
            imported.passphrase.is_none(),
            "{name}: converted keys are unencrypted"
        );
        assert!(
            imported
                .private_openssh
                .contains("BEGIN OPENSSH PRIVATE KEY")
        );
        // The same key, now readable with no passphrase.
        assert_eq!(
            inspect_private_key(&imported.private_openssh, None).unwrap(),
            imported.info,
            "{name}"
        );
        if passphrase.is_some() {
            assert!(matches!(
                import_private_key(&text, None),
                Err(SshError::InvalidKey)
            ));
            assert!(matches!(
                import_private_key(&text, Some("wrong")),
                Err(SshError::InvalidKey)
            ));
        }
    }
}

/// PKCS#8 EC keys with explicit curve parameters are not read. The error is the plain one.
#[test]
fn a_pkcs8_key_with_explicit_curve_parameters_is_refused_cleanly() {
    let text = fixture("pem_ecdsa_pkcs8_explicit_curve");
    assert!(matches!(
        import_private_key(&text, None),
        Err(SshError::InvalidKey)
    ));
}

#[test]
fn openssh_keys_are_kept_as_they_are() {
    let encrypted = fixture("id_encrypted");
    let imported = import_private_key(&encrypted, Some(KEY_PASSPHRASE)).unwrap();
    assert_eq!(imported.format, KeyFormat::OpenSsh);
    assert_eq!(*imported.private_openssh, encrypted);
    assert_eq!(
        imported.passphrase.as_deref().map(String::as_str),
        Some(KEY_PASSPHRASE)
    );

    // A passphrase given for a key that has none is not kept.
    let plain = fixture("id_ed25519");
    let imported = import_private_key(&plain, Some("unneeded")).unwrap();
    assert!(imported.passphrase.is_none());
    assert!(!format!("{imported:?}").contains("PRIVATE KEY"));
}

/// A user certificate for `key`, signed by `ca`, for `principal`.
fn certificate_for(
    key: &str,
    ca: &str,
    principal: &str,
    cert_type: russh::keys::ssh_key::certificate::CertType,
) -> String {
    use russh::keys::ssh_key::certificate::Builder;
    let key = russh::keys::decode_secret_key(&fixture(key), None).unwrap();
    let ca = russh::keys::decode_secret_key(&fixture(ca), None).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = Builder::new_with_random_nonce(
        &mut russh::keys::key::safe_rng(),
        key.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder.serial(7).unwrap();
    builder.key_id("fixture-cert").unwrap();
    builder.cert_type(cert_type).unwrap();
    builder.valid_principal(principal).unwrap();
    builder.sign(&ca).unwrap().to_openssh().unwrap()
}

fn user_certificate(key: &str, principal: &str) -> String {
    certificate_for(
        key,
        "host_b",
        principal,
        russh::keys::ssh_key::certificate::CertType::User,
    )
}

#[test]
fn certificates_are_read_and_matched_to_their_key() {
    let certificate = user_certificate("id_ed25519", USER);
    let info = inspect_certificate(&certificate).unwrap();
    assert_eq!(info.algorithm, "ssh-ed25519-cert-v01@openssh.com");
    assert!(info.is_user);
    assert_eq!(info.key_id, "fixture-cert");
    assert_eq!(info.serial, 7);
    assert_eq!(info.principals, [USER]);
    let ca = russh::keys::decode_secret_key(&fixture("host_b"), None).unwrap();
    assert_eq!(
        info.ca_fingerprint_sha256,
        ca.public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );
    check_certificate_for_key(&certificate, &fixture("id_ed25519"), None).unwrap();
    let other = check_certificate_for_key(&certificate, &fixture("id_ecdsa"), None).unwrap_err();
    assert!(other.to_string().contains("another key"), "{other}");
    let host = certificate_for(
        "id_ed25519",
        "host_b",
        USER,
        russh::keys::ssh_key::certificate::CertType::Host,
    );
    assert!(check_certificate_for_key(&host, &fixture("id_ed25519"), None).is_err());
    assert!(inspect_certificate("ssh-ed25519 AAAA").is_err());
}

fn certificate_options(
    server: &TestServer,
    key: &str,
    certificate: Option<String>,
) -> ConnectOptions {
    ConnectOptions::new(
        "127.0.0.1",
        server.address.port(),
        USER,
        Credentials {
            key: Some(KeyCredential {
                private_openssh: Zeroizing::new(fixture(key)),
                passphrase: None,
                certificate,
            }),
            password: None,
        },
    )
}

async fn sign_in(options: ConnectOptions) -> netkitty_ssh::Result<netkitty_ssh::Session> {
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
}

/// A server that only trusts certificates from the `host_b` CA, and no plain key.
fn certificates_only() -> AuthPolicy {
    AuthPolicy {
        reject_keys: true,
        trusted_ca: Some("host_b"),
        ..AuthPolicy::offering(&[MethodKind::PublicKey])
    }
}

#[tokio::test]
async fn a_certificate_signs_in_where_the_plain_key_cannot() {
    for key in ["id_ed25519", "id_ecdsa", "id_rsa"] {
        let server = TestServer::start_with("host_a", certificates_only()).await;
        let certificate = user_certificate(key, USER);
        sign_in(certificate_options(&server, key, Some(certificate)))
            .await
            .unwrap_or_else(|error| panic!("{key}: {error}"));
        assert_eq!(server.observed().certificates, ["fixture-cert"], "{key}");

        let error = sign_in(certificate_options(&server, key, None))
            .await
            .unwrap_err();
        assert!(
            matches!(error, SshError::AuthFailed { .. }),
            "{key}: {error}"
        );
    }
}

#[tokio::test]
async fn a_refused_certificate_falls_back_to_the_plain_key() {
    let server = TestServer::start_with(
        "host_a",
        AuthPolicy {
            trusted_ca: Some("host_b"),
            ..AuthPolicy::offering(&[MethodKind::PublicKey])
        },
    )
    .await;
    // Signed for another user, so the server turns it down.
    let certificate = user_certificate("id_ed25519", "someone-else");
    sign_in(certificate_options(
        &server,
        "id_ed25519",
        Some(certificate),
    ))
    .await
    .unwrap();
    assert!(server.observed().certificates.is_empty());
}

#[tokio::test]
async fn a_certificate_for_another_key_is_ignored() {
    let server = TestServer::start_with("host_a", certificates_only()).await;
    let certificate = user_certificate("id_ecdsa", USER);
    let error = sign_in(certificate_options(
        &server,
        "id_ed25519",
        Some(certificate),
    ))
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::AuthFailed { .. }), "{error}");
}
