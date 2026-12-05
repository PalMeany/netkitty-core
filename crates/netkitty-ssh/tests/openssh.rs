//! Interop with a real OpenSSH server. It is opt-in, because no normal test may depend on
//! the machine's sshd. Set `NETKITTY_TEST_SSHD` to the sshd binary, and this starts a
//! private unprivileged instance on a loopback port, using a config in a temp directory.
//! It logs in as the current user, with a key that only that instance accepts. Finishing
//! keyboard-interactive would take the user's real password through PAM, so these tests
//! stop at the first real prompt instead.
//!
//! ```sh
//! NETKITTY_TEST_SSHD=/usr/sbin/sshd cargo test -p netkitty-ssh --test openssh -- --nocapture
//! ```

mod support;

use std::fs::Permissions;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use netkitty_ssh::{
    AuthKind, CancelToken, ConnectOptions, Credentials, DynamicForward, LocalForward,
    MemoryKnownHosts, PromptKind, PtyOptions, RemoteForward, Session, ShellEvent, ShellSession,
    SshError, connect,
};
use support::{Prompt, Typist, fixture, saved_key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(15);

struct Sshd {
    child: Child,
    port: u16,
    dir: tempfile::TempDir,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_private(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// `extra` goes first in the config, because the first value of a keyword wins.
fn start_sshd(binary: &str, extra: &str) -> Sshd {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let host_key = path.join("host_key");
    write_private(&host_key, &fixture("host_a"));
    let authorized = path.join("authorized_keys");
    write_private(&authorized, &fixture("id_ed25519.pub"));
    let sftp_server = ["/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server"]
        .into_iter()
        .find(|candidate| std::path::Path::new(candidate).exists())
        .expect("sftp-server");
    let config = path.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "{extra}Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\nPidFile {pid}\n\
             AuthorizedKeysFile {authorized}\nStrictModes no\nUsePAM no\n\
             PasswordAuthentication no\nAllowTcpForwarding yes\nGatewayPorts no\n\
             Subsystem sftp {sftp_server}\n",
            host = host_key.display(),
            pid = path.join("sshd.pid").display(),
            authorized = authorized.display(),
        ),
    )
    .unwrap();
    let child = Command::new(binary)
        .args(["-D", "-e", "-f"])
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start sshd");
    let sshd = Sshd { child, port, dir };
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return sshd;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("sshd did not start");
}

async fn read_until(shell: &mut ShellSession, needle: &str) -> String {
    let mut seen = Vec::new();
    loop {
        match timeout(WAIT, shell.next_event()).await {
            Ok(Some(ShellEvent::Output(bytes))) => {
                seen.extend_from_slice(&bytes);
                if String::from_utf8_lossy(&seen).contains(needle) {
                    return String::from_utf8_lossy(&seen).into_owned();
                }
            }
            other => panic!(
                "wanted {needle:?}, got {other:?} after {:?}",
                String::from_utf8_lossy(&seen)
            ),
        }
    }
}

async fn echo_service() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

async fn round_trip(stream: &mut TcpStream, message: &[u8]) {
    stream.write_all(message).await.unwrap();
    let mut reply = vec![0u8; message.len()];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .expect("no reply")
        .unwrap();
    assert_eq!(reply, message);
}

fn sshd_binary(test: &str) -> Option<String> {
    let binary = std::env::var("NETKITTY_TEST_SSHD").ok();
    if binary.is_none() {
        let _ = writeln!(
            std::io::stderr(),
            "\nSKIPPED {test}: NETKITTY_TEST_SSHD is not set.\n"
        );
    }
    binary
}

fn options(sshd: &Sshd, credentials: Credentials) -> ConnectOptions {
    let mut options = ConnectOptions::new(
        "127.0.0.1",
        sshd.port,
        std::env::var("USER").expect("USER"),
        credentials,
    );
    options.keepalive_secs = Some(5);
    options
}

async fn sign_in(options: ConnectOptions, typist: &Arc<Typist>) -> netkitty_ssh::Result<Session> {
    connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        typist.clone(),
        &CancelToken::new(),
    )
    .await
}

/// Without PAM, sshd has no keyboard-interactive backend, but it still lists the method
/// and it still applies `AuthenticationMethods`.
#[tokio::test]
async fn real_openssh_continues_after_partial_success() {
    let Some(binary) = sshd_binary("real_openssh_continues_after_partial_success") else {
        return;
    };
    let sshd = start_sshd(
        &binary,
        "KbdInteractiveAuthentication yes\n\
         AuthenticationMethods publickey,keyboard-interactive\n",
    );
    let typist = Typist::silent();

    let error = sign_in(
        options(&sshd, saved_key(&fixture("id_ed25519"), None)),
        &typist,
    )
    .await
    .expect_err("no backend can finish the second step");
    match error {
        SshError::AuthFailed {
            attempted, offered, ..
        } => {
            assert_eq!(
                attempted,
                vec![AuthKind::PublicKey, AuthKind::KeyboardInteractive]
            );
            assert_eq!(
                offered,
                vec![AuthKind::PublicKey, AuthKind::KeyboardInteractive]
            );
        }
        other => panic!("{other}"),
    }
}

/// A real PAM conversation, on the stock `sshd` PAM service. Cancelling at the prompt
/// means no password is ever checked, so this cannot count against the user's account.
#[tokio::test]
async fn real_openssh_pam_prompt_reaches_the_prompter() {
    let Some(binary) = sshd_binary("real_openssh_pam_prompt_reaches_the_prompter") else {
        return;
    };
    let sshd = start_sshd(&binary, "UsePAM yes\nKbdInteractiveAuthentication yes\n");
    let typist = Typist::typing(vec![None]);

    let error = sign_in(options(&sshd, Credentials::default()), &typist)
        .await
        .expect_err("cancelled");
    assert!(matches!(error, SshError::AuthCancelled), "{error}");
    let asked = typist.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].kind, PromptKind::KeyboardInteractive);
    assert_eq!(asked[0].fields.len(), 1, "{asked:?}");
    assert!(asked[0].fields[0].text.to_lowercase().contains("password"));
    assert!(!asked[0].fields[0].echo);
}

#[tokio::test]
async fn real_openssh_server() {
    let Some(binary) = sshd_binary("real_openssh_server") else {
        return;
    };
    let sshd = start_sshd(&binary, "");
    let known = Arc::new(MemoryKnownHosts::default());
    let prompt = Prompt::answering(true);
    let session = connect(
        options(&sshd, saved_key(&fixture("id_ed25519"), None)),
        known.clone(),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .expect("connect");
    assert_eq!(prompt.times_asked(), 1);
    assert!(fixture("host_a.pub").contains(&known.entries()[0].public_key));

    // A real PTY and a real shell.
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell
        .write(b"stty size; echo marker-$((40+2))\n")
        .await
        .unwrap();
    let output = read_until(&mut shell, "marker-42").await;
    assert!(output.contains("24 80"), "{output}");
    shell.resize(132, 43).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    shell
        .write(b"stty size; echo marker-$((50+2))\n")
        .await
        .unwrap();
    let output = read_until(&mut shell, "marker-52").await;
    assert!(output.contains("43 132"), "{output}");
    shell.write(b"exit 3\n").await.unwrap();
    let status = loop {
        match timeout(WAIT, shell.next_event()).await.expect("shell end") {
            Some(ShellEvent::Output(_)) => {}
            Some(ShellEvent::Closed { exit_status }) => break exit_status,
            None => panic!("no close event"),
        }
    };
    assert_eq!(status, Some(3));

    // The real sftp-server.
    let sftp = session.open_sftp().await.unwrap();
    let base = sshd.dir.path().join("sftp");
    let base = base.to_str().unwrap().to_owned();
    sftp.mkdir(&base).await.unwrap();
    let local = sshd.dir.path().join("source.bin");
    let data: Vec<u8> = (0..1_000_000u32).map(|index| (index % 253) as u8).collect();
    std::fs::write(&local, &data).unwrap();
    let remote = format!("{base}/copy.bin");
    let cancel = CancelToken::new();
    let progress = |_: u64, _: Option<u64>| {};
    sftp.upload(&local, &remote, &progress, &cancel)
        .await
        .unwrap();
    let back = sshd.dir.path().join("back.bin");
    sftp.download(&remote, &back, &progress, &cancel)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), data);

    // A private file stays private, in both directions.
    let private = sshd.dir.path().join("private.key");
    std::fs::write(&private, b"PRIVATE").unwrap();
    std::fs::set_permissions(&private, Permissions::from_mode(0o600)).unwrap();
    let remote_private = format!("{base}/private.key");
    sftp.upload(&private, &remote_private, &progress, &cancel)
        .await
        .unwrap();
    let stat = sftp.stat(&remote_private).await.unwrap();
    assert_eq!(stat.permissions, Some(0o600));
    let private_back = sshd.dir.path().join("private.back");
    sftp.download(&remote_private, &private_back, &progress, &cancel)
        .await
        .unwrap();
    let local_mode = std::fs::metadata(&private_back)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(local_mode & 0o777, 0o600);
    sftp.delete(&remote_private).await.unwrap();

    // A real server refuses a plain rename over an existing file.
    sftp.chmod(&remote, 0o640).await.unwrap();
    std::fs::write(&local, b"second version").unwrap();
    sftp.upload(&local, &remote, &progress, &cancel)
        .await
        .unwrap();
    assert_eq!(sftp.list(&base).await.unwrap().len(), 1);
    assert_eq!(sftp.stat(&remote).await.unwrap().permissions, Some(0o640));
    sftp.download(&remote, &back, &progress, &cancel)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), b"second version");
    assert!(
        sftp.download(&format!("{base}/missing"), &back, &progress, &cancel)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&back).unwrap(), b"second version");
    std::fs::write(&local, &data).unwrap();
    sftp.upload(&local, &remote, &progress, &cancel)
        .await
        .unwrap();

    sftp.chmod(&remote, 0o640).await.unwrap();
    let stat = sftp.stat(&remote).await.unwrap();
    assert_eq!(stat.permissions, Some(0o640));
    assert_eq!(stat.size, Some(data.len() as u64));
    let renamed = format!("{base}/renamed.bin");
    sftp.rename(&remote, &renamed).await.unwrap();
    assert_eq!(sftp.list(&base).await.unwrap()[0].name, "renamed.bin");
    sftp.delete(&renamed).await.unwrap();
    sftp.delete(&base).await.unwrap();

    // All three kinds of forwarding through the real server.
    let echo = echo_service().await;
    let forward = session
        .forward_local(LocalForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: "127.0.0.1".to_owned(),
            dest_port: echo,
        })
        .await
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    round_trip(&mut stream, b"local forward").await;

    let forward = session
        .forward_remote(RemoteForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: "127.0.0.1".to_owned(),
            dest_port: echo,
        })
        .await
        .unwrap();
    assert_ne!(forward.port(), 0);
    let mut stream = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    round_trip(&mut stream, b"remote forward").await;
    forward.stop().await.unwrap();

    let forward = session
        .forward_dynamic(DynamicForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
        })
        .await
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    let mut request = vec![5, 1, 0, 3, 9];
    request.extend_from_slice(b"localhost");
    request.extend_from_slice(&echo.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[1], 0, "SOCKS success");
    round_trip(&mut stream, b"dynamic forward").await;

    session.close().await.unwrap();
}

/// `AcceptEnv` decides: an accepted variable reaches the shell, and a refused one is only a
/// warning in the log.
#[tokio::test]
async fn real_openssh_env_reaches_the_shell() {
    let Some(binary) = sshd_binary("real_openssh_env_reaches_the_shell") else {
        return;
    };
    let sshd = start_sshd(&binary, "AcceptEnv NK_TEST_*\n");
    let mut options = options(&sshd, saved_key(&fixture("id_ed25519"), None));
    options.env = vec![
        ("NK_TEST_VALUE".to_owned(), "from-netkitty".to_owned()),
        ("NK_OTHER".to_owned(), "refused".to_owned()),
    ];
    let session = sign_in(options, &Typist::silent()).await.expect("connect");
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell
        .write(b"echo \"marker-$NK_TEST_VALUE-${NK_OTHER:-unset}-$((40+2))\"\n")
        .await
        .unwrap();
    let output = read_until(&mut shell, "-42").await;
    assert!(output.contains("marker-from-netkitty-unset-42"), "{output}");
    let warnings: Vec<_> = session
        .log()
        .into_iter()
        .filter(|entry| entry.level == netkitty_ssh::LogLevel::Warning)
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].message.contains("NK_OTHER"));
    session.close().await.unwrap();
}

/// Through one real sshd to another, as `ssh -J` would go.
#[tokio::test]
async fn real_openssh_jump_host() {
    let Some(binary) = sshd_binary("real_openssh_jump_host") else {
        return;
    };
    let jump = start_sshd(&binary, "");
    let target = start_sshd(&binary, "");
    let user = std::env::var("USER").expect("USER");
    let mut options = options(&target, saved_key(&fixture("id_ed25519"), None));
    options.jump_hosts = vec![netkitty_ssh::JumpHost::new(
        "127.0.0.1",
        jump.port,
        user,
        saved_key(&fixture("id_ed25519"), None),
    )];
    let known = Arc::new(MemoryKnownHosts::default());
    let prompt = Prompt::answering(true);
    let session = connect(
        options,
        known.clone(),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .expect("connect through the jump host");
    assert_eq!(prompt.times_asked(), 2);
    assert_eq!(known.entries().len(), 2);
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    // The shell's sshd is the one that saw the connection from the jump host.
    shell
        .write(b"echo \"marker-${SSH_CONNECTION##* }-$((40+2))\"\n")
        .await
        .unwrap();
    let output = read_until(&mut shell, "-42").await;
    assert!(
        output.contains(&format!("marker-{}-42", target.port)),
        "{output}"
    );
    session.close().await.unwrap();
}

/// A local agent holding the fixture key, served by russh's agent server on a socket in a
/// temp directory. Nothing touches the user's own agent.
async fn fixture_agent(dir: &std::path::Path) -> std::path::PathBuf {
    use russh::keys::agent::client::AgentClient;
    let socket = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async move {
        let accepted = listener.accept().await.map(|(stream, _)| stream);
        Some((accepted, listener))
    });
    tokio::spawn(russh::keys::agent::server::serve(Box::pin(incoming), ()));
    let key = russh::keys::decode_secret_key(&fixture("id_ecdsa"), None).unwrap();
    let mut client = AgentClient::connect_uds(&socket).await.unwrap();
    client.add_identity(&key, &[]).await.unwrap();
    socket
}

/// The real sshd hands the forwarded agent to the shell, and `ssh-add -l` there lists the
/// key held by the local agent.
#[tokio::test]
async fn real_openssh_agent_forwarding() {
    let Some(binary) = sshd_binary("real_openssh_agent_forwarding") else {
        return;
    };
    let sshd = start_sshd(&binary, "AllowAgentForwarding yes\n");
    let agent_dir = tempfile::tempdir().unwrap();
    let socket = fixture_agent(agent_dir.path()).await;
    let mut options = options(&sshd, saved_key(&fixture("id_ed25519"), None));
    options.agent_forwarding = true;
    options.agent_socket = Some(socket);
    let session = sign_in(options, &Typist::silent()).await.expect("connect");
    let mut shell = session.open_shell(&PtyOptions::new(200, 24)).await.unwrap();
    shell
        .write(b"ssh-add -l; echo marker-$((40+2))\n")
        .await
        .unwrap();
    let output = read_until(&mut shell, "marker-42").await;
    let expected = russh::keys::decode_secret_key(&fixture("id_ecdsa"), None)
        .unwrap()
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    assert!(output.contains(&expected), "{output}");
    assert!(
        session
            .log()
            .iter()
            .any(|entry| entry.message == "Agent forwarding is on")
    );
    session.close().await.unwrap();
}

/// An authenticated SOCKS5 proxy carries the connection to a real jump host, which reaches
/// a second real sshd.
#[tokio::test]
async fn real_openssh_through_a_proxy_and_a_jump_host() {
    let Some(binary) = sshd_binary("real_openssh_through_a_proxy_and_a_jump_host") else {
        return;
    };
    let jump = start_sshd(&binary, "");
    let target = start_sshd(&binary, "");
    let socks = support::TestProxy::socks5(Some(("proxy-user", "proxy-pass"))).await;
    let user = std::env::var("USER").expect("USER");
    let mut options = options(&target, saved_key(&fixture("id_ed25519"), None));
    options.jump_hosts = vec![netkitty_ssh::JumpHost::new(
        "127.0.0.1",
        jump.port,
        user,
        saved_key(&fixture("id_ed25519"), None),
    )];
    options.proxy = Some(netkitty_ssh::ProxyOptions {
        kind: netkitty_ssh::ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: socks.port,
        username: Some("proxy-user".to_owned()),
        password: Some(zeroize::Zeroizing::new("proxy-pass".to_owned())),
    });
    let session = sign_in(options, &Typist::silent()).await.expect("connect");
    assert_eq!(socks.targets(), [format!("127.0.0.1:{}", jump.port)]);
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell
        .write(b"echo \"marker-${SSH_CONNECTION##* }-$((40+2))\"\n")
        .await
        .unwrap();
    let output = read_until(&mut shell, "-42").await;
    assert!(
        output.contains(&format!("marker-{}-42", target.port)),
        "{output}"
    );
    session.close().await.unwrap();
}

/// RSA keys sign with SHA-2 only: sshd here accepts one of the two at a time.
#[tokio::test]
async fn real_openssh_rsa_with_sha2_signatures() {
    let Some(binary) = sshd_binary("real_openssh_rsa_with_sha2_signatures") else {
        return;
    };
    let keys = tempfile::tempdir().unwrap();
    let authorized = keys.path().join("authorized_rsa");
    write_private(&authorized, &fixture("id_rsa.pub"));
    for algorithm in ["rsa-sha2-256", "rsa-sha2-512"] {
        let sshd = start_sshd(
            &binary,
            &format!(
                "AuthorizedKeysFile {}\nPubkeyAcceptedAlgorithms {algorithm}\n",
                authorized.display()
            ),
        );
        let session = sign_in(
            options(&sshd, saved_key(&fixture("id_rsa"), None)),
            &Typist::silent(),
        )
        .await
        .unwrap_or_else(|error| panic!("{algorithm}: {error}"));
        session.close().await.unwrap();
    }
}

/// A user certificate signed by a CA that sshd trusts, for keys sshd does not know.
fn openssh_certificate(key: &str, principal: &str) -> String {
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    let key = russh::keys::decode_secret_key(&fixture(key), None).unwrap();
    let ca = russh::keys::decode_secret_key(&fixture("host_b"), None).unwrap();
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
    builder.key_id("netkitty-test").unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.valid_principal(principal).unwrap();
    builder.sign(&ca).unwrap().to_openssh().unwrap()
}

#[tokio::test]
async fn real_openssh_certificate_authentication() {
    let Some(binary) = sshd_binary("real_openssh_certificate_authentication") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pub");
    write_private(&ca, &fixture("host_b.pub"));
    let sshd = start_sshd(&binary, &format!("TrustedUserCAKeys {}\n", ca.display()));
    let user = std::env::var("USER").expect("USER");
    for key in ["id_ecdsa", "id_rsa"] {
        // Neither key is in authorized_keys, so only the certificate can sign in.
        let without = sign_in(
            options(&sshd, saved_key(&fixture(key), None)),
            &Typist::silent(),
        )
        .await
        .expect_err("the plain key is unknown");
        assert!(matches!(without, SshError::AuthFailed { .. }), "{without}");

        let mut credentials = saved_key(&fixture(key), None);
        credentials.key.as_mut().unwrap().certificate = Some(openssh_certificate(key, &user));
        let session = sign_in(options(&sshd, credentials), &Typist::silent())
            .await
            .unwrap_or_else(|error| panic!("{key}: {error}"));
        session.close().await.unwrap();
    }
}
