//! The proxy a connection's first hop goes through: SOCKS5 (RFC 1928, with RFC 1929
//! username and password) or HTTP `CONNECT` (with Basic authentication).

use core::fmt;
use std::net::IpAddr;

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::{Result, SshError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    HttpConnect,
}

impl fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Socks5 => "SOCKS5",
            Self::HttpConnect => "HTTP",
        })
    }
}

/// A proxy and its credentials. Authentication is used when `username` is set; the
/// password is wiped on drop and never shown.
pub struct ProxyOptions {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

impl fmt::Debug for ProxyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyOptions")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username.is_some())
            .field("password", &self.password.is_some())
            .finish()
    }
}

/// The longest proxy answer header read, so that a proxy cannot keep the client reading.
const MAX_HTTP_HEADER: usize = 16 * 1024;

fn failed(reason: impl Into<String>) -> SshError {
    SshError::Proxy(reason.into())
}

fn io_failed(error: std::io::Error) -> SshError {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => failed("the proxy closed the connection"),
        _ => failed(error.to_string()),
    }
}

/// Connects to `host:port` through the proxy, and returns the socket ready for SSH.
pub(crate) async fn dial(proxy: &ProxyOptions, host: &str, port: u16) -> Result<TcpStream> {
    let mut socket = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|error| {
            failed(format!(
                "could not reach the {} proxy {}:{}: {error}",
                proxy.kind, proxy.host, proxy.port
            ))
        })?;
    let _ = socket.set_nodelay(true);
    match proxy.kind {
        ProxyKind::Socks5 => socks5(&mut socket, proxy, host, port).await?,
        ProxyKind::HttpConnect => http_connect(&mut socket, proxy, host, port).await?,
    }
    Ok(socket)
}

const SOCKS_VERSION: u8 = 5;
const NO_AUTH: u8 = 0x00;
const USER_PASSWORD: u8 = 0x02;
const NO_ACCEPTABLE: u8 = 0xff;

fn socks_reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "general failure",
        0x02 => "not allowed by its rules",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

pub(crate) async fn socks5<S>(
    stream: &mut S,
    proxy: &ProxyOptions,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let credentials = proxy.username.as_deref().map(|username| {
        let password = proxy
            .password
            .as_ref()
            .map_or("", |password| password.as_str());
        (username, password)
    });
    if let Some((username, password)) = credentials
        && (username.len() > 255 || password.len() > 255)
    {
        return Err(failed("a SOCKS5 username or password is at most 255 bytes"));
    }
    let greeting: &[u8] = if credentials.is_some() {
        &[SOCKS_VERSION, 2, NO_AUTH, USER_PASSWORD]
    } else {
        &[SOCKS_VERSION, 1, NO_AUTH]
    };
    stream.write_all(greeting).await.map_err(io_failed)?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await.map_err(io_failed)?;
    if choice[0] != SOCKS_VERSION {
        return Err(failed("the proxy does not speak SOCKS5"));
    }
    match (choice[1], credentials) {
        (NO_AUTH, _) => {}
        (USER_PASSWORD, Some((username, password))) => {
            let mut request =
                Zeroizing::new(Vec::with_capacity(3 + username.len() + password.len()));
            request.push(1);
            request.push(username.len() as u8);
            request.extend_from_slice(username.as_bytes());
            request.push(password.len() as u8);
            request.extend_from_slice(password.as_bytes());
            stream.write_all(&request).await.map_err(io_failed)?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status).await.map_err(io_failed)?;
            if status[1] != 0 {
                return Err(failed("the SOCKS5 proxy rejected the username or password"));
            }
        }
        (NO_ACCEPTABLE, None) | (USER_PASSWORD, None) => {
            return Err(failed(
                "the SOCKS5 proxy needs a username and password, and none is set",
            ));
        }
        _ => {
            return Err(failed(
                "the SOCKS5 proxy accepts none of the offered ways to sign in",
            ));
        }
    }

    let mut request = vec![SOCKS_VERSION, 1, 0];
    match host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        Ok(IpAddr::V4(address)) => {
            request.push(1);
            request.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            request.push(4);
            request.extend_from_slice(&address.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            if name.is_empty() || name.len() > 255 {
                return Err(failed("a host name for SOCKS5 is 1 to 255 bytes"));
            }
            request.push(3);
            request.push(name.len() as u8);
            request.extend_from_slice(name);
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(io_failed)?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.map_err(io_failed)?;
    if reply[0] != SOCKS_VERSION {
        return Err(failed("the proxy does not speak SOCKS5"));
    }
    if reply[1] != 0 {
        return Err(failed(format!(
            "the SOCKS5 proxy could not connect to {host}:{port}: {}",
            socks_reply_text(reply[1])
        )));
    }
    let bound = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await.map_err(io_failed)?;
            usize::from(length[0])
        }
        _ => return Err(failed("the SOCKS5 proxy sent an unknown address type")),
    };
    let mut rest = vec![0u8; bound + 2];
    stream.read_exact(&mut rest).await.map_err(io_failed)?;
    Ok(())
}

/// Printable text from a proxy, which is untrusted, cut to a length fit for a message.
fn shown(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(120)
        .collect()
}

pub(crate) async fn http_connect<S>(
    stream: &mut S,
    proxy: &ProxyOptions,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    if authority.contains(['\r', '\n', ' ']) {
        return Err(failed("the host name cannot be sent to an HTTP proxy"));
    }
    let mut request = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if let Some(username) = &proxy.username {
        let password = proxy
            .password
            .as_ref()
            .map_or("", |password| password.as_str());
        if username.contains(':') {
            return Err(failed("an HTTP proxy username cannot contain a colon"));
        }
        let pair = Zeroizing::new(format!("{username}:{password}"));
        let encoded =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(pair.as_bytes()));
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(io_failed)?;

    // Byte by byte, so that nothing after the header, which is the SSH server's, is taken.
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= MAX_HTTP_HEADER {
            return Err(failed("the HTTP proxy sent an answer that is too long"));
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.map_err(io_failed)?;
        header.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&header);
    let status_line = text.lines().next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(failed("the proxy did not answer in HTTP"));
    }
    match code {
        "200" => Ok(()),
        "407" if proxy.username.is_some() => {
            Err(failed("the HTTP proxy rejected the username or password"))
        }
        "407" => Err(failed(
            "the HTTP proxy needs a username and password, and none is set",
        )),
        _ => Err(failed(format!(
            "the HTTP proxy could not connect to {authority}: {}",
            shown(status_line)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    fn options(kind: ProxyKind, credentials: Option<(&str, &str)>) -> ProxyOptions {
        ProxyOptions {
            kind,
            host: "proxy".to_owned(),
            port: 1,
            username: credentials.map(|(username, _)| username.to_owned()),
            password: credentials.map(|(_, password)| Zeroizing::new(password.to_owned())),
        }
    }

    /// Runs the client against a scripted proxy that answers `answer` and records what it
    /// was sent.
    async fn run(
        kind: ProxyKind,
        credentials: Option<(&str, &str)>,
        host: &str,
        answer: &[u8],
    ) -> (Result<()>, Vec<u8>, Vec<u8>) {
        let (mut client, mut server) = duplex(4096);
        server.write_all(answer).await.unwrap();
        // Nothing more comes, so a client wanting more sees the end instead of waiting.
        server.shutdown().await.unwrap();
        let proxy = options(kind, credentials);
        let result = match kind {
            ProxyKind::Socks5 => socks5(&mut client, &proxy, host, 22).await,
            ProxyKind::HttpConnect => http_connect(&mut client, &proxy, host, 22).await,
        };
        let mut left = vec![0u8; 64];
        let left_len =
            tokio::time::timeout(std::time::Duration::from_millis(50), client.read(&mut left))
                .await
                .map_or(0, |read| read.unwrap_or(0));
        left.truncate(left_len);
        drop(client);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        (result, sent, left)
    }

    const SOCKS_OK: [u8; 10] = [5, 0, 0, 1, 127, 0, 0, 1, 0, 22];

    #[tokio::test]
    async fn socks5_without_auth_by_name_and_by_address() {
        let mut answer = vec![5, NO_AUTH];
        answer.extend_from_slice(&SOCKS_OK);
        answer.extend_from_slice(b"SSH-2.0-x");
        let (result, sent, left) = run(ProxyKind::Socks5, None, "example.com", &answer).await;
        result.unwrap();
        let mut expected = vec![5, 1, 0, 5, 1, 0, 3, 11];
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&[0, 22]);
        assert_eq!(sent, expected);
        assert_eq!(
            left, b"SSH-2.0-x",
            "the server's banner is left in the stream"
        );

        let mut answer = vec![5, NO_AUTH];
        answer.extend_from_slice(&SOCKS_OK);
        let (result, sent, _) = run(ProxyKind::Socks5, None, "::1", &answer).await;
        result.unwrap();
        assert_eq!(sent[6], 4);
        assert_eq!(sent.len(), 3 + 4 + 16 + 2);
    }

    #[tokio::test]
    async fn socks5_with_username_and_password() {
        let mut answer = vec![5, USER_PASSWORD, 1, 0];
        answer.extend_from_slice(&SOCKS_OK);
        let (result, sent, _) =
            run(ProxyKind::Socks5, Some(("me", "pw")), "10.0.0.1", &answer).await;
        result.unwrap();
        assert_eq!(&sent[..4], &[5, 2, NO_AUTH, USER_PASSWORD]);
        assert_eq!(&sent[4..11], &[1, 2, b'm', b'e', 2, b'p', b'w']);
        assert_eq!(&sent[11..15], &[5, 1, 0, 1]);

        let (result, _, _) = run(
            ProxyKind::Socks5,
            Some(("me", "bad")),
            "h",
            &[5, USER_PASSWORD, 1, 1],
        )
        .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("rejected"), "{error}");
        assert!(!error.contains("bad"));
    }

    #[tokio::test]
    async fn socks5_failures_say_what_happened() {
        let (result, _, _) = run(ProxyKind::Socks5, None, "h", &[5, NO_ACCEPTABLE]).await;
        assert!(result.unwrap_err().to_string().contains("needs a username"));
        let (result, _, _) = run(
            ProxyKind::Socks5,
            None,
            "h",
            &[5, NO_AUTH, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("connection refused")
        );
        let (result, _, _) = run(ProxyKind::Socks5, None, "h", &[4, 0]).await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("does not speak SOCKS5")
        );
        let (result, _, _) = run(ProxyKind::Socks5, None, "h", &[5]).await;
        assert!(result.unwrap_err().to_string().contains("closed"));
    }

    #[tokio::test]
    async fn http_connect_with_basic_auth_leaves_the_banner() {
        let answer = b"HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\nSSH-2.0-y";
        let (result, sent, left) = run(
            ProxyKind::HttpConnect,
            Some(("me", "pw")),
            "example.com",
            answer,
        )
        .await;
        result.unwrap();
        assert_eq!(
            String::from_utf8(sent).unwrap(),
            "CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\
             Proxy-Authorization: Basic bWU6cHc=\r\n\r\n"
        );
        assert_eq!(left, b"SSH-2.0-y");

        let (result, sent, _) = run(
            ProxyKind::HttpConnect,
            None,
            "::1",
            b"HTTP/1.0 200 OK\r\n\r\n",
        )
        .await;
        result.unwrap();
        assert!(
            String::from_utf8(sent)
                .unwrap()
                .starts_with("CONNECT [::1]:22 ")
        );
    }

    #[tokio::test]
    async fn http_connect_failures_say_what_happened() {
        let required = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        let (result, _, _) = run(ProxyKind::HttpConnect, None, "h", required).await;
        assert!(result.unwrap_err().to_string().contains("needs a username"));
        let (result, _, _) = run(
            ProxyKind::HttpConnect,
            Some(("me", "secret-pw")),
            "h",
            required,
        )
        .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("rejected") && !error.contains("secret-pw"));
        let (result, _, _) = run(
            ProxyKind::HttpConnect,
            None,
            "h",
            b"HTTP/1.1 403 Forbidden\x1b[31m\r\n\r\n",
        )
        .await;
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("403 Forbidden") && !error.contains('\x1b'),
            "{error}"
        );
        let (result, _, _) = run(ProxyKind::HttpConnect, None, "h", b"SSH-2.0-x\r\n\r\n").await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("did not answer in HTTP")
        );
        let (result, _, _) = run(ProxyKind::HttpConnect, None, "a b", b"").await;
        assert!(result.is_err());
    }
}
