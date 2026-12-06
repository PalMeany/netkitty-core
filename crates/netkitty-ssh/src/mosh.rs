//! Starting Mosh over an SSH connection.
//!
//! Mosh signs in with SSH, runs `mosh-server new` on the host, and reads the UDP port and
//! session key it prints. A Mosh client then talks to that port over UDP, encrypted with
//! that key, and the SSH connection is no longer needed. This module does the first half;
//! the client is the `mosh-client` program, run by the app in its own PTY with the key in
//! `MOSH_KEY`. The key is a secret: it is kept in [`Zeroizing`], left out of `Debug`, and
//! never logged.

use core::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use russh::ChannelMsg;
use zeroize::Zeroizing;

use crate::session::within;
use crate::{Result, Session, SshError};

/// The `LANG` asked for on the host when none is given. `mosh-server` needs a UTF-8
/// locale.
pub const DEFAULT_MOSH_LANG: &str = "en_US.UTF-8";
/// Server output kept for an error message.
const MAX_SERVER_OUTPUT: usize = 64 * 1024;

/// How to start `mosh-server`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoshOptions {
    /// The command that runs `mosh-server` on the host, such as
    /// `/usr/local/bin/mosh-server`. `None` runs `mosh-server` from the host's `PATH`.
    /// It is run by the host's shell as written, like OpenSSH runs a remote command.
    pub server_command: Option<String>,
    /// The host's `LANG`, such as `en_US.UTF-8`. `None` uses [`DEFAULT_MOSH_LANG`].
    pub lang: Option<String>,
    /// A UDP port or range for the server, such as `60001` or `60000:60010`. `None` lets
    /// it pick from 60000 to 61000.
    pub port_range: Option<String>,
}

/// Where the Mosh session is waiting, and its key.
pub struct MoshBootstrap {
    /// The host's IP address, which `mosh-client` needs as a number.
    pub ip: IpAddr,
    pub port: u16,
    /// 22 characters of base64: the AES-128 key for the session. A secret.
    pub key: Zeroizing<String>,
}

impl fmt::Debug for MoshBootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoshBootstrap")
            .field("ip", &self.ip)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Wraps a word in single quotes for a POSIX shell.
fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

fn is_locale(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

fn is_port_range(text: &str) -> bool {
    let mut parts = text.split(':');
    let valid = |part: Option<&str>| part.is_some_and(|part| part.parse::<u16>().is_ok());
    match (parts.next(), parts.next(), parts.next()) {
        (first, None, None) => valid(first),
        (first, Some(last), None) => valid(first) && valid(Some(last)),
        _ => false,
    }
}

/// The command line that starts the server, as `mosh` itself runs it: detached from the
/// SSH connection (`new`), bound to the address the SSH connection came in on (`-s`), with
/// 256 colours and a UTF-8 locale.
pub fn mosh_server_command(options: &MoshOptions) -> Result<String> {
    let server = options
        .server_command
        .as_deref()
        .map(str::trim)
        .filter(|command| !command.is_empty())
        .unwrap_or("mosh-server");
    let lang = options.lang.as_deref().unwrap_or(DEFAULT_MOSH_LANG);
    if !is_locale(lang) {
        return Err(SshError::Mosh(format!("{lang:?} is not a locale name")));
    }
    let mut command = format!(
        "{server} new -s -c 256 -l {}",
        shell_quote(&format!("LANG={lang}"))
    );
    if let Some(range) = &options.port_range {
        if !is_port_range(range) {
            return Err(SshError::Mosh(format!(
                "{range:?} is not a port or a range like 60000:60010"
            )));
        }
        command.push_str(" -p ");
        command.push_str(range);
    }
    Ok(command)
}

/// Finds `MOSH CONNECT <port> <key>` in what `mosh-server new` printed.
pub fn parse_mosh_connect(output: &str) -> Option<(u16, Zeroizing<String>)> {
    output.lines().find_map(|line| {
        let mut words = line.trim().split_ascii_whitespace();
        if (words.next(), words.next()) != (Some("MOSH"), Some("CONNECT")) {
            return None;
        }
        let port = words.next()?.parse::<u16>().ok().filter(|port| *port > 0)?;
        let key = words.next()?;
        let base64 = key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'));
        (key.len() == 22 && base64 && words.next().is_none())
            .then(|| (port, Zeroizing::new(key.to_owned())))
    })
}

/// What a failed start printed, for the error message, without any line that could
/// carry the key.
fn describe(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    let kept: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.contains("MOSH CONNECT"))
        .collect();
    let mut joined = kept.join(" ");
    if joined.len() > 300 {
        let mut end = 300;
        while !joined.is_char_boundary(end) {
            end -= 1;
        }
        joined.truncate(end);
        joined.push('…');
    }
    joined
}

impl Session {
    /// Runs `mosh-server new` on the host and returns where to point `mosh-client`. The
    /// server keeps running on its own, and gives up if no client arrives within about a
    /// minute, so run the client right away. The SSH connection can be closed after this.
    ///
    /// Mosh's UDP goes straight to the host, not through a proxy or jump hosts, so for a
    /// connection made through either, the address is the host's own name resolved here,
    /// and a note says so in [`Session::log`].
    pub async fn start_mosh_server(&self, options: &MoshOptions) -> Result<MoshBootstrap> {
        let command = mosh_server_command(options)?;
        let (stdout, stderr, exit_status) = within(self.channel_timeout, async {
            let mut channel = self.handle.channel_open_session().await?;
            channel.exec(true, command.as_str()).await?;
            let mut stdout = Zeroizing::new(Vec::new());
            let mut stderr = Vec::new();
            let mut exit_status = None;
            let keep = |into: &mut Vec<u8>, data: &[u8]| {
                let room = MAX_SERVER_OUTPUT.saturating_sub(into.len());
                into.extend_from_slice(&data[..data.len().min(room)]);
            };
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => keep(&mut stdout, &data),
                    ChannelMsg::ExtendedData { data, .. } => keep(&mut stderr, &data),
                    ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
                    ChannelMsg::Failure => return Err(SshError::Refused),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok((stdout, stderr, exit_status))
        })
        .await?;
        let printed = Zeroizing::new(String::from_utf8_lossy(&stdout).into_owned());
        let Some((port, key)) = parse_mosh_connect(&printed) else {
            let said = describe(&stderr);
            let said = if said.is_empty() {
                describe(&stdout)
            } else {
                said
            };
            return Err(SshError::Mosh(match exit_status {
                Some(127) => format!(
                    "mosh-server was not found on the host. Install Mosh there, or set the \
                     path to mosh-server ({said})"
                ),
                Some(code) => format!("mosh-server failed with status {code}: {said}"),
                None => format!("mosh-server did not say where to connect: {said}"),
            }));
        };
        let ip = match self.peer {
            Some(peer) => peer.ip(),
            None => {
                let (host, ssh_port) = &self.destination;
                let resolved = tokio::net::lookup_host((host.as_str(), *ssh_port))
                    .await
                    .map_err(|error| {
                        SshError::Mosh(format!("could not resolve {host} for Mosh: {error}"))
                    })?
                    .next()
                    .ok_or_else(|| SshError::Mosh(format!("{host} has no address for Mosh")))?
                    .ip();
                self.log.warn(format!(
                    "Mosh goes straight to {resolved} over UDP, not through the proxy or \
                     jump hosts this connection used"
                ));
                resolved
            }
        };
        self.log.info(format!(
            "Started mosh-server, waiting on UDP {ip} port {port}"
        ));
        Ok(MoshBootstrap { ip, port, key })
    }
}

/// Where `mosh-client` usually is: each directory of `PATH`, then the Homebrew, MacPorts,
/// Nix and system locations, since an app started from the Finder has a minimal `PATH`.
pub fn find_mosh_client(path_variable: Option<&str>) -> Option<PathBuf> {
    let mut directories: Vec<PathBuf> = path_variable
        .map(|value| std::env::split_paths(value).collect())
        .unwrap_or_default();
    for fixed in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/opt/local/bin",
        "/run/current-system/sw/bin",
        "/nix/var/nix/profiles/default/bin",
        "/usr/bin",
    ] {
        directories.push(PathBuf::from(fixed));
    }
    directories
        .into_iter()
        .map(|directory| directory.join("mosh-client"))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AbCdEfGhIjKlMnOpQrSt+/";

    #[test]
    fn finds_the_connect_line_among_other_output() {
        let output = format!(
            "\r\nmosh-server (mosh 1.4.0) [build mosh 1.4.0]\r\n\r\nMOSH CONNECT 60004 {KEY}\r\n"
        );
        let (port, key) = parse_mosh_connect(&output).unwrap();
        assert_eq!(port, 60004);
        assert_eq!(key.as_str(), KEY);
    }

    #[test]
    fn rejects_malformed_connect_lines() {
        for line in [
            "MOSH CONNECT".to_owned(),
            format!("MOSH CONNECT 0 {KEY}"),
            format!("MOSH CONNECT 70000 {KEY}"),
            "MOSH CONNECT 60001 short".to_owned(),
            format!("MOSH CONNECT 60001 {KEY} extra"),
            "MOSH CONNECT 60001 AbCdEfGhIjKlMnOpQrSt=;".to_owned(),
            format!("mosh connect 60001 {KEY}"),
        ] {
            assert!(parse_mosh_connect(&line).is_none(), "{line}");
        }
    }

    #[test]
    fn builds_the_server_command_and_refuses_injection() {
        assert_eq!(
            mosh_server_command(&MoshOptions::default()).unwrap(),
            "mosh-server new -s -c 256 -l 'LANG=en_US.UTF-8'"
        );
        let options = MoshOptions {
            server_command: Some(" /opt/mosh/bin/mosh-server ".to_owned()),
            lang: Some("ru_RU.UTF-8".to_owned()),
            port_range: Some("60000:60010".to_owned()),
        };
        assert_eq!(
            mosh_server_command(&options).unwrap(),
            "/opt/mosh/bin/mosh-server new -s -c 256 -l 'LANG=ru_RU.UTF-8' -p 60000:60010"
        );
        for lang in ["", "C; rm -rf ~", "en_US.UTF-8'"] {
            let options = MoshOptions {
                lang: Some(lang.to_owned()),
                ..MoshOptions::default()
            };
            assert!(mosh_server_command(&options).is_err(), "{lang}");
        }
        for range in ["", "6000x", "1:2:3", "60000;id", "70000"] {
            let options = MoshOptions {
                port_range: Some(range.to_owned()),
                ..MoshOptions::default()
            };
            assert!(mosh_server_command(&options).is_err(), "{range}");
        }
    }

    #[test]
    fn error_text_leaves_out_connect_lines_and_is_short() {
        let output = format!("bad\nMOSH CONNECT 1 {KEY}\n{}", "é".repeat(400));
        let said = describe(output.as_bytes());
        assert!(!said.contains(KEY) && said.starts_with("bad "));
        assert!(said.len() <= 304);
    }

    #[test]
    fn debug_never_shows_the_key() {
        let bootstrap = MoshBootstrap {
            ip: "192.0.2.1".parse().unwrap(),
            port: 60001,
            key: Zeroizing::new(KEY.to_owned()),
        };
        assert!(!format!("{bootstrap:?}").contains(KEY));
    }

    #[cfg(unix)]
    #[test]
    fn finds_an_executable_client_on_the_path() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let client = directory.path().join("mosh-client");
        std::fs::write(&client, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = directory.path().to_str().unwrap().to_owned();
        assert_ne!(find_mosh_client(Some(&path)), Some(client.clone()));
        std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(find_mosh_client(Some(&path)), Some(client));
    }
}
