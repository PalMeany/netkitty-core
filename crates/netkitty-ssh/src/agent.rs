//! Reaching the local SSH agent: a Unix socket on macOS and Linux, a named pipe on Windows.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncWrite};

/// Where Windows OpenSSH's agent service listens. `ssh.exe` uses it when `SSH_AUTH_SOCK`
/// is not set, and so does this crate.
pub const WINDOWS_OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// The local agent: `SSH_AUTH_SOCK` when it is set, otherwise, on Windows, the OpenSSH
/// agent's pipe if its service is running. Read at each call.
pub fn local_agent() -> Option<PathBuf> {
    choose_agent(
        std::env::var_os("SSH_AUTH_SOCK"),
        cfg!(windows),
        pipe_is_listening,
    )
}

/// [`local_agent`] with the environment and the platform passed in, for tests.
pub fn choose_agent(
    auth_sock: Option<OsString>,
    windows: bool,
    pipe_is_listening: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if let Some(value) = auth_sock.filter(|value| !value.is_empty()) {
        return Some(value.into());
    }
    let pipe = Path::new(WINDOWS_OPENSSH_AGENT_PIPE);
    (windows && pipe_is_listening(pipe)).then(|| pipe.to_path_buf())
}

/// Whether a path names a Windows named pipe, `\\.\pipe\…` (either slash).
pub fn is_named_pipe(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let prefix: String = text
        .chars()
        .take(9)
        .map(|c| if c == '/' { '\\' } else { c })
        .collect();
    text.chars().count() > 9 && prefix.eq_ignore_ascii_case(r"\\.\pipe\")
}

/// Whether a named pipe is there to connect to. Opening it is the only reliable check; the
/// connection is closed at once, which agents take as a client that asked nothing.
#[cfg(windows)]
fn pipe_is_listening(path: &Path) -> bool {
    const ERROR_PIPE_BUSY: i32 = 231;
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(_) => true,
        Err(error) => error.raw_os_error() == Some(ERROR_PIPE_BUSY),
    }
}

#[cfg(not(windows))]
fn pipe_is_listening(_path: &Path) -> bool {
    false
}

/// A connection to the local agent.
pub trait AgentStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AgentStream for T {}

/// Connects to the agent at `path`: a Unix socket, or on Windows a named pipe.
pub async fn connect_agent(path: &Path) -> io::Result<Box<dyn AgentStream>> {
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(path).await?;
        Ok(Box::new(stream))
    }
    #[cfg(windows)]
    {
        use std::time::Duration;
        use tokio::net::windows::named_pipe::ClientOptions;
        const ERROR_PIPE_BUSY: i32 = 231;
        if !is_named_pipe(path) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "on Windows the agent has to be a named pipe, such as {WINDOWS_OPENSSH_AGENT_PIPE}"
                ),
            ));
        }
        // Every instance busy: the server makes a new one as soon as it accepts.
        let mut tries = 0;
        loop {
            match ClientOptions::new().open(path) {
                Ok(client) => return Ok(Box::new(client)),
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 40 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this platform has no local agent",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_sock_wins_everywhere() {
        let chosen = choose_agent(Some("/tmp/agent.sock".into()), true, |_| true);
        assert_eq!(chosen, Some(PathBuf::from("/tmp/agent.sock")));
        let chosen = choose_agent(Some("/tmp/agent.sock".into()), false, |_| false);
        assert_eq!(chosen, Some(PathBuf::from("/tmp/agent.sock")));
    }

    #[test]
    fn windows_falls_back_to_the_openssh_pipe_when_it_listens() {
        assert_eq!(
            choose_agent(None, true, |_| true),
            Some(PathBuf::from(WINDOWS_OPENSSH_AGENT_PIPE))
        );
        assert_eq!(
            choose_agent(Some(OsString::new()), true, |_| true),
            Some(PathBuf::from(WINDOWS_OPENSSH_AGENT_PIPE)),
            "an empty SSH_AUTH_SOCK counts as unset"
        );
        assert_eq!(
            choose_agent(None, true, |_| false),
            None,
            "the service is stopped"
        );
    }

    #[test]
    fn other_platforms_have_no_default_agent() {
        assert_eq!(choose_agent(None, false, |_| true), None);
    }

    #[test]
    fn named_pipes_are_recognised() {
        assert!(is_named_pipe(Path::new(r"\\.\pipe\openssh-ssh-agent")));
        assert!(is_named_pipe(Path::new("//./pipe/openssh-ssh-agent")));
        assert!(is_named_pipe(Path::new(r"\\.\PIPE\x")));
        assert!(!is_named_pipe(Path::new(r"\\.\pipe\")));
        assert!(!is_named_pipe(Path::new("/tmp/ssh-XXXX/agent.123")));
        assert!(!is_named_pipe(Path::new(r"C:\Users\me\agent.sock")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connects_to_a_unix_socket_agent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&[byte[0] + 1]).await.unwrap();
        });
        let mut agent = connect_agent(&socket).await.unwrap();
        agent.write_all(&[41]).await.unwrap();
        let mut reply = [0u8; 1];
        agent.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [42]);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn connects_to_a_named_pipe_agent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::ServerOptions;
        let name = format!(r"\\.\pipe\netkitty-agent-test-{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let serve = tokio::spawn(async move {
            let mut server = server;
            server.connect().await.unwrap();
            let mut byte = [0u8; 1];
            server.read_exact(&mut byte).await.unwrap();
            server.write_all(&[byte[0] + 1]).await.unwrap();
        });
        let mut agent = connect_agent(Path::new(&name)).await.unwrap();
        agent.write_all(&[41]).await.unwrap();
        let mut reply = [0u8; 1];
        agent.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [42]);
        serve.await.unwrap();
        assert!(
            !pipe_is_listening(Path::new(&name)),
            "the pipe is gone once its server closes"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_socket_path_is_refused_on_windows() {
        let error = connect_agent(Path::new(r"C:\agent.sock"))
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
