use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use netkitty_ssh::{
    CancelToken, DynamicForward, ForwardHandle, LocalForward, PtyOptions, RemoteForward, Session,
    SftpClient, ShellEvent, TerminalInput,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::foreign::{TerminalDelegate, TransferDelegate};
use crate::runtime::{on_runtime, spawn};
use crate::{ConnectionLogEntry, CoreError, RemoteEntry};

/// Reads a `port_forward` item of this connection's host from the vault.
pub(crate) type SavedForwards =
    Box<dyn Fn(Uuid) -> Result<netkitty_model::PortForward, CoreError> + Send + Sync>;

/// An authenticated SSH connection.
#[derive(uniffi::Object)]
pub struct SshConnection {
    session: Arc<Session>,
    saved_forwards: SavedForwards,
    /// The saved host's `mosh_server`.
    mosh_server: Option<String>,
}

/// A running terminal: an SSH shell, a Telnet connection or a serial port. Output goes to
/// the [`TerminalDelegate`] passed to the call that opened it, and every kind takes input,
/// resize and close the same way.
#[derive(uniffi::Object)]
pub struct TerminalSession {
    input: Arc<dyn TerminalInput>,
    /// For a shell, keeps the connection up even if the host drops its `SshConnection`
    /// first.
    _session: Option<Arc<Session>>,
}

/// Feeds a terminal's events to its delegate, and wraps its input for the host language.
/// The delegate always gets `on_closed` last, even if the stream ends without saying so.
pub(crate) fn start_terminal(
    input: Arc<dyn TerminalInput>,
    mut events: mpsc::Receiver<ShellEvent>,
    delegate: Arc<dyn TerminalDelegate>,
    session: Option<Arc<Session>>,
) -> Arc<TerminalSession> {
    spawn(async move {
        let mut closed = false;
        while let Some(event) = events.recv().await {
            match event {
                ShellEvent::Output(bytes) => delegate.on_output(bytes),
                ShellEvent::Closed { exit_status } => {
                    closed = true;
                    delegate.on_closed(exit_status);
                    break;
                }
            }
        }
        if !closed {
            delegate.on_closed(None);
        }
    });
    Arc::new(TerminalSession {
        input,
        _session: session,
    })
}

/// An SFTP subsystem.
#[derive(uniffi::Object)]
pub struct SftpSession {
    sftp: Arc<SftpClient>,
    _session: Arc<Session>,
}

/// A running port forward. Dropping it stops the forward too.
#[derive(uniffi::Object)]
pub struct PortForwardHandle {
    port: u16,
    forward: Mutex<Option<ForwardHandle>>,
}

/// Cancels a transfer or a connect. Create one, pass it to the call, and call `cancel` from
/// anywhere. Once cancelled it stays cancelled, so each call takes a new one.
#[derive(uniffi::Object)]
pub struct CancelHandle {
    token: CancelToken,
}

/// Runs `opening` until `cancel` fires. The server may still answer after that, so the work
/// carries on in the background, bounded by the channel timeout, and whatever it opens is
/// closed. The caller never sees a late arrival.
async fn cancellable<T, Open, Close, Closed>(
    cancel: &CancelToken,
    opening: Open,
    close_late: Close,
) -> Result<T, CoreError>
where
    T: Send + 'static,
    Open: Future<Output = netkitty_ssh::Result<T>> + Send + 'static,
    Close: FnOnce(T) -> Closed + Send + 'static,
    Closed: Future<Output = ()> + Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }
    let mut opening = tokio::spawn(opening);
    tokio::select! {
        biased;
        () = cancel.cancelled() => {
            tokio::spawn(async move {
                if let Ok(Ok(late)) = opening.await {
                    close_late(late).await;
                }
            });
            Err(CoreError::Cancelled)
        }
        finished = &mut opening => match finished {
            Ok(result) => Ok(result?),
            Err(_) => Err(CoreError::Internal {
                reason: "the open task ended".to_owned(),
            }),
        },
    }
}

#[uniffi::export]
impl CancelHandle {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            token: CancelToken::new(),
        })
    }

    pub fn cancel(&self) {
        self.token.cancel();
    }
}

impl CancelHandle {
    pub(crate) fn token(&self) -> &CancelToken {
        &self.token
    }
}

impl Drop for PortForwardHandle {
    fn drop(&mut self) {
        let forward = self
            .forward
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(forward) = forward {
            // Stopping a remote forward talks to the server, so it needs the runtime.
            spawn(async move {
                let _ = forward.stop().await;
            });
        }
    }
}

impl SshConnection {
    pub(crate) fn new(
        session: Session,
        saved_forwards: SavedForwards,
        mosh_server: Option<String>,
    ) -> Self {
        Self {
            session: Arc::new(session),
            saved_forwards,
            mosh_server,
        }
    }
}

fn wrap_forward(forward: ForwardHandle) -> Arc<PortForwardHandle> {
    Arc::new(PortForwardHandle {
        port: forward.port(),
        forward: Mutex::new(Some(forward)),
    })
}

#[uniffi::export]
impl SshConnection {
    pub fn is_closed(&self) -> bool {
        self.session.is_closed()
    }

    /// What happened on this connection so far, oldest first: each hop, the proxy, and
    /// anything the server refused, such as an environment variable or agent forwarding.
    /// Opening a terminal can add entries, so read it again after `open_terminal`.
    pub fn connection_log(&self) -> Vec<ConnectionLogEntry> {
        self.session.log().into_iter().map(Into::into).collect()
    }

    /// Opens a PTY shell. `term` is the `TERM` value, for example `xterm-256color`.
    pub async fn open_terminal(
        &self,
        cols: u32,
        rows: u32,
        term: Option<String>,
        delegate: Arc<dyn TerminalDelegate>,
        cancel: Arc<CancelHandle>,
    ) -> Result<Arc<TerminalSession>, CoreError> {
        let session = self.session.clone();
        on_runtime(async move {
            let mut options = PtyOptions::new(cols, rows);
            if let Some(term) = term {
                options.term = term;
            }
            let opening = session.clone();
            let opened = cancellable(
                &cancel.token,
                async move { opening.open_shell(&options).await },
                |late| async move {
                    let _ = late.into_parts().0.close().await;
                },
            )
            .await?;
            let (handle, events) = opened.into_parts();
            Ok(start_terminal(
                Arc::new(handle),
                events,
                delegate,
                Some(session),
            ))
        })
        .await
    }

    pub async fn open_sftp(
        &self,
        cancel: Arc<CancelHandle>,
    ) -> Result<Arc<SftpSession>, CoreError> {
        let session = self.session.clone();
        on_runtime(async move {
            let opening = session.clone();
            let sftp = cancellable(
                &cancel.token,
                async move { opening.open_sftp().await },
                |late| async move {
                    let _ = late.close().await;
                },
            )
            .await?;
            Ok(Arc::new(SftpSession {
                sftp: Arc::new(sftp),
                _session: session,
            }))
        })
        .await
    }

    /// `ssh -L`. Port `0` picks a free port; read it from the handle.
    pub async fn forward_local(
        &self,
        bind_address: String,
        bind_port: u16,
        dest_address: String,
        dest_port: u16,
    ) -> Result<Arc<PortForwardHandle>, CoreError> {
        let session = self.session.clone();
        on_runtime(async move {
            let forward = session
                .forward_local(LocalForward {
                    bind_address,
                    bind_port,
                    dest_address,
                    dest_port,
                })
                .await?;
            Ok(wrap_forward(forward))
        })
        .await
    }

    /// `ssh -R`. Port `0` lets the server pick; read it from the handle.
    pub async fn forward_remote(
        &self,
        bind_address: String,
        bind_port: u16,
        dest_address: String,
        dest_port: u16,
    ) -> Result<Arc<PortForwardHandle>, CoreError> {
        let session = self.session.clone();
        on_runtime(async move {
            let forward = session
                .forward_remote(RemoteForward {
                    bind_address,
                    bind_port,
                    dest_address,
                    dest_port,
                })
                .await?;
            Ok(wrap_forward(forward))
        })
        .await
    }

    /// `ssh -D`: a SOCKS5 proxy. Keep `bind_address` on loopback, as it has no auth.
    pub async fn forward_dynamic(
        &self,
        bind_address: String,
        bind_port: u16,
    ) -> Result<Arc<PortForwardHandle>, CoreError> {
        let session = self.session.clone();
        on_runtime(async move {
            let forward = session
                .forward_dynamic(DynamicForward {
                    bind_address,
                    bind_port,
                })
                .await?;
            Ok(wrap_forward(forward))
        })
        .await
    }

    /// Starts a `port_forward` item saved for this host, as it is in the vault now. That
    /// fails with [`CoreError::Locked`] while the vault is locked, and with
    /// [`CoreError::NotFound`] for an item of another host or a connection with no saved
    /// host. A kind from a newer version fails with [`CoreError::ReadOnly`].
    pub async fn start_saved_forward(
        &self,
        forward_id: String,
    ) -> Result<Arc<PortForwardHandle>, CoreError> {
        let id = crate::records::parse_item_id(&forward_id)?;
        let saved = (self.saved_forwards)(id)?;
        let session = self.session.clone();
        on_runtime(async move {
            use netkitty_model::ForwardKind;
            let missing = || CoreError::InvalidInput {
                reason: "this forward has no destination".to_owned(),
            };
            let bind_address = saved.bind_address.clone();
            let bind_port = saved.bind_port;
            let forward = match saved.forward_kind() {
                Some(ForwardKind::Local) => {
                    session
                        .forward_local(LocalForward {
                            bind_address,
                            bind_port,
                            dest_address: saved.dest_address.clone().ok_or_else(missing)?,
                            dest_port: saved.dest_port.ok_or_else(missing)?,
                        })
                        .await?
                }
                Some(ForwardKind::Remote) => {
                    session
                        .forward_remote(RemoteForward {
                            bind_address,
                            bind_port,
                            dest_address: saved.dest_address.clone().ok_or_else(missing)?,
                            dest_port: saved.dest_port.ok_or_else(missing)?,
                        })
                        .await?
                }
                Some(ForwardKind::Dynamic) => {
                    session
                        .forward_dynamic(DynamicForward {
                            bind_address,
                            bind_port,
                        })
                        .await?
                }
                None => return Err(CoreError::ReadOnly),
            };
            Ok(wrap_forward(forward))
        })
        .await
    }

    /// Starts `mosh-server` on the host, for a host whose `protocol` is `mosh`, and
    /// returns where it waits. Then run `mosh-client` locally in a PTY, as
    /// `mosh_client_launch` describes, within a minute; this connection can be closed once
    /// it runs. The server command is `options.server_command`, else the saved host's
    /// `mosh_server`, else `mosh-server`. One that is missing on the host, or prints no
    /// connect line, fails with [`CoreError::MoshFailed`]. Mosh's UDP goes straight to the
    /// host even if this connection used a proxy or jump hosts; the connection log says so.
    pub async fn start_mosh(
        &self,
        options: crate::MoshStartOptions,
        cancel: Arc<CancelHandle>,
    ) -> Result<crate::MoshBootstrap, CoreError> {
        let session = self.session.clone();
        let mosh = netkitty_ssh::MoshOptions {
            server_command: options.server_command.or_else(|| self.mosh_server.clone()),
            lang: options.lang.filter(|lang| !lang.is_empty()),
            port_range: options.port_range.filter(|range| !range.is_empty()),
        };
        on_runtime(async move {
            let started = cancellable(
                &cancel.token,
                async move { session.start_mosh_server(&mosh).await },
                |_| async {},
            )
            .await?;
            Ok(crate::MoshBootstrap {
                ip: started.ip.to_string(),
                port: started.port,
                key: started.key.to_string(),
            })
        })
        .await
    }

    /// Ends the connection and everything on it.
    pub async fn close(&self) -> Result<(), CoreError> {
        let session = self.session.clone();
        on_runtime(async move { Ok(session.close().await?) }).await
    }
}

#[uniffi::export]
impl TerminalSession {
    pub async fn write(&self, bytes: Vec<u8>) -> Result<(), CoreError> {
        let input = self.input.clone();
        on_runtime(async move { Ok(input.write(&bytes).await?) }).await
    }

    /// A serial port has no window size, and ignores this.
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), CoreError> {
        let input = self.input.clone();
        on_runtime(async move { Ok(input.resize(cols, rows).await?) }).await
    }

    pub async fn close(&self) -> Result<(), CoreError> {
        let input = self.input.clone();
        on_runtime(async move { Ok(input.close().await?) }).await
    }
}

#[uniffi::export]
impl PortForwardHandle {
    /// The listening port, which is the assigned one when port `0` was requested.
    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn stop(&self) -> Result<(), CoreError> {
        let forward = self
            .forward
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        on_runtime(async move {
            if let Some(forward) = forward {
                forward.stop().await?;
            }
            Ok(())
        })
        .await
    }
}

#[uniffi::export]
impl SftpSession {
    /// The absolute form of a path. `.` gives the home directory.
    pub async fn canonicalize(&self, path: String) -> Result<String, CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.canonicalize(&path).await?) }).await
    }

    pub async fn list(&self, path: String) -> Result<Vec<RemoteEntry>, CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move {
            let entries = sftp.list(&path).await?;
            Ok(entries.into_iter().map(Into::into).collect())
        })
        .await
    }

    pub async fn stat(&self, path: String) -> Result<RemoteEntry, CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.stat(&path).await?.into()) }).await
    }

    pub async fn mkdir(&self, path: String) -> Result<(), CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.mkdir(&path).await?) }).await
    }

    pub async fn rename(&self, from: String, to: String) -> Result<(), CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.rename(&from, &to).await?) }).await
    }

    /// Deletes a file or an empty directory.
    pub async fn delete(&self, path: String) -> Result<(), CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.delete(&path).await?) }).await
    }

    pub async fn chmod(&self, path: String, mode: u32) -> Result<(), CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.chmod(&path, mode).await?) }).await
    }

    /// Returns the bytes sent. A cancelled or failed transfer leaves no partial file.
    pub async fn upload(
        &self,
        local_path: String,
        remote_path: String,
        delegate: Option<Arc<dyn TransferDelegate>>,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<u64, CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move {
            let token = cancel.map_or_else(CancelToken::new, |handle| handle.token.clone());
            let progress = move |done: u64, total: Option<u64>| {
                if let Some(delegate) = &delegate {
                    delegate.on_progress(done, total);
                }
            };
            let local = PathBuf::from(local_path);
            Ok(sftp.upload(&local, &remote_path, &progress, &token).await?)
        })
        .await
    }

    /// Returns the bytes received. A cancelled or failed transfer leaves no partial file.
    pub async fn download(
        &self,
        remote_path: String,
        local_path: String,
        delegate: Option<Arc<dyn TransferDelegate>>,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<u64, CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move {
            let token = cancel.map_or_else(CancelToken::new, |handle| handle.token.clone());
            let progress = move |done: u64, total: Option<u64>| {
                if let Some(delegate) = &delegate {
                    delegate.on_progress(done, total);
                }
            };
            let local = PathBuf::from(local_path);
            Ok(sftp
                .download(&remote_path, &local, &progress, &token)
                .await?)
        })
        .await
    }

    pub async fn close(&self) -> Result<(), CoreError> {
        let sftp = self.sftp.clone();
        on_runtime(async move { Ok(sftp.close().await?) }).await
    }
}
