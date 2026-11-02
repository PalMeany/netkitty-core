use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use russh::client;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::handler::{ClientHandler, RemoteTargets};
use crate::session::within;
use crate::{Result, Session, SshError};

/// `ssh -L`: connections to `bind_address:bind_port` here reach the destination from the
/// server's side. Port `0` picks a free port.
#[derive(Debug, Clone)]
pub struct LocalForward {
    pub bind_address: String,
    pub bind_port: u16,
    pub dest_address: String,
    pub dest_port: u16,
}

/// `ssh -R`: connections to `bind_address:bind_port` on the server reach the destination
/// from this device. Port `0` lets the server pick.
#[derive(Debug, Clone)]
pub struct RemoteForward {
    pub bind_address: String,
    pub bind_port: u16,
    pub dest_address: String,
    pub dest_port: u16,
}

/// `ssh -D`: a SOCKS5 proxy here, with no authentication, whose connections leave from
/// the server. It listens on `bind_address` only, so keep that on loopback.
#[derive(Debug, Clone)]
pub struct DynamicForward {
    pub bind_address: String,
    pub bind_port: u16,
}

enum Teardown {
    Local(JoinHandle<()>),
    Remote {
        handle: Arc<client::Handle<ClientHandler>>,
        targets: RemoteTargets,
        address: String,
        port: u32,
        timeout: Duration,
    },
}

/// A running forward. It stops on [`ForwardHandle::stop`] or when dropped. Connections
/// already open keep running until either side closes them.
pub struct ForwardHandle {
    bound: SocketAddrOrPort,
    teardown: Option<Teardown>,
}

enum SocketAddrOrPort {
    Local(SocketAddr),
    Remote(u16),
}

impl core::fmt::Debug for ForwardHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ForwardHandle")
            .field("port", &self.port())
            .finish_non_exhaustive()
    }
}

impl ForwardHandle {
    /// The listening port, which is the assigned one when port `0` was requested.
    pub fn port(&self) -> u16 {
        match self.bound {
            SocketAddrOrPort::Local(address) => address.port(),
            SocketAddrOrPort::Remote(port) => port,
        }
    }

    /// Stops listening, and for a remote forward asks the server to stop too.
    pub async fn stop(mut self) -> Result<()> {
        match self.teardown.take() {
            Some(Teardown::Local(task)) => task.abort(),
            Some(Teardown::Remote {
                handle,
                targets,
                address,
                port,
                timeout,
            }) => {
                remove_target(&targets, port);
                within(timeout, async {
                    Ok(handle.cancel_tcpip_forward(address, port).await?)
                })
                .await?;
            }
            None => {}
        }
        Ok(())
    }
}

impl Drop for ForwardHandle {
    fn drop(&mut self) {
        match self.teardown.take() {
            Some(Teardown::Local(task)) => task.abort(),
            Some(Teardown::Remote {
                handle,
                targets,
                address,
                port,
                timeout: _,
            }) => {
                remove_target(&targets, port);
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        let _ = handle.cancel_tcpip_forward(address, port).await;
                    });
                }
            }
            None => {}
        }
    }
}

fn remove_target(targets: &RemoteTargets, port: u32) {
    targets
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&port);
}

async fn open_and_pipe(
    handle: Arc<client::Handle<ClientHandler>>,
    mut local: TcpStream,
    peer: SocketAddr,
    dest_address: String,
    dest_port: u16,
) {
    let channel = handle
        .channel_open_direct_tcpip(
            dest_address,
            u32::from(dest_port),
            peer.ip().to_string(),
            u32::from(peer.port()),
        )
        .await;
    if let Ok(channel) = channel {
        let mut remote = channel.into_stream();
        let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
    }
}

impl Session {
    pub async fn forward_local(&self, forward: LocalForward) -> Result<ForwardHandle> {
        let listener =
            TcpListener::bind((forward.bind_address.as_str(), forward.bind_port)).await?;
        let bound = listener.local_addr()?;
        let handle = self.handle.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                tokio::spawn(open_and_pipe(
                    handle.clone(),
                    stream,
                    peer,
                    forward.dest_address.clone(),
                    forward.dest_port,
                ));
            }
        });
        Ok(ForwardHandle {
            bound: SocketAddrOrPort::Local(bound),
            teardown: Some(Teardown::Local(task)),
        })
    }

    pub async fn forward_remote(&self, forward: RemoteForward) -> Result<ForwardHandle> {
        let requested = u32::from(forward.bind_port);
        let target = (forward.dest_address, forward.dest_port);
        // A fixed port is registered first, so that a connection racing the reply finds it.
        if requested != 0 {
            self.remote_targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(requested, target.clone());
        }
        let assigned = within(self.channel_timeout, async {
            let address = forward.bind_address.clone();
            Ok(self.handle.tcpip_forward(address, requested).await?)
        })
        .await;
        let port = match assigned {
            Ok(0) => requested,
            Ok(port) => port,
            Err(error) => {
                remove_target(&self.remote_targets, requested);
                return Err(error);
            }
        };
        self.remote_targets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(port, target);
        let bound = u16::try_from(port)
            .map_err(|_| SshError::Protocol("the server assigned an invalid port".to_owned()))?;
        Ok(ForwardHandle {
            bound: SocketAddrOrPort::Remote(bound),
            teardown: Some(Teardown::Remote {
                handle: self.handle.clone(),
                targets: self.remote_targets.clone(),
                address: forward.bind_address,
                port,
                timeout: self.channel_timeout,
            }),
        })
    }

    pub async fn forward_dynamic(&self, forward: DynamicForward) -> Result<ForwardHandle> {
        let listener =
            TcpListener::bind((forward.bind_address.as_str(), forward.bind_port)).await?;
        let bound = listener.local_addr()?;
        let handle = self.handle.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                tokio::spawn(serve_socks(handle.clone(), stream, peer));
            }
        });
        Ok(ForwardHandle {
            bound: SocketAddrOrPort::Local(bound),
            teardown: Some(Teardown::Local(task)),
        })
    }
}

const SOCKS_VERSION: u8 = 5;
const NO_AUTH: u8 = 0x00;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REPLY_OK: u8 = 0x00;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_COMMAND_UNSUPPORTED: u8 = 0x07;
const REPLY_ADDRESS_UNSUPPORTED: u8 = 0x08;

/// Reads the method negotiation and the request, per RFC 1928.
async fn socks_handshake<S>(stream: &mut S) -> std::io::Result<Option<(String, u16)>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bad = || std::io::Error::from(std::io::ErrorKind::InvalidData);
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION {
        return Err(bad());
    }
    let mut methods = vec![0u8; usize::from(header[1])];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&NO_AUTH) {
        stream
            .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHOD])
            .await?;
        return Ok(None);
    }
    stream.write_all(&[SOCKS_VERSION, NO_AUTH]).await?;

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != SOCKS_VERSION {
        return Err(bad());
    }
    let host = match request[3] {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; usize::from(length[0])];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| bad())?
        }
        _ => {
            socks_reply(stream, REPLY_ADDRESS_UNSUPPORTED).await?;
            return Ok(None);
        }
    };
    let port = stream.read_u16().await?;
    if request[1] != CMD_CONNECT {
        socks_reply(stream, REPLY_COMMAND_UNSUPPORTED).await?;
        return Ok(None);
    }
    Ok(Some((host, port)))
}

async fn socks_reply<S: AsyncWrite + Unpin>(stream: &mut S, code: u8) -> std::io::Result<()> {
    let mut reply = vec![SOCKS_VERSION, code, 0, ATYP_IPV4];
    reply.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
    reply.extend_from_slice(&0u16.to_be_bytes());
    stream.write_all(&reply).await
}

async fn serve_socks(
    handle: Arc<client::Handle<ClientHandler>>,
    mut stream: TcpStream,
    peer: SocketAddr,
) {
    let Ok(Some((host, port))) = socks_handshake(&mut stream).await else {
        return;
    };
    let channel = handle
        .channel_open_direct_tcpip(
            host,
            u32::from(port),
            peer.ip().to_string(),
            u32::from(peer.port()),
        )
        .await;
    let Ok(channel) = channel else {
        let _ = socks_reply(&mut stream, REPLY_HOST_UNREACHABLE).await;
        return;
    };
    if socks_reply(&mut stream, REPLY_OK).await.is_err() {
        return;
    }
    let mut remote = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    async fn run(request: &[u8]) -> (std::io::Result<Option<(String, u16)>>, Vec<u8>) {
        let (mut client, mut server) = duplex(1024);
        client.write_all(request).await.unwrap();
        let result = socks_handshake(&mut server).await;
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        (result, reply)
    }

    #[tokio::test]
    async fn parses_ipv4_domain_and_ipv6() {
        let (result, reply) = run(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80]).await;
        assert_eq!(result.unwrap(), Some(("127.0.0.1".to_owned(), 80)));
        assert_eq!(reply, vec![5, 0]);

        let mut domain = vec![5, 1, 0, 5, 1, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&443u16.to_be_bytes());
        let (result, _) = run(&domain).await;
        assert_eq!(result.unwrap(), Some(("example.com".to_owned(), 443)));

        let mut ipv6 = vec![5, 1, 0, 5, 1, 0, 4];
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(&22u16.to_be_bytes());
        let (result, _) = run(&ipv6).await;
        assert_eq!(result.unwrap(), Some(("::1".to_owned(), 22)));
    }

    #[tokio::test]
    async fn refuses_authenticated_methods_and_other_commands() {
        let (result, reply) = run(&[5, 1, 2]).await;
        assert_eq!(result.unwrap(), None);
        assert_eq!(reply, vec![5, NO_ACCEPTABLE_METHOD]);

        // BIND is not supported.
        let (result, reply) = run(&[5, 1, 0, 5, 2, 0, 1, 127, 0, 0, 1, 0, 80]).await;
        assert_eq!(result.unwrap(), None);
        assert_eq!(reply[..4], [5, 0, 5, REPLY_COMMAND_UNSUPPORTED]);

        let (result, reply) = run(&[5, 1, 0, 5, 1, 0, 9]).await;
        assert_eq!(result.unwrap(), None);
        assert_eq!(reply[..4], [5, 0, 5, REPLY_ADDRESS_UNSUPPORTED]);
    }

    #[tokio::test]
    async fn rejects_other_socks_versions() {
        let (result, _) = run(&[4, 1, 0, 80]).await;
        assert!(result.is_err());
    }
}
