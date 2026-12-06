//! A Telnet client (RFC 854), as a terminal session like an SSH shell.
//!
//! Options are negotiated with the Q method (RFC 1143), so that neither side can start a
//! negotiation loop. This client offers TERMINAL-TYPE (RFC 1091) and NAWS (RFC 1073), asks
//! the server to suppress go-ahead (RFC 858), and accepts ECHO (RFC 857) and BINARY
//! (RFC 856) in either direction. Everything else is refused. While the server does not
//! echo, input is echoed locally, as other Telnet clients do.

use core::fmt;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::proxy::{self, ProxyOptions};
use crate::terminal::TerminalInput;
use crate::{CancelToken, Result, ShellEvent, SshError};

/// The default Telnet port.
pub const TELNET_PORT: u16 = 23;
/// Output events queued before the reader stops pulling from the socket.
const OUTPUT_QUEUE: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// The longest subnegotiation kept. Anything longer is cut, since none this client
/// understands comes close.
const MAX_SUBNEGOTIATION: usize = 1024;

const SE: u8 = 240;
const SB: u8 = 250;
const WILL: u8 = 251;
const WONT: u8 = 252;
const DO: u8 = 253;
const DONT: u8 = 254;
const IAC: u8 = 255;

const OPT_BINARY: u8 = 0;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

const TTYPE_IS: u8 = 0;
const TTYPE_SEND: u8 = 1;

/// One side of one option, as in RFC 1143. `WantNo` and the queue bit are left out: this
/// client never asks to turn an option off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Q {
    No,
    Yes,
    WantYes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parse {
    Data,
    Iac,
    Verb(u8),
    Sub,
    SubIac,
}

/// What a chunk from the server turned into.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Bytes for the terminal.
    pub data: Vec<u8>,
    /// Negotiation to send back to the server.
    pub reply: Vec<u8>,
}

/// The Telnet protocol state for one connection, without any I/O: bytes from the server
/// go through [`Self::decode`], and bytes from the user through [`Self::encode_input`].
#[derive(Clone)]
pub struct TelnetCodec {
    parse: Parse,
    sub: Vec<u8>,
    /// Options this side performs.
    us: [Q; 256],
    /// Options the server performs.
    him: [Q; 256],
    term: String,
    cols: u16,
    rows: u16,
    /// The last data byte was CR, so a NUL after it is padding.
    after_cr: bool,
}

impl fmt::Debug for TelnetCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelnetCodec")
            .field("term", &self.term)
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .finish_non_exhaustive()
    }
}

fn clamp(value: u32) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

/// Appends `bytes` with every IAC doubled.
fn escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    for &byte in bytes {
        out.push(byte);
        if byte == IAC {
            out.push(IAC);
        }
    }
}

impl TelnetCodec {
    pub fn new(term: impl Into<String>, cols: u32, rows: u32) -> Self {
        Self {
            parse: Parse::Data,
            sub: Vec::new(),
            us: [Q::No; 256],
            him: [Q::No; 256],
            term: term.into(),
            cols: clamp(cols),
            rows: clamp(rows),
            after_cr: false,
        }
    }

    /// What this client sends first: it will send its terminal type and window size, and
    /// asks the server to stop sending go-ahead.
    pub fn greeting(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.him[usize::from(OPT_SGA)] = Q::WantYes;
        out.extend_from_slice(&[IAC, DO, OPT_SGA]);
        for option in [OPT_TTYPE, OPT_NAWS] {
            self.us[usize::from(option)] = Q::WantYes;
            out.extend_from_slice(&[IAC, WILL, option]);
        }
        out
    }

    /// Whether the server echoes what is typed. Until it does, the client echoes.
    pub fn remote_echo(&self) -> bool {
        self.him[usize::from(OPT_ECHO)] == Q::Yes
    }

    /// Whether the server sends 8-bit data with no CR NUL padding.
    pub fn receiving_binary(&self) -> bool {
        self.him[usize::from(OPT_BINARY)] == Q::Yes
    }

    /// Whether this client sends 8-bit data with no CR NUL padding.
    pub fn sending_binary(&self) -> bool {
        self.us[usize::from(OPT_BINARY)] == Q::Yes
    }

    /// Whether the window size is reported.
    pub fn naws_enabled(&self) -> bool {
        self.us[usize::from(OPT_NAWS)] == Q::Yes
    }

    fn accepts_local(option: u8) -> bool {
        matches!(option, OPT_BINARY | OPT_SGA | OPT_TTYPE | OPT_NAWS)
    }

    fn accepts_remote(option: u8) -> bool {
        matches!(option, OPT_BINARY | OPT_ECHO | OPT_SGA)
    }

    fn naws_message(&self) -> Vec<u8> {
        let mut out = vec![IAC, SB, OPT_NAWS];
        let mut size = Vec::with_capacity(4);
        size.extend_from_slice(&self.cols.to_be_bytes());
        size.extend_from_slice(&self.rows.to_be_bytes());
        escaped(&mut out, &size);
        out.extend_from_slice(&[IAC, SE]);
        out
    }

    /// Records a new window size, and returns what to send if the server takes NAWS.
    pub fn resize(&mut self, cols: u32, rows: u32) -> Option<Vec<u8>> {
        self.cols = clamp(cols);
        self.rows = clamp(rows);
        self.naws_enabled().then(|| self.naws_message())
    }

    fn enabled_local(&mut self, option: u8, reply: &mut Vec<u8>) {
        if option == OPT_NAWS {
            reply.extend(self.naws_message());
        }
    }

    fn negotiate(&mut self, verb: u8, option: u8, reply: &mut Vec<u8>) {
        let index = usize::from(option);
        match verb {
            DO => match self.us[index] {
                Q::No => {
                    if Self::accepts_local(option) {
                        self.us[index] = Q::Yes;
                        reply.extend_from_slice(&[IAC, WILL, option]);
                        self.enabled_local(option, reply);
                    } else {
                        reply.extend_from_slice(&[IAC, WONT, option]);
                    }
                }
                Q::Yes => {}
                Q::WantYes => {
                    self.us[index] = Q::Yes;
                    self.enabled_local(option, reply);
                }
            },
            DONT => match self.us[index] {
                Q::No => {}
                Q::Yes => {
                    self.us[index] = Q::No;
                    reply.extend_from_slice(&[IAC, WONT, option]);
                }
                Q::WantYes => self.us[index] = Q::No,
            },
            WILL => match self.him[index] {
                Q::No => {
                    if Self::accepts_remote(option) {
                        self.him[index] = Q::Yes;
                        reply.extend_from_slice(&[IAC, DO, option]);
                    } else {
                        reply.extend_from_slice(&[IAC, DONT, option]);
                    }
                }
                Q::Yes => {}
                Q::WantYes => self.him[index] = Q::Yes,
            },
            WONT => match self.him[index] {
                Q::No => {}
                Q::Yes => {
                    self.him[index] = Q::No;
                    reply.extend_from_slice(&[IAC, DONT, option]);
                }
                Q::WantYes => self.him[index] = Q::No,
            },
            _ => {}
        }
    }

    fn subnegotiation(&mut self, reply: &mut Vec<u8>) {
        if self.sub.first() == Some(&OPT_TTYPE)
            && self.sub.get(1) == Some(&TTYPE_SEND)
            && self.us[usize::from(OPT_TTYPE)] == Q::Yes
        {
            reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, TTYPE_IS]);
            escaped(reply, self.term.as_bytes());
            reply.extend_from_slice(&[IAC, SE]);
        }
        self.sub.clear();
    }

    fn data_byte(&mut self, byte: u8, data: &mut Vec<u8>) {
        if !self.receiving_binary() {
            // RFC 854: a CR on its own goes out as CR NUL, and the NUL is not data.
            if self.after_cr && byte == 0 {
                self.after_cr = false;
                return;
            }
            self.after_cr = byte == b'\r';
        }
        data.push(byte);
    }

    /// Splits bytes from the server into terminal data and negotiation answers. State
    /// carries over, so a command split across reads is understood.
    pub fn decode(&mut self, input: &[u8]) -> Decoded {
        let mut decoded = Decoded::default();
        for &byte in input {
            self.parse = match self.parse {
                Parse::Data if byte == IAC => Parse::Iac,
                Parse::Data => {
                    self.data_byte(byte, &mut decoded.data);
                    Parse::Data
                }
                Parse::Iac => match byte {
                    IAC => {
                        self.data_byte(IAC, &mut decoded.data);
                        Parse::Data
                    }
                    WILL | WONT | DO | DONT => Parse::Verb(byte),
                    SB => {
                        self.sub.clear();
                        Parse::Sub
                    }
                    // GA, NOP, data mark, break and the rest carry nothing a terminal
                    // needs.
                    _ => Parse::Data,
                },
                Parse::Verb(verb) => {
                    self.negotiate(verb, byte, &mut decoded.reply);
                    Parse::Data
                }
                Parse::Sub if byte == IAC => Parse::SubIac,
                Parse::Sub => {
                    if self.sub.len() < MAX_SUBNEGOTIATION {
                        self.sub.push(byte);
                    }
                    Parse::Sub
                }
                Parse::SubIac => match byte {
                    IAC => {
                        if self.sub.len() < MAX_SUBNEGOTIATION {
                            self.sub.push(IAC);
                        }
                        Parse::Sub
                    }
                    SE => {
                        self.subnegotiation(&mut decoded.reply);
                        Parse::Data
                    }
                    // Not allowed inside a subnegotiation, so it ends it.
                    _ => {
                        self.sub.clear();
                        Parse::Data
                    }
                },
            };
        }
        decoded
    }

    /// Bytes the user typed, as they go on the wire: IAC doubled, and outside binary mode a
    /// CR not followed by LF padded with NUL.
    pub fn encode_input(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() + 4);
        let binary = self.sending_binary();
        for (index, &byte) in input.iter().enumerate() {
            out.push(byte);
            match byte {
                IAC => out.push(IAC),
                b'\r' if !binary && input.get(index + 1) != Some(&b'\n') => out.push(0),
                _ => {}
            }
        }
        out
    }

    /// What a local echo shows for typed bytes: Enter moves to a new line.
    pub fn local_echo(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() + 1);
        for (index, &byte) in input.iter().enumerate() {
            out.push(byte);
            if byte == b'\r' && input.get(index + 1) != Some(&b'\n') {
                out.push(b'\n');
            }
        }
        out
    }
}

/// Where and how to open a Telnet session.
#[derive(Debug)]
pub struct TelnetOptions {
    pub host: String,
    pub port: u16,
    /// Sent as the terminal type, for example `xterm-256color`.
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    /// Carries the TCP connection, as for SSH.
    pub proxy: Option<ProxyOptions>,
}

impl TelnetOptions {
    pub fn new(host: impl Into<String>, port: u16, cols: u32, rows: u32) -> Self {
        Self {
            host: host.into(),
            port,
            term: "xterm-256color".to_owned(),
            cols,
            rows,
            proxy: None,
        }
    }
}

enum Command {
    Write(Vec<u8>, oneshot::Sender<Result<()>>),
    Resize(u32, u32),
    Close,
}

/// The input side of a Telnet session. Clones share one connection.
#[derive(Clone)]
pub struct TelnetHandle {
    commands: mpsc::Sender<Command>,
}

impl fmt::Debug for TelnetHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelnetHandle").finish_non_exhaustive()
    }
}

/// A Telnet connection as byte streams, like [`crate::ShellSession`].
#[derive(Debug)]
pub struct TelnetSession {
    handle: TelnetHandle,
    events: mpsc::Receiver<ShellEvent>,
}

/// Connects and starts negotiating. `cancel` stops the connect at any point before this
/// returns, and fails it with [`SshError::Cancelled`].
pub async fn open_telnet(options: TelnetOptions, cancel: &CancelToken) -> Result<TelnetSession> {
    if cancel.is_cancelled() {
        return Err(SshError::Cancelled);
    }
    let dial = async {
        if let Some(proxy) = &options.proxy {
            return proxy::dial(proxy, &options.host, options.port).await;
        }
        let socket = TcpStream::connect((options.host.as_str(), options.port))
            .await
            .map_err(|error| SshError::Connect(error.to_string()))?;
        let _ = socket.set_nodelay(true);
        Ok(socket)
    };
    let socket = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(SshError::Cancelled),
        socket = tokio::time::timeout(CONNECT_TIMEOUT, dial) => {
            socket.map_err(|_| SshError::ConnectTimeout)??
        }
    };
    Ok(TelnetSession::over(
        socket,
        TelnetCodec::new(options.term, options.cols, options.rows),
    ))
}

impl TelnetSession {
    /// Runs Telnet over any byte stream: a socket, or a tunnel.
    pub fn over<S>(stream: S, mut codec: TelnetCodec) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (commands, mut command_rx) = mpsc::channel::<Command>(64);
        let (events_tx, events) = mpsc::channel(OUTPUT_QUEUE);
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut buffer = vec![0u8; 8192];
            let mut ended = writer.write_all(&codec.greeting()).await.is_err();
            while !ended {
                tokio::select! {
                    read = reader.read(&mut buffer) => {
                        let count = match read {
                            Ok(0) | Err(_) => break,
                            Ok(count) => count,
                        };
                        let decoded = codec.decode(&buffer[..count]);
                        if !decoded.reply.is_empty()
                            && writer.write_all(&decoded.reply).await.is_err()
                        {
                            break;
                        }
                        if !decoded.data.is_empty()
                            && events_tx.send(ShellEvent::Output(decoded.data)).await.is_err()
                        {
                            return;
                        }
                    }
                    command = command_rx.recv() => match command {
                        None | Some(Command::Close) => ended = true,
                        Some(Command::Write(bytes, done)) => {
                            let wire = codec.encode_input(&bytes);
                            let written = writer.write_all(&wire).await;
                            let failed = written.is_err();
                            let _ = done.send(written.map_err(SshError::from));
                            if failed {
                                break;
                            }
                            if !codec.remote_echo() {
                                let echo = TelnetCodec::local_echo(&bytes);
                                if events_tx.send(ShellEvent::Output(echo)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Some(Command::Resize(cols, rows)) => {
                            if let Some(message) = codec.resize(cols, rows)
                                && writer.write_all(&message).await.is_err()
                            {
                                break;
                            }
                        }
                    },
                }
            }
            let _ = writer.shutdown().await;
            let _ = events_tx
                .send(ShellEvent::Closed { exit_status: None })
                .await;
        });
        Self {
            handle: TelnetHandle { commands },
            events,
        }
    }

    /// The next output, or `None` after [`ShellEvent::Closed`] has been delivered.
    pub async fn next_event(&mut self) -> Option<ShellEvent> {
        self.events.recv().await
    }

    pub fn handle(&self) -> TelnetHandle {
        self.handle.clone()
    }

    /// Splits off the event stream, for forwarding to a delegate.
    pub fn into_parts(self) -> (TelnetHandle, mpsc::Receiver<ShellEvent>) {
        (self.handle, self.events)
    }
}

impl TelnetHandle {
    pub async fn write(&self, bytes: &[u8]) -> Result<()> {
        let (done, written) = oneshot::channel();
        self.commands
            .send(Command::Write(bytes.to_vec(), done))
            .await
            .map_err(|_| SshError::SessionClosed)?;
        written.await.map_err(|_| SshError::SessionClosed)?
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.commands
            .send(Command::Resize(cols, rows))
            .await
            .map_err(|_| SshError::SessionClosed)
    }

    /// Ends the connection. Closing one that already ended is fine.
    pub async fn close(&self) -> Result<()> {
        let _ = self.commands.send(Command::Close).await;
        Ok(())
    }
}

#[async_trait]
impl TerminalInput for TelnetHandle {
    async fn write(&self, bytes: &[u8]) -> Result<()> {
        TelnetHandle::write(self, bytes).await
    }

    async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        TelnetHandle::resize(self, cols, rows).await
    }

    async fn close(&self) -> Result<()> {
        TelnetHandle::close(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codec() -> TelnetCodec {
        TelnetCodec::new("xterm-256color", 80, 24)
    }

    #[test]
    fn plain_data_passes_and_iac_iac_is_one_byte() {
        let mut codec = codec();
        let decoded = codec.decode(b"hi\xff\xffthere");
        assert_eq!(decoded.data, b"hi\xffthere");
        assert!(decoded.reply.is_empty());
    }

    #[test]
    fn typed_iac_is_doubled_and_lone_cr_is_padded() {
        let codec = codec();
        assert_eq!(codec.encode_input(b"a\xffb"), b"a\xff\xffb");
        assert_eq!(codec.encode_input(b"ls\r"), b"ls\r\0");
        assert_eq!(codec.encode_input(b"ls\r\n"), b"ls\r\n");
    }

    #[test]
    fn cr_nul_from_the_server_is_cr_even_across_reads() {
        let mut codec = codec();
        assert_eq!(codec.decode(b"a\r").data, b"a\r");
        assert_eq!(codec.decode(b"\0b").data, b"b");
        assert_eq!(codec.decode(b"\r\n").data, b"\r\n");
        assert_eq!(codec.decode(b"\0").data, b"\0", "NUL after LF is data");
    }

    #[test]
    fn greeting_offers_terminal_type_and_size_and_asks_for_sga() {
        let mut codec = codec();
        assert_eq!(
            codec.greeting(),
            [IAC, DO, OPT_SGA, IAC, WILL, OPT_TTYPE, IAC, WILL, OPT_NAWS]
        );
        // The server agrees: no reply to an answer, except the size once NAWS is on.
        let decoded = codec.decode(&[IAC, WILL, OPT_SGA, IAC, DO, OPT_TTYPE, IAC, DO, OPT_NAWS]);
        assert_eq!(decoded.reply, [IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]);
        assert!(codec.naws_enabled());
    }

    #[test]
    fn echo_and_binary_are_accepted_and_others_refused() {
        let mut codec = codec();
        let decoded = codec.decode(&[IAC, WILL, OPT_ECHO, IAC, WILL, 34, IAC, DO, 39]);
        assert_eq!(
            decoded.reply,
            [IAC, DO, OPT_ECHO, IAC, DONT, 34, IAC, WONT, 39]
        );
        assert!(codec.remote_echo());
        let decoded = codec.decode(&[IAC, WILL, OPT_BINARY, IAC, DO, OPT_BINARY]);
        assert_eq!(decoded.reply, [IAC, DO, OPT_BINARY, IAC, WILL, OPT_BINARY]);
        assert!(codec.receiving_binary() && codec.sending_binary());
        assert_eq!(codec.encode_input(b"\r"), b"\r", "no padding in binary");
        assert_eq!(codec.decode(b"\r\0").data, b"\r\0");
    }

    #[test]
    fn repeated_requests_do_not_loop() {
        let mut codec = codec();
        let first = codec.decode(&[IAC, WILL, OPT_ECHO]);
        assert_eq!(first.reply, [IAC, DO, OPT_ECHO]);
        let again = codec.decode(&[IAC, WILL, OPT_ECHO, IAC, WILL, OPT_ECHO]);
        assert!(again.reply.is_empty());
        let off = codec.decode(&[IAC, WONT, OPT_ECHO, IAC, WONT, OPT_ECHO]);
        assert_eq!(off.reply, [IAC, DONT, OPT_ECHO]);
        assert!(!codec.remote_echo());
    }

    #[test]
    fn terminal_type_is_sent_when_asked_and_only_when_agreed() {
        let mut codec = codec();
        let asked = [IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE];
        assert!(codec.decode(&asked).reply.is_empty(), "not agreed yet");
        codec.greeting();
        codec.decode(&[IAC, DO, OPT_TTYPE]);
        let mut expected = vec![IAC, SB, OPT_TTYPE, TTYPE_IS];
        expected.extend_from_slice(b"xterm-256color");
        expected.extend_from_slice(&[IAC, SE]);
        assert_eq!(codec.decode(&asked).reply, expected);
    }

    #[test]
    fn commands_split_across_reads_are_understood() {
        let mut codec = codec();
        let mut reply = Vec::new();
        for byte in [IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE, IAC, WILL, OPT_ECHO] {
            reply.extend(codec.decode(&[byte]).reply);
        }
        assert_eq!(reply, [IAC, DO, OPT_ECHO]);
    }

    #[test]
    fn window_size_escapes_255_and_goes_out_only_with_naws() {
        let mut codec = codec();
        assert_eq!(codec.resize(255, 40), None);
        codec.greeting();
        codec.decode(&[IAC, DO, OPT_NAWS]);
        assert_eq!(
            codec.resize(255, 40).unwrap(),
            [IAC, SB, OPT_NAWS, 0, IAC, IAC, 0, 40, IAC, SE]
        );
        assert_eq!(
            codec.resize(70000, 1).unwrap(),
            [IAC, SB, OPT_NAWS, IAC, IAC, IAC, IAC, 0, 1, IAC, SE],
            "too large is clamped"
        );
    }

    #[test]
    fn other_commands_and_unknown_subnegotiations_are_dropped() {
        let mut codec = codec();
        let mut input = vec![b'a', IAC, 249, b'b', IAC, 241, IAC, SB, 99];
        input.extend(std::iter::repeat_n(7u8, 5000));
        input.extend_from_slice(&[IAC, SE, b'c']);
        let decoded = codec.decode(&input);
        assert_eq!(decoded.data, b"abc");
        assert!(decoded.reply.is_empty());
    }

    #[test]
    fn local_echo_turns_enter_into_a_new_line() {
        assert_eq!(TelnetCodec::local_echo(b"ab\r"), b"ab\r\n");
        assert_eq!(TelnetCodec::local_echo(b"ab\r\n"), b"ab\r\n");
    }
}
