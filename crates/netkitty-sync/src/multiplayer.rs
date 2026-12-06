//! Shared terminal sessions on the client (`docs/teams.md`, Multiplayer): frames are sealed
//! under a session key the server never holds, and the server only relays them.
//!
//! [`run_session`] drives one connection, for the owner or a viewer, until the share ends
//! or the caller leaves. The terminal itself stays with the caller: the owner feeds its
//! output in and writes viewers' input to its shell, and a viewer shows what arrives.

use std::collections::HashMap;
use std::sync::Arc;

use futures::StreamExt;
use futures::channel::mpsc;
use futures::future::{Either, select};
use netkitty_crypto::{FrameDirection, TerminalKey, b64, random_uuid};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::teams::TeamClient;
use crate::transport::{EventFrame, LiveTransport, MaybeSendSync, Method};
use crate::{ApiClient, Result, SyncError};

/// The most terminal data in one frame. Larger output is split.
pub const MAX_FRAME_DATA: usize = 60 * 1024;

const KIND_DATA: u8 = 1;
const KIND_RESIZE: u8 = 2;
const KIND_END: u8 = 3;
const OWNER: &str = "owner";

/// What one frame carries, before sealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    End,
}

impl Frame {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        match self {
            Self::Data(data) => {
                out.push(KIND_DATA);
                out.extend_from_slice(data);
            }
            Self::Resize { cols, rows } => {
                out.push(KIND_RESIZE);
                out.extend_from_slice(&cols.to_be_bytes());
                out.extend_from_slice(&rows.to_be_bytes());
            }
            Self::End => out.push(KIND_END),
        }
        out
    }

    pub fn decode(plaintext: &[u8]) -> Option<Self> {
        let (&kind, body) = plaintext.split_first()?;
        match (kind, body.len()) {
            (KIND_DATA, _) => Some(Self::Data(body.to_vec())),
            (KIND_RESIZE, 4) => Some(Self::Resize {
                cols: u16::from_be_bytes([body[0], body[1]]),
                rows: u16::from_be_bytes([body[2], body[3]]),
            }),
            (KIND_END, 0) => Some(Self::End),
            _ => None,
        }
    }
}

/// The parts of `{server}/terminal-share#{share_id}.{join_token}.{key}`.
pub struct ShareLink {
    pub share_id: Uuid,
    pub join_token: Zeroizing<String>,
    pub key: TerminalKey,
}

impl core::fmt::Debug for ShareLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShareLink")
            .field("share_id", &self.share_id)
            .finish_non_exhaustive()
    }
}

impl ShareLink {
    pub fn parse(text: &str) -> Result<Self> {
        let bad = || SyncError::Protocol("not a terminal share link");
        let fragment = text.trim().rsplit('#').next().unwrap_or_default();
        let mut parts = fragment.split('.');
        let (Some(id), Some(token), Some(key), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        if token.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            share_id: id.parse().map_err(|_| bad())?,
            join_token: Zeroizing::new(token.to_owned()),
            key: TerminalKey::from_b64(key)?,
        })
    }

    pub fn format(
        server: &str,
        share_id: &Uuid,
        join_token: &str,
        key: &TerminalKey,
    ) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}/terminal-share#{share_id}.{join_token}.{}",
            server.trim_end_matches('/'),
            key.to_b64().as_str()
        ))
    }
}

/// Someone in a session, as the server reports them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Participant {
    /// `owner`, or the viewer's participant ID.
    pub id: String,
    pub role: String,
    pub account_id: Uuid,
    pub email: String,
    pub can_type: bool,
}

/// A share another account offered this one, from `GET /v1/terminal-shares`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedShare {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub owner: bool,
    pub can_type: bool,
    pub owner_online: bool,
    pub expires_at: String,
}

/// Callbacks from a running session. They are called from the session's task and must not
/// block it for long.
pub trait SessionListener: MaybeSendSync {
    fn ready(&self, participant_id: &str, can_type: bool);
    /// A viewer receives the owner's terminal output.
    fn output(&self, data: &[u8]);
    fn resized(&self, cols: u16, rows: u16);
    /// The owner receives a viewer's keystrokes, already checked against the owner's own
    /// switch and the viewer's grant. They go to the shell as they are.
    fn input(&self, from: &str, data: &[u8]);
    fn presence(&self, participants: &[Participant]);
    fn ended(&self, reason: &str);
}

/// What the caller tells a running session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Owner: terminal output to send to viewers.
    Output(Vec<u8>),
    /// Owner: the terminal's size changed.
    Resize { cols: u16, rows: u16 },
    /// Viewer: keystrokes for the owner's shell.
    Input(Vec<u8>),
    /// Owner: let a viewer type, or stop it.
    SetCanType {
        participant_id: String,
        can_type: bool,
    },
    /// Owner: remove a viewer.
    Kick { participant_id: String },
    /// Owner: accept input from viewers at all. Off drops every keystroke on this device.
    AllowInput(bool),
    /// Owner: end the share. Viewer: leave it.
    Leave,
}

pub type CommandSender = mpsc::UnboundedSender<Command>;
pub type CommandReceiver = mpsc::UnboundedReceiver<Command>;

pub fn command_channel() -> (CommandSender, CommandReceiver) {
    mpsc::unbounded()
}

/// How to start a share.
#[derive(Debug, Clone, Default)]
pub struct ShareOptions {
    /// Up to 24 hours. `0` takes the server's default of one hour.
    pub expires_in_secs: u64,
    /// Anyone signed in with the link may watch.
    pub allow_link: bool,
    /// Team members invited by account, with whether each may type.
    pub grants: Vec<(Uuid, bool)>,
}

/// A started share: run [`run_session`] as the owner with these.
pub struct StartedShare {
    pub share_id: Uuid,
    pub key: TerminalKey,
    /// The link to hand out, when `allow_link` was set. It holds the session key.
    pub link: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for StartedShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StartedShare")
            .field("share_id", &self.share_id)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct CreateShareRequest {
    id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_secs: Option<u64>,
    allow_link: bool,
    grants: Vec<GrantRequest>,
}

#[derive(Serialize)]
struct GrantRequest {
    account_id: Uuid,
    sealed_key: String,
    can_type: bool,
}

#[derive(Deserialize)]
struct CreatedShare {
    join_token: Option<String>,
}

#[derive(Deserialize)]
struct ShareRow {
    id: Uuid,
    owner_id: Uuid,
    role: String,
    can_type: bool,
    sealed_key: Option<String>,
    owner_online: bool,
    expires_at: String,
}

#[derive(Deserialize)]
struct ShareList {
    shares: Vec<ShareRow>,
}

#[derive(Serialize)]
struct Empty {}

/// Creates a share. Grants go to team members whose public keys pass trust rule 2, sealed to
/// those keys; a member that does not pass is refused before anything is sent.
pub async fn start_share(
    teams: &TeamClient<'_>,
    api: &ApiClient,
    options: &ShareOptions,
) -> Result<StartedShare> {
    let share_id = random_uuid()?;
    let key = TerminalKey::generate()?;
    let mut grants = Vec::new();
    for (account_id, can_type) in &options.grants {
        let public = teams.verified_public_key(account_id).await?;
        grants.push(GrantRequest {
            account_id: *account_id,
            sealed_key: b64::encode(key.seal_to_account(&share_id, account_id, &public)?),
            can_type: *can_type,
        });
    }
    let request = CreateShareRequest {
        id: share_id,
        expires_in_secs: (options.expires_in_secs > 0).then_some(options.expires_in_secs),
        allow_link: options.allow_link,
        grants,
    };
    let created: CreatedShare = api
        .call_json(Method::Post, "/v1/terminal-shares", Some(&request))
        .await?;
    let link = match (options.allow_link, created.join_token) {
        (true, Some(token)) => Some(ShareLink::format(
            api.server().as_str(),
            &share_id,
            &token,
            &key,
        )),
        (true, None) => return Err(SyncError::Protocol("the server gave no join token")),
        (false, _) => None,
    };
    Ok(StartedShare {
        share_id,
        key,
        link,
    })
}

/// Shares this account owns or was invited to.
pub async fn offered_shares(api: &ApiClient) -> Result<Vec<OfferedShare>> {
    let list: ShareList = api
        .call_json(Method::Get, "/v1/terminal-shares", None::<&Empty>)
        .await?;
    Ok(list
        .shares
        .into_iter()
        .map(|row| OfferedShare {
            id: row.id,
            owner_id: row.owner_id,
            owner: row.role == "owner",
            can_type: row.can_type,
            owner_online: row.owner_online,
            expires_at: row.expires_at,
        })
        .collect())
}

/// The session key of a share this account was invited to by grant.
pub async fn granted_key(
    teams: &TeamClient<'_>,
    api: &ApiClient,
    account_id: &Uuid,
    share_id: &Uuid,
) -> Result<TerminalKey> {
    let list: ShareList = api
        .call_json(Method::Get, "/v1/terminal-shares", None::<&Empty>)
        .await?;
    let sealed = list
        .shares
        .into_iter()
        .find(|row| row.id == *share_id)
        .and_then(|row| row.sealed_key)
        .ok_or(SyncError::Protocol("no invitation to that share"))?;
    let pair = teams.keypair().await?;
    Ok(pair.open_terminal_key(share_id, account_id, &b64::decode(&sealed)?)?)
}

/// Ends a share from the API, as when the owner's client lost its socket.
pub async fn end_share(api: &ApiClient, share_id: &Uuid) -> Result<()> {
    api.call_empty(
        Method::Delete,
        &format!("/v1/terminal-shares/{share_id}"),
        None::<&Empty>,
    )
    .await
}

/// Which side of a session this device is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Owner,
    Viewer,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Outgoing<'a> {
    Auth {
        access_token: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        join_token: Option<&'a str>,
    },
    Output {
        seq: u64,
        payload: String,
    },
    Input {
        seq: u64,
        payload: String,
    },
    SetCanType {
        participant_id: &'a str,
        can_type: bool,
    },
    Kick {
        participant_id: &'a str,
    },
    End,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Incoming {
    Ready {
        participant_id: String,
        can_type: bool,
    },
    Output {
        seq: u64,
        payload: String,
    },
    Input {
        from: String,
        seq: u64,
        payload: String,
    },
    Presence {
        participants: Vec<Participant>,
    },
    #[serde(other)]
    Unknown,
}

/// Why a session ended, from the server's close code.
fn close_reason(code: Option<u16>) -> &'static str {
    match code {
        Some(4410) => "the share ended",
        Some(4403) => "removed from the share, or not invited",
        Some(4404) => "the share does not exist",
        Some(4401) => "not signed in",
        Some(4409) => "the share is already open on another device",
        Some(4429) => "too much traffic",
        Some(4408) => "the connection fell behind",
        Some(1013) => "the share is full",
        _ => "the connection closed",
    }
}

struct Session<'a> {
    share_id: Uuid,
    key: &'a TerminalKey,
    role: SessionRole,
    listener: Arc<dyn SessionListener>,
    me: String,
    sent: u64,
    /// The highest sequence number taken from each sender.
    seen: HashMap<String, u64>,
    /// Owner: who the server says may type.
    typists: HashMap<String, bool>,
    allow_input: bool,
}

impl Session<'_> {
    fn fresh(&mut self, sender: &str, seq: u64) -> bool {
        let last = self.seen.entry(sender.to_owned()).or_insert(0);
        if seq <= *last {
            return false;
        }
        *last = seq;
        true
    }

    fn seal(&mut self, frame: &Frame) -> Result<(u64, String)> {
        self.sent += 1;
        let (direction, sender) = match self.role {
            SessionRole::Owner => (FrameDirection::Output, OWNER.to_owned()),
            SessionRole::Viewer => (FrameDirection::Input, self.me.clone()),
        };
        let sealed = self.key.seal_frame(
            &self.share_id,
            direction,
            &sender,
            self.sent,
            &frame.encode(),
        )?;
        Ok((self.sent, b64::encode(sealed)))
    }

    /// Opens a frame; anything forged, replayed or out of order is dropped.
    fn open(
        &mut self,
        direction: FrameDirection,
        sender: &str,
        seq: u64,
        payload: &str,
    ) -> Option<Frame> {
        let sealed = b64::decode(payload).ok()?;
        let plain = self
            .key
            .open_frame(&self.share_id, direction, sender, seq, &sealed)
            .ok()?;
        if !self.fresh(sender, seq) {
            return None;
        }
        Frame::decode(&plain)
    }

    /// Handles one message. `Some` ends the session with that reason.
    fn receive(&mut self, text: &str) -> Option<&'static str> {
        let Ok(message) = serde_json::from_str::<Incoming>(text) else {
            return None;
        };
        match (self.role, message) {
            (_, Incoming::Presence { participants }) => {
                self.typists = participants
                    .iter()
                    .map(|person| (person.id.clone(), person.can_type))
                    .collect();
                self.listener.presence(&participants);
            }
            (SessionRole::Viewer, Incoming::Output { seq, payload }) => {
                match self.open(FrameDirection::Output, OWNER, seq, &payload) {
                    Some(Frame::Data(data)) => self.listener.output(&data),
                    Some(Frame::Resize { cols, rows }) => self.listener.resized(cols, rows),
                    Some(Frame::End) => return Some("the owner ended the share"),
                    None => {}
                }
            }
            (SessionRole::Owner, Incoming::Input { from, seq, payload }) => {
                let allowed = self.allow_input && self.typists.get(&from).copied().unwrap_or(false);
                if let Some(Frame::Data(data)) =
                    self.open(FrameDirection::Input, &from, seq, &payload)
                    && allowed
                {
                    self.listener.input(&from, &data);
                }
            }
            _ => {}
        }
        None
    }
}

async fn send(
    connection: &mut Box<dyn crate::transport::EventConnection>,
    message: &Outgoing<'_>,
) -> Result<()> {
    let text = serde_json::to_string(message)
        .map_err(|_| SyncError::Protocol("a message could not be encoded"))?;
    connection.send_text(Zeroizing::new(text)).await?;
    Ok(())
}

/// Connects and runs a session until it ends. Returns the reason it ended, which the
/// listener has also been given.
#[allow(clippy::too_many_arguments)]
pub async fn run_session(
    api: &ApiClient,
    transport: &dyn LiveTransport,
    share_id: Uuid,
    key: &TerminalKey,
    join_token: Option<&str>,
    role: SessionRole,
    listener: Arc<dyn SessionListener>,
    mut commands: CommandReceiver,
) -> Result<String> {
    let token = api.fresh_access_token().await?;
    let url = api
        .server()
        .websocket_url(&format!("/v1/terminal-shares/{share_id}/stream"));
    let mut connection = transport.connect(&url).await?;
    send(
        &mut connection,
        &Outgoing::Auth {
            access_token: &token,
            join_token,
        },
    )
    .await?;
    drop(token);

    let (me, can_type) = match connection.next_frame().await {
        EventFrame::Text(text) => match serde_json::from_str::<Incoming>(&text) {
            Ok(Incoming::Ready {
                participant_id,
                can_type,
            }) => (participant_id, can_type),
            _ => return Err(SyncError::Protocol("the share did not start")),
        },
        EventFrame::Closed(code) => {
            let reason = close_reason(code);
            listener.ended(reason);
            return Ok(reason.to_owned());
        }
    };
    listener.ready(&me, can_type);

    let mut session = Session {
        share_id,
        key,
        role,
        listener: listener.clone(),
        me,
        sent: 0,
        seen: HashMap::new(),
        typists: HashMap::new(),
        allow_input: true,
    };

    let reason = loop {
        let next = {
            let frame = connection.next_frame();
            let command = commands.next();
            futures::pin_mut!(frame, command);
            match select(frame, command).await {
                Either::Left((frame, _)) => Either::Left(frame),
                Either::Right((command, _)) => Either::Right(command),
            }
        };
        match next {
            Either::Left(EventFrame::Text(text)) => {
                if let Some(reason) = session.receive(&text) {
                    break reason;
                }
            }
            Either::Left(EventFrame::Closed(code)) => break close_reason(code),
            // Every sender is gone: the caller dropped the session.
            Either::Right(None) => {
                if role == SessionRole::Owner {
                    let _ = send(&mut connection, &Outgoing::End).await;
                }
                break "left the share";
            }
            Either::Right(Some(command)) => {
                if let Some(reason) = apply(&mut session, &mut connection, command).await? {
                    break reason;
                }
            }
        }
    };
    listener.ended(reason);
    Ok(reason.to_owned())
}

async fn apply(
    session: &mut Session<'_>,
    connection: &mut Box<dyn crate::transport::EventConnection>,
    command: Command,
) -> Result<Option<&'static str>> {
    match (session.role, command) {
        (SessionRole::Owner, Command::Output(data)) => {
            for chunk in data.chunks(MAX_FRAME_DATA) {
                let (seq, payload) = session.seal(&Frame::Data(chunk.to_vec()))?;
                send(connection, &Outgoing::Output { seq, payload }).await?;
            }
        }
        (SessionRole::Owner, Command::Resize { cols, rows }) => {
            let (seq, payload) = session.seal(&Frame::Resize { cols, rows })?;
            send(connection, &Outgoing::Output { seq, payload }).await?;
        }
        (SessionRole::Viewer, Command::Input(data)) => {
            for chunk in data.chunks(MAX_FRAME_DATA) {
                let (seq, payload) = session.seal(&Frame::Data(chunk.to_vec()))?;
                send(connection, &Outgoing::Input { seq, payload }).await?;
            }
        }
        (
            SessionRole::Owner,
            Command::SetCanType {
                participant_id,
                can_type,
            },
        ) => {
            session.typists.insert(participant_id.clone(), can_type);
            send(
                connection,
                &Outgoing::SetCanType {
                    participant_id: &participant_id,
                    can_type,
                },
            )
            .await?;
        }
        (SessionRole::Owner, Command::Kick { participant_id }) => {
            send(
                connection,
                &Outgoing::Kick {
                    participant_id: &participant_id,
                },
            )
            .await?;
        }
        (SessionRole::Owner, Command::AllowInput(allow)) => session.allow_input = allow,
        (SessionRole::Owner, Command::Leave) => {
            let (seq, payload) = session.seal(&Frame::End)?;
            let _ = send(connection, &Outgoing::Output { seq, payload }).await;
            let _ = send(connection, &Outgoing::End).await;
            return Ok(Some("the share ended"));
        }
        (SessionRole::Viewer, Command::Leave) => return Ok(Some("left the share")),
        // A command for the other side is ignored.
        _ => {}
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_reject_junk() {
        for frame in [
            Frame::Data(b"ls -la\r".to_vec()),
            Frame::Data(Vec::new()),
            Frame::Resize {
                cols: 132,
                rows: 43,
            },
            Frame::End,
        ] {
            assert_eq!(Frame::decode(&frame.encode()), Some(frame));
        }
        for junk in [&[][..], &[9], &[2, 0, 80], &[3, 1]] {
            assert_eq!(Frame::decode(junk), None);
        }
    }

    #[test]
    fn share_links_round_trip() {
        let key = TerminalKey::generate().unwrap();
        let id = Uuid::from_u128(5);
        let link = ShareLink::format("http://127.0.0.1:8080", &id, "tok", &key);
        let parsed = ShareLink::parse(&link).unwrap();
        assert_eq!(parsed.share_id, id);
        assert_eq!(parsed.join_token.as_str(), "tok");
        assert_eq!(parsed.key.expose_secret(), key.expose_secret());
        assert!(ShareLink::parse("http://x/terminal-share#nope").is_err());
    }

    struct Recorder(std::sync::Mutex<Vec<String>>);

    impl SessionListener for Recorder {
        fn ready(&self, _: &str, _: bool) {}
        fn output(&self, data: &[u8]) {
            self.0
                .lock()
                .unwrap()
                .push(format!("out:{}", String::from_utf8_lossy(data)));
        }
        fn resized(&self, cols: u16, rows: u16) {
            self.0.lock().unwrap().push(format!("size:{cols}x{rows}"));
        }
        fn input(&self, from: &str, data: &[u8]) {
            self.0
                .lock()
                .unwrap()
                .push(format!("in:{from}:{}", String::from_utf8_lossy(data)));
        }
        fn presence(&self, participants: &[Participant]) {
            self.0
                .lock()
                .unwrap()
                .push(format!("people:{}", participants.len()));
        }
        fn ended(&self, _: &str) {}
    }

    fn session(role: SessionRole, key: &TerminalKey, listener: Arc<Recorder>) -> Session<'_> {
        Session {
            share_id: Uuid::from_u128(1),
            key,
            role,
            listener,
            me: "viewer-1".to_owned(),
            sent: 0,
            seen: HashMap::new(),
            typists: HashMap::new(),
            allow_input: true,
        }
    }

    #[test]
    fn a_viewer_takes_each_output_frame_once_and_in_order() {
        let key = TerminalKey::generate().unwrap();
        let recorder = Arc::new(Recorder(Default::default()));
        let mut owner = session(SessionRole::Owner, &key, recorder.clone());
        let mut viewer = session(SessionRole::Viewer, &key, recorder.clone());
        let (seq1, one) = owner.seal(&Frame::Data(b"one".to_vec())).unwrap();
        let (seq2, two) = owner.seal(&Frame::Resize { cols: 80, rows: 24 }).unwrap();
        let message = |seq: u64, payload: &str| {
            serde_json::json!({ "type": "output", "seq": seq, "payload": payload }).to_string()
        };
        viewer.receive(&message(seq1, &one));
        viewer.receive(&message(seq1, &one)); // replayed
        viewer.receive(&message(seq2 + 5, &two)); // moved to another number
        viewer.receive(&message(seq2, &two));
        viewer.receive(&message(seq1, &one)); // late
        let other = TerminalKey::generate().unwrap();
        let mut stranger = session(SessionRole::Owner, &other, recorder.clone());
        let (seq3, forged) = stranger.seal(&Frame::Data(b"forged".to_vec())).unwrap();
        viewer.receive(&message(seq3 + 10, &forged));
        assert_eq!(*recorder.0.lock().unwrap(), vec!["out:one", "size:80x24"]);
    }

    #[test]
    fn the_owner_takes_input_only_from_typists_while_input_is_on() {
        let key = TerminalKey::generate().unwrap();
        let recorder = Arc::new(Recorder(Default::default()));
        let mut owner = session(SessionRole::Owner, &key, recorder.clone());
        let mut viewer = session(SessionRole::Viewer, &key, recorder.clone());
        let input = |viewer: &mut Session<'_>, from: &str| {
            let (seq, payload) = viewer.seal(&Frame::Data(b"x".to_vec())).unwrap();
            serde_json::json!({ "type": "input", "from": from, "seq": seq, "payload": payload })
                .to_string()
        };
        owner.receive(&input(&mut viewer, "viewer-1"));
        owner.typists.insert("viewer-1".to_owned(), true);
        owner.receive(&input(&mut viewer, "viewer-1"));
        // Claimed by another sender: the AAD names the real one.
        owner.typists.insert("viewer-2".to_owned(), true);
        owner.receive(&input(&mut viewer, "viewer-2"));
        owner.allow_input = false;
        owner.receive(&input(&mut viewer, "viewer-1"));
        assert_eq!(*recorder.0.lock().unwrap(), vec!["in:viewer-1:x"]);
    }
}
