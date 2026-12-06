use core::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::Result;

pub const KNOWN_KINDS: &[&str] = &[
    "group",
    "host",
    "identity",
    "ssh_key",
    "known_host",
    "snippet",
    "port_forward",
    "serial",
];

/// Prints only the type name: every field of an item is user content.
macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {
        $(impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        })+
    };
}

fn default_port() -> u16 {
    22
}

fn default_bind_address() -> String {
    "127.0.0.1".to_owned()
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_identity_id: Option<Uuid>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub label: String,
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u32>,
    /// Ordered. M2.
    #[serde(default)]
    pub jump_host_ids: Vec<Uuid>,
    /// M2.
    #[serde(default)]
    pub agent_forwarding: bool,
    /// M2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_snippet_id: Option<Uuid>,
    /// Sent with `env` requests before the shell starts, in this order. Absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvVar>,
    /// The terminal's character set, such as `UTF-8`, `ISO-8859-1`, `KOI8-R` or
    /// `Windows-1251`. Clients decode output and encode input with it; the core only
    /// stores it. Absent means UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charset: Option<String>,
    /// What the Backspace key sends. See [`Backspace`]. Absent means `del`. Kept as a
    /// string so that a mode added later round-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backspace: Option<String>,
    /// The proxy the connection goes through. With jump hosts, it carries the connection
    /// to the first one.
    /// Boxed, so that a host stays small next to the other kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<Box<HostProxy>>,
    /// How to reach the host: `ssh`, `telnet` or `mosh`, see [`Protocol`]. Absent means
    /// `ssh`. Kept as a string so that a protocol added later round-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// The Telnet port. Absent means 23. Separate from `port`, which stays the SSH port, so
    /// that switching the protocol back and forth loses nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet_port: Option<u16>,
    /// The command that starts Mosh's server on the host, such as
    /// `/usr/local/bin/mosh-server`. Absent means `mosh-server` from the host's `PATH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mosh_server: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// How a host is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// The default.
    Ssh,
    /// RFC 854 Telnet, to `telnet_port`.
    Telnet,
    /// Mosh: `mosh-server` started over SSH, then UDP.
    Mosh,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
            Self::Mosh => "mosh",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ssh" => Some(Self::Ssh),
            "telnet" => Some(Self::Telnet),
            "mosh" => Some(Self::Mosh),
            _ => None,
        }
    }
}

/// The Telnet port when a host sets none.
pub const DEFAULT_TELNET_PORT: u16 = 23;

/// A host's proxy. The password is a secret like an identity's, kept only inside the
/// encrypted item and wiped on drop.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct HostProxy {
    /// `socks5` or `http`, see [`ProxyKind`]. Kept as a string so that a kind added later
    /// round-trips.
    pub kind: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Drop for HostProxy {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl HostProxy {
    pub fn proxy_kind(&self) -> Option<ProxyKind> {
        ProxyKind::parse(&self.kind)
    }
}

/// How a proxy is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    /// SOCKS5 (RFC 1928), with username and password (RFC 1929) when a username is set.
    Socks5,
    /// HTTP `CONNECT`, with Basic authentication when a username is set.
    Http,
}

impl ProxyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Http => "http",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "socks5" => Some(Self::Socks5),
            "http" => Some(Self::Http),
            _ => None,
        }
    }
}

/// One environment variable of a host.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl EnvVar {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            extra: Map::new(),
        }
    }
}

/// Whether a name may be sent as an environment variable: `[A-Za-z_][A-Za-z0-9_]*`.
/// Anything else could be read by a shell as more than a name.
pub fn is_valid_env_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|rest| rest.is_ascii_alphanumeric() || rest == '_')
}

/// What the Backspace key sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backspace {
    /// `0x7f`, what most terminals send. The default.
    Del,
    /// `0x08`, Ctrl-H, for systems that expect it.
    CtrlH,
}

impl Backspace {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Del => "del",
            Self::CtrlH => "ctrl_h",
        }
    }

    /// The byte the key sends.
    pub fn byte(self) -> u8 {
        match self {
            Self::Del => 0x7f,
            Self::CtrlH => 0x08,
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "del" => Some(Self::Del),
            "ctrl_h" => Some(Self::CtrlH),
            _ => None,
        }
    }
}

impl Host {
    /// A host with the spec's defaults.
    pub fn new(label: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            address: address.into(),
            port: default_port(),
            group_id: None,
            identity_id: None,
            tags: Vec::new(),
            notes: None,
            keepalive_secs: None,
            jump_host_ids: Vec::new(),
            agent_forwarding: false,
            startup_snippet_id: None,
            env: Vec::new(),
            charset: None,
            backspace: None,
            proxy: None,
            protocol: None,
            telnet_port: None,
            mosh_server: None,
            extra: Map::new(),
        }
    }

    /// The protocol, or `None` for one this build does not know.
    pub fn protocol_kind(&self) -> Option<Protocol> {
        match &self.protocol {
            None => Some(Protocol::Ssh),
            Some(text) => Protocol::parse(text),
        }
    }

    /// The Telnet port, with the default filled in.
    pub fn telnet_port(&self) -> u16 {
        self.telnet_port.unwrap_or(DEFAULT_TELNET_PORT)
    }

    /// The Backspace mode, or `None` for a mode this build does not know.
    pub fn backspace_mode(&self) -> Option<Backspace> {
        match &self.backspace {
            None => Some(Backspace::Del),
            Some(text) => Backspace::parse(text),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub label: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_id: Option<Uuid>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SshKey {
    pub label: String,
    /// `ed25519`, `ecdsa` or `rsa`.
    pub algorithm: String,
    /// `authorized_keys` format.
    pub public_openssh: String,
    /// OpenSSH PEM format.
    pub private_openssh: String,
    /// Only if the private key is itself encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// `SHA256:…`
    pub fingerprint_sha256: String,
    /// An OpenSSH user certificate for this key, as in a `*-cert.pub` file. Public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_openssh: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Drop for SshKey {
    fn drop(&mut self) {
        self.private_openssh.zeroize();
        self.passphrase.zeroize();
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownHost {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    /// RFC 3339 UTC.
    pub first_seen_at: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// M2. The kind is defined now so that it syncs and round-trips from the start.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Snippet {
    pub label: String,
    pub script: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// The hosts the snippet runs on, in the order the user picked them. Absent when empty,
    /// so a snippet saved before this field existed is written back unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_host_ids: Vec<Uuid>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

impl ForwardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
            Self::Dynamic => "dynamic",
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PortForward {
    pub label: String,
    pub host_id: Uuid,
    /// Kept as a string so that a kind added later round-trips. See
    /// [`PortForward::forward_kind`].
    pub kind: String,
    #[serde(default = "default_bind_address")]
    pub bind_address: String,
    pub bind_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_port: Option<u16>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl PortForward {
    pub fn forward_kind(&self) -> Option<ForwardKind> {
        match self.kind.as_str() {
            "local" => Some(ForwardKind::Local),
            "remote" => Some(ForwardKind::Remote),
            "dynamic" => Some(ForwardKind::Dynamic),
            _ => None,
        }
    }
}

fn default_baud_rate() -> u32 {
    9600
}

fn default_data_bits() -> u8 {
    8
}

fn default_stop_bits() -> u8 {
    1
}

fn default_none() -> String {
    "none".to_owned()
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A serial connection, like Termius's: a local device path and its line settings. It
/// lives on the device it was made on, but syncs like any item, since the same adapter
/// often has the same path elsewhere.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Serial {
    pub label: String,
    /// The device, such as `/dev/cu.usbserial-1410` or `/dev/ttyUSB0`.
    pub path: String,
    #[serde(default = "default_baud_rate")]
    pub baud_rate: u32,
    /// 5 to 8.
    #[serde(default = "default_data_bits")]
    pub data_bits: u8,
    /// See [`Parity`]. Kept as a string so that a value added later round-trips.
    #[serde(default = "default_none")]
    pub parity: String,
    /// 1 or 2.
    #[serde(default = "default_stop_bits")]
    pub stop_bits: u8,
    /// See [`FlowControl`]. Kept as a string so that a value added later round-trips.
    #[serde(default = "default_none")]
    pub flow_control: String,
    /// Shows typed bytes, for devices that do not echo.
    #[serde(default, skip_serializing_if = "is_false")]
    pub local_echo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// As for a host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charset: Option<String>,
    /// As for a host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backspace: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Serial {
    /// A serial connection at 9600 8N1 with no flow control.
    pub fn new(label: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            path: path.into(),
            baud_rate: default_baud_rate(),
            data_bits: default_data_bits(),
            parity: default_none(),
            stop_bits: default_stop_bits(),
            flow_control: default_none(),
            local_echo: false,
            group_id: None,
            tags: Vec::new(),
            notes: None,
            charset: None,
            backspace: None,
            extra: Map::new(),
        }
    }

    pub fn parity_kind(&self) -> Option<Parity> {
        Parity::parse(&self.parity)
    }

    pub fn flow_control_kind(&self) -> Option<FlowControl> {
        FlowControl::parse(&self.flow_control)
    }
}

/// A serial line's parity bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parity {
    None,
    Odd,
    Even,
}

impl Parity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Odd => "odd",
            Self::Even => "even",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "odd" => Some(Self::Odd),
            "even" => Some(Self::Even),
            _ => None,
        }
    }
}

/// A serial line's flow control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowControl {
    None,
    /// XON/XOFF.
    Software,
    /// RTS/CTS.
    Hardware,
}

impl FlowControl {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Software => "software",
            Self::Hardware => "hardware",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "software" => Some(Self::Software),
            "hardware" => Some(Self::Hardware),
            _ => None,
        }
    }
}

redacted_debug!(
    Serial,
    Group,
    Host,
    EnvVar,
    HostProxy,
    Identity,
    SshKey,
    KnownHost,
    Snippet,
    PortForward
);

/// The typed view of an item's `data`.
#[derive(Debug, Clone, PartialEq)]
pub enum ItemData {
    Group(Group),
    Host(Host),
    Identity(Identity),
    SshKey(SshKey),
    KnownHost(KnownHost),
    Snippet(Snippet),
    PortForward(PortForward),
    Serial(Serial),
}

impl ItemData {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Group(_) => "group",
            Self::Host(_) => "host",
            Self::Identity(_) => "identity",
            Self::SshKey(_) => "ssh_key",
            Self::KnownHost(_) => "known_host",
            Self::Snippet(_) => "snippet",
            Self::PortForward(_) => "port_forward",
            Self::Serial(_) => "serial",
        }
    }

    pub fn to_value(&self) -> Result<Value> {
        Ok(match self {
            Self::Group(value) => serde_json::to_value(value)?,
            Self::Host(value) => serde_json::to_value(value)?,
            Self::Identity(value) => serde_json::to_value(value)?,
            Self::SshKey(value) => serde_json::to_value(value)?,
            Self::KnownHost(value) => serde_json::to_value(value)?,
            Self::Snippet(value) => serde_json::to_value(value)?,
            Self::PortForward(value) => serde_json::to_value(value)?,
            Self::Serial(value) => serde_json::to_value(value)?,
        })
    }

    /// Parses known kinds. Callers check the kind first; see [`crate::Item::typed`].
    pub fn from_parts(kind: &str, data: &Value) -> Result<Self> {
        fn parse<T: DeserializeOwned>(data: &Value) -> Result<T> {
            Ok(T::deserialize(data)?)
        }
        match kind {
            "group" => parse(data).map(Self::Group),
            "host" => parse(data).map(Self::Host),
            "identity" => parse(data).map(Self::Identity),
            "ssh_key" => parse(data).map(Self::SshKey),
            "known_host" => parse(data).map(Self::KnownHost),
            "snippet" => parse(data).map(Self::Snippet),
            "port_forward" => parse(data).map(Self::PortForward),
            "serial" => parse(data).map(Self::Serial),
            _ => Err(crate::ModelError::Malformed("unknown kind")),
        }
    }
}
