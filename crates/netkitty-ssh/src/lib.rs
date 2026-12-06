//! SSH sessions, SFTP and port forwarding, built on russh, and the other ways to reach a
//! terminal: Telnet, serial ports with the `serial` feature, and the start of a Mosh
//! session.
//!
//! Terminal emulation is not here: a shell is a byte stream, and each client feeds it to
//! its platform terminal widget. Host keys are trust on first use, and a changed key
//! blocks the connection with no way to proceed from this crate: the user has to replace
//! the `known_host` item explicitly. Authentication walks the methods the server offers,
//! and asks an [`AuthPrompter`] for anything not saved.

mod agent;
mod auth;
mod cancel;
mod error;
mod forward;
mod handler;
mod keys;
mod known_hosts;
mod known_hosts_file;
mod log;
mod mosh;
mod proxy;
mod serial;
mod session;
mod sftp;
mod shell;
mod sk;
mod ssh_config;
mod telnet;
mod terminal;

pub use agent::{
    AgentStream, WINDOWS_OPENSSH_AGENT_PIPE, choose_agent, connect_agent, is_named_pipe,
    local_agent,
};
pub use auth::{
    AuthKind, AuthPrompter, Credentials, KeyCredential, PromptField, PromptKind, PromptRequest,
};
pub use cancel::CancelToken;
pub use error::{Result, SshError};
pub use forward::{DynamicForward, ForwardHandle, LocalForward, RemoteForward};
pub use keys::{
    CertificateInfo, GeneratedKey, ImportedKey, KeyFormat, KeyInfo, KeyType,
    check_certificate_for_key, generate_ed25519, generate_key, import_private_key,
    inspect_certificate, inspect_private_key,
};
pub use known_hosts::{
    HostKeyChanged, HostKeyVerifier, KnownHosts, MemoryKnownHosts, PresentedKey, same_host,
};
pub use known_hosts_file::{
    KnownHostsEntry, KnownHostsFile, KnownHostsSkip, host_key_fingerprint, parse_known_hosts,
};
pub use log::{LogEntry, LogLevel};
pub use mosh::{
    DEFAULT_MOSH_LANG, MoshBootstrap, MoshOptions, find_mosh_client, mosh_server_command,
    parse_mosh_connect,
};
pub use proxy::{ProxyKind, ProxyOptions};
pub use serial::{
    COMMON_BAUD_RATES, SerialConfig, SerialPortInfo, SerialPortKind, prefer_callout_devices,
};
#[cfg(feature = "serial")]
pub use serial::{SerialHandle, SerialSession, list_serial_ports, open_serial};
pub use session::{
    ConnectOptions, DEFAULT_KEEPALIVE_SECS, JumpHost, MAX_JUMP_HOSTS, Session, connect,
};
pub use sftp::{EntryKind, ProgressFn, SftpClient, SftpEntry};
pub use shell::{PtyOptions, ShellEvent, ShellHandle, ShellSession};
#[cfg(all(feature = "fido2", any(target_os = "macos", target_os = "linux")))]
pub use sk::HidSecurityKey;
pub use sk::{
    Assertion as SkAssertion, AssertionRequest as SkAssertionRequest,
    CredentialRequest as SkCredentialRequest, NewCredential as SkNewCredential, SK_APPLICATION,
    SK_RESIDENT, SK_USER_PRESENCE_REQUIRED, SK_USER_VERIFICATION_REQUIRED, SecurityKey,
    SecurityKeyPrompter, SecurityKeys, SkAlgorithm, SkError, SkNotice, SkPurpose, is_security_key,
    sk_key_file, sk_signature_blob,
};
pub use ssh_config::{
    ConfigForward, ConfigHost, ConfigJump, ConfigSkip, SshConfig, parse_ssh_config,
};
pub use telnet::{
    Decoded as TelnetDecoded, TELNET_PORT, TelnetCodec, TelnetHandle, TelnetOptions, TelnetSession,
    open_telnet,
};
pub use terminal::{TerminalInput, local_echo};
