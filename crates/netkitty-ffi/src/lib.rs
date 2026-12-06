//! The UniFFI surface for Swift, Kotlin and C#.
//!
//! [`NetKittyCore`] owns the store and the sync client, and every platform capability
//! reaches the core through a foreign trait: [`SecretStore`], [`HostKeyVerifier`],
//! [`AuthPrompter`] and [`TerminalDelegate`]. Exported async functions run on one shared tokio runtime, so a
//! host language only ever awaits them.
//!
//! Items cross this boundary as typed records. Each carries `extra_json`, the fields this
//! build does not know: pass it back unchanged so that saving keeps what a newer client
//! wrote.

#![allow(missing_debug_implementations)]
// `CoreError::HostKeyChanged` carries both fingerprints by value for the host language.
#![allow(clippy::result_large_err)]

uniffi::setup_scaffolding!();

mod core;
mod error;
mod foreign;
mod records;
mod runtime;
mod ssh;

pub use crate::core::{
    MultiplayerDelegate, MultiplayerSession, NetKittyCore, OfferedTerminalShare, ParticipantRecord,
    PendingPasswordChange, PendingRecovery, PendingRegistration, SharedHostRecord,
    TeamInviteRecord, TeamMemberRecord, TeamRecord, TeamRoleKind, TeamSyncSummary,
    TerminalShareGrant, TerminalShareOptions, VaultRecord, check_new_password, common_baud_rates,
    default_server_url, find_mosh_client, inspect_ssh_certificate, inspect_ssh_key,
    is_valid_recovery_code, is_valid_secret_key, list_serial_ports, mosh_client_launch,
    open_serial_port, parse_known_hosts, parse_ssh_config, validate_server,
};
pub use error::CoreError;
pub use foreign::{
    AuthPrompter, HostKeyVerifier, SecretStore, SecurityKeyPrompter, SyncDelegate,
    TerminalDelegate, TransferDelegate,
};
pub use records::*;
pub use ssh::{CancelHandle, PortForwardHandle, SftpSession, SshConnection, TerminalSession};
