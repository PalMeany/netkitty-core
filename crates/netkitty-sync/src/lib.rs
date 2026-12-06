//! Sync client for `docs/sync-protocol.md`: API client, pull and push engine, conflict
//! resolution and live updates.
//!
//! The server is untrusted, so the engine checks everything it receives: AEAD failures
//! are refused, older HLCs cannot replace newer ones, and deletion is read from the
//! plaintext only. Platform work sits behind [`HttpTransport`], [`LiveTransport`] and
//! [`SyncStore`], so the engine compiles to wasm32.

mod account;
mod client;
mod engine;
mod error;
mod live;
mod memory;
pub mod multiplayer;
mod server_url;
mod store;
mod teams;
mod transport;
mod wire;

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
pub mod native;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
mod sqlite;
#[cfg(feature = "testing")]
pub mod testing;

pub use account::{
    IssuedSecrets, LoginOutcome, NewAccount, PasswordChange, PreparedPasswordChange,
    PreparedRecovery, PreparedRegistration, RecoveryTicket, SecurityMode, begin_recovery,
    commit_password_change, commit_recovery, commit_registration, delete_account, login,
    prepare_password_change, prepare_recovery, prepare_registration,
};
pub use client::{ApiClient, TokenSink};
pub use engine::{RefusalReason, RefusedItem, SyncEngine, SyncReport};
pub use error::{ApiCode, ApiError, Result, SyncError};
pub use live::{LiveMode, LiveSync, LocalWrites, POLL_INTERVAL_MS, PUSH_DEBOUNCE_MS, SyncListener};
pub use memory::{MemoryStore, MemoryStoreState};
pub use server_url::{DEFAULT_SERVER_URL, ServerUrl};
pub use store::{RemoteVault, StoreResult, SyncStore, VaultUpload};
pub use teams::{
    InviteLink, TeamClient, TeamInfo, TeamInvite, TeamMember, TeamRole, TeamSyncReport,
};
pub use transport::{
    EventConnection, EventFrame, HttpRequest, HttpResponse, HttpTransport, LiveTransport, Method,
    TransportError,
};
pub use wire::{
    AccountInfo, ApiDevice, BatchItem, BatchResponse, BatchResult, BatchStatus, ChangesResponse,
    DeviceInfo, InstanceInfo, InstanceLimits, LoginResponse, Platform, RemoteItem, ServerEvent,
    Tokens, VaultList, VaultSummary,
};
