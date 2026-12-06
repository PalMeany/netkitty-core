//! Teams, shared hosts and multiplayer sessions for the host language (`docs/teams.md`).
//!
//! A child of `core`, so that it reaches the store and the sync client the same way the rest
//! of [`NetKittyCore`] does.

use std::sync::{Arc, Mutex};

use netkitty_crypto::TerminalKey;
use netkitty_model::VaultMeta;
use netkitty_store::SharedHost;
use netkitty_sync::multiplayer::{
    self, Command, CommandSender, Participant, SessionListener, SessionRole, ShareLink,
    ShareOptions, command_channel,
};
use netkitty_sync::{TeamClient, TeamInfo, TeamRole, TeamSyncReport};
use uuid::Uuid;

use super::{Inner, NetKittyCore, locked};
use crate::CoreError;
use crate::records::parse_item_id;
use crate::runtime::{on_runtime, spawn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TeamRoleKind {
    Owner,
    Admin,
    Member,
    ReadOnly,
}

impl From<TeamRole> for TeamRoleKind {
    fn from(role: TeamRole) -> Self {
        match role {
            TeamRole::Owner => Self::Owner,
            TeamRole::Admin => Self::Admin,
            TeamRole::Member => Self::Member,
            TeamRole::ReadOnly => Self::ReadOnly,
        }
    }
}

impl From<TeamRoleKind> for TeamRole {
    fn from(role: TeamRoleKind) -> Self {
        match role {
            TeamRoleKind::Owner => Self::Owner,
            TeamRoleKind::Admin => Self::Admin,
            TeamRoleKind::Member => Self::Member,
            TeamRoleKind::ReadOnly => Self::ReadOnly,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TeamRecord {
    pub id: String,
    /// The team's shared vault, as in `list_vaults` and `set_default_vault`.
    pub vault_id: String,
    /// `None` while this account has no usable key, as when pending.
    pub name: Option<String>,
    pub role: TeamRoleKind,
    /// Accepted, waiting for an admin's device to hand over the key.
    pub pending: bool,
    pub key_epoch: u64,
    pub rotation_due: bool,
}

impl From<TeamInfo> for TeamRecord {
    fn from(info: TeamInfo) -> Self {
        Self {
            id: info.id.to_string(),
            vault_id: info.vault_id.to_string(),
            name: info.name,
            role: info.role.into(),
            pending: info.pending,
            key_epoch: info.key_epoch,
            rotation_due: info.rotation_due,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TeamMemberRecord {
    pub account_id: String,
    pub email: String,
    pub role: TeamRoleKind,
    pub pending: bool,
    /// Base64url X25519 public key, to compare with the member out of band.
    pub public_key: String,
    /// The key matched the member's proof, so the server did not swap it.
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TeamInviteRecord {
    pub id: String,
    pub email: String,
    pub role: TeamRoleKind,
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct TeamSyncSummary {
    pub confirmed: u32,
    pub keys_taken: u32,
    pub rekeyed: u32,
    pub rotated: u32,
    pub removed_vaults: u32,
    /// `team_id: reason` for every team whose keys or members failed a trust check. Show
    /// these: they can mean the server is misbehaving.
    pub refused: Vec<String>,
}

impl From<TeamSyncReport> for TeamSyncSummary {
    fn from(report: TeamSyncReport) -> Self {
        Self {
            confirmed: report.confirmed,
            keys_taken: report.keys_taken,
            rekeyed: report.rekeyed,
            rotated: report.rotated,
            removed_vaults: report.removed_vaults,
            refused: report
                .refused
                .into_iter()
                .map(|(team, reason)| format!("{team}: {reason}"))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultRecord {
    pub id: String,
    pub name: Option<String>,
    /// `owner` for a personal vault, `editor` or `viewer` for a team vault.
    pub role: String,
    pub writable: bool,
    /// Where new items go.
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharedHostRecord {
    pub host_id: String,
    pub identity_id: Option<String>,
    pub ssh_key_id: Option<String>,
}

impl From<SharedHost> for SharedHostRecord {
    fn from(shared: SharedHost) -> Self {
        Self {
            host_id: shared.host_id.to_string(),
            identity_id: shared.identity_id.map(|id| id.to_string()),
            ssh_key_id: shared.ssh_key_id.map(|id| id.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TerminalShareGrant {
    /// A team member's account ID, from `list_team_members`.
    pub account_id: String,
    pub can_type: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TerminalShareOptions {
    /// Up to 86400. `0` takes the server's default of an hour.
    pub expires_in_secs: u64,
    /// Make a link anyone signed in to this server can watch with.
    pub allow_link: bool,
    pub grants: Vec<TerminalShareGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OfferedTerminalShare {
    pub id: String,
    pub owner_account_id: String,
    pub is_owner: bool,
    pub can_type: bool,
    pub owner_online: bool,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ParticipantRecord {
    /// `owner`, or the viewer's participant ID for `set_can_type` and `kick`.
    pub id: String,
    pub is_owner: bool,
    pub account_id: String,
    pub email: String,
    pub can_type: bool,
}

impl From<&Participant> for ParticipantRecord {
    fn from(person: &Participant) -> Self {
        Self {
            id: person.id.clone(),
            is_owner: person.role == "owner",
            account_id: person.account_id.to_string(),
            email: person.email.clone(),
            can_type: person.can_type,
        }
    }
}

/// Receives what a multiplayer session does, on a core thread. Return quickly.
#[uniffi::export(with_foreign)]
pub trait MultiplayerDelegate: Send + Sync {
    fn on_ready(&self, participant_id: String, can_type: bool);
    /// Viewer: the owner's terminal output, for the terminal widget.
    fn on_output(&self, bytes: Vec<u8>);
    /// Viewer: the owner's terminal size.
    fn on_resize(&self, cols: u16, rows: u16);
    /// Owner: keystrokes from a viewer allowed to type. Write them to the shell.
    fn on_input(&self, participant_id: String, bytes: Vec<u8>);
    fn on_presence(&self, participants: Vec<ParticipantRecord>);
    /// The last call for this session.
    fn on_ended(&self, reason: String);
}

struct DelegateBridge(Arc<dyn MultiplayerDelegate>);

impl SessionListener for DelegateBridge {
    fn ready(&self, participant_id: &str, can_type: bool) {
        self.0.on_ready(participant_id.to_owned(), can_type);
    }
    fn output(&self, data: &[u8]) {
        self.0.on_output(data.to_vec());
    }
    fn resized(&self, cols: u16, rows: u16) {
        self.0.on_resize(cols, rows);
    }
    fn input(&self, from: &str, data: &[u8]) {
        self.0.on_input(from.to_owned(), data.to_vec());
    }
    fn presence(&self, participants: &[Participant]) {
        self.0
            .on_presence(participants.iter().map(ParticipantRecord::from).collect());
    }
    fn ended(&self, reason: &str) {
        self.0.on_ended(reason.to_owned());
    }
}

/// A running shared terminal, as its owner or a viewer. Dropping it leaves the session, and
/// for the owner ends the share.
#[derive(uniffi::Object)]
pub struct MultiplayerSession {
    share_id: Uuid,
    link: Option<String>,
    owner: bool,
    commands: Mutex<Option<CommandSender>>,
}

impl MultiplayerSession {
    fn send(&self, command: Command) {
        if let Some(sender) = locked(&self.commands).as_ref() {
            let _ = sender.unbounded_send(command);
        }
    }
}

#[uniffi::export]
impl MultiplayerSession {
    pub fn share_id(&self) -> String {
        self.share_id.to_string()
    }

    /// Owner: the link to hand out, if one was asked for. It holds the session key, so it
    /// goes over a channel the server does not control.
    pub fn link(&self) -> Option<String> {
        self.link.clone()
    }

    pub fn is_owner(&self) -> bool {
        self.owner
    }

    /// Owner: terminal output, exactly as the terminal widget got it.
    pub fn send_output(&self, bytes: Vec<u8>) {
        self.send(Command::Output(bytes));
    }

    /// Owner: the terminal's new size.
    pub fn resize(&self, cols: u16, rows: u16) {
        self.send(Command::Resize { cols, rows });
    }

    /// Viewer: keystrokes. They reach the owner's shell only if the owner lets this viewer
    /// type.
    pub fn send_input(&self, bytes: Vec<u8>) {
        self.send(Command::Input(bytes));
    }

    /// Owner: let a viewer type, or stop it.
    pub fn set_can_type(&self, participant_id: String, can_type: bool) {
        self.send(Command::SetCanType {
            participant_id,
            can_type,
        });
    }

    /// Owner: remove a viewer.
    pub fn kick(&self, participant_id: String) {
        self.send(Command::Kick { participant_id });
    }

    /// Owner: take input from viewers at all. Off drops every keystroke on this device,
    /// whatever the server says.
    pub fn allow_input(&self, allow: bool) {
        self.send(Command::AllowInput(allow));
    }

    /// Owner: end the share. Viewer: leave it.
    pub fn stop(&self) {
        self.send(Command::Leave);
        locked(&self.commands).take();
    }
}

fn parse_id(text: &str) -> Result<Uuid, CoreError> {
    parse_item_id(text)
}

fn invalid(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.to_owned(),
    }
}

impl Inner {
    /// The signed-in account's ID and key, for team operations.
    fn team_identity(&self) -> Result<(Uuid, netkitty_crypto::AccountKey), CoreError> {
        let store = self.store();
        if !store.is_unlocked() {
            return Err(CoreError::Locked);
        }
        if !store.is_registered()? {
            return Err(CoreError::NotSignedIn);
        }
        let account_id = store.account_id()?.ok_or(CoreError::NotSignedIn)?;
        Ok((account_id, store.account_key()?))
    }

    pub(super) async fn sync_teams(&self) -> Result<TeamSyncReport, CoreError> {
        let (account_id, key) = self.team_identity()?;
        let remote = self.remote();
        let teams = TeamClient::new(&remote.api, account_id, &key);
        Ok(teams.sync(&self.store).await?)
    }

    /// Where new items go: the chosen vault while it still exists, otherwise the personal one.
    pub(super) fn target_vault(&self) -> Result<Uuid, CoreError> {
        let chosen = *locked(&self.default_vault);
        if let Some(chosen) = chosen {
            let store = self.store();
            if store
                .vaults()?
                .iter()
                .any(|row| row.id == chosen && row.role != "viewer")
            {
                return Ok(chosen);
            }
        }
        self.vault()
    }

    /// Refuses a write to a vault this account may only read.
    pub(super) fn check_writable(&self, vault: &Uuid) -> Result<(), CoreError> {
        let store = self.store();
        let read_only = store
            .vaults()?
            .iter()
            .any(|row| row.id == *vault && row.role == "viewer");
        if read_only {
            return Err(CoreError::ReadOnly);
        }
        Ok(())
    }
}

#[uniffi::export]
impl NetKittyCore {
    /// Every team this account is in.
    pub async fn list_teams(&self) -> Result<Vec<TeamRecord>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let teams = TeamClient::new(&remote.api, account_id, &key)
                .list()
                .await?;
            Ok(teams.into_iter().map(TeamRecord::from).collect())
        })
        .await
    }

    /// Creates a team owned by this account, and syncs so that its vault is here.
    pub async fn create_team(&self, name: String) -> Result<TeamRecord, CoreError> {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(invalid("a team needs a name"));
        }
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let team = TeamClient::new(&remote.api, account_id, &key)
                .create(&name)
                .await?;
            inner.sync_teams().await?;
            remote.engine.sync_all().await?;
            Ok(team.into())
        })
        .await
    }

    /// Invites an email address and returns the invite link. No mail is sent: the user hands
    /// the link to the invitee, over a channel the server does not control, since it holds
    /// the secret that proves the invitee's key.
    pub async fn invite_to_team(
        &self,
        team_id: String,
        email: String,
        role: TeamRoleKind,
    ) -> Result<String, CoreError> {
        let team_id = parse_id(&team_id)?;
        if role == TeamRoleKind::Owner {
            return Err(invalid("a team has one owner"));
        }
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let link = TeamClient::new(&remote.api, account_id, &key)
                .invite(&team_id, email.trim(), role.into())
                .await?;
            Ok(link.to_string())
        })
        .await
    }

    /// Accepts an invite link or its fragment. Returns the team ID. The team stays pending
    /// until an admin's device confirms it; `sync_teams` then brings its vault here.
    pub async fn accept_team_invite(&self, link: String) -> Result<String, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let team = TeamClient::new(&remote.api, account_id, &key)
                .accept(&link)
                .await?;
            Ok(team.to_string())
        })
        .await
    }

    pub async fn list_team_members(
        &self,
        team_id: String,
    ) -> Result<Vec<TeamMemberRecord>, CoreError> {
        let team_id = parse_id(&team_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let members = TeamClient::new(&remote.api, account_id, &key)
                .members(&team_id)
                .await?;
            Ok(members
                .into_iter()
                .map(|member| TeamMemberRecord {
                    account_id: member.account_id.to_string(),
                    email: member.email,
                    role: member.role.into(),
                    pending: member.pending,
                    public_key: member.public_key,
                    verified: member.verified,
                })
                .collect())
        })
        .await
    }

    pub async fn list_team_invites(
        &self,
        team_id: String,
    ) -> Result<Vec<TeamInviteRecord>, CoreError> {
        let team_id = parse_id(&team_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let invites = TeamClient::new(&remote.api, account_id, &key)
                .invites(&team_id)
                .await?;
            Ok(invites
                .into_iter()
                .map(|invite| TeamInviteRecord {
                    id: invite.id.to_string(),
                    email: invite.email,
                    role: invite.role.into(),
                    expires_at: invite.expires_at,
                })
                .collect())
        })
        .await
    }

    pub async fn revoke_team_invite(
        &self,
        team_id: String,
        invite_id: String,
    ) -> Result<(), CoreError> {
        let team_id = parse_id(&team_id)?;
        let invite_id = parse_id(&invite_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            Ok(TeamClient::new(&remote.api, account_id, &key)
                .revoke_invite(&team_id, &invite_id)
                .await?)
        })
        .await
    }

    pub async fn set_team_role(
        &self,
        team_id: String,
        account_id: String,
        role: TeamRoleKind,
    ) -> Result<(), CoreError> {
        let team_id = parse_id(&team_id)?;
        let member = parse_id(&account_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            Ok(TeamClient::new(&remote.api, account_id, &key)
                .set_role(&team_id, &member, role.into())
                .await?)
        })
        .await
    }

    /// Removes a member. An active one is removed by rotating the team key, which seals
    /// every item again; it keeps what it already synced. Returns the key epoch afterwards.
    pub async fn remove_team_member(
        &self,
        team_id: String,
        account_id: String,
    ) -> Result<u64, CoreError> {
        let team_id = parse_id(&team_id)?;
        let member = parse_id(&account_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let epoch = TeamClient::new(&remote.api, account_id, &key)
                .remove_member(&team_id, &member)
                .await?;
            inner.sync_teams().await?;
            Ok(epoch)
        })
        .await
    }

    /// Leaves a team, and forgets its vault on this device.
    pub async fn leave_team(&self, team_id: String) -> Result<(), CoreError> {
        let team_id = parse_id(&team_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            TeamClient::new(&remote.api, account_id, &key)
                .leave(&team_id)
                .await?;
            inner.sync_teams().await?;
            Ok(())
        })
        .await
    }

    /// Owner only: deletes the team and its vault for everyone.
    pub async fn delete_team(&self, team_id: String) -> Result<(), CoreError> {
        let team_id = parse_id(&team_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            TeamClient::new(&remote.api, account_id, &key)
                .delete(&team_id)
                .await?;
            inner.sync_teams().await?;
            Ok(())
        })
        .await
    }

    /// Brings team vaults in line with the server: takes new keys, re-seals local copies
    /// after a rotation, forgets teams this account left, and on an admin's device confirms
    /// pending members and carries out a rotation that is due. `sync_now` runs it first;
    /// call it also on unlock, and when a sync fails with `stale_key`.
    pub async fn sync_teams(&self) -> Result<TeamSyncSummary, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move { Ok(inner.sync_teams().await?.into()) }).await
    }

    /// Every vault on this device, personal and team.
    pub fn list_vaults(&self) -> Result<Vec<VaultRecord>, CoreError> {
        let target = self.inner.target_vault()?;
        let store = self.inner.store();
        let mut vaults = Vec::new();
        for row in store.vaults()? {
            let name = store.session(&row.id).ok().and_then(|session| {
                let plain = session.key().open_meta(&row.id, &row.wrapped_meta).ok()?;
                VaultMeta::decode(&plain).ok().map(|meta| meta.name)
            });
            vaults.push(VaultRecord {
                id: row.id.to_string(),
                name,
                writable: row.role != "viewer",
                is_default: row.id == target,
                role: row.role,
            });
        }
        Ok(vaults)
    }

    /// Chooses where new items go, such as a team vault. `None` goes back to the personal
    /// vault. A read-only vault is refused.
    pub fn set_default_vault(&self, vault_id: Option<String>) -> Result<(), CoreError> {
        let chosen = vault_id.as_deref().map(parse_id).transpose()?;
        if let Some(vault) = &chosen {
            let store = self.inner.store();
            if !store.vaults()?.iter().any(|row| row.id == *vault) {
                return Err(netkitty_store::StoreError::UnknownVault.into());
            }
            drop(store);
            self.inner.check_writable(vault)?;
        }
        *locked(&self.inner.default_vault) = chosen;
        Ok(())
    }

    /// The vault holding an item, to group items by vault.
    pub fn item_vault(&self, item_id: String) -> Result<Option<String>, CoreError> {
        let id = parse_id(&item_id)?;
        Ok(self
            .inner
            .store()
            .vault_holding(&id)?
            .map(|vault| vault.to_string()))
    }

    /// Copies a host into a team's vault, with its identity and key, or without any secret
    /// when `with_credentials` is false. The personal host keeps a link to the copy, and the
    /// copy is a team item from then on: an edit to it reaches every member.
    pub async fn share_host(
        &self,
        host_id: String,
        team_id: String,
        with_credentials: bool,
    ) -> Result<SharedHostRecord, CoreError> {
        let host_id = parse_id(&host_id)?;
        let team_id = parse_id(&team_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let teams = TeamClient::new(&remote.api, account_id, &key);
            let team = teams
                .list()
                .await?
                .into_iter()
                .find(|team| team.id == team_id)
                .ok_or(CoreError::NotFound)?;
            if !team.role.can_write() || team.pending {
                return Err(CoreError::ReadOnly);
            }
            let shared = inner
                .store()
                .share_host(&host_id, &team.vault_id, with_credentials)?;
            inner.note_write();
            Ok(shared.into())
        })
        .await
    }

    /// Shares owned by this account or offered to it by a team member.
    pub async fn list_terminal_shares(&self) -> Result<Vec<OfferedTerminalShare>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let remote = inner.remote();
            let shares = multiplayer::offered_shares(&remote.api).await?;
            Ok(shares
                .into_iter()
                .map(|share| OfferedTerminalShare {
                    id: share.id.to_string(),
                    owner_account_id: share.owner_id.to_string(),
                    is_owner: share.owner,
                    can_type: share.can_type,
                    owner_online: share.owner_online,
                    expires_at: share.expires_at,
                })
                .collect())
        })
        .await
    }

    /// Shares a live terminal. Feed the terminal's output to `send_output` and its size to
    /// `resize`, and write what `on_input` delivers to the shell. Viewers cannot type until
    /// granted, and `allow_input(false)` stops all input on this device.
    pub async fn start_multiplayer(
        &self,
        options: TerminalShareOptions,
        delegate: Arc<dyn MultiplayerDelegate>,
    ) -> Result<Arc<MultiplayerSession>, CoreError> {
        let grants = options
            .grants
            .iter()
            .map(|grant| Ok((parse_id(&grant.account_id)?, grant.can_type)))
            .collect::<Result<Vec<_>, CoreError>>()?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let teams = TeamClient::new(&remote.api, account_id, &key);
            let started = multiplayer::start_share(
                &teams,
                &remote.api,
                &ShareOptions {
                    expires_in_secs: options.expires_in_secs,
                    allow_link: options.allow_link,
                    grants,
                },
            )
            .await?;
            let link = started.link.as_ref().map(|link| link.to_string());
            Ok(inner.run(
                started.share_id,
                started.key,
                None,
                SessionRole::Owner,
                link,
                delegate,
            ))
        })
        .await
    }

    /// Joins a share from its link.
    pub async fn join_multiplayer_link(
        &self,
        link: String,
        delegate: Arc<dyn MultiplayerDelegate>,
    ) -> Result<Arc<MultiplayerSession>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let link = ShareLink::parse(&link)?;
            let ShareLink {
                share_id,
                join_token,
                key,
            } = link;
            Ok(inner.run(
                share_id,
                key,
                Some(join_token.to_string()),
                SessionRole::Viewer,
                None,
                delegate,
            ))
        })
        .await
    }

    /// Joins a share a team member offered this account, from `list_terminal_shares`.
    pub async fn join_multiplayer_share(
        &self,
        share_id: String,
        delegate: Arc<dyn MultiplayerDelegate>,
    ) -> Result<Arc<MultiplayerSession>, CoreError> {
        let share_id = parse_id(&share_id)?;
        let inner = self.inner.clone();
        on_runtime(async move {
            let (account_id, key) = inner.team_identity()?;
            let remote = inner.remote();
            let teams = TeamClient::new(&remote.api, account_id, &key);
            let session_key =
                multiplayer::granted_key(&teams, &remote.api, &account_id, &share_id).await?;
            Ok(inner.run(
                share_id,
                session_key,
                None,
                SessionRole::Viewer,
                None,
                delegate,
            ))
        })
        .await
    }
}

impl Inner {
    /// Starts a session's task and hands back its handle.
    fn run(
        &self,
        share_id: Uuid,
        key: TerminalKey,
        join_token: Option<String>,
        role: SessionRole,
        link: Option<String>,
        delegate: Arc<dyn MultiplayerDelegate>,
    ) -> Arc<MultiplayerSession> {
        let (sender, receiver) = command_channel();
        let api = self.remote().api.clone();
        let transport = self.live.clone();
        let listener = Arc::new(DelegateBridge(delegate.clone()));
        spawn(async move {
            let ended = multiplayer::run_session(
                &api,
                transport.as_ref(),
                share_id,
                &key,
                join_token.as_deref(),
                role,
                listener,
                receiver,
            )
            .await;
            if let Err(error) = ended {
                delegate.on_ended(error.to_string());
                if role == SessionRole::Owner {
                    // The socket may never have opened, so end the share from the API.
                    let _ = multiplayer::end_share(&api, &share_id).await;
                }
            }
        });
        Arc::new(MultiplayerSession {
            share_id,
            link,
            owner: role == SessionRole::Owner,
            commands: Mutex::new(Some(sender)),
        })
    }
}
