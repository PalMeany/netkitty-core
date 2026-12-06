//! Teams on the client: create, invite, accept, confirm, rotate, and keep this device's
//! team vaults in line with the server (`docs/teams.md`).
//!
//! Every key from the server is checked by the trust rules before use: a team key must seal
//! this member's own invite secret, a member's public key must match its proof, and a key
//! epoch never goes back on a device that saw a newer one. A failed check is refused and
//! reported, never repaired.

use std::collections::HashSet;
use std::sync::Mutex;

use netkitty_crypto::{
    AccountKey, InviteSecret, VaultKey, X25519Keypair, X25519PublicKey, b64, random_uuid,
};
use netkitty_model::VaultMeta;
use serde::{Deserialize, Serialize};
use subtle_eq::ct_equal;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::store::SyncStore;
use crate::transport::Method;
use crate::{ApiClient, ApiCode, Result, SyncError};

mod subtle_eq {
    /// Constant-time equality of two secrets of the same length.
    pub fn ct_equal(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

const UNTRUSTED_KEY: &str = "a team key did not pass the trust check";
const UNTRUSTED_MEMBER: &str = "a member's public key did not match its proof";
const ROLLED_BACK: &str = "the server offered an older team key than this device has seen";
const BAD_KEYPAIR: &str = "the account keypair from the server does not match";
const ROTATION_ATTEMPTS: usize = 3;

/// A role in a team.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamRole {
    Owner,
    Admin,
    Member,
    ReadOnly,
}

impl TeamRole {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            "read_only" => Some(Self::ReadOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
            Self::ReadOnly => "read_only",
        }
    }

    pub fn can_manage(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    pub fn can_write(self) -> bool {
        self != Self::ReadOnly
    }
}

/// A team as this account sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamInfo {
    pub id: Uuid,
    pub vault_id: Uuid,
    /// From the sealed vault metadata. `None` while this member has no usable key.
    pub name: Option<String>,
    pub role: TeamRole,
    /// Accepted, and waiting for an admin to hand over the key.
    pub pending: bool,
    pub key_epoch: u64,
    pub rotation_due: bool,
}

/// A member, as listed for another member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamMember {
    pub account_id: Uuid,
    pub email: String,
    pub role: TeamRole,
    pub pending: bool,
    /// The X25519 public key, base64url, for comparing with the member out of band.
    pub public_key: String,
    /// Its proof matched under the member's invite secret, so the server did not swap it.
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamInvite {
    pub id: Uuid,
    pub email: String,
    pub role: TeamRole,
    pub expires_at: String,
}

/// What [`TeamClient::sync`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TeamSyncReport {
    pub confirmed: u32,
    pub keys_taken: u32,
    pub rekeyed: u32,
    pub rotated: u32,
    pub removed_vaults: u32,
    /// Teams whose keys or members failed a trust check, with the reason.
    pub refused: Vec<(Uuid, String)>,
}

// --- wire ----------------------------------------------------------------------------

mod opt_bytes {
    use netkitty_crypto::b64;
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let text = Option::<String>::deserialize(deserializer)?;
        text.map(|text| b64::decode(&text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[derive(Deserialize)]
struct TeamRow {
    id: Uuid,
    vault_id: Uuid,
    #[serde(with = "b64::serde_bytes")]
    wrapped_meta: Vec<u8>,
    role: String,
    status: String,
    key_epoch: u64,
    rotation_due: bool,
    invite_id: Uuid,
    #[serde(with = "b64::serde_bytes")]
    self_secret: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    sealed_secret: Vec<u8>,
    #[serde(default, deserialize_with = "opt_bytes::deserialize")]
    sealed_key: Option<Vec<u8>>,
    member_key_epoch: Option<u64>,
    vault_key_epoch: Option<u64>,
}

impl TeamRow {
    fn role(&self) -> TeamRole {
        TeamRole::parse(&self.role).unwrap_or(TeamRole::ReadOnly)
    }

    fn active(&self) -> bool {
        self.status == "active"
    }
}

#[derive(Deserialize)]
struct TeamList {
    teams: Vec<TeamRow>,
}

#[derive(Deserialize)]
struct MemberRow {
    account_id: Uuid,
    email: String,
    role: String,
    status: String,
    invite_id: Uuid,
    #[serde(with = "b64::serde_bytes")]
    public_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    key_proof: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    sealed_secret: Vec<u8>,
}

#[derive(Deserialize)]
struct MemberList {
    key_epoch: u64,
    members: Vec<MemberRow>,
}

#[derive(Deserialize)]
struct InviteRow {
    id: Uuid,
    email: String,
    role: String,
    #[serde(with = "b64::serde_bytes")]
    sealed_secret: Vec<u8>,
    expires_at: String,
}

#[derive(Deserialize)]
struct InviteList {
    invites: Vec<InviteRow>,
}

#[derive(Deserialize)]
struct AccountKeys {
    #[serde(with = "b64::serde_bytes")]
    public_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    wrapped_private_key: Vec<u8>,
}

#[derive(Serialize)]
struct CreateTeamRequest {
    id: Uuid,
    vault_id: Uuid,
    wrapped_meta: String,
    wrapped_vault_key: String,
    invite_id: Uuid,
    key_proof: String,
    self_secret: String,
    sealed_secret: String,
    sealed_key: String,
}

#[derive(Serialize)]
struct CreateInviteRequest<'a> {
    id: Uuid,
    email: &'a str,
    role: &'a str,
    sealed_secret: String,
    key_epoch: u64,
}

#[derive(Deserialize)]
struct InviteCreated {
    token: String,
}

#[derive(Serialize)]
struct AcceptRequest<'a> {
    token: &'a str,
    key_proof: String,
    self_secret: String,
}

#[derive(Deserialize)]
struct Accepted {
    team_id: Uuid,
}

#[derive(Serialize)]
struct ConfirmRequest {
    key_epoch: u64,
    sealed_key: String,
}

#[derive(Serialize)]
struct TakeKeyRequest {
    key_epoch: u64,
    wrapped_vault_key: String,
}

#[derive(Serialize)]
struct RoleRequest<'a> {
    role: &'a str,
}

#[derive(Serialize)]
struct RotateRequest {
    key_epoch: u64,
    remove: Vec<Uuid>,
    wrapped_meta: String,
    wrapped_vault_key: String,
    members: Vec<RotatedMember>,
    invites: Vec<RotatedInvite>,
    items: Vec<RotatedItem>,
    drop: Vec<Uuid>,
}

#[derive(Serialize)]
struct RotatedMember {
    account_id: Uuid,
    sealed_secret: String,
    sealed_key: Option<String>,
}

#[derive(Serialize)]
struct RotatedInvite {
    id: Uuid,
    sealed_secret: String,
}

#[derive(Serialize)]
struct RotatedItem {
    id: Uuid,
    rev: u64,
    payload: String,
}

#[derive(Serialize)]
struct Empty {}

// --- invite links ----------------------------------------------------------------------

/// The parts of `{server}/team-invite#{team_id}.{token}.{secret}`. Only the fragment is
/// needed; the server part tells the user which server the team is on.
pub struct InviteLink {
    pub team_id: Uuid,
    pub token: Zeroizing<String>,
    pub secret: InviteSecret,
}

impl core::fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InviteLink")
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

impl InviteLink {
    /// Parses a full link or just its fragment.
    pub fn parse(text: &str) -> Result<Self> {
        let fragment = text.trim().rsplit('#').next().unwrap_or_default();
        let mut parts = fragment.split('.');
        let (Some(team), Some(token), Some(secret), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(SyncError::Protocol("not a team invite link"));
        };
        let team_id = team
            .parse()
            .map_err(|_| SyncError::Protocol("not a team invite link"))?;
        if token.is_empty() {
            return Err(SyncError::Protocol("not a team invite link"));
        }
        Ok(Self {
            team_id,
            token: Zeroizing::new(token.to_owned()),
            secret: InviteSecret::from_b64(secret)?,
        })
    }

    pub fn format(
        server: &str,
        team_id: &Uuid,
        token: &str,
        secret: &InviteSecret,
    ) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}/team-invite#{team_id}.{token}.{}",
            server.trim_end_matches('/'),
            secret.to_b64().as_str()
        ))
    }
}

fn enc(bytes: impl AsRef<[u8]>) -> String {
    b64::encode(bytes)
}

fn public_key(bytes: &[u8]) -> Result<X25519PublicKey> {
    bytes
        .try_into()
        .map_err(|_| SyncError::Protocol("a public key has the wrong length"))
}

fn meta_name(key: &VaultKey, vault_id: &Uuid, wrapped_meta: &[u8]) -> Option<String> {
    let plain = key.open_meta(vault_id, wrapped_meta).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&plain).ok()?;
    value.get("name")?.as_str().map(str::to_owned)
}

fn is_conflict(error: &SyncError) -> bool {
    matches!(error, SyncError::Api(api) if api.code == ApiCode::Conflict)
}

// --- the client --------------------------------------------------------------------------

/// Team operations for one signed-in, unlocked account.
pub struct TeamClient<'a> {
    api: &'a ApiClient,
    account_id: Uuid,
    account_key: &'a AccountKey,
}

impl core::fmt::Debug for TeamClient<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TeamClient")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl<'a> TeamClient<'a> {
    pub fn new(api: &'a ApiClient, account_id: Uuid, account_key: &'a AccountKey) -> Self {
        Self {
            api,
            account_id,
            account_key,
        }
    }

    /// This account's X25519 keypair. The public key the server serves must be the one the
    /// private key derives, or a server could make others seal keys to a key it holds.
    pub async fn keypair(&self) -> Result<X25519Keypair> {
        let keys: AccountKeys = self
            .api
            .call_json(Method::Get, "/v1/account", None::<&Empty>)
            .await?;
        let pair = self
            .account_key
            .unwrap_x25519(&self.account_id, &keys.wrapped_private_key)?;
        if !ct_equal(&pair.public_bytes(), &keys.public_key) {
            return Err(SyncError::Protocol(BAD_KEYPAIR));
        }
        Ok(pair)
    }

    async fn rows(&self) -> Result<Vec<TeamRow>> {
        let list: TeamList = self
            .api
            .call_json(Method::Get, "/v1/teams", None::<&Empty>)
            .await?;
        Ok(list.teams)
    }

    async fn row(&self, team_id: &Uuid) -> Result<TeamRow> {
        self.rows()
            .await?
            .into_iter()
            .find(|row| row.id == *team_id)
            .ok_or(SyncError::Protocol("not a member of that team"))
    }

    /// The team key at the row's epoch, after trust rule 1.
    fn team_key(&self, row: &TeamRow, pair: &X25519Keypair) -> Result<VaultKey> {
        let sealed = row
            .sealed_key
            .as_deref()
            .filter(|_| row.active() && row.member_key_epoch == Some(row.key_epoch))
            .ok_or(SyncError::Protocol(UNTRUSTED_KEY))?;
        let key = pair
            .open_team_key(&row.id, &self.account_id, row.key_epoch, sealed)
            .map_err(|_| SyncError::Protocol(UNTRUSTED_KEY))?;
        let mine = self
            .account_key
            .open_self_secret(&row.id, &self.account_id, &row.self_secret)
            .map_err(|_| SyncError::Protocol(UNTRUSTED_KEY))?;
        let sealed_mine = key
            .open_team_secret(&row.id, &row.invite_id, row.key_epoch, &row.sealed_secret)
            .map_err(|_| SyncError::Protocol(UNTRUSTED_KEY))?;
        if !ct_equal(mine.expose_secret(), sealed_mine.expose_secret()) {
            return Err(SyncError::Protocol(UNTRUSTED_KEY));
        }
        Ok(key)
    }

    /// The current, checked key of one team.
    pub async fn current_key(&self, team_id: &Uuid) -> Result<(TeamInfo, VaultKey)> {
        let row = self.row(team_id).await?;
        let pair = self.keypair().await?;
        let key = self.team_key(&row, &pair)?;
        Ok((self.info(&row, Some(&key)), key))
    }

    fn info(&self, row: &TeamRow, key: Option<&VaultKey>) -> TeamInfo {
        TeamInfo {
            id: row.id,
            vault_id: row.vault_id,
            name: key.and_then(|key| meta_name(key, &row.vault_id, &row.wrapped_meta)),
            role: row.role(),
            pending: !row.active(),
            key_epoch: row.key_epoch,
            rotation_due: row.rotation_due,
        }
    }

    /// Every team this account is in, with names where its key opens.
    pub async fn list(&self) -> Result<Vec<TeamInfo>> {
        let rows = self.rows().await?;
        let pair = if rows.iter().any(TeamRow::active) {
            Some(self.keypair().await?)
        } else {
            None
        };
        Ok(rows
            .iter()
            .map(|row| {
                let key = pair.as_ref().and_then(|pair| self.team_key(row, pair).ok());
                self.info(row, key.as_ref())
            })
            .collect())
    }

    /// Creates a team with this account as its owner. The vault reaches this device on the
    /// next sync.
    pub async fn create(&self, name: &str) -> Result<TeamInfo> {
        let pair = self.keypair().await?;
        let team_id = random_uuid()?;
        let vault_id = random_uuid()?;
        let invite_id = random_uuid()?;
        let key = VaultKey::generate()?;
        let secret = InviteSecret::generate()?;
        let meta = VaultMeta {
            name: name.to_owned(),
            ..VaultMeta::personal()
        }
        .encode()?;
        let request = CreateTeamRequest {
            id: team_id,
            vault_id,
            wrapped_meta: enc(key.seal_meta(&vault_id, &meta)?),
            wrapped_vault_key: enc(self.account_key.wrap_vault_key(
                &self.account_id,
                &vault_id,
                &key,
            )?),
            invite_id,
            key_proof: enc(secret.key_proof(&team_id, &self.account_id, &pair.public_bytes())?),
            self_secret: enc(self.account_key.seal_self_secret(
                &team_id,
                &self.account_id,
                &secret,
            )?),
            sealed_secret: enc(key.seal_team_secret(&team_id, &invite_id, 1, &secret)?),
            sealed_key: enc(key.seal_to_member(
                &team_id,
                &self.account_id,
                1,
                &pair.public_bytes(),
            )?),
        };
        self.api
            .call_empty(Method::Post, "/v1/teams", Some(&request))
            .await?;
        Ok(TeamInfo {
            id: team_id,
            vault_id,
            name: Some(name.to_owned()),
            role: TeamRole::Owner,
            pending: false,
            key_epoch: 1,
            rotation_due: false,
        })
    }

    /// Invites an email address. The returned link holds the invite secret: it is the trust
    /// anchor, and goes to the invitee over a channel the server does not control.
    pub async fn invite(
        &self,
        team_id: &Uuid,
        email: &str,
        role: TeamRole,
    ) -> Result<Zeroizing<String>> {
        let (info, key) = self.current_key(team_id).await?;
        let invite_id = random_uuid()?;
        let secret = InviteSecret::generate()?;
        let request = CreateInviteRequest {
            id: invite_id,
            email,
            role: role.as_str(),
            sealed_secret: enc(key.seal_team_secret(
                team_id,
                &invite_id,
                info.key_epoch,
                &secret,
            )?),
            key_epoch: info.key_epoch,
        };
        let created: InviteCreated = self
            .api
            .call_json(
                Method::Post,
                &format!("/v1/teams/{team_id}/invites"),
                Some(&request),
            )
            .await?;
        Ok(InviteLink::format(
            self.api.server().as_str(),
            team_id,
            &created.token,
            &secret,
        ))
    }

    /// Accepts an invite link. The team is pending until an admin's client confirms it.
    pub async fn accept(&self, link: &str) -> Result<Uuid> {
        let link = InviteLink::parse(link)?;
        let pair = self.keypair().await?;
        let request = AcceptRequest {
            token: &link.token,
            key_proof: enc(link.secret.key_proof(
                &link.team_id,
                &self.account_id,
                &pair.public_bytes(),
            )?),
            self_secret: enc(self.account_key.seal_self_secret(
                &link.team_id,
                &self.account_id,
                &link.secret,
            )?),
        };
        let accepted: Accepted = self
            .api
            .call_json(Method::Post, "/v1/teams/accept", Some(&request))
            .await?;
        if accepted.team_id != link.team_id {
            return Err(SyncError::Protocol("the invite was for another team"));
        }
        Ok(accepted.team_id)
    }

    async fn member_rows(&self, team_id: &Uuid) -> Result<MemberList> {
        self.api
            .call_json(
                Method::Get,
                &format!("/v1/teams/{team_id}/members"),
                None::<&Empty>,
            )
            .await
    }

    /// A member's invite secret, if it opens under `key` and its proof matches its public key
    /// (trust rule 2).
    fn verified_secret(
        team_id: &Uuid,
        epoch: u64,
        key: &VaultKey,
        member: &MemberRow,
    ) -> Option<InviteSecret> {
        let secret = key
            .open_team_secret(team_id, &member.invite_id, epoch, &member.sealed_secret)
            .ok()?;
        let public = public_key(&member.public_key).ok()?;
        secret
            .verify_proof(team_id, &member.account_id, &public, &member.key_proof)
            .then_some(secret)
    }

    pub async fn members(&self, team_id: &Uuid) -> Result<Vec<TeamMember>> {
        let (info, key) = self.current_key(team_id).await?;
        let list = self.member_rows(team_id).await?;
        Ok(list
            .members
            .iter()
            .map(|member| TeamMember {
                account_id: member.account_id,
                email: member.email.clone(),
                role: TeamRole::parse(&member.role).unwrap_or(TeamRole::ReadOnly),
                pending: member.status != "active",
                public_key: enc(&member.public_key),
                verified: list.key_epoch == info.key_epoch
                    && Self::verified_secret(team_id, info.key_epoch, &key, member).is_some(),
            })
            .collect())
    }

    /// The public key of an account that is an active member of a team this account is
    /// active in, after trust rule 2, for sealing something to it.
    pub async fn verified_public_key(&self, account_id: &Uuid) -> Result<X25519PublicKey> {
        let rows = self.rows().await?;
        let pair = self.keypair().await?;
        for row in rows.iter().filter(|row| row.active()) {
            let Ok(key) = self.team_key(row, &pair) else {
                continue;
            };
            let list = self.member_rows(&row.id).await?;
            if list.key_epoch != row.key_epoch {
                continue;
            }
            let found = list
                .members
                .iter()
                .find(|member| member.account_id == *account_id && member.status == "active");
            if let Some(member) = found
                && Self::verified_secret(&row.id, row.key_epoch, &key, member).is_some()
            {
                return public_key(&member.public_key);
            }
        }
        Err(SyncError::Protocol(UNTRUSTED_MEMBER))
    }

    pub async fn invites(&self, team_id: &Uuid) -> Result<Vec<TeamInvite>> {
        let list: InviteList = self
            .api
            .call_json(
                Method::Get,
                &format!("/v1/teams/{team_id}/invites"),
                None::<&Empty>,
            )
            .await?;
        Ok(list
            .invites
            .into_iter()
            .map(|invite| TeamInvite {
                id: invite.id,
                email: invite.email,
                role: TeamRole::parse(&invite.role).unwrap_or(TeamRole::ReadOnly),
                expires_at: invite.expires_at,
            })
            .collect())
    }

    pub async fn revoke_invite(&self, team_id: &Uuid, invite_id: &Uuid) -> Result<()> {
        self.api
            .call_empty(
                Method::Delete,
                &format!("/v1/teams/{team_id}/invites/{invite_id}"),
                None::<&Empty>,
            )
            .await
    }

    pub async fn set_role(&self, team_id: &Uuid, account_id: &Uuid, role: TeamRole) -> Result<()> {
        self.api
            .call_empty(
                Method::Post,
                &format!("/v1/teams/{team_id}/members/{account_id}/role"),
                Some(&RoleRequest {
                    role: role.as_str(),
                }),
            )
            .await
    }

    /// Leaves a team. The next admin sync rotates its key.
    pub async fn leave(&self, team_id: &Uuid) -> Result<()> {
        self.api
            .call_empty(
                Method::Post,
                &format!("/v1/teams/{team_id}/leave"),
                Some(&Empty {}),
            )
            .await
    }

    pub async fn delete(&self, team_id: &Uuid) -> Result<()> {
        self.api
            .call_empty(
                Method::Delete,
                &format!("/v1/teams/{team_id}"),
                None::<&Empty>,
            )
            .await
    }

    /// Removes a member. A pending one simply goes; an active one is removed by a rotation,
    /// so that the key it held stops opening anything new. Returns the key epoch afterwards.
    pub async fn remove_member(&self, team_id: &Uuid, account_id: &Uuid) -> Result<u64> {
        let list = self.member_rows(team_id).await?;
        let member = list
            .members
            .iter()
            .find(|member| member.account_id == *account_id)
            .ok_or(SyncError::Protocol("not a member of that team"))?;
        if member.status != "active" {
            self.api
                .call_empty(
                    Method::Delete,
                    &format!("/v1/teams/{team_id}/members/{account_id}"),
                    None::<&Empty>,
                )
                .await?;
            return Ok(list.key_epoch);
        }
        self.rotate(team_id, &[*account_id]).await
    }

    /// Replaces the team key, removing `remove` at the same time. A conflict means the team
    /// changed while this ran, so it starts over, a few times at most.
    pub async fn rotate(&self, team_id: &Uuid, remove: &[Uuid]) -> Result<u64> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.rotate_once(team_id, remove).await {
                Err(error) if is_conflict(&error) && attempt < ROTATION_ATTEMPTS => {}
                other => return other,
            }
        }
    }

    async fn rotate_once(&self, team_id: &Uuid, remove: &[Uuid]) -> Result<u64> {
        let row = self.row(team_id).await?;
        let pair = self.keypair().await?;
        let key = self.team_key(&row, &pair)?;
        let epoch = row.key_epoch;
        let vault_id = row.vault_id;
        // The rotating member reads the vault, so its own wrap has to be current.
        if row.vault_key_epoch != Some(epoch) {
            self.take_key(&row, &key).await?;
        }

        let list = self.member_rows(team_id).await?;
        if list.key_epoch != epoch {
            return Err(SyncError::Protocol(
                "the team key epoch moved during a rotation",
            ));
        }
        let next = epoch + 1;
        let new_key = VaultKey::generate()?;
        let mut members = Vec::new();
        for member in &list.members {
            if remove.contains(&member.account_id) {
                continue;
            }
            let active = member.status == "active";
            let secret = if active {
                Self::verified_secret(team_id, epoch, &key, member)
                    .ok_or(SyncError::Protocol(UNTRUSTED_MEMBER))?
            } else {
                // A pending member's proof is checked when it is confirmed.
                key.open_team_secret(team_id, &member.invite_id, epoch, &member.sealed_secret)
                    .map_err(|_| SyncError::Protocol(UNTRUSTED_KEY))?
            };
            let sealed_key = if active {
                let public = public_key(&member.public_key)?;
                Some(enc(new_key.seal_to_member(
                    team_id,
                    &member.account_id,
                    next,
                    &public,
                )?))
            } else {
                None
            };
            members.push(RotatedMember {
                account_id: member.account_id,
                sealed_secret: enc(new_key.seal_team_secret(
                    team_id,
                    &member.invite_id,
                    next,
                    &secret,
                )?),
                sealed_key,
            });
        }

        let open: InviteList = self
            .api
            .call_json(
                Method::Get,
                &format!("/v1/teams/{team_id}/invites"),
                None::<&Empty>,
            )
            .await?;
        let mut invites = Vec::new();
        for invite in &open.invites {
            let secret = key
                .open_team_secret(team_id, &invite.id, epoch, &invite.sealed_secret)
                .map_err(|_| SyncError::Protocol(UNTRUSTED_KEY))?;
            invites.push(RotatedInvite {
                id: invite.id,
                sealed_secret: enc(new_key.seal_team_secret(team_id, &invite.id, next, &secret)?),
            });
        }

        // Every item, re-sealed. One that does not open cannot be carried over by anyone.
        let mut items = Vec::new();
        let mut drop = Vec::new();
        let mut since = 0;
        loop {
            let page = self.api.changes(&vault_id, since, None).await?;
            for remote in &page.items {
                match key.open_item(&vault_id, &remote.id, &remote.payload) {
                    Ok(plain) => {
                        // The flag only picks the padding class; deletion stays in the plaintext.
                        let payload = if remote.deleted {
                            new_key.seal_tombstone(&vault_id, &remote.id, &plain)?
                        } else {
                            new_key.seal_item(&vault_id, &remote.id, &plain)?
                        };
                        items.push(RotatedItem {
                            id: remote.id,
                            rev: remote.rev,
                            payload: enc(payload),
                        });
                    }
                    Err(_) => drop.push(remote.id),
                }
            }
            drop.extend(page.malformed.iter().flatten().copied());
            since = page.next_since;
            if !page.has_more {
                break;
            }
        }

        let meta = key
            .open_meta(&vault_id, &row.wrapped_meta)
            .map_err(|_| SyncError::Protocol(UNTRUSTED_KEY))?;
        let request = RotateRequest {
            key_epoch: next,
            remove: remove.to_vec(),
            wrapped_meta: enc(new_key.seal_meta(&vault_id, &meta)?),
            wrapped_vault_key: enc(self.account_key.wrap_vault_key(
                &self.account_id,
                &vault_id,
                &new_key,
            )?),
            members,
            invites,
            items,
            drop,
        };
        self.api
            .call_empty(
                Method::Post,
                &format!("/v1/teams/{team_id}/rotate"),
                Some(&request),
            )
            .await?;
        Ok(next)
    }

    async fn take_key(&self, row: &TeamRow, key: &VaultKey) -> Result<()> {
        let request = TakeKeyRequest {
            key_epoch: row.key_epoch,
            wrapped_vault_key: enc(self.account_key.wrap_vault_key(
                &self.account_id,
                &row.vault_id,
                key,
            )?),
        };
        self.api
            .call_empty(
                Method::Post,
                &format!("/v1/teams/{}/key", row.id),
                Some(&request),
            )
            .await
    }

    /// Hands the key to every pending member whose proof checks out (trust rule 2).
    async fn confirm_pending(
        &self,
        row: &TeamRow,
        key: &VaultKey,
        report: &mut TeamSyncReport,
    ) -> Result<()> {
        let list = self.member_rows(&row.id).await?;
        if list.key_epoch != row.key_epoch {
            return Ok(());
        }
        for member in list
            .members
            .iter()
            .filter(|member| member.status == "pending")
        {
            let Some(_) = Self::verified_secret(&row.id, row.key_epoch, key, member) else {
                report.refused.push((row.id, UNTRUSTED_MEMBER.to_owned()));
                continue;
            };
            let public = public_key(&member.public_key)?;
            let request = ConfirmRequest {
                key_epoch: row.key_epoch,
                sealed_key: enc(key.seal_to_member(
                    &row.id,
                    &member.account_id,
                    row.key_epoch,
                    &public,
                )?),
            };
            self.api
                .call_empty(
                    Method::Post,
                    &format!("/v1/teams/{}/members/{}/confirm", row.id, member.account_id),
                    Some(&request),
                )
                .await?;
            report.confirmed += 1;
        }
        Ok(())
    }

    /// Brings this device's team vaults in line: takes new keys, re-seals local copies after a
    /// rotation, forgets teams this account left, and, for admins, confirms pending members
    /// and carries out a rotation that is due. Run it before the item sync.
    pub async fn sync<S: SyncStore>(&self, store: &Mutex<S>) -> Result<TeamSyncReport> {
        let mut report = TeamSyncReport::default();
        for _pass in 0..2 {
            let rows = self.rows().await?;
            let pair = if rows.iter().any(TeamRow::active) {
                Some(self.keypair().await?)
            } else {
                None
            };
            let mut rotated = false;
            let mut keep = HashSet::new();
            for row in rows.iter().filter(|row| row.active()) {
                keep.insert(row.vault_id);
                let Some(pair) = pair.as_ref() else { continue };
                match self.sync_team(row, pair, store, &mut report).await {
                    Ok(did_rotate) => rotated |= did_rotate,
                    Err(SyncError::Protocol(reason)) => {
                        report.refused.push((row.id, reason.to_owned()));
                    }
                    Err(error) => return Err(error),
                }
            }
            let held = lock(store).team_vault_ids().map_err(SyncError::Store)?;
            for vault_id in held.into_iter().filter(|id| !keep.contains(id)) {
                lock(store)
                    .remove_vault(&vault_id)
                    .map_err(SyncError::Store)?;
                report.removed_vaults += 1;
            }
            if !rotated {
                break;
            }
        }
        Ok(report)
    }

    async fn sync_team<S: SyncStore>(
        &self,
        row: &TeamRow,
        pair: &X25519Keypair,
        store: &Mutex<S>,
        report: &mut TeamSyncReport,
    ) -> Result<bool> {
        let seen = lock(store)
            .team_epoch(&row.vault_id)
            .map_err(SyncError::Store)?;
        if row.key_epoch < seen {
            return Err(SyncError::Protocol(ROLLED_BACK));
        }
        let key = self.team_key(row, pair)?;
        if row.role().can_manage() && row.rotation_due {
            self.rotate(&row.id, &[]).await?;
            report.rotated += 1;
            return Ok(true);
        }
        if row.vault_key_epoch != Some(row.key_epoch) {
            self.take_key(row, &key).await?;
            report.keys_taken += 1;
        }
        {
            let mut store = lock(store);
            let held = store.vault_ids().map_err(SyncError::Store)?;
            if held.contains(&row.vault_id) {
                let current = store.vault_key(&row.vault_id).map_err(SyncError::Store)?;
                if !ct_equal(current.expose_secret(), key.expose_secret()) {
                    let wrapped =
                        self.account_key
                            .wrap_vault_key(&self.account_id, &row.vault_id, &key)?;
                    store
                        .rekey_vault(&row.vault_id, &wrapped)
                        .map_err(SyncError::Store)?;
                    report.rekeyed += 1;
                }
            }
            store
                .set_team_epoch(&row.vault_id, row.key_epoch)
                .map_err(SyncError::Store)?;
            if held.contains(&row.vault_id) {
                let role = if row.role().can_write() {
                    "editor"
                } else {
                    "viewer"
                };
                store
                    .set_vault_role(&row.vault_id, role)
                    .map_err(SyncError::Store)?;
            }
        }
        if row.role().can_manage() {
            self.confirm_pending(row, &key, report).await?;
        }
        Ok(false)
    }
}

fn lock<S>(store: &Mutex<S>) -> std::sync::MutexGuard<'_, S> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_links_round_trip_and_reject_garbage() {
        let team = Uuid::from_u128(7);
        let secret = InviteSecret::generate().unwrap();
        let link = InviteLink::format("https://api.example.com/", &team, "tok_en", &secret);
        assert!(link.starts_with("https://api.example.com/team-invite#"));
        for text in [link.as_str(), link.rsplit('#').next().unwrap()] {
            let parsed = InviteLink::parse(text).unwrap();
            assert_eq!(parsed.team_id, team);
            assert_eq!(parsed.token.as_str(), "tok_en");
            assert_eq!(parsed.secret.expose_secret(), secret.expose_secret());
        }
        for bad in [
            "",
            "https://x/team-invite#abc",
            "a.b.c",
            "x#00000000-0000-0000-0000-000000000007..AAAA",
        ] {
            assert!(InviteLink::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn roles_round_trip() {
        for role in [
            TeamRole::Owner,
            TeamRole::Admin,
            TeamRole::Member,
            TeamRole::ReadOnly,
        ] {
            assert_eq!(TeamRole::parse(role.as_str()), Some(role));
        }
        assert!(!TeamRole::ReadOnly.can_write());
        assert!(TeamRole::Admin.can_manage());
        assert!(!TeamRole::Member.can_manage());
    }
}
