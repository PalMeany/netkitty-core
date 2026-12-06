//! Team keys, invite secrets, the sealed box and terminal frames, as specified in
//! `docs/teams.md`.

use subtle::Choice;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{hkdf_32, secret_32};
use crate::rng::random_bytes;
use crate::x25519::{X25519Keypair, X25519PublicKey};
use crate::{AccountKey, CryptoError, KEY_LEN, MIN_ENVELOPE_LEN, Result, VaultKey, b64, envelope};

const INFO_SEALED_BOX: &[u8] = b"netkitty/v1/sealed-box";

/// What a sealed box adds to its plaintext: the ephemeral public key and an envelope.
pub const SEALED_BOX_OVERHEAD: usize = KEY_LEN + MIN_ENVELOPE_LEN;

pub fn team_key_aad(team_id: &Uuid, account_id: &Uuid, epoch: u64) -> String {
    format!("netkitty/v1/team-key|{team_id}|{account_id}|{epoch}")
}

pub fn team_secret_aad(team_id: &Uuid, invite_id: &Uuid, epoch: u64) -> String {
    format!("netkitty/v1/team-secret|{team_id}|{invite_id}|{epoch}")
}

pub fn team_self_aad(team_id: &Uuid, account_id: &Uuid) -> String {
    format!("netkitty/v1/team-self|{team_id}|{account_id}")
}

pub fn terminal_key_aad(share_id: &Uuid, account_id: &Uuid) -> String {
    format!("netkitty/v1/term-key|{share_id}|{account_id}")
}

/// Which way a terminal frame travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDirection {
    /// From the owner to every viewer. The sender is always `owner`.
    Output,
    /// From one viewer to the owner. The sender is the participant ID the server assigned.
    Input,
}

impl FrameDirection {
    fn as_str(self) -> &'static str {
        match self {
            Self::Output => "out",
            Self::Input => "in",
        }
    }
}

pub fn terminal_frame_aad(
    share_id: &Uuid,
    direction: FrameDirection,
    sender: &str,
    seq: u64,
) -> String {
    format!(
        "netkitty/v1/term|{share_id}|{}|{sender}|{seq}",
        direction.as_str()
    )
}

fn sealed_box_key(shared: &[u8; KEY_LEN], ephemeral: &[u8], recipient: &[u8]) -> Result<[u8; 32]> {
    let mut info = Vec::with_capacity(INFO_SEALED_BOX.len() + 2 * KEY_LEN);
    info.extend_from_slice(INFO_SEALED_BOX);
    info.extend_from_slice(ephemeral);
    info.extend_from_slice(recipient);
    hkdf_32(shared, &info)
}

/// Encrypts to an X25519 public key: an ephemeral key, then an envelope under a key derived
/// from the shared secret. Anyone can seal, so a box says nothing about who sent it.
pub fn seal_to(recipient: &X25519PublicKey, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let ephemeral = X25519Keypair::generate()?;
    let ephemeral_public = ephemeral.public_bytes();
    let shared = ephemeral.diffie_hellman(recipient);
    // A low-order point gives an all-zero secret that anyone could compute.
    if shared.iter().all(|byte| *byte == 0) {
        return Err(CryptoError::InvalidKey);
    }
    let key = Zeroizing::new(sealed_box_key(&shared, &ephemeral_public, recipient)?);
    let sealed = envelope::seal(&key, aad, plaintext)?;
    let mut out = Vec::with_capacity(KEY_LEN + sealed.len());
    out.extend_from_slice(&ephemeral_public);
    out.extend_from_slice(&sealed);
    Ok(out)
}

impl X25519Keypair {
    /// Opens a box made by [`seal_to`] for this keypair.
    pub fn open_sealed(&self, aad: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < SEALED_BOX_OVERHEAD {
            return Err(CryptoError::TruncatedEnvelope);
        }
        let (ephemeral, rest) = sealed.split_at(KEY_LEN);
        let ephemeral: X25519PublicKey = ephemeral
            .try_into()
            .map_err(|_| CryptoError::InvalidLength)?;
        let shared = self.diffie_hellman(&ephemeral);
        if shared.iter().all(|byte| *byte == 0) {
            return Err(CryptoError::Decrypt);
        }
        let key = Zeroizing::new(sealed_box_key(&shared, &ephemeral, &self.public_bytes())?);
        envelope::open(&key, aad, rest)
    }

    /// The team key sealed to this account at `epoch`.
    pub fn open_team_key(
        &self,
        team_id: &Uuid,
        account_id: &Uuid,
        epoch: u64,
        sealed: &[u8],
    ) -> Result<VaultKey> {
        let bytes = self.open_sealed(&team_key_aad(team_id, account_id, epoch), sealed)?;
        VaultKey::from_slice(&bytes)
    }

    /// A terminal session key sealed to this account.
    pub fn open_terminal_key(
        &self,
        share_id: &Uuid,
        account_id: &Uuid,
        sealed: &[u8],
    ) -> Result<TerminalKey> {
        let bytes = self.open_sealed(&terminal_key_aad(share_id, account_id), sealed)?;
        TerminalKey::from_slice(&bytes)
    }
}

secret_32!(
    /// Shared between an inviter and an invitee through the invite link, never through the
    /// server. It anchors the trust rules in `docs/teams.md`.
    InviteSecret
);

secret_32!(
    /// Encrypts the frames of one shared terminal session.
    TerminalKey
);

impl InviteSecret {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    /// The base64url form that goes into an invite link.
    pub fn to_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(b64::encode(self.0))
    }

    pub fn from_b64(text: &str) -> Result<Self> {
        let bytes = Zeroizing::new(b64::decode(text)?);
        Self::from_slice(&bytes)
    }

    /// Binds `public_key` to `account_id` in this team, for an admin who later wraps the team
    /// key to that public key.
    pub fn key_proof(
        &self,
        team_id: &Uuid,
        account_id: &Uuid,
        public_key: &X25519PublicKey,
    ) -> Result<[u8; KEY_LEN]> {
        let mut info = format!("netkitty/v1/team-proof|{team_id}|{account_id}|").into_bytes();
        info.extend_from_slice(public_key);
        hkdf_32(&self.0, &info)
    }

    /// Whether `proof` is [`Self::key_proof`] of these values, in constant time.
    pub fn verify_proof(
        &self,
        team_id: &Uuid,
        account_id: &Uuid,
        public_key: &X25519PublicKey,
        proof: &[u8],
    ) -> bool {
        match self.key_proof(team_id, account_id, public_key) {
            Ok(expected) => proof.len() == KEY_LEN && bool::from(expected.ct_eq(proof)),
            Err(_) => false,
        }
    }
}

impl VaultKey {
    /// An invite secret under this team key, as the server keeps it for an invite or member.
    pub fn seal_team_secret(
        &self,
        team_id: &Uuid,
        invite_id: &Uuid,
        epoch: u64,
        secret: &InviteSecret,
    ) -> Result<Vec<u8>> {
        envelope::seal(
            &self.0,
            &team_secret_aad(team_id, invite_id, epoch),
            &secret.0,
        )
    }

    pub fn open_team_secret(
        &self,
        team_id: &Uuid,
        invite_id: &Uuid,
        epoch: u64,
        sealed: &[u8],
    ) -> Result<InviteSecret> {
        let bytes = envelope::open(&self.0, &team_secret_aad(team_id, invite_id, epoch), sealed)?;
        InviteSecret::from_slice(&bytes)
    }

    /// This team key sealed to a member's public key.
    pub fn seal_to_member(
        &self,
        team_id: &Uuid,
        account_id: &Uuid,
        epoch: u64,
        public_key: &X25519PublicKey,
    ) -> Result<Vec<u8>> {
        seal_to(
            public_key,
            &team_key_aad(team_id, account_id, epoch),
            &self.0,
        )
    }
}

impl AccountKey {
    /// A member's own copy of its invite secret, which the server cannot forge.
    pub fn seal_self_secret(
        &self,
        team_id: &Uuid,
        account_id: &Uuid,
        secret: &InviteSecret,
    ) -> Result<Vec<u8>> {
        envelope::seal(&self.0, &team_self_aad(team_id, account_id), &secret.0)
    }

    pub fn open_self_secret(
        &self,
        team_id: &Uuid,
        account_id: &Uuid,
        sealed: &[u8],
    ) -> Result<InviteSecret> {
        let bytes = envelope::open(&self.0, &team_self_aad(team_id, account_id), sealed)?;
        InviteSecret::from_slice(&bytes)
    }
}

impl TerminalKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    pub fn to_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(b64::encode(self.0))
    }

    pub fn from_b64(text: &str) -> Result<Self> {
        let bytes = Zeroizing::new(b64::decode(text)?);
        Self::from_slice(&bytes)
    }

    /// This session key sealed to an invited account's public key.
    pub fn seal_to_account(
        &self,
        share_id: &Uuid,
        account_id: &Uuid,
        public_key: &X25519PublicKey,
    ) -> Result<Vec<u8>> {
        seal_to(public_key, &terminal_key_aad(share_id, account_id), &self.0)
    }

    /// Encrypts one frame. The sequence number is bound in the AAD, never used as a nonce.
    pub fn seal_frame(
        &self,
        share_id: &Uuid,
        direction: FrameDirection,
        sender: &str,
        seq: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        envelope::seal(
            &self.0,
            &terminal_frame_aad(share_id, direction, sender, seq),
            plaintext,
        )
    }

    pub fn open_frame(
        &self,
        share_id: &Uuid,
        direction: FrameDirection,
        sender: &str,
        seq: u64,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        envelope::open(
            &self.0,
            &terminal_frame_aad(share_id, direction, sender, seq),
            sealed,
        )
    }
}

#[cfg(test)]
mod tests {
    use static_assertions::assert_not_impl_any;

    use super::*;

    assert_not_impl_any!(
        InviteSecret: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone
    );
    assert_not_impl_any!(
        TerminalKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone
    );

    fn ids() -> (Uuid, Uuid, Uuid) {
        (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3))
    }

    #[test]
    fn sealed_box_round_trip_and_binding() {
        let alice = X25519Keypair::generate().unwrap();
        let mallory = X25519Keypair::generate().unwrap();
        let sealed = seal_to(&alice.public_bytes(), "aad", b"hello").unwrap();
        assert_eq!(sealed.len(), 5 + SEALED_BOX_OVERHEAD);
        assert_eq!(
            alice.open_sealed("aad", &sealed).unwrap().as_slice(),
            b"hello"
        );
        assert_eq!(
            alice.open_sealed("other", &sealed).map(|_| ()),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            mallory.open_sealed("aad", &sealed).map(|_| ()),
            Err(CryptoError::Decrypt)
        );
        let again = seal_to(&alice.public_bytes(), "aad", b"hello").unwrap();
        assert_ne!(
            sealed[..32],
            again[..32],
            "each box has its own ephemeral key"
        );
        let mut flipped = sealed.clone();
        flipped[3] ^= 1;
        assert!(alice.open_sealed("aad", &flipped).is_err());
        assert!(alice.open_sealed("aad", &sealed[..40]).is_err());
    }

    #[test]
    fn sealing_to_a_low_order_point_is_refused() {
        assert_eq!(
            seal_to(&[0u8; 32], "aad", b"x").map(|_| ()),
            Err(CryptoError::InvalidKey)
        );
        let alice = X25519Keypair::generate().unwrap();
        let mut forged = vec![0u8; 32];
        forged.extend(envelope::seal(&[0; 32], "aad", b"x").unwrap());
        assert!(alice.open_sealed("aad", &forged).is_err());
    }

    #[test]
    fn team_key_delivery_binds_team_account_and_epoch() {
        let (team, account, other) = ids();
        let member = X25519Keypair::generate().unwrap();
        let key = VaultKey::generate().unwrap();
        let sealed = key
            .seal_to_member(&team, &account, 2, &member.public_bytes())
            .unwrap();
        let opened = member.open_team_key(&team, &account, 2, &sealed).unwrap();
        assert_eq!(opened.expose_secret(), key.expose_secret());
        assert!(member.open_team_key(&team, &account, 1, &sealed).is_err());
        assert!(member.open_team_key(&team, &other, 2, &sealed).is_err());
        assert!(member.open_team_key(&other, &account, 2, &sealed).is_err());
    }

    #[test]
    fn trust_rule_one_refuses_a_key_the_server_made() {
        let (team, account, invite) = ids();
        let account_key = AccountKey::generate().unwrap();
        let secret = InviteSecret::generate().unwrap();
        let real = VaultKey::generate().unwrap();
        let self_secret = account_key
            .seal_self_secret(&team, &account, &secret)
            .unwrap();
        let sealed = real.seal_team_secret(&team, &invite, 1, &secret).unwrap();

        let mine = account_key
            .open_self_secret(&team, &account, &self_secret)
            .unwrap();
        let theirs = real.open_team_secret(&team, &invite, 1, &sealed).unwrap();
        assert!(bool::from(mine.ct_eq(&theirs)));

        // Without the secret, a server can only seal some other value under its own key.
        let forged_key = VaultKey::generate().unwrap();
        let guess = InviteSecret::generate().unwrap();
        let forged = forged_key
            .seal_team_secret(&team, &invite, 2, &guess)
            .unwrap();
        let opened = forged_key
            .open_team_secret(&team, &invite, 2, &forged)
            .unwrap();
        assert!(!bool::from(mine.ct_eq(&opened)));
        // And the real sealed secret does not open under the forged key.
        assert!(
            forged_key
                .open_team_secret(&team, &invite, 1, &sealed)
                .is_err()
        );
        // An old epoch's seal does not pass for a new one.
        assert!(real.open_team_secret(&team, &invite, 2, &sealed).is_err());
    }

    #[test]
    fn trust_rule_two_refuses_a_substituted_public_key() {
        let (team, account, other) = ids();
        let secret = InviteSecret::generate().unwrap();
        let member = X25519Keypair::generate().unwrap();
        let server = X25519Keypair::generate().unwrap();
        let proof = secret
            .key_proof(&team, &account, &member.public_bytes())
            .unwrap();
        assert!(secret.verify_proof(&team, &account, &member.public_bytes(), &proof));
        assert!(!secret.verify_proof(&team, &account, &server.public_bytes(), &proof));
        assert!(!secret.verify_proof(&team, &other, &member.public_bytes(), &proof));
        assert!(!secret.verify_proof(&team, &account, &member.public_bytes(), &proof[..31]));
        let other_secret = InviteSecret::generate().unwrap();
        assert!(!other_secret.verify_proof(&team, &account, &member.public_bytes(), &proof));
    }

    #[test]
    fn invite_secret_text_round_trip() {
        let secret = InviteSecret::generate().unwrap();
        let text = secret.to_b64();
        assert_eq!(text.len(), 43);
        let parsed = InviteSecret::from_b64(&text).unwrap();
        assert_eq!(parsed.expose_secret(), secret.expose_secret());
        assert!(InviteSecret::from_b64("short").is_err());
    }

    #[test]
    fn terminal_frames_bind_direction_sender_and_sequence() {
        let (share, _, _) = ids();
        let key = TerminalKey::generate().unwrap();
        let out = key
            .seal_frame(&share, FrameDirection::Output, "owner", 7, b"ls\r\n")
            .unwrap();
        assert_eq!(
            key.open_frame(&share, FrameDirection::Output, "owner", 7, &out)
                .unwrap()
                .as_slice(),
            b"ls\r\n"
        );
        // Replayed under another sequence number, turned around, or claimed by another sender.
        assert!(
            key.open_frame(&share, FrameDirection::Output, "owner", 8, &out)
                .is_err()
        );
        assert!(
            key.open_frame(&share, FrameDirection::Input, "owner", 7, &out)
                .is_err()
        );
        assert!(
            key.open_frame(&share, FrameDirection::Output, "viewer", 7, &out)
                .is_err()
        );
        assert!(
            key.open_frame(
                &Uuid::from_u128(9),
                FrameDirection::Output,
                "owner",
                7,
                &out
            )
            .is_err()
        );
        let other = TerminalKey::generate().unwrap();
        assert!(
            other
                .open_frame(&share, FrameDirection::Output, "owner", 7, &out)
                .is_err()
        );
    }

    #[test]
    fn terminal_key_reaches_an_invited_account_only() {
        let (share, account, other) = ids();
        let viewer = X25519Keypair::generate().unwrap();
        let key = TerminalKey::generate().unwrap();
        let sealed = key
            .seal_to_account(&share, &account, &viewer.public_bytes())
            .unwrap();
        let opened = viewer.open_terminal_key(&share, &account, &sealed).unwrap();
        assert_eq!(opened.expose_secret(), key.expose_secret());
        assert!(viewer.open_terminal_key(&share, &other, &sealed).is_err());
        let text = key.to_b64();
        assert_eq!(
            TerminalKey::from_b64(&text).unwrap().expose_secret(),
            key.expose_secret()
        );
    }
}
