use core::fmt;

use uuid::Uuid;

/// One stored item as the server holds it: an envelope plus sync metadata. This is the
/// only form that reaches disk. `rev` is the last server revision known for the item, so
/// it doubles as `base_rev` on push; `0` means the server has never seen it.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemRecord {
    pub id: Uuid,
    pub rev: u64,
    pub seq: u64,
    /// The server-visible flag, for garbage collection only. Clients read deletion from
    /// the plaintext, never from here.
    pub deleted: bool,
    pub payload: Vec<u8>,
    pub updated_at: Option<String>,
    /// A local write that has not been accepted by the server yet.
    pub dirty: bool,
}

impl fmt::Debug for ItemRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemRecord")
            .field("id", &self.id)
            .field("rev", &self.rev)
            .field("seq", &self.seq)
            .field("deleted", &self.deleted)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

/// A version that lost a conflict, kept so that it is not silently lost.
#[derive(Clone, PartialEq, Eq)]
pub struct ConflictRecord {
    pub conflict_id: i64,
    pub item_id: Uuid,
    /// The revision the losing version was based on.
    pub base_rev: u64,
    /// The revision that won.
    pub winning_rev: u64,
    pub payload: Vec<u8>,
    pub recorded_at_ms: u64,
    /// This device's own write lost. Otherwise it won, and this is the edit from elsewhere.
    pub local_lost: bool,
}

impl fmt::Debug for ConflictRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConflictRecord")
            .field("conflict_id", &self.conflict_id)
            .field("item_id", &self.item_id)
            .field("base_rev", &self.base_rev)
            .field("winning_rev", &self.winning_rev)
            .field("local_lost", &self.local_lost)
            .finish_non_exhaustive()
    }
}
