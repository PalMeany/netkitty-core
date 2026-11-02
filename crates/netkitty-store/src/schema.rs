use rusqlite::Connection;

use crate::{Result, StoreError};

const VERSION: i64 = 2;

const SCHEMA_V1: &str = "
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE vaults (
    id                TEXT PRIMARY KEY,
    wrapped_vault_key BLOB NOT NULL,
    wrapped_meta      BLOB NOT NULL,
    role              TEXT NOT NULL,
    cursor            INTEGER NOT NULL DEFAULT 0,
    on_server         INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE items (
    vault_id   TEXT NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    rev        INTEGER NOT NULL,
    seq        INTEGER NOT NULL,
    deleted    INTEGER NOT NULL,
    payload    BLOB NOT NULL,
    updated_at TEXT,
    dirty      INTEGER NOT NULL,
    PRIMARY KEY (vault_id, id)
) WITHOUT ROWID;

CREATE INDEX items_dirty ON items (vault_id) WHERE dirty = 1;

CREATE TABLE conflicts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vault_id    TEXT NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    item_id     TEXT NOT NULL,
    base_rev    INTEGER NOT NULL,
    winning_rev INTEGER NOT NULL,
    payload     BLOB NOT NULL,
    recorded_at INTEGER NOT NULL
);

CREATE INDEX conflicts_item ON conflicts (vault_id, item_id);
";

/// `base_hlc` is the version a pending edit was based on, so that a replay of it can be told
/// from a real edit made elsewhere. `local_lost` says which side a conflict kept. Rows from
/// before it default to this device's write, which is how most of them came about.
const SCHEMA_V2: &str = "
ALTER TABLE items ADD COLUMN base_hlc TEXT;
ALTER TABLE conflicts ADD COLUMN local_lost INTEGER NOT NULL DEFAULT 1;
";

pub(crate) fn migrate(conn: &mut Connection) -> Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", true)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        0 | 1 => {
            let tx = conn.transaction()?;
            if version == 0 {
                tx.execute_batch(SCHEMA_V1)?;
            }
            tx.execute_batch(SCHEMA_V2)?;
            tx.pragma_update(None, "user_version", VERSION)?;
            tx.commit()?;
            Ok(())
        }
        VERSION => Ok(()),
        newer => Err(StoreError::NewerSchema(newer)),
    }
}
