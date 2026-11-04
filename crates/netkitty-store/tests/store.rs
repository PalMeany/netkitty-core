use netkitty_crypto::{AccountKey, KdfParams, KdfPin, VaultKey, random_uuid};
use netkitty_model::{
    CURRENT_SCHEMA, Group, Host, Item, ItemData, ItemRecord, ModelError, Visibility, open_item,
    seal_item,
};
use netkitty_store::{Store, StoreError, VaultRow};
use serde_json::json;
use uuid::Uuid;

const MARKER: &str = "plaintext-marker-do-not-store";

fn host(label: &str) -> ItemData {
    ItemData::Host(Host::new(label, "192.0.2.1"))
}

fn new_store() -> (Store, AccountKey, Uuid) {
    let mut store = Store::open_in_memory().unwrap();
    let key = AccountKey::generate().unwrap();
    let local = store.create_local(&key).unwrap();
    (store, key, local.vault_id)
}

fn label(store: &Store, vault: &Uuid, id: &Uuid) -> String {
    match store.session(vault).unwrap().get(id).unwrap().typed() {
        Ok(Some(ItemData::Host(host))) => host.label.clone(),
        other => panic!("not a host: {other:?}"),
    }
}

/// Seals a raw document as another device would have written it.
fn remote_record(
    store: &Store,
    vault: &Uuid,
    id: Uuid,
    rev: u64,
    document: serde_json::Value,
) -> (ItemRecord, Item) {
    let item: Item = serde_json::from_value(document).unwrap();
    let key = store.session(vault).unwrap().key();
    let record = ItemRecord {
        id,
        rev,
        seq: rev,
        deleted: item.deleted,
        payload: seal_item(key, vault, &id, &item).unwrap(),
        updated_at: None,
        dirty: false,
    };
    (record, item)
}

#[test]
fn local_only_vault_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let key = AccountKey::generate().unwrap();
    let (vault, device, id) = {
        let mut store = Store::open(&path).unwrap();
        let local = store.create_local(&key).unwrap();
        let id = store.insert(&local.vault_id, &host("web")).unwrap();
        (local.vault_id, store.device_id(), id)
    };
    let mut store = Store::open(&path).unwrap();
    assert_eq!(store.device_id(), device, "the device ID is stable");
    assert!(!store.is_unlocked());
    store.unlock(&key).unwrap();
    assert_eq!(label(&store, &vault, &id), "web");
}

#[cfg(unix)]
#[test]
fn database_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    Store::open(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn no_plaintext_or_key_material_reaches_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let key = AccountKey::generate().unwrap();
    let mut store = Store::open(&path).unwrap();
    let local = store.create_local(&key).unwrap();
    let mut data = Host::new(MARKER, MARKER);
    data.notes = Some(MARKER.to_owned());
    store
        .insert(&local.vault_id, &ItemData::Host(data))
        .unwrap();
    store.lock();
    drop(store);

    for name in ["vault.db", "vault.db-wal"] {
        let Ok(bytes) = std::fs::read(dir.path().join(name)) else {
            continue;
        };
        assert!(
            !bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes()),
            "plaintext found in {name}"
        );
        assert!(
            !bytes
                .windows(32)
                .any(|window| window == key.expose_secret()),
            "account key found in {name}"
        );
    }
}

#[test]
fn stored_payload_is_a_padded_envelope_opened_by_the_vault_key() {
    let (mut store, _, vault) = new_store();
    let id = store.insert(&vault, &host("web")).unwrap();
    let record = store.record(&vault, &id).unwrap().unwrap();
    assert_eq!(record.payload[0], 0x01);
    assert!((record.payload.len() - 41).is_multiple_of(256));
    let session = store.session(&vault).unwrap();
    let opened = open_item(session.key(), &vault, &id, &record.payload).unwrap();
    assert_eq!(opened.kind, "host");
    assert!(record.dirty, "local writes wait for a push");
    assert_eq!(record.rev, 0, "base_rev 0 means create");
}

#[test]
fn lock_drops_decrypted_items_and_keys() {
    let (mut store, key, vault) = new_store();
    let id = store.insert(&vault, &host("web")).unwrap();
    store.lock();
    assert!(!store.is_unlocked());
    assert!(matches!(store.session(&vault), Err(StoreError::Locked)));
    assert!(matches!(store.account_key(), Err(StoreError::Locked)));
    assert!(matches!(
        store.insert(&vault, &host("x")),
        Err(StoreError::Locked)
    ));
    // Envelopes are still there, and unlocking brings the item back.
    assert!(store.record(&vault, &id).unwrap().is_some());
    store.unlock(&key).unwrap();
    assert_eq!(label(&store, &vault, &id), "web");
}

#[test]
fn unlock_with_the_wrong_key_fails_cleanly() {
    let (mut store, _, _) = new_store();
    store.lock();
    let wrong = AccountKey::generate().unwrap();
    assert!(matches!(store.unlock(&wrong), Err(StoreError::WrongKey)));
    assert!(!store.is_unlocked());
}

#[test]
fn update_keeps_the_base_revision_and_stamps_a_newer_hlc() {
    let (mut store, _, vault) = new_store();
    let id = store.insert(&vault, &host("one")).unwrap();
    store
        .mark_pushed(
            &vault,
            &id,
            &store.record(&vault, &id).unwrap().unwrap().payload,
            4,
            9,
        )
        .unwrap();
    let before = store.session(&vault).unwrap().get(&id).unwrap().hlc.clone();
    store.update(&vault, &id, &host("two")).unwrap();
    let record = store.record(&vault, &id).unwrap().unwrap();
    assert_eq!((record.rev, record.dirty), (4, true));
    assert!(store.session(&vault).unwrap().get(&id).unwrap().hlc > before);
    assert_eq!(label(&store, &vault, &id), "two");
}

#[test]
fn an_item_cannot_change_kind() {
    let (mut store, _, vault) = new_store();
    let id = store.insert(&vault, &host("one")).unwrap();
    let group = ItemData::Group(Group {
        name: "g".to_owned(),
        parent_id: None,
        default_identity_id: None,
        extra: Default::default(),
    });
    assert!(matches!(
        store.update(&vault, &id, &group),
        Err(StoreError::Model(ModelError::WrongKind))
    ));
}

#[test]
fn deletion_is_a_normal_encrypted_item() {
    let (mut store, key, vault) = new_store();
    let id = store.insert(&vault, &host("web")).unwrap();
    store.delete(&vault, &id).unwrap();
    let record = store.record(&vault, &id).unwrap().unwrap();
    assert!(record.deleted && record.dirty);
    store.lock();
    store.unlock(&key).unwrap();
    let session = store.session(&vault).unwrap();
    assert_eq!(session.get(&id).unwrap().visibility(), Visibility::Deleted);
    assert_eq!(session.visible().count(), 0);
}

#[test]
fn hlc_survives_a_lock_and_stays_ahead_of_items_from_other_devices() {
    let (mut store, key, vault) = new_store();
    let id = random_uuid().unwrap();
    let future_wall = 4_000_000_000_000u64;
    let (record, item) = remote_record(
        &store,
        &vault,
        id,
        1,
        json!({
            "schema": 1, "kind": "host", "deleted": false,
            "hlc": { "wall_ms": future_wall, "counter": 5, "device": "other" },
            "data": { "label": "far future", "address": "h" },
        }),
    );
    store.apply_remote(&vault, &record, Some(item)).unwrap();
    store.lock();
    store.unlock(&key).unwrap();
    let local = store.insert(&vault, &host("mine")).unwrap();
    let hlc = &store.session(&vault).unwrap().get(&local).unwrap().hlc;
    assert_eq!((hlc.wall_ms, hlc.counter), (future_wall, 6));
}

#[test]
fn unknown_kinds_and_newer_schemas_stay_stored_and_are_treated_correctly() {
    let (mut store, key, vault) = new_store();
    let unknown = random_uuid().unwrap();
    let newer = random_uuid().unwrap();
    let hlc = json!({ "wall_ms": 1, "counter": 0, "device": "other" });
    for (id, document) in [
        (
            unknown,
            json!({ "schema": 1, "kind": "teleporter", "hlc": hlc, "deleted": false, "data": { "to": "mars" } }),
        ),
        (
            newer,
            json!({ "schema": CURRENT_SCHEMA + 1, "kind": "host", "hlc": hlc, "deleted": false, "data": { "label": "x", "address": "y" } }),
        ),
    ] {
        let (record, item) = remote_record(&store, &vault, id, 1, document);
        store.apply_remote(&vault, &record, Some(item)).unwrap();
    }
    store.lock();
    store.unlock(&key).unwrap();
    let session = store.session(&vault).unwrap();
    let visible: Vec<_> = session.visible().map(|(id, _)| *id).collect();
    assert_eq!(visible, vec![newer], "unknown kinds are not shown");
    assert_eq!(session.get(&unknown).unwrap().kind, "teleporter");
    assert!(matches!(
        store.update(&vault, &newer, &host("edit")),
        Err(StoreError::Model(ModelError::ReadOnly))
    ));
    assert!(matches!(
        store.delete(&vault, &newer),
        Err(StoreError::Model(ModelError::ReadOnly))
    ));
    assert!(!store.record(&vault, &newer).unwrap().unwrap().dirty);
}

#[test]
fn a_record_that_does_not_open_is_kept_and_reported() {
    let (mut store, key, vault) = new_store();
    let id = random_uuid().unwrap();
    let record = ItemRecord {
        id,
        rev: 1,
        seq: 1,
        deleted: false,
        payload: vec![0x01; 80],
        updated_at: None,
        dirty: false,
    };
    store.apply_remote(&vault, &record, None).unwrap();
    store.lock();
    store.unlock(&key).unwrap();
    let session = store.session(&vault).unwrap();
    assert!(session.unreadable().contains(&id));
    assert!(session.get(&id).is_none());
    assert_eq!(
        store.record(&vault, &id).unwrap().unwrap().payload,
        vec![0x01; 80]
    );
}

#[test]
fn mark_pushed_keeps_an_edit_made_during_the_push_dirty() {
    let (mut store, _, vault) = new_store();
    let id = store.insert(&vault, &host("one")).unwrap();
    let pushed = store.record(&vault, &id).unwrap().unwrap().payload;

    store.mark_pushed(&vault, &id, &pushed, 1, 1).unwrap();
    assert!(!store.record(&vault, &id).unwrap().unwrap().dirty);

    store.update(&vault, &id, &host("two")).unwrap();
    let in_flight = store.record(&vault, &id).unwrap().unwrap().payload;
    store.update(&vault, &id, &host("three")).unwrap();
    store.mark_pushed(&vault, &id, &in_flight, 2, 2).unwrap();
    let record = store.record(&vault, &id).unwrap().unwrap();
    assert!(record.dirty);
    assert_eq!(record.rev, 2);
}

#[test]
fn cursor_and_pending_are_persisted() {
    let (mut store, _, vault) = new_store();
    assert_eq!(store.cursor(&vault).unwrap(), 0);
    store.set_cursor(&vault, 42).unwrap();
    assert_eq!(store.cursor(&vault).unwrap(), 42);
    let id = store.insert(&vault, &host("a")).unwrap();
    assert_eq!(store.pending(&vault).unwrap()[0].id, id);
}

#[test]
fn conflicts_keep_the_losing_version_and_can_be_restored_or_dismissed() {
    let (mut store, _, vault) = new_store();
    let id = store.insert(&vault, &host("mine")).unwrap();
    let local = store.record(&vault, &id).unwrap().unwrap();

    store.save_conflict(&vault, &local, 7).unwrap();
    let (record, item) = remote_record(
        &store,
        &vault,
        id,
        7,
        json!({
            "schema": 1, "kind": "host", "deleted": false,
            "hlc": { "wall_ms": 4_000_000_000_000u64, "counter": 0, "device": "other" },
            "data": { "label": "theirs", "address": "h" },
        }),
    );
    store.apply_remote(&vault, &record, Some(item)).unwrap();
    assert_eq!(label(&store, &vault, &id), "theirs");

    let conflicts = store.conflicts(&vault).unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!((conflicts[0].item_id, conflicts[0].winning_rev), (id, 7));
    let kept = store.open_conflict(&vault, &conflicts[0]).unwrap();
    assert_eq!(kept.data["label"], "mine");

    store
        .restore_conflict(&vault, conflicts[0].conflict_id)
        .unwrap();
    assert_eq!(label(&store, &vault, &id), "mine");
    let restored = store.record(&vault, &id).unwrap().unwrap();
    assert!(
        restored.dirty && restored.rev == 7,
        "pushes on top of the winner"
    );
    let hlc = &store.session(&vault).unwrap().get(&id).unwrap().hlc;
    assert!(hlc.wall_ms >= 4_000_000_000_000);
    assert!(store.conflicts(&vault).unwrap().is_empty());
    assert!(matches!(
        store.dismiss_conflict(conflicts[0].conflict_id),
        Err(StoreError::UnknownConflict)
    ));
}

#[test]
fn registering_a_local_user_changes_no_envelope() {
    let (mut store, key, vault) = new_store();
    let id = store.insert(&vault, &host("web")).unwrap();
    let account = store.account_id().unwrap();
    let before = store.record(&vault, &id).unwrap().unwrap();
    let vault_before = store.primary_vault().unwrap();

    assert!(!store.is_registered().unwrap());
    store
        .mark_registered("https://api.netkitty.dev", "user@example.com")
        .unwrap();
    assert!(store.is_registered().unwrap());
    assert_eq!(store.email().unwrap().unwrap(), "user@example.com");

    assert_eq!(store.account_id().unwrap(), account);
    let after = store.record(&vault, &id).unwrap().unwrap();
    assert!(before == after, "the item envelope is untouched");
    assert!(after.dirty, "and it still uploads as a create");
    assert!(vault_before == store.primary_vault().unwrap());
    assert_eq!(
        store.account_key().unwrap().expose_secret(),
        key.expose_secret()
    );
}

#[test]
fn signing_out_keeps_the_vault_and_detaching_queues_it_for_upload_again() {
    let (mut store, _, vault) = new_store();
    let id = store.insert(&vault, &host("web")).unwrap();
    store
        .mark_registered("https://example.test", "a@example.com")
        .unwrap();
    let payload = store.record(&vault, &id).unwrap().unwrap().payload;
    store.mark_pushed(&vault, &id, &payload, 3, 9).unwrap();
    store.mark_vault_on_server(&vault).unwrap();
    store.set_cursor(&vault, 9).unwrap();

    store.mark_signed_out().unwrap();
    assert!(!store.is_registered().unwrap());
    assert_eq!(store.record(&vault, &id).unwrap().unwrap().rev, 3);
    assert_eq!(
        store.server_url().unwrap().as_deref(),
        Some("https://example.test")
    );

    store.detach_from_server().unwrap();
    let record = store.record(&vault, &id).unwrap().unwrap();
    assert_eq!((record.rev, record.dirty), (0, true));
    assert_eq!(record.payload, payload, "no envelope changes");
    assert_eq!(store.cursor(&vault).unwrap(), 0);
    assert!(!store.primary_vault().unwrap().on_server);
    assert_eq!(store.email().unwrap(), None);
    assert_eq!(store.server_url().unwrap(), None);
}

#[test]
fn a_fresh_device_adopts_an_account_and_adds_its_vault() {
    let account_key = AccountKey::generate().unwrap();
    let account = random_uuid().unwrap();
    let vault = random_uuid().unwrap();
    let vault_key = VaultKey::generate().unwrap();
    let mut store = Store::open_in_memory().unwrap();
    store.adopt_account(account, &account_key).unwrap();
    let row = VaultRow {
        id: vault,
        wrapped_vault_key: account_key
            .wrap_vault_key(&account, &vault, &vault_key)
            .unwrap(),
        wrapped_meta: vault_key.seal_meta(&vault, b"{}").unwrap(),
        role: "owner".to_owned(),
        cursor: 0,
        on_server: true,
    };
    store.add_vault(&row).unwrap();
    let id = store.insert(&vault, &host("web")).unwrap();
    assert_eq!(label(&store, &vault, &id), "web");

    // A wrapped key for a different vault ID is refused.
    let swapped = VaultRow {
        id: random_uuid().unwrap(),
        ..row
    };
    assert!(store.add_vault(&swapped).is_err());
}

#[test]
fn a_local_vault_is_never_silently_replaced_by_another_account() {
    let (mut store, key, _) = new_store();
    assert!(matches!(
        store.adopt_account(random_uuid().unwrap(), &key),
        Err(StoreError::LocalVaultExists)
    ));
    assert!(matches!(
        store.create_local(&key),
        Err(StoreError::AlreadyInitialized)
    ));
}

#[test]
fn an_account_id_with_no_vault_and_no_server_gives_way() {
    let stale = random_uuid().unwrap();

    let mut store = Store::open_in_memory().unwrap();
    store
        .adopt_account(stale, &AccountKey::generate().unwrap())
        .unwrap();
    store.lock();
    assert!(store.account_is_unused().unwrap());
    let account = random_uuid().unwrap();
    store
        .adopt_account(account, &AccountKey::generate().unwrap())
        .unwrap();
    assert_eq!(store.account_id().unwrap(), Some(account));

    let mut store = Store::open_in_memory().unwrap();
    store
        .adopt_account(stale, &AccountKey::generate().unwrap())
        .unwrap();
    store.lock();
    let local = store
        .create_local(&AccountKey::generate().unwrap())
        .unwrap();
    assert_ne!(local.account_id, stale);
    assert!(store.is_unlocked());
    assert!(!store.account_is_unused().unwrap());

    // Signed in on a new device, before the first sync brings its vault: still in use.
    let key = AccountKey::generate().unwrap();
    let mut store = Store::open_in_memory().unwrap();
    store.adopt_account(stale, &key).unwrap();
    store
        .mark_registered("https://example.test", "a@example.com")
        .unwrap();
    assert!(!store.account_is_unused().unwrap());
    assert!(matches!(
        store.adopt_account(random_uuid().unwrap(), &key),
        Err(StoreError::LocalVaultExists)
    ));
}

#[test]
fn wipe_removes_everything_but_the_device_id() {
    let (mut store, key, vault) = new_store();
    let device = store.device_id();
    store.insert(&vault, &host("web")).unwrap();
    store.wipe().unwrap();
    assert_eq!(store.device_id(), device);
    assert_eq!(store.account_id().unwrap(), None);
    assert!(store.vaults().unwrap().is_empty());
    store.create_local(&key).unwrap();
}

#[test]
fn only_a_vault_with_no_server_account_may_register() {
    let (mut store, _, _) = new_store();
    store.check_can_register().unwrap();
    store.set_server_url("https://example.test").unwrap();
    store.check_can_register().unwrap();

    store
        .mark_registered("https://example.test", "a@example.com")
        .unwrap();
    assert!(matches!(
        store.check_can_register(),
        Err(StoreError::LocalVaultExists)
    ));
    store.mark_signed_out().unwrap();
    assert!(
        matches!(
            store.check_can_register(),
            Err(StoreError::LocalVaultExists)
        ),
        "signing out leaves the account's ID in use"
    );

    store.detach_from_server().unwrap();
    store.check_can_register().unwrap();
}

#[test]
fn wiping_a_signed_out_vault_allows_registering_under_a_new_account() {
    let (mut store, _, _) = new_store();
    let before = store.account_id().unwrap();
    store
        .mark_registered("https://example.test", "a@example.com")
        .unwrap();
    store.mark_signed_out().unwrap();

    store.wipe().unwrap();
    store.check_can_register().unwrap();
    store
        .create_local(&AccountKey::generate().unwrap())
        .unwrap();
    assert_ne!(store.account_id().unwrap(), before);
}

#[test]
fn the_kdf_pin_outlasts_a_sign_out_but_not_the_account() {
    let pin = KdfPin::new("a@example.com", KdfParams::generate(false).unwrap());
    let (mut store, _, _) = new_store();
    assert_eq!(store.kdf_pin().unwrap(), None);
    store.set_kdf_pin(&pin).unwrap();
    store.mark_signed_out().unwrap();
    assert_eq!(store.kdf_pin().unwrap(), Some(pin.clone()));

    store.detach_from_server().unwrap();
    assert_eq!(store.kdf_pin().unwrap(), None);

    store.set_kdf_pin(&pin).unwrap();
    store.clear_kdf_pin().unwrap();
    assert_eq!(store.kdf_pin().unwrap(), None);

    store.set_kdf_pin(&pin).unwrap();
    store.wipe().unwrap();
    assert_eq!(store.kdf_pin().unwrap(), None);
}

/// A database from before the column came in: this is the upgrade every install takes.
#[test]
fn a_version_1_database_upgrades_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    {
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
                 CREATE TABLE vaults (id TEXT PRIMARY KEY, wrapped_vault_key BLOB NOT NULL,
                     wrapped_meta BLOB NOT NULL, role TEXT NOT NULL,
                     cursor INTEGER NOT NULL DEFAULT 0, on_server INTEGER NOT NULL DEFAULT 0)
                     WITHOUT ROWID;
                 CREATE TABLE items (vault_id TEXT NOT NULL REFERENCES vaults (id)
                     ON DELETE CASCADE, id TEXT NOT NULL, rev INTEGER NOT NULL,
                     seq INTEGER NOT NULL, deleted INTEGER NOT NULL, payload BLOB NOT NULL,
                     updated_at TEXT, dirty INTEGER NOT NULL, PRIMARY KEY (vault_id, id))
                     WITHOUT ROWID;
                 CREATE TABLE conflicts (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     vault_id TEXT NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
                     item_id TEXT NOT NULL, base_rev INTEGER NOT NULL,
                     winning_rev INTEGER NOT NULL, payload BLOB NOT NULL,
                     recorded_at INTEGER NOT NULL);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
    }
    let path = path.to_str().unwrap();
    Store::open(path).unwrap();
    let connection = rusqlite::Connection::open(path).unwrap();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 2);
    connection.prepare("SELECT base_hlc FROM items").unwrap();
}
