//! The engine against the in-process fake server, including a server that attacks it.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::channel::oneshot;
use netkitty_crypto::{AccountKey, CryptoError, KdfParams, SecretKey, b64};
use netkitty_model::{Hlc, Host, Item, ItemData};
use netkitty_sync::testing::{FakeLive, FakeServer};
use netkitty_sync::{
    ApiClient, ApiCode, BatchItem, HttpTransport, LiveMode, LiveSync, LocalWrites, MemoryStore,
    POLL_INTERVAL_MS, PUSH_DEBOUNCE_MS, RefusalReason, SecurityMode, ServerUrl, SyncEngine,
    SyncError, SyncListener, SyncReport, SyncStore, TokenSink, Tokens,
};
use serde_json::json;
use support::{
    Change, Device, NEW_PASSWORD, PASSWORD, change_password, complete_recovery, prepare_change,
    unique_email,
};
use uuid::Uuid;

fn server() -> (FakeServer, ServerUrl) {
    (
        FakeServer::new(),
        ServerUrl::parse("https://fake.test").unwrap(),
    )
}

fn device(name: &str, fake: &FakeServer, url: &ServerUrl) -> Device {
    Device::new(name, url, Arc::new(fake.clone()) as Arc<dyn HttpTransport>)
}

/// Two signed-in devices on one account, both synced.
async fn pair(fake: &FakeServer, url: &ServerUrl) -> (Device, Device) {
    let email = unique_email();
    let first = device("first", fake, url);
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    first.sync().await;
    let second = device("second", fake, url);
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;
    (first, second)
}

#[tokio::test]
async fn items_reach_a_second_device() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    assert_eq!(first.vault(), second.vault(), "one personal vault");

    let id = first.add_host("web");
    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    let report = second.sync().await;
    assert_eq!(report.pulled, 1);
    assert_eq!(second.label(&id).unwrap(), "web");

    second.set_label(&id, "renamed");
    second.sync().await;
    first.sync().await;
    assert_eq!(first.label(&id).unwrap(), "renamed");
    assert_eq!(fake.item(&first.vault(), &id).unwrap().rev, 2);
}

#[tokio::test]
async fn own_writes_coming_back_change_nothing() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    first.add_host("web");
    first.sync().await;
    let report = first.sync().await;
    assert_eq!(report, SyncReport::default());
}

#[tokio::test]
async fn cursor_moves_only_after_all_pages() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    fake.set_page_size(3);
    for index in 0..7 {
        first.add_host(&format!("host {index}"));
    }
    first.sync().await;
    let report = second.sync().await;
    assert_eq!(report.pulled, 7);
    let vault = second.vault();
    let pages = fake
        .requests()
        .iter()
        .filter(|request| request.path.contains("/changes"))
        .count();
    assert!(pages >= 3);
    assert_eq!(second.store().cursor(&vault).unwrap(), 7);
}

#[tokio::test]
async fn push_is_split_by_max_batch_items() {
    let (fake, url) = server();
    fake.configure(|instance| instance["limits"]["max_batch_items"] = json!(2));
    let (first, _) = pair(&fake, &url).await;
    first.api.instance().await.unwrap();
    for index in 0..5 {
        first.add_host(&format!("host {index}"));
    }
    fake.clear_requests();
    let report = first.sync().await;
    assert_eq!(report.pushed, 5);
    let batches = fake
        .requests()
        .iter()
        .filter(|request| request.path.ends_with("/items/batch"))
        .count();
    assert_eq!(batches, 3);
}

#[tokio::test]
async fn an_oversized_item_stays_pending_and_blocks_nothing_else() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let vault = first.vault();
    first.api.instance().await.unwrap();
    let mut big = Host::new("big", "192.0.2.1");
    big.notes = Some("x".repeat(70_000));
    let big_id = first.store().insert(&vault, &ItemData::Host(big)).unwrap();
    let small_id = first.add_host("small");
    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert_eq!(report.oversized, vec![big_id]);
    assert!(fake.item(&vault, &small_id).is_some());
    assert!(
        first
            .store()
            .record(&vault, &big_id)
            .unwrap()
            .unwrap()
            .dirty
    );
}

#[tokio::test]
async fn one_rejected_item_does_not_block_the_rest_of_its_batch() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let vault = first.vault();
    let ids: Vec<Uuid> = (0..6)
        .map(|i| first.add_host(&format!("host {i}")))
        .collect();
    fake.poison_item(&ids[3], true);

    let report = first.sync().await;
    assert_eq!(report.pushed, 5);
    assert_eq!(report.rejected, vec![ids[3]]);
    assert!(
        first
            .store()
            .record(&vault, &ids[3])
            .unwrap()
            .unwrap()
            .dirty
    );
    assert!(fake.item(&vault, &ids[3]).is_none());
    assert!(fake.item(&vault, &ids[5]).is_some());

    fake.poison_item(&ids[3], false);
    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert!(report.rejected.is_empty());
}

#[tokio::test]
async fn a_stale_batch_limit_is_survived_by_splitting() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    // The server lowered its limit after this client read it.
    fake.configure(|instance| instance["limits"]["max_batch_items"] = json!(2));
    for index in 0..5 {
        first.add_host(&format!("host {index}"));
    }
    let report = first.sync().await;
    assert_eq!(report.pushed, 5);
    assert!(report.rejected.is_empty());
}

#[tokio::test]
async fn the_account_quota_stops_the_push_without_failing_the_sync() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let vault = first.vault();
    let envelope_size = 1 + 24 + 5888 + 16;
    fake.configure(|instance| {
        instance["limits"]["max_account_bytes"] = json!(envelope_size * 3);
    });
    for index in 0..5 {
        first.add_host(&format!("host {index}"));
    }
    let report = first.sync().await;
    assert!(report.quota_exceeded);
    assert_eq!(report.pushed, 3, "everything that fit went through");
    assert_eq!(first.store().pending(&vault).unwrap().len(), 2);
    assert_eq!(fake.item_count(&vault), 3);
}

#[tokio::test]
async fn limits_are_read_before_the_first_push() {
    let (fake, url) = server();
    fake.configure(|instance| instance["limits"]["max_batch_items"] = json!(2));
    let device = device("first", &fake, &url);
    device.start_local();
    for index in 0..5 {
        device.add_host(&format!("host {index}"));
    }
    device
        .register(&unique_email(), PASSWORD, SecurityMode::Password)
        .await;
    fake.clear_requests();
    device.sync().await;
    let batches: Vec<_> = fake
        .requests()
        .into_iter()
        .filter(|request| request.path.ends_with("/items/batch"))
        .collect();
    assert_eq!(batches.len(), 3, "no batch was over the limit");
}

#[tokio::test]
async fn conflict_newer_remote_wins_and_local_goes_to_conflicts() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("base");
    first.sync().await;
    second.sync().await;

    // `first` edits first and `second` edits later, but `first` is offline at push time.
    first.set_label(&id, "older edit");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    second.set_label(&id, "newer edit");
    second.sync().await;

    // Pull finds a newer remote while a local write is pending.
    let report = first.sync().await;
    assert_eq!(report.conflicts_remote_won, 1);
    assert_eq!(report.pushed, 0);
    assert_eq!(first.label(&id).unwrap(), "newer edit");
    assert_eq!(first.conflict_count(), 1);

    let vault = first.vault();
    let conflict = first.store().conflicts(&vault).unwrap()[0].clone();
    let kept = first.store().open_conflict(&vault, &conflict).unwrap();
    assert_eq!(kept.data["label"], "older edit");
}

#[tokio::test]
async fn conflict_newer_local_wins_and_repushes_on_the_current_revision() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("base");
    first.sync().await;
    second.sync().await;

    second.set_label(&id, "older edit");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    first.set_label(&id, "newer edit");
    second.sync().await;

    let report = first.sync().await;
    assert_eq!(report.conflicts_local_won, 1);
    assert_eq!(report.pushed, 1);
    let vault = first.vault();
    assert_eq!(fake.item(&vault, &id).unwrap().rev, 3);

    // The other device's edit lost, but it was a real edit, so it is kept here.
    assert_eq!(first.conflict_count(), 1);
    let conflict = first.store().conflicts(&vault).unwrap()[0].clone();
    let kept = first.store().open_conflict(&vault, &conflict).unwrap();
    assert_eq!(kept.data["label"], "older edit");

    second.sync().await;
    assert_eq!(second.label(&id).unwrap(), "newer edit");
    first.sync().await;
    assert_eq!(first.conflict_count(), 1, "kept once");
}

#[tokio::test]
async fn a_version_kept_for_a_push_conflict_is_not_kept_twice() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("base");
    first.sync().await;
    second.sync().await;
    second.set_label(&id, "older edit");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    first.set_label(&id, "newer edit");
    second.sync().await;

    // Pulls that keep seeing the same revision, as a full pull does, keep one copy.
    first.sync().await;
    let vault = first.vault();
    first.store().set_last_full_pull_ms(&vault, 1).unwrap();
    first.sync().await;
    assert_eq!(first.conflict_count(), 1);
}

/// Pull runs first, so a push-time conflict needs a write landing between the two.
#[tokio::test]
async fn conflict_reported_by_push_is_resolved_both_ways() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let remote_wins = first.add_host("a");
    let local_wins = first.add_host("b");
    first.sync().await;
    second.sync().await;

    second.set_label(&local_wins, "older");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    first.set_label(&local_wins, "newer");
    first.set_label(&remote_wins, "older");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    second.set_label(&remote_wins, "newer");
    second.sync().await;

    // Stale local rev for both, with the pull step skipped: push directly.
    let key = first.store().session(&vault).unwrap().key().duplicate();
    let records = first.store().pending(&vault).unwrap();
    let items: Vec<BatchItem> = records
        .iter()
        .map(|record| BatchItem {
            id: record.id,
            base_rev: record.rev,
            deleted: record.deleted,
            payload: record.payload.clone(),
        })
        .collect();
    let response = first.api.push_batch(&vault, &items).await.unwrap();
    assert!(
        response
            .results
            .iter()
            .all(|result| result.status == netkitty_sync::BatchStatus::Conflict)
    );
    drop(key);

    let report = first.sync().await;
    assert_eq!(report.conflicts_local_won, 1);
    assert_eq!(report.conflicts_remote_won, 1);
    assert_eq!(first.label(&local_wins).unwrap(), "newer");
    assert_eq!(first.label(&remote_wins).unwrap(), "newer");
    second.sync().await;
    assert_eq!(second.label(&local_wins).unwrap(), "newer");
}

/// `base_rev > 0` for an item the server no longer holds gives `current: null`.
#[tokio::test]
async fn a_conflict_with_no_stored_item_is_pushed_again_as_a_create() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("collected on the server");
    first.sync().await;
    fake.remove_item(&vault, &id);

    first.set_label(&id, "edited here");
    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert!(!first.is_deleted(&id), "absence is not a deletion");
    assert_eq!(first.label(&id).unwrap(), "edited here");
    let stored = fake.item(&vault, &id).unwrap();
    assert_eq!(stored.rev, 1);
}

#[tokio::test]
async fn hlc_order_survives_a_device_with_a_slow_clock() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    first.add_host("a");
    second.store().set_clock(|| 1_000);
    let id = first.add_host("b");
    first.sync().await;
    second.sync().await;

    // Despite a wall clock far in the past, this write sorts after everything it saw.
    second.set_label(&id, "from the slow device");
    second.sync().await;
    let report = first.sync().await;
    assert_eq!(report.pulled, 1, "not refused as a replay");
    assert_eq!(first.label(&id).unwrap(), "from the slow device");
    assert!(report.refused.is_empty());
    assert!(fake.item(&vault, &id).is_some());
}

#[tokio::test]
async fn replay_of_an_older_ciphertext_is_refused() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("version 1");
    first.sync().await;
    let old_payload = fake.item(&vault, &id).unwrap().payload;
    second.sync().await;
    first.set_label(&id, "version 2");
    first.sync().await;
    second.sync().await;
    assert_eq!(second.label(&id).unwrap(), "version 2");

    // The server rolls the item back under a higher rev and seq.
    fake.tamper_item(&vault, &id, false, &old_payload);
    let report = second.sync().await;
    assert_eq!(report.pulled, 0);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].reason, RefusalReason::Replay);
    assert_eq!(second.label(&id).unwrap(), "version 2");

    // The device stays usable: its next edit overwrites the rolled-back version.
    second.set_label(&id, "version 3");
    let report = second.sync().await;
    assert_eq!(report.pushed, 1);
    first.sync().await;
    assert_eq!(first.label(&id).unwrap(), "version 3");
}

#[tokio::test]
async fn forged_deletion_flag_is_ignored() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("keep me");
    first.sync().await;
    second.sync().await;

    // The flag says deleted, but the plaintext does not.
    let payload = fake.item(&vault, &id).unwrap().payload;
    fake.tamper_item(&vault, &id, true, &payload);
    second.sync().await;
    assert_eq!(second.label(&id).unwrap(), "keep me");
    assert!(!second.is_deleted(&id));
    let record = second.store().record(&vault, &id).unwrap().unwrap();
    assert!(!record.deleted, "the stored flag comes from the plaintext");
}

#[tokio::test]
async fn forged_deletion_with_an_empty_payload_is_refused() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("keep me");
    first.sync().await;
    second.sync().await;

    fake.tamper_item(&vault, &id, true, "");
    let report = second.sync().await;
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].reason, RefusalReason::Tampered);
    assert_eq!(second.label(&id).unwrap(), "keep me");
}

#[tokio::test]
async fn a_new_device_never_shows_a_forged_deletion_as_a_real_one() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("keep me");
    first.sync().await;
    let payload = fake.item(&vault, &id).unwrap().payload;
    fake.tamper_item(&vault, &id, true, &payload);

    let email = first.store().email().unwrap().unwrap();
    let third = device("third", &fake, &url);
    third.login(&email, PASSWORD, None).await.unwrap();
    third.sync().await;
    assert_eq!(third.label(&id).unwrap(), "keep me");
}

#[tokio::test]
async fn plaintext_deletion_applies_even_if_the_flag_is_clear() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("doomed");
    first.sync().await;
    second.sync().await;
    first.delete(&id);
    first.sync().await;
    assert!(fake.item(&vault, &id).unwrap().deleted);

    let payload = fake.item(&vault, &id).unwrap().payload;
    fake.tamper_item(&vault, &id, false, &payload);
    second.sync().await;
    assert!(second.is_deleted(&id));
    assert!(second.label(&id).is_none());
}

#[tokio::test]
async fn swapped_ciphertext_is_refused_through_aad() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let a = first.add_host("a");
    let b = first.add_host("b");
    first.sync().await;
    second.sync().await;
    let payload_of_b = fake.item(&vault, &b).unwrap().payload;
    fake.tamper_item(&vault, &a, false, &payload_of_b);
    let report = second.sync().await;
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].item_id, a);
    assert_eq!(report.refused[0].reason, RefusalReason::Tampered);
    assert_eq!(second.label(&a).unwrap(), "a");
}

#[tokio::test]
async fn resync_refetches_from_zero_and_reconciles() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let kept = first.add_host("kept");
    first.sync().await;
    second.sync().await;
    let edited = first.add_host("added while second was away");
    first.set_label(&kept, "edited while away");
    first.sync().await;

    let local_write = second.add_host("written offline");
    fake.set_horizon(&vault, 100);
    fake.clear_requests();
    let report = second.sync().await;
    assert!(report.resynced);
    let requests = fake.requests();
    let paths: Vec<&str> = requests
        .iter()
        .filter(|request| request.path.contains("/changes"))
        .map(|request| request.path.as_str())
        .collect();
    assert!(
        paths.iter().any(|path| path.ends_with("since=0")),
        "{paths:?}"
    );
    assert_eq!(second.label(&kept).unwrap(), "edited while away");
    assert_eq!(
        second.label(&edited).unwrap(),
        "added while second was away"
    );
    assert!(
        fake.item(&vault, &local_write).is_some(),
        "pending writes survive"
    );
    assert_eq!(report.reuploaded, 0);
}

#[tokio::test]
async fn resync_does_not_let_a_server_erase_items_by_omission() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("omitted by the server");
    first.sync().await;
    second.sync().await;

    fake.remove_item(&vault, &id);
    fake.set_horizon(&vault, 100);
    let report = second.sync().await;
    assert!(report.resynced);
    assert_eq!(report.reuploaded, 1);
    assert_eq!(second.label(&id).unwrap(), "omitted by the server");
    assert_eq!(report.pushed, 1);
    let restored = fake.item(&vault, &id).unwrap();
    assert_eq!(restored.rev, 1, "uploaded again as a create");
}

#[tokio::test]
async fn resync_does_not_reupload_a_settled_deletion() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("deleted long ago");
    first.sync().await;
    second.sync().await;
    first.delete(&id);
    first.sync().await;
    second.sync().await;

    // The tombstone is collected after its 90 days.
    fake.remove_item(&vault, &id);
    fake.set_horizon(&vault, 100);
    let report = second.sync().await;
    assert!(report.resynced);
    assert_eq!(report.reuploaded, 0);
    assert_eq!(report.pushed, 0);
    assert!(second.is_deleted(&id));
    assert!(fake.item(&vault, &id).is_none());
}

/// A database restore leaves the cursor past the end, and the server answers with an empty
/// page, not an error, so the client has to notice by itself.
#[tokio::test]
async fn a_server_restored_from_backup_is_detected_and_healed() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let edited = first.add_host("before the backup");
    let deleted = first.add_host("deleted after the backup");
    first.sync().await;
    second.sync().await;
    let backup = fake.backup_vault(&vault);

    first.set_label(&edited, "after the backup");
    first.delete(&deleted);
    let added = first.add_host("added after the backup");
    first.sync().await;
    second.sync().await;

    fake.restore_vault(&vault, &backup);
    let report = first.sync().await;
    assert!(report.resynced, "the rewound latest_seq was noticed");
    assert!(
        report.refused.is_empty(),
        "a restore is not an attack report"
    );
    assert_eq!(report.reuploaded, 3);
    assert_eq!(report.pushed, 3);

    // Nothing rolled back here, and the server has this device's versions again.
    assert_eq!(first.label(&edited).unwrap(), "after the backup");
    assert!(first.is_deleted(&deleted));
    assert_eq!(first.label(&added).unwrap(), "added after the backup");
    assert_eq!(fake.item_count(&vault), 3);
    assert!(fake.item(&vault, &deleted).unwrap().deleted);

    // Another device keeps working, and an edit from it reaches the first.
    second.sync().await;
    second.set_label(&edited, "after the restore");
    second.sync().await;
    first.sync().await;
    assert_eq!(first.label(&edited).unwrap(), "after the restore");
}

#[tokio::test]
async fn a_cursor_at_the_end_is_not_mistaken_for_a_restore() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    first.add_host("a");
    first.sync().await;
    first.sync().await;
    let report = first.sync().await;
    assert!(!report.resynced);
}

#[tokio::test]
async fn resync_loop_from_the_server_is_a_protocol_error() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    fake.set_horizon(&first.vault(), u64::MAX);
    let error = first.engine.sync_all().await.unwrap_err();
    assert!(matches!(error, SyncError::Protocol(_)), "{error}");
}

#[tokio::test]
async fn unknown_kinds_sync_and_are_preserved_by_older_devices() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = Device::new_item_id();
    let document = json!({
        "schema": 1, "kind": "teleporter",
        "hlc": { "wall_ms": 5, "counter": 0, "device": "newer-client" },
        "deleted": false, "data": { "to": "mars" }, "future": true,
    });
    let item: Item = serde_json::from_value(document.clone()).unwrap();
    let payload = first.seal(&id, &item);
    let result = first
        .api
        .push_batch(
            &vault,
            &[BatchItem {
                id,
                base_rev: 0,
                deleted: false,
                payload,
            }],
        )
        .await
        .unwrap();
    assert_eq!(result.results[0].status, netkitty_sync::BatchStatus::Ok);

    let report = second.sync().await;
    assert_eq!(report.pulled, 1);
    assert!(report.refused.is_empty());
    let stored = second.item(&id).unwrap();
    assert_eq!(serde_json::to_value(&stored).unwrap(), document);
    assert_eq!(second.store().session(&vault).unwrap().visible().count(), 0);
}

#[tokio::test]
async fn authentic_but_unparsable_plaintext_is_kept_opaque_and_does_not_fail_the_sync() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = Device::new_item_id();
    let key = first.store().session(&vault).unwrap().key().duplicate();
    let envelope = key
        .seal_item(&vault, &id, b"not json from the future")
        .unwrap();
    first
        .api
        .push_batch(
            &vault,
            &[BatchItem {
                id,
                base_rev: 0,
                deleted: false,
                payload: envelope.clone(),
            }],
        )
        .await
        .unwrap();
    let good = first.add_host("good");
    first.sync().await;

    let report = second.sync().await;
    assert_eq!(report.pulled, 2);
    assert_eq!(second.label(&good).unwrap(), "good");
    let store = second.store();
    assert_eq!(
        store.record(&vault, &id).unwrap().unwrap().payload,
        envelope
    );
    assert!(store.session(&vault).unwrap().unreadable().contains(&id));
}

#[tokio::test]
async fn higher_schema_items_stay_read_only_after_sync() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = Device::new_item_id();
    let item: Item = serde_json::from_value(json!({
        "schema": 99, "kind": "host",
        "hlc": { "wall_ms": 5, "counter": 0, "device": "newer-client" },
        "deleted": false, "data": { "label": "x", "address": "y" },
    }))
    .unwrap();
    let payload = first.seal(&id, &item);
    first
        .api
        .push_batch(
            &vault,
            &[BatchItem {
                id,
                base_rev: 0,
                deleted: false,
                payload,
            }],
        )
        .await
        .unwrap();
    second.sync().await;
    assert!(second.item(&id).unwrap().is_read_only());
    let refused = second.store().delete(&vault, &id);
    assert!(refused.is_err());
    assert_eq!(second.sync().await.pushed, 0);
}

#[tokio::test]
async fn local_only_user_registers_and_uploads_the_same_envelopes() {
    let (fake, url) = server();
    let device = device("offline", &fake, &url);
    device.start_local();
    let vault = device.vault();
    let id = device.add_host("written before any account");
    let before = device.store().record(&vault, &id).unwrap().unwrap().payload;
    let account_key = device.store().account_key().unwrap();

    device
        .register(&unique_email(), PASSWORD, SecurityMode::Password)
        .await;
    device.sync().await;

    assert_eq!(device.vault(), vault, "the same vault");
    let stored = fake.item(&vault, &id).unwrap();
    assert_eq!(stored.payload, b64::encode(&before), "the same ciphertext");
    assert_eq!(
        device.store().account_key().unwrap().expose_secret(),
        account_key.expose_secret()
    );
    assert!(!device.store().record(&vault, &id).unwrap().unwrap().dirty);
}

#[tokio::test]
async fn nothing_secret_leaves_the_device() {
    let (fake, url) = server();
    let first = device("first", &fake, &url);
    let secrets = first
        .register(
            &unique_email(),
            PASSWORD,
            SecurityMode::PasswordAndSecretKey,
        )
        .await;
    first.add_host("marker-host-label");
    first.sync().await;
    let account_key = first.store().account_key().unwrap();

    let needles = [
        PASSWORD.to_owned(),
        "marker-host-label".to_owned(),
        b64::encode(account_key.expose_secret()),
        b64::encode(secrets.secret_key.as_ref().unwrap().expose_secret()),
        b64::encode(secrets.recovery_code.expose_secret()),
        secrets.recovery_code.to_display_string().to_string(),
        secrets
            .secret_key
            .as_ref()
            .unwrap()
            .to_display_string()
            .to_string(),
    ];
    let requests = fake.requests();
    assert!(!requests.is_empty());
    for request in requests {
        for needle in &needles {
            assert!(
                !request.body.contains(needle.as_str()),
                "secret in {}",
                request.path
            );
        }
    }
}

#[tokio::test]
async fn password_mode_needs_a_strong_password_at_registration() {
    let (fake, url) = server();
    let device = device("first", &fake, &url);
    let error = device
        .try_register(&unique_email(), "password", SecurityMode::Password)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        SyncError::Crypto(CryptoError::WeakPassword(_))
    ));
    assert!(fake.requests().is_empty(), "rejected before any request");
}

#[tokio::test]
async fn weak_kdf_parameters_are_rejected_before_any_credential_is_sent() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();
    let cases = [
        json!({ "alg": "argon2id", "m_kib": 8, "t": 3, "p": 1, "salt": b64::encode([0u8; 16]), "secret_key": false }),
        json!({ "alg": "argon2id", "m_kib": 65536, "t": 1, "p": 1, "salt": b64::encode([0u8; 16]), "secret_key": false }),
        json!({ "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 9, "salt": b64::encode([0u8; 16]), "secret_key": false }),
        json!({ "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1, "salt": b64::encode([0u8; 8]), "secret_key": false }),
        json!({ "alg": "pbkdf2", "m_kib": 65536, "t": 3, "p": 1, "salt": b64::encode([0u8; 16]), "secret_key": false }),
    ];
    for kdf in cases {
        fake.override_prelogin(Some(kdf));
        fake.clear_requests();
        let victim = device("victim", &fake, &url);
        let error = victim.login(&email, PASSWORD, None).await.unwrap_err();
        assert!(matches!(
            error,
            SyncError::Crypto(CryptoError::KdfOutOfBounds { .. } | CryptoError::UnsupportedKdf)
        ));
        let requests = fake.requests();
        assert_eq!(requests.len(), 1, "only prelogin");
        assert!(requests[0].path.ends_with("/prelogin"));
    }
}

#[tokio::test]
async fn secret_key_mode_full_cycle_and_a_lying_server() {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    let secrets = first
        .register(&email, PASSWORD, SecurityMode::PasswordAndSecretKey)
        .await;
    first.sync().await;
    let secret = secrets.secret_key.unwrap();

    // The honest flag makes a new device ask for the key.
    let second = device("second", &fake, &url);
    let error = second.login(&email, PASSWORD, None).await.unwrap_err();
    assert!(matches!(
        error,
        SyncError::Crypto(CryptoError::SecretKeyRequired)
    ));

    // A wrong key fails at the server without revealing which input was wrong.
    let wrong = SecretKey::generate().unwrap();
    let error = second
        .login(&email, PASSWORD, Some(&wrong))
        .await
        .unwrap_err();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::InvalidCredentials));

    second.login(&email, PASSWORD, Some(&secret)).await.unwrap();

    // A malicious server clears the flag. The held key is used anyway, so the auth_key
    // it receives is not the password-only one it was fishing for.
    let real = fake.requests();
    let honest_login = real
        .iter()
        .rfind(|request| request.path.ends_with("/auth/login"))
        .unwrap()
        .body
        .clone();
    let honest: serde_json::Value = serde_json::from_str(&honest_login).unwrap();
    let mut prelogin = first.api.prelogin(&email).await.unwrap();
    prelogin.secret_key = false;
    fake.override_prelogin(Some(serde_json::to_value(&prelogin).unwrap()));
    let third = device("third", &fake, &url);
    third.login(&email, PASSWORD, Some(&secret)).await.unwrap();
    let lied = fake.requests();
    let lied_login: serde_json::Value = serde_json::from_str(
        &lied
            .iter()
            .rfind(|request| request.path.ends_with("/auth/login"))
            .unwrap()
            .body,
    )
    .unwrap();
    assert_eq!(honest["auth_key"], lied_login["auth_key"]);
}

#[tokio::test]
async fn wrong_password_never_says_which_input_was_wrong() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();
    let other = device("other", &fake, &url);
    let wrong_password = other.login(&email, "not the password at all", None).await;
    let unknown_email = other.login("nobody@example.com", PASSWORD, None).await;
    for result in [wrong_password, unknown_email] {
        match result {
            Err(SyncError::Api(api)) => {
                assert_eq!(api.code, ApiCode::InvalidCredentials);
                assert_eq!(api.status, 401);
            }
            // 25% of unknown emails report secret_key=true, by design.
            Err(SyncError::Crypto(CryptoError::SecretKeyRequired)) => {}
            other => panic!("unexpected: {:?}", other.err()),
        }
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<Option<String>>>);

impl TokenSink for RecordingSink {
    fn tokens_changed(&self, tokens: Option<&Tokens>) {
        self.0
            .lock()
            .unwrap()
            .push(tokens.map(|tokens| tokens.refresh_token().to_owned()));
    }
}

#[tokio::test]
async fn expired_access_token_refreshes_once_and_retries() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let sink = Arc::new(RecordingSink::default());
    first.api.set_token_sink(sink.clone());
    fake.expire_access_tokens();
    fake.clear_requests();

    let id = first.add_host("after expiry");
    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert!(fake.item(&first.vault(), &id).is_some());

    let refreshes = fake
        .requests()
        .iter()
        .filter(|request| request.path.ends_with("/auth/refresh"))
        .count();
    assert_eq!(refreshes, 1);
    let rotated = sink.0.lock().unwrap();
    assert_eq!(rotated.len(), 1, "the rotated token reached the sink");
    assert!(rotated[0].is_some());
}

#[tokio::test]
async fn concurrent_requests_share_one_refresh() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let api = first.api.clone();
    fake.expire_access_tokens();
    fake.clear_requests();
    let (one, two, three) = tokio::join!(api.account(), api.vaults(), api.devices());
    one.unwrap();
    two.unwrap();
    three.unwrap();
    let refreshes = fake
        .requests()
        .iter()
        .filter(|request| request.path.ends_with("/auth/refresh"))
        .count();
    assert_eq!(refreshes, 1, "rotated tokens must not be reused");
}

#[tokio::test]
async fn revoked_session_reports_expiry_and_clears_tokens() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let sink = Arc::new(RecordingSink::default());
    first.api.set_token_sink(sink.clone());
    fake.revoke_all_sessions();
    let error = first.engine.sync_all().await.unwrap_err();
    assert!(matches!(error, SyncError::SessionExpired));
    let again = first.engine.sync_all().await.unwrap_err();
    assert!(matches!(again, SyncError::SessionExpired), "{again}");
    let refresh = first.api.refresh().await.unwrap_err();
    assert!(matches!(refresh, SyncError::SessionExpired), "{refresh}");
    assert!(!first.api.has_session());
    assert_eq!(sink.0.lock().unwrap().as_slice(), &[None]);
}

/// Refresh tokens have no grace window: a lost response looks like reuse on the retry.
#[tokio::test]
async fn a_lost_refresh_response_means_signing_in_again_and_loses_nothing() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("kept");
    first.sync().await;
    let unsynced = first.add_host("not pushed yet");
    let email = first.store().email().unwrap().unwrap();

    // The server rotates the token, but the response never arrives.
    fake.expire_access_tokens();
    fake.lose_next_response();
    let lost = first.api.refresh().await;
    assert!(matches!(lost, Err(SyncError::Transport(_))));
    assert!(
        first.api.has_session(),
        "a network failure keeps the session"
    );

    let error = first.engine.sync_all().await.unwrap_err();
    assert!(matches!(error, SyncError::SessionExpired), "{error}");
    assert!(!first.api.has_session());
    assert_eq!(first.label(&id).unwrap(), "kept");
    assert_eq!(first.label(&unsynced).unwrap(), "not pushed yet");
    assert_eq!(first.store().pending(&vault).unwrap().len(), 1);

    // Signing in again resumes with everything intact.
    first.login(&email, PASSWORD, None).await.unwrap();
    assert_eq!(first.sync().await.pushed, 1);
}

#[tokio::test]
async fn a_superseded_recovery_token_is_not_treated_as_an_expired_session() {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    let secrets = first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let replacement = device("replacement", &fake, &url);
    let superseded =
        netkitty_sync::begin_recovery(&replacement.api, &email, &secrets.recovery_code)
            .await
            .unwrap();
    netkitty_sync::begin_recovery(&replacement.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    fake.clear_requests();
    let error = complete_recovery(
        &replacement,
        superseded,
        NEW_PASSWORD,
        SecurityMode::Password,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::InvalidCredentials));
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.path.ends_with("/auth/refresh"))
    );
}

#[tokio::test]
async fn invalid_credentials_are_not_treated_as_an_expired_token() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    fake.clear_requests();
    fake.fail_next(401, "invalid_credentials", None);
    let error = first.api.account().await.unwrap_err();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::InvalidCredentials));
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.path.ends_with("/auth/refresh"))
    );
}

#[tokio::test]
async fn rate_limits_report_retry_after() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    fake.fail_next(429, "rate_limited", Some(30));
    let error = first.api.account().await.unwrap_err();
    let SyncError::Api(api) = error else {
        panic!("expected an API error");
    };
    assert_eq!(api.code, ApiCode::RateLimited);
    assert_eq!(api.retry_after, Some(30));
}

#[tokio::test]
async fn instance_validation() {
    let (fake, url) = server();
    let api = ApiClient::new(url.clone(), Arc::new(fake.clone()));
    let info = api.instance().await.unwrap();
    assert_eq!(info.registration, "open");

    fake.configure(|instance| instance["limits"]["max_batch_items"] = json!(7));
    api.instance().await.unwrap();
    assert_eq!(api.limits().max_batch_items, 7);

    fake.configure(|instance| instance["service"] = json!("something-else"));
    assert!(matches!(
        api.instance().await,
        Err(SyncError::NotNetKitty(_))
    ));
    fake.configure(|instance| {
        instance["service"] = json!("netkitty");
        instance["api_version"] = json!(2);
    });
    assert!(matches!(
        api.instance().await,
        Err(SyncError::NotNetKitty(_))
    ));
    fake.fail_next(500, "internal", None);
    assert!(matches!(
        api.instance().await,
        Err(SyncError::NotNetKitty(_))
    ));
}

#[tokio::test]
async fn email_verification_flow() {
    let (fake, url) = server();
    fake.configure(|instance| instance["email_verification"] = json!(true));
    let email = unique_email();
    let first = device("first", &fake, &url);
    let mut prepared = prepared_registration(&first, &email, SecurityMode::Password);
    let pending = netkitty_sync::commit_registration(&first.api, &mut prepared)
        .await
        .unwrap();
    assert!(pending);
    assert!(!first.api.has_session());

    let error = first.login(&email, PASSWORD, None).await.unwrap_err();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::EmailNotVerified));

    first
        .api
        .verify_email(&fake.verification_token(&email).unwrap())
        .await
        .unwrap();
    first.login(&email, PASSWORD, None).await.unwrap();
    let id = first.add_host("verified");
    first.sync().await;
    assert!(fake.item(&first.vault(), &id).is_some());
}

#[tokio::test]
async fn account_and_device_endpoints() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let account = first.api.account().await.unwrap();
    assert_eq!(account.email, first.store().email().unwrap().unwrap());
    let devices = first.api.devices().await.unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.id == first.device.id && d.current));

    first.api.revoke_device(&second.device.id).await.unwrap();
    assert_eq!(first.api.devices().await.unwrap().len(), 1);
    assert!(second.engine.sync_all().await.is_err());
    first.api.healthz().await.unwrap();

    let email = first.store().email().unwrap().unwrap();
    netkitty_sync::delete_account(&first.api, &email, PASSWORD, None, None)
        .await
        .unwrap();
    assert!(!first.api.has_session());
    assert_eq!(fake.session_count(), 0);
}

#[tokio::test]
async fn logout_ends_the_session_even_if_the_call_fails() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    fake.fail_next(500, "internal", None);
    assert!(first.api.logout().await.is_err());
    assert!(!first.api.has_session());
}

#[tokio::test]
async fn change_password_rewraps_without_touching_items() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("stays encrypted the same");
    first.sync().await;
    second.sync().await;
    let before = fake.item(&vault, &id).unwrap().payload;

    let email = first.store().email().unwrap().unwrap();
    let generated = change_password(
        &first,
        Change {
            email: &email,
            current_password: PASSWORD,
            held_secret_key: None,
            new_password: NEW_PASSWORD,
            new_mode: SecurityMode::Password,
        },
    )
    .await
    .unwrap();
    assert!(generated.is_none());
    assert_eq!(fake.item(&vault, &id).unwrap().payload, before);

    // Every other session ends.
    assert!(matches!(
        second.engine.sync_all().await,
        Err(SyncError::SessionExpired)
    ));
    let error = device("old", &fake, &url)
        .login(&email, PASSWORD, None)
        .await;
    assert!(error.is_err());
    let third = device("third", &fake, &url);
    third.login(&email, NEW_PASSWORD, None).await.unwrap();
    third.sync().await;
    assert_eq!(third.label(&id).unwrap(), "stays encrypted the same");
}

#[tokio::test]
async fn switching_security_mode_is_a_password_change() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();

    let generated = change_password(
        &first,
        Change {
            email: &email,
            current_password: PASSWORD,
            held_secret_key: None,
            new_password: NEW_PASSWORD,
            new_mode: SecurityMode::PasswordAndSecretKey,
        },
    )
    .await
    .unwrap()
    .expect("a new secret key");
    assert!(first.api.prelogin(&email).await.unwrap().secret_key);

    let second = device("second", &fake, &url);
    assert!(second.login(&email, NEW_PASSWORD, None).await.is_err());
    second
        .login(&email, NEW_PASSWORD, Some(&generated))
        .await
        .unwrap();

    // And back to password mode, using the held key to prove the current credentials.
    change_password(
        &first,
        Change {
            email: &email,
            current_password: NEW_PASSWORD,
            held_secret_key: Some(&generated),
            new_password: PASSWORD,
            new_mode: SecurityMode::Password,
        },
    )
    .await
    .unwrap();
    assert!(!first.api.prelogin(&email).await.unwrap().secret_key);
    device("third", &fake, &url)
        .login(&email, PASSWORD, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn recovery_in_secret_key_mode_rotates_everything() {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    let secrets = first
        .register(&email, PASSWORD, SecurityMode::PasswordAndSecretKey)
        .await;
    let vault = {
        first.sync().await;
        first.vault()
    };
    let id = first.add_host("recovered");
    first.sync().await;
    let original_key = first.store().account_key().unwrap();

    let lost = device("replacement", &fake, &url);
    let wrong = netkitty_crypto::RecoveryCode::generate().unwrap();
    assert!(
        netkitty_sync::begin_recovery(&lost.api, &email, &wrong)
            .await
            .is_err()
    );

    let ticket = netkitty_sync::begin_recovery(&lost.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    assert_eq!(
        ticket.account_key.expose_secret(),
        original_key.expose_secret()
    );
    let (outcome, issued) = complete_recovery(
        &lost,
        ticket,
        NEW_PASSWORD,
        SecurityMode::PasswordAndSecretKey,
    )
    .await
    .unwrap();
    let new_secret = issued.secret_key.expect("a new secret key");
    assert_ne!(
        new_secret.expose_secret(),
        secrets.secret_key.unwrap().expose_secret()
    );
    assert_ne!(
        issued.recovery_code.expose_secret(),
        secrets.recovery_code.expose_secret()
    );

    lost.store()
        .adopt_account(outcome.account_id, &outcome.account_key)
        .unwrap();
    lost.sync().await;
    assert_eq!(lost.vault(), vault);
    assert_eq!(lost.label(&id).unwrap(), "recovered");

    // All old sessions are gone, and the old code no longer works.
    assert!(first.engine.sync_all().await.is_err());
    assert!(
        netkitty_sync::begin_recovery(&lost.api, &email, &secrets.recovery_code)
            .await
            .is_err()
    );
    let fresh = device("fresh", &fake, &url);
    fresh
        .login(&email, NEW_PASSWORD, Some(&new_secret))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_wrapped_key_that_does_not_open_stops_login() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();
    // The same password under another salt produces another key, as if the server had
    // swapped the KDF salt while keeping credentials it could accept.
    let mut swapped = first.api.prelogin(&email).await.unwrap();
    swapped.salt = vec![7; 16];
    fake.override_prelogin(Some(serde_json::to_value(&swapped).unwrap()));
    let victim = device("victim", &fake, &url);
    let result = victim.login(&email, PASSWORD, None).await;
    assert!(matches!(&result, Err(SyncError::Api(api)) if api.code == ApiCode::InvalidCredentials));
    assert!(!victim.api.has_session());
    let _ = KdfParams::generate(false);
}

#[derive(Default)]
struct RecordingListener {
    synced: Mutex<Vec<SyncReport>>,
    modes: Mutex<Vec<LiveMode>>,
    errors: Mutex<Vec<String>>,
}

impl SyncListener for RecordingListener {
    fn synced(&self, report: &SyncReport) {
        self.synced.lock().unwrap().push(report.clone());
    }
    fn sync_failed(&self, error: &SyncError) {
        self.errors.lock().unwrap().push(error.to_string());
    }
    fn mode_changed(&self, mode: LiveMode) {
        self.modes.lock().unwrap().push(mode);
    }
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("condition not reached");
}

struct Live {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    listener: Arc<RecordingListener>,
    transport: FakeLive,
    device: Arc<Device>,
    writes: LocalWrites,
}

fn start_live(device: Device, fake: &FakeServer) -> Live {
    let device = Arc::new(device);
    let engine = Arc::new(SyncEngine::new(device.api.clone(), device.store.clone()));
    let listener = Arc::new(RecordingListener::default());
    let transport = fake.live();
    let live = LiveSync::new(engine, Arc::new(transport.clone()), listener.clone());
    let writes = live.local_writes();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(live.run(stopped));
    Live {
        stop,
        task,
        listener,
        transport,
        device,
        writes,
    }
}

#[tokio::test]
async fn live_events_trigger_a_pull() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let live = start_live(second, &fake);
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;

    let id = first.add_host("pushed live");
    first.sync().await;
    wait_until(|| live.device.label(&id).is_some()).await;
    assert_eq!(live.device.label(&id).unwrap(), "pushed live");

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn live_sync_pushes_local_writes_once_they_stop() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let live = start_live(first, &fake);
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;

    let id = live.device.add_host("typed here");
    live.writes.noted();
    wait_until(|| live.transport.sleeps() == vec![PUSH_DEBOUNCE_MS]).await;

    // Another write before the wait ends starts it over.
    live.device.set_label(&id, "typed some more");
    live.writes.noted();
    wait_until(|| live.transport.sleeps().len() == 2).await;
    let vault = live.device.vault();
    assert!(fake.item(&vault, &id).is_none(), "still waiting");

    live.transport.release_sleep();
    wait_until(|| fake.item(&vault, &id).is_some()).await;
    second.sync().await;
    assert_eq!(second.label(&id).unwrap(), "typed some more");

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn a_local_write_goes_up_during_a_poll_wait() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    fake.refuse_sockets(true);
    let live = start_live(first, &fake);
    wait_until(|| live.transport.sleeps() == vec![POLL_INTERVAL_MS]).await;

    let id = live.device.add_host("while polling");
    live.writes.noted();
    wait_until(|| live.transport.sleeps().len() == 2).await;
    assert_eq!(live.transport.sleeps()[1], PUSH_DEBOUNCE_MS);
    live.transport.release_sleep();
    let vault = live.device.vault();
    wait_until(|| fake.item(&vault, &id).is_some()).await;

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn live_falls_back_to_polling_once_a_minute_and_reconnects() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    fake.refuse_sockets(true);
    let live = start_live(second, &fake);
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Polling)
    })
    .await;
    assert_eq!(live.transport.sleeps(), vec![POLL_INTERVAL_MS]);

    // Nothing happens until the interval passes; then a poll picks up the change.
    let id = first.add_host("found by polling");
    first.sync().await;
    assert!(live.device.label(&id).is_none());
    live.transport.release_sleep();
    wait_until(|| live.device.label(&id).is_some()).await;

    // Once the socket is back, the next attempt returns to live mode.
    fake.refuse_sockets(false);
    wait_until(|| live.transport.sleeps().len() == 2).await;
    live.transport.release_sleep();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Connected])
    })
    .await;

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn live_socket_drop_polls_then_reconnects() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    let live = start_live(second, &fake);
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;
    fake.drop_sockets();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Polling])
    })
    .await;
    live.transport.release_sleep();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Connected])
    })
    .await;
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn live_refreshes_after_close_code_4401() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    fake.clear_requests();
    // Expired while idle: the HTTP sync refreshes, so make the socket see a stale token
    // by expiring between the start-up sync and the connect.
    let live = start_live(second, &fake);
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;
    fake.expire_access_tokens();
    fake.drop_sockets();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Polling])
    })
    .await;
    live.transport.release_sleep();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Connected])
    })
    .await;
    assert!(
        fake.requests()
            .iter()
            .any(|request| request.path.ends_with("/auth/refresh"))
    );
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn live_waits_instead_of_spinning_when_a_fresh_token_is_refused() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    fake.close_new_sockets_with(Some(4401));
    fake.clear_requests();
    let live = start_live(second, &fake);
    wait_until(|| !live.transport.sleeps().is_empty()).await;
    assert_eq!(live.transport.sleeps(), vec![POLL_INTERVAL_MS]);
    assert!(
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Polling])
    );
    let refreshes = fake
        .requests()
        .iter()
        .filter(|request| request.path.ends_with("/auth/refresh"))
        .count();
    assert!(refreshes <= 2, "{refreshes} refreshes");

    fake.close_new_sockets_with(None);
    live.transport.release_sleep();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Connected])
    })
    .await;
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn too_many_sockets_backs_off_instead_of_reconnecting() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    fake.close_new_sockets_with(Some(1013));
    fake.clear_requests();
    let live = start_live(second, &fake);
    wait_until(|| !live.transport.sleeps().is_empty()).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(live.transport.sleeps(), vec![POLL_INTERVAL_MS], "one wait");
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.path.ends_with("/auth/refresh")),
        "1013 says nothing about the token"
    );

    fake.close_new_sockets_with(None);
    live.transport.release_sleep();
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .ends_with(&[LiveMode::Connected])
    })
    .await;
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn live_ends_when_the_session_ends() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    fake.revoke_all_sessions();
    let live = start_live(second, &fake);
    live.task.await.unwrap();
    assert_eq!(live.listener.errors.lock().unwrap().len(), 1);
}

fn fixed_now() -> u64 {
    1_793_620_800_000
}

async fn memory_device(
    fake: &FakeServer,
    url: &ServerUrl,
    email: &str,
) -> (
    Arc<ApiClient>,
    Arc<Mutex<MemoryStore>>,
    SyncEngine<MemoryStore>,
) {
    let api = Arc::new(ApiClient::new(url.clone(), Arc::new(fake.clone())));
    let device = netkitty_sync::DeviceInfo {
        id: netkitty_crypto::random_uuid().unwrap(),
        name: "browser".to_owned(),
        platform: netkitty_sync::Platform::Web,
    };
    let outcome = netkitty_sync::login(&api, email, PASSWORD, None, None, &device)
        .await
        .unwrap();
    let store = Arc::new(Mutex::new(MemoryStore::new(
        outcome.account_id,
        device.id,
        outcome.account_key,
        fixed_now,
    )));
    let engine = SyncEngine::new(api.clone(), store.clone());
    (api, store, engine)
}

#[tokio::test]
async fn memory_store_syncs_like_the_sqlite_store() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();
    let id = first.add_host("on the web");
    first.sync().await;

    let (_, store, engine) = memory_device(&fake, &url, &email).await;
    engine.sync_all().await.unwrap();
    let vault = store.lock().unwrap().primary_vault_id().unwrap();
    assert_eq!(vault, first.vault());
    {
        let store = store.lock().unwrap();
        let item = store.session(&vault).unwrap().get(&id).unwrap();
        assert_eq!(item.data["label"], "on the web");
    }

    let web_id = store
        .lock()
        .unwrap()
        .insert(&vault, &ItemData::Host(Host::new("from web", "h")))
        .unwrap();
    engine.sync_all().await.unwrap();
    first.sync().await;
    assert_eq!(first.label(&web_id).unwrap(), "from web");
}

#[tokio::test]
async fn memory_store_snapshot_keeps_replay_protection_across_sessions() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();
    let vault = first.vault();
    let id = first.add_host("version 1");
    first.sync().await;
    let old_payload = fake.item(&vault, &id).unwrap().payload;
    first.set_label(&id, "version 2");
    first.sync().await;

    let (_, store, engine) = memory_device(&fake, &url, &email).await;
    engine.sync_all().await.unwrap();

    let snapshot = serde_json::to_string(&store.lock().unwrap().export()).unwrap();
    assert!(
        !snapshot.contains("version 2"),
        "no plaintext in the snapshot"
    );
    let account_key = first.store().account_key().unwrap();
    let restored = MemoryStore::restore(
        serde_json::from_str(&snapshot).unwrap(),
        account_key,
        fixed_now,
    )
    .unwrap();
    let api = Arc::new(ApiClient::new(url.clone(), Arc::new(fake.clone())));
    let device = netkitty_sync::DeviceInfo {
        id: restored.device_id(),
        name: "browser".to_owned(),
        platform: netkitty_sync::Platform::Web,
    };
    netkitty_sync::login(&api, &email, PASSWORD, None, None, &device)
        .await
        .unwrap();
    let store = Arc::new(Mutex::new(restored));
    let engine = SyncEngine::new(api, store.clone());

    fake.tamper_item(&vault, &id, false, &old_payload);
    let report = engine.sync_all().await.unwrap();
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].reason, RefusalReason::Replay);
    let store = store.lock().unwrap();
    assert_eq!(
        store.session(&vault).unwrap().get(&id).unwrap().data["label"],
        "version 2"
    );
}

#[tokio::test]
async fn engine_observes_remote_hlcs_for_later_local_writes() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = Device::new_item_id();
    let item: Item = serde_json::from_value(json!({
        "schema": 1, "kind": "host", "deleted": false,
        "hlc": serde_json::to_value(Hlc::new(4_000_000_000_000, 9, "far-future")).unwrap(),
        "data": { "label": "x", "address": "y" },
    }))
    .unwrap();
    let payload = first.seal(&id, &item);
    first
        .api
        .push_batch(
            &vault,
            &[BatchItem {
                id,
                base_rev: 0,
                deleted: false,
                payload,
            }],
        )
        .await
        .unwrap();
    second.sync().await;
    let local = second.add_host("after");
    let hlc = second.item(&local).unwrap().hlc.clone();
    assert_eq!((hlc.wall_ms, hlc.counter), (4_000_000_000_000, 10));
    let _: Uuid = local;
}

const MODES: [SecurityMode; 2] = [SecurityMode::Password, SecurityMode::PasswordAndSecretKey];

fn commit_bodies(fake: &FakeServer, path: &str) -> Vec<String> {
    fake.requests()
        .into_iter()
        .filter(|request| request.path.ends_with(path))
        .map(|request| request.body)
        .collect()
}

/// An account with one host, and a device that holds a recovery ticket for it.
async fn recovery_underway(
    mode: SecurityMode,
) -> (
    FakeServer,
    ServerUrl,
    String,
    Device,
    netkitty_sync::RecoveryTicket,
    Uuid,
) {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    let secrets = first.register(&email, PASSWORD, mode).await;
    let id = first.add_host("survives");
    first.sync().await;
    let replacement = device("replacement", &fake, &url);
    let ticket = netkitty_sync::begin_recovery(&replacement.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    (fake, url, email, replacement, ticket, id)
}

const RECOVER_COMPLETE: &str = "/v1/auth/recover/complete";
const CHANGE_PASSWORD: &str = "/v1/auth/change-password";

/// The server applied it and the answer never came, which is the case that used to take
/// the new credentials with it. The repeat is refused, and what was saved is in force.
#[tokio::test]
async fn a_lost_answer_to_a_recovery_then_a_refused_retry_leaves_the_saved_credentials() {
    for mode in MODES {
        let (fake, url, email, replacement, ticket, id) = recovery_underway(mode).await;
        let device_info = replacement.device.clone();
        let mut prepared = netkitty_sync::prepare_recovery(&ticket, NEW_PASSWORD, mode).unwrap();
        fake.clear_requests();
        fake.lose_response_to(RECOVER_COMPLETE);

        let error =
            netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
                .await
                .err()
                .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: true }
            ),
            "{error}"
        );
        assert!(prepared.retryable() && prepared.outcome_unknown());

        let error =
            netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
                .await
                .err()
                .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: false }
            ),
            "a refused repeat proves nothing, so it must not look like nothing changed: {error}"
        );
        assert!(!prepared.retryable());

        let bodies = commit_bodies(&fake, RECOVER_COMPLETE);
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

        let saved = prepared.issued();
        let fresh = device("fresh", &fake, &url);
        fresh
            .login(&email, NEW_PASSWORD, saved.secret_key.as_ref())
            .await
            .unwrap();
        fresh.sync().await;
        assert_eq!(fresh.label(&id).unwrap(), "survives");
        assert!(
            netkitty_sync::begin_recovery(&fresh.api, &email, &saved.recovery_code)
                .await
                .is_ok(),
            "the saved code is the live one, so the retry rotated nothing"
        );
    }
}

/// The server never saw it, so the token is still good and the repeat goes through.
#[tokio::test]
async fn a_recovery_that_never_arrived_goes_through_on_the_retry_with_the_same_secrets() {
    for mode in MODES {
        let (fake, url, email, replacement, ticket, id) = recovery_underway(mode).await;
        let device_info = replacement.device.clone();
        let mut prepared = netkitty_sync::prepare_recovery(&ticket, NEW_PASSWORD, mode).unwrap();
        fake.lose_request_to(RECOVER_COMPLETE);

        let error =
            netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
                .await
                .err()
                .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: true }
            ),
            "{error}"
        );
        netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
            .await
            .unwrap();

        let saved = prepared.issued();
        let fresh = device("fresh", &fake, &url);
        fresh
            .login(&email, NEW_PASSWORD, saved.secret_key.as_ref())
            .await
            .unwrap();
        fresh.sync().await;
        assert_eq!(fresh.label(&id).unwrap(), "survives");
        assert!(
            netkitty_sync::begin_recovery(&fresh.api, &email, &saved.recovery_code)
                .await
                .is_ok()
        );
    }
}

#[tokio::test]
async fn preparing_a_recovery_sends_nothing() {
    let (fake, url, email, _replacement, ticket, _) =
        recovery_underway(SecurityMode::Password).await;
    fake.clear_requests();

    netkitty_sync::prepare_recovery(&ticket, NEW_PASSWORD, SecurityMode::PasswordAndSecretKey)
        .unwrap();

    assert!(fake.requests().is_empty());
    device("still", &fake, &url)
        .login(&email, PASSWORD, None)
        .await
        .unwrap();
}

/// A gateway's 5xx says nothing about the server behind it, here one that did not apply it.
#[tokio::test]
async fn a_server_error_during_a_commit_is_unknown_and_can_be_retried() {
    let (fake, url, email, replacement, ticket, _) =
        recovery_underway(SecurityMode::Password).await;
    let device_info = replacement.device.clone();
    let mut prepared =
        netkitty_sync::prepare_recovery(&ticket, NEW_PASSWORD, SecurityMode::Password).unwrap();
    fake.fail_next(502, "internal", None);
    let error =
        netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
            .await
            .err()
            .unwrap();
    assert!(
        matches!(
            error,
            SyncError::CredentialChangeUnknown { may_retry: true }
        ),
        "{error}"
    );
    netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
        .await
        .unwrap();
    device("fresh", &fake, &url)
        .login(&email, NEW_PASSWORD, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_rate_limit_is_not_an_unknown_outcome_and_can_be_retried() {
    let (fake, _url, _email, replacement, ticket, _) =
        recovery_underway(SecurityMode::Password).await;
    let device_info = replacement.device.clone();
    let mut prepared =
        netkitty_sync::prepare_recovery(&ticket, NEW_PASSWORD, SecurityMode::Password).unwrap();
    fake.fail_next(429, "rate_limited", Some(1));
    let error =
        netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
            .await
            .err()
            .unwrap();
    assert!(
        matches!(&error, SyncError::Api(api) if api.status == 429),
        "{error}"
    );
    assert!(prepared.retryable() && !prepared.outcome_unknown());
    netkitty_sync::commit_recovery(&replacement.api, &ticket, &mut prepared, &device_info)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_refused_commit_is_a_plain_failure() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();

    let error = change_password(
        &first,
        Change {
            email: &email,
            current_password: "not the password",
            held_secret_key: None,
            new_password: NEW_PASSWORD,
            new_mode: SecurityMode::Password,
        },
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(&error, SyncError::Api(api) if api.status == 401),
        "{error}"
    );
}

async fn change_underway(
    fake: &FakeServer,
    url: &ServerUrl,
    mode: SecurityMode,
) -> (Device, String, netkitty_sync::PreparedPasswordChange) {
    let (first, _) = pair(fake, url).await;
    let email = first.store().email().unwrap().unwrap();
    let prepared = prepare_change(
        &first,
        Change {
            email: &email,
            current_password: PASSWORD,
            held_secret_key: None,
            new_password: NEW_PASSWORD,
            new_mode: mode,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        prepared.generated_secret_key().is_some(),
        mode == SecurityMode::PasswordAndSecretKey,
        "a new key exists before anything is sent"
    );
    assert!(
        !first.api.prelogin(&email).await.unwrap().secret_key,
        "preparing changes nothing"
    );
    (first, email, prepared)
}

#[tokio::test]
async fn a_lost_answer_to_a_password_change_then_a_refused_retry_leaves_the_saved_key() {
    for mode in MODES {
        let (fake, url) = server();
        let (first, email, mut prepared) = change_underway(&fake, &url, mode).await;
        fake.clear_requests();
        fake.lose_response_to(CHANGE_PASSWORD);

        let error = netkitty_sync::commit_password_change(&first.api, &mut prepared)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: true }
            ),
            "{error}"
        );
        let error = netkitty_sync::commit_password_change(&first.api, &mut prepared)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: false }
            ),
            "{error}"
        );
        let bodies = commit_bodies(&fake, CHANGE_PASSWORD);
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

        device("second", &fake, &url)
            .login(&email, NEW_PASSWORD, prepared.secret_key())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_password_change_that_never_arrived_goes_through_on_the_retry() {
    for mode in MODES {
        let (fake, url) = server();
        let (first, email, mut prepared) = change_underway(&fake, &url, mode).await;
        fake.lose_request_to(CHANGE_PASSWORD);

        let error = netkitty_sync::commit_password_change(&first.api, &mut prepared)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: true }
            ),
            "{error}"
        );
        netkitty_sync::commit_password_change(&first.api, &mut prepared)
            .await
            .unwrap();

        device("second", &fake, &url)
            .login(&email, NEW_PASSWORD, prepared.secret_key())
            .await
            .unwrap();
    }
}

const REGISTER: &str = "/v1/auth/register";

fn prepared_registration(
    first: &Device,
    email: &str,
    mode: SecurityMode,
) -> netkitty_sync::PreparedRegistration {
    first.start_local();
    let account_id = first.store().account_id().unwrap().unwrap();
    let account_key = first.store().account_key().unwrap();
    netkitty_sync::prepare_registration(
        account_id,
        &account_key,
        netkitty_sync::NewAccount {
            email,
            password: PASSWORD,
            mode,
            invite_code: None,
            device: &first.device,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn a_lost_answer_to_register_then_a_refused_retry_leaves_the_saved_credentials() {
    for mode in MODES {
        let (fake, url) = server();
        let email = unique_email();
        let first = device("first", &fake, &url);
        let mut prepared = prepared_registration(&first, &email, mode);
        assert!(fake.requests().is_empty(), "preparing sends nothing");
        fake.lose_response_to(REGISTER);

        let error = netkitty_sync::commit_registration(&first.api, &mut prepared)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: true }
            ),
            "{error}"
        );
        let error = netkitty_sync::commit_registration(&first.api, &mut prepared)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: false }
            ),
            "{error}"
        );
        let bodies = commit_bodies(&fake, REGISTER);
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

        let saved = prepared.issued();
        let fresh = device("fresh", &fake, &url);
        fresh
            .login(&email, PASSWORD, saved.secret_key.as_ref())
            .await
            .unwrap();
        assert!(
            netkitty_sync::begin_recovery(&fresh.api, &email, &saved.recovery_code)
                .await
                .is_ok(),
            "the saved code is the live one"
        );
    }
}

#[tokio::test]
async fn a_registration_that_never_arrived_goes_through_on_the_retry() {
    for mode in MODES {
        let (fake, url) = server();
        let email = unique_email();
        let first = device("first", &fake, &url);
        let mut prepared = prepared_registration(&first, &email, mode);
        fake.lose_request_to(REGISTER);

        let error = netkitty_sync::commit_registration(&first.api, &mut prepared)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                SyncError::CredentialChangeUnknown { may_retry: true }
            ),
            "{error}"
        );
        netkitty_sync::commit_registration(&first.api, &mut prepared)
            .await
            .unwrap();

        device("fresh", &fake, &url)
            .login(&email, PASSWORD, prepared.issued().secret_key.as_ref())
            .await
            .unwrap();
    }
}

/// With verification on, the server gives a repeat the same `202` as anything else.
#[tokio::test]
async fn a_lost_answer_to_register_with_verification_on_settles_as_pending() {
    let (fake, url) = server();
    fake.configure(|instance| instance["email_verification"] = json!(true));
    let email = unique_email();
    let first = device("first", &fake, &url);
    let mut prepared = prepared_registration(&first, &email, SecurityMode::PasswordAndSecretKey);
    fake.lose_response_to(REGISTER);

    assert!(
        netkitty_sync::commit_registration(&first.api, &mut prepared)
            .await
            .is_err()
    );
    let pending = netkitty_sync::commit_registration(&first.api, &mut prepared)
        .await
        .unwrap();
    assert!(pending);
}

#[tokio::test]
async fn registering_a_taken_address_is_a_plain_failure() {
    let (fake, url) = server();
    let email = unique_email();
    device("first", &fake, &url)
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let second = device("second", &fake, &url);
    let mut prepared = prepared_registration(&second, &email, SecurityMode::Password);

    let error = netkitty_sync::commit_registration(&second.api, &mut prepared)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, SyncError::Api(api) if api.status == 409),
        "{error}"
    );
    assert!(!prepared.retryable());
}

/// The audit's case: parameters a server could pick to make `auth_key` cheap.
#[tokio::test]
async fn the_old_floor_for_kdf_parameters_is_refused() {
    let (fake, url) = server();
    let email = unique_email();
    device("first", &fake, &url)
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    fake.override_prelogin(Some(json!({
        "alg": "argon2id", "m_kib": 32768, "t": 2, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": false,
    })));
    fake.clear_requests();

    let error = device("second", &fake, &url)
        .login(&email, PASSWORD, None)
        .await
        .unwrap_err();
    assert!(
        matches!(error, SyncError::Crypto(CryptoError::KdfOutOfBounds { .. })),
        "{error}"
    );
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.path.ends_with("/v1/auth/login"))
    );
}

static CLOCK: AtomicU64 = AtomicU64::new(1_800_000_000_000);

fn test_clock() -> u64 {
    CLOCK.load(Ordering::SeqCst)
}

const A_DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The audit's case. Only one test may move this clock.
#[tokio::test]
async fn the_daily_pull_finds_what_a_reused_seq_hid() {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    first.sync().await;
    let second = device("second", &fake, &url);
    second.store().set_clock(test_clock);
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;
    let vault = first.vault();

    first.add_host("early");
    first.sync().await;
    second.sync().await;
    let backup = fake.backup_vault(&vault);
    for index in 0..3 {
        first.add_host(&format!("after backup {index}"));
    }
    first.sync().await;
    second.sync().await;
    let cursor = second.store().cursor(&vault).unwrap();

    fake.restore_vault(&vault, &backup);
    let third = device("third", &fake, &url);
    third.login(&email, PASSWORD, None).await.unwrap();
    third.sync().await;
    let hidden = third.add_host("written just after the restore");
    third.sync().await;
    assert!(fake.item(&vault, &hidden).unwrap().seq <= cursor);
    first.sync().await;

    CLOCK.fetch_add(A_DAY_MS - 1, Ordering::SeqCst);
    let report = second.sync().await;
    assert!(!report.reconciled && !report.resynced);
    assert!(second.label(&hidden).is_none(), "a clean sync misses it");

    CLOCK.fetch_add(1, Ordering::SeqCst);
    let report = second.sync().await;
    assert!(report.reconciled);
    assert_eq!(
        second.label(&hidden).unwrap(),
        "written just after the restore"
    );

    fake.clear_requests();
    let report = second.sync().await;
    assert!(!report.reconciled, "at most once a day");
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.path.contains("since=0"))
    );
}

/// `1` is long past, so the first sync of a device that has a cursor is due at once.
#[tokio::test]
async fn the_daily_pull_sends_back_what_the_server_lost_and_deletes_nothing() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("kept by devices");
    first.sync().await;
    second.sync().await;
    assert!(second.store().pending(&vault).unwrap().is_empty());
    fake.remove_item(&vault, &id);

    second.store().set_last_full_pull_ms(&vault, 1).unwrap();
    let report = second.sync().await;
    assert!(report.reconciled);
    assert_eq!(report.reuploaded, 1);
    assert_eq!(second.label(&id).unwrap(), "kept by devices");
    assert!(fake.item(&vault, &id).is_some(), "it went back up");
}

/// A pending edit used to turn a replay into a conflict, and restoring that conflict would
/// have spread the old secret under a new HLC.
#[tokio::test]
async fn a_replay_during_a_pending_edit_is_refused_and_kept_nowhere() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("old-leaked-password");
    first.sync().await;
    second.sync().await;
    let old = fake.item(&vault, &id).unwrap().payload.clone();
    first.set_label(&id, "rotated");
    first.sync().await;
    second.sync().await;

    second.set_label(&id, "rotated and renamed");
    fake.tamper_item(&vault, &id, false, &old);
    let report = second.sync().await;
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].reason, RefusalReason::Replay);
    assert_eq!(report.conflicts_local_won, 0);
    assert_eq!(second.conflict_count(), 0);

    assert_eq!(second.label(&id).unwrap(), "rotated and renamed");
    second.sync().await;
    assert!(second.store().pending(&vault).unwrap().is_empty());
    first.sync().await;
    assert_eq!(first.label(&id).unwrap(), "rotated and renamed");
}

/// A version the edit was based on can come back with its own `rev`, and that is a normal day.
#[tokio::test]
async fn the_daily_pull_during_a_pending_edit_is_not_a_replay() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("settled");
    first.sync().await;
    second.sync().await;

    second.set_label(&id, "being edited");
    second.store().set_last_full_pull_ms(&vault, 1).unwrap();
    let report = second.sync().await;
    assert!(report.reconciled);
    assert!(report.refused.is_empty());
    assert_eq!(second.conflict_count(), 0);
    assert_eq!(report.pushed, 1);
}

/// The pull from the cursor sees it first and the daily pull again, and it is one replay.
#[tokio::test]
async fn a_replay_on_the_daily_pull_is_reported_once_and_sent_back() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("version 1");
    first.sync().await;
    second.sync().await;
    let old = fake.item(&vault, &id).unwrap().payload.clone();
    first.set_label(&id, "version 2");
    first.sync().await;
    second.sync().await;

    fake.tamper_item(&vault, &id, false, &old);
    second.store().set_last_full_pull_ms(&vault, 1).unwrap();
    let report = second.sync().await;
    assert!(report.reconciled);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].reason, RefusalReason::Replay);
    assert_eq!(report.reuploaded, 1);
    assert_eq!(report.pushed, 1);
}

/// A real edit from elsewhere that lost to this one is still kept.
#[tokio::test]
async fn a_real_edit_during_a_pending_edit_is_still_a_conflict() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("settled");
    first.sync().await;
    second.sync().await;

    first.set_label(&id, "edited there first");
    first.sync().await;
    // In the same millisecond, the random device IDs would decide which edit is newer.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    second.set_label(&id, "edited here later");
    let report = second.sync().await;
    assert!(report.refused.is_empty());
    assert_eq!(report.conflicts_local_won, 1);
    assert_eq!(second.conflict_count(), 1);
}

/// The base of an edit has to outlive a restart, or the replay would pass as a conflict.
#[test]
fn the_memory_store_keeps_the_base_of_an_edit_across_an_export() {
    let account = AccountKey::generate().unwrap();
    let id = || netkitty_crypto::random_uuid().unwrap();
    let mut memory = MemoryStore::new(id(), id(), account.duplicate(), || 5);
    let upload = memory.create_personal_vault().unwrap();
    let data = ItemData::from_parts("host", &json!({ "label": "web", "address": "h" })).unwrap();
    let item = memory.insert(&upload.id, &data).unwrap();
    assert_eq!(memory.edit_base(&upload.id, &item).unwrap(), None);
    let record = memory.record(&upload.id, &item).unwrap().unwrap();
    memory
        .mark_pushed(&upload.id, &item, &record.payload, 1, 1)
        .unwrap();
    memory.update(&upload.id, &item, &data).unwrap();
    let base = memory.edit_base(&upload.id, &item).unwrap();
    assert!(base.is_some());
    memory.update(&upload.id, &item, &data).unwrap();
    assert_eq!(memory.edit_base(&upload.id, &item).unwrap(), base);

    let saved = serde_json::to_string(&memory.export()).unwrap();
    let restored = MemoryStore::restore(serde_json::from_str(&saved).unwrap(), account, || 5);
    assert_eq!(
        restored.unwrap().edit_base(&upload.id, &item).unwrap(),
        base
    );
}

/// Signing out is not the same as a session ending, and a new session clears it.
#[tokio::test]
async fn an_expired_session_says_so_until_the_next_one() {
    let (fake, url) = server();
    let (first, _) = pair(&fake, &url).await;
    let email = first.store().email().unwrap().unwrap();
    fake.revoke_all_sessions();
    first.engine.sync_all().await.unwrap_err();

    first.login(&email, PASSWORD, None).await.unwrap();
    first.engine.sync_all().await.unwrap();

    first.api.clear_session();
    let error = first.engine.sync_all().await.unwrap_err();
    assert!(matches!(error, SyncError::NotSignedIn), "{error}");
}

/// A proxy in front of the server: the application did its work, and the client only gets
/// the proxy's own page.
struct ProxyPage {
    inner: FakeServer,
    path: &'static str,
    status: u16,
}

#[async_trait::async_trait]
impl HttpTransport for ProxyPage {
    async fn send(
        &self,
        request: netkitty_sync::HttpRequest,
    ) -> Result<netkitty_sync::HttpResponse, netkitty_sync::TransportError> {
        let hit = request.url.ends_with(self.path);
        let mut reply = HttpTransport::send(&self.inner, request).await?;
        if hit {
            reply.status = self.status;
            reply.body = b"<html>Request Timeout</html>".to_vec().into();
        }
        Ok(reply)
    }
}

#[tokio::test]
async fn a_proxy_page_after_a_commit_is_an_unknown_outcome() {
    let (fake, url) = server();
    let device = Device::new(
        "behind a proxy",
        &url,
        Arc::new(ProxyPage {
            inner: fake.clone(),
            path: "/v1/auth/change-password",
            status: 408,
        }) as Arc<dyn HttpTransport>,
    );
    let email = unique_email();
    device
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let change = Change {
        email: &email,
        current_password: PASSWORD,
        held_secret_key: None,
        new_password: NEW_PASSWORD,
        new_mode: SecurityMode::Password,
    };
    let result = change_password(&device, change).await;
    assert!(matches!(
        result,
        Err(SyncError::CredentialChangeUnknown { may_retry: true })
    ));
}

/// Passes everything on, except that `/changes` dies after a set number of pages.
struct DropsChanges {
    inner: FakeServer,
    left: Mutex<Option<u32>>,
}

impl DropsChanges {
    fn after(&self, pages: u32) {
        *self.left.lock().unwrap() = Some(pages);
    }
}

#[async_trait::async_trait]
impl HttpTransport for DropsChanges {
    async fn send(
        &self,
        request: netkitty_sync::HttpRequest,
    ) -> Result<netkitty_sync::HttpResponse, netkitty_sync::TransportError> {
        if request.url.contains("/changes")
            && let Some(left) = self.left.lock().unwrap().as_mut()
        {
            if *left == 0 {
                return Err(netkitty_sync::TransportError("connection lost".to_owned()));
            }
            *left -= 1;
        }
        HttpTransport::send(&self.inner, request).await
    }
}

async fn flaky_pair(
    fake: &FakeServer,
    url: &ServerUrl,
    hosts: usize,
) -> (Device, Device, Arc<DropsChanges>) {
    let email = unique_email();
    let first = device("first", fake, url);
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    first.sync().await;
    let flaky = Arc::new(DropsChanges {
        inner: fake.clone(),
        left: Mutex::new(None),
    });
    let second = Device::new("second", url, flaky.clone() as Arc<dyn HttpTransport>);
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;
    for index in 0..hosts {
        first.add_host(&format!("host {index}"));
    }
    first.sync().await;
    second.sync().await;
    (first, second, flaky)
}

/// A link that drops every other page used to mean that no full pull ever ended, and with
/// it no sync at all.
#[tokio::test]
async fn a_daily_pull_that_cannot_finish_stops_nothing_and_resumes() {
    let (fake, url) = server();
    let (first, second, flaky) = flaky_pair(&fake, &url, 6).await;
    let vault = first.vault();
    let tail = first.add_host("newest");
    first.sync().await;
    let local = second.add_host("written on the flaky device");
    let lost = {
        let lost = second.add_host("the server lost this");
        second.sync().await;
        fake.remove_item(&vault, &lost);
        lost
    };
    fake.set_page_size(2);
    second.store().set_last_full_pull_ms(&vault, 1).unwrap();
    let before = second.store().cursor(&vault).unwrap();
    fake.clear_requests();

    flaky.after(3);
    let report = second.engine.sync_all().await.unwrap();
    assert!(report.full_pull_unfinished);
    assert!(second.label(&tail).is_some(), "new changes still arrive");
    assert!(fake.item(&vault, &local).is_some(), "writes still go up");
    assert!(second.store().cursor(&vault).unwrap() > before);

    let mut attempts = 0;
    let finished = loop {
        attempts += 1;
        assert!(attempts < 12, "it has to get through");
        // One page for the changes since the cursor, and one for this.
        flaky.after(2);
        let report = second.engine.sync_all().await.unwrap();
        if !report.full_pull_unfinished {
            break report;
        }
    };
    assert_eq!(finished.reuploaded, 1, "the reconcile sees every page");
    assert!(fake.item(&vault, &lost).is_some());
    let restarts = fake
        .requests()
        .iter()
        .filter(|request| request.path.contains("since=0"))
        .count();
    assert_eq!(restarts, 1, "each attempt carries on");
}

#[tokio::test]
async fn a_first_pull_on_a_bad_link_resumes_and_still_pushes() {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    for index in 0..6 {
        first.add_host(&format!("host {index}"));
    }
    first.sync().await;
    let flaky = Arc::new(DropsChanges {
        inner: fake.clone(),
        left: Mutex::new(Some(1)),
    });
    let second = Device::new("second", &url, flaky.clone() as Arc<dyn HttpTransport>);
    second.login(&email, PASSWORD, None).await.unwrap();
    fake.set_page_size(2);
    second.engine.sync_all().await.unwrap_err();
    let vault = second.vault();
    assert_eq!(second.store().cursor(&vault).unwrap(), 0);
    let local = second.add_host("written during the first pull");

    flaky.after(1);
    second.engine.sync_all().await.unwrap_err();
    assert!(fake.item(&vault, &local).is_some(), "writes still go up");
    assert_eq!(
        second.store().cursor(&vault).unwrap(),
        0,
        "not all there yet"
    );

    flaky.after(100);
    second.engine.sync_all().await.unwrap();
    assert!(second.store().cursor(&vault).unwrap() > 0);
    assert!(second.store().full_pull_progress(&vault).unwrap().is_none());
}

/// The saved point must not outlive the history it pointed into.
#[tokio::test]
async fn a_resume_point_past_a_restore_starts_over() {
    let (fake, url) = server();
    let (first, second, flaky) = flaky_pair(&fake, &url, 6).await;
    let vault = first.vault();
    let backup = fake.backup_vault(&vault);
    for index in 0..4 {
        first.add_host(&format!("later {index}"));
    }
    first.sync().await;
    second.sync().await;
    fake.set_page_size(2);
    second.store().set_last_full_pull_ms(&vault, 1).unwrap();
    flaky.after(4);
    let report = second.engine.sync_all().await.unwrap();
    assert!(report.full_pull_unfinished);
    assert!(second.store().full_pull_progress(&vault).unwrap().is_some());

    fake.restore_vault(&vault, &backup);
    flaky.after(100);
    let report = second.engine.sync_all().await.unwrap();
    assert!(report.resynced);
    assert_eq!(report.reuploaded, 4, "what the restore lost goes back up");
    assert!(second.store().full_pull_progress(&vault).unwrap().is_none());
}

/// A garbled saved point costs a restart, nothing else.
#[tokio::test]
async fn a_saved_point_that_will_not_parse_is_ignored() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let vault = first.vault();
    second
        .store()
        .set_full_pull_progress(&vault, Some("not json"))
        .unwrap();
    second.sync().await;
}

#[tokio::test]
async fn a_rate_limited_pull_does_not_push() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let vault = first.vault();
    let id = first.add_host("waits");
    fake.fail_next_at("/changes", 429, "rate_limited", Some(5));
    let report = first.engine.sync_all().await.unwrap();
    assert!(report.rate_limited);
    assert!(fake.item(&vault, &id).is_none());
}

#[tokio::test]
async fn a_rate_limit_stops_a_sync_without_failing_it() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("sent later");
    fake.fail_next(429, "rate_limited", Some(12));

    let report = first.sync().await;
    assert!(report.rate_limited);
    assert_eq!(report.retry_after_secs, Some(12));
    let vault = first.vault();
    assert_eq!(first.store().pending(&vault).unwrap().len(), 1);

    let report = first.sync().await;
    assert!(!report.rate_limited);
    assert_eq!(report.pushed, 1);
    second.sync().await;
    assert_eq!(second.label(&id).unwrap(), "sent later");
}

#[tokio::test]
async fn a_rate_limited_push_keeps_what_the_pull_stored() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("pulled");
    first.sync().await;
    second.add_host("not pushed yet");
    fake.fail_next_at("/items/batch", 429, "rate_limited", Some(5));

    let report = second.sync().await;
    assert!(report.rate_limited);
    assert_eq!(report.pulled, 1);
    assert_eq!(second.label(&id).unwrap(), "pulled");
}

#[tokio::test]
async fn live_sync_waits_out_a_rate_limit_and_reports_no_failure() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("after the wait");
    first.sync().await;
    fake.fail_next(429, "rate_limited", Some(7));

    let live = start_live(second, &fake);
    wait_until(|| live.transport.sleeps() == vec![7000]).await;
    assert!(live.listener.errors.lock().unwrap().is_empty());
    assert!(
        live.device.label(&id).is_none(),
        "nothing until the wait ends"
    );

    live.transport.release_sleep();
    wait_until(|| live.device.label(&id).is_some()).await;
    assert!(live.listener.errors.lock().unwrap().is_empty());

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

#[tokio::test]
async fn a_retry_after_of_zero_cannot_make_live_sync_spin() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    fake.fail_next(429, "rate_limited", Some(0));
    let live = start_live(second, &fake);
    wait_until(|| live.transport.sleeps() == vec![1000]).await;
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

async fn connected(live: &Live) {
    wait_until(|| {
        live.listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;
}

/// A connected device with nothing happening has no other reason to sync.
#[tokio::test]
async fn a_quiet_connected_device_still_runs_the_daily_pull() {
    let (fake, url) = server();
    let (first, second) = pair(&fake, &url).await;
    let id = first.add_host("somewhere");
    first.sync().await;
    second.sync().await;
    let vault = first.vault();
    let live = start_live(second, &fake);
    connected(&live).await;
    wait_until(|| live.transport.idle_sleeps().contains(&(60 * 60 * 1000))).await;

    fake.clear_requests();
    live.transport.release_idle();
    wait_until(|| live.transport.idle_sleeps().len() >= 2).await;
    assert!(fake.requests().is_empty(), "not due, so nothing went out");

    live.device
        .store()
        .set_last_full_pull_ms(&vault, 1)
        .unwrap();
    live.transport.release_idle();
    wait_until(|| {
        fake.requests()
            .iter()
            .any(|request| request.path.contains("since=0"))
    })
    .await;
    wait_until(|| {
        live.listener
            .synced
            .lock()
            .unwrap()
            .iter()
            .any(|report| report.reconciled)
    })
    .await;
    assert!(live.device.label(&id).is_some());

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

/// A failed push used to wait for the next write or event, however long that took.
#[tokio::test]
async fn a_failed_push_is_tried_again_with_backoff() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let vault = first.vault();
    let live = start_live(first, &fake);
    connected(&live).await;

    let id = live.device.add_host("goes up in the end");
    fake.fail_next_at("/items/batch", 503, "internal", None);
    live.writes.noted();
    wait_until(|| !live.transport.sleeps().is_empty()).await;
    live.transport.release_sleep();
    wait_until(|| live.transport.idle_sleeps().last() == Some(&5_000)).await;
    assert_eq!(live.listener.errors.lock().unwrap().len(), 1);

    fake.fail_next_at("/items/batch", 503, "internal", None);
    live.transport.release_idle();
    wait_until(|| live.transport.idle_sleeps().last() == Some(&10_000)).await;
    assert!(fake.item(&vault, &id).is_none());

    live.transport.release_idle();
    wait_until(|| fake.item(&vault, &id).is_some()).await;
    wait_until(|| live.transport.idle_sleeps().last() == Some(&(60 * 60 * 1000))).await;

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

/// 600 writes in a burst used to mean 100 syncs, one per five channel messages.
#[tokio::test]
async fn a_burst_of_writes_is_one_sync() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let live = start_live(first, &fake);
    connected(&live).await;
    wait_until(|| !live.listener.synced.lock().unwrap().is_empty()).await;
    fake.clear_requests();

    let vault = live.device.vault();
    let mut ids = Vec::new();
    for index in 0..600 {
        ids.push(live.device.add_host(&format!("host {index}")));
        live.writes.noted();
    }
    wait_until(|| !live.transport.sleeps().is_empty()).await;
    live.transport.release_sleep();
    wait_until(|| fake.item(&vault, ids.last().unwrap()).is_some()).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let full_syncs = fake
        .requests()
        .iter()
        .filter(|request| request.path == "/v1/vaults" && request.method == "GET")
        .count();
    assert_eq!(full_syncs, 1);

    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

/// The loop has to be gone once it is told to stop, with no wait of any kind left behind.
#[tokio::test]
async fn stopping_live_sync_leaves_nothing_scheduled() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let live = start_live(first, &fake);
    connected(&live).await;
    wait_until(|| live.transport.waiting() > 0).await;

    let transport = live.transport.clone();
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
    assert_eq!(transport.waiting(), 0);

    // The same while polling, while settling writes, and with a retry due.
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    fake.refuse_sockets(true);
    let live = start_live(first, &fake);
    wait_until(|| live.transport.sleeps() == vec![POLL_INTERVAL_MS]).await;
    live.device.add_host("settling");
    live.writes.noted();
    wait_until(|| live.transport.sleeps().len() == 2).await;
    let transport = live.transport.clone();
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
    assert_eq!(transport.waiting(), 0);
}

/// A socket that never opens must not outlive a stop.
struct NeverConnects;

#[async_trait::async_trait]
impl netkitty_sync::LiveTransport for NeverConnects {
    async fn connect(
        &self,
        _url: &str,
    ) -> Result<Box<dyn netkitty_sync::EventConnection>, netkitty_sync::TransportError> {
        futures::future::pending().await
    }

    async fn sleep_ms(&self, _milliseconds: u64) {
        futures::future::pending().await
    }
}

#[tokio::test]
async fn stopping_during_a_connect_ends_the_loop() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let device = Arc::new(first);
    let engine = Arc::new(SyncEngine::new(device.api.clone(), device.store.clone()));
    let listener = Arc::new(RecordingListener::default());
    let live = LiveSync::new(engine, Arc::new(NeverConnects), listener.clone());
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(live.run(stopped));
    wait_until(|| !listener.synced.lock().unwrap().is_empty()).await;
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("the loop has to end")
        .unwrap();
}

#[tokio::test]
async fn a_huge_retry_after_cannot_park_live_sync() {
    let (fake, url) = server();
    let (_first, second) = pair(&fake, &url).await;
    fake.fail_next(429, "rate_limited", Some(u64::MAX));
    let live = start_live(second, &fake);
    wait_until(|| live.transport.sleeps() == vec![60 * 60 * 1000]).await;
    live.stop.send(()).unwrap();
    live.task.await.unwrap();
}

/// Base64 with unused trailing bits, which is what a browser found stopping a whole sync.
const BAD_BASE64: &str = "AB";

/// A vault with three items, seen by a device that has never synced it.
async fn three_items_and_a_new_device(
    fake: &FakeServer,
    url: &ServerUrl,
) -> (Device, Device, Vec<Uuid>) {
    let email = unique_email();
    let first = device("first", fake, url);
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let ids = (0..3)
        .map(|index| first.add_host(&format!("host {index}")))
        .collect();
    first.sync().await;
    let second = device("second", fake, url);
    second.login(&email, PASSWORD, None).await.unwrap();
    (first, second, ids)
}

#[tokio::test]
async fn an_item_that_is_not_base64_is_refused_alone() {
    let (fake, url) = server();
    let (first, second, ids) = three_items_and_a_new_device(&fake, &url).await;
    let vault = first.vault();
    fake.tamper_item(&vault, &ids[1], false, BAD_BASE64);

    let report = second.sync().await;
    assert_eq!(report.pulled, 2);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].item_id, ids[1]);
    assert_eq!(report.refused[0].reason, RefusalReason::Tampered);
    assert_eq!(second.label(&ids[0]).unwrap(), "host 0");
    assert_eq!(second.label(&ids[2]).unwrap(), "host 2");
    assert_eq!(second.label(&ids[1]), None);

    // The cursor went past it, so this settles.
    let again = second.sync().await;
    assert_eq!((again.pulled, again.refused.len()), (0, 0));
}

#[tokio::test]
async fn a_row_with_a_bad_id_costs_only_that_row() {
    let (fake, url) = server();
    let (first, second, ids) = three_items_and_a_new_device(&fake, &url).await;
    fake.add_raw_row(
        &first.vault(),
        json!({ "id": "not-a-uuid", "rev": 1, "seq": 2, "payload": "" }),
    );

    let report = second.sync().await;
    assert_eq!(report.pulled, 3);
    assert_eq!(report.unreadable_rows, 1);
    assert_eq!(second.label(&ids[2]).unwrap(), "host 2");
}

#[tokio::test]
async fn a_row_with_a_good_id_and_a_bad_field_is_refused_by_id() {
    let (fake, url) = server();
    let (first, second, _) = three_items_and_a_new_device(&fake, &url).await;
    let bad = Uuid::from_u128(77);
    fake.add_raw_row(
        &first.vault(),
        json!({ "id": bad, "rev": "one", "seq": 2, "payload": "" }),
    );

    let report = second.sync().await;
    assert_eq!(report.pulled, 3);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].item_id, bad);
}

#[tokio::test]
async fn a_bad_timestamp_or_flag_does_not_cost_the_item() {
    let (fake, url) = server();
    let (first, second, ids) = three_items_and_a_new_device(&fake, &url).await;
    let vault = first.vault();
    let payload = b64::encode(
        &first
            .store()
            .record(&vault, &ids[0])
            .unwrap()
            .unwrap()
            .payload,
    );
    let extra = Uuid::from_u128(78);
    fake.add_raw_row(
        &vault,
        json!({
            "id": extra, "rev": 1, "seq": 9, "deleted": "maybe", "updated_at": 12, "payload": payload,
        }),
    );
    let report = second.sync().await;
    // It opens under no ID but its own, so it is refused for that and not for the fields.
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].item_id, extra);
    assert_eq!(report.pulled, 3);
}

#[tokio::test]
async fn a_conflict_answer_that_is_not_base64_is_refused_alone() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let vault = first.vault();
    first.add_host("one");
    first.add_host("two");
    fake.mangle_next_batch(|body| {
        let id = body["results"][0]["id"].clone();
        body["results"][0] = json!({
            "id": id, "status": "conflict",
            "current": { "id": id, "rev": 5, "seq": 5, "payload": BAD_BASE64 },
        });
    });

    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].reason, RefusalReason::Tampered);
    assert_eq!(first.store().pending(&vault).unwrap().len(), 1);
}

#[tokio::test]
async fn a_conflict_answer_with_a_bad_id_is_refused_alone() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    first.add_host("one");
    first.add_host("two");
    fake.mangle_next_batch(|body| {
        let id = body["results"][0]["id"].clone();
        body["results"][0] = json!({
            "id": id, "status": "conflict",
            "current": { "id": "not-a-uuid", "rev": 5, "seq": 5, "payload": "" },
        });
    });

    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert_eq!(report.refused.len(), 1);
}

#[tokio::test]
async fn a_batch_row_that_is_broken_costs_only_that_item() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let vault = first.vault();
    let ids: Vec<Uuid> = (0..3)
        .map(|index| first.add_host(&format!("host {index}")))
        .collect();
    fake.mangle_next_batch(|body| body["results"][1] = json!({ "id": 7, "status": "what" }));

    let report = first.sync().await;
    assert_eq!(report.pushed, 2);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(first.store().pending(&vault).unwrap().len(), 1);
    assert!(ids.contains(&report.refused[0].item_id));
}

#[tokio::test]
async fn an_ok_without_a_revision_costs_only_that_item() {
    let (fake, url) = server();
    let (first, _second) = pair(&fake, &url).await;
    let vault = first.vault();
    first.add_host("one");
    first.add_host("two");
    fake.mangle_next_batch(|body| {
        body["results"][0].as_object_mut().unwrap().remove("rev");
    });

    let report = first.sync().await;
    assert_eq!(report.pushed, 1);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(first.store().pending(&vault).unwrap().len(), 1);
}

#[tokio::test]
async fn a_bad_vault_row_leaves_the_others_alone() {
    let (fake, url) = server();
    let (first, second, ids) = three_items_and_a_new_device(&fake, &url).await;
    fake.add_raw_vault_row(json!({
        "id": Uuid::from_u128(5), "role": "owner", "wrapped_vault_key": BAD_BASE64,
        "wrapped_meta": "", "latest_seq": 0,
    }));
    fake.add_raw_vault_row(json!({ "id": "not-a-uuid" }));
    fake.add_raw_vault_row(json!({
        "id": Uuid::from_u128(6), "role": "owner", "wrapped_vault_key": "AAAA",
        "wrapped_meta": "", "latest_seq": 0,
    }));

    let report = second.sync().await;
    assert_eq!(report.vaults_refused, 3);
    assert_eq!(report.pulled, 3);
    assert_eq!(second.vault(), first.vault());
    assert_eq!(second.label(&ids[0]).unwrap(), "host 0");
}

/// Making a fresh vault here would hide the one that could not be read.
#[tokio::test]
async fn an_unreadable_vault_list_does_not_start_a_new_vault() {
    let (fake, url) = server();
    let email = unique_email();
    let first = device("first", &fake, &url);
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    fake.add_raw_vault_row(json!({ "id": "not-a-uuid" }));
    let second = device("second", &fake, &url);
    second.login(&email, PASSWORD, None).await.unwrap();

    let report = second.sync().await;
    assert_eq!(report.vaults_refused, 1);
    assert!(second.store().vaults().unwrap().is_empty());
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.method == "POST" && request.path == "/v1/vaults")
    );
}
