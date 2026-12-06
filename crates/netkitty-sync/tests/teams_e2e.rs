//! Teams, shared hosts and multiplayer sessions against a real `netkitty-server`, with three
//! accounts on their own devices (`docs/teams.md`).
//!
//! It needs `NETKITTY_TEST_SERVER_URL`, with the same settings as the `e2e` suite: open
//! registration, email verification off, rate limits off. Without it, it prints a visible
//! skip message.
//!
//! ```sh
//! NETKITTY_TEST_SERVER_URL=http://127.0.0.1:8080 \
//!   cargo test -p netkitty-sync --all-features --test teams_e2e -- --nocapture
//! ```

mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netkitty_crypto::{AccountKey, InviteSecret, VaultKey};
use netkitty_model::{Host, Identity, ItemData, Visibility};
use netkitty_sync::multiplayer::{
    Command, Participant, SessionListener, SessionRole, ShareLink, ShareOptions, command_channel,
    granted_key, offered_shares, run_session, start_share,
};
use netkitty_sync::native::{ReqwestTransport, TungsteniteTransport};
use netkitty_sync::{
    ApiCode, HttpTransport, SecurityMode, ServerUrl, SyncError, TeamClient, TeamRole,
};
use support::{Device, PASSWORD, unique_email};
use uuid::Uuid;

fn server() -> Option<ServerUrl> {
    let Ok(url) = std::env::var("NETKITTY_TEST_SERVER_URL") else {
        let _ = writeln!(
            std::io::stderr(),
            "\nSKIPPED teams_e2e: NETKITTY_TEST_SERVER_URL is not set, so no real server was tested.\n"
        );
        return None;
    };
    Some(ServerUrl::parse(&url).expect("NETKITTY_TEST_SERVER_URL must be a valid server URL"))
}

struct Person {
    device: Device,
    email: String,
}

impl Person {
    async fn new(url: &ServerUrl, http: &Arc<dyn HttpTransport>, name: &str) -> Self {
        let device = Device::new(name, url, http.clone());
        let email = unique_email();
        device
            .register(&email, PASSWORD, SecurityMode::Password)
            .await;
        device.sync().await;
        Self { device, email }
    }

    fn id(&self) -> Uuid {
        self.device.store().account_id().unwrap().unwrap()
    }

    fn key(&self) -> AccountKey {
        self.device.store().account_key().unwrap()
    }

    /// Team sync, then item sync, as a client does.
    async fn sync(&self) -> netkitty_sync::TeamSyncReport {
        let key = self.key();
        let teams = TeamClient::new(&self.device.api, self.id(), &key);
        let report = teams.sync(&self.device.store).await.unwrap();
        self.device.sync().await;
        report
    }

    fn host_label(&self, vault: &Uuid, id: &Uuid) -> Option<String> {
        let store = self.device.store();
        let session = store.session(vault).ok()?;
        let item = session.get(id)?;
        if item.visibility() != Visibility::Visible {
            return None;
        }
        match item.typed() {
            Ok(Some(ItemData::Host(host))) => Some(host.label.clone()),
            _ => None,
        }
    }

    fn typed(&self, vault: &Uuid, id: &Uuid) -> Option<ItemData> {
        let store = self.device.store();
        let item = store.session(vault).ok()?.get(id)?.clone();
        item.typed().ok().flatten()
    }
}

macro_rules! teams {
    ($person:expr, $key:ident) => {
        TeamClient::new(&$person.device.api, $person.id(), &$key)
    };
}

#[tokio::test]
async fn teams_share_hosts_and_rotate_on_a_real_server() {
    let Some(url) = server() else { return };
    let http: Arc<dyn HttpTransport> = Arc::new(ReqwestTransport::new().unwrap());
    let alice = Person::new(&url, &http, "alice").await;
    let bob = Person::new(&url, &http, "bob").await;
    let carol = Person::new(&url, &http, "carol").await;
    let eve = Person::new(&url, &http, "eve").await;
    let (alice_key, bob_key, carol_key, eve_key) = (alice.key(), bob.key(), carol.key(), eve.key());

    // Alice creates a team and invites Bob as a member and Carol read-only.
    let team = teams!(alice, alice_key).create("Ops").await.unwrap();
    let bob_link = teams!(alice, alice_key)
        .invite(&team.id, &bob.email, TeamRole::Member)
        .await
        .unwrap();
    let carol_link = teams!(alice, alice_key)
        .invite(&team.id, &carol.email, TeamRole::ReadOnly)
        .await
        .unwrap();

    // Eve's link reaches her with the secret changed on the way, as by someone who controls
    // the channel but not the inviter's device: her proof fails, and she never gets the key.
    let eve_link = teams!(alice, alice_key)
        .invite(&team.id, &eve.email, TeamRole::Member)
        .await
        .unwrap();
    let (head, _) = eve_link.rsplit_once('.').unwrap();
    let tampered = format!(
        "{head}.{}",
        InviteSecret::generate().unwrap().to_b64().as_str()
    );
    teams!(eve, eve_key).accept(&tampered).await.unwrap();

    // Someone else's link does not work for Carol.
    let wrong = teams!(carol, carol_key).accept(&bob_link).await;
    assert!(
        matches!(wrong, Err(SyncError::Api(ref e)) if e.code == ApiCode::Forbidden),
        "{wrong:?}"
    );
    assert_eq!(
        teams!(bob, bob_key).accept(&bob_link).await.unwrap(),
        team.id
    );
    assert_eq!(
        teams!(carol, carol_key).accept(&carol_link).await.unwrap(),
        team.id
    );
    let listed = teams!(bob, bob_key).list().await.unwrap();
    assert!(listed[0].pending && listed[0].name.is_none());

    // Alice's sync confirms both after checking their proofs; theirs take the key.
    let report = alice.sync().await;
    assert_eq!(report.confirmed, 2, "{report:?}");
    assert_eq!(report.refused.len(), 1, "Eve's proof fails: {report:?}");
    for person in [&bob, &carol] {
        let report = person.sync().await;
        assert_eq!(report.keys_taken, 1, "{report:?}");
    }
    let listed = teams!(bob, bob_key).list().await.unwrap();
    assert_eq!(listed[0].name.as_deref(), Some("Ops"));
    assert!(!listed[0].pending);
    let members = teams!(alice, alice_key).members(&team.id).await.unwrap();
    assert_eq!(members.len(), 4);
    for member in &members {
        let is_eve = member.email == eve.email;
        assert_eq!(member.verified, !is_eve, "{}", member.email);
        assert_eq!(member.pending, is_eve, "{}", member.email);
    }
    let report = eve.sync().await;
    assert_eq!(report.keys_taken, 0);
    assert!(eve.device.store().session(&team.vault_id).is_err());

    // Alice shares a personal host with its identity, without the password.
    alice.sync().await;
    let personal = alice.device.vault();
    let identity_id = alice
        .device
        .store()
        .insert(
            &personal,
            &ItemData::Identity(Identity {
                label: "ops".into(),
                username: "deploy".into(),
                password: Some("hunter2".into()),
                ssh_key_id: None,
                extra: Default::default(),
            }),
        )
        .unwrap();
    let mut host = Host::new("db-1", "192.0.2.10");
    host.identity_id = Some(identity_id);
    let host_id = alice
        .device
        .store()
        .insert(&personal, &ItemData::Host(host))
        .unwrap();
    let shared = alice
        .device
        .store()
        .share_host(&host_id, &team.vault_id, false)
        .unwrap();
    alice.sync().await;

    bob.sync().await;
    carol.sync().await;
    assert_eq!(
        bob.host_label(&team.vault_id, &shared.host_id).as_deref(),
        Some("db-1")
    );
    assert_eq!(
        carol.host_label(&team.vault_id, &shared.host_id).as_deref(),
        Some("db-1")
    );
    let Some(ItemData::Identity(identity)) =
        bob.typed(&team.vault_id, &shared.identity_id.unwrap())
    else {
        panic!("the identity reached Bob");
    };
    assert_eq!(identity.username, "deploy");
    assert!(identity.password.is_none(), "shared without credentials");
    assert!(
        bob.host_label(&personal, &host_id).is_none(),
        "the personal vault stays private"
    );

    // An edit in the team vault reaches everyone.
    bob.device
        .store()
        .update(
            &team.vault_id,
            &shared.host_id,
            &ItemData::Host(Host::new("db-1 (primary)", "192.0.2.10")),
        )
        .unwrap();
    bob.sync().await;
    alice.sync().await;
    carol.sync().await;
    assert_eq!(
        alice.host_label(&team.vault_id, &shared.host_id).as_deref(),
        Some("db-1 (primary)")
    );
    assert_eq!(
        carol.host_label(&team.vault_id, &shared.host_id).as_deref(),
        Some("db-1 (primary)")
    );

    // Carol is read-only: the server refuses her writes.
    let refused = carol
        .device
        .api
        .push_batch(
            &team.vault_id,
            &[netkitty_sync::BatchItem {
                id: Uuid::from_u128(1),
                base_rev: 0,
                deleted: false,
                payload: vec![1; 64],
            }],
        )
        .await;
    assert!(matches!(refused, Err(SyncError::Api(ref e)) if e.code == ApiCode::Forbidden));

    // Alice removes Bob: the key rotates and every item is sealed again.
    let bob_old_key: VaultKey = bob
        .device
        .store()
        .session(&team.vault_id)
        .unwrap()
        .key()
        .duplicate();
    let epoch = teams!(alice, alice_key)
        .remove_member(&team.id, &bob.id())
        .await
        .unwrap();
    assert_eq!(epoch, 2);
    let report = alice.sync().await;
    assert_eq!(report.rekeyed, 1, "{report:?}");
    let report = carol.sync().await;
    assert_eq!((report.keys_taken, report.rekeyed), (1, 1), "{report:?}");
    assert_eq!(
        carol.host_label(&team.vault_id, &shared.host_id).as_deref(),
        Some("db-1 (primary)")
    );

    let after = alice
        .device
        .api
        .changes(&team.vault_id, 0, None)
        .await
        .unwrap();
    assert!(!after.items.is_empty());
    for item in &after.items {
        assert!(
            bob_old_key
                .open_item(&team.vault_id, &item.id, &item.payload)
                .is_err(),
            "nothing on the server opens under the key Bob held"
        );
    }
    let gone = bob.device.api.changes(&team.vault_id, 0, None).await;
    assert!(matches!(gone, Err(SyncError::Api(ref e)) if e.code == ApiCode::NotFound));
    let report = bob.sync().await;
    assert_eq!(report.removed_vaults, 1, "{report:?}");
    assert!(bob.device.store().session(&team.vault_id).is_err());

    // New data after the rotation reaches Carol, under the new key only.
    let fresh = alice
        .device
        .store()
        .insert(
            &team.vault_id,
            &ItemData::Host(Host::new("db-2", "192.0.2.11")),
        )
        .unwrap();
    alice.sync().await;
    carol.sync().await;
    assert_eq!(
        carol.host_label(&team.vault_id, &fresh).as_deref(),
        Some("db-2")
    );
    let page = alice
        .device
        .api
        .changes(&team.vault_id, 0, None)
        .await
        .unwrap();
    let row = page.items.iter().find(|item| item.id == fresh).unwrap();
    assert!(
        bob_old_key
            .open_item(&team.vault_id, &fresh, &row.payload)
            .is_err()
    );

    // Carol leaves; Alice's next sync rotates again.
    teams!(carol, carol_key).leave(&team.id).await.unwrap();
    let report = alice.sync().await;
    assert_eq!(report.rotated, 1, "{report:?}");
    let listed = teams!(alice, alice_key).list().await.unwrap();
    assert_eq!(listed[0].key_epoch, 3);
    assert!(!listed[0].rotation_due);
    assert_eq!(carol.sync().await.removed_vaults, 1);
    assert_eq!(
        alice.host_label(&team.vault_id, &fresh).as_deref(),
        Some("db-2"),
        "the owner keeps reading after its own rotation"
    );
}

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<String>>,
    people: Mutex<Vec<Participant>>,
    me: Mutex<String>,
}

impl SessionListener for Recorder {
    fn ready(&self, participant_id: &str, can_type: bool) {
        *self.me.lock().unwrap() = participant_id.to_owned();
        self.events
            .lock()
            .unwrap()
            .push(format!("ready:{can_type}"));
    }
    fn output(&self, data: &[u8]) {
        self.events
            .lock()
            .unwrap()
            .push(format!("out:{}", String::from_utf8_lossy(data)));
    }
    fn resized(&self, cols: u16, rows: u16) {
        self.events
            .lock()
            .unwrap()
            .push(format!("size:{cols}x{rows}"));
    }
    fn input(&self, from: &str, data: &[u8]) {
        self.events
            .lock()
            .unwrap()
            .push(format!("in:{from}:{}", String::from_utf8_lossy(data)));
    }
    fn presence(&self, participants: &[Participant]) {
        *self.people.lock().unwrap() = participants.to_vec();
    }
    fn ended(&self, reason: &str) {
        self.events.lock().unwrap().push(format!("ended:{reason}"));
    }
}

impl Recorder {
    fn has(&self, event: &str) -> bool {
        self.events.lock().unwrap().iter().any(|seen| seen == event)
    }

    fn has_ended(&self) -> bool {
        self.events
            .lock()
            .unwrap()
            .iter()
            .any(|seen| seen.starts_with("ended:"))
    }
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn owner_and_viewers_share_a_terminal_through_the_relay() {
    let Some(url) = server() else { return };
    let http: Arc<dyn HttpTransport> = Arc::new(ReqwestTransport::new().unwrap());
    let alice = Person::new(&url, &http, "alice").await;
    let carol = Person::new(&url, &http, "carol").await;
    let dave = Person::new(&url, &http, "dave").await;
    let (alice_key, carol_key) = (alice.key(), carol.key());

    // Carol joins Alice's team, so that Alice can invite her by account.
    let team = teams!(alice, alice_key).create("Ops").await.unwrap();
    let link = teams!(alice, alice_key)
        .invite(&team.id, &carol.email, TeamRole::Member)
        .await
        .unwrap();
    teams!(carol, carol_key).accept(&link).await.unwrap();
    alice.sync().await;
    carol.sync().await;

    let started = start_share(
        &teams!(alice, alice_key),
        &alice.device.api,
        &ShareOptions {
            expires_in_secs: 600,
            allow_link: true,
            grants: vec![(carol.id(), true)],
        },
    )
    .await
    .unwrap();
    let share_link = started.link.clone().unwrap();
    let offered = offered_shares(&carol.device.api).await.unwrap();
    assert_eq!(offered[0].id, started.share_id);
    assert!(offered[0].can_type);

    // The owner.
    let owner_events = Arc::new(Recorder::default());
    let (owner_tx, owner_rx) = command_channel();
    let owner_task = {
        let api = alice.device.api.clone();
        let listener = owner_events.clone();
        let key = started.key.duplicate();
        let share_id = started.share_id;
        tokio::spawn(async move {
            run_session(
                &api,
                &TungsteniteTransport,
                share_id,
                &key,
                None,
                SessionRole::Owner,
                listener,
                owner_rx,
            )
            .await
        })
    };
    wait_until("the owner to connect", || owner_events.has("ready:true")).await;

    // Carol by grant: the key comes sealed to her account.
    let carol_session_key = granted_key(
        &teams!(carol, carol_key),
        &carol.device.api,
        &carol.id(),
        &started.share_id,
    )
    .await
    .unwrap();
    let carol_events = Arc::new(Recorder::default());
    let (carol_tx, carol_rx) = command_channel();
    let carol_task = {
        let api = carol.device.api.clone();
        let listener = carol_events.clone();
        let share_id = started.share_id;
        tokio::spawn(async move {
            run_session(
                &api,
                &TungsteniteTransport,
                share_id,
                &carol_session_key,
                None,
                SessionRole::Viewer,
                listener,
                carol_rx,
            )
            .await
        })
    };

    // Dave by link: signed in, but no team, and no typing.
    let parsed = ShareLink::parse(&share_link).unwrap();
    let dave_events = Arc::new(Recorder::default());
    let (dave_tx, dave_rx) = command_channel();
    let dave_task = {
        let api = dave.device.api.clone();
        let listener = dave_events.clone();
        tokio::spawn(async move {
            run_session(
                &api,
                &TungsteniteTransport,
                parsed.share_id,
                &parsed.key,
                Some(&parsed.join_token),
                SessionRole::Viewer,
                listener,
                dave_rx,
            )
            .await
        })
    };
    wait_until("both viewers", || {
        owner_events.people.lock().unwrap().len() == 3
    })
    .await;
    assert!(carol_events.has("ready:true"));
    assert!(dave_events.has("ready:false"));

    owner_tx
        .unbounded_send(Command::Resize {
            cols: 120,
            rows: 40,
        })
        .unwrap();
    owner_tx
        .unbounded_send(Command::Output(b"hello from alice".to_vec()))
        .unwrap();
    wait_until("output at Carol", || {
        carol_events.has("out:hello from alice")
    })
    .await;
    wait_until("output at Dave", || dave_events.has("out:hello from alice")).await;
    assert!(carol_events.has("size:120x40"));

    let carol_id = carol_events.me.lock().unwrap().clone();
    let dave_id = dave_events.me.lock().unwrap().clone();
    dave_tx
        .unbounded_send(Command::Input(b"rm -rf /\r".to_vec()))
        .unwrap();
    carol_tx
        .unbounded_send(Command::Input(b"uptime\r".to_vec()))
        .unwrap();
    wait_until("Carol's input at the owner", || {
        owner_events.has(&format!("in:{carol_id}:uptime\r"))
    })
    .await;
    assert!(
        !owner_events.has(&format!("in:{dave_id}:rm -rf /\r")),
        "Dave may not type"
    );

    // The owner turns input off: nothing gets through, even from Carol.
    owner_tx.unbounded_send(Command::AllowInput(false)).unwrap();
    carol_tx
        .unbounded_send(Command::Input(b"reboot\r".to_vec()))
        .unwrap();
    owner_tx
        .unbounded_send(Command::Output(b"marker".to_vec()))
        .unwrap();
    wait_until("the marker", || carol_events.has("out:marker")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!owner_events.has(&format!("in:{carol_id}:reboot\r")));

    // Dave leaves; the owner sees him go. Then the owner ends the share.
    dave_tx.unbounded_send(Command::Leave).unwrap();
    dave_task.await.unwrap().unwrap();
    wait_until("Dave gone", || {
        owner_events.people.lock().unwrap().len() == 2
    })
    .await;
    owner_tx.unbounded_send(Command::Leave).unwrap();
    owner_task.await.unwrap().unwrap();
    let reason = carol_task.await.unwrap().unwrap();
    assert!(carol_events.has_ended(), "{reason}");
    assert!(offered_shares(&carol.device.api).await.unwrap().is_empty());
    drop(carol_tx);
}
