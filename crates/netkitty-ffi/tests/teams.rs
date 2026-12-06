//! Teams, shared hosts and multiplayer through the surface Swift sees, against a real
//! `netkitty-server`. Needs `NETKITTY_TEST_SERVER_URL` (open registration, verification off,
//! rate limits off); without it, it prints a visible skip message.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netkitty_ffi::*;

const PASSWORD: &str = "correct horse battery staple";

#[derive(Default)]
struct MemorySecrets(Mutex<HashMap<String, Vec<u8>>>);

impl SecretStore for MemorySecrets {
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.0.lock().unwrap().get(&key).cloned())
    }
    fn set(&self, key: String, value: Vec<u8>) -> Result<(), CoreError> {
        self.0.lock().unwrap().insert(key, value);
        Ok(())
    }
    fn delete(&self, key: String) -> Result<(), CoreError> {
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

struct App {
    core: Arc<NetKittyCore>,
    email: String,
    _dir: tempfile::TempDir,
}

async fn app(url: &str, name: &str) -> App {
    let dir = tempfile::tempdir().unwrap();
    let core = NetKittyCore::new(
        dir.path().join("vault.db").to_str().unwrap().to_owned(),
        name.to_owned(),
        ClientPlatform::Macos,
        Arc::new(MemorySecrets::default()),
        Some(url.to_owned()),
        true,
    )
    .unwrap();
    let email = format!("{}@example.com", netkitty_crypto::random_uuid().unwrap());
    let pending = core
        .prepare_registration(
            email.clone(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
    core.complete_registration(pending).await.unwrap();
    core.sync_now().await.unwrap();
    App {
        core,
        email,
        _dir: dir,
    }
}

fn host(label: &str) -> HostRecord {
    HostRecord {
        id: None,
        read_only: false,
        label: label.to_owned(),
        address: "192.0.2.20".to_owned(),
        port: 22,
        group_id: None,
        identity_id: None,
        tags: vec![],
        notes: None,
        keepalive_secs: None,
        jump_host_ids: vec![],
        agent_forwarding: false,
        startup_snippet_id: None,
        env: vec![],
        charset: None,
        backspace: None,
        proxy: None,
        protocol: None,
        telnet_port: None,
        mosh_server: None,
        extra_json: "{}".to_owned(),
    }
}

#[derive(Default)]
struct Watcher {
    output: Mutex<Vec<u8>>,
    input: Mutex<Vec<(String, Vec<u8>)>>,
    people: Mutex<Vec<ParticipantRecord>>,
    ended: Mutex<Option<String>>,
}

impl MultiplayerDelegate for Watcher {
    fn on_ready(&self, _participant_id: String, _can_type: bool) {}
    fn on_output(&self, bytes: Vec<u8>) {
        self.output.lock().unwrap().extend(bytes);
    }
    fn on_resize(&self, _cols: u16, _rows: u16) {}
    fn on_input(&self, participant_id: String, bytes: Vec<u8>) {
        self.input.lock().unwrap().push((participant_id, bytes));
    }
    fn on_presence(&self, participants: Vec<ParticipantRecord>) {
        *self.people.lock().unwrap() = participants;
    }
    fn on_ended(&self, reason: String) {
        *self.ended.lock().unwrap() = Some(reason);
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
async fn teams_through_the_surface() {
    let Ok(url) = std::env::var("NETKITTY_TEST_SERVER_URL") else {
        let _ = writeln!(
            std::io::stderr(),
            "\nSKIPPED teams: NETKITTY_TEST_SERVER_URL is not set, so no real server was tested.\n"
        );
        return;
    };
    let alice = app(&url, "alice").await;
    let bob = app(&url, "bob").await;

    let team = alice.core.create_team("Ops".into()).await.unwrap();
    assert_eq!(team.role, TeamRoleKind::Owner);
    assert!(
        alice
            .core
            .invite_to_team(team.id.clone(), bob.email.clone(), TeamRoleKind::Owner)
            .await
            .is_err()
    );
    let link = alice
        .core
        .invite_to_team(team.id.clone(), bob.email.clone(), TeamRoleKind::Member)
        .await
        .unwrap();
    assert_eq!(bob.core.accept_team_invite(link).await.unwrap(), team.id);
    assert_eq!(alice.core.sync_teams().await.unwrap().confirmed, 1);
    bob.core.sync_now().await.unwrap();

    let vaults = bob.core.list_vaults().unwrap();
    assert_eq!(vaults.len(), 2);
    let shared_vault = vaults
        .iter()
        .find(|vault| vault.id == team.vault_id)
        .unwrap();
    assert_eq!(shared_vault.name.as_deref(), Some("Ops"));
    assert!(shared_vault.writable && !shared_vault.is_default);
    let members = bob.core.list_team_members(team.id.clone()).await.unwrap();
    assert!(members.iter().all(|member| member.verified));

    // Share a host; it lands in the team vault on Bob's side.
    let personal = alice.core.save_host(host("db")).unwrap();
    let shared = alice
        .core
        .share_host(personal.clone(), team.id.clone(), false)
        .await
        .unwrap();
    alice.core.sync_now().await.unwrap();
    bob.core.sync_now().await.unwrap();
    let hosts = bob.core.list_hosts().unwrap();
    let copy = hosts
        .iter()
        .find(|h| h.id.as_deref() == Some(&shared.host_id))
        .unwrap();
    assert_eq!(copy.label, "db");
    assert_eq!(
        bob.core
            .item_vault(shared.host_id.clone())
            .unwrap()
            .as_deref(),
        Some(team.vault_id.as_str())
    );
    let original = alice
        .core
        .list_hosts()
        .unwrap()
        .into_iter()
        .find(|h| h.id.as_deref() == Some(&personal))
        .unwrap();
    assert!(original.extra_json.contains("shared_copies"));

    // Bob picks the team vault for new items.
    bob.core
        .set_default_vault(Some(team.vault_id.clone()))
        .unwrap();
    let made = bob.core.save_host(host("cache")).unwrap();
    assert_eq!(
        bob.core.item_vault(made.clone()).unwrap().as_deref(),
        Some(team.vault_id.as_str())
    );
    bob.core.sync_now().await.unwrap();
    alice.core.sync_now().await.unwrap();
    assert!(
        alice
            .core
            .list_hosts()
            .unwrap()
            .iter()
            .any(|h| h.id.as_deref() == Some(&made))
    );

    // Read-only: the local store refuses writes once the role reaches this device.
    let bob_id = members
        .iter()
        .find(|member| member.email == bob.email)
        .unwrap()
        .account_id
        .clone();
    alice
        .core
        .set_team_role(team.id.clone(), bob_id.clone(), TeamRoleKind::ReadOnly)
        .await
        .unwrap();
    bob.core.sync_now().await.unwrap();
    let mut edit = copy.clone();
    edit.label = "renamed".into();
    assert!(matches!(bob.core.save_host(edit), Err(CoreError::ReadOnly)));
    assert!(matches!(
        bob.core.set_default_vault(Some(team.vault_id.clone())),
        Err(CoreError::ReadOnly)
    ));
    let fresh = bob.core.save_host(host("personal again")).unwrap();
    assert_ne!(
        bob.core.item_vault(fresh).unwrap().as_deref(),
        Some(team.vault_id.as_str()),
        "a read-only vault is no longer where new items go"
    );
    alice
        .core
        .set_team_role(team.id.clone(), bob_id.clone(), TeamRoleKind::Member)
        .await
        .unwrap();
    bob.core.sync_now().await.unwrap();

    // Multiplayer through the delegates.
    let host_side = Arc::new(Watcher::default());
    let session = alice
        .core
        .start_multiplayer(
            TerminalShareOptions {
                expires_in_secs: 300,
                allow_link: false,
                grants: vec![TerminalShareGrant {
                    account_id: bob_id.clone(),
                    can_type: true,
                }],
            },
            host_side.clone(),
        )
        .await
        .unwrap();
    assert!(session.link().is_none());
    let offered = bob.core.list_terminal_shares().await.unwrap();
    assert_eq!(offered[0].id, session.share_id());
    let viewer_side = Arc::new(Watcher::default());
    let viewer = bob
        .core
        .join_multiplayer_share(session.share_id(), viewer_side.clone())
        .await
        .unwrap();
    wait_until("both in the session", || {
        host_side.people.lock().unwrap().len() == 2
    })
    .await;
    session.send_output(b"$ ".to_vec());
    wait_until("output at Bob", || {
        viewer_side.output.lock().unwrap().as_slice() == b"$ "
    })
    .await;
    viewer.send_input(b"whoami\r".to_vec());
    wait_until("input at Alice", || {
        !host_side.input.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(host_side.input.lock().unwrap()[0].1, b"whoami\r");
    session.stop();
    wait_until("the viewer told", || {
        viewer_side.ended.lock().unwrap().is_some()
    })
    .await;

    // Removing Bob rotates the key; his device forgets the vault.
    let epoch = alice
        .core
        .remove_team_member(team.id.clone(), bob_id)
        .await
        .unwrap();
    assert_eq!(epoch, 2);
    let summary = bob.core.sync_teams().await.unwrap();
    assert_eq!(summary.removed_vaults, 1);
    assert_eq!(bob.core.list_vaults().unwrap().len(), 1);
    assert!(
        bob.core
            .list_hosts()
            .unwrap()
            .iter()
            .all(|h| h.id.as_deref() != Some(&made))
    );
    alice.core.sync_now().await.unwrap();
    assert!(
        alice
            .core
            .list_hosts()
            .unwrap()
            .iter()
            .any(|h| h.id.as_deref() == Some(&made))
    );
    assert!(bob.core.list_teams().await.unwrap().is_empty());
}
