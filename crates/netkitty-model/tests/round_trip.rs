use netkitty_crypto::{CryptoError, VaultKey};
use netkitty_model::{
    Backspace, CURRENT_SCHEMA, FlowControl, Group, Hlc, Host, Identity, Item, ItemData,
    KNOWN_KINDS, KnownHost, ModelError, Parity, PortForward, Protocol, ProxyKind, Serial, SshKey,
    VaultMeta, Visibility, is_valid_env_name, open_item, seal_item,
};
use serde_json::{Value, json};
use uuid::Uuid;

const REF: &str = "11111111-2222-4333-8444-555555555555";

fn hlc() -> Value {
    json!({ "wall_ms": 1793620800000u64, "counter": 3, "device": REF })
}

fn wrap(kind: &str, data: Value) -> Value {
    json!({ "schema": 1, "kind": kind, "hlc": hlc(), "deleted": false, "data": data })
}

fn parse(value: &Value) -> Item {
    Item::decode(value.to_string().as_bytes()).unwrap()
}

fn reencode(item: &Item) -> Value {
    serde_json::from_slice(&item.encode().unwrap()).unwrap()
}

/// One fully populated document per kind, matching vault-schema.md.
fn samples() -> Vec<(&'static str, Value)> {
    vec![
        (
            "group",
            json!({ "name": "Prod", "parent_id": REF, "default_identity_id": REF }),
        ),
        (
            "host",
            json!({
                "label": "web", "address": "192.0.2.1", "port": 2222, "group_id": REF,
                "identity_id": REF, "tags": ["a", "b"], "notes": "n", "keepalive_secs": 30,
                "jump_host_ids": [REF], "agent_forwarding": true, "startup_snippet_id": REF,
                "env": [{ "name": "LANG", "value": "ru_RU.KOI8-R" }, { "name": "TZ", "value": "UTC" }],
                "charset": "KOI8-R", "backspace": "ctrl_h",
                "proxy": {
                    "kind": "socks5", "host": "proxy.example", "port": 1080,
                    "username": "u", "password": "proxy-secret",
                },
                "protocol": "telnet", "telnet_port": 2323,
                "mosh_server": "/usr/local/bin/mosh-server",
            }),
        ),
        (
            "identity",
            json!({ "label": "me", "username": "root", "password": "pw", "ssh_key_id": REF }),
        ),
        (
            "ssh_key",
            json!({
                "label": "k", "algorithm": "ed25519",
                "public_openssh": "ssh-ed25519 AAAA", "private_openssh": "-----BEGIN-----",
                "passphrase": "p", "fingerprint_sha256": "SHA256:abc",
                "certificate_openssh": "ssh-ed25519-cert-v01@openssh.com AAAA",
            }),
        ),
        (
            "known_host",
            json!({
                "host": "h", "port": 22, "algorithm": "ssh-ed25519", "public_key": "AAAA",
                "fingerprint_sha256": "SHA256:abc", "first_seen_at": "2026-11-02T12:00:00Z",
            }),
        ),
        (
            "snippet",
            json!({
                "label": "s", "script": "uptime", "tags": ["ops"], "target_host_ids": [REF],
            }),
        ),
        (
            "port_forward",
            json!({
                "label": "db", "host_id": REF, "kind": "local", "bind_address": "127.0.0.1",
                "bind_port": 5433, "dest_address": "db", "dest_port": 5432,
            }),
        ),
        (
            "serial",
            json!({
                "label": "console", "path": "/dev/cu.usbserial-1410", "baud_rate": 115200,
                "data_bits": 7, "parity": "even", "stop_bits": 2, "flow_control": "hardware",
                "local_echo": true, "group_id": REF, "tags": ["lab"], "notes": "n",
                "charset": "UTF-8", "backspace": "ctrl_h",
            }),
        ),
    ]
}

#[test]
fn samples_cover_every_known_kind() {
    let kinds: Vec<_> = samples().iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, KNOWN_KINDS);
}

#[test]
fn every_kind_round_trips_through_its_typed_view() {
    for (kind, data) in samples() {
        let document = wrap(kind, data.clone());
        let item = parse(&document);
        assert_eq!(reencode(&item), document, "lossless form of {kind}");
        let typed = item.typed().unwrap().unwrap();
        assert_eq!(typed.kind(), kind);
        assert_eq!(typed.to_value().unwrap(), data, "typed form of {kind}");
    }
}

#[test]
fn unknown_fields_survive_at_every_level_of_every_kind() {
    for (kind, mut data) in samples() {
        data["future_field"] = json!({ "nested": [1, 2.5, "three", null], "big": u64::MAX });
        let mut document = wrap(kind, data);
        document["future_top_level"] = json!("keep me");
        document["hlc"]["future_hlc"] = json!(true);

        let item = parse(&document);
        assert_eq!(reencode(&item), document, "untouched {kind}");

        // Edit through the typed view: unknown fields must still be written back.
        let typed = item.typed().unwrap().unwrap();
        let edited = item.with_data(&typed, Hlc::new(1, 0, "d")).unwrap();
        let mut expected = document.clone();
        expected["hlc"] = json!({ "wall_ms": 1, "counter": 0, "device": "d" });
        assert_eq!(reencode(&edited), expected, "edited {kind}");
    }
}

#[test]
fn unknown_kinds_are_preserved_but_hidden() {
    let document = wrap("teleporter", json!({ "destination": "mars" }));
    let item = parse(&document);
    assert_eq!(item.visibility(), Visibility::Hidden);
    assert!(item.typed().unwrap().is_none());
    assert_eq!(reencode(&item), document);
}

#[test]
fn higher_schema_is_preserved_and_read_only() {
    let mut document = wrap("host", json!({ "label": "x", "address": "y", "new": 1 }));
    document["schema"] = json!(CURRENT_SCHEMA + 1);
    let item = parse(&document);
    assert_eq!(item.visibility(), Visibility::ReadOnly);
    assert_eq!(reencode(&item), document);
    let typed = item.typed().unwrap().unwrap();
    let later = Hlc::new(u64::MAX, 0, "d");
    assert_eq!(
        item.with_data(&typed, later.clone()),
        Err(ModelError::ReadOnly)
    );
    assert_eq!(item.tombstone(later), Err(ModelError::ReadOnly));
}

#[test]
fn higher_schema_with_a_changed_shape_is_still_preserved() {
    let mut document = wrap("host", json!({ "addresses": ["a", "b"] }));
    document["schema"] = json!(CURRENT_SCHEMA + 1);
    let item = parse(&document);
    assert_eq!(item.visibility(), Visibility::ReadOnly);
    assert!(item.typed().is_err());
    assert_eq!(reencode(&item), document);
}

#[test]
fn optional_fields_may_be_absent_or_null() {
    let absent = parse(&wrap("host", json!({ "label": "x", "address": "y" })));
    let null = parse(&wrap(
        "host",
        json!({
            "label": "x", "address": "y", "group_id": null, "identity_id": null,
            "notes": null, "keepalive_secs": null, "startup_snippet_id": null,
        }),
    ));
    let (Some(ItemData::Host(absent)), Some(ItemData::Host(null))) =
        (absent.typed().unwrap(), null.typed().unwrap())
    else {
        panic!("expected hosts");
    };
    assert!(absent == null);
    assert_eq!(absent.port, 22, "default port");
    assert!(!absent.agent_forwarding, "default agent forwarding");
    assert!(absent.tags.is_empty() && absent.jump_host_ids.is_empty());
    assert!(absent.env.is_empty() && absent.charset.is_none());
    assert_eq!(absent.backspace_mode(), Some(Backspace::Del));
}

#[test]
fn a_host_from_before_env_charset_and_backspace_saves_unchanged() {
    let document = wrap(
        "host",
        json!({
            "label": "x", "address": "y", "port": 22, "tags": [], "jump_host_ids": [],
            "agent_forwarding": false,
        }),
    );
    let item = parse(&document);
    let typed = item.typed().unwrap().unwrap();
    let saved = item.with_data(&typed, item.hlc.clone()).unwrap();
    assert_eq!(reencode(&saved), document);
}

#[test]
fn proxy_kinds_and_unknown_fields_inside_the_proxy() {
    let document = wrap(
        "host",
        json!({
            "label": "x", "address": "y", "port": 22, "tags": [], "jump_host_ids": [],
            "agent_forwarding": false,
            "proxy": { "kind": "socks6", "host": "p", "port": 1, "future": [1, 2] },
        }),
    );
    let item = parse(&document);
    let Some(ItemData::Host(host)) = item.typed().unwrap() else {
        panic!("expected a host");
    };
    let proxy = host.proxy.as_ref().unwrap();
    assert_eq!(proxy.proxy_kind(), None, "a kind from a newer version");
    assert!(proxy.username.is_none() && proxy.password.is_none());
    let saved = item
        .with_data(&ItemData::Host(host), item.hlc.clone())
        .unwrap();
    assert_eq!(reencode(&saved), document);
    assert_eq!(ProxyKind::parse("http"), Some(ProxyKind::Http));
    assert_eq!(ProxyKind::Socks5.as_str(), "socks5");
}

#[test]
fn env_names_follow_the_shell_rule() {
    for good in ["LANG", "_", "_x1", "LC_ALL", "a"] {
        assert!(is_valid_env_name(good), "{good}");
    }
    for bad in ["", "1A", "A-B", "A B", "A=B", "$A", "Ä", "A;rm"] {
        assert!(!is_valid_env_name(bad), "{bad}");
    }
}

#[test]
fn protocols_default_to_ssh_and_keep_unknown_ones() {
    let mut host = Host::new("x", "y");
    assert_eq!(host.protocol_kind(), Some(Protocol::Ssh));
    assert_eq!(host.telnet_port(), 23);
    host.telnet_port = Some(2323);
    assert_eq!(host.telnet_port(), 2323);
    for protocol in [Protocol::Ssh, Protocol::Telnet, Protocol::Mosh] {
        host.protocol = Some(protocol.as_str().to_owned());
        assert_eq!(host.protocol_kind(), Some(protocol));
    }
    let document = wrap(
        "host",
        json!({
            "label": "x", "address": "y", "port": 22, "tags": [], "jump_host_ids": [],
            "agent_forwarding": false, "protocol": "rlogin",
        }),
    );
    let item = parse(&document);
    let Some(ItemData::Host(host)) = item.typed().unwrap() else {
        panic!("expected a host");
    };
    assert_eq!(
        host.protocol_kind(),
        None,
        "a protocol from a newer version"
    );
    let saved = item
        .with_data(&ItemData::Host(host), item.hlc.clone())
        .unwrap();
    assert_eq!(reencode(&saved), document);
}

#[test]
fn a_serial_connection_has_9600_8n1_by_default_and_keeps_unknown_settings() {
    let document = wrap(
        "serial",
        json!({ "label": "x", "path": "/dev/ttyUSB0", "parity": "mark", "flow_control": "dtr" }),
    );
    let item = parse(&document);
    let Some(ItemData::Serial(serial)) = item.typed().unwrap() else {
        panic!("expected a serial connection");
    };
    assert_eq!(
        (serial.baud_rate, serial.data_bits, serial.stop_bits),
        (9600, 8, 1)
    );
    assert_eq!(serial.parity_kind(), None);
    assert_eq!(serial.flow_control_kind(), None);
    assert!(!serial.local_echo);
    let fresh = Serial::new("y", "/dev/cu.x");
    assert_eq!(fresh.parity_kind(), Some(Parity::None));
    assert_eq!(fresh.flow_control_kind(), Some(FlowControl::None));
    assert_eq!(FlowControl::parse("software"), Some(FlowControl::Software));
    assert_eq!(Parity::Odd.as_str(), "odd");
}

#[test]
fn backspace_modes_and_unknown_ones() {
    let mut host = Host::new("x", "y");
    host.backspace = Some("ctrl_h".to_owned());
    assert_eq!(host.backspace_mode(), Some(Backspace::CtrlH));
    assert_eq!(Backspace::CtrlH.byte(), 0x08);
    assert_eq!(Backspace::Del.byte(), 0x7f);
    assert_eq!(
        Backspace::parse(Backspace::Del.as_str()),
        Some(Backspace::Del)
    );
    host.backspace = Some("meta".to_owned());
    assert_eq!(host.backspace_mode(), None);
}

/// A snippet stored before `target_host_ids` existed, byte for byte as an older client
/// wrote it.
#[test]
fn a_snippet_from_before_targets_loads_and_saves_unchanged() {
    let stored = include_str!("fixtures/snippet_before_targets.json").trim_end();
    let item = Item::decode(stored.as_bytes()).unwrap();
    let Some(ItemData::Snippet(snippet)) = item.typed().unwrap() else {
        panic!("expected a snippet");
    };
    assert_eq!(snippet.label, "Disk usage");
    assert_eq!(snippet.tags, ["ops", "daily"]);
    assert!(snippet.target_host_ids.is_empty());
    assert_eq!(item.encode().unwrap().as_slice(), stored.as_bytes());

    // Saving it through the typed view writes no empty list either.
    let edited = item
        .with_data(&ItemData::Snippet(snippet.clone()), item.hlc.clone())
        .unwrap();
    assert_eq!(edited.encode().unwrap().as_slice(), stored.as_bytes());

    // Targets are kept in order once set.
    let mut targeted = snippet;
    targeted.target_host_ids = vec![Uuid::from_u128(2), Uuid::from_u128(1)];
    let saved = item
        .with_data(&ItemData::Snippet(targeted), item.hlc.clone())
        .unwrap();
    assert_eq!(
        reencode(&saved)["data"]["target_host_ids"],
        json!([Uuid::from_u128(2), Uuid::from_u128(1)])
    );
}

#[test]
fn port_forward_bind_address_defaults_to_loopback() {
    let item = parse(&wrap(
        "port_forward",
        json!({ "label": "s", "host_id": REF, "kind": "dynamic", "bind_port": 1080 }),
    ));
    let Some(ItemData::PortForward(forward)) = item.typed().unwrap() else {
        panic!("expected a forward");
    };
    assert_eq!(forward.bind_address, "127.0.0.1");
    assert_eq!(
        forward.forward_kind(),
        Some(netkitty_model::ForwardKind::Dynamic)
    );
    let future = PortForward {
        kind: "quantum".to_owned(),
        ..forward.clone()
    };
    assert_eq!(future.forward_kind(), None);
}

#[test]
fn deletion_keeps_kind_and_hlc_and_clears_data() {
    let mut document = wrap(
        "identity",
        json!({ "label": "me", "username": "root", "password": "pw" }),
    );
    document["future_top_level"] = json!(1);
    let item = parse(&document);
    let tombstone = item.tombstone(Hlc::new(9, 0, "d")).unwrap();
    assert_eq!(
        reencode(&tombstone),
        json!({
            "schema": 1, "kind": "identity",
            "hlc": { "wall_ms": 9, "counter": 0, "device": "d" },
            "deleted": true, "data": {}, "future_top_level": 1,
        })
    );
    assert_eq!(tombstone.visibility(), Visibility::Deleted);
    assert!(tombstone.typed().unwrap().is_none());
}

#[test]
fn deleted_unknown_kind_stays_hidden() {
    let mut document = wrap("teleporter", json!({}));
    document["deleted"] = json!(true);
    assert_eq!(parse(&document).visibility(), Visibility::Hidden);
}

#[test]
fn debug_output_never_contains_item_contents() {
    let secret = "hunter2-do-not-log";
    let identity = Identity {
        label: secret.to_owned(),
        username: secret.to_owned(),
        password: Some(secret.to_owned()),
        ssh_key_id: None,
        extra: Default::default(),
    };
    let data = ItemData::Identity(identity);
    let item = Item::new(&data, Hlc::new(1, 0, "d")).unwrap();
    assert!(!format!("{data:?}").contains(secret));
    assert!(!format!("{item:?}").contains(secret));
    let mut host = Host::new(secret, secret);
    host.proxy = Some(Box::new(netkitty_model::HostProxy {
        kind: "http".to_owned(),
        host: secret.to_owned(),
        port: 1,
        username: Some(secret.to_owned()),
        password: Some(secret.to_owned()),
        extra: Default::default(),
    }));
    assert!(!format!("{host:?}").contains(secret));
    assert!(!format!("{:?}", host.proxy).contains(secret));
}

#[test]
fn parse_errors_never_quote_item_contents() {
    let secret = "hunter2-do-not-log";
    let bad = parse(&wrap(
        "host",
        json!({ "label": "x", "address": "y", "port": secret }),
    ));
    let error = bad.typed().unwrap_err();
    assert!(!error.to_string().contains(secret));
    assert!(!format!("{error:?}").contains(secret));
}

#[test]
fn sealed_items_round_trip_and_are_bound_to_their_id() {
    let key = VaultKey::generate().unwrap();
    let vault = Uuid::from_u128(1);
    let id = Uuid::from_u128(2);
    let item = Item::new(
        &ItemData::Host(Host::new("web", "192.0.2.1")),
        Hlc::new(1, 0, "d"),
    )
    .unwrap();
    let sealed = seal_item(&key, &vault, &id, &item).unwrap();
    assert_eq!(open_item(&key, &vault, &id, &sealed).unwrap(), item);
    assert_eq!(
        open_item(&key, &vault, &Uuid::from_u128(3), &sealed),
        Err(ModelError::Crypto(CryptoError::Decrypt))
    );
}

#[test]
fn ciphertext_length_does_not_reveal_the_kind_of_small_items() {
    let key = VaultKey::generate().unwrap();
    let vault = Uuid::from_u128(1);
    let lengths: std::collections::HashSet<usize> = samples()
        .into_iter()
        .map(|(kind, data)| {
            let item = parse(&wrap(kind, data));
            seal_item(&key, &vault, &Uuid::from_u128(2), &item)
                .unwrap()
                .len()
        })
        .collect();
    assert!(lengths.iter().all(|len| (len - 41).is_multiple_of(256)));
}

#[test]
fn vault_meta_round_trip_preserves_unknown_fields() {
    let json = r#"{"schema":1,"name":"Personal","colour":"teal"}"#;
    let meta = VaultMeta::decode(json.as_bytes()).unwrap();
    assert_eq!(meta.name, "Personal");
    assert_eq!(meta.encode().unwrap().as_slice(), json.as_bytes());
    assert_eq!(
        VaultMeta::personal().encode().unwrap().as_slice(),
        br#"{"schema":1,"name":"Personal"}"#
    );
}

/// The kinds a server could otherwise tell apart by size, with the largest common key.
#[test]
fn ciphertext_length_does_not_show_the_kind() {
    let key = VaultKey::generate().unwrap();
    let hlc = || Hlc::new(1_793_620_800_000, 0, "018f2c4e-7b1a-4c3d-9e2f-0123456789ab");
    let sealed_len = |data: &ItemData| {
        let item = Item::new(data, hlc()).unwrap();
        seal_item(&key, &Uuid::from_u128(1), &Uuid::from_u128(2), &item)
            .unwrap()
            .len()
    };
    let rsa_4096 = ItemData::SshKey(SshKey {
        label: "work laptop".to_owned(),
        algorithm: "rsa".to_owned(),
        public_openssh: "A".repeat(780),
        private_openssh: format!("{}\n", "B".repeat(70)).repeat(50),
        passphrase: Some("a passphrase of a reasonable length".to_owned()),
        fingerprint_sha256: format!("SHA256:{}", "C".repeat(43)),
        certificate_openssh: None,
        extra: Default::default(),
    });
    let kinds = [
        ItemData::Host(Host::new("web", "web.example.com")),
        ItemData::Group(Group {
            name: "production".to_owned(),
            parent_id: None,
            default_identity_id: None,
            extra: Default::default(),
        }),
        ItemData::KnownHost(KnownHost {
            host: "web.example.com".to_owned(),
            port: 22,
            algorithm: "ssh-ed25519".to_owned(),
            public_key: "A".repeat(68),
            fingerprint_sha256: format!("SHA256:{}", "B".repeat(43)),
            first_seen_at: "2026-11-02T12:00:00Z".to_owned(),
            extra: Default::default(),
        }),
    ];
    for kind in &kinds {
        assert_eq!(sealed_len(kind), 5929);
    }
    assert_eq!(sealed_len(&rsa_4096), 5929);
}

#[test]
fn a_deletion_seals_small() {
    let key = VaultKey::generate().unwrap();
    let (vault, id) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let data = ItemData::Host(Host::new("web", "web.example.com"));
    let hlc = Hlc::new(1, 0, "device");
    let item = Item::new(&data, hlc.clone()).unwrap();
    let tombstone = item.tombstone(Hlc::new(2, 0, "device")).unwrap();
    let sealed = seal_item(&key, &vault, &id, &tombstone).unwrap();
    assert_eq!(sealed.len(), 297);
    assert!(open_item(&key, &vault, &id, &sealed).unwrap().deleted);
}
