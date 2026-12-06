//! The `~/.ssh/config` and `known_hosts` parsers, on fixture files. Nothing reads the
//! real files of whoever runs the tests.

mod support;

use netkitty_model::ForwardKind;
use netkitty_ssh::{ConfigForward, ConfigJump, parse_known_hosts, parse_ssh_config};
use support::fixture;

#[test]
fn ssh_config_hosts_get_the_settings_openssh_would_use() {
    let config = parse_ssh_config(&fixture("ssh_config"));
    let aliases: Vec<&str> = config
        .hosts
        .iter()
        .map(|host| host.alias.as_str())
        .collect();
    assert_eq!(aliases, ["bastion", "web", "web-alias", "db"]);

    let bastion = &config.hosts[0];
    assert_eq!(bastion.address, "bastion.example.com");
    assert_eq!(
        (bastion.port, bastion.user.as_deref()),
        (Some(2222), Some("jump"))
    );
    // Its own key first, then the one from `Host *`.
    assert_eq!(
        bastion.identity_files,
        ["~/.ssh/id_bastion", "~/.ssh/id_ed25519"]
    );
    assert_eq!(bastion.forward_agent, Some(false));
    assert_eq!(bastion.line, 5);

    let web = &config.hosts[1];
    assert_eq!(web.address, "web.internal.example.com");
    assert_eq!(config.hosts[2].address, "web-alias.internal.example.com");
    assert_eq!(web.user.as_deref(), Some("default-user"));
    assert_eq!(
        web.forward_agent,
        Some(true),
        "the first value wins over Host *"
    );
    assert_eq!(
        web.jump_hosts,
        [ConfigJump {
            alias: Some("bastion".to_owned()),
            host: "bastion".to_owned(),
            port: None,
            user: None,
        }]
    );
    assert_eq!(
        web.forwards,
        [
            ConfigForward {
                kind: ForwardKind::Local,
                bind_address: None,
                bind_port: 8080,
                dest_address: Some("localhost".to_owned()),
                dest_port: Some(80),
            },
            ConfigForward {
                kind: ForwardKind::Local,
                bind_address: Some("127.0.0.1".to_owned()),
                bind_port: 5433,
                dest_address: Some("db.internal".to_owned()),
                dest_port: Some(5432),
            },
            ConfigForward {
                kind: ForwardKind::Remote,
                bind_address: None,
                bind_port: 9000,
                dest_address: Some("127.0.0.1".to_owned()),
                dest_port: Some(3000),
            },
            ConfigForward {
                kind: ForwardKind::Dynamic,
                bind_address: None,
                bind_port: 1080,
                dest_address: None,
                dest_port: None,
            },
        ]
    );
    assert_eq!(
        web.env,
        [
            ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
            ("TZ".to_owned(), "UTC".to_owned())
        ]
    );
    assert!(
        web.notes.iter().any(|note| note.contains("bad-name")),
        "{:?}",
        web.notes
    );
    assert_eq!(web.identity_files[0], "~/.ssh/My Keys/id_web");

    let db = &config.hosts[3];
    assert_eq!(db.address, "10.0.0.5");
    assert_eq!(db.jump_hosts.len(), 2);
    assert_eq!(db.jump_hosts[0].user.as_deref(), Some("me"));
    assert_eq!(db.jump_hosts[0].port, Some(2222));
    assert_eq!(db.jump_hosts[0].alias.as_deref(), Some("bastion"));
    assert_eq!(db.jump_hosts[1].alias, None);
    assert!(db.forwards.is_empty());
    assert!(db.notes.iter().any(|note| note.contains("ProxyCommand")));
    assert!(db.notes.iter().any(|note| note.contains("/tmp/socket")));
    // The Match block's user never applies.
    assert_eq!(db.user.as_deref(), Some("default-user"));

    let skipped: Vec<(usize, &str)> = config
        .skipped
        .iter()
        .map(|skip| (skip.line, skip.reason.as_str()))
        .collect();
    assert_eq!(skipped.len(), 4, "{skipped:?}");
    assert!(skipped[0].1.starts_with("Include"));
    assert!(skipped[1].1.starts_with("Match"));
    assert!(skipped[2].1.starts_with("Host *.corp"));
    assert!(skipped[3].1.starts_with("Host *:"));
    assert_eq!(skipped[3].0, 34);
}

#[test]
fn an_empty_or_odd_config_gives_nothing() {
    assert_eq!(parse_ssh_config(""), Default::default());
    let config = parse_ssh_config("Host\n  Port notaport\nHost x\n  Port notaport\n");
    assert_eq!(config.hosts.len(), 1);
    assert_eq!(config.hosts[0].port, None);
    assert_eq!(config.hosts[0].notes.len(), 1);
}

#[test]
fn known_hosts_plain_names_markers_and_wildcards() {
    let file = parse_known_hosts(&fixture("known_hosts"), &[]);
    let names: Vec<(&str, u16)> = file
        .entries
        .iter()
        .map(|entry| (entry.host.as_str(), entry.port))
        .collect();
    assert_eq!(
        names,
        [
            ("bastion.example.com", 22),
            ("192.0.2.10", 22),
            ("web.internal.example.com", 2222)
        ]
    );
    let host_a = fixture("host_a.pub");
    assert!(host_a.contains(&file.entries[0].public_key));
    let reasons: Vec<&str> = file
        .skipped
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert!(reasons[0].contains("cert-authority"));
    assert!(reasons[1].contains("revoked"));
    assert!(reasons[2].contains("wildcard"));
}

/// Hashed by the real `ssh-keygen -H`.
#[test]
fn known_hosts_hashed_by_ssh_keygen() {
    let candidates = [
        ("hashed.example.com".to_owned(), 22),
        ("hashed.example.com".to_owned(), 2200),
        ("elsewhere.example.com".to_owned(), 22),
    ];
    let file = parse_known_hosts(&fixture("known_hosts_hashed"), &candidates);
    let names: Vec<(&str, u16, bool)> = file
        .entries
        .iter()
        .map(|entry| (entry.host.as_str(), entry.port, entry.hashed))
        .collect();
    assert_eq!(
        names,
        [
            ("hashed.example.com", 22, true),
            ("hashed.example.com", 2200, true)
        ]
    );
    assert_eq!(file.entries[1].algorithm, "ssh-ed25519");
    assert_eq!(file.skipped.len(), 1);
    assert_eq!(file.skipped[0].line, 3);
}
