//! Reads the contents of an OpenSSH `known_hosts` file into entries for the vault's
//! `known_host` items. The client reads the file; nothing here touches the disk.

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::{HashAlg, parse_public_key_base64};
use sha1::Sha1;

use crate::known_hosts::normalize_host;

/// One host key, ready to trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostsEntry {
    /// 1-based line in the file.
    pub line: usize,
    /// Lowercase, as dialled.
    pub host: String,
    pub port: u16,
    /// The SSH algorithm name, for example `ssh-ed25519`.
    pub algorithm: String,
    /// The base64 key blob.
    pub public_key: String,
    pub fingerprint_sha256: String,
    /// The file had the name hashed (`|1|…`), and it was recognised among the candidates.
    pub hashed: bool,
}

/// A line, or a name on a line, that was not turned into an entry, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostsSkip {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownHostsFile {
    pub entries: Vec<KnownHostsEntry>,
    pub skipped: Vec<KnownHostsSkip>,
}

/// The SHA-256 fingerprint of a base64 key blob, if it reads as a key of `algorithm`.
pub fn host_key_fingerprint(algorithm: &str, public_key: &str) -> Option<String> {
    let key = parse_public_key_base64(public_key).ok()?;
    (key.algorithm().as_str() == algorithm).then(|| key.fingerprint(HashAlg::Sha256).to_string())
}

/// The name a `known_hosts` file uses for a host and port.
fn file_name(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Whether `|1|salt|hash` is the hashed form of `name`.
fn hashed_name_is(pattern: &str, name: &str) -> Option<bool> {
    let mut parts = pattern.strip_prefix("|1|")?.split('|');
    let engine = base64::engine::general_purpose::STANDARD;
    let salt = engine.decode(parts.next()?).ok()?;
    let hash = engine.decode(parts.next()?).ok()?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&salt).ok()?;
    mac.update(name.as_bytes());
    Some(mac.verify_slice(&hash).is_ok())
}

/// A plain name pattern as host and port: `host` or `[host]:port`.
fn plain_name(pattern: &str) -> Option<(String, u16)> {
    if let Some(rest) = pattern.strip_prefix('[') {
        let (host, port) = rest.split_once(']')?;
        let port = match port.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None if port.is_empty() => 22,
            None => return None,
        };
        return Some((normalize_host(host), port));
    }
    Some((normalize_host(pattern), 22))
}

/// Parses `known_hosts` contents. Hashed names can only be read by trying names, so each
/// `(host, port)` in `candidates` is tried against them, such as the vault's saved hosts.
/// Markers (`@cert-authority`, `@revoked`), wildcards and negations are reported and
/// skipped, as are hashed names that match no candidate.
pub fn parse_known_hosts(contents: &str, candidates: &[(String, u16)]) -> KnownHostsFile {
    let mut file = KnownHostsFile::default();
    let candidates: Vec<(String, u16, String)> = candidates
        .iter()
        .map(|(host, port)| {
            let host = normalize_host(host);
            let name = file_name(&host, *port);
            (host, *port, name)
        })
        .collect();
    for (index, raw) in contents.lines().enumerate() {
        let line = index + 1;
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let mut skip = |reason: String| file.skipped.push(KnownHostsSkip { line, reason });
        let mut fields = text.split_whitespace();
        let Some(names) = fields.next() else {
            continue;
        };
        if let Some(marker) = names.strip_prefix('@') {
            skip(match marker {
                "cert-authority" => {
                    "a @cert-authority line trusts a CA for host certificates, which \
                     NetKitty does not use"
                        .to_owned()
                }
                "revoked" => "a @revoked line: the key is refused by OpenSSH, so it is not \
                              imported"
                    .to_owned(),
                other => format!("an unknown marker @{other}"),
            });
            continue;
        }
        let (Some(declared), Some(blob)) = (fields.next(), fields.next()) else {
            skip("not a known_hosts line".to_owned());
            continue;
        };
        let Ok(key) = parse_public_key_base64(blob) else {
            skip(format!("the {declared} key cannot be read"));
            continue;
        };
        let algorithm = key.algorithm().as_str().to_owned();
        if algorithm != declared {
            skip(format!(
                "the line says {declared}, and the key is {algorithm}"
            ));
            continue;
        }
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let mut push = |host: String, port: u16, hashed: bool| {
            let entry = KnownHostsEntry {
                line,
                host,
                port,
                algorithm: algorithm.clone(),
                public_key: blob.to_owned(),
                fingerprint_sha256: fingerprint.clone(),
                hashed,
            };
            if !file.entries.iter().any(|seen| {
                seen.host == entry.host
                    && seen.port == entry.port
                    && seen.public_key == entry.public_key
            }) {
                file.entries.push(entry);
            }
        };
        let mut skipped = Vec::new();
        for pattern in names.split(',').filter(|pattern| !pattern.is_empty()) {
            if pattern.starts_with("|1|") {
                let found: Vec<_> = candidates
                    .iter()
                    .filter(|(_, _, name)| hashed_name_is(pattern, name) == Some(true))
                    .collect();
                if found.is_empty() {
                    skipped.push("a hashed name that matches none of the saved hosts".to_owned());
                }
                for (host, port, _) in found {
                    push(host.clone(), *port, true);
                }
            } else if pattern.starts_with('!') {
                skipped.push(format!("the negated pattern {pattern}"));
            } else if pattern.contains(['*', '?']) {
                skipped.push(format!("the wildcard pattern {pattern}"));
            } else {
                match plain_name(pattern) {
                    Some((host, port)) if !host.is_empty() => push(host, port, false),
                    _ => skipped.push(format!("the name {pattern} cannot be read")),
                }
            }
        }
        for reason in skipped {
            file.skipped.push(KnownHostsSkip { line, reason });
        }
    }
    file
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// `|1|salt|hash` for `name`, as `ssh-keygen -H` writes it.
    fn hashed(name: &str) -> String {
        let engine = base64::engine::general_purpose::STANDARD;
        let salt = [7u8; 20];
        let mut mac = Hmac::<Sha1>::new_from_slice(&salt).unwrap();
        mac.update(name.as_bytes());
        format!(
            "|1|{}|{}",
            engine.encode(salt),
            engine.encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn plain_bracketed_and_comma_names() {
        let contents = format!(
            "# comment\n\nWeb.Example.com,192.0.2.1 ssh-ed25519 {ED25519} comment\n\
             [db.example.com]:2222 ssh-ed25519 {ED25519}\n"
        );
        let file = parse_known_hosts(&contents, &[]);
        let names: Vec<_> = file
            .entries
            .iter()
            .map(|entry| (entry.host.as_str(), entry.port, entry.line))
            .collect();
        assert_eq!(
            names,
            [
                ("web.example.com", 22, 3),
                ("192.0.2.1", 22, 3),
                ("db.example.com", 2222, 4)
            ]
        );
        assert!(file.skipped.is_empty());
        assert_eq!(file.entries[0].algorithm, "ssh-ed25519");
        assert!(file.entries[0].fingerprint_sha256.starts_with("SHA256:"));
    }

    #[test]
    fn hashed_names_are_matched_against_candidates() {
        let contents = format!(
            "{} ssh-ed25519 {ED25519}\n{} ssh-ed25519 {ED25519}\n{} ssh-ed25519 {ED25519}\n",
            hashed("web.example.com"),
            hashed("[db.example.com]:2222"),
            hashed("unknown.example.com"),
        );
        let candidates = [
            ("WEB.example.com".to_owned(), 22),
            ("db.example.com".to_owned(), 2222),
            ("db.example.com".to_owned(), 22),
        ];
        let file = parse_known_hosts(&contents, &candidates);
        let names: Vec<_> = file
            .entries
            .iter()
            .map(|entry| (entry.host.as_str(), entry.port, entry.hashed))
            .collect();
        assert_eq!(
            names,
            [
                ("web.example.com", 22, true),
                ("db.example.com", 2222, true)
            ]
        );
        assert_eq!(file.skipped.len(), 1);
        assert_eq!(file.skipped[0].line, 3);
        assert!(file.skipped[0].reason.contains("hashed"));
    }

    #[test]
    fn markers_wildcards_and_broken_lines_are_reported() {
        let contents = format!(
            "@cert-authority *.example.com ssh-ed25519 {ED25519}\n\
             @revoked bad.example.com ssh-ed25519 {ED25519}\n\
             *.example.com,ok.example.com,!no.example.com ssh-ed25519 {ED25519}\n\
             broken.example.com ssh-ed25519 not-base64\n\
             mismatch.example.com ssh-rsa {ED25519}\n\
             lonely\n"
        );
        let file = parse_known_hosts(&contents, &[]);
        assert_eq!(file.entries.len(), 1);
        assert_eq!(file.entries[0].host, "ok.example.com");
        let lines: Vec<_> = file.skipped.iter().map(|skip| skip.line).collect();
        assert_eq!(lines, [1, 2, 3, 3, 4, 5, 6]);
        assert!(file.skipped[0].reason.contains("cert-authority"));
        assert!(file.skipped[1].reason.contains("revoked"));
        assert!(file.skipped[2].reason.contains("wildcard"));
        assert!(file.skipped[3].reason.contains("negated"));
        assert!(file.skipped[5].reason.contains("ssh-rsa"));
    }

    #[test]
    fn the_same_key_for_the_same_host_is_listed_once() {
        let contents = format!(
            "h ssh-ed25519 {ED25519}\nH ssh-ed25519 {ED25519}\n[h]:22 ssh-ed25519 {ED25519}\n"
        );
        assert_eq!(parse_known_hosts(&contents, &[]).entries.len(), 1);
    }
}
