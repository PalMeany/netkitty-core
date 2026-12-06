//! Reads the contents of an OpenSSH client config (`~/.ssh/config`) into suggestions for
//! hosts and forwards. The client reads the file; nothing here touches the disk.
//!
//! Each concrete name in a `Host` line becomes a suggestion, with the settings OpenSSH
//! would use for it: every matching block in file order, the first value of a setting
//! winning, wildcard blocks such as `Host *` included. Blocks with only wildcard patterns
//! make no suggestion of their own, and `Match` blocks and `Include` are skipped; all of
//! them are reported.

use netkitty_model::{ForwardKind, is_valid_env_name};

/// A jump host from `ProxyJump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigJump {
    /// The `Host` alias in the same file this names, if any: import that one and point at
    /// it rather than making a new host.
    pub alias: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigForward {
    pub kind: ForwardKind,
    /// `None` means OpenSSH's default, loopback.
    pub bind_address: Option<String>,
    pub bind_port: u16,
    /// `None` for `DynamicForward`.
    pub dest_address: Option<String>,
    pub dest_port: Option<u16>,
}

/// One host to suggest, with the settings OpenSSH would use for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigHost {
    /// The name in the `Host` line, a good label.
    pub alias: String,
    /// 1-based line of the `Host` line.
    pub line: usize,
    /// `HostName`, or the alias itself when there is none, as OpenSSH dials it.
    pub address: String,
    pub port: Option<u16>,
    pub user: Option<String>,
    /// As written, often with `~`. The client reads these files to import the keys.
    pub identity_files: Vec<String>,
    pub jump_hosts: Vec<ConfigJump>,
    pub forward_agent: Option<bool>,
    pub forwards: Vec<ConfigForward>,
    /// From `SetEnv`, in order.
    pub env: Vec<(String, String)>,
    /// Settings that were read and could not be used, for the user to see.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSkip {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfig {
    pub hosts: Vec<ConfigHost>,
    pub skipped: Vec<ConfigSkip>,
}

struct Directive {
    line: usize,
    keyword: String,
    args: Vec<String>,
}

enum Scope {
    /// Before the first `Host` or `Match`, which applies to every host.
    Global,
    Host(Vec<String>),
    /// Never applies here.
    Match,
}

struct Block {
    scope: Scope,
    directives: Vec<Directive>,
}

/// Splits a line as OpenSSH does: whitespace or one `=` between keyword and value, double
/// quotes around arguments with spaces, and `#` starting a comment.
fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quoted = false;
    for character in text.chars() {
        match character {
            '"' => {
                quoted = !quoted;
                in_token = true;
            }
            '#' if !quoted && !in_token => break,
            // One `=` may sit between the keyword and the value, with or without spaces.
            c if !quoted
                && (c.is_whitespace()
                    || (c == '=' && (out.is_empty() || (out.len() == 1 && !in_token)))) =>
            {
                if in_token {
                    out.push(core::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }
    if in_token {
        out.push(current);
    }
    out
}

fn blocks(contents: &str, skipped: &mut Vec<ConfigSkip>) -> Vec<Block> {
    let mut blocks = vec![Block {
        scope: Scope::Global,
        directives: Vec::new(),
    }];
    for (index, raw) in contents.lines().enumerate() {
        let line = index + 1;
        let mut words = tokens(raw);
        if words.is_empty() {
            continue;
        }
        let keyword = words.remove(0).to_ascii_lowercase();
        match keyword.as_str() {
            "host" => blocks.push(Block {
                scope: Scope::Host(words),
                directives: Vec::new(),
            }),
            "match" => {
                skipped.push(ConfigSkip {
                    line,
                    reason: format!(
                        "Match {}: conditional blocks are not imported",
                        words.join(" ")
                    ),
                });
                blocks.push(Block {
                    scope: Scope::Match,
                    directives: Vec::new(),
                });
            }
            "include" => skipped.push(ConfigSkip {
                line,
                reason: format!(
                    "Include {}: not followed. Import those files on their own",
                    words.join(" ")
                ),
            }),
            _ => {
                if let Some(block) = blocks.last_mut() {
                    block.directives.push(Directive {
                        line,
                        keyword,
                        args: words,
                    });
                }
            }
        }
    }
    blocks
}

/// OpenSSH's pattern match: `*` any run, `?` one character, case-insensitive.
fn glob(pattern: &[char], name: &[char]) -> bool {
    match (pattern.first(), name.first()) {
        (None, None) => true,
        (Some('*'), _) => {
            glob(&pattern[1..], name) || (!name.is_empty() && glob(pattern, &name[1..]))
        }
        (Some('?'), Some(_)) => glob(&pattern[1..], &name[1..]),
        (Some(p), Some(n)) if p.eq_ignore_ascii_case(n) => glob(&pattern[1..], &name[1..]),
        _ => false,
    }
}

fn matches(patterns: &[String], name: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let mut hit = false;
    for pattern in patterns {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern.as_str()),
        };
        let pattern: Vec<char> = pattern.chars().collect();
        if glob(&pattern, &name) {
            if negated {
                return false;
            }
            hit = true;
        }
    }
    hit
}

fn is_concrete(pattern: &str) -> bool {
    !pattern.is_empty() && !pattern.starts_with('!') && !pattern.contains(['*', '?'])
}

/// `host`, `host:port` or `[host]:port`.
fn host_and_port(text: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = match rest.strip_prefix(':') {
            Some(port) => Some(port.parse().ok()?),
            None if rest.is_empty() => None,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Some((host.to_owned(), Some(port.parse().ok()?)))
        }
        Some(_) => Some((text.to_owned(), None)),
        None => Some((text.to_owned(), None)),
    }
}

fn jump(text: &str) -> Option<ConfigJump> {
    let text = text.strip_prefix("ssh://").unwrap_or(text);
    let (user, rest) = match text.rsplit_once('@') {
        Some((user, rest)) => (Some(user.to_owned()), rest),
        None => (None, text),
    };
    let (host, port) = host_and_port(rest)?;
    (!host.is_empty()).then_some(ConfigJump {
        alias: None,
        host,
        port,
        user,
    })
}

/// `[bind_address:]port`, the listening side of a forward.
fn listen(text: &str) -> Option<(Option<String>, u16)> {
    if let Ok(port) = text.parse() {
        return Some((None, port));
    }
    let (host, port) = host_and_port(text)?;
    Some((Some(host), port?))
}

fn yes_no(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

fn expand_hostname(value: &str, alias: &str, notes: &mut Vec<String>) -> String {
    let mut out = String::new();
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('h') => out.push_str(alias),
            Some('%') => out.push('%'),
            Some(other) => {
                notes.push(format!("HostName token %{other} was left as it is"));
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// Applies one directive to a host being built. Settings with one value keep the first.
fn apply(host: &mut ConfigHost, seen: &mut Vec<&'static str>, directive: &Directive) {
    let arg = directive
        .args
        .first()
        .map(String::as_str)
        .unwrap_or_default();
    let first = |name: &'static str, seen: &mut Vec<&'static str>| {
        if seen.contains(&name) {
            false
        } else {
            seen.push(name);
            true
        }
    };
    let line = directive.line;
    match directive.keyword.as_str() {
        "hostname" if first("hostname", seen) => {
            host.address = expand_hostname(arg, &host.alias, &mut host.notes);
        }
        "port" if first("port", seen) => match arg.parse() {
            Ok(port) => host.port = Some(port),
            Err(_) => host
                .notes
                .push(format!("line {line}: Port {arg} is not a port")),
        },
        "user" if first("user", seen) => host.user = Some(arg.to_owned()),
        "identityfile" => {
            if !arg.is_empty() && !host.identity_files.iter().any(|file| file == arg) {
                host.identity_files.push(arg.to_owned());
            }
        }
        "proxyjump" if first("proxyjump", seen) => {
            if !arg.eq_ignore_ascii_case("none") {
                for part in arg.split(',') {
                    match jump(part) {
                        Some(jump) => host.jump_hosts.push(jump),
                        None => host
                            .notes
                            .push(format!("line {line}: ProxyJump {part} cannot be read")),
                    }
                }
            }
        }
        "proxycommand" if first("proxycommand", seen) => {
            if !arg.eq_ignore_ascii_case("none") {
                host.notes.push(format!(
                    "line {line}: ProxyCommand is not supported, so it was left out"
                ));
            }
        }
        "forwardagent" if first("forwardagent", seen) => match yes_no(arg) {
            Some(value) => host.forward_agent = Some(value),
            None => {
                host.forward_agent = Some(true);
                host.notes.push(format!(
                    "line {line}: ForwardAgent {arg} names an agent socket; the app forwards \
                     SSH_AUTH_SOCK instead"
                ));
            }
        },
        "localforward" | "remoteforward" => {
            let kind = if directive.keyword == "localforward" {
                ForwardKind::Local
            } else {
                ForwardKind::Remote
            };
            let target = directive.args.get(1).map(String::as_str);
            let forward = match (listen(arg), target.and_then(host_and_port)) {
                (Some((bind_address, bind_port)), Some((dest, Some(dest_port))))
                    if !arg.contains('/') && !target.is_some_and(|t| t.contains('/')) =>
                {
                    Some(ConfigForward {
                        kind,
                        bind_address,
                        bind_port,
                        dest_address: Some(dest),
                        dest_port: Some(dest_port),
                    })
                }
                _ => None,
            };
            match forward {
                Some(forward) => host.forwards.push(forward),
                None => host.notes.push(format!(
                    "line {line}: {} {} is not a TCP forward this app can run",
                    if kind == ForwardKind::Local {
                        "LocalForward"
                    } else {
                        "RemoteForward"
                    },
                    directive.args.join(" ")
                )),
            }
        }
        "dynamicforward" => match listen(arg) {
            Some((bind_address, bind_port)) => host.forwards.push(ConfigForward {
                kind: ForwardKind::Dynamic,
                bind_address,
                bind_port,
                dest_address: None,
                dest_port: None,
            }),
            None => host
                .notes
                .push(format!("line {line}: DynamicForward {arg} cannot be read")),
        },
        "setenv" => {
            for pair in &directive.args {
                let Some((name, value)) = pair.split_once('=') else {
                    host.notes
                        .push(format!("line {line}: SetEnv {pair} has no value"));
                    continue;
                };
                if !is_valid_env_name(name) {
                    host.notes.push(format!(
                        "line {line}: SetEnv {name} is not a valid variable name"
                    ));
                } else if !host.env.iter().any(|(seen, _)| seen == name) {
                    host.env.push((name.to_owned(), value.to_owned()));
                }
            }
        }
        _ => {}
    }
}

/// Parses `~/.ssh/config` contents into host suggestions.
pub fn parse_ssh_config(contents: &str) -> SshConfig {
    let mut config = SshConfig::default();
    let blocks = blocks(contents, &mut config.skipped);

    let mut aliases: Vec<(String, usize)> = Vec::new();
    for block in &blocks {
        let Scope::Host(patterns) = &block.scope else {
            continue;
        };
        let line = block
            .directives
            .first()
            .map_or(0, |directive| directive.line.saturating_sub(1));
        let concrete: Vec<&String> = patterns.iter().filter(|p| is_concrete(p)).collect();
        if concrete.is_empty() {
            config.skipped.push(ConfigSkip {
                line: host_line(contents, patterns).unwrap_or(line),
                reason: format!(
                    "Host {}: only patterns, no host to import. Its settings apply to the \
                     hosts it matches",
                    patterns.join(" ")
                ),
            });
        }
        for alias in concrete {
            if !aliases.iter().any(|(seen, _)| seen == alias) {
                aliases.push((alias.clone(), host_line(contents, patterns).unwrap_or(line)));
            }
        }
    }

    for (alias, line) in &aliases {
        let mut host = ConfigHost {
            alias: alias.clone(),
            line: *line,
            address: alias.clone(),
            port: None,
            user: None,
            identity_files: Vec::new(),
            jump_hosts: Vec::new(),
            forward_agent: None,
            forwards: Vec::new(),
            env: Vec::new(),
            notes: Vec::new(),
        };
        let mut seen = Vec::new();
        for block in &blocks {
            let applies = match &block.scope {
                Scope::Global => true,
                Scope::Host(patterns) => matches(patterns, alias),
                Scope::Match => false,
            };
            if applies {
                for directive in &block.directives {
                    apply(&mut host, &mut seen, directive);
                }
            }
        }
        for jump in &mut host.jump_hosts {
            if aliases.iter().any(|(other, _)| *other == jump.host) {
                jump.alias = Some(jump.host.clone());
            }
        }
        config.hosts.push(host);
    }
    config
}

/// The line of the `Host` line with exactly these patterns.
fn host_line(contents: &str, patterns: &[String]) -> Option<usize> {
    contents.lines().enumerate().find_map(|(index, raw)| {
        let mut words = tokens(raw);
        if words.is_empty() || !words.remove(0).eq_ignore_ascii_case("host") {
            return None;
        }
        (words == patterns).then_some(index + 1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_follow_openssh() {
        assert_eq!(
            tokens("  HostName=example.com"),
            ["HostName", "example.com"]
        );
        assert_eq!(
            tokens("Port = 22 # comment"),
            ["Port", "=", "22"]
                .iter()
                .filter(|t| **t != "=")
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            tokens(r#"IdentityFile "~/My Keys/id_ed25519""#),
            ["IdentityFile", "~/My Keys/id_ed25519"]
        );
        assert_eq!(tokens("SetEnv A=1 B=2"), ["SetEnv", "A=1", "B=2"]);
        assert!(tokens("# only a comment").is_empty());
    }

    #[test]
    fn patterns_match_like_openssh() {
        let patterns = |list: &[&str]| list.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        assert!(matches(&patterns(&["*"]), "anything"));
        assert!(matches(&patterns(&["*.example.com"]), "Web.Example.com"));
        assert!(!matches(
            &patterns(&["*.example.com", "!db.example.com"]),
            "db.example.com"
        ));
        assert!(matches(&patterns(&["web?"]), "web1"));
        assert!(!matches(&patterns(&["web?"]), "web12"));
    }

    #[test]
    fn listen_and_jump_forms() {
        assert_eq!(listen("8080"), Some((None, 8080)));
        assert_eq!(
            listen("127.0.0.1:8080"),
            Some((Some("127.0.0.1".to_owned()), 8080))
        );
        assert_eq!(listen("[::1]:8080"), Some((Some("::1".to_owned()), 8080)));
        assert_eq!(listen("*:8080"), Some((Some("*".to_owned()), 8080)));
        assert_eq!(
            jump("me@bastion:2200"),
            Some(ConfigJump {
                alias: None,
                host: "bastion".to_owned(),
                port: Some(2200),
                user: Some("me".to_owned()),
            })
        );
        assert_eq!(jump("ssh://[2001:db8::1]:22").unwrap().host, "2001:db8::1");
    }
}
