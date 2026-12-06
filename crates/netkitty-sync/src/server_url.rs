use url::{Host, Url};

use crate::{Result, SyncError};

/// The default value of the server URL field. Every client must let the user change it.
pub const DEFAULT_SERVER_URL: &str = "https://api.netkitty.dev";

/// A validated server base URL, with no trailing slash.
///
/// Plain `http` is accepted only for loopback addresses unless the caller opts in with
/// [`ServerUrl::parse_allow_insecure`], because the `auth_key` and tokens travel in it.
/// A path prefix is kept, for instances behind a reverse proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl {
    base: Url,
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(name)) => {
            name.eq_ignore_ascii_case("localhost") || name.ends_with(".localhost")
        }
        None => false,
    }
}

impl ServerUrl {
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_inner(text, false)
    }

    /// Accepts plain `http` on any host, for a self-hosted instance on a trusted network.
    pub fn parse_allow_insecure(text: &str) -> Result<Self> {
        Self::parse_inner(text, true)
    }

    fn parse_inner(text: &str, allow_insecure: bool) -> Result<Self> {
        let invalid = |reason: &str| SyncError::InvalidServerUrl(reason.to_owned());
        let mut base = Url::parse(text.trim()).map_err(|_| invalid("cannot parse"))?;
        match base.scheme() {
            "https" => {}
            "http" if allow_insecure || is_loopback(&base) => {}
            "http" => return Err(invalid("plain http is only allowed for loopback")),
            _ => return Err(invalid("the scheme must be https")),
        }
        if base.host().is_none() {
            return Err(invalid("missing host"));
        }
        if !base.username().is_empty() || base.password().is_some() {
            return Err(invalid("credentials are not allowed"));
        }
        if base.query().is_some() || base.fragment().is_some() {
            return Err(invalid("query and fragment are not allowed"));
        }
        let path = base.path().trim_end_matches('/').to_owned();
        base.set_path(&path);
        Ok(Self { base })
    }

    /// The base URL, as a string with no trailing slash.
    pub fn as_str(&self) -> &str {
        self.base.as_str().trim_end_matches('/')
    }

    /// An endpoint URL, from a path starting with `/`.
    pub fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.as_str())
    }

    /// The `/v1/events` WebSocket URL.
    /// A WebSocket URL for `path` on this server, such as a terminal share's stream.
    pub fn websocket_url(&self, path: &str) -> String {
        let events = self.events_url();
        format!("{}{path}", events.trim_end_matches("/v1/events"))
    }

    pub fn events_url(&self) -> String {
        let mut url = self.base.clone();
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        // Both schemes are special, so `set_scheme` cannot fail here.
        let _ = url.set_scheme(scheme);
        format!("{}/v1/events", url.as_str().trim_end_matches('/'))
    }
}

impl Default for ServerUrl {
    fn default() -> Self {
        Self::parse(DEFAULT_SERVER_URL).expect("the default server URL is valid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_the_public_instance() {
        assert_eq!(ServerUrl::default().as_str(), "https://api.netkitty.dev");
    }

    #[test]
    fn normalizes_and_builds_urls() {
        let url = ServerUrl::parse(" https://sync.example.com/netkitty/ ").unwrap();
        assert_eq!(url.as_str(), "https://sync.example.com/netkitty");
        assert_eq!(
            url.endpoint("/v1/instance"),
            "https://sync.example.com/netkitty/v1/instance"
        );
        assert_eq!(
            url.events_url(),
            "wss://sync.example.com/netkitty/v1/events"
        );
        let plain = ServerUrl::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(plain.events_url(), "ws://127.0.0.1:8080/v1/events");
    }

    #[test]
    fn plain_http_needs_loopback_or_an_explicit_opt_in() {
        ServerUrl::parse("http://localhost:3000").unwrap();
        ServerUrl::parse("http://[::1]:3000").unwrap();
        assert!(ServerUrl::parse("http://sync.example.com").is_err());
        ServerUrl::parse_allow_insecure("http://nas.lan:3000").unwrap();
    }

    #[test]
    fn rejects_bad_urls() {
        for bad in [
            "",
            "sync.example.com",
            "ftp://example.com",
            "https://user:pw@example.com",
            "https://example.com/?a=1",
            "https://example.com/#a",
        ] {
            assert!(ServerUrl::parse(bad).is_err(), "{bad}");
        }
    }
}
