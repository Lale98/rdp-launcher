use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Source {
    Local,
    Passbolt,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Rdp,
    Ssh,
    Web,
    /// A Passbolt resource with no rdp, ssh or http(s) URI: it opens nothing, its password can be copied.
    Other,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Rdp => "RDP",
            Kind::Ssh => "SSH",
            Kind::Web => "Web",
            Kind::Other => "Other",
        }
    }
}

/// Classifies a Passbolt URI: kind, address and the user embedded in the URI (ssh only).
/// rdp/ssh give `host[:port]`; http(s) gives the whole trimmed URL. `None` for other schemes, no scheme,
/// an empty host, or whitespace/control characters.
pub fn parse_uri(uri: &str) -> Option<(Kind, String, Option<String>)> {
    let uri = uri.trim();
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let bad = |s: &str| s.contains(|c: char| c.is_control() || c.is_whitespace());
    match scheme.as_str() {
        "rdp" if !authority.is_empty() && !bad(authority) => Some((Kind::Rdp, authority.into(), None)),
        "ssh" => {
            let (user, host) = authority.rsplit_once('@').map_or((None, authority), |(u, h)| {
                // Drop an embedded `:password`.
                (Some(u.split(':').next().unwrap_or("")).filter(|u| !u.is_empty()), h)
            });
            (!host.is_empty() && !bad(authority)).then(|| (Kind::Ssh, host.into(), user.map(String::from)))
        }
        "http" | "https" if !authority.is_empty() && !bad(uri) => Some((Kind::Web, uri.into(), None)),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Connection {
    pub id: String,
    pub source: Source,
    pub kind: Kind,
    pub name: String,
    pub address: String,
    pub username: String,
    /// Folder path like `Customers/Acme`; empty is the root.
    pub folder: String,
    /// Passbolt's plain (v4) or metadata (v5) description; empty for local connections.
    pub description: String,
    /// Unix seconds of the last launch from this app.
    pub last_used: Option<u64>,
}

impl Connection {
    /// Key used by the UI and the store maps: `l:<id>` for local, `p:<id>` for Passbolt.
    pub fn key(&self) -> String {
        key(self.source, &self.id)
    }
}

pub fn key(source: Source, id: &str) -> String {
    format!("{}:{id}", if source == Source::Local { "l" } else { "p" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uri_cases() {
        assert_eq!(parse_uri(" RDP://Host:3390/ "), Some((Kind::Rdp, "Host:3390".into(), None)));
        assert_eq!(parse_uri("ssh://srv:2222"), Some((Kind::Ssh, "srv:2222".into(), None)));
        assert_eq!(parse_uri("ssh://root@srv"), Some((Kind::Ssh, "srv".into(), Some("root".into()))));
        assert_eq!(parse_uri("ssh://root:secret@srv"), Some((Kind::Ssh, "srv".into(), Some("root".into()))));
        assert_eq!(parse_uri("https://g.example.com/login?x=1"), Some((Kind::Web, "https://g.example.com/login?x=1".into(), None)));
        assert_eq!(parse_uri("http://10.0.0.9:8080"), Some((Kind::Web, "http://10.0.0.9:8080".into(), None)));
        assert_eq!(parse_uri("grafana.example.com"), None);
        assert_eq!(parse_uri("ftp://x"), None);
        assert_eq!(parse_uri("rdp://"), None);
        assert_eq!(parse_uri("rdp://ho st"), None);
        assert_eq!(parse_uri("https://a b"), None);
        assert_eq!(parse_uri("rdp://host\r\nx"), None);
    }
}
