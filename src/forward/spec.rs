use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Result, bail};

const MAX_TUNNEL_LABEL_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Local,
    Remote,
}

impl Direction {
    pub fn flag(self) -> &'static str {
        match self {
            Self::Local => "-L",
            Self::Remote => "-R",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Tcp { host: String, port: u16 },
    Unix { path: String },
}

#[cfg(test)]
impl Endpoint {
    pub fn is_unix(&self) -> bool {
        matches!(self, Self::Unix { .. })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp { host, port } => f.write_str(&format_host_port(host, *port)),
            Self::Unix { path } => f.write_str(path),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardSpec {
    pub direction: Direction,
    pub listen: Endpoint,
    pub target: Endpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenTarget {
    Url {
        raw: String,
        scheme: String,
        host: String,
        port: u16,
        path_and_query: String,
    },
    HostPort {
        host: String,
        port: u16,
    },
    Block(String),
}

pub fn normalize_bind_address(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return "127.0.0.1".to_owned();
    }
    if trimmed == "*" {
        return "0.0.0.0".to_owned();
    }
    strip_brackets(trimmed).to_owned()
}

pub fn format_host_port(host: &str, port: u16) -> String {
    let bare = strip_brackets(host);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

pub fn tunnel_label(spec: &ForwardSpec) -> String {
    let full = format!(
        "fwd {} {}:{}",
        spec.direction.flag(),
        spec.listen,
        spec.target
    );
    truncate_utf8_bytes(&full, MAX_TUNNEL_LABEL_BYTES)
}

pub fn expand_local_unix_path(path: &str) -> Result<PathBuf> {
    let home = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"));
    expand_local_unix_path_with(path, home.as_deref())
}

fn expand_local_unix_path_with(path: &str, home: Option<&OsStr>) -> Result<PathBuf> {
    if let Some(rest) = path.strip_prefix("~/") {
        let Some(home) = home.filter(|h| !h.is_empty()) else {
            bail!("cannot expand `~/` in Unix socket path `{path}`: HOME is not set");
        };
        let mut expanded = PathBuf::from(home);
        expanded.push(rest);
        return Ok(expanded);
    }
    if path == "~" {
        let Some(home) = home.filter(|h| !h.is_empty()) else {
            bail!("cannot expand `~` in Unix socket path `{path}`: HOME is not set");
        };
        return Ok(PathBuf::from(home));
    }
    Ok(PathBuf::from(path))
}

pub fn parse_forward_spec(direction: Direction, raw: &str) -> Result<ForwardSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("forward spec cannot be empty");
    }

    let parts = split_spec_parts(trimmed)?;
    let (listen, target) = match parts.as_slice() {
        [a, b] => {
            if a.contains('/') && b.contains('/') {
                (
                    Endpoint::Unix {
                        path: (*a).to_owned(),
                    },
                    Endpoint::Unix {
                        path: (*b).to_owned(),
                    },
                )
            } else if !a.contains('/') && b.contains('/') {
                let port = parse_port(a, true, trimmed)?;
                (
                    Endpoint::Tcp {
                        host: "127.0.0.1".to_owned(),
                        port,
                    },
                    Endpoint::Unix {
                        path: (*b).to_owned(),
                    },
                )
            } else if a.contains('/') {
                bail!(
                    "invalid forward spec `{trimmed}`: expected target host:port or Unix socket path"
                );
            } else {
                bail!("invalid forward spec `{trimmed}`: expected [bind:]port:host:hostport");
            }
        }
        [a, b, c] => {
            if a.contains('/') {
                if b.contains('/') || c.contains('/') {
                    bail!("invalid forward spec `{trimmed}`: Unix socket paths cannot contain `:`");
                }
                let host = parse_tcp_host(b, trimmed)?;
                let port = parse_port(c, false, trimmed)?;
                (
                    Endpoint::Unix {
                        path: (*a).to_owned(),
                    },
                    Endpoint::Tcp { host, port },
                )
            } else if c.contains('/') {
                if b.contains('/') {
                    bail!("invalid forward spec `{trimmed}`: Unix socket paths cannot contain `:`");
                }
                let host = parse_bind_host(a, trimmed)?;
                let port = parse_port(b, true, trimmed)?;
                (
                    Endpoint::Tcp { host, port },
                    Endpoint::Unix {
                        path: (*c).to_owned(),
                    },
                )
            } else if b.contains('/') {
                bail!("invalid forward spec `{trimmed}`: Unix socket paths cannot contain `:`");
            } else {
                let listen_port = parse_port(a, true, trimmed)?;
                let target_host = parse_tcp_host(b, trimmed)?;
                let target_port = parse_port(c, false, trimmed)?;
                (
                    Endpoint::Tcp {
                        host: "127.0.0.1".to_owned(),
                        port: listen_port,
                    },
                    Endpoint::Tcp {
                        host: target_host,
                        port: target_port,
                    },
                )
            }
        }
        [a, b, c, d] => {
            if parts.iter().any(|p| p.contains('/')) {
                bail!("invalid forward spec `{trimmed}`: Unix socket paths cannot contain `:`");
            }
            let listen_host = parse_bind_host(a, trimmed)?;
            let listen_port = parse_port(b, true, trimmed)?;
            let target_host = parse_tcp_host(c, trimmed)?;
            let target_port = parse_port(d, false, trimmed)?;
            (
                Endpoint::Tcp {
                    host: listen_host,
                    port: listen_port,
                },
                Endpoint::Tcp {
                    host: target_host,
                    port: target_port,
                },
            )
        }
        _ => {
            if trimmed.contains('/') {
                bail!("invalid forward spec `{trimmed}`: Unix socket paths cannot contain `:`");
            }
            bail!("invalid forward spec `{trimmed}`: expected [bind:]port:host:hostport");
        }
    };

    let (listen_is_server, target_is_server) = match direction {
        Direction::Local => (false, true),
        Direction::Remote => (true, false),
    };
    if let Endpoint::Unix { ref path } = listen {
        validate_unix_path(path, listen_is_server, trimmed)?;
    }
    if let Endpoint::Unix { ref path } = target {
        validate_unix_path(path, target_is_server, trimmed)?;
    }

    Ok(ForwardSpec {
        direction,
        listen,
        target,
    })
}

pub fn parse_open_target(raw: &str) -> OpenTarget {
    let trimmed = raw.trim();
    if let Ok(target) = parse_network_target(trimmed) {
        return target;
    }
    OpenTarget::Block(trimmed.to_owned())
}

pub fn parse_share_target(raw: &str) -> Result<OpenTarget> {
    parse_network_target(raw.trim())
}

pub fn rewrite_url(target: &OpenTarget, listen_host: &str, listen_port: u16) -> String {
    let host_port = format_host_port(listen_host, listen_port);
    match target {
        OpenTarget::Url {
            scheme,
            path_and_query,
            ..
        } => format!("{scheme}://{host_port}{path_and_query}"),
        OpenTarget::HostPort { .. } | OpenTarget::Block(_) => format!("http://{host_port}"),
    }
}

fn parse_network_target(raw: &str) -> Result<OpenTarget> {
    if raw.is_empty() {
        bail!("target cannot be empty");
    }

    if let Some(scheme_end) = raw.find("://") {
        return parse_url_target(raw, scheme_end);
    }

    if let Ok(port) = raw.parse::<u16>()
        && port > 0
    {
        return Ok(OpenTarget::HostPort {
            host: "127.0.0.1".to_owned(),
            port,
        });
    }

    if let Some((host, port)) = parse_host_port(raw) {
        return Ok(OpenTarget::HostPort { host, port });
    }

    bail!("invalid target `{raw}`: expected URL, host:port, or port")
}

fn parse_url_target(raw: &str, scheme_end: usize) -> Result<OpenTarget> {
    let scheme_raw = &raw[..scheme_end];
    if !is_valid_scheme(scheme_raw) {
        bail!("invalid URL scheme in `{raw}`");
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let rest = &raw[scheme_end + 3..];

    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let path_and_query = rest[split_idx..].to_owned();

    if authority.is_empty() {
        bail!("missing host in URL `{raw}`");
    }

    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };

    let (host, port) = if let Some(rest_bracket) = host_port.strip_prefix('[') {
        let Some(end_bracket) = rest_bracket.find(']') else {
            bail!("unclosed IPv6 bracket in URL `{raw}`");
        };
        let host = &rest_bracket[..end_bracket];
        if host.is_empty() || host.parse::<IpAddr>().is_err() {
            bail!("invalid IPv6 host in URL `{raw}`");
        }
        let after = &rest_bracket[end_bracket + 1..];
        let port = if after.is_empty() {
            default_port_for_scheme(&scheme).ok_or_else(|| {
                anyhow::anyhow!("missing port in URL `{raw}` for scheme `{scheme}`")
            })?
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str, false, raw)?
        } else {
            bail!("invalid authority in URL `{raw}`");
        };
        (host.to_owned(), port)
    } else if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.is_empty() || host.contains(':') || host.chars().any(char::is_whitespace) {
            bail!("invalid host in URL `{raw}`");
        }
        let port = parse_port(port_str, false, raw)?;
        (host.to_owned(), port)
    } else {
        if host_port.is_empty() || host_port.chars().any(char::is_whitespace) {
            bail!("invalid host in URL `{raw}`");
        }
        let port = default_port_for_scheme(&scheme)
            .ok_or_else(|| anyhow::anyhow!("missing port in URL `{raw}` for scheme `{scheme}`"))?;
        (host_port.to_owned(), port)
    };

    Ok(OpenTarget::Url {
        raw: raw.to_owned(),
        scheme,
        host,
        port,
        path_and_query,
    })
}

fn parse_host_port(raw: &str) -> Option<(String, u16)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() || host.parse::<IpAddr>().is_err() {
            return None;
        }
        let port_str = rest[end + 1..].strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_owned(), port));
    }

    let (host, port_str) = raw.rsplit_once(':')?;
    if host.is_empty()
        || host.contains(':')
        || host.contains('/')
        || host.chars().any(char::is_whitespace)
    {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_owned(), port))
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "postgres" | "postgresql" => Some(5432),
        "mysql" => Some(3306),
        "redis" => Some(6379),
        "ssh" => Some(22),
        _ => None,
    }
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn split_spec_parts(raw: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_brackets = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '[' => {
                if in_brackets {
                    bail!("nested `[` in forward spec `{raw}`");
                }
                in_brackets = true;
            }
            ']' => {
                if !in_brackets {
                    bail!("unmatched `]` in forward spec `{raw}`");
                }
                in_brackets = false;
            }
            ':' if !in_brackets => {
                parts.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_brackets {
        bail!("unclosed `[` in forward spec `{raw}`");
    }
    parts.push(&raw[start..]);
    Ok(parts)
}

fn parse_bind_host(raw: &str, spec: &str) -> Result<String> {
    if raw.is_empty() || raw == "*" {
        return Ok(normalize_bind_address(raw));
    }
    parse_tcp_host(raw, spec)
}

fn parse_tcp_host(raw: &str, spec: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("missing host in forward spec `{spec}`");
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.is_empty() || inner.parse::<IpAddr>().is_err() {
            bail!("invalid bracketed IP address `{raw}` in forward spec `{spec}`");
        }
        return Ok(inner.to_owned());
    }
    if raw.contains('[')
        || raw.contains(']')
        || raw.contains('/')
        || raw.chars().any(char::is_whitespace)
    {
        bail!("invalid host `{raw}` in forward spec `{spec}`");
    }
    Ok(raw.to_owned())
}

fn parse_port(raw: &str, allow_zero: bool, spec: &str) -> Result<u16> {
    let port: u16 = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port `{raw}` in `{spec}`"))?;
    if !allow_zero && port == 0 {
        bail!("target port cannot be 0 in `{spec}`");
    }
    Ok(port)
}

fn validate_unix_path(path: &str, is_server: bool, spec: &str) -> Result<()> {
    if path.is_empty() || path == "/" || path == "~/" {
        bail!("invalid Unix socket path `{path}` in forward spec `{spec}`");
    }
    if path.contains(':') {
        bail!("Unix socket path `{path}` cannot contain `:` in forward spec `{spec}`");
    }
    if path.contains('\0') {
        bail!("Unix socket path `{path}` cannot contain NUL bytes in forward spec `{spec}`");
    }
    if is_server && !path.starts_with('/') && !path.starts_with("~/") {
        bail!(
            "server Unix socket path `{path}` must be absolute (`/`) or start with `~/` in forward spec `{spec}`"
        );
    }
    Ok(())
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in text.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_local_and_remote_specs() {
        let spec = parse_forward_spec(Direction::Local, "8080:localhost:3000").unwrap();
        assert_eq!(
            spec,
            ForwardSpec {
                direction: Direction::Local,
                listen: Endpoint::Tcp {
                    host: "127.0.0.1".to_owned(),
                    port: 8080,
                },
                target: Endpoint::Tcp {
                    host: "localhost".to_owned(),
                    port: 3000,
                },
            }
        );

        let wildcard = parse_forward_spec(Direction::Local, "*:8080:localhost:3000").unwrap();
        assert_eq!(
            wildcard.listen,
            Endpoint::Tcp {
                host: "0.0.0.0".to_owned(),
                port: 8080,
            }
        );

        let empty_bind = parse_forward_spec(Direction::Remote, ":8080:localhost:3000").unwrap();
        assert_eq!(
            empty_bind.listen,
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            }
        );

        let ipv6 = parse_forward_spec(Direction::Local, "[::1]:8080:[::1]:3000").unwrap();
        assert_eq!(
            ipv6.listen,
            Endpoint::Tcp {
                host: "::1".to_owned(),
                port: 8080,
            }
        );
        assert_eq!(
            ipv6.target,
            Endpoint::Tcp {
                host: "::1".to_owned(),
                port: 3000,
            }
        );
        assert_eq!(ipv6.listen.to_string(), "[::1]:8080");

        let ephemeral = parse_forward_spec(Direction::Remote, "0:127.0.0.1:5000").unwrap();
        assert_eq!(
            ephemeral.listen,
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 0,
            }
        );
        assert_eq!(
            ephemeral.target,
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 5000,
            }
        );

        assert!(parse_forward_spec(Direction::Local, "8080:3000").is_err());
        assert!(parse_forward_spec(Direction::Local, "8080:localhost:0").is_err());
        assert!(parse_forward_spec(Direction::Local, "[::1:8080:localhost:3000").is_err());
    }

    #[test]
    fn parses_unix_socket_specs_and_rejects_invalid_paths() {
        let local_unix_both =
            parse_forward_spec(Direction::Local, "/tmp/docker.sock:/var/run/docker.sock").unwrap();
        assert_eq!(
            local_unix_both.listen,
            Endpoint::Unix {
                path: "/tmp/docker.sock".to_owned(),
            }
        );
        assert_eq!(
            local_unix_both.target,
            Endpoint::Unix {
                path: "/var/run/docker.sock".to_owned(),
            }
        );
        assert!(local_unix_both.listen.is_unix());

        let local_tcp_to_unix = parse_forward_spec(Direction::Local, "8080:/run/app.sock").unwrap();
        assert_eq!(
            local_tcp_to_unix.listen,
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            }
        );
        assert_eq!(
            local_tcp_to_unix.target,
            Endpoint::Unix {
                path: "/run/app.sock".to_owned(),
            }
        );

        let local_rel_to_remote_abs =
            parse_forward_spec(Direction::Local, "./local.sock:~/remote.sock").unwrap();
        assert_eq!(
            local_rel_to_remote_abs.listen,
            Endpoint::Unix {
                path: "./local.sock".to_owned(),
            }
        );
        assert_eq!(
            local_rel_to_remote_abs.target,
            Endpoint::Unix {
                path: "~/remote.sock".to_owned(),
            }
        );

        let remote_unix_both =
            parse_forward_spec(Direction::Remote, "~/agent.sock:/tmp/local.sock").unwrap();
        assert_eq!(
            remote_unix_both.listen,
            Endpoint::Unix {
                path: "~/agent.sock".to_owned(),
            }
        );
        assert_eq!(
            remote_unix_both.target,
            Endpoint::Unix {
                path: "/tmp/local.sock".to_owned(),
            }
        );

        let remote_unix_to_tcp =
            parse_forward_spec(Direction::Remote, "/run/app.sock:localhost:3000").unwrap();
        assert_eq!(
            remote_unix_to_tcp.listen,
            Endpoint::Unix {
                path: "/run/app.sock".to_owned(),
            }
        );
        assert_eq!(
            remote_unix_to_tcp.target,
            Endpoint::Tcp {
                host: "localhost".to_owned(),
                port: 3000,
            }
        );

        // Relative server paths must be rejected for both -L (target) and -R (listen).
        assert!(parse_forward_spec(Direction::Local, "8080:relative/app.sock").is_err());
        assert!(parse_forward_spec(Direction::Remote, "relative/app.sock:localhost:3000").is_err());

        // `:` inside Unix socket paths must be rejected.
        assert!(
            parse_forward_spec(Direction::Local, "/tmp/bad:name.sock:/var/run/app.sock").is_err()
        );
        assert!(parse_forward_spec(Direction::Local, "8080:/run/bad:name.sock").is_err());
        assert!(parse_forward_spec(Direction::Local, "8080:/run/bad:3000").is_err());
        assert!(
            parse_forward_spec(Direction::Local, "[/tmp/bad:name.sock]:/run/app.sock").is_err()
        );
    }

    #[test]
    fn parses_open_targets_and_rewrites_urls() {
        let port_only = parse_open_target("8080");
        assert_eq!(
            port_only,
            OpenTarget::HostPort {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            }
        );
        assert_eq!(
            rewrite_url(&port_only, "127.0.0.1", 51234),
            "http://127.0.0.1:51234"
        );

        let http_url = parse_open_target("http://localhost:8080/app?x=1");
        assert_eq!(
            http_url,
            OpenTarget::Url {
                raw: "http://localhost:8080/app?x=1".to_owned(),
                scheme: "http".to_owned(),
                host: "localhost".to_owned(),
                port: 8080,
                path_and_query: "/app?x=1".to_owned(),
            }
        );
        assert_eq!(
            rewrite_url(&http_url, "127.0.0.1", 51234),
            "http://127.0.0.1:51234/app?x=1"
        );
        assert_eq!(
            rewrite_url(&http_url, "::1", 51234),
            "http://[::1]:51234/app?x=1"
        );

        let https_default = parse_open_target("https://api.internal/v1");
        assert_eq!(
            https_default,
            OpenTarget::Url {
                raw: "https://api.internal/v1".to_owned(),
                scheme: "https".to_owned(),
                host: "api.internal".to_owned(),
                port: 443,
                path_and_query: "/v1".to_owned(),
            }
        );
        assert_eq!(
            rewrite_url(&https_default, "127.0.0.1", 51234),
            "https://127.0.0.1:51234/v1"
        );

        let pg = parse_open_target("postgres://user:pass@db/app");
        assert_eq!(
            pg,
            OpenTarget::Url {
                raw: "postgres://user:pass@db/app".to_owned(),
                scheme: "postgres".to_owned(),
                host: "db".to_owned(),
                port: 5432,
                path_and_query: "/app".to_owned(),
            }
        );

        assert_eq!(
            parse_open_target("ws://example.com/socket"),
            OpenTarget::Url {
                raw: "ws://example.com/socket".to_owned(),
                scheme: "ws".to_owned(),
                host: "example.com".to_owned(),
                port: 80,
                path_and_query: "/socket".to_owned(),
            }
        );
        assert_eq!(
            parse_open_target("wss://example.com/socket"),
            OpenTarget::Url {
                raw: "wss://example.com/socket".to_owned(),
                scheme: "wss".to_owned(),
                host: "example.com".to_owned(),
                port: 443,
                path_and_query: "/socket".to_owned(),
            }
        );
        assert_eq!(
            parse_open_target("mysql://db.internal"),
            OpenTarget::Url {
                raw: "mysql://db.internal".to_owned(),
                scheme: "mysql".to_owned(),
                host: "db.internal".to_owned(),
                port: 3306,
                path_and_query: String::new(),
            }
        );
        assert_eq!(
            parse_open_target("redis://cache.internal"),
            OpenTarget::Url {
                raw: "redis://cache.internal".to_owned(),
                scheme: "redis".to_owned(),
                host: "cache.internal".to_owned(),
                port: 6379,
                path_and_query: String::new(),
            }
        );
        assert_eq!(
            parse_open_target("ssh://host.internal"),
            OpenTarget::Url {
                raw: "ssh://host.internal".to_owned(),
                scheme: "ssh".to_owned(),
                host: "host.internal".to_owned(),
                port: 22,
                path_and_query: String::new(),
            }
        );

        assert_eq!(
            parse_open_target("[::1]:9000"),
            OpenTarget::HostPort {
                host: "::1".to_owned(),
                port: 9000,
            }
        );
        assert_eq!(
            parse_open_target("http://[::1]:8080/health"),
            OpenTarget::Url {
                raw: "http://[::1]:8080/health".to_owned(),
                scheme: "http".to_owned(),
                host: "::1".to_owned(),
                port: 8080,
                path_and_query: "/health".to_owned(),
            }
        );

        assert_eq!(
            parse_open_target("my-pane"),
            OpenTarget::Block("my-pane".to_owned())
        );
        assert!(parse_share_target("my-pane").is_err());
        assert!(parse_share_target("8080").is_ok());
        assert!(parse_share_target("http://localhost:3000/test").is_ok());
    }

    #[test]
    fn normalizes_bind_address_expands_unix_paths_and_truncates_tunnel_label() {
        assert_eq!(normalize_bind_address(""), "127.0.0.1");
        assert_eq!(normalize_bind_address("*"), "0.0.0.0");
        assert_eq!(normalize_bind_address("[::1]"), "::1");
        assert_eq!(normalize_bind_address("0.0.0.0"), "0.0.0.0");

        let expanded =
            expand_local_unix_path_with("~/app.sock", Some(OsStr::new("/home/alice"))).unwrap();
        assert_eq!(expanded, PathBuf::from("/home/alice/app.sock"));
        assert!(expand_local_unix_path_with("~/app.sock", None).is_err());

        let rel = expand_local_unix_path_with("./app.sock", None).unwrap();
        assert_eq!(rel, PathBuf::from("./app.sock"));

        let long_path = format!("/tmp/{}.sock", "a".repeat(200));
        let spec =
            parse_forward_spec(Direction::Local, &format!("{long_path}:/run/app.sock")).unwrap();
        let label = tunnel_label(&spec);
        assert!(label.starts_with("fwd -L /tmp/"));
        assert!(label.len() <= 128);
        assert!(label.chars().count() <= 128);
    }
}
