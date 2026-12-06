use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
use tokio_tungstenite::tungstenite::http::Uri;

use super::{OpenFailure, Transport, upgrade_websocket};
use crate::rex::{Socket, with_timeout};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpAddress(String);

impl HttpAddress {
    pub fn parse(scheme: &str, rest: &str) -> Result<Self> {
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() {
            bail!("no server address");
        }
        let raw = format!("{scheme}://{rest}");
        let request = raw.as_str().into_client_request()?;
        let uri = request.uri();
        let authority = uri
            .authority()
            .ok_or_else(|| anyhow!("the server URL has no host"))?;
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| anyhow!("the server URL has no host"))?;
        let host_port = authority
            .as_str()
            .split_once('@')
            .map_or(authority.as_str(), |(_, host_port)| host_port);
        if let Some(port_str) = host_port
            .strip_prefix(host)
            .and_then(|tail| tail.strip_prefix(':'))
            && (port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err())
        {
            bail!("invalid port in server URL");
        }
        let default_port = if scheme == "wss" { 443 } else { 80 };
        let port = uri.port_u16().filter(|&port| port != default_port);
        let userinfo = authority
            .as_str()
            .split_once('@')
            .map(|(user, _)| user)
            .filter(|user| !user.is_empty());
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .filter(|pq| *pq != "/");

        let mut normalized = format!("{scheme}://");
        if let Some(user) = userinfo {
            normalized.push_str(user);
            normalized.push('@');
        }
        normalized.push_str(&host.to_ascii_lowercase());
        if let Some(port) = port {
            let _ = write!(normalized, ":{port}");
        }
        if let Some(pq) = path_and_query {
            normalized.push_str(pq);
        }
        Ok(Self(normalized))
    }

    pub(super) fn loopback(addr: &str) -> Self {
        Self(format!("ws://{addr}"))
    }
}

impl Transport for HttpAddress {
    fn ws_url(&self, route: &str) -> String {
        format!("{}{route}", self.0)
    }

    fn display_target(&self, route: &str) -> String {
        self.ws_url(route)
    }

    async fn open_socket(
        &self,
        request: WsRequest,
        timeout: Duration,
    ) -> std::result::Result<Socket, OpenFailure> {
        with_timeout(timeout, async {
            let stream = connect_tcp(request.uri()).await?;
            upgrade_websocket(request, stream).await
        })
        .await
        .map_err(OpenFailure::retryable)
    }
}

async fn connect_tcp(uri: &Uri) -> Result<TcpStream> {
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("the server URL has no host"))?
        .trim_matches(['[', ']']);
    let default_port = if uri.scheme_str() == Some("wss") {
        443
    } else {
        80
    };
    let stream = TcpStream::connect((host, uri.port_u16().unwrap_or(default_port))).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rex::ServerAddress;

    #[test]
    fn builds_websocket_urls_from_network_addresses() {
        for (address, base) in [
            ("http://127.0.0.1:7297/", "ws://127.0.0.1:7297"),
            ("https://example.com/", "wss://example.com"),
            ("127.0.0.1:7297", "ws://127.0.0.1:7297"),
            ("wss://example.com", "wss://example.com"),
        ] {
            let address: ServerAddress = address.parse().unwrap();
            assert_eq!(
                address.ws_url("/api/control"),
                format!("{base}/api/control")
            );
            assert_eq!(address.ws_url("/api/data"), format!("{base}/api/data"));
        }
        assert!("".parse::<ServerAddress>().is_err());
        assert!("http:///".parse::<ServerAddress>().is_err());
        assert!("https:///".parse::<ServerAddress>().is_err());
        assert!("ws:///".parse::<ServerAddress>().is_err());
        assert!("ftp://example.com".parse::<ServerAddress>().is_err());
    }

    #[test]
    fn normalizes_and_validates_network_urls() {
        assert_eq!(
            "https://Example.COM:443/".parse::<ServerAddress>().unwrap(),
            "https://example.com".parse::<ServerAddress>().unwrap()
        );
        assert_eq!(
            "wss://EXAMPLE.COM:443".parse::<ServerAddress>().unwrap(),
            ServerAddress::Http(HttpAddress("wss://example.com".to_owned()))
        );
        assert_eq!(
            "http://localhost:80".parse::<ServerAddress>().unwrap(),
            "http://localhost".parse::<ServerAddress>().unwrap()
        );
        assert_eq!(
            "ws://LOCALHOST:80/".parse::<ServerAddress>().unwrap(),
            ServerAddress::Http(HttpAddress("ws://localhost".to_owned()))
        );

        // Non-default ports and paths (with trailing '/' trimmed) are preserved.
        assert_eq!(
            "http://Example.COM:7297/rex/"
                .parse::<ServerAddress>()
                .unwrap(),
            ServerAddress::Http(HttpAddress("ws://example.com:7297/rex".to_owned()))
        );
        assert_eq!(
            "http://example.com:443".parse::<ServerAddress>().unwrap(),
            ServerAddress::Http(HttpAddress("ws://example.com:443".to_owned()))
        );
        assert_eq!(
            "https://example.com:80".parse::<ServerAddress>().unwrap(),
            ServerAddress::Http(HttpAddress("wss://example.com:80".to_owned()))
        );

        // IPv6 brackets are preserved, hex host lowercased, and default port stripped.
        assert_eq!(
            "[::1]:7297".parse::<ServerAddress>().unwrap(),
            ServerAddress::Http(HttpAddress("ws://[::1]:7297".to_owned()))
        );
        assert_eq!(
            "https://[2001:DB8::1]:443/api/"
                .parse::<ServerAddress>()
                .unwrap(),
            ServerAddress::Http(HttpAddress("wss://[2001:db8::1]/api".to_owned()))
        );
        assert_eq!(
            "http://[::1]:80/".parse::<ServerAddress>().unwrap(),
            ServerAddress::Http(HttpAddress("ws://[::1]".to_owned()))
        );

        // Malformed URLs are rejected immediately at parse time.
        for bad in [
            "http://bad host",
            "http://:7297",
            "http://example.com:99999",
            "http://example.com:abc",
            "http://example.com:",
            "http://[::1",
            "http:///path",
        ] {
            assert!(
                bad.parse::<ServerAddress>().is_err(),
                "expected {bad:?} to fail"
            );
        }
    }
}
