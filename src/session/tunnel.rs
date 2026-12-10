use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use crate::rex::BlockRef;
use crate::rex::control::Control;

use super::opt_str;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelFlavor {
    Dial,
    Listen,
}

impl TunnelFlavor {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "dial" => Ok(Self::Dial),
            "listen" => Ok(Self::Listen),
            other => bail!("unknown tunnel flavor `{other}`"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dial => "dial",
            Self::Listen => "listen",
        }
    }

    pub fn is_dial(self) -> bool {
        matches!(self, Self::Dial)
    }

    pub fn is_listen(self) -> bool {
        matches!(self, Self::Listen)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub flavor: TunnelFlavor,
    pub target: Option<String>,
    pub address: Option<String>,
    pub requested_path: Option<String>,
    pub ssh_agent: bool,
    pub client_address: Option<String>,
    pub client_target: Option<String>,
    pub last_owner: Option<String>,
    pub connections: u64,
}

pub async fn tunnel_info(ctrl: &mut Control, block: BlockRef<'_>) -> Result<TunnelInfo> {
    let reply = ctrl
        .call(
            "com.superlogical.tunnel.info",
            json!({
                "session_id": block.session_id,
                "block_id": block.block_id,
                "args": {},
            }),
        )
        .await?;
    parse_tunnel_info(&reply)
}

fn parse_tunnel_info(reply: &Value) -> Result<TunnelInfo> {
    let raw_flavor = reply
        .get("flavor")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("com.superlogical.tunnel.info returned no flavor"))?;
    let flavor = TunnelFlavor::parse(raw_flavor)?;
    Ok(TunnelInfo {
        flavor,
        target: opt_str(reply, "target"),
        address: opt_str(reply, "address"),
        requested_path: opt_str(reply, "requested_path"),
        ssh_agent: reply
            .get("ssh_agent")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        client_address: opt_str(reply, "client_address"),
        client_target: opt_str(reply, "client_target"),
        last_owner: opt_str(reply, "last_owner"),
        connections: reply
            .get("connections")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tunnel_info() {
        let dial = parse_tunnel_info(&json!({
            "flavor": "dial",
            "target": "localhost:3000",
            "client_address": "127.0.0.1:8080",
            "last_owner": "client:1",
            "connections": 3
        }))
        .unwrap();
        assert_eq!(
            dial,
            TunnelInfo {
                flavor: TunnelFlavor::Dial,
                target: Some("localhost:3000".to_owned()),
                address: None,
                requested_path: None,
                ssh_agent: false,
                client_address: Some("127.0.0.1:8080".to_owned()),
                client_target: None,
                last_owner: Some("client:1".to_owned()),
                connections: 3,
            }
        );

        let listen = parse_tunnel_info(&json!({
            "flavor": "listen",
            "address": "/run/user/1000/rex-agent.sock",
            "requested_path": "~/agent.sock",
            "ssh_agent": true,
            "client_target": "/tmp/ssh.sock",
            "connections": 1
        }))
        .unwrap();
        assert_eq!(
            listen,
            TunnelInfo {
                flavor: TunnelFlavor::Listen,
                target: None,
                address: Some("/run/user/1000/rex-agent.sock".to_owned()),
                requested_path: Some("~/agent.sock".to_owned()),
                ssh_agent: true,
                client_address: None,
                client_target: Some("/tmp/ssh.sock".to_owned()),
                last_owner: None,
                connections: 1,
            }
        );
        assert!(parse_tunnel_info(&json!({"connections": 0})).is_err());
        assert!(parse_tunnel_info(&json!({"flavor": "bogus"})).is_err());
    }
}
