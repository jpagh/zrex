use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

use crate::rex::BlockRef;
use crate::rex::control::Control;
use crate::rex::proto::ApiError;
use crate::text::{clean_one_line, clean_truncated, percent_decode, shorten_home};

pub type PendingCall = oneshot::Receiver<Result<Value>>;

pub async fn optional_reply(call: Result<PendingCall>, deadline: Instant) -> Option<Value> {
    let rx = call.ok()?;
    timeout_at(deadline, rx).await.ok()?.ok()?.ok()
}

/// Attaches the control connection to `session_id`. Mutating session, window,
/// or block RPCs require prior `attach` (or `session.bootstrap`).
pub async fn attach(ctrl: &mut Control, session_id: &str) -> Result<()> {
    ctrl.call("session.attach", json!({"session_id": session_id}))
        .await?;
    Ok(())
}

pub async fn list(ctrl: &mut Control) -> Result<Vec<Value>> {
    let reply = ctrl.call("session.list", Value::Null).await?;
    Ok(sessions_of(&reply))
}

/// `session.attach_all` lets the client read every session's view without
/// joining or mutating any session.
pub async fn list_all(ctrl: &mut Control) -> Result<Vec<Value>> {
    let reply = ctrl
        .call("session.attach_all", json!({"event_scope": "session"}))
        .await?;
    Ok(sessions_of(&reply))
}

fn sessions_of(reply: &Value) -> Vec<Value> {
    reply
        .get("sessions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

pub async fn view(ctrl: &mut Control, session_id: &str) -> Result<Value> {
    ctrl.call("session.view", json!({"session_id": session_id}))
        .await
}

pub fn start_view(ctrl: &mut Control, session_id: &str) -> Result<PendingCall> {
    ctrl.start_call("session.view", json!({"session_id": session_id}))
}

pub fn start_terminal_title(ctrl: &mut Control, block: BlockRef<'_>) -> Result<PendingCall> {
    ctrl.start_call(
        "com.superlogical.terminal.title",
        json!({"session_id": block.session_id, "block_id": block.block_id}),
    )
}

pub fn start_terminal_program_status(
    ctrl: &mut Control,
    block: BlockRef<'_>,
) -> Result<PendingCall> {
    ctrl.start_call(
        "com.superlogical.terminal.program_status",
        json!({"session_id": block.session_id, "block_id": block.block_id}),
    )
}

pub fn start_terminal_process(ctrl: &mut Control, block: BlockRef<'_>) -> Result<PendingCall> {
    ctrl.start_call(
        "com.superlogical.terminal.process",
        json!({"session_id": block.session_id, "block_id": block.block_id}),
    )
}

pub fn terminal_title_of(reply: &Value) -> Option<&str> {
    reply
        .get("title")
        .and_then(Value::as_str)
        .filter(|title| !title.is_empty())
}

/// Returns the terminal title unless its `owner` is known to have exited from
/// the pane's live process tree.
pub fn live_terminal_title<'a>(
    title_reply: &'a Value,
    process_reply: Option<&Value>,
) -> Option<&'a str> {
    let title = terminal_title_of(title_reply)?;
    let Some(owner) = title_reply.get("owner").and_then(process_identity) else {
        return Some(title);
    };
    let Some(process_reply) = process_reply else {
        return Some(title);
    };

    let mut saw_live = false;
    let live = [process_reply.get("foreground"), process_reply.get("child")]
        .into_iter()
        .flatten()
        .chain(
            process_reply
                .get("ancestors")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .filter_map(process_identity);
    for identity in live {
        saw_live = true;
        if identity == owner {
            return Some(title);
        }
    }

    let exited = process_reply
        .get("last_exit")
        .is_some_and(|value| !value.is_null());
    if saw_live || exited {
        None
    } else {
        Some(title)
    }
}

fn process_identity(value: &Value) -> Option<(i64, &str)> {
    let pid = value.get("pid")?.as_i64()?;
    let name = value.get("name")?.as_str()?;
    Some((pid, name))
}

/// Follows Rex's `com.superlogical.terminal.process` guidance: prefer `script`,
/// then `argv0`, then `name`, reduced to a short display name.
pub fn process_name(reply: &Value) -> Option<String> {
    reply
        .get("foreground")
        .and_then(label_for_process)
        .or_else(|| reply.get("child").and_then(label_for_process))
}

fn normalized_process_field(process: &Value, key: &str, strip_login_dash: bool) -> Option<String> {
    let raw = process.get(key).and_then(Value::as_str)?;
    let cleaned = clean_one_line(raw);
    let candidate = if strip_login_dash {
        cleaned.strip_prefix('-').unwrap_or(&cleaned)
    } else {
        &cleaned
    };
    let base = basename(candidate);
    let base = if strip_login_dash {
        base.strip_prefix('-').unwrap_or(base)
    } else {
        base
    };
    (!base.is_empty()).then(|| base.to_owned())
}

fn label_for_process(process: &Value) -> Option<String> {
    if process.is_null() {
        return None;
    }
    for (key, strip_login_dash) in [("script", false), ("argv0", true), ("name", false)] {
        let Some(base) = normalized_process_field(process, key, strip_login_dash) else {
            continue;
        };
        let short = clean_truncated(&base, 24);
        if !short.is_empty() {
            return Some(short);
        }
    }
    None
}

fn basename(value: &str) -> &str {
    let trimmed = value.trim_end_matches(['/', '\\']);
    trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed)
}

pub fn is_known_agent_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".js")
        .or_else(|| lower.strip_suffix(".mjs"))
        .or_else(|| lower.strip_suffix(".cjs"))
        .or_else(|| lower.strip_suffix(".py"))
        .or_else(|| lower.strip_suffix(".sh"))
        .unwrap_or(&lower);
    matches!(
        stem,
        "agy"
            | "antigravity"
            | "claude"
            | "claude-code"
            | "codex"
            | "gemini"
            | "opencode"
            | "aider"
            | "amp"
            | "goose"
            | "copilot"
            | "pi"
            | "cursor-agent"
            | "kiro"
            | "kiro-cli"
            | "droid"
            | "crush"
            | "cline"
            | "qwen"
    )
}

/// Returns true when the terminal's live process tree includes a known coding
/// agent (checking `foreground`, `child`, and `ancestors`).
pub fn has_agent_process(reply: &Value) -> bool {
    if reply.get("last_exit").is_some_and(|value| !value.is_null()) {
        return false;
    }
    [reply.get("foreground"), reply.get("child")]
        .into_iter()
        .flatten()
        .chain(
            reply
                .get("ancestors")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .any(process_entry_is_agent)
}

fn process_entry_is_agent(process: &Value) -> bool {
    if process.is_null() {
        return false;
    }
    for (key, strip_login_dash) in [
        ("script", false),
        ("argv0", true),
        ("invoked_path", false),
        ("name", false),
    ] {
        if let Some(base) = normalized_process_field(process, key, strip_login_dash)
            && is_known_agent_name(&base)
        {
            return true;
        }
    }
    false
}

/// Derives a pane's display title from its live terminal title, falling back
/// to the foreground process name (and OSC 7 working directory when a VT
/// snapshot is available).
pub fn resolved_terminal_title(
    title_reply: Option<&Value>,
    process_reply: Option<&Value>,
    screen: Option<&[u8]>,
) -> Option<String> {
    title_reply
        .and_then(|reply| live_terminal_title(reply, process_reply))
        .map(clean_one_line)
        .filter(|title| !title.is_empty())
        .or_else(|| process_pwd_title(process_reply, screen))
}

pub fn process_pwd_title(process_reply: Option<&Value>, screen: Option<&[u8]>) -> Option<String> {
    let process = process_reply.and_then(process_name);
    let pwd = screen.and_then(extract_osc_pwd);
    match (process, pwd) {
        (Some(proc_name), Some(dir)) => Some(format!("{proc_name} {dir}")),
        (Some(proc_name), None) => Some(proc_name),
        (None, Some(dir)) => Some(dir),
        (None, None) => None,
    }
}

fn extract_osc_pwd(bytes: &[u8]) -> Option<String> {
    let start = bytes.windows(4).rposition(|w| w == b"\x1b]7;")?;
    let rest = &bytes[start + 4..];
    let end = rest
        .iter()
        .position(|&b| b == 0x07)
        .into_iter()
        .chain(rest.windows(2).position(|w| w == b"\x1b\\"))
        .min()?;
    let raw = std::str::from_utf8(&rest[..end]).ok()?;
    let path = if let Some(after_scheme) = raw.strip_prefix("file://") {
        let slash = after_scheme.find('/')?;
        &after_scheme[slash..]
    } else if raw.starts_with('/') {
        raw
    } else {
        return None;
    };
    let decoded = clean_one_line(&percent_decode(path));
    if decoded.is_empty() {
        return None;
    }
    Some(shorten_home(&decoded))
}

pub fn fallback_title_for(bootstrap: &Value, view: &Value, block_id: &str) -> Option<String> {
    let window_label = windows(view)
        .into_iter()
        .find(|window| window.blocks.iter().any(|block| block.id == block_id))
        .map(|window| clean_one_line(&window.label))
        .filter(|label| !label.is_empty() && !is_default_window_label(label));
    if window_label.is_some() {
        return window_label;
    }
    bootstrap
        .get("selected_session")
        .map(label_of)
        .map(clean_one_line)
        .filter(|label| !label.is_empty())
}

pub fn is_default_window_label(label: &str) -> bool {
    label
        .strip_prefix("Window ")
        .is_some_and(|hex| hex.len() == 8 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Destroys a session. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn destroy(ctrl: &mut Control, session_id: &str) -> Result<()> {
    ctrl.call("session.destroy", json!({"session_id": session_id}))
        .await?;
    Ok(())
}

/// Renames a session. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn set_label(ctrl: &mut Control, session_id: &str, label: &str) -> Result<()> {
    ctrl.call(
        "session.set_label",
        json!({"session_id": session_id, "label": label}),
    )
    .await?;
    Ok(())
}

/// Renames a window. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn set_window_label(
    ctrl: &mut Control,
    session_id: &str,
    window_id: &str,
    label: &str,
) -> Result<()> {
    ctrl.call(
        "session.set_window_label",
        json!({"session_id": session_id, "window_id": window_id, "label": label}),
    )
    .await?;
    Ok(())
}

/// Renames a block. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn set_block_label(ctrl: &mut Control, block: BlockRef<'_>, label: &str) -> Result<()> {
    ctrl.call(
        "session.set_block_label",
        json!({"session_id": block.session_id, "block_id": block.block_id, "label": label}),
    )
    .await?;
    Ok(())
}

/// Closes a window. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn close_window(ctrl: &mut Control, session_id: &str, window_id: &str) -> Result<()> {
    ctrl.call(
        "session.close_window",
        json!({"session_id": session_id, "window_id": window_id}),
    )
    .await?;
    Ok(())
}

/// Closes a block. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn close_block(ctrl: &mut Control, block: BlockRef<'_>) -> Result<()> {
    ctrl.call(
        "block.close",
        json!({"session_id": block.session_id, "block_id": block.block_id}),
    )
    .await?;
    Ok(())
}

const MAX_TERMINAL_BLOB_BYTES: usize = 16 * 1024 * 1024;
const TERMINAL_BLOB_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecord {
    pub block_id: String,
    pub label: String,
    pub creator_name: Option<String>,
    pub flavor: Option<String>,
    pub placement: String,
    pub window_id: Option<String>,
    pub owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRecord {
    pub client_id: String,
    pub label: Option<String>,
    pub connection_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub flavor: String,
    pub target: Option<String>,
    pub address: Option<String>,
    pub requested_path: Option<String>,
    pub ssh_agent: bool,
    pub client_address: Option<String>,
    pub client_target: Option<String>,
    pub last_owner: Option<String>,
    pub connections: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPort {
    pub port: u16,
    pub address: String,
    pub protocol: String,
    pub pid: Option<u64>,
    pub process_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalPorts {
    pub status: String,
    pub ports: Vec<ListeningPort>,
}

pub async fn list_blocks(ctrl: &mut Control, session_id: &str) -> Result<Vec<BlockRecord>> {
    let reply = ctrl
        .call("session.list_blocks", json!({"session_id": session_id}))
        .await?;
    Ok(parse_block_records(&reply))
}

pub async fn list_clients(ctrl: &mut Control, session_id: &str) -> Result<Vec<ClientRecord>> {
    let reply = ctrl
        .call("session.list_clients", json!({"session_id": session_id}))
        .await?;
    Ok(parse_client_records(&reply))
}

/// Creates a detached block. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn new_block(
    ctrl: &mut Control,
    session_id: &str,
    flavor: &str,
    options: Value,
    label: Option<&str>,
) -> Result<String> {
    let mut payload = json!({
        "session_id": session_id,
        "flavor": flavor,
        "options": options,
    });
    if let Some(label) = label {
        payload["label"] = json!(label);
    }
    let reply = ctrl.call("session.new_block", payload).await?;
    reply
        .get("block_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("session.new_block returned no block_id"))
}

/// Claims or updates ownership of a block. Requires prior `session::attach` (or `session.bootstrap`).
pub async fn own_block(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    mode: &str,
) -> Result<Option<String>> {
    let reply = ctrl
        .call(
            "session.own_block",
            json!({
                "session_id": block.session_id,
                "block_ids": [block.block_id],
                "mode": mode,
            }),
        )
        .await?;
    Ok(parse_own_block_owner(&reply, block.block_id))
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

pub async fn terminal_ports(ctrl: &mut Control, block: BlockRef<'_>) -> Result<TerminalPorts> {
    let reply = match ctrl
        .call(
            "com.superlogical.terminal.ports",
            json!({
                "session_id": block.session_id,
                "block_id": block.block_id,
                "args": {},
            }),
        )
        .await
    {
        Ok(reply) => reply,
        Err(err)
            if err
                .downcast_ref::<ApiError>()
                .is_some_and(ApiError::is_method_not_found) =>
        {
            return Ok(TerminalPorts {
                status: "unsupported".to_owned(),
                ports: Vec::new(),
            });
        }
        Err(err) => return Err(err),
    };

    let full = if reply
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && let Some(blob_id) = opt_str(&reply, "id")
    {
        let raw = read_terminal_blob(ctrl, block, &blob_id).await?;
        serde_json::from_slice(&raw).map_err(|err| {
            anyhow!("invalid JSON from com.superlogical.terminal.blob_read: {err}")
        })?
    } else {
        reply
    };

    Ok(parse_terminal_ports(&full))
}

pub async fn resolve_session(
    ctrl: &mut Control,
    explicit: Option<&str>,
    env_session: Option<&str>,
) -> Result<(String, String)> {
    let sessions = list(ctrl).await?;
    resolve_session_from(&sessions, explicit, env_session)
}

fn opt_str(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn parse_block_records(reply: &Value) -> Vec<BlockRecord> {
    let Some(blocks) = reply.get("blocks").and_then(Value::as_array) else {
        return Vec::new();
    };
    blocks
        .iter()
        .filter_map(|block| {
            let block_id = block.get("block_id").and_then(Value::as_str)?.to_owned();
            Some(BlockRecord {
                block_id,
                label: block
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                creator_name: opt_str(block, "creator_name"),
                flavor: opt_str(block, "flavor"),
                placement: block
                    .get("placement")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                window_id: opt_str(block, "window_id"),
                owner: opt_str(block, "owner"),
            })
        })
        .collect()
}

fn parse_client_records(reply: &Value) -> Vec<ClientRecord> {
    let Some(clients) = reply.get("clients").and_then(Value::as_array) else {
        return Vec::new();
    };
    clients
        .iter()
        .filter_map(|client| {
            let client_id = client.get("client_id").and_then(Value::as_str)?.to_owned();
            let label = client.get("info").and_then(|info| opt_str(info, "label"));
            let connection_state = client
                .get("connection_state")
                .and_then(Value::as_str)
                .filter(|state| !state.is_empty())
                .unwrap_or("connected")
                .to_owned();
            Some(ClientRecord {
                client_id,
                label,
                connection_state,
            })
        })
        .collect()
}

fn parse_own_block_owner(reply: &Value, block_id: &str) -> Option<String> {
    if let Some(owner) = opt_str(reply, "owner") {
        return Some(owner);
    }
    if let Some(owner) = reply
        .get("owners")
        .and_then(|owners| owners.get(block_id))
        .and_then(Value::as_str)
        .filter(|owner| !owner.is_empty())
    {
        return Some(owner.to_owned());
    }
    reply
        .get("blocks")
        .and_then(Value::as_array)
        .and_then(|blocks| {
            blocks
                .iter()
                .find(|entry| entry.get("block_id").and_then(Value::as_str) == Some(block_id))
        })
        .and_then(|entry| opt_str(entry, "owner"))
}

fn parse_tunnel_info(reply: &Value) -> Result<TunnelInfo> {
    let flavor = reply
        .get("flavor")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("com.superlogical.tunnel.info returned no flavor"))?
        .to_owned();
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

fn parse_terminal_ports(reply: &Value) -> TerminalPorts {
    let status = reply
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("ok")
        .to_owned();

    let mut process_labels = HashMap::new();
    if let Some(processes) = reply.get("processes").and_then(Value::as_array) {
        for process in processes {
            if let Some(pid) = process.get("pid").and_then(Value::as_u64)
                && let Some(label) = label_for_process(process)
            {
                process_labels.insert(pid, label);
            }
        }
    }

    let ports = reply
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let protocol = entry.get("protocol").and_then(Value::as_str)?;
            if protocol != "tcp" {
                return None;
            }
            let port = entry
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|value| u16::try_from(value).ok())?;
            let address = entry
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let pid = entry.get("pid").and_then(Value::as_u64);
            let process_label = pid.and_then(|id| process_labels.get(&id).cloned());
            Some(ListeningPort {
                port,
                address,
                protocol: protocol.to_owned(),
                pid,
                process_label,
            })
        })
        .collect();

    TerminalPorts { status, ports }
}

async fn read_terminal_blob(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    blob_id: &str,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut offset: u64 = 0;

    loop {
        let reply = ctrl
            .call(
                "com.superlogical.terminal.blob_read",
                json!({
                    "session_id": block.session_id,
                    "block_id": block.block_id,
                    "args": {
                        "id": blob_id,
                        "offset": offset,
                        "max_bytes": TERMINAL_BLOB_CHUNK_BYTES,
                    },
                }),
            )
            .await?;

        let chunk = decode_blob_chunk(&reply)?;
        if bytes.len().saturating_add(chunk.len()) > MAX_TERMINAL_BLOB_BYTES {
            bail!("com.superlogical.terminal.blob_read exceeded 16 MiB limit");
        }
        bytes.extend_from_slice(&chunk);

        let eof = reply.get("eof").and_then(Value::as_bool).unwrap_or(false);
        if eof || chunk.is_empty() {
            break;
        }
        offset = reply
            .get("next_offset")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| offset.saturating_add(chunk.len() as u64));
    }

    Ok(bytes)
}

fn decode_blob_chunk(reply: &Value) -> Result<Vec<u8>> {
    let is_base64 = reply
        .get("encoding")
        .and_then(Value::as_str)
        .is_some_and(|enc| enc.eq_ignore_ascii_case("base64"));
    if let Some(encoded) = reply.get("data_base64").and_then(Value::as_str) {
        return base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|err| anyhow!("invalid base64 in terminal blob_read: {err}"));
    }
    let Some(data) = reply.get("data").and_then(Value::as_str) else {
        return Ok(Vec::new());
    };
    if is_base64 {
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|err| anyhow!("invalid base64 in terminal blob_read: {err}"))
    } else {
        Ok(data.as_bytes().to_vec())
    }
}

fn resolve_session_from(
    sessions: &[Value],
    explicit: Option<&str>,
    env_session: Option<&str>,
) -> Result<(String, String)> {
    if sessions.is_empty() {
        bail!("no sessions on server");
    }
    let selector = explicit
        .filter(|value| !value.is_empty())
        .or_else(|| env_session.filter(|value| !value.is_empty()));
    if let Some(target) = selector {
        if let Some(session) = select_session(sessions, Some(target)) {
            return Ok((id_of(session), label_of(session).to_owned()));
        }
        let known = format_session_candidates(sessions);
        bail!("no session matches {target}. The server has:\n{known}");
    }
    if sessions.len() == 1 {
        let session = &sessions[0];
        return Ok((id_of(session), label_of(session).to_owned()));
    }
    let known = format_session_candidates(sessions);
    bail!("multiple sessions exist; select one with -s/--session or REX_SESSION:\n{known}")
}

fn format_session_candidates(sessions: &[Value]) -> String {
    sessions
        .iter()
        .map(|session| format!("  {} ({})", label_of(session), id_of(session)))
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn ensure_window(
    ctrl: &mut Control,
    session_id: &str,
    selector: &str,
    block: Option<&str>,
) -> Result<(String, Option<String>)> {
    if selector == "-" {
        let window_id = new_window(ctrl, session_id, None).await?;
        return Ok((window_id, block.map(str::to_owned)));
    }
    let view = view(ctrl, session_id).await?;
    if let Some((window, block)) = resolve_window(&windows(&view), selector, block) {
        return Ok((window.id.clone(), block.map(str::to_owned)));
    }
    if block.is_none()
        && let Some((win_sel, _)) = split_window_block(selector)
        && win_sel.parse::<usize>().is_ok()
    {
        bail!("the session has no window {win_sel}");
    }
    if selector.parse::<usize>().is_ok() {
        bail!("the session has no window {selector}");
    }
    let window_id = new_window(ctrl, session_id, Some(selector)).await?;
    Ok((window_id, block.map(str::to_owned)))
}

/// `"focus": false` keeps `Rex.app` on the window it is already showing.
pub async fn new_window(
    ctrl: &mut Control,
    session_id: &str,
    label: Option<&str>,
) -> Result<String> {
    let mut payload = json!({
        "session_id": session_id,
        "focus": false,
        "layout": {"block": {"flavor": "com.superlogical.terminal.shell"}},
    });
    if let Some(label) = label {
        payload["window_label"] = json!(label);
    }
    let reply = ctrl.call("session.new_window", payload).await?;
    reply
        .get("window_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("session.new_window returned no window"))
}

pub fn matches(session: &Value, target: &str) -> bool {
    let id = id_of(session);
    id == target
        || label_of(session).eq_ignore_ascii_case(target)
        || (target.len() >= 4 && id.ends_with(target))
}

pub fn select_session<'a>(sessions: &'a [Value], target: Option<&str>) -> Option<&'a Value> {
    match target {
        Some(target) => sessions.iter().find(|session| matches(session, target)),
        None => sessions.first(),
    }
}

pub async fn find_or_create(ctrl: &mut Control, target: &str) -> Result<String> {
    let sessions = list(ctrl).await?;
    match select_session(&sessions, Some(target)) {
        Some(session) => Ok(id_of(session)),
        None => create(ctrl, Some(target)).await,
    }
}

pub async fn pick(ctrl: &mut Control, target: Option<&str>) -> Result<String> {
    let sessions = list(ctrl).await?;
    if sessions.is_empty() {
        bail!("the server has no sessions");
    }
    if let Some(session) = select_session(&sessions, target) {
        return Ok(id_of(session));
    }
    let target = target.expect("a nonempty session list has a default");
    let known = sessions
        .iter()
        .map(|session| format!("  {} ({})", label_of(session), id_of(session)))
        .collect::<Vec<_>>()
        .join("\n");
    bail!("no session matches {target}. The server has:\n{known}")
}

pub async fn create(ctrl: &mut Control, label: Option<&str>) -> Result<String> {
    let mut payload = json!({
        "initial_windows": [{
            "layout": {"block": {"flavor": "com.superlogical.terminal.shell"}},
        }],
    });
    if let Some(label) = label {
        payload["label"] = json!(label);
    }
    let reply = ctrl.call("session.create", payload).await?;
    reply
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("session.create returned no session"))
}

pub fn id_of(session: &Value) -> String {
    session
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub fn label_of(session: &Value) -> &str {
    session.get("label").and_then(Value::as_str).unwrap_or("")
}

pub fn active_window_id(view: &Value) -> Option<&str> {
    view.get("active_window_id").and_then(Value::as_str)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSummary {
    pub id: String,
    pub label: String,
    pub focused_block_id: Option<String>,
    pub active_block_id: Option<String>,
    pub blocks: Vec<BlockSummary>,
}

impl WindowSummary {
    pub fn active_or_first_block_id(&self) -> Option<&str> {
        self.active_block_id
            .as_deref()
            .or_else(|| self.blocks.first().map(|block| block.id.as_str()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSummary {
    pub id: String,
    pub label: String,
}

pub fn block_of(
    view: &Value,
    window_selector: Option<&str>,
    block_selector: Option<&str>,
) -> Option<String> {
    let windows = windows(view);
    let (window, block_sel) = match window_selector {
        Some(selector) => resolve_window(&windows, selector, block_selector)?,
        None => (select_window(view, &windows, None)?, block_selector),
    };
    match block_sel {
        Some(selector) => find_block(window, selector),
        None => window.active_or_first_block_id().map(str::to_owned),
    }
}

pub fn windows(view: &Value) -> Vec<WindowSummary> {
    let Some(windows) = view.get("windows").and_then(Value::as_array) else {
        return Vec::new();
    };
    windows
        .iter()
        .filter_map(|window| {
            let id = window.get("window_id").and_then(Value::as_str)?.to_owned();
            let label = window
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let focused_block_id = window
                .get("focused_block_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let active_block_id = window
                .get("zoomed_block_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| focused_block_id.clone());
            let mut blocks = Vec::new();
            if let Some(layers) = window.get("layers").and_then(Value::as_array) {
                for layer in layers {
                    if let Some(layer_blocks) = layer.get("blocks").and_then(Value::as_array) {
                        for block in layer_blocks {
                            if let Some(block_id) = block.get("block_id").and_then(Value::as_str) {
                                let block_label = block
                                    .get("label")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                blocks.push(BlockSummary {
                                    id: block_id.to_owned(),
                                    label: block_label.to_owned(),
                                });
                            }
                        }
                    }
                }
            }
            if blocks.is_empty()
                && let Some(active_id) = &active_block_id
            {
                blocks.push(BlockSummary {
                    id: active_id.clone(),
                    label: String::new(),
                });
            }
            Some(WindowSummary {
                id,
                label,
                focused_block_id,
                active_block_id,
                blocks,
            })
        })
        .collect()
}

/// A block's `owner` in a session view, or `None` when it has none.
pub fn owner_of(view: &Value, block_id: &str) -> Option<String> {
    let windows = view.get("windows").and_then(Value::as_array)?;
    windows
        .iter()
        .filter_map(|window| window.get("layers").and_then(Value::as_array))
        .flatten()
        .filter_map(|layer| layer.get("blocks").and_then(Value::as_array))
        .flatten()
        .find(|block| block.get("block_id").and_then(Value::as_str) == Some(block_id))
        .and_then(|block| block.get("owner").and_then(Value::as_str))
        .map(str::to_owned)
}

pub fn has_block(view: &Value, block_id: &str) -> bool {
    let Some(windows) = view.get("windows").and_then(Value::as_array) else {
        return false;
    };
    windows.iter().any(|window| {
        let focused = window
            .get("focused_block_id")
            .and_then(Value::as_str)
            .is_some_and(|id| id == block_id);
        let zoomed = window
            .get("zoomed_block_id")
            .and_then(Value::as_str)
            .is_some_and(|id| id == block_id);
        focused
            || zoomed
            || window
                .get("layers")
                .and_then(Value::as_array)
                .is_some_and(|layers| layers.iter().any(|layer| layer_holds(layer, block_id)))
    })
}

fn layer_holds(layer: &Value, block_id: &str) -> bool {
    let listed = layer
        .get("blocks")
        .and_then(Value::as_array)
        .is_some_and(|blocks| {
            blocks.iter().any(|block| {
                block
                    .get("block_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id == block_id)
            })
        });
    let drawn = layer
        .get("layout")
        .and_then(|layout| layout.get("block_id"))
        .and_then(Value::as_str)
        .is_some_and(|id| id == block_id);
    listed || drawn
}

pub fn select_window<'a>(
    view: &Value,
    windows: &'a [WindowSummary],
    selector: Option<&str>,
) -> Option<&'a WindowSummary> {
    match selector {
        Some("-") => None,
        Some(selector) => find_window(windows, selector),
        None => {
            let id = active_window_id(view)?;
            windows.iter().find(|window| window.id == id)
        }
    }
}

fn resolve_window<'a, 's>(
    windows: &'a [WindowSummary],
    selector: &'s str,
    block: Option<&'s str>,
) -> Option<(&'a WindowSummary, Option<&'s str>)> {
    if let Some(window) = find_window(windows, selector) {
        return Some((window, block));
    }
    if block.is_none() {
        let (window, block) = split_window_block(selector)?;
        return Some((find_window(windows, window)?, Some(block)));
    }
    None
}

fn find_window<'a>(windows: &'a [WindowSummary], selector: &str) -> Option<&'a WindowSummary> {
    if let Some(window) = windows.iter().find(|window| window.id == selector) {
        return Some(window);
    }
    if let Ok(number) = selector.parse::<usize>()
        && let Some(window) = number.checked_sub(1).and_then(|idx| windows.get(idx))
    {
        return Some(window);
    }
    if let Some(window) = windows.iter().find(|window| window.label == selector) {
        return Some(window);
    }
    only(
        windows
            .iter()
            .filter(|window| window.label.starts_with(selector)),
    )
}

pub fn find_block(window: &WindowSummary, selector: &str) -> Option<String> {
    if let Some(block) = window.blocks.iter().find(|block| block.id == selector) {
        return Some(block.id.clone());
    }
    if let Ok(number) = selector.parse::<usize>()
        && let Some(block) = number.checked_sub(1).and_then(|idx| window.blocks.get(idx))
    {
        return Some(block.id.clone());
    }
    if let Some(block) = window
        .blocks
        .iter()
        .find(|block| block.label.eq_ignore_ascii_case(selector))
    {
        return Some(block.id.clone());
    }
    if let Some(block) = only(
        window
            .blocks
            .iter()
            .filter(|block| !block.label.is_empty() && block.label.starts_with(selector)),
    ) {
        return Some(block.id.clone());
    }
    if selector.len() >= 4
        && let Some(block) = only(
            window
                .blocks
                .iter()
                .filter(|block| block.id.ends_with(selector)),
        )
    {
        return Some(block.id.clone());
    }
    None
}

fn split_window_block(selector: &str) -> Option<(&str, &str)> {
    let (win, blk) = selector.split_once('.')?;
    (!win.is_empty() && !blk.is_empty()).then_some((win, blk))
}

fn only<T>(mut iter: impl Iterator<Item = T>) -> Option<T> {
    match (iter.next(), iter.next()) {
        (Some(item), None) => Some(item),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rex::test_support::{accept_ws, bind_tcp, handshake_control};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    fn session(id: &str, label: &str) -> Value {
        json!({"session_id": id, "label": label})
    }

    fn sample_view(labels: &[&str], active: &str) -> Value {
        json!({
            "active_window_id": format!("window:{active}"),
            "windows": labels
                .iter()
                .map(|label| json!({
                    "window_id": format!("window:{label}"),
                    "label": label,
                    "focused_block_id": format!("block:{label}"),
                }))
                .collect::<Vec<_>>(),
        })
    }

    #[test]
    fn reads_a_blocks_owner() {
        let view = json!({
            "windows": [{
                "window_id": "window:1",
                "layers": [{"blocks": [
                    {"block_id": "block:1", "owner": "client:2"},
                    {"block_id": "block:2"}
                ]}]
            }]
        });
        assert_eq!(owner_of(&view, "block:1").as_deref(), Some("client:2"));
        assert_eq!(owner_of(&view, "block:2"), None);
        assert_eq!(owner_of(&view, "block:3"), None);
    }

    #[test]
    fn names_match_a_label_an_id_or_the_tail_of_an_id() {
        let work = session("session:01a1a9ff-0560", "work");
        assert!(matches(&work, "work"));
        assert!(matches(&work, "WORK"));
        assert!(matches(&work, "session:01a1a9ff-0560"));
        assert!(matches(&work, "0560"));
        assert!(!matches(&work, "056"));
        assert!(!matches(&work, "rest"));
    }

    #[test]
    fn reads_windows_in_order() {
        let read = windows(&sample_view(&["one", "two"], "one"));
        assert_eq!(read.len(), 2);
        assert_eq!(read[1].id, "window:two");
        assert_eq!(read[1].label, "two");
    }

    #[test]
    fn finds_a_window_by_number_or_label() {
        let view = sample_view(&["build", "logs", "logs-old"], "build");
        let windows = windows(&view);
        let id = |selector| select_window(&view, &windows, selector).map(|w| w.id.as_str());
        assert_eq!(id(Some("2")), Some("window:logs"));
        assert_eq!(id(Some("0")), None);
        assert_eq!(id(Some("4")), None);
        assert_eq!(id(Some("logs")), Some("window:logs"));
        assert_eq!(id(Some("log")), None);
        assert_eq!(id(Some("build")), Some("window:build"));
        assert_eq!(id(Some("nope")), None);
    }

    #[test]
    fn shows_the_block_of_the_named_window_and_split() {
        let view = json!({
            "active_window_id": "window:build",
            "windows": [
                {
                    "window_id": "window:build",
                    "label": "build",
                    "focused_block_id": "block:1111",
                    "layers": [{
                        "layer_id": "layer:1",
                        "blocks": [
                            {"block_id": "block:1111", "label": "shell"},
                            {"block_id": "block:2222", "label": "watch"},
                        ]
                    }]
                },
                {
                    "window_id": "window:logs",
                    "label": "logs",
                    "focused_block_id": "block:3333",
                    "zoomed_block_id": "block:zoomed",
                }
            ]
        });
        assert_eq!(block_of(&view, None, None).as_deref(), Some("block:1111"));
        assert_eq!(
            block_of(&view, Some("1.2"), None).as_deref(),
            Some("block:2222")
        );
        assert_eq!(
            block_of(&view, Some("build.watch"), None).as_deref(),
            Some("block:2222")
        );
        assert_eq!(
            block_of(&view, Some("1"), Some("2")).as_deref(),
            Some("block:2222")
        );
        assert_eq!(
            block_of(&view, None, Some("2")).as_deref(),
            Some("block:2222")
        );
        assert_eq!(
            block_of(&view, None, Some("2222")).as_deref(),
            Some("block:2222")
        );
        assert_eq!(
            block_of(&view, Some("2"), None).as_deref(),
            Some("block:zoomed")
        );
        assert_eq!(
            block_of(&view, Some("logs"), None).as_deref(),
            Some("block:zoomed")
        );
        assert_eq!(block_of(&view, Some("1.3"), None), None);
        assert_eq!(block_of(&view, Some("nope"), None), None);
    }

    #[test]
    fn finds_a_block_in_any_window_or_layer() {
        let view = json!({
            "windows": [{
                "window_id": "window:one",
                "label": "one",
                "focused_block_id": "block:one",
                "layers": [{
                    "layer_id": "layer:one",
                    "blocks": [{"block_id": "block:one"}, {"block_id": "block:two"}],
                }],
            }],
        });
        assert!(has_block(&view, "block:two"));
        assert!(!has_block(&view, "block:three"));
        assert!(!has_block(&json!({}), "block:one"));
    }

    #[tokio::test]
    async fn picks_creates_and_ensures_windows() {
        let (listener, server) = bind_tcp().await;

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_ws(stream).await;
            handshake_control(&mut ws, None).await.unwrap();

            while let Some(Ok(Message::Text(text))) = ws.next().await {
                let req: Value = serde_json::from_str(&text).unwrap();
                let id = req["id"].as_str().unwrap();
                let method = req["method"].as_str().unwrap();
                let payload = match method {
                    "session.list" => json!({
                        "sessions": [{"session_id": "session:1111-aaaa", "label": "work"}]
                    }),
                    "session.create" => {
                        if let Some(label) = req["payload"].get("label").and_then(Value::as_str) {
                            json!({"session_id": format!("session:2222-{label}")})
                        } else {
                            json!({"session_id": "session:2222-default"})
                        }
                    }
                    "session.view" => json!({
                        "active_window_id": "window:1",
                        "windows": [{"window_id": "window:1", "label": "editor", "focused_block_id": "block:1"}]
                    }),
                    "session.new_window" => {
                        assert_eq!(req["payload"]["focus"], json!(false));
                        if let Some(label) =
                            req["payload"].get("window_label").and_then(Value::as_str)
                        {
                            json!({"window_id": format!("window:{label}")})
                        } else {
                            json!({"window_id": "window:default"})
                        }
                    }
                    "session.set_label" => {
                        assert_eq!(req["payload"]["session_id"], "session:1111-aaaa");
                        assert_eq!(req["payload"]["label"], "renamed-session");
                        json!({"revision": 2})
                    }
                    "session.set_window_label" => {
                        assert_eq!(req["payload"]["session_id"], "session:1111-aaaa");
                        assert_eq!(req["payload"]["window_id"], "window:1");
                        assert_eq!(req["payload"]["label"], "renamed-window");
                        json!({"revision": 3})
                    }
                    "session.set_block_label" => {
                        assert_eq!(req["payload"]["session_id"], "session:1111-aaaa");
                        assert_eq!(req["payload"]["block_id"], "block:1");
                        assert_eq!(req["payload"]["label"], "");
                        json!({"revision": 4})
                    }
                    "session.close_window" => {
                        assert_eq!(req["payload"]["session_id"], "session:1111-aaaa");
                        assert_eq!(req["payload"]["window_id"], "window:1");
                        json!({"revision": 5})
                    }
                    "block.close" => {
                        assert_eq!(req["payload"]["session_id"], "session:1111-aaaa");
                        assert_eq!(req["payload"]["block_id"], "block:1");
                        json!({"block_id": "block:1", "revision": 6})
                    }
                    "com.superlogical.terminal.program_status" => {
                        assert_eq!(req["payload"]["session_id"], "session:1111-aaaa");
                        assert_eq!(req["payload"]["block_id"], "block:1");
                        json!({"status": "running"})
                    }
                    other => panic!("unexpected method {other}"),
                };
                ws.send(Message::text(
                    json!({"type": "response", "id": id, "seq": 0, "payload": payload}).to_string(),
                ))
                .await
                .unwrap();
            }
        });

        let (mut ctrl, _events) = Control::connect(&server, None).await.unwrap();

        assert_eq!(pick(&mut ctrl, None).await.unwrap(), "session:1111-aaaa");
        assert_eq!(
            pick(&mut ctrl, Some("aaaa")).await.unwrap(),
            "session:1111-aaaa"
        );
        assert!(pick(&mut ctrl, Some("missing")).await.is_err());

        assert_eq!(
            find_or_create(&mut ctrl, "work").await.unwrap(),
            "session:1111-aaaa"
        );
        assert_eq!(
            find_or_create(&mut ctrl, "fresh").await.unwrap(),
            "session:2222-fresh"
        );
        assert_eq!(
            create(&mut ctrl, None).await.unwrap(),
            "session:2222-default"
        );
        assert_eq!(
            create(&mut ctrl, Some("named")).await.unwrap(),
            "session:2222-named"
        );

        assert_eq!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "1", None)
                .await
                .unwrap(),
            ("window:1".to_owned(), None)
        );
        assert_eq!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "1.2", None)
                .await
                .unwrap(),
            ("window:1".to_owned(), Some("2".to_owned()))
        );
        assert_eq!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "1", Some("2"))
                .await
                .unwrap(),
            ("window:1".to_owned(), Some("2".to_owned()))
        );
        assert!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "2", None)
                .await
                .is_err()
        );
        assert!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "2.1", None)
                .await
                .is_err()
        );
        assert_eq!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "logs", None)
                .await
                .unwrap(),
            ("window:logs".to_owned(), None)
        );
        assert_eq!(
            ensure_window(&mut ctrl, "session:1111-aaaa", "-", None)
                .await
                .unwrap(),
            ("window:default".to_owned(), None)
        );

        set_label(&mut ctrl, "session:1111-aaaa", "renamed-session")
            .await
            .unwrap();
        set_window_label(&mut ctrl, "session:1111-aaaa", "window:1", "renamed-window")
            .await
            .unwrap();
        set_block_label(&mut ctrl, BlockRef::new("session:1111-aaaa", "block:1"), "")
            .await
            .unwrap();
        close_window(&mut ctrl, "session:1111-aaaa", "window:1")
            .await
            .unwrap();
        close_block(&mut ctrl, BlockRef::new("session:1111-aaaa", "block:1"))
            .await
            .unwrap();
        let status =
            start_terminal_program_status(&mut ctrl, BlockRef::new("session:1111-aaaa", "block:1"))
                .unwrap()
                .await
                .unwrap()
                .unwrap();
        assert_eq!(status["status"], "running");
    }

    #[test]
    fn filters_stale_terminal_titles_using_process_owner() {
        let pi_title = json!({
            "title": "π - jack",
            "owner": {"pid": 420, "name": "node"}
        });
        let pi_running = json!({
            "last_exit": null,
            "foreground": {"pid": 420, "name": "node"},
            "child": {"pid": 100, "name": "login"},
            "ancestors": [{"pid": 200, "name": "zsh"}]
        });
        assert_eq!(
            live_terminal_title(&pi_title, Some(&pi_running)),
            Some("π - jack")
        );

        let pi_in_ancestors = json!({
            "last_exit": null,
            "foreground": {"pid": 500, "name": "cargo"},
            "ancestors": [{"pid": 420, "name": "node"}, {"pid": 200, "name": "zsh"}]
        });
        assert_eq!(
            live_terminal_title(&pi_title, Some(&pi_in_ancestors)),
            Some("π - jack")
        );

        // Process exited back to zsh -> stale title is dropped.
        let back_to_zsh = json!({
            "last_exit": null,
            "foreground": {"pid": 200, "name": "zsh"},
            "child": {"pid": 100, "name": "login"}
        });
        assert_eq!(live_terminal_title(&pi_title, Some(&back_to_zsh)), None);

        // PID reused by a different executable name -> still stale.
        let reused_pid = json!({
            "last_exit": null,
            "foreground": {"pid": 420, "name": "zsh"}
        });
        assert_eq!(live_terminal_title(&pi_title, Some(&reused_pid)), None);

        // Terminal exited completely -> stale.
        let exited = json!({
            "last_exit": {"exit_code": 0},
            "foreground": null,
            "child": null
        });
        assert_eq!(live_terminal_title(&pi_title, Some(&exited)), None);

        // Missing owner or unreadable process list preserves the title.
        let unowned = json!({"title": "manual title"});
        assert_eq!(
            live_terminal_title(&unowned, Some(&back_to_zsh)),
            Some("manual title")
        );
        assert_eq!(live_terminal_title(&pi_title, None), Some("π - jack"));
        assert_eq!(
            live_terminal_title(&pi_title, Some(&json!({"last_exit": null}))),
            Some("π - jack")
        );
    }

    #[test]
    fn process_name_prefers_script_then_argv0_then_name() {
        assert_eq!(
            process_name(&json!({
                "foreground": {
                    "script": "/opt/homebrew/bin/agy",
                    "argv0": "node",
                    "name": "node"
                }
            }))
            .as_deref(),
            Some("agy")
        );
        assert_eq!(
            process_name(&json!({
                "foreground": {
                    "argv0": "-zsh",
                    "name": "zsh"
                }
            }))
            .as_deref(),
            Some("zsh")
        );
        assert_eq!(
            process_name(&json!({
                "foreground": {
                    "argv0": "/bin/zsh",
                    "name": "zsh"
                }
            }))
            .as_deref(),
            Some("zsh")
        );
        assert_eq!(
            process_name(&json!({
                "foreground": null,
                "child": {
                    "argv0": "",
                    "name": "fish"
                }
            }))
            .as_deref(),
            Some("fish")
        );
        assert_eq!(
            process_name(&json!({"foreground": null, "child": null})),
            None
        );
    }

    #[test]
    fn fallback_title_prefers_custom_window_label_and_falls_back_to_session_label() {
        let view = json!({
            "windows": [
                {
                    "window_id": "window:1",
                    "label": "Antigravity ~/Projects/zrex",
                    "layers": [{"blocks": [{"block_id": "block:1"}]}]
                },
                {
                    "window_id": "window:2",
                    "label": "Window 1234abcd",
                    "layers": [{"blocks": [{"block_id": "block:2"}]}]
                }
            ]
        });
        let bootstrap = json!({
            "selected_session": {
                "label": "work",
                "view": view
            }
        });
        assert_eq!(
            fallback_title_for(&bootstrap, &view, "block:1").as_deref(),
            Some("Antigravity ~/Projects/zrex")
        );
        assert_eq!(
            fallback_title_for(&bootstrap, &view, "block:2").as_deref(),
            Some("work")
        );
    }

    #[test]
    fn resolved_terminal_title_prefers_live_title_then_process_and_osc7_pwd() {
        let process = json!({"foreground": {"pid": 200, "argv0": "-zsh", "name": "zsh"}});
        let screen = b"hello\x1b]7;file://MacBook.local/tmp/my%20dir\x07world";
        let live = json!({"title": "vim", "owner": {"pid": 200, "name": "zsh"}});
        let stale = json!({"title": "old", "owner": {"pid": 999, "name": "node"}});

        assert_eq!(
            resolved_terminal_title(Some(&live), Some(&process), Some(screen)).as_deref(),
            Some("vim")
        );
        assert_eq!(
            resolved_terminal_title(Some(&stale), Some(&process), Some(screen)).as_deref(),
            Some("zsh /tmp/my dir")
        );
        assert_eq!(
            resolved_terminal_title(Some(&stale), Some(&process), None).as_deref(),
            Some("zsh")
        );
        assert_eq!(
            process_pwd_title(Some(&process), Some(b"no osc7")).as_deref(),
            Some("zsh")
        );
    }

    #[test]
    fn detects_known_agent_processes_across_fields_and_ancestors() {
        assert!(has_agent_process(&json!({
            "last_exit": null,
            "foreground": {"pid": 200, "name": "agy"}
        })));
        assert!(has_agent_process(&json!({
            "last_exit": null,
            "foreground": {
                "pid": 201,
                "name": "node",
                "script": "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js"
            }
        })));
        assert!(has_agent_process(&json!({
            "last_exit": null,
            "foreground": {
                "pid": 202,
                "name": "2.1.76",
                "argv0": "claude",
                "script": "/opt/claude/cli.js"
            }
        })));
        assert!(has_agent_process(&json!({
            "last_exit": null,
            "foreground": {
                "pid": 203,
                "name": "node",
                "invoked_path": "/opt/homebrew/bin/gemini"
            }
        })));
        assert!(has_agent_process(&json!({
            "last_exit": null,
            "foreground": {"pid": 300, "name": "cargo"},
            "ancestors": [
                {"pid": 250, "name": "zsh"},
                {"pid": 200, "name": "claude"}
            ],
            "child": {"pid": 100, "name": "login"}
        })));
        assert!(!has_agent_process(&json!({
            "last_exit": {"exit_code": 0},
            "foreground": {"pid": 200, "name": "claude"}
        })));
        assert!(!has_agent_process(&json!({
            "last_exit": null,
            "foreground": {"pid": 200, "argv0": "-zsh", "name": "zsh"},
            "child": {"pid": 100, "name": "login"}
        })));
    }

    #[test]
    fn parses_block_records_client_records_and_tunnel_info() {
        let blocks = parse_block_records(&json!({
            "blocks": [
                {
                    "block_id": "block:tun1",
                    "label": "fwd -L 8080:localhost:3000",
                    "creator_name": "com.superlogical.tunnel",
                    "flavor": "com.superlogical.tunnel.dial",
                    "placement": "detached",
                    "owner": "client:1"
                },
                {
                    "block_id": "block:term1",
                    "label": "shell",
                    "placement": "window",
                    "window_id": "window:1"
                }
            ]
        }));
        assert_eq!(
            blocks,
            vec![
                BlockRecord {
                    block_id: "block:tun1".to_owned(),
                    label: "fwd -L 8080:localhost:3000".to_owned(),
                    creator_name: Some("com.superlogical.tunnel".to_owned()),
                    flavor: Some("com.superlogical.tunnel.dial".to_owned()),
                    placement: "detached".to_owned(),
                    window_id: None,
                    owner: Some("client:1".to_owned()),
                },
                BlockRecord {
                    block_id: "block:term1".to_owned(),
                    label: "shell".to_owned(),
                    creator_name: None,
                    flavor: None,
                    placement: "window".to_owned(),
                    window_id: Some("window:1".to_owned()),
                    owner: None,
                },
            ]
        );

        let clients = parse_client_records(&json!({
            "clients": [
                {
                    "client_id": "client:1",
                    "info": {"kind": "cli", "label": "workstation"}
                },
                {
                    "client_id": "client:2",
                    "info": {"kind": "cli", "label": "laptop"},
                    "connection_state": "lost"
                }
            ]
        }));
        assert_eq!(
            clients,
            vec![
                ClientRecord {
                    client_id: "client:1".to_owned(),
                    label: Some("workstation".to_owned()),
                    connection_state: "connected".to_owned(),
                },
                ClientRecord {
                    client_id: "client:2".to_owned(),
                    label: Some("laptop".to_owned()),
                    connection_state: "lost".to_owned(),
                },
            ]
        );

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
                flavor: "dial".to_owned(),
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
                flavor: "listen".to_owned(),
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

        assert_eq!(
            parse_own_block_owner(&json!({"owner": "client:9"}), "block:1").as_deref(),
            Some("client:9")
        );
        assert_eq!(
            parse_own_block_owner(&json!({"owners": {"block:1": "client:8"}}), "block:1")
                .as_deref(),
            Some("client:8")
        );
        assert_eq!(
            parse_own_block_owner(
                &json!({"blocks": [{"block_id": "block:1", "owner": "client:7"}]}),
                "block:1"
            )
            .as_deref(),
            Some("client:7")
        );
        assert_eq!(
            parse_own_block_owner(&json!({"revision": 4}), "block:1"),
            None
        );
    }

    #[test]
    fn parses_terminal_ports_and_process_labels() {
        let parsed = parse_terminal_ports(&json!({
            "status": "ok",
            "ports": [
                {"port": 3000, "address": "127.0.0.1", "protocol": "tcp", "pid": 10},
                {"port": 5173, "address": "::1", "protocol": "tcp", "pid": 20},
                {"port": 8080, "address": "0.0.0.0", "protocol": "tcp", "pid": 30},
                {"port": 9000, "address": "127.0.0.1", "protocol": "tcp", "pid": 99},
                {"port": 5353, "address": "0.0.0.0", "protocol": "udp", "pid": 10}
            ],
            "processes": [
                {"pid": 10, "script": "/app/server.js", "argv0": "node", "name": "node"},
                {"pid": 20, "script": "", "argv0": "/usr/bin/vite", "name": "node"},
                {"pid": 30, "name": "python3"}
            ]
        }));
        assert_eq!(parsed.status, "ok");
        assert_eq!(
            parsed.ports,
            vec![
                ListeningPort {
                    port: 3000,
                    address: "127.0.0.1".to_owned(),
                    protocol: "tcp".to_owned(),
                    pid: Some(10),
                    process_label: Some("server.js".to_owned()),
                },
                ListeningPort {
                    port: 5173,
                    address: "::1".to_owned(),
                    protocol: "tcp".to_owned(),
                    pid: Some(20),
                    process_label: Some("vite".to_owned()),
                },
                ListeningPort {
                    port: 8080,
                    address: "0.0.0.0".to_owned(),
                    protocol: "tcp".to_owned(),
                    pid: Some(30),
                    process_label: Some("python3".to_owned()),
                },
                ListeningPort {
                    port: 9000,
                    address: "127.0.0.1".to_owned(),
                    protocol: "tcp".to_owned(),
                    pid: Some(99),
                    process_label: None,
                },
            ]
        );
    }

    #[test]
    fn resolve_session_handles_single_multiple_and_explicit() {
        let empty: Vec<Value> = Vec::new();
        assert!(
            resolve_session_from(&empty, None, None)
                .unwrap_err()
                .to_string()
                .contains("no sessions on server")
        );

        let single = vec![session("session:1111", "work")];
        assert_eq!(
            resolve_session_from(&single, None, None).unwrap(),
            ("session:1111".to_owned(), "work".to_owned())
        );

        let multiple = vec![
            session("session:1111", "work"),
            session("session:2222", "staging"),
        ];
        let ambiguous = resolve_session_from(&multiple, None, None)
            .unwrap_err()
            .to_string();
        assert!(ambiguous.contains("work"));
        assert!(ambiguous.contains("staging"));

        assert_eq!(
            resolve_session_from(&multiple, Some("staging"), Some("work")).unwrap(),
            ("session:2222".to_owned(), "staging".to_owned())
        );
        assert_eq!(
            resolve_session_from(&multiple, None, Some("work")).unwrap(),
            ("session:1111".to_owned(), "work".to_owned())
        );
        assert!(resolve_session_from(&multiple, Some("missing"), None).is_err());
    }

    #[tokio::test]
    async fn tunnel_and_terminal_port_rpcs_handle_blob_read_and_method_not_found() {
        let (listener, server) = bind_tcp().await;

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_ws(stream).await;
            handshake_control(&mut ws, None).await.unwrap();

            let full_ports_json = json!({
                "status": "ok",
                "ports": [
                    {"port": 4000, "address": "127.0.0.1", "protocol": "tcp", "pid": 42},
                    {"port": 53, "address": "127.0.0.1", "protocol": "udp", "pid": 42}
                ],
                "processes": [
                    {"pid": 42, "script": "/srv/api.py", "name": "python3"}
                ]
            })
            .to_string();
            let split = full_ports_json.len() / 2;

            while let Some(Ok(Message::Text(text))) = ws.next().await {
                let req: Value = serde_json::from_str(&text).unwrap();
                let id = req["id"].as_str().unwrap();
                let method = req["method"].as_str().unwrap();

                let response = match method {
                    "session.list_blocks" => json!({
                        "type": "response",
                        "id": id,
                        "seq": 0,
                        "payload": {
                            "blocks": [{
                                "block_id": "block:tun1",
                                "label": "fwd -L 8080:localhost:3000",
                                "creator_name": "com.superlogical.tunnel",
                                "flavor": "com.superlogical.tunnel.dial",
                                "placement": "detached",
                                "owner": "client:test"
                            }]
                        }
                    }),
                    "session.list_clients" => json!({
                        "type": "response",
                        "id": id,
                        "seq": 0,
                        "payload": {
                            "clients": [{
                                "client_id": "client:test",
                                "info": {"label": "devbox"}
                            }]
                        }
                    }),
                    "session.new_block" => {
                        assert_eq!(req["payload"]["session_id"], "session:1");
                        assert_eq!(req["payload"]["flavor"], "com.superlogical.tunnel.dial");
                        assert_eq!(req["payload"]["label"], "fwd -L 8080:localhost:3000");
                        json!({
                            "type": "response",
                            "id": id,
                            "seq": 0,
                            "payload": {"block_id": "block:new1", "revision": 2}
                        })
                    }
                    "session.own_block" => {
                        assert_eq!(req["payload"]["session_id"], "session:1");
                        assert_eq!(req["payload"]["block_ids"], json!(["block:tun1"]));
                        assert_eq!(req["payload"]["mode"], "take");
                        json!({
                            "type": "response",
                            "id": id,
                            "seq": 0,
                            "payload": {"owner": "client:test"}
                        })
                    }
                    "com.superlogical.tunnel.info" => {
                        assert_eq!(req["payload"]["args"], json!({}));
                        json!({
                            "type": "response",
                            "id": id,
                            "seq": 0,
                            "payload": {
                                "flavor": "dial",
                                "target": "localhost:3000",
                                "connections": 2
                            }
                        })
                    }
                    "com.superlogical.terminal.ports" => {
                        let block_id = req["payload"]["block_id"].as_str().unwrap();
                        if block_id == "block:unsupported" {
                            json!({
                                "type": "response",
                                "id": id,
                                "seq": 0,
                                "error": {
                                    "code": "method_not_found",
                                    "message": "unknown method",
                                    "status": 404
                                }
                            })
                        } else {
                            json!({
                                "type": "response",
                                "id": id,
                                "seq": 0,
                                "payload": {
                                    "status": "ok",
                                    "truncated": true,
                                    "id": "blob:ports1"
                                }
                            })
                        }
                    }
                    "com.superlogical.terminal.blob_read" => {
                        assert_eq!(req["payload"]["args"]["id"], "blob:ports1");
                        let offset = req["payload"]["args"]["offset"].as_u64().unwrap() as usize;
                        if offset == 0 {
                            json!({
                                "type": "response",
                                "id": id,
                                "seq": 0,
                                "payload": {
                                    "data": &full_ports_json[..split],
                                    "eof": false
                                }
                            })
                        } else {
                            json!({
                                "type": "response",
                                "id": id,
                                "seq": 0,
                                "payload": {
                                    "data": &full_ports_json[offset..],
                                    "eof": true
                                }
                            })
                        }
                    }
                    other => panic!("unexpected method {other}"),
                };

                ws.send(Message::text(response.to_string())).await.unwrap();
            }
        });

        let (mut ctrl, _events) = Control::connect(&server, None).await.unwrap();

        let blocks = list_blocks(&mut ctrl, "session:1").await.unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].block_id, "block:tun1");

        let clients = list_clients(&mut ctrl, "session:1").await.unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].connection_state, "connected");
        assert_eq!(clients[0].label.as_deref(), Some("devbox"));

        let created = new_block(
            &mut ctrl,
            "session:1",
            "com.superlogical.tunnel.dial",
            json!({"host": "localhost", "port": 3000}),
            Some("fwd -L 8080:localhost:3000"),
        )
        .await
        .unwrap();
        assert_eq!(created, "block:new1");

        let owner = own_block(&mut ctrl, BlockRef::new("session:1", "block:tun1"), "take")
            .await
            .unwrap();
        assert_eq!(owner.as_deref(), Some("client:test"));

        let info = tunnel_info(&mut ctrl, BlockRef::new("session:1", "block:tun1"))
            .await
            .unwrap();
        assert_eq!(info.flavor, "dial");
        assert_eq!(info.target.as_deref(), Some("localhost:3000"));
        assert_eq!(info.connections, 2);

        let unsupported =
            terminal_ports(&mut ctrl, BlockRef::new("session:1", "block:unsupported"))
                .await
                .unwrap();
        assert_eq!(
            unsupported,
            TerminalPorts {
                status: "unsupported".to_owned(),
                ports: Vec::new(),
            }
        );

        let truncated = terminal_ports(&mut ctrl, BlockRef::new("session:1", "block:term1"))
            .await
            .unwrap();
        assert_eq!(
            truncated,
            TerminalPorts {
                status: "ok".to_owned(),
                ports: vec![ListeningPort {
                    port: 4000,
                    address: "127.0.0.1".to_owned(),
                    protocol: "tcp".to_owned(),
                    pid: Some(42),
                    process_label: Some("api.py".to_owned()),
                }],
            }
        );
    }
}
