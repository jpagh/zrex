use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::rex::control::{CALL_TIME, CallTimeout, Control, PendingCall};
use crate::rex::proto::ApiError;
use crate::rex::{BlockRef, format_timeout};
use crate::text::{clean_one_line, clean_truncated, percent_decode, shorten_home};

use super::{label_of, opt_str, view};

pub const MAX_BLOB_BYTES: usize = 983_040;
/// Cap total reassembled blob/clipboard size so a misbehaving server cannot
/// cause unbounded memory growth.
pub const MAX_TOTAL_BLOB_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPort {
    pub port: u16,
    pub address: String,
    pub protocol: String,
    pub pid: Option<u64>,
    pub process_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortsStatus {
    Ok,
    Unsupported,
    Other(String),
}

impl PortsStatus {
    pub fn parse(raw: &str) -> Self {
        match raw {
            "ok" => Self::Ok,
            "unsupported" => Self::Unsupported,
            other => Self::Other(other.to_owned()),
        }
    }

    pub fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalPorts {
    pub status: PortsStatus,
    pub ports: Vec<ListeningPort>,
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

pub fn start_terminal_title(ctrl: &mut Control, block: BlockRef<'_>) -> Result<PendingCall> {
    ctrl.start_call_guarded(
        "com.superlogical.terminal.title",
        json!({"session_id": block.session_id, "block_id": block.block_id}),
    )
}

pub fn start_terminal_program_status(
    ctrl: &mut Control,
    block: BlockRef<'_>,
) -> Result<PendingCall> {
    ctrl.start_call_guarded(
        "com.superlogical.terminal.program_status",
        json!({"session_id": block.session_id, "block_id": block.block_id}),
    )
}

pub fn start_terminal_process(ctrl: &mut Control, block: BlockRef<'_>) -> Result<PendingCall> {
    ctrl.start_call_guarded(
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
                status: PortsStatus::Unsupported,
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
        let raw = read_blob(
            ctrl,
            block,
            "com.superlogical.terminal.blob_read",
            json!(blob_id),
            Vec::new(),
        )
        .await?;
        serde_json::from_slice(&raw).map_err(|err| {
            anyhow!("invalid JSON from com.superlogical.terminal.blob_read: {err}")
        })?
    } else {
        reply
    };

    Ok(parse_terminal_ports(&full))
}

fn parse_terminal_ports(reply: &Value) -> TerminalPorts {
    let status = PortsStatus::parse(reply.get("status").and_then(Value::as_str).unwrap_or("ok"));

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

pub async fn read_blob(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    method: &str,
    blob_id: Value,
    initial: Vec<u8>,
) -> Result<Vec<u8>> {
    read_blob_with_limits(
        ctrl,
        block,
        method,
        blob_id,
        initial,
        Instant::now() + CALL_TIME,
        MAX_TOTAL_BLOB_BYTES,
    )
    .await
}

pub async fn read_blob_with_limits(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    method: &str,
    blob_id: Value,
    mut bytes: Vec<u8>,
    deadline: Instant,
    max_total_bytes: usize,
) -> Result<Vec<u8>> {
    if bytes.len() > max_total_bytes {
        bail!("{method} exceeded maximum size of {max_total_bytes} bytes");
    }
    let mut offset = bytes.len() as u64;

    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                anyhow::Error::new(CallTimeout(format!(
                    "the server did not finish {method} within {}",
                    format_timeout(CALL_TIME)
                )))
            })?;
        let reply = ctrl
            .call_with_timeout(
                method,
                json!({
                    "session_id": block.session_id,
                    "block_id": block.block_id,
                    "args": {
                        "id": blob_id,
                        "offset": offset,
                        "max_bytes": MAX_BLOB_BYTES,
                    },
                }),
                remaining,
            )
            .await?;

        let chunk = decode_blob_chunk(&reply)?;
        if bytes.len().saturating_add(chunk.len()) > max_total_bytes {
            bail!("{method} exceeded maximum size of {max_total_bytes} bytes");
        }
        bytes.extend_from_slice(&chunk);

        let eof = reply.get("eof").and_then(Value::as_bool).unwrap_or(true);
        if eof {
            break;
        }
        if chunk.is_empty() {
            bail!("{method} returned empty chunk before eof");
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

pub fn active_window_id(view: &Value) -> Option<&str> {
    view.get("active_window_id").and_then(Value::as_str)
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

/// Resolves a terminal block across all windows in `view` by exact ID, label,
/// label prefix, 4+ character ID suffix, or window/block selector fallback.
pub fn resolve_block(view: &Value, selector: &str) -> Result<String> {
    let windows = windows(view);
    let all_blocks: Vec<&BlockSummary> = windows.iter().flat_map(|w| w.blocks.iter()).collect();

    if let Some(exact) = all_blocks.iter().find(|b| b.id == selector) {
        return Ok(exact.id.clone());
    }

    let label_matches: Vec<&BlockSummary> = all_blocks
        .iter()
        .copied()
        .filter(|b| !b.label.is_empty() && b.label.eq_ignore_ascii_case(selector))
        .collect();
    if label_matches.len() == 1 {
        return Ok(label_matches[0].id.clone());
    }
    if label_matches.len() > 1 {
        bail!("block label `{selector}` is ambiguous across windows");
    }

    let prefix_matches: Vec<&BlockSummary> = all_blocks
        .iter()
        .copied()
        .filter(|b| !b.label.is_empty() && b.label.starts_with(selector))
        .collect();
    if prefix_matches.len() == 1 {
        return Ok(prefix_matches[0].id.clone());
    }

    if selector.len() >= 4 {
        let suffix_matches: Vec<&BlockSummary> = all_blocks
            .iter()
            .copied()
            .filter(|b| b.id.ends_with(selector))
            .collect();
        if suffix_matches.len() == 1 {
            return Ok(suffix_matches[0].id.clone());
        }
        if suffix_matches.len() > 1 {
            bail!("block ID suffix `{selector}` is ambiguous");
        }
    }

    if let Some(block_id) =
        block_of(view, Some(selector), None).or_else(|| block_of(view, None, Some(selector)))
    {
        return Ok(block_id);
    }

    bail!("no terminal block matches `{selector}` in session")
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

        let back_to_zsh = json!({
            "last_exit": null,
            "foreground": {"pid": 200, "name": "zsh"},
            "child": {"pid": 100, "name": "login"}
        });
        assert_eq!(live_terminal_title(&pi_title, Some(&back_to_zsh)), None);

        let reused_pid = json!({
            "last_exit": null,
            "foreground": {"pid": 420, "name": "zsh"}
        });
        assert_eq!(live_terminal_title(&pi_title, Some(&reused_pid)), None);

        let exited = json!({
            "last_exit": {"exit_code": 0},
            "foreground": null,
            "child": null
        });
        assert_eq!(live_terminal_title(&pi_title, Some(&exited)), None);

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
        assert_eq!(parsed.status, PortsStatus::Ok);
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
}
