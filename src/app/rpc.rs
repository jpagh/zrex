use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use crate::rex::control::{CALL_TIME, CallTimeout, Control};
use crate::rex::data;
use crate::rex::{BlockRef, format_timeout};

use super::replies::Theme;

const DATA_REF: &str = "terminal";
const MAX_BLOB_BYTES: usize = 983_040;
/// Cap total reassembled blob/clipboard size so a misbehaving server cannot
/// cause unbounded memory growth.
const MAX_TOTAL_BLOB_BYTES: usize = 16 * 1024 * 1024;
const BLOB_READ_TIME: Duration = CALL_TIME;

pub(super) struct InflightCall {
    pub(super) method: &'static str,
    pub(super) timeout: Duration,
    pub(super) rx: tokio::sync::oneshot::Receiver<Result<Value>>,
    pub(super) deadline: tokio::time::Instant,
}

pub(super) async fn finish_inflight(inflight: &mut Option<InflightCall>) -> Result<Value> {
    let Some(call) = inflight.as_mut() else {
        return std::future::pending().await;
    };
    let method = call.method;
    let timeout = call.timeout;
    let outcome = tokio::time::timeout_at(call.deadline, &mut call.rx).await;
    *inflight = None;
    match outcome {
        Ok(received) => received.map_err(|_| anyhow!("the control connection ended"))?,
        Err(_) => Err(anyhow::Error::new(CallTimeout(format!(
            "the server did not answer {method} within {}",
            format_timeout(timeout)
        )))),
    }
}

pub(super) struct PendingRpc {
    method: &'static str,
    rx: tokio::sync::oneshot::Receiver<Result<Value>>,
}

impl PendingRpc {
    fn start(ctrl: &mut Control, method: &'static str, payload: Value) -> Result<Self> {
        Ok(Self {
            method,
            rx: ctrl.start_call(method, payload)?,
        })
    }

    pub(super) async fn finish(self) -> Result<Value> {
        match tokio::time::timeout(CALL_TIME, self.rx).await {
            Ok(received) => received.map_err(|_| anyhow!("the control connection ended"))?,
            Err(_) => Err(anyhow::Error::new(CallTimeout(format!(
                "the server did not answer {} within {}",
                self.method,
                format_timeout(CALL_TIME)
            )))),
        }
    }
}

pub(super) fn start_take(ctrl: &mut Control, block: BlockRef<'_>) -> Result<PendingRpc> {
    PendingRpc::start(
        ctrl,
        "session.own_block",
        json!({
            "session_id": block.session_id,
            "block_ids": [block.block_id],
            "mode": "take",
        }),
    )
}

fn start_set_theme(ctrl: &mut Control, block: BlockRef<'_>, theme: &Theme) -> Result<PendingRpc> {
    PendingRpc::start(
        ctrl,
        "com.superlogical.terminal.set_theme",
        json!({
            "session_id": block.session_id,
            "block_id": block.block_id,
            "args": theme.to_json(),
        }),
    )
}

fn start_resize(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    cols: u16,
    rows: u16,
) -> Result<PendingRpc> {
    PendingRpc::start(
        ctrl,
        "com.superlogical.terminal.resize",
        json!({
            "session_id": block.session_id,
            "block_id": block.block_id,
            "args": {"columns": cols, "rows": rows},
        }),
    )
}

/// Which part of the block's state to publish. A client publishes what it
/// changed while it holds the block, or both when it takes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Push {
    Size,
    Theme,
    Both,
}

impl Push {
    fn size(self) -> bool {
        matches!(self, Self::Size | Self::Both)
    }

    fn theme(self) -> bool {
        matches!(self, Self::Theme | Self::Both)
    }
}

pub(super) async fn publish(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    size: (u16, u16),
    theme: &Theme,
    push: Push,
) -> Result<()> {
    let theme_call = (push.theme() && !theme.is_empty())
        .then(|| start_set_theme(ctrl, block, theme))
        .transpose()?;
    let size_call = push
        .size()
        .then(|| start_resize(ctrl, block, size.0, size.1))
        .transpose()?;
    if let Some(call) = theme_call {
        call.finish().await?;
    }
    if let Some(call) = size_call {
        call.finish().await?;
    }
    Ok(())
}

/// `extra_palette` is omitted so the server's 256-color table does not
/// overwrite the host terminal's color theme via OSC 4.
pub(super) async fn format_vt(ctrl: &mut Control, block: BlockRef<'_>) -> Result<Vec<u8>> {
    let reply = ctrl
        .call(
            "com.superlogical.terminal.format",
            json!({
                "session_id": block.session_id,
                "block_id": block.block_id,
                "args": {
                    "format": "vt",
                    "trim": false,
                    "extra_cursor": true,
                    "extra_style": true,
                    "extra_modes": true,
                    "extra_scrolling_region": true,
                    "extra_tabstops": true,
                    "extra_keyboard": true,
                    "extra_kitty_keyboard": true,
                    "extra_charsets": true,
                    "extra_hyperlink": true,
                    "extra_protection": true,
                    "extra_pwd": true,
                    "max_bytes": MAX_BLOB_BYTES,
                },
            }),
        )
        .await?;
    let content = reply
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let Some(id) = reply.get("id").and_then(Value::as_i64) else {
        return Ok(content.into_bytes());
    };
    let full = read_chunks(
        ctrl,
        block,
        "com.superlogical.terminal.blob_read",
        id,
        content,
    )
    .await?;
    Ok(full.into_bytes())
}

pub(super) async fn clipboard(ctrl: &mut Control, block: BlockRef<'_>, id: i64) -> Result<String> {
    read_chunks(
        ctrl,
        block,
        "com.superlogical.terminal.clipboard_read",
        id,
        String::new(),
    )
    .await
}

async fn read_chunks(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    method: &str,
    id: i64,
    out: String,
) -> Result<String> {
    read_chunks_with_limits(
        ctrl,
        block,
        method,
        id,
        out,
        tokio::time::Instant::now() + BLOB_READ_TIME,
        MAX_TOTAL_BLOB_BYTES,
    )
    .await
}

async fn read_chunks_with_limits(
    ctrl: &mut Control,
    block: BlockRef<'_>,
    method: &str,
    id: i64,
    mut out: String,
    deadline: tokio::time::Instant,
    max_total_bytes: usize,
) -> Result<String> {
    if out.len() > max_total_bytes {
        bail!("{method} exceeded maximum size of {max_total_bytes} bytes");
    }
    loop {
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| {
                anyhow::Error::new(CallTimeout(format!(
                    "the server did not finish {method} within {}",
                    format_timeout(BLOB_READ_TIME)
                )))
            })?;
        let part = ctrl
            .call_with_timeout(
                method,
                json!({
                    "session_id": block.session_id,
                    "block_id": block.block_id,
                    "args": {"id": id, "offset": out.len(), "max_bytes": MAX_BLOB_BYTES},
                }),
                remaining,
            )
            .await?;
        let data = part.get("data").and_then(Value::as_str).unwrap_or_default();
        let eof = part.get("eof").and_then(Value::as_bool).unwrap_or(true);
        if out.len().saturating_add(data.len()) > max_total_bytes {
            bail!("{method} exceeded maximum size of {max_total_bytes} bytes");
        }
        out.push_str(data);
        if eof {
            break;
        }
        if data.is_empty() {
            bail!("{method} returned empty chunk before eof");
        }
    }
    Ok(out)
}

pub(super) fn start_ticket(ctrl: &mut Control, block: BlockRef<'_>) -> Result<PendingRpc> {
    PendingRpc::start(
        ctrl,
        "data.connect",
        json!({
            "session_id": block.session_id,
            "block_id": block.block_id,
            "data_ref_id": DATA_REF,
            "subprotocol": data::SUBPROTOCOL,
        }),
    )
}

pub(super) fn parse_ticket(reply: &Value) -> Result<String> {
    reply
        .get("ticket")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("data.connect returned no ticket"))
}

pub(super) async fn ticket(ctrl: &mut Control, block: BlockRef<'_>) -> Result<String> {
    parse_ticket(&start_ticket(ctrl, block)?.finish().await?)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use serde_json::{Value, json};
    use tokio_tungstenite::tungstenite::Message;

    use crate::rex::BlockRef;
    use crate::rex::control::{CALL_TIME, CallTimeout, Control};
    use crate::rex::test_support::{accept_ws, bind_tcp, handshake_control};

    use super::super::transient;
    use super::{InflightCall, finish_inflight, read_chunks_with_limits};

    #[tokio::test]
    async fn read_chunks_enforces_deadline_size_cap_and_progress() {
        let (listener, address) = bind_tcp().await;

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut ws = accept_ws(stream).await;
                    let _ = handshake_control(&mut ws, None).await;

                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        let id = req["id"].as_str().unwrap();
                        let blob_id = req["payload"]["args"]["id"].as_i64().unwrap();
                        let payload = match blob_id {
                            1 => json!({"data": "123456", "eof": false}),
                            2 => json!({"data": "", "eof": false}),
                            3 => {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                json!({"data": "late", "eof": true})
                            }
                            _ => json!({"data": "ok", "eof": true}),
                        };
                        let _ = ws
                            .send(Message::Text(
                                json!({"type": "response", "id": id, "payload": payload})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                    }
                });
            }
        });

        let (mut ctrl, _events) = Control::connect(&address, None).await.unwrap();
        let block = BlockRef::new("session:1", "block:1");

        // 1. Size cap exceeded.
        let err = read_chunks_with_limits(
            &mut ctrl,
            block,
            "com.superlogical.terminal.blob_read",
            1,
            String::new(),
            tokio::time::Instant::now() + Duration::from_secs(2),
            10,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("maximum size"));

        // 2. Empty non-EOF chunk fails instead of looping forever.
        let err = read_chunks_with_limits(
            &mut ctrl,
            block,
            "com.superlogical.terminal.blob_read",
            2,
            String::new(),
            tokio::time::Instant::now() + Duration::from_secs(2),
            1024,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("empty chunk"));

        // 3. Wedged server hits deadline with CallTimeout, which transient() recognizes.
        let err = read_chunks_with_limits(
            &mut ctrl,
            block,
            "com.superlogical.terminal.blob_read",
            3,
            String::new(),
            tokio::time::Instant::now() + Duration::from_millis(40),
            1024,
        )
        .await
        .unwrap_err();
        assert!(err.downcast_ref::<CallTimeout>().is_some());
        assert!(transient(&ctrl, &err));
    }

    #[tokio::test]
    async fn finish_write_times_out_with_call_timeout_and_clears_inflight() {
        let (_tx, rx) = tokio::sync::oneshot::channel::<anyhow::Result<Value>>();
        let mut inflight = Some(InflightCall {
            method: "com.superlogical.terminal.write",
            timeout: CALL_TIME,
            rx,
            deadline: tokio::time::Instant::now() + Duration::from_millis(30),
        });
        let err = finish_inflight(&mut inflight).await.unwrap_err();
        assert!(inflight.is_none());
        assert!(err.downcast_ref::<CallTimeout>().is_some());
    }

    #[tokio::test]
    async fn finish_inflight_times_out_with_call_timeout_and_clears_inflight() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let mut inflight = Some(InflightCall {
            method: "server.version",
            timeout: Duration::from_millis(20),
            rx,
            deadline: tokio::time::Instant::now() + Duration::from_millis(20),
        });
        let err = finish_inflight(&mut inflight).await.unwrap_err();
        assert!(inflight.is_none());
        assert!(err.downcast_ref::<CallTimeout>().is_some());
    }
}
