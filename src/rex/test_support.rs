use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::{WebSocketStream, accept_hdr_async};

use super::{ServerAddress, proto};

pub async fn bind_tcp() -> (TcpListener, ServerAddress) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server: ServerAddress = format!("http://{addr}").parse().unwrap();
    (listener, server)
}

pub async fn accept_ws<S>(stream: S) -> WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_ws_with(stream, |_| {}).await
}

pub async fn accept_ws_with<S, F>(stream: S, check: F) -> WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&Request) + Unpin,
{
    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the callback error type"
    )]
    accept_hdr_async(stream, move |req: &Request, mut res: Response| {
        check(req);
        if let Some(proto) = req.headers().get("Sec-WebSocket-Protocol") {
            res.headers_mut()
                .insert("Sec-WebSocket-Protocol", proto.clone());
        }
        Ok(res)
    })
    .await
    .unwrap()
}

/// Completes a Rex control `hello` / `welcome` handshake on `ws` and returns
/// the parsed `hello` payload, or `None` if the peer closed before sending one.
pub async fn handshake_control<S>(
    ws: &mut WebSocketStream<S>,
    reconnect_token: Option<&str>,
) -> Option<Value>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(Ok(Message::Text(hello_text))) = ws.next().await else {
        return None;
    };
    let hello: Value = serde_json::from_str(&hello_text).unwrap();
    assert_eq!(hello["type"], "hello");

    let mut client = json!({"id": "client:test"});
    if let Some(token) = reconnect_token {
        client["reconnect_token"] = json!(token);
    }
    let welcome = json!({
        "type": "welcome",
        "api_revision": proto::API_REVISION,
        "client": client,
    });
    ws.send(Message::text(welcome.to_string())).await.unwrap();
    Some(hello)
}
