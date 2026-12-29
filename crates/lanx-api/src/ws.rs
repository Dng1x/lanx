//! Live WebSocket event stream (`GET /api/v1/ws`, `PROTOCOL.md §8.3`).

use std::collections::BTreeSet;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use crate::rest::AppState;

const ALL_TOPICS: &[&str] = &[
    "peer.updated",
    "config.updated",
    "transfer.progress",
    "clipboard.updated",
    "kvm.focus_changed",
    "telemetry.input",
];

const DEFAULT_TOPICS: &[&str] = &[
    "peer.updated",
    "config.updated",
    "transfer.progress",
    "clipboard.updated",
    "kvm.focus_changed",
];

/// Builds the WebSocket sub-router (`GET /api/v1/ws`).
pub fn ws_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/ws", get(ws_upgrade))
        .with_state(state)
}

async fn ws_upgrade(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, state))
}

#[derive(Debug, Deserialize)]
struct WsClientCommand {
    #[serde(default)]
    subscribe: Option<Vec<String>>,
    #[serde(default)]
    unsubscribe: Option<Vec<String>>,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    topics: Option<Vec<String>>,
    #[serde(default)]
    ping: Option<bool>,
}

async fn handle_ws_connection(mut socket: WebSocket, state: AppState) {
    let mut rx = state.engine.subscribe_gateway_events();
    let mut subscribed: BTreeSet<String> = DEFAULT_TOPICS.iter().map(|s| (*s).to_string()).collect();

    loop {
        tokio::select! {
            event_res = rx.recv() => {
                match event_res {
                    Ok(ev) => {
                        if subscribed.contains(ev.topic()) {
                            match serde_json::to_string(&ev) {
                                Ok(text) => {
                                    if socket.send(Message::Text(text)).await.is_err() {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(%err, "failed to serialize GatewayEvent for WS");
                                }
                            }
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        let notice = serde_json::json!({
                            "event": "ws.lagged",
                            "data": { "skipped": skipped }
                        });
                        if socket.send(Message::Text(notice.to_string())).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            incoming = socket.recv() => {
                let Some(msg_res) = incoming else {
                    break;
                };
                let Ok(msg) = msg_res else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        if let Ok(cmd) = serde_json::from_str::<WsClientCommand>(&text) {
                            let mut changed = false;

                            if let Some(list) = cmd.subscribe {
                                apply_subscribe(&mut subscribed, &list);
                                changed = true;
                            }
                            if let Some(list) = cmd.unsubscribe {
                                apply_unsubscribe(&mut subscribed, &list);
                                changed = true;
                            }
                            if let (Some(op), Some(topics)) = (cmd.op.as_deref(), cmd.topics.as_ref()) {
                                if op.eq_ignore_ascii_case("subscribe") {
                                    apply_subscribe(&mut subscribed, topics);
                                    changed = true;
                                } else if op.eq_ignore_ascii_case("unsubscribe") {
                                    apply_unsubscribe(&mut subscribed, topics);
                                    changed = true;
                                }
                            }
                            if changed {
                                let ack = serde_json::json!({
                                    "event": "subscriptions.updated",
                                    "data": {
                                        "topics": subscribed.iter().cloned().collect::<Vec<_>>()
                                    }
                                });
                                if socket.send(Message::Text(ack.to_string())).await.is_err() {
                                    break;
                                }
                            }
                            if cmd.ping == Some(true) {
                                let pong = serde_json::json!({
                                    "event": "pong",
                                    "data": {}
                                });
                                if socket.send(Message::Text(pong.to_string())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => {
                        break;
                    }
                    Message::Binary(_) | Message::Pong(_) => {}
                }
            }
        }
    }
}

fn apply_subscribe(set: &mut BTreeSet<String>, topics: &[String]) {
    for topic in topics {
        let t = topic.trim();
        if t == "*" || t.eq_ignore_ascii_case("all") {
            for &known in ALL_TOPICS {
                set.insert(known.to_string());
            }
        } else if !t.is_empty() {
            set.insert(t.to_string());
        }
    }
}

fn apply_unsubscribe(set: &mut BTreeSet<String>, topics: &[String]) {
    for topic in topics {
        let t = topic.trim();
        if t == "*" || t.eq_ignore_ascii_case("all") {
            set.clear();
        } else {
            set.remove(t);
        }
    }
}
