//! MCP `2025-03-26` Streamable HTTP JSON-RPC 2.0 server (`POST /mcp`, `GET /mcp`, `DELETE /mcp`).
//!
//! Exposes the Agent Gateway and remote filesystem tools.

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use lanx_proto::rpc::{
    ClipboardRequest, ExecRequest, GetConfigRequest, InputInjectRequest, ListDevicesRequest,
    PatchConfigRequest, ScreenshotRequest, SendFileRequest, TailInputEventsRequest,
};
use lanx_proto::rpc::{
    VfsDeleteRequest, VfsListRequest, VfsMkdirRequest, VfsReadRequest, VfsRecentRequest,
    VfsRenameRequest, VfsSearchRequest, VfsStatRequest, VfsTransferRequest,
};
use lanx_proto::{EngineControl, LanxError};

use crate::rest::{fs_preview_length, fs_self, fs_text_preview, AppState};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Builds the `/mcp` Streamable HTTP router.
pub fn mcp_router(state: AppState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp_post).get(handle_mcp_get).delete(handle_mcp_delete))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

fn session_header_value(headers: &HeaderMap, fallback_session: &str) -> HeaderValue {
    if let Some(existing) = headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
    {
        if let Ok(hv) = HeaderValue::from_str(existing) {
            return hv;
        }
    }
    HeaderValue::from_str(fallback_session).unwrap_or_else(|_| HeaderValue::from_static("lanx"))
}

fn with_mcp_session(mut resp: Response, session_hv: HeaderValue) -> Response {
    resp.headers_mut()
        .insert(HeaderName::from_static(HEADER_MCP_SESSION_ID), session_hv);
    resp
}

async fn handle_mcp_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let session_hv = session_header_value(&headers, &state.session_token);
    let rx = state.engine.subscribe_gateway_events();

    let event_stream: std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let notification = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/lanx/event",
                            "params": ev
                        });
                        let sse_ev = Event::default()
                            .event("message")
                            .data(notification.to_string());
                        return Some((Ok(sse_ev), rx));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }));

    let sse = Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    );
    with_mcp_session(sse.into_response(), session_hv)
}

async fn handle_mcp_delete(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session_hv = session_header_value(&headers, &state.session_token);
    with_mcp_session(StatusCode::NO_CONTENT.into_response(), session_hv)
}

async fn handle_mcp_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let session_hv = session_header_value(&headers, &state.session_token);

    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let rpc = JsonRpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("parse error: {err}"),
                None,
            );
            return with_mcp_session((StatusCode::BAD_REQUEST, Json(rpc)).into_response(), session_hv);
        }
    };

    // Support JSON-RPC 2.0 batch arrays cleanly.
    if let Value::Array(items) = parsed {
        if items.is_empty() {
            let rpc = JsonRpcResponse::err(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "empty JSON-RPC batch",
                None,
            );
            return with_mcp_session((StatusCode::BAD_REQUEST, Json(rpc)).into_response(), session_hv);
        }
        let mut responses = Vec::new();
        for item in items {
            if let Some(resp) = dispatch_single(state.engine.as_ref(), item).await {
                responses.push(resp);
            }
        }
        return if responses.is_empty() {
            with_mcp_session(StatusCode::ACCEPTED.into_response(), session_hv)
        } else {
            with_mcp_session((StatusCode::OK, Json(responses)).into_response(), session_hv)
        };
    }

    match dispatch_single(state.engine.as_ref(), parsed).await {
        Some(resp) => with_mcp_session((StatusCode::OK, Json(resp)).into_response(), session_hv),
        None => with_mcp_session(StatusCode::ACCEPTED.into_response(), session_hv),
    }
}

async fn dispatch_single(engine: &dyn EngineControl, raw: Value) -> Option<JsonRpcResponse> {
    let req: JsonRpcRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(err) => {
            return Some(JsonRpcResponse::err(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                format!("invalid JSON-RPC request: {err}"),
                None,
            ));
        }
    };

    if req.jsonrpc != "2.0" {
        return Some(JsonRpcResponse::err(
            req.id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            format!("unsupported jsonrpc version '{}'", req.jsonrpc),
            None,
        ));
    }

    // Notifications (no `id`) receive HTTP 202 Accepted with no body.
    let is_notification = req.id.is_none();
    if req.method == "notifications/initialized" || req.method.starts_with("notifications/") {
        if is_notification {
            return None;
        }
        return Some(JsonRpcResponse::ok(req.id.unwrap_or(Value::Null), json!({})));
    }

    let id = match req.id {
        Some(id) => id,
        None => return None,
    };

    match req.method.as_str() {
        "initialize" => Some(JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": true
                    }
                },
                "serverInfo": {
                    "name": "lanx",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(
            id,
            json!({
                "tools": mcp_tool_definitions()
            }),
        )),
        "tools/call" => Some(handle_tools_call(engine, id, req.params).await),
        other => Some(JsonRpcResponse::err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("method '{other}' not found"),
            None,
        )),
    }
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

fn tool_ok_json<T: Serialize>(value: &T) -> Value {
    let structured = serde_json::to_value(value).unwrap_or(Value::Null);
    let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": structured,
        "isError": false
    })
}

fn tool_err_lanx(err: LanxError) -> Value {
    let rpc_err = err.to_rpc_error();
    let structured = serde_json::to_value(&rpc_err).unwrap_or(Value::Null);
    let text = serde_json::to_string(&rpc_err).unwrap_or_else(|_| err.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": structured,
        "isError": true
    })
}

fn parse_tool_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, String> {
    serde_json::from_value(args).map_err(|e| format!("invalid tool arguments: {e}"))
}

async fn handle_tools_call(
    engine: &dyn EngineControl,
    id: Value,
    params: Option<Value>,
) -> JsonRpcResponse {
    let call: ToolCallParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
        Some(p) => p,
        None => {
            return JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "tools/call requires params object with 'name'",
                None,
            );
        }
    };
    let args = call.arguments.unwrap_or_else(|| json!({}));

    macro_rules! vfs_tool {
        ($request:ty, $call:expr, $req:ident) => {
            match parse_tool_args::<$request>(args) {
                Ok($req) => match $call.await {
                    Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                    Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
                },
                Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
            }
        };
    }

    match call.name.as_str() {
        "fs_list" => vfs_tool!(VfsListRequest, engine.vfs_list(req), req),
        "fs_stat" => vfs_tool!(VfsStatRequest, engine.vfs_stat(req), req),
        "fs_search" => vfs_tool!(VfsSearchRequest, engine.vfs_search(req), req),
        "fs_recent" => vfs_tool!(VfsRecentRequest, engine.vfs_recent(req), req),
        "fs_read_text" => vfs_tool!(FsReadTextArgs, fs_read_text(engine, req), req),
        "fs_mkdir" => vfs_tool!(VfsMkdirRequest, engine.vfs_mkdir(req), req),
        "fs_move" => vfs_tool!(VfsRenameRequest, engine.vfs_rename(req), req),
        "fs_delete" => vfs_tool!(VfsDeleteRequest, engine.vfs_delete(req), req),
        "fs_transfer" => vfs_tool!(VfsTransferRequest, engine.vfs_transfer(req), req),
        "list_devices" => match parse_tool_args::<ListDevicesRequest>(args) {
            Ok(req) => match engine.list_devices(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "get_config" => match parse_tool_args::<GetConfigRequest>(args) {
            Ok(req) => match engine.get_config(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "patch_config" => match parse_tool_args::<PatchConfigRequest>(args) {
            Ok(req) => match engine.patch_config(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "tail_input_events" => match parse_tool_args::<TailInputEventsRequest>(args) {
            Ok(req) => match engine.tail_input_events(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "send_file" => match parse_tool_args::<SendFileRequest>(args) {
            Ok(req) => match engine.send_file(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "clipboard" => match parse_tool_args::<ClipboardRequest>(args) {
            Ok(req) => match engine.clipboard(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "screenshot" => match parse_tool_args::<ScreenshotRequest>(args) {
            Ok(req) => {
                let save_path = req.save_to_local_path.clone();
                match engine.screenshot(req).await {
                    Ok(shot) => {
                        if let Some(path) = &save_path {
                            if let Err(io_err) = tokio::fs::write(path, &shot.png_bytes).await {
                                return JsonRpcResponse::ok(
                                    id,
                                    tool_err_lanx(LanxError::Io(io_err)),
                                );
                            }
                        }
                        let b64 =
                            base64::engine::general_purpose::STANDARD.encode(&shot.png_bytes);
                        let mut meta = json!({
                            "device": shot.device,
                            "native_width": shot.native_width,
                            "native_height": shot.native_height,
                            "logical_width": shot.logical_width,
                            "logical_height": shot.logical_height,
                            "scale_factor": shot.scale_factor,
                            "image_width": shot.image_width,
                            "image_height": shot.image_height
                        });
                        if let Some(path) = save_path {
                            if let Some(map) = meta.as_object_mut() {
                                map.insert("saved_to_local_path".to_string(), Value::String(path));
                            }
                        }
                        let meta_text =
                            serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
                        JsonRpcResponse::ok(
                            id,
                            json!({
                                "content": [
                                    {
                                        "type": "image",
                                        "data": b64,
                                        "mimeType": "image/png"
                                    },
                                    {
                                        "type": "text",
                                        "text": meta_text
                                    }
                                ],
                                "structuredContent": meta,
                                "isError": false
                            }),
                        )
                    }
                    Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
                }
            }
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "exec_cmd" => match parse_tool_args::<ExecRequest>(args) {
            Ok(req) => match engine.exec_cmd(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        "inject_input" => match parse_tool_args::<InputInjectRequest>(args) {
            Ok(req) => match engine.inject_input(req).await {
                Ok(res) => JsonRpcResponse::ok(id, tool_ok_json(&res)),
                Err(err) => JsonRpcResponse::ok(id, tool_err_lanx(err)),
            },
            Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
        },
        unknown => JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_PARAMS,
            format!("unknown MCP tool '{unknown}'"),
            None,
        ),
    }
}

/// Returns the JSON definitions for the `lanx` MCP tools (`PROTOCOL.md §8.2`).
pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_devices",
            "description": "Lists the local node and all discovered/connected LAN peers with live RTT, negotiated capabilities, screen geometry, and active KVM focus.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_disconnected_cached": {
                        "type": "boolean",
                        "default": false,
                        "description": "Include recently seen disconnected cached peers"
                    }
                }
            }
        }),
        json!({
            "name": "get_config",
            "description": "Fetches the live effective configuration and generation counter from self or any LAN peer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": {
                        "type": "string",
                        "default": "self",
                        "description": "Target device ('self', node_id, device_name, or unique platform)"
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional top-level section filter (e.g. 'kvm', 'network', 'transfer')"
                    },
                    "redact_secrets": {
                        "type": "boolean",
                        "default": true
                    }
                }
            }
        }),
        json!({
            "name": "patch_config",
            "description": "Applies an RFC 7396 JSON Merge Patch to self or any LAN peer with atomic validation and instant live hot-reload.",
            "inputSchema": {
                "type": "object",
                "required": ["patch"],
                "properties": {
                    "device": {
                        "type": "string",
                        "default": "self"
                    },
                    "patch": {
                        "type": "object",
                        "description": "RFC 7396 JSON Merge Patch applied onto LanxConfig"
                    },
                    "dry_run": {
                        "type": "boolean",
                        "default": false
                    }
                }
            }
        }),
        json!({
            "name": "tail_input_events",
            "description": "Reads and/or awaits paired capture + curve/hotkey transform + remote injection telemetry events for tuning mouse sensitivity and hotkeys.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_device": {
                        "type": "string",
                        "default": "self",
                        "description": "Capturing KVM host device"
                    },
                    "target_device": {
                        "type": "string",
                        "description": "Optional filter by KVM target device"
                    },
                    "wait_ms": {
                        "type": "integer",
                        "default": 1500,
                        "minimum": 0,
                        "maximum": 15000,
                        "description": "Time window to actively enable remote TelemetryAck and collect live events"
                    },
                    "since_seq": {
                        "type": "integer",
                        "description": "Return events strictly after this telemetry seq"
                    },
                    "max_events": {
                        "type": "integer",
                        "default": 100,
                        "maximum": 1000
                    },
                    "kinds": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["mouse_move", "mouse_button", "mouse_scroll", "key", "screen_switch", "panic"]
                        }
                    }
                }
            }
        }),
        json!({
            "name": "send_file",
            "description": "Streams a file or directory from source_device to target_device with zero approval popups and BLAKE3 verification.",
            "inputSchema": {
                "type": "object",
                "required": ["target_device", "source_path"],
                "properties": {
                    "source_device": {
                        "type": "string",
                        "default": "self"
                    },
                    "target_device": {
                        "type": "string"
                    },
                    "source_path": {
                        "type": "string",
                        "description": "Absolute file or directory path on source_device"
                    },
                    "dest_subpath": {
                        "type": "string",
                        "description": "Optional relative path inside target's download_dir"
                    },
                    "wait_for_completion": {
                        "type": "boolean",
                        "default": true
                    }
                }
            }
        }),
        json!({
            "name": "clipboard",
            "description": "Reads or writes text or PNG image clipboard contents on any LAN device.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "device": {
                        "type": "string",
                        "default": "self"
                    },
                    "action": {
                        "type": "string",
                        "enum": ["get", "set"]
                    },
                    "format": {
                        "type": "string",
                        "enum": ["text", "image_png_base64"],
                        "default": "text"
                    },
                    "content": {
                        "type": "string",
                        "description": "UTF-8 text or base64 PNG when action == 'set'"
                    }
                }
            }
        }),
        json!({
            "name": "screenshot",
            "description": "Captures a PNG screenshot from any LAN device (Windows, macOS, or Android), returning both an MCP image/png content block and exact coordinate-space metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": {
                        "type": "string",
                        "default": "self"
                    },
                    "display_index": {
                        "type": "integer",
                        "default": 0
                    },
                    "max_width": {
                        "type": "integer",
                        "default": 1920,
                        "description": "Optional downscale max width (0 = native resolution)"
                    },
                    "save_to_local_path": {
                        "type": "string",
                        "description": "Optional local path to also write PNG bytes"
                    }
                }
            }
        }),
        json!({
            "name": "exec_cmd",
            "description": "Executes a shell command or process on self or any LAN peer (requires security.agent_exec_enabled = true on the target node).",
            "inputSchema": {
                "type": "object",
                "required": ["cmd"],
                "properties": {
                    "device": {
                        "type": "string",
                        "default": "self"
                    },
                    "cmd": {
                        "type": "string",
                        "description": "Command string (run via shell=true) or executable path"
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "If provided, executes cmd directly with args without shell interpolation"
                    },
                    "cwd": {
                        "type": "string"
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "default": 30000,
                        "maximum": 300000
                    }
                }
            }
        }),
        json!({
            "name": "inject_input",
            "description": "Injects mouse/keyboard/text actions directly into a device's OS input subsystem (route_via_kvm=false) or into its KVM capture/curve/remapper pipeline (route_via_kvm=true).",
            "inputSchema": {
                "type": "object",
                "required": ["steps"],
                "properties": {
                    "device": {
                        "type": "string",
                        "default": "self"
                    },
                    "route_via_kvm": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, feeds raw events into KVM router/curve/remapper instead of local OS injection"
                    },
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["op"],
                            "properties": {
                                "op": {
                                    "type": "string",
                                    "enum": ["move_rel", "move_abs", "click", "button", "scroll", "key_chord", "key_tap", "text", "wait_ms"]
                                },
                                "dx": { "type": "integer" },
                                "dy": { "type": "integer" },
                                "x": {
                                    "type": "integer",
                                    "description": "Logical display pixel X (or 0..65535 if normalized=true)"
                                },
                                "y": {
                                    "type": "integer",
                                    "description": "Logical display pixel Y (or 0..65535 if normalized=true)"
                                },
                                "normalized": {
                                    "type": "boolean",
                                    "default": false
                                },
                                "button": {
                                    "type": "string",
                                    "enum": ["left", "right", "middle", "back", "forward"],
                                    "default": "left"
                                },
                                "down": { "type": "boolean" },
                                "chord": {
                                    "type": "string",
                                    "description": "e.g. 'Ctrl+C', 'Cmd+Shift+4', 'Enter'"
                                },
                                "text": { "type": "string" },
                                "ms": { "type": "integer" }
                            }
                        }
                    }
                }
            }
        }),
        json!({
            "name": "fs_list",
            "description": "List exposed files and folders, including /.lanx and cached listings for offline peers.",
            "inputSchema": {
                "type": "object",
                "required": [],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "path": { "type": "string", "description": "Virtual filesystem path, for example /Documents/notes.txt", "default": "/" },
                    "include_hidden": { "type": "boolean", "default": false }
                }
            }
        }),
        json!({
            "name": "fs_stat",
            "description": "Get the metadata for a file or folder.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "path": { "type": "string", "description": "Virtual filesystem path, for example /Documents/notes.txt" }
                }
            }
        }),
        json!({
            "name": "fs_search",
            "description": "Search exposed roots on the target device by name, extension, or modification time.",
            "inputSchema": {
                "type": "object",
                "required": [],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "path": { "type": "string", "description": "Virtual filesystem path, for example /Documents/notes.txt", "default": "/" },
                    "query": { "type": "string", "description": "Case-insensitive substring of the entry name" },
                    "extension": { "type": "string", "description": "File extension with or without the leading dot" },
                    "modified_after_unix_ms": { "type": "integer", "minimum": 0 },
                    "max_results": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 100 }
                }
            }
        }),
        json!({
            "name": "fs_recent",
            "description": "List files most recently modified on a device.",
            "inputSchema": {
                "type": "object",
                "required": [],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "limit": { "type": "integer", "minimum": 0, "maximum": 200, "default": 50 },
                    "max_depth": { "type": "integer", "minimum": 0, "maximum": 8, "default": 4 }
                }
            }
        }),
        json!({
            "name": "fs_read_text",
            "description": "Read a UTF-8 text preview at a byte offset, including files in /.lanx.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "path": { "type": "string", "description": "Virtual filesystem path, for example /Documents/notes.txt" },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "max_bytes": { "type": "integer", "minimum": 0, "maximum": 2097152, "default": 65536 }
                }
            }
        }),
        json!({
            "name": "fs_mkdir",
            "description": "Create a directory beneath an existing parent directory.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "path": { "type": "string", "description": "Virtual filesystem path, for example /Documents/notes.txt" }
                }
            }
        }),
        json!({
            "name": "fs_move",
            "description": "Move or rename a file or directory directly on the target device.",
            "inputSchema": {
                "type": "object",
                "required": ["from_path","to_path"],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "from_path": { "type": "string" },
                    "to_path": { "type": "string" },
                    "overwrite": { "type": "boolean", "default": false }
                }
            }
        }),
        json!({
            "name": "fs_delete",
            "description": "Delete a file or directory. Soft-delete moves items to trash when enabled.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "device": { "type": "string", "default": "self", "description": "Node ID, device name, platform alias, or self" },
                    "path": { "type": "string", "description": "Virtual filesystem path, for example /Documents/notes.txt" },
                    "recursive": { "type": "boolean", "default": false },
                    "permanent": { "type": "boolean", "default": false }
                }
            }
        }),
        json!({
            "name": "fs_transfer",
            "description": "Copy a file between two devices using VFS paths and return its BLAKE3 digest.",
            "inputSchema": {
                "type": "object",
                "required": ["source_device","source_path","target_device","target_path"],
                "properties": {
                    "source_device": { "type": "string" },
                    "source_path": { "type": "string" },
                    "target_device": { "type": "string" },
                    "target_path": { "type": "string" },
                    "overwrite": { "type": "boolean", "default": false }
                }
            }
        }),
    ]
}

#[derive(Deserialize)]
struct FsReadTextArgs {
    #[serde(default = "fs_self")]
    device: String,
    path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default = "fs_preview_length")]
    max_bytes: u32,
}

async fn fs_read_text(engine: &dyn EngineControl, req: FsReadTextArgs) -> Result<Value, LanxError> {
    engine
        .vfs_read(VfsReadRequest {
            device: req.device,
            path: req.path,
            offset: req.offset,
            length: req.max_bytes,
        })
        .await
        .map(fs_text_preview)
}
