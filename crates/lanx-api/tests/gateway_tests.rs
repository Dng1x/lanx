use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::io::BufReader;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;

use lanx_api::{run_mcp_stdio_proxy_io, GatewayConfig, GatewayServer};
use lanx_proto::mock::MockEngine;
use lanx_proto::rpc::{InputInjectOp, InputInjectRequest, InputInjectStep, KvmFocusRequest, MouseButtonKind};
use lanx_proto::{EngineControl, LanxConfig};

fn exec_enabled_engine() -> Arc<dyn EngineControl> {
    let mut cfg = LanxConfig::default();
    cfg.security.agent_exec_enabled = true;
    Arc::new(MockEngine::with_config(cfg))
}

async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
    resp.into_body().collect().await.unwrap().to_bytes().to_vec()
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = body_bytes(resp).await;
    serde_json::from_slice(&bytes).expect("valid json response")
}

#[tokio::test]
async fn management_routes_use_engine_defaults_and_gateway_session_guard() {
    let engine: Arc<dyn EngineControl> = Arc::new(MockEngine::new());
    let app = GatewayServer::build_router(
        engine,
        GatewayConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
        "test-session".into(),
    );
    let endpoints = [
        (Method::GET, "overview", None),
        (
            Method::POST,
            "topology/apply",
            Some(json!({"mode": "neighbors"})),
        ),
        (
            Method::POST,
            "peer/policy",
            Some(json!({"device": "Tablet"})),
        ),
        (Method::POST, "mounts/apply", Some(json!({"mounts": []}))),
        (Method::POST, "mounts/open", Some(json!({"drive": "I:"}))),
        (Method::GET, "autostart", None),
        (Method::POST, "autostart", Some(json!({"enabled": false}))),
        (Method::GET, "android/status", None),
        (
            Method::POST,
            "android/pair",
            Some(json!({"addr": "192.0.2.1:30000", "code": "000000"})),
        ),
        (Method::POST, "android/wake", Some(json!({}))),
    ];
    for (method, route, body) in endpoints {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(format!("/api/v1/manage/{route}"))
                    .header(header::HOST, "127.0.0.1")
                    .header(header::ORIGIN, "http://127.0.0.1")
                    .header("x-lanx-session", "test-session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED, "{route}");
    }

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/manage/android/wake")
                .header(header::HOST, "127.0.0.1")
                .header(header::ORIGIN, "http://127.0.0.1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// 1. Security Hardening: Bind, DNS-Rebinding, CSRF, Session & Token Auth
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refuses_non_loopback_bind_by_default() {
    let engine: Arc<dyn EngineControl> = Arc::new(MockEngine::new());
    let cfg = GatewayConfig {
        bind_addr: "0.0.0.0:0".parse().unwrap(),
        allow_non_loopback: false,
        ..Default::default()
    };
    let err = GatewayServer::start(engine, cfg).await.err().unwrap();
    assert_eq!(err.http_status_code(), 403);
}

#[tokio::test]
async fn dns_rebinding_and_csrf_guards_block_attackers_and_allow_valid_callers() {
    let engine: Arc<dyn EngineControl> = Arc::new(MockEngine::new());
    let session = "boot-session-secret-123".to_string();
    let app = GatewayServer::build_router(engine, GatewayConfig::default(), session.clone());

    // DNS rebinding attempts -> 403 Forbidden
    for bad_host in [
        "evil.com",
        "evil.com:52691",
        "127.0.0.1.evil.com",
        "localhost.attacker:52691",
        "192.168.1.50:52691",
        "127.0.0.1:99999",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::HOST, bad_host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Host '{bad_host}' must be rejected"
        );
    }

    // Allowed loopback hosts -> 200 OK
    for ok_host in [
        "127.0.0.1",
        "127.0.0.1:52691",
        "localhost",
        "localhost:52691",
        "[::1]",
        "[::1]:52691",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::HOST, ok_host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "Loopback Host '{ok_host}' must succeed"
        );
    }

    // Cross-origin CSRF attempts -> 403 Forbidden (GET and POST)
    for bad_origin in [
        "https://evil.example",
        "http://evil.com:8080",
        "http://localhost.evil.com",
        "null",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::ORIGIN, bad_origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Cross-origin '{bad_origin}' must be rejected"
        );
    }

    // Same-origin browser mutation WITHOUT X-Lanx-Session -> 403 Forbidden
    let no_session_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/config?device=self")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::ORIGIN, "http://127.0.0.1:52691")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"kvm":{"edge_dwell_ms":44}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_session_resp.status(), StatusCode::FORBIDDEN);

    // Same-origin browser mutation WITH wrong X-Lanx-Session -> 403 Forbidden
    let bad_session_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/config?device=self")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::ORIGIN, "http://127.0.0.1:52691")
                .header("x-lanx-session", "wrong-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"kvm":{"edge_dwell_ms":44}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_session_resp.status(), StatusCode::FORBIDDEN);

    // Same-origin browser mutation WITH valid X-Lanx-Session -> 200 OK
    let valid_ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/config?device=self")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::ORIGIN, "http://127.0.0.1:52691")
                .header("x-lanx-session", &session)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"kvm":{"edge_dwell_ms":44}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_ui_resp.status(), StatusCode::OK);

    // Non-browser loopback CLI/MCP request (no Origin) -> 200 OK
    let mcp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mcp_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn require_token_gates_api_while_allowing_ui_and_valid_tokens() {
    let engine: Arc<dyn EngineControl> = Arc::new(MockEngine::new());
    let session = "sess-abc".to_string();
    let cfg = GatewayConfig {
        require_token: true,
        api_token: Some("super-secret-api-token".to_string()),
        ..Default::default()
    };
    let app = GatewayServer::build_router(engine, cfg, session.clone());

    // Static UI still accessible
    let ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:52691")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);

    // Unauthenticated API call -> 401
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .header(header::HOST, "127.0.0.1:52691")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Valid X-Lanx-Token -> 200
    let with_hdr = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .header(header::HOST, "127.0.0.1:52691")
                .header("x-lanx-token", "super-secret-api-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_hdr.status(), StatusCode::OK);

    // Valid Authorization Bearer -> 200
    let with_bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::AUTHORIZATION, "Bearer super-secret-api-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_bearer.status(), StatusCode::OK);

    // Valid X-Lanx-Session -> 200
    let with_sess = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .header(header::HOST, "127.0.0.1:52691")
                .header("x-lanx-session", &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_sess.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// 2. Full MCP 2025-03-26 Streamable HTTP: initialize, tools/list & ALL 9 tools
// ---------------------------------------------------------------------------

async fn mcp_post(app: &axum::Router, payload: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = body_bytes(resp).await;
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("valid MCP JSON-RPC response")
    };
    (status, json_val)
}

#[tokio::test]
async fn mcp_http_initialize_tools_list_and_all_nine_tools() {
    let engine = exec_enabled_engine();
    let app = GatewayServer::build_router(engine, GatewayConfig::default(), "sess-mcp".to_string());

    // initialize
    let (st, init) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-agent", "version": "1.0" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], true);

    // notifications/initialized -> 202 Accepted
    let (st_notif, notif_body) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;
    assert_eq!(st_notif, StatusCode::ACCEPTED);
    assert!(notif_body.is_null());

    // tools/list -> all tools with valid schemas
    let (st, list) = mcp_post(
        &app,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 18);
    let tool_names: Vec<&str> = tools
        .iter()
        .map(|t| {
            assert_eq!(t["inputSchema"]["type"], "object");
            t["name"].as_str().unwrap()
        })
        .collect();
    for expected in [
        "list_devices",
        "get_config",
        "patch_config",
        "tail_input_events",
        "send_file",
        "clipboard",
        "screenshot",
        "exec_cmd",
        "inject_input",
    ] {
        assert!(tool_names.contains(&expected), "missing MCP tool {expected}");
    }

    // Tool 1: list_devices
    let (_, r1) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": { "name": "list_devices", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(r1["result"]["isError"], false);
    assert_eq!(r1["result"]["structuredContent"]["devices"].as_array().unwrap().len(), 3);

    // Tool 2: get_config
    let (_, r2) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {
                "name": "get_config",
                "arguments": { "device": "macbook-pro", "section": "kvm", "redact_secrets": true }
            }
        }),
    )
    .await;
    assert_eq!(r2["result"]["isError"], false);
    assert_eq!(r2["result"]["structuredContent"]["generation"], 1);
    assert_eq!(r2["result"]["structuredContent"]["config"]["edge_dwell_ms"], 35);

    // Tool 3: patch_config
    let (_, r3) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {
                "name": "patch_config",
                "arguments": {
                    "device": "macbook-pro",
                    "patch": {
                        "kvm": {
                            "edge_dwell_ms": 48,
                            "per_target_overrides": { "macos": { "base_gain": 1.65 } }
                        }
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(r3["result"]["isError"], false);
    assert_eq!(r3["result"]["structuredContent"]["applied"], true);
    assert_eq!(r3["result"]["structuredContent"]["generation"], 2);

    // Tool 9: inject_input (route_via_kvm = true -> populates telemetry for Tool 4!)
    let (_, r9) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {
                "name": "inject_input",
                "arguments": {
                    "device": "macbook-pro",
                    "route_via_kvm": true,
                    "steps": [
                        { "op": "move_rel", "dx": 14, "dy": -6 },
                        { "op": "key_chord", "chord": "Ctrl+C" }
                    ]
                }
            }
        }),
    )
    .await;
    assert_eq!(r9["result"]["isError"], false);
    assert_eq!(r9["result"]["structuredContent"]["steps_executed"], 2);

    // Tool 4: tail_input_events
    let (_, r4) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 14, "method": "tools/call",
            "params": {
                "name": "tail_input_events",
                "arguments": { "wait_ms": 0, "max_events": 50 }
            }
        }),
    )
    .await;
    assert_eq!(r4["result"]["isError"], false);
    assert_eq!(r4["result"]["structuredContent"]["events"].as_array().unwrap().len(), 2);
    assert_eq!(
        r4["result"]["structuredContent"]["summary"]["matched_hotkey_rules"]["win_ctrl_c_to_mac_cmd_c"],
        1
    );

    // Tool 5: send_file
    let (_, r5) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 15, "method": "tools/call",
            "params": {
                "name": "send_file",
                "arguments": {
                    "source_device": "self",
                    "target_device": "pixel-9",
                    "source_path": "C:/tmp/demo.bin"
                }
            }
        }),
    )
    .await;
    assert_eq!(r5["result"]["isError"], false);
    assert_eq!(r5["result"]["structuredContent"]["status"], "completed");

    // Tool 6: clipboard (set + get)
    let (_, r6_set) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 16, "method": "tools/call",
            "params": {
                "name": "clipboard",
                "arguments": {
                    "device": "pixel-9",
                    "action": "set",
                    "format": "text",
                    "content": "lanx-clipboard-roundtrip"
                }
            }
        }),
    )
    .await;
    assert_eq!(r6_set["result"]["isError"], false);

    let (_, r6_get) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 17, "method": "tools/call",
            "params": {
                "name": "clipboard",
                "arguments": { "device": "pixel-9", "action": "get" }
            }
        }),
    )
    .await;
    assert_eq!(r6_get["result"]["isError"], false);
    assert_eq!(r6_get["result"]["structuredContent"]["content"], "lanx-clipboard-roundtrip");

    // Tool 7: screenshot -> native MCP image/png content block + metadata text block + save_to_local_path
    let tmp = tempfile::tempdir().unwrap();
    let out_png = tmp.path().join("shot.png");
    let (_, r7) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 18, "method": "tools/call",
            "params": {
                "name": "screenshot",
                "arguments": {
                    "device": "macbook-pro",
                    "display_index": 0,
                    "max_width": 1920,
                    "save_to_local_path": out_png.to_string_lossy()
                }
            }
        }),
    )
    .await;
    assert_eq!(r7["result"]["isError"], false);
    let content = r7["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "image");
    assert_eq!(content[0]["mimeType"], "image/png");
    let decoded_png = base64::engine::general_purpose::STANDARD
        .decode(content[0]["data"].as_str().unwrap())
        .unwrap();
    assert!(decoded_png.starts_with(b"\x89PNG\r\n\x1a\n"));

    assert_eq!(content[1]["type"], "text");
    let meta: Value = serde_json::from_str(content[1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(meta["native_width"], 2560);
    assert_eq!(meta["logical_width"], 1280);
    assert_eq!(meta["scale_factor"], 2.0);
    assert_eq!(std::fs::read(&out_png).unwrap(), decoded_png);

    // Tool 8: exec_cmd
    let (_, r8) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 19, "method": "tools/call",
            "params": {
                "name": "exec_cmd",
                "arguments": { "device": "macbook-pro", "cmd": "uname -a" }
            }
        }),
    )
    .await;
    assert_eq!(r8["result"]["isError"], false);
    assert_eq!(r8["result"]["structuredContent"]["exit_code"], 0);
    assert!(r8["result"]["structuredContent"]["stdout"]
        .as_str()
        .unwrap()
        .contains("uname -a"));

    // DELETE /mcp -> 204 No Content
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:52691")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
}

// ---------------------------------------------------------------------------
// 3. REST Endpoints (including multipart upload, screenshot PNG/JSON, errors)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_endpoints_and_multipart_upload_work_end_to_end() {
    let engine = exec_enabled_engine();
    let app = GatewayServer::build_router(engine, GatewayConfig::default(), "sess-rest".to_string());

    // GET /api/v1/health
    let health = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .header(header::HOST, "127.0.0.1:52691")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(health["status"], "ok");

    // POST /api/v1/transfers/upload (multipart/form-data)
    let boundary = "----LanxTestBoundary7MA4YWxkTrZu0gW";
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"hello.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n\
         hello zero-approval lanx!\r\n\
         --{boundary}--\r\n"
    );
    let upload_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/transfers/upload?target=macbook-pro")
                .header(header::HOST, "127.0.0.1:52691")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_json = body_json(upload_resp).await;
    assert_eq!(upload_json["status"], "completed");
    assert_eq!(upload_json["saved_paths"][0], "/Downloads/Lanx/hello.txt");

    // GET /api/v1/transfers reflects upload
    let tx_list = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/transfers")
                    .header(header::HOST, "127.0.0.1:52691")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(tx_list.as_array().unwrap().len(), 1);

    // POST /api/v1/clipboard & GET /api/v1/clipboard
    let clip_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/clipboard?device=self")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"content":"rest-clip-data"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clip_set.status(), StatusCode::OK);

    let clip_get = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/clipboard?device=self")
                    .header(header::HOST, "127.0.0.1:52691")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(clip_get["content"], "rest-clip-data");

    // GET /api/v1/screenshot raw PNG + headers
    let shot_png_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/screenshot?device=macbook-pro&display=0")
                .header(header::HOST, "127.0.0.1:52691")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shot_png_resp.status(), StatusCode::OK);
    assert_eq!(
        shot_png_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert_eq!(
        shot_png_resp.headers().get("x-lanx-native-size").unwrap(),
        "2560x1600"
    );
    let png_bytes = body_bytes(shot_png_resp).await;
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // GET /api/v1/screenshot JSON mode
    let shot_json = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/screenshot?device=macbook-pro")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(shot_json["native_width"], 2560);
    assert_eq!(shot_json["mime_type"], "image/png");

    // Invalid config PATCH returns 400 Bad Request + structured RpcError
    let bad_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/config?device=self")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"kvm":{"sensitivity_default":{"base_gain":0.0}}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_patch.status(), StatusCode::BAD_REQUEST);
    let err_json = body_json(bad_patch).await;
    assert_eq!(err_json["code"], "INVALID_CONFIG");

    // POST /api/v1/kvm/focus
    let focus_resp = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/kvm/focus")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"target_device":"macbook-pro"}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(focus_resp["active_target"].as_str().unwrap().starts_with("n-"));

    // POST /api/v1/transfers/send
    let send_resp = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/transfers/send")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"source_device":"self","target_device":"pixel-9","source_path":"C:/tmp/a.txt"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(send_resp["status"], "completed");

    // POST /api/v1/screenshot (JSON)
    let post_shot = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/screenshot")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"device":"pixel-9","display_index":0}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(post_shot["native_width"], 1080);
    assert_eq!(post_shot["mime_type"], "image/png");

    // POST /api/v1/exec
    let exec_resp = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/exec")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"device":"self","cmd":"echo ok"}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(exec_resp["exit_code"], 0);

    // POST /api/v1/input/inject + GET /api/v1/telemetry/input?kinds=mouse_move,key
    let inj_resp = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/input/inject")
                    .header(header::HOST, "127.0.0.1:52691")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"device":"macbook-pro","route_via_kvm":true,"steps":[{"op":"move_rel","dx":5,"dy":3},{"op":"key_chord","chord":"Ctrl+C"}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(inj_resp["steps_executed"], 2);

    let tel_resp = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/telemetry/input?wait_ms=0&kinds=mouse_move,key")
                    .header(header::HOST, "127.0.0.1:52691")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(tel_resp["events"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn mcp_error_handling_and_sse_get_endpoint() {
    let engine: Arc<dyn EngineControl> = Arc::new(MockEngine::new());
    let app = GatewayServer::build_router(engine, GatewayConfig::default(), "sess-err".to_string());

    // No opt-in on the target, so exec_cmd must fail by default.
    let (st, exec_err) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "exec_cmd", "arguments": { "device": "macbook-pro", "cmd": "ls" } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exec_err["result"]["isError"], true);
    assert_eq!(exec_err["result"]["structuredContent"]["code"], "EXEC_DISABLED");

    // Unknown tool -> -32602
    let (_, unknown_tool) = mcp_post(
        &app,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "no_such_tool", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(unknown_tool["error"]["code"], -32602);

    // Unknown method -> -32601
    let (_, unknown_method) = mcp_post(
        &app,
        json!({ "jsonrpc": "2.0", "id": 4, "method": "foo/bar" }),
    )
    .await;
    assert_eq!(unknown_method["error"]["code"], -32601);

    // GET /mcp -> text/event-stream SSE endpoint with mcp-session-id
    let sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:52691")
                .header(header::ACCEPT, "text/event-stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(sse_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
    assert_eq!(
        sse_resp.headers().get("mcp-session-id").unwrap(),
        "sess-err"
    );
}

// ---------------------------------------------------------------------------
// 4. Live Server: WebSocket Streaming, Embedded UI & MCP Stdio Proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn websocket_streaming_embedded_ui_and_mcp_stdio_proxy() {
    let engine: Arc<dyn EngineControl> = Arc::new(MockEngine::new());
    let cfg = GatewayConfig {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        ..Default::default()
    };
    let server = GatewayServer::start(Arc::clone(&engine), cfg).await.unwrap();
    let addr = server.local_addr();
    let session = server.session_token().to_string();

    // A. Cross-origin WebSocket upgrade must be rejected with 403 Forbidden
    let mut bad_ws_req = format!("ws://{addr}/api/v1/ws").into_client_request().unwrap();
    bad_ws_req.headers_mut().insert(
        header::ORIGIN,
        "https://evil.example".parse().unwrap(),
    );
    let bad_ws = tokio_tungstenite::connect_async(bad_ws_req).await;
    assert!(bad_ws.is_err(), "cross-origin WS upgrade must fail");

    // B. Authenticated WebSocket connection streams events & selective telemetry.input
    let ws_url = format!("ws://{addr}/api/v1/ws?session={session}");
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // Trigger KVM focus change -> delivered by default
    engine
        .set_kvm_focus(KvmFocusRequest {
            target_device: "macbook-pro".to_string(),
        })
        .await
        .unwrap();

    let first_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_json: Value = serde_json::from_str(first_msg.to_text().unwrap()).unwrap();
    assert_eq!(first_json["event"], "kvm.focus_changed");

    // Subscribe to telemetry.input
    ws.send(WsMessage::Text(
        r#"{"subscribe":["telemetry.input"]}"#.to_string(),
    ))
    .await
    .unwrap();
    let ack_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let ack_json: Value = serde_json::from_str(ack_msg.to_text().unwrap()).unwrap();
    assert_eq!(ack_json["event"], "subscriptions.updated");

    // Inject synthetic KVM input -> arrives over WebSocket as telemetry.input
    engine
        .inject_input(InputInjectRequest {
            device: "macbook-pro".to_string(),
            route_via_kvm: true,
            steps: vec![InputInjectStep {
                op: InputInjectOp::MoveRel,
                dx: Some(10),
                dy: Some(-4),
                x: None,
                y: None,
                normalized: false,
                button: MouseButtonKind::Left,
                down: None,
                chord: None,
                text: None,
                ms: None,
            }],
        })
        .await
        .unwrap();

    let tel_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let tel_json: Value = serde_json::from_str(tel_msg.to_text().unwrap()).unwrap();
    assert_eq!(tel_json["event"], "telemetry.input");
    assert_eq!(tel_json["data"]["capture"]["dx_raw"], 10);

    let _ = ws.close(None).await;

    // C. MCP Stdio proxy forwards NDJSON cleanly to live http://<addr>/mcp with zero stdout pollution
    let stdin_ndjson = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"stdio-test","version":"1.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}"#,
        "\n"
    );
    let reader = BufReader::new(stdin_ndjson.as_bytes());
    let mut stdout_buf = Vec::new();
    run_mcp_stdio_proxy_io(addr, None, reader, &mut stdout_buf)
        .await
        .unwrap();

    let out_str = String::from_utf8(stdout_buf).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 3, "notification must not emit a stdout line");

    let l1: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(l1["id"], 1);
    assert_eq!(l1["result"]["protocolVersion"], "2025-03-26");

    let l2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(l2["id"], 2);
    assert_eq!(l2["result"]["tools"].as_array().unwrap().len(), 18);

    let l3: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(l3["id"], 3);
    assert_eq!(l3["result"]["structuredContent"]["devices"].as_array().unwrap().len(), 3);

    // D. Embedded Web UI served via GatewayServer injects session token & serves CSS/JS MIME types
    let client =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http::<http_body_util::Full<bytes::Bytes>>();

    let index_resp = client
        .get(format!("http://{addr}/").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(index_resp.status(), StatusCode::OK);
    let index_bytes = index_resp.into_body().collect().await.unwrap().to_bytes();
    let index_html = String::from_utf8(index_bytes.to_vec()).unwrap();
    assert!(index_html.contains(&session));
    assert!(!index_html.contains("__LANX_SESSION_TOKEN__"));

    let js_resp = client
        .get(format!("http://{addr}/assets/app.js").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert!(js_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("javascript"));

    server.shutdown().await;
}

#[tokio::test]
async fn audio_routes_validate_persist_and_require_session() {
    let app = GatewayServer::build_router(
        Arc::new(MockEngine::new()),
        GatewayConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
        "audio-session".into(),
    );
    let request = |path: &str, body: Option<Value>, auth: bool| {
        let mut req = Request::builder()
            .method(if body.is_some() {
                Method::POST
            } else {
                Method::GET
            })
            .uri(format!("/api/v1/manage/audio{path}"))
            .header(header::HOST, "127.0.0.1")
            .header(header::ORIGIN, "http://127.0.0.1")
            .header(header::CONTENT_TYPE, "application/json");
        if auth {
            req = req.header("x-lanx-session", "audio-session");
        }
        app.clone().oneshot(
            req.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
    };
    let status = body_json(request("", None, true).await.unwrap()).await;
    assert_eq!(status["config"]["target_buffer_ms"], 20);
    assert_eq!(status["peers"][0]["audio_mute_remote_speaker"], true);
    assert_eq!(status["peers"][0]["audio_mute_remote_on_disconnect"], true);
    assert_eq!(status["peers"][1]["stream_state"], "unsupported");
    for path in ["/config", "/peer"] {
        assert_eq!(
            request(path, Some(json!({})), false)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let cfg = body_json(
        request("/config", Some(json!({"master_volume": 125})), true)
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(cfg["config"]["master_volume"], 125);
    let peer = json!({
        "device":"macbook-pro", "audio_enabled":true, "audio_volume":80,
        "audio_mute_remote_on_disconnect":false
    });
    let updated = body_json(request("/peer", Some(peer), true).await.unwrap()).await;
    assert_eq!(updated["peers"][0]["active_gain_percent"], 100);
    assert_eq!(updated["active_streams"], 1);
    assert_eq!(updated["peers"][0]["audio_mute_remote_on_disconnect"], false);
    let volume = json!({"device":"macbook-pro", "audio_volume":90});
    assert_eq!(
        request("/peer", Some(volume), true).await.unwrap().status(),
        StatusCode::OK
    );
    let saved = body_json(request("", None, true).await.unwrap()).await;
    assert_eq!(saved["peers"][0]["audio_mute_remote_on_disconnect"], false);
    assert_eq!(saved["peers"][0]["audio_mute_remote_speaker"], true);
    for (path, value) in [
        ("/config", json!({"target_buffer_ms":0})),
        ("/peer", json!({"device":"macbook-pro","audio_volume":151})),
    ] {
        assert_eq!(
            request(path, Some(value), true).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        body_json(request("", None, true).await.unwrap()).await,
        saved
    );
}
