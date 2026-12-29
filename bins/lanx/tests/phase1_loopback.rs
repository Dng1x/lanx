//! Phase 1 End-to-End Multi-Daemon Loopback Acceptance Suite (`T1–T9`).
//!
//! Wires REAL `NetManager` (`loopback_only: true`, `listen_port: 0`) + `LanxEngine` + `KvmEngine`
//! + `GatewayServer` (`127.0.0.1:0`) + `VirtualPlatform` across multiple in-process daemons
//! communicating over genuine loopback TCP/UDP sockets, encrypted X25519+PSK handshakes,
//! Bulk TCP streams, and HTTP/1.1 MCP `POST /mcp` JSON-RPC requests.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use tempfile::TempDir;
use walkdir::WalkDir;

use lanx_api::{GatewayConfig, GatewayServer};
use lanx_core::LanxEngine;
use lanx_kvm::KvmEngine;
use lanx_net::nic::{filter_adapters, NetworkAdapterInfo};
use lanx_net::{NetManager, NetManagerOptions};
use lanx_proto::mock::{generate_synthetic_png, VirtualPlatform};
use lanx_proto::rpc::{
    ClipboardResponse, ExecResult, GetConfigResponse, InputInjectResponse, ListDevicesResponse,
    PatchConfigResponse, PingPayload, PongPayload, SendFileResponse, TailInputEventsResponse,
    TransferStatus,
};
use lanx_proto::{
    cap, wire, Capability, CapabilitySet, EngineControl, KvmBackend, LanxConfig, MeshEvent,
    MeshTransport, NetworkConfig, NodeId, PlatformAdapter, PlatformKind, RpcError,
};

// ---------------------------------------------------------------------------
// Real Multi-Daemon Loopback Harness & Pure-Rust HTTP/MCP Test Client
// ---------------------------------------------------------------------------

struct DaemonSpec {
    device_name: String,
    platform: PlatformKind,
    cluster_key: String,
    app_version: String,
    capabilities: CapabilitySet,
    static_peers: Vec<String>,
}

impl DaemonSpec {
    fn new(device_name: &str, platform: PlatformKind, cluster_key: &str) -> Self {
        Self {
            device_name: device_name.to_string(),
            platform,
            cluster_key: cluster_key.to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            capabilities: CapabilitySet::phase1_defaults(false, true),
            static_peers: Vec::new(),
        }
    }

    fn with_app_version(mut self, version: &str) -> Self {
        self.app_version = version.to_string();
        self
    }

    fn with_capabilities(mut self, caps: CapabilitySet) -> Self {
        self.capabilities = caps;
        self
    }

    fn with_static_peers(mut self, peers: Vec<String>) -> Self {
        self.static_peers = peers;
        self
    }
}

fn test_multicast_port() -> u16 {
    static PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
    *PORT.get_or_init(|| {
        std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    })
}

struct TestDaemon {
    _dir: TempDir,
    config_path: PathBuf,
    download_dir: PathBuf,
    net: Arc<NetManager>,
    platform: Arc<VirtualPlatform>,
    engine: Arc<LanxEngine>,
    server: Option<GatewayServer>,
    api_addr: SocketAddr,
}

impl TestDaemon {
    async fn start(spec: DaemonSpec) -> Self {
        let dir = TempDir::new().expect("create temp daemon dir");
        let config_path = dir.path().join("config.toml");
        let download_dir = dir.path().join("downloads");
        std::fs::create_dir_all(&download_dir).expect("create download dir");

        let mut cfg = LanxConfig::default();
        cfg.node.device_name = spec.device_name;
        cfg.security.cluster_key = spec.cluster_key;
        cfg.security.agent_exec_enabled = spec.capabilities.contains(cap::AGENT_EXEC);
        cfg.network.listen_port = 0;
        cfg.network.local_api_addr = "127.0.0.1:0".to_string();
        cfg.network.static_peers = spec.static_peers;
        cfg.transfer.download_dir = download_dir.to_string_lossy().into_owned();

        let toml_text = cfg.to_toml_string().expect("serialize config.toml");
        std::fs::write(&config_path, toml_text).expect("write config.toml");

        let mut net_opts = NetManagerOptions::from_config(cfg.clone(), dir.path().to_path_buf());
        net_opts.loopback_only = true;
        net_opts.loopback_multicast_port = Some(test_multicast_port());
        net_opts.platform = spec.platform.clone();
        net_opts.app_version = spec.app_version;
        net_opts.capabilities = spec.capabilities;

        let net = Arc::new(
            NetManager::start(net_opts)
                .await
                .expect("start loopback NetManager"),
        );
        let platform = Arc::new(VirtualPlatform::new(spec.platform));
        let kvm: Arc<dyn KvmBackend> = Arc::new(KvmEngine::new(cfg.clone()));

        let engine = LanxEngine::start_with_kvm(
            config_path.clone(),
            Arc::clone(&net) as Arc<dyn MeshTransport>,
            Arc::clone(&platform) as Arc<dyn PlatformAdapter>,
            kvm,
        )
        .await
        .expect("start LanxEngine");

        let server = GatewayServer::start(
            Arc::clone(&engine) as Arc<dyn EngineControl>,
            GatewayConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                require_token: false,
                api_token: None,
                allow_non_loopback: false,
            },
        )
        .await
        .expect("start GatewayServer");
        let api_addr = server.local_addr();

        Self {
            _dir: dir,
            config_path,
            download_dir,
            net,
            platform,
            engine,
            server: Some(server),
            api_addr,
        }
    }

    fn node_id(&self) -> NodeId {
        self.net.local_node_id()
    }

    fn mesh_addr(&self) -> String {
        self.net
            .local_addrs()
            .into_iter()
            .next()
            .expect("loopback mesh addr")
    }

    async fn shutdown(mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
        self.engine.shutdown();
        self.net.shutdown().await;
    }
}

async fn wait_for_mutual_connection(a: &TestDaemon, b: &TestDaemon, timeout: Duration) -> Duration {
    let started = Instant::now();
    let deadline = started + timeout;
    loop {
        let a_sees_b = a.net.peer_info(b.node_id()).await.is_some();
        let b_sees_a = b.net.peer_info(a.node_id()).await.is_some();
        if a_sees_b && b_sees_a {
            return started.elapsed();
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {:?} waiting for mutual loopback connection between {} and {}",
            timeout,
            a.node_id(),
            b.node_id()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn http_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    host_override: Option<&str>,
    origin: Option<&str>,
    body: Option<Vec<u8>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let uri = format!("http://{addr}{path}");
    let host = host_override
        .map(str::to_string)
        .unwrap_or_else(|| addr.to_string());

    let mut builder = Request::builder()
        .method(method)
        .uri(&uri)
        .header(header::HOST, host);

    if let Some(orig) = origin {
        builder = builder.header(header::ORIGIN, orig);
    }

    let payload = if let Some(b) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Bytes::from(b)
    } else {
        Bytes::new()
    };

    let req = builder.body(Full::new(payload)).expect("valid request");
    let resp = client.request(req).await.expect("HTTP request succeeded");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    (status, headers, bytes)
}

async fn mcp_call_tool(addr: SocketAddr, id: u64, tool_name: &str, arguments: Value) -> Value {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    }))
    .unwrap();

    let (status, _, bytes) = http_request(addr, Method::POST, "/mcp", None, None, Some(body)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "MCP POST /mcp returned {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    let rpc: Value = serde_json::from_slice(&bytes).expect("valid JSON-RPC response");
    assert!(
        rpc.get("error").is_none(),
        "unexpected JSON-RPC error for {tool_name}: {rpc}"
    );
    let result = rpc["result"].clone();
    assert_eq!(
        result["isError"].as_bool(),
        Some(false),
        "MCP tool {tool_name} returned isError=true: {result}"
    );
    result
}

fn file_blake3_hex(path: &Path) -> String {
    let mut file = std::fs::File::open(path).expect("open file for blake3");
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut file, &mut hasher).expect("hash file");
    hasher.finalize().to_hex().to_string()
}

// ---------------------------------------------------------------------------
// T1 — Auto-Discovery & PSK Isolation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t1_auto_discovery_and_psk_isolation() {
    let key_a = LanxConfig::generate_cluster_key();
    let key_b = LanxConfig::generate_cluster_key();

    // Start Node 1 & Node 2 concurrently on the same cluster_key_A (pure loopback multicast, no static_peers).
    let (node1, node2) = tokio::join!(
        TestDaemon::start(DaemonSpec::new("win-alpha", PlatformKind::Windows, &key_a)),
        TestDaemon::start(DaemonSpec::new("mac-beta", PlatformKind::Macos, &key_a)),
    );

    let elapsed = wait_for_mutual_connection(&node1, &node2, Duration::from_secs(2)).await;
    assert!(
        elapsed < Duration::from_secs(1),
        "expected Node 1 & Node 2 to auto-discover & connect in < 1.0s, took {:?}",
        elapsed
    );

    // Spawn Node 3 with wrong cluster_key_B (even pointing static_peers at Node 1 & Node 2 to verify
    // both UDP beacon AND TCP handshake silently reject mismatched PSK).
    let node3 = TestDaemon::start(
        DaemonSpec::new("rogue-secret-device", PlatformKind::Android, &key_b)
            .with_static_peers(vec![node1.mesh_addr(), node2.mesh_addr()]),
    )
    .await;

    // Wait long enough for startup discovery burst + static peer TCP dial attempts to fire.
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert!(
        node3.net.connected_peers().await.is_empty(),
        "Node 3 with mismatched cluster_key must NEVER establish a session"
    );
    assert_eq!(node1.net.connected_peers().await.len(), 1);
    assert_eq!(node2.net.connected_peers().await.len(), 1);

    // Confirm via MCP list_devices that Node 3 never appears or leaks its device_name.
    let res = mcp_call_tool(node1.api_addr, 1, "list_devices", json!({})).await;
    let listed: ListDevicesResponse =
        serde_json::from_value(res["structuredContent"].clone()).unwrap();
    assert_eq!(listed.devices.len(), 2);
    assert!(listed.devices.iter().any(|d| d.device_name == "win-alpha"));
    assert!(listed.devices.iter().any(|d| d.device_name == "mac-beta"));
    assert!(
        !listed
            .devices
            .iter()
            .any(|d| d.device_name.contains("rogue")),
        "rogue Node 3 device_name must never leak"
    );

    node3.shutdown().await;
    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T2 — Forward/Backward Capability Skew (No Version Lockstep)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t2_forward_backward_capability_skew_no_version_lockstep() {
    let key = LanxConfig::generate_cluster_key();

    // Node 1: future app_version "2.9.0", upgraded file.stream v1..2, plus future-only capabilities.
    let mut caps_new = CapabilitySet::phase1_defaults(true, true);
    caps_new.insert(Capability::new(cap::FILE_STREAM, 1, 2));
    caps_new.insert(Capability::new("custom.future.v3", 1, 3));
    caps_new.insert(Capability::new("future.incompatible", 3, 4));

    // Node 2: older app_version "0.1.0", Phase 1 capabilities only, plus incompatible older cap range.
    let mut caps_old = CapabilitySet::phase1_defaults(true, true);
    caps_old.insert(Capability::new("future.incompatible", 1, 1));

    let (node1, node2) = tokio::join!(
        TestDaemon::start(
            DaemonSpec::new("future-win", PlatformKind::Windows, &key)
                .with_app_version("2.9.0")
                .with_capabilities(caps_new),
        ),
        TestDaemon::start(
            DaemonSpec::new("legacy-mac", PlatformKind::Macos, &key)
                .with_app_version("0.1.0")
                .with_capabilities(caps_old),
        ),
    );

    wait_for_mutual_connection(&node1, &node2, Duration::from_secs(3)).await;

    let p2_on_1 = node1
        .net
        .peer_info(node2.node_id())
        .await
        .expect("node2 visible on node1");
    let p1_on_2 = node2
        .net
        .peer_info(node1.node_id())
        .await
        .expect("node1 visible on node2");

    assert_eq!(p2_on_1.app_version, "0.1.0");
    assert_eq!(p1_on_2.app_version, "2.9.0");

    // Verify exact NegotiatedCaps intersection on both peers.
    for negotiated in [&p2_on_1.negotiated_caps, &p1_on_2.negotiated_caps] {
        assert_eq!(negotiated.active_version(cap::FILE_STREAM), Some(1));
        assert!(negotiated.supports(cap::CORE_PING));
        assert!(negotiated.supports(cap::AGENT_CONFIG));
        assert!(negotiated.supports(cap::AGENT_EXEC));
        assert!(!negotiated.supports("custom.future.v3"));
        assert!(!negotiated.supports("future.incompatible"));
    }

    // Send unknown Envelope.msg_type from Node 1 -> Node 2; expect clean sys.unsupported reply
    // without dropping the Control TCP session.
    let reply = node1
        .engine
        .send_raw_rpc(
            node2.node_id(),
            "custom.future.op_v3",
            vec![0xDE, 0xAD, 0xBE, 0xEF],
            Duration::from_secs(5),
        )
        .await
        .expect("unknown msg_type should receive sys.unsupported reply");

    assert_eq!(reply.msg_type, wire::msg_type::SYS_UNSUPPORTED);
    assert!(reply.is_error());
    let rpc_err: RpcError = reply.decode_payload().expect("decode RpcError");
    assert_eq!(rpc_err.code, wire::error_code::UNSUPPORTED_MSG);

    // Verify Control TCP session remained completely intact afterwards.
    let cfg_res = mcp_call_tool(
        node1.api_addr,
        2,
        "get_config",
        json!({ "device": "legacy-mac" }),
    )
    .await;
    let cfg_resp: GetConfigResponse =
        serde_json::from_value(cfg_res["structuredContent"].clone()).unwrap();
    assert_eq!(cfg_resp.device, node2.node_id());
    assert!(node1.net.peer_info(node2.node_id()).await.is_some());

    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T3 — Zero-Approval Multi-File 64 MiB Streaming & Control RTT Isolation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t3_zero_approval_multifile_64mib_streaming_and_control_rtt() {
    let key = LanxConfig::generate_cluster_key();

    let (node1, node2) = tokio::join!(
        TestDaemon::start(DaemonSpec::new("win-sender", PlatformKind::Windows, &key)),
        TestDaemon::start(DaemonSpec::new("mac-receiver", PlatformKind::Macos, &key)),
    );
    wait_for_mutual_connection(&node1, &node2, Duration::from_secs(3)).await;

    // Prepare source directory with a 64 MiB binary file + nested subfolder files.
    let src_dir = TempDir::new().expect("create source temp dir");
    let big_path = src_dir.path().join("payload_64mib.bin");
    let nested_dir = src_dir.path().join("nested").join("deep");
    std::fs::create_dir_all(&nested_dir).expect("create nested dir");
    let nested_txt = nested_dir.join("notes.txt");
    let nested_bin = src_dir.path().join("nested").join("chunk.bin");

    // Generate 64 MiB deterministic non-zero payload quickly in 1 MiB blocks.
    const TOTAL_BIG_BYTES: usize = 64 * 1024 * 1024;
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&big_path).expect("create 64 MiB file");
        let mut block = vec![0u8; 1024 * 1024];
        for mb in 0..64u8 {
            for (i, b) in block.iter_mut().enumerate() {
                *b = mb.wrapping_mul(31).wrapping_add((i & 0xFF) as u8);
            }
            f.write_all(&block).expect("write 1 MiB block");
        }
        f.flush().expect("flush 64 MiB file");
    }
    let nested_txt_bytes = b"nested subfolder content for T3 verification\n";
    let nested_bin_bytes = vec![0x5Au8; 131_072];
    std::fs::write(&nested_txt, nested_txt_bytes).expect("write nested txt");
    std::fs::write(&nested_bin, &nested_bin_bytes).expect("write nested bin");
    let expected_total_bytes =
        (TOTAL_BIG_BYTES + nested_txt_bytes.len() + nested_bin_bytes.len()) as u64;

    let expected_big_hash = file_blake3_hex(&big_path);
    let expected_txt_hash = file_blake3_hex(&nested_txt);
    let expected_bin_hash = file_blake3_hex(&nested_bin);

    // Measure Control plane `sys.ping` RTT continuously while the 64 MiB Bulk transfer runs.
    let transfer_done = Arc::new(AtomicBool::new(false));
    let transfer_done_ping = Arc::clone(&transfer_done);
    let ping_engine = Arc::clone(&node1.engine);
    let node2_id = node2.node_id();

    let ping_task = tokio::spawn(async move {
        let mut rtts_us = Vec::new();
        let mut seq = 1u64;
        while !transfer_done_ping.load(Ordering::Acquire) || rtts_us.len() < 10 {
            let payload = rmp_serde::to_vec_named(&PingPayload { sent_mono_us: seq }).unwrap();
            let started = Instant::now();
            let reply = ping_engine
                .send_raw_rpc(
                    node2_id,
                    wire::msg_type::SYS_PING,
                    payload,
                    Duration::from_secs(2),
                )
                .await
                .expect("Control sys.ping during 64 MiB bulk transfer must succeed");
            let rtt_us = started.elapsed().as_micros() as u64;
            let pong: PongPayload = reply.decode_payload().expect("decode PongPayload");
            assert_eq!(pong.echo_mono_us, seq);
            rtts_us.push(rtt_us);
            seq += 1;
            if transfer_done_ping.load(Ordering::Acquire) && rtts_us.len() >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        rtts_us
    });

    // Execute zero-approval `send_file` via Node 1's real MCP `POST /mcp` endpoint.
    let mcp_res = mcp_call_tool(
        node1.api_addr,
        3,
        "send_file",
        json!({
            "source_device": "self",
            "target_device": "mac-receiver",
            "source_path": src_dir.path().to_string_lossy(),
            "wait_for_completion": true
        }),
    )
    .await;
    transfer_done.store(true, Ordering::Release);

    let rtts_us = ping_task.await.expect("ping task finished cleanly");
    let send_resp: SendFileResponse =
        serde_json::from_value(mcp_res["structuredContent"].clone()).unwrap();

    assert_eq!(send_resp.status, TransferStatus::Completed);
    assert_eq!(send_resp.files_count, 3);
    assert_eq!(send_resp.total_bytes, expected_total_bytes);
    assert_eq!(send_resp.saved_paths.len(), 3);
    assert_eq!(send_resp.blake3.len(), 3);

    // Verify all 3 files on disk in Node 2's download_dir have exact BLAKE3 digests,
    // and ZERO `.lanx.part` staging files remain.
    let mut part_files = Vec::new();
    for entry in WalkDir::new(&node2.download_dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy();
            if name.ends_with(".lanx.part") {
                part_files.push(entry.path().to_path_buf());
            }
        }
    }
    assert!(
        part_files.is_empty(),
        "leftover .lanx.part staging files found: {part_files:?}"
    );

    let find_saved = |suffix: &str| -> PathBuf {
        send_resp
            .saved_paths
            .iter()
            .map(PathBuf::from)
            .find(|p| p.to_string_lossy().replace('\\', "/").ends_with(suffix))
            .unwrap_or_else(|| {
                panic!(
                    "expected saved path ending with '{suffix}' in {:?}",
                    send_resp.saved_paths
                )
            })
    };

    assert_eq!(
        file_blake3_hex(&find_saved("payload_64mib.bin")),
        expected_big_hash
    );
    assert_eq!(
        file_blake3_hex(&find_saved("nested/deep/notes.txt")),
        expected_txt_hash
    );
    assert_eq!(
        file_blake3_hex(&find_saved("nested/chunk.bin")),
        expected_bin_hash
    );

    // Assert Control plane ping RTT stayed < 10 ms during the 64 MiB bulk transfer.
    let mut sorted_rtts = rtts_us.clone();
    sorted_rtts.sort_unstable();
    let p95_idx = ((sorted_rtts.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(sorted_rtts.len() - 1);
    let p95_us = sorted_rtts[p95_idx];
    let p50_us = sorted_rtts[sorted_rtts.len() / 2];
    assert!(
        p95_us < 10_000,
        "Control ping p95 RTT during 64 MiB bulk transfer exceeded 10ms: p50={p50_us}us, p95={p95_us}us, samples={}",
        sorted_rtts.len()
    );

    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T4 — Cross-Device Clipboard Text & PNG Sync (No Echo Loop)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t4_cross_device_clipboard_text_and_png_sync_no_echo_loop() {
    let key = LanxConfig::generate_cluster_key();

    let (node1, node2) = tokio::join!(
        TestDaemon::start(DaemonSpec::new("win-host", PlatformKind::Windows, &key)),
        TestDaemon::start(DaemonSpec::new("mac-sim", PlatformKind::Macos, &key)),
    );
    wait_for_mutual_connection(&node1, &node2, Duration::from_secs(3)).await;

    // Monitor inbound `clip.push` envelopes on both nodes to guarantee zero infinite echo loops.
    let mut rx1 = node1.net.subscribe_events();
    let mut rx2 = node2.net.subscribe_events();
    let clip_pushes_on_1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let clip_pushes_on_2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let c1 = Arc::clone(&clip_pushes_on_1);
    let t1 = tokio::spawn(async move {
        while let Ok(ev) = rx1.recv().await {
            if let MeshEvent::ControlEnvelope(inc) = ev {
                if inc.envelope.msg_type == wire::msg_type::CLIP_PUSH {
                    c1.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    let c2 = Arc::clone(&clip_pushes_on_2);
    let t2 = tokio::spawn(async move {
        while let Ok(ev) = rx2.recv().await {
            if let MeshEvent::ControlEnvelope(inc) = ev {
                if inc.envelope.msg_type == wire::msg_type::CLIP_PUSH {
                    c2.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // 1. Set UTF-8 text directly on Node 2 ("mac-sim") via Node 1's MCP `clipboard` tool and read back.
    let text_payload = "Lanx cross-device clipboard sync check! 🚀";
    let set_text_res = mcp_call_tool(
        node1.api_addr,
        40,
        "clipboard",
        json!({
            "device": "mac-sim",
            "action": "set",
            "format": "text",
            "content": text_payload
        }),
    )
    .await;
    let set_text: ClipboardResponse =
        serde_json::from_value(set_text_res["structuredContent"].clone()).unwrap();
    assert_eq!(set_text.device, node2.node_id());
    assert_eq!(set_text.byte_len, text_payload.len());

    let get_text_res = mcp_call_tool(
        node1.api_addr,
        41,
        "clipboard",
        json!({
            "device": "mac-sim",
            "action": "get",
            "format": "text"
        }),
    )
    .await;
    let get_text: ClipboardResponse =
        serde_json::from_value(get_text_res["structuredContent"].clone()).unwrap();
    assert_eq!(get_text.content, text_payload);
    assert_eq!(get_text.blake3, set_text.blake3);

    // 2. Set PNG image directly on Node 2 via Node 1's MCP `clipboard` tool and read back.
    let png_bytes = generate_synthetic_png(32, 24);
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    let png_b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    let expected_png_blake3 = blake3::hash(&png_bytes).to_hex().to_string();

    let set_png_res = mcp_call_tool(
        node1.api_addr,
        42,
        "clipboard",
        json!({
            "device": "mac-sim",
            "action": "set",
            "format": "image_png_base64",
            "content": png_b64
        }),
    )
    .await;
    let set_png: ClipboardResponse =
        serde_json::from_value(set_png_res["structuredContent"].clone()).unwrap();
    assert_eq!(set_png.blake3, expected_png_blake3);

    let get_png_res = mcp_call_tool(
        node1.api_addr,
        43,
        "clipboard",
        json!({
            "device": "mac-sim",
            "action": "get",
            "format": "image_png_base64"
        }),
    )
    .await;
    let get_png: ClipboardResponse =
        serde_json::from_value(get_png_res["structuredContent"].clone()).unwrap();
    let decoded_png = base64::engine::general_purpose::STANDARD
        .decode(&get_png.content)
        .expect("valid base64 PNG");
    assert_eq!(decoded_png, png_bytes);

    // 3. Verify automatic cross-device propagation (Node 1 -> Node 2 via MCP local set,
    //    and Node 2 -> Node 1 via background OS clipboard poll for PNG).
    let auto_text = "auto-synced from win-host to mac-sim";
    let _ = mcp_call_tool(
        node1.api_addr,
        44,
        "clipboard",
        json!({
            "device": "self",
            "action": "set",
            "format": "text",
            "content": auto_text
        }),
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let remote_clip = node2.platform.clipboard_get(None).await.unwrap();
        if remote_clip.data == auto_text.as_bytes() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for auto-synced text clipboard on Node 2"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Simulate an external OS PNG copy on Node 2 -> background auto-sync loop pushes to Node 1.
    let png2_bytes = generate_synthetic_png(24, 18);
    node2
        .platform
        .clipboard_set(lanx_proto::rpc::ClipboardPayload::from_png(png2_bytes.clone()))
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let local_clip = node1.platform.clipboard_get(None).await.unwrap();
        if local_clip.data == png2_bytes {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for auto-synced PNG clipboard on Node 1"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 4. Wait across >2 clipboard poll cycles (1.2s) and verify ZERO echo loops occur.
    let pushes_1_before = clip_pushes_on_1.load(Ordering::Relaxed);
    let pushes_2_before = clip_pushes_on_2.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let pushes_1_after = clip_pushes_on_1.load(Ordering::Relaxed);
    let pushes_2_after = clip_pushes_on_2.load(Ordering::Relaxed);

    assert_eq!(
        pushes_1_after, pushes_1_before,
        "echo loop detected: Node 1 received unexpected clip.push after sync settled"
    );
    assert_eq!(
        pushes_2_after, pushes_2_before,
        "echo loop detected: Node 2 received unexpected clip.push after sync settled"
    );
    assert_eq!(pushes_1_after, 1, "expected exactly 1 clip.push to Node 1 (PNG poll)");
    assert_eq!(pushes_2_after, 1, "expected exactly 1 clip.push to Node 2 (text set)");

    t1.abort();
    t2.abort();
    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T5 — Remote `get_config` & Live Hot-Reload `patch_config` (0 Reconnects)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_remote_get_config_and_live_hot_reload_patch_config() {
    let key = LanxConfig::generate_cluster_key();

    let (node1, node2) = tokio::join!(
        TestDaemon::start(DaemonSpec::new("win-agent", PlatformKind::Windows, &key)),
        TestDaemon::start(DaemonSpec::new("mac-sim", PlatformKind::Macos, &key)),
    );
    wait_for_mutual_connection(&node1, &node2, Duration::from_secs(3)).await;

    // Watch MeshEvents on both nodes to guarantee ZERO disconnects/reconnects during live patch.
    let mut rx1 = node1.net.subscribe_events();
    let mut rx2 = node2.net.subscribe_events();
    let disconnects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let d1 = Arc::clone(&disconnects);
    let watch1 = tokio::spawn(async move {
        while let Ok(ev) = rx1.recv().await {
            if matches!(ev, MeshEvent::PeerDisconnected(_)) {
                d1.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let d2 = Arc::clone(&disconnects);
    let watch2 = tokio::spawn(async move {
        while let Ok(ev) = rx2.recv().await {
            if matches!(ev, MeshEvent::PeerDisconnected(_)) {
                d2.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // 1. Remote `get_config` via Node 1's MCP `/mcp` endpoint.
    let get_res = mcp_call_tool(
        node1.api_addr,
        50,
        "get_config",
        json!({ "device": "mac-sim", "redact_secrets": true }),
    )
    .await;
    let initial: GetConfigResponse =
        serde_json::from_value(get_res["structuredContent"].clone()).unwrap();
    assert_eq!(initial.device, node2.node_id());
    let gen0 = initial.generation;
    assert_eq!(
        initial.config["security"]["cluster_key"].as_str(),
        Some("<redacted>")
    );

    // 2. Remote `patch_config` via MCP setting `kvm.per_target_overrides.macos.base_gain = 1.65`.
    let patch_res = mcp_call_tool(
        node1.api_addr,
        51,
        "patch_config",
        json!({
            "device": "mac-sim",
            "patch": {
                "kvm": {
                    "per_target_overrides": {
                        "macos": {
                            "base_gain": 1.65
                        }
                    }
                }
            }
        }),
    )
    .await;
    let patched: PatchConfigResponse =
        serde_json::from_value(patch_res["structuredContent"].clone()).unwrap();
    assert_eq!(patched.device, node2.node_id());
    assert!(patched.applied);
    assert!(!patched.rekey_triggered);
    assert_eq!(patched.generation, gen0 + 1);
    assert!(
        patched
            .changed_paths
            .iter()
            .any(|p| p == "kvm.per_target_overrides.macos.base_gain"),
        "changed_paths missing base_gain: {:?}",
        patched.changed_paths
    );

    // 3. Verify TOML persisted atomically on Node 2's disk with no leftover `.tmp`.
    let on_disk_text = std::fs::read_to_string(&node2.config_path).expect("read mac-sim config.toml");
    let on_disk_cfg = LanxConfig::from_toml_str(&on_disk_text).expect("parse persisted TOML");
    assert_eq!(
        on_disk_cfg
            .kvm
            .per_target_overrides
            .get("macos")
            .and_then(|o| o.base_gain),
        Some(1.65)
    );
    assert!(
        !node2.config_path.with_extension("toml.tmp").exists(),
        "atomic rename must not leave config.toml.tmp behind"
    );

    // 4. Verify live `get_config` reflects updated generation & value, and ZERO reconnects occurred.
    let verify_res = mcp_call_tool(
        node1.api_addr,
        52,
        "get_config",
        json!({ "device": "mac-sim", "section": "kvm" }),
    )
    .await;
    let verified: GetConfigResponse =
        serde_json::from_value(verify_res["structuredContent"].clone()).unwrap();
    assert_eq!(verified.generation, gen0 + 1);
    assert_eq!(
        verified.config["per_target_overrides"]["macos"]["base_gain"].as_f64(),
        Some(1.65)
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        disconnects.load(Ordering::Relaxed),
        0,
        "live hot-reload patch_config must cause 0 TCP reconnects"
    );
    assert!(node1.net.peer_info(node2.node_id()).await.is_some());

    watch1.abort();
    watch2.abort();
    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T6 — Remote `screenshot` & `exec_cmd` via MCP
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_remote_screenshot_and_exec_cmd_via_mcp() {
    let key = LanxConfig::generate_cluster_key();
    let exec_caps = CapabilitySet::phase1_defaults(true, true);

    let (node1, node2) = tokio::join!(
        TestDaemon::start(
            DaemonSpec::new("win-agent", PlatformKind::Windows, &key)
                .with_capabilities(exec_caps.clone())
        ),
        TestDaemon::start(
            DaemonSpec::new("mac-sim", PlatformKind::Macos, &key).with_capabilities(exec_caps)
        ),
    );
    wait_for_mutual_connection(&node1, &node2, Duration::from_secs(3)).await;

    // 1. Remote `screenshot(device = "mac-sim")` via Node 1's MCP `/mcp`.
    let shot_res = mcp_call_tool(
        node1.api_addr,
        60,
        "screenshot",
        json!({
            "device": "mac-sim",
            "display_index": 0,
            "max_width": 1920
        }),
    )
    .await;

    let content = shot_res["content"].as_array().expect("MCP content array");
    assert_eq!(content.len(), 2, "expected image + metadata text blocks");
    assert_eq!(content[0]["type"].as_str(), Some("image"));
    assert_eq!(content[0]["mimeType"].as_str(), Some("image/png"));

    let b64 = content[0]["data"].as_str().expect("base64 PNG data");
    let png_bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .expect("valid base64 PNG");
    assert!(
        png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "screenshot must contain a valid PNG signature"
    );

    // Decode with `png` crate to prove it is a structurally valid PNG image.
    let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
    let reader = decoder.read_info().expect("valid PNG header/IHDR");
    assert!(reader.info().width > 0 && reader.info().height > 0);

    // Verify coordinate-space metadata text block & structuredContent.
    assert_eq!(content[1]["type"].as_str(), Some("text"));
    let meta: Value =
        serde_json::from_str(content[1]["text"].as_str().unwrap()).expect("valid metadata JSON");
    assert_eq!(meta["device"].as_str(), Some(node2.node_id().to_string().as_str()));
    assert_eq!(meta["native_width"].as_u64(), Some(2560));
    assert_eq!(meta["native_height"].as_u64(), Some(1600));
    assert_eq!(meta["logical_width"].as_u64(), Some(1280));
    assert_eq!(meta["logical_height"].as_u64(), Some(800));
    assert_eq!(meta["scale_factor"].as_f64(), Some(2.0));
    assert_eq!(meta["image_width"].as_u64(), Some(reader.info().width as u64));
    assert_eq!(meta["image_height"].as_u64(), Some(reader.info().height as u64));

    // 2. Remote `exec_cmd(device = "mac-sim", cmd = ...)` via MCP.
    let exec_res = mcp_call_tool(
        node1.api_addr,
        61,
        "exec_cmd",
        json!({
            "device": "mac-sim",
            "cmd": "echo lanx-remote-exec-verified"
        }),
    )
    .await;
    let exec_out: ExecResult =
        serde_json::from_value(exec_res["structuredContent"].clone()).unwrap();
    assert_eq!(exec_out.device, node2.node_id());
    assert_eq!(exec_out.exit_code, 0);
    assert!(!exec_out.timed_out);
    assert!(
        exec_out.stdout.contains("lanx-remote-exec-verified"),
        "unexpected stdout: {:?}",
        exec_out.stdout
    );

    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T7 — Synthetic `inject_input` + `tail_input_events` Tuning Loop
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_synthetic_inject_input_and_tail_input_events_tuning_loop() {
    let key = LanxConfig::generate_cluster_key();

    let (node1, node2) = tokio::join!(
        TestDaemon::start(DaemonSpec::new("win-host", PlatformKind::Windows, &key)),
        TestDaemon::start(DaemonSpec::new("mac-sim", PlatformKind::Macos, &key)),
    );
    wait_for_mutual_connection(&node1, &node2, Duration::from_secs(3)).await;

    // Build 20 synthetic mouse deltas + 1 `Ctrl+C` chord routed through the KVM curve/remapper pipeline.
    let mut steps = Vec::with_capacity(21);
    for i in 0..20 {
        steps.push(json!({
            "op": "move_rel",
            "dx": 8 + (i % 7) * 2,
            "dy": -3 + (i % 5)
        }));
    }
    steps.push(json!({
        "op": "key_chord",
        "chord": "Ctrl+C"
    }));

    let inject_res = mcp_call_tool(
        node1.api_addr,
        70,
        "inject_input",
        json!({
            "device": "mac-sim",
            "route_via_kvm": true,
            "steps": steps
        }),
    )
    .await;
    let inj: InputInjectResponse =
        serde_json::from_value(inject_res["structuredContent"].clone()).unwrap();
    assert_eq!(inj.device, node2.node_id());
    assert_eq!(inj.steps_executed, 21);
    assert_eq!(inj.trace_ids.len(), 21);

    // Retrieve paired capture + curve-transformed + hotkey-remapped records via `tail_input_events`.
    let tail_res = mcp_call_tool(
        node1.api_addr,
        71,
        "tail_input_events",
        json!({
            "source_device": "self",
            "target_device": "mac-sim",
            "wait_ms": 0,
            "max_events": 100
        }),
    )
    .await;
    let tail: TailInputEventsResponse =
        serde_json::from_value(tail_res["structuredContent"].clone()).unwrap();

    assert_eq!(tail.events.len(), 21);
    assert_eq!(tail.summary.event_count, 21);
    let mean_gain_before = tail
        .summary
        .mean_applied_gain
        .expect("mean_applied_gain populated");
    let max_gain_before = tail
        .summary
        .max_applied_gain
        .expect("max_applied_gain populated");
    assert!(mean_gain_before > 0.5, "expected positive mean gain, got {mean_gain_before}");
    assert!(max_gain_before >= mean_gain_before);
    assert_eq!(
        tail.summary
            .matched_hotkey_rules
            .get("win_ctrl_c_to_mac_cmd_c"),
        Some(&1),
        "expected win_ctrl_c_to_mac_cmd_c hit count == 1, got {:?}",
        tail.summary.matched_hotkey_rules
    );

    // Verify the paired key event record contains capture Ctrl+C -> transform Cmd+C rule hit.
    let key_ev = tail
        .events
        .iter()
        .find(|e| e.transform.matched_hotkey_rule.as_deref() == Some("win_ctrl_c_to_mac_cmd_c"))
        .expect("expected remapped key event record");
    assert_eq!(key_ev.capture.key_name.as_deref(), Some("Ctrl+C"));
    assert_eq!(key_ev.transform.key_name_out.as_deref(), Some("Meta+C"));

    // Live agent tuning loop: hot-patch macOS base_gain higher, re-inject, and confirm gain rises!
    let _ = mcp_call_tool(
        node1.api_addr,
        72,
        "patch_config",
        json!({
            "device": "self",
            "patch": {
                "kvm": {
                    "per_target_overrides": {
                        "macos": { "base_gain": 2.1 }
                    }
                }
            }
        }),
    )
    .await;

    let _ = mcp_call_tool(
        node1.api_addr,
        73,
        "inject_input",
        json!({
            "device": "mac-sim",
            "route_via_kvm": true,
            "steps": [
                { "op": "move_rel", "dx": 10, "dy": 0 },
                { "op": "move_rel", "dx": 10, "dy": 0 }
            ]
        }),
    )
    .await;

    let tail2_res = mcp_call_tool(
        node1.api_addr,
        74,
        "tail_input_events",
        json!({
            "source_device": "self",
            "target_device": "mac-sim",
            "since_seq": tail.next_seq,
            "wait_ms": 0
        }),
    )
    .await;
    let tail2: TailInputEventsResponse =
        serde_json::from_value(tail2_res["structuredContent"].clone()).unwrap();
    assert_eq!(tail2.events.len(), 2);
    let mean_gain_after = tail2.summary.mean_applied_gain.unwrap();
    assert!(
        mean_gain_after > mean_gain_before,
        "live curve tuning must raise mean gain ({mean_gain_before} -> {mean_gain_after})"
    );

    node2.shutdown().await;
    node1.shutdown().await;
}

// ---------------------------------------------------------------------------
// T8 — Local Gateway Security Hardening & Embedded Web UI
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_local_gateway_security_hardening_and_embedded_ui() {
    let key = LanxConfig::generate_cluster_key();
    let daemon = TestDaemon::start(DaemonSpec::new("win-sec", PlatformKind::Windows, &key)).await;

    // 1. DNS-rebinding attack: `Host: attacker.com` -> 403 Forbidden.
    let (status_host, _, _) = http_request(
        daemon.api_addr,
        Method::GET,
        "/api/v1/devices",
        Some("attacker.com"),
        None,
        None,
    )
    .await;
    assert_eq!(status_host, StatusCode::FORBIDDEN);

    // 2. Cross-origin browser CSRF: `Origin: http://evil.com` -> 403 Forbidden.
    let (status_origin, _, _) = http_request(
        daemon.api_addr,
        Method::GET,
        "/api/v1/devices",
        None,
        Some("http://evil.com"),
        None,
    )
    .await;
    assert_eq!(status_origin, StatusCode::FORBIDDEN);

    // 3. Valid local CLI/MCP request (`Host: 127.0.0.1:<port>`, no Origin) -> 200 OK.
    let (status_ok, _, body_ok) = http_request(
        daemon.api_addr,
        Method::GET,
        "/api/v1/devices",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status_ok, StatusCode::OK);
    let devices: ListDevicesResponse = serde_json::from_slice(&body_ok).unwrap();
    assert_eq!(devices.self_node_id, daemon.node_id());

    // 4. `GET /` serves the embedded Web UI HTML cleanly with injected session token.
    let (status_ui, headers_ui, body_ui) =
        http_request(daemon.api_addr, Method::GET, "/", None, None, None).await;
    assert_eq!(status_ui, StatusCode::OK);
    let ct = headers_ui
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/html"), "expected text/html, got {ct}");
    let html = String::from_utf8(body_ui.to_vec()).expect("valid UTF-8 HTML");
    assert!(html.contains("/assets/styles.css"));
    assert!(html.contains("/assets/app.js"));
    assert!(!html.contains("__LANX_SESSION_TOKEN__"));

    // 5. Embedded CSS & JS assets serve with 200 OK and proper MIME types.
    for (asset_path, expected_mime) in [
        ("/assets/styles.css", "text/css"),
        ("/assets/app.js", "javascript"),
        ("/assets/topology.js", "javascript"),
        ("/assets/curves.js", "javascript"),
    ] {
        let (st, hdrs, bytes) =
            http_request(daemon.api_addr, Method::GET, asset_path, None, None, None).await;
        assert_eq!(st, StatusCode::OK, "asset {asset_path} failed");
        assert!(!bytes.is_empty(), "asset {asset_path} empty");
        let asset_ct = hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            asset_ct.contains(expected_mime),
            "asset {asset_path} unexpected MIME: {asset_ct}"
        );
    }

    daemon.shutdown().await;
}

// ---------------------------------------------------------------------------
// T9 — Virtual-NIC Filter Verification
// ---------------------------------------------------------------------------

#[test]
fn t9_virtual_nic_filter_verification() {
    let adapters = vec![
        // Clash / Mihomo TUN Fake-IP (`198.18.0.1`)
        NetworkAdapterInfo::new("Meta", Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(255, 255, 0, 0))
            .with_description("Clash Wintun Tunnel"),
        // WSL Hyper-V virtual switch
        NetworkAdapterInfo::new(
            "vEthernet (WSL)",
            Ipv4Addr::new(172, 24, 128, 1),
            Ipv4Addr::new(255, 255, 240, 0),
        )
        .with_description("Hyper-V Virtual Ethernet Adapter")
        .with_mac([0x00, 0x15, 0x5D, 0xAA, 0xBB, 0xCC]),
        // Docker bridge (`172.17.0.1`)
        NetworkAdapterInfo::new(
            "docker0",
            Ipv4Addr::new(172, 17, 0, 1),
            Ipv4Addr::new(255, 255, 0, 0),
        )
        .with_mac([0x02, 0x42, 0xAC, 0x11, 0x00, 0x01]),
        // Tailscale / CGNAT overlay (`100.64.0.0/10`)
        NetworkAdapterInfo::new(
            "tailscale0",
            Ipv4Addr::new(100, 100, 42, 7),
            Ipv4Addr::new(255, 192, 0, 0),
        ),
        NetworkAdapterInfo::new(
            "en5",
            Ipv4Addr::new(100, 64, 12, 34),
            Ipv4Addr::new(255, 192, 0, 0),
        ),
        // macOS virtual adapters
        NetworkAdapterInfo::new("utun3", Ipv4Addr::new(198, 18, 0, 5), Ipv4Addr::new(255, 255, 0, 0)),
        NetworkAdapterInfo::new(
            "awdl0",
            Ipv4Addr::new(169, 254, 10, 20),
            Ipv4Addr::new(255, 255, 0, 0),
        ),
        // Android cellular & VPN TUN
        NetworkAdapterInfo::new(
            "rmnet_data1",
            Ipv4Addr::new(10, 120, 44, 9),
            Ipv4Addr::new(255, 255, 255, 0),
        ),
        NetworkAdapterInfo::new("tun0", Ipv4Addr::new(10, 8, 0, 2), Ipv4Addr::new(255, 255, 255, 0)),
        // Physical LAN NICs across Windows, macOS, and Android (`192.168.1.x`)
        NetworkAdapterInfo::new(
            "Wi-Fi",
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .with_description("Intel(R) Wi-Fi 6E AX211"),
        NetworkAdapterInfo::new(
            "en0",
            Ipv4Addr::new(192, 168, 1, 24),
            Ipv4Addr::new(255, 255, 255, 0),
        ),
        NetworkAdapterInfo::new(
            "wlan0",
            Ipv4Addr::new(192, 168, 1, 55),
            Ipv4Addr::new(255, 255, 255, 0),
        ),
    ];

    // 1. Default NetworkConfig (`allow_overlay_subnets = false`): ONLY physical 192.168.1.x NICs pass.
    let default_selected = filter_adapters(&adapters, &NetworkConfig::default());
    let default_names: Vec<&str> = default_selected
        .iter()
        .map(|n| n.adapter.name.as_str())
        .collect();
    assert_eq!(
        default_names.len(),
        3,
        "expected only 3 physical LAN NICs, got {default_names:?}"
    );
    assert!(default_names.contains(&"Wi-Fi"));
    assert!(default_names.contains(&"en0"));
    assert!(default_names.contains(&"wlan0"));

    // 2. Toggle `allow_overlay_subnets = true`: generic CGNAT `en5` passes, while Clash/WSL/Docker/utun3/awdl0/rmnet_data1/tun0 stay rejected.
    let mut overlay_cfg = NetworkConfig::default();
    overlay_cfg.allow_overlay_subnets = true;
    let overlay_selected = filter_adapters(&adapters, &overlay_cfg);
    let overlay_names: Vec<&str> = overlay_selected
        .iter()
        .map(|n| n.adapter.name.as_str())
        .collect();
    assert!(overlay_names.contains(&"en5"));
    assert!(overlay_names.contains(&"Wi-Fi"));
    assert!(!overlay_names.contains(&"Meta"));
    assert!(!overlay_names.contains(&"vEthernet (WSL)"));
    assert!(!overlay_names.contains(&"docker0"));
    assert!(!overlay_names.contains(&"utun3"));
    assert!(!overlay_names.contains(&"awdl0"));
    assert!(!overlay_names.contains(&"rmnet_data1"));
    assert!(!overlay_names.contains(&"tun0"));

    // 3. Explicit `allow_interfaces` can intentionally enable Tailscale when user opts in.
    let mut ts_cfg = NetworkConfig::default();
    ts_cfg.allow_overlay_subnets = true;
    ts_cfg.allow_interfaces = vec!["192.168.1.0/24".to_string(), "tailscale0".to_string()];
    let ts_selected = filter_adapters(&adapters, &ts_cfg);
    let ts_names: Vec<&str> = ts_selected
        .iter()
        .map(|n| n.adapter.name.as_str())
        .collect();
    assert!(ts_names.contains(&"tailscale0"));
    assert!(ts_names.contains(&"Wi-Fi"));
    assert!(!ts_names.contains(&"Meta"));
}
