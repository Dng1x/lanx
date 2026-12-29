//! Remote VFS, perception, outbox, REST and MCP against two in-memory peers.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use lanx_api::{GatewayConfig, GatewayServer};
use lanx_core::LanxEngine;
use lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform};
use lanx_proto::rpc::*;
use lanx_proto::wire::error_code;
use lanx_proto::{CapabilitySet, EngineControl, LanxConfig, NodeId, PlatformAdapter, PlatformKind};
use serde_json::{json, Value};
use tokio::net::TcpStream;

fn config(dir: &Path, name: &str) -> LanxConfig {
    fs::create_dir_all(dir.join("exposed")).unwrap();
    let mut config = LanxConfig::initialized();
    config.node.device_name = name.to_owned();
    config.network.listen_port = 0;
    config.network.local_api_addr = "127.0.0.1:0".into();
    config.kvm.enabled = false;
    config.clipboard.auto_sync = false;
    config.transfer.download_dir = dir.join("downloads").to_string_lossy().into_owned();
    config.vfs.roots.insert(
        "Docs".into(),
        dir.join("exposed").to_string_lossy().into_owned(),
    );
    config
}

async fn start(
    hub: &Arc<InMemoryMeshHub>,
    dir: &Path,
    id: NodeId,
    config: LanxConfig,
    platform: Arc<VirtualPlatform>,
) -> Arc<LanxEngine> {
    let mesh = hub.add_node(
        id,
        &config.node.device_name,
        platform.platform_kind(),
        CapabilitySet::phase1_defaults(true, false),
    );
    LanxEngine::start(dir.join("config.toml"), config, mesh, platform)
        .await
        .unwrap()
}

async fn http_json(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, addr.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Full::new(Bytes::from(
            body.map_or_else(String::new, |body| body.to_string()),
        )))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|err| panic!("{status} {path}: {err}: {}", String::from_utf8_lossy(&body)));
    (status, value)
}

async fn mcp(addr: SocketAddr, name: &str, args: Value) -> Value {
    let (status, body) = http_json(
        addr,
        Method::POST,
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["isError"], false, "{body}");
    body["result"]["structuredContent"].clone()
}

fn list_req(device: &str, path: &str) -> VfsListRequest {
    VfsListRequest {
        device: device.into(),
        path: path.into(),
        include_hidden: false,
    }
}

fn stat_req(device: &str, path: &str) -> VfsStatRequest {
    VfsStatRequest {
        device: device.into(),
        path: path.into(),
    }
}

fn read_req(device: &str, path: &str) -> VfsReadRequest {
    VfsReadRequest {
        device: device.into(),
        path: path.into(),
        offset: 0,
        length: 65_536,
    }
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("condition reached");
}

#[tokio::test]
async fn remote_vfs_rest_mcp_offline_snapshots_and_outbox() {
    const MAC: &str = "test-mac";
    let tmp = tempfile::tempdir().unwrap();
    let win_dir = tmp.path().join("win");
    let mac_dir = tmp.path().join("mac");
    let win_cfg = config(&win_dir, "workstation");
    let mut mac_cfg = config(&mac_dir, MAC);
    mac_cfg.vfs.max_read_chunk_bytes = 4096;
    let hub = InMemoryMeshHub::new();
    let win_id = NodeId::new_random();
    let mac_id = NodeId::new_random();
    let win_platform = Arc::new(VirtualPlatform::new(PlatformKind::Windows));
    let mac_platform = Arc::new(VirtualPlatform::new(PlatformKind::Macos));
    mac_platform
        .clipboard_set(ClipboardPayload::from_text("remote clipboard"))
        .await
        .unwrap();

    let win = start(
        &hub,
        &win_dir,
        win_id,
        win_cfg.clone(),
        win_platform.clone(),
    )
    .await;
    let mac = start(
        &hub,
        &mac_dir,
        mac_id,
        mac_cfg.clone(),
        mac_platform.clone(),
    )
    .await;
    fs::write(mac_dir.join("exposed/Notes.txt"), b"hello from Mac").unwrap();
    let source = (0..12_345).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    fs::write(win_dir.join("exposed/source.bin"), &source).unwrap();

    let gateway = GatewayServer::start(
        win.clone(),
        GatewayConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ..GatewayConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = gateway.local_addr();
    assert_eq!(
        mcp(addr, "fs_list", json!({"device": MAC})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let virtual_dir = win.vfs_list(list_req(MAC, "/.lanx/")).await.unwrap();
    assert_eq!(
        virtual_dir
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        [
            "outbox",
            "clipboard.txt",
            "recent.json",
            "status.json",
            "tree.txt"
        ]
    );
    assert!(virtual_dir.entries.iter().all(|entry| entry.is_virtual));
    assert!(!virtual_dir.entries[0].readonly);
    assert!(virtual_dir.entries[1..].iter().all(|entry| entry.readonly));
    let status = mcp(
        addr,
        "fs_read_text",
        json!({"device": MAC, "path": "/.lanx/status.json"}),
    )
    .await;
    let status: Value = serde_json::from_str(status["text"].as_str().unwrap()).unwrap();
    assert_eq!(status["node_id"], json!(mac_id));
    assert_eq!(status["device_name"], MAC);
    assert_eq!(status["platform"], "macos");
    assert_eq!(status["online"], true);
    assert_eq!(status["exposed_roots"], json!(["/Docs"]));
    assert!(status["disk_usage"]["total_bytes"].as_u64().unwrap() > 0);
    assert!(String::from_utf8(
        win.vfs_read(read_req(MAC, "/.lanx/tree.txt"))
            .await
            .unwrap()
            .data
    )
    .unwrap()
    .contains("Notes.txt"));
    assert_eq!(
        win.vfs_read(read_req(MAC, "/.lanx/clipboard.txt"))
            .await
            .unwrap()
            .data,
        b"remote clipboard"
    );
    let recent: VfsRecentResponse = serde_json::from_slice(
        &win.vfs_read(read_req(MAC, "/.lanx/recent.json"))
            .await
            .unwrap()
            .data,
    )
    .unwrap();
    assert_eq!(recent.entries[0].path, "/Docs/Notes.txt");
    assert!(win
        .vfs_list(list_req(MAC, "/.lanx/outbox"))
        .await
        .unwrap()
        .entries
        .is_empty());
    assert_eq!(
        mcp(addr, "fs_recent", json!({"device": MAC})).await["entries"][0]["name"],
        "Notes.txt"
    );
    assert_eq!(
        mcp(
            addr,
            "fs_search",
            json!({"device": MAC, "query": "nOt", "extension": ".TXT"})
        )
        .await["entries"][0]["name"],
        "Notes.txt"
    );
    assert_eq!(
        mcp(
            addr,
            "fs_stat",
            json!({"device": MAC, "path": "/Docs/Notes.txt"})
        )
        .await["entry"]["size"],
        14
    );

    for (method, path, body) in [
        (
            Method::GET,
            "/api/v1/fs/stat?device=test-mac&path=/Docs/Notes.txt",
            None,
        ),
        (
            Method::GET,
            "/api/v1/fs/list?device=test-mac&path=/Docs",
            None,
        ),
        (
            Method::GET,
            "/api/v1/fs/search?device=test-mac&path=/&query=Notes",
            None,
        ),
        (
            Method::POST,
            "/api/v1/fs/search",
            Some(json!({"device": MAC, "extension": "txt"})),
        ),
        (
            Method::GET,
            "/api/v1/fs/recent?device=test-mac&limit=1",
            None,
        ),
        (Method::GET, "/api/v1/fs/disk_usage?device=test-mac", None),
    ] {
        assert_eq!(http_json(addr, method, path, body).await.0, StatusCode::OK);
    }
    let (status, preview) = http_json(
        addr,
        Method::GET,
        "/api/v1/fs/read?device=test-mac&path=/Docs/Notes.txt&offset=6&length=4&as_text=true",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["text"], "from");
    let (_, binary) = http_json(
        addr,
        Method::GET,
        "/api/v1/fs/read?device=test-mac&path=/Docs/Notes.txt&length=5",
        None,
    )
    .await;
    assert_eq!(binary["data_base64"], "aGVsbG8=");

    assert_eq!(
        mcp(
            addr,
            "fs_mkdir",
            json!({"device": MAC, "path": "/Docs/from-mcp"})
        )
        .await["entry"]["is_dir"],
        true,
    );
    let (code, _) = http_json(
        addr,
        Method::POST,
        "/api/v1/fs/rename",
        Some(json!({
            "device": MAC, "from_path": "/Docs/from-mcp", "to_path": "/Docs/from-rest",
        })),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = http_json(
        addr,
        Method::POST,
        "/api/v1/fs/delete",
        Some(json!({
            "device": MAC, "path": "/Docs/from-rest", "permanent": true,
        })),
    )
    .await;
    assert_eq!(code, StatusCode::OK);

    let (code, _) = http_json(
        addr,
        Method::POST,
        "/api/v1/fs/mkdir",
        Some(json!({"device": MAC, "path": "/Docs/Organized"})),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert!(win
        .vfs_list(list_req(MAC, "/Docs"))
        .await
        .unwrap()
        .entries
        .iter()
        .any(|e| e.name == "Organized"));
    assert_eq!(mcp(addr, "fs_move", json!({"device": MAC, "from_path": "/Docs/Notes.txt", "to_path": "/Docs/Organized/note.txt"})).await
        ["entry"]["path"], "/Docs/Organized/note.txt");
    assert_eq!(
        win.vfs_stat(stat_req(MAC, "/Docs/Notes.txt"))
            .await
            .unwrap_err()
            .to_rpc_error()
            .code,
        error_code::FILE_NOT_FOUND
    );

    let (code, result) = http_json(addr, Method::POST, "/api/v1/fs/write", Some(json!({
        "device": MAC, "path": "/Docs/staging.txt", "text": "abcdef", "create": true, "truncate": true,
    }))).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(result["new_size"], 6);
    win.vfs_truncate(VfsTruncateRequest {
        device: MAC.into(),
        path: "/Docs/staging.txt".into(),
        size: 3,
    })
    .await
    .unwrap();
    assert_eq!(
        fs::read(mac_dir.join("exposed/staging.txt")).unwrap(),
        b"abc"
    );
    assert!(mcp(
        addr,
        "fs_delete",
        json!({"device": MAC, "path": "/Docs/staging.txt"})
    )
    .await["trashed_to"]
        .as_str()
        .unwrap()
        .starts_with("/Docs/.lanx_trash/"));

    let transfer = VfsTransferRequest {
        source_device: "self".into(),
        source_path: "/Docs/source.bin".into(),
        target_device: MAC.into(),
        target_path: "/Docs/copied.bin".into(),
        overwrite: false,
    };
    let (code, result) = http_json(
        addr,
        Method::POST,
        "/api/v1/fs/transfer",
        Some(json!(transfer)),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{result}");
    assert_eq!(result["bytes_transferred"], source.len());
    assert_eq!(result["blake3"], blake3::hash(&source).to_hex().as_str());
    assert_eq!(
        fs::read(mac_dir.join("exposed/copied.bin")).unwrap(),
        source
    );
    assert_eq!(
        win.vfs_transfer(transfer)
            .await
            .unwrap_err()
            .to_rpc_error()
            .code,
        error_code::ALREADY_EXISTS
    );
    assert_eq!(mcp(addr, "fs_transfer", json!({
        "source_device": MAC, "source_path": "/Docs/copied.bin", "target_device": "self", "target_path": "/Docs/returned.bin",
    })).await["bytes_transferred"], source.len());
    assert_eq!(
        fs::read(win_dir.join("exposed/returned.bin")).unwrap(),
        source
    );

    let cached = win.vfs_list(list_req(MAC, "/Docs")).await.unwrap();
    let stat = win
        .vfs_stat(stat_req(MAC, "/Docs/copied.bin"))
        .await
        .unwrap();
    let recent = VfsRecentRequest {
        device: MAC.to_owned(),
        limit: 1,
        max_depth: 2,
    };
    let online_recent = win.vfs_recent(recent.clone()).await.unwrap();
    let disk = VfsDiskUsageRequest { device: MAC.into() };
    assert!(
        !win.vfs_disk_usage(disk.clone())
            .await
            .unwrap()
            .cached_offline
    );
    hub.remove_node(mac_id);
    mac.shutdown();
    let offline = win.vfs_list(list_req("TEST-MAC", "/Docs")).await.unwrap();
    assert!(offline.cached_offline);
    assert_eq!(offline.cached_at_unix_ms, cached.cached_at_unix_ms);
    assert_eq!(offline.entries, cached.entries);
    let offline_stat = win
        .vfs_stat(stat_req(&mac_id.to_string(), "/Docs/copied.bin"))
        .await
        .unwrap();
    assert!(offline_stat.cached_offline);
    assert_eq!(stat.entry, offline_stat.entry);
    let offline_recent = win.vfs_recent(recent).await.unwrap();
    assert!(offline_recent.cached_offline);
    assert_eq!(online_recent.entries, offline_recent.entries);
    assert!(win.vfs_disk_usage(disk).await.unwrap().cached_offline);
    assert!(win
        .vfs_read(read_req(MAC, "/.lanx/clipboard.txt"))
        .await
        .unwrap()
        .data
        .is_empty());
    let offline_status: Value = serde_json::from_slice(
        &win.vfs_read(read_req(MAC, "/.lanx/status.json"))
            .await
            .unwrap()
            .data,
    )
    .unwrap();
    assert_eq!(offline_status["online"], false);
    assert_eq!(offline_status["cached_offline"], true);
    assert_eq!(
        win.vfs_mkdir(VfsMkdirRequest {
            device: MAC.into(),
            path: "/Docs/nope".into()
        })
        .await
        .unwrap_err()
        .to_rpc_error()
        .code,
        error_code::DEVICE_NOT_FOUND
    );

    for (offset, data, create) in [(0, &b"queued "[..], true), (7, &b"offline"[..], false)] {
        win.vfs_write(VfsWriteRequest {
            device: MAC.into(),
            path: "/.lanx/outbox/queued.txt".into(),
            offset,
            data: data.to_vec(),
            create,
            truncate: create,
        })
        .await
        .unwrap();
    }
    let queued = win.vfs_list(list_req(MAC, "/.lanx/outbox")).await.unwrap();
    assert_eq!(queued.entries[0].path, "/.lanx/outbox/queued.txt");
    assert_eq!(queued.entries[0].size, 14);
    let snapshot = win_dir.join(format!("vfs-cache-{win_id}.msgpack"));
    wait_for(|| {
        fs::read(&snapshot).is_ok_and(|bytes| {
            bytes
                .windows(b"/Docs/copied.bin".len())
                .any(|window| window == b"/Docs/copied.bin")
        })
    })
    .await;

    gateway.shutdown().await;
    let mesh = win.mesh().clone();
    win.shutdown();
    drop(win);
    let win = LanxEngine::start(win_dir.join("config.toml"), win_cfg, mesh, win_platform)
        .await
        .unwrap();
    assert!(
        win.vfs_list(list_req(MAC, "/"))
            .await
            .unwrap()
            .cached_offline
    );
    assert!(
        win.vfs_stat(stat_req(MAC, "/Docs/copied.bin"))
            .await
            .unwrap()
            .cached_offline
    );
    assert_eq!(
        win.vfs_list(list_req(MAC, "/.lanx/outbox"))
            .await
            .unwrap()
            .entries
            .len(),
        1
    );

    let mac = start(&hub, &mac_dir, mac_id, mac_cfg, mac_platform).await;
    let delivered = mac_dir.join("downloads/queued.txt");
    let pending = win_dir
        .join("outbox")
        .join(mac_id.to_string())
        .join("queued.txt");
    wait_for(|| delivered.exists() && !pending.exists()).await;
    assert_eq!(fs::read(delivered).unwrap(), b"queued offline");
    assert!(win
        .vfs_list(list_req(MAC, "/.lanx/outbox"))
        .await
        .unwrap()
        .entries
        .is_empty());
    mac.patch_config(PatchConfigRequest {
        device: "self".into(),
        patch: json!({"vfs": { "enabled": false }}),
        dry_run: false,
    })
    .await
    .unwrap();
    let err = win
        .vfs_search(VfsSearchRequest {
            device: MAC.into(),
            path: "/".into(),
            query: None,
            extension: None,
            max_results: 1,
            modified_after_unix_ms: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_rpc_error().code, error_code::PERMISSION_DENIED);
    win.shutdown();
    mac.shutdown();
}
