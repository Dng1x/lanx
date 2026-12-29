//! Comprehensive 3-node (Windows / macOS / Android) test suite for `lanx-core`
//! over `lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform}`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tempfile::TempDir;

use lanx_core::{resolve_conflict_path, sanitize_rel_path, LanxEngine};
use lanx_proto::caps::CapabilitySet;
use lanx_proto::mock::{generate_synthetic_png, InMemoryMeshHub, VirtualPlatform};
use lanx_proto::rpc::{
    ClipboardAction, ClipboardApiFormat, ClipboardRequest, ExecRequest, FileManifestEntry,
    FileOfferRequest, GetConfigRequest, InputInjectOp, InputInjectRequest, InputInjectStep,
    ListDevicesRequest, MouseButtonKind, PatchConfigRequest, ScreenshotRequest, SendFileRequest,
    TailInputEventsRequest, TransferStatus,
};
use lanx_proto::wire::{error_code, msg_type, RpcError};
use lanx_proto::{
    ConflictPolicy, EngineControl, LanxConfig, LanxError, NodeId, PlatformAdapter, PlatformKind,
    TransferId,
};

#[allow(dead_code)]
struct TestCluster {
    _tmp: TempDir,
    hub: Arc<InMemoryMeshHub>,
    win_id: NodeId,
    mac_id: NodeId,
    and_id: NodeId,
    win_engine: Arc<LanxEngine>,
    mac_engine: Arc<LanxEngine>,
    and_engine: Arc<LanxEngine>,
    win_plat: Arc<VirtualPlatform>,
    mac_plat: Arc<VirtualPlatform>,
    and_plat: Arc<VirtualPlatform>,
    win_dl: std::path::PathBuf,
    mac_dl: std::path::PathBuf,
    and_dl: std::path::PathBuf,
}

async fn setup_3node_cluster() -> TestCluster {
    let tmp = TempDir::new().expect("tempdir");
    let hub = InMemoryMeshHub::new();

    let win_id = NodeId::new_random();
    let mac_id = NodeId::new_random();
    let and_id = NodeId::new_random();

    let caps = CapabilitySet::phase1_defaults(true, true);
    let win_mesh = hub.add_node(win_id, "win-workstation", PlatformKind::Windows, caps.clone());
    let mac_mesh = hub.add_node(mac_id, "macbook-pro", PlatformKind::Macos, caps.clone());
    let and_mesh = hub.add_node(and_id, "pixel-9", PlatformKind::Android, caps);

    let win_plat = Arc::new(VirtualPlatform::new(PlatformKind::Windows));
    let mac_plat = Arc::new(VirtualPlatform::new(PlatformKind::Macos));
    let and_plat = Arc::new(VirtualPlatform::new(PlatformKind::Android));

    let win_dl = tmp.path().join("dl_win");
    let mac_dl = tmp.path().join("dl_mac");
    let and_dl = tmp.path().join("dl_and");

    let mut win_cfg = LanxConfig::initialized();
    win_cfg.node.device_name = "win-workstation".to_string();
    win_cfg.transfer.download_dir = win_dl.to_string_lossy().into_owned();
    win_cfg.clipboard.auto_sync = false;

    let mut mac_cfg = LanxConfig::initialized();
    mac_cfg.node.device_name = "macbook-pro".to_string();
    mac_cfg.transfer.download_dir = mac_dl.to_string_lossy().into_owned();
    mac_cfg.clipboard.auto_sync = false;

    let mut and_cfg = LanxConfig::initialized();
    and_cfg.security.agent_exec_enabled = true;
    and_cfg.node.device_name = "pixel-9".to_string();
    and_cfg.transfer.download_dir = and_dl.to_string_lossy().into_owned();
    and_cfg.clipboard.auto_sync = false;

    let win_engine = LanxEngine::start(
        tmp.path().join("win.toml"),
        win_cfg,
        win_mesh,
        Arc::clone(&win_plat) as Arc<dyn PlatformAdapter>,
    )
    .await
    .unwrap();
    let mac_engine = LanxEngine::start(
        tmp.path().join("mac.toml"),
        mac_cfg,
        mac_mesh,
        Arc::clone(&mac_plat) as Arc<dyn PlatformAdapter>,
    )
    .await
    .unwrap();
    let and_engine = LanxEngine::start(
        tmp.path().join("and.toml"),
        and_cfg,
        and_mesh,
        Arc::clone(&and_plat) as Arc<dyn PlatformAdapter>,
    )
    .await
    .unwrap();

    // Allow background event loops to subscribe cleanly.
    tokio::time::sleep(Duration::from_millis(30)).await;

    TestCluster {
        _tmp: tmp,
        hub,
        win_id,
        mac_id,
        and_id,
        win_engine,
        mac_engine,
        and_engine,
        win_plat,
        mac_plat,
        and_plat,
        win_dl,
        mac_dl,
        and_dl,
    }
}

#[test]
fn sanitize_rel_path_rejects_traversal_reserved_names_and_null_bytes() {
    let bad_paths = [
        "",
        "../outside.txt",
        "sub/../../escape.txt",
        "..\\windows_traversal.txt",
        "./dot.txt",
        "a/./b.txt",
        "C:\\evil\\file.exe",
        "C:/evil/file.exe",
        "/etc/passwd",
        "\\\\server\\share\\file.txt",
        "CON",
        "con.txt",
        "NUL",
        "AUX.log",
        "COM1",
        "LPT9.bin",
        "sub/PRN/file.txt",
        "bad\0null.txt",
        "a//b.txt",
        "ads.txt:hidden",
    ];

    for bad in bad_paths {
        assert!(
            sanitize_rel_path(bad).is_err(),
            "expected sanitize_rel_path to reject '{bad}'"
        );
    }

    let ok = sanitize_rel_path("folder/sub/report_2026.pdf").unwrap();
    assert_eq!(ok, std::path::PathBuf::from("folder/sub/report_2026.pdf"));
}

#[test]
fn conflict_policy_rename_overwrite_and_reject() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("a.txt");
    std::fs::write(&base, b"first").unwrap();

    let renamed1 = resolve_conflict_path(&base, ConflictPolicy::Rename).unwrap();
    assert_eq!(renamed1.file_name().unwrap(), "a (1).txt");
    std::fs::write(&renamed1, b"second").unwrap();

    let renamed2 = resolve_conflict_path(&base, ConflictPolicy::Rename).unwrap();
    assert_eq!(renamed2.file_name().unwrap(), "a (2).txt");

    let overwritten = resolve_conflict_path(&base, ConflictPolicy::Overwrite).unwrap();
    assert_eq!(overwritten, base);

    assert!(resolve_conflict_path(&base, ConflictPolicy::Reject).is_err());
}

#[tokio::test]
async fn zero_approval_file_and_folder_transfer_with_collision_rename_and_traversal_rejection() {
    let c = setup_3node_cluster().await;

    // 1. Send single file twice -> second transfer must auto-rename to `a (1).txt`.
    let src_file = c._tmp.path().join("a.txt");
    let content1 = b"hello lanx transfer v1";
    let content2 = b"hello lanx transfer v2 updated";
    std::fs::write(&src_file, content1).unwrap();

    let resp1 = c
        .win_engine
        .send_file(SendFileRequest {
            source_device: "self".to_string(),
            target_device: "macos".to_string(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_subpath: None,
            wait_for_completion: true,
        })
        .await
        .unwrap();
    assert_eq!(resp1.status, TransferStatus::Completed);
    assert_eq!(resp1.files_count, 1);
    assert_eq!(resp1.blake3[0], blake3::hash(content1).to_hex().as_str());
    assert_eq!(std::fs::read(c.mac_dl.join("a.txt")).unwrap(), content1);

    std::fs::write(&src_file, content2).unwrap();
    let resp2 = c
        .win_engine
        .send_file(SendFileRequest {
            source_device: "self".to_string(),
            target_device: "macbook-pro".to_string(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_subpath: None,
            wait_for_completion: true,
        })
        .await
        .unwrap();
    assert_eq!(resp2.status, TransferStatus::Completed);
    assert!(resp2.saved_paths[0].ends_with("a (1).txt"));
    assert_eq!(std::fs::read(c.mac_dl.join("a (1).txt")).unwrap(), content2);

    // 2. Recursive directory transfer + Peer-A -> Peer-B relay from Windows (Mac -> Android).
    let src_dir = c._tmp.path().join("bundle");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();
    std::fs::write(src_dir.join("root.txt"), b"root-data").unwrap();
    std::fs::write(src_dir.join("nested/deep.bin"), vec![0x5Au8; 65_536]).unwrap();

    let relay_resp = c
        .win_engine
        .send_file(SendFileRequest {
            source_device: "macos".to_string(),
            target_device: "android".to_string(),
            source_path: src_dir.to_string_lossy().into_owned(),
            dest_subpath: Some("inbox".to_string()),
            wait_for_completion: true,
        })
        .await
        .unwrap();
    assert_eq!(relay_resp.status, TransferStatus::Completed);
    assert_eq!(relay_resp.files_count, 2);
    assert_eq!(
        std::fs::read(c.and_dl.join("inbox/bundle/root.txt")).unwrap(),
        b"root-data"
    );
    assert_eq!(
        std::fs::read(c.and_dl.join("inbox/bundle/nested/deep.bin")).unwrap(),
        vec![0x5Au8; 65_536]
    );

    // 3. Direct malicious file.offer with `../outside` is rejected over the wire.
    let evil_offer = FileOfferRequest {
        transfer_id: TransferId::new_random(),
        files: vec![FileManifestEntry {
            idx: 0,
            rel_path: "../outside.txt".to_string(),
            size: 5,
        }],
        chunk_size: 4096,
        dest_subpath: None,
    };
    let raw_reply = c
        .win_engine
        .send_raw_rpc(
            c.mac_id,
            msg_type::FILE_OFFER,
            rmp_serde::to_vec_named(&evil_offer).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(raw_reply.is_error());
    let rpc_err: RpcError = raw_reply.decode_payload().unwrap();
    assert_eq!(rpc_err.code, error_code::INVALID_PATH);
}

#[tokio::test]
async fn corrupted_bulk_chunk_rejected_before_lanx_part_rename() {
    let c = setup_3node_cluster().await;

    let src_file = c._tmp.path().join("corrupt_me.bin");
    std::fs::write(&src_file, vec![0x33u8; 32_768]).unwrap();

    // Flip a byte on the next bulk FileChunk inside InMemoryMeshHub.
    c.hub.set_corrupt_next_bulk_chunk(true);

    let err = c
        .win_engine
        .send_file(SendFileRequest {
            source_device: "self".to_string(),
            target_device: "macos".to_string(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_subpath: None,
            wait_for_completion: true,
        })
        .await
        .unwrap_err();

    match err {
        LanxError::Rpc(rpc) => assert_eq!(rpc.code, error_code::HASH_MISMATCH),
        other => panic!("expected HASH_MISMATCH rpc error, got {other:?}"),
    }

    // Destination file must NOT exist, and no `.lanx.part` staging files may remain!
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!c.mac_dl.join("corrupt_me.bin").exists());
    if c.mac_dl.exists() {
        for entry in std::fs::read_dir(&c.mac_dl).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.ends_with(".lanx.part"),
                "leftover staging file found: {name}"
            );
        }
    }
}

#[tokio::test]
async fn patch_config_validation_rollback_and_live_atomic_persistence() {
    let c = setup_3node_cluster().await;

    // Invalid remote patch -> must reject and leave generation == 1 untouched.
    let bad_err = c
        .win_engine
        .patch_config(PatchConfigRequest {
            device: "macbook-pro".to_string(),
            patch: serde_json::json!({
                "kvm": {
                    "sensitivity_default": { "base_gain": 0.0 }
                }
            }),
            dry_run: false,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_err.to_rpc_error().code, error_code::INVALID_CONFIG);

    let before = c
        .win_engine
        .get_config(GetConfigRequest {
            device: "macbook-pro".to_string(),
            section: Some("kvm".to_string()),
            redact_secrets: true,
        })
        .await
        .unwrap();
    assert_eq!(before.generation, 1);

    // Valid remote patch -> generation bumps to 2 and persists atomically to mac.toml.
    let patched = c
        .win_engine
        .patch_config(PatchConfigRequest {
            device: "macos".to_string(),
            patch: serde_json::json!({
                "kvm": {
                    "per_target_overrides": {
                        "macos": { "base_gain": 1.65 }
                    }
                }
            }),
            dry_run: false,
        })
        .await
        .unwrap();
    assert!(patched.applied);
    assert_eq!(patched.device, c.mac_id);
    assert_eq!(patched.generation, 2);
    assert!(patched
        .changed_paths
        .contains(&"kvm.per_target_overrides.macos.base_gain".to_string()));

    let disk_toml = std::fs::read_to_string(c._tmp.path().join("mac.toml")).unwrap();
    let parsed_disk = LanxConfig::from_toml_str(&disk_toml).unwrap();
    assert_eq!(
        parsed_disk.kvm.per_target_overrides["macos"].base_gain,
        Some(1.65)
    );
}

#[tokio::test]
async fn exec_is_denied_by_default_and_peers_cannot_enable_it() {
    // The mock mesh advertises exec even on the Mac. The target must check its own config.
    let c = setup_3node_cluster().await;
    let request = ExecRequest {
        device: "macbook-pro".into(),
        cmd: "echo blocked".into(),
        args: None,
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 5000,
    };
    let denied = c.win_engine.exec_cmd(request.clone()).await.unwrap_err();
    assert_eq!(denied.to_rpc_error().code, error_code::EXEC_DISABLED);

    let denied = c
        .win_engine
        .patch_config(PatchConfigRequest {
            device: request.device.clone(),
            patch: serde_json::json!({ "security": { "agent_exec_enabled": true } }),
            dry_run: false,
        })
        .await
        .unwrap_err();
    assert_eq!(denied.to_rpc_error().code, error_code::PERMISSION_DENIED);
    let denied = c.win_engine.exec_cmd(request).await.unwrap_err();
    assert_eq!(denied.to_rpc_error().code, error_code::EXEC_DISABLED);
}

#[tokio::test]
async fn multi_hop_exec_screenshot_clipboard_and_unknown_msg_type() {
    let c = setup_3node_cluster().await;

    // 1. list_devices lists self + 2 peers with displays populated via device.get_info
    let devs = c
        .win_engine
        .list_devices(ListDevicesRequest::default())
        .await
        .unwrap();
    assert_eq!(devs.devices.len(), 3);
    assert!(devs.devices.iter().all(|d| !d.displays.is_empty()));

    // 2. Remote exec_cmd works when enabled, and fails with EXEC_DISABLED after remote patch
    let exec_ok = c
        .win_engine
        .exec_cmd(ExecRequest {
            device: "android".to_string(),
            cmd: "echo hello-android".to_string(),
            args: None,
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: 5000,
        })
        .await
        .unwrap();
    assert_eq!(exec_ok.device, c.and_id);
    assert_eq!(exec_ok.exit_code, 0);
    assert!(exec_ok.stdout.contains("hello-android"));

    c.win_engine
        .patch_config(PatchConfigRequest {
            device: "android".to_string(),
            patch: serde_json::json!({ "security": { "agent_exec_enabled": false } }),
            dry_run: false,
        })
        .await
        .unwrap();

    let exec_denied = c
        .win_engine
        .exec_cmd(ExecRequest {
            device: "android".to_string(),
            cmd: "echo blocked".to_string(),
            args: None,
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: 5000,
        })
        .await
        .unwrap_err();
    let denied_code = exec_denied.to_rpc_error().code;
    assert!(
        denied_code == error_code::EXEC_DISABLED
            || denied_code == error_code::CAPABILITY_UNSUPPORTED,
        "unexpected error code: {denied_code}"
    );

    // 3. Remote screenshot + save_to_local_path
    let saved_shot = c._tmp.path().join("mac_shot.png");
    let shot = c
        .win_engine
        .screenshot(ScreenshotRequest {
            device: "macbook-pro".to_string(),
            display_index: 0,
            max_width: 1920,
            save_to_local_path: Some(saved_shot.to_string_lossy().into_owned()),
        })
        .await
        .unwrap();
    assert_eq!(shot.device, c.mac_id);
    assert!(shot.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(std::fs::read(&saved_shot).unwrap(), shot.png_bytes);

    // 4. Remote clipboard set/get for both text and PNG image + auto-sync echo suppression
    let set_txt = c
        .win_engine
        .clipboard(ClipboardRequest {
            device: "macos".to_string(),
            action: ClipboardAction::Set,
            format: ClipboardApiFormat::Text,
            content: Some("synced-secret-snippet".to_string()),
        })
        .await
        .unwrap();
    assert_eq!(set_txt.device, c.mac_id);
    assert_eq!(set_txt.content, "synced-secret-snippet");

    let get_txt = c
        .win_engine
        .clipboard(ClipboardRequest {
            device: "macos".to_string(),
            action: ClipboardAction::Get,
            format: ClipboardApiFormat::Text,
            content: None,
        })
        .await
        .unwrap();
    assert_eq!(get_txt.content, "synced-secret-snippet");

    let png = generate_synthetic_png(8, 8);
    let png_b64 = base64::engine::general_purpose::STANDARD.encode(&png);
    c.win_engine
        .clipboard(ClipboardRequest {
            device: "macos".to_string(),
            action: ClipboardAction::Set,
            format: ClipboardApiFormat::ImagePngBase64,
            content: Some(png_b64.clone()),
        })
        .await
        .unwrap();
    let got_png = c
        .win_engine
        .clipboard(ClipboardRequest {
            device: "macos".to_string(),
            action: ClipboardAction::Get,
            format: ClipboardApiFormat::ImagePngBase64,
            content: None,
        })
        .await
        .unwrap();
    assert_eq!(got_png.content, png_b64);

    // Enable auto_sync on both Win and Mac, set local clipboard on Win, verify Mac receives via clip.push
    // without echoing back indefinitely.
    for dev in ["self", "macos"] {
        c.win_engine
            .patch_config(PatchConfigRequest {
                device: dev.to_string(),
                patch: serde_json::json!({ "clipboard": { "auto_sync": true } }),
                dry_run: false,
            })
            .await
            .unwrap();
    }
    c.win_engine
        .clipboard(ClipboardRequest {
            device: "self".to_string(),
            action: ClipboardAction::Set,
            format: ClipboardApiFormat::Text,
            content: Some("broadcast-from-win".to_string()),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mac_clip = c.mac_plat.clipboard_get(None).await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&mac_clip.data),
        "broadcast-from-win"
    );

    // 5. Unknown msg_type -> replies sys.unsupported without dropping session!
    let unknown_reply = c
        .win_engine
        .send_raw_rpc(
            c.mac_id,
            "future.experimental.v9",
            vec![1, 2, 3],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(unknown_reply.msg_type, msg_type::SYS_UNSUPPORTED);
    assert!(unknown_reply.is_error());
    let unsupported_err: RpcError = unknown_reply.decode_payload().unwrap();
    assert_eq!(unsupported_err.code, error_code::UNSUPPORTED_MSG);

    // Session remains healthy after sys.unsupported!
    let still_ok = c
        .win_engine
        .get_config(GetConfigRequest {
            device: "macos".to_string(),
            section: None,
            redact_secrets: true,
        })
        .await
        .unwrap();
    assert_eq!(still_ok.device, c.mac_id);
}

#[tokio::test]
async fn ambiguous_platform_selector_and_kvm_synthetic_inject_telemetry_loop() {
    let c = setup_3node_cluster().await;

    // 1. Add a second macOS peer -> selector "macos" must return AMBIGUOUS_DEVICE.
    let mac2_id = NodeId::new_random();
    let _mac2_mesh = c.hub.add_node(
        mac2_id,
        "mac-mini",
        PlatformKind::Macos,
        CapabilitySet::phase1_defaults(true, true),
    );
    let ambig = c
        .win_engine
        .get_config(GetConfigRequest {
            device: "macos".to_string(),
            section: None,
            redact_secrets: true,
        })
        .await
        .unwrap_err();
    assert_eq!(ambig.to_rpc_error().code, error_code::AMBIGUOUS_DEVICE);
    // Exact device_name still resolves unambiguously!
    let exact = c
        .win_engine
        .get_config(GetConfigRequest {
            device: "macbook-pro".to_string(),
            section: None,
            redact_secrets: true,
        })
        .await
        .unwrap();
    assert_eq!(exact.device, c.mac_id);

    // 2. Direct remote inject_input (route_via_kvm = false) hits remote VirtualPlatform!
    c.win_engine
        .inject_input(InputInjectRequest {
            device: "macbook-pro".to_string(),
            route_via_kvm: false,
            steps: vec![InputInjectStep {
                op: InputInjectOp::MoveRel,
                dx: Some(25),
                dy: Some(-10),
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
    assert_eq!(c.mac_plat.recorded_steps().len(), 1);
    assert_eq!(c.mac_plat.cursor_position(), (525, 490));

    // 3. Synthetic KVM inject (route_via_kvm = true) -> tail_input_events verifies curve & hotkey!
    let mut steps = Vec::new();
    for _ in 0..10 {
        steps.push(InputInjectStep {
            op: InputInjectOp::MoveRel,
            dx: Some(15),
            dy: Some(-3),
            x: None,
            y: None,
            normalized: false,
            button: MouseButtonKind::Left,
            down: None,
            chord: None,
            text: None,
            ms: None,
        });
    }
    steps.push(InputInjectStep {
        op: InputInjectOp::KeyChord,
        dx: None,
        dy: None,
        x: None,
        y: None,
        normalized: false,
        button: MouseButtonKind::Left,
        down: None,
        chord: Some("Ctrl+C".to_string()),
        text: None,
        ms: None,
    });

    let inj = c
        .win_engine
        .inject_input(InputInjectRequest {
            device: "macbook-pro".to_string(),
            route_via_kvm: true,
            steps,
        })
        .await
        .unwrap();
    assert_eq!(inj.device, c.mac_id);
    assert_eq!(inj.steps_executed, 11);

    let tel = c
        .win_engine
        .tail_input_events(TailInputEventsRequest {
            source_device: "self".to_string(),
            target_device: Some("macbook-pro".to_string()),
            wait_ms: 0,
            since_seq: None,
            max_events: 100,
            kinds: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(tel.events.len(), 11);
    assert!(tel.summary.mean_applied_gain.unwrap() > 1.0);
    assert_eq!(
        tel.summary
            .matched_hotkey_rules
            .get("win_ctrl_c_to_mac_cmd_c"),
        Some(&1)
    );

    // 4. Live hot-reload of local KVM base_gain changes subsequent curve gain immediately!
    let gain_before = tel.summary.mean_applied_gain.unwrap();
    c.win_engine
        .patch_config(PatchConfigRequest {
            device: "self".to_string(),
            patch: serde_json::json!({
                "kvm": {
                    "per_target_overrides": {
                        "macos": { "base_gain": 2.5 }
                    }
                }
            }),
            dry_run: false,
        })
        .await
        .unwrap();

    c.win_engine
        .inject_input(InputInjectRequest {
            device: "macbook-pro".to_string(),
            route_via_kvm: true,
            steps: vec![InputInjectStep {
                op: InputInjectOp::MoveRel,
                dx: Some(15),
                dy: Some(-3),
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

    let tel2 = c
        .win_engine
        .tail_input_events(TailInputEventsRequest {
            source_device: "self".to_string(),
            target_device: Some("macbook-pro".to_string()),
            wait_ms: 0,
            since_seq: Some(tel.next_seq),
            max_events: 100,
            kinds: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(tel2.events.len(), 1);
    assert!(
        tel2.summary.mean_applied_gain.unwrap() > gain_before * 2.0,
        "expected updated base_gain=2.5 to boost gain from {gain_before} to > {}, got {}",
        gain_before * 2.0,
        tel2.summary.mean_applied_gain.unwrap()
    );

    // Verify clean shutdown of background tasks.
    c.win_engine.shutdown();
    c.mac_engine.shutdown();
    c.and_engine.shutdown();
}

#[tokio::test]
async fn config_file_watcher_hot_reloads_external_disk_edits_and_upload_file_bytes_works() {
    let c = setup_3node_cluster().await;

    // 1. Upload in-memory bytes (browser drag-and-drop path) from Win -> Mac.
    let payload = b"browser-drop-content-12345".to_vec();
    let up = c
        .win_engine
        .upload_file_bytes(
            "macos".to_string(),
            "dropped.txt".to_string(),
            Some("web".to_string()),
            payload.clone(),
        )
        .await
        .unwrap();
    assert_eq!(up.status, TransferStatus::Completed);
    assert_eq!(up.total_bytes, payload.len() as u64);
    assert_eq!(std::fs::read(c.mac_dl.join("web/dropped.txt")).unwrap(), payload);

    // 2. External TOML edit on win.toml triggers notify hot-reload and bumps generation.
    let mut updated_cfg = c.win_engine.config_store().snapshot().0.as_ref().clone();
    updated_cfg.kvm.edge_dwell_ms = 77;
    let toml_text = updated_cfg.to_toml_string().unwrap();
    std::fs::write(c._tmp.path().join("win.toml"), toml_text).unwrap();

    // Poll briefly for OS file watcher debounce (~60ms).
    let mut reloaded = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (snap, gen) = c.win_engine.config_store().snapshot();
        if gen >= 2 && snap.kvm.edge_dwell_ms == 77 {
            reloaded = true;
            break;
        }
    }
    assert!(reloaded, "expected ConfigStore notify watcher to hot-reload win.toml");

    c.win_engine.shutdown();
    c.mac_engine.shutdown();
    c.and_engine.shutdown();
}
