use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lanx_core::{atomic_write_file, LanxEngine, MountController};
use lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform};
use lanx_proto::rpc::*;
use lanx_proto::{
    CapabilitySet, EngineControl, LanxConfig, LanxError, NodeId, PlatformKind, ScreenRect,
    VfsConfig, VfsMountConfig,
};

struct TestNode {
    dir: tempfile::TempDir,
    id: NodeId,
    engine: Arc<LanxEngine>,
}

async fn node(hub: &Arc<InMemoryMeshHub>, name: &str, platform: PlatformKind) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let id = NodeId::new_random();
    let mesh = hub.add_node(
        id,
        name,
        platform.clone(),
        CapabilitySet::phase1_defaults(true, true),
    );
    let mut config = LanxConfig::initialized();
    config.node.device_name = name.to_owned();
    config.transfer.download_dir = dir.path().join("downloads").to_string_lossy().into_owned();
    config.clipboard.auto_sync = false;
    let engine = LanxEngine::start(
        dir.path().join("config.toml"),
        config,
        mesh,
        Arc::new(VirtualPlatform::new(platform)),
    )
    .await
    .unwrap();
    TestNode { dir, id, engine }
}

fn neighbors<const N: usize>(pairs: [(&str, &str); N]) -> BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

async fn apply_neighbors(
    engine: &LanxEngine,
    neighbors: BTreeMap<String, String>,
    sync_remote: bool,
) -> ApplyTopologyResponse {
    engine
        .manage_apply_topology(ApplyTopologyRequest {
            mode: TopologyApplyMode::Neighbors,
            neighbors,
            screens: Vec::new(),
            sync_remote,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn topology_replaces_neighbors_clears_stale_reciprocals_and_projects_screens() {
    let hub = InMemoryMeshHub::new();
    let win = node(&hub, "Workstation", PlatformKind::Windows).await;
    let mac = node(&hub, "MacBook", PlatformKind::Macos).await;
    let tablet = node(&hub, "Tablet", PlatformKind::Android).await;

    apply_neighbors(
        &win.engine,
        neighbors([("left", "MacBook"), ("bottom", "Tablet")]),
        false,
    )
    .await;
    apply_neighbors(
        &mac.engine,
        neighbors([("right", "workstation"), ("left", "Other peer")]),
        false,
    )
    .await;
    apply_neighbors(
        &tablet.engine,
        neighbors([("top", &win.id.to_string()), ("left", "Another peer")]),
        false,
    )
    .await;

    let result = apply_neighbors(
        &win.engine,
        neighbors([(" Down ", &mac.id.to_string()), ("right", "")]),
        true,
    )
    .await;
    assert_eq!(
        result.topology.neighbors,
        neighbors([("bottom", &mac.id.to_string())])
    );
    assert_eq!(result.remote_results.len(), 2);
    assert!(
        result.remote_results.iter().all(|result| result.synced),
        "{:?}",
        result.remote_results
    );
    assert_eq!(
        mac.engine
            .config_store()
            .snapshot()
            .0
            .kvm
            .topology
            .neighbors,
        neighbors([("top", "Workstation"), ("left", "Other peer")])
    );
    assert_eq!(
        tablet
            .engine
            .config_store()
            .snapshot()
            .0
            .kvm
            .topology
            .neighbors,
        neighbors([("left", "Another peer")])
    );

    hub.remove_node(tablet.id);
    let result = apply_neighbors(
        &win.engine,
        neighbors([("left", &tablet.id.to_string())]),
        true,
    )
    .await;
    let offline = result
        .remote_results
        .iter()
        .find(|result| result.node_id == Some(tablet.id))
        .unwrap();
    assert!(!offline.synced);
    assert_eq!(
        offline.message,
        "设备离线，已保存本机配置，待设备上线后可再同步"
    );
    assert_eq!(
        result.topology.neighbors,
        neighbors([("left", &tablet.id.to_string())])
    );
    assert!(!mac
        .engine
        .config_store()
        .snapshot()
        .0
        .kvm
        .topology
        .neighbors
        .contains_key("top"));

    let screens = vec![
        ScreenRect {
            device: "self".into(),
            ..ScreenRect::default()
        },
        ScreenRect {
            device: mac.id.to_string(),
            x: 1920,
            ..ScreenRect::default()
        },
    ];
    let response = win
        .engine
        .manage_apply_topology(ApplyTopologyRequest {
            mode: TopologyApplyMode::Screens,
            neighbors: BTreeMap::new(),
            screens,
            sync_remote: true,
        })
        .await
        .unwrap();
    assert!(response.topology.neighbors.is_empty());
    assert!(response.remote_results[0].synced);
    let (cfg, _) = mac.engine.config_store().snapshot();
    assert!(cfg.kvm.topology.neighbors.is_empty());
    assert_eq!(cfg.kvm.topology.screens[0].device, "Workstation");
    assert_eq!(cfg.kvm.topology.screens[0].x, -1920);
    assert_eq!(cfg.kvm.topology.screens[1].device, "self");
    assert_eq!(cfg.kvm.topology.screens[1].x, 0);
}

#[tokio::test]
async fn policy_reclaims_focus_and_remembers_a_renamed_peer_after_disconnect() {
    let hub = InMemoryMeshHub::new();
    let win = node(&hub, "Workstation", PlatformKind::Windows).await;
    let mac = node(&hub, "MacBook", PlatformKind::Macos).await;
    win.engine
        .patch_config(PatchConfigRequest {
            device: "self".into(),
            dry_run: false,
            patch: serde_json::json!({"peers": {"mACbOOK": {"clipboard_enabled": false}}}),
        })
        .await
        .unwrap();
    let focus = win
        .engine
        .set_kvm_focus(KvmFocusRequest {
            target_device: mac.id.to_string(),
        })
        .await
        .unwrap();
    assert_eq!(focus.active_target, mac.id.to_string());
    let reply = win
        .engine
        .manage_update_peer_policy(UpdatePeerPolicyRequest {
            device: "MacBook".into(),
            node_id: None,
            enabled: None,
            kvm_enabled: Some(false),
            clipboard_enabled: None,
            keep_awake_enabled: None,
            rename_to: Some("Studio Mac".into()),
        })
        .await
        .unwrap();
    assert_eq!(reply.peer_key, mac.id.to_string());
    assert!(!reply.policy.clipboard_enabled);
    assert!(!reply.policy.kvm_enabled);
    assert!(reply.renamed_remote.unwrap().synced);
    assert_eq!(
        mac.engine.config_store().snapshot().0.node.device_name,
        "Studio Mac"
    );
    assert_eq!(win.engine.kvm().active_target(), "self");
    assert!(win
        .engine
        .set_kvm_focus(KvmFocusRequest {
            target_device: mac.id.to_string()
        })
        .await
        .is_err());

    hub.remove_node(mac.id);
    let cached = win.dir.path().join("known_peers.json");
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(bytes) = tokio::fs::read(&cached).await {
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                if json[mac.id.to_string()]["device"]["device_name"] == "Studio Mac" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let offline = win
        .engine
        .manage_update_peer_policy(UpdatePeerPolicyRequest {
            device: "studio mac".into(),
            node_id: None,
            enabled: Some(false),
            kvm_enabled: None,
            clipboard_enabled: None,
            keep_awake_enabled: None,
            rename_to: Some("later".into()),
        })
        .await
        .unwrap();
    assert_eq!(offline.peer_key, mac.id.to_string());
    assert!(!offline.policy.enabled);
    assert!(!offline.renamed_remote.unwrap().synced);
}

#[derive(Default)]
struct FakeMounts {
    reconciles: Mutex<Vec<(bool, Vec<VfsMountConfig>)>>,
    opened: Mutex<Vec<String>>,
    stopped: std::sync::atomic::AtomicBool,
}

impl MountController for FakeMounts {
    fn reconcile(&self, mounts: &[VfsMountConfig], cfg: &VfsConfig) -> Vec<ManagedMountStatus> {
        self.reconciles
            .lock()
            .unwrap()
            .push((cfg.enabled, mounts.to_vec()));
        self.status(mounts, cfg)
    }

    fn status(&self, mounts: &[VfsMountConfig], cfg: &VfsConfig) -> Vec<ManagedMountStatus> {
        mounts
            .iter()
            .map(|mount| ManagedMountStatus {
                device: mount.device.clone(),
                drive: mount.drive.clone(),
                label: mount.device.clone(),
                enabled: mount.enabled,
                message: None,
                state: if mount.enabled && cfg.enabled {
                    MountRuntimeState::Mounted
                } else {
                    MountRuntimeState::Disabled
                },
            })
            .collect()
    }

    fn available_drives(&self) -> Vec<String> {
        vec!["Z:".into()]
    }

    fn open_drive(&self, drive: &str) -> Result<(), LanxError> {
        self.opened.lock().unwrap().push(drive.to_owned());
        Ok(())
    }

    fn unmount_all(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[tokio::test]
async fn mount_apply_and_disk_reload_reconcile_through_the_controller() {
    let hub = InMemoryMeshHub::new();
    let host = node(&hub, "Workstation", PlatformKind::Windows).await;
    let controller = Arc::new(FakeMounts::default());
    host.engine.set_mount_controller(controller.clone());
    let mounts = vec![VfsMountConfig {
        device: "Tablet".into(),
        drive: "I:".into(),
        enabled: true,
        label: None,
    }];
    let reply = host
        .engine
        .manage_apply_mounts(ApplyMountsRequest {
            mounts: mounts.clone(),
            vfs_enabled: Some(true),
        })
        .await
        .unwrap();
    assert_eq!(reply.mounts[0].state, MountRuntimeState::Mounted);
    assert_eq!(reply.available_drives, ["Z:"]);
    assert_eq!(
        *controller.reconciles.lock().unwrap(),
        [(true, mounts.clone())]
    );
    host.engine
        .manage_open_mount(OpenMountRequest { drive: "i:".into() })
        .await
        .unwrap();
    assert!(host
        .engine
        .manage_open_mount(OpenMountRequest {
            drive: "I:\\folder".into()
        })
        .await
        .is_err());
    assert_eq!(*controller.opened.lock().unwrap(), ["I:"]);

    let (current, _) = host.engine.config_store().snapshot();
    let mut cfg = (*current).clone();
    cfg.vfs.enabled = false;
    atomic_write_file(
        &host.engine.config_path(),
        cfg.to_toml_string().unwrap().as_bytes(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if controller.reconciles.lock().unwrap().last() == Some(&(false, mounts.clone())) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    host.engine.unmount_all().await;
    assert!(controller
        .stopped
        .load(std::sync::atomic::Ordering::Relaxed));
}
