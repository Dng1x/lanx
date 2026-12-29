use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use lanx_api::{GatewayConfig, GatewayServer};
#[cfg(windows)]
use lanx_core::win_tray::{
    open_management_console, TrayAction, TrayAudioPeerItem, TrayIconKind, TrayMenuSnapshot,
    TrayMountItem, TrayNeighborCandidate, WinTrayHandle,
};
use lanx_core::LanxEngine;
use lanx_net::{NetManager, NetManagerOptions};
use lanx_pal::OsPlatform;
#[cfg(windows)]
use lanx_proto::{
    rpc::{
        ApplyTopologyRequest, AudioPeerStreamState, GatewayEvent, KvmFocusRequest,
        ManageAudioOverviewResponse, ManageOverviewResponse, MountRuntimeState, OpenMountRequest,
        PatchConfigRequest, PeerStatus, SetAutostartRequest, TopologyApplyMode,
        UpdateAudioConfigRequest, UpdateAudioPeerRequest,
    },
    MeshEvent, NodeId,
};
use lanx_proto::{EngineControl, LanxConfig, MeshTransport, PlatformAdapter};

pub use crate::single_instance::SingleInstanceError;
use crate::single_instance::SingleInstanceGuard;

pub fn resolve_default_config_path() -> PathBuf {
    let cwd_cfg = PathBuf::from("lanx.toml");
    if cwd_cfg.exists() {
        return cwd_cfg;
    }
    platform_config_path().unwrap_or_else(|| PathBuf::from(".").join("lanx/config.toml"))
}

pub fn resolve_daemon_config_path() -> PathBuf {
    platform_config_path().unwrap_or_else(resolve_default_config_path)
}

fn platform_config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("lanx").join("config.toml"))
}

pub(crate) fn config_dir(cfg_path: &Path) -> &Path {
    cfg_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub fn non_empty_token(tok: Option<String>) -> Option<String> {
    tok.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn load_daemon_config(cfg_path: &Path, env_key: Option<String>) -> Result<LanxConfig> {
    let exists = cfg_path.exists();
    let mut cfg: LanxConfig = if exists {
        let raw = std::fs::read_to_string(cfg_path)
            .with_context(|| format!("failed to read config at {}", cfg_path.display()))?;
        toml::from_str(&raw).with_context(|| format!("invalid config at {}", cfg_path.display()))?
    } else {
        LanxConfig::initialized()
    };
    if let Some(key) = env_key.filter(|key| !key.trim().is_empty()) {
        cfg.security.cluster_key = key;
    }
    cfg.security.validate_runtime_key()?;
    cfg.validate()?;

    if !exists {
        lanx_core::atomic_write_file(cfg_path, cfg.to_toml_string()?.as_bytes())?;
        tracing::warn!(
            config_path = %cfg_path.display(),
            "config.toml did not exist; initialized a new config with a cluster key"
        );
    }
    Ok(cfg)
}

pub async fn run_daemon(cfg_path: PathBuf, api_token: Option<String>) -> Result<()> {
    let _instance = SingleInstanceGuard::for_config(&cfg_path)?;
    let cfg = load_daemon_config(&cfg_path, std::env::var("LANX_CLUSTER_KEY").ok())?;

    let api_addr: SocketAddr = cfg
        .network
        .local_api_addr
        .parse()
        .with_context(|| format!("invalid local_api_addr '{}'", cfg.network.local_api_addr))?;

    let data_dir = config_dir(&cfg_path).to_path_buf();
    let pal: Arc<dyn PlatformAdapter> = Arc::new(OsPlatform::new());
    let mut net_options = NetManagerOptions::from_config(cfg.clone(), data_dir);
    net_options
        .capabilities
        .insert(lanx_proto::Capability::audio_stream(
            pal.audio_capture_supported(),
            cfg!(windows),
        ));
    let net_mgr = Arc::new(NetManager::start(net_options).await?);
    let net_trait: Arc<dyn MeshTransport> = Arc::clone(&net_mgr) as Arc<dyn MeshTransport>;
    let engine = match LanxEngine::start(cfg_path.clone(), cfg.clone(), net_trait, pal).await {
        Ok(engine) => engine,
        Err(error) => {
            net_mgr.shutdown().await;
            return Err(error.into());
        }
    };
    let engine_trait: Arc<dyn EngineControl> = Arc::clone(&engine) as Arc<dyn EngineControl>;

    #[cfg(all(windows, target_pointer_width = "64"))]
    let mounted_drives = {
        use lanx_core::winfsp::WinFspMountController;
        engine.set_mount_controller(Arc::new(WinFspMountController::new(&engine_trait)));
        let mounts = engine.reconcile_mounts().await;
        Some(
            mounts
                .into_iter()
                .filter(|mount| mount.state == MountRuntimeState::Mounted)
                .map(|mount| format!("{} ({})", mount.drive, mount.label))
                .collect::<Vec<_>>()
                .join(", "),
        )
    };
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    let mounted_drives: Option<String> = None;

    let server = match GatewayServer::start(
        Arc::clone(&engine_trait),
        GatewayConfig {
            bind_addr: api_addr,
            require_token: cfg.security.local_api_require_token,
            api_token,
            allow_non_loopback: cfg.security.allow_non_loopback_api,
        },
    )
    .await
    {
        Ok(server) => server,
        Err(error) => {
            engine.unmount_all().await;
            engine.shutdown();
            net_mgr.shutdown().await;
            return Err(error.into());
        }
    };

    let bound_api = server.local_addr();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    #[cfg(windows)]
    let tray_task = {
        let local_addr = match bound_api.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, bound_api.port()))
            }
            std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, bound_api.port()))
            }
            _ => bound_api,
        };
        let url = format!("http://{local_addr}/");
        let (action_tx, action_rx) = tokio::sync::mpsc::unbounded_channel();
        match WinTrayHandle::start(
            cfg.node.device_name.clone(),
            TrayMenuSnapshot {
                console_url: url.clone(),
                kvm_enabled: cfg.kvm.enabled,
                audio_enabled: cfg.audio.enabled,
                audio_master_muted: cfg.audio.master_muted,
                audio_follow_kvm_focus: cfg.audio.follow_kvm_focus,
                ..Default::default()
            },
            action_tx,
        ) {
            Ok(tray) => {
                let engine = Arc::clone(&engine);
                let tray_shutdown = shutdown_rx.clone();
                let tray_shutdown_tx = shutdown_tx.clone();
                Some(tokio::spawn(async move {
                    run_tray(
                        &tray,
                        &engine,
                        action_rx,
                        tray_shutdown,
                        tray_shutdown_tx,
                        url,
                    )
                    .await;
                    tray
                }))
            }
            Err(error) => {
                tracing::warn!(%error, "Windows tray unavailable");
                None
            }
        }
    };

    #[cfg(windows)]
    let has_console = !unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() }.is_null();
    #[cfg(not(windows))]
    let has_console = true;

    let lan_addrs = net_mgr.local_addrs();
    tracing::info!(
        node_id = %net_mgr.local_node_id(),
        device_name = %cfg.node.device_name,
        config = %cfg_path.display(),
        lan_addrs = ?lan_addrs,
        web_ui = %format!("http://{bound_api}"),
        mcp_endpoint = %format!("http://{bound_api}/mcp"),
        mounted_drives = mounted_drives.as_deref().filter(|s| !s.is_empty()),
        "{}",
        if has_console {
            "lanx daemon started (press Ctrl+C to stop)"
        } else {
            "lanx daemon started"
        }
    );

    let shutdown_signal = tokio::select! {
        result = tokio::signal::ctrl_c(), if has_console => result,
        _ = shutdown_rx.wait_for(|stop| *stop) => Ok(()),
    };
    let _ = shutdown_tx.send(true);
    tracing::info!("shutdown signal received, stopping lanx daemon...");

    engine.unmount_all().await;
    server.shutdown().await;
    engine.shutdown_audio().await;
    engine.shutdown();
    net_mgr.shutdown().await;
    #[cfg(windows)]
    if let Some(task) = tray_task {
        match task.await {
            Ok(mut tray) => tray.shutdown(),
            Err(error) => tracing::warn!(%error, "Windows tray task failed"),
        }
    }

    shutdown_signal?;
    tracing::info!("lanx daemon stopped cleanly");
    Ok(())
}

#[cfg(windows)]
async fn run_tray(
    tray: &WinTrayHandle,
    engine: &LanxEngine,
    mut actions: tokio::sync::mpsc::UnboundedReceiver<TrayAction>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    console_url: String,
) {
    use tokio::sync::broadcast::error::RecvError;

    let mut gateway_events = engine.subscribe_gateway_events();
    let mut mesh_events = engine.mesh().subscribe_events();
    let period = std::time::Duration::from_secs(5);
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if let (Ok(overview), Ok(audio)) =
            tokio::join!(engine.manage_overview(), engine.manage_audio_overview())
        {
            let (snapshot, icon, name) = tray_snapshot(overview, audio, &console_url);
            tray.set_snapshot(snapshot, icon, &name);
        }

        loop {
            tokio::select! {
                biased;
                _ = async { let _ = shutdown.wait_for(|stop| *stop).await; } => return,
                action = actions.recv() => {
                    let Some(action) = action else { return };
                    if action == TrayAction::Exit {
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    if let Err(error) = apply_tray_action(engine, action, &console_url).await {
                        tracing::warn!(%error, "Windows tray action failed");
                    }
                    break;
                },
                event = gateway_events.recv() => match event {
                    Ok(GatewayEvent::PeerUpdated(_) | GatewayEvent::ConfigUpdated { .. } |
                        GatewayEvent::KvmFocusChanged { .. }) | Err(RecvError::Lagged(_)) => break,
                    Err(RecvError::Closed) => return,
                    Ok(_) => {}
                },
                event = mesh_events.recv() => match event {
                    Ok(MeshEvent::PeerConnected(_) | MeshEvent::PeerDisconnected(_)) |
                        Err(RecvError::Lagged(_)) => break,
                    Err(RecvError::Closed) => return,
                    Ok(_) => {}
                },
                _ = timer.tick() => break,
            }
        }
    }
}

#[cfg(windows)]
fn tray_snapshot(
    overview: ManageOverviewResponse,
    audio: ManageAudioOverviewResponse,
    console_url: &str,
) -> (TrayMenuSnapshot, TrayIconKind, String) {
    let is_remote = overview.kvm_active_target != "self";
    let focused_id = overview.kvm_active_target.parse::<NodeId>().ok();
    let (icon, name) = overview
        .devices
        .iter()
        .find(|device| Some(device.node_id) == focused_id)
        .map(|device| {
            (
                TrayIconKind::from_platform(&device.platform),
                device.device_name.clone(),
            )
        })
        .unwrap_or((TrayIconKind::Windows, overview.local_device_name));
    let bottom = overview
        .topology
        .neighbors
        .iter()
        .find(|(key, _)| is_bottom_direction(key))
        .map(|(_, selector)| selector.trim())
        .filter(|selector| !selector.is_empty());

    let mut candidates: Vec<_> = overview
        .devices
        .into_iter()
        .filter(|device| !device.is_self)
        .collect();
    let selected = bottom.and_then(|selector| {
        let id = selector.parse::<NodeId>().ok();
        candidates
            .iter()
            .find(|device| Some(device.node_id) == id)
            .or_else(|| {
                candidates
                    .iter()
                    .find(|device| device.device_name.eq_ignore_ascii_case(selector))
            })
            .or_else(|| {
                let mut matches = candidates
                    .iter()
                    .filter(|device| device.platform.as_str().eq_ignore_ascii_case(selector));
                let candidate = matches.next()?;
                matches.next().is_none().then_some(candidate)
            })
            .map(|device| device.node_id)
    });
    candidates.sort_by_key(|device| device.device_name.to_lowercase());
    let mut bottom_candidates = candidates
        .into_iter()
        .map(|device| TrayNeighborCandidate {
            selector: device.node_id.to_string(),
            display_name: device.device_name,
            online: device.status == PeerStatus::Connected,
            selected: Some(device.node_id) == selected,
        })
        .collect::<Vec<_>>();
    if let Some(selector) = bottom.filter(|_| selected.is_none()) {
        bottom_candidates.push(TrayNeighborCandidate {
            selector: selector.to_owned(),
            display_name: selector.to_owned(),
            online: false,
            selected: true,
        });
    }
    let mounts = overview
        .mounts
        .into_iter()
        .map(|mount| TrayMountItem {
            drive: mount.drive,
            label: mount.label,
            mounted: mount.state == MountRuntimeState::Mounted,
        })
        .collect();
    (
        TrayMenuSnapshot {
            console_url: console_url.to_owned(),
            kvm_enabled: overview.kvm_enabled,
            audio_enabled: audio.config.enabled,
            audio_master_muted: audio.config.master_muted,
            audio_follow_kvm_focus: audio.config.follow_kvm_focus,
            audio_peers: audio
                .peers
                .into_iter()
                .map(|peer| TrayAudioPeerItem {
                    selector: peer.node_id.to_string(),
                    display_name: peer.device_name,
                    online: peer.online,
                    capture_supported: peer.capture_supported,
                    audio_enabled: peer.audio_enabled,
                    volume_percent: peer.audio_volume,
                    streaming: peer.stream_state == AudioPeerStreamState::Streaming,
                })
                .collect(),
            focus_is_remote: is_remote,
            autostart_enabled: overview.autostart.enabled,
            bottom_candidates,
            mounts,
        },
        icon,
        name,
    )
}

#[cfg(windows)]
fn is_bottom_direction(direction: &str) -> bool {
    direction.trim().eq_ignore_ascii_case("bottom") || direction.trim().eq_ignore_ascii_case("down")
}

#[cfg(windows)]
async fn apply_tray_action(
    engine: &LanxEngine,
    action: TrayAction,
    console_url: &str,
) -> Result<()> {
    match action {
        TrayAction::OpenConsole => {
            let url = console_url.to_owned();
            tokio::task::spawn_blocking(move || open_management_console(&url)).await??;
        }
        TrayAction::ToggleAudioEnabled
        | TrayAction::ToggleAudioMasterMuted
        | TrayAction::ToggleAudioFollowFocus => {
            let (cfg, _) = engine.config_store().snapshot();
            let mut req = UpdateAudioConfigRequest::default();
            match action {
                TrayAction::ToggleAudioEnabled => req.enabled = Some(!cfg.audio.enabled),
                TrayAction::ToggleAudioMasterMuted => {
                    req.master_muted = Some(!cfg.audio.master_muted)
                }
                TrayAction::ToggleAudioFollowFocus => {
                    req.follow_kvm_focus = Some(!cfg.audio.follow_kvm_focus)
                }
                _ => unreachable!(),
            }
            engine.update_audio_config(req).await?;
        }
        TrayAction::TogglePeerAudio(device) => {
            let audio = engine.manage_audio_overview().await?;
            if let Some(peer) = audio.peers.iter().find(|p| p.node_id.to_string() == device) {
                engine
                    .update_audio_peer(UpdateAudioPeerRequest {
                        device,
                        audio_enabled: Some(!peer.audio_enabled),
                        ..Default::default()
                    })
                    .await?;
            }
        }
        TrayAction::ToggleKvmEnabled => {
            let (cfg, _) = engine.config_store().snapshot();
            engine
                .patch_config(PatchConfigRequest {
                    device: "self".to_owned(),
                    patch: serde_json::json!({"kvm": {"enabled": !cfg.kvm.enabled}}),
                    dry_run: false,
                })
                .await?;
        }
        TrayAction::ReclaimLocal => {
            engine
                .set_kvm_focus(KvmFocusRequest {
                    target_device: "self".to_owned(),
                })
                .await?;
        }
        TrayAction::SetBottomNeighbor(selector) => {
            let (cfg, _) = engine.config_store().snapshot();
            let mut neighbors = cfg.kvm.topology.neighbors.clone();
            neighbors.retain(|direction, _| !is_bottom_direction(direction));
            if let Some(selector) = selector {
                neighbors.insert("bottom".to_owned(), selector);
            }
            engine
                .manage_apply_topology(ApplyTopologyRequest {
                    mode: TopologyApplyMode::Neighbors,
                    neighbors,
                    screens: Vec::new(),
                    sync_remote: true,
                })
                .await?;
        }
        TrayAction::OpenDrive(drive) => {
            engine.manage_open_mount(OpenMountRequest { drive }).await?;
        }
        TrayAction::ToggleAutostart => {
            let status = engine.manage_get_autostart().await?;
            engine
                .manage_set_autostart(SetAutostartRequest {
                    enabled: !status.enabled,
                })
                .await?;
        }
        TrayAction::Exit => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanx_proto::config::DEFAULT_CLUSTER_KEY_PLACEHOLDER;

    #[test]
    fn daemon_checks_the_effective_key_before_writing_or_starting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let placeholder = DEFAULT_CLUSTER_KEY_PLACEHOLDER.to_owned();
        let err = load_daemon_config(&path, Some(placeholder.clone())).unwrap_err();
        assert!(err.to_string().contains("lanx init"));
        assert!(err.to_string().contains("LANX_CLUSTER_KEY"));
        assert!(!path.exists());

        let initial = load_daemon_config(&path, None).unwrap();
        assert_ne!(
            initial.security.cluster_key,
            LanxConfig::initialized().security.cluster_key
        );
        assert_eq!(load_daemon_config(&path, None).unwrap(), initial);
        assert!(load_daemon_config(&path, Some(placeholder)).is_err());

        for template in [
            String::new(),
            LanxConfig::default().to_toml_string().unwrap(),
        ] {
            std::fs::write(&path, &template).unwrap();
            assert!(load_daemon_config(&path, None).is_err());
            let key = LanxConfig::generate_cluster_key();
            let cfg = load_daemon_config(&path, Some(key.clone())).unwrap();
            assert_eq!(cfg.security.cluster_key, key);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), template);
        }
    }
}
