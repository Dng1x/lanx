use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use lanx_proto::rpc::*;
use lanx_proto::wire::msg_type;
use lanx_proto::{cap, ScreenRect, TopologyConfig, VfsMountConfig};
use serde_json::{json, Map, Value};

use super::{EngineInner, LanxEngine, ResolvedDevice};
use crate::mounts::{mount_status, openable_drive};
use crate::{android_adb, win_autostart, MountController};
use lanx_proto::{LanxConfig, LanxError, NodeId, PeerConnectionInfo};

const SYNC_TIMEOUT: Duration = Duration::from_secs(5);
const OFFLINE_MESSAGE: &str = "设备离线，已保存本机配置，待设备上线后可再同步";
const DIRECTIONS: [&str; 4] = ["left", "right", "top", "bottom"];

impl LanxEngine {
    pub fn set_mount_controller(&self, controller: std::sync::Arc<dyn MountController>) {
        *self
            .inner
            .mount_controller
            .write()
            .expect("mount controller lock") = Some(controller);
    }

    pub async fn reconcile_mounts(&self) -> Vec<ManagedMountStatus> {
        let _guard = self.inner.applied_generation.lock().await;
        let (cfg, _) = self.inner.config_store.snapshot();
        self.inner.mount_snapshot(&cfg, true).await.0
    }

    pub async fn unmount_all(&self) {
        let _guard = self.inner.applied_generation.lock().await;
        let controller = self
            .inner
            .mount_controller
            .write()
            .expect("mount controller lock")
            .take();
        if let Some(controller) = controller {
            if let Err(error) = tokio::task::spawn_blocking(move || controller.unmount_all()).await
            {
                tracing::warn!(%error, "mount shutdown task failed");
            }
        }
    }

    pub(super) async fn patch_audio_peer(
        &self,
        req: UpdateAudioPeerRequest,
    ) -> Result<ManageAudioOverviewResponse, LanxError> {
        let peer = self
            .inner
            .management_peer(req.device.trim(), None)
            .await?
            .ok_or_else(|| LanxError::device_not_found(&req.device))?;
        let id = peer.node_id.to_string();
        self.patch_audio(|cfg| {
            let mut policy = cfg.effective_peer_policy(&id, &peer.device_name);
            req.apply(&mut policy);
            Ok(json!({"peers": { (id): policy }}))
        })
        .await
    }

    pub(super) async fn patch_audio(
        &self,
        patch: impl FnOnce(&LanxConfig) -> Result<Value, LanxError>,
    ) -> Result<ManageAudioOverviewResponse, LanxError> {
        let (outcome, generation) = self.inner.config_store.patch_with(false, patch).await?;
        // Slider updates do not require renegotiating capabilities or remounting drives.
        let (cfg, _) = self.inner.config_store.snapshot();
        self.inner.apply_audio_config(&cfg).await;
        let _ = self.inner.events_tx.send(GatewayEvent::ConfigUpdated {
            device: self.inner.mesh.local_node_id(),
            generation,
            changed_paths: outcome.changed_paths,
        });
        Ok(self.inner.audio_overview().await)
    }

    pub(super) async fn overview(&self) -> Result<ManageOverviewResponse, LanxError> {
        let (cfg, generation) = self.inner.config_store.snapshot();
        let local = self
            .inner
            .local_summary(self.inner.local_device_info().await?);
        let known = self.inner.known_peers.snapshot();
        let peers = self.inner.mesh.connected_peers().await;
        let mut seen = BTreeSet::from([local.node_id.to_string()]);
        let mut devices = vec![managed_device(local, None, &cfg)];
        for peer in peers {
            let key = peer.node_id.to_string();
            if seen.insert(key.clone()) {
                let timestamp = known.get(&key).map(|record| record.last_seen_unix_ms);
                devices.push(managed_device(
                    self.inner.peer_to_summary(&peer),
                    timestamp,
                    &cfg,
                ));
            }
        }
        for record in known.into_values() {
            let mut device = record.device;
            if seen.insert(device.node_id.to_string()) {
                device.status = PeerStatus::Disconnected;
                device.rtt_us = None;
                device.udp_fastpath_active = false;
                devices.push(managed_device(device, Some(record.last_seen_unix_ms), &cfg));
            }
        }
        let ((mounts, available_drives), autostart) =
            tokio::join!(self.inner.mount_snapshot(&cfg, false), self.get_autostart(),);
        Ok(ManageOverviewResponse {
            local_node_id: self.inner.mesh.local_node_id(),
            local_device_name: cfg.node.device_name.clone(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            config_generation: generation,
            kvm_enabled: cfg.kvm.enabled,
            kvm_active_target: self.inner.kvm.active_target(),
            topology: cfg.kvm.topology.clone(),
            devices,
            mounts,
            available_drives,
            vfs_enabled: cfg.vfs.enabled,
            autostart: autostart?,
            power: cfg.power.clone(),
        })
    }

    pub(super) async fn apply_topology(
        &self,
        req: ApplyTopologyRequest,
    ) -> Result<ApplyTopologyResponse, LanxError> {
        let _guard = self.inner.topology_apply.lock().await;
        let mut previous = BTreeMap::new();
        let (neighbors, screens) = match req.mode {
            TopologyApplyMode::Neighbors => (canonical_neighbors(req.neighbors)?, Vec::new()),
            TopologyApplyMode::Screens => (BTreeMap::new(), req.screens),
        };
        let (outcome, generation) = self
            .inner
            .config_store
            .patch_with(false, |cfg| {
                previous = cfg.kvm.topology.neighbors.clone();
                Ok(json!({"kvm": {"topology": {
                    "neighbors": replace_neighbors(&previous, &neighbors),
                    "screens": screens,
                }}}))
            })
            .await?;
        let cfg = outcome.candidate;
        self.inner
            .propagate_config_reload(&cfg, generation, outcome.changed_paths)
            .await;
        let remote_results = if req.sync_remote {
            match req.mode {
                TopologyApplyMode::Neighbors => self.inner.sync_neighbors(&cfg, &previous).await,
                TopologyApplyMode::Screens => self.inner.sync_screens(&cfg).await,
            }
        } else {
            Vec::new()
        };
        Ok(ApplyTopologyResponse {
            config_generation: generation,
            topology: cfg.kvm.topology,
            remote_results,
        })
    }

    pub(super) async fn update_peer_policy(
        &self,
        req: UpdatePeerPolicyRequest,
    ) -> Result<UpdatePeerPolicyResponse, LanxError> {
        let selector = req.device.trim();
        let peer = self.inner.management_peer(selector, req.node_id).await?;
        let node_id = peer
            .as_ref()
            .map(|peer| peer.node_id)
            .or(req.node_id)
            .or_else(|| selector.parse::<NodeId>().ok());
        let name = peer
            .as_ref()
            .map(|peer| peer.device_name.as_str())
            .unwrap_or(selector);
        let migrate_name = if let Some(id) = node_id {
            self.inner.name_identifies_only(id, name).await
        } else {
            false
        };
        let peer_key = node_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| selector.to_owned());
        let mut chosen_key = peer_key.clone();
        let (outcome, generation) = self
            .inner
            .config_store
            .patch_with(false, |cfg| {
                let mut policy = cfg.effective_peer_policy(&peer_key, name);
                if let Some(enabled) = req.enabled {
                    policy.enabled = enabled;
                }
                if let Some(enabled) = req.kvm_enabled {
                    policy.kvm_enabled = enabled;
                }
                if let Some(enabled) = req.clipboard_enabled {
                    policy.clipboard_enabled = enabled;
                }
                if let Some(enabled) = req.keep_awake_enabled {
                    policy.keep_awake_enabled = enabled;
                }
                let mut peers = Map::new();
                for key in cfg
                    .peers
                    .keys()
                    .filter(|key| key.eq_ignore_ascii_case(name))
                {
                    if migrate_name && key != &peer_key {
                        // Move a legacy name policy to the stable key, including a name-level deny.
                        peers.insert(key.clone(), Value::Null);
                    } else if node_id.is_none() {
                        chosen_key = key.clone();
                        break;
                    } else if req.enabled == Some(true)
                        && key != &peer_key
                        && !cfg.peers[key].enabled
                    {
                        return Err(LanxError::invalid_request(
                            "a shared device-name policy still disables this peer",
                        ));
                    }
                }
                peers.insert(chosen_key.clone(), json!(policy));
                Ok(json!({"peers": peers}))
            })
            .await?;

        // A request may rename and disable the same peer. Attempt the remote write while
        // the connection can still carry its reply.
        let renamed_remote = match req
            .rename_to
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(rename) => Some(
                self.inner
                    .rename_peer(selector, peer.as_ref(), node_id, rename)
                    .await,
            ),
            None => None,
        };
        self.inner
            .propagate_config_reload(&outcome.candidate, generation, outcome.changed_paths)
            .await;
        let policy = outcome.candidate.peers[&chosen_key].clone();
        Ok(UpdatePeerPolicyResponse {
            config_generation: generation,
            peer_key: chosen_key,
            policy,
            renamed_remote,
        })
    }

    pub(super) async fn apply_mounts(
        &self,
        req: ApplyMountsRequest,
    ) -> Result<ApplyMountsResponse, LanxError> {
        let mut fields = json!({ "mounts": req.mounts });
        if let Some(enabled) = req.vfs_enabled {
            fields["enabled"] = json!(enabled);
        }
        self.commit_mount_patch(|_| Ok(json!({ "vfs": fields })))
            .await
    }

    async fn commit_mount_patch(
        &self,
        build_patch: impl FnOnce(&LanxConfig) -> Result<Value, LanxError>,
    ) -> Result<ApplyMountsResponse, LanxError> {
        let (outcome, generation) = self
            .inner
            .config_store
            .patch_with(false, build_patch)
            .await?;
        let runtime = self
            .inner
            .propagate_config_reload(&outcome.candidate, generation, outcome.changed_paths)
            .await;
        let (cfg, generation, (mounts, available_drives)) = match runtime {
            Some(runtime) => (std::sync::Arc::new(outcome.candidate), generation, runtime),
            None => {
                let (cfg, generation) = self.inner.config_store.snapshot();
                let runtime = self.inner.mount_snapshot(&cfg, false).await;
                (cfg, generation, runtime)
            }
        };
        Ok(ApplyMountsResponse {
            config_generation: generation,
            vfs_enabled: cfg.vfs.enabled,
            mounts,
            available_drives,
        })
    }

    pub(crate) async fn assign_android_drive(
        &self,
        device: String,
        device_name: &str,
        drive: String,
        label: Option<String>,
    ) -> Result<ApplyMountsResponse, LanxError> {
        self.commit_mount_patch(|cfg| {
            let mut mounts = cfg.vfs.mounts.clone();
            if mounts.iter().any(|mount| {
                mount.enabled
                    && crate::mounts::normalize_drive(&mount.drive).as_deref() == Some(&drive)
                    && !mount.device.eq_ignore_ascii_case(&device)
                    && !mount.device.eq_ignore_ascii_case(device_name)
            }) {
                return Err(LanxError::invalid_request(format!(
                    "{drive} is assigned to another device"
                )));
            }
            let mount = VfsMountConfig {
                device,
                drive,
                label,
                enabled: true,
            };
            if let Some(existing) = mounts.iter_mut().find(|item| {
                item.device.eq_ignore_ascii_case(&mount.device)
                    || item.device.eq_ignore_ascii_case(device_name)
            }) {
                *existing = mount;
            } else {
                mounts.push(mount);
            }
            Ok(json!({"vfs": {"enabled": true, "mounts": mounts}}))
        })
        .await
    }

    pub(super) async fn open_mount(&self, req: OpenMountRequest) -> Result<(), LanxError> {
        let drive = openable_drive(&req.drive)?;
        let controller = self
            .inner
            .mount_controller()
            .ok_or_else(|| LanxError::unsupported("drive mounts are unavailable"))?;
        tokio::task::spawn_blocking(move || controller.open_drive(&drive))
            .await
            .map_err(|error| LanxError::Other(error.to_string()))?
    }

    pub(super) async fn get_autostart(&self) -> Result<AutostartStatus, LanxError> {
        let path = self.config_path();
        tokio::task::spawn_blocking(move || win_autostart::get_autostart_status(&path))
            .await
            .map_err(|error| LanxError::Other(error.to_string()))
    }

    pub(super) async fn set_autostart(
        &self,
        req: SetAutostartRequest,
    ) -> Result<AutostartStatus, LanxError> {
        let path = self.config_path();
        tokio::task::spawn_blocking(move || win_autostart::set_autostart(&path, req.enabled))
            .await
            .map_err(|error| LanxError::Other(error.to_string()))?
    }

    pub(super) async fn android_status(&self) -> Result<AndroidAdbStatusResponse, LanxError> {
        Ok(android_adb::status().await)
    }

    pub(super) async fn android_pair(
        &self,
        req: AndroidAdbPairRequest,
    ) -> Result<AndroidAdbPairResponse, LanxError> {
        android_adb::pair(&req.addr, &req.code).await
    }

    pub(super) async fn android_wake(
        &self,
        req: AndroidAdbWakeRequest,
    ) -> Result<AndroidAdbWakeResponse, LanxError> {
        let _guard = self.inner.android_wake.lock().await;
        let (cfg, _) = self.inner.config_store.snapshot();
        android_adb::wake(req, &cfg, self).await
    }
}

impl EngineInner {
    async fn name_identifies_only(&self, id: NodeId, name: &str) -> bool {
        !self.mesh.connected_peers().await.iter().any(|peer| {
            peer.node_id != id && self.peer_device_name(peer).eq_ignore_ascii_case(name)
        }) && !self.known_peers.snapshot().values().any(|record| {
            record.device.node_id != id && record.device.device_name.eq_ignore_ascii_case(name)
        })
    }

    fn mount_controller(&self) -> Option<std::sync::Arc<dyn MountController>> {
        self.mount_controller
            .read()
            .expect("mount controller lock")
            .clone()
    }

    pub(super) async fn mount_snapshot(
        &self,
        cfg: &LanxConfig,
        reconcile: bool,
    ) -> (Vec<ManagedMountStatus>, Vec<String>) {
        if let Some(controller) = self.mount_controller() {
            let vfs_cfg = cfg.vfs.clone();
            match tokio::task::spawn_blocking(move || {
                let statuses = if reconcile {
                    controller.reconcile(&vfs_cfg.mounts, &vfs_cfg)
                } else {
                    controller.status(&vfs_cfg.mounts, &vfs_cfg)
                };
                (statuses, controller.available_drives())
            })
            .await
            {
                Ok(snapshot) => return snapshot,
                Err(error) => tracing::warn!(%error, "mount controller task failed"),
            }
        }

        (
            cfg.vfs
                .mounts
                .iter()
                .map(|mount| mount_status(mount, &cfg.vfs, MountRuntimeState::Unsupported, None))
                .collect(),
            Vec::new(),
        )
    }

    pub(super) async fn announce_local_device_info(&self) {
        let Ok(info) = self.local_device_info().await else {
            return;
        };
        let Ok(env) = super::Envelope::notify(msg_type::DEVICE_INFO, 0, &info) else {
            return;
        };
        for peer in self.mesh.connected_peers().await {
            if peer.negotiated_caps.supports(cap::DEVICE_INFO) {
                let _ = self.mesh.send_control(peer.node_id, env.clone()).await;
            }
        }
        let _ = self
            .events_tx
            .send(GatewayEvent::PeerUpdated(self.local_summary(info)));
    }

    async fn management_peer(
        &self,
        selector: &str,
        id: Option<NodeId>,
    ) -> Result<Option<DeviceSummary>, LanxError> {
        let text = id.map(|id| id.to_string());
        let selector = text.as_deref().unwrap_or(selector);
        if selector.is_empty() {
            return Err(LanxError::invalid_request(
                "device selector must not be empty",
            ));
        }
        match self.resolve_device(selector).await {
            Ok(ResolvedDevice::Remote(peer)) => return Ok(Some(self.peer_to_summary(&peer))),
            Ok(ResolvedDevice::Local(_)) => {
                return Err(LanxError::invalid_request("expected a remote device"))
            }
            Err(error)
                if error.to_rpc_error().code == lanx_proto::wire::error_code::DEVICE_NOT_FOUND => {}
            Err(error) => return Err(error),
        }

        let known = self.known_peers.snapshot();
        if let Ok(id) = selector.parse::<NodeId>() {
            return Ok(known
                .get(&id.to_string())
                .map(|record| record.device.clone()));
        }
        let mut matches = known
            .into_values()
            .map(|record| record.device)
            .filter(|device| {
                device.device_name.eq_ignore_ascii_case(selector)
                    || device.platform.as_str().eq_ignore_ascii_case(selector)
            });
        let first = matches.next();
        if let Some(other) = matches.next() {
            return Err(LanxError::ambiguous_device(selector, json!([first, other])));
        }
        Ok(first)
    }

    async fn rename_peer(
        &self,
        selector: &str,
        device: Option<&DeviceSummary>,
        node_id: Option<NodeId>,
        rename: &str,
    ) -> RemoteSyncResult {
        let peer = match node_id {
            Some(id) => self.mesh.peer_info(id).await,
            None => None,
        };
        let Some(peer) = peer else {
            return offline_result(selector, node_id);
        };
        let result = self
            .patch_peer(&peer, json!({"node": {"device_name": rename}}))
            .await;
        if result.is_ok() {
            if let Some(device) = device {
                let mut info = self.peer_info_cache.write().expect("peer info cache lock");
                let info = info
                    .entry(peer.node_id)
                    .or_insert_with(|| DeviceInfoSnapshot {
                        node_id: peer.node_id,
                        device_name: device.device_name.clone(),
                        platform: device.platform.clone(),
                        os_version: device.os_version.clone(),
                        app_version: device.app_version.clone(),
                        displays: device.displays.clone(),
                        battery_percent: None,
                        local_ips: device.addrs.clone(),
                        permissions: device.permissions.clone(),
                    });
                info.device_name = rename.to_owned();
            }
            let summary = self.peer_to_summary(&peer);
            self.known_peers.remember(summary.clone());
            self.kvm_bridge.refresh_topology_peers_only().await;
            let _ = self.events_tx.send(GatewayEvent::PeerUpdated(summary));
        }
        sync_result(selector, peer.node_id, result)
    }

    async fn patch_peer(&self, peer: &PeerConnectionInfo, patch: Value) -> Result<(), LanxError> {
        self.call_peer_rpc::<_, PatchConfigResponse>(
            peer,
            Some(cap::AGENT_CONFIG),
            msg_type::AGENT_PATCH_CONFIG,
            &PatchConfigRequest {
                device: "self".to_owned(),
                patch,
                dry_run: false,
            },
            SYNC_TIMEOUT,
        )
        .await
        .map(|_| ())
    }

    async fn peer_topology(&self, peer: &PeerConnectionInfo) -> Result<TopologyConfig, LanxError> {
        let config: GetConfigResponse = self
            .call_peer_rpc(
                peer,
                Some(cap::AGENT_CONFIG),
                msg_type::AGENT_GET_CONFIG,
                &GetConfigRequest {
                    section: Some("kvm".to_owned()),
                    ..GetConfigRequest::default()
                },
                SYNC_TIMEOUT,
            )
            .await?;
        serde_json::from_value(
            config
                .config
                .get("topology")
                .cloned()
                .unwrap_or_else(|| json!({})),
        )
        .map_err(|error| LanxError::Other(format!("invalid remote topology: {error}")))
    }

    async fn sync_target(&self, selector: &str) -> Result<PeerConnectionInfo, RemoteSyncResult> {
        let id = match self.management_peer(selector, None).await {
            Ok(device) => device
                .map(|device| device.node_id)
                .or_else(|| selector.parse().ok()),
            Err(error) => {
                return Err(RemoteSyncResult {
                    device: selector.to_owned(),
                    node_id: None,
                    synced: false,
                    message: error.to_string(),
                })
            }
        };
        if let Some(id) = id {
            if let Some(peer) = self.mesh.peer_info(id).await {
                if peer.status == PeerStatus::Connected {
                    return Ok(peer);
                }
            }
        }
        Err(offline_result(selector, id))
    }

    async fn sync_neighbors(
        &self,
        cfg: &LanxConfig,
        previous: &BTreeMap<String, String>,
    ) -> Vec<RemoteSyncResult> {
        let local_id = self.mesh.local_node_id().to_string();
        let mut results = Vec::new();
        let mut updated = BTreeSet::new();
        for (dir, selector) in &cfg.kvm.topology.neighbors {
            let peer = match self.sync_target(selector).await {
                Ok(peer) => peer,
                Err(result) => {
                    results.push(result);
                    continue;
                }
            };
            if !updated.insert(peer.node_id.to_string()) {
                results.push(sync_result(
                    selector,
                    peer.node_id,
                    Err(LanxError::invalid_request(
                        "the same device was assigned to more than one direction",
                    )),
                ));
                continue;
            }
            let opposite = opposite_direction(dir);
            let result = async {
                let topology = self.peer_topology(&peer).await?;
                let mut patch = Map::new();
                for (key, target) in topology.neighbors {
                    if key != opposite && is_local_target(&target, &cfg.node.device_name, &local_id)
                    {
                        patch.insert(key, Value::Null);
                    }
                }
                patch.insert(opposite.to_owned(), json!(cfg.node.device_name));
                self.patch_peer(
                    &peer,
                    json!({"kvm": {"topology": {"neighbors": patch, "screens": []}}}),
                )
                .await
            }
            .await;
            results.push(sync_result(selector, peer.node_id, result));
        }

        for (dir, selector) in previous {
            let Some(dir) = canonical_direction(dir) else {
                continue;
            };
            if cfg
                .kvm
                .topology
                .neighbors
                .get(dir)
                .is_some_and(|target| target.eq_ignore_ascii_case(selector))
            {
                continue;
            }
            let peer = match self.sync_target(selector).await {
                Ok(peer) => peer,
                Err(result) => {
                    if !results.iter().any(|prior| {
                        prior.node_id.is_some() && prior.node_id == result.node_id
                            || prior.device.eq_ignore_ascii_case(selector)
                    }) {
                        results.push(result);
                    }
                    continue;
                }
            };
            if updated.contains(&peer.node_id.to_string()) {
                continue;
            }
            let opposite = opposite_direction(dir);
            let result = async {
                let topology = self.peer_topology(&peer).await?;
                let patch: Map<String, Value> = topology
                    .neighbors
                    .into_iter()
                    .filter(|(key, target)| {
                        canonical_direction(key) == Some(opposite)
                            && is_local_target(target, &cfg.node.device_name, &local_id)
                    })
                    .map(|(key, _)| (key, Value::Null))
                    .collect();
                if !patch.is_empty() {
                    self.patch_peer(&peer, json!({"kvm": {"topology": {"neighbors": patch}}}))
                        .await?;
                }
                Ok(())
            }
            .await;
            results.push(sync_result(selector, peer.node_id, result));
        }
        results
    }

    async fn sync_screens(&self, cfg: &LanxConfig) -> Vec<RemoteSyncResult> {
        let local_id = self.mesh.local_node_id().to_string();
        let screens = &cfg.kvm.topology.screens;
        let mut targets = BTreeMap::new();
        let mut results = Vec::new();
        for screen in screens {
            if is_local_target(&screen.device, &cfg.node.device_name, &local_id)
                || screen.device.eq_ignore_ascii_case("self")
                || screen.device.eq_ignore_ascii_case("local")
                || targets.contains_key(&screen.device)
                || results
                    .iter()
                    .any(|prior: &RemoteSyncResult| prior.device == screen.device)
            {
                continue;
            }
            match self.sync_target(&screen.device).await {
                Ok(peer) => {
                    targets.insert(screen.device.clone(), peer);
                }
                Err(result) => results.push(result),
            }
        }
        let mut synced = BTreeSet::new();
        for (selector, peer) in &targets {
            if !synced.insert(peer.node_id.to_string()) {
                continue;
            }
            let translated = translate_screens(
                screens,
                &targets,
                peer,
                &cfg.node.device_name,
                &local_id,
                &self.peer_to_summary(peer).displays,
            );
            let result = async {
                let previous = self.peer_topology(peer).await?;
                let neighbors = replace_neighbors(&previous.neighbors, &BTreeMap::new());
                self.patch_peer(
                    peer,
                    json!({"kvm": {"topology": {"screens": translated, "neighbors": neighbors}}}),
                )
                .await
            }
            .await;
            results.push(sync_result(selector, peer.node_id, result));
        }
        results
    }
}

fn managed_device(
    device: DeviceSummary,
    last_seen_unix_ms: Option<u64>,
    cfg: &LanxConfig,
) -> ManagedDeviceInfo {
    let policy = if device.is_self {
        Default::default()
    } else {
        cfg.effective_peer_policy(&device.node_id.to_string(), &device.device_name)
    };
    ManagedDeviceInfo {
        node_id: device.node_id,
        device_name: device.device_name,
        platform: device.platform,
        os_version: device.os_version,
        app_version: device.app_version,
        addrs: device.addrs,
        status: device.status,
        is_self: device.is_self,
        rtt_us: device.rtt_us,
        udp_fastpath_active: device.udp_fastpath_active,
        displays: device.displays,
        capabilities: device.capabilities,
        last_seen_unix_ms,
        policy,
    }
}

fn canonical_direction(direction: &str) -> Option<&'static str> {
    match direction.trim().to_ascii_lowercase().as_str() {
        "left" => Some("left"),
        "right" => Some("right"),
        "top" | "up" => Some("top"),
        "bottom" | "down" => Some("bottom"),
        _ => None,
    }
}

fn opposite_direction(direction: &str) -> &'static str {
    match direction {
        "left" => "right",
        "right" => "left",
        "top" => "bottom",
        "bottom" => "top",
        _ => unreachable!("expected canonical direction"),
    }
}

fn canonical_neighbors(
    input: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, LanxError> {
    let mut neighbors = BTreeMap::new();
    for (dir, selector) in input {
        let selector = selector.trim();
        if selector.is_empty() {
            continue;
        }
        let direction = canonical_direction(&dir).ok_or_else(|| {
            LanxError::invalid_request(format!("unknown neighbor direction '{dir}'"))
        })?;
        if neighbors
            .insert(direction.to_owned(), selector.to_owned())
            .is_some()
        {
            return Err(LanxError::invalid_request(format!(
                "duplicate neighbor direction '{direction}'"
            )));
        }
    }
    Ok(neighbors)
}

fn replace_neighbors(
    previous: &BTreeMap<String, String>,
    next: &BTreeMap<String, String>,
) -> Map<String, Value> {
    previous
        .keys()
        .map(String::as_str)
        .chain(DIRECTIONS)
        .map(|key| {
            (
                key.to_owned(),
                next.get(key)
                    .map_or(Value::Null, |selector| json!(selector)),
            )
        })
        .collect()
}

fn is_local_target(selector: &str, name: &str, id: &str) -> bool {
    selector.eq_ignore_ascii_case(name) || selector.eq_ignore_ascii_case(id)
}

fn translate_screens(
    screens: &[ScreenRect],
    targets: &BTreeMap<String, PeerConnectionInfo>,
    peer: &PeerConnectionInfo,
    local_name: &str,
    local_id: &str,
    displays: &[DisplayInfo],
) -> Vec<ScreenRect> {
    let is_own = |rect: &ScreenRect| {
        targets
            .get(&rect.device)
            .is_some_and(|target| target.node_id == peer.node_id)
    };
    let primary = displays
        .iter()
        .find(|display| display.is_primary)
        .map_or(0, |display| display.index);
    let anchor = screens
        .iter()
        .filter(|rect| is_own(rect))
        .min_by_key(|rect| rect.display_index != primary);
    let (dx, dy) = anchor.map_or((0, 0), |rect| {
        let display = displays
            .iter()
            .find(|display| display.index == rect.display_index);
        let (x, y) = display.map_or((0, 0), |display| (display.x, display.y));
        (x.saturating_sub(rect.x), y.saturating_sub(rect.y))
    });
    screens
        .iter()
        .map(|rect| {
            let mut translated = rect.clone();
            if is_own(rect) {
                translated.device = "self".to_owned();
            } else if is_local_target(&rect.device, local_name, local_id)
                || rect.device.eq_ignore_ascii_case("self")
                || rect.device.eq_ignore_ascii_case("local")
            {
                translated.device = local_name.to_owned();
            }
            translated.x = rect.x.saturating_add(dx);
            translated.y = rect.y.saturating_add(dy);
            translated
        })
        .collect()
}

fn offline_result(device: &str, node_id: Option<NodeId>) -> RemoteSyncResult {
    RemoteSyncResult {
        device: device.to_owned(),
        node_id,
        synced: false,
        message: OFFLINE_MESSAGE.to_owned(),
    }
}

fn sync_result(device: &str, node_id: NodeId, result: Result<(), LanxError>) -> RemoteSyncResult {
    RemoteSyncResult {
        device: device.to_owned(),
        node_id: Some(node_id),
        synced: result.is_ok(),
        message: result.map_or_else(|error| error.to_string(), |()| "已同步".to_owned()),
    }
}
