//! VFS client, metadata snapshots, and client-only perception files.

use std::fs;
use std::io;
use std::sync::MutexGuard;

use lanx_proto::rpc::*;
use lanx_proto::VfsConfig;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::*;
use crate::vfs::{entry, entry_order, normalize, now_ms, path_error, Server};

const PERCEPTION: &str = "/.lanx";
const OUTBOX: &str = "/.lanx/outbox";
const TREE_LIMIT: usize = 400;
const TRANSFER_PREFIX: &str = ".lanx-transfer-";
const OUTBOX_IDLE: Duration = Duration::from_secs(1);
const CLIPBOARD_TTL: Duration = Duration::from_secs(2);
const VIRTUAL_FILES: [&str; 4] = [
    "/.lanx/status.json",
    "/.lanx/recent.json",
    "/.lanx/tree.txt",
    "/.lanx/clipboard.txt",
];

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
enum Slot {
    Stat(String),
    List(String, bool),
    Recent(u32, u32),
    DiskUsage,
}

#[derive(Serialize, Deserialize)]
enum Snapshot {
    Stat(VfsStatResponse),
    List(VfsListResponse),
    Recent(VfsRecentResponse),
    DiskUsage(VfsDiskUsageResponse),
}

#[derive(Serialize, Deserialize)]
struct Cached {
    stored_at: u64,
    snapshot: Snapshot,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct KnownPeer {
    device_name: String,
    platform: PlatformKind,
    addrs: Vec<String>,
    rtt_us: Option<u64>,
    displays: Vec<DisplayInfo>,
    battery_percent: Option<u8>,
}

struct Target {
    id: NodeId,
    local: bool,
    peer: Option<PeerConnectionInfo>,
}

impl Target {
    fn online(&self) -> bool {
        self.local || self.peer.is_some()
    }

    fn offline_error(&self) -> LanxError {
        LanxError::Disconnected(format!(
            "{} is offline and the requested VFS data is unavailable",
            self.id
        ))
    }
}

type MetadataCache = HashMap<(NodeId, Slot), Arc<Cached>>;

#[derive(Default)]
struct Cache {
    known_peers: HashMap<NodeId, KnownPeer>,
    metadata: MetadataCache,
    generations: HashMap<NodeId, u64>,
    virtual_files: HashMap<(NodeId, String), VirtualContent>,
}

struct VirtualContent {
    online: bool,
    stored_at: Instant,
    data: Arc<Vec<u8>>,
}

pub(super) struct VfsState {
    config_dir: PathBuf,
    cache: Arc<Mutex<Cache>>,
    persist: mpsc::Sender<()>,
    local_mutations: Arc<tokio::sync::Mutex<()>>,
    outbox_mutations: Arc<tokio::sync::Mutex<()>>,
    outbox_jobs: Mutex<HashMap<NodeId, watch::Sender<()>>>,
}

impl VfsState {
    pub(super) async fn open(config_path: &Path, local: NodeId) -> Self {
        let config_dir = config_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let path = config_dir.join(format!("vfs-cache-{local}.msgpack"));
        let loaded = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || {
                let bytes = match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
                    Err(e) => {
                        tracing::warn!(error = %e, "could not read VFS snapshots");
                        return None;
                    }
                };
                rmp_serde::from_slice::<(HashMap<NodeId, KnownPeer>, HashMap<(NodeId, Slot), Cached>)>(&bytes)
                    .inspect_err(|e| tracing::warn!(error = %e, "could not decode VFS snapshots")).ok()
            }).await.ok().flatten()
        };
        let mut cache = Cache::default();
        if let Some((peers, metadata)) = loaded {
            cache.known_peers = peers;
            cache.metadata = metadata
                .into_iter()
                .map(|(key, value)| (key, Arc::new(value)))
                .collect();
        }

        let (persist, mut updates) = mpsc::channel(1);
        let cache = Arc::new(Mutex::new(cache));
        let writer_cache = Arc::clone(&cache);
        tokio::spawn(async move {
            while updates.recv().await.is_some() {
                let (peers, metadata) = {
                    let cache = writer_cache.lock().expect("VFS cache lock");
                    (cache.known_peers.clone(), cache.metadata.clone())
                };
                let path = path.clone();
                let task = tokio::task::spawn_blocking(move || {
                    let snapshots = metadata
                        .iter()
                        .map(|(key, value)| (key, value.as_ref()))
                        .collect::<HashMap<_, _>>();
                    let bytes = rmp_serde::to_vec_named(&(peers, snapshots))
                        .map_err(|e| LanxError::Other(e.to_string()))?;
                    crate::atomic_write_file(&path, &bytes)
                });
                match task.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!(error = %e, "could not persist VFS snapshots"),
                    Err(e) => tracing::warn!(error = %e, "VFS snapshot writer failed"),
                }
            }
        });
        Self {
            config_dir,
            cache,
            persist,
            local_mutations: Arc::default(),
            outbox_mutations: Arc::default(),
            outbox_jobs: Mutex::new(HashMap::new()),
        }
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().expect("VFS cache lock")
    }

    fn remember_peer(&self, peer: &PeerConnectionInfo) {
        let mut cache = self.cache();
        let known = cache
            .known_peers
            .entry(peer.node_id)
            .or_insert_with(|| KnownPeer {
                device_name: String::new(),
                platform: peer.platform.clone(),
                addrs: Vec::new(),
                rtt_us: None,
                displays: Vec::new(),
                battery_percent: None,
            });
        if known.device_name != peer.device_name
            || known.platform != peer.platform
            || known.addrs != peer.addrs
            || known.rtt_us != peer.rtt_us
        {
            known.device_name.clone_from(&peer.device_name);
            known.platform = peer.platform.clone();
            known.addrs.clone_from(&peer.addrs);
            known.rtt_us = peer.rtt_us;
            self.changed();
        }
    }

    pub(super) fn remember_info(&self, id: NodeId, info: &DeviceInfoSnapshot) {
        if let Some(peer) = self.cache().known_peers.get_mut(&id) {
            if peer.displays != info.displays || peer.battery_percent != info.battery_percent {
                peer.displays.clone_from(&info.displays);
                peer.battery_percent = info.battery_percent;
                self.changed();
            }
        }
    }

    fn changed(&self) {
        let _ = self.persist.try_send(());
    }

    fn invalidate(&self, id: NodeId, paths: &[&str]) {
        let mut cache = self.cache();
        *cache.generations.entry(id).or_default() += 1;
        let windows = cache
            .known_peers
            .get(&id)
            .is_some_and(|peer| peer.platform == PlatformKind::Windows);
        cache.metadata.retain(|(peer, slot), _| {
            if *peer != id {
                return true;
            }
            match slot {
                Slot::DiskUsage => true,
                Slot::Recent(..) => false,
                Slot::List(key, _) | Slot::Stat(key) => !paths.iter().any(|path| {
                    let same_path =
                        |a: &str, b: &str| a == b || (windows && a.eq_ignore_ascii_case(b));
                    let contains = key.get(..path.len()).is_some_and(|prefix| {
                        same_path(prefix, path) && key.as_bytes().get(path.len()) == Some(&b'/')
                    });
                    same_path(key, path)
                        || contains
                        || path.rsplit_once('/').is_some_and(|(parent, _)| {
                            same_path(key, if parent.is_empty() { "/" } else { parent })
                        })
                }),
            }
        });
        cache
            .virtual_files
            .retain(|(peer, key), _| *peer != id || key == "/.lanx/clipboard.txt");
        self.changed();
    }

    fn outbox_dir(&self, id: NodeId) -> PathBuf {
        // NodeId is a stable, filesystem-safe key shared by every selector for the peer.
        self.config_dir.join("outbox").join(id.to_string())
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, LanxError> + Send + 'static,
) -> Result<T, LanxError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| LanxError::Other(format!("VFS worker failed: {e}")))?
}

impl EngineInner {
    pub(super) fn vfs_peer_connected(self: &Arc<Self>, peer: &PeerConnectionInfo) {
        self.vfs.remember_peer(peer);
        self.schedule_outbox(peer.node_id);
    }

    async fn vfs_target(&self, selector: &str) -> Result<Target, LanxError> {
        let local = self.mesh.local_node_id();
        let resolved = if let Ok(id) = selector.trim().parse::<NodeId>() {
            if id == local {
                Ok(ResolvedDevice::Local(id))
            } else {
                self.mesh
                    .peer_info(id)
                    .await
                    .map(ResolvedDevice::Remote)
                    .ok_or_else(|| LanxError::device_not_found(selector))
            }
        } else {
            self.resolve_device(selector).await
        };
        match resolved {
            Ok(ResolvedDevice::Local(id)) => Ok(Target {
                id,
                local: true,
                peer: None,
            }),
            Ok(ResolvedDevice::Remote(peer)) => {
                self.vfs.remember_peer(&peer);
                Ok(Target {
                    id: peer.node_id,
                    local: false,
                    peer: Some(peer),
                })
            }
            Err(err) if err.to_rpc_error().code == error_code::DEVICE_NOT_FOUND => {
                let selector = selector.trim();
                let cache = self.vfs.cache();
                let id = if let Ok(id) = selector.parse::<NodeId>() {
                    cache.known_peers.contains_key(&id).then_some(id)
                } else {
                    let mut matches = cache.known_peers.iter()
                        .filter(|(_, peer)| peer.device_name.eq_ignore_ascii_case(selector))
                        .collect::<Vec<_>>();
                    if matches.is_empty() {
                        matches.extend(cache.known_peers.iter()
                            .filter(|(_, peer)| peer.platform.as_str().eq_ignore_ascii_case(selector)));
                    }
                    match matches.as_slice() {
                        [(id, _)] => Some(**id),
                        [] => None,
                        _ => return Err(LanxError::ambiguous_device(selector, json!(matches.iter()
                            .map(|(id, peer)| json!({"node_id": id, "device_name": peer.device_name}))
                            .collect::<Vec<_>>()))),
                    }
                }.ok_or(err)?;
                Ok(Target {
                    id,
                    local: false,
                    peer: None,
                })
            }
            Err(err) => Err(err),
        }
    }

    async fn vfs_local<Req, Resp>(
        self: &Arc<Self>,
        req: Req,
        op: fn(&Server, Req) -> Result<Resp, LanxError>,
        mutate: bool,
    ) -> Result<Resp, LanxError>
    where
        Req: Send + 'static,
        Resp: Send + 'static,
    {
        let guard = if mutate {
            Some(Arc::clone(&self.vfs.local_mutations).lock_owned().await)
        } else {
            None
        };
        let (cfg, _) = self.config_store.snapshot();
        if !cfg.vfs.enabled {
            return Err(LanxError::permission_denied(
                "VFS is disabled on this device",
            ));
        }
        blocking(move || {
            let _guard = guard;
            op(&Server::new(cfg.vfs.clone()), req)
        })
        .await
    }

    pub(super) async fn dispatch_vfs(self: &Arc<Self>, from: NodeId, env: Envelope) {
        if !env.is_request() {
            return;
        }
        if !self.config_store.snapshot().0.vfs.enabled {
            self.send_rpc_reply::<()>(
                from,
                &env.msg_type,
                env.msg_id,
                Err(LanxError::permission_denied(
                    "VFS is disabled on this device",
                )),
            )
            .await;
            return;
        }
        macro_rules! reply {
            ($op:ident, $request:ty, $mutate:expr) => {{
                let result = match env.decode_payload::<$request>() {
                    Ok(req) => self.vfs_local(req, Server::$op, $mutate).await,
                    Err(err) => Err(LanxError::Wire(err)),
                };
                self.send_rpc_reply(from, &env.msg_type, env.msg_id, result)
                    .await;
            }};
        }
        match env.msg_type.as_str() {
            msg_type::VFS_STAT => reply!(stat, VfsStatRequest, false),
            msg_type::VFS_LIST => reply!(list, VfsListRequest, false),
            msg_type::VFS_READ => reply!(read, VfsReadRequest, false),
            msg_type::VFS_WRITE => reply!(write, VfsWriteRequest, true),
            msg_type::VFS_TRUNCATE => reply!(truncate, VfsTruncateRequest, true),
            msg_type::VFS_MKDIR => reply!(mkdir, VfsMkdirRequest, true),
            msg_type::VFS_RENAME => reply!(rename, VfsRenameRequest, true),
            msg_type::VFS_DELETE => reply!(delete, VfsDeleteRequest, true),
            msg_type::VFS_SEARCH => reply!(search, VfsSearchRequest, false),
            msg_type::VFS_RECENT => reply!(recent, VfsRecentRequest, false),
            msg_type::VFS_DISK_USAGE => reply!(disk_usage, VfsDiskUsageRequest, false),
            _ => unreachable!("VFS message routed by engine"),
        }
    }

    async fn vfs_call<Req, Resp>(
        self: &Arc<Self>,
        target: &Target,
        message: &str,
        req: Req,
        op: fn(&Server, Req) -> Result<Resp, LanxError>,
        mutate: bool,
    ) -> Result<Resp, LanxError>
    where
        Req: Serialize + Send + Sync + 'static,
        Resp: DeserializeOwned + Send + 'static,
    {
        if target.local {
            self.vfs_local(req, op, mutate).await
        } else if let Some(peer) = &target.peer {
            self.call_peer_rpc(
                peer,
                Some(cap::VFS_ACCESS),
                message,
                &req,
                DEFAULT_RPC_TIMEOUT,
            )
            .await
        } else {
            Err(target.offline_error())
        }
    }

    fn cached_snapshot(&self, target: &Target, slot: &Slot) -> (Option<Arc<Cached>>, u64) {
        let (cfg, _) = self.config_store.snapshot();
        let cache = self.vfs.cache();
        let found = cache
            .metadata
            .get(&(target.id, slot.clone()))
            .filter(|record| {
                !target.online()
                    || (cfg.vfs.metadata_cache_ttl_ms > 0
                        && now_ms().saturating_sub(record.stored_at)
                            <= cfg.vfs.metadata_cache_ttl_ms)
            })
            .cloned();
        (
            found,
            cache
                .generations
                .get(&target.id)
                .copied()
                .unwrap_or_default(),
        )
    }

    fn store_snapshot(&self, target: &Target, slot: Slot, generation: u64, snapshot: Snapshot) {
        if target.local {
            return;
        }
        let mut cache = self.vfs.cache();
        if generation
            == cache
                .generations
                .get(&target.id)
                .copied()
                .unwrap_or_default()
        {
            cache.metadata.insert(
                (target.id, slot),
                Arc::new(Cached {
                    stored_at: now_ms(),
                    snapshot,
                }),
            );
            self.vfs.changed();
        }
    }

    async fn real_list(
        self: &Arc<Self>,
        target: &Target,
        req: VfsListRequest,
    ) -> Result<VfsListResponse, LanxError> {
        let slot = Slot::List(req.path.clone(), req.include_hidden);
        let (cached, generation) = self.cached_snapshot(target, &slot);
        if let Some(record) = cached {
            if let Snapshot::List(list) = &record.snapshot {
                return Ok(VfsListResponse {
                    cached_offline: !target.online(),
                    ..list.clone()
                });
            }
        }
        if !target.online() && req.path == "/" {
            // Either visibility mode has the same top-level roots.
            let alt = Slot::List(req.path.clone(), !req.include_hidden);
            if let (Some(record), _) = self.cached_snapshot(target, &alt) {
                if let Snapshot::List(list) = &record.snapshot {
                    return Ok(VfsListResponse {
                        cached_offline: true,
                        ..list.clone()
                    });
                }
            }
            return Ok(VfsListResponse {
                path: req.path,
                entries: Vec::new(),
                cached_offline: true,
                cached_at_unix_ms: 0,
            });
        }
        let response = self
            .vfs_call(target, msg_type::VFS_LIST, req, Server::list, false)
            .await?;
        if !target.local {
            self.store_snapshot(target, slot, generation, Snapshot::List(response.clone()));
        }
        Ok(response)
    }

    pub(super) async fn vfs_list(
        self: &Arc<Self>,
        mut req: VfsListRequest,
    ) -> Result<VfsListResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if req.path == PERCEPTION {
            let entries = tokio::try_join!(
                self.virtual_stat(&target, VIRTUAL_FILES[0]),
                self.virtual_stat(&target, VIRTUAL_FILES[1]),
                self.virtual_stat(&target, VIRTUAL_FILES[2]),
                self.virtual_stat(&target, VIRTUAL_FILES[3]),
            )?;
            let mut entries = vec![
                virtual_entry(OUTBOX, true, 0),
                entries.0,
                entries.1,
                entries.2,
                entries.3,
            ];
            entries.sort_by(entry_order);
            return Ok(VfsListResponse {
                path: req.path,
                entries,
                cached_offline: !target.online(),
                cached_at_unix_ms: now_ms(),
            });
        }
        if req.path == OUTBOX {
            req.path = "/outbox".to_owned();
            let mut result = self
                .outbox_call(target.id, req, Server::list, false)
                .await?;
            result.path = OUTBOX.to_owned();
            for entry in &mut result.entries {
                outbox_entry(entry);
            }
            return Ok(result);
        }
        if is_virtual(&req.path) {
            self.virtual_stat(&target, &req.path).await?;
            return Err(path_error(error_code::NOT_A_DIRECTORY, &req.path));
        }
        let is_root = req.path == "/";
        let mut response = self.real_list(&target, req).await?;
        if is_root {
            response.entries.push(virtual_entry(PERCEPTION, true, 0));
            response.entries.sort_by(entry_order);
        }
        Ok(response)
    }

    pub(super) async fn vfs_stat(
        self: &Arc<Self>,
        mut req: VfsStatRequest,
    ) -> Result<VfsStatResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.path) {
            return Ok(VfsStatResponse {
                entry: self.virtual_stat(&target, &req.path).await?,
                cached_offline: !target.online() && !is_outbox(&req.path),
            });
        }
        let slot = Slot::Stat(req.path.clone());
        let (cached, generation) = self.cached_snapshot(&target, &slot);
        if let Some(record) = cached {
            if let Snapshot::Stat(stat) = &record.snapshot {
                return Ok(VfsStatResponse {
                    cached_offline: !target.online(),
                    ..stat.clone()
                });
            }
        }
        if !target.online() {
            if req.path == "/" {
                return Ok(VfsStatResponse {
                    entry: entry("/", None, true, true),
                    cached_offline: true,
                });
            }
            if let Some((parent, _)) = req.path.rsplit_once('/') {
                let parent = if parent.is_empty() { "/" } else { parent };
                for hidden in [true, false] {
                    let key = Slot::List(parent.to_owned(), hidden);
                    if let (Some(record), _) = self.cached_snapshot(&target, &key) {
                        if let Snapshot::List(list) = &record.snapshot {
                            if let Some(entry) =
                                list.entries.iter().find(|entry| entry.path == req.path)
                            {
                                return Ok(VfsStatResponse {
                                    entry: entry.clone(),
                                    cached_offline: true,
                                });
                            }
                        }
                    }
                }
            }
            return Err(target.offline_error());
        }
        let response = self
            .vfs_call(&target, msg_type::VFS_STAT, req, Server::stat, false)
            .await?;
        self.store_snapshot(&target, slot, generation, Snapshot::Stat(response.clone()));
        Ok(response)
    }

    async fn recent_for(
        self: &Arc<Self>,
        target: &Target,
        mut req: VfsRecentRequest,
    ) -> Result<VfsRecentResponse, LanxError> {
        req.limit = if req.limit == 0 {
            50
        } else {
            req.limit.min(200)
        };
        req.max_depth = if req.max_depth == 0 {
            4
        } else {
            req.max_depth.min(8)
        };
        let slot = Slot::Recent(req.limit, req.max_depth);
        let (cached, generation) = self.cached_snapshot(target, &slot);
        if let Some(record) = cached {
            if let Snapshot::Recent(recent) = &record.snapshot {
                return Ok(VfsRecentResponse {
                    cached_offline: !target.online(),
                    ..recent.clone()
                });
            }
        }
        if !target.online() {
            let cache = self.vfs.cache();
            if let Some((_, record)) = cache
                .metadata
                .iter()
                .filter(|((id, slot), _)| *id == target.id && matches!(slot, Slot::Recent(..)))
                .max_by_key(|((_, slot), record)| {
                    let Slot::Recent(limit, depth) = *slot else {
                        unreachable!()
                    };
                    (
                        depth == req.max_depth,
                        depth >= req.max_depth,
                        limit >= req.limit,
                        record.stored_at,
                    )
                })
            {
                if let Snapshot::Recent(recent) = &record.snapshot {
                    let mut response = recent.clone();
                    response.entries.retain(|entry| {
                        entry.path[1..].matches('/').count() <= req.max_depth as usize
                    });
                    response.entries.truncate(req.limit as usize);
                    response.cached_offline = true;
                    return Ok(response);
                }
            }
            return Err(target.offline_error());
        }
        let response = self
            .vfs_call(target, msg_type::VFS_RECENT, req, Server::recent, false)
            .await?;
        self.store_snapshot(target, slot, generation, Snapshot::Recent(response.clone()));
        Ok(response)
    }

    pub(super) async fn vfs_recent(
        self: &Arc<Self>,
        req: VfsRecentRequest,
    ) -> Result<VfsRecentResponse, LanxError> {
        let target = self.vfs_target(&req.device).await?;
        self.recent_for(&target, req).await
    }

    async fn disk_for(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<VfsDiskUsageResponse, LanxError> {
        let slot = Slot::DiskUsage;
        let (cached, generation) = self.cached_snapshot(target, &slot);
        if let Some(record) = cached {
            if let Snapshot::DiskUsage(disk) = &record.snapshot {
                return Ok(VfsDiskUsageResponse {
                    cached_offline: !target.online(),
                    ..disk.clone()
                });
            }
        }
        let response = self
            .vfs_call(
                target,
                msg_type::VFS_DISK_USAGE,
                VfsDiskUsageRequest {
                    device: String::new(),
                },
                Server::disk_usage,
                false,
            )
            .await?;
        self.store_snapshot(
            target,
            slot,
            generation,
            Snapshot::DiskUsage(response.clone()),
        );
        Ok(response)
    }

    pub(super) async fn vfs_disk_usage(
        self: &Arc<Self>,
        req: VfsDiskUsageRequest,
    ) -> Result<VfsDiskUsageResponse, LanxError> {
        let target = self.vfs_target(&req.device).await?;
        self.disk_for(&target).await
    }

    pub(super) async fn vfs_search(
        self: &Arc<Self>,
        mut req: VfsSearchRequest,
    ) -> Result<VfsSearchResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.path) {
            return Err(LanxError::unsupported(
                "search applies to exposed filesystem roots",
            ));
        }
        self.vfs_call(&target, msg_type::VFS_SEARCH, req, Server::search, false)
            .await
    }

    pub(super) async fn vfs_read(
        self: &Arc<Self>,
        mut req: VfsReadRequest,
    ) -> Result<VfsReadResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if req.path == PERCEPTION || req.path == OUTBOX {
            return Err(path_error(error_code::IS_A_DIRECTORY, &req.path));
        }
        if is_outbox(&req.path) {
            req.path = outbox_path(&req.path)?;
            return self.outbox_call(target.id, req, Server::read, false).await;
        }
        if is_virtual(&req.path) {
            let data = self.virtual_data(&target, &req.path).await?;
            let (cfg, _) = self.config_store.snapshot();
            let start = req.offset.min(data.len() as u64) as usize;
            let end =
                (start + (req.length as usize).min(cfg.vfs.max_read_chunk_bytes)).min(data.len());
            return Ok(VfsReadResponse {
                data: data[start..end].to_vec(),
                eof: end == data.len(),
                total_size: data.len() as u64,
            });
        }
        self.vfs_call(&target, msg_type::VFS_READ, req, Server::read, false)
            .await
    }

    async fn outbox_call<Req, Resp>(
        self: &Arc<Self>,
        id: NodeId,
        req: Req,
        op: fn(&Server, Req) -> Result<Resp, LanxError>,
        mutate: bool,
    ) -> Result<Resp, LanxError>
    where
        Req: Send + 'static,
        Resp: Send + 'static,
    {
        let guard = if mutate {
            Some(Arc::clone(&self.vfs.outbox_mutations).lock_owned().await)
        } else {
            None
        };
        let inner = Arc::clone(self);
        blocking(move || {
            let _guard = guard;
            let dir = inner.vfs.outbox_dir(id);
            ensure_outbox(&dir)?;
            let (cfg, _) = inner.config_store.snapshot();
            op(
                &Server::new(VfsConfig {
                    roots: [("outbox".into(), dir.to_string_lossy().into_owned())].into(),
                    soft_delete: false,
                    exclude_names: Vec::new(),
                    max_read_chunk_bytes: cfg.vfs.max_read_chunk_bytes,
                    ..VfsConfig::default()
                }),
                req,
            )
        })
        .await
    }

    async fn virtual_stat(
        self: &Arc<Self>,
        target: &Target,
        path: &str,
    ) -> Result<VfsEntry, LanxError> {
        match path {
            PERCEPTION | OUTBOX => Ok(virtual_entry(path, true, 0)),
            _ if is_outbox(path) => {
                let req = VfsStatRequest {
                    device: String::new(),
                    path: outbox_path(path)?,
                };
                let mut stat = self
                    .outbox_call(target.id, req, Server::stat, false)
                    .await?;
                outbox_entry(&mut stat.entry);
                Ok(stat.entry)
            }
            _ => Ok(virtual_entry(
                path,
                false,
                self.virtual_data(target, path).await?.len() as u64,
            )),
        }
    }

    async fn virtual_data(
        self: &Arc<Self>,
        target: &Target,
        path: &str,
    ) -> Result<Arc<Vec<u8>>, LanxError> {
        let (cfg, _) = self.config_store.snapshot();
        let clipboard = path == VIRTUAL_FILES[3];
        let ttl = if clipboard {
            CLIPBOARD_TTL
        } else {
            Duration::from_millis(cfg.vfs.metadata_cache_ttl_ms)
        };
        let key = (target.id, path.to_owned());
        let generation = {
            let cache = self.vfs.cache();
            if let Some(content) = cache.virtual_files.get(&key) {
                if content.online == target.online() && content.stored_at.elapsed() <= ttl {
                    return Ok(Arc::clone(&content.data));
                }
            }
            cache
                .generations
                .get(&target.id)
                .copied()
                .unwrap_or_default()
        };

        let data = match path {
            "/.lanx/status.json" => self.status_json(target).await?,
            "/.lanx/recent.json" => {
                let recent = self
                    .recent_for(
                        target,
                        VfsRecentRequest {
                            device: String::new(),
                            limit: 0,
                            max_depth: 0,
                        },
                    )
                    .await
                    .unwrap_or_else(|_| VfsRecentResponse {
                        entries: Vec::new(),
                        generated_at_unix_ms: 0,
                        cached_offline: !target.online(),
                    });
                pretty_json(&recent)?
            }
            "/.lanx/tree.txt" => self.tree_text(target).await.into_bytes(),
            "/.lanx/clipboard.txt" => {
                let preferred = Some(ClipboardFormat::Text);
                let payload = if target.local {
                    tokio::time::timeout(CLIPBOARD_TTL, self.platform.clipboard_get(preferred))
                        .await
                        .ok()
                        .and_then(Result::ok)
                } else if let Some(peer) = &target.peer {
                    self.call_peer_rpc(
                        peer,
                        Some(cap::CLIPBOARD_TEXT),
                        msg_type::CLIP_GET,
                        &ClipGetRpcRequest {
                            preferred_format: preferred,
                        },
                        CLIPBOARD_TTL,
                    )
                    .await
                    .ok()
                } else {
                    None
                };
                payload
                    .filter(|payload| payload.format == ClipboardFormat::Text)
                    .map(|payload| {
                        String::from_utf8_lossy(&payload.data)
                            .into_owned()
                            .into_bytes()
                    })
                    .unwrap_or_default()
            }
            _ => return Err(path_error(error_code::FILE_NOT_FOUND, path)),
        };
        let data = Arc::new(data);
        let mut cache = self.vfs.cache();
        if generation
            == cache
                .generations
                .get(&target.id)
                .copied()
                .unwrap_or_default()
        {
            cache.virtual_files.insert(
                key,
                VirtualContent {
                    online: target.online(),
                    stored_at: Instant::now(),
                    data: Arc::clone(&data),
                },
            );
        }
        Ok(data)
    }

    async fn status_json(self: &Arc<Self>, target: &Target) -> Result<Vec<u8>, LanxError> {
        let (disk, roots) = tokio::join!(self.disk_for(target), self.list_path(target, "/"));
        let info = if target.local {
            self.local_device_info().await.ok()
        } else {
            let cached = self
                .peer_info_cache
                .read()
                .expect("peer info cache lock")
                .get(&target.id)
                .cloned();
            match (cached, &target.peer) {
                (None, Some(peer)) => {
                    let info = self
                        .call_peer_rpc::<(), DeviceInfoSnapshot>(
                            peer,
                            Some(cap::DEVICE_INFO),
                            msg_type::DEVICE_GET_INFO,
                            &(),
                            Duration::from_secs(2),
                        )
                        .await
                        .ok();
                    if let Some(info) = &info {
                        self.vfs.remember_info(target.id, info);
                    }
                    info
                }
                (cached, _) => cached,
            }
        };
        let saved = self.vfs.cache().known_peers.get(&target.id).cloned();
        let (cfg, _) = self.config_store.snapshot();
        let (name, platform, addrs, rtt) = if target.local {
            (
                cfg.node.device_name.clone(),
                self.platform.platform_kind(),
                self.mesh.local_addrs(),
                None,
            )
        } else if let Some(peer) = &target.peer {
            (
                peer.device_name.clone(),
                peer.platform.clone(),
                peer.addrs.clone(),
                peer.rtt_us,
            )
        } else {
            let peer = saved.as_ref().expect("known offline device");
            (
                peer.device_name.clone(),
                peer.platform.clone(),
                peer.addrs.clone(),
                peer.rtt_us,
            )
        };
        let displays = info
            .as_ref()
            .map(|info| &info.displays)
            .or_else(|| saved.as_ref().map(|p| &p.displays));
        let battery = info
            .as_ref()
            .and_then(|info| info.battery_percent)
            .or_else(|| saved.as_ref().and_then(|p| p.battery_percent));
        pretty_json(&json!({
            "node_id": target.id, "device_name": name, "platform": platform, "online": target.online(),
            "addrs": addrs, "rtt_us": rtt, "displays": displays.map(Vec::as_slice).unwrap_or_default(),
            "battery_percent": battery, "disk_usage": disk.ok(),
            "exposed_roots": roots.unwrap_or_default().into_iter().map(|e| e.path).collect::<Vec<_>>(),
            "cached_offline": !target.online(), "generated_at_unix_ms": now_ms(),
        }))
    }

    async fn list_path(
        self: &Arc<Self>,
        target: &Target,
        path: &str,
    ) -> Result<Vec<VfsEntry>, LanxError> {
        self.real_list(
            target,
            VfsListRequest {
                device: String::new(),
                path: path.to_owned(),
                include_hidden: false,
            },
        )
        .await
        .map(|list| list.entries)
    }

    async fn tree_text(self: &Arc<Self>, target: &Target) -> String {
        let mut text = String::from("/\n");
        let mut stack = self
            .list_path(target, "/")
            .await
            .unwrap_or_default()
            .into_iter()
            .rev()
            .map(|entry| (0, entry))
            .collect::<Vec<_>>();
        let mut count = 0;
        while let Some((depth, entry)) = stack.pop() {
            if count == TREE_LIMIT {
                text.push_str("… (entry limit reached)\n");
                break;
            }
            count += 1;
            for _ in 0..depth + 1 {
                text.push_str("  ");
            }
            text.push_str(&entry.name.replace(['\r', '\n'], " "));
            text.push_str(if entry.is_dir { "/\n" } else { "\n" });
            if entry.is_dir && depth < 2 {
                if let Ok(children) = self.list_path(target, &entry.path).await {
                    stack.extend(children.into_iter().rev().map(|entry| (depth + 1, entry)));
                }
            }
        }
        text
    }
}

fn pretty_json(value: &impl Serialize) -> Result<Vec<u8>, LanxError> {
    serde_json::to_vec_pretty(value).map_err(|e| LanxError::Other(e.to_string()))
}

fn is_virtual(path: &str) -> bool {
    path == PERCEPTION || path.starts_with("/.lanx/")
}

fn is_outbox(path: &str) -> bool {
    path == OUTBOX || path.starts_with("/.lanx/outbox/")
}

fn outbox_path(path: &str) -> Result<String, LanxError> {
    let leaf = path
        .strip_prefix("/.lanx/outbox/")
        .filter(|name| !name.contains('/'))
        .ok_or_else(|| path_error(error_code::INVALID_PATH, path))?;
    // The same basename must be accepted by the file transfer receiver.
    if leaf.starts_with(TRANSFER_PREFIX) {
        return Err(path_error(error_code::INVALID_PATH, path));
    }
    crate::sanitize_rel_path(leaf)?;
    Ok(format!("/outbox/{leaf}"))
}

fn virtual_entry(path: &str, dir: bool, size: u64) -> VfsEntry {
    VfsEntry {
        is_virtual: true,
        size,
        ..entry(path, None, dir, !dir)
    }
}

fn outbox_entry(entry: &mut VfsEntry) {
    entry.path.insert_str(0, PERCEPTION);
    entry.is_virtual = true;
}

fn ensure_outbox(dir: &Path) -> Result<(), LanxError> {
    let parent = dir.parent().expect("outbox key");
    let config_dir = parent.parent().expect("config directory");
    fs::create_dir_all(config_dir)?;
    for path in [parent, dir] {
        match fs::create_dir(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let canonical = path.canonicalize()?;
        if !path.symlink_metadata()?.is_dir()
            || canonical.parent()
                != Some(
                    path.parent()
                        .expect("outbox parent")
                        .canonicalize()?
                        .as_path(),
                )
        {
            return Err(LanxError::permission_denied(
                "VFS outbox has an invalid staging directory",
            ));
        }
    }
    Ok(())
}

impl EngineInner {
    pub(super) async fn vfs_write(
        self: &Arc<Self>,
        mut req: VfsWriteRequest,
    ) -> Result<VfsWriteResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.path) {
            if !is_outbox(&req.path) || req.path == OUTBOX {
                return Err(path_error(error_code::READ_ONLY, &req.path));
            }
            req.path = outbox_path(&req.path)?;
            let response = self
                .outbox_call(target.id, req, Server::write, true)
                .await?;
            if target.online() {
                self.schedule_outbox(target.id);
            }
            return Ok(response);
        }
        let path = req.path.clone();
        let response = self
            .vfs_call(&target, msg_type::VFS_WRITE, req, Server::write, true)
            .await;
        if target.online() && response.is_ok() {
            self.vfs.invalidate(target.id, &[&path]);
        }
        response
    }

    pub(super) async fn vfs_truncate(
        self: &Arc<Self>,
        mut req: VfsTruncateRequest,
    ) -> Result<VfsTruncateResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.path) {
            if !is_outbox(&req.path) || req.path == OUTBOX {
                return Err(path_error(error_code::READ_ONLY, &req.path));
            }
            req.path = outbox_path(&req.path)?;
            let response = self
                .outbox_call(target.id, req, Server::truncate, true)
                .await?;
            if target.online() {
                self.schedule_outbox(target.id);
            }
            return Ok(response);
        }
        let path = req.path.clone();
        let response = self
            .vfs_call(&target, msg_type::VFS_TRUNCATE, req, Server::truncate, true)
            .await;
        if target.online() && response.is_ok() {
            self.vfs.invalidate(target.id, &[&path]);
        }
        response
    }

    pub(super) async fn vfs_mkdir(
        self: &Arc<Self>,
        mut req: VfsMkdirRequest,
    ) -> Result<VfsMkdirResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.path) {
            return Err(path_error(error_code::READ_ONLY, &req.path));
        }
        let path = req.path.clone();
        let response = self
            .vfs_call(&target, msg_type::VFS_MKDIR, req, Server::mkdir, true)
            .await;
        if target.online() && response.is_ok() {
            self.vfs.invalidate(target.id, &[&path]);
        }
        response
    }

    pub(super) async fn vfs_delete(
        self: &Arc<Self>,
        mut req: VfsDeleteRequest,
    ) -> Result<VfsDeleteResponse, LanxError> {
        req.path = normalize(&req.path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.path) {
            if !is_outbox(&req.path) || req.path == OUTBOX {
                return Err(path_error(error_code::READ_ONLY, &req.path));
            }
            req.path = outbox_path(&req.path)?;
            let response = self
                .outbox_call(target.id, req, Server::delete, true)
                .await?;
            return Ok(response);
        }
        let path = req.path.clone();
        let response = self
            .vfs_call(&target, msg_type::VFS_DELETE, req, Server::delete, true)
            .await;
        if target.online() && response.is_ok() {
            self.vfs.invalidate(target.id, &[&path]);
        }
        response
    }

    pub(super) async fn vfs_rename(
        self: &Arc<Self>,
        mut req: VfsRenameRequest,
    ) -> Result<VfsRenameResponse, LanxError> {
        req.from_path = normalize(&req.from_path)?;
        req.to_path = normalize(&req.to_path)?;
        let target = self.vfs_target(&req.device).await?;
        if is_virtual(&req.from_path) || is_virtual(&req.to_path) {
            if !is_outbox(&req.from_path)
                || !is_outbox(&req.to_path)
                || req.from_path == OUTBOX
                || req.to_path == OUTBOX
            {
                return Err(path_error(error_code::READ_ONLY, &req.to_path));
            }
            req.from_path = outbox_path(&req.from_path)?;
            req.to_path = outbox_path(&req.to_path)?;
            let mut response = self
                .outbox_call(target.id, req, Server::rename, true)
                .await?;
            outbox_entry(&mut response.entry);
            if target.online() {
                self.schedule_outbox(target.id);
            }
            return Ok(response);
        }
        let paths = [req.from_path.clone(), req.to_path.clone()];
        let response = self
            .vfs_call(&target, msg_type::VFS_RENAME, req, Server::rename, true)
            .await;
        if target.online() && response.is_ok() {
            self.vfs.invalidate(target.id, &[&paths[0], &paths[1]]);
        }
        response
    }

    pub(super) async fn vfs_transfer(
        self: &Arc<Self>,
        req: VfsTransferRequest,
    ) -> Result<VfsTransferResponse, LanxError> {
        let source = self.vfs_target(&req.source_device).await?;
        let target = self.vfs_target(&req.target_device).await?;
        let source_path = normalize(&req.source_path)?;
        let target_path = normalize(&req.target_path)?;
        if !target.online() && !is_outbox(&target_path) {
            return Err(target.offline_error());
        }
        if !target_path[1..].contains('/')
            || target_path == OUTBOX
            || (is_virtual(&target_path) && !is_outbox(&target_path))
        {
            return Err(path_error(error_code::READ_ONLY, &target_path));
        }
        let outbox = is_outbox(&target_path);
        let dest = if outbox {
            outbox_path(&target_path)?
        } else {
            target_path.clone()
        };
        let target_stat = VfsStatRequest {
            device: String::new(),
            path: dest.clone(),
        };
        let stat = if outbox {
            self.outbox_call(target.id, target_stat, Server::stat, false)
                .await
        } else {
            self.vfs_call(
                &target,
                msg_type::VFS_STAT,
                target_stat,
                Server::stat,
                false,
            )
            .await
        };
        match stat {
            Ok(_) if !req.overwrite => {
                return Err(path_error(error_code::ALREADY_EXISTS, &target_path))
            }
            Ok(stat) if stat.entry.is_dir => {
                return Err(path_error(error_code::IS_A_DIRECTORY, &target_path))
            }
            Ok(_) => {}
            Err(err) if err.to_rpc_error().code == error_code::FILE_NOT_FOUND => {}
            Err(err) => return Err(err),
        }

        // Publish with one native rename after every chunk has arrived.
        let (parent, _) = dest.rsplit_once('/').expect("destination has parent");
        let staging = format!("{parent}/{TRANSFER_PREFIX}{}", TransferId::new_random());
        let mut staged = false;
        let result = async {
            let mut offset = 0;
            let mut hash = blake3::Hasher::new();
            let (cfg, _) = self.config_store.snapshot();
            let read_length = cfg.vfs.max_read_chunk_bytes as u32;
            let mut write_limit = read_length as usize;
            let source_selector = source.id.to_string();
            loop {
                let chunk = self
                    .vfs_read(VfsReadRequest {
                        device: source_selector.clone(),
                        path: source_path.clone(),
                        offset,
                        length: read_length,
                    })
                    .await?;
                if chunk.data.is_empty() && !chunk.eof {
                    return Err(LanxError::rpc(
                        error_code::TRANSFER_FAILED,
                        "VFS source returned no progress",
                    ));
                }
                let mut written = 0;
                loop {
                    let end = (written + write_limit).min(chunk.data.len());
                    let write = VfsWriteRequest {
                        device: String::new(),
                        path: staging.clone(),
                        offset: offset + written as u64,
                        data: chunk.data[written..end].to_vec(),
                        create: !staged,
                        truncate: !staged,
                    };
                    let response = if outbox {
                        self.outbox_call(target.id, write, Server::write, true)
                            .await
                    } else {
                        self.vfs_call(&target, msg_type::VFS_WRITE, write, Server::write, true)
                            .await
                    };
                    match response {
                        Ok(response) if response.bytes_written == (end - written) as u64 => {
                            staged = true;
                            written = end;
                        }
                        Ok(_) => {
                            return Err(LanxError::rpc(
                                error_code::TRANSFER_FAILED,
                                "VFS target returned a short write",
                            ))
                        }
                        Err(err) => {
                            let max_chunk = err
                                .to_rpc_error()
                                .details
                                .as_ref()
                                .and_then(|details| details["max_write_chunk_bytes"].as_u64())
                                .and_then(|limit| usize::try_from(limit).ok());
                            if let Some(limit) =
                                max_chunk.filter(|limit| *limit >= 4096 && *limit < write_limit)
                            {
                                write_limit = limit;
                                continue;
                            }
                            return Err(err);
                        }
                    }
                    if written == chunk.data.len() {
                        break;
                    }
                }
                hash.update(&chunk.data);
                offset += written as u64;
                if chunk.eof {
                    break;
                }
            }
            let publish = VfsRenameRequest {
                device: String::new(),
                from_path: staging.clone(),
                to_path: dest,
                overwrite: req.overwrite,
            };
            if outbox {
                self.outbox_call(target.id, publish, Server::rename, true)
                    .await?;
                if target.online() {
                    self.schedule_outbox(target.id);
                }
            } else {
                self.vfs_call(&target, msg_type::VFS_RENAME, publish, Server::rename, true)
                    .await?;
            }
            Ok(VfsTransferResponse {
                source_device: source.id,
                target_device: target.id,
                source_path,
                target_path: target_path.clone(),
                bytes_transferred: offset,
                blake3: hash.finalize().to_hex().to_string(),
            })
        }
        .await;
        if result.is_err() {
            let cleanup = VfsDeleteRequest {
                device: String::new(),
                path: staging,
                recursive: false,
                permanent: true,
            };
            let _ = if outbox {
                self.outbox_call(target.id, cleanup, Server::delete, true)
                    .await
            } else {
                self.vfs_call(&target, msg_type::VFS_DELETE, cleanup, Server::delete, true)
                    .await
            };
        }
        if !outbox {
            self.vfs.invalidate(target.id, &[&target_path]);
        }
        result
    }

    fn schedule_outbox(self: &Arc<Self>, id: NodeId) {
        let mut jobs = self.vfs.outbox_jobs.lock().expect("VFS outbox jobs lock");
        if let Some(job) = jobs.get(&id) {
            let _ = job.send(());
            return;
        }
        let (tx, mut rx) = watch::channel(());
        jobs.insert(id, tx);
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                // The VFS offers chunk writes without a close operation. Wait for a quiet
                // period before snapshotting pending files for delivery.
                if tokio::time::timeout(OUTBOX_IDLE, rx.changed())
                    .await
                    .is_ok()
                {
                    continue;
                }
                if let Err(err) = inner.flush_outbox(id).await {
                    tracing::debug!(peer = %id, error = %err, "VFS outbox remains queued");
                }
                let mut jobs = inner.vfs.outbox_jobs.lock().expect("VFS outbox jobs lock");
                if !rx.has_changed().unwrap_or_default() {
                    jobs.remove(&id);
                    break;
                }
            }
        });
    }

    async fn flush_outbox(self: &Arc<Self>, id: NodeId) -> Result<(), LanxError> {
        let selector = id.to_string();
        let target = self.vfs_target(&selector).await?;
        if !target.online() {
            return Ok(());
        }
        let dir = self.vfs.outbox_dir(id);
        let pending = {
            let dir = dir.clone();
            blocking(move || {
                if !dir.exists() {
                    return Ok(Vec::new());
                }
                ensure_outbox(&dir)?;
                let mut pending = Vec::new();
                for item in fs::read_dir(&dir)? {
                    let item = item?;
                    if item.file_type()?.is_file()
                        && item.file_name().to_str().is_some_and(|name| {
                            !name.starts_with(TRANSFER_PREFIX)
                                && crate::sanitize_rel_path(name).is_ok()
                        })
                    {
                        pending.push(item.path());
                    }
                }
                Ok(pending)
            })
            .await?
        };
        for file in pending {
            let snapshot = {
                let dir = dir.clone();
                let file = file.clone();
                let guard = Arc::clone(&self.vfs.outbox_mutations).lock_owned().await;
                let inner = Arc::clone(self);
                blocking(move || {
                    let _guard = guard;
                    ensure_outbox(&dir)?;
                    if !file
                        .symlink_metadata()
                        .is_ok_and(|metadata| metadata.is_file())
                    {
                        return Ok(None);
                    }
                    let temp = tempfile::tempdir_in(&inner.vfs.config_dir)?;
                    let path = temp.path().join(file.file_name().expect("outbox filename"));
                    fs::copy(&file, &path)?;
                    Ok(Some((temp, path)))
                })
                .await?
            };
            let Some((temp, path)) = snapshot else {
                continue;
            };
            let delivered = self
                .send_file_impl(SendFileRequest {
                    source_device: "self".into(),
                    source_path: path.to_string_lossy().into_owned(),
                    target_device: selector.clone(),
                    dest_subpath: None,
                    wait_for_completion: true,
                })
                .await;
            let guard = Arc::clone(&self.vfs.outbox_mutations).lock_owned().await;
            blocking(move || {
                let _temp = temp;
                let _guard = guard;
                let delivered = delivered?;
                if delivered.status == TransferStatus::Completed {
                    ensure_outbox(file.parent().expect("outbox file parent"))?;
                    if file
                        .symlink_metadata()
                        .is_ok_and(|metadata| metadata.is_file())
                        && same_file_contents(&file, &path)?
                    {
                        fs::remove_file(file)?;
                    }
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
}

fn same_file_contents(a: &Path, b: &Path) -> io::Result<bool> {
    use std::io::{BufRead, BufReader};
    let (mut a, mut b) = (
        BufReader::new(fs::File::open(a)?),
        BufReader::new(fs::File::open(b)?),
    );
    loop {
        let (left, right) = (a.fill_buf()?, b.fill_buf()?);
        let count = left.len().min(right.len());
        if count == 0 {
            return Ok(left.is_empty() && right.is_empty());
        }
        if left[..count] != right[..count] {
            return Ok(false);
        }
        a.consume(count);
        b.consume(count);
    }
}
