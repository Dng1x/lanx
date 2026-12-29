//! Concrete [`MeshTransport`] implementation (`NetManager`) orchestrating NIC filtering,
//! UDP auto-discovery, glare-free dialing, 2-RTT X25519+PSK Control TCP sessions,
//! one-time ticketed Bulk TCP streams, Fast-Path UDP with automatic TCP fallback,
//! and live configuration hot-reload / PSK re-keying.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use lanx_proto::rpc::CapsUpdatePayload;
use lanx_proto::{
    wire, BulkStream, CapabilitySet, Envelope, IncomingKvmFrame, KvmFrame, LanxConfig, LanxError,
    MeshEvent, MeshTransport, NetworkConfig, NodeId, PeerConnectionInfo, PlatformKind,
    TcpPreamble, TcpStreamRole, UdpHeader, UdpPktKind,
};

use crate::bulk::{accept_bulk_stream_tcp, open_bulk_stream_tcp, BulkTicketRegistry};
use crate::control::{
    next_internal_msg_id, run_control_reader, run_control_writer, run_session_heartbeat,
    PeerSession, CONTROL_CHANNEL_CAPACITY,
};
use crate::crypto::{
    derive_beacon_key, derive_cluster_psk, handshake_control_initiator,
    handshake_control_responder, open_discovery_packet, seal_discovery_packet,
    ControlHandshakeResult, FrameCipher, LocalHandshakeInfo, NodeIdentity,
};
#[cfg(target_os = "macos")]
use crate::discovery::set_darwin_voice_service_type;
use crate::discovery::{
    bind_multicast_discovery_listener, bind_per_nic_sender_socket, bind_primary_udp_socket,
    build_beacon_claims, is_preferred_session_direction, parse_static_peer_addr,
    plan_glare_free_dial, DialPlan, DialTracker, PeerCache, StaticPeerBackoff,
    STARTUP_BURST_OFFSETS_MS, STEADY_BEACON_INTERVAL,
};
use crate::fastpath::{
    FastPathPacketOutcome, FastPathRegistry, FastPathSession, FASTPATH_PROBE_INTERVAL_MS,
};
use crate::nic::{discover_local_nics, SelectedNic};

/// Handshake timeout applied to both inbound and outbound TCP connections.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Interval between periodic LAN NIC refreshes (`PROTOCOL.md §2.1`).
const NIC_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Startup configuration passed to [`NetManager::start`].
#[derive(Clone, Debug)]
pub struct NetManagerOptions {
    pub config: LanxConfig,
    pub data_dir: PathBuf,
    pub platform: PlatformKind,
    pub os_version: String,
    pub app_version: String,
    pub capabilities: CapabilitySet,
    /// When true, binds discovery & mesh strictly to `127.0.0.1` for automated loopback tests.
    pub loopback_only: bool,
    /// Optional isolated discovery group for loopback tests. Unix uses it as a multicast port.
    pub loopback_multicast_port: Option<u16>,
}

impl NetManagerOptions {
    pub fn from_config(config: LanxConfig, data_dir: PathBuf) -> Self {
        let caps = CapabilitySet::phase1_defaults(
            config.security.agent_exec_enabled,
            config.kvm.enabled,
        );
        Self {
            config,
            data_dir,
            platform: PlatformKind::current(),
            os_version: std::env::consts::OS.to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            capabilities: caps,
            loopback_only: false,
            loopback_multicast_port: None,
        }
    }
}

// Windows can accept loopback multicast socket options without delivering the datagrams.
// Use unicast fan-out for the in-process loopback harness and exercise the normal beacon
// codec, discovery receiver, and handshake on the peers' real ephemeral sockets.
#[cfg(windows)]
static LOOPBACK_DISCOVERY_PEERS: Mutex<Vec<(u16, u16)>> = Mutex::new(Vec::new());

#[cfg(windows)]
struct LoopbackDiscovery {
    group: u16,
    udp_port: u16,
}

#[cfg(windows)]
impl LoopbackDiscovery {
    fn register(group: u16, udp_port: u16) -> Self {
        LOOPBACK_DISCOVERY_PEERS
            .lock()
            .expect("loopback discovery lock")
            .push((group, udp_port));
        Self { group, udp_port }
    }

    fn peer_ports(&self) -> Vec<u16> {
        LOOPBACK_DISCOVERY_PEERS
            .lock()
            .expect("loopback discovery lock")
            .iter()
            .filter(|(group, port)| *group == self.group && *port != self.udp_port)
            .map(|(_, port)| *port)
            .collect()
    }
}

#[cfg(windows)]
impl Drop for LoopbackDiscovery {
    fn drop(&mut self) {
        LOOPBACK_DISCOVERY_PEERS
            .lock()
            .expect("loopback discovery lock")
            .retain(|peer| *peer != (self.group, self.udp_port));
    }
}

struct ActiveKeys {
    cluster_key: String,
    cluster_psk: [u8; 32],
    beacon_key: [u8; 32],
}

struct NetState {
    identity: NodeIdentity,
    instance_id: [u8; 16],
    started_at: Instant,
    loopback_only: bool,
    platform: PlatformKind,
    os_version: String,
    app_version: String,
    tcp_port: u16,
    udp_port: u16,
    mcast_port: Option<u16>,
    #[cfg(windows)]
    loopback_discovery: Option<LoopbackDiscovery>,

    device_name: RwLock<String>,
    network_config: RwLock<NetworkConfig>,
    disabled_peers: RwLock<HashSet<String>>,
    udp_fastpath_enabled: AtomicBool,
    keys: RwLock<ActiveKeys>,
    local_caps: Arc<RwLock<CapabilitySet>>,
    selected_nics: RwLock<Vec<SelectedNic>>,
    bound_addrs: RwLock<Vec<String>>,

    primary_udp: Arc<UdpSocket>,
    events_tx: broadcast::Sender<MeshEvent>,
    sessions: RwLock<HashMap<NodeId, Arc<PeerSession>>>,
    fastpath: FastPathRegistry,
    bulk_tickets: Arc<BulkTicketRegistry>,
    peer_cache: PeerCache,
    discovered_tcp_ports: Mutex<HashMap<NodeId, u16>>,
    dial_tracker: DialTracker,
    static_backoff: StaticPeerBackoff,

    beacon_seq: AtomicU64,
    next_conn_id: AtomicU64,
    discovery_notify: Notify,
    shutdown: CancellationToken,
}

impl NetState {
    fn is_peer_disabled(&self, peer_id: NodeId, device_name: Option<&str>) -> bool {
        let disabled = self.disabled_peers.read().expect("disabled peers lock");
        disabled.contains(&peer_id.to_string().to_ascii_lowercase())
            || device_name.is_some_and(|name| disabled.contains(&name.to_ascii_lowercase()))
    }

    fn mono_us(&self) -> u64 {
        self.started_at.elapsed().as_micros() as u64
    }

    fn cluster_psk(&self) -> [u8; 32] {
        self.keys.read().expect("keys lock").cluster_psk
    }

    fn beacon_key(&self) -> [u8; 32] {
        self.keys.read().expect("keys lock").beacon_key
    }

    fn local_handshake_info(&self, receiver_udp_slot: u32) -> LocalHandshakeInfo {
        LocalHandshakeInfo {
            device_name: self.device_name.read().expect("device_name lock").clone(),
            platform: self.platform.clone(),
            os_version: self.os_version.clone(),
            app_version: self.app_version.clone(),
            udp_port: self.udp_port,
            receiver_udp_slot,
            capabilities: self.local_caps.read().expect("caps lock").to_vec(),
        }
    }

    fn refresh_nics(&self) {
        if self.loopback_only {
            *self.bound_addrs.write().expect("addrs lock") =
                vec![format!("127.0.0.1:{}", self.tcp_port)];
            return;
        }
        let net_cfg = self.network_config.read().expect("net cfg lock").clone();
        let nics = discover_local_nics(&net_cfg);
        let addrs = if nics.is_empty() {
            vec![format!("127.0.0.1:{}", self.tcp_port)]
        } else {
            nics.iter()
                .map(|n| format!("{}:{}", n.adapter.ipv4, self.tcp_port))
                .collect()
        };
        *self.selected_nics.write().expect("nics lock") = nics;
        *self.bound_addrs.write().expect("addrs lock") = addrs;
    }

    fn is_self_addr(&self, addr: SocketAddr) -> bool {
        if addr.port() != self.tcp_port {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(v4) => {
                if v4.is_loopback() || v4.is_unspecified() {
                    return true;
                }
                self.selected_nics
                    .read()
                    .expect("nics lock")
                    .iter()
                    .any(|n| n.adapter.ipv4 == v4)
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        }
    }

    fn is_peer_connected(&self, peer: NodeId) -> bool {
        self.sessions
            .read()
            .expect("sessions lock")
            .contains_key(&peer)
    }

    fn is_addr_connected(&self, addr: SocketAddr) -> bool {
        self.sessions
            .read()
            .expect("sessions lock")
            .values()
            .any(|s| s.peer_listen_addr == addr)
    }

    fn lookup_session_by_id(&self, session_id: [u8; 16]) -> Option<(NodeId, [u8; 32])> {
        let guard = self.sessions.read().expect("sessions lock");
        guard
            .values()
            .find(|s| s.session_id == session_id)
            .map(|s| (s.peer_id, s.bulk_root))
    }

    fn cleanup_session(&self, peer_id: NodeId, conn_id: u64) {
        let removed = {
            let mut guard = self.sessions.write().expect("sessions lock");
            match guard.get(&peer_id) {
                Some(existing) if existing.conn_id == conn_id => guard.remove(&peer_id),
                _ => None,
            }
        };

        if let Some(session) = removed {
            self.fastpath.remove(session.fastpath.local_slot);
            session.close();
            let _ = self.events_tx.send(MeshEvent::PeerDisconnected(peer_id));
        }
    }
}

fn disabled_peer_keys(config: &LanxConfig) -> HashSet<String> {
    config
        .peers
        .iter()
        .filter(|(_, policy)| !policy.enabled)
        .map(|(key, _)| key.to_ascii_lowercase())
        .collect()
}

/// Concrete `MeshTransport` implementation for `lanx`.
pub struct NetManager {
    state: Arc<NetState>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl NetManager {
    /// Starts the LAN discovery, Control TCP, Bulk TCP, and Fast-Path UDP tasks.
    pub async fn start(opts: NetManagerOptions) -> Result<Self, LanxError> {
        opts.config.security.validate_runtime_key()?;
        let identity =
            NodeIdentity::load_or_generate(&opts.data_dir, &opts.config.node.identity_file)?;

        let cluster_key = opts.config.security.cluster_key.clone();
        let psk_key_copy = cluster_key.clone();
        let cluster_psk = tokio::task::spawn_blocking(move || derive_cluster_psk(&psk_key_copy))
            .await
            .map_err(|e| LanxError::Other(format!("PSK derivation task failed: {e}")))??;
        let beacon_key = derive_beacon_key(&cluster_psk);

        let nics = if opts.loopback_only {
            Vec::new()
        } else {
            discover_local_nics(&opts.config.network)
        };

        // Bind TCP listener and primary UDP socket, matching ports when `listen_port == 0`.
        let (tcp_listener, primary_udp, tcp_port, udp_port) = bind_mesh_sockets(
            opts.loopback_only,
            opts.config.network.listen_port,
            &nics,
        )
        .await?;

        let mcast_port = if opts.loopback_only {
            opts.loopback_multicast_port
        } else if opts.config.network.listen_port != 0 {
            Some(opts.config.network.listen_port)
        } else {
            Some(wire::DEFAULT_MESH_PORT)
        };

        let mcast_listener = mcast_port
            .filter(|port| {
                if opts.loopback_only {
                    !cfg!(windows)
                } else {
                    udp_port != *port
                }
            })
            .and_then(|port| bind_multicast_discovery_listener(opts.loopback_only, port, &nics));
        #[cfg(windows)]
        let loopback_discovery = opts
            .loopback_multicast_port
            .filter(|_| opts.loopback_only)
            .map(|group| LoopbackDiscovery::register(group, udp_port));

        let bound_addrs = if opts.loopback_only || nics.is_empty() {
            vec![format!("127.0.0.1:{tcp_port}")]
        } else {
            nics.iter()
                .map(|n| format!("{}:{tcp_port}", n.adapter.ipv4))
                .collect()
        };

        let mut instance_id = [0u8; 16];
        OsRng.fill_bytes(&mut instance_id);

        let (events_tx, _) = broadcast::channel(1024);
        let peer_cache = PeerCache::load(&opts.data_dir);

        let state = Arc::new(NetState {
            identity,
            instance_id,
            started_at: Instant::now(),
            loopback_only: opts.loopback_only,
            platform: opts.platform,
            os_version: opts.os_version,
            app_version: opts.app_version,
            tcp_port,
            udp_port,
            mcast_port,
            #[cfg(windows)]
            loopback_discovery,
            device_name: RwLock::new(opts.config.node.device_name.clone()),
            network_config: RwLock::new(opts.config.network.clone()),
            disabled_peers: RwLock::new(disabled_peer_keys(&opts.config)),
            udp_fastpath_enabled: AtomicBool::new(opts.config.kvm.udp_fastpath),
            keys: RwLock::new(ActiveKeys {
                cluster_key,
                cluster_psk,
                beacon_key,
            }),
            local_caps: Arc::new(RwLock::new(opts.capabilities)),
            selected_nics: RwLock::new(nics),
            bound_addrs: RwLock::new(bound_addrs),
            primary_udp,
            events_tx,
            sessions: RwLock::new(HashMap::new()),
            fastpath: FastPathRegistry::new(),
            bulk_tickets: BulkTicketRegistry::new(),
            peer_cache,
            discovered_tcp_ports: Mutex::new(HashMap::new()),
            dial_tracker: DialTracker::new(),
            static_backoff: StaticPeerBackoff::new(),
            beacon_seq: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            discovery_notify: Notify::new(),
            shutdown: CancellationToken::new(),
        });

        let mut handles = Vec::new();

        // 1. TCP listener loop (Control + Bulk demux).
        {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                run_tcp_accept_loop(st, tcp_listener).await;
            }));
        }

        // 2. Primary UDP receiver loop (Discovery + Fast-Path KVM/Probes).
        {
            let st = Arc::clone(&state);
            let sock = Arc::clone(&state.primary_udp);
            handles.push(tokio::spawn(async move {
                run_udp_recv_loop(st, sock, true).await;
            }));
        }

        // 3. Optional shared multicast discovery listener loop.
        if let Some(mcast_sock) = mcast_listener {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                run_udp_recv_loop(st, mcast_sock, false).await;
            }));
        }

        // 4. Discovery beacon broadcaster, NIC refresher & static/cached peer prober.
        {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                run_discovery_loop(st).await;
            }));
        }

        // 5. Fast-Path UDP periodic reachability prober.
        {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                run_fastpath_probe_loop(st).await;
            }));
        }

        Ok(Self {
            state,
            tasks: Mutex::new(handles),
        })
    }

    /// Gracefully shuts down listeners, background tasks, and all active peer sessions.
    pub async fn shutdown(&self) {
        self.state.shutdown.cancel();
        self.state.bulk_tickets.clear();

        let active_sessions: Vec<Arc<PeerSession>> = {
            let mut guard = self.state.sessions.write().expect("sessions lock");
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in active_sessions {
            self.state.fastpath.remove(session.fastpath.local_slot);
            session.close();
        }

        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.tasks.lock().expect("tasks lock");
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for NetManager {
    fn drop(&mut self) {
        self.state.shutdown.cancel();
        self.state.bulk_tickets.clear();
        let active_sessions: Vec<Arc<PeerSession>> = {
            let mut guard = self.state.sessions.write().expect("sessions lock");
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in active_sessions {
            self.state.fastpath.remove(session.fastpath.local_slot);
            session.close();
        }
    }
}

#[async_trait]
impl MeshTransport for NetManager {
    fn local_node_id(&self) -> NodeId {
        self.state.identity.node_id()
    }

    fn local_capabilities(&self) -> CapabilitySet {
        self.state.local_caps.read().expect("caps lock").clone()
    }

    fn local_addrs(&self) -> Vec<String> {
        self.state.bound_addrs.read().expect("addrs lock").clone()
    }

    async fn connected_peers(&self) -> Vec<PeerConnectionInfo> {
        let guard = self.state.sessions.read().expect("sessions lock");
        guard.values().map(|s| s.connection_info()).collect()
    }

    async fn peer_info(&self, peer: NodeId) -> Option<PeerConnectionInfo> {
        let guard = self.state.sessions.read().expect("sessions lock");
        guard.get(&peer).map(|s| s.connection_info())
    }

    async fn send_control(&self, peer: NodeId, envelope: Envelope) -> Result<(), LanxError> {
        let session = {
            self.state
                .sessions
                .read()
                .expect("sessions lock")
                .get(&peer)
                .cloned()
        };
        let Some(session) = session else {
            return Err(LanxError::Disconnected(format!("peer {peer} not connected")));
        };
        session.send_envelope(envelope).await
    }

    async fn send_audio_frame(
        &self,
        peer: NodeId,
        frame: &lanx_proto::AudioFrame,
    ) -> Result<(), LanxError> {
        let session = self
            .state
            .sessions
            .read()
            .expect("sessions lock")
            .get(&peer)
            .cloned();
        // The handshake supplies the UDP address before the first probe completes.
        // Never queue audio on the reliable control stream.
        if let Some(session) = session {
            session
                .fastpath
                .send_audio_frame(&self.state.primary_udp, frame)
                .await?;
        }
        Ok(())
    }

    async fn send_kvm(
        &self,
        peer: NodeId,
        frame: KvmFrame,
        prefer_udp: bool,
    ) -> Result<(), LanxError> {
        let session = {
            self.state
                .sessions
                .read()
                .expect("sessions lock")
                .get(&peer)
                .cloned()
        };
        let Some(session) = session else {
            return Err(LanxError::Disconnected(format!("peer {peer} not connected")));
        };

        if prefer_udp
            && self.state.udp_fastpath_enabled.load(Ordering::Acquire)
            && session.fastpath.is_active()
        {
            if session
                .fastpath
                .send_kvm_frame(&self.state.primary_udp, &frame)
                .await
                .is_ok()
            {
                return Ok(());
            }
        }

        // Seamless automatic fallback to `Role::Control` TCP (`FLAG_KVM_BIN`).
        let env = Envelope::kvm_bin(next_internal_msg_id(), frame.encode());
        session.send_envelope(env).await
    }

    async fn register_bulk_ticket(
        &self,
        peer: NodeId,
        ticket: [u8; 32],
        timeout: Duration,
    ) -> Result<oneshot::Receiver<Box<dyn BulkStream>>, LanxError> {
        if !self.state.is_peer_connected(peer) {
            return Err(LanxError::Disconnected(format!("peer {peer} not connected")));
        }
        Ok(self
            .state
            .bulk_tickets
            .register(peer, ticket, timeout, self.state.shutdown.clone()))
    }

    async fn open_bulk_stream(
        &self,
        peer: NodeId,
        ticket: [u8; 32],
    ) -> Result<Box<dyn BulkStream>, LanxError> {
        let (peer_addr, session_id, bulk_root) = {
            let guard = self.state.sessions.read().expect("sessions lock");
            let session = guard
                .get(&peer)
                .ok_or_else(|| LanxError::Disconnected(format!("peer {peer} not connected")))?;
            (
                session.peer_listen_addr,
                session.session_id,
                session.bulk_root,
            )
        };

        open_bulk_stream_tcp(peer_addr, session_id, bulk_root, ticket).await
    }

    async fn update_local_capabilities(&self, caps: CapabilitySet) -> Result<(), LanxError> {
        *self.state.local_caps.write().expect("caps lock") = caps.clone();

        let payload = CapsUpdatePayload {
            capabilities: caps.to_vec(),
        };
        let sessions: Vec<Arc<PeerSession>> = {
            self.state
                .sessions
                .read()
                .expect("sessions lock")
                .values()
                .cloned()
                .collect()
        };

        for session in sessions {
            let info = session.recompute_caps(&caps, None);
            let _ = self.state.events_tx.send(MeshEvent::PeerUpdated(info));
            if let Ok(env) = Envelope::notify(
                wire::msg_type::SYS_CAPS_UPDATE,
                next_internal_msg_id(),
                &payload,
            ) {
                let _ = session.send_envelope(env).await;
            }
        }

        Ok(())
    }

    async fn apply_network_config(&self, config: &LanxConfig) -> Result<(), LanxError> {
        config.security.validate_runtime_key()?;
        let key_changed = {
            let guard = self.state.keys.read().expect("keys lock");
            guard.cluster_key != config.security.cluster_key
        };

        if key_changed {
            let new_key = config.security.cluster_key.clone();
            let key_copy = new_key.clone();
            let new_psk = tokio::task::spawn_blocking(move || derive_cluster_psk(&key_copy))
                .await
                .map_err(|e| LanxError::Other(format!("PSK re-key task failed: {e}")))??;
            let new_beacon = derive_beacon_key(&new_psk);

            {
                let mut guard = self.state.keys.write().expect("keys lock");
                guard.cluster_key = new_key;
                guard.cluster_psk = new_psk;
                guard.beacon_key = new_beacon;
            }

            // Close existing sessions cleanly so peers re-authenticate under the new cluster_psk.
            let old_sessions: Vec<Arc<PeerSession>> = {
                let mut guard = self.state.sessions.write().expect("sessions lock");
                guard.drain().map(|(_, s)| s).collect()
            };
            for session in old_sessions {
                self.state.fastpath.remove(session.fastpath.local_slot);
                session.close();
                let _ = self
                    .state
                    .events_tx
                    .send(MeshEvent::PeerDisconnected(session.peer_id));
            }
        }

        *self.state.device_name.write().expect("device_name lock") =
            config.node.device_name.clone();
        *self.state.network_config.write().expect("net cfg lock") = config.network.clone();
        {
            let mut sessions = self.state.sessions.write().expect("sessions lock");
            *self
                .state
                .disabled_peers
                .write()
                .expect("disabled peers lock") = disabled_peer_keys(config);
            sessions.retain(|&id, session| {
                if !self
                    .state
                    .is_peer_disabled(id, Some(&session.device_name()))
                {
                    return true;
                }
                self.state.fastpath.remove(session.fastpath.local_slot);
                session.close();
                let _ = self.state.events_tx.send(MeshEvent::PeerDisconnected(id));
                false
            });
        }
        self.state
            .udp_fastpath_enabled
            .store(config.kvm.udp_fastpath, Ordering::Release);
        self.state.refresh_nics();
        self.state.static_backoff.reset_all();
        self.state.discovery_notify.notify_one();
        Ok(())
    }

    fn subscribe_events(&self) -> broadcast::Receiver<MeshEvent> {
        self.state.events_tx.subscribe()
    }
}

// ---------------------------------------------------------------------------
// Socket Binding Helpers
// ---------------------------------------------------------------------------

async fn bind_mesh_sockets(
    loopback_only: bool,
    listen_port: u16,
    nics: &[SelectedNic],
) -> Result<(TcpListener, Arc<UdpSocket>, u16, u16), LanxError> {
    let bind_ip = if loopback_only {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    };

    if listen_port == 0 {
        // Attempt up to 8 times to obtain matching ephemeral TCP and UDP ports so
        // `PeerHandshakePayload.udp_port` doubles cleanly as the peer's listening TCP port.
        let mut last_tcp = None;
        for _ in 0..8 {
            let tcp = TcpListener::bind(SocketAddr::from((bind_ip, 0))).await?;
            let tcp_port = tcp.local_addr()?.port();
            if let Ok((udp, udp_port)) = bind_primary_udp_socket(loopback_only, tcp_port, nics) {
                if udp_port == tcp_port {
                    return Ok((tcp, udp, tcp_port, udp_port));
                }
            }
            last_tcp = Some(tcp);
        }
        let tcp = match last_tcp {
            Some(l) => l,
            None => TcpListener::bind(SocketAddr::from((bind_ip, 0))).await?,
        };
        let tcp_port = tcp.local_addr()?.port();
        let (udp, udp_port) = bind_primary_udp_socket(loopback_only, tcp_port, nics)?;
        return Ok((tcp, udp, tcp_port, udp_port));
    }

    let tcp = TcpListener::bind(SocketAddr::from((bind_ip, listen_port))).await?;
    let tcp_port = tcp.local_addr()?.port();
    let (udp, udp_port) = bind_primary_udp_socket(loopback_only, tcp_port, nics)?;
    Ok((tcp, udp, tcp_port, udp_port))
}

// ---------------------------------------------------------------------------
// TCP Listener, Inbound & Outbound Handshake, Session Activation
// ---------------------------------------------------------------------------

async fn run_tcp_accept_loop(state: Arc<NetState>, listener: TcpListener) {
    let shutdown = state.shutdown.clone();
    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => res,
        };

        let (stream, remote_addr) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                debug!(error = %e, "TCP accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let st = Arc::clone(&state);
        tokio::spawn(async move {
            handle_inbound_tcp(st, stream, remote_addr).await;
        });
    }
}

async fn handle_inbound_tcp(state: Arc<NetState>, mut stream: TcpStream, remote_addr: SocketAddr) {
    let mut preamble_buf = [0u8; TcpPreamble::LEN];
    let read_res =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut preamble_buf)).await;
    let Ok(Ok(_)) = read_res else {
        return;
    };
    let Ok(preamble) = TcpPreamble::decode(&preamble_buf) else {
        return;
    };
    if preamble.wire_version != wire::WIRE_VERSION_1 {
        return;
    }

    match preamble.stream_role {
        TcpStreamRole::Control => {
            let _ = stream.set_nodelay(true);
            #[cfg(target_os = "macos")]
            set_darwin_voice_service_type(&stream);
            let local_slot = state.fastpath.allocate_slot();
            let local_info = state.local_handshake_info(local_slot);
            let cluster_psk = state.cluster_psk();

            let hs_res = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                handshake_control_responder(
                    &mut stream,
                    preamble_buf,
                    &cluster_psk,
                    &state.identity,
                    &local_info,
                ),
            )
            .await;

            match hs_res {
                Ok(Ok(hs)) => {
                    let listen_port = state
                        .discovered_tcp_ports
                        .lock()
                        .expect("tcp ports lock")
                        .get(&hs.peer_payload.node_id)
                        .copied()
                        .filter(|&p| p != 0)
                        .or_else(|| (hs.peer_payload.udp_port != 0).then_some(hs.peer_payload.udp_port))
                        .unwrap_or(wire::DEFAULT_MESH_PORT);
                    let peer_listen_addr = SocketAddr::new(remote_addr.ip(), listen_port);
                    activate_session(state, stream, hs, local_slot, remote_addr.ip(), peer_listen_addr);
                }
                Ok(Err(e)) => {
                    // Wrong cluster_key or invalid signature: silently drop socket.
                    trace!(%remote_addr, error = %e, "inbound control handshake rejected");
                }
                Err(_) => {
                    trace!(%remote_addr, "inbound control handshake timed out");
                }
            }
        }
        TcpStreamRole::Bulk => {
            let st_lookup = Arc::clone(&state);
            let res = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                accept_bulk_stream_tcp(
                    stream,
                    move |sid| st_lookup.lookup_session_by_id(sid),
                    &state.bulk_tickets,
                ),
            )
            .await;
            if let Ok(Err(e)) = res {
                debug!(%remote_addr, error = %e, "inbound bulk attach rejected");
            }
        }
    }
}

async fn dial_control_peer(
    state: Arc<NetState>,
    expected_peer: Option<NodeId>,
    target_addr: SocketAddr,
) {
    if state.shutdown.is_cancelled() || state.is_self_addr(target_addr) {
        return;
    }
    if let Some(pid) = expected_peer {
        if state.is_peer_connected(pid) || state.is_peer_disabled(pid, None) {
            state.dial_tracker.release(pid);
            return;
        }
    } else if state.is_addr_connected(target_addr) {
        return;
    }

    let connect_res = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(target_addr),
    )
    .await;
    let Ok(Ok(mut stream)) = connect_res else {
        if let Some(pid) = expected_peer {
            state.dial_tracker.release(pid);
        }
        return;
    };
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "macos")]
    set_darwin_voice_service_type(&stream);

    let local_slot = state.fastpath.allocate_slot();
    let local_info = state.local_handshake_info(local_slot);
    let cluster_psk = state.cluster_psk();

    let hs_res = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake_control_initiator(&mut stream, &cluster_psk, &state.identity, &local_info),
    )
    .await;

    match hs_res {
        Ok(Ok(hs)) => {
            if let Some(pid) = expected_peer {
                state.dial_tracker.release(pid);
            }
            if state.is_peer_disabled(hs.peer_payload.node_id, Some(&hs.peer_payload.device_name)) {
                return;
            }
            state.static_backoff.reset(target_addr);
            activate_session(
                state,
                stream,
                hs,
                local_slot,
                target_addr.ip(),
                target_addr,
            );
        }
        Ok(Err(e)) => {
            if let Some(pid) = expected_peer {
                state.dial_tracker.release(pid);
            }
            trace!(%target_addr, error = %e, "outbound control handshake rejected");
        }
        Err(_) => {
            if let Some(pid) = expected_peer {
                state.dial_tracker.release(pid);
            }
            trace!(%target_addr, "outbound control handshake timed out");
        }
    }
}

fn activate_session(
    state: Arc<NetState>,
    stream: TcpStream,
    hs: ControlHandshakeResult,
    local_slot: u32,
    peer_ip: IpAddr,
    peer_listen_addr: SocketAddr,
) {
    if state.shutdown.is_cancelled() {
        return;
    }

    let peer_id = hs.peer_payload.node_id;
    let local_id = state.identity.node_id();
    let is_preferred = is_preferred_session_direction(local_id, peer_id, hs.is_initiator);
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);

    let peer_udp_addr = SocketAddr::new(peer_ip, hs.peer_payload.udp_port);
    let fastpath_session = Arc::new(FastPathSession::new(
        peer_id,
        local_slot,
        hs.peer_payload.receiver_udp_slot,
        peer_udp_addr,
        hs.keys.udp_send,
        hs.keys.udp_recv,
    ));

    let (tx, rx) = mpsc::channel(CONTROL_CHANNEL_CAPACITY);
    let session_cancel = state.shutdown.child_token();
    let local_caps_snapshot = state.local_caps.read().expect("caps lock").clone();

    let session = Arc::new(PeerSession::new(
        conn_id,
        &hs.peer_payload,
        hs.keys.session_id,
        hs.is_initiator,
        is_preferred,
        peer_listen_addr,
        hs.keys.bulk_root,
        Arc::clone(&fastpath_session),
        &local_caps_snapshot,
        tx,
        session_cancel.clone(),
        state.mono_us(),
    ));

    // Deterministic simultaneous-connection deduplication (`PROTOCOL.md §2.3`).
    let old_to_close = {
        let mut guard = state.sessions.write().expect("sessions lock");
        // Hold the session lock across the policy check and insertion so a
        // concurrent config reload cannot miss this connection.
        if state.is_peer_disabled(peer_id, Some(&hs.peer_payload.device_name)) {
            return;
        }
        if let Some(existing) = guard.get(&peer_id) {
            if existing.is_preferred && !session.is_preferred {
                // Keep the canonical existing session; drop this redundant connection quietly.
                session.close();
                return;
            }
        }
        let old = guard.insert(peer_id, Arc::clone(&session));
        state.fastpath.insert(Arc::clone(&fastpath_session));
        let info = session.connection_info();
        let _ = state.events_tx.send(if old.is_some() {
            MeshEvent::PeerUpdated(info)
        } else {
            MeshEvent::PeerConnected(info)
        });
        old
    };

    if let Some(old) = old_to_close {
        state.fastpath.remove(old.fastpath.local_slot);
        // Allow any already-buffered frames on the superseded connection a brief drain window
        // before cancelling its reader/writer tasks.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            old.close();
        });
    }

    state
        .peer_cache
        .record_peer(peer_id, peer_listen_addr, &session.device_name());

    let (read_half, write_half) = stream.into_split();
    let send_cipher = FrameCipher::new(&hs.keys.ctrl_send, wire::MAX_CONTROL_FRAME_LEN);
    let recv_cipher = FrameCipher::new(&hs.keys.ctrl_recv, wire::MAX_CONTROL_FRAME_LEN);

    // Spawn writer task.
    {
        let cancel = session_cancel.clone();
        tokio::spawn(async move {
            run_control_writer(write_half, send_cipher, rx, cancel).await;
        });
    }

    // Spawn reader task with race-free cleanup on exit.
    {
        let st = Arc::clone(&state);
        let sess = Arc::clone(&session);
        let local_caps = Arc::clone(&state.local_caps);
        let events_tx = state.events_tx.clone();
        tokio::spawn(async move {
            let st_mono = Arc::clone(&st);
            run_control_reader(read_half, recv_cipher, sess, local_caps, events_tx, move || {
                st_mono.mono_us()
            })
            .await;
            st.cleanup_session(peer_id, conn_id);
        });
    }

    // Spawn heartbeat RTT task.
    {
        let st = Arc::clone(&state);
        let sess = Arc::clone(&session);
        tokio::spawn(async move {
            run_session_heartbeat(sess, move || st.mono_us()).await;
        });
    }

    // Trigger an immediate Fast-Path UDP probe so UDP activates within milliseconds.
    if state.udp_fastpath_enabled.load(Ordering::Acquire) {
        let st = Arc::clone(&state);
        let fp = Arc::clone(&fastpath_session);
        let cancel = session_cancel;
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
            let _ = fp.send_probe(&st.primary_udp, st.mono_us()).await;
        });
    }
}

// ---------------------------------------------------------------------------
// UDP Receiver Loop (Discovery + Fast-Path Demux)
// ---------------------------------------------------------------------------

async fn run_udp_recv_loop(state: Arc<NetState>, socket: Arc<UdpSocket>, handle_fastpath: bool) {
    let shutdown = state.shutdown.clone();
    let mut buf = vec![0u8; 65_536];

    loop {
        let recv_res = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = socket.recv_from(&mut buf) => res,
        };

        let (len, src_addr) = match recv_res {
            Ok(pair) => pair,
            Err(e) => {
                // On Windows, ICMP Port Unreachable can surface as ConnectionReset on UDP sockets.
                if e.kind() == std::io::ErrorKind::ConnectionReset {
                    continue;
                }
                trace!(error = %e, "UDP recv error");
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
        };

        let pkt = &buf[..len];
        let Ok(header) = UdpHeader::decode(pkt) else {
            continue;
        };

        match header.kind {
            UdpPktKind::DiscoveryBeacon | UdpPktKind::DiscoveryAck => {
                handle_discovery_datagram(&state, pkt, src_addr).await;
            }
            UdpPktKind::FastPathAudio
            | UdpPktKind::FastPathKvm
            | UdpPktKind::FastPathProbe
            | UdpPktKind::FastPathProbeAck => {
                if handle_fastpath {
                    handle_fastpath_datagram(&state, pkt, src_addr).await;
                }
            }
        }
    }
}

async fn handle_discovery_datagram(state: &Arc<NetState>, datagram: &[u8], src_addr: SocketAddr) {
    let beacon_key = state.beacon_key();
    let Ok((kind, claims)) = open_discovery_packet(&beacon_key, datagram) else {
        // Silent rejection for wrong cluster_key or corrupted datagrams.
        return;
    };

    if claims.node_id == state.identity.node_id()
        || state.is_peer_disabled(claims.node_id, Some(&claims.device_name))
    {
        return;
    }
    if !claims.wire_versions.contains(&wire::WIRE_VERSION_1) || claims.tcp_port == 0 {
        return;
    }

    {
        state
            .discovered_tcp_ports
            .lock()
            .expect("tcp ports lock")
            .insert(claims.node_id, claims.tcp_port);
    }

    // Immediately reply unicast DiscoveryAck to DiscoveryBeacon sender (`PROTOCOL.md §2.3`).
    if kind == UdpPktKind::DiscoveryBeacon {
        let ack_claims = make_local_beacon_claims(state);
        if let Ok(ack_pkt) =
            seal_discovery_packet(&beacon_key, UdpPktKind::DiscoveryAck, &ack_claims)
        {
            let _ = state.primary_udp.send_to(&ack_pkt, src_addr).await;
        }
    }

    if state.is_peer_connected(claims.node_id) {
        return;
    }

    if !state.dial_tracker.try_claim(claims.node_id) {
        return;
    }

    let peer_tcp_addr = SocketAddr::new(src_addr.ip(), claims.tcp_port);
    let st = Arc::clone(state);
    let peer_id = claims.node_id;
    let plan = plan_glare_free_dial(state.identity.node_id(), peer_id);

    tokio::spawn(async move {
        if let DialPlan::Delayed(delay) = plan {
            tokio::select! {
                _ = st.shutdown.cancelled() => {
                    st.dial_tracker.release(peer_id);
                    return;
                }
                _ = tokio::time::sleep(delay) => {}
            }
            if st.is_peer_connected(peer_id) {
                st.dial_tracker.release(peer_id);
                return;
            }
        }
        dial_control_peer(st, Some(peer_id), peer_tcp_addr).await;
    });
}

async fn handle_fastpath_datagram(state: &Arc<NetState>, datagram: &[u8], src_addr: SocketAddr) {
    let now_us = state.mono_us();
    let Some(outcome) = state.fastpath.handle_datagram(datagram, src_addr, now_us) else {
        return;
    };

    match outcome {
        FastPathPacketOutcome::Audio { peer_id, frame } => {
            // Broadcast send is synchronous and non-blocking. Reserve half of
            // the ring for control and input when a subscriber falls behind.
            if state.events_tx.len() < 512 {
                let _ =
                    state
                        .events_tx
                        .send(MeshEvent::AudioFrame(lanx_proto::IncomingAudioFrame {
                            from: peer_id,
                            frame,
                            received_mono_us: now_us,
                        }));
            }
        }
        FastPathPacketOutcome::KvmFrames { peer_id, frames } => {
            for frame in frames {
                let _ = state.events_tx.send(MeshEvent::KvmFrame(IncomingKvmFrame {
                    from: peer_id,
                    frame,
                    via_udp: true,
                    received_mono_us: now_us,
                }));
            }
        }
        FastPathPacketOutcome::ProbeReceived {
            session,
            src_addr,
            payload,
        } => {
            let _ = session
                .send_probe_ack(&state.primary_udp, src_addr, &payload)
                .await;
        }
        FastPathPacketOutcome::ProbeAcked {
            peer_id,
            became_active,
        } => {
            if became_active {
                let info = {
                    state
                        .sessions
                        .read()
                        .expect("sessions lock")
                        .get(&peer_id)
                        .map(|s| s.connection_info())
                };
                if let Some(info) = info {
                    let _ = state.events_tx.send(MeshEvent::PeerUpdated(info));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Discovery Broadcaster, Static/Cached Peer Prober & Fast-Path Probe Loops
// ---------------------------------------------------------------------------

fn make_local_beacon_claims(state: &NetState) -> lanx_proto::BeaconClaims {
    let seq = state.beacon_seq.fetch_add(1, Ordering::Relaxed);
    let device_name = state.device_name.read().expect("device_name lock").clone();
    let caps = state.local_caps.read().expect("caps lock").clone();
    build_beacon_claims(
        state.identity.node_id(),
        state.instance_id,
        seq,
        state.tcp_port,
        &device_name,
        &state.platform,
        &caps,
    )
}

async fn send_discovery_round(state: &Arc<NetState>) {
    let beacon_key = state.beacon_key();
    let claims = make_local_beacon_claims(state);
    let Ok(pkt) = seal_discovery_packet(&beacon_key, UdpPktKind::DiscoveryBeacon, &claims) else {
        return;
    };

    if let Some(port) = state.mcast_port {
        let mcast_target = SocketAddr::from((wire::DISCOVERY_MULTICAST_V4, port));

        if state.loopback_only {
            #[cfg(windows)]
            if let Some(discovery) = &state.loopback_discovery {
                for peer_port in discovery.peer_ports() {
                    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, peer_port));
                    let _ = state.primary_udp.send_to(&pkt, addr).await;
                }
            }
            #[cfg(not(windows))]
            let _ = state.primary_udp.send_to(&pkt, mcast_target).await;
        } else {
            let nics = state.selected_nics.read().expect("nics lock").clone();
            if nics.is_empty() {
                let _ = state.primary_udp.send_to(&pkt, mcast_target).await;
            } else {
                for nic in &nics {
                    let bcast_target = SocketAddr::from((nic.broadcast, port));
                    if let Some(sender) = bind_per_nic_sender_socket(nic.adapter.ipv4) {
                        let _ = sender.send_to(&pkt, bcast_target).await;
                        let _ = sender.send_to(&pkt, mcast_target).await;
                    } else {
                        let _ = state.primary_udp.send_to(&pkt, bcast_target).await;
                        let _ = state.primary_udp.send_to(&pkt, mcast_target).await;
                    }
                }
            }
        }
    }

    // Probe static_peers (unicast beacon + direct TCP dial with backoff).
    let static_peers: Vec<SocketAddr> = {
        state
            .network_config
            .read()
            .expect("net cfg lock")
            .static_peers
            .iter()
            .filter_map(|s| parse_static_peer_addr(s))
            .collect()
    };

    for addr in static_peers {
        if state.is_self_addr(addr) || state.is_addr_connected(addr) {
            continue;
        }
        let _ = state.primary_udp.send_to(&pkt, addr).await;
        if state.static_backoff.should_probe(addr) {
            state.static_backoff.record_attempt(addr);
            let st = Arc::clone(state);
            tokio::spawn(async move {
                // Give UDP DiscoveryBeacon/DiscoveryAck a short window to establish glare-free
                // NodeId dial ordering first; fall back to direct TCP dial if UDP is filtered.
                tokio::select! {
                    _ = st.shutdown.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(120)) => {}
                }
                if !st.is_addr_connected(addr) {
                    dial_control_peer(st, None, addr).await;
                }
            });
        }
    }

    // Probe cached peers from `peers_cache.json` respecting glare-free NodeId ordering.
    for (peer_id, addr) in state.peer_cache.cached_addrs() {
        if peer_id == state.identity.node_id()
            || state.is_self_addr(addr)
            || state.is_peer_connected(peer_id)
            || state.is_peer_disabled(peer_id, None)
        {
            continue;
        }
        let _ = state.primary_udp.send_to(&pkt, addr).await;
        if state.static_backoff.should_probe(addr) {
            state.static_backoff.record_attempt(addr);
            let st = Arc::clone(state);
            let plan = plan_glare_free_dial(state.identity.node_id(), peer_id);
            tokio::spawn(async move {
                let wait = match plan {
                    DialPlan::Immediate => Duration::from_millis(120),
                    DialPlan::Delayed(d) => d,
                };
                tokio::select! {
                    _ = st.shutdown.cancelled() => return,
                    _ = tokio::time::sleep(wait) => {}
                }
                if !st.is_peer_connected(peer_id) {
                    dial_control_peer(st, Some(peer_id), addr).await;
                }
            });
        }
    }
}

async fn run_discovery_loop(state: Arc<NetState>) {
    let shutdown = state.shutdown.clone();
    let mut last_nic_refresh = Instant::now();

    loop {
        // Run startup/hot-reload burst: 0ms, 250ms, 750ms, 2000ms.
        let mut prev_ms = 0u64;
        let mut interrupted_by_reload = false;

        for &offset_ms in STARTUP_BURST_OFFSETS_MS {
            let wait = offset_ms.saturating_sub(prev_ms);
            prev_ms = offset_ms;
            if wait > 0 {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = state.discovery_notify.notified() => {
                        interrupted_by_reload = true;
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(wait)) => {}
                }
            }
            if shutdown.is_cancelled() {
                return;
            }
            send_discovery_round(&state).await;
        }

        if interrupted_by_reload {
            continue;
        }

        // Steady-state 5s beacon cadence (with 10s NIC refresh) until reload or shutdown.
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = state.discovery_notify.notified() => {
                    // Restart burst immediately on config hot-reload / re-key.
                    break;
                }
                _ = tokio::time::sleep(STEADY_BEACON_INTERVAL) => {
                    if !state.loopback_only && last_nic_refresh.elapsed() >= NIC_REFRESH_INTERVAL {
                        state.refresh_nics();
                        last_nic_refresh = Instant::now();
                    }
                    send_discovery_round(&state).await;
                }
            }
        }
    }
}

async fn run_fastpath_probe_loop(state: Arc<NetState>) {
    let shutdown = state.shutdown.clone();
    let mut interval = tokio::time::interval(Duration::from_millis(FASTPATH_PROBE_INTERVAL_MS));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                if !state.udp_fastpath_enabled.load(Ordering::Acquire) {
                    continue;
                }
                let sessions: Vec<Arc<PeerSession>> = {
                    state
                        .sessions
                        .read()
                        .expect("sessions lock")
                        .values()
                        .cloned()
                        .collect()
                };
                let now_us = state.mono_us();
                for session in sessions {
                    if let Ok(Some(false)) = session
                        .fastpath
                        .send_probe(&state.primary_udp, now_us)
                        .await
                    {
                        let _ = state
                            .events_tx
                            .send(MeshEvent::PeerUpdated(session.connection_info()));
                    }
                }
            }
        }
    }
}
