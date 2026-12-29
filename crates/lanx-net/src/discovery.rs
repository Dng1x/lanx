//! UDP LAN auto-discovery (`DiscoveryBeacon` / `DiscoveryAck`), per-NIC socket helpers,
//! `peers_cache.json` persistence, and glare-free dial scheduling (`PROTOCOL.md §2.3`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use lanx_proto::{wire, BeaconClaims, CapabilitySet, LanxError, NodeId, PlatformKind};

use crate::nic::SelectedNic;

/// Startup & NIC-up beacon burst schedule (`PROTOCOL.md §2.3`): `0ms, 250ms, 750ms, 2000ms`.
pub const STARTUP_BURST_OFFSETS_MS: &[u64] = &[0, 250, 750, 2000];
/// Steady-state beacon cadence (`5s`).
pub const STEADY_BEACON_INTERVAL: Duration = Duration::from_secs(5);
/// Glare tie-breaker delay when `local_node_id > remote_node_id` (`350ms`).
pub const GLARE_FALLBACK_DELAY: Duration = Duration::from_millis(350);
/// Minimum cooldown between consecutive outbound dials to the same peer.
pub const DIAL_COOLDOWN: Duration = Duration::from_millis(500);

/// Persisted last-known-good peer entry stored in `peers_cache.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPeerEntry {
    pub node_id: NodeId,
    pub addr: String,
    pub device_name: String,
    pub last_seen_unix_secs: u64,
}

/// Manages `peers_cache.json` load/save in `data_dir`.
pub struct PeerCache {
    path: PathBuf,
    entries: Mutex<HashMap<NodeId, CachedPeerEntry>>,
}

impl PeerCache {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("peers_cache.json");
        let mut map = HashMap::new();
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(list) = serde_json::from_str::<Vec<CachedPeerEntry>>(&raw) {
                for entry in list {
                    map.insert(entry.node_id, entry);
                }
            }
        }
        Self {
            path,
            entries: Mutex::new(map),
        }
    }

    pub fn record_peer(&self, node_id: NodeId, addr: SocketAddr, device_name: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let snapshot = {
            let mut guard = self.entries.lock().expect("peer cache lock");
            guard.insert(
                node_id,
                CachedPeerEntry {
                    node_id,
                    addr: addr.to_string(),
                    device_name: device_name.to_string(),
                    last_seen_unix_secs: now,
                },
            );
            guard.values().cloned().collect::<Vec<_>>()
        };

        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, &json).is_ok() {
                if std::fs::rename(&tmp, &self.path).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    let _ = std::fs::write(&self.path, &json);
                }
            }
        }
    }

    pub fn cached_addrs(&self) -> Vec<(NodeId, SocketAddr)> {
        let guard = self.entries.lock().expect("peer cache lock");
        guard
            .values()
            .filter_map(|e| e.addr.parse::<SocketAddr>().ok().map(|a| (e.node_id, a)))
            .collect()
    }
}

/// Glare-free dial decision computed from `local_node_id` vs `remote_node_id` (`PROTOCOL.md §2.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialPlan {
    /// Dial TCP immediately (`0 ms`).
    Immediate,
    /// Wait `350 ms` for the lower-ID peer to dial inbound; dial outbound if still unconnected.
    Delayed(Duration),
}

/// Returns the deterministic glare-free dial plan for connecting to `remote_node_id`.
pub fn plan_glare_free_dial(local_node_id: NodeId, remote_node_id: NodeId) -> DialPlan {
    if local_node_id < remote_node_id {
        DialPlan::Immediate
    } else {
        DialPlan::Delayed(GLARE_FALLBACK_DELAY)
    }
}

/// Returns true if a connection between `local_node_id` and `peer_node_id` with direction
/// `is_initiator` is the canonical survivor under `PROTOCOL.md §2.3`
/// (`initiator_node_id < responder_node_id`).
pub fn is_preferred_session_direction(
    local_node_id: NodeId,
    peer_node_id: NodeId,
    is_initiator: bool,
) -> bool {
    if is_initiator {
        local_node_id < peer_node_id
    } else {
        peer_node_id < local_node_id
    }
}

/// Tracks in-flight dial attempts and per-peer cooldowns to prevent dial storms.
#[derive(Default)]
pub struct DialTracker {
    in_flight: Mutex<HashMap<NodeId, Instant>>,
}

impl DialTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Claims a dial slot for `peer` if none is active/cooling down; returns `false` if suppressed.
    pub fn try_claim(&self, peer: NodeId) -> bool {
        let mut guard = self.in_flight.lock().expect("dial tracker lock");
        let now = Instant::now();
        if let Some(&prev) = guard.get(&peer) {
            if now.duration_since(prev) < DIAL_COOLDOWN {
                return false;
            }
        }
        guard.insert(peer, now);
        true
    }

    pub fn release(&self, peer: NodeId) {
        let mut guard = self.in_flight.lock().expect("dial tracker lock");
        guard.remove(&peer);
    }
}

/// Tracks static peer exponential backoff (`1s -> 2s -> 5s max` per `PROTOCOL.md §2.3`).
#[derive(Default)]
pub struct StaticPeerBackoff {
    state: Mutex<HashMap<SocketAddr, (Instant, Duration)>>,
}

impl StaticPeerBackoff {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn should_probe(&self, addr: SocketAddr) -> bool {
        let guard = self.state.lock().expect("backoff lock");
        match guard.get(&addr) {
            None => true,
            Some((next_at, _)) => Instant::now() >= *next_at,
        }
    }

    pub fn record_attempt(&self, addr: SocketAddr) {
        let mut guard = self.state.lock().expect("backoff lock");
        let next_step = match guard.get(&addr) {
            None => Duration::from_secs(1),
            Some((_, prev)) => (*prev * 2).min(Duration::from_secs(5)),
        };
        guard.insert(addr, (Instant::now() + next_step, next_step));
    }

    pub fn reset(&self, addr: SocketAddr) {
        let mut guard = self.state.lock().expect("backoff lock");
        guard.remove(&addr);
    }

    pub fn reset_all(&self) {
        let mut guard = self.state.lock().expect("backoff lock");
        guard.clear();
    }
}

/// Builds a `BeaconClaims` payload for the local node.
pub fn build_beacon_claims(
    node_id: NodeId,
    instance_id: [u8; 16],
    beacon_seq: u64,
    tcp_port: u16,
    device_name: &str,
    platform: &PlatformKind,
    caps: &CapabilitySet,
) -> BeaconClaims {
    BeaconClaims {
        wire_versions: vec![wire::WIRE_VERSION_1],
        node_id,
        instance_id: instance_id.to_vec(),
        beacon_seq,
        tcp_port,
        device_name: device_name.to_string(),
        platform: platform.clone(),
        cap_digest: caps.digest().to_vec(),
    }
}

/// Parses a `static_peers` entry (`"ip:port"` or `"ip"` defaulting to `DEFAULT_MESH_PORT`).
pub fn parse_static_peer_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, wire::DEFAULT_MESH_PORT));
    }
    None
}

/// Binds the primary UDP socket used for unicast discovery acks and Fast-Path KVM datagrams.
///
/// - In `loopback_only` mode, binds strictly to `127.0.0.1:<preferred_port>` (falling back to
///   `127.0.0.1:0` if `preferred_port` is occupied).
/// - In LAN mode, binds `0.0.0.0:<preferred_port>` with `SO_REUSEADDR` and `SO_BROADCAST`.
pub fn bind_primary_udp_socket(
    loopback_only: bool,
    preferred_port: u16,
    nics: &[SelectedNic],
) -> Result<(Arc<UdpSocket>, u16), LanxError> {
    let bind_ip = if loopback_only {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    };

    let sock = create_socket2_udp(SocketAddrV4::new(bind_ip, preferred_port), !loopback_only)
        .or_else(|_| create_socket2_udp(SocketAddrV4::new(bind_ip, 0), !loopback_only))?;

    // Mark Fast-Path UDP packets with DSCP EF (0xB8 -> WMM AC_VO low-latency voice queue)
    // so Wi-Fi 6 APs and Android radios bypass 50ms DTIM power-save buffering on KVM traffic.
    let _ = sock.set_tos(0xB8);
    #[cfg(target_os = "macos")]
    set_darwin_voice_service_type(&sock);

    if loopback_only {
        let _ = sock.set_multicast_if_v4(&Ipv4Addr::LOCALHOST);
        let _ = sock.set_multicast_loop_v4(true);
        let _ = sock.set_multicast_ttl_v4(1);
    } else {
        let _ = sock.set_broadcast(true);
        let _ = sock.set_multicast_loop_v4(false);
        let _ = sock.set_multicast_ttl_v4(1);
        for nic in nics {
            let _ = sock.join_multicast_v4(&wire::DISCOVERY_MULTICAST_V4, &nic.adapter.ipv4);
        }
    }

    let std_sock: std::net::UdpSocket = sock.into();
    let actual_port = std_sock.local_addr()?.port();
    let tokio_sock = UdpSocket::from_std(std_sock)?;
    Ok((Arc::new(tokio_sock), actual_port))
}

#[cfg(target_os = "macos")]
pub(crate) fn set_darwin_voice_service_type<F: std::os::fd::AsRawFd>(sock: &F) {
    use std::ffi::{c_int, c_void};

    const SOL_SOCKET: c_int = 0xffff;
    const SO_NET_SERVICE_TYPE: c_int = 0x1116;
    const NET_SERVICE_TYPE_VO: i32 = 4;

    extern "C" {
        fn setsockopt(
            fd: c_int,
            level: c_int,
            option: c_int,
            value: *const c_void,
            len: u32,
        ) -> c_int;
    }

    // Darwin uses the socket's service type to select the Wi-Fi voice queue.
    unsafe {
        let _ = setsockopt(
            sock.as_raw_fd(),
            SOL_SOCKET,
            SO_NET_SERVICE_TYPE,
            (&NET_SERVICE_TYPE_VO as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

/// Binds a shared `SO_REUSEADDR` IPv4 multicast discovery listener on `239.255.82.88:<port>`
/// so multiple `loopback_only` nodes on ephemeral ports (or multiple LAN interfaces) can
/// auto-discover each other without static peer configuration.
pub fn bind_multicast_discovery_listener(
    loopback_only: bool,
    mcast_port: u16,
    nics: &[SelectedNic],
) -> Option<Arc<UdpSocket>> {
    let sock =
        create_socket2_udp(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, mcast_port), true).ok()?;

    if loopback_only {
        let _ = sock.set_multicast_loop_v4(true);
        let _ = sock.set_multicast_if_v4(&Ipv4Addr::LOCALHOST);
        let _ = sock.join_multicast_v4(&wire::DISCOVERY_MULTICAST_V4, &Ipv4Addr::LOCALHOST);
    } else {
        let _ = sock.set_broadcast(true);
        let _ = sock.set_multicast_loop_v4(false);
        if nics.is_empty() {
            let _ = sock.join_multicast_v4(&wire::DISCOVERY_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
        } else {
            for nic in nics {
                let _ = sock.join_multicast_v4(&wire::DISCOVERY_MULTICAST_V4, &nic.adapter.ipv4);
            }
        }
    }

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).ok().map(Arc::new)
}

/// Creates a per-NIC outbound UDP socket bound to `<nic_ip>:0` with `SO_BROADCAST` and
/// `IP_MULTICAST_IF = nic_ip` so discovery packets strictly exit the selected physical NIC.
pub fn bind_per_nic_sender_socket(nic_ip: Ipv4Addr) -> Option<UdpSocket> {
    let sock = create_socket2_udp(SocketAddrV4::new(nic_ip, 0), false).ok()?;
    let _ = sock.set_broadcast(true);
    let _ = sock.set_multicast_if_v4(&nic_ip);
    let _ = sock.set_multicast_ttl_v4(1);
    let _ = sock.set_multicast_loop_v4(false);
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).ok()
}

fn create_socket2_udp(addr: SocketAddrV4, reuse_addr: bool) -> std::io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if reuse_addr {
        sock.set_reuse_address(true)?;
        #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
        {
            let _ = sock.set_reuse_port(true);
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(addr).into())?;
    Ok(sock)
}
