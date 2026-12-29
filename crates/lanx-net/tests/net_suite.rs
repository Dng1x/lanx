use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::net::TcpStream;

use lanx_net::crypto::{
    derive_beacon_key, derive_cluster_psk, handshake_control_initiator, open_discovery_packet,
    seal_discovery_packet, LocalHandshakeInfo, NodeIdentity, ReplayWindow64,
};
use lanx_net::nic::{filter_adapters, NetworkAdapterInfo};
use lanx_net::{NetManager, NetManagerOptions};
use lanx_proto::config::DEFAULT_CLUSTER_KEY_PLACEHOLDER;
use lanx_proto::rpc::PingPayload;
use lanx_proto::{
    cap, wire, BeaconClaims, BulkRecord, BulkVerifyStatus, Capability, CapabilitySet, Envelope,
    KvmFrame, KvmOp, LanxConfig, MeshEvent, MeshTransport, NetworkConfig, NodeId, PlatformKind,
    UdpPktKind,
};

fn make_loopback_opts(
    dir: &TempDir,
    name: &str,
    cluster_key: &str,
    static_peers: Vec<String>,
) -> NetManagerOptions {
    let mut cfg = LanxConfig::default();
    cfg.node.device_name = name.to_string();
    cfg.security.cluster_key = cluster_key.to_string();
    cfg.network.listen_port = 0;
    cfg.network.static_peers = static_peers;
    let mut opts = NetManagerOptions::from_config(cfg, dir.path().to_path_buf());
    opts.loopback_only = true;
    opts
}

#[tokio::test]
async fn network_rejects_placeholder_before_creating_identity() {
    let dir = tempfile::tempdir().unwrap();
    let opts = make_loopback_opts(&dir, "test-node", DEFAULT_CLUSTER_KEY_PLACEHOLDER, vec![]);
    assert!(!opts.capabilities.contains(cap::AGENT_EXEC));
    let err = NetManager::start(opts)
        .await
        .err()
        .expect("placeholder key rejected");
    assert!(err.to_string().contains("LANX_CLUSTER_KEY"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

async fn wait_for_peer(node: &NetManager, expected: NodeId, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if node.peer_info(expected).await.is_some() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {} to connect to {}",
            node.local_node_id(),
            expected
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_a_peer_disconnects_and_blocks_reconnect_until_reenabled() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let key = "lanx_k1_loopback_peer_policy";
    let opts_a = make_loopback_opts(&dir_a, "Workstation", key, Vec::new());
    let mut cfg_a = opts_a.config.clone();
    let a = NetManager::start(opts_a).await.unwrap();
    let opts_b = make_loopback_opts(&dir_b, "Tablet", key, a.local_addrs());
    let cfg_b = opts_b.config.clone();
    let b = NetManager::start(opts_b).await.unwrap();
    let (a_id, b_id) = (a.local_node_id(), b.local_node_id());
    wait_for_peer(&a, b_id, Duration::from_secs(4)).await;
    wait_for_peer(&b, a_id, Duration::from_secs(4)).await;

    for policy_key in ["tAbLeT".to_owned(), b_id.to_string()] {
        let mut events = a.subscribe_events();
        cfg_a.peers.insert(
            policy_key.clone(),
            lanx_proto::PeerPolicyConfig {
                enabled: false,
                ..Default::default()
            },
        );
        a.apply_network_config(&cfg_a).await.unwrap();
        assert!(a.peer_info(b_id).await.is_none());
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(events.recv().await.unwrap(), MeshEvent::PeerDisconnected(id) if id == b_id) {}
            while b.peer_info(a_id).await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();

        // Trigger immediate beacon and static-dial rounds from the other side.
        for _ in 0..2 {
            b.apply_network_config(&cfg_b).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(700), async {
                loop {
                    if matches!(events.recv().await.unwrap(),
                        MeshEvent::PeerConnected(peer) | MeshEvent::PeerUpdated(peer) if peer.node_id == b_id)
                    {
                        break;
                    }
                }
            }).await.is_err(), "a disabled peer reconnected");
            assert!(a.peer_info(b_id).await.is_none());
        }

        cfg_a.peers.remove(&policy_key);
        a.apply_network_config(&cfg_a).await.unwrap();
        wait_for_peer(&a, b_id, Duration::from_secs(4)).await;
        wait_for_peer(&b, a_id, Duration::from_secs(4)).await;
    }
    b.shutdown().await;
    a.shutdown().await;
}

// ---------------------------------------------------------------------------
// 1. Virtual-NIC Filter Table Tests (`PROTOCOL.md §2.1`)
// ---------------------------------------------------------------------------

#[test]
fn nic_filter_table_windows_macos_android_and_overrides() {
    let adapters = vec![
        // Windows physical NICs (MUST PASS)
        NetworkAdapterInfo::new("Wi-Fi", Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(255, 255, 255, 0))
            .with_description("Intel(R) Wi-Fi 6E AX211 160MHz")
            .with_mac([0xD4, 0x5D, 0x64, 0x11, 0x22, 0x33]),
        NetworkAdapterInfo::new(
            "Local Area Connection",
            Ipv4Addr::new(10, 0, 0, 15),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .with_description("Realtek PCIe 2.5GbE Family Controller")
        .with_mac([0x04, 0x7C, 0x16, 0xAA, 0xBB, 0xCC]),
        // Windows Clash Meta Fake-IP TUN (MUST REJECT)
        NetworkAdapterInfo::new("Meta", Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(255, 255, 0, 0))
            .with_description("Wintun Userspace Tunnel"),
        NetworkAdapterInfo::new(
            "Clash-Verge",
            Ipv4Addr::new(198, 19, 0, 5),
            Ipv4Addr::new(255, 255, 0, 0),
        ),
        // Windows WSL / Hyper-V / Docker / VMware / VirtualBox (MUST REJECT)
        NetworkAdapterInfo::new(
            "vEthernet (WSL)",
            Ipv4Addr::new(172, 24, 128, 1),
            Ipv4Addr::new(255, 255, 240, 0),
        )
        .with_description("Hyper-V Virtual Ethernet Adapter")
        .with_mac([0x00, 0x15, 0x5D, 0x12, 0x34, 0x56]),
        NetworkAdapterInfo::new(
            "docker0",
            Ipv4Addr::new(172, 17, 0, 1),
            Ipv4Addr::new(255, 255, 0, 0),
        )
        .with_mac([0x02, 0x42, 0xAC, 0x11, 0x00, 0x01]),
        NetworkAdapterInfo::new(
            "eth9",
            Ipv4Addr::new(192, 168, 56, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .with_mac([0x08, 0x00, 0x27, 0x00, 0x00, 0x01]), // VirtualBox OUI
        NetworkAdapterInfo::new(
            "eth8",
            Ipv4Addr::new(192, 168, 220, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .with_mac([0x00, 0x50, 0x56, 0xC0, 0x00, 0x08]), // VMware OUI
        // Tailscale / CGNAT overlay (REJECT by default, PASS with toggle/allow)
        NetworkAdapterInfo::new(
            "Tailscale",
            Ipv4Addr::new(100, 100, 42, 7),
            Ipv4Addr::new(255, 192, 0, 0),
        ),
        NetworkAdapterInfo::new(
            "en5",
            Ipv4Addr::new(100, 64, 12, 34),
            Ipv4Addr::new(255, 192, 0, 0),
        ),
        // macOS virtual vs physical
        NetworkAdapterInfo::new("utun4", Ipv4Addr::new(198, 18, 0, 2), Ipv4Addr::new(255, 255, 0, 0)),
        NetworkAdapterInfo::new("awdl0", Ipv4Addr::new(169, 254, 12, 3), Ipv4Addr::new(255, 255, 0, 0)),
        NetworkAdapterInfo::new("llw0", Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(255, 255, 255, 0)),
        NetworkAdapterInfo::new("lo0", Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(255, 0, 0, 0)),
        NetworkAdapterInfo::new("en0", Ipv4Addr::new(192, 168, 1, 24), Ipv4Addr::new(255, 255, 255, 0)),
        // Android virtual/cellular vs physical Wi-Fi & hotspot
        NetworkAdapterInfo::new("rmnet_data0", Ipv4Addr::new(10, 88, 12, 4), Ipv4Addr::new(255, 255, 255, 0)),
        NetworkAdapterInfo::new("tun0", Ipv4Addr::new(10, 99, 0, 2), Ipv4Addr::new(255, 255, 255, 0)),
        NetworkAdapterInfo::new("wlan0", Ipv4Addr::new(192, 168, 1, 55), Ipv4Addr::new(255, 255, 255, 0)),
        NetworkAdapterInfo::new("ap0", Ipv4Addr::new(192, 168, 43, 1), Ipv4Addr::new(255, 255, 255, 0)),
        // Down & APIPA adapters (MUST REJECT)
        NetworkAdapterInfo::new("en1", Ipv4Addr::new(192, 168, 1, 99), Ipv4Addr::new(255, 255, 255, 0))
            .with_up(false),
        NetworkAdapterInfo::new("en2", Ipv4Addr::new(169, 254, 88, 99), Ipv4Addr::new(255, 255, 0, 0)),
    ];

    // Default config: only physical LAN NICs pass (`allow_overlay_subnets = false`).
    let default_cfg = NetworkConfig::default();
    let selected = filter_adapters(&adapters, &default_cfg);
    let names: Vec<&str> = selected.iter().map(|s| s.adapter.name.as_str()).collect();

    assert_eq!(names.len(), 5, "unexpected selected adapters: {names:?}");
    assert!(names.contains(&"Wi-Fi"));
    assert!(names.contains(&"Local Area Connection"));
    assert!(names.contains(&"en0"));
    assert!(names.contains(&"wlan0"));
    assert!(names.contains(&"ap0"));
    assert!(!names.contains(&"Meta"));
    assert!(!names.contains(&"vEthernet (WSL)"));
    assert!(!names.contains(&"docker0"));
    assert!(!names.contains(&"utun4"));
    assert!(!names.contains(&"awdl0"));
    assert!(!names.contains(&"rmnet_data0"));
    assert!(!names.contains(&"tun0"));
    assert!(!names.contains(&"Tailscale"));
    assert!(!names.contains(&"en5"));

    // Toggle `allow_overlay_subnets = true`: `en5` (100.64.12.34) now passes, while `Tailscale`
    // is still caught by name denylist unless explicitly allowed via `allow_interfaces`.
    let mut overlay_cfg = NetworkConfig::default();
    overlay_cfg.allow_overlay_subnets = true;
    let overlay_selected = filter_adapters(&adapters, &overlay_cfg);
    let overlay_names: Vec<&str> = overlay_selected
        .iter()
        .map(|s| s.adapter.name.as_str())
        .collect();
    assert!(overlay_names.contains(&"en5"));
    assert!(!overlay_names.contains(&"Meta")); // 198.18.0.0/15 ALWAYS excluded

    // Explicit `allow_interfaces` and `deny_interfaces` overrides.
    let mut override_cfg = NetworkConfig::default();
    override_cfg.allow_interfaces = vec!["192.168.1.0/24".to_string(), "Tailscale".to_string()];
    override_cfg.deny_interfaces = vec!["wlan0".to_string()];
    let ov_selected = filter_adapters(&adapters, &override_cfg);
    let ov_names: Vec<&str> = ov_selected.iter().map(|s| s.adapter.name.as_str()).collect();
    assert!(ov_names.contains(&"Wi-Fi"));
    assert!(ov_names.contains(&"en0"));
    assert!(ov_names.contains(&"Tailscale"));
    assert!(!ov_names.contains(&"wlan0")); // denied
    assert!(!ov_names.contains(&"ap0")); // not in allow_interfaces
    assert!(!ov_names.contains(&"en1")); // down even though in 192.168.1.0/24
}

// ---------------------------------------------------------------------------
// 2. Crypto Primitives: Identity Persistence, Beacon AEAD & Replay Window
// ---------------------------------------------------------------------------

#[test]
fn identity_persistence_and_replay_window() {
    let dir = TempDir::new().unwrap();
    let id1 = NodeIdentity::load_or_generate(dir.path(), "identity.key").unwrap();
    let id2 = NodeIdentity::load_or_generate(dir.path(), "identity.key").unwrap();
    assert_eq!(id1.node_id(), id2.node_id());
    assert_eq!(id1.pubkey_bytes(), id2.pubkey_bytes());

    // Beacon AEAD rejects wrong key & tampered header.
    let psk_a = derive_cluster_psk("lanx_k1_crypto_test_key_A").unwrap();
    let psk_b = derive_cluster_psk("lanx_k1_crypto_test_key_B").unwrap();
    let bk_a = derive_beacon_key(&psk_a);
    let bk_b = derive_beacon_key(&psk_b);

    let claims = BeaconClaims {
        wire_versions: vec![1],
        node_id: id1.node_id(),
        instance_id: vec![0x22; 16],
        beacon_seq: 1,
        tcp_port: 52690,
        device_name: "secret-node-name".to_string(),
        platform: PlatformKind::Windows,
        cap_digest: vec![0xAA; 8],
    };
    let mut pkt = seal_discovery_packet(&bk_a, UdpPktKind::DiscoveryBeacon, &claims).unwrap();
    // Device name must never appear in cleartext in the encrypted UDP datagram.
    assert!(!pkt
        .windows(b"secret-node-name".len())
        .any(|w| w == b"secret-node-name"));

    let (kind, decoded) = open_discovery_packet(&bk_a, &pkt).unwrap();
    assert_eq!(kind, UdpPktKind::DiscoveryBeacon);
    assert_eq!(decoded, claims);

    // Wrong key silently fails AEAD.
    assert!(open_discovery_packet(&bk_b, &pkt).is_err());

    // Tampered header (AAD) fails AEAD.
    pkt[5] ^= 0x01;
    assert!(open_discovery_packet(&bk_a, &pkt).is_err());

    // 64-bit sliding anti-replay window.
    let mut win = ReplayWindow64::new();
    assert!(win.record(10));
    assert!(!win.record(10)); // duplicate
    assert!(win.record(8)); // out-of-order within window
    assert!(!win.record(8)); // duplicate
    assert!(win.record(73)); // advances highest_seq to 73; 73-10 = 63 (still inside)
    assert!(!win.record(10)); // already seen
    assert!(win.record(74)); // 74-10 = 64 -> now stale
    assert!(!win.check(10));
    assert!(!win.record(9)); // stale
    assert!(win.record(72)); // unseen inside window
    assert!(win.record(500)); // large jump resets window cleanly
    assert!(!win.record(436)); // 500 - 436 = 64 -> stale
    assert!(win.record(437)); // 500 - 437 = 63 -> valid
}

// ---------------------------------------------------------------------------
// 3. Wrong `cluster_key` Silent Rejection (UDP Beacons + TCP Handshake)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wrong_cluster_key_silent_rejection_udp_and_tcp() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let dir_c = TempDir::new().unwrap();

    let key_a = "lanx_k1_isolation_cluster_A_unique_1";
    let key_b = "lanx_k1_isolation_cluster_B_unique_2";

    let node_a = NetManager::start(make_loopback_opts(&dir_a, "node-a", key_a, vec![]))
        .await
        .unwrap();
    let addr_a = node_a.local_addrs()[0].clone();

    let node_b = NetManager::start(make_loopback_opts(
        &dir_b,
        "node-b",
        key_a,
        vec![addr_a.clone()],
    ))
    .await
    .unwrap();
    let addr_b = node_b.local_addrs()[0].clone();

    // Node C has the wrong cluster_key and aggressively probes both A and B.
    let node_c = NetManager::start(make_loopback_opts(
        &dir_c,
        "node-c-intruder",
        key_b,
        vec![addr_a.clone(), addr_b.clone()],
    ))
    .await
    .unwrap();

    // A and B must connect within < 1.5s.
    wait_for_peer(&node_a, node_b.local_node_id(), Duration::from_secs(3)).await;
    wait_for_peer(&node_b, node_a.local_node_id(), Duration::from_secs(3)).await;

    // Directly test a raw TCP Control handshake against Node A with the wrong cluster_psk:
    // it must fail AEAD immediately during ServerAuth without leaking PeerHandshakePayload.
    let mut raw_tcp = TcpStream::connect(&addr_a).await.unwrap();
    let wrong_psk = derive_cluster_psk(key_b).unwrap();
    let rogue_id = NodeIdentity::generate_ephemeral();
    let rogue_info = LocalHandshakeInfo {
        device_name: "rogue".to_string(),
        platform: PlatformKind::Linux,
        os_version: "test".to_string(),
        app_version: "0.1.0".to_string(),
        udp_port: 0,
        receiver_udp_slot: 1,
        capabilities: vec![],
    };
    let hs_res = handshake_control_initiator(&mut raw_tcp, &wrong_psk, &rogue_id, &rogue_info).await;
    assert!(
        hs_res.is_err(),
        "TCP handshake with wrong cluster_key MUST fail AEAD verification"
    );

    // Give Node C plenty of time to attempt both UDP beacons and TCP dials.
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!(node_a.connected_peers().await.len(), 1);
    assert_eq!(node_b.connected_peers().await.len(), 1);
    assert!(
        node_c.connected_peers().await.is_empty(),
        "Node C with wrong cluster_key must never establish a session"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

// ---------------------------------------------------------------------------
// 4. Version-Skew Capability Negotiation + Live `sys.caps_update`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn version_skew_capability_negotiation_and_live_update() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let key = "lanx_k1_version_skew_test_unique_3";

    let mut opts_a = make_loopback_opts(&dir_a, "future-node", key, vec![]);
    opts_a.app_version = "2.9.0".to_string();
    opts_a.capabilities = CapabilitySet::from_vec(vec![
        Capability::new(cap::CORE_PING, 1, 2),
        Capability::new(cap::FILE_STREAM, 1, 3),
        Capability::new(cap::CLIPBOARD_TEXT, 1, 2),
        Capability::new("custom.future.v3", 3, 5),
        Capability::new("incompatible.cap", 2, 3),
    ]);
    let node_a = NetManager::start(opts_a).await.unwrap();
    let addr_a = node_a.local_addrs()[0].clone();

    let mut opts_b = make_loopback_opts(&dir_b, "legacy-node", key, vec![addr_a]);
    opts_b.app_version = "0.1.0".to_string();
    opts_b.capabilities = CapabilitySet::from_vec(vec![
        Capability::new(cap::CORE_PING, 1, 1),
        Capability::new(cap::FILE_STREAM, 1, 2),
        Capability::new(cap::CLIPBOARD_TEXT, 2, 4),
        Capability::new("incompatible.cap", 1, 1),
        Capability::new(cap::KVM_INPUT, 1, 1),
    ]);
    let node_b = NetManager::start(opts_b).await.unwrap();

    wait_for_peer(&node_a, node_b.local_node_id(), Duration::from_secs(3)).await;
    wait_for_peer(&node_b, node_a.local_node_id(), Duration::from_secs(3)).await;

    let info_on_a = node_a.peer_info(node_b.local_node_id()).await.unwrap();
    let info_on_b = node_b.peer_info(node_a.local_node_id()).await.unwrap();

    assert_eq!(info_on_a.app_version, "0.1.0");
    assert_eq!(info_on_b.app_version, "2.9.0");

    // Verify exact negotiated intersection on both sides.
    for negotiated in [&info_on_a.negotiated_caps, &info_on_b.negotiated_caps] {
        assert_eq!(negotiated.active_version(cap::CORE_PING), Some(1));
        assert_eq!(negotiated.active_version(cap::FILE_STREAM), Some(2));
        assert_eq!(negotiated.active_version(cap::CLIPBOARD_TEXT), Some(2));
        assert!(!negotiated.supports("custom.future.v3"));
        assert!(!negotiated.supports("incompatible.cap"));
        assert!(!negotiated.supports(cap::KVM_INPUT));
        assert_eq!(negotiated.len(), 3);
    }

    // Live capability update (`sys.caps_update`): Node A adds `kvm.input` and drops `clipboard.text`.
    let mut events_b = node_b.subscribe_events();
    let updated_caps_a = CapabilitySet::from_vec(vec![
        Capability::new(cap::CORE_PING, 1, 2),
        Capability::new(cap::FILE_STREAM, 1, 3),
        Capability::new(cap::KVM_INPUT, 1, 1),
    ]);
    node_a
        .update_local_capabilities(updated_caps_a)
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let info = node_b.peer_info(node_a.local_node_id()).await.unwrap();
        if info.negotiated_caps.supports(cap::KVM_INPUT)
            && !info.negotiated_caps.supports(cap::CLIPBOARD_TEXT)
        {
            break;
        }
        assert!(Instant::now() < deadline, "sys.caps_update did not propagate");
        let _ = tokio::time::timeout(Duration::from_millis(50), events_b.recv()).await;
    }

    node_a.shutdown().await;
    node_b.shutdown().await;
}

// ---------------------------------------------------------------------------
// 5. Simultaneous 32 MiB Bulk Stream + 200 Control Pings (< 5 ms p99)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_32mib_bulk_and_200_control_pings_under_5ms_p99() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let key = "lanx_k1_bulk_hol_isolation_test_4";

    let node_a = Arc::new(
        NetManager::start(make_loopback_opts(&dir_a, "bulk-sender", key, vec![]))
            .await
            .unwrap(),
    );
    let addr_a = node_a.local_addrs()[0].clone();

    let node_b = Arc::new(
        NetManager::start(make_loopback_opts(
            &dir_b,
            "bulk-receiver",
            key,
            vec![addr_a],
        ))
        .await
        .unwrap(),
    );

    let id_a = node_a.local_node_id();
    let id_b = node_b.local_node_id();
    wait_for_peer(&node_a, id_b, Duration::from_secs(3)).await;
    wait_for_peer(&node_b, id_a, Duration::from_secs(3)).await;

    // Register one-time Bulk ticket on Node B (who was the TCP initiator, also exercising
    // responder -> initiator `open_bulk_stream`!).
    let ticket = [0x77u8; 32];
    let rx_bulk_fut = node_b
        .register_bulk_ticket(id_a, ticket, Duration::from_secs(15))
        .await
        .unwrap();

    let total_bytes: usize = 32 * 1024 * 1024;
    let chunk_size: usize = 256 * 1024;
    let num_chunks = total_bytes / chunk_size;

    // Generate deterministic 256 KiB chunk pattern and precompute expected BLAKE3 digest.
    let chunk_data: Vec<u8> = (0..chunk_size).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    let mut expected_hasher = blake3::Hasher::new();
    for _ in 0..num_chunks {
        expected_hasher.update(&chunk_data);
    }
    let expected_digest = *expected_hasher.finalize().as_bytes();

    // Receiver task: reads all 32 MiB over Bulk TCP, verifies BLAKE3, replies FileVerified.
    let receiver_task = tokio::spawn(async move {
        let mut stream = rx_bulk_fut.await.expect("bulk stream accepted");
        let mut hasher = blake3::Hasher::new();
        let mut received_bytes = 0u64;

        loop {
            match stream.recv_record().await.unwrap() {
                Some(BulkRecord::FileChunk { data, .. }) => {
                    hasher.update(&data);
                    received_bytes += data.len() as u64;
                }
                Some(BulkRecord::FileEnd {
                    file_idx,
                    total_bytes: announced,
                    blake3_digest,
                }) => {
                    assert_eq!(received_bytes, announced);
                    assert_eq!(*hasher.finalize().as_bytes(), blake3_digest);
                    stream
                        .send_record(&BulkRecord::FileVerified {
                            file_idx,
                            status: BulkVerifyStatus::Ok,
                            saved_path: "32mib.bin".to_string(),
                        })
                        .await
                        .unwrap();
                    break;
                }
                other => panic!("unexpected bulk record: {other:?}"),
            }
        }
        let _ = stream.close().await;
        received_bytes
    });

    // Open Bulk TCP stream from Node A to Node B.
    let mut sender_stream = node_a.open_bulk_stream(id_b, ticket).await.unwrap();

    // Launch Bulk 32 MiB streaming concurrently with 200 Control pings!
    let bulk_send_task = tokio::spawn(async move {
        for idx in 0..num_chunks {
            let offset = (idx * chunk_size) as u64;
            sender_stream
                .send_record(&BulkRecord::FileChunk {
                    file_idx: 0,
                    offset,
                    data: chunk_data.clone(),
                })
                .await
                .unwrap();
        }
        sender_stream
            .send_record(&BulkRecord::FileEnd {
                file_idx: 0,
                total_bytes: total_bytes as u64,
                blake3_digest: expected_digest,
            })
            .await
            .unwrap();
        let verified = sender_stream.recv_record().await.unwrap();
        assert_eq!(
            verified,
            Some(BulkRecord::FileVerified {
                file_idx: 0,
                status: BulkVerifyStatus::Ok,
                saved_path: "32mib.bin".to_string(),
            })
        );
        let _ = sender_stream.close().await;
    });

    // Concurrently measure 200 Control `sys.ping` -> `sys.pong` RTTs while 32 MiB streams.
    let mut events_a = node_a.subscribe_events();
    let mut rtts_us = Vec::with_capacity(200);
    for seq in 1u64..=200 {
        let sent = Instant::now();
        let ping_env = Envelope::request(
            wire::msg_type::SYS_PING,
            seq,
            &PingPayload { sent_mono_us: seq },
        )
        .unwrap();
        node_a.send_control(id_b, ping_env).await.unwrap();

        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), events_a.recv())
                .await
                .expect("ping reply timeout")
                .expect("event channel open");
            if let MeshEvent::ControlEnvelope(inc) = ev {
                if inc.from == id_b
                    && inc.envelope.msg_type == wire::msg_type::SYS_PONG
                    && inc.envelope.reply_to == Some(seq)
                {
                    rtts_us.push(sent.elapsed().as_micros() as u64);
                    break;
                }
            }
        }
    }

    bulk_send_task.await.unwrap();
    let rx_bytes = receiver_task.await.unwrap();
    assert_eq!(rx_bytes, total_bytes as u64);

    rtts_us.sort_unstable();
    let p50 = rtts_us[rtts_us.len() / 2];
    let p95 = rtts_us[(rtts_us.len() * 95) / 100];
    let p99 = rtts_us[(rtts_us.len() * 99) / 100];
    println!(
        "32 MiB bulk + 200 Control pings RTT: p50={p50}us, p95={p95}us, p99={p99}us, max={}us",
        rtts_us[rtts_us.len() - 1]
    );
    assert!(
        p99 < 5_000,
        "Control ping p99 latency during 32 MiB bulk transfer exceeded 5 ms: p50={p50}us, p99={p99}us"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
}

// ---------------------------------------------------------------------------
// 6. Fast-Path UDP KVM + Control TCP Fallback + Live Re-Key Hot-Reload
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fastpath_udp_fallback_and_live_rekey() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let key1 = "lanx_k1_fastpath_rekey_test_key1";
    let key2 = "lanx_k1_fastpath_rekey_test_key2";

    let node_a = NetManager::start(make_loopback_opts(&dir_a, "fp-a", key1, vec![]))
        .await
        .unwrap();
    let addr_a = node_a.local_addrs()[0].clone();

    let node_b = NetManager::start(make_loopback_opts(&dir_b, "fp-b", key1, vec![addr_a.clone()]))
        .await
        .unwrap();

    let id_a = node_a.local_node_id();
    let id_b = node_b.local_node_id();
    wait_for_peer(&node_a, id_b, Duration::from_secs(3)).await;
    wait_for_peer(&node_b, id_a, Duration::from_secs(3)).await;

    // Wait for Fast-Path UDP probe (`0x11`/`0x12`) to activate UDP fast-path.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if node_a
            .peer_info(id_b)
            .await
            .map(|p| p.udp_fastpath_active)
            .unwrap_or(false)
        {
            break;
        }
        assert!(Instant::now() < deadline, "UDP fast-path did not activate");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut events_b = node_b.subscribe_events();

    // Send KVM frame over Fast-Path UDP (`prefer_udp = true`).
    let udp_frame = KvmFrame::new(
        101,
        1234,
        KvmOp::MouseMoveRel {
            dx: 12,
            dy: -4,
            rem_x_q7: 0,
            rem_y_q7: 0,
        },
    );
    node_a.send_kvm(id_b, udp_frame.clone(), true).await.unwrap();

    // Send KVM frame forced onto Control TCP (`prefer_udp = false`).
    let tcp_frame = KvmFrame::new(
        102,
        1235,
        KvmOp::MouseButton {
            button: 1,
            down: true,
            mods: 0,
        },
    );
    node_a.send_kvm(id_b, tcp_frame.clone(), false).await.unwrap();

    let mut saw_udp = false;
    let mut saw_tcp = false;
    let recv_deadline = Instant::now() + Duration::from_secs(2);
    while !(saw_udp && saw_tcp) {
        assert!(Instant::now() < recv_deadline, "missing KVM frames: udp={saw_udp}, tcp={saw_tcp}");
        if let Ok(Ok(MeshEvent::KvmFrame(inc))) =
            tokio::time::timeout(Duration::from_millis(100), events_b.recv()).await
        {
            if inc.frame == udp_frame && inc.via_udp {
                saw_udp = true;
            }
            if inc.frame == tcp_frame && !inc.via_udp {
                saw_tcp = true;
            }
        }
    }

    // Reject the public placeholder without dropping an established session.
    let mut invalid = LanxConfig::default();
    invalid.network.listen_port = 0;
    invalid.security.cluster_key = format!(" {DEFAULT_CLUSTER_KEY_PLACEHOLDER} ");
    assert!(node_a.apply_network_config(&invalid).await.is_err());
    assert!(node_a.peer_info(id_b).await.is_some());

    // Live hot-reload `cluster_key` re-keying on both peers.
    let mut cfg_a = LanxConfig::default();
    cfg_a.node.device_name = "fp-a".to_string();
    cfg_a.security.cluster_key = key2.to_string();
    cfg_a.network.listen_port = 0;

    let mut cfg_b = LanxConfig::default();
    cfg_b.node.device_name = "fp-b".to_string();
    cfg_b.security.cluster_key = key2.to_string();
    cfg_b.network.listen_port = 0;
    cfg_b.network.static_peers = vec![addr_a];

    node_a.apply_network_config(&cfg_a).await.unwrap();
    node_b.apply_network_config(&cfg_b).await.unwrap();

    // Both nodes must re-authenticate seamlessly under `key2`.
    wait_for_peer(&node_a, id_b, Duration::from_secs(4)).await;
    wait_for_peer(&node_b, id_a, Duration::from_secs(4)).await;

    // Verify encrypted Control traffic succeeds after re-keying.
    let mut events_b2 = node_b.subscribe_events();
    let post_rekey_env =
        Envelope::notify("test.post_rekey", 999, &serde_json::json!({"ok": true})).unwrap();
    node_a.send_control(id_b, post_rekey_env).await.unwrap();

    let rekey_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            Instant::now() < rekey_deadline,
            "post-rekey envelope not received"
        );
        if let Ok(Ok(MeshEvent::ControlEnvelope(inc))) =
            tokio::time::timeout(Duration::from_millis(100), events_b2.recv()).await
        {
            if inc.envelope.msg_type == "test.post_rekey" {
                break;
            }
        }
    }

    node_a.shutdown().await;
    node_b.shutdown().await;
}

// ---------------------------------------------------------------------------
// 7. Zero-Config Multicast Auto-Discovery on Loopback (No static_peers)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_multicast_autodiscovery_without_static_peers() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let dir_c = TempDir::new().unwrap();

    let key_shared = "lanx_k1_mcast_autodiscover_cluster_shared";
    let key_other = "lanx_k1_mcast_autodiscover_cluster_other";

    // Reserve an ephemeral port for shared multicast discovery within this test.
    let reservation = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let discovery_port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let options = |dir, name, key| {
        let mut opts = make_loopback_opts(dir, name, key, vec![]);
        opts.loopback_multicast_port = Some(discovery_port);
        opts
    };
    let node_a = NetManager::start(options(&dir_a, "mcast-a", key_shared))
        .await
        .unwrap();
    let node_b = NetManager::start(options(&dir_b, "mcast-b", key_shared))
        .await
        .unwrap();
    let node_c = NetManager::start(options(&dir_c, "mcast-c", key_other))
        .await
        .unwrap();

    wait_for_peer(&node_a, node_b.local_node_id(), Duration::from_secs(3)).await;
    wait_for_peer(&node_b, node_a.local_node_id(), Duration::from_secs(3)).await;

    // Wait briefly to confirm heartbeat RTT populates and Node C stays isolated.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if node_a
            .peer_info(node_b.local_node_id())
            .await
            .and_then(|p| p.rtt_us)
            .is_some()
        {
            break;
        }
        assert!(Instant::now() < deadline, "heartbeat rtt_us was not populated");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(node_a.connected_peers().await.len(), 1);
    assert_eq!(node_b.connected_peers().await.len(), 1);
    assert!(node_c.connected_peers().await.is_empty());

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_audio_round_trip_without_waiting_for_probe() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let key = "lanx_k1_loopback_audio_fastpath";
    let a = NetManager::start(make_loopback_opts(&dir_a, "speaker", key, vec![]))
        .await
        .unwrap();
    let mut events = a.subscribe_events();
    let b = NetManager::start(make_loopback_opts(&dir_b, "tap", key, a.local_addrs()))
        .await
        .unwrap();
    wait_for_peer(&a, b.local_node_id(), Duration::from_secs(4)).await;
    wait_for_peer(&b, a.local_node_id(), Duration::from_secs(4)).await;
    for frame in [
        wire::AudioFrame::pcm(
            7,
            1,
            wire::AUDIO_FLAG_STREAM_RESET,
            vec![0xab; wire::AUDIO_FRAME_PCM_BYTES],
        ),
        wire::AudioFrame::pcm(7, 2, wire::AUDIO_FLAG_SILENCE_KEEPALIVE, vec![]),
    ] {
        b.send_audio_frame(a.local_node_id(), &frame).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let MeshEvent::AudioFrame(audio) = events.recv().await.unwrap() {
                    break audio;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(received.from, b.local_node_id());
        assert_eq!(received.frame, frame);
        assert!(received.received_mono_us > 0);
    }
    b.shutdown().await;
    a.shutdown().await;
}
