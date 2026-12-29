//! Foundation contract crate for `lanx`: IDs, capability negotiation, live config schema,
//! wire framing & binary KVM codecs, USB HID chord tables, Agent/RPC DTOs, cross-crate traits,
//! and deterministic in-memory mocks.

pub mod caps;
pub mod config;
pub mod hid;
pub mod id;
pub mod kvm_capture;
pub mod mock;
pub mod rpc;
pub mod traits;
pub mod wire;

pub use caps::{cap, Capability, CapabilitySet, NegotiatedCap, NegotiatedCaps};
pub use config::{
    AudioConfig, ClipboardConfig, ConfigError, ConfigPatchOutcome, ConflictPolicy, CurveMode,
    HotkeyRuleConfig, KvmConfig, LanxConfig, NetworkConfig, NodeConfig, PeerPolicyConfig,
    PowerConfig, ScreenRect, SecurityConfig, SensitivityProfile, TargetSensitivityOverride,
    TopologyConfig, TransferConfig, VfsConfig, VfsMountConfig,
};
pub use hid::{HidError, KeyChord, ModifierMask, HID_PAGE_CONSUMER, HID_PAGE_KEYBOARD};
pub use id::{IdParseError, NodeId, PlatformKind, TraceId, TransferId};
pub use kvm_capture::{
    AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, KvmGateMode, NoopCaptureGuard, PanicReason,
};
pub use traits::{
    AudioCaptureGuard, AudioCaptureOptions, AudioCaptureStart, BulkStream, EngineControl,
    IncomingAudioFrame, IncomingEnvelope, IncomingKvmFrame, KvmBackend, LanxError, MeshEvent,
    MeshTransport, PeerConnectionInfo, PlatformAdapter,
};
pub use wire::{
    AudioFrame, BeaconClaims, BulkAccept, BulkAttach, BulkRecord, BulkVerifyStatus, ClientHello,
    Envelope, KvmFrame, KvmOp, PeerHandshakePayload, ResetReason, RpcError, ScreenEdge, ScrollUnit,
    ServerHello, TcpPreamble, TcpStreamRole, UdpHeader, UdpPktKind, WireError,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{InMemoryMeshHub, MockEngine, VirtualPlatform};
    use crate::rpc::*;
    use serde::Serialize;
    use std::time::Duration;

    #[test]
    fn node_id_roundtrip_json_and_msgpack() {
        let pubkey = [0xABu8; 32];
        let id = NodeId::from_ed25519_pubkey(&pubkey);
        let text = id.to_string();
        assert!(text.starts_with("n-"));
        assert_eq!(text.len(), 2 + 32);
        assert_eq!(text.parse::<NodeId>().unwrap(), id);

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<NodeId>(&json).unwrap(), id);

        let mp = rmp_serde::to_vec(&id).unwrap();
        assert_eq!(rmp_serde::from_slice::<NodeId>(&mp).unwrap(), id);
    }

    #[test]
    fn capability_intersection_handles_version_skew_and_extra_caps() {
        let local = CapabilitySet::from_vec(vec![
            Capability::new(cap::FILE_STREAM, 1, 3),
            Capability::new(cap::CLIPBOARD_TEXT, 1, 2),
            Capability::new("future.feature.v9", 3, 5),
            Capability::new("incompatible.cap", 2, 3),
        ]);
        let remote = CapabilitySet::from_vec(vec![
            Capability::new(cap::FILE_STREAM, 1, 2),
            Capability::new(cap::CLIPBOARD_TEXT, 2, 4),
            Capability::new("remote.only", 1, 1),
            Capability::new("incompatible.cap", 1, 1),
        ]);

        let negotiated = local.intersect(&remote);
        assert_eq!(negotiated.active_version(cap::FILE_STREAM), Some(2));
        assert_eq!(negotiated.active_version(cap::CLIPBOARD_TEXT), Some(2));
        assert!(!negotiated.supports("future.feature.v9"));
        assert!(!negotiated.supports("remote.only"));
        assert!(!negotiated.supports("incompatible.cap"));
        assert_eq!(negotiated.len(), 2);
    }

    #[test]
    fn omitted_security_and_telemetry_flags_use_private_defaults() {
        let cfg = LanxConfig::from_toml_str("[security]\n[kvm]\n").unwrap();
        assert!(!cfg.security.agent_exec_enabled);
        assert!(cfg.kvm.telemetry_redact_text_keys);

        let opt_in = LanxConfig::from_toml_str(
            "[security]\nagent_exec_enabled = true\n[kvm]\ntelemetry_redact_text_keys = false",
        )
        .unwrap();
        assert!(opt_in.security.agent_exec_enabled);
        assert!(!opt_in.kvm.telemetry_redact_text_keys);
    }

    #[test]
    fn config_defaults_and_rfc7396_merge_patch_and_validation() {
        let cfg = LanxConfig::default();
        assert!(!cfg.security.agent_exec_enabled);
        assert!(cfg.kvm.telemetry_redact_text_keys);
        assert!(!cfg.network.allow_overlay_subnets);
        assert_eq!(cfg.kvm.panic_hotkey, "Ctrl+Alt+Shift+Escape");
        cfg.validate().expect("default config must be valid");

        // Valid RFC 7396 patch modifying nested override and deleting an optional key via null
        let patch = serde_json::json!({
            "kvm": {
                "edge_dwell_ms": 50,
                "per_target_overrides": {
                    "macos": {
                        "base_gain": 1.65,
                        "accel_factor": null
                    }
                }
            }
        });
        let outcome = cfg.merge_patch(&patch).expect("valid merge patch");
        assert!(!outcome.rekey_triggered);
        assert!(!outcome.rebind_required);
        assert_eq!(outcome.candidate.kvm.edge_dwell_ms, 50);
        assert_eq!(
            outcome.candidate.kvm.per_target_overrides["macos"].base_gain,
            Some(1.65)
        );
        assert_eq!(
            outcome.candidate.kvm.per_target_overrides["macos"].accel_factor,
            None
        );
        assert!(outcome
            .changed_paths
            .contains(&"kvm.edge_dwell_ms".to_string()));
        assert!(outcome
            .changed_paths
            .contains(&"kvm.per_target_overrides.macos.base_gain".to_string()));

        // Re-key detection
        let rekey_patch = serde_json::json!({
            "security": { "cluster_key": LanxConfig::generate_cluster_key() }
        });
        let rekey_out = cfg.merge_patch(&rekey_patch).unwrap();
        assert!(rekey_out.rekey_triggered);
        let positional_security = serde_json::json!({
            "security": [LanxConfig::generate_cluster_key(), true, false, false]
        });
        assert!(cfg.merge_patch(&positional_security).is_err());

        // Invalid values must be rejected cleanly
        let bad_gain = serde_json::json!({
            "kvm": { "sensitivity_default": { "base_gain": 0.0 } }
        });
        assert!(cfg.merge_patch(&bad_gain).is_err());

        let bad_chord = serde_json::json!({
            "kvm": { "panic_hotkey": "Ctrl+NotARealKey" }
        });
        assert!(cfg.merge_patch(&bad_chord).is_err());

        let bad_cidr = serde_json::json!({
            "network": { "deny_interfaces": ["192.168.1.0/99"] }
        });
        assert!(cfg.merge_patch(&bad_cidr).is_err());

        let bad_non_loopback = serde_json::json!({
            "network": { "local_api_addr": "0.0.0.0:52691" }
        });
        assert!(cfg.merge_patch(&bad_non_loopback).is_err());
    }

    #[test]
    fn hid_chord_parsing_and_formatting() {
        let panic = hid::parse_chord("Ctrl+Alt+Shift+Escape").unwrap();
        assert_eq!(panic.hid_page, HID_PAGE_KEYBOARD);
        assert_eq!(panic.hid_usage, hid::key::ESCAPE);
        assert!(panic.modifiers.has_ctrl());
        assert!(panic.modifiers.has_alt());
        assert!(panic.modifiers.has_shift());
        assert_eq!(panic.to_string(), "Ctrl+Alt+Shift+Escape");

        // Canonical right-side modifier matching
        let right_mods = ModifierMask::RCTRL | ModifierMask::RALT | ModifierMask::RSHIFT;
        assert!(panic.matches_event(HID_PAGE_KEYBOARD, hid::key::ESCAPE, right_mods));

        // Consumer key chord
        let back = hid::parse_chord("Consumer:AC_Back").unwrap();
        assert_eq!(back.hid_page, HID_PAGE_CONSUMER);
        assert_eq!(back.hid_usage, hid::consumer::AC_BACK);
        assert_eq!(back.to_string(), "Consumer:AC_Back");

        // Mac alias Cmd+Shift+4
        let shot = hid::parse_chord("Cmd+Shift+4").unwrap();
        assert!(shot.modifiers.has_meta());
        assert!(shot.modifiers.has_shift());
        assert_eq!(shot.hid_usage, hid::key::NUM_4);

        // Plain text redaction helper
        assert!(hid::is_plain_text_key(
            HID_PAGE_KEYBOARD,
            hid::key::A,
            ModifierMask::LSHIFT
        ));
        assert!(!hid::is_plain_text_key(
            HID_PAGE_KEYBOARD,
            hid::key::C,
            ModifierMask::LCTRL
        ));

        // Invalid chords
        assert!(hid::parse_chord("").is_err());
        assert!(hid::parse_chord("Ctrl+Alt").is_err());
        assert!(hid::parse_chord("A+B").is_err());
    }

    #[test]
    fn envelope_and_forward_compat_unknown_fields_roundtrip() {
        #[derive(Serialize)]
        struct FutureEnvelopeV2 {
            msg_type: String,
            msg_id: u64,
            reply_to: Option<u64>,
            flags: u32,
            #[serde(with = "serde_bytes")]
            payload: Vec<u8>,
            future_trace_tag: String,
            future_priority: u8,
        }

        #[derive(Serialize)]
        struct FuturePingV2 {
            sent_mono_us: u64,
            future_jitter_hint: u32,
        }

        let payload_bytes = rmp_serde::to_vec_named(&FuturePingV2 {
            sent_mono_us: 123_456,
            future_jitter_hint: 7,
        })
        .unwrap();

        let future_env = FutureEnvelopeV2 {
            msg_type: wire::msg_type::SYS_PING.to_string(),
            msg_id: 42,
            reply_to: None,
            flags: wire::FLAG_REQUEST,
            payload: payload_bytes,
            future_trace_tag: "v2-extra".to_string(),
            future_priority: 3,
        };

        let encoded = rmp_serde::to_vec_named(&future_env).unwrap();
        let decoded = Envelope::decode(&encoded).expect("v1 must ignore unknown v2 envelope keys");
        assert_eq!(decoded.msg_type, wire::msg_type::SYS_PING);
        assert_eq!(decoded.msg_id, 42);
        assert!(decoded.is_request());

        let ping: PingPayload = decoded
            .decode_payload()
            .expect("v1 payload must ignore unknown v2 fields");
        assert_eq!(ping.sent_mono_us, 123_456);
    }

    #[test]
    fn kvm_frame_and_bulk_record_binary_roundtrip_with_unknown_opcode() {
        let frames = vec![
            KvmFrame::new(
                10,
                5000,
                KvmOp::MouseMoveRel {
                    dx: -14,
                    dy: 27,
                    rem_x_q7: 12,
                    rem_y_q7: -5,
                },
            )
            .with_flags(wire::KVM_FLAG_WANT_TELEMETRY_ACK),
            KvmFrame::new(
                11,
                5500,
                KvmOp::KeyEvent {
                    hid_page: HID_PAGE_KEYBOARD,
                    hid_usage: hid::key::C,
                    down: true,
                    mods: ModifierMask::LCTRL.bits(),
                },
            ),
            KvmFrame::new(
                12,
                6000,
                KvmOp::Unknown {
                    opcode: 0xFE,
                    payload: vec![1, 2, 3, 4],
                },
            ),
            KvmFrame::new(
                13,
                6500,
                KvmOp::TelemetryAck {
                    orig_trace_id: 10,
                    handle_delay_us: 320,
                    cursor_x: 1284,
                    cursor_y: 612,
                    clamped_edge: 0,
                    ok: true,
                },
            ),
        ];

        let mut combined = Vec::new();
        for f in &frames {
            combined.extend_from_slice(&f.encode());
        }
        let decoded = KvmFrame::decode_all(&combined).unwrap();
        assert_eq!(decoded, frames);

        // BulkRecord round-trips
        let chunk = BulkRecord::FileChunk {
            file_idx: 2,
            offset: 65536,
            data: vec![9, 8, 7, 6],
        };
        assert_eq!(BulkRecord::decode(&chunk.encode()).unwrap(), chunk);

        let end = BulkRecord::FileEnd {
            file_idx: 2,
            total_bytes: 65540,
            blake3_digest: [0x55; 32],
        };
        assert_eq!(BulkRecord::decode(&end.encode()).unwrap(), end);

        let verified = BulkRecord::FileVerified {
            file_idx: 2,
            status: BulkVerifyStatus::Ok,
            saved_path: "/Downloads/Lanx/test.bin".to_string(),
        };
        assert_eq!(BulkRecord::decode(&verified.encode()).unwrap(), verified);
    }

    #[tokio::test]
    async fn in_memory_mesh_and_mock_engine_smoke_test() {
        let hub = InMemoryMeshHub::new();
        let id_a = NodeId::new_random();
        let id_b = NodeId::new_random();
        let caps = CapabilitySet::phase1_defaults(true, true);

        let node_a = hub.add_node(id_a, "win-a", PlatformKind::Windows, caps.clone());
        let node_b = hub.add_node(id_b, "mac-b", PlatformKind::Macos, caps);

        assert_eq!(node_a.connected_peers().await.len(), 1);
        assert_eq!(node_b.connected_peers().await.len(), 1);

        // Bulk stream ticket exchange
        let ticket = [0x42u8; 32];
        let rx_stream_fut = node_b
            .register_bulk_ticket(id_a, ticket, Duration::from_secs(5))
            .await
            .unwrap();
        let mut sender = node_a.open_bulk_stream(id_b, ticket).await.unwrap();
        let mut receiver = rx_stream_fut.await.unwrap();

        let rec = BulkRecord::FileChunk {
            file_idx: 0,
            offset: 0,
            data: b"lanx-hello".to_vec(),
        };
        sender.send_record(&rec).await.unwrap();
        assert_eq!(receiver.recv_record().await.unwrap(), Some(rec));

        // VirtualPlatform PNG & cursor
        let plat = VirtualPlatform::new(PlatformKind::Macos);
        let shot = plat.screenshot(0, 1920).await.unwrap();
        assert!(shot.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        // MockEngine stateful patch + synthetic inject + telemetry
        let engine = MockEngine::new();
        let devs = engine
            .list_devices(ListDevicesRequest::default())
            .await
            .unwrap();
        assert_eq!(devs.devices.len(), 3);

        let patched = engine
            .patch_config(PatchConfigRequest {
                device: "macbook-pro".to_string(),
                patch: serde_json::json!({ "kvm": { "edge_dwell_ms": 42 } }),
                dry_run: false,
            })
            .await
            .unwrap();
        assert_eq!(patched.generation, 2);

        let inj = engine
            .inject_input(InputInjectRequest {
                device: "macbook-pro".to_string(),
                route_via_kvm: true,
                steps: vec![InputInjectStep {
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
                }],
            })
            .await
            .unwrap();
        assert_eq!(inj.steps_executed, 1);

        let tel = engine
            .tail_input_events(TailInputEventsRequest::default())
            .await
            .unwrap();
        assert_eq!(tel.events.len(), 1);
        assert_eq!(
            tel.summary
                .matched_hotkey_rules
                .get("win_ctrl_c_to_mac_cmd_c"),
            Some(&1)
        );
    }

    #[test]
    fn beacon_claims_msgpack_roundtrip() {
        let claims = BeaconClaims {
            wire_versions: vec![1],
            node_id: NodeId::new_random(),
            instance_id: vec![0x11; 16],
            beacon_seq: 7,
            tcp_port: 52690,
            device_name: "win-workstation".to_string(),
            platform: PlatformKind::Windows,
            cap_digest: vec![0xAA; 8],
        };
        let encoded = claims.encode().unwrap();
        let decoded = BeaconClaims::decode(&encoded).unwrap();
        assert_eq!(decoded, claims);
    }
}
