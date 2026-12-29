use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lanx_core::LanxEngine;
use lanx_proto::mock::{InMemoryMesh, InMemoryMeshHub, VirtualPlatform};
use lanx_proto::rpc::{PingPayload, PowerKeepAwakePayload};
use lanx_proto::wire::msg_type;
use lanx_proto::{
    cap, CapabilitySet, Envelope, LanxConfig, MeshEvent, MeshTransport, NodeId, PlatformKind,
};
use tempfile::TempDir;
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout};

const ACTIVE_IDLE: Duration = Duration::from_millis(225);
const IDLE_THRESHOLD: Duration = Duration::from_secs(60);
const OBSERVE_TICKS: Duration = Duration::from_millis(1250);
const DEADLINE: Duration = Duration::from_secs(5);

struct TestNode {
    mesh: Arc<InMemoryMesh>,
    platform: Arc<VirtualPlatform>,
    config: LanxConfig,
}

impl TestNode {
    fn new(
        hub: &Arc<InMemoryMeshHub>,
        name: &str,
        kind: PlatformKind,
        caps: CapabilitySet,
    ) -> Self {
        let mesh = hub.add_node(NodeId::new_random(), name, kind.clone(), caps);
        let platform = Arc::new(VirtualPlatform::new(kind));
        let mut config = LanxConfig::initialized();
        config.node.device_name = name.into();
        config.clipboard.auto_sync = false;
        Self {
            mesh,
            platform,
            config,
        }
    }

    fn id(&self) -> NodeId {
        self.mesh.local_node_id()
    }

    async fn start(&self, root: &Path) -> Arc<LanxEngine> {
        let config_path = root.join(format!("{}.toml", self.config.node.device_name));
        LanxEngine::start(
            config_path,
            self.config.clone(),
            self.mesh.clone(),
            self.platform.clone(),
        )
        .await
        .unwrap()
    }
}

struct TestPair {
    root: TempDir,
    hub: Arc<InMemoryMeshHub>,
    win: TestNode,
    mac: TestNode,
}

impl TestPair {
    fn new(mac_on_ac: Option<bool>) -> Self {
        let root = TempDir::new().unwrap();
        let hub = InMemoryMeshHub::new();
        let caps = CapabilitySet::phase1_defaults(true, true);
        let win = TestNode::new(&hub, "workstation", PlatformKind::Windows, caps.clone());
        let mac = TestNode::new(&hub, "macbook", PlatformKind::Macos, caps);
        win.platform.set_user_idle_duration(Some(ACTIVE_IDLE));
        win.platform.set_on_ac_power(Some(true));
        mac.platform.set_on_ac_power(mac_on_ac);
        mac.platform.set_user_idle_duration(Some(ACTIVE_IDLE));
        Self {
            root,
            hub,
            win,
            mac,
        }
    }

    async fn start(&self) -> (Arc<LanxEngine>, Arc<LanxEngine>) {
        let mac = self.mac.start(self.root.path()).await;
        let win = self.win.start(self.root.path()).await;
        (win, mac)
    }
}

async fn next_pulse(events: &mut broadcast::Receiver<MeshEvent>) -> PowerKeepAwakePayload {
    loop {
        if let MeshEvent::ControlEnvelope(message) = events.recv().await.unwrap() {
            if message.envelope.msg_type == msg_type::POWER_KEEP_AWAKE {
                return message.envelope.decode_payload().unwrap();
            }
        }
    }
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    timeout(DEADLINE, async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for user activity state");
}

// A ping queued immediately after a pulse completes once the receiving engine has handled it.
async fn flush_events(sender: &LanxEngine, target: NodeId) {
    let body = rmp_serde::to_vec_named(&PingPayload { sent_mono_us: 1 }).unwrap();
    let reply = sender
        .send_raw_rpc(target, msg_type::SYS_PING, body, DEADLINE)
        .await
        .unwrap();
    assert_eq!(reply.msg_type, msg_type::SYS_PONG);
}

#[tokio::test]
async fn windows_pulses_reach_mac_on_ac_only_below_idle_threshold() {
    let mut pair = TestPair::new(Some(true));
    pair.win.config.power.pulse_interval_secs = 5;
    pair.win
        .platform
        .set_user_idle_duration(Some(IDLE_THRESHOLD));
    let mut mac_events = pair.mac.mesh.subscribe_events();
    let (_win, _mac) = pair.start().await;

    assert!(timeout(OBSERVE_TICKS, next_pulse(&mut mac_events))
        .await
        .is_err());
    assert!(pair.mac.platform.user_activity_declarations().is_empty());

    pair.win.platform.set_user_idle_duration(Some(ACTIVE_IDLE));
    let pulse = timeout(DEADLINE, next_pulse(&mut mac_events))
        .await
        .unwrap();
    assert_eq!(
        pulse,
        PowerKeepAwakePayload {
            idle_ms: ACTIVE_IDLE.as_millis() as u64,
            lease_secs: 30
        }
    );
    wait_for(|| !pair.mac.platform.user_activity_declarations().is_empty()).await;
    assert_eq!(
        pair.mac.platform.user_activity_declarations(),
        ["lanx remote activity from workstation"]
    );
    assert!(timeout(OBSERVE_TICKS, next_pulse(&mut mac_events))
        .await
        .is_err());
    assert_eq!(
        timeout(DEADLINE, next_pulse(&mut mac_events))
            .await
            .unwrap(),
        pulse
    );
    wait_for(|| pair.mac.platform.user_activity_declarations().len() == 2).await;
}

#[tokio::test]
async fn remote_activity_requires_confirmed_ac_by_default() {
    for power_source in [Some(false), None] {
        let pair = TestPair::new(power_source);
        let mut mac_events = pair.mac.mesh.subscribe_events();
        let (win, _mac) = pair.start().await;
        timeout(DEADLINE, next_pulse(&mut mac_events))
            .await
            .unwrap();
        flush_events(&win, pair.mac.id()).await;
        assert!(pair.mac.platform.user_activity_declarations().is_empty());
        assert_eq!(pair.mac.platform.user_activity_clear_count(), 0);
    }
}

#[tokio::test]
async fn switching_to_battery_releases_activity_without_another_pulse() {
    let pair = TestPair::new(Some(true));
    let (_win, _mac) = pair.start().await;
    wait_for(|| !pair.mac.platform.user_activity_declarations().is_empty()).await;

    pair.win
        .platform
        .set_user_idle_duration(Some(IDLE_THRESHOLD));
    pair.mac.platform.set_on_ac_power(Some(false));
    wait_for(|| pair.mac.platform.user_activity_clear_count() == 1).await;
    assert_eq!(pair.mac.platform.user_activity_declarations().len(), 1);
}

#[tokio::test]
async fn mac_does_not_broadcast_and_windows_does_not_accept_by_default() {
    let pair = TestPair::new(Some(true));
    let mut win_events = pair.win.mesh.subscribe_events();
    let (win, mac) = pair.start().await;
    assert!(timeout(OBSERVE_TICKS, next_pulse(&mut win_events))
        .await
        .is_err());

    // Deliver a well-formed pulse directly to also exercise the Windows receive default.
    let payload = PowerKeepAwakePayload {
        idle_ms: 225,
        lease_secs: 30,
    };
    let env = Envelope::notify(msg_type::POWER_KEEP_AWAKE, 0, &payload).unwrap();
    pair.mac
        .mesh
        .send_control(pair.win.id(), env)
        .await
        .unwrap();
    flush_events(&mac, pair.win.id()).await;
    assert!(pair.win.platform.user_activity_declarations().is_empty());
    assert_eq!(pair.win.platform.user_activity_clear_count(), 0);
    win.shutdown();
}

#[tokio::test]
async fn legacy_peer_without_capability_never_receives_pulses() {
    let pair = TestPair::new(Some(true));
    let mut legacy_caps = CapabilitySet::phase1_defaults(true, true);
    legacy_caps.remove(cap::POWER_KEEP_AWAKE);
    let legacy = TestNode::new(&pair.hub, "test-phone", PlatformKind::Android, legacy_caps);
    let mut legacy_events = legacy.mesh.subscribe_events();
    let (_win, _mac) = pair.start().await;
    tokio::join!(
        wait_for(|| !pair.mac.platform.user_activity_declarations().is_empty()),
        async {
            assert!(timeout(OBSERVE_TICKS, next_pulse(&mut legacy_events))
                .await
                .is_err())
        },
    );
}

#[tokio::test]
async fn only_the_last_activity_peer_disconnect_releases_the_assertion() {
    let pair = TestPair::new(Some(true));
    let other = TestNode::new(
        &pair.hub,
        "second-workstation",
        PlatformKind::Windows,
        CapabilitySet::phase1_defaults(true, true),
    );
    other.platform.set_user_idle_duration(Some(ACTIVE_IDLE));
    let (_win, _mac) = pair.start().await;
    let other_engine = other.start(pair.root.path()).await;
    wait_for(|| pair.mac.platform.user_activity_declarations().len() == 2).await;

    pair.hub.remove_node(pair.win.id());
    flush_events(&other_engine, pair.mac.id()).await;
    assert_eq!(pair.mac.platform.user_activity_clear_count(), 0);

    pair.hub.remove_node(other.id());
    wait_for(|| pair.mac.platform.user_activity_clear_count() == 1).await;
}

#[tokio::test]
async fn disabling_acceptance_in_the_config_file_releases_the_assertion() {
    let pair = TestPair::new(Some(true));
    let (_win, mac) = pair.start().await;
    wait_for(|| !pair.mac.platform.user_activity_declarations().is_empty()).await;

    let mut disabled = pair.mac.config.clone();
    disabled.power.accept_remote_keep_awake = Some(false);
    std::fs::write(mac.config_path(), disabled.to_toml_string().unwrap()).unwrap();
    wait_for(|| pair.mac.platform.user_activity_clear_count() == 1).await;
    assert_eq!(
        mac.config_store()
            .snapshot()
            .0
            .power
            .accept_remote_keep_awake,
        Some(false)
    );
}

#[tokio::test]
async fn power_override_allows_activity_on_battery_and_shutdown_clears_it() {
    let mut pair = TestPair::new(Some(false));
    pair.mac.config.power.only_on_ac_power = false;
    let (_win, mac) = pair.start().await;
    wait_for(|| !pair.mac.platform.user_activity_declarations().is_empty()).await;
    mac.shutdown();
    wait_for(|| pair.mac.platform.user_activity_clear_count() == 1).await;
}
