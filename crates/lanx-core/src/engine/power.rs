use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{self, Instant, MissedTickBehavior};

use lanx_proto::rpc::PowerKeepAwakePayload;
use lanx_proto::wire::msg_type;
use lanx_proto::{cap, Envelope, NodeId, PowerConfig};

use super::EngineInner;

const POLL_INTERVAL: Duration = Duration::from_secs(1);

impl EngineInner {
    pub(super) async fn watch_power_keep_awake(
        self: Arc<Self>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let mut interval = time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_sent = HashMap::new();

        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                _ = interval.tick() => {}
            }

            self.reconcile_remote_keep_awake().await;

            // Keep a stalled control queue from delaying local power checks.
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                _ = time::timeout(POLL_INTERVAL, self.broadcast_keep_awake(&mut last_sent)) => {}
            }
        }

        let mut peers = self.remote_keep_awake_peers.lock().await;
        self.clear_remote_keep_awake(&mut peers).await;
    }

    async fn broadcast_keep_awake(&self, last_sent: &mut HashMap<NodeId, Instant>) {
        let (cfg, _) = self.config_store.snapshot();
        if !cfg
            .power
            .effective_broadcast_activity(&self.platform.platform_kind())
        {
            last_sent.clear();
            return;
        }

        let capable: HashSet<_> = self
            .mesh
            .connected_peers()
            .await
            .into_iter()
            .filter(|peer| {
                let policy =
                    cfg.effective_peer_policy(&peer.node_id.to_string(), &peer.device_name);
                peer.negotiated_caps.supports(cap::POWER_KEEP_AWAKE)
                    && policy.enabled
                    && policy.keep_awake_enabled
            })
            .map(|peer| peer.node_id)
            .collect();
        last_sent.retain(|id, _| capable.contains(id));

        let pulse_interval = Duration::from_secs(cfg.power.pulse_interval_secs);
        let now = Instant::now();
        let due: Vec<_> = capable
            .into_iter()
            .filter(|id| {
                last_sent
                    .get(id)
                    .map_or(true, |last| now.duration_since(*last) >= pulse_interval)
            })
            .collect();
        if due.is_empty() {
            return;
        }

        let Ok(Some(idle)) = self.platform.user_idle_duration().await else {
            return;
        };
        if idle >= Duration::from_secs(cfg.power.activity_idle_threshold_secs) {
            return;
        }

        let payload = PowerKeepAwakePayload {
            idle_ms: idle.as_millis() as u64,
            lease_secs: cfg.power.pulse_interval_secs.saturating_mul(2).max(30) as u32,
        };
        let Ok(envelope) = Envelope::notify(msg_type::POWER_KEEP_AWAKE, 0, &payload) else {
            return;
        };
        for peer in due {
            last_sent.insert(peer, Instant::now());
            let _ = self.mesh.send_control(peer, envelope.clone()).await;
        }
    }

    pub(super) async fn honor_remote_keep_awake(&self, from: NodeId) {
        let mut peers = self.remote_keep_awake_peers.lock().await;
        if *self.shutdown_rx.borrow() {
            return;
        }

        let (cfg, _) = self.config_store.snapshot();
        if !self.remote_keep_awake_allowed(&cfg.power).await {
            self.clear_remote_keep_awake(&mut peers).await;
            return;
        }

        let Some(peer) = self.mesh.peer_info(from).await else {
            return;
        };
        if !peer.negotiated_caps.supports(cap::POWER_KEEP_AWAKE) {
            return;
        }
        let reason = format!("lanx remote activity from {}", peer.device_name);
        match self.platform.declare_user_activity(&reason).await {
            Ok(true) => {
                peers.insert(from);
            }
            Ok(false) => {}
            Err(error) => tracing::debug!(%error, %from, "could not declare remote user activity"),
        }
    }

    pub(super) async fn remove_remote_keep_awake_peer(self: &Arc<Self>, peer: NodeId) {
        let mut peers = Arc::clone(&self.remote_keep_awake_peers).lock_owned().await;
        if peers.remove(&peer) && peers.is_empty() {
            let inner = Arc::clone(self);
            tokio::spawn(async move {
                inner.release_remote_user_activity().await;
                drop(peers);
            });
        }
    }

    pub(super) async fn reconcile_remote_keep_awake(&self) {
        let mut peers = self.remote_keep_awake_peers.lock().await;
        if peers.is_empty() {
            return;
        }
        let (cfg, _) = self.config_store.snapshot();
        if !self.remote_keep_awake_allowed(&cfg.power).await {
            self.clear_remote_keep_awake(&mut peers).await;
        }
    }

    async fn remote_keep_awake_allowed(&self, power: &PowerConfig) -> bool {
        if !power.effective_accept_remote_keep_awake(&self.platform.platform_kind()) {
            return false;
        }
        if power.only_on_ac_power {
            let source = self.platform.is_on_ac_power().await;
            if !matches!(source, Ok(Some(true))) {
                tracing::debug!(
                    ?source,
                    "ignoring remote user activity without confirmed AC power"
                );
                return false;
            }
        }
        true
    }

    async fn clear_remote_keep_awake(&self, peers: &mut HashSet<NodeId>) {
        if !peers.is_empty() {
            peers.clear();
            self.release_remote_user_activity().await;
        }
    }

    async fn release_remote_user_activity(&self) {
        if let Err(error) = self.platform.clear_user_activity().await {
            tracing::debug!(%error, "could not release remote user activity");
        }
    }
}
