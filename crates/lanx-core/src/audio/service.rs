use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lanx_proto::rpc::{
    AudioControlAction as Action, AudioControlRequest, AudioControlResponse,
    AudioPeerStreamState as State, DeviceSummary, ManageAudioOverviewResponse,
    ManagedAudioPeerStatus,
};
use lanx_proto::wire::{
    msg_type, AUDIO_CHANNELS, AUDIO_FLAG_SILENCE_KEEPALIVE, AUDIO_FLAG_STREAM_RESET,
    AUDIO_FRAME_MS, AUDIO_FRAME_PCM_BYTES, AUDIO_SAMPLE_RATE_HZ,
};
use lanx_proto::{
    cap, AudioCaptureGuard, AudioCaptureOptions, AudioFrame, Envelope, LanxConfig, LanxError,
    MeshTransport, NodeId, PeerConnectionInfo,
};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use super::super::EngineInner;
use super::mixer::AudioMixer;
use super::win_wasapi::Playback;

const LEASE: u16 = 15;
const RENEW: Duration = Duration::from_secs(5);

fn control(action: Action, mute_local_speaker: bool, mute_on_disconnect: bool) -> AudioControlRequest {
    AudioControlRequest {
        action,
        sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
        channels: AUDIO_CHANNELS,
        frame_ms: AUDIO_FRAME_MS,
        mute_local_speaker,
        lease_secs: LEASE,
        mute_on_disconnect,
        mute_system_now: false,
    }
}

fn stop_control(mute_system_now: bool) -> AudioControlRequest {
    AudioControlRequest {
        mute_system_now,
        ..control(Action::Stop, false, false)
    }
}

fn supports(peer: &PeerConnectionInfo, direction: &str) -> bool {
    peer.negotiated_caps
        .get(cap::AUDIO_STREAM)
        .and_then(|cap| cap.remote_params.get(direction))
        .and_then(|v| v.as_bool())
        == Some(true)
}

struct Capture {
    owner: NodeId,
    deadline: Instant,
    muted: bool,
    mute_on_disconnect: bool,
    guard: Box<dyn AudioCaptureGuard>,
    task: JoinHandle<()>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.task.abort();
        self.guard.stop();
    }
}

fn teardown_capture(capture: Capture, mute_system: bool) {
    if !mute_system {
        return;
    }
    // Keep both the tap and its PCM consumer alive until the synchronous OS
    // mute has completed. Never run a platform command on a Tokio worker.
    tokio::task::spawn_blocking(move || {
        if let Err(error) = capture.guard.mute_system_output() {
            tracing::warn!(%error, peer = %capture.owner, "could not mute system output before releasing audio capture");
        }
        drop(capture);
    });
}

struct Subscription {
    since: Instant,
    muted: bool,
    mute_on_disconnect: bool,
    active: bool,
    error: Option<String>,
    pending: Option<u64>,
}

pub(in crate::engine) struct AudioService {
    pub(in crate::engine) mixer: Arc<AudioMixer>,
    playback: Playback,
    subscriptions: Mutex<HashMap<NodeId, Subscription>>,
    capture: Mutex<Option<Capture>>,
    pub(in crate::engine) control_tx: mpsc::Sender<lanx_proto::IncomingEnvelope>,
    capture_epoch: AtomicU64,
    reconcile: tokio::sync::Mutex<()>,
    pub(in crate::engine) changed: Notify,
    stopped: AtomicBool,
}

impl AudioService {
    pub(in crate::engine) fn new(
        mixer: Arc<AudioMixer>,
        control_tx: mpsc::Sender<lanx_proto::IncomingEnvelope>,
    ) -> Self {
        Self {
            mixer,
            playback: Playback::default(),
            subscriptions: Mutex::default(),
            capture: Mutex::default(),
            control_tx,
            capture_epoch: AtomicU64::new(0),
            reconcile: tokio::sync::Mutex::new(()),
            changed: Notify::new(),
            stopped: AtomicBool::new(false),
        }
    }

    fn stop_capture(&self, owner: Option<NodeId>, disconnect: bool) {
        let mut slot = self.capture.lock().expect("audio capture");
        // Also invalidate a start still waiting for the system permission prompt.
        if owner.is_none() || slot.is_none() || slot.as_ref().map(|c| c.owner) == owner {
            self.capture_epoch.fetch_add(1, Ordering::AcqRel);
            if let Some(capture) = slot.take() {
                drop(slot);
                let mute = disconnect && capture.mute_on_disconnect;
                teardown_capture(capture, mute);
            }
        }
    }

    pub(in crate::engine) fn disconnect(&self, peer: NodeId) {
        self.stop_capture(Some(peer), true);
        self.subscriptions
            .lock()
            .expect("audio peers")
            .remove(&peer);
        self.changed.notify_one();
    }

    fn finish(&self) -> Vec<(NodeId, bool)> {
        self.stopped.store(true, Ordering::Release);
        self.stop_capture(None, false);
        let mut subscriptions = self.subscriptions.lock().expect("audio peers");
        self.playback.set_running(false, &self.mixer);
        subscriptions
            .drain()
            .map(|(id, sub)| (id, sub.mute_on_disconnect))
            .collect()
    }
}

impl EngineInner {
    pub(in crate::engine) async fn apply_audio_config(self: &Arc<Self>, cfg: &LanxConfig) {
        if !cfg.audio.enabled {
            self.audio.stop_capture(None, false);
        }
        // Queue Stop while disabled peers still have a control connection.
        self.reconcile_audio(false).await;
    }

    pub(in crate::engine) async fn watch_audio(self: Arc<Self>) {
        let mut shutdown = self.shutdown_rx.clone();
        let mut watchdog = tokio::time::interval(Duration::from_secs(1));
        let mut renew = tokio::time::interval(RENEW);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = watchdog.tick() => {
                    let expired = self.audio.capture.lock().expect("audio capture")
                        .take_if(|c| Instant::now() >= c.deadline || c.task.is_finished());
                    if let Some(capture) = expired {
                        let mute = capture.mute_on_disconnect;
                        teardown_capture(capture, mute);
                    }
                }
                _ = renew.tick() => self.reconcile_audio(true).await,
                _ = self.audio.changed.notified() => self.reconcile_audio(false).await,
            }
        }
    }

    pub(in crate::engine) async fn reconcile_audio(self: &Arc<Self>, renew: bool) {
        let _serial = self.audio.reconcile.lock().await;
        let peers = self.mesh.connected_peers().await;
        let (cfg, _) = self.config_store.snapshot();
        let mut stops = Vec::new();
        {
            let mut channels = HashMap::new();
            let mut commands = vec![];
            let mut subscriptions = self.audio.subscriptions.lock().expect("audio peers");
            if self.audio.stopped.load(Ordering::Acquire) {
                return;
            }
            for peer in peers {
                let id = peer.node_id;
                let name = self.peer_device_name(&peer);
                let policy = cfg.effective_peer_policy(&id.to_string(), &name);
                if !cfg!(windows)
                    || !cfg.audio.enabled
                    || !policy.enabled
                    || !policy.audio_enabled
                    || !supports(&peer, "capture")
                {
                    if let Some(sub) = subscriptions.remove(&id) {
                        // Releasing audio on a connected, enabled peer restores playback.
                        stops.push((id, !policy.enabled && sub.mute_on_disconnect));
                    }
                    continue;
                }
                let mute = policy.audio_mute_remote_speaker;
                let mute_on_disconnect = policy.audio_mute_remote_on_disconnect;
                channels.insert(id, (name, policy));
                let entry = subscriptions.entry(id).or_insert_with(|| Subscription {
                    since: Instant::now(),
                    muted: mute,
                    mute_on_disconnect,
                    active: false,
                    error: None,
                    pending: None,
                });
                if entry.pending.is_some()
                    || (!renew
                        && entry.muted == mute
                        && entry.mute_on_disconnect == mute_on_disconnect
                        && (entry.active || entry.error.is_some()))
                {
                    continue;
                }
                let action = if entry.active {
                    Action::Renew
                } else {
                    Action::Start
                };
                let token = self.next_id();
                entry.pending = Some(token);
                entry.muted = mute;
                entry.mute_on_disconnect = mute_on_disconnect;
                commands.push((peer, control(action, mute, mute_on_disconnect), token));
            }
            subscriptions.retain(|id, sub| {
                if channels.contains_key(id) {
                    return true;
                }
                stops.push((*id, sub.mute_on_disconnect));
                false
            });
            let enabled = !channels.is_empty();
            self.audio.mixer.configure(&cfg.audio, channels);
            self.audio.playback.set_running(enabled, &self.audio.mixer);
            for (peer, req, token) in commands {
                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    let id = peer.node_id;
                    if !inner
                        .audio
                        .subscriptions
                        .lock()
                        .expect("audio peers")
                        .get(&id)
                        .is_some_and(|s| s.pending == Some(token))
                    {
                        return;
                    }
                    let response = inner
                        .call_peer_rpc::<_, AudioControlResponse>(
                            &peer,
                            Some(cap::AUDIO_STREAM),
                            msg_type::AUDIO_CONTROL,
                            &req,
                            Duration::from_secs(4),
                        )
                        .await;
                    let mut peers = inner.audio.subscriptions.lock().expect("audio peers");
                    let Some(sub) = peers.get_mut(&id).filter(|s| s.pending == Some(token)) else {
                        return;
                    };
                    sub.pending = None;
                    sub.error = match response {
                        Ok(resp) if resp.active && resp.capturing => resp.error,
                        Ok(resp) => Some(resp.error.unwrap_or_else(|| "远端采集已停止".into())),
                        Err(err) => Some(err.to_string()),
                    };
                    sub.active = sub.error.is_none();
                    // Catch a mute change that arrived during this RPC.
                    inner.audio.changed.notify_one();
                });
            }
        }
        // Enqueue stops before the next reconciliation can start a new lease.
        for (id, mute_system_now) in stops {
            if let Ok(env) = Envelope::notify(
                msg_type::AUDIO_CONTROL,
                self.next_id(),
                &stop_control(mute_system_now),
            ) {
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    self.mesh.send_control(id, env),
                )
                .await;
            }
        }
    }

    fn notify_audio_stop(&self, id: NodeId, mute_system_now: bool) {
        if let (Ok(runtime), Ok(env)) = (
            tokio::runtime::Handle::try_current(),
            Envelope::notify(
                msg_type::AUDIO_CONTROL,
                self.next_id(),
                &stop_control(mute_system_now),
            ),
        ) {
            let mesh = self.mesh.clone();
            runtime.spawn(async move {
                let _ = mesh.send_control(id, env).await;
            });
        }
    }

    pub(in crate::engine) fn stop_audio(&self) {
        for (id, mute_system_now) in self.audio.finish() {
            self.notify_audio_stop(id, mute_system_now);
        }
    }

    pub(in crate::engine) async fn drain_audio(self: &Arc<Self>) {
        let _serial = self.audio.reconcile.lock().await;
        let mut stops = tokio::task::JoinSet::new();
        for (id, mute_system_now) in self.audio.finish() {
            let inner = Arc::clone(self);
            stops.spawn(async move {
                if let Some(peer) = inner.mesh.peer_info(id).await {
                    let _ = inner
                        .call_peer_rpc::<_, AudioControlResponse>(
                            &peer,
                            None,
                            msg_type::AUDIO_CONTROL,
                            &stop_control(mute_system_now),
                            Duration::from_secs(1),
                        )
                        .await;
                }
            });
        }
        while stops.join_next().await.is_some() {}
    }

    pub(in crate::engine) async fn audio_control(
        &self,
        from: NodeId,
        req: AudioControlRequest,
    ) -> Result<AudioControlResponse, LanxError> {
        let mut response = AudioControlResponse {
            active: false,
            capturing: false,
            muted_local_speaker: false,
            sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
            channels: AUDIO_CHANNELS,
            error: None,
        };
        if req.action == Action::Stop {
            self.audio.stop_capture(Some(from), req.mute_system_now);
            return Ok(response);
        }
        let epoch = self.audio.capture_epoch.load(Ordering::Acquire);
        let peer = self
            .mesh
            .peer_info(from)
            .await
            .ok_or_else(|| LanxError::Disconnected(from.to_string()))?;
        if !self.platform.audio_capture_supported() || !supports(&peer, "playback") {
            return Err(LanxError::capability_unsupported(cap::AUDIO_STREAM));
        }
        let (cfg, _) = self.config_store.snapshot();
        if !cfg.audio.enabled
            || cfg.is_peer_disabled(&from.to_string(), &peer.device_name)
            || self.audio.stopped.load(Ordering::Acquire)
        {
            return Err(LanxError::permission_denied("音频汇聚已停用"));
        }
        if (req.sample_rate_hz, req.channels, req.frame_ms)
            != (AUDIO_SAMPLE_RATE_HZ, AUDIO_CHANNELS, AUDIO_FRAME_MS)
        {
            return Err(LanxError::invalid_request("expected 48 kHz stereo, 5 ms"));
        }
        let lease = if req.lease_secs == 0 {
            LEASE
        } else {
            req.lease_secs.clamp(5, 60)
        };
        let deadline = Instant::now() + Duration::from_secs(lease.into());
        // REMOTE_SUBMIX keeps the local speaker muted for the entire lease,
        // including renewals that request local playback.
        let mute = req.mute_local_speaker
            || self.platform.platform_kind() == lanx_proto::PlatformKind::Android;
        {
            let mut slot = self.audio.capture.lock().expect("audio capture");
            if let Some(c) = slot.as_mut() {
                if c.owner != from {
                    return Err(LanxError::permission_denied("音频正在由其他设备接收"));
                }
                if mute != c.muted {
                    if let Err(err) = c.guard.set_mute_local_speaker(mute) {
                        slot.take();
                        return Err(err);
                    }
                    c.muted = mute;
                }
                c.deadline = deadline;
                c.mute_on_disconnect = req.mute_on_disconnect;
                response.active = true;
                response.capturing = true;
                response.muted_local_speaker = c.muted;
                return Ok(response);
            }
        }
        if req.action == Action::Renew {
            return Ok(response);
        }
        let start = self
            .platform
            .start_audio_capture(AudioCaptureOptions {
                sample_rate_hz: req.sample_rate_hz,
                channels: req.channels,
                frame_ms: req.frame_ms,
                mute_local_speaker: mute,
            })
            .await?;
        // A permission dialog can outlive the requesting session or its lease.
        let connected = self.mesh.peer_info(from).await.is_some();
        let mut slot = self.audio.capture.lock().expect("audio capture");
        if !connected
            || self.audio.capture_epoch.load(Ordering::Acquire) != epoch
            || self.audio.stopped.load(Ordering::Acquire)
            || Instant::now() >= deadline
        {
            start.guard.stop();
            return Err(LanxError::Disconnected(from.to_string()));
        }
        response.active = true;
        response.capturing = true;
        response.muted_local_speaker = start.actual_muted_local;
        *slot = Some(Capture {
            owner: from,
            deadline,
            muted: start.actual_muted_local,
            mute_on_disconnect: req.mute_on_disconnect,
            guard: start.guard,
            task: tokio::spawn(forward(self.mesh.clone(), from, start.rx)),
        });
        Ok(response)
    }

    pub(in crate::engine) async fn audio_overview(&self) -> ManageAudioOverviewResponse {
        let (cfg, _) = self.config_store.snapshot();
        let online = self.mesh.connected_peers().await;
        let mut known = self.known_peers.snapshot();
        known.remove(&self.mesh.local_node_id().to_string());
        let mut peers = Vec::new();
        for peer in online {
            known.remove(&peer.node_id.to_string());
            peers.push(self.audio_status(&cfg, self.peer_to_summary(&peer), Some(&peer)));
        }
        for record in known.into_values() {
            peers.push(self.audio_status(&cfg, record.device, None));
        }
        peers.sort_by_key(|p| (!p.online, p.device_name.clone(), p.node_id.to_string()));
        let output = self.audio.playback.status();
        ManageAudioOverviewResponse {
            config: cfg.audio.clone(),
            playback_supported: cfg!(windows),
            playback_active: output.active,
            output_device_name: output.name,
            playback_error: output.error,
            active_streams: peers
                .iter()
                .filter(|p| matches!(p.stream_state, State::Streaming | State::Silent))
                .count(),
            kvm_active_target: self.kvm.active_target(),
            peers,
        }
    }

    fn audio_status(
        &self,
        cfg: &LanxConfig,
        device: DeviceSummary,
        peer: Option<&PeerConnectionInfo>,
    ) -> ManagedAudioPeerStatus {
        let id = device.node_id;
        let p = cfg.effective_peer_policy(&id.to_string(), &device.device_name);
        let capture_supported = peer.is_some_and(|peer| supports(peer, "capture"));
        let meter = self.audio.mixer.meter(id);
        let subscriptions = self.audio.subscriptions.lock().expect("audio peers");
        let sub = subscriptions.get(&id);
        let mut last_error = None;
        let state = if peer.is_none() {
            State::Inactive
        } else if !capture_supported || !cfg!(windows) {
            State::Unsupported
        } else if !cfg.audio.enabled || !p.enabled || !p.audio_enabled {
            State::Inactive
        } else if let Some(sub) = sub {
            last_error = sub.error.clone();
            if last_error.is_some() {
                State::Error
            } else if meter.last_packet.unwrap_or(sub.since).elapsed() > RENEW {
                last_error = Some("未收到音频，请检查 UDP 连接和系统音频录制权限".into());
                State::Error
            } else if meter.last_packet.is_none() {
                State::Connecting
            } else if meter.silent {
                State::Silent
            } else {
                State::Streaming
            }
        } else {
            State::Connecting
        };
        ManagedAudioPeerStatus {
            node_id: id,
            device_name: device.device_name,
            platform: device.platform,
            online: peer.is_some(),
            udp_fastpath_active: peer.is_some_and(|peer| peer.udp_fastpath_active),
            rtt_us: peer.and_then(|peer| peer.rtt_us),
            capture_supported,
            audio_enabled: p.audio_enabled,
            audio_volume: p.audio_volume,
            audio_muted: p.audio_muted,
            audio_mute_remote_speaker: p.audio_mute_remote_speaker,
            audio_mute_remote_on_disconnect: p.audio_mute_remote_on_disconnect,
            stream_state: state,
            active_gain_percent: meter.active_gain_percent,
            peak_level: meter.peak_level,
            buffer_ms: meter.buffer_ms,
            packets_rx: meter.packets_rx,
            packets_lost: meter.packets_lost,
            loss_percent: meter.loss_percent,
            last_error,
        }
    }
}

async fn forward(mesh: Arc<dyn MeshTransport>, peer: NodeId, mut rx: mpsc::Receiver<Vec<u8>>) {
    let stream = rand::random();
    let mut seq = 0u32;
    let mut zeros = 0u32;
    let mut reset = true;
    while let Some(pcm) = rx.recv().await {
        if pcm.len() != AUDIO_FRAME_PCM_BYTES {
            continue;
        }
        let peak = pcm
            .chunks_exact(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]).unsigned_abs())
            .max();
        zeros = if peak == Some(0) {
            zeros.saturating_add(1)
        } else {
            0
        };
        let frame = if zeros > 50 {
            reset = true;
            if (zeros - 51) % 400 != 0 {
                continue;
            }
            AudioFrame::pcm(stream, seq, AUDIO_FLAG_SILENCE_KEEPALIVE, vec![])
        } else {
            let flags = if reset { AUDIO_FLAG_STREAM_RESET } else { 0 };
            reset = false;
            AudioFrame::pcm(stream, seq, flags, pcm)
        };
        let _ = mesh.send_audio_frame(peer, &frame).await;
        seq = seq.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LanxEngine;
    use lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform};
    use lanx_proto::{
        AudioCaptureStart, Capability, CapabilitySet, EngineControl, MeshEvent, PlatformKind,
    };

    #[derive(Clone, Default)]
    struct Speaker {
        muted: Arc<AtomicBool>,
        stopped: Arc<AtomicBool>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Speaker {
        fn take_events(&self) -> Vec<&'static str> {
            std::mem::take(&mut *self.events.lock().unwrap())
        }
    }

    impl AudioCaptureGuard for Speaker {
        fn mute_system_output(&self) -> Result<(), LanxError> {
            self.events.lock().unwrap().push("mute");
            Ok(())
        }

        fn stop(&self) {
            self.events.lock().unwrap().push("stop");
            self.muted.store(false, Ordering::SeqCst);
            self.stopped.store(true, Ordering::SeqCst);
        }
        fn set_mute_local_speaker(&self, mute: bool) -> Result<(), LanxError> {
            self.muted.store(mute, Ordering::SeqCst);
            Ok(())
        }
    }

    fn source(
        speaker: Speaker,
        platform: PlatformKind,
    ) -> (
        VirtualPlatform,
        mpsc::UnboundedReceiver<mpsc::Sender<Vec<u8>>>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let pal = VirtualPlatform::new(platform).with_audio_source(move |opts| {
            let (pcm, rx) = mpsc::channel(64);
            tx.send(pcm).unwrap();
            speaker.stopped.store(false, Ordering::SeqCst);
            speaker
                .set_mute_local_speaker(opts.mute_local_speaker)
                .unwrap();
            AudioCaptureStart {
                rx,
                guard: Box::new(speaker.clone()),
                actual_muted_local: opts.mute_local_speaker,
            }
        });
        (pal, rx)
    }

    async fn wait_for(condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn android_capture_stays_muted_across_renewals() {
        let hub = InMemoryMeshHub::new();
        let dir = tempfile::tempdir().unwrap();
        let speaker = Speaker::default();
        let (pal, mut sources) = source(speaker.clone(), PlatformKind::Android);
        let mesh = hub.add_node(
            NodeId::new_random(),
            "phone",
            PlatformKind::Android,
            CapabilitySet::new(),
        );
        let owner = NodeId::new_random();
        let _receiver = hub.add_node(
            owner,
            "hub",
            PlatformKind::Windows,
            CapabilitySet::from_vec(vec![Capability::audio_stream(false, true)]),
        );
        let engine = LanxEngine::start(
            dir.path().join("config.toml"),
            LanxConfig::initialized(),
            mesh,
            Arc::new(pal),
        )
        .await
        .unwrap();
        for action in [Action::Start, Action::Renew] {
            let response = engine
                .inner
                .audio_control(owner, control(action, false, action == Action::Renew))
                .await
                .unwrap();
            assert!(response.capturing && response.muted_local_speaker);
            assert!(speaker.muted.load(Ordering::SeqCst));
        }
        // The PCM task ends unexpectedly after the receiver opts in on Renew.
        drop(sources.recv().await.unwrap());
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["mute", "stop"]);
        engine
            .inner
            .audio_control(owner, control(Action::Start, false, true))
            .await
            .unwrap();
        engine
            .inner
            .audio_control(owner, control(Action::Renew, false, false))
            .await
            .unwrap();
        hub.remove_node(owner);
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["stop"]);
        engine.shutdown();
        assert!(!speaker.muted.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn capture_mutes_before_release_on_expiry_disconnect_and_shutdown_only() {
        let hub = InMemoryMeshHub::new();
        let dir = tempfile::tempdir().unwrap();
        let speaker = Speaker::default();
        let (pal, mut sources) = source(speaker.clone(), PlatformKind::Macos);
        let id = NodeId::new_random();
        let owner = NodeId::new_random();
        let mesh = hub.add_node(id, "tap", PlatformKind::Macos, CapabilitySet::new());
        let requester = hub.add_node(
            owner,
            "hub",
            PlatformKind::Windows,
            CapabilitySet::from_vec(vec![Capability::audio_stream(false, true)]),
        );
        let mut events = requester.subscribe_events();
        let engine = LanxEngine::start(
            dir.path().join("config.toml"),
            LanxConfig::initialized(),
            mesh,
            Arc::new(pal),
        )
        .await
        .unwrap();
        let inner = &engine.inner;
        let mut start = control(Action::Start, true, true);
        start.lease_secs = 1;
        let before = Instant::now();
        assert!(
            inner
                .audio_control(owner, start.clone())
                .await
                .unwrap()
                .muted_local_speaker
        );
        let pcm = sources.recv().await.unwrap();
        assert!(
            inner
                .audio
                .capture
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .deadline
                >= before + Duration::from_secs(5)
        );
        assert!(speaker.muted.load(Ordering::SeqCst));
        let response = inner
            .audio_control(owner, control(Action::Renew, false, true))
            .await
            .unwrap();
        assert!(response.capturing && !speaker.muted.load(Ordering::SeqCst));
        // Only the first 50 silent chunks, two keepalives and the first
        // non-zero chunk should cross the mesh.
        for _ in 0..451 {
            pcm.send(vec![0; AUDIO_FRAME_PCM_BYTES]).await.unwrap();
        }
        pcm.send(vec![1; AUDIO_FRAME_PCM_BYTES]).await.unwrap();
        for i in 0..53 {
            let frame = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let MeshEvent::AudioFrame(packet) = events.recv().await.unwrap() {
                        break packet.frame;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(frame.seq, i);
            if matches!(i, 50 | 51) {
                assert_eq!(frame.flags, AUDIO_FLAG_SILENCE_KEEPALIVE);
                assert!(frame.pcm.is_empty());
            } else {
                assert_eq!(frame.flags == AUDIO_FLAG_STREAM_RESET, i == 0 || i == 52);
                assert_eq!(frame.pcm[0], u8::from(i == 52));
            }
        }
        inner.audio_control(owner, stop_control(false)).await.unwrap();
        assert!(speaker.stopped.load(Ordering::SeqCst));
        assert_eq!(speaker.take_events(), ["stop"]);
        assert!(
            !inner
                .audio_control(owner, control(Action::Renew, true, true))
                .await
                .unwrap()
                .active
        );
        inner.audio_control(owner, start.clone()).await.unwrap();
        inner
            .audio
            .capture
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .deadline = Instant::now();
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["mute", "stop"]);
        assert!(!speaker.muted.load(Ordering::SeqCst));
        inner.audio_control(owner, start.clone()).await.unwrap();
        hub.remove_node(owner);
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["mute", "stop"]);
        assert!(!speaker.muted.load(Ordering::SeqCst));
        hub.add_node(
            owner,
            "hub",
            PlatformKind::Windows,
            CapabilitySet::from_vec(vec![Capability::audio_stream(false, true)]),
        );
        inner.audio_control(owner, start.clone()).await.unwrap();
        inner
            .audio_control(NodeId::new_random(), stop_control(true))
            .await
            .unwrap();
        assert!(!speaker.stopped.load(Ordering::SeqCst));
        inner.audio_control(owner, stop_control(true)).await.unwrap();
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["mute", "stop"]);
        inner.audio_control(owner, start).await.unwrap();
        engine.shutdown();
        assert!(!speaker.muted.load(Ordering::SeqCst));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn receiver_persists_policy_follows_focus_and_releases_on_shutdown() {
        use lanx_proto::rpc::{
            KvmFocusRequest, UpdateAudioConfigRequest, UpdateAudioPeerRequest, UpdatePeerPolicyRequest,
        };
        let hub = InMemoryMeshHub::new();
        let win = tempfile::tempdir().unwrap();
        let mac = tempfile::tempdir().unwrap();
        let speaker = Speaker::default();
        let (pal, mut sources) = source(speaker.clone(), PlatformKind::Macos);
        let id = NodeId::new_random();
        let mac_mesh = hub.add_node(id, "tap", PlatformKind::Macos, CapabilitySet::new());
        let sender = LanxEngine::start(
            mac.path().join("config.toml"),
            LanxConfig::initialized(),
            mac_mesh,
            Arc::new(pal),
        )
        .await
        .unwrap();
        let receiver_mesh = hub.add_node(
            NodeId::new_random(),
            "receiver",
            PlatformKind::Windows,
            CapabilitySet::new(),
        );
        let receiver = LanxEngine::start(
            win.path().join("config.toml"),
            LanxConfig::initialized(),
            receiver_mesh,
            Arc::new(VirtualPlatform::new(PlatformKind::Windows)),
        )
        .await
        .unwrap();
        let req = UpdateAudioPeerRequest {
            device: id.to_string(),
            audio_enabled: Some(true),
            audio_volume: Some(125),
            ..Default::default()
        };
        let overview = receiver.update_audio_peer(req.clone()).await.unwrap();
        assert!(overview.peers[0].audio_mute_remote_on_disconnect);
        let pcm = tokio::time::timeout(Duration::from_secs(2), sources.recv())
            .await
            .unwrap()
            .unwrap();
        pcm.send(vec![42; AUDIO_FRAME_PCM_BYTES]).await.unwrap();
        wait_for(|| receiver.inner.audio.mixer.meter(id).packets_rx == 1).await;
        assert!(speaker.muted.load(Ordering::SeqCst));
        let result = receiver
            .update_audio_config(UpdateAudioConfigRequest {
                follow_kvm_focus: Some(true),
                duck_when_local_focused: Some(true),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(result.peers[0].stream_state, State::Streaming);
        assert_eq!(result.peers[0].active_gain_percent, 25);
        receiver
            .set_kvm_focus(KvmFocusRequest {
                target_device: id.to_string(),
            })
            .await
            .unwrap();
        assert_eq!(
            receiver.inner.audio.mixer.meter(id).active_gain_percent,
            125
        );
        receiver
            .update_audio_peer(UpdateAudioPeerRequest {
                audio_mute_remote_speaker: Some(false),
                ..req.clone()
            })
            .await
            .unwrap();
        wait_for(|| !speaker.muted.load(Ordering::SeqCst)).await;
        let remote_policy = || {
            sender
                .inner
                .audio
                .capture
                .lock()
                .unwrap()
                .as_ref()
                .map(|c| c.mute_on_disconnect)
        };
        assert_eq!(remote_policy(), Some(true));
        let overview = receiver
            .update_audio_peer(UpdateAudioPeerRequest {
                audio_mute_remote_on_disconnect: Some(false),
                ..req.clone()
            })
            .await
            .unwrap();
        assert!(!overview.peers[0].audio_mute_remote_on_disconnect);
        wait_for(|| remote_policy() == Some(false)).await;
        let saved =
            LanxConfig::from_toml_str(&std::fs::read_to_string(receiver.config_path()).unwrap())
                .unwrap();
        assert_eq!(saved.peers[&id.to_string()].audio_volume, 125);
        assert!(!saved.peers[&id.to_string()].audio_mute_remote_on_disconnect);
        assert!(saved.audio.follow_kvm_focus);
        receiver
            .update_audio_peer(UpdateAudioPeerRequest {
                audio_mute_remote_on_disconnect: Some(true),
                ..req.clone()
            })
            .await
            .unwrap();
        wait_for(|| remote_policy() == Some(true)).await;
        receiver
            .update_audio_peer(UpdateAudioPeerRequest {
                audio_enabled: Some(false),
                ..req.clone()
            })
            .await
            .unwrap();
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["stop"]);
        receiver
            .update_audio_peer(UpdateAudioPeerRequest {
                audio_mute_remote_speaker: Some(true),
                ..req
            })
            .await
            .unwrap();
        wait_for(|| speaker.muted.load(Ordering::SeqCst)).await;
        let policy = |enabled| UpdatePeerPolicyRequest {
            device: id.to_string(),
            node_id: Some(id),
            enabled: Some(enabled),
            kvm_enabled: None,
            clipboard_enabled: None,
            keep_awake_enabled: None,
            rename_to: None,
        };
        receiver.manage_update_peer_policy(policy(false)).await.unwrap();
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["mute", "stop"]);
        receiver.manage_update_peer_policy(policy(true)).await.unwrap();
        wait_for(|| speaker.muted.load(Ordering::SeqCst)).await;
        receiver.shutdown_audio().await;
        wait_for(|| speaker.stopped.load(Ordering::SeqCst)).await;
        assert_eq!(speaker.take_events(), ["mute", "stop"]);
        assert!(!speaker.muted.load(Ordering::SeqCst));
        receiver.shutdown();
        sender.shutdown();
    }
}
