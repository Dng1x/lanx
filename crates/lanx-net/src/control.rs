//! Active `Role::Control` TCP session management: `TCP_NODELAY` encrypted framing,
//! capability intersection & live `sys.caps_update`, `sys.ping`/`sys.pong` RTT tracking,
//! and Control TCP KVM fallback decoding.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use lanx_proto::rpc::{CapsUpdatePayload, PeerStatus, PingPayload, PongPayload};
use lanx_proto::{
    wire, CapabilitySet, Envelope, IncomingEnvelope, IncomingKvmFrame, KvmFrame, LanxError,
    MeshEvent, NegotiatedCaps, NodeId, PeerConnectionInfo, PeerHandshakePayload, PlatformKind,
};

use crate::crypto::FrameCipher;
use crate::fastpath::FastPathSession;

/// Outbound Control channel capacity per peer session.
pub const CONTROL_CHANNEL_CAPACITY: usize = 512;
/// Heartbeat `sys.ping` cadence.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
/// Maximum silence before treating a peer Control connection as dead.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
/// Starting range for transport-internal Control `msg_id` values (`1 << 62`).
const INTERNAL_MSG_ID_BASE: u64 = 1u64 << 62;

static NEXT_INTERNAL_MSG_ID: AtomicU64 = AtomicU64::new(INTERNAL_MSG_ID_BASE);

pub fn next_internal_msg_id() -> u64 {
    NEXT_INTERNAL_MSG_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone)]
struct PeerSessionMeta {
    device_name: String,
    platform: PlatformKind,
    os_version: String,
    app_version: String,
    remote_caps: CapabilitySet,
    negotiated_caps: NegotiatedCaps,
    rtt_us: Option<u64>,
}

/// Active authenticated Control + Fast-Path session handle for one remote peer.
pub struct PeerSession {
    pub conn_id: u64,
    pub peer_id: NodeId,
    pub session_id: [u8; 16],
    pub is_initiator: bool,
    pub is_preferred: bool,
    pub peer_listen_addr: SocketAddr,
    pub bulk_root: [u8; 32],
    pub fastpath: Arc<FastPathSession>,
    pub tx: mpsc::Sender<Envelope>,
    pub cancel: CancellationToken,
    meta: RwLock<PeerSessionMeta>,
    pending_pings: Mutex<HashMap<u64, Instant>>,
    last_rx_mono_us: AtomicU64,
}

impl PeerSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conn_id: u64,
        peer_payload: &PeerHandshakePayload,
        session_id: [u8; 16],
        is_initiator: bool,
        is_preferred: bool,
        peer_listen_addr: SocketAddr,
        bulk_root: [u8; 32],
        fastpath: Arc<FastPathSession>,
        local_caps: &CapabilitySet,
        tx: mpsc::Sender<Envelope>,
        cancel: CancellationToken,
        now_mono_us: u64,
    ) -> Self {
        let remote_caps = CapabilitySet::from_vec(peer_payload.capabilities.clone());
        let negotiated_caps = local_caps.intersect(&remote_caps);
        Self {
            conn_id,
            peer_id: peer_payload.node_id,
            session_id,
            is_initiator,
            is_preferred,
            peer_listen_addr,
            bulk_root,
            fastpath,
            tx,
            cancel,
            meta: RwLock::new(PeerSessionMeta {
                device_name: peer_payload.device_name.clone(),
                platform: peer_payload.platform.clone(),
                os_version: peer_payload.os_version.clone(),
                app_version: peer_payload.app_version.clone(),
                remote_caps,
                negotiated_caps,
                rtt_us: None,
            }),
            pending_pings: Mutex::new(HashMap::new()),
            last_rx_mono_us: AtomicU64::new(now_mono_us),
        }
    }

    pub fn device_name(&self) -> String {
        self.meta.read().expect("meta lock").device_name.clone()
    }

    pub fn connection_info(&self) -> PeerConnectionInfo {
        let meta = self.meta.read().expect("meta lock");
        PeerConnectionInfo {
            node_id: self.peer_id,
            device_name: meta.device_name.clone(),
            platform: meta.platform.clone(),
            os_version: meta.os_version.clone(),
            app_version: meta.app_version.clone(),
            addrs: vec![self.peer_listen_addr.to_string()],
            rtt_us: meta.rtt_us,
            udp_fastpath_active: self.fastpath.is_active(),
            negotiated_caps: meta.negotiated_caps.clone(),
            status: PeerStatus::Connected,
        }
    }

    pub async fn send_envelope(&self, envelope: Envelope) -> Result<(), LanxError> {
        self.tx
            .send(envelope)
            .await
            .map_err(|_| LanxError::Disconnected(format!("peer {} control channel closed", self.peer_id)))
    }

    pub fn try_send_envelope(&self, envelope: Envelope) -> Result<(), LanxError> {
        self.tx
            .try_send(envelope)
            .map_err(|_| LanxError::Disconnected(format!("peer {} control queue full/closed", self.peer_id)))
    }

    /// Recomputes `NegotiatedCaps` after either local or remote capability updates.
    pub fn recompute_caps(
        &self,
        local_caps: &CapabilitySet,
        new_remote_caps: Option<CapabilitySet>,
    ) -> PeerConnectionInfo {
        {
            let mut meta = self.meta.write().expect("meta lock");
            if let Some(rc) = new_remote_caps {
                meta.remote_caps = rc;
            }
            meta.negotiated_caps = local_caps.intersect(&meta.remote_caps);
        }
        self.connection_info()
    }

    pub fn record_rtt_us(&self, rtt_us: u64) -> PeerConnectionInfo {
        {
            let mut meta = self.meta.write().expect("meta lock");
            meta.rtt_us = Some(rtt_us);
        }
        self.connection_info()
    }

    pub fn touch_rx(&self, now_mono_us: u64) {
        self.last_rx_mono_us.store(now_mono_us, Ordering::Relaxed);
    }

    pub fn last_rx_mono_us(&self) -> u64 {
        self.last_rx_mono_us.load(Ordering::Relaxed)
    }

    pub fn record_internal_ping(&self, msg_id: u64, sent_at: Instant) {
        let mut guard = self.pending_pings.lock().expect("pending_pings lock");
        // Prune stale entries older than 30s so the map stays tiny.
        if guard.len() > 16 {
            guard.retain(|_, t| t.elapsed() < Duration::from_secs(30));
        }
        guard.insert(msg_id, sent_at);
    }

    pub fn take_internal_ping(&self, reply_to: u64) -> Option<Instant> {
        self.pending_pings
            .lock()
            .expect("pending_pings lock")
            .remove(&reply_to)
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

/// Runs the Control writer loop for one peer session, batching immediately queued frames and
/// flushing promptly over `TCP_NODELAY`.
pub async fn run_control_writer(
    mut writer: OwnedWriteHalf,
    mut cipher: FrameCipher,
    mut rx: mpsc::Receiver<Envelope>,
    cancel: CancellationToken,
) {
    loop {
        let first = tokio::select! {
            _ = cancel.cancelled() => break,
            msg = rx.recv() => match msg {
                Some(env) => env,
                None => break,
            }
        };

        if write_one_envelope(&mut writer, &mut cipher, &first).await.is_err() {
            break;
        }

        // Drain any immediately queued envelopes before flushing (keeps latency minimal
        // while avoiding extra syscalls under burst load).
        let mut drained = 0usize;
        while drained < 16 {
            match rx.try_recv() {
                Ok(next_env) => {
                    if write_one_envelope(&mut writer, &mut cipher, &next_env)
                        .await
                        .is_err()
                    {
                        cancel.cancel();
                        let _ = writer.shutdown().await;
                        return;
                    }
                    drained += 1;
                }
                Err(_) => break,
            }
        }

        if writer.flush().await.is_err() {
            break;
        }
    }

    cancel.cancel();
    let _ = writer.shutdown().await;
}

async fn write_one_envelope(
    writer: &mut OwnedWriteHalf,
    cipher: &mut FrameCipher,
    envelope: &Envelope,
) -> Result<(), LanxError> {
    let encoded = envelope.encode()?;
    cipher.write_frame(writer, &encoded).await
}

/// Runs the Control reader loop for one peer session, dispatching internal messages
/// (`sys.ping`, `sys.pong`, `sys.caps_update`, `FLAG_KVM_BIN`) and forwarding application
/// envelopes via `events_tx`.
pub async fn run_control_reader<F>(
    mut reader: OwnedReadHalf,
    mut cipher: FrameCipher,
    session: Arc<PeerSession>,
    local_caps: Arc<RwLock<CapabilitySet>>,
    events_tx: broadcast::Sender<MeshEvent>,
    mono_us: F,
) where
    F: Fn() -> u64 + Send + Sync + 'static,
{
    let cancel = session.cancel.clone();
    loop {
        let frame_res = tokio::select! {
            _ = cancel.cancelled() => break,
            res = cipher.read_frame(&mut reader) => res,
        };

        let plaintext = match frame_res {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                debug!(peer = %session.peer_id, "control stream EOF");
                break;
            }
            Err(e) => {
                debug!(peer = %session.peer_id, error = %e, "control stream read error");
                break;
            }
        };

        let now_us = mono_us();
        session.touch_rx(now_us);

        let envelope = match Envelope::decode(&plaintext) {
            Ok(env) => env,
            Err(e) => {
                debug!(peer = %session.peer_id, error = %e, "failed to decode control envelope");
                continue;
            }
        };

        // 1. Control TCP KVM binary fallback (`FLAG_KVM_BIN`).
        if envelope.is_kvm_bin() {
            match KvmFrame::decode_all(&envelope.payload) {
                Ok(frames) => {
                    for frame in frames {
                        let _ = events_tx.send(MeshEvent::KvmFrame(IncomingKvmFrame {
                            from: session.peer_id,
                            frame,
                            via_udp: false,
                            received_mono_us: now_us,
                        }));
                    }
                }
                Err(e) => {
                    debug!(peer = %session.peer_id, error = %e, "invalid KVM fallback frame");
                }
            }
            continue;
        }

        // 2. Automatic `sys.ping` -> `sys.pong` echo.
        if envelope.msg_type == wire::msg_type::SYS_PING {
            if let Ok(ping) = envelope.decode_payload::<PingPayload>() {
                let pong = PongPayload {
                    echo_mono_us: ping.sent_mono_us,
                };
                if let Ok(resp) = Envelope::response(
                    wire::msg_type::SYS_PONG,
                    next_internal_msg_id(),
                    envelope.msg_id,
                    &pong,
                ) {
                    let _ = session.try_send_envelope(resp);
                }
            }
            continue;
        }

        // 3. `sys.pong`: measure internal heartbeat RTT or forward caller-originated pong.
        if envelope.msg_type == wire::msg_type::SYS_PONG {
            if let Some(reply_to) = envelope.reply_to {
                if let Some(sent_at) = session.take_internal_ping(reply_to) {
                    let rtt_us = sent_at.elapsed().as_micros() as u64;
                    let info = session.record_rtt_us(rtt_us);
                    trace!(peer = %session.peer_id, rtt_us, "updated peer RTT");
                    let _ = events_tx.send(MeshEvent::PeerUpdated(info));
                    continue;
                }
            }
            let _ = events_tx.send(MeshEvent::ControlEnvelope(IncomingEnvelope {
                from: session.peer_id,
                envelope,
            }));
            continue;
        }

        // 4. Live capability update (`sys.caps_update`).
        if envelope.msg_type == wire::msg_type::SYS_CAPS_UPDATE {
            if let Ok(update) = envelope.decode_payload::<CapsUpdatePayload>() {
                let local_snapshot = local_caps.read().expect("local caps lock").clone();
                let info = session.recompute_caps(
                    &local_snapshot,
                    Some(CapabilitySet::from_vec(update.capabilities)),
                );
                let _ = events_tx.send(MeshEvent::PeerUpdated(info));
            }
            continue;
        }

        // 5. Application / RPC envelope forwarded untouched to `lanx-core`.
        let _ = events_tx.send(MeshEvent::ControlEnvelope(IncomingEnvelope {
            from: session.peer_id,
            envelope,
        }));
    }

    cancel.cancel();
}

/// Periodic `sys.ping` heartbeat & liveness watchdog for one peer session.
pub async fn run_session_heartbeat<F>(session: Arc<PeerSession>, mono_us: F)
where
    F: Fn() -> u64 + Send + Sync + 'static,
{
    let cancel = session.cancel.clone();

    // Send an initial ping shortly after handshake so `rtt_us` populates quickly.
    tokio::select! {
        _ = cancel.cancelled() => return,
        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
    }

    let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = interval.tick() => {
                let now_us = mono_us();
                let silence_us = now_us.saturating_sub(session.last_rx_mono_us());
                if Duration::from_micros(silence_us) > HEARTBEAT_TIMEOUT {
                    debug!(peer = %session.peer_id, "peer heartbeat timed out");
                    cancel.cancel();
                    break;
                }

                let msg_id = next_internal_msg_id();
                let ping = PingPayload { sent_mono_us: now_us };
                if let Ok(env) = Envelope::request(wire::msg_type::SYS_PING, msg_id, &ping) {
                    session.record_internal_ping(msg_id, Instant::now());
                    if session.send_envelope(env).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}
