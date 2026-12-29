//! Fast-Path UDP KVM datagram state, reachability probing (`0x11`/`0x12`),
//! and 64-packet sliding anti-replay filtering (`PROTOCOL.md §6.1`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::net::UdpSocket;

use lanx_proto::{AudioFrame, KvmFrame, LanxError, NodeId, UdpPktKind};

use crate::crypto::{
    open_fastpath_udp, parse_fastpath_prefix, seal_fastpath_udp, ReplayWindow64,
};

/// Interval between Fast-Path UDP reachability probes (`PROTOCOL.md §6.1`).
pub const FASTPATH_PROBE_INTERVAL_MS: u64 = 3000;
/// Consecutive missed probes before falling back to Control TCP (`PROTOCOL.md §6.1`).
pub const FASTPATH_MAX_MISSED_PROBES: u32 = 3;

/// Per-session Fast-Path UDP cryptographic and reachability state.
pub struct FastPathSession {
    pub peer_id: NodeId,
    pub local_slot: u32,
    pub peer_slot: u32,
    pub peer_udp_addr: RwLock<SocketAddr>,
    pub udp_send_key: [u8; 32],
    pub udp_recv_key: [u8; 32],
    send_seq: AtomicU64,
    replay: Mutex<ReplayWindow64>,
    active: AtomicBool,
    missed_probes: AtomicU32,
    last_ack_mono_us: AtomicU64,
}

impl FastPathSession {
    pub fn new(
        peer_id: NodeId,
        local_slot: u32,
        peer_slot: u32,
        peer_udp_addr: SocketAddr,
        udp_send_key: [u8; 32],
        udp_recv_key: [u8; 32],
    ) -> Self {
        Self {
            peer_id,
            local_slot,
            peer_slot,
            peer_udp_addr: RwLock::new(peer_udp_addr),
            udp_send_key,
            udp_recv_key,
            send_seq: AtomicU64::new(1),
            replay: Mutex::new(ReplayWindow64::new()),
            active: AtomicBool::new(false),
            missed_probes: AtomicU32::new(0),
            last_ack_mono_us: AtomicU64::new(0),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub fn peer_addr(&self) -> SocketAddr {
        *self.peer_udp_addr.read().expect("peer_udp_addr lock")
    }

    pub fn next_send_seq(&self) -> u64 {
        self.send_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn send_audio_frame(
        &self,
        socket: &UdpSocket,
        frame: &AudioFrame,
    ) -> Result<(), LanxError> {
        let addr = self.peer_addr();
        if addr.port() != 0 {
            let pkt = seal_fastpath_udp(
                &self.udp_send_key,
                UdpPktKind::FastPathAudio,
                self.peer_slot,
                self.next_send_seq(),
                &frame.encode(),
            )?;
            socket.send_to(&pkt, addr).await?;
        }
        Ok(())
    }

    /// Sends an encrypted Fast-Path KVM frame (`0x10`) over `socket`.
    pub async fn send_kvm_frame(
        &self,
        socket: &UdpSocket,
        frame: &KvmFrame,
    ) -> Result<(), LanxError> {
        let payload = frame.encode();
        let seq = self.next_send_seq();
        let pkt = seal_fastpath_udp(
            &self.udp_send_key,
            UdpPktKind::FastPathKvm,
            self.peer_slot,
            seq,
            &payload,
        )?;
        socket.send_to(&pkt, self.peer_addr()).await?;
        Ok(())
    }

    /// Sends a `FastPathProbe` (`0x11`) carrying `sent_mono_us`.
    /// Returns `Some(false)` if this probe cycle caused UDP fast-path to transition to inactive.
    pub async fn send_probe(
        &self,
        socket: &UdpSocket,
        sent_mono_us: u64,
    ) -> Result<Option<bool>, LanxError> {
        let addr = self.peer_addr();
        if addr.port() == 0 {
            return Ok(None);
        }

        let misses = self.missed_probes.fetch_add(1, Ordering::AcqRel) + 1;
        let mut transitioned = None;
        if misses >= FASTPATH_MAX_MISSED_PROBES && self.active.swap(false, Ordering::AcqRel) {
            transitioned = Some(false);
        }

        let seq = self.next_send_seq();
        let pkt = seal_fastpath_udp(
            &self.udp_send_key,
            UdpPktKind::FastPathProbe,
            self.peer_slot,
            seq,
            &sent_mono_us.to_be_bytes(),
        )?;
        let _ = socket.send_to(&pkt, addr).await;
        Ok(transitioned)
    }

    /// Sends a `FastPathProbeAck` (`0x12`) echoing `payload` back to `target_addr`.
    pub async fn send_probe_ack(
        &self,
        socket: &UdpSocket,
        target_addr: SocketAddr,
        payload: &[u8],
    ) -> Result<(), LanxError> {
        let seq = self.next_send_seq();
        let pkt = seal_fastpath_udp(
            &self.udp_send_key,
            UdpPktKind::FastPathProbeAck,
            self.peer_slot,
            seq,
            payload,
        )?;
        socket.send_to(&pkt, target_addr).await?;
        Ok(())
    }

    /// Marks a probe acknowledgement received; returns `true` if UDP fast-path transitioned
    /// from inactive to active.
    pub fn mark_probe_acked(&self, now_mono_us: u64, src_addr: SocketAddr) -> bool {
        if src_addr.port() != 0 {
            *self.peer_udp_addr.write().expect("peer_udp_addr lock") = src_addr;
        }
        self.missed_probes.store(0, Ordering::Release);
        self.last_ack_mono_us.store(now_mono_us, Ordering::Release);
        !self.active.swap(true, Ordering::AcqRel)
    }

    /// Verifies anti-replay and AEAD authentication on an incoming Fast-Path datagram.
    pub fn open_and_verify(&self, udp_seq: u64, datagram: &[u8]) -> Result<Vec<u8>, LanxError> {
        {
            let guard = self.replay.lock().expect("replay lock");
            if !guard.check(udp_seq) {
                return Err(LanxError::Other("replayed or stale fast-path UDP packet".into()));
            }
        }

        let plaintext = open_fastpath_udp(&self.udp_recv_key, datagram)?;

        {
            let mut guard = self.replay.lock().expect("replay lock");
            if !guard.record(udp_seq) {
                return Err(LanxError::Other("duplicate fast-path UDP packet".into()));
            }
        }

        Ok(plaintext)
    }
}

/// Outcome of processing an incoming Fast-Path UDP datagram.
pub enum FastPathPacketOutcome {
    Audio {
        peer_id: NodeId,
        frame: AudioFrame,
    },
    KvmFrames {
        peer_id: NodeId,
        frames: Vec<KvmFrame>,
    },
    ProbeReceived {
        session: Arc<FastPathSession>,
        src_addr: SocketAddr,
        payload: Vec<u8>,
    },
    ProbeAcked {
        peer_id: NodeId,
        became_active: bool,
    },
}

/// Slot registry demultiplexing inbound Fast-Path UDP packets (`0x10`/`0x11`/`0x12`/`0x20`) by `recv_slot`.
pub struct FastPathRegistry {
    next_slot: AtomicU32,
    slots: RwLock<HashMap<u32, Arc<FastPathSession>>>,
}

impl Default for FastPathRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl FastPathRegistry {
    pub fn new() -> Self {
        Self {
            next_slot: AtomicU32::new(1),
            slots: RwLock::new(HashMap::new()),
        }
    }

    pub fn allocate_slot(&self) -> u32 {
        loop {
            let s = self.next_slot.fetch_add(1, Ordering::Relaxed);
            if s != 0 {
                return s;
            }
        }
    }

    pub fn insert(&self, session: Arc<FastPathSession>) {
        self.slots
            .write()
            .expect("fastpath slots lock")
            .insert(session.local_slot, session);
    }

    pub fn remove(&self, local_slot: u32) {
        self.slots
            .write()
            .expect("fastpath slots lock")
            .remove(&local_slot);
    }

    /// Processes a raw UDP datagram with a FastPath kind.
    pub fn handle_datagram(
        &self,
        datagram: &[u8],
        src_addr: SocketAddr,
        now_mono_us: u64,
    ) -> Option<FastPathPacketOutcome> {
        let (kind, recv_slot, udp_seq) = parse_fastpath_prefix(datagram).ok()?;
        let session = {
            self.slots
                .read()
                .expect("fastpath slots lock")
                .get(&recv_slot)
                .cloned()?
        };

        let plaintext = session.open_and_verify(udp_seq, datagram).ok()?;

        match kind {
            UdpPktKind::FastPathAudio => Some(FastPathPacketOutcome::Audio {
                peer_id: session.peer_id,
                frame: AudioFrame::decode(&plaintext).ok()?,
            }),
            UdpPktKind::FastPathKvm => {
                let frames = KvmFrame::decode_all(&plaintext).ok()?;
                Some(FastPathPacketOutcome::KvmFrames {
                    peer_id: session.peer_id,
                    frames,
                })
            }
            UdpPktKind::FastPathProbe => Some(FastPathPacketOutcome::ProbeReceived {
                session,
                src_addr,
                payload: plaintext,
            }),
            UdpPktKind::FastPathProbeAck => {
                let became_active = session.mark_probe_acked(now_mono_us, src_addr);
                Some(FastPathPacketOutcome::ProbeAcked {
                    peer_id: session.peer_id,
                    became_active,
                })
            }
            _ => None,
        }
    }
}
