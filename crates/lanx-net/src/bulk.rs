//! Isolated, one-time ticketed `Role::Bulk` TCP stream plane (`PROTOCOL.md §3.4 & §5`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use lanx_proto::{
    wire, BulkAccept, BulkAttach, BulkRecord, BulkStream, LanxError, NodeId, TcpPreamble,
    TcpStreamRole,
};

use crate::crypto::{
    compute_bulk_attach_proof, ct_eq_32, derive_bulk_stream_keys, read_cleartext_msgpack,
    write_cleartext_msgpack, FrameCipher,
};

/// Encrypted `Role::Bulk` TCP stream implementing [`BulkStream`].
pub struct EncryptedBulkStream {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    send_cipher: FrameCipher,
    recv_cipher: FrameCipher,
}

impl EncryptedBulkStream {
    pub fn new(stream: TcpStream, send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        let (reader, writer) = stream.into_split();
        Self {
            reader,
            writer,
            send_cipher: FrameCipher::new(&send_key, wire::MAX_BULK_FRAME_LEN),
            recv_cipher: FrameCipher::new(&recv_key, wire::MAX_BULK_FRAME_LEN),
        }
    }
}

#[async_trait]
impl BulkStream for EncryptedBulkStream {
    async fn send_record(&mut self, record: &BulkRecord) -> Result<(), LanxError> {
        let encoded = record.encode();
        self.send_cipher
            .write_frame(&mut self.writer, &encoded)
            .await?;
        self.writer.flush().await?;
        tokio::task::yield_now().await;
        Ok(())
    }

    async fn recv_record(&mut self) -> Result<Option<BulkRecord>, LanxError> {
        let res = match self.recv_cipher.read_frame(&mut self.reader).await? {
            Some(bytes) => Ok(Some(BulkRecord::decode(&bytes)?)),
            None => Ok(None),
        };
        tokio::task::yield_now().await;
        res
    }

    async fn close(&mut self) -> Result<(), LanxError> {
        self.writer.shutdown().await?;
        Ok(())
    }
}

struct PendingBulkTicket {
    expected_peer: NodeId,
    tx: oneshot::Sender<Box<dyn BulkStream>>,
    expires_at: Instant,
}

/// Thread-safe registry of one-time Bulk transfer tickets with automatic expiration.
#[derive(Default)]
pub struct BulkTicketRegistry {
    tickets: Mutex<HashMap<[u8; 32], PendingBulkTicket>>,
}

impl BulkTicketRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers a one-time `ticket` expected from `peer`, expiring after `timeout`.
    pub fn register(
        self: &Arc<Self>,
        peer: NodeId,
        ticket: [u8; 32],
        timeout: Duration,
        shutdown: CancellationToken,
    ) -> oneshot::Receiver<Box<dyn BulkStream>> {
        let (tx, rx) = oneshot::channel();
        let expires_at = Instant::now() + timeout;
        {
            let mut guard = self.tickets.lock().expect("bulk ticket lock");
            guard.insert(
                ticket,
                PendingBulkTicket {
                    expected_peer: peer,
                    tx,
                    expires_at,
                },
            );
        }

        let reg = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    reg.tickets.lock().expect("bulk ticket lock").remove(&ticket);
                }
                _ = tokio::time::sleep(timeout) => {
                    let mut guard = reg.tickets.lock().expect("bulk ticket lock");
                    if let Some(entry) = guard.get(&ticket) {
                        if Instant::now() >= entry.expires_at {
                            guard.remove(&ticket);
                        }
                    }
                }
            }
        });

        rx
    }

    /// Atomically consumes a valid, unexpired one-time ticket for `peer`.
    pub fn consume(
        &self,
        ticket: &[u8; 32],
        peer: NodeId,
    ) -> Option<oneshot::Sender<Box<dyn BulkStream>>> {
        let mut guard = self.tickets.lock().expect("bulk ticket lock");
        let entry = guard.remove(ticket)?;
        if entry.expected_peer != peer || Instant::now() > entry.expires_at {
            return None;
        }
        Some(entry.tx)
    }

    /// Drops all pending tickets (called on shutdown).
    pub fn clear(&self) {
        self.tickets.lock().expect("bulk ticket lock").clear();
    }
}

/// Initiator side: dials a fresh `Role::Bulk` TCP connection to `peer_addr` and attaches using
/// the session's `session_id`, `bulk_root`, and receiver-issued one-time `ticket`.
pub async fn open_bulk_stream_tcp(
    peer_addr: SocketAddr,
    session_id: [u8; 16],
    bulk_root: [u8; 32],
    ticket: [u8; 32],
) -> Result<Box<dyn BulkStream>, LanxError> {
    let mut stream = TcpStream::connect(peer_addr).await?;

    let preamble = TcpPreamble::new(TcpStreamRole::Bulk).encode();
    stream.write_all(&preamble).await?;

    let mut sender_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut sender_nonce);

    let proof = compute_bulk_attach_proof(&bulk_root, &session_id, &ticket, &sender_nonce);
    let attach = BulkAttach {
        session_id: session_id.to_vec(),
        bulk_ticket: ticket.to_vec(),
        sender_nonce: sender_nonce.to_vec(),
        proof: proof.to_vec(),
    };
    write_cleartext_msgpack(&mut stream, &attach).await?;

    let (accept, _): (BulkAccept, Vec<u8>) = read_cleartext_msgpack(&mut stream).await?;
    if !accept.ok {
        return Err(LanxError::invalid_request(
            accept
                .reason
                .unwrap_or_else(|| "bulk ticket rejected by peer".to_string()),
        ));
    }
    if accept.responder_nonce.len() != 24 {
        return Err(LanxError::Other("invalid BulkAccept responder_nonce length".into()));
    }
    let mut responder_nonce = [0u8; 24];
    responder_nonce.copy_from_slice(&accept.responder_nonce);

    let (k_c2s, k_s2c) =
        derive_bulk_stream_keys(&bulk_root, &ticket, &sender_nonce, &responder_nonce);

    Ok(Box::new(EncryptedBulkStream::new(stream, k_c2s, k_s2c)))
}

/// Responder side: authenticates an inbound `Role::Bulk` TCP connection (after its 8-byte
/// `TcpPreamble` has already been read), consumes the one-time ticket, and delivers the
/// encrypted [`BulkStream`] to the waiting transfer receiver.
pub async fn accept_bulk_stream_tcp<F>(
    mut stream: TcpStream,
    lookup_session: F,
    tickets: &BulkTicketRegistry,
) -> Result<(), LanxError>
where
    F: FnOnce([u8; 16]) -> Option<(NodeId, [u8; 32])>,
{
    let (attach, _): (BulkAttach, Vec<u8>) = read_cleartext_msgpack(&mut stream).await?;

    if attach.session_id.len() != 16
        || attach.bulk_ticket.len() != 32
        || attach.sender_nonce.len() != 24
        || attach.proof.len() != 32
    {
        let _ = write_cleartext_msgpack(
            &mut stream,
            &BulkAccept {
                responder_nonce: Vec::new(),
                ok: false,
                reason: Some("malformed BulkAttach fields".to_string()),
            },
        )
        .await;
        return Err(LanxError::invalid_request("malformed BulkAttach fields"));
    }

    let mut session_id = [0u8; 16];
    session_id.copy_from_slice(&attach.session_id);
    let mut ticket = [0u8; 32];
    ticket.copy_from_slice(&attach.bulk_ticket);
    let mut sender_nonce = [0u8; 24];
    sender_nonce.copy_from_slice(&attach.sender_nonce);

    let Some((peer_id, bulk_root)) = lookup_session(session_id) else {
        let _ = write_cleartext_msgpack(
            &mut stream,
            &BulkAccept {
                responder_nonce: Vec::new(),
                ok: false,
                reason: Some("unknown or expired session_id".to_string()),
            },
        )
        .await;
        return Err(LanxError::Disconnected("unknown session_id on BulkAttach".into()));
    };

    let expected_proof = compute_bulk_attach_proof(&bulk_root, &session_id, &ticket, &sender_nonce);
    if !ct_eq_32(&attach.proof, &expected_proof) {
        let _ = write_cleartext_msgpack(
            &mut stream,
            &BulkAccept {
                responder_nonce: Vec::new(),
                ok: false,
                reason: Some("invalid BulkAttach proof".to_string()),
            },
        )
        .await;
        return Err(LanxError::Other("invalid BulkAttach proof".into()));
    }

    let Some(tx) = tickets.consume(&ticket, peer_id) else {
        let _ = write_cleartext_msgpack(
            &mut stream,
            &BulkAccept {
                responder_nonce: Vec::new(),
                ok: false,
                reason: Some("unknown or expired bulk ticket".to_string()),
            },
        )
        .await;
        return Err(LanxError::invalid_request("unknown or expired bulk ticket"));
    };

    let mut responder_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut responder_nonce);

    write_cleartext_msgpack(
        &mut stream,
        &BulkAccept {
            responder_nonce: responder_nonce.to_vec(),
            ok: true,
            reason: None,
        },
    )
    .await?;

    let (k_c2s, k_s2c) =
        derive_bulk_stream_keys(&bulk_root, &ticket, &sender_nonce, &responder_nonce);

    // Receiver writes using k_s2c and reads using k_c2s.
    let bulk_stream: Box<dyn BulkStream> =
        Box::new(EncryptedBulkStream::new(stream, k_s2c, k_c2s));
    let _ = tx.send(bulk_stream);
    Ok(())
}
