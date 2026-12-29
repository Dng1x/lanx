//! Pure-Rust PSK cryptography: Argon2id key stretching, persistent Ed25519 identity,
//! 2-RTT X25519 + PSK transcript-bound handshake, BLAKE3 key schedule, ChaCha20-Poly1305
//! TCP framing, XChaCha20-Poly1305 UDP discovery beacons, and 64-bit UDP anti-replay window.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

use lanx_proto::{
    wire, BeaconClaims, Capability, ClientHello, LanxError, NodeId, PeerHandshakePayload,
    PlatformKind, ServerHello, TcpPreamble, TcpStreamRole, UdpHeader, UdpPktKind,
};

/// Domain-separated Argon2id salt specified in `PROTOCOL.md §3.1`.
pub const CLUSTER_PSK_SALT: &[u8] = b"lanx.cluster.psk.v1";
/// Maximum cleartext handshake/attachment message size (64 KiB).
pub const MAX_CLEARTEXT_MSG_LEN: usize = 64 * 1024;
/// Maximum frame sequence before mandatory re-key (`2^60`).
pub const MAX_FRAME_SEQ: u64 = 1u64 << 60;
/// Fast-Path UDP fixed cleartext header + slot + sequence prefix length (`6 + 4 + 8 = 18` bytes).
pub const FASTPATH_UDP_PREFIX_LEN: usize = UdpHeader::LEN + 4 + 8;
/// Poly1305 AEAD authentication tag size.
pub const AEAD_TAG_LEN: usize = 16;

static PSK_CACHE: OnceLock<Mutex<HashMap<String, [u8; 32]>>> = OnceLock::new();

/// Stretches `cluster_key` into a 32-byte `cluster_psk` via Argon2id
/// (`m = 19456 KiB, t = 2, p = 1`, salt `"lanx.cluster.psk.v1"`), caching derived keys
/// in-process so multi-node loopback tests and hot-reloads remain fast.
pub fn derive_cluster_psk(cluster_key: &str) -> Result<[u8; 32], LanxError> {
    let cache = PSK_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(cached) = guard.get(cluster_key) {
            return Ok(*cached);
        }
    }

    let psk = derive_cluster_psk_uncached(cluster_key)?;

    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(cluster_key.to_string(), psk);
    }
    Ok(psk)
}

/// Uncached Argon2id `cluster_psk` derivation (`PROTOCOL.md §3.1`).
pub fn derive_cluster_psk_uncached(cluster_key: &str) -> Result<[u8; 32], LanxError> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| LanxError::Other(format!("argon2 params error: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut psk = [0u8; 32];
    argon2
        .hash_password_into(cluster_key.as_bytes(), CLUSTER_PSK_SALT, &mut psk)
        .map_err(|e| LanxError::Other(format!("argon2 key derivation failed: {e}")))?;
    Ok(psk)
}

/// Derives the 32-byte UDP discovery `beacon_key` from `cluster_psk` (`PROTOCOL.md §2.3`).
pub fn derive_beacon_key(cluster_psk: &[u8; 32]) -> [u8; 32] {
    *blake3::keyed_hash(cluster_psk, b"lanx.v1.discovery.key").as_bytes()
}

/// Persistent Ed25519 node identity keypair and derived [`NodeId`].
#[derive(Clone)]
pub struct NodeIdentity {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    node_id: NodeId,
}

impl NodeIdentity {
    /// Loads the Ed25519 keypair from `data_dir/identity_file` (or absolute `identity_file`),
    /// generating and persisting a fresh keypair if absent.
    pub fn load_or_generate(data_dir: &Path, identity_file: &str) -> Result<Self, LanxError> {
        let path = resolve_identity_path(data_dir, identity_file);
        if path.exists() {
            let raw = std::fs::read(&path)?;
            let seed = decode_identity_seed(&raw)?;
            return Ok(Self::from_seed(seed));
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        let seed = signing_key.to_bytes();
        let hex_content = format!("{}\n", hex::encode(seed));

        // Write atomically via temp file + rename to avoid half-written key files.
        let tmp_path = path.with_extension("tmp");
        std::fs::write(&tmp_path, hex_content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp_path, &path).is_err() {
            // If another process raced or rename failed on Windows, fall back to direct write.
            let _ = std::fs::remove_file(&tmp_path);
            std::fs::write(&path, hex_content.as_bytes())?;
        }

        Ok(Self::from_seed(seed))
    }

    /// Creates an ephemeral in-memory identity (useful in tests).
    pub fn generate_ephemeral() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_seed(signing_key.to_bytes())
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let node_id = NodeId::from_ed25519_pubkey(verifying_key.as_bytes());
        Self {
            signing_key,
            verifying_key,
            node_id,
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        *self.verifying_key.as_bytes()
    }

    /// Signs a Control handshake transcript hash `th` with domain prefix `"lanx.v1.id"`.
    pub fn sign_transcript(&self, th: &[u8; 32]) -> [u8; 64] {
        let mut msg = [0u8; 10 + 32];
        msg[..10].copy_from_slice(b"lanx.v1.id");
        msg[10..].copy_from_slice(th);
        self.signing_key.sign(&msg).to_bytes()
    }
}

fn resolve_identity_path(data_dir: &Path, identity_file: &str) -> PathBuf {
    let p = PathBuf::from(identity_file);
    if p.is_absolute() {
        p
    } else {
        data_dir.join(p)
    }
}

fn decode_identity_seed(raw: &[u8]) -> Result<[u8; 32], LanxError> {
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(raw);
        return Ok(seed);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| LanxError::Other("identity key file is not valid 32-byte raw or hex".into()))?
        .trim();
    let decoded = hex::decode(text)
        .map_err(|e| LanxError::Other(format!("invalid hex in identity key file: {e}")))?;
    if decoded.len() != 32 {
        return Err(LanxError::Other(format!(
            "identity key seed must be 32 bytes, got {}",
            decoded.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

fn verify_transcript_signature(
    pubkey_bytes: &[u8],
    sig_bytes: &[u8],
    th: &[u8; 32],
) -> Result<[u8; 32], LanxError> {
    if pubkey_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err(LanxError::Other("invalid ed25519 pubkey or signature length".into()));
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(pubkey_bytes);
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| LanxError::Other(format!("invalid ed25519 pubkey: {e}")))?;

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);

    let mut msg = [0u8; 10 + 32];
    msg[..10].copy_from_slice(b"lanx.v1.id");
    msg[10..].copy_from_slice(th);

    vk.verify(&msg, &sig)
        .map_err(|_| LanxError::Other("ed25519 transcript signature verification failed".into()))?;
    Ok(pk_arr)
}

// ---------------------------------------------------------------------------
// UDP Discovery Beacon Codec (`XChaCha20-Poly1305`)
// ---------------------------------------------------------------------------

/// Encrypts a `DiscoveryBeacon` (`0x01`) or `DiscoveryAck` (`0x02`) datagram (`PROTOCOL.md §2.3`).
pub fn seal_discovery_packet(
    beacon_key: &[u8; 32],
    kind: UdpPktKind,
    claims: &BeaconClaims,
) -> Result<Vec<u8>, LanxError> {
    if kind != UdpPktKind::DiscoveryBeacon && kind != UdpPktKind::DiscoveryAck {
        return Err(LanxError::invalid_request("invalid discovery UDP packet kind"));
    }
    let header = UdpHeader { kind, flags: 0 }.encode();
    let plaintext = claims.encode()?;

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let cipher = XChaCha20Poly1305::new(beacon_key.into());
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .map_err(|_| LanxError::Other("discovery beacon encryption failed".into()))?;

    let mut out = Vec::with_capacity(header.len() + nonce_bytes.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates a UDP discovery packet. Returns `Err` on wrong `cluster_key` or tampering.
pub fn open_discovery_packet(
    beacon_key: &[u8; 32],
    datagram: &[u8],
) -> Result<(UdpPktKind, BeaconClaims), LanxError> {
    if datagram.len() < UdpHeader::LEN + 24 + AEAD_TAG_LEN {
        return Err(LanxError::Other("truncated discovery datagram".into()));
    }
    let header = UdpHeader::decode(&datagram[..UdpHeader::LEN])?;
    if header.kind != UdpPktKind::DiscoveryBeacon && header.kind != UdpPktKind::DiscoveryAck {
        return Err(LanxError::Other("not a discovery packet kind".into()));
    }

    let aad = &datagram[..UdpHeader::LEN];
    let nonce = XNonce::from_slice(&datagram[UdpHeader::LEN..UdpHeader::LEN + 24]);
    let ciphertext = &datagram[UdpHeader::LEN + 24..];

    let cipher = XChaCha20Poly1305::new(beacon_key.into());
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| LanxError::Other("discovery beacon authentication failed".into()))?;

    let claims = BeaconClaims::decode(&plaintext)?;
    Ok((header.kind, claims))
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 Encrypted TCP Frame Codec (`PROTOCOL.md §3.3`)
// ---------------------------------------------------------------------------

/// Directional encrypted TCP frame state (`ChaCha20-Poly1305` with monotonic 64-bit sequence).
pub struct FrameCipher {
    cipher: ChaCha20Poly1305,
    seq: u64,
    max_payload_len: usize,
}

impl FrameCipher {
    pub fn new(key: &[u8; 32], max_payload_len: usize) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            seq: 0,
            max_payload_len,
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    /// Encrypts `plaintext` and writes `[PayloadLen: u32 BE][Ciphertext][Tag: 16B]`.
    pub async fn write_frame<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plaintext: &[u8],
    ) -> Result<(), LanxError> {
        if plaintext.len() > self.max_payload_len {
            return Err(LanxError::Other(format!(
                "frame payload {} exceeds max {}",
                plaintext.len(),
                self.max_payload_len
            )));
        }
        if self.seq >= MAX_FRAME_SEQ {
            return Err(LanxError::Other("frame sequence exhausted; re-key required".into()));
        }

        let seq = self.seq;
        let payload_len = plaintext.len() as u32;
        let nonce_bytes = make_frame_nonce(seq);
        let aad = make_frame_aad(seq, payload_len);

        let ct_and_tag = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| LanxError::Other("frame AEAD encryption failed".into()))?;

        let mut wire_buf = Vec::with_capacity(4 + ct_and_tag.len());
        wire_buf.extend_from_slice(&payload_len.to_be_bytes());
        wire_buf.extend_from_slice(&ct_and_tag);

        writer.write_all(&wire_buf).await?;
        self.seq += 1;
        Ok(())
    }

    /// Reads and decrypts one encrypted frame, returning `Ok(None)` on clean EOF at frame boundary.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>, LanxError> {
        if self.seq >= MAX_FRAME_SEQ {
            return Err(LanxError::Other("frame sequence exhausted; re-key required".into()));
        }

        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(LanxError::Io(e)),
        }

        let payload_len = u32::from_be_bytes(len_buf) as usize;
        if payload_len > self.max_payload_len {
            return Err(LanxError::Other(format!(
                "incoming frame payload {} exceeds max {}",
                payload_len, self.max_payload_len
            )));
        }

        let mut ct_and_tag = vec![0u8; payload_len + AEAD_TAG_LEN];
        reader.read_exact(&mut ct_and_tag).await?;

        let seq = self.seq;
        let nonce_bytes = make_frame_nonce(seq);
        let aad = make_frame_aad(seq, payload_len as u32);

        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| LanxError::Other("frame AEAD decryption/authentication failed".into()))?;

        self.seq += 1;
        Ok(Some(plaintext))
    }
}

fn make_frame_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn make_frame_aad(seq: u64, payload_len: u32) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8..12].copy_from_slice(&payload_len.to_be_bytes());
    aad
}

// ---------------------------------------------------------------------------
// Cleartext Length-Prefixed MsgPack Helpers (Hello / BulkAttach / BulkAccept)
// ---------------------------------------------------------------------------

pub async fn write_cleartext_msgpack<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<Vec<u8>, LanxError> {
    let bytes = rmp_serde::to_vec_named(value).map_err(lanx_proto::WireError::from)?;
    if bytes.len() > MAX_CLEARTEXT_MSG_LEN {
        return Err(LanxError::Other("cleartext handshake message too large".into()));
    }
    let mut framed = Vec::with_capacity(4 + bytes.len());
    framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    framed.extend_from_slice(&bytes);
    writer.write_all(&framed).await?;
    writer.flush().await?;
    Ok(bytes)
}

pub async fn read_cleartext_msgpack<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<(T, Vec<u8>), LanxError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CLEARTEXT_MSG_LEN {
        return Err(LanxError::Other(format!(
            "invalid cleartext handshake message length: {len}"
        )));
    }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).await?;
    let decoded: T = rmp_serde::from_slice(&bytes).map_err(lanx_proto::WireError::from)?;
    Ok((decoded, bytes))
}

// ---------------------------------------------------------------------------
// 2-RTT X25519 + PSK Control Handshake (`PROTOCOL.md §3.1 & §3.2`)
// ---------------------------------------------------------------------------

/// Local metadata advertised during the Control handshake.
#[derive(Clone, Debug)]
pub struct LocalHandshakeInfo {
    pub device_name: String,
    pub platform: PlatformKind,
    pub os_version: String,
    pub app_version: String,
    pub udp_port: u16,
    pub receiver_udp_slot: u32,
    pub capabilities: Vec<Capability>,
}

/// Directional cryptographic keys derived upon completing the Control handshake.
#[derive(Clone)]
pub struct SessionKeys {
    pub session_id: [u8; 16],
    pub ctrl_send: [u8; 32],
    pub ctrl_recv: [u8; 32],
    pub udp_send: [u8; 32],
    pub udp_recv: [u8; 32],
    pub bulk_root: [u8; 32],
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.ctrl_send.zeroize();
        self.ctrl_recv.zeroize();
        self.udp_send.zeroize();
        self.udp_recv.zeroize();
        self.bulk_root.zeroize();
    }
}

/// Output of a completed Control handshake.
pub struct ControlHandshakeResult {
    pub is_initiator: bool,
    pub peer_payload: PeerHandshakePayload,
    pub keys: SessionKeys,
}

fn compute_hs_keys(
    cluster_psk: &[u8; 32],
    dh: &[u8; 32],
    preamble_bytes: &[u8; 8],
    client_hello_bytes: &[u8],
    server_hello_bytes: &[u8],
) -> Result<([u8; 32], [u8; 32], [u8; 32], [u8; 32]), LanxError> {
    // Reject non-contributory all-zero X25519 shared secret.
    if dh.iter().all(|&b| b == 0) {
        return Err(LanxError::Other("non-contributory X25519 DH output".into()));
    }

    let mut th_hasher = blake3::Hasher::new();
    th_hasher.update(b"lanx.v1.hs.transcript");
    th_hasher.update(preamble_bytes);
    th_hasher.update(client_hello_bytes);
    th_hasher.update(server_hello_bytes);
    let th = *th_hasher.finalize().as_bytes();

    let mut prk_hasher = blake3::Hasher::new_keyed(cluster_psk);
    prk_hasher.update(dh);
    prk_hasher.update(&th);
    let hs_prk = *prk_hasher.finalize().as_bytes();

    let hs_c2s = *blake3::keyed_hash(&hs_prk, b"lanx.v1.hs.c2s").as_bytes();
    let hs_s2c = *blake3::keyed_hash(&hs_prk, b"lanx.v1.hs.s2c").as_bytes();

    Ok((th, hs_prk, hs_c2s, hs_s2c))
}

fn derive_session_keys(
    is_initiator: bool,
    session_id: [u8; 16],
    hs_prk: &[u8; 32],
    th: &[u8; 32],
    server_auth_bytes: &[u8],
    client_auth_bytes: &[u8],
) -> SessionKeys {
    let mut th_full_hasher = blake3::Hasher::new();
    th_full_hasher.update(th);
    th_full_hasher.update(server_auth_bytes);
    th_full_hasher.update(client_auth_bytes);
    let th_full = *th_full_hasher.finalize().as_bytes();

    let mut master_hasher = blake3::Hasher::new_keyed(hs_prk);
    master_hasher.update(b"lanx.v1.session");
    master_hasher.update(&th_full);
    let mut master_prk = *master_hasher.finalize().as_bytes();

    let k_ctrl_c2s = *blake3::keyed_hash(&master_prk, b"ctrl.c2s").as_bytes();
    let k_ctrl_s2c = *blake3::keyed_hash(&master_prk, b"ctrl.s2c").as_bytes();
    let k_udp_c2s = *blake3::keyed_hash(&master_prk, b"udp.c2s").as_bytes();
    let k_udp_s2c = *blake3::keyed_hash(&master_prk, b"udp.s2c").as_bytes();
    let k_bulk_root = *blake3::keyed_hash(&master_prk, b"bulk.root").as_bytes();

    master_prk.zeroize();

    if is_initiator {
        SessionKeys {
            session_id,
            ctrl_send: k_ctrl_c2s,
            ctrl_recv: k_ctrl_s2c,
            udp_send: k_udp_c2s,
            udp_recv: k_udp_s2c,
            bulk_root: k_bulk_root,
        }
    } else {
        SessionKeys {
            session_id,
            ctrl_send: k_ctrl_s2c,
            ctrl_recv: k_ctrl_c2s,
            udp_send: k_udp_s2c,
            udp_recv: k_udp_c2s,
            bulk_root: k_bulk_root,
        }
    }
}

/// Runs the initiator (client) side of the 2-RTT `X25519 + PSK` Control handshake.
///
/// Writes the 8-byte `TcpPreamble(Control)` followed by `ClientHello`, verifies `ServerHello`
/// and `ServerAuth`, sends `ClientAuth`, and derives directional session keys.
pub async fn handshake_control_initiator<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cluster_psk: &[u8; 32],
    identity: &NodeIdentity,
    local_info: &LocalHandshakeInfo,
) -> Result<ControlHandshakeResult, LanxError> {
    let preamble_bytes = TcpPreamble::new(TcpStreamRole::Control).encode();
    stream.write_all(&preamble_bytes).await?;

    let client_sk = EphemeralSecret::random_from_rng(OsRng);
    let client_epk = PublicKey::from(&client_sk).to_bytes();
    let mut client_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut client_nonce);

    let client_hello = ClientHello {
        supported_wire_versions: vec![wire::WIRE_VERSION_1],
        client_epk: client_epk.to_vec(),
        client_nonce: client_nonce.to_vec(),
    };
    let client_hello_bytes = write_cleartext_msgpack(stream, &client_hello).await?;

    let (server_hello, server_hello_bytes): (ServerHello, Vec<u8>) =
        read_cleartext_msgpack(stream).await?;
    if server_hello.selected_wire_version != wire::WIRE_VERSION_1 {
        return Err(LanxError::Other(format!(
            "unsupported wire version selected by server: {}",
            server_hello.selected_wire_version
        )));
    }
    if server_hello.server_epk.len() != 32 || server_hello.server_nonce.len() != 32 {
        return Err(LanxError::Other("invalid ServerHello key/nonce length".into()));
    }
    let mut server_epk_arr = [0u8; 32];
    server_epk_arr.copy_from_slice(&server_hello.server_epk);
    let mut dh = client_sk
        .diffie_hellman(&PublicKey::from(server_epk_arr))
        .to_bytes();

    let (th, mut hs_prk, mut hs_c2s, mut hs_s2c) = compute_hs_keys(
        cluster_psk,
        &dh,
        &preamble_bytes,
        &client_hello_bytes,
        &server_hello_bytes,
    )?;
    dh.zeroize();

    // Receive & authenticate ServerAuth under hs_s2c_key (seq = 0).
    let mut hs_reader = FrameCipher::new(&hs_s2c, wire::MAX_CONTROL_FRAME_LEN);
    let server_auth_bytes = hs_reader
        .read_frame(stream)
        .await?
        .ok_or_else(|| LanxError::Disconnected("peer closed during ServerAuth".into()))?;
    let peer_payload: PeerHandshakePayload =
        rmp_serde::from_slice(&server_auth_bytes).map_err(lanx_proto::WireError::from)?;

    let pk_arr = verify_transcript_signature(
        &peer_payload.ed25519_pubkey,
        &peer_payload.transcript_sig,
        &th,
    )?;
    let expected_node_id = NodeId::from_ed25519_pubkey(&pk_arr);
    if peer_payload.node_id != expected_node_id {
        return Err(LanxError::Other("server NodeId does not match Ed25519 pubkey".into()));
    }
    if peer_payload.node_id == identity.node_id() {
        return Err(LanxError::Other("refusing self-connection".into()));
    }
    if peer_payload.session_id.len() != 16 {
        return Err(LanxError::Other("invalid server session_id length".into()));
    }
    let mut session_id = [0u8; 16];
    session_id.copy_from_slice(&peer_payload.session_id);

    // Send ClientAuth under hs_c2s_key (seq = 0).
    let client_payload = PeerHandshakePayload {
        session_id: session_id.to_vec(),
        node_id: identity.node_id(),
        ed25519_pubkey: identity.pubkey_bytes().to_vec(),
        transcript_sig: identity.sign_transcript(&th).to_vec(),
        device_name: local_info.device_name.clone(),
        platform: local_info.platform.clone(),
        os_version: local_info.os_version.clone(),
        app_version: local_info.app_version.clone(),
        udp_port: local_info.udp_port,
        receiver_udp_slot: local_info.receiver_udp_slot,
        capabilities: local_info.capabilities.clone(),
    };
    let client_auth_bytes =
        rmp_serde::to_vec_named(&client_payload).map_err(lanx_proto::WireError::from)?;

    let mut hs_writer = FrameCipher::new(&hs_c2s, wire::MAX_CONTROL_FRAME_LEN);
    hs_writer.write_frame(stream, &client_auth_bytes).await?;
    stream.flush().await?;

    let keys = derive_session_keys(
        true,
        session_id,
        &hs_prk,
        &th,
        &server_auth_bytes,
        &client_auth_bytes,
    );
    hs_prk.zeroize();
    hs_c2s.zeroize();
    hs_s2c.zeroize();

    Ok(ControlHandshakeResult {
        is_initiator: true,
        peer_payload,
        keys,
    })
}

/// Runs the responder (server) side of the 2-RTT `X25519 + PSK` Control handshake.
///
/// Assumes the caller has already read and validated the 8-byte `preamble_bytes` (`Role::Control`).
pub async fn handshake_control_responder<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    preamble_bytes: [u8; 8],
    cluster_psk: &[u8; 32],
    identity: &NodeIdentity,
    local_info: &LocalHandshakeInfo,
) -> Result<ControlHandshakeResult, LanxError> {
    let (client_hello, client_hello_bytes): (ClientHello, Vec<u8>) =
        read_cleartext_msgpack(stream).await?;
    if !client_hello
        .supported_wire_versions
        .contains(&wire::WIRE_VERSION_1)
    {
        return Err(LanxError::Other("client does not support wire version 1".into()));
    }
    if client_hello.client_epk.len() != 32 || client_hello.client_nonce.len() != 32 {
        return Err(LanxError::Other("invalid ClientHello key/nonce length".into()));
    }

    let server_sk = EphemeralSecret::random_from_rng(OsRng);
    let server_epk = PublicKey::from(&server_sk).to_bytes();
    let mut server_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut server_nonce);

    let server_hello = ServerHello {
        selected_wire_version: wire::WIRE_VERSION_1,
        server_epk: server_epk.to_vec(),
        server_nonce: server_nonce.to_vec(),
    };
    let server_hello_bytes = write_cleartext_msgpack(stream, &server_hello).await?;

    let mut client_epk_arr = [0u8; 32];
    client_epk_arr.copy_from_slice(&client_hello.client_epk);
    let mut dh = server_sk
        .diffie_hellman(&PublicKey::from(client_epk_arr))
        .to_bytes();

    let (th, mut hs_prk, mut hs_c2s, mut hs_s2c) = compute_hs_keys(
        cluster_psk,
        &dh,
        &preamble_bytes,
        &client_hello_bytes,
        &server_hello_bytes,
    )?;
    dh.zeroize();

    let mut session_id = [0u8; 16];
    OsRng.fill_bytes(&mut session_id);

    // Send ServerAuth under hs_s2c_key (seq = 0).
    let server_payload = PeerHandshakePayload {
        session_id: session_id.to_vec(),
        node_id: identity.node_id(),
        ed25519_pubkey: identity.pubkey_bytes().to_vec(),
        transcript_sig: identity.sign_transcript(&th).to_vec(),
        device_name: local_info.device_name.clone(),
        platform: local_info.platform.clone(),
        os_version: local_info.os_version.clone(),
        app_version: local_info.app_version.clone(),
        udp_port: local_info.udp_port,
        receiver_udp_slot: local_info.receiver_udp_slot,
        capabilities: local_info.capabilities.clone(),
    };
    let server_auth_bytes =
        rmp_serde::to_vec_named(&server_payload).map_err(lanx_proto::WireError::from)?;

    let mut hs_writer = FrameCipher::new(&hs_s2c, wire::MAX_CONTROL_FRAME_LEN);
    hs_writer.write_frame(stream, &server_auth_bytes).await?;
    stream.flush().await?;

    // Receive & authenticate ClientAuth under hs_c2s_key (seq = 0).
    let mut hs_reader = FrameCipher::new(&hs_c2s, wire::MAX_CONTROL_FRAME_LEN);
    let client_auth_bytes = hs_reader
        .read_frame(stream)
        .await?
        .ok_or_else(|| LanxError::Disconnected("peer closed during ClientAuth".into()))?;
    let peer_payload: PeerHandshakePayload =
        rmp_serde::from_slice(&client_auth_bytes).map_err(lanx_proto::WireError::from)?;

    if peer_payload.session_id != session_id {
        return Err(LanxError::Other("client echoed mismatched session_id".into()));
    }
    let pk_arr = verify_transcript_signature(
        &peer_payload.ed25519_pubkey,
        &peer_payload.transcript_sig,
        &th,
    )?;
    let expected_node_id = NodeId::from_ed25519_pubkey(&pk_arr);
    if peer_payload.node_id != expected_node_id {
        return Err(LanxError::Other("client NodeId does not match Ed25519 pubkey".into()));
    }
    if peer_payload.node_id == identity.node_id() {
        return Err(LanxError::Other("refusing self-connection".into()));
    }

    let keys = derive_session_keys(
        false,
        session_id,
        &hs_prk,
        &th,
        &server_auth_bytes,
        &client_auth_bytes,
    );
    hs_prk.zeroize();
    hs_c2s.zeroize();
    hs_s2c.zeroize();

    Ok(ControlHandshakeResult {
        is_initiator: false,
        peer_payload,
        keys,
    })
}

// ---------------------------------------------------------------------------
// Bulk Stream Key Derivation (`PROTOCOL.md §3.4`)
// ---------------------------------------------------------------------------

/// Computes the `BulkAttach.proof` MAC over `session_id || bulk_ticket || sender_nonce`.
pub fn compute_bulk_attach_proof(
    k_bulk_root: &[u8; 32],
    session_id: &[u8; 16],
    bulk_ticket: &[u8; 32],
    sender_nonce: &[u8; 24],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(k_bulk_root);
    hasher.update(session_id);
    hasher.update(bulk_ticket);
    hasher.update(sender_nonce);
    *hasher.finalize().as_bytes()
}

/// Derives directional `(k_c2s, k_s2c)` `ChaCha20-Poly1305` keys for an attached Bulk TCP stream.
pub fn derive_bulk_stream_keys(
    k_bulk_root: &[u8; 32],
    bulk_ticket: &[u8; 32],
    sender_nonce: &[u8; 24],
    responder_nonce: &[u8; 24],
) -> ([u8; 32], [u8; 32]) {
    let mut hasher = blake3::Hasher::new_keyed(k_bulk_root);
    hasher.update(bulk_ticket);
    hasher.update(sender_nonce);
    hasher.update(responder_nonce);
    let mut k_stream = *hasher.finalize().as_bytes();

    let k_c2s = *blake3::keyed_hash(&k_stream, b"bulk.c2s").as_bytes();
    let k_s2c = *blake3::keyed_hash(&k_stream, b"bulk.s2c").as_bytes();
    k_stream.zeroize();
    (k_c2s, k_s2c)
}

/// Constant-time 32-byte equality comparison.
pub fn ct_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Fast-Path UDP Datagram Codec & 64-bit Anti-Replay Window (`PROTOCOL.md §6.1`)
// ---------------------------------------------------------------------------

/// Encrypts a Fast-Path UDP datagram (`0x10`, `0x11`, or `0x12`) bound to `recv_slot` & `udp_seq`.
pub fn seal_fastpath_udp(
    udp_key: &[u8; 32],
    kind: UdpPktKind,
    recv_slot: u32,
    udp_seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, LanxError> {
    let header = UdpHeader { kind, flags: 0 }.encode();
    let mut prefix = [0u8; FASTPATH_UDP_PREFIX_LEN];
    prefix[..6].copy_from_slice(&header);
    prefix[6..10].copy_from_slice(&recv_slot.to_be_bytes());
    prefix[10..18].copy_from_slice(&udp_seq.to_be_bytes());

    let nonce_bytes = make_frame_nonce(udp_seq);
    let cipher = ChaCha20Poly1305::new(udp_key.into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &prefix,
            },
        )
        .map_err(|_| LanxError::Other("fast-path UDP encryption failed".into()))?;

    let mut out = Vec::with_capacity(prefix.len() + ciphertext.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Parses the cleartext prefix of a Fast-Path UDP packet `(kind, recv_slot, udp_seq)`.
pub fn parse_fastpath_prefix(datagram: &[u8]) -> Result<(UdpPktKind, u32, u64), LanxError> {
    if datagram.len() < FASTPATH_UDP_PREFIX_LEN + AEAD_TAG_LEN {
        return Err(LanxError::Other("truncated fast-path UDP datagram".into()));
    }
    let header = UdpHeader::decode(&datagram[..UdpHeader::LEN])?;
    let recv_slot = u32::from_be_bytes([datagram[6], datagram[7], datagram[8], datagram[9]]);
    let udp_seq = u64::from_be_bytes([
        datagram[10],
        datagram[11],
        datagram[12],
        datagram[13],
        datagram[14],
        datagram[15],
        datagram[16],
        datagram[17],
    ]);
    Ok((header.kind, recv_slot, udp_seq))
}

/// Decrypts and authenticates a Fast-Path UDP datagram using `udp_key`.
pub fn open_fastpath_udp(udp_key: &[u8; 32], datagram: &[u8]) -> Result<Vec<u8>, LanxError> {
    let (_, _, udp_seq) = parse_fastpath_prefix(datagram)?;
    let aad = &datagram[..FASTPATH_UDP_PREFIX_LEN];
    let ciphertext = &datagram[FASTPATH_UDP_PREFIX_LEN..];
    let nonce_bytes = make_frame_nonce(udp_seq);

    let cipher = ChaCha20Poly1305::new(udp_key.into());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| LanxError::Other("fast-path UDP authentication failed".into()))
}

/// 64-packet sliding anti-replay window for Fast-Path UDP (`PROTOCOL.md §6.1`).
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow64 {
    initialized: bool,
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow64 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-checks whether `seq` is within the acceptable window (not duplicate or too old).
    /// Call [`record`] only AFTER AEAD verification succeeds.
    pub fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest_seq {
            return true;
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    /// Records a verified `seq` into the sliding window, returning `false` if duplicate/stale.
    pub fn record(&mut self, seq: u64) -> bool {
        if !self.check(seq) {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.highest_seq {
            let diff = seq - self.highest_seq;
            if diff >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.highest_seq = seq;
        } else {
            let diff = self.highest_seq - seq;
            self.bitmap |= 1u64 << diff;
        }
        true
    }
}
