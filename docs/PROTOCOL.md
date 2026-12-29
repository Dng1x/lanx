# `lanx` — Wire Protocol, Config Schema & Agent Gateway Specification

This document is the normative wire and API specification for **`lanx`**. All shared data structures, codecs, and traits defined here reside in `crates/lanx-proto`.

---

## 1. Network Ports & Transport Justification

| Plane | Bind Address | Default Port | Protocol | Purpose |
|---|---|---|---|---|
| **Discovery & Fast-Path KVM** | Per valid LAN NIC IPv4 + `0.0.0.0` | `52690` / UDP | `XChaCha20-Poly1305` / `ChaCha20-Poly1305` | Encrypted LAN beacons (`0x01`/`0x02`) and sub-ms `MouseMoveRel` datagrams (`0x10`) |
| **Control & Bulk Mesh** | `0.0.0.0` (or allowed NIC IPs) | `52690` / TCP | `X25519 + PSK` + `ChaCha20-Poly1305` | `Role::Control` (`TCP_NODELAY`) & `Role::Bulk` (isolated streaming file transfers) |
| **Local Agent & Web UI Gateway** | `127.0.0.1` only | `52691` / TCP | HTTP/1.1 + WS + MCP Streamable HTTP | Local REST API, live WebSocket events, MCP Server (`/mcp` + `lanx mcp`), Embedded Web UI (`/`) |

*(Mnemonic: `LANX` = `5-2-6-9` on a telephone keypad -> `52690` mesh, `52691` local gateway.)*

### Why Split-Plane (Control TCP + Bulk TCP + Fast-Path UDP) Over `quinn` (QUIC)?

| Criterion | Split-Plane TCP + UDP + Pure-Rust Crypto (**Chosen**) | QUIC via `quinn` + `rustls` |
|---|---|---|
| **Cross-Compilation (Win -> Mac / Android)** | **100% Pure Rust** (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `blake3`, `argon2`). Compiles cleanly on Windows without CMake, NASM, Perl, or Android NDK `cc-rs` failures. | `rustls` defaults to `aws-lc-rs` (requires CMake + NASM on Windows + C++ toolchain) or `ring` (C/ASM via `cc-rs`, fragile when targeting `aarch64-linux-android`). |
| **PSK Auth Simplicity** | Direct 2-RTT `X25519 + cluster_psk` transcript handshake. Zero X.509/ASN.1 parsing or dummy cert generation. | `rustls` lacks ergonomic cert-less TLS 1.3 PSK; requires generating dummy `rcgen` X.509 certs + custom `ServerCertVerifier` + TLS exporter proof. |
| **LAN Bulk File Throughput** | Kernel TCP easily saturates 1 GbE / 2.5 GbE / Wi-Fi 6 (**115–280 MB/s**) at <5% CPU on Windows, macOS, and Android. | Userspace UDP (`quinn`) without uniform GSO/GRO across Windows & Android hits high CPU overhead and Windows UDP QoS throttling (~80–180 MB/s). |
| **KVM Latency During File Transfers** | **Zero HoL blocking**: Bulk files use a separate `Role::Bulk` TCP socket; `MouseMoveRel` uses encrypted UDP (with `TCP_NODELAY` Control TCP fallback); keys/buttons use uncongested `TCP_NODELAY` Control TCP. | Good stream isolation via QUIC streams + RFC 9221 datagrams, but shares a single userspace UDP socket queue & congestion window with bulk traffic. |

---

## 2. LAN Auto-Discovery & Virtual-NIC Filtering

### 2.1 Virtual-NIC & Proxy/VPN Filtering Pipeline
`lanx-net::nic` refreshes local interfaces every `10s` (and on socket error). Each IPv4 interface is evaluated in order:

1. **Explicit User Overrides (`config.network`)**:
   - If interface name or CIDR matches `deny_interfaces`, **REJECT**.
   - If `allow_interfaces` is non-empty, accept **only** matching names/CIDRs.
2. **State & Address Sanity**:
   - Reject loopback (`127.0.0.0/8`), link-local APIPA (`169.254.0.0/16`), multicast/experimental (`224.0.0.0/4`), unspecified (`0.0.0.0`), and down interfaces.
3. **Fake-IP & Overlay Subnet Exclusion**:
   - **REJECT `198.18.0.0/15`**: Mandatory exclusion for **Clash / Mihomo / Clash Verge / Sing-box / Surge TUN Fake-IP** adapters on Windows, macOS, and Android.
   - **REJECT `100.64.0.0/10`** (Tailscale / WireGuard / CGNAT) *unless* `config.network.allow_overlay_subnets = true`.
4. **OS Interface Name & Adapter Description Denylist** (case-insensitive prefix/substring):
   - **Windows** (friendly name & adapter description): `clash`, `mihomo`, `meta`, `sing-box`, `wintun`, `wireguard`, `tailscale`, `zerotier`, `tap-windows`, `openvpn`, `anyconnect`, `pangp`, `vpn`, `vethernet`, `wsl`, `hyper-v`, `vmware`, `vmnet`, `virtualbox`, `vboxnet`, `docker`, `npcap`, `bluetooth`.
   - **macOS**: `utun*`, `tun*`, `tap*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, `awdl*`, `llw*`, `bridge*`, `vmenet*`, `lo*`. *(Physical Wi-Fi/Ethernet `en0`, `en1`, ... pass.)*
   - **Android / Linux**: `tun*`, `tap*`, `ppp*`, `wg*`, `tailscale*`, `docker*`, `br-*`, `veth*`, `virbr*`, `rmnet*`, `ccmni*` *(cellular data)*, `dummy*`, `sit*`, `ip6tnl*`, `p2p*`, `lo`. *(Physical Wi-Fi `wlan*`, wired `eth*`, and LAN hotspot/USB tether `ap*`, `swlan*`, `rndis*`, `usb*` pass.)*
5. **Virtual MAC OUI Penalty**:
   - Exclude interfaces bearing hypervisor MAC prefixes (`00:15:5D` Hyper-V/WSL, `00:50:56`/`00:0C:29` VMware, `08:00:27`/`0A:00:27` VirtualBox, `02:42:AC` Docker) unless matched by `allow_interfaces`.

### 2.2 UDP Port `52690` Packet Demultiplexing
All UDP datagrams on port `52690` begin with a 6-byte cleartext header (authenticated as AAD):

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Magic = "LX01" (0x4C583031)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   PktKind     |    Flags      |          Payload ...          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| `PktKind` | Name | Encryption | Description |
|---|---|---|---|
| `0x01` | `DiscoveryBeacon` | `XChaCha20-Poly1305` (`beacon_key`) | Broadcast (`<subnet_bcast>:52690`) + Multicast (`239.255.82.88:52690`) |
| `0x02` | `DiscoveryAck` | `XChaCha20-Poly1305` (`beacon_key`) | Direct unicast reply to beacon source `ip:port` or static peer probe |
| `0x10` | `FastPathKvm` | `ChaCha20-Poly1305` (`k_udp_*`) | Low-latency KVM `MouseMoveRel` datagram bound to active session |
| `0x11` | `FastPathProbe` | `ChaCha20-Poly1305` (`k_udp_*`) | Session UDP reachability ping |
| `0x12` | `FastPathProbeAck` | `ChaCha20-Poly1305` (`k_udp_*`) | Session UDP reachability pong (enables UDP fast-path) |

### 2.3 Discovery Packet Layout (`0x01` & `0x02`)
- **Key**: `beacon_key = blake3::keyed_hash(&cluster_psk, b"lanx.v1.discovery.key").as_bytes()` (`[u8; 32]`).
- **Wire Bytes**:
  - `header: [u8; 6]` (`b"LX01"`, `pkt_kind`, `flags = 0`)
  - `nonce: [u8; 24]` (random `OsRng` 192-bit nonce for `XChaCha20-Poly1305`)
  - `ciphertext_and_tag: Vec<u8>` (AAD = `header`, plaintext = named MessagePack `BeaconClaims`)
- **`BeaconClaims` (MessagePack Map)**:
  ```rust
  pub struct BeaconClaims {
      pub wire_versions: Vec<u16>,     // e.g. [1]
      pub node_id: NodeId,             // 16-byte ID
      pub instance_id: [u8; 16],       // random per-daemon-boot UUID (clock-skew safe dedup)
      pub beacon_seq: u64,             // monotonic counter per boot
      pub tcp_port: u16,               // usually 52690
      pub device_name: String,
      pub platform: PlatformKind,      // Windows | Macos | Android | Other(String)
      pub cap_digest: [u8; 8],         // truncated blake3 of local CapabilitySet
  }
  ```
- **Zero Clock-Sync Dependency**: Receivers do **not** check wall-clock timestamps on beacons (preventing silent failures on clock-skewed test devices). Replay of stale beacons at worst triggers a TCP dial whose interactive nonce handshake immediately verifies live peer presence.
- **Discovery Schedule & Glare-Free Auto-Connect**:
  - Startup & NIC-up burst: `0 ms`, `250 ms`, `750 ms`, `2000 ms`, then every `5000 ms`.
  - Static peers (`config.network.static_peers`) and cached peers (`peers_cache.json`) receive unicast `DiscoveryBeacon` + direct TCP dial attempts with exponential backoff (`1s` -> `2s` -> `5s` max).
  - When Peer $A$ discovers unconnected Peer $B$:
    - Upon receiving `DiscoveryBeacon` (`0x01`), Peer $B$ immediately sends unicast `DiscoveryAck` (`0x02`) to $A$'s source `ip:port`.
    - If `local_node_id < remote_node_id`, dial TCP `:tcp_port` immediately (`0 ms`).
    - If `local_node_id > remote_node_id`, arm a `350 ms` timer; if no inbound authenticated session from `remote_node_id` completes within `350 ms` (e.g., asymmetric host firewall), dial outbound anyway.
    - Duplicate simultaneous sessions between the same pair are deterministically deduplicated after handshake by keeping the connection where `initiator_node_id < responder_node_id` (if healthy) and gracefully closing the redundant socket.

---

## 3. PSK Cryptographic Handshake & Framing

### 3.1 Key Hierarchy

```text
cluster_key (UTF-8 string from config.toml or LANX_CLUSTER_KEY)
   │
   ▼  Argon2id (salt = "lanx.cluster.psk.v1", m = 19456 KiB, t = 2, p = 1) [once at load]
cluster_psk ([u8; 32])
   ├──► blake3::keyed_hash(cluster_psk, "lanx.v1.discovery.key") ──► beacon_key ([u8; 32])
   │
   └──► Per-TCP-Connection ECDHE + PSK:
          dh = X25519(my_ephemeral_sk, peer_ephemeral_pk)
          th = blake3::hash("lanx.v1.hs.transcript" || preamble || client_hello || server_hello_pub)
          hs_prk = blake3::keyed_hash(cluster_psk, dh || th)
             ├──► hs_c2s_key  = blake3::keyed_hash(hs_prk, "lanx.v1.hs.c2s")
             ├──► hs_s2c_key  = blake3::keyed_hash(hs_prk, "lanx.v1.hs.s2c")
             └──► After mutual Ed25519 + PSK auth (th_full includes ServerAuth + ClientAuth):
                  master_prk = blake3::keyed_hash(hs_prk, "lanx.v1.session" || th_full)
                     ├──► k_ctrl_c2s  = blake3::keyed_hash(master_prk, "ctrl.c2s")
                     ├──► k_ctrl_s2c  = blake3::keyed_hash(master_prk, "ctrl.s2c")
                     ├──► k_udp_c2s   = blake3::keyed_hash(master_prk, "udp.c2s")
                     ├──► k_udp_s2c   = blake3::keyed_hash(master_prk, "udp.s2c")
                     └──► k_bulk_root = blake3::keyed_hash(master_prk, "bulk.root")
```

### 3.2 TCP Stream Preamble & Control Handshake (`Role::Control = 0x01`)
Every inbound TCP connection on `:52690` starts with an 8-byte preamble from the initiator:
- `magic: [u8; 4] = *b"LX01"`
- `wire_version: u16 (BE) = 1`
- `stream_role: u8` (`0x01 = Control`, `0x02 = Bulk`)
- `reserved: u8 = 0`

For `Role::Control` (`TCP_NODELAY = true` set immediately on accept/connect):
1. **`ClientHello` (cleartext length-prefixed `u32 BE` MsgPack)**:
   `{ supported_wire_versions: [1], client_epk: [u8; 32], client_nonce: [u8; 32] }`
2. **`ServerHello` (cleartext length-prefixed `u32 BE` MsgPack)**:
   `{ selected_wire_version: 1, server_epk: [u8; 32], server_nonce: [u8; 32] }`
   *(Both sides now compute `dh`, `th`, `hs_prk`, `hs_c2s_key`, `hs_s2c_key`. If `cluster_psk` mismatches, step 3 fails AEAD tag verification immediately and drops the socket silently.)*
3. **`ServerAuth` (encrypted frame under `hs_s2c_key`, `seq = 0`)**:
   Contains `PeerHandshakePayload`:
   ```rust
   pub struct PeerHandshakePayload {
       pub session_id: [u8; 16],        // set by server, echoed by client
       pub node_id: NodeId,             // blake3(ed25519_pubkey)[0..16]
       pub ed25519_pubkey: [u8; 32],
       pub transcript_sig: [u8; 64],    // Ed25519::sign(b"lanx.v1.id" || th)
       pub device_name: String,
       pub platform: PlatformKind,
       pub os_version: String,
       pub app_version: String,         // informational ONLY; never gates connection!
       pub udp_port: u16,
       pub receiver_udp_slot: u32,      // peer sends FastPathKvm with this 32-bit slot ID
       pub capabilities: Vec<Capability>,
   }
   ```
4. **`ClientAuth` (encrypted frame under `hs_c2s_key`, `seq = 0`)**:
   Contains client's `PeerHandshakePayload` echoing `session_id`.
5. **Session Activation**:
   Both sides verify `NodeId == blake3(ed25519_pubkey)[0..16]` and `transcript_sig`, compute `NegotiatedCaps = intersect(&local_caps, &remote_caps)`, derive `master_prk` session keys, reset frame sequence counters to `0`, and start Control read/write loops + UDP Fast-Path probe (`0x11`/`0x12`).

### 3.3 Encrypted TCP Frame Format (Control & Bulk)

```text
+-----------------------+-----------------------------------+-----------------------+
| PayloadLen (u32 BE)   | Ciphertext (PayloadLen bytes)     | Poly1305 Tag (16 B)   |
+-----------------------+-----------------------------------+-----------------------+
```
- **Cipher**: `ChaCha20-Poly1305`.
- **Nonce (`12 bytes`)**: `[0, 0, 0, 0] || frame_seq.to_be_bytes()` (`frame_seq: u64` increments by 1 per frame per direction; connection re-keys before `2^60` frames).
- **AAD (`12 bytes`)**: `frame_seq.to_be_bytes() || payload_len.to_be_bytes()`.
- **Max `PayloadLen`**: `4_194_304` (4 MiB) on `Role::Control`; `1_048_576` (1 MiB, default chunk `256 KiB` + header) on `Role::Bulk`. Any header exceeding max length fails immediately before buffer allocation.

### 3.4 Bulk TCP Stream Attachment (`Role::Bulk = 0x02`)
1. Receiver issues a one-time `bulk_ticket: [u8; 32]` over `Role::Control` (e.g., in `file.accept`).
2. Sender opens a new TCP socket to peer `:52690`, writes 8-byte preamble (`stream_role = 0x02`), and sends cleartext `BulkAttach`:
   `{ session_id: [u8; 16], bulk_ticket: [u8; 32], sender_nonce: [u8; 24], proof: [u8; 32] }`
   where `proof = blake3::keyed_hash(&k_bulk_root, &(session_id || bulk_ticket || sender_nonce))`.
3. Receiver validates the active `session_id`, consumes the one-time `bulk_ticket`, replies `BulkAccept { responder_nonce: [u8; 24], ok: true }`, and both derive per-stream keys:
   `k_stream = blake3::keyed_hash(&k_bulk_root, &(bulk_ticket || sender_nonce || responder_nonce))` -> `c2s` / `s2c` encrypted frames.

---

## 4. Capability Negotiation & Forward/Backward Compatibility

### 4.1 Capability Negotiation Rules
```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Capability {
    pub name: String,                           // e.g. "file.stream"
    pub min_ver: u16,                           // minimum supported feature version
    pub max_ver: u16,                           // maximum supported feature version
    #[serde(default)]
    pub params: BTreeMap<String, serde_json::Value>,
}
```
For every capability `name` advertised by both peers where `max(a.min_ver, b.min_ver) <= min(a.max_ver, b.max_ver)`, the negotiated capability version is `active_ver = min(a.max_ver, b.max_ver)`.

**Well-Known Capabilities**:
| Capability Name | Phase | `ver` | Parameters / Meaning |
|---|---|---|---|
| `core.ping` | 1 | `1` | Heartbeat ping/pong & RTT measurement |
| `device.info` | 1 | `1` | Live OS, display topology, battery, and permission metadata |
| `file.stream` | 1 | `1` | Zero-approval Bulk TCP streaming file/folder transfer + BLAKE3 |
| `clipboard.text` | 1 | `1` | UTF-8 clipboard read/write/sync |
| `clipboard.image` | 1 | `1` | PNG clipboard read/write/sync |
| `agent.config` | 1 | `1` | Remote `get_config` and hot-reload `patch_config` |
| `agent.exec` | 1 | `1` | Remote command execution (`exec_cmd`) when `security.agent_exec_enabled = true` |
| `agent.screenshot` | 1 | `1` | Remote display capture to PNG |
| `agent.inject` | 1 | `1` | Synthetic mouse/keyboard/text injection (`inject_input`) |
| `kvm.input` | 2 | `1` | Live cross-device KVM capture/injection + Fast-Path UDP |
| `kvm.telemetry` | 2 | `1` | `TelemetryAck` remote injection feedback for `tail_input_events` |

### 4.2 Extensible Control Envelope (`Role::Control`)
All messages on `Role::Control` (except fast binary KVM fallback frames when `flags & FLAG_KVM_BIN != 0`) are serialized with **`rmp_serde::to_vec_named`** (MessagePack maps, **never** positional tuples):

```rust
pub const FLAG_REQUEST: u32  = 1 << 0; // Expects response with reply_to = Some(msg_id)
pub const FLAG_ERROR: u32    = 1 << 1; // Payload is RpcError { code, message }
pub const FLAG_KVM_BIN: u32  = 1 << 2; // Payload is raw binary KvmFrame(s) (TCP fallback)

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub msg_type: String,
    pub msg_id: u64,
    #[serde(default)]
    pub reply_to: Option<u64>,
    #[serde(default)]
    pub flags: u32,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}
```

**Compatibility Guarantees**:
1. **Unknown `msg_type`**: If `flags & FLAG_REQUEST != 0`, receiver replies with `msg_type = "sys.unsupported"`, `flags = FLAG_ERROR`, `RpcError { code: "UNSUPPORTED_MSG", message }` and keeps the session open. If not a request, receiver logs at `debug` and ignores it.
2. **Struct Evolution**: Every payload struct uses named MessagePack fields and `#[serde(default)]` on optional/added fields. Adding fields in future versions never breaks older nodes; omitting unknown fields from older nodes never breaks newer nodes.
3. **Never Check `app_version`**: Code is strictly forbidden from branching on `app_version` strings; all conditional behavior checks `NegotiatedCaps`.

### 4.3 Control Message Catalog

| `msg_type` | Direction | Payload Summary |
|---|---|---|
| `sys.ping` / `sys.pong` | Req -> Resp | `{ sent_mono_us: u64 }` -> `{ echo_mono_us: u64 }` |
| `sys.caps_update` | Notify | `{ capabilities: Vec<Capability> }` (sent on hot-reload if e.g. `kvm.enabled` toggles) |
| `device.get_info` / `.info` | Req -> Resp / Push | `DeviceInfoSnapshot` (hostname, OS, displays, battery, permissions, local IPs) |
| `file.offer` / `file.accept` | Req -> Resp | Zero-approval batch manifest -> `{ transfer_id, bulk_ticket, accepted_files }` |
| `file.complete` / `file.cancel` | Notify | Final transfer status or cancellation |
| `clip.get` / `clip.set` / `clip.push` | Req -> Resp / Notify | `{ format: "text" \| "image_png", data: Vec<u8>, blake3_hash: [u8; 32] }` |
| `agent.get_config` / `agent.patch_config` | Req -> Resp | Remote config read & RFC 7396 live patch |
| `agent.exec` | Req -> Resp | `ExecRequest` -> `ExecResult` |
| `agent.screenshot` | Req -> Resp | `ScreenshotRequest` -> `{ width, height, scale_factor, png_bytes }` (or `bulk_ticket` if > 2 MiB) |
| `agent.inject` | Req -> Resp | `InputInjectRequest` -> `{ injected_count, elapsed_us }` |
| `agent.tail_telemetry` | Req -> Resp | Fetch recent/windowed `InputTelemetryRecord`s from a peer |

---

## 5. Zero-Approval Streaming File Transfer Protocol

```mermaid
sequenceDiagram
    participant S as Sender (Control + Bulk)
    participant R as Receiver (Control + Bulk)

    S->>R: Control: file.offer { transfer_id, files: [{idx, rel_path, size}], chunk_size: 262144 }
    Note over R: Sanitize rel_path, check free space,<br/>mint one-time bulk_ticket (ZERO user prompt)
    R->>S: Control: file.accept { transfer_id, bulk_ticket, dest_paths }
    S->>R: TCP :52690 (Role::Bulk): BulkAttach { session_id, bulk_ticket, proof }
    R->>S: Bulk: BulkAccept { ok: true }
    loop Streaming 256 KiB Chunks (Non-blocking to Control/KVM)
        S->>R: Bulk Binary Frame: [0x01 Chunk | file_idx:u32 | offset:u64 | bytes...]
        Note over R: Write to <name>.lanx.part + update blake3::Hasher
    end
    S->>R: Bulk Binary Frame: [0x02 FileEnd | file_idx:u32 | total_size:u64 | blake3_hash:[u8;32]]
    Note over R: Verify blake3_hash == computed,<br/>atomic rename .lanx.part -> final path
    R->>S: Bulk Binary Frame: [0x03 FileVerified | file_idx:u32 | ok:true]
    R->>S: Control: file.complete { transfer_id, total_bytes, elapsed_ms }
```

### Bulk Stream Inner Binary Records
Inside each encrypted `Role::Bulk` frame:
- `0x01` **`FileChunk`**: `tag(0x01: u8) || file_idx(u32 BE) || offset(u64 BE) || raw_data([u8])`
- `0x02` **`FileEnd`**: `tag(0x02: u8) || file_idx(u32 BE) || total_bytes(u64 BE) || blake3_digest([u8; 32])`
- `0x03` **`FileVerified`** (receiver -> sender): `tag(0x03: u8) || file_idx(u32 BE) || status(u8: 0=Ok, 1=HashMismatch, 2=IoError) || saved_path_utf8`

### Path & Filesystem Safety Rules
1. `rel_path` uses forward slashes `/` on wire. Receiver rejects any segment equal to `..`, `.`, empty, containing `\0`, Windows drive prefixes (`C:`), UNC roots, or reserved Windows device names (`CON`, `NUL`, `AUX`, `COM1`..`COM9`).
2. Files write exclusively under `config.transfer.download_dir` as `<filename>.<short_transfer_id>.lanx.part`.
3. On conflict when `conflict_policy = "rename"` (default), `photo.png` resolves atomically to `photo (1).png`, `photo (2).png`, etc.
4. Any hash mismatch or mid-stream abort deletes the `.lanx.part` file cleanly.

---

## 6. KVM Binary Event Format & Input Telemetry Tap

### 6.1 Fast-Path UDP Datagram (`PktKind = 0x10`)
```text
+------------+----------+-------+------------------+------------------+-------------------------+--------------+
| "LX01" (4B)| Kind=0x10| Flg=0 | RecvSlot (u32BE) | UdpSeq (u64 BE)  | Ciphertext (KvmFrame)   | Tag (16 B)   |
+------------+----------+-------+------------------+------------------+-------------------------+--------------+
```
- **AAD**: First `18 bytes` (`"LX01" || 0x10 || flags || recv_slot || udp_seq`).
- **Nonce**: `[0, 0, 0, 0] || udp_seq.to_be_bytes()`.
- **Anti-Replay**: Receiver maintains a 64-packet sliding window bitmap per session; duplicate or >64-behind packets are silently discarded.
- **Automatic Fallback**: After Control handshake, peers exchange `FastPathProbe` (`0x11`) / `FastPathProbeAck` (`0x12`) every `3s`. Until acknowledged (or if 3 consecutive probes time out), `MouseMoveRel` frames are sent via `Role::Control` (`flags = FLAG_KVM_BIN`) with pending relative deltas coalesced whenever the socket write is ready.

### 6.2 `KvmFrame` Binary Layout (Identical on UDP and TCP Fallback)
Every `KvmFrame` begins with a fixed **12-byte header**:
```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    OpCode     |   KvmFlags    |       PayloadLen (u16 BE)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        TraceId (u32 BE)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     SenderMonoUs (u32 BE)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Payload (PayloadLen bytes)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
- **`KvmFlags`**: `0x01 = WANT_TELEMETRY_ACK` (set automatically when `tail_input_events` is active!), `0x02 = SYNTHETIC_AGENT_INJECT`.
- **Forward Compatibility**: Unknown `OpCode` values are skipped cleanly using `PayloadLen`.

| `OpCode` | Name | Transport | Payload Fields (Big-Endian) |
|---|---|---|---|
| `0x01` | `MouseMoveRel` | Fast UDP (or Ctrl TCP) | `dx: i16`, `dy: i16`, `rem_x_q7: i8`, `rem_y_q7: i8` (`6 B`) |
| `0x02` | `MouseMoveAbs` | Control TCP | `norm_x: u16` (`0..=65535`), `norm_y: u16` (`0..=65535`), `display_idx: u8` (`5 B`) |
| `0x03` | `MouseButton` | Control TCP | `button: u8` (`1=Left, 2=Right, 3=Middle, 4=Back, 5=Forward`), `down: u8` (`0/1`), `mods: u16` (`4 B`) |
| `0x04` | `MouseScroll` | Control TCP | `dx_q4: i16` (1/16th px or notch), `dy_q4: i16`, `unit: u8` (`0=WheelNotch, 1=SmoothPixel`) (`5 B`) |
| `0x05` | `KeyEvent` | Control TCP | `hid_page: u16` (`0x0007` or `0x000C`), `hid_usage: u16`, `down: u8` (`0/1`), `mods: u16` (`7 B`) |
| `0x06` | `EnterScreen` | Control TCP | `edge: u8` (`0=L,1=R,2=T,3=B,4=Hotkey`), `pos_norm: u16`, `display_idx: u8`, `mods: u16` (`6 B`) |
| `0x07` | `LeaveScreen` | Control TCP | `edge: u8`, `pos_norm: u16` (`3 B` — target releases any held inputs) |
| `0x08` | `ResetAllInputs` | Control TCP | `reason: u8` (`0=PanicKey, 1=FocusSwitch, 2=ConfigReload, 3=Watchdog`) (`1 B`) |
| `0x09` | `TelemetryAck` | Fast UDP / Ctrl TCP | `orig_trace_id: u32`, `handle_delay_us: u32`, `cursor_x: i32`, `cursor_y: i32`, `clamped_edge: u8`, `ok: u8` (`18 B`) |

### 6.3 Input Telemetry Tap Format (`InputTelemetryRecord`)
Used by `tail_input_events` (MCP / REST / WebSocket) to compare local capture against curve/hotkey transformation and remote OS injection:

```json
{
  "seq": 1042,
  "trace_id": 89310,
  "timestamp_ms": 1732430857123,
  "source_device": "n-4a81c09e22f10011",
  "target_device": "n-9b20f41d883a7722",
  "synthetic": false,
  "kind": "mouse_move",
  "capture": {
    "dx_raw": 14,
    "dy_raw": -5,
    "dt_us": 1000,
    "speed_counts_per_ms": 14.866,
    "hid_page": null,
    "hid_usage": null,
    "mods_raw": 0
  },
  "transform": {
    "curve_mode": "power",
    "applied_gain": 1.38,
    "dx_out": 19,
    "dy_out": -7,
    "rem_x": 0.32,
    "rem_y": 0.10,
    "hid_usage_out": null,
    "mods_out": null,
    "matched_hotkey_rule": null
  },
  "remote_inject": {
    "ack_received": true,
    "rtt_est_us": 1420,
    "one_way_est_us": 710,
    "cursor_after": [1284, 612],
    "clamped_edge": null,
    "ok": true
  }
}
```
*(For `kind: "key"`, `capture` populates `hid_page`, `hid_usage`, `mods_raw`, `key_name`, and `transform` populates `hid_usage_out`, `mods_out`, `key_name_out`, and `matched_hotkey_rule`, e.g. `"win_ctrl_c_to_mac_cmd_c"`. If `kvm.telemetry_redact_text_keys = true`, plain alphanumeric non-chord keys report `hid_usage: 0, key_name: "<redacted>"`.)*

---

## 7. Live Hot-Reload Configuration Schema (`config.toml`)

Default file paths:
- Windows: `%APPDATA%\lanx\config.toml` (or `./lanx.toml` if present in working directory / `--config <path>`)
- macOS: `~/Library/Application Support/lanx/config.toml` (or `~/.config/lanx/config.toml` / `--config <path>`)
- Android: `/data/local/tmp/lanx.toml` (or `--config <path>`)

### 7.1 Annotated `config.toml` Schema

```toml
[node]
device_name = "win-workstation"
# Auto-created Ed25519 identity key file (determines stable NodeId)
identity_file = "identity.key"

[security]
# Shared secret across personal LAN devices (`lanx init` generates 256-bit key).
# Daemon startup hard-rejects empty values and this public placeholder.
cluster_key = "lanx_k1_CHANGE_ME_GENERATED_BY_LANX_INIT"
# Allow AI Agent Gateway / peers in same cluster to call exec_cmd (default false; opt-in locally)
agent_exec_enabled = false
# Require X-Lanx-Token from api.token for non-browser 127.0.0.1 callers (default false for zero-ceremony local MCP)
local_api_require_token = false

[network]
listen_port = 52690
local_api_addr = "127.0.0.1:52691"
# Explicit static IP:port fallback targets (probed even if broadcast/multicast is filtered)
static_peers = []
# Optional interface name / CIDR overrides
allow_interfaces = []
deny_interfaces = []
# Set true to also allow Tailscale/WireGuard 100.64.0.0/10 interfaces
allow_overlay_subnets = false

[transfer]
download_dir = "~/Downloads/Lanx"
# "rename" -> file (1).ext | "overwrite" -> replace | "reject" -> fail offer
conflict_policy = "rename"
chunk_size_bytes = 262144
max_concurrent_transfers = 4

[clipboard]
auto_sync = true
sync_images = true
max_bytes = 33554432 # 32 MiB

[kvm]
enabled = true
# Evaluated directly inside real-time OS hook thread (<10us); always reclaims local control
panic_hotkey = "Ctrl+Alt+Shift+Escape"
edge_dwell_ms = 35
corner_deadzone_px = 32
udp_fastpath = true
telemetry_redact_text_keys = true

# 2D Virtual Screen Layout (or shorthand neighbor links)
[[kvm.topology.screens]]
device = "self"
display_index = 0
x = 0
y = 0
width = 2560
height = 1440

# Default mouse curve & scroll profile
[kvm.sensitivity_default]
mode = "power"           # "linear" | "power" | "sigmoid"
base_gain = 1.0          # linear multiplier
accel_factor = 0.08      # curve slope (used by power/sigmoid)
accel_exponent = 1.2     # exponent p (used by power)
speed_threshold = 1.5    # counts/ms before acceleration kicks in
max_multiplier = 3.0     # cap on total gain
scroll_gain_x = 1.0
scroll_gain_y = 1.0
invert_scroll_y = false

# Per-target overrides keyed by device_name, NodeId, or platform ("macos", "android")
[kvm.per_target_overrides."macos"]
mode = "power"
base_gain = 0.95
accel_factor = 0.12
invert_scroll_y = true
hotkey_profile = "win_to_mac"

[kvm.per_target_overrides."android"]
mode = "linear"
base_gain = 0.75
hotkey_profile = "desktop_to_android"

# Built-in profiles ("win_to_mac", "mac_to_win", "desktop_to_android") can be extended with custom rules:
[[kvm.custom_hotkey_rules]]
id = "quick_android_back"
target = "android"
from = "Alt+Left"
to = "Consumer:AC_Back"
```

### 7.2 Live Hot-Reload & `patch_config` Semantics
`patch_config` accepts an **RFC 7396 JSON Merge Patch** document (`serde_json::Value` object):
1. Current `LanxConfig` is serialized to JSON, merged with `patch`, and deserialized + validated (`validate(&candidate)`).
2. Validation rejects invalid chords, `base_gain <= 0.0` or `> 20.0`, invalid CIDRs, or non-loopback `local_api_addr` (unless explicitly unlocked). If invalid, returns `400 Bad Request` with field errors and leaves running state untouched.
3. On success, `config_store` writes `config.toml.tmp` -> `fsync` -> atomic rename to `config.toml` (suppressing self-triggered `notify` bounce via content digest), increments `generation: u64`, and broadcasts `Arc<LanxConfig>` to all subscribers:
   - **Instant (<5 ms, zero connection or KVM drop)**: `kvm.sensitivity_default`, `kvm.per_target_overrides`, `kvm.custom_hotkey_rules`, `kvm.topology`, `kvm.edge_dwell_ms`, `kvm.corner_deadzone_px`, `kvm.panic_hotkey`, `transfer.*`, `clipboard.*`, `network.static_peers`, `network.allow_interfaces`, `network.deny_interfaces`, `security.agent_exec_enabled`.
   - **Graceful Re-key / Rebind**: Changing `security.cluster_key` re-stretches `cluster_psk` in a `spawn_blocking` task, rotates discovery `beacon_key`, and reconnects active peer sessions seamlessly.

---

## 8. Agent Multi-Device Debugging Gateway (`127.0.0.1:52691`)

### 8.1 Universal `device` Selector Resolution
Every multi-device tool/endpoint accepts an optional `device: String` (default `"self"`):
1. `"self"` or `"local"` or empty -> executes on the local daemon.
2. Exact `NodeId` match (e.g. `"n-4a81c09e22f10011"`).
3. Case-insensitive exact `device_name` match (e.g. `"macbook-pro"`).
4. Platform alias (`"windows"`, `"macos"`, `"android"`): resolves if **exactly one** connected node (including `self`) has that `platform`; if multiple match, returns structured error `AMBIGUOUS_DEVICE` listing matching `node_id`s and `device_name`s.

### 8.2 MCP Server Specification
- **Streamable HTTP Endpoint**: `POST http://127.0.0.1:52691/mcp` (and `GET /mcp` SSE notifications per MCP `2025-03-26`).
- **Stdio Command**: `lanx mcp` (reads newline-delimited JSON-RPC 2.0 from `stdin`, forwards via local `hyper` HTTP client to `http://127.0.0.1:52691/mcp`, writes responses to `stdout`).
- **Protocol Capabilities**: `tools: { listChanged: true }`.

#### Exact MCP Tool Definitions (9 Tools)

##### 1. `list_devices`
Lists the local node and all discovered/connected LAN peers with live RTT, negotiated capabilities, screen geometry, and active KVM focus.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "include_disconnected_cached": { "type": "boolean", "default": false }
    }
  }
  ```
- **Output (`structuredContent`)**:
  `{ "self_node_id": "n-...", "kvm_active_target": "self", "devices": [ { "node_id", "device_name", "platform", "os_version", "app_version", "is_self", "status": "connected", "addrs": ["192.168.1.24:52690"], "rtt_us": 820, "udp_fastpath_active": true, "capabilities": ["file.stream", ...], "displays": [{"index": 0, "width": 2560, "height": 1440, "scale_factor": 2.0}], "permissions": {"accessibility": true, "screen_recording": true} } ] }`

##### 2. `get_config`
Fetches the live effective configuration and `generation` counter from `self` or any LAN peer.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "device": { "type": "string", "default": "self", "description": "Target device ('self', node_id, device_name, or unique platform)" },
      "section": { "type": "string", "description": "Optional top-level section filter (e.g. 'kvm', 'network', 'transfer')" },
      "redact_secrets": { "type": "boolean", "default": true }
    }
  }
  ```
- **Output**: `{ "device": "n-...", "generation": 7, "config": { ... } }`

##### 3. `patch_config`
Applies an RFC 7396 JSON Merge Patch to `self` or any LAN peer with atomic validation and instant live hot-reload.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["patch"],
    "properties": {
      "device": { "type": "string", "default": "self" },
      "patch": { "type": "object", "description": "RFC 7396 JSON Merge Patch applied onto LanxConfig" },
      "dry_run": { "type": "boolean", "default": false }
    }
  }
  ```
- **Output**: `{ "device": "n-...", "applied": true, "generation": 8, "changed_paths": ["kvm.per_target_overrides.macos.base_gain"], "rekey_triggered": false, "effective_config": { ... } }`

##### 4. `tail_input_events`
Reads and/or awaits paired capture + curve/hotkey transform + remote injection telemetry events for tuning mouse sensitivity and hotkeys.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "source_device": { "type": "string", "default": "self", "description": "Capturing KVM host device" },
      "target_device": { "type": "string", "description": "Optional filter by KVM target device" },
      "wait_ms": { "type": "integer", "default": 1500, "minimum": 0, "maximum": 15000, "description": "Time window to actively enable remote TelemetryAck and collect live events" },
      "since_seq": { "type": "integer", "description": "Return events strictly after this telemetry seq" },
      "max_events": { "type": "integer", "default": 100, "maximum": 1000 },
      "kinds": { "type": "array", "items": { "type": "string", "enum": ["mouse_move", "mouse_button", "mouse_scroll", "key", "screen_switch", "panic"] } }
    }
  }
  ```
- **Output**:
  `{ "next_seq": 1142, "events": [ /* InputTelemetryRecord */ ], "summary": { "event_count": 85, "mean_applied_gain": 1.34, "max_applied_gain": 2.15, "p50_one_way_us": 690, "p95_one_way_us": 1350, "ack_loss_rate": 0.0, "matched_hotkey_rules": {"win_ctrl_c_to_mac_cmd_c": 2} } }`

##### 5. `send_file`
Streams a file or directory from `source_device` to `target_device` with zero approval popups and BLAKE3 verification.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["target_device", "source_path"],
    "properties": {
      "source_device": { "type": "string", "default": "self" },
      "target_device": { "type": "string" },
      "source_path": { "type": "string", "description": "Absolute file or directory path on source_device" },
      "dest_subpath": { "type": "string", "description": "Optional relative path inside target's download_dir" },
      "wait_for_completion": { "type": "boolean", "default": true }
    }
  }
  ```
- **Output**: `{ "transfer_id": "tx-...", "status": "completed", "files_count": 1, "total_bytes": 10485760, "elapsed_ms": 94, "throughput_mbps": 111.55, "saved_paths": ["/Users/me/Downloads/Lanx/archive.zip"], "blake3": ["..."] }`

##### 6. `clipboard`
Reads or writes text or PNG image clipboard contents on any LAN device.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["action"],
    "properties": {
      "device": { "type": "string", "default": "self" },
      "action": { "type": "string", "enum": ["get", "set"] },
      "format": { "type": "string", "enum": ["text", "image_png_base64"], "default": "text" },
      "content": { "type": "string", "description": "UTF-8 text or base64 PNG when action == 'set'" }
    }
  }
  ```
- **Output**: `{ "device": "n-...", "format": "text", "content": "...", "byte_len": 42, "blake3": "..." }`

##### 7. `screenshot`
Captures a PNG screenshot from any LAN device (`Windows`, `macOS`, or `Android`), returning both an MCP `image/png` content block and exact coordinate-space metadata.
- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "device": { "type": "string", "default": "self" },
      "display_index": { "type": "integer", "default": 0 },
      "max_width": { "type": "integer", "default": 1920, "description": "Optional downscale max width (0 = native resolution)" },
      "save_to_local_path": { "type": "string", "description": "Optional local path to also write PNG bytes" }
    }
  }
  ```
- **Output**: MCP `content` array containing `[ { "type": "image", "mimeType": "image/png", "data": "<base64>" }, { "type": "text", "text": "{\"device\":\"n-...\",\"native_width\":2560,\"native_height\":1440,\"logical_width\":1280,\"logical_height\":720,\"scale_factor\":2.0,\"image_width\":1920,\"image_height\":1080}" } ]`.

##### 8. `exec_cmd`
Executes a shell command or process on `self` or any LAN peer (requires `security.agent_exec_enabled = true` on the target node).
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["cmd"],
    "properties": {
      "device": { "type": "string", "default": "self" },
      "cmd": { "type": "string", "description": "Command string (run via shell=true) or executable path" },
      "args": { "type": "array", "items": { "type": "string" }, "description": "If provided, executes cmd directly with args without shell interpolation" },
      "cwd": { "type": "string" },
      "env": { "type": "object", "additionalProperties": { "type": "string" } },
      "timeout_ms": { "type": "integer", "default": 30000, "maximum": 300000 }
    }
  }
  ```
- **Output**: `{ "device": "n-...", "exit_code": 0, "timed_out": false, "duration_ms": 18, "stdout": "...", "stderr": "", "truncated": false }`

##### 9. `inject_input`
Injects a sequence of mouse/keyboard/text actions either **directly into `device`'s OS input subsystem** (`route_via_kvm = false`, for UI automation) or **into `device`'s KVM capture pipeline** (`route_via_kvm = true`, allowing an AI agent to synthetically test mouse curves, edge transitions, and hotkey remapping via `tail_input_events` without physical human mouse movement!).
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["steps"],
    "properties": {
      "device": { "type": "string", "default": "self" },
      "route_via_kvm": { "type": "boolean", "default": false, "description": "If true, feeds raw events into KVM router/curve/remapper instead of local OS injection" },
      "steps": {
        "type": "array",
        "items": {
          "type": "object",
          "required": ["op"],
          "properties": {
            "op": { "type": "string", "enum": ["move_rel", "move_abs", "click", "button", "scroll", "key_chord", "key_tap", "text", "wait_ms"] },
            "dx": { "type": "integer" },
            "dy": { "type": "integer" },
            "x": { "type": "integer", "description": "Logical display pixel X (or 0..65535 if normalized=true)" },
            "y": { "type": "integer", "description": "Logical display pixel Y (or 0..65535 if normalized=true)" },
            "normalized": { "type": "boolean", "default": false },
            "button": { "type": "string", "enum": ["left", "right", "middle", "back", "forward"], "default": "left" },
            "down": { "type": "boolean" },
            "chord": { "type": "string", "description": "e.g. 'Ctrl+C', 'Cmd+Shift+4', 'Enter'" },
            "text": { "type": "string" },
            "ms": { "type": "integer" }
          }
        }
      }
    }
  }
  ```
- **Output**: `{ "device": "n-...", "steps_executed": 4, "trace_ids": [89311, 89312, 89313, 89314], "elapsed_us": 4200 }`

---

### 8.3 Local REST & WebSocket API (`127.0.0.1:52691`)

| Method & Path | Maps To / Purpose |
|---|---|
| `GET /` & `GET /assets/*` | Serves embedded `lanx-ui` Web UI (`index.html` injects per-boot CSRF token meta tag) |
| `GET /api/v1/health` | `{ status: "ok", node_id, app_version, uptime_ms }` |
| `GET /api/v1/devices` | `list_devices` |
| `GET /api/v1/config?device=self` | `get_config` |
| `PATCH /api/v1/config?device=self` | `patch_config` (body = RFC 7396 JSON Merge Patch) |
| `POST /api/v1/transfers` | `send_file` (JSON `{ source_device, target_device, source_path }`) |
| `POST /api/v1/transfers/upload?target=...` | Streaming `multipart/form-data` browser drag-and-drop file upload directly into Bulk transfer |
| `GET /api/v1/transfers` | Active & recent file transfer history + progress |
| `GET /api/v1/clipboard?device=self` | `clipboard(action="get")` |
| `PUT /api/v1/clipboard?device=self` | `clipboard(action="set")` |
| `GET /api/v1/screenshot?device=self&display=0&max_width=1920` | Returns `image/png` directly (with `X-Lanx-Native-Size` headers) or JSON when `Accept: application/json` |
| `POST /api/v1/exec` | `exec_cmd` |
| `POST /api/v1/input/inject` | `inject_input` |
| `POST /api/v1/kvm/focus` | `{ target_device: "self" \| "<peer>" }` — programmatic KVM target switch / panic reset |
| `GET /api/v1/telemetry/input` | `tail_input_events` (query params: `wait_ms`, `since_seq`, `max_events`, `target_device`) |
| `GET /api/v1/ws` | WebSocket live event stream (`peer.updated`, `config.updated`, `transfer.progress`, `clipboard.updated`, `kvm.focus_changed`, `telemetry.input` when subscribed via `{ "subscribe": ["telemetry.input"] }`) |
| `POST /mcp` & `GET /mcp` | MCP `2025-03-26` Streamable HTTP JSON-RPC endpoint |
