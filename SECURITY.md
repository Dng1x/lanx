# Security Model & Policy

## 1. Intended Threat Model & Trust Boundaries

`LANX` is designed as a **single-user personal LAN device mesh** for trusted devices owned and operated by the same person.

### Strictly Supported Network Environments
- **Trusted private LANs** (for example, your home Wi-Fi or local Ethernet).
- **Private authenticated overlay networks** (for example, Tailscale or WireGuard, when explicitly opted in via `network.allow_overlay_subnets = true` or `network.allow_interfaces`).

### Unsupported / Dangerous Deployments (Do Not Do This)
- **Never expose port `52690` (LANX Mesh) or port `52691` (Local Agent/Web Gateway) to the public Internet** via router port-forwarding, DMZ, or public reverse proxies.
- **Do not operate on untrusted public networks** (cafes, hotels, airports, open campus Wi-Fi), especially with Android Wireless Debugging (ADB) enabled.
- **Do not share a `cluster_key` with other people** or deploy `LANX` on multi-user / shared workstations.

### Single-User Full-Trust Cluster Assumption
All devices sharing the same `security.cluster_key` are treated as **mutually trusted personal devices**. Any authenticated peer in the cluster may (subject to per-peer policy flags):
- Inject keyboard and mouse input (KVM / synthetic input);
- Read, write, move, and delete files within configured `[vfs.roots]` directories;
- Capture/stream system audio and mute remote speakers;
- Synchronize clipboard text and images, capture screenshots, and send files;
- Execute shell commands **only if** `security.agent_exec_enabled = true` is explicitly enabled locally in the target device's `config.toml`.

---

## 2. Built-in Security Guardrails

### Transport & Authentication (`lanx-net`)
- **Mandatory unique cluster secret**: `lanx up` / `lanx-tray` and `NetManager` reject an empty key or the public placeholder (`lanx_k1_CHANGE_ME_GENERATED_BY_LANX_INIT`). Run `lanx init` to generate a 256-bit random key (`lanx_k1_<43-char-base64url>`).
- **Argon2id key stretching**: `cluster_key` is stretched at startup via `Argon2id` into a 32-byte `cluster_psk`.
- **Encrypted discovery**: UDP discovery beacons (`:52690`) are AEAD-encrypted with `XChaCha20-Poly1305` under a `cluster_psk`-derived key so wrong-cluster nodes are silently ignored.
- **Forward-secret peer sessions**: Every peer connection performs a mutual ephemeral `X25519` + `cluster_psk` + persistent `Ed25519` `NodeId` handshake deriving directional `ChaCha20-Poly1305` keys for Control TCP, Fast-Path UDP (with anti-replay window), and ticketed Bulk TCP streams.

### Local Agent & Web Gateway (`127.0.0.1:52691`, `lanx-api`)
- **Loopback-only by default**: Refuses to bind to non-loopback addresses unless `security.allow_non_loopback_api = true` is explicitly configured.
- **DNS-rebinding & CSRF protection**: Enforces `Host` allowlisting (`127.0.0.1` / `localhost`) and `Origin` validation (`403 Forbidden` on cross-origin browser requests; no permissive CORS headers). Mutating Web UI requests and WebSocket upgrades require a per-boot `X-Lanx-Session` token.
- **Optional bearer token**: Set `security.local_api_require_token = true` (or pass `--token` / `LANX_API_TOKEN`) to require `X-Lanx-Token` even for local non-browser CLI/MCP clients.

### Safe Defaults
- `security.agent_exec_enabled` defaults to **`false`** (opt-in only). Moreover, remote `AGENT_PATCH_CONFIG` RPCs are explicitly forbidden from setting `security.agent_exec_enabled = true` on a peer — it can only be enabled locally in the target machine's `config.toml`.
- `kvm.telemetry_redact_text_keys` defaults to **`true`** so input telemetry does not record typed characters or passwords unless explicitly disabled.

---

## 3. Platform Privilege Disclosures

- **Windows (`uiAccess="true"`, optional)**:
  - The standard workspace binary runs at normal `Medium` integrity without elevation.
  - The optional [`scripts/install-windows-uiaccess.ps1`](scripts/install-windows-uiaccess.ps1) workflow installs a locally self-signed `asInvoker` + `uiAccess="true"` binary into `C:\Program Files\LANX\` so KVM capture works over elevated fullscreen apps/games without granting Administrator privileges or breaking WinFsp Explorer drive visibility.
  - Because this adds a machine-local self-signed certificate (`CN=LANX Local UIAccess`, private key marked `NonExportable` in `LocalMachine\My` only, public DER cert in `Root`/`TrustedPublisher`), **use it only on personal single-user Windows machines**. Remove it completely (including the private key) at any time via [`scripts/uninstall-windows-uiaccess.ps1`](scripts/uninstall-windows-uiaccess.ps1).
- **macOS**:
  - Requires **Accessibility** permission for KVM input capture/injection (`CGEventTap` / `CGEventPost`), **Screen Recording** for screenshots, and **System Audio Recording Only** (macOS 14.2+) for CoreAudio Process Tap audio capture.
- **Android (Zero-APK, `uid=2000 shell`)**:
  - Launched via Wireless ADB or Shizuku (`uid=2000`). Once `/data/local/tmp/lanx` is running, you can disable Wireless Debugging; the daemon stays connected over encrypted LAN transport until reboot.

---

## 4. Handling Secrets & Diagnostic Data

Never commit or share in public issues:
- `config.toml` / `lanx.toml` containing your real `cluster_key`
- `identity.key`, `identity.tmp`, `api.token`, `known_peers.json`, `vfs-cache-*.msgpack`
- Unredacted daemon logs (`logs/lanx.log`), clipboard dumps, or raw screenshots

If you suspect your `cluster_key` was exposed, generate a fresh key with `lanx init` (or update `security.cluster_key` across all your devices) and restart the daemons.

---

## 5. Reporting a Vulnerability

If you discover a security vulnerability in `LANX`, please report it privately via GitHub Security Advisories (or contact the repository maintainer privately) rather than opening a public issue with exploit details. Include reproduction steps and affected crate/platform information.
