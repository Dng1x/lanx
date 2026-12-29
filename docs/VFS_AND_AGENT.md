# Cross-Device VFS, `/.lanx/` Agent Perception & Windows WinFsp Drives

`LANX` exposes directories on macOS and Android peers on-demand over the encrypted mesh — accessible simultaneously via **native Windows drive letters (`WinFsp`)**, **REST (`/api/v1/fs/*`)**, and **18 MCP tools** for AI Agents — without duplicating files through folder sync.

---

## 1. Cross-Platform Remote VFS Architecture

### Protocol & Configuration
- **Capability** ([`crates/lanx-proto/src/caps.rs`](../crates/lanx-proto/src/caps.rs)): `cap::VFS_ACCESS = "vfs.access"`.
- **Wire Messages** ([`crates/lanx-proto/src/wire.rs`](../crates/lanx-proto/src/wire.rs), [`crates/lanx-proto/src/rpc.rs`](../crates/lanx-proto/src/rpc.rs)): `VFS_STAT`, `VFS_LIST`, `VFS_READ`, `VFS_WRITE`, `VFS_TRUNCATE`, `VFS_MKDIR`, `VFS_RENAME`, `VFS_DELETE`, `VFS_SEARCH`, `VFS_RECENT`, `VFS_DISK_USAGE` using binary `serde_bytes` over MessagePack.
- **Config** ([`crates/lanx-proto/src/config.rs`](../crates/lanx-proto/src/config.rs)): `[vfs]` (`enabled`, `soft_delete`, `trash_dir_name`, `metadata_cache_ttl_ms`, `offline_attr_threshold_bytes`, `max_read_chunk_bytes`, `[vfs.roots]`) and `[[vfs.mounts]]` (`device`, `drive`, `label`, `enabled`).

### Organize-Mode VFS Server ([`crates/lanx-core/src/vfs.rs`](../crates/lanx-core/src/vfs.rs))
- Strict POSIX path normalization and symlink escape protection confined to configured or default platform roots (for example `Desktop`, `Documents`, `Downloads` on desktop; `DCIM`, `Documents`, `Download`, `Pictures`, `Recordings` on Android).
- Top-level roots and `/` cannot be deleted or renamed.
- **Zero-traffic same-device organize**: `vfs.rename` performs native local `fs::rename` (with local copy+remove fallback across mount boundaries), moving/organizing files on a remote drive with **0 bytes** transferred over the LAN.
- **Soft-delete safety net**: When `vfs.soft_delete = true` and `!permanent`, `vfs.delete` moves targets into `<root>/.lanx_trash/<unix_ms>_<name>` instead of permanently unlinking them.
- **Real disk usage**: Uses `libc::statvfs` on Unix (macOS + Android musl) and `GetDiskFreeSpaceExW` on Windows.

---

## 2. Virtual `/.lanx/` Agent Perception Layer & Offline Resilience

Implemented in [`crates/lanx-core/src/engine/vfs.rs`](../crates/lanx-core/src/engine/vfs.rs), every peer automatically exposes a virtual `/.lanx/` folder visible to Windows Explorer, CLI tools, and file-reading AI Agents:

| Virtual Path | Purpose |
| :--- | :--- |
| `/.lanx/status.json` | Online/offline state, LAN address, RTT, display layout/orientation, battery, disk usage, exposed roots |
| `/.lanx/recent.json` | Most recently modified/created files across exposed roots |
| `/.lanx/tree.txt` | Compact 2–3 level directory summary (capped at 400 entries) for single-read Agent context |
| `/.lanx/clipboard.txt` | Live or cached remote clipboard text |
| `/.lanx/outbox/` | Local staging queue (`<config_dir>/outbox/<device>/`); files dropped while a peer is offline deliver automatically via `send_file` on `MeshEvent::PeerConnected` |

- **Persisted Offline Snapshot Cache**: Remote metadata (`stat`, `list`, `recent`, `disk_usage`) persists to `<config_dir>/vfs-cache-<local_node_id>.msgpack`. If a peer sleeps or disconnects, Explorer and Agents receive read-only cached snapshots in `<1 ms` (`cached_offline: true`) instead of hanging.
- **Cross-Device Streaming Transfer (`vfs_transfer`)**: Chunked streaming read/write with `BLAKE3` verification across any device pair.

---

## 3. Pure-Rust Windows WinFsp Mounting (`#[cfg(windows)]`)

Implemented without `winfsp-sys`, LLVM/`libclang`, or extra crates:
- [`crates/lanx-core/src/winfsp/abi.rs`](../crates/lanx-core/src/winfsp/abi.rs): Dynamic `LoadLibraryW` + `GetProcAddress` against installed `winfsp-x64.dll` (resolved via Registry `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir` with standard Program Files fallback).
- [`crates/lanx-core/src/winfsp/fs.rs`](../crates/lanx-core/src/winfsp/fs.rs): Full `FspFileSystemInterface` callbacks bridged safely (`catch_unwind` + Tokio `Handle::block_on`) to `EngineControl`.
- [`crates/lanx-core/src/winfsp/mod.rs`](../crates/lanx-core/src/winfsp/mod.rs) & [`crates/lanx-core/src/mounts.rs`](../crates/lanx-core/src/mounts.rs): Incremental hot-reconciler wired to `ConfigStore` reloads and `POST /api/v1/manage/mounts/apply` — unchanged mounts stay active while disabled/swapped drives unmount cleanly first.

### Critical WinFsp ABI & Explorer Invariants
1. **Compile-time ABI struct assertions (`abi.rs`)**: `FspFsctlFileInfo` (`72` B), `FspFsctlDirInfo` (`616` B, `file_name_buf` at `@104`), `FspFsctlOpenFileInfo` (`88` B), `FspFsctlVolumeInfo` (`88` B), `FspFsctlVolumeParams` (`504` B), `FspFileSystemInterface` (`264` B, 33 slots), and `FSP_FILE_SYSTEM.UserContext` at offset `8` on x64. Keep `UmFileContextIsFullContext` (`0x0002_0000`) and `UmFileContextIsUserContext2` (`0x0001_0000`) unset (`0`) so callbacks receive direct `*mut c_void` handles.
2. **Explorer thumbnail-storm mitigation**: Remote non-virtual files `>= vfs.offline_attr_threshold_bytes` (default `2 MiB`) report `FILE_ATTRIBUTE_OFFLINE` (`0x1000`), preventing Windows Explorer from pre-reading huge remote videos/photos for thumbnails while keeping normal reads, opens, moves, and copies intact.
3. **Metadata noise fast-fail**: Probes for `desktop.ini`, `Thumbs.db`, `autorun.inf`, and `folder.jpg` fail immediately with `STATUS_OBJECT_NAME_NOT_FOUND` without incurring network RPCs.

---

## 4. AI Agent Gateway: 18 MCP Tools & REST Endpoints

Served locally at `http://127.0.0.1:52691` (Streamable HTTP `/mcp` + stdio proxy `lanx mcp`):
- **Core & Control (9 tools)**: `list_devices`, `get_device_info`, `screenshot`, `get_clipboard`, `set_clipboard`, `send_file`, `exec_cmd` (requires `security.agent_exec_enabled = true` locally), `inject_input`, `get_config` / `patch_config` / telemetry.
- **Cross-Device VFS (9 tools)**: `fs_list`, `fs_stat`, `fs_search`, `fs_recent`, `fs_read_text`, `fs_mkdir`, `fs_move`, `fs_delete`, `fs_transfer`.
- **REST Endpoints** ([`crates/lanx-api/src/rest.rs`](../crates/lanx-api/src/rest.rs)): `/api/v1/fs/{stat,list,read,write,mkdir,rename,delete,search,recent,disk_usage,transfer}` and `/api/v1/manage/mounts/{apply,open}`.
