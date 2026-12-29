//! Zero-approval streaming `FileTransferManager` over isolated `MeshTransport` Bulk streams:
//! single-file & recursive directory walk, strict relative-path traversal/reserved-name
//! sanitization, `.lanx.part` atomic staging, conflict resolution (`rename`/`overwrite`/`reject`),
//! and streaming `BLAKE3` verification.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;
use walkdir::WalkDir;

use lanx_proto::rpc::{
    FileAcceptResponse, FileCompleteNotice, FileManifestEntry, FileOfferRequest, GatewayEvent,
    SendFileResponse, TransferDirection, TransferProgress, TransferStatus,
};
use lanx_proto::wire::{error_code, msg_type, BulkRecord, BulkVerifyStatus, Envelope};
use lanx_proto::{ConflictPolicy, LanxError, MeshTransport, NodeId, TransferId};

use crate::config_store::ConfigStore;

const MAX_TRANSFER_HISTORY: usize = 200;
const BULK_TICKET_TIMEOUT: Duration = Duration::from_secs(30);

/// Reserved Windows device names that must never be accepted as path components.
const RESERVED_WIN_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Strictly sanitizes a wire `rel_path` per `PROTOCOL.md §5`.
///
/// Rejects empty paths, null bytes, absolute/UNC roots, Windows drive prefixes (`C:`),
/// `.` / `..` traversal segments, control characters, and reserved Windows device names.
pub fn sanitize_rel_path(rel_path: &str) -> Result<PathBuf, LanxError> {
    if rel_path.is_empty() {
        return Err(LanxError::rpc(
            error_code::INVALID_PATH,
            "relative path must not be empty",
        ));
    }
    if rel_path.contains('\0') {
        return Err(LanxError::rpc(
            error_code::INVALID_PATH,
            "relative path contains null byte",
        ));
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(LanxError::rpc(
            error_code::INVALID_PATH,
            format!("absolute or UNC path rejected: '{rel_path}'"),
        ));
    }

    let mut clean = PathBuf::new();
    let mut seg_count = 0usize;

    for raw_seg in rel_path.split(['/', '\\']) {
        if raw_seg.is_empty() {
            return Err(LanxError::rpc(
                error_code::INVALID_PATH,
                format!("empty path segment rejected: '{rel_path}'"),
            ));
        }
        if raw_seg == "." || raw_seg == ".." {
            return Err(LanxError::rpc(
                error_code::INVALID_PATH,
                format!("path traversal segment '{raw_seg}' rejected"),
            ));
        }
        if raw_seg.contains(':') {
            return Err(LanxError::rpc(
                error_code::INVALID_PATH,
                format!("drive prefix or colon in segment '{raw_seg}' rejected"),
            ));
        }
        if raw_seg.chars().any(|c| (c as u32) < 0x20) {
            return Err(LanxError::rpc(
                error_code::INVALID_PATH,
                format!("control character in segment '{raw_seg}' rejected"),
            ));
        }
        // Check reserved Windows device names (e.g. "CON", "con.txt", "NUL ").
        let base_stem = raw_seg
            .split('.')
            .next()
            .unwrap_or(raw_seg)
            .trim_end_matches([' ', '.']);
        if RESERVED_WIN_NAMES
            .iter()
            .any(|&r| r.eq_ignore_ascii_case(base_stem))
        {
            return Err(LanxError::rpc(
                error_code::INVALID_PATH,
                format!("reserved device name '{raw_seg}' rejected"),
            ));
        }

        clean.push(raw_seg);
        seg_count += 1;
    }

    if seg_count == 0 {
        return Err(LanxError::rpc(
            error_code::INVALID_PATH,
            "relative path produced no segments",
        ));
    }

    Ok(clean)
}

/// Expands a leading `~/` or `~\` against the user's home directory.
pub fn expand_download_dir(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Resolves the final destination path according to `ConflictPolicy`.
///
/// For `ConflictPolicy::Rename`, `a.txt` resolves to `a (1).txt`, `a (2).txt`, etc.
pub fn resolve_conflict_path(dest: &Path, policy: ConflictPolicy) -> Result<PathBuf, LanxError> {
    if !dest.exists() {
        return Ok(dest.to_path_buf());
    }

    match policy {
        ConflictPolicy::Overwrite => Ok(dest.to_path_buf()),
        ConflictPolicy::Reject => Err(LanxError::rpc(
            error_code::INVALID_PATH,
            format!("destination already exists: {}", dest.display()),
        )),
        ConflictPolicy::Rename => {
            let parent = dest.parent().unwrap_or_else(|| Path::new("."));
            let stem = dest
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("file");
            let ext = dest.extension().and_then(|s| s.to_str());

            for idx in 1u64..100_000 {
                let candidate_name = match ext {
                    Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
                    _ => format!("{stem} ({idx})"),
                };
                let candidate = parent.join(candidate_name);
                if !candidate.exists() {
                    return Ok(candidate);
                }
            }

            Err(LanxError::rpc(
                error_code::TRANSFER_FAILED,
                format!("could not allocate unique filename for {}", dest.display()),
            ))
        }
    }
}

/// Computes the `.lanx.part` staging file path in the same directory as `dest`.
fn staging_part_path(dest: &Path, transfer_id: TransferId) -> PathBuf {
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let part_name = format!("{file_name}.{}.lanx.part", transfer_id.short_id());
    dest.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(part_name)
}

fn calc_throughput_mbps(bytes: u64, elapsed_ms: u64) -> f64 {
    if bytes == 0 {
        return 0.0;
    }
    let secs = (elapsed_ms.max(1) as f64) / 1000.0;
    (bytes as f64) / (1024.0 * 1024.0) / secs
}

/// Manages zero-approval inbound & outbound file transfers over `MeshTransport` Bulk streams.
pub struct FileTransferManager {
    config_store: Arc<ConfigStore>,
    mesh: Arc<dyn MeshTransport>,
    events_tx: broadcast::Sender<GatewayEvent>,
    history: RwLock<VecDeque<TransferProgress>>,
}

impl FileTransferManager {
    pub fn new(
        config_store: Arc<ConfigStore>,
        mesh: Arc<dyn MeshTransport>,
        events_tx: broadcast::Sender<GatewayEvent>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config_store,
            mesh,
            events_tx,
            history: RwLock::new(VecDeque::with_capacity(64)),
        })
    }

    pub fn list_transfers(&self) -> Vec<TransferProgress> {
        self.history
            .read()
            .expect("transfer history lock")
            .iter()
            .cloned()
            .collect()
    }

    pub fn upsert_progress(&self, progress: TransferProgress) {
        {
            let mut guard = self.history.write().expect("transfer history lock");
            if let Some(existing) = guard
                .iter_mut()
                .find(|p| p.transfer_id == progress.transfer_id)
            {
                *existing = progress.clone();
            } else {
                if guard.len() >= MAX_TRANSFER_HISTORY {
                    guard.pop_front();
                }
                guard.push_back(progress.clone());
            }
        }
        let _ = self
            .events_tx
            .send(GatewayEvent::TransferProgress(progress));
    }

    /// Handles an incoming `file.offer` Control RPC with zero user approval popups.
    pub async fn handle_file_offer(
        self: &Arc<Self>,
        from: NodeId,
        offer: FileOfferRequest,
    ) -> Result<FileAcceptResponse, LanxError> {
        if offer.files.is_empty() {
            return Err(LanxError::invalid_request("file.offer contains no files"));
        }

        let (cfg, _) = self.config_store.snapshot();
        let base_dir = expand_download_dir(&cfg.transfer.download_dir);
        let policy = cfg.transfer.conflict_policy;

        let sub_prefix = match &offer.dest_subpath {
            Some(sub) if !sub.trim().is_empty() => Some(sanitize_rel_path(sub.trim())?),
            _ => None,
        };

        let mut planned_targets: HashMap<u32, (PathBuf, u64)> = HashMap::new();
        let mut dest_paths = Vec::with_capacity(offer.files.len());
        let mut total_bytes = 0u64;

        for entry in &offer.files {
            let safe_rel = sanitize_rel_path(&entry.rel_path)?;
            let rel_full = match &sub_prefix {
                Some(prefix) => prefix.join(&safe_rel),
                None => safe_rel,
            };
            let raw_dest = base_dir.join(&rel_full);
            let resolved_dest = resolve_conflict_path(&raw_dest, policy)?;
            dest_paths.push(resolved_dest.to_string_lossy().into_owned());
            planned_targets.insert(entry.idx, (raw_dest, entry.size));
            total_bytes = total_bytes.saturating_add(entry.size);
        }

        let mut ticket = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut ticket);

        let stream_rx = self
            .mesh
            .register_bulk_ticket(from, ticket, BULK_TICKET_TIMEOUT)
            .await?;

        let transfer_id = offer.transfer_id;
        let files_count = offer.files.len();
        self.upsert_progress(TransferProgress {
            transfer_id,
            direction: TransferDirection::Receive,
            source_device: from,
            target_device: self.mesh.local_node_id(),
            status: TransferStatus::Pending,
            files_count,
            bytes_transferred: 0,
            total_bytes,
            elapsed_ms: 0,
            throughput_mbps: 0.0,
            saved_paths: Vec::new(),
            blake3: Vec::new(),
            error: None,
        });

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            mgr.run_receive_task(
                from,
                transfer_id,
                planned_targets,
                total_bytes,
                policy,
                stream_rx,
            )
            .await;
        });

        Ok(FileAcceptResponse {
            transfer_id,
            bulk_ticket: ticket.to_vec(),
            dest_paths,
        })
    }

    async fn run_receive_task(
        self: Arc<Self>,
        from: NodeId,
        transfer_id: TransferId,
        planned_targets: HashMap<u32, (PathBuf, u64)>,
        total_bytes: u64,
        policy: ConflictPolicy,
        stream_rx: tokio::sync::oneshot::Receiver<Box<dyn lanx_proto::BulkStream>>,
    ) {
        let started = Instant::now();
        let files_count = planned_targets.len();
        let local_id = self.mesh.local_node_id();

        let mut stream = match tokio::time::timeout(BULK_TICKET_TIMEOUT, stream_rx).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => {
                self.mark_receive_failed(
                    transfer_id,
                    from,
                    local_id,
                    files_count,
                    0,
                    total_bytes,
                    started,
                    "bulk ticket channel closed before sender attached".to_string(),
                );
                return;
            }
            Err(_) => {
                self.mark_receive_failed(
                    transfer_id,
                    from,
                    local_id,
                    files_count,
                    0,
                    total_bytes,
                    started,
                    "timed out waiting for sender bulk stream".to_string(),
                );
                return;
            }
        };

        struct OpenPartFile {
            raw_dest: PathBuf,
            part_path: PathBuf,
            file: tokio::fs::File,
            hasher: blake3::Hasher,
            written: u64,
        }

        let mut open_files: HashMap<u32, OpenPartFile> = HashMap::new();
        let mut bytes_transferred = 0u64;
        let mut saved_paths = Vec::with_capacity(files_count);
        let mut blake3_digests = Vec::with_capacity(files_count);
        let mut verified_count = 0usize;
        let mut last_progress_emit = Instant::now();

        let result: Result<(), String> = async {
            while let Some(record) = stream
                .recv_record()
                .await
                .map_err(|e| format!("bulk stream recv error: {e}"))?
            {
                match record {
                    BulkRecord::FileChunk {
                        file_idx,
                        offset,
                        data,
                    } => {
                        if !open_files.contains_key(&file_idx) {
                            let (raw_dest, _) = planned_targets
                                .get(&file_idx)
                                .ok_or_else(|| format!("unexpected file_idx {file_idx}"))?;
                            if let Some(parent) = raw_dest.parent() {
                                tokio::fs::create_dir_all(parent)
                                    .await
                                    .map_err(|e| format!("mkdir failed: {e}"))?;
                            }
                            let part_path = staging_part_path(raw_dest, transfer_id);
                            let file = tokio::fs::File::create(&part_path)
                                .await
                                .map_err(|e| format!("create .lanx.part failed: {e}"))?;
                            open_files.insert(
                                file_idx,
                                OpenPartFile {
                                    raw_dest: raw_dest.clone(),
                                    part_path,
                                    file,
                                    hasher: blake3::Hasher::new(),
                                    written: 0,
                                },
                            );
                        }

                        let state = open_files.get_mut(&file_idx).expect("just inserted");
                        if offset != state.written {
                            return Err(format!(
                                "non-sequential chunk offset for file {file_idx}: expected {}, got {offset}",
                                state.written
                            ));
                        }
                        state
                            .file
                            .write_all(&data)
                            .await
                            .map_err(|e| format!("write .lanx.part failed: {e}"))?;
                        state.hasher.update(&data);
                        state.written = state.written.saturating_add(data.len() as u64);
                        bytes_transferred = bytes_transferred.saturating_add(data.len() as u64);

                        if last_progress_emit.elapsed() >= Duration::from_millis(100) {
                            last_progress_emit = Instant::now();
                            let elapsed_ms = started.elapsed().as_millis() as u64;
                            self.upsert_progress(TransferProgress {
                                transfer_id,
                                direction: TransferDirection::Receive,
                                source_device: from,
                                target_device: local_id,
                                status: TransferStatus::InProgress,
                                files_count,
                                bytes_transferred,
                                total_bytes,
                                elapsed_ms,
                                throughput_mbps: calc_throughput_mbps(bytes_transferred, elapsed_ms),
                                saved_paths: saved_paths.clone(),
                                blake3: blake3_digests.clone(),
                                error: None,
                            });
                        }
                    }
                    BulkRecord::FileEnd {
                        file_idx,
                        total_bytes: expected_size,
                        blake3_digest,
                    } => {
                        // Handle 0-byte files that never received a FileChunk.
                        let state = match open_files.remove(&file_idx) {
                            Some(s) => s,
                            None => {
                                let (raw_dest, _) = planned_targets
                                    .get(&file_idx)
                                    .ok_or_else(|| format!("unexpected file_idx {file_idx}"))?;
                                if let Some(parent) = raw_dest.parent() {
                                    tokio::fs::create_dir_all(parent)
                                        .await
                                        .map_err(|e| format!("mkdir failed: {e}"))?;
                                }
                                let part_path = staging_part_path(raw_dest, transfer_id);
                                let file = tokio::fs::File::create(&part_path)
                                    .await
                                    .map_err(|e| format!("create empty .lanx.part failed: {e}"))?;
                                OpenPartFile {
                                    raw_dest: raw_dest.clone(),
                                    part_path,
                                    file,
                                    hasher: blake3::Hasher::new(),
                                    written: 0,
                                }
                            }
                        };

                        let computed = state.hasher.finalize();
                        let size_ok = state.written == expected_size;
                        let hash_ok = computed.as_bytes() == &blake3_digest;

                        if !size_ok || !hash_ok {
                            drop(state.file);
                            let _ = tokio::fs::remove_file(&state.part_path).await;
                            let _ = stream
                                .send_record(&BulkRecord::FileVerified {
                                    file_idx,
                                    status: BulkVerifyStatus::HashMismatch,
                                    saved_path: String::new(),
                                })
                                .await;
                            return Err(format!(
                                "BLAKE3 or size mismatch for file {file_idx}: written={}, expected={expected_size}",
                                state.written
                            ));
                        }

                        let mut file = state.file;
                        if let Err(e) = file.flush().await {
                            drop(file);
                            let _ = tokio::fs::remove_file(&state.part_path).await;
                            let _ = stream
                                .send_record(&BulkRecord::FileVerified {
                                    file_idx,
                                    status: BulkVerifyStatus::IoError,
                                    saved_path: String::new(),
                                })
                                .await;
                            return Err(format!("flush .lanx.part failed: {e}"));
                        }
                        let _ = file.sync_all().await;
                        drop(file);

                        let final_path = match resolve_conflict_path(&state.raw_dest, policy) {
                            Ok(p) => p,
                            Err(e) => {
                                let _ = tokio::fs::remove_file(&state.part_path).await;
                                let _ = stream
                                    .send_record(&BulkRecord::FileVerified {
                                        file_idx,
                                        status: BulkVerifyStatus::IoError,
                                        saved_path: String::new(),
                                    })
                                    .await;
                                return Err(e.to_string());
                            }
                        };

                        if policy == ConflictPolicy::Overwrite && final_path.exists() {
                            let _ = tokio::fs::remove_file(&final_path).await;
                        }
                        if let Err(e) = tokio::fs::rename(&state.part_path, &final_path).await {
                            let _ = tokio::fs::remove_file(&state.part_path).await;
                            let _ = stream
                                .send_record(&BulkRecord::FileVerified {
                                    file_idx,
                                    status: BulkVerifyStatus::IoError,
                                    saved_path: String::new(),
                                })
                                .await;
                            return Err(format!("rename .lanx.part failed: {e}"));
                        }

                        let saved_str = final_path.to_string_lossy().into_owned();
                        stream
                            .send_record(&BulkRecord::FileVerified {
                                file_idx,
                                status: BulkVerifyStatus::Ok,
                                saved_path: saved_str.clone(),
                            })
                            .await
                            .map_err(|e| format!("send FileVerified failed: {e}"))?;

                        saved_paths.push(saved_str);
                        blake3_digests.push(computed.to_hex().to_string());
                        verified_count += 1;

                        if verified_count == files_count {
                            break;
                        }
                    }
                    BulkRecord::FileVerified { .. } => {}
                }
            }

            if verified_count != files_count {
                return Err(format!(
                    "transfer truncated: verified {verified_count} of {files_count} files"
                ));
            }
            Ok(())
        }
        .await;

        // Clean up any leftover partial staging files on error/abort.
        for (_, open) in open_files {
            drop(open.file);
            let _ = tokio::fs::remove_file(&open.part_path).await;
        }
        let _ = stream.close().await;

        let elapsed_ms = started.elapsed().as_millis() as u64;
        match result {
            Ok(()) => {
                self.upsert_progress(TransferProgress {
                    transfer_id,
                    direction: TransferDirection::Receive,
                    source_device: from,
                    target_device: local_id,
                    status: TransferStatus::Completed,
                    files_count,
                    bytes_transferred,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps: calc_throughput_mbps(bytes_transferred, elapsed_ms),
                    saved_paths: saved_paths.clone(),
                    blake3: blake3_digests.clone(),
                    error: None,
                });

                let notice = FileCompleteNotice {
                    transfer_id,
                    total_bytes: bytes_transferred,
                    elapsed_ms,
                    saved_paths,
                    blake3: blake3_digests,
                };
                if let Ok(env) = Envelope::notify(msg_type::FILE_COMPLETE, 0, &notice) {
                    let _ = self.mesh.send_control(from, env).await;
                }
            }
            Err(err_msg) => {
                self.mark_receive_failed(
                    transfer_id,
                    from,
                    local_id,
                    files_count,
                    bytes_transferred,
                    total_bytes,
                    started,
                    err_msg,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mark_receive_failed(
        &self,
        transfer_id: TransferId,
        from: NodeId,
        local_id: NodeId,
        files_count: usize,
        bytes_transferred: u64,
        total_bytes: u64,
        started: Instant,
        error: String,
    ) {
        let elapsed_ms = started.elapsed().as_millis() as u64;
        self.upsert_progress(TransferProgress {
            transfer_id,
            direction: TransferDirection::Receive,
            source_device: from,
            target_device: local_id,
            status: TransferStatus::Failed,
            files_count,
            bytes_transferred,
            total_bytes,
            elapsed_ms,
            throughput_mbps: calc_throughput_mbps(bytes_transferred, elapsed_ms),
            saved_paths: Vec::new(),
            blake3: Vec::new(),
            error: Some(error),
        });
    }

    /// Collects a single file or recursively walks a directory into `(disk_path, manifest_entry)` pairs.
    pub fn collect_source_files(
        source_path: &Path,
    ) -> Result<Vec<(PathBuf, FileManifestEntry)>, LanxError> {
        let meta = std::fs::metadata(source_path).map_err(|e| {
            LanxError::rpc(
                error_code::INVALID_PATH,
                format!("source path '{}' unreadable: {e}", source_path.display()),
            )
        })?;

        let mut items = Vec::new();
        if meta.is_file() {
            let file_name = source_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    LanxError::rpc(
                        error_code::INVALID_PATH,
                        format!("invalid source filename: {}", source_path.display()),
                    )
                })?;
            items.push((
                source_path.to_path_buf(),
                FileManifestEntry {
                    idx: 0,
                    rel_path: file_name.to_string(),
                    size: meta.len(),
                },
            ));
        } else if meta.is_dir() {
            let root_name = source_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("folder");
            let mut idx = 0u32;
            for entry in WalkDir::new(source_path).into_iter() {
                let entry = entry.map_err(|e| {
                    LanxError::Other(format!("directory walk error: {e}"))
                })?;
                if entry.file_type().is_file() {
                    let rel = entry
                        .path()
                        .strip_prefix(source_path)
                        .map_err(|e| LanxError::Other(format!("strip_prefix error: {e}")))?;
                    let rel_unix = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    let wire_rel = format!("{root_name}/{rel_unix}");
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    items.push((
                        entry.path().to_path_buf(),
                        FileManifestEntry {
                            idx,
                            rel_path: wire_rel,
                            size,
                        },
                    ));
                    idx += 1;
                }
            }
            if items.is_empty() {
                return Err(LanxError::rpc(
                    error_code::INVALID_PATH,
                    format!("source directory '{}' contains no files", source_path.display()),
                ));
            }
        } else {
            return Err(LanxError::rpc(
                error_code::INVALID_PATH,
                format!("unsupported source path type: {}", source_path.display()),
            ));
        }

        Ok(items)
    }

    /// Streams already-collected disk files over a newly opened `BulkStream` using an accepted ticket.
    pub async fn stream_files_to_peer(
        self: &Arc<Self>,
        target_id: NodeId,
        transfer_id: TransferId,
        bulk_ticket: [u8; 32],
        items: Vec<(PathBuf, FileManifestEntry)>,
        chunk_size: usize,
    ) -> Result<SendFileResponse, LanxError> {
        let started = Instant::now();
        let local_id = self.mesh.local_node_id();
        let files_count = items.len();
        let total_bytes: u64 = items.iter().map(|(_, e)| e.size).sum();

        self.upsert_progress(TransferProgress {
            transfer_id,
            direction: TransferDirection::Send,
            source_device: local_id,
            target_device: target_id,
            status: TransferStatus::InProgress,
            files_count,
            bytes_transferred: 0,
            total_bytes,
            elapsed_ms: 0,
            throughput_mbps: 0.0,
            saved_paths: Vec::new(),
            blake3: Vec::new(),
            error: None,
        });

        let mut stream = self.mesh.open_bulk_stream(target_id, bulk_ticket).await?;
        let mut bytes_sent = 0u64;
        let mut saved_paths = Vec::with_capacity(files_count);
        let mut blake3_list = Vec::with_capacity(files_count);
        let mut buf = vec![0u8; chunk_size.clamp(4096, 1_048_576)];
        let mut last_emit = Instant::now();

        let send_res: Result<(), LanxError> = async {
            for (disk_path, entry) in &items {
                let mut file = tokio::fs::File::open(disk_path).await.map_err(LanxError::Io)?;
                let mut hasher = blake3::Hasher::new();
                let mut offset = 0u64;

                loop {
                    let n = file.read(&mut buf).await.map_err(LanxError::Io)?;
                    if n == 0 {
                        break;
                    }
                    let slice = &buf[..n];
                    hasher.update(slice);
                    stream
                        .send_record(&BulkRecord::FileChunk {
                            file_idx: entry.idx,
                            offset,
                            data: slice.to_vec(),
                        })
                        .await?;
                    offset += n as u64;
                    bytes_sent += n as u64;

                    if last_emit.elapsed() >= Duration::from_millis(100) {
                        last_emit = Instant::now();
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        self.upsert_progress(TransferProgress {
                            transfer_id,
                            direction: TransferDirection::Send,
                            source_device: local_id,
                            target_device: target_id,
                            status: TransferStatus::InProgress,
                            files_count,
                            bytes_transferred: bytes_sent,
                            total_bytes,
                            elapsed_ms,
                            throughput_mbps: calc_throughput_mbps(bytes_sent, elapsed_ms),
                            saved_paths: saved_paths.clone(),
                            blake3: blake3_list.clone(),
                            error: None,
                        });
                    }
                }

                let digest = hasher.finalize();
                stream
                    .send_record(&BulkRecord::FileEnd {
                        file_idx: entry.idx,
                        total_bytes: offset,
                        blake3_digest: *digest.as_bytes(),
                    })
                    .await?;

                match stream.recv_record().await? {
                    Some(BulkRecord::FileVerified {
                        file_idx,
                        status: BulkVerifyStatus::Ok,
                        saved_path,
                    }) if file_idx == entry.idx => {
                        saved_paths.push(saved_path);
                        blake3_list.push(digest.to_hex().to_string());
                    }
                    Some(BulkRecord::FileVerified {
                        status: BulkVerifyStatus::HashMismatch,
                        ..
                    }) => {
                        return Err(LanxError::rpc(
                            error_code::HASH_MISMATCH,
                            format!(
                                "remote peer rejected '{}' due to BLAKE3 hash mismatch",
                                entry.rel_path
                            ),
                        ));
                    }
                    Some(BulkRecord::FileVerified { status, .. }) => {
                        return Err(LanxError::rpc(
                            error_code::TRANSFER_FAILED,
                            format!("remote verification failed with status {status:?}"),
                        ));
                    }
                    other => {
                        return Err(LanxError::rpc(
                            error_code::TRANSFER_FAILED,
                            format!("unexpected bulk stream response: {other:?}"),
                        ));
                    }
                }
            }
            Ok(())
        }
        .await;

        let _ = stream.close().await;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        match send_res {
            Ok(()) => {
                let throughput_mbps = calc_throughput_mbps(bytes_sent, elapsed_ms);
                self.upsert_progress(TransferProgress {
                    transfer_id,
                    direction: TransferDirection::Send,
                    source_device: local_id,
                    target_device: target_id,
                    status: TransferStatus::Completed,
                    files_count,
                    bytes_transferred: bytes_sent,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps,
                    saved_paths: saved_paths.clone(),
                    blake3: blake3_list.clone(),
                    error: None,
                });
                Ok(SendFileResponse {
                    transfer_id,
                    status: TransferStatus::Completed,
                    files_count,
                    total_bytes: bytes_sent,
                    elapsed_ms,
                    throughput_mbps,
                    saved_paths,
                    blake3: blake3_list,
                })
            }
            Err(e) => {
                self.upsert_progress(TransferProgress {
                    transfer_id,
                    direction: TransferDirection::Send,
                    source_device: local_id,
                    target_device: target_id,
                    status: TransferStatus::Failed,
                    files_count,
                    bytes_transferred: bytes_sent,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps: calc_throughput_mbps(bytes_sent, elapsed_ms),
                    saved_paths,
                    blake3: blake3_list,
                    error: Some(e.to_string()),
                });
                Err(e)
            }
        }
    }

    /// Streams an in-memory file payload (e.g. from browser drag-and-drop upload) to `target_id`.
    pub async fn stream_bytes_to_peer(
        self: &Arc<Self>,
        target_id: NodeId,
        transfer_id: TransferId,
        bulk_ticket: [u8; 32],
        file_name: String,
        bytes: Vec<u8>,
        chunk_size: usize,
    ) -> Result<SendFileResponse, LanxError> {
        let started = Instant::now();
        let local_id = self.mesh.local_node_id();
        let total_bytes = bytes.len() as u64;
        let step = chunk_size.clamp(4096, 1_048_576);

        let mut stream = self.mesh.open_bulk_stream(target_id, bulk_ticket).await?;
        let mut hasher = blake3::Hasher::new();
        let mut offset = 0u64;

        for chunk in bytes.chunks(step) {
            hasher.update(chunk);
            stream
                .send_record(&BulkRecord::FileChunk {
                    file_idx: 0,
                    offset,
                    data: chunk.to_vec(),
                })
                .await?;
            offset += chunk.len() as u64;
        }

        let digest = hasher.finalize();
        stream
            .send_record(&BulkRecord::FileEnd {
                file_idx: 0,
                total_bytes: offset,
                blake3_digest: *digest.as_bytes(),
            })
            .await?;

        let verify = stream.recv_record().await?;
        let _ = stream.close().await;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        match verify {
            Some(BulkRecord::FileVerified {
                file_idx: 0,
                status: BulkVerifyStatus::Ok,
                saved_path,
            }) => {
                let throughput_mbps = calc_throughput_mbps(total_bytes, elapsed_ms);
                let digest_hex = digest.to_hex().to_string();
                self.upsert_progress(TransferProgress {
                    transfer_id,
                    direction: TransferDirection::Send,
                    source_device: local_id,
                    target_device: target_id,
                    status: TransferStatus::Completed,
                    files_count: 1,
                    bytes_transferred: total_bytes,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps,
                    saved_paths: vec![saved_path.clone()],
                    blake3: vec![digest_hex.clone()],
                    error: None,
                });
                Ok(SendFileResponse {
                    transfer_id,
                    status: TransferStatus::Completed,
                    files_count: 1,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps,
                    saved_paths: vec![saved_path],
                    blake3: vec![digest_hex],
                })
            }
            Some(BulkRecord::FileVerified {
                status: BulkVerifyStatus::HashMismatch,
                ..
            }) => Err(LanxError::rpc(
                error_code::HASH_MISMATCH,
                format!("remote peer rejected '{file_name}' due to BLAKE3 hash mismatch"),
            )),
            other => Err(LanxError::rpc(
                error_code::TRANSFER_FAILED,
                format!("unexpected bulk verify response for '{file_name}': {other:?}"),
            )),
        }
    }

    /// Saves a local copy directly into `download_dir` when `source_device == target_device == self`.
    pub async fn copy_local_files(
        self: &Arc<Self>,
        items: Vec<(PathBuf, FileManifestEntry)>,
        dest_subpath: Option<String>,
    ) -> Result<SendFileResponse, LanxError> {
        let started = Instant::now();
        let transfer_id = TransferId::new_random();
        let (cfg, _) = self.config_store.snapshot();
        let base_dir = expand_download_dir(&cfg.transfer.download_dir);
        let policy = cfg.transfer.conflict_policy;

        let sub_prefix = match &dest_subpath {
            Some(sub) if !sub.trim().is_empty() => Some(sanitize_rel_path(sub.trim())?),
            _ => None,
        };

        let mut total_bytes = 0u64;
        let mut saved_paths = Vec::with_capacity(items.len());
        let mut blake3_list = Vec::with_capacity(items.len());

        for (src, entry) in &items {
            let safe_rel = sanitize_rel_path(&entry.rel_path)?;
            let rel_full = match &sub_prefix {
                Some(p) => p.join(safe_rel),
                None => safe_rel,
            };
            let raw_dest = base_dir.join(rel_full);
            if let Some(parent) = raw_dest.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(LanxError::Io)?;
            }
            let final_dest = resolve_conflict_path(&raw_dest, policy)?;
            let bytes = tokio::fs::read(src).await.map_err(LanxError::Io)?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            tokio::fs::write(&final_dest, &bytes)
                .await
                .map_err(LanxError::Io)?;
            total_bytes += bytes.len() as u64;
            saved_paths.push(final_dest.to_string_lossy().into_owned());
            blake3_list.push(digest);
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let throughput_mbps = calc_throughput_mbps(total_bytes, elapsed_ms);
        let local_id = self.mesh.local_node_id();
        self.upsert_progress(TransferProgress {
            transfer_id,
            direction: TransferDirection::Send,
            source_device: local_id,
            target_device: local_id,
            status: TransferStatus::Completed,
            files_count: items.len(),
            bytes_transferred: total_bytes,
            total_bytes,
            elapsed_ms,
            throughput_mbps,
            saved_paths: saved_paths.clone(),
            blake3: blake3_list.clone(),
            error: None,
        });

        Ok(SendFileResponse {
            transfer_id,
            status: TransferStatus::Completed,
            files_count: items.len(),
            total_bytes,
            elapsed_ms,
            throughput_mbps,
            saved_paths,
            blake3: blake3_list,
        })
    }
}
