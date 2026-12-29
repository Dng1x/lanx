//! Cross-device clipboard auto-sync loop with `BLAKE3` echo suppression.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{broadcast, watch};

use lanx_proto::caps::cap;
use lanx_proto::rpc::{ClipboardApiFormat, ClipboardFormat, ClipboardPayload, GatewayEvent};
use lanx_proto::wire::{msg_type, Envelope};
use lanx_proto::{LanxConfig, LanxError, MeshTransport, PlatformAdapter};

use crate::config_store::ConfigStore;

/// Tracks the last observed/applied clipboard content digest so remote `clip.push` updates
/// never trigger an infinite echo loop back across the mesh.
pub struct ClipboardSync {
    last_hash: Mutex<Option<[u8; 32]>>,
}

impl Default for ClipboardSync {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardSync {
    pub fn new() -> Self {
        Self {
            last_hash: Mutex::new(None),
        }
    }

    /// Computes canonical 32-byte BLAKE3 digest for a `ClipboardPayload`.
    pub fn digest_of(payload: &ClipboardPayload) -> [u8; 32] {
        *blake3::hash(&payload.data).as_bytes()
    }

    /// Returns the last recorded clipboard digest, if any.
    pub fn last_hash(&self) -> Option<[u8; 32]> {
        *self.last_hash.lock().expect("clipboard hash lock")
    }

    /// Records `hash` as the current local clipboard digest.
    pub fn record_hash(&self, hash: [u8; 32]) {
        *self.last_hash.lock().expect("clipboard hash lock") = Some(hash);
    }

    /// Applies a remote `clip.push` payload to the local OS clipboard with echo suppression.
    ///
    /// Returns `Ok(true)` if the local clipboard was updated, or `Ok(false)` if suppressed
    /// (duplicate content hash, disabled image sync, or payload exceeding `max_bytes`).
    pub async fn apply_remote_push(
        &self,
        platform: &dyn PlatformAdapter,
        payload: ClipboardPayload,
        auto_sync: bool,
        sync_images: bool,
        max_bytes: usize,
    ) -> Result<bool, LanxError> {
        if !auto_sync {
            return Ok(false);
        }
        if payload.format == ClipboardFormat::ImagePng && !sync_images {
            return Ok(false);
        }
        if payload.data.len() > max_bytes {
            return Ok(false);
        }

        let hash = Self::digest_of(&payload);
        {
            let mut guard = self.last_hash.lock().expect("clipboard hash lock");
            if *guard == Some(hash) {
                return Ok(false);
            }
            // Record hash BEFORE writing OS clipboard so the polling loop ignores this update.
            *guard = Some(hash);
        }

        platform.clipboard_set(payload).await?;
        Ok(true)
    }

    /// Writes `payload` locally, updates the echo-suppression hash, and optionally pushes
    /// to connected peers when `auto_sync` is enabled.
    pub async fn set_local_and_maybe_push(
        &self,
        platform: &dyn PlatformAdapter,
        mesh: &dyn MeshTransport,
        payload: ClipboardPayload,
        cfg: &LanxConfig,
    ) -> Result<(), LanxError> {
        let max_bytes = cfg.clipboard.max_bytes;
        if payload.data.len() > max_bytes {
            return Err(LanxError::invalid_request(format!(
                "clipboard payload ({} bytes) exceeds clipboard.max_bytes ({max_bytes})",
                payload.data.len()
            )));
        }

        let hash = Self::digest_of(&payload);
        self.record_hash(hash);
        platform.clipboard_set(payload.clone()).await?;

        if cfg.clipboard.auto_sync
            && (payload.format == ClipboardFormat::Text || cfg.clipboard.sync_images)
        {
            broadcast_clip_push(mesh, &payload, cfg).await;
        }
        Ok(())
    }

    /// Spawns a background polling loop that detects external local clipboard changes
    /// and pushes them to connected peers without echoing remote updates.
    pub fn spawn_auto_sync_loop(
        self: &Arc<Self>,
        config_store: Arc<ConfigStore>,
        mesh: Arc<dyn MeshTransport>,
        platform: Arc<dyn PlatformAdapter>,
        events_tx: broadcast::Sender<GatewayEvent>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let sync = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let (cfg, _) = config_store.snapshot();
                        if !cfg.clipboard.auto_sync {
                            continue;
                        }
                        let Ok(payload) = platform.clipboard_get(None).await else {
                            continue;
                        };
                        if payload.data.is_empty() || payload.data.len() > cfg.clipboard.max_bytes {
                            continue;
                        }
                        if payload.format == ClipboardFormat::ImagePng && !cfg.clipboard.sync_images {
                            continue;
                        }

                        let hash = Self::digest_of(&payload);
                        let is_new = {
                            let mut guard = sync.last_hash.lock().expect("clipboard hash lock");
                            if *guard == Some(hash) {
                                false
                            } else {
                                *guard = Some(hash);
                                true
                            }
                        };

                        if is_new {
                            let api_fmt = match payload.format {
                                ClipboardFormat::Text => ClipboardApiFormat::Text,
                                ClipboardFormat::ImagePng => ClipboardApiFormat::ImagePngBase64,
                            };
                            let _ = events_tx.send(GatewayEvent::ClipboardUpdated {
                                device: mesh.local_node_id(),
                                format: api_fmt,
                                byte_len: payload.data.len(),
                                blake3: payload.blake3_hex(),
                            });
                            broadcast_clip_push(mesh.as_ref(), &payload, &cfg).await;
                        }
                    }
                }
            }
        });
    }
}

/// Broadcasts a `clip.push` notification to every connected peer advertising the matching capability.
pub async fn broadcast_clip_push(
    mesh: &dyn MeshTransport,
    payload: &ClipboardPayload,
    cfg: &LanxConfig,
) {
    let required_cap = match payload.format {
        ClipboardFormat::Text => cap::CLIPBOARD_TEXT,
        ClipboardFormat::ImagePng => cap::CLIPBOARD_IMAGE,
    };
    let Ok(env) = Envelope::notify(msg_type::CLIP_PUSH, 0, payload) else {
        return;
    };
    let peers = mesh.connected_peers().await;
    for peer in peers {
        let policy = cfg.effective_peer_policy(&peer.node_id.to_string(), &peer.device_name);
        if peer.negotiated_caps.supports(required_cap) && policy.enabled && policy.clipboard_enabled
        {
            let _ = mesh.send_control(peer.node_id, env.clone()).await;
        }
    }
}
