use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use lanx_proto::rpc::DeviceSummary;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::atomic_write_file;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct KnownPeerRecord {
    pub device: DeviceSummary,
    pub last_seen_unix_ms: u64,
}

type Records = BTreeMap<String, KnownPeerRecord>;

pub(crate) struct KnownPeers {
    records: Arc<RwLock<Records>>,
    changed: watch::Sender<()>,
}

impl KnownPeers {
    pub fn open(config_path: &Path) -> Self {
        let path = config_path.with_file_name("known_peers.json");
        let records = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(records) => records,
                Err(error) => {
                    tracing::warn!(%error, path = %path.display(), "ignoring corrupt known peers cache");
                    Records::new()
                }
            },
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "starting without a known peers cache");
                Records::new()
            }
        };

        let records = Arc::new(RwLock::new(records));
        let (changed, mut pending) = watch::channel(());
        let saved = Arc::clone(&records);
        tokio::spawn(async move {
            while pending.changed().await.is_ok() {
                let saved = Arc::clone(&saved);
                let path = path.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let bytes =
                        serde_json::to_vec_pretty(&*saved.read().expect("known peers lock"))
                            .map_err(std::io::Error::other)?;
                    atomic_write_file(&path, &bytes)
                })
                .await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::warn!(%error, "could not persist known peers"),
                    Err(error) => tracing::warn!(%error, "known peers writer failed"),
                }
            }
        });
        Self { records, changed }
    }

    pub fn remember(&self, device: DeviceSummary) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        self.records.write().expect("known peers lock").insert(
            device.node_id.to_string(),
            KnownPeerRecord {
                device,
                last_seen_unix_ms: now.as_millis() as u64,
            },
        );
        self.changed.send_replace(());
    }

    pub fn snapshot(&self) -> Records {
        self.records.read().expect("known peers lock").clone()
    }
}
