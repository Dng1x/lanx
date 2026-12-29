//! Live hot-reload `ConfigStore`: loads/initializes `config.toml`, watches disk edits via
//! `notify` with debounce & self-write suppression, applies validated RFC 7396 JSON Merge
//! Patches atomically via temp-file + rename, increments `generation`, and broadcasts updates.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{mpsc, watch};

use lanx_proto::{ConfigPatchOutcome, LanxConfig, LanxError};

/// Callback invoked whenever external disk edits reload the configuration.
pub type ReloadCallback = Arc<dyn Fn(Arc<LanxConfig>, u64, Vec<String>) + Send + Sync>;

/// Thread-safe, atomic, hot-reloadable configuration store.
pub struct ConfigStore {
    config_path: PathBuf,
    state: RwLock<(Arc<LanxConfig>, u64)>,
    write_lock: tokio::sync::Mutex<()>,
    last_written_hash: Mutex<Option<[u8; 32]>>,
    watch_tx: watch::Sender<(Arc<LanxConfig>, u64)>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl ConfigStore {
    /// Creates a `ConfigStore` from an already-constructed `LanxConfig`.
    pub fn new(config_path: PathBuf, initial_config: LanxConfig) -> Result<Arc<Self>, LanxError> {
        initial_config.security.validate_runtime_key()?;
        initial_config.validate()?;

        let initial_hash = std::fs::read(&config_path)
            .ok()
            .map(|bytes| *blake3::hash(&bytes).as_bytes());

        let arc_cfg = Arc::new(initial_config);
        let (watch_tx, _) = watch::channel((Arc::clone(&arc_cfg), 1u64));

        Ok(Arc::new(Self {
            config_path,
            state: RwLock::new((arc_cfg, 1u64)),
            write_lock: tokio::sync::Mutex::new(()),
            last_written_hash: Mutex::new(initial_hash),
            watch_tx,
            watcher: Mutex::new(None),
        }))
    }

    /// Loads `config_path` if it exists, or initializes a default config with a fresh 256-bit
    /// `cluster_key` and persists it atomically.
    pub fn load_or_init(config_path: PathBuf) -> Result<(Arc<Self>, LanxConfig), LanxError> {
        let cfg = if config_path.exists() {
            let text = std::fs::read_to_string(&config_path).map_err(LanxError::Io)?;
            LanxConfig::from_toml_str(&text)?
        } else {
            let default_cfg = LanxConfig::initialized();
            let toml_text = default_cfg.to_toml_string()?;
            atomic_write_file(&config_path, toml_text.as_bytes())?;
            default_cfg
        };

        let store = Self::new(config_path, cfg.clone())?;
        Ok((store, cfg))
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Returns the current immutable `Arc<LanxConfig>` snapshot and monotonic `generation`.
    pub fn snapshot(&self) -> (Arc<LanxConfig>, u64) {
        self.state.read().expect("config state read lock").clone()
    }

    /// Returns a `watch::Receiver` notified on every config patch or disk hot-reload.
    pub fn subscribe(&self) -> watch::Receiver<(Arc<LanxConfig>, u64)> {
        self.watch_tx.subscribe()
    }

    /// Applies an RFC 7396 JSON Merge Patch with strict validation and atomic TOML persistence.
    ///
    /// If validation fails, the running state and disk file remain completely untouched.
    pub async fn patch(
        &self,
        patch: &serde_json::Value,
        dry_run: bool,
    ) -> Result<(ConfigPatchOutcome, u64), LanxError> {
        self.patch_with(dry_run, |_| Ok(patch.clone())).await
    }

    pub(crate) async fn patch_with(
        &self,
        dry_run: bool,
        build_patch: impl FnOnce(&LanxConfig) -> Result<serde_json::Value, LanxError>,
    ) -> Result<(ConfigPatchOutcome, u64), LanxError> {
        let _guard = self.write_lock.lock().await;

        let (current_cfg, current_gen) = self.snapshot();
        let outcome = current_cfg.merge_patch(&build_patch(&current_cfg)?)?;

        if dry_run {
            return Ok((outcome, current_gen));
        }

        let toml_text = outcome.candidate.to_toml_string()?;
        let new_hash = *blake3::hash(toml_text.as_bytes()).as_bytes();

        // Record hash before writing so the `notify` watcher suppresses our own write bounce.
        *self.last_written_hash.lock().expect("hash lock") = Some(new_hash);

        let path = self.config_path.clone();
        let bytes = toml_text.into_bytes();
        tokio::task::spawn_blocking(move || atomic_write_file(&path, &bytes))
            .await
            .map_err(|e| LanxError::Other(format!("config persist task join error: {e}")))??;

        let new_gen = current_gen + 1;
        let new_arc = Arc::new(outcome.candidate.clone());
        {
            let mut guard = self.state.write().expect("config state write lock");
            *guard = (Arc::clone(&new_arc), new_gen);
        }
        let _ = self.watch_tx.send((new_arc, new_gen));

        Ok((outcome, new_gen))
    }

    /// Starts a debounced `notify` filesystem watcher on `config_path`'s parent directory.
    /// Shuts down cleanly when `shutdown_rx` signals `true`.
    pub fn start_watcher(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
        on_reload: ReloadCallback,
    ) {
        let Some(parent) = self.config_path.parent().map(Path::to_path_buf) else {
            return;
        };
        if !parent.exists() {
            if let Err(e) = std::fs::create_dir_all(&parent) {
                tracing::warn!(error = %e, dir = %parent.display(), "could not create config parent dir for watcher");
                return;
            }
        }
        let Some(file_name) = self.config_path.file_name().map(|s| s.to_os_string()) else {
            return;
        };

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<()>();
        let target_name = file_name.clone();
        let watcher_res = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(event) = res {
                let is_write_like = matches!(
                    event.kind,
                    EventKind::Modify(_) | EventKind::Create(_) | EventKind::Any
                );
                if is_write_like
                    && event
                        .paths
                        .iter()
                        .any(|p| p.file_name() == Some(target_name.as_os_str()))
                {
                    let _ = ev_tx.send(());
                }
            }
        });

        let mut watcher = match watcher_res {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(error = %e, "failed to initialize config file watcher");
                return;
            }
        };

        if let Err(e) = watcher.watch(&parent, RecursiveMode::NonRecursive) {
            tracing::warn!(error = %e, dir = %parent.display(), "failed to watch config directory");
            return;
        }

        *self.watcher.lock().expect("watcher lock") = Some(watcher);

        let store = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_ev = ev_rx.recv() => {
                        if maybe_ev.is_none() {
                            break;
                        }
                        // Debounce rapid bursts of filesystem notifications.
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        while ev_rx.try_recv().is_ok() {}

                        if let Some((new_cfg, new_gen, changed_paths)) = store.reload_from_disk().await {
                            on_reload(new_cfg, new_gen, changed_paths);
                        }
                    }
                }
            }
            // Drop the OS file watcher on shutdown.
            *store.watcher.lock().expect("watcher lock") = None;
        });
    }

    async fn reload_from_disk(&self) -> Option<(Arc<LanxConfig>, u64, Vec<String>)> {
        let _guard = self.write_lock.lock().await;
        let bytes = tokio::fs::read(&self.config_path).await.ok()?;
        let hash = *blake3::hash(&bytes).as_bytes();

        {
            let last = self.last_written_hash.lock().expect("hash lock");
            if *last == Some(hash) {
                return None;
            }
        }

        let text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "ignoring non-UTF8 config.toml on disk");
                return None;
            }
        };

        let candidate = match LanxConfig::from_toml_str(&text).and_then(|cfg| {
            cfg.security.validate_runtime_key()?;
            Ok(cfg)
        }) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "ignoring invalid config.toml edit on disk");
                return None;
            }
        };

        let (prev_cfg, prev_gen) = self.snapshot();
        if *prev_cfg == candidate {
            *self.last_written_hash.lock().expect("hash lock") = Some(hash);
            return None;
        }

        let changed_paths = diff_configs(&prev_cfg, &candidate);
        let new_gen = prev_gen + 1;
        let new_arc = Arc::new(candidate);

        *self.last_written_hash.lock().expect("hash lock") = Some(hash);
        {
            let mut guard = self.state.write().expect("config state write lock");
            *guard = (Arc::clone(&new_arc), new_gen);
        }
        let _ = self.watch_tx.send((Arc::clone(&new_arc), new_gen));

        Some((new_arc, new_gen, changed_paths))
    }

    /// Stops any active file watcher explicitly.
    pub fn stop_watcher(&self) {
        *self.watcher.lock().expect("watcher lock") = None;
    }
}

/// Atomically writes `bytes` to `target` using a temp file in the same directory + `sync_all` + rename.
pub fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), LanxError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(LanxError::Io)?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(LanxError::Io)?;
    tmp.write_all(bytes).map_err(LanxError::Io)?;
    tmp.as_file().sync_all().map_err(LanxError::Io)?;
    tmp.persist(target)
        .map_err(|e| LanxError::Io(e.error))?;
    Ok(())
}

fn diff_configs(before: &LanxConfig, after: &LanxConfig) -> Vec<String> {
    let before_val = before.to_json_value(false);
    let after_val = after.to_json_value(false);
    let mut out = Vec::new();
    collect_diff("", &before_val, &after_val, &mut out);
    out.sort();
    out
}

fn collect_diff(
    prefix: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
    out: &mut Vec<String>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (serde_json::Value::Object(bm), serde_json::Value::Object(am)) => {
            for (k, av) in am {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match bm.get(k) {
                    Some(bv) => collect_diff(&p, bv, av, out),
                    None => out.push(p),
                }
            }
            for k in bm.keys() {
                if !am.contains_key(k) {
                    let p = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    out.push(p);
                }
            }
        }
        _ => {
            if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanx_proto::config::DEFAULT_CLUSTER_KEY_PLACEHOLDER;
    use serde_json::json;

    #[tokio::test]
    async fn invalid_rekeys_leave_the_last_good_config_active() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert!(ConfigStore::new(path.clone(), LanxConfig::default()).is_err());
        let (store, initial) = ConfigStore::load_or_init(path.clone()).unwrap();
        let original = std::fs::read(&path).unwrap();
        let snapshot = store.snapshot();
        for patch in [
            json!({"security": {"cluster_key": DEFAULT_CLUSTER_KEY_PLACEHOLDER}}),
            json!({"security": {"cluster_key": null}}),
            json!({"security": null}),
        ] {
            assert!(store.patch(&patch, true).await.is_err());
            assert!(store.patch(&patch, false).await.is_err());
            assert_eq!(store.snapshot(), snapshot);
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }

        std::fs::write(&path, LanxConfig::default().to_toml_string().unwrap()).unwrap();
        assert!(store.reload_from_disk().await.is_none());
        assert_eq!(store.snapshot(), snapshot);

        let mut updated = initial;
        updated.security.cluster_key = LanxConfig::generate_cluster_key();
        std::fs::write(&path, updated.to_toml_string().unwrap()).unwrap();
        let (cfg, generation, _) = store.reload_from_disk().await.unwrap();
        assert_eq!(*cfg, updated);
        assert_eq!(generation, snapshot.1 + 1);
    }
}
