use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use tracing_subscriber::{fmt::MakeWriter, EnvFilter};

use crate::daemon::config_dir;

pub const DEFAULT_MAX_BYTES: u64 = 5 * 1024 * 1024;

pub fn log_path(cfg_path: &Path) -> PathBuf {
    config_dir(cfg_path).join("logs").join("lanx.log")
}

pub fn env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
}

#[derive(Clone)]
pub struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingFileInner>>,
}

struct RotatingFileInner {
    path: PathBuf,
    backup_path: PathBuf,
    max_bytes: u64,
}

impl RotatingFileWriter {
    pub fn new(path: impl AsRef<Path>, max_bytes: u64) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        open_log(path)?;

        let mut backup = path.as_os_str().to_os_string();
        backup.push(".1");
        Ok(Self {
            inner: Arc::new(Mutex::new(RotatingFileInner {
                path: path.to_path_buf(),
                backup_path: PathBuf::from(backup),
                max_bytes,
            })),
        })
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, RotatingFileInner>> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("lanx log writer lock poisoned"))
    }
}

impl RotatingFileInner {
    fn file_for_write(&self, incoming: usize) -> io::Result<File> {
        // Open the current path for each entry so a later write observes any
        // rotation performed by another process using this log directory.
        let mut file = open_log(&self.path)?;
        let size = file.metadata()?.len();
        if size > 0 && size.saturating_add(incoming as u64) > self.max_bytes {
            file.flush()?;
            drop(file);
            fs::rename(&self.path, &self.backup_path)?;
            file = open_log(&self.path)?;
        }
        Ok(file)
    }
}

fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = self.lock()?;
        inner.file_for_write(buf.len())?.write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let inner = self.lock()?;
        inner.file_for_write(buf.len())?.write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Entries are written directly to unbuffered files.
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_parent_directories_and_writes_tracing_events() {
        let temp = tempfile::tempdir().unwrap();
        let path = log_path(&temp.path().join("nested/config.toml"));
        let writer = RotatingFileWriter::new(&path, DEFAULT_MAX_BYTES).unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || tracing::info!("test log entry"));

        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("test log entry"));
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn rotates_after_threshold_and_replaces_previous_backup() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lanx.log");
        let backup = temp.path().join("lanx.log.1");
        let mut writer = RotatingFileWriter::new(&path, 7).unwrap();
        writer.write_all(b"first!\n").unwrap();
        assert!(!backup.exists());

        writer.make_writer().write_all(b"second\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second\n");
        assert_eq!(fs::read(&backup).unwrap(), b"first!\n");

        writer.write_all(b"newest\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"newest\n");
        assert_eq!(fs::read(&backup).unwrap(), b"second\n");
    }

    #[test]
    fn preserves_a_complete_oversized_entry_and_existing_log() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lanx.log");
        fs::write(&path, b"old\n").unwrap();
        let mut writer = RotatingFileWriter::new(&path, 4).unwrap();
        writer.write_all(b"long entry\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"long entry\n");
        assert_eq!(fs::read(temp.path().join("lanx.log.1")).unwrap(), b"old\n");
    }
}
