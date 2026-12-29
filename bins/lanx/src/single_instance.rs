use std::fmt;
use std::io;
use std::path::Path;

#[cfg(windows)]
use std::os::windows::io::{FromRawHandle, OwnedHandle};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, SetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
        ERROR_SUCCESS,
    },
    System::Threading::CreateMutexW,
};

#[derive(Debug)]
pub enum SingleInstanceError {
    AlreadyRunning,
    CreateMutex(io::Error),
}

impl fmt::Display for SingleInstanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("lanx daemon is already running for this config"),
            Self::CreateMutex(error) => write!(f, "could not create lanx daemon mutex: {error}"),
        }
    }
}

impl std::error::Error for SingleInstanceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyRunning => None,
            Self::CreateMutex(error) => Some(error),
        }
    }
}

#[derive(Debug)]
pub(crate) struct SingleInstanceGuard {
    // OwnedHandle closes the mutex handle on drop.
    #[cfg(windows)]
    _handle: OwnedHandle,
}

impl SingleInstanceGuard {
    pub(crate) fn for_config(cfg_path: &Path) -> Result<Self, SingleInstanceError> {
        #[cfg(windows)]
        {
            Self::acquire(&single_instance_mutex_name(cfg_path))
        }
        #[cfg(not(windows))]
        {
            let _ = cfg_path;
            Ok(Self {})
        }
    }

    #[cfg(windows)]
    fn acquire(name: &str) -> Result<Self, SingleInstanceError> {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // Keep the named mutex alive without taking thread-affine ownership of it.
        unsafe {
            SetLastError(ERROR_SUCCESS);
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            let error = GetLastError();
            if handle.is_null() {
                return Err(mutex_creation_error(error));
            }
            if error == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return Err(SingleInstanceError::AlreadyRunning);
            }
            Ok(Self {
                _handle: OwnedHandle::from_raw_handle(handle),
            })
        }
    }
}

#[cfg(windows)]
fn mutex_creation_error(error: u32) -> SingleInstanceError {
    // CreateMutexW requests full access when opening an existing mutex. A
    // higher-integrity tray can hold it even when we cannot open a handle.
    match error {
        ERROR_ACCESS_DENIED => SingleInstanceError::AlreadyRunning,
        _ => SingleInstanceError::CreateMutex(io::Error::from_raw_os_error(error as i32)),
    }
}

#[cfg(windows)]
fn single_instance_mutex_name(cfg_path: &Path) -> String {
    let absolute = std::path::absolute(cfg_path).unwrap_or_else(|_| cfg_path.to_path_buf());
    let normalized = absolute
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let hex = blake3::hash(normalized.as_bytes()).to_hex();
    format!("Local\\LanxDaemon_{}", &hex[..16])
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;

    #[test]
    fn mutex_access_denied_is_a_duplicate_but_other_failures_are_preserved() {
        assert!(matches!(
            mutex_creation_error(ERROR_ACCESS_DENIED),
            SingleInstanceError::AlreadyRunning
        ));
        assert!(matches!(
            mutex_creation_error(ERROR_INVALID_HANDLE),
            SingleInstanceError::CreateMutex(error)
                if error.raw_os_error() == Some(ERROR_INVALID_HANDLE as i32)
        ));
    }

    #[test]
    fn mutex_name_normalizes_windows_paths() {
        let name = single_instance_mutex_name(Path::new(r"C:\Lanx Data\config.toml"));
        assert_eq!(
            name,
            single_instance_mutex_name(Path::new("c:/LANX DATA/CONFIG.TOML/"))
        );
        assert_ne!(
            name,
            single_instance_mutex_name(Path::new(r"C:\Lanx Data\other.toml"))
        );

        let relative = Path::new(r".\Lanx Data\config.toml");
        assert_eq!(
            single_instance_mutex_name(relative),
            single_instance_mutex_name(&std::env::current_dir().unwrap().join(relative))
        );
    }

    #[tokio::test]
    async fn mutex_rejects_duplicate_daemon_and_releases_on_drop() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("config.toml");
        // An invalid config keeps this test away from network and mount startup,
        // even if the daemon regresses and tries to read it before locking.
        std::fs::write(&config, "[invalid TOML").unwrap();
        let name = single_instance_mutex_name(&config);
        let guard = SingleInstanceGuard::acquire(&name).unwrap();
        assert!(matches!(
            SingleInstanceGuard::acquire(&name),
            Err(SingleInstanceError::AlreadyRunning)
        ));
        let error = crate::daemon::run_daemon(config, None).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<SingleInstanceError>(),
            Some(SingleInstanceError::AlreadyRunning)
        ));
        drop(guard);
        SingleInstanceGuard::acquire(&name).unwrap();
    }
}
