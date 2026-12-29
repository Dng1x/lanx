use std::path::{Path, PathBuf};

use lanx_proto::rpc::AutostartStatus;
use lanx_proto::LanxError;

pub fn format_autostart_command(tray_exe: &Path, config_path: &Path) -> String {
    format!(
        "\"{}\" --config \"{}\"",
        tray_exe.display(),
        config_path.display()
    )
}

fn sibling_tray_executable(current: PathBuf) -> PathBuf {
    let sibling = current.with_file_name("lanx-tray.exe");
    if sibling.is_file() {
        sibling
    } else {
        current
    }
}

pub fn resolve_tray_executable() -> PathBuf {
    std::env::current_exe()
        .map(sibling_tray_executable)
        .unwrap_or_else(|_| PathBuf::from("lanx-tray.exe"))
}

#[cfg(any(windows, test))]
fn startup_command(executable: &Path, config_path: &Path) -> String {
    let mut command = format_autostart_command(executable, config_path);
    if executable
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("lanx.exe"))
    {
        command.push_str(" up");
    }
    command
}

#[cfg(windows)]
mod platform {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::w;
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::*;

    use super::*;

    const RUN_KEY: windows_sys::core::PCWSTR =
        w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    const VALUE: windows_sys::core::PCWSTR = w!("LanxTray");

    fn expected_command(config_path: &Path) -> String {
        let path = std::path::absolute(config_path).unwrap_or_else(|_| config_path.to_path_buf());
        startup_command(&resolve_tray_executable(), &path)
    }

    fn read_command() -> io::Result<Option<String>> {
        let mut size = 0;
        let result = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                RUN_KEY,
                VALUE,
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                &mut size,
            )
        };
        match result {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
            ERROR_SUCCESS => {}
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
        loop {
            let mut command = vec![0u16; (size as usize).div_ceil(2).max(1)];
            let result = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    RUN_KEY,
                    VALUE,
                    RRF_RT_REG_SZ,
                    null_mut(),
                    command.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            match result {
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => continue,
                ERROR_SUCCESS => {
                    let end = command
                        .iter()
                        .position(|&ch| ch == 0)
                        .unwrap_or(command.len());
                    return Ok(Some(String::from_utf16_lossy(&command[..end])));
                }
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
    }

    pub fn get_autostart_status(config_path: &Path) -> AutostartStatus {
        let expected = expected_command(config_path);
        let (command, in_sync) = match read_command() {
            Ok(command) => {
                let in_sync = command.as_deref() == Some(expected.as_str());
                (command, in_sync)
            }
            Err(error) => {
                tracing::warn!(%error, "could not read Windows autostart");
                (None, false)
            }
        };
        AutostartStatus {
            supported: true,
            enabled: command.is_some(),
            command,
            expected_command: Some(expected),
            in_sync,
        }
    }

    pub fn set_autostart(config_path: &Path, enabled: bool) -> Result<AutostartStatus, LanxError> {
        let mut key = null_mut();
        let result = unsafe {
            if enabled {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    RUN_KEY,
                    0,
                    null(),
                    0,
                    KEY_SET_VALUE,
                    null(),
                    &mut key,
                    null_mut(),
                )
            } else {
                RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY, 0, KEY_SET_VALUE, &mut key)
            }
        };
        match result {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND if !enabled => {
                return Ok(get_autostart_status(config_path))
            }
            ERROR_SUCCESS => {}
            code => return Err(io::Error::from_raw_os_error(code as i32).into()),
        }
        let result = unsafe {
            let result = if enabled {
                let command: Vec<_> = expected_command(config_path)
                    .encode_utf16()
                    .chain([0])
                    .collect();
                RegSetValueExW(
                    key,
                    VALUE,
                    0,
                    REG_SZ,
                    command.as_ptr().cast(),
                    (command.len() * 2) as u32,
                )
            } else {
                RegDeleteValueW(key, VALUE)
            };
            RegCloseKey(key);
            result
        };
        if result != ERROR_SUCCESS && (enabled || result != ERROR_FILE_NOT_FOUND) {
            return Err(io::Error::from_raw_os_error(result as i32).into());
        }
        Ok(get_autostart_status(config_path))
    }
}

#[cfg(windows)]
pub use platform::{get_autostart_status, set_autostart};

#[cfg(not(windows))]
pub fn get_autostart_status(_config_path: &Path) -> AutostartStatus {
    AutostartStatus::default()
}

#[cfg(not(windows))]
pub fn set_autostart(config_path: &Path, _enabled: bool) -> Result<AutostartStatus, LanxError> {
    Ok(get_autostart_status(config_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_quotes_both_paths() {
        let tray = Path::new("C:\\Program Files\\LANX\\lanx-tray.exe");
        let config = Path::new("D:\\My Settings\\config.toml");
        assert_eq!(
            format_autostart_command(tray, config),
            r#""C:\Program Files\LANX\lanx-tray.exe" --config "D:\My Settings\config.toml""#
        );
    }

    #[test]
    fn sibling_tray_is_preferred_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("lanx.exe");
        assert_eq!(sibling_tray_executable(current.clone()), current);
        let tray = dir.path().join("lanx-tray.exe");
        std::fs::write(&tray, []).unwrap();
        assert_eq!(sibling_tray_executable(current), tray);
    }

    #[test]
    fn console_fallback_starts_the_daemon() {
        let exe = Path::new("lanx.exe");
        let cfg = Path::new("my config.toml");
        assert_eq!(
            startup_command(exe, cfg),
            r#""lanx.exe" --config "my config.toml" up"#
        );
        let tray = Path::new("lanx-tray.exe");
        assert_eq!(
            startup_command(tray, cfg),
            format_autostart_command(tray, cfg)
        );
    }
}
