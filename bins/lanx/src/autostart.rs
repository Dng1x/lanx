use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub registry_key: String,
    pub value_name: String,
    pub command: Option<String>,
    pub exe_path: Option<PathBuf>,
    pub exe_exists: bool,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
}

pub fn format_autostart_command(exe_path: &Path, cfg_path: &Path) -> String {
    let exe = std::path::absolute(exe_path);
    let cfg = std::path::absolute(cfg_path);
    format!(
        "\"{}\" --config \"{}\"",
        exe.as_deref().unwrap_or(exe_path).display(),
        cfg.as_deref().unwrap_or(cfg_path).display()
    )
}

#[cfg(windows)]
pub use windows::{disable, enable, status};

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};

    use anyhow::{bail, Context, Result};
    use windows_sys::Win32::Foundation::{
        LocalFree, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        WIN32_ERROR,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    use super::*;
    use crate::logging::log_path;

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE_NAME: &str = "LanxTray";

    pub fn enable(cfg_path: &Path, exe_path: Option<&Path>) -> Result<AutostartStatus> {
        let exe_path = match exe_path {
            Some(path) => path.to_path_buf(),
            None => std::env::current_exe()
                .context("could not locate the lanx executable")?
                .with_file_name("lanx-tray.exe"),
        };
        enable_at(RUN_KEY, VALUE_NAME, cfg_path, &exe_path)
    }

    pub fn disable(cfg_path: &Path) -> Result<AutostartStatus> {
        disable_at(RUN_KEY, VALUE_NAME, cfg_path)
    }

    pub fn status(cfg_path: &Path) -> Result<AutostartStatus> {
        status_at(RUN_KEY, VALUE_NAME, cfg_path)
    }

    fn enable_at(
        subkey: &str,
        value_name: &str,
        cfg_path: &Path,
        exe_path: &Path,
    ) -> Result<AutostartStatus> {
        let cfg_path = absolute_path(cfg_path)?;
        let exe_path = absolute_path(exe_path)?;
        if !exe_path.is_file() {
            bail!(
                "tray executable missing at {}. Build lanx-tray or pass --exe",
                exe_path.display()
            );
        }
        if !cfg_path.is_file() {
            bail!(
                "config missing at {}. Run lanx --config \"{}\" init first",
                cfg_path.display(),
                cfg_path.display()
            );
        }

        let command = format_autostart_command(&exe_path, &cfg_path);
        let data = wide(&command);
        let data_size = u32::try_from(std::mem::size_of_val(data.as_slice()))?;
        let subkey_wide = wide(subkey);
        let value_wide = wide(value_name);
        let mut key = null_mut();
        registry_result(unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_wide.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut key,
                null_mut(),
            )
        })
        .with_context(|| format!(r"could not open or create HKCU\{subkey}"))?;
        let key = RegistryKey(key);
        registry_result(unsafe {
            RegSetValueExW(
                key.0,
                value_wide.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                data_size,
            )
        })
        .with_context(|| format!(r"could not write HKCU\{subkey}\{value_name}"))?;

        Ok(report(
            subkey,
            value_name,
            cfg_path,
            Some(command),
            Some(exe_path),
        ))
    }

    fn disable_at(subkey: &str, value_name: &str, cfg_path: &Path) -> Result<AutostartStatus> {
        let cfg_path = absolute_path(cfg_path)?;
        let subkey_wide = wide(subkey);
        let mut key = null_mut();
        let result = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_wide.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut key,
            )
        };
        if !is_missing(result) {
            registry_result(result).with_context(|| format!(r"could not open HKCU\{subkey}"))?;
            let key = RegistryKey(key);
            let value = wide(value_name);
            let result = unsafe { RegDeleteValueW(key.0, value.as_ptr()) };
            if !is_missing(result) {
                registry_result(result)
                    .with_context(|| format!(r"could not delete HKCU\{subkey}\{value_name}"))?;
            }
        }
        Ok(report(subkey, value_name, cfg_path, None, None))
    }

    fn status_at(subkey: &str, value_name: &str, cfg_path: &Path) -> Result<AutostartStatus> {
        let command = read_command(subkey, value_name)
            .with_context(|| format!(r"could not read HKCU\{subkey}\{value_name}"))?;
        let (exe, registered_config) = match command.as_deref() {
            Some(command) => command_paths(command)?,
            None => (None, None),
        };
        let cfg_path = absolute_path(registered_config.as_deref().unwrap_or(cfg_path))?;
        Ok(report(subkey, value_name, cfg_path, command, exe))
    }

    fn report(
        subkey: &str,
        value_name: &str,
        config_path: PathBuf,
        command: Option<String>,
        exe_path: Option<PathBuf>,
    ) -> AutostartStatus {
        AutostartStatus {
            enabled: command.is_some(),
            registry_key: format!(r"HKCU\{subkey}"),
            value_name: value_name.to_owned(),
            command,
            exe_exists: exe_path.as_deref().is_some_and(Path::is_file),
            exe_path,
            log_path: log_path(&config_path),
            config_path,
        }
    }

    fn read_command(subkey: &str, value_name: &str) -> Result<Option<String>> {
        let subkey = wide(subkey);
        let value_name = wide(value_name);
        let get_value = |data, size: &mut u32| unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value_name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                data,
                size,
            )
        };
        let mut size = 0;
        let result = get_value(null_mut(), &mut size);
        if is_missing(result) {
            return Ok(None);
        }
        registry_result(result)?;

        loop {
            let mut data = vec![0u16; (size as usize).div_ceil(2).max(1)];
            size = u32::try_from(std::mem::size_of_val(data.as_slice()))?;
            match get_value(data.as_mut_ptr().cast(), &mut size) {
                ERROR_MORE_DATA => continue,
                result if is_missing(result) => return Ok(None),
                result => registry_result(result)?,
            }
            let end = data
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(data.len());
            return Ok(Some(String::from_utf16(&data[..end])?));
        }
    }

    fn command_paths(command: &str) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
        if command.trim().is_empty() {
            return Ok((None, None));
        }
        let command = wide(command);
        let mut count = 0;
        let argv = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
        if argv.is_null() {
            return Err(io::Error::last_os_error()).context("could not parse autostart command");
        }

        // CommandLineToArgvW returns one allocation containing both the array
        // and its NUL-terminated strings. Copy the args before freeing it.
        let args: Vec<_> = unsafe {
            let args = std::slice::from_raw_parts(argv, count as usize)
                .iter()
                .map(|&arg| {
                    let len = (0..).take_while(|&i| *arg.add(i) != 0).count();
                    OsString::from_wide(std::slice::from_raw_parts(arg, len))
                })
                .collect();
            LocalFree(argv.cast());
            args
        };
        let exe = args
            .first()
            .filter(|arg| !arg.is_empty())
            .map(PathBuf::from);
        let cfg = args
            .windows(2)
            .skip(1)
            .find(|pair| pair[0] == "--config" && !pair[1].is_empty())
            .map(|pair| PathBuf::from(&pair[1]));
        Ok((exe, cfg))
    }

    fn absolute_path(path: &Path) -> Result<PathBuf> {
        std::path::absolute(path)
            .with_context(|| format!("could not resolve path {}", path.display()))
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    fn is_missing(result: WIN32_ERROR) -> bool {
        matches!(result, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
    }

    fn registry_result(result: WIN32_ERROR) -> io::Result<()> {
        if result == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(result as i32))
        }
    }

    struct RegistryKey(HKEY);

    impl Drop for RegistryKey {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::os::windows::ffi::OsStrExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Mutex;

        use windows_sys::Win32::System::Registry::{
            RegDeleteKeyW, RegLoadAppKeyW, RegOverridePredefKey, KEY_ALL_ACCESS, REG_PROCESS_APPKEY,
        };

        use super::*;

        static HKCU: Mutex<()> = Mutex::new(());

        struct PrivateHkcu {
            _root: RegistryKey,
        }

        impl PrivateHkcu {
            fn load(dir: &Path) -> Result<Self> {
                let file: Vec<u16> = dir
                    .join("registry.hive")
                    .as_os_str()
                    .encode_wide()
                    .chain([0])
                    .collect();
                let mut root = null_mut();
                registry_result(unsafe {
                    RegLoadAppKeyW(
                        file.as_ptr(),
                        &mut root,
                        KEY_ALL_ACCESS,
                        REG_PROCESS_APPKEY,
                        0,
                    )
                })
                .context("could not load a temporary registry hive")?;
                let root = RegistryKey(root);
                registry_result(unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, root.0) })
                    .context("could not map HKCU to the temporary registry hive")?;
                Ok(Self { _root: root })
            }
        }

        impl Drop for PrivateHkcu {
            fn drop(&mut self) {
                unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, null_mut()) };
            }
        }

        struct TestKey(String);

        impl TestKey {
            fn new() -> Self {
                static SEQ: AtomicU64 = AtomicU64::new(0);
                Self(format!(
                    r"Software\LanxTest_{}_{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed),
                ))
            }

            fn delete(&self) -> io::Result<()> {
                let key = wide(&self.0);
                let result = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr()) };
                if is_missing(result) {
                    return Ok(());
                }
                registry_result(result)
            }
        }

        impl Drop for TestKey {
            fn drop(&mut self) {
                let _ = self.delete();
            }
        }

        #[test]
        fn registry_roundtrip_uses_only_the_isolated_key() {
            let _registry = HKCU.lock().unwrap();
            let temp = tempfile::tempdir().unwrap();
            let _private_hkcu = PrivateHkcu::load(temp.path()).unwrap();
            let key = TestKey::new();
            let exe = temp.path().join("Lanx Tray.exe");
            let cfg = temp.path().join("Lanx Config.toml");
            let other_cfg = temp.path().join("other/config.toml");
            fs::write(&exe, b"").unwrap();
            fs::write(&cfg, b"").unwrap();

            assert!(!disable_at(&key.0, VALUE_NAME, &cfg).unwrap().enabled);
            let enabled = enable_at(&key.0, VALUE_NAME, &cfg, &exe).unwrap();
            assert!(enabled.enabled);
            assert_eq!(enabled.registry_key, format!(r"HKCU\{}", key.0));
            assert_eq!(enabled.value_name, VALUE_NAME);

            let status = status_at(&key.0, VALUE_NAME, &other_cfg).unwrap();
            assert!(status.enabled);
            assert!(status.exe_exists);
            assert_eq!(status.exe_path.as_deref(), Some(exe.as_path()));
            assert_eq!(status.command, enabled.command);
            assert_eq!(status.config_path, cfg);
            assert_eq!(status.log_path, temp.path().join("logs/lanx.log"));

            fs::remove_file(&exe).unwrap();
            assert!(!status_at(&key.0, VALUE_NAME, &cfg).unwrap().exe_exists);
            assert!(!disable_at(&key.0, VALUE_NAME, &cfg).unwrap().enabled);
            let disabled = status_at(&key.0, VALUE_NAME, &cfg).unwrap();
            assert!(!disabled.enabled);
            assert_eq!(disabled.command, None);
            assert_eq!(disabled.log_path, log_path(&cfg));
            assert!(!disable_at(&key.0, VALUE_NAME, &cfg).unwrap().enabled);
            key.delete().unwrap();
        }

        #[test]
        fn enable_requires_existing_executable_and_config() {
            let _registry = HKCU.lock().unwrap();
            let temp = tempfile::tempdir().unwrap();
            let _private_hkcu = PrivateHkcu::load(temp.path()).unwrap();
            let key = TestKey::new();
            let exe = temp.path().join("lanx-tray.exe");
            let cfg = temp.path().join("config.toml");

            let error = enable_at(&key.0, VALUE_NAME, &cfg, &exe).unwrap_err();
            assert!(error.to_string().contains("pass --exe"));
            fs::write(&exe, b"").unwrap();
            let error = enable_at(&key.0, VALUE_NAME, &cfg, &exe).unwrap_err();
            assert!(error.to_string().contains("init first"));
            assert!(!status_at(&key.0, VALUE_NAME, &cfg).unwrap().enabled);
        }
    }
}

#[cfg(not(windows))]
pub use unsupported::{disable, enable, status};

#[cfg(not(windows))]
mod unsupported {
    use super::*;

    pub fn enable(cfg_path: &Path, _exe_path: Option<&Path>) -> anyhow::Result<AutostartStatus> {
        status(cfg_path)
    }

    pub fn disable(cfg_path: &Path) -> anyhow::Result<AutostartStatus> {
        status(cfg_path)
    }

    pub fn status(_cfg_path: &Path) -> anyhow::Result<AutostartStatus> {
        anyhow::bail!("lanx autostart is only supported on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_quoted_absolute_executable_and_config_paths() {
        let exe = Path::new("Lanx Program Files/lanx-tray.exe");
        let cfg = Path::new("Lanx User Data/config.toml");
        let exe_absolute = std::path::absolute(exe).unwrap();
        let cfg_absolute = std::path::absolute(cfg).unwrap();
        assert!(exe_absolute.is_absolute() && cfg_absolute.is_absolute());
        assert_eq!(
            format_autostart_command(exe, cfg),
            format!(
                "\"{}\" --config \"{}\"",
                exe_absolute.display(),
                cfg_absolute.display()
            )
        );
    }
}
