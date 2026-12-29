use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use lanx_proto::rpc::*;
use lanx_proto::{EngineControl, LanxConfig, LanxError, PlatformKind};
use tokio::process::Command;

use crate::mounts::openable_drive;
use crate::LanxEngine;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const BINARY_PATH: &str = "/data/local/tmp/lanx";
const CONFIG_PATH: &str = "/data/local/tmp/lanx.toml";
const ANDROID_BUILD_PATH: &str = "aarch64-unknown-linux-musl/release/lanx";

fn existing_env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|path| path.is_file())
}

pub fn adb_binary_path() -> Option<PathBuf> {
    if let Some(path) = existing_env_path("LANX_ADB_PATH") {
        return Some(path);
    }

    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let packages = PathBuf::from(local).join("Microsoft/WinGet/Packages");
        let known = packages.join(
            "Google.PlatformTools_Microsoft.Winget.Source_8wekyb3d8bbwe/platform-tools/adb.exe",
        );
        if known.is_file() {
            return Some(known);
        }
        if let Ok(entries) = packages.read_dir() {
            let mut paths: Vec<_> = entries
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("Google.PlatformTools")
                })
                .map(|entry| entry.path().join("platform-tools/adb.exe"))
                .filter(|path| path.is_file())
                .collect();
            paths.sort();
            if let Some(path) = paths.pop() {
                return Some(path);
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    let executable = if cfg!(windows) { "adb.exe" } else { "adb" };
    std::env::split_paths(&path)
        .map(|dir| dir.join(executable))
        .find(|adb| adb.is_file())
}

pub fn locate_android_binary() -> Option<PathBuf> {
    if let Some(path) = existing_env_path("LANX_ANDROID_BINARY") {
        return Some(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("lanx-android-arm64");
        if sibling.is_file() {
            return Some(sibling);
        }
        if let Some(dir) = exe.parent() {
            for parent in dir.ancestors().skip(1).take(2) {
                let path = parent.join(ANDROID_BUILD_PATH);
                if path.is_file() {
                    return Some(path);
                }
            }
        }
    }
    let path = std::env::current_dir()
        .ok()?
        .join("target")
        .join(ANDROID_BUILD_PATH);
    path.is_file().then_some(path)
}

pub fn parse_adb_version(stdout: &str) -> (Option<String>, bool) {
    let modern = stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Version ")
            .and_then(|version| version.split_whitespace().next())
    });
    let supported = modern
        .and_then(|version| version.split('.').next())
        .and_then(|major| major.parse::<u32>().ok())
        .is_some_and(|major| major >= 33);
    let version = modern.or_else(|| {
        stdout
            .lines()
            .find_map(|line| line.trim().strip_prefix("Android Debug Bridge version "))
    });
    (version.map(str::to_owned), supported)
}

pub fn parse_adb_devices(stdout: &str) -> Vec<AdbConnectedDevice> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with("List of devices attached") || line.starts_with('*') {
                return None;
            }
            let mut fields = line.split_whitespace();
            let serial = fields.next()?.to_owned();
            let mut state = fields.next()?.to_owned();
            if state == "no" && fields.next() == Some("permissions") {
                state = "no permissions".to_owned();
            }
            let mut device = AdbConnectedDevice {
                serial,
                state,
                model: None,
                device: None,
                transport_id: None,
            };
            for (key, value) in fields.filter_map(|field| field.split_once(':')) {
                match key {
                    "model" => device.model = Some(value.to_owned()),
                    "device" => device.device = Some(value.to_owned()),
                    "transport_id" => device.transport_id = Some(value.to_owned()),
                    _ => {}
                }
            }
            Some(device)
        })
        .collect()
}

pub fn parse_adb_mdns_services(stdout: &str) -> Vec<AdbMdnsService> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let instance = fields.next()?;
            let service_type = fields.next()?;
            let addr = fields.next()?;
            if !service_type.starts_with("_adb")
                || !service_type.trim_end_matches('.').ends_with("._tcp")
            {
                return None;
            }
            Some(AdbMdnsService {
                instance: instance.to_owned(),
                service_type: service_type.to_owned(),
                addr: addr.to_owned(),
            })
        })
        .collect()
}

async fn adb_output(
    adb: &Path,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    operation: &str,
    timeout: Duration,
) -> Result<String, LanxError> {
    let mut command = Command::new(adb);
    command
        .args(args)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    let result = tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| LanxError::Timeout(operation.to_owned()))??;
    if !result.status.success() {
        // Arguments and command output can contain a pairing code or provisioning config.
        return Err(LanxError::Other(format!(
            "{operation} failed ({})",
            result.status
        )));
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
}

pub async fn status() -> AndroidAdbStatusResponse {
    let binary = locate_android_binary();
    let adb = adb_binary_path();
    let mut status = AndroidAdbStatusResponse {
        adb_available: adb.is_some(),
        adb_path: adb.as_ref().map(|path| path.display().to_string()),
        adb_version: None,
        adb_supported: false,
        adb_error: None,
        binary_available: binary.is_some(),
        binary_path: binary.map(|path| path.display().to_string()),
        connected_devices: Vec::new(),
        mdns_services: Vec::new(),
    };
    let Some(adb) = adb else {
        status.adb_error = Some("Android platform-tools adb was not found".to_owned());
        return status;
    };
    match adb_output(&adb, ["version"], "adb version", COMMAND_TIMEOUT).await {
        Ok(stdout) => (status.adb_version, status.adb_supported) = parse_adb_version(&stdout),
        Err(error) => {
            status.adb_error = Some(error.to_string());
            return status;
        }
    }
    match adb_output(&adb, ["devices", "-l"], "adb devices", COMMAND_TIMEOUT).await {
        Ok(stdout) => status.connected_devices = parse_adb_devices(&stdout),
        Err(error) => status.adb_error = Some(error.to_string()),
    }
    if status.adb_supported {
        match adb_output(&adb, ["mdns", "services"], "adb mDNS", COMMAND_TIMEOUT).await {
            Ok(stdout) => status.mdns_services = parse_adb_mdns_services(&stdout),
            Err(error) => {
                status.adb_error.get_or_insert_with(|| error.to_string());
            }
        }
    } else {
        status.adb_error =
            Some("Wireless ADB requires Android platform-tools 33 or newer".to_owned());
    }
    status
}

async fn modern_adb() -> Result<PathBuf, LanxError> {
    let adb = adb_binary_path()
        .ok_or_else(|| LanxError::unsupported("Android platform-tools adb was not found"))?;
    let output = adb_output(&adb, ["version"], "adb version", COMMAND_TIMEOUT).await?;
    if !parse_adb_version(&output).1 {
        return Err(LanxError::unsupported(
            "Wireless ADB requires Android platform-tools 33 or newer",
        ));
    }
    Ok(adb)
}

fn validate_addr(addr: &str) -> Result<(), LanxError> {
    addr.parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 0)
        .map(|_| ())
        .ok_or_else(|| LanxError::invalid_request("expected an IP address and port"))
}

fn default_device_name(model: Option<&str>) -> &str {
    model
        .map(str::trim)
        .filter(|name| safe_device_name(name))
        .unwrap_or("android-device")
}

fn safe_device_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.'))
}

pub async fn pair(addr: &str, code: &str) -> Result<AndroidAdbPairResponse, LanxError> {
    validate_addr(addr)?;
    if code.is_empty() || !code.bytes().all(|ch| ch.is_ascii_digit()) {
        return Err(LanxError::invalid_request(
            "pairing code must contain only digits",
        ));
    }
    let adb = modern_adb().await?;
    let result = adb_output(&adb, ["pair", addr, code], "adb pair", COMMAND_TIMEOUT).await;
    // Do not return raw adb output from an operation that receives credentials.
    Ok(match result {
        Ok(output) if output.contains("Successfully paired") => AndroidAdbPairResponse {
            ok: true,
            message: "Android device paired".to_owned(),
        },
        Ok(_) => AndroidAdbPairResponse {
            ok: false,
            message: "ADB did not confirm pairing".to_owned(),
        },
        Err(error) => AndroidAdbPairResponse {
            ok: false,
            message: error.to_string(),
        },
    })
}

async fn shell(
    adb: &Path,
    serial: &str,
    script: &str,
    operation: &str,
) -> Result<String, LanxError> {
    let encoded = STANDARD.encode(script);
    let command = format!("printf '%s' '{encoded}' | base64 -d | sh");
    adb_output(
        adb,
        ["-s", serial, "shell", &command],
        operation,
        COMMAND_TIMEOUT,
    )
    .await
}

fn android_config(host: &LanxConfig, name: &str, top: Option<&str>) -> Result<String, LanxError> {
    let mut cfg = LanxConfig::default();
    cfg.node.device_name = name.to_owned();
    cfg.security.cluster_key = host.security.cluster_key.clone();
    cfg.kvm.topology.neighbors.insert(
        "top".to_owned(),
        top.unwrap_or(&host.node.device_name).to_owned(),
    );
    Ok(cfg.to_toml_string()?)
}

// Only recognize LANX instances launched from the provisioned path. A running
// process may still reference the previous executable after an atomic update.
const PROCESS_FUNCTION: &str = r#"
lanx_pids() {
    for pid in $(pidof lanx 2>/dev/null || ps -A -o PID,NAME | awk '$2 == "lanx" {print $1}'); do
        case "$(readlink "/proc/$pid/exe" 2>/dev/null)" in
            /data/local/tmp/lanx|'/data/local/tmp/lanx (deleted)') echo "$pid" ;;
        esac
    done
}
"#;

pub async fn wake(
    req: AndroidAdbWakeRequest,
    host_cfg: &LanxConfig,
    engine: &LanxEngine,
) -> Result<AndroidAdbWakeResponse, LanxError> {
    if let Some(addr) = req.addr.as_deref() {
        validate_addr(addr)?;
    }
    let serial = req
        .serial
        .as_deref()
        .or(req.addr.as_deref())
        .filter(|serial| {
            !serial.is_empty()
                && serial.bytes().all(|ch| {
                    ch.is_ascii_alphanumeric()
                        || matches!(ch, b'.' | b'-' | b'_' | b':' | b'[' | b']' | b'%')
                })
        })
        .ok_or_else(|| {
            LanxError::invalid_request("expected an ADB serial or an IP address and port")
        })?;
    let name = req.device_name.as_deref().map(str::trim);
    if name.is_some_and(|name| !safe_device_name(name)) {
        return Err(LanxError::invalid_request("invalid Android device name"));
    }
    let drive = req
        .assign_drive
        .as_deref()
        .map(openable_drive)
        .transpose()?;
    let adb = modern_adb().await?;
    let mut response = AndroidAdbWakeResponse {
        ok: false,
        serial: Some(serial.to_owned()),
        device_name: name.map(str::to_owned),
        pid: None,
        mesh_online: false,
        node_id: None,
        steps: Vec::new(),
        message: String::new(),
    };

    let result = async {
        if let Some(addr) = req.addr.as_deref() {
            let output = adb_output(&adb, ["connect", addr], "adb connect", COMMAND_TIMEOUT).await?;
            if !output.starts_with("connected to ") && !output.starts_with("already connected to ") {
                return Err(LanxError::Other("ADB did not confirm the connection".to_owned()));
            }
            response.steps.push("adb_connected".to_owned());
        }
        let has_binary = shell(&adb, serial,
            "[ -x /data/local/tmp/lanx ] && echo YES || echo NO", "check Android binary").await? == "YES";
        if !has_binary || req.push_binary {
            let binary = locate_android_binary().ok_or_else(|| LanxError::invalid_request("ARM64 Android LANX binary was not found"))?;
            adb_output(&adb, [
                OsStr::new("-s"), OsStr::new(serial), OsStr::new("push"),
                binary.as_os_str(), OsStr::new("/data/local/tmp/lanx.new"),
            ], "push Android binary", Duration::from_secs(60)).await?;
            shell(&adb, serial,
                "chmod 755 /data/local/tmp/lanx.new && mv -f /data/local/tmp/lanx.new /data/local/tmp/lanx",
                "install Android binary").await?;
            response.steps.push("binary_pushed".to_owned());
        }

        let has_config = shell(&adb, serial,
            "[ -f /data/local/tmp/lanx.toml ] && echo YES || echo NO", "check Android config").await? == "YES";
        let name = match name {
            Some(name) => name.to_owned(),
            None => {
                let model = shell(&adb, serial, "getprop ro.product.model", "read Android model").await;
                default_device_name(model.as_deref().ok()).to_owned()
            }
        };
        response.device_name = Some(name.clone());
        if !has_config || req.sync_config {
            let config = STANDARD.encode(android_config(host_cfg, &name, req.neighbor_top.as_deref().map(str::trim).filter(|s| !s.is_empty()))?);
            let script = format!(
                "umask 077; printf '%s' '{config}' | base64 -d > {CONFIG_PATH}.new && chmod 600 {CONFIG_PATH}.new && mv -f {CONFIG_PATH}.new {CONFIG_PATH}"
            );
            // Send provisioning material on stdin so the key is absent from process arguments.
            write_remote_config(&adb, serial, &script).await?;
            response.steps.push("config_synced".to_owned());
        }

        let restart = if req.push_binary || req.sync_config {
            r#"for pid in $pids; do kill "$pid" || exit 1; done
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    [ -z "$(lanx_pids)" ] && break
    sleep 0.2
done
[ -z "$(lanx_pids)" ] || exit 1
pids=""
"#
        } else { "" };
        let script = format!(r#"{PROCESS_FUNCTION}
pids="$(lanx_pids)"
{restart}
if [ -z "$pids" ]; then
    subcommand=daemon
    {BINARY_PATH} daemon --help >/dev/null 2>&1 || subcommand=up
    if command -v setsid >/dev/null 2>&1; then
        setsid nohup {BINARY_PATH} "$subcommand" --config {CONFIG_PATH} >/data/local/tmp/lanx.log 2>&1 </dev/null &
    else
        nohup {BINARY_PATH} "$subcommand" --config {CONFIG_PATH} >/data/local/tmp/lanx.log 2>&1 </dev/null &
    fi
    pid=$!
    sleep 0.2
    kill -0 "$pid" 2>/dev/null || exit 1
    echo "$pid"
else
    printf '%s\n' "$pids"
fi"#);
        let pids = shell(&adb, serial, &script, "start Android LANX").await?;
        response.pid = pids.split_whitespace().find_map(|pid| pid.parse().ok());
        if response.pid.is_none() {
            return Err(LanxError::Other("could not determine the Android LANX PID".to_owned()));
        }
        response.steps.push("daemon_running".to_owned());

        let serial_addr = req.addr.as_deref().or_else(|| serial.parse::<SocketAddr>().is_ok().then_some(serial))
            .and_then(|address| address.parse::<SocketAddr>().ok());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(Ok(devices)) = tokio::time::timeout_at(deadline, engine.list_devices(ListDevicesRequest::default())).await {
            let peers: Vec<_> = devices.devices.iter().filter(|device| {
                !device.is_self && device.platform == PlatformKind::Android && device.status == PeerStatus::Connected
            }).collect();
            let matching: Vec<_> = peers.iter().filter(|device| {
                device.device_name.eq_ignore_ascii_case(&name) || serial_addr.is_some_and(|address| {
                    device.addrs.iter().any(|addr| addr.parse::<SocketAddr>().is_ok_and(|addr| addr.ip() == address.ip()))
                })
            }).collect();
            if let [device] = matching.as_slice() {
                response.node_id = Some(device.node_id);
                response.device_name = Some(device.device_name.clone());
                response.mesh_online = true;
                response.steps.push("mesh_online".to_owned());
                break;
            }
            tokio::time::sleep_until((tokio::time::Instant::now() + Duration::from_millis(400)).min(deadline)).await;
            if tokio::time::Instant::now() >= deadline { break; }
        }
        if let Some(drive) = drive {
            let actual_name = response.device_name.as_deref().unwrap_or(&name);
            let selector = response.node_id.map(|id| id.to_string()).unwrap_or_else(|| actual_name.to_owned());
            let result = engine.assign_android_drive(selector, actual_name, drive.clone(), req.drive_label).await?;
            response.steps.push("drive_configured".to_owned());
            if let Some(mount) = result.mounts.iter().find(|mount| mount.drive == drive && mount.enabled) {
                if mount.state == MountRuntimeState::Mounted {
                    response.steps.push("drive_mounted".to_owned());
                } else {
                    response.message = mount.message.clone().unwrap_or_else(|| format!("Drive {drive} saved with state {:?}", mount.state));
                }
            }
        }
        Ok::<_, LanxError>(())
    }.await;

    match result {
        Ok(()) => {
            response.ok = true;
            if response.message.is_empty() {
                response.message = if response.mesh_online {
                    "Android LANX is online"
                } else {
                    "Android LANX is running. Mesh connection is pending"
                }
                .to_owned();
            }
        }
        Err(error) => response.message = error.to_string(),
    }
    Ok(response)
}

async fn write_remote_config(adb: &Path, serial: &str, script: &str) -> Result<(), LanxError> {
    use tokio::io::AsyncWriteExt;

    let mut command = Command::new(adb);
    command
        .args(["-s", serial, "shell", "-T", "base64 -d | sh"])
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    let mut child = command.spawn()?;
    let encoded = STANDARD.encode(script);
    let status = tokio::time::timeout(COMMAND_TIMEOUT, async {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(encoded.as_bytes()).await?;
        }
        child.wait().await
    })
    .await
    .map_err(|_| LanxError::Timeout("write Android config".to_owned()))??;
    if !status.success() {
        return Err(LanxError::Other(
            "could not write Android config".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adb_versions_distinguish_protocol_version_from_platform_tools() {
        assert_eq!(
            parse_adb_version("Android Debug Bridge version 1.0.41\nVersion 37.0.3-123\n"),
            (Some("37.0.3-123".into()), true)
        );
        assert_eq!(
            parse_adb_version("Android Debug Bridge version 1.0.26"),
            (Some("1.0.26".into()), false)
        );
        assert!(!parse_adb_version("Version 32.1.0").1);
        assert!(parse_adb_version("Version 33.0.0").1);
        assert_eq!(parse_adb_version(""), (None, false));
    }

    #[test]
    fn adb_devices_and_mdns_accept_windows_line_endings_and_whitespace() {
        let devices = parse_adb_devices("List of devices attached\r\n127.0.0.1:33901\tdevice product:p model:Pixel device:tablet transport_id:9\r\nUSB58 offline\r\nUSB59 no permissions (test)\r\n");
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].serial, "127.0.0.1:33901");
        assert_eq!(devices[0].model.as_deref(), Some("Pixel"));
        assert_eq!(devices[0].device.as_deref(), Some("tablet"));
        assert_eq!(devices[0].transport_id.as_deref(), Some("9"));
        assert_eq!(devices[1].state, "offline");
        assert_eq!(devices[2].state, "no permissions");
        let services = parse_adb_mdns_services("List of discovered mdns services\r\nadb-a\t_adb-tls-connect._tcp\t192.0.2.1:5555\nadb-b  _adb-tls-pairing._tcp  [::1]:32945");
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].instance, "adb-a");
        assert_eq!(services[0].addr, "192.0.2.1:5555");
        assert_eq!(services[1].addr, "[::1]:32945");
    }

    #[test]
    fn android_name_uses_only_a_safe_model_or_neutral_fallback() {
        assert_eq!(default_device_name(Some(" Test Tablet ")), "Test Tablet");
        for model in [None, Some(""), Some("   "), Some("bad/model")] {
            assert_eq!(default_device_name(model), "android-device");
        }
    }

    #[test]
    fn validates_inputs_and_builds_a_clean_server_side_config() {
        assert!(validate_addr("192.0.2.1:38888").is_ok());
        assert!(validate_addr("[::1]:38888").is_ok());
        assert!(validate_addr("192.0.2.1:0").is_err());
        assert!(validate_addr("tablet.local:38888").is_err());
        assert!(safe_device_name("Pixel 平板-1"));
        assert!(!safe_device_name("Pixel; echo invalid"));
        let mut host = LanxConfig::default();
        host.node.device_name = "Desktop".into();
        host.security.cluster_key = "synthetic-key".into();
        host.network.static_peers.push("192.0.2.1:38888".into());
        let cfg =
            LanxConfig::from_toml_str(&android_config(&host, "Tablet", None).unwrap()).unwrap();
        assert_eq!(cfg.node.device_name, "Tablet");
        assert_eq!(cfg.security.cluster_key, "synthetic-key");
        assert_eq!(cfg.kvm.topology.neighbors["top"], "Desktop");
        assert!(cfg.network.static_peers.is_empty());
    }
}
