//! Native Windows drive mounts backed by LANX's VFS engine.

mod abi;
mod fs;

use std::collections::{HashMap, HashSet};
use std::io;
use std::ptr::null;
use std::sync::{Arc, Mutex, Weak};

use lanx_proto::rpc::{ManagedMountStatus, MountRuntimeState};
use lanx_proto::{EngineControl, LanxError, VfsConfig, VfsMountConfig};
use tokio::runtime::Handle;
use windows_sys::w;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, STATUS_OBJECT_NAME_COLLISION,
};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use self::abi::{security_descriptor, wide, WinFspApi};
use self::fs::MountedDrive;
use crate::mounts::{mount_status, normalize_drive, openable_drive};
use crate::MountController;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ActiveMountInfo {
    pub device: String,
    pub drive: String,
    pub label: String,
}

impl ActiveMountInfo {
    fn desired(mount: &VfsMountConfig) -> Option<Self> {
        Some(Self {
            device: mount.device.clone(),
            drive: normalize_drive(&mount.drive)?,
            label: mount.label.clone().unwrap_or_else(|| mount.device.clone()),
        })
    }
}

type Failure = (MountRuntimeState, String);

#[derive(Default)]
pub struct WinFspMountManager {
    mounts: Vec<MountedDrive>,
    failures: HashMap<ActiveMountInfo, Failure>,
    // The standalone manager keeps its engine alive. The attached controller
    // uses a Weak reference because the engine owns that controller.
    standalone_engine: Option<Arc<dyn EngineControl>>,
}

impl WinFspMountManager {
    /// Mount the enabled drives using the current Tokio runtime.
    pub fn start(
        mounts: &[VfsMountConfig],
        engine: Arc<dyn EngineControl>,
        vfs_cfg: &VfsConfig,
    ) -> Self {
        let mut manager = Self::default();
        if let Ok(runtime) = Handle::try_current() {
            manager.reconcile(mounts, vfs_cfg, &Arc::downgrade(&engine), &runtime);
        }
        manager.standalone_engine = Some(engine);
        manager
    }

    fn reconcile(
        &mut self,
        mounts: &[VfsMountConfig],
        cfg: &VfsConfig,
        engine: &Weak<dyn EngineControl>,
        runtime: &Handle,
    ) -> Vec<ManagedMountStatus> {
        if !cfg.enabled {
            self.unmount_all();
            return self.status(mounts, cfg);
        }

        let desired: HashSet<_> = mounts
            .iter()
            .filter(|mount| mount.enabled)
            .filter_map(ActiveMountInfo::desired)
            .collect();
        // Drop all obsolete dispatchers before attempting to reuse any letter.
        self.mounts.retain(|mount| desired.contains(mount.info()));
        self.failures.clear();
        let mut resources = None;
        for info in mounts
            .iter()
            .filter(|mount| mount.enabled)
            .filter_map(ActiveMountInfo::desired)
        {
            if let Some(mounted) = self.mounts.iter().find(|mounted| *mounted.info() == info) {
                mounted.update_config(cfg);
                continue;
            }
            let result = start_drive(&info, engine, runtime, cfg, &mut resources);
            match result {
                Ok(mount) => {
                    tracing::info!(drive = %info.drive, device = %info.device, "mounted WinFsp drive");
                    self.mounts.push(mount);
                }
                Err(failure) => {
                    tracing::warn!(drive = %info.drive, device = %info.device, error = %failure.1, "could not mount WinFsp drive");
                    self.failures.insert(info, failure);
                }
            }
        }
        self.status(mounts, cfg)
    }

    fn status(&self, mounts: &[VfsMountConfig], cfg: &VfsConfig) -> Vec<ManagedMountStatus> {
        mounts
            .iter()
            .map(|mount| {
                let status = match ActiveMountInfo::desired(mount) {
                    None => (
                        MountRuntimeState::Error,
                        Some("invalid drive letter".to_owned()),
                    ),
                    Some(info) => {
                        if self.mounts.iter().any(|mounted| *mounted.info() == info) {
                            (MountRuntimeState::Mounted, None)
                        } else if let Some((state, message)) = self.failures.get(&info) {
                            (*state, Some(message.clone()))
                        } else {
                            (
                                MountRuntimeState::Error,
                                Some("drive has not been reconciled".to_owned()),
                            )
                        }
                    }
                };
                mount_status(mount, cfg, status.0, status.1)
            })
            .collect()
    }

    pub fn active_mounts(&self) -> Vec<ActiveMountInfo> {
        self.mounts
            .iter()
            .map(|drive| drive.info().clone())
            .collect()
    }

    pub fn unmount_all(&mut self) {
        self.mounts.clear();
        self.failures.clear();
    }
}

type MountResources = (Arc<WinFspApi>, Vec<u8>);

fn start_drive(
    info: &ActiveMountInfo,
    engine: &Weak<dyn EngineControl>,
    runtime: &Handle,
    cfg: &VfsConfig,
    resources: &mut Option<Result<MountResources, Failure>>,
) -> Result<MountedDrive, Failure> {
    use MountRuntimeState::{DriveInUse, Error, WinFspUnavailable};

    match drive_available(&info.drive) {
        Ok(true) => {}
        Ok(false) => return Err((DriveInUse, format!("{} is already in use", info.drive))),
        Err(err) => return Err((Error, err.to_string())),
    }
    let resources = resources.get_or_insert_with(|| {
        let api = WinFspApi::load().map_err(|err| (WinFspUnavailable, err.to_string()))?;
        let descriptor = security_descriptor().map_err(|err| (Error, err.to_string()))?;
        Ok((Arc::new(api), descriptor))
    });
    let (api, descriptor) = resources.as_ref().map_err(Clone::clone)?;
    MountedDrive::start(
        info.clone(),
        engine.clone(),
        runtime.clone(),
        Arc::clone(api),
        descriptor.clone(),
        cfg,
    )
    .map_err(|status| {
        let state = if status == STATUS_OBJECT_NAME_COLLISION {
            DriveInUse
        } else {
            Error
        };
        (state, format!("WinFsp returned {status:#010x}"))
    })
}

pub struct WinFspMountController {
    manager: Mutex<WinFspMountManager>,
    engine: Weak<dyn EngineControl>,
    runtime: Handle,
}

impl WinFspMountController {
    pub fn new(engine: &Arc<dyn EngineControl>) -> Self {
        Self {
            manager: Mutex::new(WinFspMountManager::default()),
            engine: Arc::downgrade(engine),
            runtime: Handle::current(),
        }
    }
}

impl MountController for WinFspMountController {
    fn reconcile(&self, mounts: &[VfsMountConfig], vfs_cfg: &VfsConfig) -> Vec<ManagedMountStatus> {
        self.manager.lock().expect("WinFsp manager lock").reconcile(
            mounts,
            vfs_cfg,
            &self.engine,
            &self.runtime,
        )
    }

    fn status(&self, mounts: &[VfsMountConfig], vfs_cfg: &VfsConfig) -> Vec<ManagedMountStatus> {
        self.manager
            .lock()
            .expect("WinFsp manager lock")
            .status(mounts, vfs_cfg)
    }

    fn available_drives(&self) -> Vec<String> {
        (b'D'..=b'Z')
            .map(|letter| format!("{}:", letter as char))
            .filter(|drive| drive_available(drive).unwrap_or(false))
            .collect()
    }

    fn open_drive(&self, drive: &str) -> Result<(), LanxError> {
        let path = wide(&format!("{}\\", openable_drive(drive)?));
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                w!("open"),
                path.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if result as isize <= 32 {
            return Err(LanxError::Other(format!(
                "could not open drive {drive} (ShellExecuteW {})",
                result as isize
            )));
        }
        Ok(())
    }

    fn unmount_all(&self) {
        self.manager
            .lock()
            .expect("WinFsp manager lock")
            .unmount_all();
    }
}

fn drive_available(drive: &str) -> io::Result<bool> {
    let drives = unsafe { GetLogicalDrives() };
    if drives == 0 {
        return Err(io::Error::last_os_error());
    }
    if drives & (1 << (drive.as_bytes()[0] - b'A')) != 0 {
        return Ok(false);
    }
    let mut target = [0u16; 512];
    let drive = wide(drive);
    if unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) } != 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_FILE_NOT_FOUND) => Ok(true),
        Some(ERROR_INSUFFICIENT_BUFFER) => Ok(false),
        _ => Err(error),
    }
}
