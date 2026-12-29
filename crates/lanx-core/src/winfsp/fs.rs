//! Mount ownership and synchronous callbacks invoked by the native WinFsp dispatcher.

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::mem::{offset_of, size_of, size_of_val};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{self, null_mut, NonNull};
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock, Weak};

use lanx_proto::rpc::*;
use lanx_proto::wire::error_code;
use lanx_proto::{EngineControl, LanxError, VfsConfig};
use tokio::runtime::Handle;
use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_CANNOT_DELETE,
    STATUS_DEVICE_NOT_READY, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INTERNAL_ERROR, STATUS_IO_TIMEOUT, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY,
};

use super::abi::*;
use super::ActiveMountInfo;
use crate::vfs;

const SECTOR_SIZE: u16 = 4096;
const FILE_DIRECTORY_FILE: u32 = 0x01;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FSP_CLEANUP_DELETE: u32 = 0x01;
const CASE_SENSITIVE_SEARCH: u32 = 0x01;
const CASE_PRESERVED_NAMES: u32 = 0x02;
const UNICODE_ON_DISK: u32 = 0x04;
const PERSISTENT_ACLS: u32 = 0x08;
const POST_CLEANUP_WHEN_MODIFIED_ONLY: u32 = 0x0400;
const PASS_QUERY_DIRECTORY_FILE_NAME: u32 = 0x2000;

type Fs = *mut FspFileSystem;
type Context = *mut c_void;
type FsResult<T = ()> = Result<T, NTSTATUS>;

pub(super) struct MountedDrive {
    fs: NonNull<FspFileSystem>,
    context: NonNull<DriveContext>,
    dispatcher_started: bool,
}

// The native mount and dispatcher are process-wide. Only the owner starts/stops them,
// and StopDispatcher joins the native threads before the Rust context is dropped.
unsafe impl Send for MountedDrive {}

impl MountedDrive {
    pub fn start(
        info: ActiveMountInfo,
        engine: Weak<dyn EngineControl>,
        runtime: Handle,
        api: Arc<WinFspApi>,
        security_descriptor: Vec<u8>,
        config: &VfsConfig,
    ) -> FsResult<Self> {
        let mut file_system_name = [0; 16];
        file_system_name[..4].copy_from_slice(&[
            b'L' as u16,
            b'A' as u16,
            b'N' as u16,
            b'X' as u16,
        ]);
        let params = FspFsctlVolumeParams {
            version: 0,
            sector_size: SECTOR_SIZE,
            sectors_per_allocation_unit: 1,
            max_component_length: 255,
            volume_creation_time: filetime(vfs::now_ms()),
            volume_serial_number: u32::from(info.drive.as_bytes()[0]),
            transact_timeout: 0,
            irp_timeout: 0,
            irp_capacity: 0,
            // Online metadata and disconnect transitions are cached by the VFS engine.
            file_info_timeout: 0,
            flags: CASE_SENSITIVE_SEARCH
                | CASE_PRESERVED_NAMES
                | UNICODE_ON_DISK
                | PERSISTENT_ACLS
                | POST_CLEANUP_WHEN_MODIFIED_ONLY
                | PASS_QUERY_DIRECTORY_FILE_NAME,
            prefix: [0; 192],
            file_system_name,
            additional_flags: 0,
            volume_info_timeout: 0,
            dir_info_timeout: 0,
            security_timeout: 0,
            stream_info_timeout: 0,
            ea_timeout: 0,
            fsext_control_code: 0,
            reserved32: [0; 1],
            reserved64: [0; 2],
        };
        let context = Box::new(DriveContext {
            info,
            engine,
            runtime,
            api,
            security_descriptor,
            offline_attr_threshold_bytes: AtomicU64::new(config.offline_attr_threshold_bytes),
            max_chunk_bytes: AtomicUsize::new(config.max_read_chunk_bytes.clamp(1, 2_097_152)),
            handles: RwLock::default(),
        });
        let disk_device = wide("WinFsp.Disk");
        let mount_point = wide(&context.info.drive);
        let mut fs = null_mut();
        unsafe {
            check_status((context.api.create)(
                disk_device.as_ptr(),
                &params,
                &INTERFACE,
                &mut fs,
            ))?;
            let fs = NonNull::new(fs).ok_or(STATUS_INTERNAL_ERROR)?;
            // Store the boxed context as a raw owner while the native dispatcher borrows it.
            let context = NonNull::new_unchecked(Box::into_raw(context));
            (*fs.as_ptr()).user_context = context.as_ptr().cast();

            // Own the mount before any fallible step so partial startup is cleaned up as well.
            let mut mounted = Self {
                fs,
                context,
                dispatcher_started: false,
            };
            let api = &mounted.context().api;
            check_status((api.set_mount_point)(fs.as_ptr(), mount_point.as_ptr()))?;
            check_status((api.start_dispatcher)(fs.as_ptr(), 0))?;
            mounted.dispatcher_started = true;
            Ok(mounted)
        }
    }

    pub fn info(&self) -> &ActiveMountInfo {
        &self.context().info
    }

    pub fn update_config(&self, cfg: &VfsConfig) {
        let ctx = self.context();
        ctx.offline_attr_threshold_bytes
            .store(cfg.offline_attr_threshold_bytes, Relaxed);
        ctx.max_chunk_bytes
            .store(cfg.max_read_chunk_bytes.clamp(1, 2_097_152), Relaxed);
    }

    fn context(&self) -> &DriveContext {
        unsafe { self.context.as_ref() }
    }
}

impl Drop for MountedDrive {
    fn drop(&mut self) {
        let api = &self.context().api;
        unsafe {
            if self.dispatcher_started {
                (api.stop_dispatcher)(self.fs.as_ptr());
            }
            (api.remove_mount_point)(self.fs.as_ptr());
            (api.delete)(self.fs.as_ptr());
            drop(Box::from_raw(self.context.as_ptr()));
        }
    }
}

struct DriveContext {
    info: ActiveMountInfo,
    engine: Weak<dyn EngineControl>,
    runtime: Handle,
    api: Arc<WinFspApi>,
    security_descriptor: Vec<u8>,
    offline_attr_threshold_bytes: AtomicU64,
    max_chunk_bytes: AtomicUsize,
    // Guards handle lifetimes and keeps I/O from using an old path during a rename.
    handles: RwLock<HashMap<usize, Box<FileHandle>>>,
}

struct FileHandle {
    vfs_path: String,
    is_dir: bool,
    opens: usize,
    dir_buffer: Mutex<Option<DirectoryBuffer>>,
    delete_on_close: AtomicBool,
    current_size: AtomicU64,
    last_entry: Mutex<VfsEntry>,
}

struct DirectoryBuffer {
    pointer: *mut c_void,
    api: Arc<WinFspApi>,
}

// The opaque buffer is accessed only under the corresponding FileHandle mutex.
unsafe impl Send for DirectoryBuffer {}

impl Drop for DirectoryBuffer {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe { (self.api.delete_directory_buffer)(&mut self.pointer) };
        }
    }
}

impl DriveContext {
    fn engine(&self) -> FsResult<Arc<dyn EngineControl>> {
        self.engine.upgrade().ok_or(STATUS_DEVICE_NOT_READY)
    }

    fn call<T>(&self, future: impl Future<Output = Result<T, LanxError>>) -> FsResult<T> {
        self.runtime.block_on(future).map_err(ntstatus)
    }

    fn stat(&self, path: &str) -> FsResult<VfsEntry> {
        let result = self.call(self.engine()?.vfs_stat(VfsStatRequest {
            device: self.info.device.clone(),
            path: path.to_owned(),
        }));
        match result {
            Ok(response) => Ok(response.entry),
            Err(STATUS_DEVICE_NOT_READY) if path == "/" => Ok(vfs::entry("/", None, true, true)),
            Err(status) => Err(status),
        }
    }

    fn list(&self, path: &str, include_hidden: bool) -> FsResult<Vec<VfsEntry>> {
        let response = self.call(self.engine()?.vfs_list(VfsListRequest {
            device: self.info.device.clone(),
            path: path.to_owned(),
            include_hidden,
        }))?;
        Ok(response.entries)
    }

    fn file_info(&self, entry: &VfsEntry) -> FspFsctlFileInfo {
        let mut attributes = if entry.is_dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_ARCHIVE
        };
        if !entry.is_dir {
            if entry.readonly {
                attributes |= FILE_ATTRIBUTE_READONLY;
            }
            let threshold = self.offline_attr_threshold_bytes.load(Relaxed);
            if !entry.is_virtual && threshold > 0 && entry.size >= threshold {
                attributes |= FILE_ATTRIBUTE_OFFLINE;
            }
        }
        let modified = filetime(entry.modified_unix_ms);
        let unit = u64::from(SECTOR_SIZE);
        FspFsctlFileInfo {
            file_attributes: attributes,
            allocation_size: entry.size.saturating_add(unit - 1) & !(unit - 1),
            file_size: entry.size,
            creation_time: filetime(entry.created_unix_ms),
            last_access_time: modified,
            last_write_time: modified,
            change_time: modified,
            ..Default::default()
        }
    }

    fn register(&self, path: String, entry: &VfsEntry) -> Context {
        let mut handles = self.handles.write().unwrap();
        // WinFsp's direct UserContext is a file node shared by every open of this name.
        if let Some((&key, handle)) = handles.iter_mut().find(|(_, h)| h.vfs_path == path) {
            handle.opens += 1;
            handle.update_entry(entry.clone());
            return key as Context;
        }
        let mut handle = Box::new(FileHandle {
            vfs_path: path,
            is_dir: entry.is_dir,
            opens: 1,
            dir_buffer: Mutex::new(None),
            delete_on_close: AtomicBool::new(false),
            current_size: AtomicU64::new(entry.size),
            last_entry: Mutex::new(entry.clone()),
        });
        let context = ptr::from_mut(handle.as_mut()).cast();
        handles.insert(context as usize, handle);
        context
    }

    fn with_handle<T>(
        &self,
        context: Context,
        f: impl FnOnce(&FileHandle) -> FsResult<T>,
    ) -> FsResult<T> {
        let handles = self.handles.read().unwrap();
        f(handles
            .get(&(context as usize))
            .ok_or(STATUS_INTERNAL_ERROR)?)
    }

    fn close(&self, context: Context) -> FsResult {
        let mut handles = self.handles.write().unwrap();
        let key = context as usize;
        let handle = handles.get_mut(&key).ok_or(STATUS_INTERNAL_ERROR)?;
        handle.opens -= 1;
        if handle.opens == 0 {
            handles.remove(&key);
        }
        Ok(())
    }

    fn can_delete(&self, path: &str) -> FsResult {
        if !path[1..].contains('/')
            || (path.starts_with("/.lanx/") && !path.starts_with("/.lanx/outbox/"))
        {
            return Err(STATUS_CANNOT_DELETE);
        }
        let entry = self.stat(path)?;
        if entry.readonly {
            return Err(STATUS_CANNOT_DELETE);
        }
        if entry.is_dir && !self.list(path, true)?.is_empty() {
            return Err(STATUS_DIRECTORY_NOT_EMPTY);
        }
        Ok(())
    }
}

impl FileHandle {
    fn update_entry(&self, entry: VfsEntry) {
        self.current_size.store(entry.size, Relaxed);
        *self.last_entry.lock().unwrap() = entry;
    }
}

fn filetime(unix_ms: u64) -> u64 {
    unix_ms
        .saturating_mul(10_000)
        .saturating_add(116_444_736_000_000_000)
}

fn check_status(status: NTSTATUS) -> FsResult {
    if status >= 0 {
        Ok(())
    } else {
        Err(status)
    }
}

fn ntstatus(error: LanxError) -> NTSTATUS {
    match error {
        LanxError::Disconnected(_) => STATUS_DEVICE_NOT_READY,
        LanxError::Timeout(_) => STATUS_IO_TIMEOUT,
        LanxError::Rpc(error) => match error.code.as_str() {
            error_code::FILE_NOT_FOUND => STATUS_OBJECT_NAME_NOT_FOUND,
            error_code::ALREADY_EXISTS => STATUS_OBJECT_NAME_COLLISION,
            error_code::NOT_A_DIRECTORY => STATUS_NOT_A_DIRECTORY,
            error_code::IS_A_DIRECTORY => STATUS_FILE_IS_A_DIRECTORY,
            error_code::DIR_NOT_EMPTY => STATUS_DIRECTORY_NOT_EMPTY,
            error_code::READ_ONLY | error_code::PERMISSION_DENIED => STATUS_ACCESS_DENIED,
            error_code::INVALID_PATH | error_code::INVALID_REQUEST => STATUS_OBJECT_NAME_INVALID,
            error_code::DEVICE_NOT_FOUND => STATUS_DEVICE_NOT_READY,
            error_code::TIMEOUT => STATUS_IO_TIMEOUT,
            _ => STATUS_INTERNAL_ERROR,
        },
        _ => STATUS_INTERNAL_ERROR,
    }
}

unsafe fn callback(fs: Fs, operation: impl FnOnce(&DriveContext) -> FsResult) -> NTSTATUS {
    // WinFsp supplies the pointer set in MountedDrive::start and only dispatches
    // while that context is alive. No panic may unwind through the DLL.
    match catch_unwind(AssertUnwindSafe(|| {
        let drive = &*(*fs).user_context.cast::<DriveContext>();
        operation(drive)
    })) {
        Ok(Ok(())) => STATUS_SUCCESS,
        Ok(Err(status)) => status,
        Err(_) => STATUS_INTERNAL_ERROR,
    }
}

unsafe fn utf16(name: PCWSTR) -> FsResult<String> {
    let mut end = 0;
    while *name.add(end) != 0 {
        end += 1;
    }
    String::from_utf16(slice::from_raw_parts(name, end)).map_err(|_| STATUS_OBJECT_NAME_INVALID)
}

unsafe fn path_from_name(name: PCWSTR) -> FsResult<String> {
    checked_path(&utf16(name)?)
}

fn checked_path(name: &str) -> FsResult<String> {
    let path = vfs::normalize(name).map_err(ntstatus)?;
    let (parent, name) = path.rsplit_once('/').expect("absolute VFS path");
    if (parent.is_empty() || parent.eq_ignore_ascii_case("/.lanx"))
        && [
            "desktop.ini",
            "autorun.inf",
            "Thumbs.db",
            "folder.jpg",
            "folder.gif",
        ]
        .iter()
        .any(|probe| name.eq_ignore_ascii_case(probe))
    {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    Ok(path)
}

unsafe fn copy_security(descriptor: &[u8], buffer: *mut c_void, size: *mut usize) -> FsResult {
    let Some(size) = size.as_mut() else {
        return Ok(());
    };
    let capacity = *size;
    *size = descriptor.len();
    if buffer.is_null() {
        return Ok(());
    }
    if capacity < descriptor.len() {
        return Err(STATUS_BUFFER_OVERFLOW);
    }
    ptr::copy_nonoverlapping(descriptor.as_ptr(), buffer.cast(), descriptor.len());
    Ok(())
}

unsafe extern "system" fn get_volume_info(fs: Fs, out: *mut FspFsctlVolumeInfo) -> NTSTATUS {
    callback(fs, |drive| {
        let (total_size, free_size) = drive
            .engine()
            .and_then(|engine| {
                drive.call(engine.vfs_disk_usage(VfsDiskUsageRequest {
                    device: drive.info.device.clone(),
                }))
            })
            .map(|usage| (usage.total_bytes, usage.free_bytes))
            .unwrap_or((64 << 30, 32 << 30));
        let mut info = FspFsctlVolumeInfo {
            total_size,
            free_size,
            ..Default::default()
        };
        let mut end = 0;
        for ch in drive.info.label.chars() {
            let length = ch.len_utf16();
            if end + length > info.volume_label.len() {
                break;
            }
            ch.encode_utf16(&mut info.volume_label[end..end + length]);
            end += length;
        }
        info.volume_label_length = size_of_val(&info.volume_label[..end]) as u16;
        out.write(info);
        Ok(())
    })
}

unsafe extern "system" fn get_security_by_name(
    fs: Fs,
    name: PCWSTR,
    attributes: *mut u32,
    descriptor: *mut c_void,
    size: *mut usize,
) -> NTSTATUS {
    callback(fs, |drive| {
        let entry = drive.stat(&path_from_name(name)?)?;
        if let Some(attributes) = attributes.as_mut() {
            *attributes = drive.file_info(&entry).file_attributes;
        }
        copy_security(&drive.security_descriptor, descriptor, size)
    })
}

unsafe extern "system" fn get_security(
    fs: Fs,
    _context: Context,
    descriptor: *mut c_void,
    size: *mut usize,
) -> NTSTATUS {
    callback(fs, |drive| {
        copy_security(&drive.security_descriptor, descriptor, size)
    })
}

unsafe extern "system" fn open(
    fs: Fs,
    name: PCWSTR,
    options: u32,
    _access: u32,
    context: *mut Context,
    out: *mut FspFsctlOpenFileInfo,
) -> NTSTATUS {
    callback(fs, |drive| {
        let path = path_from_name(name)?;
        let entry = drive.stat(&path)?;
        if options & FILE_DIRECTORY_FILE != 0 && !entry.is_dir {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        if options & FILE_NON_DIRECTORY_FILE != 0 && entry.is_dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        (*out).file_info = drive.file_info(&entry);
        context.write(drive.register(path, &entry));
        Ok(())
    })
}

unsafe extern "system" fn create(
    fs: Fs,
    name: PCWSTR,
    options: u32,
    _access: u32,
    _attributes: u32,
    _descriptor: *const c_void,
    _allocation_size: u64,
    context: *mut Context,
    out: *mut FspFsctlOpenFileInfo,
) -> NTSTATUS {
    callback(fs, |drive| {
        let path = path_from_name(name)?;
        let entry = if options & FILE_DIRECTORY_FILE != 0 {
            drive
                .call(drive.engine()?.vfs_mkdir(VfsMkdirRequest {
                    device: drive.info.device.clone(),
                    path: path.clone(),
                }))?
                .entry
        } else {
            match drive.stat(&path) {
                Ok(_) => return Err(STATUS_OBJECT_NAME_COLLISION),
                Err(STATUS_OBJECT_NAME_NOT_FOUND) => {}
                Err(status) => return Err(status),
            }
            drive.call(drive.engine()?.vfs_write(VfsWriteRequest {
                device: drive.info.device.clone(),
                path: path.clone(),
                offset: 0,
                data: Vec::new(),
                create: true,
                // A peer-side create racing this request must keep its contents.
                truncate: false,
            }))?;
            drive.stat(&path)?
        };
        (*out).file_info = drive.file_info(&entry);
        context.write(drive.register(path, &entry));
        Ok(())
    })
}

unsafe extern "system" fn overwrite(
    fs: Fs,
    context: Context,
    _attributes: u32,
    _replace_attributes: u8,
    _allocation_size: u64,
    out: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    set_file_size(fs, context, 0, 0, out)
}

unsafe extern "system" fn read(
    fs: Fs,
    context: Context,
    buffer: *mut c_void,
    offset: u64,
    length: u32,
    transferred: *mut u32,
) -> NTSTATUS {
    callback(fs, |drive| {
        transferred.write(0);
        drive.with_handle(context, |handle| {
            let mut done = 0;
            while done < length {
                let position = offset
                    .checked_add(u64::from(done))
                    .ok_or(STATUS_OBJECT_NAME_INVALID)?;
                let chunk = ((length - done) as usize).min(drive.max_chunk_bytes.load(Relaxed));
                let result = drive.call(drive.engine()?.vfs_read(VfsReadRequest {
                    device: drive.info.device.clone(),
                    path: handle.vfs_path.clone(),
                    offset: position,
                    length: chunk as u32,
                }));
                let response = match result {
                    Ok(response) => response,
                    Err(_) if done > 0 => break,
                    Err(status) => return Err(status),
                };
                if response.data.len() > chunk {
                    return Err(STATUS_INTERNAL_ERROR);
                }
                handle.current_size.store(response.total_size, Relaxed);
                if response.data.is_empty() {
                    if done == 0 && offset >= response.total_size {
                        return Err(STATUS_END_OF_FILE);
                    }
                    break;
                }
                ptr::copy_nonoverlapping(
                    response.data.as_ptr(),
                    buffer.cast::<u8>().add(done as usize),
                    response.data.len(),
                );
                done += response.data.len() as u32;
                if response.eof {
                    break;
                }
            }
            transferred.write(done);
            Ok(())
        })
    })
}

unsafe extern "system" fn write(
    fs: Fs,
    context: Context,
    buffer: *const c_void,
    offset: u64,
    length: u32,
    append: u8,
    constrained: u8,
    transferred: *mut u32,
    out: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    callback(fs, |drive| {
        transferred.write(0);
        drive.with_handle(context, |handle| {
            let path = &handle.vfs_path;
            let mut entry = drive.stat(path)?;
            let size = entry.size;
            let offset = if append != 0 { size } else { offset };
            let length = if constrained != 0 {
                u64::from(length).min(size.saturating_sub(offset)) as usize
            } else {
                length as usize
            };
            offset
                .checked_add(length as u64)
                .ok_or(STATUS_OBJECT_NAME_INVALID)?;
            let mut done = 0;
            let mut limit = drive.max_chunk_bytes.load(Relaxed);
            while done < length {
                let chunk = (length - done).min(limit);
                let response = drive
                    .runtime
                    .block_on(drive.engine()?.vfs_write(VfsWriteRequest {
                        device: drive.info.device.clone(),
                        path: path.clone(),
                        offset: offset + done as u64,
                        data: slice::from_raw_parts(buffer.cast::<u8>().add(done), chunk).to_vec(),
                        create: false,
                        truncate: false,
                    }));
                let response = match response {
                    Ok(response) => response,
                    Err(error) => {
                        if let Some(peer_limit) = smaller_write_limit(&error, chunk) {
                            limit = peer_limit;
                            continue;
                        }
                        if done > 0 {
                            break;
                        }
                        return Err(ntstatus(error));
                    }
                };
                if response.bytes_written == 0 || response.bytes_written > chunk as u64 {
                    return Err(STATUS_INTERNAL_ERROR);
                }
                done += response.bytes_written as usize;
                entry.size = response.new_size;
                handle.current_size.store(entry.size, Relaxed);
            }
            if done > 0 {
                entry.modified_unix_ms = vfs::now_ms();
                entry = drive.stat(path).unwrap_or(entry);
            }
            transferred.write(done as u32);
            out.write(drive.file_info(&entry));
            handle.update_entry(entry);
            Ok(())
        })
    })
}

fn smaller_write_limit(error: &LanxError, attempted: usize) -> Option<usize> {
    let LanxError::Rpc(error) = error else {
        return None;
    };
    if error.code != error_code::INVALID_REQUEST {
        return None;
    }
    let limit = error
        .details
        .as_ref()?
        .get("max_write_chunk_bytes")?
        .as_u64()?;
    let limit = usize::try_from(limit).ok()?;
    (0 < limit && limit < attempted).then_some(limit)
}

unsafe extern "system" fn flush(fs: Fs, context: Context, out: *mut FspFsctlFileInfo) -> NTSTATUS {
    callback(fs, |drive| {
        if context.is_null() {
            // Volume flush has no file information to return. VFS writes finish synchronously.
            return Ok(());
        }
        drive.with_handle(context, |handle| {
            if let Ok(entry) = drive.stat(&handle.vfs_path) {
                out.write(drive.file_info(&entry));
                handle.update_entry(entry);
            } else {
                let mut entry = handle.last_entry.lock().unwrap().clone();
                entry.size = handle.current_size.load(Relaxed);
                out.write(drive.file_info(&entry));
            }
            Ok(())
        })
    })
}

unsafe extern "system" fn get_file_info(
    fs: Fs,
    context: Context,
    out: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    callback(fs, |drive| {
        drive.with_handle(context, |handle| {
            let entry = drive.stat(&handle.vfs_path)?;
            out.write(drive.file_info(&entry));
            handle.update_entry(entry);
            Ok(())
        })
    })
}

unsafe extern "system" fn set_basic_info(
    fs: Fs,
    context: Context,
    _attributes: u32,
    _creation: u64,
    _access: u64,
    _write: u64,
    _change: u64,
    out: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    flush(fs, context, out)
}

unsafe extern "system" fn set_file_size(
    fs: Fs,
    context: Context,
    size: u64,
    allocation_size: u8,
    out: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    callback(fs, |drive| {
        drive.with_handle(context, |handle| {
            let mut entry = drive.stat(&handle.vfs_path)?;
            if allocation_size == 0 || size < entry.size {
                let response = drive.call(drive.engine()?.vfs_truncate(VfsTruncateRequest {
                    device: drive.info.device.clone(),
                    path: handle.vfs_path.clone(),
                    size,
                }))?;
                entry.size = response.new_size;
                entry.modified_unix_ms = vfs::now_ms();
                entry = drive.stat(&handle.vfs_path).unwrap_or(entry);
            }
            out.write(drive.file_info(&entry));
            handle.update_entry(entry);
            Ok(())
        })
    })
}

unsafe extern "system" fn can_delete(fs: Fs, _context: Context, name: PCWSTR) -> NTSTATUS {
    callback(fs, |drive| drive.can_delete(&path_from_name(name)?))
}

unsafe extern "system" fn set_delete(
    fs: Fs,
    context: Context,
    name: PCWSTR,
    delete: u8,
) -> NTSTATUS {
    callback(fs, |drive| {
        if delete != 0 {
            drive.can_delete(&path_from_name(name)?)?;
        }
        drive.with_handle(context, |handle| {
            handle.delete_on_close.store(delete != 0, Relaxed);
            Ok(())
        })
    })
}

unsafe extern "system" fn cleanup(fs: Fs, context: Context, name: PCWSTR, flags: u32) {
    callback(fs, |drive| {
        drive.with_handle(context, |handle| {
            let delete = flags & FSP_CLEANUP_DELETE != 0;
            if delete || (handle.opens == 1 && handle.delete_on_close.load(Relaxed)) {
                let path = if name.is_null() {
                    handle.vfs_path.clone()
                } else {
                    path_from_name(name)?
                };
                let result = drive.call(drive.engine()?.vfs_delete(VfsDeleteRequest {
                    device: drive.info.device.clone(),
                    path,
                    recursive: false,
                    permanent: false,
                }));
                match result {
                    Ok(_) | Err(STATUS_OBJECT_NAME_NOT_FOUND) => {
                        handle.delete_on_close.store(false, Relaxed);
                    }
                    Err(status) => {
                        tracing::warn!(drive = %drive.info.drive, path = %handle.vfs_path, status = %format_args!("{status:#010x}"), "WinFsp delete on cleanup failed");
                        return Err(status);
                    }
                }
            }
            Ok(())
        })
    });
}

unsafe extern "system" fn close(fs: Fs, context: Context) {
    callback(fs, |drive| drive.close(context));
}

unsafe extern "system" fn rename(
    fs: Fs,
    context: Context,
    old_name: PCWSTR,
    new_name: PCWSTR,
    replace: u8,
) -> NTSTATUS {
    callback(fs, |drive| {
        let from = path_from_name(old_name)?;
        let to = path_from_name(new_name)?;
        let mut handles = drive.handles.write().unwrap();
        if !handles.contains_key(&(context as usize)) {
            return Err(STATUS_INTERNAL_ERROR);
        }
        drive.call(drive.engine()?.vfs_rename(VfsRenameRequest {
            device: drive.info.device.clone(),
            from_path: from.clone(),
            to_path: to.clone(),
            overwrite: replace != 0,
        }))?;
        for handle in handles.values_mut() {
            if handle.vfs_path == from {
                handle.vfs_path.clone_from(&to);
            } else if let Some(suffix) = handle
                .vfs_path
                .strip_prefix(&from)
                .filter(|s| s.starts_with('/'))
            {
                handle.vfs_path = format!("{to}{suffix}");
            }
        }
        Ok(())
    })
}

fn dir_info(name: &str, file_info: FspFsctlFileInfo) -> Option<FspFsctlDirInfo> {
    let mut info = FspFsctlDirInfo {
        size: 0,
        alignment_padding: [0; 6],
        file_info,
        padding: [0; 24],
        file_name_buf: [0; 256],
    };
    let mut length = 0;
    for unit in name.encode_utf16() {
        if length >= 255 {
            return None;
        }
        info.file_name_buf[length] = unit;
        length += 1;
    }
    info.size = (offset_of!(FspFsctlDirInfo, file_name_buf) + length * size_of::<u16>()) as u16;
    Some(info)
}

impl DirectoryBuffer {
    unsafe fn fill(&mut self, drive: &DriveContext, path: &str) -> FsResult {
        let mut add = |name: &str, entry: &VfsEntry| -> FsResult {
            if let Some(mut info) = dir_info(name, drive.file_info(entry)) {
                let mut status = STATUS_SUCCESS;
                if (self.api.fill_directory_buffer)(&mut self.pointer, &mut info, &mut status) == 0
                {
                    return Err(if status < 0 {
                        status
                    } else {
                        STATUS_INTERNAL_ERROR
                    });
                }
            }
            Ok(())
        };
        if path != "/" {
            let (parent, _) = path.rsplit_once('/').expect("absolute VFS path");
            add(".", &drive.stat(path)?)?;
            add(
                "..",
                &drive.stat(if parent.is_empty() { "/" } else { parent })?,
            )?;
        }
        for entry in drive.list(path, false)? {
            if checked_path(&entry.path).is_ok() {
                add(&entry.name, &entry)?;
            }
        }
        Ok(())
    }
}

unsafe extern "system" fn read_directory(
    fs: Fs,
    context: Context,
    _pattern: PCWSTR,
    marker: PCWSTR,
    out: *mut c_void,
    length: u32,
    transferred: *mut u32,
) -> NTSTATUS {
    callback(fs, |drive| {
        transferred.write(0);
        drive.with_handle(context, |handle| {
            if !handle.is_dir {
                return Err(STATUS_NOT_A_DIRECTORY);
            }
            let mut slot = handle.dir_buffer.lock().unwrap();
            let buffer = slot.get_or_insert_with(|| DirectoryBuffer {
                pointer: null_mut(),
                api: Arc::clone(&drive.api),
            });
            let mut status = STATUS_SUCCESS;
            let acquired = (drive.api.acquire_directory_buffer)(
                &mut buffer.pointer,
                u8::from(marker.is_null()),
                &mut status,
            ) != 0;
            check_status(status)?;
            if acquired {
                // Install the release guard before making any engine calls.
                struct Release<'a>(&'a mut DirectoryBuffer);
                impl Drop for Release<'_> {
                    fn drop(&mut self) {
                        unsafe { (self.0.api.release_directory_buffer)(&mut self.0.pointer) };
                    }
                }
                let release = Release(buffer);
                if let Err(status) = release.0.fill(drive, &handle.vfs_path) {
                    drop(release);
                    *slot = None;
                    return Err(status);
                }
            }
            (drive.api.read_directory_buffer)(
                &mut buffer.pointer,
                marker,
                out,
                length,
                transferred,
            );
            Ok(())
        })
    })
}

unsafe extern "system" fn get_dir_info_by_name(
    fs: Fs,
    context: Context,
    name: PCWSTR,
    out: *mut FspFsctlDirInfo,
) -> NTSTATUS {
    callback(fs, |drive| {
        let name = utf16(name)?;
        drive.with_handle(context, |handle| {
            let dir = &handle.vfs_path;
            let path = match name.as_str() {
                "." => dir.clone(),
                ".." => dir
                    .rsplit_once('/')
                    .map_or(
                        "/",
                        |(parent, _)| {
                            if parent.is_empty() {
                                "/"
                            } else {
                                parent
                            }
                        },
                    )
                    .to_owned(),
                _ => checked_path(&format!("{}/{name}", dir.trim_end_matches('/')))?,
            };
            let entry = drive.stat(&path)?;
            let name = if matches!(name.as_str(), "." | "..") {
                &name
            } else {
                &entry.name
            };
            let info = dir_info(name, drive.file_info(&entry)).ok_or(STATUS_OBJECT_NAME_INVALID)?;
            // Native callers provide a variable-length buffer.
            ptr::copy_nonoverlapping(
                ptr::from_ref(&info).cast::<u8>(),
                out.cast(),
                usize::from(info.size),
            );
            Ok(())
        })
    })
}

static INTERFACE: NativeInterface = NativeInterface {
    callbacks: FspFileSystemInterface {
        get_volume_info: Some(get_volume_info),
        get_security_by_name: Some(get_security_by_name),
        create: Some(create),
        open: Some(open),
        overwrite: Some(overwrite),
        cleanup: Some(cleanup),
        close: Some(close),
        read: Some(read),
        write: Some(write),
        flush: Some(flush),
        get_file_info: Some(get_file_info),
        set_basic_info: Some(set_basic_info),
        set_file_size: Some(set_file_size),
        can_delete: Some(can_delete),
        rename: Some(rename),
        get_security: Some(get_security),
        read_directory: Some(read_directory),
        get_dir_info_by_name: Some(get_dir_info_by_name),
        set_delete: Some(set_delete),
        ..FspFileSystemInterface::EMPTY
    },
    reserved: [None; 31],
};
