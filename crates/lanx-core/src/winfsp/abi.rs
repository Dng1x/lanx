//! Native WinFsp ABI used by the dynamically loaded 64-bit DLL.

use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::slice;

use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{FreeLibrary, LocalFree, ERROR_SUCCESS, HMODULE, NTSTATUS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

macro_rules! assert_layout {
    ($ty:ty, $size:expr, $($field:ident: $offset:expr),+ $(,)?) => {
        const _: () = {
            assert!(size_of::<$ty>() == $size);
            $(assert!(offset_of!($ty, $field) == $offset);)+
        };
    };
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct FspFsctlFileInfo {
    pub file_attributes: u32,
    pub reparse_tag: u32,
    pub allocation_size: u64,
    pub file_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub index_number: u64,
    pub hard_links: u32,
    pub reserved: u32,
}

assert_layout!(FspFsctlFileInfo, 72,
    file_attributes: 0, reparse_tag: 4, allocation_size: 8, file_size: 16,
    creation_time: 24, last_access_time: 32, last_write_time: 40, change_time: 48,
    index_number: 56, hard_links: 64, reserved: 68,
);

#[repr(C)]
pub(super) struct FspFsctlDirInfo {
    pub size: u16,
    pub alignment_padding: [u8; 6],
    pub file_info: FspFsctlFileInfo,
    pub padding: [u8; 24],
    pub file_name_buf: [u16; 256],
}

assert_layout!(FspFsctlDirInfo, 616,
    size: 0, alignment_padding: 2, file_info: 8, padding: 80, file_name_buf: 104,
);

#[repr(C)]
pub(super) struct FspFsctlOpenFileInfo {
    pub file_info: FspFsctlFileInfo,
    pub normalized_name: *mut u16,
    pub normalized_name_size: u16,
}

assert_layout!(FspFsctlOpenFileInfo, 88,
    file_info: 0, normalized_name: 72, normalized_name_size: 80,
);

#[repr(C)]
#[derive(Default)]
pub(super) struct FspFsctlVolumeInfo {
    pub total_size: u64,
    pub free_size: u64,
    pub volume_label_length: u16,
    pub volume_label: [u16; 32],
}

assert_layout!(FspFsctlVolumeInfo, 88,
    total_size: 0, free_size: 8, volume_label_length: 16, volume_label: 18,
);

#[repr(C)]
pub(super) struct FspFsctlVolumeParams {
    pub version: u16,
    pub sector_size: u16,
    pub sectors_per_allocation_unit: u16,
    pub max_component_length: u16,
    pub volume_creation_time: u64,
    pub volume_serial_number: u32,
    pub transact_timeout: u32,
    pub irp_timeout: u32,
    pub irp_capacity: u32,
    pub file_info_timeout: u32,
    pub flags: u32,
    pub prefix: [u16; 192],
    pub file_system_name: [u16; 16],
    pub additional_flags: u32,
    pub volume_info_timeout: u32,
    pub dir_info_timeout: u32,
    pub security_timeout: u32,
    pub stream_info_timeout: u32,
    pub ea_timeout: u32,
    pub fsext_control_code: u32,
    pub reserved32: [u32; 1],
    pub reserved64: [u64; 2],
}

assert_layout!(FspFsctlVolumeParams, 504,
    version: 0, sector_size: 2, sectors_per_allocation_unit: 4, max_component_length: 6,
    volume_creation_time: 8, volume_serial_number: 16, transact_timeout: 20,
    irp_timeout: 24, irp_capacity: 28, file_info_timeout: 32, flags: 36, prefix: 40,
    file_system_name: 424, additional_flags: 456, volume_info_timeout: 460,
    dir_info_timeout: 464, security_timeout: 468, stream_info_timeout: 472, ea_timeout: 476,
    fsext_control_code: 480, reserved32: 484, reserved64: 488,
);

/// Prefix of FSP_FILE_SYSTEM, whose remaining fields are owned by WinFsp.
#[repr(C)]
pub(super) struct FspFileSystem {
    pub version: u16,
    pub user_context: *mut c_void,
}

assert_layout!(FspFileSystem, 16, version: 0, user_context: 8);

type Fs = *mut FspFileSystem;
type Context = *mut c_void;
type FileInfo = *mut FspFsctlFileInfo;
type OpenInfo = *mut FspFsctlOpenFileInfo;
type VolumeInfo = *mut FspFsctlVolumeInfo;
type DirInfo = *mut FspFsctlDirInfo;

macro_rules! interface {
    ($($offset:literal => $field:ident($($arg:ty),*) $(-> $ret:ty)?;)+) => {
        #[repr(C)]
        pub(super) struct FspFileSystemInterface {
            $(pub $field: Option<unsafe extern "system" fn($($arg),*) $(-> $ret)?>,)+
        }

        impl FspFileSystemInterface {
            pub const EMPTY: Self = Self { $($field: None,)+ };
        }

        assert_layout!(FspFileSystemInterface, 264, $($field: $offset,)+);
    };
}

interface! {
    0 => get_volume_info(Fs, VolumeInfo) -> NTSTATUS;
    8 => set_volume_label(Fs, PCWSTR, VolumeInfo) -> NTSTATUS;
    16 => get_security_by_name(Fs, PCWSTR, *mut u32, *mut c_void, *mut usize) -> NTSTATUS;
    24 => create(Fs, PCWSTR, u32, u32, u32, *const c_void, u64, *mut Context, OpenInfo) -> NTSTATUS;
    32 => open(Fs, PCWSTR, u32, u32, *mut Context, OpenInfo) -> NTSTATUS;
    40 => overwrite(Fs, Context, u32, u8, u64, FileInfo) -> NTSTATUS;
    48 => cleanup(Fs, Context, PCWSTR, u32);
    56 => close(Fs, Context);
    64 => read(Fs, Context, *mut c_void, u64, u32, *mut u32) -> NTSTATUS;
    72 => write(Fs, Context, *const c_void, u64, u32, u8, u8, *mut u32, FileInfo) -> NTSTATUS;
    80 => flush(Fs, Context, FileInfo) -> NTSTATUS;
    88 => get_file_info(Fs, Context, FileInfo) -> NTSTATUS;
    96 => set_basic_info(Fs, Context, u32, u64, u64, u64, u64, FileInfo) -> NTSTATUS;
    104 => set_file_size(Fs, Context, u64, u8, FileInfo) -> NTSTATUS;
    112 => can_delete(Fs, Context, PCWSTR) -> NTSTATUS;
    120 => rename(Fs, Context, PCWSTR, PCWSTR, u8) -> NTSTATUS;
    128 => get_security(Fs, Context, *mut c_void, *mut usize) -> NTSTATUS;
    136 => set_security(Fs, Context, u32, *const c_void) -> NTSTATUS;
    144 => read_directory(Fs, Context, PCWSTR, PCWSTR, *mut c_void, u32, *mut u32) -> NTSTATUS;
    152 => resolve_reparse_points(Fs, PCWSTR, u32, u8, *mut c_void, *mut c_void, *mut usize) -> NTSTATUS;
    160 => get_reparse_point(Fs, Context, PCWSTR, *mut c_void, *mut usize) -> NTSTATUS;
    168 => set_reparse_point(Fs, Context, PCWSTR, *const c_void, usize) -> NTSTATUS;
    176 => delete_reparse_point(Fs, Context, PCWSTR, *const c_void, usize) -> NTSTATUS;
    184 => get_stream_info(Fs, Context, *mut c_void, u32, *mut u32) -> NTSTATUS;
    192 => get_dir_info_by_name(Fs, Context, PCWSTR, DirInfo) -> NTSTATUS;
    200 => control(Fs, Context, u32, *const c_void, u32, *mut c_void, u32, *mut u32) -> NTSTATUS;
    208 => set_delete(Fs, Context, PCWSTR, u8) -> NTSTATUS;
    216 => create_ex(Fs, PCWSTR, u32, u32, u32, *const c_void, u64, *const c_void, u32, u8, *mut Context, OpenInfo) -> NTSTATUS;
    224 => overwrite_ex(Fs, Context, u32, u8, u64, *const c_void, u32, FileInfo) -> NTSTATUS;
    232 => get_ea(Fs, Context, *mut c_void, u32, *mut u32) -> NTSTATUS;
    240 => set_ea(Fs, Context, *const c_void, u32, FileInfo) -> NTSTATUS;
    248 => obsolete0() -> NTSTATUS;
    256 => dispatcher_stopped(Fs, u8);
}

/// The native header reserves 31 slots after the callbacks exposed by the managed ABI.
#[repr(C)]
pub(super) struct NativeInterface {
    pub callbacks: FspFileSystemInterface,
    pub reserved: [Option<unsafe extern "system" fn() -> NTSTATUS>; 31],
}

assert_layout!(NativeInterface, 512, callbacks: 0, reserved: 264);

pub(super) fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

#[cfg(target_arch = "aarch64")]
const DLL_NAME: &str = "winfsp-a64.dll";
#[cfg(not(target_arch = "aarch64"))]
const DLL_NAME: &str = "winfsp-x64.dll";

struct Library(HMODULE);

// The module reference is owned by Library and symbol calls keep it alive.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

impl Drop for Library {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

macro_rules! load_api {
    ($($field:ident => $symbol:literal($($arg:ty),*) $(-> $ret:ty)?;)+) => {
        pub(super) struct WinFspApi {
            _library: Library,
            $(pub $field: unsafe extern "system" fn($($arg),*) $(-> $ret)?,)+
        }

        impl WinFspApi {
            fn from_library(library: Library) -> io::Result<Self> {
                $(
                    // The declaration above must match this named export in the WinFsp header.
                    let $field = unsafe {
                        let address = GetProcAddress(library.0, concat!($symbol, "\0").as_ptr())
                            .ok_or_else(|| io::Error::other(concat!("missing WinFsp export ", $symbol)))?;
                        std::mem::transmute::<_, unsafe extern "system" fn($($arg),*) $(-> $ret)?>(address)
                    };
                )+
                Ok(Self { _library: library, $($field,)+ })
            }
        }
    };
}

load_api! {
    create => "FspFileSystemCreate"(PCWSTR, *const FspFsctlVolumeParams, *const NativeInterface, *mut Fs) -> NTSTATUS;
    delete => "FspFileSystemDelete"(Fs);
    set_mount_point => "FspFileSystemSetMountPoint"(Fs, PCWSTR) -> NTSTATUS;
    remove_mount_point => "FspFileSystemRemoveMountPoint"(Fs);
    start_dispatcher => "FspFileSystemStartDispatcher"(Fs, u32) -> NTSTATUS;
    stop_dispatcher => "FspFileSystemStopDispatcher"(Fs);
    acquire_directory_buffer => "FspFileSystemAcquireDirectoryBuffer"(*mut Context, u8, *mut NTSTATUS) -> u8;
    fill_directory_buffer => "FspFileSystemFillDirectoryBuffer"(*mut Context, *mut FspFsctlDirInfo, *mut NTSTATUS) -> u8;
    release_directory_buffer => "FspFileSystemReleaseDirectoryBuffer"(*mut Context);
    read_directory_buffer => "FspFileSystemReadDirectoryBuffer"(*mut Context, PCWSTR, *mut c_void, u32, *mut u32);
    delete_directory_buffer => "FspFileSystemDeleteDirectoryBuffer"(*mut Context);
    _add_dir_info => "FspFileSystemAddDirInfo"(*mut FspFsctlDirInfo, *mut c_void, u32, *mut u32) -> u8;
}

impl WinFspApi {
    pub fn load() -> io::Result<Self> {
        let mut paths: Vec<_> = [r"SOFTWARE\WOW6432Node\WinFsp", r"SOFTWARE\WinFsp"]
            .into_iter()
            .filter_map(install_dir)
            .map(|dir| dir.join("bin").join(DLL_NAME))
            .collect();
        paths.push(Path::new(r"C:\Program Files (x86)\WinFsp\bin").join(DLL_NAME));
        paths.push(PathBuf::from(DLL_NAME));

        let mut errors = Vec::new();
        for path in paths {
            let module = unsafe { LoadLibraryW(wide(path.as_os_str()).as_ptr()) };
            let result = if module.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Self::from_library(Library(module))
            };
            match result {
                Ok(api) => return Ok(api),
                Err(err) => errors.push(format!("{} ({err})", path.display())),
            }
        }
        Err(io::Error::other(errors.join(", ")))
    }
}

fn install_dir(key: &str) -> Option<PathBuf> {
    let key = wide(key);
    let value = wide("InstallDir");
    let mut size = 0u32;
    let read = |buffer, size| unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buffer,
            size,
        )
    };
    if read(null_mut(), &mut size) != ERROR_SUCCESS {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    if read(buffer.as_mut_ptr().cast(), &mut size) != ERROR_SUCCESS {
        return None;
    }
    let end = buffer.iter().position(|&unit| unit == 0)?;
    (end != 0).then(|| PathBuf::from(OsString::from_wide(&buffer[..end])))
}

pub(super) fn security_descriptor() -> io::Result<Vec<u8>> {
    let sddl = wide("O:BAG:BAD:(A;;FA;;;WD)");
    let mut descriptor = null_mut();
    let mut length = 0;
    // The conversion allocates a self-relative descriptor using LocalAlloc.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut length,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let result = slice::from_raw_parts(descriptor.cast::<u8>(), length as usize).to_vec();
        LocalFree(descriptor);
        Ok(result)
    }
}
