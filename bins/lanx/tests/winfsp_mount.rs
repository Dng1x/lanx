#![cfg(all(windows, target_pointer_width = "64"))]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanx_core::winfsp::{ActiveMountInfo, WinFspMountManager};
use lanx_core::LanxEngine;
use lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform};
use lanx_proto::rpc::VfsRecentResponse;
use lanx_proto::{CapabilitySet, LanxConfig, NodeId, PlatformKind, VfsMountConfig};
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetLogicalDrives, GetVolumeInformationW, QueryDosDeviceW,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_OFFLINE,
};

const PEER: &str = "test-mac";
const LABEL: &str = "Test Mac";

fn dos_device_exists(letter: u8) -> bool {
    let drive = [u16::from(letter), u16::from(b':'), 0];
    let mut target = [0u16; 512];
    if unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) } != 0 {
        return true;
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_FILE_NOT_FOUND) => false,
        Some(ERROR_INSUFFICIENT_BUFFER) => true,
        _ => panic!("could not query drive {}: {error}", letter as char),
    }
}

fn logical_drives() -> u32 {
    let drives = unsafe { GetLogicalDrives() };
    assert_ne!(
        drives,
        0,
        "GetLogicalDrives: {}",
        io::Error::last_os_error()
    );
    drives
}

fn drive_bit(letter: u8) -> u32 {
    1 << (letter - b'A')
}

fn free_drive_letter() -> u8 {
    let drives = logical_drives();
    (b'T'..=b'Z')
        .rev()
        .find(|&letter| drives & drive_bit(letter) == 0 && !dos_device_exists(letter))
        .expect("a free drive between Z: and T: for the real WinFsp mount test")
}

fn config(dir: &Path, name: &str) -> LanxConfig {
    let exposed = dir.join("exposed");
    fs::create_dir_all(&exposed).unwrap();
    let mut config = LanxConfig::initialized();
    config.node.device_name = name.into();
    config.network.listen_port = 0;
    config.network.local_api_addr = "127.0.0.1:0".into();
    config.kvm.enabled = false;
    config.clipboard.auto_sync = false;
    config.transfer.download_dir = dir.join("downloads").to_string_lossy().into_owned();
    config
        .vfs
        .roots
        .insert("Docs".into(), exposed.to_string_lossy().into_owned());
    config
}

async fn start(
    hub: &Arc<InMemoryMeshHub>,
    path: &Path,
    id: NodeId,
    config: LanxConfig,
    kind: PlatformKind,
) -> Arc<LanxEngine> {
    let mesh = hub.add_node(
        id,
        &config.node.device_name,
        kind.clone(),
        CapabilitySet::phase1_defaults(true, false),
    );
    let platform = Arc::new(VirtualPlatform::new(kind));
    LanxEngine::start(path.join("config.toml"), config, mesh, platform)
        .await
        .unwrap()
}

fn names(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap_or_else(|error| panic!("read_dir {}: {error}", path.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn read_json(path: &Path) -> Value {
    let content =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&content)
        .unwrap_or_else(|error| panic!("parse {}: {error}: {content}", path.display()))
}

fn check_unknown_peer_volume(letter: u8) {
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    let mut label = [0u16; 33];
    let mut total = 0;
    let mut free = 0;
    unsafe {
        assert_ne!(
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                0,
            ),
            0,
            "GetVolumeInformationW: {}",
            io::Error::last_os_error()
        );
        assert_ne!(
            GetDiskFreeSpaceExW(root.as_ptr(), null_mut(), &mut total, &mut free),
            0,
            "GetDiskFreeSpaceExW: {}",
            io::Error::last_os_error()
        );
    }
    let label_end = label.iter().position(|&unit| unit == 0).unwrap();
    assert_eq!(String::from_utf16(&label[..label_end]).unwrap(), LABEL);
    assert_eq!((total, free), (64 << 30, 32 << 30));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_drive_reads_writes_soft_deletes_and_serves_offline_metadata() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    let remote = tmp.path().join("remote");
    let remote_root = remote.join("exposed");
    let local_cfg = config(&local, "workstation");
    let mut remote_cfg = config(&remote, PEER);
    remote_cfg.vfs.max_read_chunk_bytes = 16 * 1024;
    let large: Vec<u8> = (0..(2 * 1024 * 1024 + 513))
        .map(|n| (n % 251) as u8)
        .collect();
    fs::write(remote_root.join("Notes.txt"), b"hello from Mac").unwrap();
    fs::write(remote_root.join("large.bin"), &large).unwrap();

    let hub = InMemoryMeshHub::new();
    let local_engine = start(
        &hub,
        &local,
        NodeId::new_random(),
        local_cfg.clone(),
        PlatformKind::Windows,
    )
    .await;
    let letter = free_drive_letter();
    let drive = format!("{}:", letter as char);
    let mount = VfsMountConfig {
        device: PEER.into(),
        drive: drive.clone(),
        label: Some(LABEL.into()),
        enabled: true,
    };
    // The manager owns the native mount and unmounts it during unwinding.
    let manager = WinFspMountManager::start(
        std::slice::from_ref(&mount),
        local_engine.clone(),
        &local_cfg.vfs,
    );
    assert_eq!(
        manager.active_mounts(),
        [ActiveMountInfo {
            device: PEER.into(),
            drive: drive.clone(),
            label: LABEL.into(),
        }]
    );
    assert_ne!(logical_drives() & drive_bit(letter), 0);
    let busy = WinFspMountManager::start(&[mount], local_engine.clone(), &local_cfg.vfs);
    assert!(busy.active_mounts().is_empty());
    tokio::task::spawn_blocking(move || check_unknown_peer_volume(letter))
        .await
        .unwrap();

    let remote_id = NodeId::new_random();
    let remote_engine = start(&hub, &remote, remote_id, remote_cfg, PlatformKind::Macos).await;
    tokio::task::spawn_blocking(move || {
        let mut manager = manager;
        let root = PathBuf::from(format!("{drive}\\"));
        assert_eq!(names(&root), [".lanx", "Docs"]);
        let virtual_dir = root.join(".lanx");
        assert_eq!(
            fs::metadata(&virtual_dir).unwrap().file_attributes() & FILE_ATTRIBUTE_HIDDEN,
            0
        );
        assert_eq!(
            fs::metadata(root.join("DeSkToP.InI")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            fs::metadata(virtual_dir.join("Thumbs.DB"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let status = read_json(&virtual_dir.join("status.json"));
        assert_eq!(status["node_id"], json!(remote_id));
        assert_eq!(status["online"], true);
        assert_eq!(status["exposed_roots"], json!(["/Docs"]));
        let recent: VfsRecentResponse =
            serde_json::from_value(read_json(&virtual_dir.join("recent.json"))).unwrap();
        assert!(recent
            .entries
            .iter()
            .any(|entry| entry.path == "/Docs/Notes.txt"));
        let tree = fs::read_to_string(virtual_dir.join("tree.txt")).unwrap();
        assert!(tree.contains("Notes.txt") && tree.contains("large.bin"));

        let docs = root.join("Docs");
        assert_eq!(fs::read(docs.join("Notes.txt")).unwrap(), b"hello from Mac");
        let large_path = docs.join("large.bin");
        assert_ne!(
            fs::metadata(&large_path).unwrap().file_attributes() & FILE_ATTRIBUTE_OFFLINE,
            0
        );
        assert_eq!(fs::read(&large_path).unwrap(), large);

        let dir = docs.join("From Windows");
        fs::create_dir(&dir).unwrap();
        let original = dir.join("new.bin");
        // Exercise writes larger than the peer's chunk limit and cross-handle metadata.
        let content = &large[..150_000];
        fs::write(&original, content).unwrap();
        assert_eq!(fs::read(&original).unwrap(), content);
        assert_eq!(
            File::create_new(&original).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::remove_dir(&dir).unwrap_err().kind(),
            io::ErrorKind::DirectoryNotEmpty
        );
        fs::write(&original, b"short replacement").unwrap();
        assert_eq!(fs::read(&original).unwrap(), b"short replacement");
        fs::write(&original, content).unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&original)
            .unwrap();
        file.set_len(22).unwrap();
        file.sync_all().unwrap();
        assert_eq!(file.metadata().unwrap().len(), 22);
        assert_eq!(file.seek(SeekFrom::Start(22)).unwrap(), 22);
        assert_eq!(file.read(&mut [0; 1]).unwrap(), 0);
        drop(file);
        OpenOptions::new()
            .append(true)
            .open(&original)
            .unwrap()
            .write_all(b" appended")
            .unwrap();
        let expected = [&content[..22], b" appended"].concat();

        let renamed = docs.join("renamed.bin");
        fs::rename(&original, &renamed).unwrap();
        assert!(!remote_root.join("From Windows/new.bin").exists());
        assert_eq!(fs::read(remote_root.join("renamed.bin")).unwrap(), expected);
        assert_eq!(fs::read(&renamed).unwrap(), expected);
        fs::remove_file(&renamed).unwrap();
        assert!(!remote_root.join("renamed.bin").exists());
        let trash = remote_root.join(".lanx_trash");
        let trashed = names(&trash);
        assert_eq!(trashed.len(), 1);
        assert!(trashed[0].ends_with("_renamed.bin"));
        assert_eq!(fs::read(trash.join(&trashed[0])).unwrap(), expected);
        fs::remove_dir(&dir).unwrap();

        // Prime a snapshot after the last namespace mutation, then disconnect.
        assert_eq!(names(&root), [".lanx", "Docs"]);
        hub.remove_node(remote_id);
        remote_engine.shutdown();
        let disconnected = Instant::now();
        assert_eq!(names(&root), [".lanx", "Docs"]);
        let status = read_json(&virtual_dir.join("status.json"));
        assert_eq!(status["online"], false);
        assert_eq!(status["cached_offline"], true);
        assert!(disconnected.elapsed() < Duration::from_secs(5));

        manager.unmount_all();
        assert!(manager.active_mounts().is_empty());
        assert_eq!(logical_drives() & drive_bit(letter), 0);
        assert!(!dos_device_exists(letter));
    })
    .await
    .unwrap();
    local_engine.shutdown();
}
