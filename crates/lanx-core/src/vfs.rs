//! Local filesystem access for the VFS control protocol.

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lanx_proto::rpc::*;
use lanx_proto::wire::{error_code, RpcError};
use lanx_proto::{LanxError, VfsConfig};
use walkdir::{DirEntry, WalkDir};

pub(crate) fn normalize(path: &str) -> Result<String, LanxError> {
    let mut result = String::new();
    for component in path.split(['/', '\\']).filter(|part| !part.is_empty()) {
        if !valid_component(component) {
            return Err(path_error(error_code::INVALID_PATH, path));
        }
        result.push('/');
        result.push_str(component);
    }
    if result.is_empty() {
        result.push('/');
    }
    Ok(result)
}

fn valid_component(part: &str) -> bool {
    if matches!(part, "." | "..") || part.contains(['\0', '/', '\\']) {
        return false;
    }
    #[cfg(windows)]
    {
        if part.ends_with([' ', '.'])
            || part.chars().any(|c| {
                c.is_ascii_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|')
            })
        {
            return false;
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        }) {
            return false;
        }
    }
    true
}

pub(crate) fn path_error(code: &str, path: &str) -> LanxError {
    LanxError::rpc(code, format!("VFS path: {path}"))
}

fn io_error(error: io::Error, path: &str) -> LanxError {
    let code = match error.kind() {
        io::ErrorKind::NotFound => error_code::FILE_NOT_FOUND,
        io::ErrorKind::AlreadyExists => error_code::ALREADY_EXISTS,
        io::ErrorKind::NotADirectory => error_code::NOT_A_DIRECTORY,
        io::ErrorKind::IsADirectory => error_code::IS_A_DIRECTORY,
        io::ErrorKind::DirectoryNotEmpty => error_code::DIR_NOT_EMPTY,
        io::ErrorKind::ReadOnlyFilesystem => error_code::READ_ONLY,
        io::ErrorKind::PermissionDenied => error_code::PERMISSION_DENIED,
        _ => return LanxError::Io(error),
    };
    path_error(code, path)
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or_default()
}

pub(crate) fn now_ms() -> u64 {
    unix_ms(SystemTime::now())
}

pub(crate) fn entry_order(a: &VfsEntry, b: &VfsEntry) -> std::cmp::Ordering {
    b.is_dir
        .cmp(&a.is_dir)
        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        .then_with(|| a.name.cmp(&b.name))
}

fn recent_order(a: &VfsEntry, b: &VfsEntry) -> std::cmp::Ordering {
    b.modified_unix_ms
        .cmp(&a.modified_unix_ms)
        .then_with(|| a.path.cmp(&b.path))
}

pub(crate) fn entry(
    path: &str,
    metadata: Option<&Metadata>,
    is_dir: bool,
    readonly: bool,
) -> VfsEntry {
    VfsEntry {
        name: path.rsplit('/').next().unwrap_or_default().to_string(),
        path: path.to_owned(),
        is_dir,
        size: metadata.filter(|_| !is_dir).map_or(0, Metadata::len),
        created_unix_ms: metadata.and_then(|m| m.created().ok()).map_or(0, unix_ms),
        modified_unix_ms: metadata.and_then(|m| m.modified().ok()).map_or(0, unix_ms),
        readonly: readonly || metadata.is_some_and(|m| m.permissions().readonly()),
        is_virtual: false,
    }
}

pub(crate) struct Server {
    cfg: VfsConfig,
    roots: BTreeMap<String, PathBuf>,
}

struct ResolvedPath {
    root_name: String,
    root: PathBuf,
    /// The parent is canonical. The leaf retains its name for rename and unlink.
    leaf: PathBuf,
    canonical: Option<PathBuf>,
}

impl Server {
    pub(crate) fn new(cfg: VfsConfig) -> Self {
        let roots = if cfg.roots.is_empty() {
            default_roots()
        } else {
            cfg.roots
                .iter()
                .filter_map(|(name, path)| {
                    let path = if let Some(relative) = path.strip_prefix("~/") {
                        dirs::home_dir()?.join(relative)
                    } else {
                        PathBuf::from(path)
                    };
                    Some((name.clone(), path))
                })
                .collect()
        };
        Self { cfg, roots }
    }

    fn active_roots(&self) -> impl Iterator<Item = (&str, PathBuf)> {
        self.roots.iter().filter_map(|(name, path)| {
            let path = path.canonicalize().ok()?;
            path.is_dir().then_some((name.as_str(), path))
        })
    }

    fn resolve(
        &self,
        path: &str,
        mutation: bool,
        allow_missing: bool,
    ) -> Result<ResolvedPath, LanxError> {
        let normalized = normalize(path)?;
        let (root_name, rest) = normalized[1..]
            .split_once('/')
            .unwrap_or((&normalized[1..], ""));
        if mutation && rest.is_empty() {
            return Err(path_error(error_code::READ_ONLY, path));
        }
        let root = self
            .roots
            .get(root_name)
            .ok_or_else(|| path_error(error_code::FILE_NOT_FOUND, path))?
            .canonicalize()
            .map_err(|e| io_error(e, path))?;
        if !root.is_dir() {
            return Err(path_error(error_code::NOT_A_DIRECTORY, path));
        }
        let (leaf, canonical) = if rest.is_empty() {
            (root.clone(), Some(root.clone()))
        } else {
            let (parent, leaf) = rest.rsplit_once('/').unwrap_or(("", rest));
            let parent = root
                .join(parent)
                .canonicalize()
                .map_err(|e| io_error(e, path))?;
            if !parent.starts_with(&root) {
                return Err(path_error(error_code::INVALID_PATH, path));
            }
            if !parent.is_dir() {
                return Err(path_error(error_code::NOT_A_DIRECTORY, path));
            }
            let leaf = parent.join(leaf);
            let canonical = match leaf.canonicalize() {
                Ok(target) if target.starts_with(&root) => Some(target),
                Ok(_) => return Err(path_error(error_code::INVALID_PATH, path)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    match leaf.symlink_metadata() {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            return Err(path_error(error_code::INVALID_PATH, path));
                        }
                        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => {}
                        _ => return Err(path_error(error_code::FILE_NOT_FOUND, path)),
                    }
                    None
                }
                Err(e) => return Err(io_error(e, path)),
            };
            (leaf, canonical)
        };
        if mutation
            && canonical.as_ref().is_some_and(|target| {
                self.active_roots()
                    .any(|(_, root)| root.starts_with(target))
            })
        {
            return Err(path_error(error_code::READ_ONLY, path));
        }
        Ok(ResolvedPath {
            root_name: root_name.to_owned(),
            root,
            leaf,
            canonical,
        })
    }

    fn excluded(&self, name: &str) -> bool {
        name.starts_with(".lanx-transfer-")
            || name.eq_ignore_ascii_case(&self.cfg.trash_dir_name)
            || self
                .cfg
                .exclude_names
                .iter()
                .any(|excluded| excluded.eq_ignore_ascii_case(name))
    }

    pub(crate) fn stat(&self, req: VfsStatRequest) -> Result<VfsStatResponse, LanxError> {
        let path = normalize(&req.path)?;
        let entry = if path == "/" {
            entry(&path, None, true, true)
        } else {
            let target = self
                .resolve(&path, false, false)?
                .canonical
                .expect("existing stat path");
            let metadata = target.metadata().map_err(|e| io_error(e, &path))?;
            entry(
                &path,
                Some(&metadata),
                metadata.is_dir(),
                path[1..].find('/').is_none(),
            )
        };
        Ok(VfsStatResponse {
            entry,
            cached_offline: false,
        })
    }

    pub(crate) fn list(&self, req: VfsListRequest) -> Result<VfsListResponse, LanxError> {
        let path = normalize(&req.path)?;
        let mut entries = Vec::new();
        if path == "/" {
            for (name, root) in self.active_roots() {
                let metadata = root.metadata().ok();
                entries.push(entry(&format!("/{name}"), metadata.as_ref(), true, true));
            }
        } else {
            let target = self.resolve(&path, false, false)?;
            let dir = target.canonical.expect("existing directory path");
            if !dir.is_dir() {
                return Err(path_error(error_code::NOT_A_DIRECTORY, &path));
            }
            for child in fs::read_dir(dir).map_err(|e| io_error(e, &path))? {
                let child = child.map_err(|e| io_error(e, &path))?;
                let name = child.file_name();
                let Some(name) = name.to_str() else { continue };
                if !valid_component(name) || (!req.include_hidden && self.excluded(name)) {
                    continue;
                }
                let Ok(canonical) = child.path().canonicalize() else {
                    continue;
                };
                if !canonical.starts_with(&target.root) {
                    continue;
                }
                if let Ok(metadata) = canonical.metadata() {
                    if metadata.is_dir() || metadata.is_file() {
                        entries.push(entry(
                            &format!("{path}/{name}"),
                            Some(&metadata),
                            metadata.is_dir(),
                            false,
                        ));
                    }
                }
            }
        }
        entries.sort_by(entry_order);
        Ok(VfsListResponse {
            path,
            entries,
            cached_offline: false,
            cached_at_unix_ms: now_ms(),
        })
    }

    pub(crate) fn read(&self, req: VfsReadRequest) -> Result<VfsReadResponse, LanxError> {
        if normalize(&req.path)? == "/" {
            return Err(path_error(error_code::IS_A_DIRECTORY, &req.path));
        }
        let target = self
            .resolve(&req.path, false, false)?
            .canonical
            .expect("existing file path");
        let metadata = regular_file(&target, &req.path)?;
        let total_size = metadata.len();
        let mut file = File::open(target).map_err(|e| io_error(e, &req.path))?;
        file.seek(SeekFrom::Start(req.offset))
            .map_err(|e| io_error(e, &req.path))?;
        let length = (req.length as usize).min(self.cfg.max_read_chunk_bytes);
        let mut data = Vec::with_capacity(length);
        file.take(length as u64)
            .read_to_end(&mut data)
            .map_err(|e| io_error(e, &req.path))?;
        let eof = req.offset.saturating_add(data.len() as u64) >= total_size;
        Ok(VfsReadResponse {
            data,
            eof,
            total_size,
        })
    }

    pub(crate) fn write(&self, req: VfsWriteRequest) -> Result<VfsWriteResponse, LanxError> {
        if req.data.len() > self.cfg.max_read_chunk_bytes {
            return Err(LanxError::Rpc(
                RpcError::new(
                    error_code::INVALID_REQUEST,
                    "VFS write exceeds the chunk limit",
                )
                .with_details(
                    serde_json::json!({"max_write_chunk_bytes": self.cfg.max_read_chunk_bytes}),
                ),
            ));
        }
        req.offset
            .checked_add(req.data.len() as u64)
            .ok_or_else(|| LanxError::invalid_request("VFS write offset overflow"))?;
        let target = self.resolve(&req.path, true, req.create)?;
        let mut options = OpenOptions::new();
        options.write(true);
        let path = if let Some(path) = target.canonical {
            regular_file(&path, &req.path)?;
            options.truncate(req.truncate);
            path
        } else {
            options.create_new(true);
            target.leaf
        };
        let mut file = options.open(path).map_err(|e| io_error(e, &req.path))?;
        file.seek(SeekFrom::Start(req.offset))
            .map_err(|e| io_error(e, &req.path))?;
        file.write_all(&req.data)
            .map_err(|e| io_error(e, &req.path))?;
        let new_size = file.metadata().map_err(|e| io_error(e, &req.path))?.len();
        Ok(VfsWriteResponse {
            bytes_written: req.data.len() as u64,
            new_size,
        })
    }

    pub(crate) fn truncate(
        &self,
        req: VfsTruncateRequest,
    ) -> Result<VfsTruncateResponse, LanxError> {
        let target = self
            .resolve(&req.path, true, false)?
            .canonical
            .expect("existing file path");
        regular_file(&target, &req.path)?;
        OpenOptions::new()
            .write(true)
            .open(target)
            .and_then(|file| file.set_len(req.size))
            .map_err(|e| io_error(e, &req.path))?;
        Ok(VfsTruncateResponse { new_size: req.size })
    }

    pub(crate) fn mkdir(&self, req: VfsMkdirRequest) -> Result<VfsMkdirResponse, LanxError> {
        let path = normalize(&req.path)?;
        let target = self.resolve(&path, true, true)?;
        fs::create_dir(&target.leaf).map_err(|e| io_error(e, &path))?;
        let metadata = target.leaf.metadata().map_err(|e| io_error(e, &path))?;
        Ok(VfsMkdirResponse {
            entry: entry(&path, Some(&metadata), true, false),
        })
    }

    pub(crate) fn rename(&self, req: VfsRenameRequest) -> Result<VfsRenameResponse, LanxError> {
        let from = self.resolve(&req.from_path, true, false)?;
        let path = normalize(&req.to_path)?;
        let to = self.resolve(&path, true, true)?;
        if to.canonical.is_some() && !req.overwrite {
            return Err(path_error(error_code::ALREADY_EXISTS, &path));
        }
        if to.canonical.is_some() {
            let from_dir = from
                .leaf
                .symlink_metadata()
                .map_err(|e| io_error(e, &req.from_path))?
                .is_dir();
            let to_dir = to
                .leaf
                .symlink_metadata()
                .map_err(|e| io_error(e, &path))?
                .is_dir();
            if from_dir != to_dir {
                return Err(path_error(
                    if to_dir {
                        error_code::IS_A_DIRECTORY
                    } else {
                        error_code::NOT_A_DIRECTORY
                    },
                    &path,
                ));
            }
        }
        move_path(&from.leaf, &to.leaf).map_err(|e| io_error(e, &path))?;
        let metadata = to.leaf.metadata().map_err(|e| io_error(e, &path))?;
        Ok(VfsRenameResponse {
            entry: entry(&path, Some(&metadata), metadata.is_dir(), false),
        })
    }

    pub(crate) fn delete(&self, req: VfsDeleteRequest) -> Result<VfsDeleteResponse, LanxError> {
        let path = normalize(&req.path)?;
        let target = self.resolve(&path, true, false)?;
        let metadata = target
            .leaf
            .symlink_metadata()
            .map_err(|e| io_error(e, &path))?;
        let trash_name = &self.cfg.trash_dir_name;
        let trash = target.root.join(trash_name);
        let trash_dir = trash
            .symlink_metadata()
            .ok()
            .filter(Metadata::is_dir)
            .and_then(|_| trash.canonicalize().ok())
            .filter(|path| path.parent() == Some(target.root.as_path()));
        let inside_trash = trash_dir.as_ref().is_some_and(|trash| {
            target.leaf.starts_with(trash)
                || target
                    .canonical
                    .as_ref()
                    .is_some_and(|path| path.starts_with(trash))
        });
        if self.cfg.soft_delete && !req.permanent && !inside_trash {
            if !valid_component(trash_name) || trash_name.contains(['/', '\\']) {
                return Err(path_error(error_code::INVALID_PATH, trash_name));
            }
            let trash_path = format!("/{}/{trash_name}", target.root_name);
            let trash_target = self.resolve(&trash_path, false, true)?;
            match trash_target.canonical {
                None => fs::create_dir(&trash_target.leaf).map_err(|e| io_error(e, &trash_path))?,
                Some(ref dir) if Some(dir) == trash_dir.as_ref() => {}
                Some(_) => return Err(path_error(error_code::INVALID_PATH, &trash_path)),
            }
            let name = path.rsplit('/').next().expect("nonempty path");
            let mut timestamp = now_ms();
            loop {
                let dest_name = format!("{timestamp}_{name}");
                let dest = trash_target.leaf.join(&dest_name);
                match dest.symlink_metadata() {
                    Ok(_) => timestamp += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        move_path(&target.leaf, &dest).map_err(|e| io_error(e, &path))?;
                        return Ok(VfsDeleteResponse {
                            deleted: true,
                            trashed_to: Some(format!("{trash_path}/{dest_name}")),
                        });
                    }
                    Err(e) => return Err(io_error(e, &trash_path)),
                }
            }
        }
        remove_path(&target.leaf, &metadata, req.recursive).map_err(|e| io_error(e, &path))?;
        Ok(VfsDeleteResponse {
            deleted: true,
            trashed_to: None,
        })
    }

    fn walk(
        &self,
        root: &Path,
        prefix: &str,
        max_depth: usize,
    ) -> impl Iterator<Item = VfsEntry> + '_ {
        let root = root.to_owned();
        let sandbox_root = root.clone();
        let prefix = prefix.to_owned();
        WalkDir::new(&root)
            .max_depth(max_depth)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(move |item: &DirEntry| {
                item.depth() == 0
                    || item.file_name().to_str().is_some_and(|name| {
                        valid_component(name)
                            && !self.excluded(name)
                            && !item.file_type().is_symlink()
                            && (!item.file_type().is_dir()
                                || item
                                    .path()
                                    .canonicalize()
                                    .is_ok_and(|path| path.starts_with(&sandbox_root)))
                    })
            })
            .filter_map(move |item| {
                let item = item.ok()?;
                if item.depth() == 0 || !(item.file_type().is_dir() || item.file_type().is_file()) {
                    return None;
                }
                let canonical = item.path().canonicalize().ok()?;
                if !canonical.starts_with(&root) {
                    return None;
                }
                let relative = item.path().strip_prefix(&root).ok()?;
                let suffix = relative
                    .iter()
                    .map(|p| p.to_str())
                    .collect::<Option<Vec<_>>>()?
                    .join("/");
                let metadata = canonical.metadata().ok()?;
                Some(entry(
                    &format!("{prefix}/{suffix}"),
                    Some(&metadata),
                    metadata.is_dir(),
                    false,
                ))
            })
    }

    pub(crate) fn search(&self, req: VfsSearchRequest) -> Result<VfsSearchResponse, LanxError> {
        let path = normalize(&req.path)?;
        let limit = if req.max_results == 0 {
            100
        } else {
            req.max_results.min(1000)
        } as usize;
        let query = req.query.unwrap_or_default().to_lowercase();
        let extension = req
            .extension
            .map(|ext| ext.trim_start_matches('.').to_lowercase());
        let matches = |entry: &VfsEntry| {
            entry.name.to_lowercase().contains(&query)
                && extension.as_ref().is_none_or(|ext| {
                    !entry.is_dir
                        && Path::new(&entry.name)
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.to_lowercase() == *ext)
                })
                && req
                    .modified_after_unix_ms
                    .is_none_or(|min| entry.modified_unix_ms > min)
        };
        let mut entries = if path == "/" {
            self.active_roots()
                .flat_map(|(name, root)| self.walk(&root, &format!("/{name}"), usize::MAX))
                .filter(matches)
                .take(limit + 1)
                .collect::<Vec<_>>()
        } else {
            let target = self
                .resolve(&path, false, false)?
                .canonical
                .expect("existing search path");
            let metadata = target.metadata().map_err(|e| io_error(e, &path))?;
            if path[1..].split('/').skip(1).any(|part| self.excluded(part)) {
                Vec::new()
            } else if metadata.is_dir() {
                self.walk(&target, &path, usize::MAX)
                    .filter(matches)
                    .take(limit + 1)
                    .collect()
            } else {
                std::iter::once(entry(&path, Some(&metadata), false, false))
                    .filter(matches)
                    .collect()
            }
        };
        let truncated = entries.len() > limit;
        entries.truncate(limit);
        Ok(VfsSearchResponse { entries, truncated })
    }

    pub(crate) fn recent(&self, req: VfsRecentRequest) -> Result<VfsRecentResponse, LanxError> {
        let limit = if req.limit == 0 {
            50
        } else {
            req.limit.min(200)
        } as usize;
        let depth = if req.max_depth == 0 {
            4
        } else {
            req.max_depth.min(8)
        } as usize;
        let mut entries = Vec::with_capacity(limit * 2);
        for item in self
            .active_roots()
            .flat_map(|(name, root)| self.walk(&root, &format!("/{name}"), depth))
            .filter(|entry| !entry.is_dir)
        {
            entries.push(item);
            if entries.len() == limit * 2 {
                entries.sort_unstable_by(recent_order);
                entries.truncate(limit);
            }
        }
        entries.sort_unstable_by(recent_order);
        entries.truncate(limit);
        Ok(VfsRecentResponse {
            entries,
            generated_at_unix_ms: now_ms(),
            cached_offline: false,
        })
    }

    pub(crate) fn disk_usage(
        &self,
        _: VfsDiskUsageRequest,
    ) -> Result<VfsDiskUsageResponse, LanxError> {
        let path = match self
            .active_roots()
            .next()
            .map(|(_, path)| path)
            .or_else(|| dirs::home_dir().filter(|path| path.is_dir()))
        {
            Some(path) => path,
            None => std::env::current_dir()?,
        };
        let (total_bytes, free_bytes, available_bytes) = disk_usage(&path)?;
        Ok(VfsDiskUsageResponse {
            total_bytes,
            free_bytes,
            available_bytes,
            cached_offline: false,
        })
    }
}

fn default_roots() -> BTreeMap<String, PathBuf> {
    #[cfg(any(target_os = "android", feature = "android-pal"))]
    let (base, names) = (
        Some(PathBuf::from("/sdcard")),
        ["DCIM", "Pictures", "Download", "Documents", "Recordings"],
    );
    #[cfg(not(any(target_os = "android", feature = "android-pal")))]
    let (base, names) = (dirs::home_dir(), ["Desktop", "Documents", "Downloads"]);
    base.into_iter()
        .flat_map(|base| {
            names.into_iter().filter_map(move |name| {
                let path = base.join(name);
                path.is_dir().then(|| (name.to_owned(), path))
            })
        })
        .collect()
}

fn regular_file(path: &Path, virtual_path: &str) -> Result<Metadata, LanxError> {
    let metadata = path.metadata().map_err(|e| io_error(e, virtual_path))?;
    if metadata.is_dir() {
        return Err(path_error(error_code::IS_A_DIRECTORY, virtual_path));
    }
    if !metadata.is_file() {
        return Err(path_error(error_code::INVALID_PATH, virtual_path));
    }
    Ok(metadata)
}

fn remove_path(path: &Path, metadata: &Metadata, recursive: bool) -> io::Result<()> {
    let kind = metadata.file_type();
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if kind.is_symlink_dir() {
            return fs::remove_dir(path);
        }
    }
    if !kind.is_dir() {
        fs::remove_file(path)
    } else if recursive {
        fs::remove_dir_all(path)
    } else {
        fs::remove_dir(path)
    }
}

fn move_path(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
        result => return result,
    }
    let metadata = from.symlink_metadata()?;
    let parent = to.parent().expect("resolved destination parent");
    let staging = tempfile::tempdir_in(parent)?;
    let copied = staging.path().join("item");
    if metadata.is_dir() {
        for child in WalkDir::new(from).follow_links(false) {
            let child = child?;
            let relative = child
                .path()
                .strip_prefix(from)
                .expect("walk stays below source");
            let target = copied.join(relative);
            if child.file_type().is_dir() {
                fs::create_dir(target)?;
            } else {
                copy_regular(child.path(), &target, &child.metadata()?)?;
            }
        }
    } else {
        copy_regular(from, &copied, &metadata)?;
    }
    fs::rename(copied, to)?;
    remove_path(from, &metadata, true)
}

fn copy_regular(from: &Path, to: &Path, metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cross-filesystem move requires regular files",
        ));
    }
    fs::copy(from, to)?;
    Ok(())
}

#[cfg(unix)]
fn disk_usage(path: &Path) -> io::Result<(u64, u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: The path is NUL terminated and statvfs initializes info on success.
    if unsafe { libc::statvfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    let block_size = u64::from(info.f_frsize);
    Ok((
        u64::from(info.f_blocks).saturating_mul(block_size),
        u64::from(info.f_bfree).saturating_mul(block_size),
        u64::from(info.f_bavail).saturating_mul(block_size),
    ))
}

#[cfg(windows)]
fn disk_usage(path: &Path) -> io::Result<(u64, u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let (mut total, mut free, mut available) = (0, 0, 0);
    // SAFETY: The path is NUL terminated and the three outputs are valid u64 pointers.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((total, free, available))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(root: &Path) -> Server {
        Server::new(VfsConfig {
            roots: [("Docs".into(), root.to_string_lossy().into_owned())].into(),
            max_read_chunk_bytes: 4096,
            ..VfsConfig::default()
        })
    }

    fn code(err: LanxError) -> String {
        err.to_rpc_error().code
    }

    #[test]
    fn normalizes_separators_and_rejects_traversal() {
        assert_eq!(
            normalize(r"\\Docs//folder\text.txt\\").unwrap(),
            "/Docs/folder/text.txt"
        );
        assert_eq!(normalize("///").unwrap(), "/");
        for bad in [
            "/Docs/../private",
            "/Docs/./private",
            "/Docs/no\0pe",
            r"/Docs\..\private",
        ] {
            assert_eq!(code(normalize(bad).unwrap_err()), error_code::INVALID_PATH);
        }
        #[cfg(windows)]
        for bad in [
            "/Docs/C:outside",
            "/Docs/.. ",
            "/Docs/CON.txt",
            "/Docs/file:stream",
        ] {
            assert_eq!(code(normalize(bad).unwrap_err()), error_code::INVALID_PATH);
        }
    }

    #[cfg(windows)]
    fn junction(target: &Path, link: &Path) -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
        use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;
        use windows_sys::Win32::System::IO::DeviceIoControl;

        // Junctions exercise the same canonicalization check without symlink privileges.
        fs::create_dir(link)?;
        let handle = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(link)?;
        let target = target.canonicalize()?;
        let display = target.to_str().unwrap().strip_prefix(r"\\?\").unwrap();
        let substitute = format!(r"\??\{display}");
        let substitute_bytes = (substitute.encode_utf16().count() * 2) as u16;
        let display_bytes = (display.encode_utf16().count() * 2) as u16;
        let mut data = Vec::new();
        data.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        // Four 16-bit path fields, then two NUL-terminated UTF-16 paths.
        for value in [
            12 + substitute_bytes + display_bytes,
            0,
            0,
            substitute_bytes,
            substitute_bytes + 2,
            display_bytes,
        ] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        for digit in substitute
            .encode_utf16()
            .chain([0])
            .chain(display.encode_utf16())
            .chain([0])
        {
            data.extend_from_slice(&digit.to_le_bytes());
        }
        let mut returned = 0;
        // SAFETY: The open directory handle and input buffer remain valid during the synchronous call.
        if unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr().cast(),
                data.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[test]
    fn rejects_symlinks_escaping_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("private"), b"private").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        #[cfg(windows)]
        junction(&outside, &root.join("escape")).unwrap();

        let vfs = server(&root);
        assert_eq!(
            code(
                vfs.read(VfsReadRequest {
                    device: String::new(),
                    path: "/Docs/escape/private".into(),
                    offset: 0,
                    length: 10,
                })
                .unwrap_err()
            ),
            error_code::INVALID_PATH,
        );
        assert_eq!(
            code(
                vfs.mkdir(VfsMkdirRequest {
                    device: String::new(),
                    path: "/Docs/escape/new".into()
                })
                .unwrap_err()
            ),
            error_code::INVALID_PATH,
        );
        assert!(vfs
            .list(VfsListRequest {
                device: String::new(),
                path: "/Docs".into(),
                include_hidden: true
            })
            .unwrap()
            .entries
            .is_empty());
        assert!(!outside.join("new").exists());
    }

    #[test]
    fn organizes_reads_and_indexes_local_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let vfs = server(root);
        let stat = |path: &str| {
            vfs.stat(VfsStatRequest {
                device: String::new(),
                path: path.into(),
            })
        };
        let list = |path: &str, include_hidden| {
            vfs.list(VfsListRequest {
                device: String::new(),
                path: path.into(),
                include_hidden,
            })
        };
        let mkdir = |path: &str| {
            vfs.mkdir(VfsMkdirRequest {
                device: String::new(),
                path: path.into(),
            })
        };
        let delete = |path: &str, recursive, permanent| {
            vfs.delete(VfsDeleteRequest {
                device: String::new(),
                path: path.into(),
                recursive,
                permanent,
            })
        };
        let rename = |from: &str, to: &str, overwrite| {
            vfs.rename(VfsRenameRequest {
                device: String::new(),
                from_path: from.into(),
                to_path: to.into(),
                overwrite,
            })
        };
        let bytes = vec![0x7a; 4096];
        let write = |path: &str, offset, data, create, truncate| {
            vfs.write(VfsWriteRequest {
                device: String::new(),
                path: path.into(),
                offset,
                data,
                create,
                truncate,
            })
        };
        let read = |path: &str, offset, length| {
            vfs.read(VfsReadRequest {
                device: String::new(),
                path: path.into(),
                offset,
                length,
            })
        };
        assert_eq!(list("/", false).unwrap().entries[0].path, "/Docs");
        assert!(stat("/Docs/").unwrap().entry.readonly);
        assert_eq!(
            code(delete("/Docs", true, true).unwrap_err()),
            error_code::READ_ONLY
        );
        assert_eq!(
            code(rename("/Docs", "/Docs/moved", true).unwrap_err()),
            error_code::READ_ONLY
        );
        assert_eq!(
            code(mkdir("/Docs/missing/folder").unwrap_err()),
            error_code::FILE_NOT_FOUND
        );
        assert!(mkdir("/Docs/zeta").unwrap().entry.is_dir);
        assert_eq!(
            code(mkdir("/Docs/zeta").unwrap_err()),
            error_code::ALREADY_EXISTS
        );
        assert_eq!(
            write("/Docs/One.TXT", 0, bytes.clone(), true, true)
                .unwrap()
                .new_size,
            4096
        );
        assert_eq!(
            write("/Docs/One.TXT", 4096, b"abc".to_vec(), false, false)
                .unwrap()
                .new_size,
            4099
        );
        let first = read("/Docs/One.TXT", 0, 9000).unwrap();
        assert_eq!(first.data, bytes);
        assert!(!first.eof);
        assert_eq!(read("/Docs/One.TXT", 4097, 9000).unwrap().data, b"bc");
        assert!(read("/Docs/One.TXT", 4099, 1).unwrap().eof);
        assert_eq!(
            code(list("/Docs/One.TXT", false).unwrap_err()),
            error_code::NOT_A_DIRECTORY
        );
        assert_eq!(
            code(read("/Docs/zeta", 0, 1).unwrap_err()),
            error_code::IS_A_DIRECTORY
        );
        assert_eq!(
            code(write("/Docs/missing", 0, vec![1], false, false).unwrap_err()),
            error_code::FILE_NOT_FOUND
        );

        assert_eq!(
            vfs.truncate(VfsTruncateRequest {
                device: String::new(),
                path: "/Docs/One.TXT".into(),
                size: 7,
            })
            .unwrap()
            .new_size,
            7
        );
        fs::write(root.join(".DS_Store"), b"ignored").unwrap();
        fs::write(root.join("a.txt"), b"first").unwrap();
        assert_eq!(
            list("/Docs", false)
                .unwrap()
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["zeta", "a.txt", "One.TXT"]
        );
        assert_eq!(list("/Docs", true).unwrap().entries.len(), 4);
        assert_eq!(
            code(rename("/Docs/One.TXT", "/Docs/a.txt", false).unwrap_err()),
            error_code::ALREADY_EXISTS
        );
        assert_eq!(
            rename("/Docs/One.TXT", "/Docs/zeta/ONE.txt", false)
                .unwrap()
                .entry
                .size,
            7
        );
        assert!(!root.join("One.TXT").exists());

        let search = vfs
            .search(VfsSearchRequest {
                device: String::new(),
                path: "/".into(),
                query: Some("one".into()),
                extension: Some(".tXT".into()),
                max_results: 1,
                modified_after_unix_ms: None,
            })
            .unwrap();
        assert_eq!(search.entries[0].path, "/Docs/zeta/ONE.txt");
        assert!(!search.truncated);
        let recent = vfs
            .recent(VfsRecentRequest {
                device: String::new(),
                limit: 0,
                max_depth: 1,
            })
            .unwrap();
        assert_eq!(
            recent
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["a.txt"]
        );
        assert!(
            vfs.disk_usage(VfsDiskUsageRequest {
                device: String::new()
            })
            .unwrap()
            .total_bytes
                > 0
        );

        assert_eq!(
            code(delete("/Docs/zeta", false, true).unwrap_err()),
            error_code::DIR_NOT_EMPTY
        );
        let trash = delete("/Docs/zeta", true, false)
            .unwrap()
            .trashed_to
            .unwrap();
        assert!(trash.starts_with("/Docs/.lanx_trash/"));
        assert!(!list("/Docs", false)
            .unwrap()
            .entries
            .iter()
            .any(|e| e.name == ".lanx_trash"));
        assert!(stat(&trash).unwrap().entry.is_dir);
        assert!(delete(&trash, true, false).unwrap().trashed_to.is_none());
        assert_eq!(code(stat(&trash).unwrap_err()), error_code::FILE_NOT_FOUND);
        assert!(delete("/Docs/a.txt", false, true)
            .unwrap()
            .trashed_to
            .is_none());
    }
}
