//! Local REST API (`/api/v1/*`) implementing `PROTOCOL.md §8.3`.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Multipart, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};

use lanx_proto::rpc::{
    ClipboardAction, ClipboardApiFormat, ClipboardRequest, ClipboardResponse, ExecRequest,
    ExecResult, GetConfigRequest, GetConfigResponse, HealthResponse, InputInjectRequest,
    InputInjectResponse, KvmFocusRequest, KvmFocusResponse, ListDevicesRequest,
    ListDevicesResponse, PatchConfigRequest, PatchConfigResponse, ScreenshotData,
    ScreenshotRequest, SendFileRequest, SendFileResponse, TailInputEventsRequest,
    TailInputEventsResponse, TelemetryEventKind, TransferProgress,
};
use lanx_proto::rpc::{
    VfsDeleteRequest, VfsDeleteResponse, VfsDiskUsageRequest, VfsDiskUsageResponse, VfsListRequest,
    VfsListResponse, VfsMkdirRequest, VfsMkdirResponse, VfsReadRequest, VfsReadResponse,
    VfsRecentRequest, VfsRecentResponse, VfsRenameRequest, VfsRenameResponse, VfsSearchRequest,
    VfsSearchResponse, VfsStatRequest, VfsStatResponse, VfsTransferRequest, VfsTransferResponse,
    VfsWriteRequest, VfsWriteResponse,
};
use lanx_proto::{EngineControl, LanxError, NodeId};

/// Shared Axum handler state.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<dyn EngineControl>,
    pub session_token: String,
}

/// Wrapper converting [`LanxError`] into `(StatusCode, Json<RpcError>)`.
#[derive(Debug)]
pub struct ApiError(pub LanxError);

impl From<LanxError> for ApiError {
    fn from(err: LanxError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.http_status_code())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0.to_rpc_error())).into_response()
    }
}

/// JSON screenshot response returned when `Accept: application/json` or `POST /api/v1/screenshot`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScreenshotJsonResponse {
    pub device: NodeId,
    pub native_width: u32,
    pub native_height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub scale_factor: f64,
    pub image_width: u32,
    pub image_height: u32,
    pub mime_type: String,
    pub data_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_to_local_path: Option<String>,
}

impl ScreenshotJsonResponse {
    pub fn from_data(data: &ScreenshotData, saved_to_local_path: Option<String>) -> Self {
        Self {
            device: data.device,
            native_width: data.native_width,
            native_height: data.native_height,
            logical_width: data.logical_width,
            logical_height: data.logical_height,
            scale_factor: data.scale_factor,
            image_width: data.image_width,
            image_height: data.image_height,
            mime_type: "image/png".to_string(),
            data_base64: base64::engine::general_purpose::STANDARD.encode(&data.png_bytes),
            saved_to_local_path,
        }
    }
}

/// Builds the `/api/v1/*` REST sub-router.
pub fn rest_router(state: AppState) -> Router {
    let upload_route = Router::new()
        .route("/api/v1/transfers/upload", post(upload_transfer))
        // Allow large browser drag-and-drop uploads (up to 512 MiB).
        .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
        .with_state(state.clone());

    Router::new()
        .route("/api/v1/health", get(get_health))
        .route("/api/v1/devices", get(get_devices))
        .route("/api/v1/config", get(get_config).patch(patch_config))
        .route("/api/v1/manage/overview", get(manage_overview))
        .route("/api/v1/manage/audio", get(manage_audio_overview))
        .route("/api/v1/manage/audio/config", post(update_audio_config))
        .route("/api/v1/manage/audio/peer", post(update_audio_peer))
        .route("/api/v1/manage/topology/apply", post(manage_apply_topology))
        .route(
            "/api/v1/manage/peer/policy",
            post(manage_update_peer_policy),
        )
        .route("/api/v1/manage/mounts/apply", post(manage_apply_mounts))
        .route("/api/v1/manage/mounts/open", post(manage_open_mount))
        .route(
            "/api/v1/manage/autostart",
            get(manage_get_autostart).post(manage_set_autostart),
        )
        .route("/api/v1/manage/android/status", get(manage_android_status))
        .route("/api/v1/manage/android/pair", post(manage_android_pair))
        .route("/api/v1/manage/android/wake", post(manage_android_wake))
        .route("/api/v1/transfers", get(list_transfers).post(send_transfer))
        .route("/api/v1/transfers/send", post(send_transfer))
        .route(
            "/api/v1/clipboard",
            get(get_clipboard).post(set_clipboard).put(set_clipboard),
        )
        .route(
            "/api/v1/screenshot",
            get(get_screenshot).post(post_screenshot),
        )
        .route("/api/v1/exec", post(exec_cmd))
        .route("/api/v1/input/inject", post(inject_input))
        .route("/api/v1/telemetry/input", get(tail_input_events))
        .route("/api/v1/kvm/focus", post(set_kvm_focus))
        .route("/api/v1/fs/stat", get(stat))
        .route("/api/v1/fs/list", get(list))
        .route("/api/v1/fs/read", get(fs_read))
        .route(
            "/api/v1/fs/write",
            post(fs_write).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/v1/fs/mkdir", post(mkdir))
        .route("/api/v1/fs/rename", post(rename))
        .route("/api/v1/fs/delete", post(delete))
        .route("/api/v1/fs/search", get(search).post(search_post))
        .route("/api/v1/fs/recent", get(recent))
        .route("/api/v1/fs/disk_usage", get(disk_usage))
        .route("/api/v1/fs/transfer", post(transfer))
        .with_state(state)
        .merge(upload_route)
}

async fn manage_audio_overview(
    State(state): State<AppState>,
) -> Result<Json<lanx_proto::rpc::ManageAudioOverviewResponse>, ApiError> {
    Ok(Json(state.engine.manage_audio_overview().await?))
}

async fn update_audio_config(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::UpdateAudioConfigRequest>,
) -> Result<Json<lanx_proto::rpc::ManageAudioOverviewResponse>, ApiError> {
    Ok(Json(state.engine.update_audio_config(req).await?))
}

async fn update_audio_peer(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::UpdateAudioPeerRequest>,
) -> Result<Json<lanx_proto::rpc::ManageAudioOverviewResponse>, ApiError> {
    Ok(Json(state.engine.update_audio_peer(req).await?))
}

async fn manage_overview(
    State(state): State<AppState>,
) -> Result<Json<lanx_proto::rpc::ManageOverviewResponse>, ApiError> {
    Ok(Json(state.engine.manage_overview().await?))
}

async fn manage_apply_topology(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::ApplyTopologyRequest>,
) -> Result<Json<lanx_proto::rpc::ApplyTopologyResponse>, ApiError> {
    Ok(Json(state.engine.manage_apply_topology(req).await?))
}

async fn manage_update_peer_policy(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::UpdatePeerPolicyRequest>,
) -> Result<Json<lanx_proto::rpc::UpdatePeerPolicyResponse>, ApiError> {
    Ok(Json(state.engine.manage_update_peer_policy(req).await?))
}

async fn manage_apply_mounts(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::ApplyMountsRequest>,
) -> Result<Json<lanx_proto::rpc::ApplyMountsResponse>, ApiError> {
    Ok(Json(state.engine.manage_apply_mounts(req).await?))
}

async fn manage_open_mount(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::OpenMountRequest>,
) -> Result<StatusCode, ApiError> {
    state.engine.manage_open_mount(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn manage_get_autostart(
    State(state): State<AppState>,
) -> Result<Json<lanx_proto::rpc::AutostartStatus>, ApiError> {
    Ok(Json(state.engine.manage_get_autostart().await?))
}

async fn manage_set_autostart(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::SetAutostartRequest>,
) -> Result<Json<lanx_proto::rpc::AutostartStatus>, ApiError> {
    Ok(Json(state.engine.manage_set_autostart(req).await?))
}

async fn manage_android_status(
    State(state): State<AppState>,
) -> Result<Json<lanx_proto::rpc::AndroidAdbStatusResponse>, ApiError> {
    Ok(Json(state.engine.manage_android_status().await?))
}

async fn manage_android_pair(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::AndroidAdbPairRequest>,
) -> Result<Json<lanx_proto::rpc::AndroidAdbPairResponse>, ApiError> {
    Ok(Json(state.engine.manage_android_pair(req).await?))
}

async fn manage_android_wake(
    State(state): State<AppState>,
    Json(req): Json<lanx_proto::rpc::AndroidAdbWakeRequest>,
) -> Result<Json<lanx_proto::rpc::AndroidAdbWakeResponse>, ApiError> {
    Ok(Json(state.engine.manage_android_wake(req).await?))
}

async fn get_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(state.engine.health().await)
}

#[derive(Debug, Default, Deserialize)]
struct ListDevicesQuery {
    #[serde(default)]
    include_disconnected_cached: bool,
}

async fn get_devices(
    State(state): State<AppState>,
    Query(query): Query<ListDevicesQuery>,
) -> Result<Json<ListDevicesResponse>, ApiError> {
    let res = state
        .engine
        .list_devices(ListDevicesRequest {
            include_disconnected_cached: query.include_disconnected_cached,
        })
        .await?;
    Ok(Json(res))
}

#[derive(Debug, Default, Deserialize)]
struct GetConfigQuery {
    device: Option<String>,
    section: Option<String>,
    redact_secrets: Option<bool>,
}

async fn get_config(
    State(state): State<AppState>,
    Query(query): Query<GetConfigQuery>,
) -> Result<Json<GetConfigResponse>, ApiError> {
    let req = GetConfigRequest {
        device: query.device.unwrap_or_else(|| "self".to_string()),
        section: query.section,
        redact_secrets: query.redact_secrets.unwrap_or(true),
    };
    Ok(Json(state.engine.get_config(req).await?))
}

#[derive(Debug, Default, Deserialize)]
struct PatchConfigQuery {
    device: Option<String>,
    dry_run: Option<bool>,
}

async fn patch_config(
    State(state): State<AppState>,
    Query(query): Query<PatchConfigQuery>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<PatchConfigResponse>, ApiError> {
    let req = parse_patch_config_request(query, body)?;
    Ok(Json(state.engine.patch_config(req).await?))
}

/// Supports both raw RFC 7396 merge patch JSON objects (`{"kvm": {...}}` with `?device=...`)
/// and wrapped `PatchConfigRequest` payloads (`{"device": "...", "patch": {...}, "dry_run": false}`).
fn parse_patch_config_request(
    query: PatchConfigQuery,
    body: serde_json::Value,
) -> Result<PatchConfigRequest, LanxError> {
    let Some(obj) = body.as_object() else {
        return Err(LanxError::invalid_request(
            "PATCH /api/v1/config body must be a JSON object",
        ));
    };

    let is_wrapped = obj.get("patch").is_some_and(|v| v.is_object())
        && obj
            .keys()
            .all(|k| matches!(k.as_str(), "device" | "patch" | "dry_run"));

    if is_wrapped {
        let mut parsed: PatchConfigRequest = serde_json::from_value(body)
            .map_err(|e| LanxError::invalid_request(format!("invalid patch_config body: {e}")))?;
        if let Some(dev) = query.device {
            parsed.device = dev;
        }
        if let Some(dry) = query.dry_run {
            parsed.dry_run = dry;
        }
        Ok(parsed)
    } else {
        Ok(PatchConfigRequest {
            device: query.device.unwrap_or_else(|| "self".to_string()),
            patch: body,
            dry_run: query.dry_run.unwrap_or(false),
        })
    }
}

async fn list_transfers(
    State(state): State<AppState>,
) -> Result<Json<Vec<TransferProgress>>, ApiError> {
    Ok(Json(state.engine.list_transfers().await?))
}

async fn send_transfer(
    State(state): State<AppState>,
    Json(req): Json<SendFileRequest>,
) -> Result<Json<SendFileResponse>, ApiError> {
    Ok(Json(state.engine.send_file(req).await?))
}

#[derive(Debug, Default, Deserialize)]
struct UploadQuery {
    target: Option<String>,
    target_device: Option<String>,
    dest_subpath: Option<String>,
}

async fn upload_transfer(
    State(state): State<AppState>,
    Query(query): Query<UploadQuery>,
    mut multipart: Multipart,
) -> Result<Json<SendFileResponse>, ApiError> {
    let mut target_device = query.target.or(query.target_device);
    let mut dest_subpath = query.dest_subpath;
    let mut uploaded_file: Option<(String, Vec<u8>)> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| LanxError::invalid_request(format!("invalid multipart form data: {e}")))?
    {
        let field_name = field.name().unwrap_or_default().to_string();
        let file_name_opt = field.file_name().map(str::to_string);

        if file_name_opt.is_some() || field_name == "file" {
            let file_name = file_name_opt
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "upload.bin".to_string());
            let mut bytes = Vec::new();
            let mut field = field;
            while let Some(chunk) = field.chunk().await.map_err(|e| {
                LanxError::invalid_request(format!("error reading uploaded file chunk: {e}"))
            })? {
                bytes.extend_from_slice(&chunk);
            }
            uploaded_file = Some((file_name, bytes));
        } else if field_name == "target" || field_name == "target_device" {
            let val = field.text().await.map_err(|e| {
                LanxError::invalid_request(format!("invalid target field in multipart form: {e}"))
            })?;
            if !val.trim().is_empty() {
                target_device = Some(val);
            }
        } else if field_name == "dest_subpath" {
            let val = field.text().await.map_err(|e| {
                LanxError::invalid_request(format!(
                    "invalid dest_subpath field in multipart form: {e}"
                ))
            })?;
            if !val.trim().is_empty() {
                dest_subpath = Some(val);
            }
        }
    }

    let target = target_device
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            LanxError::invalid_request(
                "upload requires 'target' (or 'target_device') query parameter or multipart field",
            )
        })?;
    let (file_name, bytes) = uploaded_file
        .ok_or_else(|| LanxError::invalid_request("multipart form missing file field"))?;

    let resp = state
        .engine
        .upload_file_bytes(target, file_name, dest_subpath, bytes)
        .await?;
    Ok(Json(resp))
}

#[derive(Debug, Default, Deserialize)]
struct ClipboardQuery {
    device: Option<String>,
    format: Option<ClipboardApiFormat>,
}

async fn get_clipboard(
    State(state): State<AppState>,
    Query(query): Query<ClipboardQuery>,
) -> Result<Json<ClipboardResponse>, ApiError> {
    let req = ClipboardRequest {
        device: query.device.unwrap_or_else(|| "self".to_string()),
        action: ClipboardAction::Get,
        format: query.format.unwrap_or_default(),
        content: None,
    };
    Ok(Json(state.engine.clipboard(req).await?))
}

#[derive(Debug, Deserialize)]
struct ClipboardBody {
    #[serde(default)]
    device: Option<String>,
    #[serde(default)]
    action: Option<ClipboardAction>,
    #[serde(default)]
    format: ClipboardApiFormat,
    #[serde(default)]
    content: Option<String>,
}

async fn set_clipboard(
    State(state): State<AppState>,
    Query(query): Query<ClipboardQuery>,
    Json(body): Json<ClipboardBody>,
) -> Result<Json<ClipboardResponse>, ApiError> {
    let req = ClipboardRequest {
        device: body
            .device
            .or(query.device)
            .unwrap_or_else(|| "self".to_string()),
        action: body.action.unwrap_or(ClipboardAction::Set),
        format: body.format,
        content: body.content,
    };
    Ok(Json(state.engine.clipboard(req).await?))
}

#[derive(Debug, Default, Deserialize)]
struct ScreenshotQuery {
    device: Option<String>,
    display: Option<u32>,
    display_index: Option<u32>,
    max_width: Option<u32>,
    save_to_local_path: Option<String>,
}

async fn maybe_save_screenshot(
    data: &ScreenshotData,
    save_to_local_path: &Option<String>,
) -> Result<(), LanxError> {
    if let Some(path) = save_to_local_path {
        tokio::fs::write(path, &data.png_bytes).await?;
    }
    Ok(())
}

fn screenshot_png_response(data: ScreenshotData) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if let Ok(v) = HeaderValue::from_str(&data.device.to_string()) {
        headers.insert(HeaderName::from_static("x-lanx-device"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("{}x{}", data.native_width, data.native_height)) {
        headers.insert(HeaderName::from_static("x-lanx-native-size"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("{}x{}", data.logical_width, data.logical_height))
    {
        headers.insert(HeaderName::from_static("x-lanx-logical-size"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("{}x{}", data.image_width, data.image_height)) {
        headers.insert(HeaderName::from_static("x-lanx-image-size"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&data.scale_factor.to_string()) {
        headers.insert(HeaderName::from_static("x-lanx-scale-factor"), v);
    }
    (StatusCode::OK, headers, data.png_bytes).into_response()
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json") && !accept.contains("image/png"))
}

fn wants_png(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("image/png") && !accept.contains("application/json"))
}

async fn get_screenshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ScreenshotQuery>,
) -> Result<Response, ApiError> {
    let save_path = query.save_to_local_path.clone();
    let req = ScreenshotRequest {
        device: query.device.unwrap_or_else(|| "self".to_string()),
        display_index: query.display_index.or(query.display).unwrap_or(0),
        max_width: query.max_width.unwrap_or(1920),
        save_to_local_path: save_path.clone(),
    };
    let data = state.engine.screenshot(req).await?;
    maybe_save_screenshot(&data, &save_path).await?;

    if wants_json(&headers) {
        Ok(Json(ScreenshotJsonResponse::from_data(&data, save_path)).into_response())
    } else {
        Ok(screenshot_png_response(data))
    }
}

async fn post_screenshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ScreenshotRequest>,
) -> Result<Response, ApiError> {
    let save_path = req.save_to_local_path.clone();
    let data = state.engine.screenshot(req).await?;
    maybe_save_screenshot(&data, &save_path).await?;

    if wants_png(&headers) {
        Ok(screenshot_png_response(data))
    } else {
        Ok(Json(ScreenshotJsonResponse::from_data(&data, save_path)).into_response())
    }
}

async fn exec_cmd(
    State(state): State<AppState>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<ExecResult>, ApiError> {
    Ok(Json(state.engine.exec_cmd(req).await?))
}

async fn inject_input(
    State(state): State<AppState>,
    Json(req): Json<InputInjectRequest>,
) -> Result<Json<InputInjectResponse>, ApiError> {
    Ok(Json(state.engine.inject_input(req).await?))
}

#[derive(Debug, Default, Deserialize)]
struct TelemetryQuery {
    source_device: Option<String>,
    target_device: Option<String>,
    wait_ms: Option<u64>,
    since_seq: Option<u64>,
    max_events: Option<usize>,
    kinds: Option<String>,
}

fn parse_telemetry_kinds(raw: &str) -> Result<Vec<TelemetryEventKind>, LanxError> {
    let mut kinds = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parsed: TelemetryEventKind = serde_json::from_value(serde_json::Value::String(
            item.to_string(),
        ))
        .map_err(|_| {
            LanxError::invalid_request(format!("unknown telemetry event kind '{item}'"))
        })?;
        kinds.push(parsed);
    }
    Ok(kinds)
}

async fn tail_input_events(
    State(state): State<AppState>,
    Query(query): Query<TelemetryQuery>,
) -> Result<Json<TailInputEventsResponse>, ApiError> {
    let kinds = match query.kinds.as_deref() {
        Some(raw) if !raw.trim().is_empty() => parse_telemetry_kinds(raw)?,
        _ => Vec::new(),
    };
    let req = TailInputEventsRequest {
        source_device: query.source_device.unwrap_or_else(|| "self".to_string()),
        target_device: query.target_device,
        wait_ms: query.wait_ms.unwrap_or(0).min(15_000),
        since_seq: query.since_seq,
        max_events: query.max_events.unwrap_or(100).clamp(1, 1000),
        kinds,
    };
    Ok(Json(state.engine.tail_input_events(req).await?))
}

async fn set_kvm_focus(
    State(state): State<AppState>,
    Json(req): Json<KvmFocusRequest>,
) -> Result<Json<KvmFocusResponse>, ApiError> {
    Ok(Json(state.engine.set_kvm_focus(req).await?))
}

macro_rules! vfs_handler {
    ($name:ident, $extractor:ident, $request:ty, $response:ty, $method:ident) => {
        async fn $name(
            State(state): State<AppState>,
            $extractor(request): $extractor<$request>,
        ) -> Result<Json<$response>, ApiError> {
            Ok(Json(state.engine.$method(request).await?))
        }
    };
}

vfs_handler!(stat, Query, VfsStatRequest, VfsStatResponse, vfs_stat);
vfs_handler!(list, Query, VfsListRequest, VfsListResponse, vfs_list);
vfs_handler!(
    recent,
    Query,
    VfsRecentRequest,
    VfsRecentResponse,
    vfs_recent
);
vfs_handler!(
    disk_usage,
    Query,
    VfsDiskUsageRequest,
    VfsDiskUsageResponse,
    vfs_disk_usage
);
vfs_handler!(
    search,
    Query,
    VfsSearchRequest,
    VfsSearchResponse,
    vfs_search
);
vfs_handler!(mkdir, Json, VfsMkdirRequest, VfsMkdirResponse, vfs_mkdir);
vfs_handler!(
    rename,
    Json,
    VfsRenameRequest,
    VfsRenameResponse,
    vfs_rename
);
vfs_handler!(
    delete,
    Json,
    VfsDeleteRequest,
    VfsDeleteResponse,
    vfs_delete
);
vfs_handler!(
    transfer,
    Json,
    VfsTransferRequest,
    VfsTransferResponse,
    vfs_transfer
);
vfs_handler!(
    search_post,
    Json,
    VfsSearchRequest,
    VfsSearchResponse,
    vfs_search
);

#[derive(Deserialize)]
struct FsReadQuery {
    #[serde(default = "fs_self")]
    device: String,
    path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default = "fs_preview_length")]
    length: u32,
    #[serde(default)]
    as_text: bool,
}

pub(crate) fn fs_self() -> String {
    "self".into()
}

pub(crate) fn fs_preview_length() -> u32 {
    65_536
}

pub(crate) fn fs_text_preview(read: VfsReadResponse) -> serde_json::Value {
    serde_json::json!({
        "text": String::from_utf8_lossy(&read.data),
        "bytes_read": read.data.len(),
        "eof": read.eof,
        "total_size": read.total_size,
    })
}

async fn fs_read(
    State(state): State<AppState>,
    Query(req): Query<FsReadQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let read = state
        .engine
        .vfs_read(VfsReadRequest {
            device: req.device,
            path: req.path,
            offset: req.offset,
            length: req.length,
        })
        .await?;
    let body = if req.as_text {
        fs_text_preview(read)
    } else {
        serde_json::json!({
            "data_base64": base64::engine::general_purpose::STANDARD.encode(&read.data),
            "eof": read.eof,
            "total_size": read.total_size,
        })
    };
    Ok(Json(body))
}

#[derive(Deserialize)]
struct FsWriteBody {
    #[serde(default = "fs_self")]
    device: String,
    path: String,
    #[serde(default)]
    offset: u64,
    data_base64: Option<String>,
    text: Option<String>,
    #[serde(default)]
    create: bool,
    #[serde(default)]
    truncate: bool,
}

async fn fs_write(
    State(state): State<AppState>,
    Json(req): Json<FsWriteBody>,
) -> Result<Json<VfsWriteResponse>, ApiError> {
    let data = match (req.data_base64, req.text) {
        (Some(data), None) => base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|err| LanxError::invalid_request(format!("invalid data_base64: {err}")))?,
        (None, Some(text)) => text.into_bytes(),
        _ => {
            return Err(
                LanxError::invalid_request("provide exactly one of data_base64 or text").into(),
            )
        }
    };
    Ok(Json(
        state
            .engine
            .vfs_write(VfsWriteRequest {
                device: req.device,
                path: req.path,
                offset: req.offset,
                data,
                create: req.create,
                truncate: req.truncate,
            })
            .await?,
    ))
}
