//! Headless / Linux fallback Platform Abstraction Layer.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use lanx_proto::mock::generate_synthetic_png;
use lanx_proto::rpc::{
    ClipboardFormat, ClipboardPayload, DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult,
    InputInjectOp, InputInjectStep, PermissionsStatus, ScreenshotData,
};
use lanx_proto::{KvmOp, LanxError, NodeId, PlatformKind, TraceId};

use crate::common::{exec_cmd_os, system_hostname};

pub struct FallbackPlatform {
    clipboard: Mutex<ClipboardPayload>,
    cursor: Mutex<(i32, i32)>,
    next_trace_id: AtomicU32,
}

impl FallbackPlatform {
    pub fn new() -> Self {
        Self {
            clipboard: Mutex::new(ClipboardPayload::from_text("")),
            cursor: Mutex::new((0, 0)),
            next_trace_id: AtomicU32::new(1),
        }
    }

    pub fn platform_kind(&self) -> PlatformKind {
        PlatformKind::current()
    }

    pub async fn user_idle_duration(&self) -> Result<Option<Duration>, LanxError> {
        Ok(None)
    }

    pub async fn is_on_ac_power(&self) -> Result<Option<bool>, LanxError> {
        Ok(None)
    }

    pub async fn declare_user_activity(&self, _reason: &str) -> Result<bool, LanxError> {
        Ok(false)
    }

    pub async fn clear_user_activity(&self) -> Result<(), LanxError> {
        Ok(())
    }

    pub async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        Ok(vec![DisplayInfo {
            index: 0,
            name: "HEADLESS-0".to_string(),
            width: 1920,
            height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            scale_factor: 1.0,
            x: 0,
            y: 0,
            is_primary: true,
        }])
    }

    pub async fn device_info(
        &self,
        node_id: NodeId,
        device_name: &str,
        app_version: &str,
    ) -> Result<DeviceInfoSnapshot, LanxError> {
        let name = if device_name.trim().is_empty() {
            system_hostname()
        } else {
            device_name.to_string()
        };
        Ok(DeviceInfoSnapshot {
            node_id,
            device_name: name,
            platform: PlatformKind::current(),
            os_version: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
            app_version: app_version.to_string(),
            displays: self.displays().await?,
            battery_percent: None,
            local_ips: Vec::new(),
            permissions: PermissionsStatus::default(),
        })
    }

    pub async fn clipboard_get(
        &self,
        _preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        Ok(self.clipboard.lock().expect("clip lock").clone())
    }

    pub async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError> {
        *self.clipboard.lock().expect("clip lock") = payload;
        Ok(())
    }

    pub async fn screenshot(
        &self,
        _display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        let (w, h) = if max_width > 0 && max_width < 64 {
            (max_width, max_width)
        } else {
            (64, 36)
        };
        let png_bytes = generate_synthetic_png(w, h);
        Ok(ScreenshotData {
            device: NodeId::default(),
            native_width: 1920,
            native_height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            scale_factor: 1.0,
            image_width: w,
            image_height: h,
            png_bytes,
        })
    }

    pub async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        exec_cmd_os(req).await
    }

    pub async fn inject_input_steps(
        &self,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError> {
        let mut trace_ids = Vec::with_capacity(steps.len());
        for step in steps {
            let tid = TraceId::new(self.next_trace_id.fetch_add(1, Ordering::Relaxed));
            trace_ids.push(tid);
            if step.op == InputInjectOp::WaitMs {
                let ms = step.ms.unwrap_or(0).min(30_000);
                if ms > 0 {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
            }
        }
        Ok(trace_ids)
    }

    pub async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        let mut c = self.cursor.lock().expect("cursor lock");
        match op {
            KvmOp::MouseMoveRel { dx, dy, .. } => {
                c.0 += i32::from(*dx);
                c.1 += i32::from(*dy);
            }
            KvmOp::MouseMoveAbs { norm_x, norm_y, .. } => {
                c.0 = i32::from(*norm_x);
                c.1 = i32::from(*norm_y);
            }
            _ => {}
        }
        Ok(*c)
    }

    pub fn start_kvm_capture(
        &self,
        _gate: std::sync::Arc<lanx_proto::AtomicKvmGate>,
        _event_tx: tokio::sync::mpsc::UnboundedSender<lanx_proto::CapturedInputEvent>,
    ) -> Result<Box<dyn lanx_proto::KvmCaptureGuard>, LanxError> {
        Ok(Box::new(lanx_proto::NoopCaptureGuard))
    }

    pub fn warp_cursor(&self, x: i32, y: i32) -> Result<(), LanxError> {
        let mut c = self.cursor.lock().expect("cursor lock");
        *c = (x, y);
        Ok(())
    }

    pub fn set_cursor_captured(&self, _captured: bool) -> Result<(), LanxError> {
        Ok(())
    }
}
