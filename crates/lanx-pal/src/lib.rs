//! Cross-platform OS Platform Abstraction Layer (`Windows`, `macOS`, `Android`, and headless fallback).

pub mod common;

#[cfg(any(target_os = "android", feature = "android-pal"))]
mod android;
#[cfg(not(any(windows, target_os = "macos", target_os = "android", feature = "android-pal")))]
mod fallback;
#[cfg(all(target_os = "macos", not(feature = "android-pal")))]
mod macos;
#[cfg(all(windows, not(feature = "android-pal")))]
mod windows;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;

use lanx_proto::rpc::{
    ClipboardFormat, ClipboardPayload, DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult,
    InputInjectStep, ScreenshotData,
};
use lanx_proto::{
    AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, KvmOp, LanxError, NodeId, PlatformAdapter,
    PlatformKind, TraceId,
};

#[cfg(all(windows, not(feature = "android-pal")))]
type PlatformImpl = windows::WinPlatform;
#[cfg(all(target_os = "macos", not(feature = "android-pal")))]
type PlatformImpl = macos::MacPlatform;
#[cfg(any(target_os = "android", feature = "android-pal"))]
type PlatformImpl = android::AndroidPlatform;
#[cfg(not(any(windows, target_os = "macos", target_os = "android", feature = "android-pal")))]
type PlatformImpl = fallback::FallbackPlatform;

/// Native OS platform adapter backed by the compile-time selected OS module.
pub struct OsPlatform {
    inner: PlatformImpl,
}

impl Default for OsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl OsPlatform {
    pub fn new() -> Self {
        Self {
            inner: PlatformImpl::new(),
        }
    }
}

#[async_trait]
impl PlatformAdapter for OsPlatform {
    #[cfg(any(target_os = "macos", target_os = "android", feature = "android-pal"))]
    fn audio_capture_supported(&self) -> bool {
        self.inner.audio_capture_supported()
    }

    #[cfg(any(target_os = "macos", target_os = "android", feature = "android-pal"))]
    async fn start_audio_capture(
        &self,
        opts: lanx_proto::AudioCaptureOptions,
    ) -> Result<lanx_proto::AudioCaptureStart, LanxError> {
        self.inner.start_audio_capture(opts).await
    }

    fn platform_kind(&self) -> PlatformKind {
        self.inner.platform_kind()
    }

    async fn user_idle_duration(&self) -> Result<Option<Duration>, LanxError> {
        self.inner.user_idle_duration().await
    }

    async fn is_on_ac_power(&self) -> Result<Option<bool>, LanxError> {
        self.inner.is_on_ac_power().await
    }

    async fn declare_user_activity(&self, reason: &str) -> Result<bool, LanxError> {
        self.inner.declare_user_activity(reason).await
    }

    async fn clear_user_activity(&self) -> Result<(), LanxError> {
        self.inner.clear_user_activity().await
    }

    async fn device_info(
        &self,
        node_id: NodeId,
        device_name: &str,
        app_version: &str,
    ) -> Result<DeviceInfoSnapshot, LanxError> {
        self.inner.device_info(node_id, device_name, app_version).await
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        self.inner.displays().await
    }

    async fn clipboard_get(
        &self,
        preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        self.inner.clipboard_get(preferred_format).await
    }

    async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError> {
        self.inner.clipboard_set(payload).await
    }

    async fn screenshot(
        &self,
        display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        self.inner.screenshot(display_index, max_width).await
    }

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        self.inner.exec_cmd(req).await
    }

    async fn inject_input_steps(
        &self,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError> {
        self.inner.inject_input_steps(steps).await
    }

    async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        self.inner.inject_kvm_op(op).await
    }

    fn start_kvm_capture(
        &self,
        gate: Arc<AtomicKvmGate>,
        event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ) -> Result<Box<dyn KvmCaptureGuard>, LanxError> {
        self.inner.start_kvm_capture(gate, event_tx)
    }

    fn warp_cursor(&self, x: i32, y: i32) -> Result<(), LanxError> {
        self.inner.warp_cursor(x, y)
    }

    fn set_cursor_captured(&self, captured: bool) -> Result<(), LanxError> {
        self.inner.set_cursor_captured(captured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[cfg(all(windows, not(feature = "android-pal")))]
    #[tokio::test]
    async fn windows_reports_user_idle_duration_and_power_status() {
        let pal = OsPlatform::new();
        assert!(pal.user_idle_duration().await.unwrap().is_some());
        pal.is_on_ac_power().await.unwrap();
    }

    #[tokio::test]
    async fn os_platform_device_info_and_exec_cmd() {
        let pal = OsPlatform::new();
        let id = NodeId::new_random();
        let info = pal.device_info(id, "test-host", "0.1.0").await.unwrap();
        assert_eq!(info.node_id, id);
        assert_eq!(info.platform, PlatformKind::current());
        assert!(!info.displays.is_empty());
        assert!(info.displays[0].width > 0);
        assert!(info.displays[0].height > 0);

        let exec_res = pal
            .exec_cmd(ExecRequest {
                device: "self".to_string(),
                cmd: "echo lanx-pal-ok".to_string(),
                args: None,
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: 5000,
            })
            .await
            .unwrap();
        assert_eq!(exec_res.exit_code, 0);
        assert!(!exec_res.timed_out);
        assert!(exec_res.stdout.contains("lanx-pal-ok"));
    }

    #[tokio::test]
    async fn exec_cmd_enforces_timeout() {
        let pal = OsPlatform::new();
        #[cfg(windows)]
        let cmd = "ping -n 6 127.0.0.1 >nul".to_string();
        #[cfg(not(windows))]
        let cmd = "sleep 5".to_string();

        let res = pal
            .exec_cmd(ExecRequest {
                device: "self".to_string(),
                cmd,
                args: None,
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: 200,
            })
            .await
            .unwrap();
        assert!(res.timed_out);
    }

    #[test]
    fn png_encode_decode_and_downscale_roundtrip() {
        let w = 80u32;
        let h = 40u32;
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for (i, px) in rgba.chunks_exact_mut(4).enumerate() {
            px[0] = (i % 256) as u8;
            px[1] = ((i / 2) % 256) as u8;
            px[2] = 0x77;
            px[3] = 0xFF;
        }
        let png = common::encode_rgba_png(&rgba, w, h).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

        let (scaled_png, nw, nh, iw, ih) = common::downscale_png_if_needed(png, 40).unwrap();
        assert_eq!((nw, nh), (80, 40));
        assert_eq!((iw, ih), (40, 20));
        assert!(scaled_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
