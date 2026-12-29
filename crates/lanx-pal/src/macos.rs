//! macOS Platform Abstraction Layer:
//! - Permissions preflight (`AXIsProcessTrusted`, `CGPreflightScreenCaptureAccess`)
//! - Active display enumeration with Retina backing scale factors (`CoreGraphics`)
//! - Low-latency `CGEventTap` KVM capture on a dedicated `CFRunLoop` OS thread
//! - Lock-free `<10 µs` in-hook hardware panic chord (`Ctrl + Option + Shift + Escape`)
//! - Bidirectional `CGKeyCode` <-> USB HID `0x07` translation & `CGEventPost` injection
//! - Cursor warp & balanced hide/show cursor capture (`CGAssociateMouseAndMouseCursorPosition`)
//! - Clipboard (`arboard`), screenshots (`screencapture`), and subprocess execution (`tokio::process`)

use std::ffi::{c_char, c_void, CStr};
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::process::Command;
use tokio::sync::mpsc;

use lanx_proto::hid::{self, key, ModifierMask, HID_PAGE_KEYBOARD};
use lanx_proto::kvm_capture::now_mono_us;
use lanx_proto::rpc::{
    ClipboardFormat, ClipboardPayload, DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult,
    InputInjectOp, InputInjectStep, MouseButtonKind, PermissionsStatus, ScreenshotData,
};
use lanx_proto::{
    AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, KvmOp, LanxError, NodeId, PanicReason,
    PlatformKind, ScreenEdge, ScrollUnit, TraceId,
};

use crate::common::{arboard_clipboard, downscale_png_if_needed, exec_cmd_os, system_hostname};

// ---------------------------------------------------------------------------
// CoreFoundation / CoreGraphics / ApplicationServices FFI (zero external crates)
// ---------------------------------------------------------------------------

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopSourceRef = *mut c_void;
type CFMachPortRef = *mut c_void;
type CFStringRef = *const c_void;
type CFRunLoopMode = CFStringRef;
type CFIndex = isize;
type Boolean = u8;

type CGFloat = f64;
type CGDirectDisplayID = u32;
type CGDisplayModeRef = *mut c_void;
type CGError = i32;
type CGEventRef = *mut c_void;
type CGEventTapProxy = *mut c_void;
type CGEventSourceRef = *mut c_void;
type CGEventMask = u64;
type CGEventType = u32;
type CGEventFlags = u64;
type CGEventField = u32;
type CGEventTapLocation = u32;
type CGEventTapPlacement = u32;
type CGEventTapOptions = u32;
type CGMouseButton = u32;
type CGScrollEventUnit = u32;
type CGKeyCode = u16;
type CGEventSourceStateID = i32;

type CGEventTapCallBack = unsafe extern "C" fn(
    proxy: CGEventTapProxy,
    event_type: CGEventType,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGPoint {
    x: CGFloat,
    y: CGFloat,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGSize {
    width: CGFloat,
    height: CGFloat,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    #[link_name = "kCFRunLoopCommonModes"]
    static K_CF_RUN_LOOP_COMMON_MODES: CFRunLoopMode;

    fn CFRelease(cf: CFTypeRef);
    fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: u32,
        is_external_representation: Boolean,
    ) -> CFStringRef;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> Boolean;
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRun();
    fn CFRunLoopStop(rl: CFRunLoopRef);
    fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFRunLoopMode);
    fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFRunLoopMode);
    fn CFMachPortCreateRunLoopSource(
        allocator: CFAllocatorRef,
        port: CFMachPortRef,
        order: CFIndex,
    ) -> CFRunLoopSourceRef;
    fn CFMachPortInvalidate(port: CFMachPortRef);
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> Boolean;
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;

    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CGDisplayModeRef;
    fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeRelease(mode: CGDisplayModeRef);

    fn CGWarpMouseCursorPosition(new_cursor_position: CGPoint) -> CGError;
    fn CGAssociateMouseAndMouseCursorPosition(connected: i32) -> CGError;
    fn CGDisplayHideCursor(display: CGDirectDisplayID) -> CGError;
    fn CGDisplayShowCursor(display: CGDirectDisplayID) -> CGError;

    fn CGEventTapCreate(
        tap: CGEventTapLocation,
        place: CGEventTapPlacement,
        options: CGEventTapOptions,
        events_of_interest: CGEventMask,
        callback: CGEventTapCallBack,
        user_info: *mut c_void,
    ) -> CFMachPortRef;
    fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);

    fn CGEventSourceCreate(state_id: CGEventSourceStateID) -> CGEventSourceRef;
    fn CGEventSourceSecondsSinceLastEventType(
        state_id: CGEventSourceStateID,
        event_type: CGEventType,
    ) -> f64;
    fn CGEventSourceSetLocalEventsSuppressionInterval(source: CGEventSourceRef, seconds: f64);
    fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: CGEventType,
        mouse_cursor_position: CGPoint,
        mouse_button: CGMouseButton,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: CGKeyCode,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent(
        source: CGEventSourceRef,
        units: CGScrollEventUnit,
        wheel_count: u32,
        wheel1: i32,
        ...
    ) -> CGEventRef;
    fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );
    fn CGEventPost(tap: CGEventTapLocation, event: CGEventRef);
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGEventGetFlags(event: CGEventRef) -> CGEventFlags;
    fn CGEventSetFlags(event: CGEventRef, flags: CGEventFlags);
    fn CGEventGetIntegerValueField(event: CGEventRef, field: CGEventField) -> i64;
    fn CGEventSetIntegerValueField(event: CGEventRef, field: CGEventField, value: i64);
}

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOPMAssertionDeclareUserActivity(
        assertion_name: CFStringRef,
        user_type: u32,
        assertion_id: *mut u32,
    ) -> i32;
    fn IOPMAssertionRelease(assertion_id: u32) -> i32;
    fn IOPSCopyPowerSourcesInfo() -> CFTypeRef;
    fn IOPSGetProvidingPowerSourceType(snapshot: CFTypeRef) -> CFStringRef;
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_IO_PM_USER_ACTIVE_LOCAL: u32 = 0;
const K_IO_RETURN_SUCCESS: i32 = 0;

// CoreGraphics error / tap / source constants
const K_CG_ERROR_SUCCESS: CGError = 0;

const K_CG_HID_EVENT_TAP: CGEventTapLocation = 0;
const K_CG_SESSION_EVENT_TAP: CGEventTapLocation = 1;
const K_CG_HEAD_INSERT_EVENT_TAP: CGEventTapPlacement = 0;
const K_CG_EVENT_TAP_OPTION_DEFAULT: CGEventTapOptions = 0;
const K_CG_EVENT_SOURCE_STATE_PRIVATE: CGEventSourceStateID = -1;
const K_CG_EVENT_SOURCE_STATE_COMBINED_SESSION_STATE: CGEventSourceStateID = 0;
const K_CG_ANY_INPUT_EVENT_TYPE: CGEventType = u32::MAX;

// CGEventType values
const K_CG_EVENT_LEFT_MOUSE_DOWN: CGEventType = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: CGEventType = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: CGEventType = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: CGEventType = 4;
const K_CG_EVENT_MOUSE_MOVED: CGEventType = 5;
const K_CG_EVENT_LEFT_MOUSE_DRAGGED: CGEventType = 6;
const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: CGEventType = 7;
const K_CG_EVENT_KEY_DOWN: CGEventType = 10;
const K_CG_EVENT_KEY_UP: CGEventType = 11;
const K_CG_EVENT_FLAGS_CHANGED: CGEventType = 12;
const K_CG_EVENT_SCROLL_WHEEL: CGEventType = 22;
const K_CG_EVENT_OTHER_MOUSE_DOWN: CGEventType = 25;
const K_CG_EVENT_OTHER_MOUSE_UP: CGEventType = 26;
const K_CG_EVENT_OTHER_MOUSE_DRAGGED: CGEventType = 27;
const K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT: CGEventType = 0xFFFF_FFFE;
const K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT: CGEventType = 0xFFFF_FFFF;

// CGMouseButton values
const K_CG_MOUSE_BUTTON_LEFT: CGMouseButton = 0;
const K_CG_MOUSE_BUTTON_RIGHT: CGMouseButton = 1;
const K_CG_MOUSE_BUTTON_CENTER: CGMouseButton = 2;

// CGScrollEventUnit values
const K_CG_SCROLL_EVENT_UNIT_PIXEL: CGScrollEventUnit = 0;
const K_CG_SCROLL_EVENT_UNIT_LINE: CGScrollEventUnit = 1;

// CGEventField values
const K_CG_MOUSE_EVENT_BUTTON_NUMBER: CGEventField = 3;
const K_CG_MOUSE_EVENT_DELTA_X: CGEventField = 4;
const K_CG_MOUSE_EVENT_DELTA_Y: CGEventField = 5;
const K_CG_KEYBOARD_EVENT_KEYCODE: CGEventField = 9;
const K_CG_SCROLL_WHEEL_EVENT_DELTA_AXIS_1: CGEventField = 11;
const K_CG_SCROLL_WHEEL_EVENT_DELTA_AXIS_2: CGEventField = 12;
const K_CG_EVENT_SOURCE_USER_DATA: CGEventField = 42;
const K_CG_SCROLL_WHEEL_EVENT_POINT_DELTA_AXIS_1: CGEventField = 96;
const K_CG_SCROLL_WHEEL_EVENT_POINT_DELTA_AXIS_2: CGEventField = 97;

// CGEventFlags modifier masks
const K_CG_EVENT_FLAG_MASK_ALPHA_SHIFT: CGEventFlags = 0x0001_0000;
const K_CG_EVENT_FLAG_MASK_SHIFT: CGEventFlags = 0x0002_0000;
const K_CG_EVENT_FLAG_MASK_CONTROL: CGEventFlags = 0x0004_0000;
const K_CG_EVENT_FLAG_MASK_ALTERNATE: CGEventFlags = 0x0008_0000;
const K_CG_EVENT_FLAG_MASK_COMMAND: CGEventFlags = 0x0010_0000;

// IOKit device-dependent left/right modifier flag masks
const NX_DEVICE_LCTRL_MASK: CGEventFlags = 0x0000_0001;
const NX_DEVICE_LSHIFT_MASK: CGEventFlags = 0x0000_0002;
const NX_DEVICE_RSHIFT_MASK: CGEventFlags = 0x0000_0004;
const NX_DEVICE_LCMD_MASK: CGEventFlags = 0x0000_0008;
const NX_DEVICE_RCMD_MASK: CGEventFlags = 0x0000_0010;
const NX_DEVICE_LALT_MASK: CGEventFlags = 0x0000_0020;
const NX_DEVICE_RALT_MASK: CGEventFlags = 0x0000_0040;
const NX_DEVICE_RCTRL_MASK: CGEventFlags = 0x0000_2000;

/// Magic `kCGEventSourceUserData` marker (`"LANXKVM\0"`) attached to all synthetic
/// events injected by `lanx` so the `CGEventTap` callback ignores them immediately.
const LANX_EVENT_MAGIC_USER_DATA: i64 = 0x4C41_4E58_4B56_4D00;

/// macOS virtual keycode for `Escape` (`kVK_Escape`).
const K_VK_ESCAPE: CGKeyCode = 0x35; // 53

/// Process-wide balanced hide counter for `CGDisplayHideCursor` / `CGDisplayShowCursor`.
/// Never exceeds 1 so a single release or panic chord always guarantees cursor visibility.
static CURSOR_HIDE_COUNT: AtomicI32 = AtomicI32::new(0);

// Held button bitmask flags for drag-event selection on macOS
const HELD_BTN_LEFT: u8 = 1 << 0;
const HELD_BTN_RIGHT: u8 = 1 << 1;
const HELD_BTN_MIDDLE: u8 = 1 << 2;
const HELD_BTN_BACK: u8 = 1 << 3;
const HELD_BTN_FORWARD: u8 = 1 << 4;

// ---------------------------------------------------------------------------
// Public MacPlatform Implementation
// ---------------------------------------------------------------------------

pub struct MacPlatform {
    next_trace_id: AtomicU32,
    held_buttons: Arc<AtomicU8>,
    held_modifiers: Arc<AtomicU16>,
    cached_displays: Arc<RwLock<Vec<DisplayInfo>>>,
    user_activity_assertion_id: Arc<Mutex<u32>>,
}

impl Drop for MacPlatform {
    fn drop(&mut self) {
        let _ = release_user_activity(&self.user_activity_assertion_id);
    }
}

impl MacPlatform {
    pub fn new() -> Self {
        Self {
            next_trace_id: AtomicU32::new(1),
            held_buttons: Arc::new(AtomicU8::new(0)),
            held_modifiers: Arc::new(AtomicU16::new(0)),
            cached_displays: Arc::new(RwLock::new(Vec::new())),
            user_activity_assertion_id: Arc::new(Mutex::new(0)),
        }
    }

    pub fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Macos
    }

    pub async fn user_idle_duration(&self) -> Result<Option<Duration>, LanxError> {
        tokio::task::spawn_blocking(|| {
            let seconds = unsafe {
                CGEventSourceSecondsSinceLastEventType(
                    K_CG_EVENT_SOURCE_STATE_COMBINED_SESSION_STATE,
                    K_CG_ANY_INPUT_EVENT_TYPE,
                )
            };
            Duration::try_from_secs_f64(seconds.max(0.0)).ok()
        })
        .await
        .map_err(|e| LanxError::Other(format!("macOS idle duration task error: {e}")))
    }

    pub async fn is_on_ac_power(&self) -> Result<Option<bool>, LanxError> {
        tokio::task::spawn_blocking(|| unsafe {
            let snapshot = IOPSCopyPowerSourcesInfo();
            if snapshot.is_null() {
                return None;
            }
            let source = IOPSGetProvidingPowerSourceType(snapshot);
            let mut buffer = [0 as c_char; 32];
            let is_on_ac = if !source.is_null()
                && CFStringGetCString(
                    source,
                    buffer.as_mut_ptr(),
                    buffer.len() as CFIndex,
                    K_CF_STRING_ENCODING_UTF8,
                ) != 0
            {
                match CStr::from_ptr(buffer.as_ptr()).to_bytes() {
                    b"AC Power" => Some(true),
                    b"Battery Power" | b"UPS Power" => Some(false),
                    _ => None,
                }
            } else {
                None
            };
            CFRelease(snapshot);
            is_on_ac
        })
        .await
        .map_err(|e| LanxError::Other(format!("macOS power source task error: {e}")))
    }

    pub async fn declare_user_activity(&self, reason: &str) -> Result<bool, LanxError> {
        let mut end = reason.len().min(128);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        let reason = if reason.is_empty() {
            "lanx remote activity"
        } else {
            &reason[..end]
        }
        .to_owned();
        let assertion_id = Arc::clone(&self.user_activity_assertion_id);
        tokio::task::spawn_blocking(move || {
            let mut stored_id = assertion_id.lock().expect("user activity assertion lock");
            let previous_id = *stored_id;
            let mut id = previous_id;
            let result = unsafe {
                let name = CFStringCreateWithBytes(
                    ptr::null(),
                    reason.as_ptr(),
                    reason.len() as CFIndex,
                    K_CF_STRING_ENCODING_UTF8,
                    0,
                );
                if name.is_null() {
                    return Err(LanxError::Other(
                        "could not create macOS assertion name".into(),
                    ));
                }
                let mut result =
                    IOPMAssertionDeclareUserActivity(name, K_IO_PM_USER_ACTIVE_LOCAL, &mut id);
                if result != K_IO_RETURN_SUCCESS && previous_id != 0 {
                    id = 0;
                    result =
                        IOPMAssertionDeclareUserActivity(name, K_IO_PM_USER_ACTIVE_LOCAL, &mut id);
                }
                CFRelease(name);
                if result == K_IO_RETURN_SUCCESS && previous_id != 0 && previous_id != id {
                    // The original assertion may have expired before the renewal.
                    let _ = IOPMAssertionRelease(previous_id);
                }
                result
            };
            if result == K_IO_RETURN_SUCCESS {
                *stored_id = id;
                Ok(true)
            } else {
                Err(LanxError::Other(format!(
                    "IOPMAssertionDeclareUserActivity failed: {result:#x}"
                )))
            }
        })
        .await
        .map_err(|e| LanxError::Other(format!("macOS user activity task error: {e}")))?
    }

    pub async fn clear_user_activity(&self) -> Result<(), LanxError> {
        let assertion_id = Arc::clone(&self.user_activity_assertion_id);
        tokio::task::spawn_blocking(move || release_user_activity(&assertion_id))
            .await
            .map_err(|e| LanxError::Other(format!("macOS clear user activity task error: {e}")))?
    }

    pub async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        let cached_displays = Arc::clone(&self.cached_displays);
        tokio::task::spawn_blocking(move || refresh_cached_displays(&cached_displays))
            .await
            .map_err(|e| LanxError::Other(format!("macOS displays task error: {e}")))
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

        static OS_VERSION: OnceLock<String> = OnceLock::new();
        let app_ver = app_version.to_string();
        let cached_displays = Arc::clone(&self.cached_displays);
        let (os_version, displays, permissions) = tokio::task::spawn_blocking(move || {
            let os_version = OS_VERSION
                .get_or_init(|| {
                    match std::process::Command::new("sw_vers")
                        .arg("-productVersion")
                        .output()
                    {
                        Ok(out) if out.status.success() => {
                            format!("macOS {}", String::from_utf8_lossy(&out.stdout).trim())
                        }
                        _ => "macOS".to_string(),
                    }
                })
                .clone();
            let displays = refresh_cached_displays(&cached_displays);
            let accessibility = unsafe { AXIsProcessTrusted() != 0 };
            let screen_recording = unsafe { CGPreflightScreenCaptureAccess() };
            let perms = PermissionsStatus {
                accessibility: Some(accessibility),
                screen_recording: Some(screen_recording),
                uhid_available: None,
            };
            (os_version, displays, perms)
        })
        .await
        .map_err(|e| LanxError::Other(format!("macOS device_info task error: {e}")))?;

        Ok(DeviceInfoSnapshot {
            node_id,
            device_name: name,
            platform: PlatformKind::Macos,
            os_version,
            app_version: app_ver,
            displays,
            battery_percent: None,
            local_ips: Vec::new(),
            permissions,
        })
    }

    pub async fn clipboard_get(
        &self,
        preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        arboard_clipboard::clipboard_get(preferred_format).await
    }

    pub async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError> {
        arboard_clipboard::clipboard_set(payload).await
    }

    pub async fn screenshot(
        &self,
        display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        // `screencapture -x -t png -D <1-based> -` streams PNG directly to stdout without temp files.
        let disp_arg = (display_index + 1).to_string();
        let output = Command::new("screencapture")
            .args(["-x", "-t", "png", "-D", &disp_arg, "-"])
            .output()
            .await
            .map_err(LanxError::Io)?;

        if !output.status.success() || output.stdout.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(LanxError::Other(format!(
                "macOS screencapture failed: {}",
                stderr.trim()
            )));
        }

        let (png_bytes, native_w, native_h, img_w, img_h, disp_opt) =
            tokio::task::spawn_blocking(move || {
                let displays = enumerate_displays();
                let disp = displays
                    .iter()
                    .find(|d| d.index == display_index)
                    .or_else(|| displays.first())
                    .cloned();
                let (png, nw, nh, iw, ih) = downscale_png_if_needed(output.stdout, max_width)?;
                Ok::<_, LanxError>((png, nw, nh, iw, ih, disp))
            })
            .await
            .map_err(|e| LanxError::Other(format!("screenshot decode task error: {e}")))??;

        let (logical_width, logical_height, scale_factor) = match disp_opt {
            Some(d) if d.logical_width > 0 && d.logical_height > 0 => {
                let scale = ((native_w as f64) / (d.logical_width as f64)).max(1.0);
                (d.logical_width, d.logical_height, scale)
            }
            _ => (native_w, native_h, 1.0),
        };

        Ok(ScreenshotData {
            device: NodeId::default(),
            native_width: native_w,
            native_height: native_h,
            logical_width,
            logical_height,
            scale_factor,
            image_width: img_w,
            image_height: img_h,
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
                continue;
            }

            let step_owned = step.clone();
            let held_buttons = Arc::clone(&self.held_buttons);
            let held_modifiers = Arc::clone(&self.held_modifiers);
            tokio::task::spawn_blocking(move || {
                inject_step_blocking(&step_owned, &held_buttons, &held_modifiers)
            })
            .await
            .map_err(|e| LanxError::Other(format!("macOS inject_input task error: {e}")))??;
        }

        Ok(trace_ids)
    }

    pub async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        let op_owned = op.clone();
        let held_buttons = Arc::clone(&self.held_buttons);
        let held_modifiers = Arc::clone(&self.held_modifiers);
        let cached_displays = Arc::clone(&self.cached_displays);
        tokio::task::spawn_blocking(move || {
            KVM_EVENT_SOURCE.with(|src| {
                inject_kvm_op_blocking(
                    &op_owned,
                    src,
                    &held_buttons,
                    &held_modifiers,
                    &cached_displays,
                )
            })
        })
        .await
        .map_err(|e| LanxError::Other(format!("macOS inject_kvm_op task error: {e}")))?
    }

    pub fn start_kvm_capture(
        &self,
        gate: Arc<AtomicKvmGate>,
        event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ) -> Result<Box<dyn KvmCaptureGuard>, LanxError> {
        let guard = MacKvmCaptureGuard::start(gate, event_tx)?;
        Ok(Box::new(guard))
    }

    pub fn warp_cursor(&self, x: i32, y: i32) -> Result<(), LanxError> {
        let pt = CGPoint {
            x: x as CGFloat,
            y: y as CGFloat,
        };
        let err = unsafe { CGWarpMouseCursorPosition(pt) };
        if err != K_CG_ERROR_SUCCESS {
            return Err(LanxError::Other(format!(
                "CGWarpMouseCursorPosition({x}, {y}) failed with CGError {err}"
            )));
        }
        Ok(())
    }

    pub fn set_cursor_captured(&self, captured: bool) -> Result<(), LanxError> {
        apply_cursor_captured(captured)
    }
}

fn release_user_activity(assertion_id: &Mutex<u32>) -> Result<(), LanxError> {
    let mut stored_id = assertion_id.lock().expect("user activity assertion lock");
    let id = std::mem::take(&mut *stored_id);
    if id != 0 {
        let result = unsafe { IOPMAssertionRelease(id) };
        if result != K_IO_RETURN_SUCCESS {
            return Err(LanxError::Other(format!(
                "IOPMAssertionRelease failed: {result:#x}"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Balanced Cursor Capture & Display Enumeration
// ---------------------------------------------------------------------------

/// Computes the number of `CGDisplayHideCursor` / `CGDisplayShowCursor` calls needed
/// to transition the balanced counter safely without ever sticking the cursor hidden.
fn transition_cursor_hide_counter(counter: &AtomicI32, hide: bool) -> i32 {
    if hide {
        if counter
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            1 // call CGDisplayHideCursor once
        } else {
            0 // already hidden; do not increment OS hide depth
        }
    } else {
        let prev = counter.swap(0, Ordering::AcqRel);
        prev.max(0)
    }
}

/// Lock-free cursor capture / release helper safe to invoke from both normal threads
/// and the real-time `CGEventTap` panic chord callback.
fn apply_cursor_captured(captured: bool) -> Result<(), LanxError> {
    unsafe {
        let main_display = CGMainDisplayID();
        if captured {
            let err = CGAssociateMouseAndMouseCursorPosition(0);
            if err != K_CG_ERROR_SUCCESS {
                return Err(LanxError::Other(format!(
                    "CGAssociateMouseAndMouseCursorPosition(0) failed with CGError {err}"
                )));
            }
            if transition_cursor_hide_counter(&CURSOR_HIDE_COUNT, true) > 0 {
                let _ = CGDisplayHideCursor(main_display);
            }
        } else {
            let err = CGAssociateMouseAndMouseCursorPosition(1);
            let to_show = transition_cursor_hide_counter(&CURSOR_HIDE_COUNT, false);
            if to_show > 0 {
                for _ in 0..to_show {
                    let _ = CGDisplayShowCursor(main_display);
                }
            } else {
                // Safe no-op when already visible (WindowServer clamps hide count at 0),
                // providing defense-in-depth during emergency panic recovery.
                let _ = CGDisplayShowCursor(main_display);
            }
            if err != K_CG_ERROR_SUCCESS {
                return Err(LanxError::Other(format!(
                    "CGAssociateMouseAndMouseCursorPosition(1) failed with CGError {err}"
                )));
            }
        }
    }
    Ok(())
}

fn enumerate_displays() -> Vec<DisplayInfo> {
    const MAX_DISPLAYS: usize = 32;
    let mut ids = [0 as CGDirectDisplayID; MAX_DISPLAYS];
    let mut count: u32 = 0;

    let err = unsafe { CGGetActiveDisplayList(MAX_DISPLAYS as u32, ids.as_mut_ptr(), &mut count) };
    let main_id = unsafe { CGMainDisplayID() };

    let mut displays = Vec::new();
    if err == K_CG_ERROR_SUCCESS && count > 0 {
        let n = (count as usize).min(MAX_DISPLAYS);
        for (i, &id) in ids[..n].iter().enumerate() {
            let bounds = unsafe { CGDisplayBounds(id) };
            let logical_width = bounds.size.width.round().max(1.0) as u32;
            let logical_height = bounds.size.height.round().max(1.0) as u32;

            let (phys_w, phys_h) = unsafe {
                let mode = CGDisplayCopyDisplayMode(id);
                if !mode.is_null() {
                    let pw = CGDisplayModeGetPixelWidth(mode);
                    let ph = CGDisplayModeGetPixelHeight(mode);
                    CGDisplayModeRelease(mode);
                    (pw, ph)
                } else {
                    (CGDisplayPixelsWide(id), CGDisplayPixelsHigh(id))
                }
            };

            let width = (phys_w as u32).max(logical_width);
            let height = (phys_h as u32).max(logical_height);
            let scale_factor = ((width as f64) / (logical_width as f64)).max(1.0);
            let is_primary = id == main_id;

            displays.push(DisplayInfo {
                index: i as u32,
                name: if is_primary {
                    format!("Display {} (Primary)", i + 1)
                } else {
                    format!("Display {}", i + 1)
                },
                width,
                height,
                logical_width,
                logical_height,
                scale_factor,
                x: bounds.origin.x.round() as i32,
                y: bounds.origin.y.round() as i32,
                is_primary,
            });
        }
    }

    if displays.is_empty() {
        displays.push(DisplayInfo {
            index: 0,
            name: "Main Display".to_string(),
            width: 1920,
            height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            scale_factor: 1.0,
            x: 0,
            y: 0,
            is_primary: true,
        });
    } else {
        // Ensure primary display is index 0 for predictable display_index=0 coordinates & screenshots.
        displays.sort_by_key(|d| (!d.is_primary, d.x, d.y));
        for (i, d) in displays.iter_mut().enumerate() {
            d.index = i as u32;
        }
    }

    displays
}

fn refresh_cached_displays(cached_displays: &RwLock<Vec<DisplayInfo>>) -> Vec<DisplayInfo> {
    let displays = enumerate_displays();
    *cached_displays.write().expect("display cache lock") = displays.clone();
    displays
}

fn clamp_point_to_cached_displays(
    target: CGPoint,
    cached_displays: &RwLock<Vec<DisplayInfo>>,
    enumerate: impl FnOnce() -> Vec<DisplayInfo>,
) -> CGPoint {
    {
        let displays = cached_displays.read().expect("display cache lock");
        if !displays.is_empty() {
            return clamp_point_to_displays(target, &displays);
        }
    }

    let mut displays = cached_displays.write().expect("display cache lock");
    if displays.is_empty() {
        *displays = enumerate();
    }
    clamp_point_to_displays(target, &displays)
}

fn current_cursor_location() -> CGPoint {
    unsafe {
        let ev = CGEventCreate(ptr::null_mut());
        if ev.is_null() {
            return CGPoint::default();
        }
        let loc = CGEventGetLocation(ev);
        CFRelease(ev as CFTypeRef);
        loc
    }
}

fn clamp_point_to_displays(pt: CGPoint, displays: &[DisplayInfo]) -> CGPoint {
    if displays.is_empty() {
        return pt;
    }
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;

    for d in displays {
        let x0 = d.x as f64;
        let y0 = d.y as f64;
        let x1 = x0 + (d.logical_width.saturating_sub(1) as f64);
        let y1 = y0 + (d.logical_height.saturating_sub(1) as f64);
        if x0 < min_x {
            min_x = x0;
        }
        if y0 < min_y {
            min_y = y0;
        }
        if x1 > max_x {
            max_x = x1;
        }
        if y1 > max_y {
            max_y = y1;
        }
    }

    if !min_x.is_finite() || !max_x.is_finite() {
        return pt;
    }

    CGPoint {
        x: pt.x.clamp(min_x, max_x),
        y: pt.y.clamp(min_y, max_y),
    }
}

// ---------------------------------------------------------------------------
// Dedicated CFRunLoop CGEventTap Capture Thread & RAII Guard
// ---------------------------------------------------------------------------

struct SendPtr(*mut c_void);

// SAFETY: CoreFoundation `CFRunLoopRef` and `CFMachPortRef` handles retained specifically
// for cross-thread stop (`CGEventTapEnable`, `CFRunLoopStop`, `CFRelease`) are thread-safe
// per Apple's CoreFoundation / CoreGraphics documentation.
unsafe impl Send for SendPtr {}

struct TapCallbackContext {
    gate: Arc<AtomicKvmGate>,
    event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    tap_port: AtomicPtr<c_void>,
    prev_flags: AtomicU64,
}

struct ActiveTapState {
    tap_port: SendPtr,
    run_loop: SendPtr,
    join_handle: JoinHandle<()>,
}

/// RAII guard owning the dedicated macOS `CFRunLoop` + `CGEventTap` capture thread.
pub struct MacKvmCaptureGuard {
    state: Mutex<Option<ActiveTapState>>,
}

impl MacKvmCaptureGuard {
    fn start(
        gate: Arc<AtomicKvmGate>,
        event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ) -> Result<Self, LanxError> {
        let (ready_tx, ready_rx) =
            std_mpsc::sync_channel::<Result<(SendPtr, SendPtr), LanxError>>(1);

        let join_handle = thread::Builder::new()
            .name("lanx-macos-event-tap".to_string())
            .spawn(move || {
                run_event_tap_thread(gate, event_tx, ready_tx);
            })
            .map_err(|e| LanxError::Other(format!("failed to spawn macOS event tap thread: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok((tap_port, run_loop))) => Ok(Self {
                state: Mutex::new(Some(ActiveTapState {
                    tap_port,
                    run_loop,
                    join_handle,
                })),
            }),
            Ok(Err(err)) => {
                let _ = join_handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = join_handle.join();
                Err(LanxError::Other(
                    "macOS event tap thread exited unexpectedly during startup".to_string(),
                ))
            }
        }
    }
}

impl KvmCaptureGuard for MacKvmCaptureGuard {
    fn stop(&self) {
        let active = match self.state.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };

        if let Some(s) = active {
            unsafe {
                if !s.tap_port.0.is_null() {
                    CGEventTapEnable(s.tap_port.0, false);
                }
                if !s.run_loop.0.is_null() {
                    CFRunLoopStop(s.run_loop.0);
                }
            }

            let _ = apply_cursor_captured(false);

            if thread::current().id() != s.join_handle.thread().id() {
                let _ = s.join_handle.join();
            }

            unsafe {
                if !s.run_loop.0.is_null() {
                    CFRelease(s.run_loop.0 as CFTypeRef);
                }
                if !s.tap_port.0.is_null() {
                    CFRelease(s.tap_port.0 as CFTypeRef);
                }
            }
        }
    }
}

impl Drop for MacKvmCaptureGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

const fn cg_event_mask_bit(event_type: CGEventType) -> CGEventMask {
    1u64 << event_type
}

fn capture_event_mask() -> CGEventMask {
    cg_event_mask_bit(K_CG_EVENT_LEFT_MOUSE_DOWN)
        | cg_event_mask_bit(K_CG_EVENT_LEFT_MOUSE_UP)
        | cg_event_mask_bit(K_CG_EVENT_RIGHT_MOUSE_DOWN)
        | cg_event_mask_bit(K_CG_EVENT_RIGHT_MOUSE_UP)
        | cg_event_mask_bit(K_CG_EVENT_MOUSE_MOVED)
        | cg_event_mask_bit(K_CG_EVENT_LEFT_MOUSE_DRAGGED)
        | cg_event_mask_bit(K_CG_EVENT_RIGHT_MOUSE_DRAGGED)
        | cg_event_mask_bit(K_CG_EVENT_OTHER_MOUSE_DOWN)
        | cg_event_mask_bit(K_CG_EVENT_OTHER_MOUSE_UP)
        | cg_event_mask_bit(K_CG_EVENT_OTHER_MOUSE_DRAGGED)
        | cg_event_mask_bit(K_CG_EVENT_SCROLL_WHEEL)
        | cg_event_mask_bit(K_CG_EVENT_KEY_DOWN)
        | cg_event_mask_bit(K_CG_EVENT_KEY_UP)
        | cg_event_mask_bit(K_CG_EVENT_FLAGS_CHANGED)
}

fn run_event_tap_thread(
    gate: Arc<AtomicKvmGate>,
    event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ready_tx: std_mpsc::SyncSender<Result<(SendPtr, SendPtr), LanxError>>,
) {
    let ctx_box = Box::new(TapCallbackContext {
        gate,
        event_tx,
        tap_port: AtomicPtr::new(ptr::null_mut()),
        prev_flags: AtomicU64::new(0),
    });
    let ctx_ptr = Box::into_raw(ctx_box);

    unsafe {
        let tap_port = CGEventTapCreate(
            K_CG_SESSION_EVENT_TAP,
            K_CG_HEAD_INSERT_EVENT_TAP,
            K_CG_EVENT_TAP_OPTION_DEFAULT,
            capture_event_mask(),
            event_tap_callback,
            ctx_ptr as *mut c_void,
        );

        if tap_port.is_null() {
            drop(Box::from_raw(ctx_ptr));
            let trusted = AXIsProcessTrusted() != 0;
            let err = if !trusted {
                LanxError::permission_denied(
                    "macOS Accessibility permission is required for KVM capture \
                     (System Settings -> Privacy & Security -> Accessibility)",
                )
            } else {
                LanxError::Other("CGEventTapCreate returned NULL".to_string())
            };
            let _ = ready_tx.send(Err(err));
            return;
        }

        (*ctx_ptr).tap_port.store(tap_port, Ordering::Release);

        let run_loop_source = CFMachPortCreateRunLoopSource(ptr::null(), tap_port, 0);
        if run_loop_source.is_null() {
            CFMachPortInvalidate(tap_port);
            CFRelease(tap_port as CFTypeRef);
            drop(Box::from_raw(ctx_ptr));
            let _ = ready_tx.send(Err(LanxError::Other(
                "CFMachPortCreateRunLoopSource returned NULL".to_string(),
            )));
            return;
        }

        let run_loop = CFRunLoopGetCurrent();
        let common_modes = K_CF_RUN_LOOP_COMMON_MODES;
        CFRunLoopAddSource(run_loop, run_loop_source, common_modes);
        CGEventTapEnable(tap_port, true);

        // Retain handles owned by `MacKvmCaptureGuard` for safe cross-thread shutdown.
        CFRetain(tap_port as CFTypeRef);
        CFRetain(run_loop as CFTypeRef);

        if ready_tx
            .send(Ok((SendPtr(tap_port), SendPtr(run_loop))))
            .is_err()
        {
            // Caller dropped receiver before startup finished; clean up guard's refs too.
            CGEventTapEnable(tap_port, false);
            CFRunLoopRemoveSource(run_loop, run_loop_source, common_modes);
            CFMachPortInvalidate(tap_port);
            CFRelease(run_loop_source as CFTypeRef);
            CFRelease(run_loop as CFTypeRef);
            CFRelease(tap_port as CFTypeRef);
            CFRelease(tap_port as CFTypeRef);
            drop(Box::from_raw(ctx_ptr));
            return;
        }

        tracing::info!("macOS CGEventTap KVM capture loop started");
        CFRunLoopRun();
        tracing::info!("macOS CGEventTap KVM capture loop stopped");

        CGEventTapEnable(tap_port, false);
        CFRunLoopRemoveSource(run_loop, run_loop_source, common_modes);
        CFMachPortInvalidate(tap_port);
        CFRelease(run_loop_source as CFTypeRef);
        CFRelease(tap_port as CFTypeRef);
        drop(Box::from_raw(ctx_ptr));
    }

    let _ = apply_cursor_captured(false);
}

/// Evaluates the hardware panic chord (`Ctrl + Option(Alt) + Shift + Escape`) in `<1 µs`.
/// Intentionally ignores non-chord flags like CapsLock or Fn so they can never block recovery.
#[inline]
fn is_panic_chord(keycode: CGKeyCode, flags: CGEventFlags) -> bool {
    const REQUIRED_FLAGS: CGEventFlags =
        K_CG_EVENT_FLAG_MASK_CONTROL | K_CG_EVENT_FLAG_MASK_ALTERNATE | K_CG_EVENT_FLAG_MASK_SHIFT;
    keycode == K_VK_ESCAPE && (flags & REQUIRED_FLAGS) == REQUIRED_FLAGS
}

/// Real-time lock-free `CGEventTap` callback (`<10 µs`).
unsafe extern "C" fn event_tap_callback(
    _proxy: CGEventTapProxy,
    event_type: CGEventType,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    if user_info.is_null() {
        return event;
    }
    let ctx = &*(user_info as *const TapCallbackContext);

    // Immediately recover if macOS temporarily disabled our event tap due to timeout/user input.
    if event_type == K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT
        || event_type == K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT
    {
        let tap = ctx.tap_port.load(Ordering::Acquire);
        if !tap.is_null() {
            CGEventTapEnable(tap, true);
        }
        return event;
    }

    if event.is_null() {
        return event;
    }

    // Never re-capture synthetic events injected by `lanx` itself.
    if CGEventGetIntegerValueField(event, K_CG_EVENT_SOURCE_USER_DATA) == LANX_EVENT_MAGIC_USER_DATA
    {
        return event;
    }

    // 1. In-hook hardware panic chord check (evaluated BEFORE any suppression).
    if event_type == K_CG_EVENT_KEY_DOWN {
        let keycode = CGEventGetIntegerValueField(event, K_CG_KEYBOARD_EVENT_KEYCODE) as CGKeyCode;
        let flags = CGEventGetFlags(event);
        if is_panic_chord(keycode, flags) && ctx.gate.is_remote() {
            ctx.gate.release_local(PanicReason::HardwareChord);
            let _ = apply_cursor_captured(false);
            let _ = ctx.event_tx.send(CapturedInputEvent::PanicTriggered {
                reason: PanicReason::HardwareChord,
                mono_us: now_mono_us(),
            });
            return event;
        }
    }

    let mono_us = now_mono_us();

    // 2. Local mode: pass all events through untouched; forward cursor coordinates for edge checks.
    if !ctx.gate.is_remote() {
        match event_type {
            K_CG_EVENT_MOUSE_MOVED
            | K_CG_EVENT_LEFT_MOUSE_DRAGGED
            | K_CG_EVENT_RIGHT_MOUSE_DRAGGED
            | K_CG_EVENT_OTHER_MOUSE_DRAGGED => {
                let loc = CGEventGetLocation(event);
                let dx = CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_DELTA_X) as i32;
                let dy = CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_DELTA_Y) as i32;
                let _ = ctx.event_tx.send(CapturedInputEvent::MouseMoveRel {
                    dx,
                    dy,
                    abs_x: loc.x.round() as i32,
                    abs_y: loc.y.round() as i32,
                    mono_us,
                });
            }
            K_CG_EVENT_FLAGS_CHANGED => {
                ctx.prev_flags
                    .store(CGEventGetFlags(event), Ordering::Relaxed);
            }
            _ => {}
        }
        return event;
    }

    // 3. Remote mode: translate, forward via lock-free channel, and swallow local delivery (`null`).
    match event_type {
        K_CG_EVENT_MOUSE_MOVED
        | K_CG_EVENT_LEFT_MOUSE_DRAGGED
        | K_CG_EVENT_RIGHT_MOUSE_DRAGGED
        | K_CG_EVENT_OTHER_MOUSE_DRAGGED => {
            let loc = CGEventGetLocation(event);
            let dx = CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_DELTA_X) as i32;
            let dy = CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_DELTA_Y) as i32;
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseMoveRel {
                dx,
                dy,
                abs_x: loc.x.round() as i32,
                abs_y: loc.y.round() as i32,
                mono_us,
            });
        }
        K_CG_EVENT_LEFT_MOUSE_DOWN => {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: 1,
                pressed: true,
                mono_us,
            });
        }
        K_CG_EVENT_LEFT_MOUSE_UP => {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: 1,
                pressed: false,
                mono_us,
            });
        }
        K_CG_EVENT_RIGHT_MOUSE_DOWN => {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: 2,
                pressed: true,
                mono_us,
            });
        }
        K_CG_EVENT_RIGHT_MOUSE_UP => {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: 2,
                pressed: false,
                mono_us,
            });
        }
        K_CG_EVENT_OTHER_MOUSE_DOWN | K_CG_EVENT_OTHER_MOUSE_UP => {
            let btn_num = CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_BUTTON_NUMBER);
            let button = mac_mouse_button_to_wire(btn_num);
            let pressed = event_type == K_CG_EVENT_OTHER_MOUSE_DOWN;
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button,
                pressed,
                mono_us,
            });
        }
        K_CG_EVENT_SCROLL_WHEEL => {
            let mut dy =
                CGEventGetIntegerValueField(event, K_CG_SCROLL_WHEEL_EVENT_POINT_DELTA_AXIS_1)
                    as i32;
            let mut dx =
                CGEventGetIntegerValueField(event, K_CG_SCROLL_WHEEL_EVENT_POINT_DELTA_AXIS_2)
                    as i32;
            if dx == 0 && dy == 0 {
                dy = CGEventGetIntegerValueField(event, K_CG_SCROLL_WHEEL_EVENT_DELTA_AXIS_1)
                    as i32;
                dx = CGEventGetIntegerValueField(event, K_CG_SCROLL_WHEEL_EVENT_DELTA_AXIS_2)
                    as i32;
            }
            if dx != 0 || dy != 0 {
                let _ = ctx
                    .event_tx
                    .send(CapturedInputEvent::MouseScroll { dx, dy, mono_us });
            }
        }
        K_CG_EVENT_KEY_DOWN | K_CG_EVENT_KEY_UP => {
            let keycode =
                CGEventGetIntegerValueField(event, K_CG_KEYBOARD_EVENT_KEYCODE) as CGKeyCode;
            let flags = CGEventGetFlags(event);
            let modifiers = cg_flags_to_modifier_mask(flags);
            if let Some(usage_id) = cg_keycode_to_hid_keyboard(keycode) {
                let _ = ctx.event_tx.send(CapturedInputEvent::Key {
                    usage_page: HID_PAGE_KEYBOARD,
                    usage_id,
                    pressed: event_type == K_CG_EVENT_KEY_DOWN,
                    modifiers,
                    mono_us,
                });
            }
        }
        K_CG_EVENT_FLAGS_CHANGED => {
            let keycode =
                CGEventGetIntegerValueField(event, K_CG_KEYBOARD_EVENT_KEYCODE) as CGKeyCode;
            let flags = CGEventGetFlags(event);
            let prev = ctx.prev_flags.swap(flags, Ordering::AcqRel);
            if let (Some(usage_id), Some(pressed)) = (
                cg_keycode_to_hid_keyboard(keycode),
                modifier_key_pressed_from_flags(keycode, prev, flags),
            ) {
                let modifiers = cg_flags_to_modifier_mask(flags);
                let _ = ctx.event_tx.send(CapturedInputEvent::Key {
                    usage_page: HID_PAGE_KEYBOARD,
                    usage_id,
                    pressed,
                    modifiers,
                    mono_us,
                });
            }
        }
        _ => {}
    }

    ptr::null_mut()
}

// ---------------------------------------------------------------------------
// Input Injection (`KvmOp` and `InputInjectStep`) via `CGEventPost`
// ---------------------------------------------------------------------------

struct EventSourceGuard(CGEventSourceRef);

thread_local! {
    static KVM_EVENT_SOURCE: EventSourceGuard = EventSourceGuard::new();
}

impl EventSourceGuard {
    fn new() -> Self {
        unsafe {
            let src = CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_PRIVATE);
            if !src.is_null() {
                CGEventSourceSetLocalEventsSuppressionInterval(src, 0.0);
            }
            Self(src)
        }
    }

    fn as_ptr(&self) -> CGEventSourceRef {
        self.0
    }
}

impl Drop for EventSourceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CFRelease(self.0 as CFTypeRef);
            }
        }
    }
}

unsafe fn post_tagged_event(event: CGEventRef) -> Result<(), LanxError> {
    if event.is_null() {
        return Err(LanxError::Other("CoreGraphics returned NULL CGEvent".to_string()));
    }
    CGEventSetIntegerValueField(event, K_CG_EVENT_SOURCE_USER_DATA, LANX_EVENT_MAGIC_USER_DATA);
    CGEventPost(K_CG_HID_EVENT_TAP, event);
    CFRelease(event as CFTypeRef);
    Ok(())
}

fn button_bit(wire_button: u8) -> u8 {
    match wire_button {
        1 => HELD_BTN_LEFT,
        2 => HELD_BTN_RIGHT,
        3 => HELD_BTN_MIDDLE,
        4 => HELD_BTN_BACK,
        5 => HELD_BTN_FORWARD,
        _ => 0,
    }
}

fn drag_type_for_held_buttons(held: u8) -> (CGEventType, CGMouseButton) {
    if (held & HELD_BTN_LEFT) != 0 {
        (K_CG_EVENT_LEFT_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_LEFT)
    } else if (held & HELD_BTN_RIGHT) != 0 {
        (K_CG_EVENT_RIGHT_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_RIGHT)
    } else if (held & (HELD_BTN_MIDDLE | HELD_BTN_BACK | HELD_BTN_FORWARD)) != 0 {
        (K_CG_EVENT_OTHER_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_CENTER)
    } else {
        (K_CG_EVENT_MOUSE_MOVED, K_CG_MOUSE_BUTTON_LEFT)
    }
}

fn post_mouse_move(
    src: &EventSourceGuard,
    pos: CGPoint,
    dx: Option<i64>,
    dy: Option<i64>,
    held_buttons: &AtomicU8,
    held_modifiers: &AtomicU16,
) -> Result<(), LanxError> {
    let (ev_type, cg_btn) = drag_type_for_held_buttons(held_buttons.load(Ordering::Acquire));
    let mods = ModifierMask::from_bits(held_modifiers.load(Ordering::Acquire));

    unsafe {
        let ev = CGEventCreateMouseEvent(src.as_ptr(), ev_type, pos, cg_btn);
        if ev.is_null() {
            return Err(LanxError::Other("CGEventCreateMouseEvent(move) failed".to_string()));
        }
        if let Some(vx) = dx {
            CGEventSetIntegerValueField(ev, K_CG_MOUSE_EVENT_DELTA_X, vx);
        }
        if let Some(vy) = dy {
            CGEventSetIntegerValueField(ev, K_CG_MOUSE_EVENT_DELTA_Y, vy);
        }
        if !mods.is_empty() {
            CGEventSetFlags(ev, modifier_mask_to_cg_flags(mods));
        }
        post_tagged_event(ev)
    }
}

fn post_mouse_button(
    src: &EventSourceGuard,
    pos: CGPoint,
    wire_button: u8,
    down: bool,
    mods: ModifierMask,
    held_buttons: &AtomicU8,
) -> Result<(), LanxError> {
    let bit = button_bit(wire_button);
    if bit != 0 {
        if down {
            held_buttons.fetch_or(bit, Ordering::AcqRel);
        } else {
            held_buttons.fetch_and(!bit, Ordering::AcqRel);
        }
    }

    let (ev_type, cg_btn, other_btn_num): (CGEventType, CGMouseButton, Option<i64>) =
        match (wire_button, down) {
            (1, true) => (K_CG_EVENT_LEFT_MOUSE_DOWN, K_CG_MOUSE_BUTTON_LEFT, None),
            (1, false) => (K_CG_EVENT_LEFT_MOUSE_UP, K_CG_MOUSE_BUTTON_LEFT, None),
            (2, true) => (K_CG_EVENT_RIGHT_MOUSE_DOWN, K_CG_MOUSE_BUTTON_RIGHT, None),
            (2, false) => (K_CG_EVENT_RIGHT_MOUSE_UP, K_CG_MOUSE_BUTTON_RIGHT, None),
            (3, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, K_CG_MOUSE_BUTTON_CENTER, Some(2)),
            (3, false) => (K_CG_EVENT_OTHER_MOUSE_UP, K_CG_MOUSE_BUTTON_CENTER, Some(2)),
            (4, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 3, Some(3)),
            (4, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 3, Some(3)),
            (5, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 4, Some(4)),
            (5, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 4, Some(4)),
            _ => (
                if down {
                    K_CG_EVENT_LEFT_MOUSE_DOWN
                } else {
                    K_CG_EVENT_LEFT_MOUSE_UP
                },
                K_CG_MOUSE_BUTTON_LEFT,
                None,
            ),
        };

    unsafe {
        let ev = CGEventCreateMouseEvent(src.as_ptr(), ev_type, pos, cg_btn);
        if ev.is_null() {
            return Err(LanxError::Other(
                "CGEventCreateMouseEvent(button) failed".to_string(),
            ));
        }
        if let Some(num) = other_btn_num {
            CGEventSetIntegerValueField(ev, K_CG_MOUSE_EVENT_BUTTON_NUMBER, num);
        }
        if !mods.is_empty() {
            CGEventSetFlags(ev, modifier_mask_to_cg_flags(mods));
        }
        post_tagged_event(ev)
    }
}

fn post_scroll(
    src: &EventSourceGuard,
    dx: i32,
    dy: i32,
    unit: CGScrollEventUnit,
) -> Result<(), LanxError> {
    if dx == 0 && dy == 0 {
        return Ok(());
    }
    unsafe {
        let ev = CGEventCreateScrollWheelEvent(src.as_ptr(), unit, 2, dy, dx);
        if ev.is_null() {
            return Err(LanxError::Other(
                "CGEventCreateScrollWheelEvent failed".to_string(),
            ));
        }
        post_tagged_event(ev)
    }
}

fn post_key(
    src: &EventSourceGuard,
    keycode: CGKeyCode,
    down: bool,
    mods: ModifierMask,
) -> Result<(), LanxError> {
    unsafe {
        let ev = CGEventCreateKeyboardEvent(src.as_ptr(), keycode, down);
        if ev.is_null() {
            return Err(LanxError::Other(
                "CGEventCreateKeyboardEvent failed".to_string(),
            ));
        }
        CGEventSetFlags(ev, modifier_mask_to_cg_flags(mods));
        post_tagged_event(ev)
    }
}

fn hid_modifier_bit(usage: u16) -> Option<ModifierMask> {
    match usage {
        key::LEFT_CTRL => Some(ModifierMask::LCTRL),
        key::RIGHT_CTRL => Some(ModifierMask::RCTRL),
        key::LEFT_SHIFT => Some(ModifierMask::LSHIFT),
        key::RIGHT_SHIFT => Some(ModifierMask::RSHIFT),
        key::LEFT_ALT => Some(ModifierMask::LALT),
        key::RIGHT_ALT => Some(ModifierMask::RALT),
        key::LEFT_META => Some(ModifierMask::LMETA),
        key::RIGHT_META => Some(ModifierMask::RMETA),
        _ => None,
    }
}

fn scale_q4(val_q4: i16, mult: i32) -> i32 {
    if val_q4 == 0 {
        return 0;
    }
    let scaled = i32::from(val_q4) * mult;
    let rounded = (scaled + if scaled >= 0 { 8 } else { -8 }) / 16;
    if rounded == 0 {
        if val_q4 > 0 { 1 } else { -1 }
    } else {
        rounded
    }
}

fn compute_enter_screen_point(disp: &DisplayInfo, edge: ScreenEdge, pos_norm: u16) -> CGPoint {
    let frac = (f64::from(pos_norm) / 65535.0).clamp(0.0, 1.0);
    let x0 = disp.x as f64;
    let y0 = disp.y as f64;
    let w = disp.logical_width.max(1) as f64;
    let h = disp.logical_height.max(1) as f64;
    let max_x = x0 + (w - 1.0).max(0.0);
    let max_y = y0 + (h - 1.0).max(0.0);

    match edge {
        ScreenEdge::Left => CGPoint {
            x: (x0 + 2.0).min(max_x),
            y: y0 + frac * (h - 1.0).max(0.0),
        },
        ScreenEdge::Right => CGPoint {
            x: (max_x - 2.0).max(x0),
            y: y0 + frac * (h - 1.0).max(0.0),
        },
        ScreenEdge::Top => CGPoint {
            x: x0 + frac * (w - 1.0).max(0.0),
            y: (y0 + 2.0).min(max_y),
        },
        ScreenEdge::Bottom => CGPoint {
            x: x0 + frac * (w - 1.0).max(0.0),
            y: (max_y - 2.0).max(y0),
        },
        ScreenEdge::Hotkey => CGPoint {
            x: x0 + w * 0.5,
            y: y0 + h * 0.5,
        },
    }
}

fn release_all_injected_inputs(
    src: &EventSourceGuard,
    held_buttons: &AtomicU8,
    held_modifiers: &AtomicU16,
) {
    let cur = current_cursor_location();
    let prev_btns = held_buttons.swap(0, Ordering::AcqRel);
    for (bit, wire_btn) in [
        (HELD_BTN_LEFT, 1u8),
        (HELD_BTN_RIGHT, 2u8),
        (HELD_BTN_MIDDLE, 3u8),
        (HELD_BTN_BACK, 4u8),
        (HELD_BTN_FORWARD, 5u8),
    ] {
        if (prev_btns & bit) != 0 {
            let _ = post_mouse_button(src, cur, wire_btn, false, ModifierMask::NONE, held_buttons);
        }
    }

    held_modifiers.store(0, Ordering::Release);
    for m in [
        key::LEFT_CTRL,
        key::RIGHT_CTRL,
        key::LEFT_SHIFT,
        key::RIGHT_SHIFT,
        key::LEFT_ALT,
        key::RIGHT_ALT,
        key::LEFT_META,
        key::RIGHT_META,
    ] {
        if let Some(vk) = hid_keyboard_to_cg_keycode(m) {
            let _ = post_key(src, vk, false, ModifierMask::NONE);
        }
    }
}

fn last_injected_cursor_slot() -> &'static Mutex<Option<(CGPoint, Instant)>> {
    static SLOT: OnceLock<Mutex<Option<(CGPoint, Instant)>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn read_cursor_for_relative_move() -> CGPoint {
    if let Ok(guard) = last_injected_cursor_slot().lock() {
        if let Some((pt, ts)) = *guard {
            if ts.elapsed() < Duration::from_millis(120) {
                return pt;
            }
        }
    }
    current_cursor_location()
}

fn record_injected_cursor(pt: CGPoint) {
    if let Ok(mut guard) = last_injected_cursor_slot().lock() {
        *guard = Some((pt, Instant::now()));
    }
}

fn clear_injected_cursor() {
    if let Ok(mut guard) = last_injected_cursor_slot().lock() {
        *guard = None;
    }
}

fn inject_kvm_op_blocking(
    op: &KvmOp,
    src: &EventSourceGuard,
    held_buttons: &AtomicU8,
    held_modifiers: &AtomicU16,
    cached_displays: &RwLock<Vec<DisplayInfo>>,
) -> Result<(i32, i32), LanxError> {
    let mut reported_pos: Option<CGPoint> = None;

    match op {
        KvmOp::MouseMoveRel { dx, dy, .. } => {
            let cur = read_cursor_for_relative_move();
            let target = clamp_point_to_cached_displays(
                CGPoint {
                    x: cur.x + f64::from(*dx),
                    y: cur.y + f64::from(*dy),
                },
                cached_displays,
                enumerate_displays,
            );
            record_injected_cursor(target);
            if held_buttons.load(Ordering::Acquire) == 0 {
                unsafe {
                    let _ = CGWarpMouseCursorPosition(target);
                }
            }
            post_mouse_move(
                src,
                target,
                Some(i64::from(*dx)),
                Some(i64::from(*dy)),
                held_buttons,
                held_modifiers,
            )?;
            reported_pos = Some(target);
        }
        KvmOp::MouseMoveAbs {
            norm_x,
            norm_y,
            display_idx,
        } => {
            let displays = refresh_cached_displays(cached_displays);
            let disp = displays
                .iter()
                .find(|d| d.index == u32::from(*display_idx))
                .or_else(|| displays.first())
                .ok_or_else(|| LanxError::Other("no displays detected".to_string()))?;
            let x = disp.x as f64
                + (f64::from(*norm_x) / 65535.0) * (disp.logical_width.saturating_sub(1) as f64);
            let y = disp.y as f64
                + (f64::from(*norm_y) / 65535.0) * (disp.logical_height.saturating_sub(1) as f64);
            let target = CGPoint { x, y };
            record_injected_cursor(target);
            if held_buttons.load(Ordering::Acquire) == 0 {
                unsafe {
                    let _ = CGWarpMouseCursorPosition(target);
                }
            }
            post_mouse_move(src, target, None, None, held_buttons, held_modifiers)?;
            reported_pos = Some(target);
        }
        KvmOp::MouseButton { button, down, mods } => {
            let cur = read_cursor_for_relative_move();
            let effective_mods =
                ModifierMask::from_bits(*mods) | ModifierMask::from_bits(held_modifiers.load(Ordering::Acquire));
            post_mouse_button(src, cur, *button, *down, effective_mods, held_buttons)?;
            reported_pos = Some(cur);
        }
        KvmOp::MouseScroll { dx_q4, dy_q4, unit } => match unit {
            ScrollUnit::SmoothPixel => {
                let dx = scale_q4(*dx_q4, 1);
                let dy = scale_q4(*dy_q4, 1);
                post_scroll(src, dx, dy, K_CG_SCROLL_EVENT_UNIT_PIXEL)?;
            }
            ScrollUnit::WheelNotch => {
                // 3 lines per standard wheel notch on macOS.
                let dx = scale_q4(*dx_q4, 3);
                let dy = scale_q4(*dy_q4, 3);
                post_scroll(src, dx, dy, K_CG_SCROLL_EVENT_UNIT_LINE)?;
            }
        },
        KvmOp::KeyEvent {
            hid_page,
            hid_usage,
            down,
            mods,
        } => {
            if *hid_page == HID_PAGE_KEYBOARD {
                if let Some(mod_bit) = hid_modifier_bit(*hid_usage) {
                    if *down {
                        held_modifiers.fetch_or(mod_bit.bits(), Ordering::AcqRel);
                    } else {
                        held_modifiers.fetch_and(!mod_bit.bits(), Ordering::AcqRel);
                    }
                }
                let mut effective = ModifierMask::from_bits(*mods)
                    | ModifierMask::from_bits(held_modifiers.load(Ordering::Acquire));
                if !*down {
                    if let Some(mod_bit) = hid_modifier_bit(*hid_usage) {
                        effective.remove(mod_bit);
                    }
                }
                if let Some(vk) = hid_keyboard_to_cg_keycode(*hid_usage) {
                    post_key(src, vk, *down, effective)?;
                }
            }
        }
        KvmOp::EnterScreen {
            edge,
            pos_norm,
            display_idx,
            mods,
        } => {
            let displays = refresh_cached_displays(cached_displays);
            let disp = displays
                .iter()
                .find(|d| d.index == u32::from(*display_idx))
                .or_else(|| displays.iter().find(|d| d.is_primary))
                .or_else(|| displays.first())
                .ok_or_else(|| LanxError::Other("no displays detected".to_string()))?;
            let pt = compute_enter_screen_point(disp, *edge, *pos_norm);
            record_injected_cursor(pt);
            let result = unsafe { CGWarpMouseCursorPosition(pt) };
            if result != K_CG_ERROR_SUCCESS {
                clear_injected_cursor();
                return Err(LanxError::Other(format!(
                    "CGWarpMouseCursorPosition failed: {result}"
                )));
            }
            held_modifiers.store(*mods, Ordering::Release);
            post_mouse_move(src, pt, None, None, held_buttons, held_modifiers)?;
            reported_pos = Some(pt);
        }
        KvmOp::ResetAllInputs { .. } | KvmOp::LeaveScreen { .. } => {
            clear_injected_cursor();
            release_all_injected_inputs(src, held_buttons, held_modifiers);
        }
        KvmOp::TelemetryAck { .. } | KvmOp::Unknown { .. } => {}
    }

    let pos = reported_pos.unwrap_or_else(current_cursor_location);
    Ok((pos.x.round() as i32, pos.y.round() as i32))
}

fn modifier_hid_list(mods: ModifierMask) -> Vec<u16> {
    let mut list = Vec::new();
    if mods.contains(ModifierMask::LCTRL) {
        list.push(key::LEFT_CTRL);
    }
    if mods.contains(ModifierMask::RCTRL) {
        list.push(key::RIGHT_CTRL);
    }
    if mods.contains(ModifierMask::LSHIFT) {
        list.push(key::LEFT_SHIFT);
    }
    if mods.contains(ModifierMask::RSHIFT) {
        list.push(key::RIGHT_SHIFT);
    }
    if mods.contains(ModifierMask::LALT) {
        list.push(key::LEFT_ALT);
    }
    if mods.contains(ModifierMask::RALT) {
        list.push(key::RIGHT_ALT);
    }
    if mods.contains(ModifierMask::LMETA) {
        list.push(key::LEFT_META);
    }
    if mods.contains(ModifierMask::RMETA) {
        list.push(key::RIGHT_META);
    }
    list
}

fn resolve_abs_point(x: i32, y: i32, normalized: bool) -> CGPoint {
    if !normalized {
        return CGPoint {
            x: x as f64,
            y: y as f64,
        };
    }
    let displays = enumerate_displays();
    let disp = &displays[0];
    let nx = x.clamp(0, 65535) as f64 / 65535.0;
    let ny = y.clamp(0, 65535) as f64 / 65535.0;
    CGPoint {
        x: disp.x as f64 + nx * (disp.logical_width.saturating_sub(1) as f64),
        y: disp.y as f64 + ny * (disp.logical_height.saturating_sub(1) as f64),
    }
}

fn inject_step_blocking(
    step: &InputInjectStep,
    held_buttons: &AtomicU8,
    held_modifiers: &AtomicU16,
) -> Result<(), LanxError> {
    let src = EventSourceGuard::new();

    match step.op {
        InputInjectOp::MoveRel => {
            let dx = step.dx.unwrap_or(0);
            let dy = step.dy.unwrap_or(0);
            let displays = enumerate_displays();
            let cur = current_cursor_location();
            let target = clamp_point_to_displays(
                CGPoint {
                    x: cur.x + dx as f64,
                    y: cur.y + dy as f64,
                },
                &displays,
            );
            post_mouse_move(
                &src,
                target,
                Some(i64::from(dx)),
                Some(i64::from(dy)),
                held_buttons,
                held_modifiers,
            )
        }
        InputInjectOp::MoveAbs => {
            let pt = resolve_abs_point(step.x.unwrap_or(0), step.y.unwrap_or(0), step.normalized);
            post_mouse_move(&src, pt, None, None, held_buttons, held_modifiers)
        }
        InputInjectOp::Click => {
            let pos = if let (Some(x), Some(y)) = (step.x, step.y) {
                let pt = resolve_abs_point(x, y, step.normalized);
                post_mouse_move(&src, pt, None, None, held_buttons, held_modifiers)?;
                pt
            } else {
                current_cursor_location()
            };
            let wire_btn = step.button.to_wire_u8();
            let mods = ModifierMask::from_bits(held_modifiers.load(Ordering::Acquire));
            post_mouse_button(&src, pos, wire_btn, true, mods, held_buttons)?;
            post_mouse_button(&src, pos, wire_btn, false, mods, held_buttons)
        }
        InputInjectOp::Button => {
            let pos = current_cursor_location();
            let wire_btn = step.button.to_wire_u8();
            let down = step.down.unwrap_or(true);
            let mods = ModifierMask::from_bits(held_modifiers.load(Ordering::Acquire));
            post_mouse_button(&src, pos, wire_btn, down, mods, held_buttons)
        }
        InputInjectOp::Scroll => {
            let dx = step.dx.unwrap_or(0);
            let dy = step.dy.unwrap_or(0);
            post_scroll(&src, dx, dy, K_CG_SCROLL_EVENT_UNIT_LINE)
        }
        InputInjectOp::KeyChord | InputInjectOp::KeyTap => {
            let chord_str = step
                .chord
                .as_deref()
                .ok_or_else(|| LanxError::invalid_request("key step requires 'chord'"))?;
            let chord = hid::parse_chord(chord_str)?;
            let mod_keys = modifier_hid_list(chord.modifiers);
            let mut active_mods = ModifierMask::NONE;

            for &m in &mod_keys {
                if let Some(bit) = hid_modifier_bit(m) {
                    active_mods |= bit;
                }
                if let Some(vk) = hid_keyboard_to_cg_keycode(m) {
                    post_key(&src, vk, true, active_mods)?;
                }
            }
            if chord.hid_page == HID_PAGE_KEYBOARD {
                if let Some(vk) = hid_keyboard_to_cg_keycode(chord.hid_usage) {
                    post_key(&src, vk, true, chord.modifiers)?;
                    post_key(&src, vk, false, chord.modifiers)?;
                }
            }
            for &m in mod_keys.iter().rev() {
                if let Some(bit) = hid_modifier_bit(m) {
                    active_mods.remove(bit);
                }
                if let Some(vk) = hid_keyboard_to_cg_keycode(m) {
                    post_key(&src, vk, false, active_mods)?;
                }
            }
            Ok(())
        }
        InputInjectOp::Text => {
            let text = step.text.as_deref().unwrap_or("");
            let utf16: Vec<u16> = text.encode_utf16().collect();
            // CoreGraphics recommends <= 20 UniChars per keyboard event; chunk safely at 16.
            for chunk in utf16.chunks(16) {
                unsafe {
                    let down_ev = CGEventCreateKeyboardEvent(src.as_ptr(), 0, true);
                    if down_ev.is_null() {
                        return Err(LanxError::Other(
                            "CGEventCreateKeyboardEvent(text down) failed".to_string(),
                        ));
                    }
                    CGEventKeyboardSetUnicodeString(down_ev, chunk.len(), chunk.as_ptr());
                    post_tagged_event(down_ev)?;

                    let up_ev = CGEventCreateKeyboardEvent(src.as_ptr(), 0, false);
                    if up_ev.is_null() {
                        return Err(LanxError::Other(
                            "CGEventCreateKeyboardEvent(text up) failed".to_string(),
                        ));
                    }
                    CGEventKeyboardSetUnicodeString(up_ev, chunk.len(), chunk.as_ptr());
                    post_tagged_event(up_ev)?;
                }
            }
            Ok(())
        }
        InputInjectOp::WaitMs => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Mouse Button, Modifier Flags, and Bidirectional CGKeyCode <-> USB HID Tables
// ---------------------------------------------------------------------------

fn mac_mouse_button_to_wire(button_number: i64) -> u8 {
    match button_number {
        0 => MouseButtonKind::Left.to_wire_u8(),
        1 => MouseButtonKind::Right.to_wire_u8(),
        2 => MouseButtonKind::Middle.to_wire_u8(),
        3 => MouseButtonKind::Back.to_wire_u8(),
        4 => MouseButtonKind::Forward.to_wire_u8(),
        other if other >= 0 => (other + 1).min(255) as u8,
        _ => MouseButtonKind::Left.to_wire_u8(),
    }
}

fn cg_flags_to_modifier_mask(flags: CGEventFlags) -> ModifierMask {
    let mut mask = ModifierMask::NONE;

    if (flags & K_CG_EVENT_FLAG_MASK_CONTROL) != 0 {
        let mut any_side = false;
        if (flags & NX_DEVICE_LCTRL_MASK) != 0 {
            mask |= ModifierMask::LCTRL;
            any_side = true;
        }
        if (flags & NX_DEVICE_RCTRL_MASK) != 0 {
            mask |= ModifierMask::RCTRL;
            any_side = true;
        }
        if !any_side {
            mask |= ModifierMask::LCTRL;
        }
    }

    if (flags & K_CG_EVENT_FLAG_MASK_SHIFT) != 0 {
        let mut any_side = false;
        if (flags & NX_DEVICE_LSHIFT_MASK) != 0 {
            mask |= ModifierMask::LSHIFT;
            any_side = true;
        }
        if (flags & NX_DEVICE_RSHIFT_MASK) != 0 {
            mask |= ModifierMask::RSHIFT;
            any_side = true;
        }
        if !any_side {
            mask |= ModifierMask::LSHIFT;
        }
    }

    if (flags & K_CG_EVENT_FLAG_MASK_ALTERNATE) != 0 {
        let mut any_side = false;
        if (flags & NX_DEVICE_LALT_MASK) != 0 {
            mask |= ModifierMask::LALT;
            any_side = true;
        }
        if (flags & NX_DEVICE_RALT_MASK) != 0 {
            mask |= ModifierMask::RALT;
            any_side = true;
        }
        if !any_side {
            mask |= ModifierMask::LALT;
        }
    }

    if (flags & K_CG_EVENT_FLAG_MASK_COMMAND) != 0 {
        let mut any_side = false;
        if (flags & NX_DEVICE_LCMD_MASK) != 0 {
            mask |= ModifierMask::LMETA;
            any_side = true;
        }
        if (flags & NX_DEVICE_RCMD_MASK) != 0 {
            mask |= ModifierMask::RMETA;
            any_side = true;
        }
        if !any_side {
            mask |= ModifierMask::LMETA;
        }
    }

    mask
}

fn modifier_mask_to_cg_flags(mods: ModifierMask) -> CGEventFlags {
    let mut flags: CGEventFlags = 0;

    if mods.contains(ModifierMask::LCTRL) {
        flags |= K_CG_EVENT_FLAG_MASK_CONTROL | NX_DEVICE_LCTRL_MASK;
    }
    if mods.contains(ModifierMask::RCTRL) {
        flags |= K_CG_EVENT_FLAG_MASK_CONTROL | NX_DEVICE_RCTRL_MASK;
    }
    if mods.contains(ModifierMask::LSHIFT) {
        flags |= K_CG_EVENT_FLAG_MASK_SHIFT | NX_DEVICE_LSHIFT_MASK;
    }
    if mods.contains(ModifierMask::RSHIFT) {
        flags |= K_CG_EVENT_FLAG_MASK_SHIFT | NX_DEVICE_RSHIFT_MASK;
    }
    if mods.contains(ModifierMask::LALT) {
        flags |= K_CG_EVENT_FLAG_MASK_ALTERNATE | NX_DEVICE_LALT_MASK;
    }
    if mods.contains(ModifierMask::RALT) {
        flags |= K_CG_EVENT_FLAG_MASK_ALTERNATE | NX_DEVICE_RALT_MASK;
    }
    if mods.contains(ModifierMask::LMETA) {
        flags |= K_CG_EVENT_FLAG_MASK_COMMAND | NX_DEVICE_LCMD_MASK;
    }
    if mods.contains(ModifierMask::RMETA) {
        flags |= K_CG_EVENT_FLAG_MASK_COMMAND | NX_DEVICE_RCMD_MASK;
    }

    flags
}

/// Determines whether a `kCGEventFlagsChanged` event represents a modifier press or release.
fn modifier_key_pressed_from_flags(
    keycode: CGKeyCode,
    prev_flags: CGEventFlags,
    new_flags: CGEventFlags,
) -> Option<bool> {
    let (device_bit, generic_mask) = match keycode {
        0x3B => (NX_DEVICE_LCTRL_MASK, K_CG_EVENT_FLAG_MASK_CONTROL), // kVK_Control
        0x3E => (NX_DEVICE_RCTRL_MASK, K_CG_EVENT_FLAG_MASK_CONTROL), // kVK_RightControl
        0x38 => (NX_DEVICE_LSHIFT_MASK, K_CG_EVENT_FLAG_MASK_SHIFT),  // kVK_Shift
        0x3C => (NX_DEVICE_RSHIFT_MASK, K_CG_EVENT_FLAG_MASK_SHIFT),  // kVK_RightShift
        0x3A => (NX_DEVICE_LALT_MASK, K_CG_EVENT_FLAG_MASK_ALTERNATE), // kVK_Option
        0x3D => (NX_DEVICE_RALT_MASK, K_CG_EVENT_FLAG_MASK_ALTERNATE), // kVK_RightOption
        0x37 => (NX_DEVICE_LCMD_MASK, K_CG_EVENT_FLAG_MASK_COMMAND),  // kVK_Command
        0x36 => (NX_DEVICE_RCMD_MASK, K_CG_EVENT_FLAG_MASK_COMMAND),  // kVK_RightCommand
        0x39 => (0, K_CG_EVENT_FLAG_MASK_ALPHA_SHIFT),                // kVK_CapsLock
        _ => return None,
    };

    if device_bit != 0 && ((prev_flags ^ new_flags) & device_bit) != 0 {
        return Some((new_flags & device_bit) != 0);
    }
    Some((new_flags & generic_mask) != 0)
}

/// Bijective table of `(macOS ANSI CGKeyCode, USB HID Usage Page 0x07)` pairs.
const MAC_KEYCODE_HID_TABLE: &[(CGKeyCode, u16)] = &[
    // Letters (ANSI layout)
    (0x00, key::A),
    (0x0B, key::B),
    (0x08, key::C),
    (0x02, key::D),
    (0x0E, key::E),
    (0x03, key::F),
    (0x05, key::G),
    (0x04, key::H),
    (0x22, key::I),
    (0x26, key::J),
    (0x28, key::K),
    (0x25, key::L),
    (0x2E, key::M),
    (0x2D, key::N),
    (0x1F, key::O),
    (0x23, key::P),
    (0x0C, key::Q),
    (0x0F, key::R),
    (0x01, key::S),
    (0x11, key::T),
    (0x20, key::U),
    (0x09, key::V),
    (0x0D, key::W),
    (0x07, key::X),
    (0x10, key::Y),
    (0x06, key::Z),
    // Digits
    (0x12, key::NUM_1),
    (0x13, key::NUM_2),
    (0x14, key::NUM_3),
    (0x15, key::NUM_4),
    (0x17, key::NUM_5),
    (0x16, key::NUM_6),
    (0x1A, key::NUM_7),
    (0x1C, key::NUM_8),
    (0x19, key::NUM_9),
    (0x1D, key::NUM_0),
    // Control / Whitespace / Punctuation
    (0x24, key::ENTER),         // kVK_Return
    (0x35, key::ESCAPE),        // kVK_Escape (53)
    (0x33, key::BACKSPACE),     // kVK_Delete (Backspace on macOS)
    (0x30, key::TAB),           // kVK_Tab
    (0x31, key::SPACE),         // kVK_Space
    (0x1B, key::MINUS),         // kVK_ANSI_Minus
    (0x18, key::EQUAL),         // kVK_ANSI_Equal
    (0x21, key::LEFT_BRACKET),  // kVK_ANSI_LeftBracket
    (0x1E, key::RIGHT_BRACKET), // kVK_ANSI_RightBracket
    (0x2A, key::BACKSLASH),     // kVK_ANSI_Backslash
    (0x29, key::SEMICOLON),     // kVK_ANSI_Semicolon
    (0x27, key::APOSTROPHE),    // kVK_ANSI_Quote
    (0x32, key::GRAVE),         // kVK_ANSI_Grave
    (0x2B, key::COMMA),         // kVK_ANSI_Comma
    (0x2F, key::PERIOD),        // kVK_ANSI_Period
    (0x2C, key::SLASH),         // kVK_ANSI_Slash
    (0x39, key::CAPS_LOCK),     // kVK_CapsLock
    // Function keys F1-F12 (+ F13/F14/F15 for PrintScreen/ScrollLock/Pause)
    (0x7A, key::F1),
    (0x78, key::F2),
    (0x63, key::F3),
    (0x76, key::F4),
    (0x60, key::F5),
    (0x61, key::F6),
    (0x62, key::F7),
    (0x64, key::F8),
    (0x65, key::F9),
    (0x6D, key::F10),
    (0x67, key::F11),
    (0x6F, key::F12),
    (0x69, key::PRINT_SCREEN), // kVK_F13
    (0x6B, key::SCROLL_LOCK),  // kVK_F14
    (0x71, key::PAUSE),        // kVK_F15
    // Navigation & editing
    (0x72, key::INSERT),    // kVK_Help / Insert
    (0x73, key::HOME),      // kVK_Home
    (0x74, key::PAGE_UP),   // kVK_PageUp
    (0x75, key::DELETE),    // kVK_ForwardDelete
    (0x77, key::END),       // kVK_End
    (0x79, key::PAGE_DOWN), // kVK_PageDown
    (0x7C, key::RIGHT),     // kVK_RightArrow
    (0x7B, key::LEFT),      // kVK_LeftArrow
    (0x7D, key::DOWN),      // kVK_DownArrow
    (0x7E, key::UP),        // kVK_UpArrow
    // Modifiers (Left & Right)
    (0x3B, key::LEFT_CTRL),   // kVK_Control
    (0x38, key::LEFT_SHIFT),  // kVK_Shift
    (0x3A, key::LEFT_ALT),    // kVK_Option
    (0x37, key::LEFT_META),   // kVK_Command
    (0x3E, key::RIGHT_CTRL),  // kVK_RightControl
    (0x3C, key::RIGHT_SHIFT), // kVK_RightShift
    (0x3D, key::RIGHT_ALT),   // kVK_RightOption
    (0x36, key::RIGHT_META),  // kVK_RightCommand
];

/// Maps a macOS virtual `CGKeyCode` (`0x00..=0x7E`) to a USB HID Usage Page `0x07` keycode.
fn cg_keycode_to_hid_keyboard(keycode: CGKeyCode) -> Option<u16> {
    MAC_KEYCODE_HID_TABLE
        .iter()
        .find_map(|&(vk, hid_usage)| if vk == keycode { Some(hid_usage) } else { None })
}

/// Maps a USB HID Usage Page `0x07` keycode to a macOS virtual `CGKeyCode` (`0x00..=0x7E`).
fn hid_keyboard_to_cg_keycode(usage: u16) -> Option<CGKeyCode> {
    MAC_KEYCODE_HID_TABLE
        .iter()
        .find_map(|&(vk, hid_usage)| if hid_usage == usage { Some(vk) } else { None })
}

// ---------------------------------------------------------------------------
// Unit Tests (run on macOS target)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn relative_move_populates_an_empty_cache_and_reuses_display_bounds() {
        let cached_displays = RwLock::new(Vec::new());
        let display = DisplayInfo {
            index: 0,
            name: "Retina".into(),
            x: 0,
            y: 0,
            width: 2560,
            height: 1600,
            logical_width: 1280,
            logical_height: 800,
            scale_factor: 2.0,
            is_primary: true,
        };
        let target = CGPoint { x: 1500.0, y: 400.0 };
        let clamped = clamp_point_to_cached_displays(target, &cached_displays, || vec![display]);
        assert_eq!((clamped.x, clamped.y), (1279.0, 400.0));

        let clamped = clamp_point_to_cached_displays(target, &cached_displays, || {
            panic!("relative movement should reuse cached display bounds");
        });
        assert_eq!((clamped.x, clamped.y), (1279.0, 400.0));
    }

    #[test]
    fn cg_keycode_hid_table_is_bijective_and_roundtrips() {
        let mut seen_vks = HashSet::new();
        let mut seen_hids = HashSet::new();

        for &(vk, hid_usage) in MAC_KEYCODE_HID_TABLE {
            assert!(
                seen_vks.insert(vk),
                "duplicate macOS CGKeyCode 0x{vk:02X} in mapping table"
            );
            assert!(
                seen_hids.insert(hid_usage),
                "duplicate USB HID usage 0x{hid_usage:02X} in mapping table"
            );
            assert_eq!(cg_keycode_to_hid_keyboard(vk), Some(hid_usage));
            assert_eq!(hid_keyboard_to_cg_keycode(hid_usage), Some(vk));
        }

        // Spot-check critical keys across every category.
        assert_eq!(hid_keyboard_to_cg_keycode(key::A), Some(0x00));
        assert_eq!(hid_keyboard_to_cg_keycode(key::Z), Some(0x06));
        assert_eq!(hid_keyboard_to_cg_keycode(key::NUM_1), Some(0x12));
        assert_eq!(hid_keyboard_to_cg_keycode(key::NUM_0), Some(0x1D));
        assert_eq!(hid_keyboard_to_cg_keycode(key::ENTER), Some(0x24));
        assert_eq!(hid_keyboard_to_cg_keycode(key::ESCAPE), Some(53));
        assert_eq!(hid_keyboard_to_cg_keycode(key::BACKSPACE), Some(0x33));
        assert_eq!(hid_keyboard_to_cg_keycode(key::DELETE), Some(0x75));
        assert_eq!(hid_keyboard_to_cg_keycode(key::F1), Some(0x7A));
        assert_eq!(hid_keyboard_to_cg_keycode(key::F12), Some(0x6F));
        assert_eq!(hid_keyboard_to_cg_keycode(key::LEFT), Some(0x7B));
        assert_eq!(hid_keyboard_to_cg_keycode(key::RIGHT), Some(0x7C));
        assert_eq!(hid_keyboard_to_cg_keycode(key::DOWN), Some(0x7D));
        assert_eq!(hid_keyboard_to_cg_keycode(key::UP), Some(0x7E));
        assert_eq!(hid_keyboard_to_cg_keycode(key::LEFT_CTRL), Some(0x3B));
        assert_eq!(hid_keyboard_to_cg_keycode(key::RIGHT_CTRL), Some(0x3E));
        assert_eq!(hid_keyboard_to_cg_keycode(key::LEFT_SHIFT), Some(0x38));
        assert_eq!(hid_keyboard_to_cg_keycode(key::RIGHT_SHIFT), Some(0x3C));
        assert_eq!(hid_keyboard_to_cg_keycode(key::LEFT_ALT), Some(0x3A));
        assert_eq!(hid_keyboard_to_cg_keycode(key::RIGHT_ALT), Some(0x3D));
        assert_eq!(hid_keyboard_to_cg_keycode(key::LEFT_META), Some(0x37));
        assert_eq!(hid_keyboard_to_cg_keycode(key::RIGHT_META), Some(0x36));
        assert_eq!(cg_keycode_to_hid_keyboard(0xFFFF), None);
        assert_eq!(hid_keyboard_to_cg_keycode(0xFFFF), None);
    }

    #[test]
    fn panic_chord_detection_matches_ctrl_option_shift_escape() {
        let exact = K_CG_EVENT_FLAG_MASK_CONTROL
            | K_CG_EVENT_FLAG_MASK_ALTERNATE
            | K_CG_EVENT_FLAG_MASK_SHIFT;
        assert!(is_panic_chord(K_VK_ESCAPE, exact));

        // CapsLock or side-specific bits must not block emergency panic recovery.
        let with_caps_and_right_bits = exact
            | K_CG_EVENT_FLAG_MASK_ALPHA_SHIFT
            | NX_DEVICE_RCTRL_MASK
            | NX_DEVICE_RALT_MASK
            | NX_DEVICE_RSHIFT_MASK;
        assert!(is_panic_chord(K_VK_ESCAPE, with_caps_and_right_bits));

        // Missing any one modifier or pressing a different key must NOT trigger panic.
        assert!(!is_panic_chord(
            K_VK_ESCAPE,
            K_CG_EVENT_FLAG_MASK_CONTROL | K_CG_EVENT_FLAG_MASK_SHIFT
        ));
        assert!(!is_panic_chord(
            K_VK_ESCAPE,
            K_CG_EVENT_FLAG_MASK_CONTROL | K_CG_EVENT_FLAG_MASK_ALTERNATE
        ));
        assert!(!is_panic_chord(
            K_VK_ESCAPE,
            K_CG_EVENT_FLAG_MASK_ALTERNATE | K_CG_EVENT_FLAG_MASK_SHIFT
        ));
        assert!(!is_panic_chord(0x00 /* A */, exact));
        assert!(!is_panic_chord(K_VK_ESCAPE, 0));
    }

    #[test]
    fn modifier_flags_roundtrip_preserves_left_and_right_sides() {
        let mask = ModifierMask::LCTRL
            | ModifierMask::RSHIFT
            | ModifierMask::LALT
            | ModifierMask::RMETA;
        let flags = modifier_mask_to_cg_flags(mask);
        assert_eq!(cg_flags_to_modifier_mask(flags), mask);

        // Generic flags without device-dependent bits default cleanly to left modifiers.
        let generic = K_CG_EVENT_FLAG_MASK_CONTROL | K_CG_EVENT_FLAG_MASK_COMMAND;
        assert_eq!(
            cg_flags_to_modifier_mask(generic),
            ModifierMask::LCTRL | ModifierMask::LMETA
        );
    }

    #[test]
    fn flags_changed_detects_modifier_press_and_release() {
        let rshift_down = K_CG_EVENT_FLAG_MASK_SHIFT | NX_DEVICE_RSHIFT_MASK;
        assert_eq!(
            modifier_key_pressed_from_flags(0x3C, 0, rshift_down),
            Some(true)
        );
        assert_eq!(
            modifier_key_pressed_from_flags(0x3C, rshift_down, 0),
            Some(false)
        );

        // Left Shift still held while Right Shift releases: must detect Right Shift up.
        let both_shifts =
            K_CG_EVENT_FLAG_MASK_SHIFT | NX_DEVICE_LSHIFT_MASK | NX_DEVICE_RSHIFT_MASK;
        let only_lshift = K_CG_EVENT_FLAG_MASK_SHIFT | NX_DEVICE_LSHIFT_MASK;
        assert_eq!(
            modifier_key_pressed_from_flags(0x3C, both_shifts, only_lshift),
            Some(false)
        );
        assert_eq!(
            modifier_key_pressed_from_flags(0x3C, only_lshift, both_shifts),
            Some(true)
        );
    }

    #[test]
    fn balanced_cursor_hide_counter_never_underflows_or_accumulates() {
        let counter = AtomicI32::new(0);
        // Repeated hide requests only emit 1 hide call.
        assert_eq!(transition_cursor_hide_counter(&counter, true), 1);
        assert_eq!(transition_cursor_hide_counter(&counter, true), 0);
        assert_eq!(counter.load(Ordering::Acquire), 1);

        // Single release balances cleanly back to 0.
        assert_eq!(transition_cursor_hide_counter(&counter, false), 1);
        assert_eq!(transition_cursor_hide_counter(&counter, false), 0);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn mouse_button_and_enter_screen_helpers() {
        assert_eq!(mac_mouse_button_to_wire(0), 1);
        assert_eq!(mac_mouse_button_to_wire(1), 2);
        assert_eq!(mac_mouse_button_to_wire(2), 3);
        assert_eq!(mac_mouse_button_to_wire(3), 4);
        assert_eq!(mac_mouse_button_to_wire(4), 5);

        let disp = DisplayInfo {
            index: 0,
            name: "Main".to_string(),
            width: 3024,
            height: 1964,
            logical_width: 1512,
            logical_height: 982,
            scale_factor: 2.0,
            x: 0,
            y: 0,
            is_primary: true,
        };
        let left = compute_enter_screen_point(&disp, ScreenEdge::Left, 32768);
        assert!((left.x - 2.0).abs() < 0.01);
        assert!((left.y - 490.5).abs() < 1.0);

        let center = compute_enter_screen_point(&disp, ScreenEdge::Hotkey, 0);
        assert!((center.x - 756.0).abs() < 0.01);
        assert!((center.y - 491.0).abs() < 0.01);
    }
}

extern "C" {
    fn lanx_macos_audio_tap_start(
        mute: bool,
        callback: extern "C" fn(*mut c_void, *const i16, usize),
        ctx: *mut c_void,
        error: *mut c_char,
        len: usize,
    ) -> *mut c_void;
    fn lanx_macos_audio_tap_set_mute(handle: *mut c_void, mute: bool) -> i32;
    fn lanx_macos_audio_mute_system_output() -> i32;
    fn lanx_macos_audio_tap_stop(handle: *mut c_void);
}

struct AudioTap {
    // Serialize mute changes with teardown. The callback context is stable until
    // stop returns after joining the native consumer.
    handle: Mutex<Option<usize>>,
    _sender: Arc<mpsc::Sender<Vec<u8>>>,
}

impl lanx_proto::AudioCaptureGuard for AudioTap {
    fn mute_system_output(&self) -> Result<(), LanxError> {
        let status = unsafe { lanx_macos_audio_mute_system_output() };
        if status == 0 {
            return Ok(());
        }
        let fallback = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", "set volume with output muted"])
            .status()?;
        if !fallback.success() {
            return Err(LanxError::Other(format!(
                "无法静音系统输出 (CoreAudio {status}, osascript {fallback})"
            )));
        }
        Ok(())
    }

    fn set_mute_local_speaker(&self, mute: bool) -> Result<(), LanxError> {
        let handle = self.handle.lock().expect("audio tap");
        let ptr = handle
            .as_ref()
            .ok_or_else(|| LanxError::Other("音频采集已停止".into()))?;
        let status = unsafe { lanx_macos_audio_tap_set_mute(*ptr as *mut c_void, mute) };
        if status != 0 {
            return Err(LanxError::Other(format!(
                "无法更新系统音频静音状态 ({status})"
            )));
        }
        Ok(())
    }

    fn stop(&self) {
        if let Some(ptr) = self.handle.lock().expect("audio tap").take() {
            unsafe { lanx_macos_audio_tap_stop(ptr as *mut c_void) };
        }
    }
}

impl Drop for AudioTap {
    fn drop(&mut self) {
        lanx_proto::AudioCaptureGuard::stop(self);
    }
}

extern "C" fn audio_chunk(ctx: *mut c_void, samples: *const i16, frames: usize) {
    if frames != lanx_proto::wire::AUDIO_FRAME_SAMPLES || samples.is_null() || ctx.is_null() {
        return;
    }
    // Supported macOS architectures are little-endian. Only the non-RT
    // consumer invokes this callback and the samples expire on return.
    let tx = unsafe { &*ctx.cast::<mpsc::Sender<Vec<u8>>>() };
    let pcm = unsafe { std::slice::from_raw_parts(samples.cast::<u8>(), frames * 4) };
    let _ = tx.try_send(pcm.to_vec());
}

impl MacPlatform {
    pub fn audio_capture_supported(&self) -> bool {
        true
    }

    pub async fn start_audio_capture(
        &self,
        opts: lanx_proto::AudioCaptureOptions,
    ) -> Result<lanx_proto::AudioCaptureStart, LanxError> {
        use lanx_proto::wire::{AUDIO_CHANNELS, AUDIO_FRAME_MS, AUDIO_SAMPLE_RATE_HZ};
        if (opts.sample_rate_hz, opts.channels, opts.frame_ms)
            != (AUDIO_SAMPLE_RATE_HZ, AUDIO_CHANNELS, AUDIO_FRAME_MS)
        {
            return Err(LanxError::invalid_request("expected 48 kHz stereo, 5 ms"));
        }
        tokio::task::spawn_blocking(move || {
            let (tx, rx) = mpsc::channel(64);
            let sender = Arc::new(tx);
            let mut error = [0 as c_char; 512];
            let ptr = unsafe {
                lanx_macos_audio_tap_start(
                    opts.mute_local_speaker,
                    audio_chunk,
                    Arc::as_ptr(&sender).cast_mut().cast(),
                    error.as_mut_ptr(),
                    error.len(),
                )
            };
            if ptr.is_null() {
                let message = unsafe { CStr::from_ptr(error.as_ptr()) };
                return Err(LanxError::Other(message.to_string_lossy().into_owned()));
            }
            Ok(lanx_proto::AudioCaptureStart {
                rx,
                guard: Box::new(AudioTap {
                    handle: Mutex::new(Some(ptr as usize)),
                    _sender: sender,
                }),
                actual_muted_local: opts.mute_local_speaker,
            })
        })
        .await
        .map_err(|e| LanxError::Other(format!("CoreAudio task failed: {e}")))?
    }
}
