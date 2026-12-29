//! Windows Platform Abstraction Layer (`Win32`: DPI-aware displays, GDI `BitBlt` screenshots,
//! `arboard` clipboard, `tokio::process` exec, `SendInput` synthetic input injection, and
//! real-time KVM capture via `WM_INPUT` Raw Input + `WH_MOUSE_LL` / `WH_KEYBOARD_LL` hooks
//! with an in-hook `<10 µs` hardware panic chord).

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicIsize, AtomicU16, AtomicU32, AtomicU64, Ordering,
};
use std::sync::{Arc, Mutex, Once};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::mpsc;

use windows_sys::Win32::Foundation::{
    GetLastError, BOOL, HMODULE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EnumDisplayMonitors, GetDC, GetDIBits, GetDeviceCaps, GetMonitorInfoW, GetStockObject,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, BLACK_BRUSH, CAPTUREBLT,
    DIB_RGB_COLORS, HDC, HMONITOR, LOGPIXELSX, MONITORINFOEXW, SRCCOPY,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    GetSystemPowerStatus, SetThreadExecutionState, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED,
    SYSTEM_POWER_STATUS,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
};
use windows_sys::Win32::UI::HiDpi::{
    GetDpiForMonitor, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    MDT_EFFECTIVE_DPI,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetLastInputInfo, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, LASTINPUTINFO,
    MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT,
    VK_BROWSER_BACK, VK_BROWSER_FORWARD, VK_BROWSER_HOME, VK_BROWSER_SEARCH, VK_CONTROL, VK_ESCAPE,
    VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MEDIA_NEXT_TRACK, VK_MEDIA_PLAY_PAUSE,
    VK_MEDIA_PREV_TRACK, VK_MEDIA_STOP, VK_MENU, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN,
    VK_SHIFT, VK_VOLUME_DOWN, VK_VOLUME_MUTE, VK_VOLUME_UP,
};
use windows_sys::Win32::UI::Input::{
    GetRawInputData, RegisterRawInputDevices, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTHEADER,
    RIDEV_INPUTSINK, RIDEV_REMOVE, RID_INPUT, RIM_TYPEMOUSE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, ClipCursor, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetCursorPos, GetMessageW, GetSystemMetrics, PeekMessageW, PostMessageW, PostThreadMessageW,
    RegisterClassExW, SetCursor, SetCursorPos, SetLayeredWindowAttributes, SetWindowPos,
    SetWindowsHookExW, ShowCursor, ShowWindow, ShowWindowAsync, TranslateMessage,
    UnhookWindowsHookEx, UnregisterClassW, HHOOK, HTCLIENT, HWND_MESSAGE, HWND_TOPMOST,
    KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP,
    LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, LWA_ALPHA, MA_NOACTIVATE, MSG, MSLLHOOKSTRUCT,
    PM_NOREMOVE, RI_MOUSE_BUTTON_4_DOWN, RI_MOUSE_BUTTON_4_UP, RI_MOUSE_BUTTON_5_DOWN,
    RI_MOUSE_BUTTON_5_UP, RI_MOUSE_HWHEEL, RI_MOUSE_LEFT_BUTTON_DOWN, RI_MOUSE_LEFT_BUTTON_UP,
    RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP, RI_MOUSE_RIGHT_BUTTON_DOWN,
    RI_MOUSE_RIGHT_BUTTON_UP, RI_MOUSE_WHEEL, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SWP_SHOWWINDOW,
    SW_HIDE, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_APP, WM_INPUT, WM_MOUSEACTIVATE, WM_NCHITTEST,
    WM_QUIT, WM_SETCURSOR, WNDCLASSEXW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

use lanx_proto::hid::{self, consumer, key, ModifierMask, HID_PAGE_CONSUMER, HID_PAGE_KEYBOARD};
use lanx_proto::kvm_capture::now_mono_us;
use lanx_proto::rpc::{
    ClipboardFormat, ClipboardPayload, DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult,
    InputInjectOp, InputInjectStep, MouseButtonKind, PermissionsStatus, ScreenshotData,
};
use lanx_proto::{
    AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, KvmOp, LanxError, NodeId, PanicReason,
    PlatformKind, ScreenEdge, TraceId,
};

use crate::common::{arboard_clipboard, downscale_rgba, encode_rgba_png, exec_cmd_os, system_hostname};

const MONITORINFOF_PRIMARY: u32 = 1;
const WHEEL_DELTA: i32 = 120;
const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;
const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;
const RAW_MOUSE_MOVE_ABSOLUTE: u16 = 0x01;
const WM_LANX_SHOW_HIDER: u32 = WM_APP + 10;
const WM_LANX_HIDE_HIDER: u32 = WM_APP + 11;

static DPI_INIT: Once = Once::new();
static CAPTURE_CLASS_SEQ: AtomicU64 = AtomicU64::new(1);

fn ensure_dpi_awareness() {
    DPI_INIT.call_once(|| unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    });
}

/// Tracks remotely injected keys and mouse buttons currently held down on this Windows
/// receiver so `ResetAllInputs` / `LeaveScreen` can cleanly release every held input.
#[derive(Default)]
struct InjectedInputState {
    held_keys: HashSet<(u16, u16)>,
    held_buttons: HashSet<u8>,
}

#[derive(Default)]
struct CursorHiderState {
    msg_hwnd: AtomicIsize,
    hider_hwnd: AtomicIsize,
    anchor_x: AtomicI32,
    anchor_y: AtomicI32,
}

pub struct WinPlatform {
    next_trace_id: AtomicU32,
    injected_state: Arc<Mutex<InjectedInputState>>,
    cursor_hider: Arc<CursorHiderState>,
}

impl WinPlatform {
    pub fn new() -> Self {
        ensure_dpi_awareness();
        Self {
            next_trace_id: AtomicU32::new(1),
            injected_state: Arc::new(Mutex::new(InjectedInputState::default())),
            cursor_hider: Arc::new(CursorHiderState::default()),
        }
    }

    pub fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Windows
    }

    pub async fn user_idle_duration(&self) -> Result<Option<Duration>, LanxError> {
        tokio::task::spawn_blocking(|| {
            let mut input = LASTINPUTINFO {
                cbSize: size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if unsafe { GetLastInputInfo(&mut input) } == 0 {
                return Err(LanxError::Io(std::io::Error::last_os_error()));
            }
            let elapsed_ms = unsafe { GetTickCount() }.wrapping_sub(input.dwTime);
            Ok(Some(Duration::from_millis(u64::from(elapsed_ms))))
        })
        .await
        .map_err(|e| LanxError::Other(format!("Windows idle duration task error: {e}")))?
    }

    pub async fn is_on_ac_power(&self) -> Result<Option<bool>, LanxError> {
        Ok(match query_power_status()?.ACLineStatus {
            1 => Some(true),
            0 => Some(false),
            _ => None,
        })
    }

    pub async fn declare_user_activity(&self, _reason: &str) -> Result<bool, LanxError> {
        Ok(unsafe { SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED) } != 0)
    }

    pub async fn clear_user_activity(&self) -> Result<(), LanxError> {
        // The execution state call resets the idle timers once.
        Ok(())
    }

    pub async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        tokio::task::spawn_blocking(|| {
            ensure_dpi_awareness();
            enumerate_displays()
        })
        .await
        .map_err(|e| LanxError::Other(format!("Windows displays task error: {e}")))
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
        let app_ver = app_version.to_string();

        tokio::task::spawn_blocking(move || {
            ensure_dpi_awareness();
            let displays = enumerate_displays();
            let battery_percent = query_battery_percent();
            let os_version = query_os_version();

            Ok(DeviceInfoSnapshot {
                node_id,
                device_name: name,
                platform: PlatformKind::Windows,
                os_version,
                app_version: app_ver,
                displays,
                battery_percent,
                local_ips: Vec::new(),
                permissions: PermissionsStatus::default(),
            })
        })
        .await
        .map_err(|e| LanxError::Other(format!("device_info task error: {e}")))?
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
        tokio::task::spawn_blocking(move || capture_screenshot_blocking(display_index, max_width))
            .await
            .map_err(|e| LanxError::Other(format!("screenshot task error: {e}")))?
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
            tokio::task::spawn_blocking(move || inject_step_blocking(&step_owned))
                .await
                .map_err(|e| LanxError::Other(format!("inject_input task error: {e}")))??;
        }

        Ok(trace_ids)
    }

    pub async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        let op_owned = op.clone();
        let state = Arc::clone(&self.injected_state);
        tokio::task::spawn_blocking(move || inject_kvm_op_blocking(&op_owned, &state))
            .await
            .map_err(|e| LanxError::Other(format!("inject_kvm_op task error: {e}")))?
    }

    pub fn start_kvm_capture(
        &self,
        gate: Arc<AtomicKvmGate>,
        event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ) -> Result<Box<dyn KvmCaptureGuard>, LanxError> {
        ensure_dpi_awareness();
        let guard = WinKvmCaptureGuard::start(gate, event_tx, Arc::clone(&self.cursor_hider))?;
        Ok(Box::new(guard))
    }

    pub fn warp_cursor(&self, x: i32, y: i32) -> Result<(), LanxError> {
        ensure_dpi_awareness();
        let ok = unsafe { SetCursorPos(x, y) };
        if ok == 0 {
            return Err(LanxError::Other(format!(
                "Win32 SetCursorPos({x}, {y}) failed (err={})",
                unsafe { GetLastError() }
            )));
        }
        Ok(())
    }

    pub fn set_cursor_captured(&self, captured: bool) -> Result<(), LanxError> {
        ensure_dpi_awareness();
        let hider = &self.cursor_hider;
        unsafe {
            if captured {
                let msg_hwnd = hider.msg_hwnd.load(Ordering::Acquire) as HWND;
                if msg_hwnd.is_null() {
                    return Err(LanxError::Other(
                        "Win32 cursor hider is unavailable".to_string(),
                    ));
                }

                let mut pt = POINT { x: 0, y: 0 };
                if GetCursorPos(&mut pt) == 0 {
                    return Err(LanxError::Other(format!(
                        "Win32 GetCursorPos failed (err={})",
                        GetLastError()
                    )));
                }
                let anchor = compute_capture_anchor(
                    pt.x,
                    pt.y,
                    GetSystemMetrics(SM_XVIRTUALSCREEN),
                    GetSystemMetrics(SM_YVIRTUALSCREEN),
                    GetSystemMetrics(SM_CXVIRTUALSCREEN),
                    GetSystemMetrics(SM_CYVIRTUALSCREEN),
                );
                if ClipCursor(&anchor) == 0 {
                    return Err(LanxError::Other(format!(
                        "Win32 ClipCursor(anchor) failed (err={})",
                        GetLastError()
                    )));
                }

                hider.anchor_x.store(anchor.left, Ordering::Release);
                hider.anchor_y.store(anchor.top, Ordering::Release);
                if PostMessageW(msg_hwnd, WM_LANX_SHOW_HIDER, 0, 0) == 0 {
                    let err = GetLastError();
                    let _ = ClipCursor(std::ptr::null());
                    return Err(LanxError::Other(format!(
                        "Win32 PostMessageW(cursor hider) failed (err={err})"
                    )));
                }
                if hider.msg_hwnd.load(Ordering::Acquire) as HWND != msg_hwnd {
                    let _ = ClipCursor(std::ptr::null());
                }
            } else {
                let clip_error = (ClipCursor(std::ptr::null()) == 0).then(|| GetLastError());
                let hider_hwnd = hider.hider_hwnd.load(Ordering::Acquire) as HWND;
                if !hider_hwnd.is_null() {
                    let _ = ShowWindowAsync(hider_hwnd, SW_HIDE);
                }
                let msg_hwnd = hider.msg_hwnd.load(Ordering::Acquire) as HWND;
                if !msg_hwnd.is_null() {
                    let _ = PostMessageW(msg_hwnd, WM_LANX_HIDE_HIDER, 0, 0);
                }
                ensure_cursor_visible();
                if let Some(err) = clip_error {
                    return Err(LanxError::Other(format!(
                        "Win32 ClipCursor(NULL) failed (err={err})"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn compute_capture_anchor(
    cursor_x: i32,
    cursor_y: i32,
    virt_x: i32,
    virt_y: i32,
    virt_w: i32,
    virt_h: i32,
) -> RECT {
    // Leave room for the exclusive right/bottom edges even if metrics are invalid.
    let virt_x = virt_x.min(i32::MAX - 1);
    let virt_y = virt_y.min(i32::MAX - 1);
    let max_x = virt_x.saturating_add(virt_w.max(1) - 1).min(i32::MAX - 1);
    let max_y = virt_y.saturating_add(virt_h.max(1) - 1).min(i32::MAX - 1);
    let x = cursor_x.clamp(virt_x, max_x);
    let y = cursor_y.clamp(virt_y, max_y);
    RECT {
        left: x,
        top: y,
        right: x + 1,
        bottom: y + 1,
    }
}

/// Ensures Win32 thread cursor display counter is non-negative (visible).
unsafe fn ensure_cursor_visible() {
    let mut count = ShowCursor(1);
    if count > 0 {
        // Undo the probe when the previous count already made the cursor visible.
        let _ = ShowCursor(0);
    } else {
        for _ in 0..16 {
            if count >= 0 {
                break;
            }
            count = ShowCursor(1);
        }
    }
}

unsafe extern "system" fn enum_monitors_proc(
    hmonitor: HMONITOR,
    _hdc: HDC,
    _lprect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let displays = &mut *(lparam as *mut Vec<DisplayInfo>);
    let mut info: MONITORINFOEXW = zeroed();
    info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;

    if GetMonitorInfoW(hmonitor, &mut info.monitorInfo as *mut _ as *mut _) != 0 {
        let rc = info.monitorInfo.rcMonitor;
        let width = (rc.right - rc.left).max(1) as u32;
        let height = (rc.bottom - rc.top).max(1) as u32;

        let mut dpi_x: u32 = 96;
        let mut dpi_y: u32 = 96;
        let scale_factor = if GetDpiForMonitor(hmonitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y)
            == 0
            && dpi_x > 0
        {
            (dpi_x as f64) / 96.0
        } else {
            let hdc = GetDC(std::ptr::null_mut());
            let fallback_dpi = if !hdc.is_null() {
                let d = GetDeviceCaps(hdc, LOGPIXELSX as i32);
                ReleaseDC(std::ptr::null_mut(), hdc);
                d.max(96) as f64
            } else {
                96.0
            };
            fallback_dpi / 96.0
        };

        let logical_width = ((width as f64) / scale_factor).round().max(1.0) as u32;
        let logical_height = ((height as f64) / scale_factor).round().max(1.0) as u32;

        let name_len = info
            .szDevice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.szDevice.len());
        let name = String::from_utf16_lossy(&info.szDevice[..name_len]);

        let idx = displays.len() as u32;
        displays.push(DisplayInfo {
            index: idx,
            name: if name.is_empty() {
                format!("DISPLAY{}", idx + 1)
            } else {
                name
            },
            width,
            height,
            logical_width,
            logical_height,
            scale_factor,
            x: rc.left,
            y: rc.top,
            is_primary: (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
        });
    }

    1 // TRUE: continue enumeration
}

fn enumerate_displays() -> Vec<DisplayInfo> {
    let mut displays: Vec<DisplayInfo> = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(enum_monitors_proc),
            (&mut displays as *mut Vec<DisplayInfo>) as LPARAM,
        );
    }

    if displays.is_empty() {
        let (w, h) = unsafe {
            (
                GetSystemMetrics(SM_CXSCREEN).max(1) as u32,
                GetSystemMetrics(SM_CYSCREEN).max(1) as u32,
            )
        };
        displays.push(DisplayInfo {
            index: 0,
            name: "DISPLAY1".to_string(),
            width: w,
            height: h,
            logical_width: w,
            logical_height: h,
            scale_factor: 1.0,
            x: 0,
            y: 0,
            is_primary: true,
        });
    } else {
        // Ensure primary display is index 0 for predictable display_index=0 screenshots.
        displays.sort_by_key(|d| (!d.is_primary, d.x, d.y));
        for (i, d) in displays.iter_mut().enumerate() {
            d.index = i as u32;
        }
    }

    displays
}

fn query_power_status() -> Result<SYSTEM_POWER_STATUS, LanxError> {
    unsafe {
        let mut status: SYSTEM_POWER_STATUS = zeroed();
        if GetSystemPowerStatus(&mut status) == 0 {
            return Err(LanxError::Io(std::io::Error::last_os_error()));
        }
        Ok(status)
    }
}

fn query_battery_percent() -> Option<u8> {
    let percent = query_power_status().ok()?.BatteryLifePercent;
    (percent <= 100).then_some(percent)
}

fn query_os_version() -> String {
    let os_arch = std::env::consts::ARCH;
    format!("Windows ({os_arch})")
}

fn capture_screenshot_blocking(
    display_index: u32,
    max_width: u32,
) -> Result<ScreenshotData, LanxError> {
    ensure_dpi_awareness();
    let displays = enumerate_displays();
    let disp = displays
        .iter()
        .find(|d| d.index == display_index)
        .or_else(|| displays.first())
        .cloned()
        .ok_or_else(|| LanxError::Other("no displays detected".to_string()))?;

    let w = disp.width.max(1);
    let h = disp.height.max(1);

    let mut rgba = vec![0u8; (w * h * 4) as usize];

    unsafe {
        let hdc_screen = GetDC(std::ptr::null_mut());
        if hdc_screen.is_null() {
            return Err(LanxError::Other("Win32 GetDC(NULL) failed".to_string()));
        }

        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_null() {
            ReleaseDC(std::ptr::null_mut(), hdc_screen);
            return Err(LanxError::Other("Win32 CreateCompatibleDC failed".to_string()));
        }

        let hbmp = CreateCompatibleBitmap(hdc_screen, w as i32, h as i32);
        if hbmp.is_null() {
            DeleteDC(hdc_mem);
            ReleaseDC(std::ptr::null_mut(), hdc_screen);
            return Err(LanxError::Other(
                "Win32 CreateCompatibleBitmap failed".to_string(),
            ));
        }

        let prev_obj = SelectObject(hdc_mem, hbmp);
        let blt_ok = BitBlt(
            hdc_mem,
            0,
            0,
            w as i32,
            h as i32,
            hdc_screen,
            disp.x,
            disp.y,
            SRCCOPY | CAPTUREBLT,
        );

        let mut bmi: BITMAPINFO = zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w as i32,
            biHeight: -(h as i32), // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let scanlines = if blt_ok != 0 {
            GetDIBits(
                hdc_mem,
                hbmp,
                0,
                h,
                rgba.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        SelectObject(hdc_mem, prev_obj);
        DeleteObject(hbmp);
        DeleteDC(hdc_mem);
        ReleaseDC(std::ptr::null_mut(), hdc_screen);

        if blt_ok == 0 || scanlines == 0 {
            return Err(LanxError::Other(
                "Win32 GDI BitBlt/GetDIBits capture failed (headless or locked desktop)".to_string(),
            ));
        }
    }

    // Convert BGRA -> RGBA with opaque alpha.
    for px in rgba.chunks_exact_mut(4) {
        px.swap(0, 2);
        px[3] = 255;
    }

    let (final_rgba, img_w, img_h) = downscale_rgba(&rgba, w, h, max_width);
    let png_bytes = encode_rgba_png(&final_rgba, img_w, img_h)?;

    Ok(ScreenshotData {
        device: NodeId::default(),
        native_width: w,
        native_height: h,
        logical_width: disp.logical_width,
        logical_height: disp.logical_height,
        scale_factor: disp.scale_factor,
        image_width: img_w,
        image_height: img_h,
        png_bytes,
    })
}

fn send_inputs(inputs: &[INPUT]) -> Result<(), LanxError> {
    if inputs.is_empty() {
        return Ok(());
    }
    let sent = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32) };
    if sent == 0 {
        return Err(LanxError::Other("Win32 SendInput failed".to_string()));
    }
    Ok(())
}

fn mouse_input(dx: i32, dy: i32, mouse_data: u32, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key_scancode_input(scan: u16, extended: bool, key_up: bool) -> INPUT {
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: 0,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key_unicode_input(code_unit: u16, key_up: bool) -> INPUT {
    let mut flags = KEYEVENTF_UNICODE;
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: 0,
                wScan: code_unit,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn mouse_button_flags(button: MouseButtonKind, down: bool) -> (u32, u32) {
    match (button, down) {
        (MouseButtonKind::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (MouseButtonKind::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
        (MouseButtonKind::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (MouseButtonKind::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (MouseButtonKind::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (MouseButtonKind::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        (MouseButtonKind::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1 as u32),
        (MouseButtonKind::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1 as u32),
        (MouseButtonKind::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2 as u32),
        (MouseButtonKind::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2 as u32),
    }
}

fn virtual_screen_normalized(x: i32, y: i32, already_normalized: bool) -> (i32, i32) {
    if already_normalized {
        return (x.clamp(0, 65535), y.clamp(0, 65535));
    }
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        let nx = (((x - vx) as f64 / (vw - 1).max(1) as f64) * 65535.0)
            .round()
            .clamp(0.0, 65535.0) as i32;
        let ny = (((y - vy) as f64 / (vh - 1).max(1) as f64) * 65535.0)
            .round()
            .clamp(0.0, 65535.0) as i32;
        (nx, ny)
    }
}

fn inject_step_blocking(step: &InputInjectStep) -> Result<(), LanxError> {
    match step.op {
        InputInjectOp::MoveRel => {
            let inp = mouse_input(step.dx.unwrap_or(0), step.dy.unwrap_or(0), 0, MOUSEEVENTF_MOVE);
            send_inputs(&[inp])
        }
        InputInjectOp::MoveAbs => {
            let (nx, ny) =
                virtual_screen_normalized(step.x.unwrap_or(0), step.y.unwrap_or(0), step.normalized);
            let inp = mouse_input(
                nx,
                ny,
                0,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            );
            send_inputs(&[inp])
        }
        InputInjectOp::Click => {
            let mut batch = Vec::new();
            if let (Some(x), Some(y)) = (step.x, step.y) {
                let (nx, ny) = virtual_screen_normalized(x, y, step.normalized);
                batch.push(mouse_input(
                    nx,
                    ny,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                ));
            }
            let (df, dd) = mouse_button_flags(step.button, true);
            let (uf, ud) = mouse_button_flags(step.button, false);
            batch.push(mouse_input(0, 0, dd, df));
            batch.push(mouse_input(0, 0, ud, uf));
            send_inputs(&batch)
        }
        InputInjectOp::Button => {
            let down = step.down.unwrap_or(true);
            let (flags, data) = mouse_button_flags(step.button, down);
            send_inputs(&[mouse_input(0, 0, data, flags)])
        }
        InputInjectOp::Scroll => {
            let mut batch = Vec::new();
            let dy = step.dy.unwrap_or(0);
            let dx = step.dx.unwrap_or(0);
            if dy != 0 {
                batch.push(mouse_input(0, 0, (dy * WHEEL_DELTA) as u32, MOUSEEVENTF_WHEEL));
            }
            if dx != 0 {
                batch.push(mouse_input(0, 0, (dx * WHEEL_DELTA) as u32, MOUSEEVENTF_HWHEEL));
            }
            send_inputs(&batch)
        }
        InputInjectOp::KeyChord | InputInjectOp::KeyTap => {
            let chord_str = step
                .chord
                .as_deref()
                .ok_or_else(|| LanxError::invalid_request("key step requires 'chord'"))?;
            let chord = hid::parse_chord(chord_str)?;
            let mut batch = Vec::new();

            let mod_keys = modifier_hid_list(chord.modifiers);
            for &m in &mod_keys {
                if let Some((scan, ext)) = hid_keyboard_to_win_scancode(m) {
                    batch.push(key_scancode_input(scan, ext, false));
                }
            }
            if let Some(down_inp) = hid_key_to_win_input(chord.hid_page, chord.hid_usage, false) {
                batch.push(down_inp);
            }
            if let Some(up_inp) = hid_key_to_win_input(chord.hid_page, chord.hid_usage, true) {
                batch.push(up_inp);
            }
            for &m in mod_keys.iter().rev() {
                if let Some((scan, ext)) = hid_keyboard_to_win_scancode(m) {
                    batch.push(key_scancode_input(scan, ext, true));
                }
            }
            send_inputs(&batch)
        }
        InputInjectOp::Text => {
            let text = step.text.as_deref().unwrap_or("");
            let mut batch = Vec::with_capacity(text.len() * 2);
            for unit in text.encode_utf16() {
                batch.push(key_unicode_input(unit, false));
                batch.push(key_unicode_input(unit, true));
            }
            send_inputs(&batch)
        }
        InputInjectOp::WaitMs => Ok(()),
    }
}

fn key_vk_input(vk: u16, key_up: bool) -> INPUT {
    let mut flags = KEYEVENTF_EXTENDEDKEY;
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn hid_key_to_win_input(hid_page: u16, hid_usage: u16, key_up: bool) -> Option<INPUT> {
    match hid_page {
        HID_PAGE_KEYBOARD => hid_keyboard_to_win_scancode(hid_usage)
            .map(|(scan, ext)| key_scancode_input(scan, ext, key_up)),
        HID_PAGE_CONSUMER => hid_consumer_to_vk(hid_usage)
            .map(|vk| key_vk_input(vk, key_up))
            .or_else(|| {
                hid_consumer_to_win_scancode(hid_usage)
                    .map(|(scan, ext)| key_scancode_input(scan, ext, key_up))
            }),
        _ => None,
    }
}

fn compute_enter_screen_pos(
    displays: &[DisplayInfo],
    edge: ScreenEdge,
    pos_norm: u16,
    display_idx: u8,
) -> (i32, i32) {
    let fallback_w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1) as u32;
    let fallback_h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(1) as u32;
    let (x0, y0, w, h) = displays
        .iter()
        .find(|d| d.index == u32::from(display_idx))
        .or_else(|| displays.iter().find(|d| d.is_primary))
        .or_else(|| displays.first())
        .map(|d| (d.x, d.y, d.width.max(1) as i32, d.height.max(1) as i32))
        .unwrap_or((0, 0, fallback_w as i32, fallback_h as i32));

    let frac = (f64::from(pos_norm) / 65535.0).clamp(0.0, 1.0);
    let along_y = y0 + (((h - 1).max(0) as f64) * frac).round() as i32;
    let along_x = x0 + (((w - 1).max(0) as f64) * frac).round() as i32;
    let inset_x = 2.min((w - 1).max(0));
    let inset_y = 2.min((h - 1).max(0));

    match edge {
        ScreenEdge::Left => (x0 + inset_x, along_y),
        ScreenEdge::Right => (x0 + (w - 1 - inset_x).max(0), along_y),
        ScreenEdge::Top => (along_x, y0 + inset_y),
        ScreenEdge::Bottom => (along_x, y0 + (h - 1 - inset_y).max(0)),
        ScreenEdge::Hotkey => (x0 + w / 2, y0 + h / 2),
    }
}

fn build_release_all_inputs(state: &mut InjectedInputState) -> Vec<INPUT> {
    let mut batch = Vec::new();

    // Release all tracked held mouse buttons.
    for btn_wire in state.held_buttons.drain() {
        let btn = MouseButtonKind::from_wire_u8(btn_wire);
        let (flags, data) = mouse_button_flags(btn, false);
        batch.push(mouse_input(0, 0, data, flags));
    }

    // Release all tracked held keys (tracking which modifiers are already covered).
    let mut released_keys: HashSet<(u16, u16)> = HashSet::new();
    for (page, usage) in state.held_keys.drain() {
        if let Some(inp) = hid_key_to_win_input(page, usage, true) {
            batch.push(inp);
            released_keys.insert((page, usage));
        }
    }

    // Always emit key-up for all 8 standard modifiers to prevent stuck modifiers.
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
        if released_keys.insert((HID_PAGE_KEYBOARD, m)) {
            if let Some((scan, ext)) = hid_keyboard_to_win_scancode(m) {
                batch.push(key_scancode_input(scan, ext, true));
            }
        }
    }

    batch
}

fn inject_kvm_op_blocking(
    op: &KvmOp,
    injected_state: &Mutex<InjectedInputState>,
) -> Result<(i32, i32), LanxError> {
    ensure_dpi_awareness();
    match op {
        KvmOp::MouseMoveRel { dx, dy, .. } => {
            send_inputs(&[mouse_input(
                i32::from(*dx),
                i32::from(*dy),
                0,
                MOUSEEVENTF_MOVE,
            )])?;
        }
        KvmOp::MouseMoveAbs { norm_x, norm_y, .. } => {
            send_inputs(&[mouse_input(
                i32::from(*norm_x),
                i32::from(*norm_y),
                0,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            )])?;
        }
        KvmOp::MouseButton { button, down, .. } => {
            let kind = MouseButtonKind::from_wire_u8(*button);
            let wire_id = kind.to_wire_u8();
            if let Ok(mut st) = injected_state.lock() {
                if *down {
                    st.held_buttons.insert(wire_id);
                } else {
                    st.held_buttons.remove(&wire_id);
                }
            }
            let (flags, data) = mouse_button_flags(kind, *down);
            send_inputs(&[mouse_input(0, 0, data, flags)])?;
        }
        KvmOp::MouseScroll { dx_q4, dy_q4, .. } => {
            let mut batch = Vec::new();
            let mut dy = (i32::from(*dy_q4) * WHEEL_DELTA) / 16;
            if *dy_q4 != 0 && dy == 0 {
                dy = i32::from(*dy_q4).signum() * (WHEEL_DELTA / 16).max(1);
            }
            let mut dx = (i32::from(*dx_q4) * WHEEL_DELTA) / 16;
            if *dx_q4 != 0 && dx == 0 {
                dx = i32::from(*dx_q4).signum() * (WHEEL_DELTA / 16).max(1);
            }
            if dy != 0 {
                batch.push(mouse_input(0, 0, dy as u32, MOUSEEVENTF_WHEEL));
            }
            if dx != 0 {
                batch.push(mouse_input(0, 0, dx as u32, MOUSEEVENTF_HWHEEL));
            }
            send_inputs(&batch)?;
        }
        KvmOp::KeyEvent {
            hid_page,
            hid_usage,
            down,
            ..
        } => {
            if let Ok(mut st) = injected_state.lock() {
                if *down {
                    st.held_keys.insert((*hid_page, *hid_usage));
                } else {
                    st.held_keys.remove(&(*hid_page, *hid_usage));
                }
            }
            if let Some(inp) = hid_key_to_win_input(*hid_page, *hid_usage, !*down) {
                send_inputs(&[inp])?;
            }
        }
        KvmOp::EnterScreen {
            edge,
            pos_norm,
            display_idx,
            ..
        } => {
            let displays = enumerate_displays();
            let (tx, ty) = compute_enter_screen_pos(&displays, *edge, *pos_norm, *display_idx);
            unsafe {
                let _ = ClipCursor(std::ptr::null());
                if SetCursorPos(tx, ty) == 0 {
                    return Err(LanxError::Io(std::io::Error::last_os_error()));
                }
            }
        }
        KvmOp::ResetAllInputs { .. } | KvmOp::LeaveScreen { .. } => {
            let batch = if let Ok(mut st) = injected_state.lock() {
                build_release_all_inputs(&mut st)
            } else {
                build_release_all_inputs(&mut InjectedInputState::default())
            };
            let _ = send_inputs(&batch);
        }
        _ => {}
    }

    let mut pt = POINT { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut pt) } == 0 {
        return Err(LanxError::Io(std::io::Error::last_os_error()));
    }
    Ok((pt.x, pt.y))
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

// ============================================================================
// Bidirectional Win32 ScanCode (u16 + extended) <-> USB HID 0x07 / 0x0C Tables
// ============================================================================

/// Extra USB HID Page `0x07` keypad & ISO usages beyond the core constants in `lanx_proto::hid::key`.
mod key_ext {
    pub const NUM_LOCK: u16 = 0x53;
    pub const KP_DIVIDE: u16 = 0x54;
    pub const KP_MULTIPLY: u16 = 0x55;
    pub const KP_SUBTRACT: u16 = 0x56;
    pub const KP_ADD: u16 = 0x57;
    pub const KP_ENTER: u16 = 0x58;
    pub const KP_1: u16 = 0x59;
    pub const KP_2: u16 = 0x5A;
    pub const KP_3: u16 = 0x5B;
    pub const KP_4: u16 = 0x5C;
    pub const KP_5: u16 = 0x5D;
    pub const KP_6: u16 = 0x5E;
    pub const KP_7: u16 = 0x5F;
    pub const KP_8: u16 = 0x60;
    pub const KP_9: u16 = 0x61;
    pub const KP_0: u16 = 0x62;
    pub const KP_DECIMAL: u16 = 0x63;
    pub const NON_US_BACKSLASH: u16 = 0x64;
    pub const APPLICATION: u16 = 0x65;
}

/// Maps USB HID Usage Page `0x07` keycode to Windows Set-1 `(scancode, is_extended)`.
fn hid_keyboard_to_win_scancode(usage: u16) -> Option<(u16, bool)> {
    let pair = match usage {
        key::A => (0x1E, false),
        key::B => (0x30, false),
        key::C => (0x2E, false),
        key::D => (0x20, false),
        key::E => (0x12, false),
        key::F => (0x21, false),
        key::G => (0x22, false),
        key::H => (0x23, false),
        key::I => (0x17, false),
        key::J => (0x24, false),
        key::K => (0x25, false),
        key::L => (0x26, false),
        key::M => (0x32, false),
        key::N => (0x31, false),
        key::O => (0x18, false),
        key::P => (0x19, false),
        key::Q => (0x10, false),
        key::R => (0x13, false),
        key::S => (0x1F, false),
        key::T => (0x14, false),
        key::U => (0x16, false),
        key::V => (0x2F, false),
        key::W => (0x11, false),
        key::X => (0x2D, false),
        key::Y => (0x15, false),
        key::Z => (0x2C, false),
        key::NUM_1 => (0x02, false),
        key::NUM_2 => (0x03, false),
        key::NUM_3 => (0x04, false),
        key::NUM_4 => (0x05, false),
        key::NUM_5 => (0x06, false),
        key::NUM_6 => (0x07, false),
        key::NUM_7 => (0x08, false),
        key::NUM_8 => (0x09, false),
        key::NUM_9 => (0x0A, false),
        key::NUM_0 => (0x0B, false),
        key::ENTER => (0x1C, false),
        key::ESCAPE => (0x01, false),
        key::BACKSPACE => (0x0E, false),
        key::TAB => (0x0F, false),
        key::SPACE => (0x39, false),
        key::MINUS => (0x0C, false),
        key::EQUAL => (0x0D, false),
        key::LEFT_BRACKET => (0x1A, false),
        key::RIGHT_BRACKET => (0x1B, false),
        key::BACKSLASH => (0x2B, false),
        key::SEMICOLON => (0x27, false),
        key::APOSTROPHE => (0x28, false),
        key::GRAVE => (0x29, false),
        key::COMMA => (0x33, false),
        key::PERIOD => (0x34, false),
        key::SLASH => (0x35, false),
        key::CAPS_LOCK => (0x3A, false),
        key::F1 => (0x3B, false),
        key::F2 => (0x3C, false),
        key::F3 => (0x3D, false),
        key::F4 => (0x3E, false),
        key::F5 => (0x3F, false),
        key::F6 => (0x40, false),
        key::F7 => (0x41, false),
        key::F8 => (0x42, false),
        key::F9 => (0x43, false),
        key::F10 => (0x44, false),
        key::F11 => (0x57, false),
        key::F12 => (0x58, false),
        key::PRINT_SCREEN => (0x37, true),
        key::SCROLL_LOCK => (0x46, false),
        key::PAUSE => (0x45, false),
        key::INSERT => (0x52, true),
        key::HOME => (0x47, true),
        key::PAGE_UP => (0x49, true),
        key::DELETE => (0x53, true),
        key::END => (0x4F, true),
        key::PAGE_DOWN => (0x51, true),
        key::RIGHT => (0x4D, true),
        key::LEFT => (0x4B, true),
        key::DOWN => (0x50, true),
        key::UP => (0x48, true),
        key_ext::NUM_LOCK => (0x45, true),
        key_ext::KP_DIVIDE => (0x35, true),
        key_ext::KP_MULTIPLY => (0x37, false),
        key_ext::KP_SUBTRACT => (0x4A, false),
        key_ext::KP_ADD => (0x4E, false),
        key_ext::KP_ENTER => (0x1C, true),
        key_ext::KP_1 => (0x4F, false),
        key_ext::KP_2 => (0x50, false),
        key_ext::KP_3 => (0x51, false),
        key_ext::KP_4 => (0x4B, false),
        key_ext::KP_5 => (0x4C, false),
        key_ext::KP_6 => (0x4D, false),
        key_ext::KP_7 => (0x47, false),
        key_ext::KP_8 => (0x48, false),
        key_ext::KP_9 => (0x49, false),
        key_ext::KP_0 => (0x52, false),
        key_ext::KP_DECIMAL => (0x53, false),
        key_ext::NON_US_BACKSLASH => (0x56, false),
        key_ext::APPLICATION => (0x5D, true),
        key::LEFT_CTRL => (0x1D, false),
        key::LEFT_SHIFT => (0x2A, false),
        key::LEFT_ALT => (0x38, false),
        key::LEFT_META => (0x5B, true),
        key::RIGHT_CTRL => (0x1D, true),
        key::RIGHT_SHIFT => (0x36, false),
        key::RIGHT_ALT => (0x38, true),
        key::RIGHT_META => (0x5C, true),
        _ => return None,
    };
    Some(pair)
}

/// Maps USB HID Usage Page `0x0C` Consumer Control usage to Windows Set-1 `(scancode, is_extended)`.
fn hid_consumer_to_win_scancode(usage: u16) -> Option<(u16, bool)> {
    let scan = match usage {
        consumer::NEXT_TRACK => 0x19,
        consumer::PREV_TRACK => 0x10,
        consumer::STOP => 0x24,
        consumer::PLAY_PAUSE => 0x22,
        consumer::MUTE => 0x20,
        consumer::VOLUME_UP => 0x30,
        consumer::VOLUME_DOWN => 0x2E,
        consumer::AC_SEARCH => 0x65,
        consumer::AC_HOME => 0x32,
        consumer::AC_BACK => 0x6A,
        consumer::AC_FORWARD => 0x69,
        _ => return None,
    };
    Some((scan, true))
}

/// Maps USB HID Usage Page `0x0C` Consumer Control usage to Win32 Virtual-Key code for `SendInput`.
fn hid_consumer_to_vk(usage: u16) -> Option<u16> {
    let vk = match usage {
        consumer::NEXT_TRACK => VK_MEDIA_NEXT_TRACK,
        consumer::PREV_TRACK => VK_MEDIA_PREV_TRACK,
        consumer::STOP => VK_MEDIA_STOP,
        consumer::PLAY_PAUSE => VK_MEDIA_PLAY_PAUSE,
        consumer::MUTE => VK_VOLUME_MUTE,
        consumer::VOLUME_UP => VK_VOLUME_UP,
        consumer::VOLUME_DOWN => VK_VOLUME_DOWN,
        consumer::AC_SEARCH => VK_BROWSER_SEARCH,
        consumer::AC_HOME => VK_BROWSER_HOME,
        consumer::AC_BACK => VK_BROWSER_BACK,
        consumer::AC_FORWARD => VK_BROWSER_FORWARD,
        _ => return None,
    };
    Some(vk)
}

/// Maps `(hid_page, hid_usage)` (`0x07` or `0x0C`) to Windows Set-1 `(scancode, is_extended)`.
#[cfg_attr(not(test), allow(dead_code))]
fn hid_to_win_scancode(hid_page: u16, hid_usage: u16) -> Option<(u16, bool)> {
    match hid_page {
        HID_PAGE_KEYBOARD => hid_keyboard_to_win_scancode(hid_usage),
        HID_PAGE_CONSUMER => hid_consumer_to_win_scancode(hid_usage),
        _ => None,
    }
}

/// Maps Windows Set-1 `(scancode, extended)` to USB HID `(usage_page, usage_id)` (`0x07` or `0x0C`).
fn win_scancode_to_hid(scan: u16, extended: bool) -> Option<(u16, u16)> {
    if !extended {
        let usage = match scan {
            0x01 => key::ESCAPE,
            0x02 => key::NUM_1,
            0x03 => key::NUM_2,
            0x04 => key::NUM_3,
            0x05 => key::NUM_4,
            0x06 => key::NUM_5,
            0x07 => key::NUM_6,
            0x08 => key::NUM_7,
            0x09 => key::NUM_8,
            0x0A => key::NUM_9,
            0x0B => key::NUM_0,
            0x0C => key::MINUS,
            0x0D => key::EQUAL,
            0x0E => key::BACKSPACE,
            0x0F => key::TAB,
            0x10 => key::Q,
            0x11 => key::W,
            0x12 => key::E,
            0x13 => key::R,
            0x14 => key::T,
            0x15 => key::Y,
            0x16 => key::U,
            0x17 => key::I,
            0x18 => key::O,
            0x19 => key::P,
            0x1A => key::LEFT_BRACKET,
            0x1B => key::RIGHT_BRACKET,
            0x1C => key::ENTER,
            0x1D => key::LEFT_CTRL,
            0x1E => key::A,
            0x1F => key::S,
            0x20 => key::D,
            0x21 => key::F,
            0x22 => key::G,
            0x23 => key::H,
            0x24 => key::J,
            0x25 => key::K,
            0x26 => key::L,
            0x27 => key::SEMICOLON,
            0x28 => key::APOSTROPHE,
            0x29 => key::GRAVE,
            0x2A => key::LEFT_SHIFT,
            0x2B => key::BACKSLASH,
            0x2C => key::Z,
            0x2D => key::X,
            0x2E => key::C,
            0x2F => key::V,
            0x30 => key::B,
            0x31 => key::N,
            0x32 => key::M,
            0x33 => key::COMMA,
            0x34 => key::PERIOD,
            0x35 => key::SLASH,
            0x36 => key::RIGHT_SHIFT,
            0x37 => key_ext::KP_MULTIPLY,
            0x38 => key::LEFT_ALT,
            0x39 => key::SPACE,
            0x3A => key::CAPS_LOCK,
            0x3B => key::F1,
            0x3C => key::F2,
            0x3D => key::F3,
            0x3E => key::F4,
            0x3F => key::F5,
            0x40 => key::F6,
            0x41 => key::F7,
            0x42 => key::F8,
            0x43 => key::F9,
            0x44 => key::F10,
            0x45 => key::PAUSE,
            0x46 => key::SCROLL_LOCK,
            0x47 => key_ext::KP_7,
            0x48 => key_ext::KP_8,
            0x49 => key_ext::KP_9,
            0x4A => key_ext::KP_SUBTRACT,
            0x4B => key_ext::KP_4,
            0x4C => key_ext::KP_5,
            0x4D => key_ext::KP_6,
            0x4E => key_ext::KP_ADD,
            0x4F => key_ext::KP_1,
            0x50 => key_ext::KP_2,
            0x51 => key_ext::KP_3,
            0x52 => key_ext::KP_0,
            0x53 => key_ext::KP_DECIMAL,
            0x56 => key_ext::NON_US_BACKSLASH,
            0x57 => key::F11,
            0x58 => key::F12,
            _ => return None,
        };
        return Some((HID_PAGE_KEYBOARD, usage));
    }

    // Extended (E0-prefixed) scancodes cover both Keyboard Page 0x07 and Consumer Page 0x0C.
    match scan {
        0x1C => Some((HID_PAGE_KEYBOARD, key_ext::KP_ENTER)),
        0x1D => Some((HID_PAGE_KEYBOARD, key::RIGHT_CTRL)),
        0x35 => Some((HID_PAGE_KEYBOARD, key_ext::KP_DIVIDE)),
        // Some Windows drivers report Right Shift with the extended flag set.
        0x36 => Some((HID_PAGE_KEYBOARD, key::RIGHT_SHIFT)),
        0x37 => Some((HID_PAGE_KEYBOARD, key::PRINT_SCREEN)),
        0x38 => Some((HID_PAGE_KEYBOARD, key::RIGHT_ALT)),
        0x45 => Some((HID_PAGE_KEYBOARD, key_ext::NUM_LOCK)),
        0x47 => Some((HID_PAGE_KEYBOARD, key::HOME)),
        0x48 => Some((HID_PAGE_KEYBOARD, key::UP)),
        0x49 => Some((HID_PAGE_KEYBOARD, key::PAGE_UP)),
        0x4B => Some((HID_PAGE_KEYBOARD, key::LEFT)),
        0x4D => Some((HID_PAGE_KEYBOARD, key::RIGHT)),
        0x4F => Some((HID_PAGE_KEYBOARD, key::END)),
        0x50 => Some((HID_PAGE_KEYBOARD, key::DOWN)),
        0x51 => Some((HID_PAGE_KEYBOARD, key::PAGE_DOWN)),
        0x52 => Some((HID_PAGE_KEYBOARD, key::INSERT)),
        0x53 => Some((HID_PAGE_KEYBOARD, key::DELETE)),
        0x5B => Some((HID_PAGE_KEYBOARD, key::LEFT_META)),
        0x5C => Some((HID_PAGE_KEYBOARD, key::RIGHT_META)),
        0x5D => Some((HID_PAGE_KEYBOARD, key_ext::APPLICATION)),
        // USB HID Consumer Control (Usage Page 0x0C) E0 scan codes:
        0x10 => Some((HID_PAGE_CONSUMER, consumer::PREV_TRACK)),
        0x19 => Some((HID_PAGE_CONSUMER, consumer::NEXT_TRACK)),
        0x20 => Some((HID_PAGE_CONSUMER, consumer::MUTE)),
        0x22 => Some((HID_PAGE_CONSUMER, consumer::PLAY_PAUSE)),
        0x24 => Some((HID_PAGE_CONSUMER, consumer::STOP)),
        0x2E => Some((HID_PAGE_CONSUMER, consumer::VOLUME_DOWN)),
        0x30 => Some((HID_PAGE_CONSUMER, consumer::VOLUME_UP)),
        0x32 => Some((HID_PAGE_CONSUMER, consumer::AC_HOME)),
        0x65 => Some((HID_PAGE_CONSUMER, consumer::AC_SEARCH)),
        0x69 => Some((HID_PAGE_CONSUMER, consumer::AC_FORWARD)),
        0x6A => Some((HID_PAGE_CONSUMER, consumer::AC_BACK)),
        _ => None,
    }
}

/// Fallback Win32 Virtual-Key -> USB HID mapping for modifiers, Escape, and media keys
/// when a keyboard driver reports `scanCode == 0`.
fn win_vk_fallback_to_hid(vk: u16) -> Option<(u16, u16)> {
    match vk {
        VK_ESCAPE => Some((HID_PAGE_KEYBOARD, key::ESCAPE)),
        VK_LCONTROL | VK_CONTROL => Some((HID_PAGE_KEYBOARD, key::LEFT_CTRL)),
        VK_RCONTROL => Some((HID_PAGE_KEYBOARD, key::RIGHT_CTRL)),
        VK_LSHIFT | VK_SHIFT => Some((HID_PAGE_KEYBOARD, key::LEFT_SHIFT)),
        VK_RSHIFT => Some((HID_PAGE_KEYBOARD, key::RIGHT_SHIFT)),
        VK_LMENU | VK_MENU => Some((HID_PAGE_KEYBOARD, key::LEFT_ALT)),
        VK_RMENU => Some((HID_PAGE_KEYBOARD, key::RIGHT_ALT)),
        VK_LWIN => Some((HID_PAGE_KEYBOARD, key::LEFT_META)),
        VK_RWIN => Some((HID_PAGE_KEYBOARD, key::RIGHT_META)),
        VK_VOLUME_MUTE => Some((HID_PAGE_CONSUMER, consumer::MUTE)),
        VK_VOLUME_DOWN => Some((HID_PAGE_CONSUMER, consumer::VOLUME_DOWN)),
        VK_VOLUME_UP => Some((HID_PAGE_CONSUMER, consumer::VOLUME_UP)),
        VK_MEDIA_NEXT_TRACK => Some((HID_PAGE_CONSUMER, consumer::NEXT_TRACK)),
        VK_MEDIA_PREV_TRACK => Some((HID_PAGE_CONSUMER, consumer::PREV_TRACK)),
        VK_MEDIA_STOP => Some((HID_PAGE_CONSUMER, consumer::STOP)),
        VK_MEDIA_PLAY_PAUSE => Some((HID_PAGE_CONSUMER, consumer::PLAY_PAUSE)),
        VK_BROWSER_BACK => Some((HID_PAGE_CONSUMER, consumer::AC_BACK)),
        VK_BROWSER_FORWARD => Some((HID_PAGE_CONSUMER, consumer::AC_FORWARD)),
        VK_BROWSER_SEARCH => Some((HID_PAGE_CONSUMER, consumer::AC_SEARCH)),
        VK_BROWSER_HOME => Some((HID_PAGE_CONSUMER, consumer::AC_HOME)),
        _ => None,
    }
}

// ============================================================================
// Lock-Free In-Hook Modifier Tracker, Panic Chord Evaluator & Scroll Accumulator
// ============================================================================

/// Lock-free physical modifier state maintained inside the low-level keyboard hook.
#[derive(Default)]
struct HookKeyState {
    modifiers: AtomicU16,
}

impl HookKeyState {
    const fn new() -> Self {
        Self {
            modifiers: AtomicU16::new(0),
        }
    }

    #[inline]
    fn update_modifier(&self, usage_page: u16, usage_id: u16, pressed: bool) -> ModifierMask {
        let bit = if usage_page == HID_PAGE_KEYBOARD {
            match usage_id {
                key::LEFT_CTRL => ModifierMask::LCTRL.bits(),
                key::RIGHT_CTRL => ModifierMask::RCTRL.bits(),
                key::LEFT_SHIFT => ModifierMask::LSHIFT.bits(),
                key::RIGHT_SHIFT => ModifierMask::RSHIFT.bits(),
                key::LEFT_ALT => ModifierMask::LALT.bits(),
                key::RIGHT_ALT => ModifierMask::RALT.bits(),
                key::LEFT_META => ModifierMask::LMETA.bits(),
                key::RIGHT_META => ModifierMask::RMETA.bits(),
                _ => 0,
            }
        } else {
            0
        };

        if bit == 0 {
            return ModifierMask::from_bits(self.modifiers.load(Ordering::Acquire));
        }

        let updated = if pressed {
            self.modifiers.fetch_or(bit, Ordering::AcqRel) | bit
        } else {
            self.modifiers.fetch_and(!bit, Ordering::AcqRel) & !bit
        };
        ModifierMask::from_bits(updated)
    }

    #[cfg(test)]
    fn current_modifiers(&self) -> ModifierMask {
        ModifierMask::from_bits(self.modifiers.load(Ordering::Acquire))
    }
}

/// Decision returned by the `<10 µs` lock-free keyboard hook evaluator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyHookDecision {
    /// Hardware panic chord (`Ctrl+Alt+Shift+Escape`) fired while remote:
    /// gate is already restored to `Local`; hook must unlock cursor, emit `PanicTriggered`,
    /// and pass the event to `CallNextHookEx`.
    PanicTriggered,
    /// Gate is `Remote`: emit `CapturedInputEvent::Key` and suppress local delivery (return `1`).
    ForwardAndSuppress {
        usage_page: u16,
        usage_id: u16,
        modifiers: ModifierMask,
    },
    /// Gate is `Remote` and key had no HID mapping: suppress locally so stray keys don't leak.
    SuppressUnmapped,
    /// Gate is `Local`: pass event straight through to `CallNextHookEx`.
    PassThroughLocal,
}

/// Pure lock-free keyboard hook decision logic shared by `low_level_keyboard_proc` and unit tests.
#[inline]
fn evaluate_keyboard_hook(
    gate: &AtomicKvmGate,
    key_state: &HookKeyState,
    hid: Option<(u16, u16)>,
    pressed: bool,
) -> KeyHookDecision {
    let Some((usage_page, usage_id)) = hid else {
        return if gate.is_remote() {
            KeyHookDecision::SuppressUnmapped
        } else {
            KeyHookDecision::PassThroughLocal
        };
    };

    let mods = key_state.update_modifier(usage_page, usage_id, pressed);

    // Hardware panic chord: Ctrl+Alt+Shift+Escape while gate is Remote.
    // Evaluated unconditionally BEFORE any remote suppression!
    let is_panic_chord = pressed
        && usage_page == HID_PAGE_KEYBOARD
        && usage_id == key::ESCAPE
        && mods.has_ctrl()
        && mods.has_alt()
        && mods.has_shift();

    if is_panic_chord && gate.is_remote() {
        let _ = gate.release_local(PanicReason::HardwareChord);
        return KeyHookDecision::PanicTriggered;
    }

    if gate.is_remote() {
        KeyHookDecision::ForwardAndSuppress {
            usage_page,
            usage_id,
            modifiers: mods,
        }
    } else {
        KeyHookDecision::PassThroughLocal
    }
}

/// Lossless accumulator converting Win32 `WHEEL_DELTA` (120) counts into integer scroll notches
/// without dropping high-resolution mouse wheel ticks.
#[derive(Default)]
struct WheelAccumulator {
    rem_x: AtomicI32,
    rem_y: AtomicI32,
}

impl WheelAccumulator {
    const fn new() -> Self {
        Self {
            rem_x: AtomicI32::new(0),
            rem_y: AtomicI32::new(0),
        }
    }

    #[inline]
    fn push_raw(slot: &AtomicI32, raw_delta: i32) -> i32 {
        let total = slot.load(Ordering::Relaxed).saturating_add(raw_delta);
        let notches = total / WHEEL_DELTA;
        let rem = total - (notches * WHEEL_DELTA);
        slot.store(rem, Ordering::Relaxed);
        notches
    }

    #[inline]
    fn push_x(&self, raw_delta: i32) -> i32 {
        Self::push_raw(&self.rem_x, raw_delta)
    }

    #[inline]
    fn push_y(&self, raw_delta: i32) -> i32 {
        Self::push_raw(&self.rem_y, raw_delta)
    }
}

// ============================================================================
// Dedicated High-Priority Win32 Capture Thread (WM_INPUT + WH_MOUSE_LL + WH_KEYBOARD_LL)
// ============================================================================

struct CaptureContext {
    gate: Arc<AtomicKvmGate>,
    event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    key_state: HookKeyState,
    wheel: WheelAccumulator,
    cursor_hider: Arc<CursorHiderState>,
}

thread_local! {
    static CAPTURE_CTX: RefCell<Option<Arc<CaptureContext>>> = const { RefCell::new(None) };
}

/// RAII guard keeping the dedicated high-priority Win32 KVM capture hook thread alive
/// until `stop()` or `Drop`.
pub struct WinKvmCaptureGuard {
    stopped: AtomicBool,
    thread_id: u32,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl WinKvmCaptureGuard {
    fn start(
        gate: Arc<AtomicKvmGate>,
        event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
        cursor_hider: Arc<CursorHiderState>,
    ) -> Result<Self, LanxError> {
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<u32, String>>(1);

        let handle = std::thread::Builder::new()
            .name("lanx-win-kvm-capture".to_string())
            .spawn(move || {
                run_capture_thread(gate, event_tx, cursor_hider, ready_tx);
            })
            .map_err(|e| LanxError::Other(format!("failed to spawn Win32 KVM capture thread: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(thread_id)) => Ok(Self {
                stopped: AtomicBool::new(false),
                thread_id,
                join_handle: Mutex::new(Some(handle)),
            }),
            Ok(Err(msg)) => {
                let _ = handle.join();
                Err(LanxError::Other(msg))
            }
            Err(_) => {
                let _ = handle.join();
                Err(LanxError::Other(
                    "Win32 KVM capture thread exited unexpectedly during startup".to_string(),
                ))
            }
        }
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        unsafe {
            let _ = ClipCursor(std::ptr::null());
            let _ = PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
        }
        if let Ok(mut guard) = self.join_handle.lock() {
            if let Some(handle) = guard.take() {
                if handle.thread().id() != std::thread::current().id() {
                    let _ = handle.join();
                }
            }
        }
    }
}

impl Drop for WinKvmCaptureGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

impl KvmCaptureGuard for WinKvmCaptureGuard {
    fn stop(&self) {
        WinKvmCaptureGuard::stop(self);
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn run_capture_thread(
    gate: Arc<AtomicKvmGate>,
    event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    cursor_hider: Arc<CursorHiderState>,
    ready_tx: std::sync::mpsc::SyncSender<Result<u32, String>>,
) {
    ensure_dpi_awareness();

    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }

    let ctx = Arc::new(CaptureContext {
        gate,
        event_tx,
        key_state: HookKeyState::new(),
        wheel: WheelAccumulator::new(),
        cursor_hider,
    });

    CAPTURE_CTX.with(|slot| {
        *slot.borrow_mut() = Some(Arc::clone(&ctx));
    });

    let class_seq = CAPTURE_CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
    let class_name = to_wide_null(&format!("LanxKvmRawInputWindow_{class_seq}"));
    let hinstance: HMODULE = unsafe { GetModuleHandleW(std::ptr::null()) };

    // Force creation of this thread's message queue before signaling readiness.
    unsafe {
        let mut msg: MSG = zeroed();
        let _ = PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
    }

    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfnWndProc: Some(capture_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };

    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        let err = unsafe { GetLastError() };
        clear_capture_ctx();
        let _ = ready_tx.send(Err(format!(
            "Win32 RegisterClassExW failed (err={err})"
        )));
        return;
    }

    let hwnd: HWND = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
        }
        clear_capture_ctx();
        let _ = ready_tx.send(Err(format!(
            "Win32 CreateWindowExW(HWND_MESSAGE) failed (err={err})"
        )));
        return;
    }

    let rid = RAWINPUTDEVICE {
        usUsagePage: HID_USAGE_PAGE_GENERIC,
        usUsage: HID_USAGE_GENERIC_MOUSE,
        dwFlags: RIDEV_INPUTSINK,
        hwndTarget: hwnd,
    };
    let raw_ok = unsafe {
        RegisterRawInputDevices(&rid, 1, size_of::<RAWINPUTDEVICE>() as u32)
    };
    if raw_ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = DestroyWindow(hwnd);
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
        }
        clear_capture_ctx();
        let _ = ready_tx.send(Err(format!(
            "Win32 RegisterRawInputDevices(mouse) failed (err={err})"
        )));
        return;
    }

    let mouse_hook: HHOOK = unsafe {
        SetWindowsHookExW(WH_MOUSE_LL, Some(low_level_mouse_proc), std::ptr::null_mut(), 0)
    };
    if mouse_hook.is_null() {
        let err = unsafe { GetLastError() };
        cleanup_raw_input_window(hwnd, &class_name, hinstance);
        clear_capture_ctx();
        let _ = ready_tx.send(Err(format!(
            "Win32 SetWindowsHookExW(WH_MOUSE_LL) failed (err={err})"
        )));
        return;
    }

    let keyboard_hook: HHOOK = unsafe {
        SetWindowsHookExW(
            WH_KEYBOARD_LL,
            Some(low_level_keyboard_proc),
            std::ptr::null_mut(),
            0,
        )
    };
    if keyboard_hook.is_null() {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = UnhookWindowsHookEx(mouse_hook);
        }
        cleanup_raw_input_window(hwnd, &class_name, hinstance);
        clear_capture_ctx();
        let _ = ready_tx.send(Err(format!(
            "Win32 SetWindowsHookExW(WH_KEYBOARD_LL) failed (err={err})"
        )));
        return;
    }

    let hider_class_name = to_wide_null(&format!("LanxKvmCursorHider_{class_seq}"));
    let hider_class = WNDCLASSEXW {
        lpfnWndProc: Some(hider_wnd_proc),
        hbrBackground: unsafe { GetStockObject(BLACK_BRUSH) },
        lpszClassName: hider_class_name.as_ptr(),
        ..wc
    };
    let hider_hwnd = match unsafe { create_cursor_hider(&hider_class) } {
        Ok(hider) => hider,
        Err(error) => {
            unsafe {
                let _ = UnhookWindowsHookEx(keyboard_hook);
                let _ = UnhookWindowsHookEx(mouse_hook);
            }
            cleanup_raw_input_window(hwnd, &class_name, hinstance);
            clear_capture_ctx();
            let _ = ready_tx.send(Err(error));
            return;
        }
    };

    ctx.cursor_hider
        .hider_hwnd
        .store(hider_hwnd as isize, Ordering::Release);
    ctx.cursor_hider
        .msg_hwnd
        .store(hwnd as isize, Ordering::Release);
    let thread_id = unsafe { GetCurrentThreadId() };
    unsafe {
        if ready_tx.send(Ok(thread_id)).is_ok() {
            let mut msg: MSG = zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        ctx.cursor_hider.msg_hwnd.store(0, Ordering::Release);
        ctx.cursor_hider.hider_hwnd.store(0, Ordering::Release);
        let _ = UnhookWindowsHookEx(keyboard_hook);
        let _ = UnhookWindowsHookEx(mouse_hook);
        release_cursor_hider(hider_hwnd);
        let _ = DestroyWindow(hider_hwnd);
        let _ = UnregisterClassW(hider_class_name.as_ptr(), hinstance);
        nudge_cursor_hit_test();
    }

    cleanup_raw_input_window(hwnd, &class_name, hinstance);
    clear_capture_ctx();
}

unsafe fn create_cursor_hider(class: &WNDCLASSEXW) -> Result<HWND, String> {
    if RegisterClassExW(class) == 0 {
        return Err(format!(
            "Win32 RegisterClassExW(cursor hider) failed (err={})",
            GetLastError()
        ));
    }
    let hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
        class.lpszClassName,
        std::ptr::null(),
        WS_POPUP,
        0,
        0,
        1,
        1,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        class.hInstance,
        std::ptr::null(),
    );
    let error = if hwnd.is_null() {
        format!(
            "Win32 CreateWindowExW(cursor hider) failed (err={})",
            GetLastError()
        )
    } else if SetLayeredWindowAttributes(hwnd, 0, 1, LWA_ALPHA) == 0 {
        let err = GetLastError();
        let _ = DestroyWindow(hwnd);
        format!("Win32 SetLayeredWindowAttributes(cursor hider) failed (err={err})")
    } else {
        let _ = ShowWindow(hwnd, SW_HIDE);
        return Ok(hwnd);
    };
    let _ = UnregisterClassW(class.lpszClassName, class.hInstance);
    Err(error)
}

unsafe extern "system" fn hider_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SETCURSOR => {
            let _ = SetCursor(std::ptr::null_mut());
            1
        }
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        WM_NCHITTEST => HTCLIENT as LRESULT,
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn release_cursor_hider(hwnd: HWND) {
    let _ = ClipCursor(std::ptr::null());
    if !hwnd.is_null() {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
    ensure_cursor_visible();
}

unsafe fn nudge_cursor_hit_test() {
    let mut pt = POINT { x: 0, y: 0 };
    if GetCursorPos(&mut pt) != 0 {
        let _ = SetCursorPos(pt.x, pt.y);
    }
}

fn clear_capture_ctx() {
    CAPTURE_CTX.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn cleanup_raw_input_window(hwnd: HWND, class_name: &[u16], hinstance: HMODULE) {
    unsafe {
        let rid_remove = RAWINPUTDEVICE {
            usUsagePage: HID_USAGE_PAGE_GENERIC,
            usUsage: HID_USAGE_GENERIC_MOUSE,
            dwFlags: RIDEV_REMOVE,
            hwndTarget: std::ptr::null_mut(),
        };
        let _ = RegisterRawInputDevices(&rid_remove, 1, size_of::<RAWINPUTDEVICE>() as u32);
        let _ = DestroyWindow(hwnd);
        let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
    }
}

unsafe extern "system" fn capture_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_INPUT => handle_wm_input(lparam),
        WM_LANX_SHOW_HIDER | WM_LANX_HIDE_HIDER => CAPTURE_CTX.with(|slot| {
            let borrow = slot.borrow();
            let Some(ctx) = borrow.as_ref() else {
                return;
            };
            let hider = &ctx.cursor_hider;
            let hider_hwnd = hider.hider_hwnd.load(Ordering::Acquire) as HWND;
            if !ctx.gate.is_remote() {
                release_cursor_hider(hider_hwnd);
                nudge_cursor_hit_test();
            } else if msg == WM_LANX_SHOW_HIDER && !hider_hwnd.is_null() {
                let x = hider.anchor_x.load(Ordering::Acquire);
                let y = hider.anchor_y.load(Ordering::Acquire);
                let anchor = RECT {
                    left: x,
                    top: y,
                    right: x + 1,
                    bottom: y + 1,
                };
                let _ = SetWindowPos(
                    hider_hwnd,
                    HWND_TOPMOST,
                    x,
                    y,
                    1,
                    1,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
                let _ = ClipCursor(&anchor);
                let _ = SetCursorPos(x, y);
                // The mouse hook can suppress the movement that would refresh WM_SETCURSOR.
                let _ = SetCursor(std::ptr::null_mut());
                if !ctx.gate.is_remote() {
                    release_cursor_hider(hider_hwnd);
                    nudge_cursor_hit_test();
                }
            }
        }),
        _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
    }
    0
}

unsafe fn handle_wm_input(lparam: LPARAM) {
    let mut raw: RAWINPUT = zeroed();
    let mut size = size_of::<RAWINPUT>() as u32;
    let res = GetRawInputData(
        lparam as HRAWINPUT,
        RID_INPUT,
        (&mut raw as *mut RAWINPUT).cast::<c_void>(),
        &mut size,
        size_of::<RAWINPUTHEADER>() as u32,
    );
    if res == u32::MAX || raw.header.dwType != RIM_TYPEMOUSE {
        return;
    }
    // Synthetic SendInput events carry a NULL raw device handle; ignore them to avoid recursion.
    if raw.header.hDevice.is_null() {
        return;
    }

    CAPTURE_CTX.with(|slot| {
        let borrow = slot.borrow();
        let Some(ctx) = borrow.as_ref() else {
            return;
        };

        let mouse = raw.data.mouse;
        let is_remote = ctx.gate.is_remote();
        let is_abs = (mouse.usFlags & RAW_MOUSE_MOVE_ABSOLUTE) != 0;
        let dx = if is_abs { 0 } else { mouse.lLastX };
        let dy = if is_abs { 0 } else { mouse.lLastY };
        let mono_us = now_mono_us();

        if dx != 0 || dy != 0 || (is_abs && !is_remote) {
            let mut pt = POINT { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseMoveRel {
                dx,
                dy,
                abs_x: pt.x,
                abs_y: pt.y,
                mono_us,
            });
        }

        if !is_remote {
            return;
        }

        let btn_flags = u32::from(mouse.Anonymous.Anonymous.usButtonFlags);
        let btn_data = mouse.Anonymous.Anonymous.usButtonData;

        if (btn_flags & RI_MOUSE_LEFT_BUTTON_DOWN) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Left.to_wire_u8(),
                pressed: true,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_LEFT_BUTTON_UP) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Left.to_wire_u8(),
                pressed: false,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_RIGHT_BUTTON_DOWN) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Right.to_wire_u8(),
                pressed: true,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_RIGHT_BUTTON_UP) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Right.to_wire_u8(),
                pressed: false,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_MIDDLE_BUTTON_DOWN) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Middle.to_wire_u8(),
                pressed: true,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_MIDDLE_BUTTON_UP) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Middle.to_wire_u8(),
                pressed: false,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_BUTTON_4_DOWN) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Back.to_wire_u8(),
                pressed: true,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_BUTTON_4_UP) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Back.to_wire_u8(),
                pressed: false,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_BUTTON_5_DOWN) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Forward.to_wire_u8(),
                pressed: true,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_BUTTON_5_UP) != 0 {
            let _ = ctx.event_tx.send(CapturedInputEvent::MouseButton {
                button: MouseButtonKind::Forward.to_wire_u8(),
                pressed: false,
                mono_us,
            });
        }
        if (btn_flags & RI_MOUSE_WHEEL) != 0 {
            let raw_dy = i32::from(btn_data as i16);
            let dy_notches = ctx.wheel.push_y(raw_dy);
            if dy_notches != 0 {
                let _ = ctx.event_tx.send(CapturedInputEvent::MouseScroll {
                    dx: 0,
                    dy: dy_notches,
                    mono_us,
                });
            }
        }
        if (btn_flags & RI_MOUSE_HWHEEL) != 0 {
            let raw_dx = i32::from(btn_data as i16);
            let dx_notches = ctx.wheel.push_x(raw_dx);
            if dx_notches != 0 {
                let _ = ctx.event_tx.send(CapturedInputEvent::MouseScroll {
                    dx: dx_notches,
                    dy: 0,
                    mono_us,
                });
            }
        }
    });
}

unsafe extern "system" fn low_level_mouse_proc(
    n_code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if n_code < 0 {
        return CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam);
    }

    let msll = &*(lparam as *const MSLLHOOKSTRUCT);
    if (msll.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0 {
        return CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam);
    }

    let suppress = CAPTURE_CTX.with(|slot| {
        let borrow = slot.borrow();
        borrow.as_ref().is_some_and(|ctx| ctx.gate.is_remote())
    });

    if suppress {
        1
    } else {
        CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam)
    }
}

unsafe extern "system" fn low_level_keyboard_proc(
    n_code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if n_code < 0 {
        return CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam);
    }

    let kb = &*(lparam as *const KBDLLHOOKSTRUCT);
    if (kb.flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED)) != 0 {
        return CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam);
    }

    let pressed = (kb.flags & LLKHF_UP) == 0;
    let extended = (kb.flags & LLKHF_EXTENDED) != 0 || (kb.scanCode & 0xFF00) == 0xE000;
    let scan = (kb.scanCode & 0xFF) as u16;
    let hid = if scan != 0 {
        win_scancode_to_hid(scan, extended).or_else(|| win_vk_fallback_to_hid(kb.vkCode as u16))
    } else {
        win_vk_fallback_to_hid(kb.vkCode as u16)
    };

    let suppress = CAPTURE_CTX.with(|slot| {
        let borrow = slot.borrow();
        let Some(ctx) = borrow.as_ref() else {
            return false;
        };

        match evaluate_keyboard_hook(&ctx.gate, &ctx.key_state, hid, pressed) {
            KeyHookDecision::PanicTriggered => {
                // Immediately release cursor clipping and restore cursor visibility in-hook.
                let hider = &ctx.cursor_hider;
                release_cursor_hider(hider.hider_hwnd.load(Ordering::Acquire) as HWND);
                let msg_hwnd = hider.msg_hwnd.load(Ordering::Acquire) as HWND;
                if !msg_hwnd.is_null() {
                    let _ = PostMessageW(msg_hwnd, WM_LANX_HIDE_HIDER, 0, 0);
                }
                let _ = ctx.event_tx.send(CapturedInputEvent::PanicTriggered {
                    reason: PanicReason::HardwareChord,
                    mono_us: now_mono_us(),
                });
                // Never swallow the panic key!
                false
            }
            KeyHookDecision::ForwardAndSuppress {
                usage_page,
                usage_id,
                modifiers,
            } => {
                let _ = ctx.event_tx.send(CapturedInputEvent::Key {
                    usage_page,
                    usage_id,
                    pressed,
                    modifiers,
                    mono_us: now_mono_us(),
                });
                true
            }
            KeyHookDecision::SuppressUnmapped => true,
            KeyHookDecision::PassThroughLocal => false,
        }
    });

    if suppress {
        1
    } else {
        CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanx_proto::KvmGateMode;
    use std::time::Instant;

    #[test]
    fn capture_anchor_stays_on_primary_monitor_edges() {
        for (x, y) in [(0, 540), (1919, 540), (960, 0), (960, 1079)] {
            let rect = compute_capture_anchor(x, y, 0, 0, 1920, 1080);
            assert_eq!(
                (rect.left, rect.top, rect.right, rect.bottom),
                (x, y, x + 1, y + 1)
            );
        }
    }

    #[test]
    fn capture_anchor_preserves_negative_monitor_coordinates() {
        let rect = compute_capture_anchor(-1600, -900, -1600, -900, 3520, 1980);
        assert_eq!(
            (rect.left, rect.top, rect.right, rect.bottom),
            (-1600, -900, -1599, -899)
        );
    }

    #[test]
    fn capture_anchor_clamps_outside_virtual_screen() {
        for (x, y, expected_x, expected_y) in [
            (i32::MIN, i32::MIN, -1600, -900),
            (i32::MAX, i32::MAX, 1919, 1079),
            (i32::MAX, 100, 1919, 100),
            (100, i32::MIN, 100, -900),
        ] {
            let rect = compute_capture_anchor(x, y, -1600, -900, 3520, 1980);
            assert_eq!(
                (rect.left, rect.top, rect.right, rect.bottom),
                (expected_x, expected_y, expected_x + 1, expected_y + 1)
            );
        }
    }

    #[test]
    fn scancode_hid_roundtrip_keyboard_and_consumer() {
        let keyboard_usages = [
            // Alphanumeric
            key::A,
            key::B,
            key::C,
            key::M,
            key::Q,
            key::S,
            key::W,
            key::X,
            key::Y,
            key::Z,
            key::NUM_1,
            key::NUM_5,
            key::NUM_0,
            // Control, punctuation, Escape
            key::ENTER,
            key::ESCAPE,
            key::BACKSPACE,
            key::TAB,
            key::SPACE,
            key::MINUS,
            key::EQUAL,
            key::LEFT_BRACKET,
            key::RIGHT_BRACKET,
            key::BACKSLASH,
            key::SEMICOLON,
            key::APOSTROPHE,
            key::GRAVE,
            key::COMMA,
            key::PERIOD,
            key::SLASH,
            key::CAPS_LOCK,
            // Function keys
            key::F1,
            key::F6,
            key::F10,
            key::F11,
            key::F12,
            // Extended navigation & arrows
            key::PRINT_SCREEN,
            key::SCROLL_LOCK,
            key::PAUSE,
            key::INSERT,
            key::HOME,
            key::PAGE_UP,
            key::DELETE,
            key::END,
            key::PAGE_DOWN,
            key::RIGHT,
            key::LEFT,
            key::DOWN,
            key::UP,
            // Keypad & application
            key_ext::NUM_LOCK,
            key_ext::KP_DIVIDE,
            key_ext::KP_MULTIPLY,
            key_ext::KP_ENTER,
            key_ext::KP_0,
            key_ext::KP_9,
            key_ext::APPLICATION,
            // Left and right modifiers
            key::LEFT_CTRL,
            key::LEFT_SHIFT,
            key::LEFT_ALT,
            key::LEFT_META,
            key::RIGHT_CTRL,
            key::RIGHT_SHIFT,
            key::RIGHT_ALT,
            key::RIGHT_META,
        ];

        for usage in keyboard_usages {
            let (scan, ext) = hid_to_win_scancode(HID_PAGE_KEYBOARD, usage)
                .unwrap_or_else(|| panic!("missing scancode for HID keyboard 0x{usage:02X}"));
            let roundtrip = win_scancode_to_hid(scan, ext).unwrap_or_else(|| {
                panic!("missing reverse HID for scan=0x{scan:02X} ext={ext}")
            });
            assert_eq!(
                roundtrip,
                (HID_PAGE_KEYBOARD, usage),
                "round-trip mismatch for HID keyboard 0x{usage:02X}"
            );
        }

        // Verify extended-flag quirk for Right Shift is accepted in reverse translation.
        assert_eq!(
            win_scancode_to_hid(0x36, true),
            Some((HID_PAGE_KEYBOARD, key::RIGHT_SHIFT))
        );

        // Consumer page (0x0C) round-trip + VK mapping.
        let consumer_usages = [
            consumer::NEXT_TRACK,
            consumer::PREV_TRACK,
            consumer::STOP,
            consumer::PLAY_PAUSE,
            consumer::MUTE,
            consumer::VOLUME_UP,
            consumer::VOLUME_DOWN,
            consumer::AC_SEARCH,
            consumer::AC_HOME,
            consumer::AC_BACK,
            consumer::AC_FORWARD,
        ];
        for usage in consumer_usages {
            let (scan, ext) = hid_to_win_scancode(HID_PAGE_CONSUMER, usage)
                .unwrap_or_else(|| panic!("missing scancode for HID consumer 0x{usage:04X}"));
            assert!(ext, "consumer scancodes must be E0-extended");
            assert_eq!(
                win_scancode_to_hid(scan, ext),
                Some((HID_PAGE_CONSUMER, usage)),
                "round-trip mismatch for HID consumer 0x{usage:04X}"
            );
            assert!(
                hid_consumer_to_vk(usage).is_some(),
                "missing Win32 VK for consumer 0x{usage:04X}"
            );
        }
    }

    #[test]
    fn panic_chord_restores_local_gate_under_1ms() {
        let gate = Arc::new(AtomicKvmGate::new());
        let key_state = HookKeyState::new();

        gate.enter_remote();
        assert_eq!(gate.mode(), KvmGateMode::Remote);

        // Press Left Ctrl + Left Alt + Left Shift while remote -> forwarded & suppressed.
        for (scan, ext, expected_usage) in [
            (0x1Du16, false, key::LEFT_CTRL),
            (0x38u16, false, key::LEFT_ALT),
            (0x2Au16, false, key::LEFT_SHIFT),
        ] {
            let hid = win_scancode_to_hid(scan, ext);
            let decision = evaluate_keyboard_hook(&gate, &key_state, hid, true);
            assert!(matches!(
                decision,
                KeyHookDecision::ForwardAndSuppress {
                    usage_page: HID_PAGE_KEYBOARD,
                    usage_id,
                    ..
                } if usage_id == expected_usage
            ));
            assert!(gate.is_remote());
        }

        // Now press Escape -> must trigger hardware panic chord in < 1 ms!
        let esc_hid = win_scancode_to_hid(0x01, false);
        let t0 = Instant::now();
        let decision = evaluate_keyboard_hook(&gate, &key_state, esc_hid, true);
        let elapsed = t0.elapsed();

        assert_eq!(decision, KeyHookDecision::PanicTriggered);
        assert!(
            elapsed < Duration::from_millis(1),
            "panic chord took {elapsed:?}, expected < 1 ms"
        );
        assert!(!gate.is_remote());
        assert_eq!(gate.mode(), KvmGateMode::Local);
        assert_eq!(gate.last_panic_reason(), PanicReason::HardwareChord);
        assert_eq!(gate.panic_count(), 1);

        // Release keys while Local -> pass through and clear modifiers.
        for (scan, ext) in [(0x01, false), (0x2A, false), (0x38, false), (0x1D, false)] {
            let hid = win_scancode_to_hid(scan, ext);
            assert_eq!(
                evaluate_keyboard_hook(&gate, &key_state, hid, false),
                KeyHookDecision::PassThroughLocal
            );
        }
        assert!(key_state.current_modifiers().is_empty());

        // Negative test: Ctrl+Shift+Escape (without Alt) must NOT trigger panic.
        gate.enter_remote();
        let _ = evaluate_keyboard_hook(&gate, &key_state, win_scancode_to_hid(0x1D, false), true);
        let _ = evaluate_keyboard_hook(&gate, &key_state, win_scancode_to_hid(0x2A, false), true);
        let non_panic = evaluate_keyboard_hook(&gate, &key_state, esc_hid, true);
        assert!(matches!(
            non_panic,
            KeyHookDecision::ForwardAndSuppress {
                usage_page: HID_PAGE_KEYBOARD,
                usage_id: key::ESCAPE,
                ..
            }
        ));
        assert!(gate.is_remote());
        assert_eq!(gate.panic_count(), 1);

        // Now add Right Alt + Escape -> mixed left/right modifiers also trigger panic!
        let _ = evaluate_keyboard_hook(&gate, &key_state, win_scancode_to_hid(0x38, true), true);
        let mixed_panic = evaluate_keyboard_hook(&gate, &key_state, esc_hid, true);
        assert_eq!(mixed_panic, KeyHookDecision::PanicTriggered);
        assert!(!gate.is_remote());
        assert_eq!(gate.panic_count(), 2);

        // Pressing panic chord again while already Local passes through without incrementing count.
        let local_again = evaluate_keyboard_hook(&gate, &key_state, esc_hid, true);
        assert_eq!(local_again, KeyHookDecision::PassThroughLocal);
        assert_eq!(gate.panic_count(), 2);
    }

    #[test]
    fn wheel_accumulator_preserves_high_res_ticks() {
        let acc = WheelAccumulator::new();
        assert_eq!(acc.push_y(120), 1);
        assert_eq!(acc.push_y(-120), -1);
        assert_eq!(acc.push_y(30), 0);
        assert_eq!(acc.push_y(30), 0);
        assert_eq!(acc.push_y(30), 0);
        assert_eq!(acc.push_y(30), 1);
        assert_eq!(acc.push_x(-60), 0);
        assert_eq!(acc.push_x(-60), -1);
    }

    #[test]
    fn enter_screen_position_respects_edges_and_display_bounds() {
        let displays = vec![
            DisplayInfo {
                index: 0,
                name: "PRIMARY".to_string(),
                width: 2560,
                height: 1440,
                logical_width: 2560,
                logical_height: 1440,
                scale_factor: 1.0,
                x: 0,
                y: 0,
                is_primary: true,
            },
            DisplayInfo {
                index: 1,
                name: "LEFT".to_string(),
                width: 1920,
                height: 1080,
                logical_width: 1920,
                logical_height: 1080,
                scale_factor: 1.0,
                x: -1920,
                y: 100,
                is_primary: false,
            },
        ];

        // Entering primary from left at midpoint.
        let (x, y) = compute_enter_screen_pos(&displays, ScreenEdge::Left, 32768, 0);
        assert_eq!(x, 2);
        assert!((y - 720).abs() <= 1);

        // Entering secondary left monitor from right edge at top.
        let (x2, y2) = compute_enter_screen_pos(&displays, ScreenEdge::Right, 0, 1);
        assert_eq!(x2, -1920 + 1917);
        assert_eq!(y2, 100);

        // Hotkey jump lands in the display center.
        assert_eq!(
            compute_enter_screen_pos(&displays, ScreenEdge::Hotkey, 0, 0),
            (1280, 720)
        );
    }

    #[test]
    fn injected_input_state_drains_held_keys_and_buttons() {
        let mut st = InjectedInputState::default();
        st.held_buttons.insert(MouseButtonKind::Left.to_wire_u8());
        st.held_keys.insert((HID_PAGE_KEYBOARD, key::A));
        st.held_keys.insert((HID_PAGE_KEYBOARD, key::LEFT_SHIFT));
        st.held_keys.insert((HID_PAGE_CONSUMER, consumer::VOLUME_UP));

        let inputs = build_release_all_inputs(&mut st);
        assert!(st.held_buttons.is_empty());
        assert!(st.held_keys.is_empty());
        // 1 mouse button + key::A + consumer::VOLUME_UP + 8 standard modifiers (LEFT_SHIFT deduplicated) = 11 inputs.
        assert_eq!(inputs.len(), 11);
    }
}
