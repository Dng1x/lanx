//! Native Windows notification-area icon for the current KVM focus.

use std::cell::{Cell, RefCell};
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use lanx_proto::{LanxError, PlatformKind};
use tokio::sync::mpsc::UnboundedSender;
use windows_sys::w;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_SUCCESS, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NIM_SETVERSION, NOTIFYICONDATAW, NOTIFYICON_VERSION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, EndMenu, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, KillTimer, PostMessageW, PostQuitMessage,
    RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow, SetMenuDefaultItem, SetTimer,
    SetWindowLongPtrW, TrackPopupMenu, TranslateMessage, UnregisterClassW, CREATESTRUCTW,
    GWLP_USERDATA, HICON, HMENU, ICONINFO, MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR,
    MF_STRING, MSG, SM_CXSMICON, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_LBUTTONDBLCLK,
    WM_NCCREATE, WM_NCDESTROY, WM_NULL, WM_RBUTTONUP, WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW,
    WS_OVERLAPPED,
};

const WM_LANX_TRAY_UPDATE: u32 = WM_APP + 20;
const WM_LANX_TRAY_CALLBACK: u32 = WM_APP + 21;
const TRAY_ID: u32 = 1;
const TOOLTIP_LEN: usize = 128;
const TIMER_RETRY_ADD: usize = 1;
const RETRY_ADD_MS: u32 = 1000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayMountItem {
    pub drive: String,
    pub label: String,
    pub mounted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayNeighborCandidate {
    pub selector: String,
    pub display_name: String,
    pub online: bool,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayAudioPeerItem {
    pub selector: String,
    pub display_name: String,
    pub online: bool,
    pub capture_supported: bool,
    pub audio_enabled: bool,
    pub volume_percent: u16,
    pub streaming: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayMenuSnapshot {
    pub audio_enabled: bool,
    pub audio_master_muted: bool,
    pub audio_follow_kvm_focus: bool,
    pub audio_peers: Vec<TrayAudioPeerItem>,
    pub console_url: String,
    pub kvm_enabled: bool,
    pub focus_is_remote: bool,
    pub autostart_enabled: bool,
    pub bottom_candidates: Vec<TrayNeighborCandidate>,
    pub mounts: Vec<TrayMountItem>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayAction {
    OpenConsole,
    ToggleKvmEnabled,
    ToggleAudioEnabled,
    ToggleAudioMasterMuted,
    ToggleAudioFollowFocus,
    TogglePeerAudio(String),
    ReclaimLocal,
    SetBottomNeighbor(Option<String>),
    OpenDrive(String),
    ToggleAutostart,
    Exit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrayIconKind {
    Windows,
    Apple,
    Android,
}

impl TrayIconKind {
    pub fn from_platform(platform: &PlatformKind) -> Self {
        match platform {
            PlatformKind::Macos => Self::Apple,
            PlatformKind::Android => Self::Android,
            _ => Self::Windows,
        }
    }

    fn platform_label(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Apple => "macOS",
            Self::Android => "Android",
        }
    }

    fn contains(self, x: f32, y: f32) -> bool {
        match self {
            Self::Windows => {
                let pane =
                    |axis: f32| (0.125..0.445).contains(&axis) || (0.555..0.875).contains(&axis);
                pane(x) && pane(y)
            }
            Self::Apple => {
                let left_lobe = in_ellipse(x - 0.379, y - 0.575, 0.232, 0.327, -0.26);
                let right_lobe = in_ellipse(x - 0.621, y - 0.575, 0.235, 0.327, 0.26);
                let bite = (x - 0.845).powi(2) + (y - 0.465).powi(2) < 0.163_f32.powi(2);
                let leaf = in_ellipse(
                    x - 0.577,
                    y - 0.169,
                    0.143,
                    0.060,
                    -std::f32::consts::FRAC_1_SQRT_2,
                );
                ((left_lobe || right_lobe) && !bite) || leaf
            }
            Self::Android => {
                let head =
                    y <= 0.770 && (x - 0.5).powi(2) + (y - 0.770).powi(2) <= 0.400_f32.powi(2);
                let side = x.min(1.0 - x);
                let eye = (side - 0.326).powi(2) + (y - 0.582).powi(2) < 0.058_f32.powi(2);
                let antenna = in_capsule((side, y), (0.282, 0.466), (0.160, 0.255), 0.032);
                (head && !eye) || antenna
            }
        }
    }
}

fn in_ellipse(dx: f32, dy: f32, rx: f32, ry: f32, sin: f32) -> bool {
    let cos = (1.0 - sin * sin).sqrt();
    let u = (cos * dx + sin * dy) / rx;
    let v = (cos * dy - sin * dx) / ry;
    u * u + v * v <= 1.0
}

fn in_capsule((x, y): (f32, f32), (ax, ay): (f32, f32), (bx, by): (f32, f32), radius: f32) -> bool {
    let (dx, dy) = (bx - ax, by - ay);
    let along = (((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    (x - (ax + along * dx)).powi(2) + (y - (ay + along * dy)).powi(2) <= radius * radius
}

fn render_icon_rgba(kind: TrayIconKind, size: usize, light_theme: bool) -> Vec<u8> {
    let foreground = if light_theme { 20 } else { 255 };
    let mut rgba = Vec::with_capacity(size * size * 4);
    let sample_scale = 1.0 / (size * 4) as f32;
    for y in 0..size {
        for x in 0..size {
            let mut covered = 0u16;
            for dy in 0..4 {
                for dx in 0..4 {
                    let sx = ((x * 4 + dx) as f32 + 0.5) * sample_scale;
                    let sy = ((y * 4 + dy) as f32 + 0.5) * sample_scale;
                    covered += u16::from(kind.contains(sx, sy));
                }
            }
            let alpha = ((covered * 255 + 8) / 16) as u8;
            rgba.extend_from_slice(&[foreground, foreground, foreground, alpha]);
        }
    }
    rgba
}

fn taskbar_uses_light_theme() -> bool {
    let mut light_theme = 0u32;
    let mut byte_len = size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("SystemUsesLightTheme"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut light_theme as *mut u32).cast(),
            &mut byte_len,
        )
    };
    status == ERROR_SUCCESS && light_theme != 0
}

struct OwnedIcon(HICON);

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        unsafe { DestroyIcon(self.0) };
    }
}

fn create_hicon_from_rgba(rgba: &[u8], size: usize) -> Result<OwnedIcon, String> {
    assert_eq!(rgba.len(), size * size * 4);
    let mut info: BITMAPINFO = unsafe { zeroed() };
    info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = size as i32;
    info.bmiHeader.biHeight = -(size as i32);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;

    // CreateBitmap expects word-aligned rows for a 1-bpp device-dependent bitmap.
    let mask_stride = size.div_ceil(16) * 2;
    let mut mask = vec![0u16; mask_stride / 2 * size];
    let mask_bytes = unsafe {
        std::slice::from_raw_parts_mut(mask.as_mut_ptr().cast::<u8>(), mask_stride * size)
    };
    for (y, row) in rgba.chunks_exact(size * 4).enumerate() {
        for (x, pixel) in row.chunks_exact(4).enumerate() {
            if pixel[3] == 0 {
                mask_bytes[y * mask_stride + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }

    unsafe {
        let mut bits = null_mut();
        let color_bitmap =
            CreateDIBSection(null_mut(), &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if color_bitmap.is_null() {
            return Err(win32_error("CreateDIBSection"));
        }
        let bgra = std::slice::from_raw_parts_mut(bits.cast::<u8>(), rgba.len());
        for (dest, src) in bgra.chunks_exact_mut(4).zip(rgba.chunks_exact(4)) {
            let alpha = u16::from(src[3]);
            let premultiply = |channel: u8| ((u16::from(channel) * alpha + 127) / 255) as u8;
            dest.copy_from_slice(&[
                premultiply(src[2]),
                premultiply(src[1]),
                premultiply(src[0]),
                src[3],
            ]);
        }

        let mask_bitmap = CreateBitmap(size as i32, size as i32, 1, 1, mask.as_ptr().cast());
        if mask_bitmap.is_null() {
            let error = win32_error("CreateBitmap");
            DeleteObject(color_bitmap);
            return Err(error);
        }
        let icon = CreateIconIndirect(&ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bitmap,
            hbmColor: color_bitmap,
        });
        let result = if icon.is_null() {
            Err(win32_error("CreateIconIndirect"))
        } else {
            Ok(OwnedIcon(icon))
        };
        DeleteObject(mask_bitmap);
        DeleteObject(color_bitmap);
        result
    }
}

struct TrayIcons {
    size: usize,
    light_theme: bool,
    windows: OwnedIcon,
    apple: OwnedIcon,
    android: OwnedIcon,
}

impl TrayIcons {
    fn new(size: usize, light_theme: bool) -> Result<Self, String> {
        let create =
            |kind| create_hicon_from_rgba(&render_icon_rgba(kind, size, light_theme), size);
        Ok(Self {
            size,
            light_theme,
            windows: create(TrayIconKind::Windows)?,
            apple: create(TrayIconKind::Apple)?,
            android: create(TrayIconKind::Android)?,
        })
    }

    fn get(&self, kind: TrayIconKind) -> HICON {
        match kind {
            TrayIconKind::Windows => self.windows.0,
            TrayIconKind::Apple => self.apple.0,
            TrayIconKind::Android => self.android.0,
        }
    }
}

fn small_icon_size() -> usize {
    unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 64) as usize
}

fn format_tooltip(kind: TrayIconKind, device_name: &str) -> [u16; TOOLTIP_LEN] {
    let suffix = format!(" ({})", kind.platform_label());
    // The platform labels are ASCII, so byte length also counts the UTF-16 units.
    let name_limit = TOOLTIP_LEN - 1 - suffix.len();
    let mut tooltip = [0; TOOLTIP_LEN];
    let mut len = 0;
    for ch in "lanx · 鼠标: ".chars().chain(device_name.chars()) {
        let ch = if ch == '\0' { '\u{fffd}' } else { ch };
        let end = len + ch.len_utf16();
        if end > name_limit {
            break;
        }
        ch.encode_utf16(&mut tooltip[len..end]);
        len = end;
    }
    for (unit, dst) in suffix.encode_utf16().zip(&mut tooltip[len..]) {
        *dst = unit;
    }
    tooltip
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TrayFocus {
    kind: TrayIconKind,
    tooltip: [u16; TOOLTIP_LEN],
}

impl TrayFocus {
    fn new(kind: TrayIconKind, device_name: &str) -> Self {
        Self {
            kind,
            tooltip: format_tooltip(kind, device_name),
        }
    }
}

struct TrayShared {
    hwnd: AtomicIsize,
    focus: Mutex<TrayFocus>,
    menu: Mutex<TrayMenuSnapshot>,
}

pub struct WinTrayHandle {
    shared: Arc<TrayShared>,
    thread: Option<JoinHandle<()>>,
}

impl WinTrayHandle {
    pub fn start(
        initial_device_name: String,
        initial_menu: TrayMenuSnapshot,
        actions: UnboundedSender<TrayAction>,
    ) -> Result<Self, String> {
        let focus = if initial_menu.kvm_enabled {
            TrayFocus::new(TrayIconKind::Windows, &initial_device_name)
        } else {
            TrayFocus {
                kind: TrayIconKind::Windows,
                tooltip: paused_tooltip(),
            }
        };
        let shared = Arc::new(TrayShared {
            hwnd: AtomicIsize::new(0),
            focus: Mutex::new(focus),
            menu: Mutex::new(initial_menu),
        });
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread_shared = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("lanx-win-tray".to_string())
            .spawn(move || run_tray_thread(thread_shared, actions, ready_tx))
            .map_err(|error| format!("failed to start Windows tray thread: {error}"))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                shared,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err("Windows tray thread exited during startup".to_string())
            }
        }
    }

    pub fn set_snapshot(&self, menu: TrayMenuSnapshot, kind: TrayIconKind, device_name: &str) {
        let latest = if menu.kvm_enabled {
            TrayFocus::new(kind, device_name)
        } else {
            TrayFocus {
                kind,
                tooltip: paused_tooltip(),
            }
        };
        *self
            .shared
            .menu
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = menu;
        {
            let mut focus = self
                .shared
                .focus
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *focus == latest {
                return;
            }
            *focus = latest;
        }
        let hwnd = self.shared.hwnd.load(Ordering::Acquire) as HWND;
        if !hwnd.is_null() {
            unsafe { PostMessageW(hwnd, WM_LANX_TRAY_UPDATE, 0, 0) };
        }
    }

    pub fn shutdown(&mut self) {
        if let Some(thread) = self.thread.take() {
            let hwnd = self.shared.hwnd.load(Ordering::Acquire) as HWND;
            if !hwnd.is_null() {
                unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
            }
            if thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for WinTrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct TrayContext {
    shared: Arc<TrayShared>,
    icons: RefCell<TrayIcons>,
    taskbar_created: u32,
    icon_added: Cell<bool>,
    menu_open: Cell<bool>,
    actions: UnboundedSender<TrayAction>,
}

impl TrayContext {
    unsafe fn ensure_icon(&self, hwnd: HWND) -> bool {
        if self.icon_added.get() {
            if self.notify_icon(hwnd, NIM_MODIFY) {
                return true;
            }
            self.icon_added.set(false);
        }
        if self.notify_icon(hwnd, NIM_ADD) {
            self.icon_added.set(true);
            let _ = KillTimer(hwnd, TIMER_RETRY_ADD);
            true
        } else {
            false
        }
    }

    unsafe fn notify_icon(&self, hwnd: HWND, action: u32) -> bool {
        let focus = *self
            .shared
            .focus
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let icon = self.icons.borrow().get(focus.kind);
        let mut data = notification_data(hwnd);
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_LANX_TRAY_CALLBACK;
        data.hIcon = icon;
        data.szTip = focus.tooltip;
        if Shell_NotifyIconW(action, &data) == 0 {
            return false;
        }
        if action == NIM_ADD {
            data.Anonymous.uVersion = NOTIFYICON_VERSION;
            let _ = Shell_NotifyIconW(NIM_SETVERSION, &data);
        }
        true
    }

    fn refresh_icons(&self) -> bool {
        let size = small_icon_size();
        let light_theme = taskbar_uses_light_theme();
        {
            let icons = self.icons.borrow();
            if icons.size == size && icons.light_theme == light_theme {
                return false;
            }
        }
        match TrayIcons::new(size, light_theme) {
            Ok(icons) => {
                self.icons.replace(icons);
                true
            }
            Err(error) => {
                tracing::warn!(%error, "failed to refresh Windows tray icons");
                false
            }
        }
    }
}

fn notification_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut data: NOTIFYICONDATAW = unsafe { zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = TRAY_ID;
    data
}

fn win32_error(operation: &str) -> String {
    format!("Win32 {operation} failed (err={})", unsafe {
        GetLastError()
    })
}

fn run_tray_thread(
    shared: Arc<TrayShared>,
    actions: UnboundedSender<TrayAction>,
    ready_tx: mpsc::SyncSender<Result<(), String>>,
) {
    let icons = match TrayIcons::new(small_icon_size(), taskbar_uses_light_theme()) {
        Ok(icons) => icons,
        Err(error) => {
            let _ = ready_tx.send(Err(error));
            return;
        }
    };
    unsafe {
        let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
        if taskbar_created == 0 {
            let _ = ready_tx.send(Err(win32_error("RegisterWindowMessageW(TaskbarCreated)")));
            return;
        }
        let ctx = TrayContext {
            shared,
            icons: RefCell::new(icons),
            taskbar_created,
            icon_added: Cell::new(false),
            menu_open: Cell::new(false),
            actions,
        };
        let class_name: Vec<u16> = format!("LanxTrayWindow_{}", GetCurrentThreadId())
            .encode_utf16()
            .chain([0])
            .collect();
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(tray_wnd_proc),
            hInstance: instance,
            lpszClassName: class_name.as_ptr(),
            ..zeroed()
        };
        if RegisterClassExW(&class) == 0 {
            let _ = ready_tx.send(Err(win32_error("RegisterClassExW(tray)")));
            return;
        }
        // A hidden top-level window receives the system broadcasts used by the tray.
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            null(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            (&ctx as *const TrayContext).cast(),
        );
        if hwnd.is_null() {
            let error = win32_error("CreateWindowExW(tray)");
            UnregisterClassW(class_name.as_ptr(), instance);
            let _ = ready_tx.send(Err(error));
            return;
        }

        if ctx.notify_icon(hwnd, NIM_ADD) {
            ctx.icon_added.set(true);
        } else {
            tracing::debug!(
                "Windows taskbar tray not ready during startup; retrying registration automatically"
            );
            SetTimer(hwnd, TIMER_RETRY_ADD, RETRY_ADD_MS, None);
        }
        ctx.shared.hwnd.store(hwnd as isize, Ordering::Release);
        if ready_tx.send(Ok(())).is_ok() {
            let mut msg: MSG = zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        ctx.shared.hwnd.store(0, Ordering::Release);
        let _ = KillTimer(hwnd, TIMER_RETRY_ADD);
        if ctx.icon_added.get() {
            Shell_NotifyIconW(NIM_DELETE, &notification_data(hwnd));
        }
        DestroyWindow(hwnd);
        UnregisterClassW(class_name.as_ptr(), instance);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = &*(lparam as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
    }
    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    }
    // This pointer refers to the tray thread's context, which outlives the window.
    let ctx = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayContext;
    let Some(ctx) = ctx.as_ref() else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };
    match msg {
        WM_CLOSE => {
            if ctx.menu_open.get() {
                EndMenu();
            }
            PostQuitMessage(0);
        }
        WM_LANX_TRAY_UPDATE => {
            ctx.ensure_icon(hwnd);
        }
        WM_SETTINGCHANGE => {
            if ctx.refresh_icons() {
                ctx.ensure_icon(hwnd);
            }
        }
        WM_TIMER if wparam == TIMER_RETRY_ADD => {
            ctx.ensure_icon(hwnd);
        }
        WM_LANX_TRAY_CALLBACK => match (lparam as u32) & 0xffff {
            WM_LBUTTONDBLCLK => {
                let _ = ctx.actions.send(TrayAction::OpenConsole);
            }
            WM_RBUTTONUP | WM_CONTEXTMENU if !ctx.menu_open.replace(true) => {
                let snapshot = ctx
                    .shared
                    .menu
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let action = show_menu(hwnd, &snapshot);
                ctx.menu_open.set(false);
                if let Some(action) = action {
                    let _ = ctx.actions.send(action);
                }
            }
            _ => {}
        },
        message if message == ctx.taskbar_created => {
            ctx.refresh_icons();
            ctx.icon_added.set(false);
            ctx.ensure_icon(hwnd);
        }
        _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
    }
    0
}

fn paused_tooltip() -> [u16; TOOLTIP_LEN] {
    let mut tooltip = [0; TOOLTIP_LEN];
    for (dest, unit) in tooltip.iter_mut().zip("lanx · KVM 已暂停".encode_utf16()) {
        *dest = unit;
    }
    tooltip
}

struct PopupMenu(HMENU);

impl PopupMenu {
    fn new() -> Option<Self> {
        let menu = unsafe { CreatePopupMenu() };
        (!menu.is_null()).then_some(Self(menu))
    }

    fn submenu(&self, label: windows_sys::core::PCWSTR) -> Option<HMENU> {
        let child = Self::new()?;
        if unsafe { AppendMenuW(self.0, MF_POPUP, child.0 as usize, label) } == 0 {
            return None;
        }
        let menu = child.0;
        std::mem::forget(child); // The parent owns an attached submenu.
        Some(menu)
    }
}

impl Drop for PopupMenu {
    fn drop(&mut self) {
        unsafe { DestroyMenu(self.0) };
    }
}

fn add_action(
    menu: HMENU,
    actions: &mut Vec<TrayAction>,
    flags: u32,
    label: &str,
    action: TrayAction,
) -> u32 {
    let text: Vec<u16> = label.encode_utf16().chain([0]).collect();
    let id = actions.len() + 1;
    if unsafe { AppendMenuW(menu, MF_STRING | flags, id, text.as_ptr()) } == 0 {
        return 0;
    }
    actions.push(action);
    id as u32
}

unsafe fn show_menu(hwnd: HWND, snapshot: &TrayMenuSnapshot) -> Option<TrayAction> {
    let mut pt = POINT { x: 0, y: 0 };
    if GetCursorPos(&mut pt) == 0 {
        return None;
    }
    let menu = PopupMenu::new()?;
    let mut actions = Vec::new();
    let console = add_action(
        menu.0,
        &mut actions,
        0,
        "打开管理控制台",
        TrayAction::OpenConsole,
    );
    if console != 0 {
        SetMenuDefaultItem(menu.0, console, 0);
    }
    AppendMenuW(menu.0, MF_SEPARATOR, 0, null());
    let checked = |enabled| if enabled { MF_CHECKED } else { 0 };
    add_action(
        menu.0,
        &mut actions,
        checked(snapshot.kvm_enabled),
        "启用 KVM 跨屏",
        TrayAction::ToggleKvmEnabled,
    );
    let reclaim_flags = if snapshot.focus_is_remote {
        0
    } else {
        MF_GRAYED
    };
    add_action(
        menu.0,
        &mut actions,
        reclaim_flags,
        "回收焦点到本机",
        TrayAction::ReclaimLocal,
    );

    if let Some(neighbors) = menu.submenu(w!("下方设备")) {
        for candidate in &snapshot.bottom_candidates {
            let label = if candidate.online {
                candidate.display_name.clone()
            } else {
                format!("{} (离线)", candidate.display_name)
            };
            add_action(
                neighbors,
                &mut actions,
                checked(candidate.selected),
                &label,
                TrayAction::SetBottomNeighbor(Some(candidate.selector.clone())),
            );
        }
        if !snapshot.bottom_candidates.is_empty() {
            AppendMenuW(neighbors, MF_SEPARATOR, 0, null());
        }
        add_action(
            neighbors,
            &mut actions,
            checked(
                !snapshot
                    .bottom_candidates
                    .iter()
                    .any(|candidate| candidate.selected),
            ),
            "无（停用）",
            TrayAction::SetBottomNeighbor(None),
        );
    }

    if let Some(audio) = menu.submenu(w!("音频汇聚")) {
        for (enabled, label, action) in [
            (
                snapshot.audio_enabled,
                "启用音频汇聚",
                TrayAction::ToggleAudioEnabled,
            ),
            (
                snapshot.audio_master_muted,
                "总静音",
                TrayAction::ToggleAudioMasterMuted,
            ),
            (
                snapshot.audio_follow_kvm_focus,
                "跟随 KVM 焦点压低音量",
                TrayAction::ToggleAudioFollowFocus,
            ),
        ] {
            add_action(audio, &mut actions, checked(enabled), label, action);
        }
        if !snapshot.audio_peers.is_empty() {
            AppendMenuW(audio, MF_SEPARATOR, 0, null());
        }
        for peer in &snapshot.audio_peers {
            let status = if !peer.online {
                "离线".to_owned()
            } else if !peer.capture_supported {
                "暂不支持采集".to_owned()
            } else if peer.streaming {
                format!("{}% · 传输中", peer.volume_percent)
            } else {
                format!("{}%", peer.volume_percent)
            };
            let flags = if peer.online && peer.capture_supported {
                0
            } else {
                MF_GRAYED
            };
            add_action(
                audio,
                &mut actions,
                checked(peer.audio_enabled) | flags,
                &format!("{} ({status})", peer.display_name.replace('&', "&&")),
                TrayAction::TogglePeerAudio(peer.selector.clone()),
            );
        }
    }

    if let Some(mounts) = menu.submenu(w!("虚拟盘符")) {
        let mut mounted = snapshot
            .mounts
            .iter()
            .filter(|mount| mount.mounted)
            .peekable();
        if mounted.peek().is_none() {
            AppendMenuW(mounts, MF_STRING | MF_GRAYED, 0, w!("暂无已挂载盘符"));
        }
        for mount in mounted {
            let label = format!("{} {}", mount.drive, mount.label);
            add_action(
                mounts,
                &mut actions,
                0,
                &label,
                TrayAction::OpenDrive(mount.drive.clone()),
            );
        }
    }
    AppendMenuW(menu.0, MF_SEPARATOR, 0, null());
    add_action(
        menu.0,
        &mut actions,
        checked(snapshot.autostart_enabled),
        "开机自启动",
        TrayAction::ToggleAutostart,
    );
    add_action(menu.0, &mut actions, 0, "退出", TrayAction::Exit);

    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu.0,
        TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RIGHTALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        0,
        hwnd,
        null(),
    );
    PostMessageW(hwnd, WM_NULL, 0, 0);
    (cmd > 0)
        .then(|| actions.into_iter().nth(cmd as usize - 1))
        .flatten()
}

pub fn open_management_console(url: &str) -> Result<(), LanxError> {
    let arg = format!("--app={url}");
    for (exe, installed) in [
        ("msedge.exe", "Microsoft/Edge/Application/msedge.exe"),
        ("chrome.exe", "Google/Chrome/Application/chrome.exe"),
    ] {
        let paths = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|base| PathBuf::from(base).join(installed));
        let path = paths
            .chain(std::env::var_os("PATH").into_iter().flat_map(|value| {
                std::env::split_paths(&value)
                    .map(|dir| dir.join(exe))
                    .collect::<Vec<_>>()
            }))
            .find(|path| path.is_file());
        if let Some(path) = path {
            if std::process::Command::new(path).arg(&arg).spawn().is_ok() {
                return Ok(());
            }
        }
    }
    let url: Vec<u16> = url.encode_utf16().chain([0]).collect();
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            w!("open"),
            url.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err(LanxError::Other(format!(
            "could not open the management console (ShellExecuteW {})",
            result as isize
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paused_tooltip_fits_the_shell_buffer() {
        let tooltip = paused_tooltip();
        let end = tooltip.iter().position(|&unit| unit == 0).unwrap();
        assert_eq!(
            String::from_utf16(&tooltip[..end]).unwrap(),
            "lanx · KVM 已暂停"
        );
    }

    const KINDS: [TrayIconKind; 3] = [
        TrayIconKind::Windows,
        TrayIconKind::Apple,
        TrayIconKind::Android,
    ];

    #[test]
    fn icon_kind_maps_platforms() {
        for (platform, expected) in [
            (PlatformKind::Windows, TrayIconKind::Windows),
            (PlatformKind::Macos, TrayIconKind::Apple),
            (PlatformKind::Android, TrayIconKind::Android),
            (PlatformKind::Linux, TrayIconKind::Windows),
            (PlatformKind::Other("unknown".into()), TrayIconKind::Windows),
        ] {
            assert_eq!(TrayIconKind::from_platform(&platform), expected);
        }
    }

    #[test]
    fn silhouettes_have_distinct_alpha_masks_and_theme_colors() {
        for size in [16, 24, 32, 64] {
            let mut masks = Vec::new();
            for kind in KINDS {
                let [dark, light] = [(false, 255), (true, 20)].map(|(light_theme, foreground)| {
                    let rgba = render_icon_rgba(kind, size, light_theme);
                    assert_eq!(rgba.len(), size * size * 4);
                    rgba.chunks_exact(4)
                        .map(|pixel| {
                            assert_eq!(pixel[..3], [foreground; 3]);
                            pixel[3]
                        })
                        .collect::<Vec<_>>()
                });
                assert_eq!(dark, light);
                let coverage =
                    dark.iter().filter(|&&alpha| alpha > 0).count() * 100 / (size * size);
                assert!(
                    (10..=75).contains(&coverage),
                    "{kind:?} at {size}px has {coverage}% coverage"
                );
                assert!(dark.contains(&255));
                if kind != TrayIconKind::Windows || size != 16 {
                    assert!(dark.iter().any(|&alpha| alpha > 0 && alpha < 255));
                }
                assert!(!masks.contains(&dark), "{kind:?} at {size}px shares a mask");
                masks.push(dark);
            }
        }
    }

    #[test]
    fn silhouette_cutouts_remain_transparent_at_sixteen_pixels() {
        for (kind, x, y) in [
            (TrayIconKind::Windows, 7, 7),
            (TrayIconKind::Apple, 13, 7),
            (TrayIconKind::Android, 5, 9),
            (TrayIconKind::Android, 10, 9),
        ] {
            let rgba = render_icon_rgba(kind, 16, false);
            assert_eq!(rgba[(y * 16 + x) * 4 + 3], 0, "{kind:?} at ({x}, {y})");
        }
    }

    #[test]
    fn tooltip_includes_device_and_platform() {
        let tooltip = format_tooltip(TrayIconKind::Apple, "MacBook 🍎");
        let end = tooltip.iter().position(|&unit| unit == 0).unwrap();
        assert_eq!(
            String::from_utf16(&tooltip[..end]).unwrap(),
            "lanx · 鼠标: MacBook 🍎 (macOS)"
        );
        assert!(tooltip[end..].iter().all(|&unit| unit == 0));
    }

    #[test]
    fn tooltip_truncation_preserves_surrogate_pairs_and_terminator() {
        let prefix = "lanx · 鼠标: ";
        let suffix = " (Android)";
        let budget = 127 - prefix.encode_utf16().count() - suffix.len();
        for name_len in [budget - 2, budget - 1, budget] {
            let name = "名".repeat(name_len);
            let tooltip = format_tooltip(TrayIconKind::Android, &format!("{name}🤖tail"));
            let end = tooltip.iter().position(|&unit| unit == 0).unwrap();
            assert!(end <= 127);
            assert_eq!(tooltip[127], 0);
            let emoji = if name_len == budget - 2 { "🤖" } else { "" };
            assert_eq!(
                String::from_utf16(&tooltip[..end]).unwrap(),
                format!("{prefix}{name}{emoji}{suffix}")
            );
        }
    }

    #[test]
    fn native_icons_can_be_created_and_destroyed() {
        for size in [16, 24, 32] {
            for kind in KINDS {
                let rgba = render_icon_rgba(kind, size, false);
                let icon =
                    std::mem::ManuallyDrop::new(create_hicon_from_rgba(&rgba, size).unwrap());
                assert!(!icon.0.is_null());
                assert_ne!(unsafe { DestroyIcon(icon.0) }, 0);
            }
        }
    }
}
