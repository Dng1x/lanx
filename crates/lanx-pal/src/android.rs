//! Android Platform Abstraction Layer (`uid 2000` Shizuku / Wireless ADB):
//! - Native Linux `/dev/uhid` composite Virtual HID driver (`LANX Virtual Keyboard+Mouse`)
//!   with 3 Report IDs: Mouse (5 buttons + relative X/Y + Wheel + AC Pan), 6KRO Keyboard,
//!   and 16-bit Consumer Control (`AC_Back`, `AC_Home`, `AC_AppSwitch`, media & volume).
//! - Graceful shell `input` fallback when `/dev/uhid` is unavailable.
//! - Zero-temp-file `screencap -p` streaming with pure-Rust PNG downscaling.
//! - `getprop` / `wm size` / `wm density` / `dumpsys battery` device inspection.
//! - Android 13+ `cmd clipboard` / `service call clipboard` fallback.
//! - `MEDIA_SCANNER_SCAN_FILE` broadcast helper for received files.
//! - System playback capture via an embedded DEX and shell `app_process`.

use std::collections::VecDeque;
use std::mem::size_of;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader, Split};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

use lanx_proto::hid::{
    self, consumer, key, ModifierMask, HID_PAGE_CONSUMER, HID_PAGE_KEYBOARD,
};
use lanx_proto::rpc::{
    ClipboardFormat, ClipboardPayload, DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult,
    InputInjectOp, InputInjectStep, MouseButtonKind, PermissionsStatus, ScreenshotData,
};
use lanx_proto::wire::{
    AUDIO_CHANNELS, AUDIO_FRAME_MS, AUDIO_FRAME_PCM_BYTES, AUDIO_SAMPLE_RATE_HZ,
};
use lanx_proto::{
    AudioCaptureGuard, AudioCaptureOptions, AudioCaptureStart, KvmOp, LanxError, NodeId,
    PlatformKind, ScreenEdge, ScrollUnit, TraceId,
};

use crate::common::{downscale_png_if_needed, exec_cmd_os, system_hostname};

// ============================================================================
// Linux <uapi/linux/uhid.h> Kernel ABI (64-bit Android / aarch64-linux-android)
// ============================================================================

/// `UHID_DESTROY` event type (`<linux/uhid.h>`).
pub(crate) const UHID_DESTROY: u32 = 1;
/// `UHID_CREATE2` event type (`<linux/uhid.h>`).
pub(crate) const UHID_CREATE2: u32 = 11;
/// `UHID_INPUT2` event type (`<linux/uhid.h>`).
pub(crate) const UHID_INPUT2: u32 = 12;
/// `BUS_VIRTUAL` bus type (`<linux/input.h>`).
pub(crate) const BUS_VIRTUAL: u16 = 0x06;
/// `UHID_DATA_MAX` maximum report/descriptor size (`<linux/uhid.h>`).
pub(crate) const UHID_DATA_MAX: usize = 4096;

/// Exact size of `struct uhid_create2_req` in `<uapi/linux/uhid.h>` (`4372` bytes).
pub(crate) const UHID_CREATE2_REQ_SIZE: usize = 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + UHID_DATA_MAX;
/// Exact size of `struct uhid_input2_req` in `<uapi/linux/uhid.h>` (`4098` bytes).
pub(crate) const UHID_INPUT2_REQ_SIZE: usize = 2 + UHID_DATA_MAX;
/// Exact size of `struct uhid_event` in `<uapi/linux/uhid.h>` (`4376` bytes).
pub(crate) const UHID_EVENT_SIZE: usize = 4 + UHID_CREATE2_REQ_SIZE;

/// Linux kernel `struct uhid_create2_req` (`__attribute__((__packed__))`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct UhidCreate2Req {
    pub name: [u8; 128],
    pub phys: [u8; 64],
    pub uniq: [u8; 64],
    pub rd_size: u16,
    pub bus: u16,
    pub vendor: u32,
    pub product: u32,
    pub version: u32,
    pub country: u32,
    pub rd_data: [u8; UHID_DATA_MAX],
}

impl UhidCreate2Req {
    pub(crate) fn new(
        name: &str,
        phys: &str,
        uniq: &str,
        bus: u16,
        vendor: u32,
        product: u32,
        version: u32,
        country: u32,
        report_descriptor: &[u8],
    ) -> Result<Self, std::io::Error> {
        if report_descriptor.len() > UHID_DATA_MAX {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "HID report descriptor length {} exceeds UHID_DATA_MAX ({UHID_DATA_MAX})",
                    report_descriptor.len()
                ),
            ));
        }

        let mut req = Self {
            name: [0u8; 128],
            phys: [0u8; 64],
            uniq: [0u8; 64],
            rd_size: report_descriptor.len() as u16,
            bus,
            vendor,
            product,
            version,
            country,
            rd_data: [0u8; UHID_DATA_MAX],
        };
        copy_cstr_bytes(&mut req.name, name);
        copy_cstr_bytes(&mut req.phys, phys);
        copy_cstr_bytes(&mut req.uniq, uniq);
        req.rd_data[..report_descriptor.len()].copy_from_slice(report_descriptor);
        Ok(req)
    }
}

/// Linux kernel `struct uhid_input2_req` (`__attribute__((__packed__))`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct UhidInput2Req {
    pub size: u16,
    pub data: [u8; UHID_DATA_MAX],
}

impl UhidInput2Req {
    pub(crate) fn new(report: &[u8]) -> Result<Self, std::io::Error> {
        if report.len() > UHID_DATA_MAX {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "HID input report length {} exceeds UHID_DATA_MAX ({UHID_DATA_MAX})",
                    report.len()
                ),
            ));
        }
        let mut req = Self {
            size: report.len() as u16,
            data: [0u8; UHID_DATA_MAX],
        };
        req.data[..report.len()].copy_from_slice(report);
        Ok(req)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: `UhidInput2Req` is `#[repr(C, packed)]`, has alignment 1, no padding bytes,
        // and every field is fully initialized.
        unsafe { std::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
    }
}

/// Payload union inside `struct uhid_event`. All fields have alignment 1 and `raw` covers the
/// exact maximum union size (`sizeof(struct uhid_create2_req) == 4372`), preventing any
/// uninitialized union tail bytes when constructing smaller event variants.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) union UhidEventUnion {
    pub create2: UhidCreate2Req,
    pub input2: UhidInput2Req,
    pub raw: [u8; UHID_CREATE2_REQ_SIZE],
}

/// Linux kernel `struct uhid_event` (`__attribute__((__packed__))`, exact size `4376` bytes).
#[repr(C, packed)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct UhidEvent {
    pub event_type: u32,
    pub u: UhidEventUnion,
}

const _: () = assert!(size_of::<UhidCreate2Req>() == UHID_CREATE2_REQ_SIZE);
const _: () = assert!(size_of::<UhidInput2Req>() == UHID_INPUT2_REQ_SIZE);
const _: () = assert!(size_of::<UhidEvent>() == UHID_EVENT_SIZE);

impl UhidEvent {
    /// Builds a fully initialized `UHID_CREATE2` event.
    pub(crate) fn create2(req: UhidCreate2Req) -> Self {
        Self {
            event_type: UHID_CREATE2,
            u: UhidEventUnion { create2: req },
        }
    }

    /// Builds a fully initialized `UHID_INPUT2` event (zero-filling trailing union bytes).
    pub(crate) fn input2(report: &[u8]) -> Result<Self, std::io::Error> {
        let req = UhidInput2Req::new(report)?;
        let mut raw = [0u8; UHID_CREATE2_REQ_SIZE];
        raw[..UHID_INPUT2_REQ_SIZE].copy_from_slice(req.as_bytes());
        Ok(Self {
            event_type: UHID_INPUT2,
            u: UhidEventUnion { raw },
        })
    }

    /// Builds a fully initialized `UHID_DESTROY` event.
    pub(crate) fn destroy() -> Self {
        Self {
            event_type: UHID_DESTROY,
            u: UhidEventUnion {
                raw: [0u8; UHID_CREATE2_REQ_SIZE],
            },
        }
    }

    /// Returns the exact raw wire bytes (`4376` bytes) for a single `/dev/uhid` `write()` syscall.
    #[cfg(any(unix, test))]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: `UhidEvent` is `#[repr(C, packed)]`, has alignment 1, no padding bytes, and all
        // constructors initialize every byte of `event_type` and `u`.
        unsafe { std::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
    }
}

fn copy_cstr_bytes(dst: &mut [u8], src: &str) {
    let max_len = dst.len().saturating_sub(1);
    let bytes = src.as_bytes();
    let n = bytes.len().min(max_len);
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

// ============================================================================
// Composite USB HID Report Descriptor (Mouse + 6KRO Keyboard + Consumer)
// ============================================================================

/// Report ID 1: 5-button Mouse + relative X/Y + vertical Wheel (`0x38`) + horizontal AC Pan (`0x0238`).
pub(crate) const REPORT_ID_MOUSE: u8 = 1;
/// Report ID 2: Standard 6KRO Keyboard (1-byte modifier bitmask + 1 reserved + 6 HID keycodes).
pub(crate) const REPORT_ID_KEYBOARD: u8 = 2;
/// Report ID 3: 16-bit Consumer Control (Android navigation & media usages on Usage Page `0x0C`).
pub(crate) const REPORT_ID_CONSUMER: u8 = 3;

/// Standards-compliant composite USB HID Report Descriptor for `LANX Virtual Keyboard+Mouse`.
///
/// Report wire sizes (including leading Report ID byte):
/// - Report ID 1 (Mouse):    `6` bytes `[0x01, buttons, dx, dy, wheel, ac_pan]`
/// - Report ID 2 (Keyboard): `9` bytes `[0x02, modifiers, 0x00, k0, k1, k2, k3, k4, k5]`
/// - Report ID 3 (Consumer): `3` bytes `[0x03, usage_lo, usage_hi]`
#[rustfmt::skip]
pub(crate) const COMPOSITE_HID_REPORT_DESC: &[u8] = &[
    // ------------------------------------------------------------------------
    // Collection 1: Mouse (Report ID 1, 6 bytes total)
    // ------------------------------------------------------------------------
    0x05, 0x01,       // Usage Page (Generic Desktop)
    0x09, 0x02,       // Usage (Mouse)
    0xA1, 0x01,       // Collection (Application)
    0x85, REPORT_ID_MOUSE, // Report ID (1)
    0x09, 0x01,       //   Usage (Pointer)
    0xA1, 0x00,       //   Collection (Physical)
    // 5 Buttons: Left(1), Right(2), Middle(3), Back/Side(4), Forward/Extra(5)
    0x05, 0x09,       //     Usage Page (Button)
    0x19, 0x01,       //     Usage Minimum (Button 1)
    0x29, 0x05,       //     Usage Maximum (Button 5)
    0x15, 0x00,       //     Logical Minimum (0)
    0x25, 0x01,       //     Logical Maximum (1)
    0x95, 0x05,       //     Report Count (5)
    0x75, 0x01,       //     Report Size (1)
    0x81, 0x02,       //     Input (Data, Variable, Absolute)
    // 3 bits constant padding -> byte-aligned
    0x95, 0x01,       //     Report Count (1)
    0x75, 0x03,       //     Report Size (3)
    0x81, 0x03,       //     Input (Constant, Variable, Absolute)
    // Relative X, Relative Y, Vertical Wheel (Usage Page 0x01)
    0x05, 0x01,       //     Usage Page (Generic Desktop)
    0x09, 0x30,       //     Usage (X)
    0x09, 0x31,       //     Usage (Y)
    0x09, 0x38,       //     Usage (Wheel)
    0x15, 0x81,       //     Logical Minimum (-127)
    0x25, 0x7F,       //     Logical Maximum (127)
    0x75, 0x08,       //     Report Size (8)
    0x95, 0x03,       //     Report Count (3)
    0x81, 0x06,       //     Input (Data, Variable, Relative)
    // Horizontal Wheel: AC Pan (Usage Page 0x0C, Usage 0x0238)
    0x05, 0x0C,       //     Usage Page (Consumer)
    0x0A, 0x38, 0x02, //     Usage (AC Pan = 0x0238)
    0x15, 0x81,       //     Logical Minimum (-127)
    0x25, 0x7F,       //     Logical Maximum (127)
    0x75, 0x08,       //     Report Size (8)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x06,       //     Input (Data, Variable, Relative)
    0xC0,             //   End Collection (Physical)
    0xC0,             // End Collection (Application)

    // ------------------------------------------------------------------------
    // Collection 2: Keyboard (Report ID 2, 9 bytes total)
    // ------------------------------------------------------------------------
    0x05, 0x01,       // Usage Page (Generic Desktop)
    0x09, 0x06,       // Usage (Keyboard)
    0xA1, 0x01,       // Collection (Application)
    0x85, REPORT_ID_KEYBOARD, // Report ID (2)
    // 8 Modifier bits (0xE0 LeftCtrl .. 0xE7 RightMeta, matches lanx_proto::ModifierMask)
    0x05, 0x07,       //   Usage Page (Keyboard/Keypad)
    0x19, 0xE0,       //   Usage Minimum (224 / Left Control)
    0x29, 0xE7,       //   Usage Maximum (231 / Right GUI)
    0x15, 0x00,       //   Logical Minimum (0)
    0x25, 0x01,       //   Logical Maximum (1)
    0x75, 0x01,       //   Report Size (1)
    0x95, 0x08,       //   Report Count (8)
    0x81, 0x02,       //   Input (Data, Variable, Absolute)
    // 1 Reserved byte
    0x95, 0x01,       //   Report Count (1)
    0x75, 0x08,       //   Report Size (8)
    0x81, 0x03,       //   Input (Constant, Variable, Absolute)
    // 6-Key Rollover (6KRO) USB HID Usage Page 0x07 keycode array (0..=255)
    0x95, 0x06,       //   Report Count (6)
    0x75, 0x08,       //   Report Size (8)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255, positive 16-bit signed LE)
    0x05, 0x07,       //   Usage Page (Keyboard/Keypad)
    0x19, 0x00,       //   Usage Minimum (0)
    0x2A, 0xFF, 0x00, //   Usage Maximum (255)
    0x81, 0x00,       //   Input (Data, Array, Absolute)
    0xC0,             // End Collection (Application)

    // ------------------------------------------------------------------------
    // Collection 3: Consumer Control (Report ID 3, 3 bytes total)
    // ------------------------------------------------------------------------
    0x05, 0x0C,       // Usage Page (Consumer)
    0x09, 0x01,       // Usage (Consumer Control)
    0xA1, 0x01,       // Collection (Application)
    0x85, REPORT_ID_CONSUMER, // Report ID (3)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x03, //   Logical Maximum (0x03FF = 1023)
    0x19, 0x00,       //   Usage Minimum (0x0000)
    0x2A, 0xFF, 0x03, //   Usage Maximum (0x03FF = 1023)
    0x75, 0x10,       //   Report Size (16)
    0x95, 0x01,       //   Report Count (1)
    0x81, 0x00,       //   Input (Data, Array, Absolute)
    0xC0,             // End Collection (Application)
];

// ============================================================================
// Pure-Rust Virtual HID State Machine & Report Builders
// ============================================================================

/// Encoded keyboard or consumer HID report emitted by [`VirtualHidState::apply_kvm_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HidReport {
    Keyboard([u8; 9]),
    Consumer([u8; 3]),
}

impl HidReport {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Keyboard(b) => b,
            Self::Consumer(b) => b,
        }
    }
}

/// Splits an arbitrary `(dx, dy)` relative motion (or scroll) into `-127..=127` chunks so fast
/// swipes never overflow 8-bit signed HID fields while preserving the exact total sum.
pub(crate) fn chunk_rel_deltas(mut dx: i32, mut dy: i32) -> Vec<(i8, i8)> {
    let mut chunks = Vec::new();
    while dx != 0 || dy != 0 {
        let step_x = dx.clamp(-127, 127) as i8;
        let step_y = dy.clamp(-127, 127) as i8;
        chunks.push((step_x, step_y));
        dx -= i32::from(step_x);
        dy -= i32::from(step_y);
    }
    chunks
}

/// Maps wire mouse button (`1=Left, 2=Right, 3=Middle, 4=Back, 5=Forward`) to its HID bitmask.
pub(crate) fn wire_button_to_hid_bit(button: u8) -> u8 {
    match button {
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4 => 1 << 3,
        5 => 1 << 4,
        _ => 0,
    }
}

/// Live virtual HID state tracked inside [`UhidVirtualDevice`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct VirtualHidState {
    pub buttons: u8,
    pub explicit_modifiers: u8,
    pub modifiers: u8,
    pub keys: [u8; 6],
    pub consumer_usage: u16,
    scroll_rem_x_q4: i32,
    scroll_rem_y_q4: i32,
}

impl VirtualHidState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn mouse_report(&self, dx: i8, dy: i8, wheel: i8, ac_pan: i8) -> [u8; 6] {
        [
            REPORT_ID_MOUSE,
            self.buttons,
            dx as u8,
            dy as u8,
            wheel as u8,
            ac_pan as u8,
        ]
    }

    pub(crate) fn keyboard_report(&self) -> [u8; 9] {
        [
            REPORT_ID_KEYBOARD,
            self.modifiers,
            0x00,
            self.keys[0],
            self.keys[1],
            self.keys[2],
            self.keys[3],
            self.keys[4],
            self.keys[5],
        ]
    }

    pub(crate) fn consumer_report(&self) -> [u8; 3] {
        let [lo, hi] = self.consumer_usage.to_le_bytes();
        [REPORT_ID_CONSUMER, lo, hi]
    }

    /// Updates pressed mouse button state and returns the Report ID 1 bytes.
    pub(crate) fn set_mouse_button(&mut self, wire_button: u8, down: bool) -> [u8; 6] {
        let bit = wire_button_to_hid_bit(wire_button);
        if down {
            self.buttons |= bit;
        } else {
            self.buttons &= !bit;
        }
        self.mouse_report(0, 0, 0, 0)
    }

    /// Encodes a potentially large relative `(dx, dy)` swipe as one or more Report ID 1 packets.
    pub(crate) fn encode_mouse_move_rel(&self, dx: i32, dy: i32) -> Vec<[u8; 6]> {
        chunk_rel_deltas(dx, dy)
            .into_iter()
            .map(|(cx, cy)| self.mouse_report(cx, cy, 0, 0))
            .collect()
    }

    /// Accumulates Q4 scroll deltas and emits chunked vertical wheel / horizontal AC Pan reports.
    pub(crate) fn encode_kvm_scroll(
        &mut self,
        dx_q4: i16,
        dy_q4: i16,
        unit: ScrollUnit,
    ) -> Vec<[u8; 6]> {
        let divisor: i32 = match unit {
            ScrollUnit::WheelNotch => 16,
            ScrollUnit::SmoothPixel => 192, // ~12 px per HID wheel step
        };

        self.scroll_rem_x_q4 = self.scroll_rem_x_q4.saturating_add(i32::from(dx_q4));
        self.scroll_rem_y_q4 = self.scroll_rem_y_q4.saturating_add(i32::from(dy_q4));

        let steps_x = self.scroll_rem_x_q4 / divisor;
        let steps_y = self.scroll_rem_y_q4 / divisor;
        self.scroll_rem_x_q4 -= steps_x * divisor;
        self.scroll_rem_y_q4 -= steps_y * divisor;

        self.encode_scroll_steps(steps_y, steps_x)
    }

    /// Encodes integer vertical `wheel` and horizontal `ac_pan` steps into chunked Report ID 1 packets.
    pub(crate) fn encode_scroll_steps(&self, wheel: i32, ac_pan: i32) -> Vec<[u8; 6]> {
        chunk_rel_deltas(wheel, ac_pan)
            .into_iter()
            .map(|(cw, cp)| self.mouse_report(0, 0, cw, cp))
            .collect()
    }

    /// Presses a Usage Page `0x07` keycode (modifier `0xE0..=0xE7` or 6KRO slot).
    /// Returns `false` if all 6 rollover slots are full (6KRO overflow; active slots preserved).
    pub(crate) fn press_hid_key(&mut self, usage: u8) -> bool {
        if usage == 0 {
            return false;
        }
        if (0xE0..=0xE7).contains(&usage) {
            let bit = 1u8 << (usage - 0xE0);
            self.explicit_modifiers |= bit;
            self.modifiers = self.explicit_modifiers;
            return true;
        }
        if self.keys.contains(&usage) {
            return true;
        }
        for slot in &mut self.keys {
            if *slot == 0 {
                *slot = usage;
                return true;
            }
        }
        false
    }

    /// Releases a Usage Page `0x07` keycode (modifier `0xE0..=0xE7` or 6KRO slot, compacting left).
    pub(crate) fn release_hid_key(&mut self, usage: u8) -> bool {
        if usage == 0 {
            return false;
        }
        if (0xE0..=0xE7).contains(&usage) {
            let bit = 1u8 << (usage - 0xE0);
            self.explicit_modifiers &= !bit;
            self.modifiers = self.explicit_modifiers;
            return true;
        }
        if let Some(pos) = self.keys.iter().position(|&k| k == usage) {
            for i in pos..5 {
                self.keys[i] = self.keys[i + 1];
            }
            self.keys[5] = 0;
            return true;
        }
        false
    }

    /// Applies a `KvmOp::KeyEvent` (both Usage Page `0x07` Keyboard and `0x0C` Consumer).
    pub(crate) fn apply_kvm_key(
        &mut self,
        hid_page: u16,
        hid_usage: u16,
        down: bool,
        mods: u16,
    ) -> Option<HidReport> {
        match hid_page {
            HID_PAGE_KEYBOARD => {
                if hid_usage > 0xFF {
                    return None;
                }
                let code = hid_usage as u8;
                if (0xE0..=0xE7).contains(&code) {
                    if down {
                        self.press_hid_key(code);
                    } else {
                        self.release_hid_key(code);
                    }
                } else {
                    let wire_mods = (mods & 0xFF) as u8;
                    if wire_mods != 0 {
                        self.modifiers = wire_mods;
                    } else {
                        self.modifiers = self.explicit_modifiers;
                    }
                    if down {
                        let _ = self.press_hid_key(code);
                    } else {
                        let _ = self.release_hid_key(code);
                    }
                }
                Some(HidReport::Keyboard(self.keyboard_report()))
            }
            HID_PAGE_CONSUMER => {
                if down {
                    self.consumer_usage = hid_usage;
                } else if self.consumer_usage == hid_usage || hid_usage == 0 {
                    self.consumer_usage = 0;
                }
                Some(HidReport::Consumer(self.consumer_report()))
            }
            _ => None,
        }
    }

    /// Clears all live state and returns all-zero reports for all 3 Report IDs (`Mouse`, `Keyboard`, `Consumer`).
    pub(crate) fn release_all(&mut self) -> ([u8; 6], [u8; 9], [u8; 3]) {
        self.buttons = 0;
        self.explicit_modifiers = 0;
        self.modifiers = 0;
        self.keys = [0u8; 6];
        self.consumer_usage = 0;
        self.scroll_rem_x_q4 = 0;
        self.scroll_rem_y_q4 = 0;
        (
            self.mouse_report(0, 0, 0, 0),
            self.keyboard_report(),
            self.consumer_report(),
        )
    }
}

// ============================================================================
// `/dev/uhid` Kernel Device Driver
// ============================================================================

#[cfg(unix)]
const UHID_DEV_PATH: &[u8] = b"/dev/uhid\0";

#[cfg(unix)]
struct UhidFd {
    fd: libc::c_int,
}

#[cfg(unix)]
impl UhidFd {
    fn open() -> std::io::Result<Self> {
        let fd = unsafe {
            libc::open(
                UHID_DEV_PATH.as_ptr().cast::<libc::c_char>(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    fn write_event(&self, ev: &UhidEvent) -> std::io::Result<()> {
        let bytes = ev.as_bytes();
        loop {
            let ret = unsafe {
                libc::write(
                    self.fd,
                    bytes.as_ptr().cast::<libc::c_void>(),
                    bytes.len() as libc::size_t,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if (ret as usize) != bytes.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    format!(
                        "short /dev/uhid write: wrote {ret} of {} bytes",
                        bytes.len()
                    ),
                ));
            }
            return Ok(());
        }
    }
}

#[cfg(unix)]
impl Drop for UhidFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

#[cfg(not(unix))]
struct UhidFd;

#[cfg(not(unix))]
impl UhidFd {
    fn open() -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "/dev/uhid is only available on Linux/Android",
        ))
    }

    fn write_event(&self, _ev: &UhidEvent) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "/dev/uhid is only available on Linux/Android",
        ))
    }
}

/// Checks whether `/dev/uhid` can be opened for read/write (tests both DAC `uhid` group & SELinux).
fn probe_uhid_writable() -> bool {
    UhidFd::open().is_ok()
}

/// Live Linux `/dev/uhid` composite virtual HID device (`LANX Virtual Keyboard+Mouse`).
///
/// Sends `UHID_CREATE2` upon creation, emits `UHID_INPUT2` reports for mouse/keyboard/consumer
/// input, and automatically releases all keys/buttons + sends `UHID_DESTROY` on `Drop`.
pub(crate) struct UhidVirtualDevice {
    fd: UhidFd,
    state: VirtualHidState,
}

impl UhidVirtualDevice {
    pub(crate) fn open() -> std::io::Result<Self> {
        let fd = UhidFd::open()?;
        let create = UhidCreate2Req::new(
            "LANX Virtual Keyboard+Mouse",
            "lanx/uhid0",
            "lanx-virtual-hid-01",
            BUS_VIRTUAL,
            0x1D6B, // Linux Foundation virtual vendor ID
            0x5269, // LANX mnemonic product ID
            0x0100,
            0,
            COMPOSITE_HID_REPORT_DESC,
        )?;
        let ev = UhidEvent::create2(create);
        fd.write_event(&ev)?;
        tracing::info!(
            rd_size = COMPOSITE_HID_REPORT_DESC.len(),
            "registered /dev/uhid composite device 'LANX Virtual Keyboard+Mouse'"
        );
        Ok(Self {
            fd,
            state: VirtualHidState::new(),
        })
    }

    fn send_report(&self, report: &[u8]) -> std::io::Result<()> {
        let ev = UhidEvent::input2(report)?;
        self.fd.write_event(&ev)
    }

    pub(crate) fn wake_pointer(&self) -> std::io::Result<()> {
        // Android's InputReader/SurfaceFlinger unhides the hardware cursor upon relative motion.
        let r1 = self.state.mouse_report(1, 0, 0, 0);
        let r2 = self.state.mouse_report(-1, 0, 0, 0);
        self.send_report(&r1)?;
        self.send_report(&r2)
    }

    pub(crate) fn mouse_move_rel(&mut self, dx: i32, dy: i32) -> std::io::Result<()> {
        for report in self.state.encode_mouse_move_rel(dx, dy) {
            self.send_report(&report)?;
        }
        Ok(())
    }

    pub(crate) fn mouse_button(&mut self, wire_button: u8, down: bool) -> std::io::Result<()> {
        let report = self.state.set_mouse_button(wire_button, down);
        self.send_report(&report)
    }

    pub(crate) fn mouse_scroll_kvm(
        &mut self,
        dx_q4: i16,
        dy_q4: i16,
        unit: ScrollUnit,
    ) -> std::io::Result<()> {
        for report in self.state.encode_kvm_scroll(dx_q4, dy_q4, unit) {
            self.send_report(&report)?;
        }
        Ok(())
    }

    pub(crate) fn mouse_scroll_steps(&mut self, wheel: i32, ac_pan: i32) -> std::io::Result<()> {
        for report in self.state.encode_scroll_steps(wheel, ac_pan) {
            self.send_report(&report)?;
        }
        Ok(())
    }

    pub(crate) fn key_event(
        &mut self,
        hid_page: u16,
        hid_usage: u16,
        down: bool,
        mods: u16,
    ) -> std::io::Result<()> {
        if let Some(report) = self.state.apply_kvm_key(hid_page, hid_usage, down, mods) {
            self.send_report(report.as_slice())?;
        }
        Ok(())
    }

    pub(crate) fn tap_chord(&mut self, chord: &hid::KeyChord) -> std::io::Result<()> {
        let mods = chord.modifiers.bits();
        self.key_event(chord.hid_page, chord.hid_usage, true, mods)?;
        self.key_event(chord.hid_page, chord.hid_usage, false, 0)
    }

    pub(crate) fn type_ascii_text(&mut self, text: &str) -> std::io::Result<bool> {
        // Verify every character can be represented cleanly over HID first.
        let mut strokes = Vec::with_capacity(text.len());
        for ch in text.chars() {
            match ascii_to_hid(ch) {
                Some(pair) => strokes.push(pair),
                None => return Ok(false),
            }
        }
        for (mods, usage) in strokes {
            self.key_event(HID_PAGE_KEYBOARD, u16::from(usage), true, u16::from(mods))?;
            self.key_event(HID_PAGE_KEYBOARD, u16::from(usage), false, 0)?;
        }
        Ok(true)
    }

    pub(crate) fn release_all(&mut self) -> std::io::Result<()> {
        let (mouse_zero, kbd_zero, consumer_zero) = self.state.release_all();
        self.send_report(&mouse_zero)?;
        self.send_report(&kbd_zero)?;
        self.send_report(&consumer_zero)
    }
}

impl Drop for UhidVirtualDevice {
    fn drop(&mut self) {
        let _ = self.release_all();
        let _ = self.fd.write_event(&UhidEvent::destroy());
    }
}

// ============================================================================
// Virtual Cursor & UHID Lazy Slot
// ============================================================================

const UHID_RETRY_COOLDOWN: Duration = Duration::from_secs(30);

enum UhidSlot {
    Uninitialized,
    Ready(UhidVirtualDevice),
    Unavailable { last_attempt: Instant },
}

impl UhidSlot {
    fn is_ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }

    fn get_or_init(&mut self) -> Option<&mut UhidVirtualDevice> {
        let should_try = match self {
            Self::Ready(_) => false,
            Self::Uninitialized => true,
            Self::Unavailable { last_attempt } => last_attempt.elapsed() >= UHID_RETRY_COOLDOWN,
        };

        if should_try {
            match UhidVirtualDevice::open() {
                Ok(dev) => *self = Self::Ready(dev),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "/dev/uhid unavailable; falling back to Android shell `input` commands"
                    );
                    *self = Self::Unavailable {
                        last_attempt: Instant::now(),
                    };
                }
            }
        }

        match self {
            Self::Ready(dev) => Some(dev),
            _ => None,
        }
    }
}

/// AOSP `VelocityControl` parameters reported by `dumpsys input`
/// (`PointerVelocityControlParameters: scale=1.000, lowThreshold=500.000, highThreshold=3000.000, acceleration=3.000`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PointerVelocityParams {
    pub scale: f64,
    pub low_threshold: f64,
    pub high_threshold: f64,
    pub acceleration: f64,
}

impl Default for PointerVelocityParams {
    fn default() -> Self {
        Self {
            scale: 1.0,
            low_threshold: 500.0,
            high_threshold: 3000.0,
            acceleration: 3.0,
        }
    }
}

impl PointerVelocityParams {
    fn multiplier_for_speed(&self, speed_px_per_sec: f64) -> f64 {
        let base = self.scale.max(0.05);
        let accel = self.acceleration.max(1.0);
        if speed_px_per_sec <= self.low_threshold {
            base
        } else if speed_px_per_sec >= self.high_threshold
            || self.high_threshold <= self.low_threshold
        {
            base * accel
        } else {
            let frac =
                (speed_px_per_sec - self.low_threshold) / (self.high_threshold - self.low_threshold);
            base * (1.0 + frac * (accel - 1.0))
        }
    }
}

#[derive(Clone, Debug)]
struct CursorTracker {
    fx: f64,
    fy: f64,
    width: u32,
    height: u32,
    vel_params: PointerVelocityParams,
    samples: VecDeque<(Instant, f64, f64)>,
    cum_dx: f64,
    cum_dy: f64,
}

impl Default for CursorTracker {
    fn default() -> Self {
        Self {
            fx: 540.0,
            fy: 1200.0,
            width: 1080,
            height: 2400,
            vel_params: PointerVelocityParams::default(),
            samples: VecDeque::with_capacity(16),
            cum_dx: 0.0,
            cum_dy: 0.0,
        }
    }
}

impl CursorTracker {
    fn set_bounds(&mut self, width: u32, height: u32) -> bool {
        if width > 0 && height > 0 {
            let changed = self.width != width || self.height != height;
            self.width = width;
            self.height = height;
            self.clamp();
            changed
        } else {
            false
        }
    }

    fn set_vel_params(&mut self, params: PointerVelocityParams) {
        self.vel_params = params;
    }

    fn clamp(&mut self) {
        let max_x = self.width.saturating_sub(1) as f64;
        let max_y = self.height.saturating_sub(1) as f64;
        self.fx = self.fx.clamp(0.0, max_x);
        self.fy = self.fy.clamp(0.0, max_y);
    }

    /// Plain 1:1 relative move (used by deterministic synthetic/unit tests).
    fn move_rel(&mut self, dx: i32, dy: i32) -> (i32, i32) {
        self.fx += f64::from(dx);
        self.fy += f64::from(dy);
        self.cum_dx += f64::from(dx);
        self.cum_dy += f64::from(dy);
        self.clamp();
        self.pos()
    }

    /// Relative move mirroring Android AOSP `PointerVelocityControl` acceleration so our
    /// tracked coordinates stay aligned with Android's real visible pointer even during fast flicks.
    fn move_rel_with_accel(&mut self, dx: i32, dy: i32, now: Instant) -> (i32, i32) {
        const STOP_TIME: Duration = Duration::from_millis(200);
        const WINDOW: Duration = Duration::from_millis(80);

        if let Some((last_ts, _, _)) = self.samples.back().copied() {
            if now.saturating_duration_since(last_ts) > STOP_TIME {
                self.samples.clear();
            }
        }

        let fdx = f64::from(dx);
        let fdy = f64::from(dy);
        self.samples.push_back((now, fdx, fdy));
        while self.samples.len() > 16 {
            self.samples.pop_front();
        }
        while self.samples.len() > 2 {
            if let Some((oldest_ts, _, _)) = self.samples.front().copied() {
                if now.saturating_duration_since(oldest_ts) > WINDOW {
                    self.samples.pop_front();
                    continue;
                }
            }
            break;
        }

        let mult = if self.samples.len() >= 2 {
            let oldest_ts = self.samples.front().expect("len >= 2").0;
            let dt_sec = now.saturating_duration_since(oldest_ts).as_secs_f64().max(0.004);
            let mut sum_x = 0.0;
            let mut sum_y = 0.0;
            for &(_, sx, sy) in &self.samples {
                sum_x += sx;
                sum_y += sy;
            }
            let speed = (sum_x / dt_sec).hypot(sum_y / dt_sec);
            self.vel_params.multiplier_for_speed(speed)
        } else {
            self.vel_params.scale.max(0.05)
        };

        let step_x = fdx * mult;
        let step_y = fdy * mult;
        self.cum_dx += step_x;
        self.cum_dy += step_y;
        self.fx += step_x;
        self.fy += step_y;
        self.clamp();
        self.pos()
    }

    fn cum_displacement(&self) -> (f64, f64) {
        (self.cum_dx, self.cum_dy)
    }

    /// Snaps tracked cursor to Android's ground-truth OS pointer coordinates parsed from
    /// `dumpsys input`, compensating for motion that occurred while the async query ran.
    fn apply_ground_truth(&mut self, real_x: f64, real_y: f64, cum_at_start: (f64, f64)) {
        let delta_x = self.cum_dx - cum_at_start.0;
        let delta_y = self.cum_dy - cum_at_start.1;
        // `dumpsys input` snapshots InputDispatcher roughly mid-call, so compensate half the
        // concurrent displacement if moving, or snap to exact 0.01 px when stationary.
        self.fx = real_x + 0.5 * delta_x;
        self.fy = real_y + 0.5 * delta_y;
        self.clamp();
    }

    fn move_abs_px(&mut self, x: i32, y: i32) -> (i32, i32, i32, i32) {
        let (prev_x, prev_y) = self.pos();
        self.fx = f64::from(x);
        self.fy = f64::from(y);
        self.clamp();
        let (nx, ny) = self.pos();
        (nx - prev_x, ny - prev_y, nx, ny)
    }

    fn move_abs_norm(&mut self, norm_x: u16, norm_y: u16) -> (i32, i32, i32, i32) {
        let target_x = scale_norm_u16(norm_x, self.width);
        let target_y = scale_norm_u16(norm_y, self.height);
        self.move_abs_px(target_x, target_y)
    }

    #[allow(dead_code)]
    fn enter_edge(&mut self, edge: ScreenEdge, pos_norm: u16) -> (i32, i32) {
        let max_x = self.width.saturating_sub(1) as i32;
        let max_y = self.height.saturating_sub(1) as i32;
        let (x, y) = match edge {
            ScreenEdge::Left => (0, scale_norm_u16(pos_norm, self.height)),
            ScreenEdge::Right => (max_x, scale_norm_u16(pos_norm, self.height)),
            ScreenEdge::Top => (scale_norm_u16(pos_norm, self.width), 0),
            ScreenEdge::Bottom => (scale_norm_u16(pos_norm, self.width), max_y),
            ScreenEdge::Hotkey => (max_x / 2, max_y / 2),
        };
        self.fx = f64::from(x);
        self.fy = f64::from(y);
        self.clamp();
        self.pos()
    }

    fn pos(&self) -> (i32, i32) {
        (self.fx.round() as i32, self.fy.round() as i32)
    }
}

fn scale_norm_u16(norm: u16, extent: u32) -> i32 {
    if extent <= 1 {
        return 0;
    }
    let max_coord = u64::from(extent - 1);
    ((u64::from(norm) * max_coord + 32767) / 65535) as i32
}

// ============================================================================
// AndroidPlatform Implementation
// ============================================================================

pub struct AndroidPlatform {
    next_trace_id: AtomicU32,
    fallback_clipboard: Mutex<ClipboardPayload>,
    uhid: Mutex<UhidSlot>,
    cursor: Arc<Mutex<CursorTracker>>,
    cursor_sync_in_flight: Arc<AtomicBool>,
    last_cursor_sync: Arc<Mutex<Option<Instant>>>,
    static_props: Mutex<Option<(String, Option<String>)>>,
    battery_cache: Mutex<Option<(Instant, Option<u8>)>>,
}

impl AndroidPlatform {
    pub fn new() -> Self {
        Self {
            next_trace_id: AtomicU32::new(1),
            fallback_clipboard: Mutex::new(ClipboardPayload::from_text("")),
            uhid: Mutex::new(UhidSlot::Uninitialized),
            cursor: Arc::new(Mutex::new(CursorTracker::default())),
            cursor_sync_in_flight: Arc::new(AtomicBool::new(false)),
            last_cursor_sync: Arc::new(Mutex::new(None)),
            static_props: Mutex::new(None),
            battery_cache: Mutex::new(None),
        }
    }

    /// Spawns a non-blocking background `dumpsys input` query to lock `CursorTracker` onto
    /// Android's real visible mouse cursor (`hoveringPointers` / `touchingPointers`) and
    /// device-native `PointerVelocityControlParameters`. Never blocks the KVM hot path.
    fn spawn_cursor_sync_if_needed(&self, force: bool) {
        const MIN_SYNC_INTERVAL: Duration = Duration::from_millis(180);

        if !force {
            let guard = self.last_cursor_sync.lock().expect("last_cursor_sync lock");
            if let Some(last) = *guard {
                if last.elapsed() < MIN_SYNC_INTERVAL {
                    return;
                }
            }
        }

        if self
            .cursor_sync_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let cum_start = self.cursor.lock().expect("cursor lock").cum_displacement();
        let cursor = Arc::clone(&self.cursor);
        let in_flight = Arc::clone(&self.cursor_sync_in_flight);
        let last_sync = Arc::clone(&self.last_cursor_sync);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(info) = query_android_input_pointer().await {
                    let mut cur = cursor.lock().expect("cursor lock");
                    if let Some(params) = info.vel_params {
                        cur.set_vel_params(params);
                    }
                    if let Some((width, height)) = info.logical_size {
                        cur.set_bounds(width, height);
                    }
                    if let Some((x, y)) = info.pointer_pos {
                        cur.apply_ground_truth(x, y, cum_start);
                    }
                }
                *last_sync.lock().expect("last_cursor_sync lock") = Some(Instant::now());
                in_flight.store(false, Ordering::Release);
            });
        } else {
            in_flight.store(false, Ordering::Release);
        }
    }

    pub fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Android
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
        let (width, height, dpi) = if let Some(m) = query_android_display_metrics().await {
            let dpi = match m.density_dpi {
                Some(d) => d,
                None => query_android_density().await.unwrap_or(420),
            };
            (m.width, m.height, dpi)
        } else {
            let (w, h) = query_android_display_size().await.unwrap_or((1080, 2400));
            let dpi = query_android_density().await.unwrap_or(420);
            (w, h, dpi)
        };
        let bounds_changed = self
            .cursor
            .lock()
            .expect("cursor lock")
            .set_bounds(width, height);
        if bounds_changed {
            self.spawn_cursor_sync_if_needed(true);
        }

        let scale_factor = (dpi as f64 / 160.0).max(1.0);
        let logical_width = ((width as f64) / scale_factor).round().max(1.0) as u32;
        let logical_height = ((height as f64) / scale_factor).round().max(1.0) as u32;
        Ok(vec![DisplayInfo {
            index: 0,
            name: "Internal Display".to_string(),
            width,
            height,
            logical_width,
            logical_height,
            scale_factor,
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
        let cached_props = {
            self.static_props
                .lock()
                .expect("static_props lock")
                .clone()
        };
        let (release, model) = match cached_props {
            Some(cached) => cached,
            None => {
                let rel = query_android_prop("ro.build.version.release")
                    .await
                    .unwrap_or_else(|| "unknown".to_string());
                let mdl = query_android_prop("ro.product.model").await;
                *self.static_props.lock().expect("static_props lock") =
                    Some((rel.clone(), mdl.clone()));
                (rel, mdl)
            }
        };

        let name = if !device_name.trim().is_empty() {
            device_name.to_string()
        } else if let Some(m) = model.as_deref() {
            m.to_string()
        } else {
            system_hostname()
        };

        let os_version = match model {
            Some(ref m) => format!("Android {release} ({m})"),
            None => format!("Android {release}"),
        };

        let displays = self.displays().await?;

        let cached_battery = {
            let guard = self.battery_cache.lock().expect("battery_cache lock");
            guard.and_then(|(ts, pct)| {
                if ts.elapsed() < Duration::from_secs(30) {
                    Some(pct)
                } else {
                    None
                }
            })
        };
        let battery_percent = match cached_battery {
            Some(pct) => pct,
            None => {
                let pct = query_android_battery_percent().await;
                *self.battery_cache.lock().expect("battery_cache lock") =
                    Some((Instant::now(), pct));
                pct
            }
        };
        let uhid_already_ready = self.uhid.lock().expect("uhid lock").is_ready();
        let uhid_available = uhid_already_ready || probe_uhid_writable();

        Ok(DeviceInfoSnapshot {
            node_id,
            device_name: name,
            platform: PlatformKind::Android,
            os_version,
            app_version: app_version.to_string(),
            displays,
            battery_percent,
            local_ips: Vec::new(),
            permissions: PermissionsStatus {
                accessibility: None,
                screen_recording: Some(true),
                uhid_available: Some(uhid_available),
            },
        })
    }

    pub async fn clipboard_get(
        &self,
        _preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        // Primary: Android 13+ `cmd clipboard get-text`.
        if let Ok(out) = Command::new("cmd")
            .args(["clipboard", "get-text"])
            .output()
            .await
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                let payload = ClipboardPayload::from_text(text);
                *self.fallback_clipboard.lock().expect("clip lock") = payload.clone();
                return Ok(payload);
            }
        }

        // Secondary: Android 10-12 `service call clipboard` Parcel fallback.
        if let Ok(out) = Command::new("service")
            .args(["call", "clipboard", "2", "i32", "0", "s16", "com.android.shell"])
            .output()
            .await
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Some(text) = parse_service_call_clipboard_parcel(&stdout) {
                    let payload = ClipboardPayload::from_text(text);
                    *self.fallback_clipboard.lock().expect("clip lock") = payload.clone();
                    return Ok(payload);
                }
            }
        }

        Ok(self.fallback_clipboard.lock().expect("clip lock").clone())
    }

    pub async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError> {
        *self.fallback_clipboard.lock().expect("clip lock") = payload.clone();
        if payload.format == ClipboardFormat::Text {
            if let Ok(text) = String::from_utf8(payload.data) {
                match Command::new("cmd")
                    .args(["clipboard", "set-text", &text])
                    .output()
                    .await
                {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        tracing::debug!(
                            status = ?out.status.code(),
                            stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                            "`cmd clipboard set-text` unavailable; updated in-memory fallback clipboard"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "`cmd clipboard set-text` failed to spawn; updated in-memory fallback clipboard"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn screenshot(
        &self,
        _display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        // Zero-temp-file PNG streaming straight from `screencap -p` stdout.
        let output = Command::new("screencap")
            .arg("-p")
            .output()
            .await
            .map_err(LanxError::Io)?;

        if !output.status.success() || output.stdout.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(LanxError::Other(format!(
                "Android screencap failed: {}",
                stderr.trim()
            )));
        }

        let (png_bytes, native_w, native_h, img_w, img_h) = tokio::task::spawn_blocking(move || {
            downscale_png_if_needed(output.stdout, max_width)
        })
        .await
        .map_err(|e| LanxError::Other(format!("screenshot decode task error: {e}")))??;

        self.cursor
            .lock()
            .expect("cursor lock")
            .set_bounds(native_w, native_h);

        let dpi = query_android_density().await.unwrap_or(420);
        let scale_factor = (dpi as f64 / 160.0).max(1.0);

        Ok(ScreenshotData {
            device: NodeId::default(),
            native_width: native_w,
            native_height: native_h,
            logical_width: ((native_w as f64) / scale_factor).round().max(1.0) as u32,
            logical_height: ((native_h as f64) / scale_factor).round().max(1.0) as u32,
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

            match step.op {
                InputInjectOp::WaitMs => {
                    let ms = step.ms.unwrap_or(0).min(30_000);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                }
                InputInjectOp::MoveRel => {
                    let dx = step.dx.unwrap_or(0);
                    let dy = step.dy.unwrap_or(0);
                    self.cursor.lock().expect("cursor lock").move_rel(dx, dy);
                    let mut guard = self.uhid.lock().expect("uhid lock");
                    if let Some(dev) = guard.get_or_init() {
                        let _ = dev.mouse_move_rel(dx, dy);
                    }
                }
                InputInjectOp::MoveAbs => {
                    if let (Some(x), Some(y)) = (step.x, step.y) {
                        let (dx, dy) = {
                            let mut cur = self.cursor.lock().expect("cursor lock");
                            let (dx, dy, _, _) = if step.normalized {
                                cur.move_abs_norm(
                                    x.clamp(0, 65535) as u16,
                                    y.clamp(0, 65535) as u16,
                                )
                            } else {
                                cur.move_abs_px(x, y)
                            };
                            (dx, dy)
                        };
                        let mut guard = self.uhid.lock().expect("uhid lock");
                        if let Some(dev) = guard.get_or_init() {
                            let _ = dev.mouse_move_rel(dx, dy);
                        }
                    }
                }
                InputInjectOp::Click => {
                    if let (Some(x), Some(y)) = (step.x, step.y) {
                        // Absolute screen coordinates: use native Android `input tap` for Left click
                        // so touch UI elements activate cleanly without cursor drift.
                        let (px, py) = {
                            let mut cur = self.cursor.lock().expect("cursor lock");
                            let (_, _, px, py) = if step.normalized {
                                cur.move_abs_norm(
                                    x.clamp(0, 65535) as u16,
                                    y.clamp(0, 65535) as u16,
                                )
                            } else {
                                cur.move_abs_px(x, y)
                            };
                            (px, py)
                        };
                        if step.button == MouseButtonKind::Left {
                            run_shell_input_tap(px, py).await;
                        } else {
                            let wire_btn = step.button.to_wire_u8();
                            let handled = {
                                let mut guard = self.uhid.lock().expect("uhid lock");
                                if let Some(dev) = guard.get_or_init() {
                                    let _ = dev.mouse_button(wire_btn, true);
                                    let _ = dev.mouse_button(wire_btn, false);
                                    true
                                } else {
                                    false
                                }
                            };
                            if !handled {
                                run_shell_mouse_button_fallback(wire_btn, px, py).await;
                            }
                        }
                    } else {
                        let wire_btn = step.button.to_wire_u8();
                        let (px, py) = self.cursor.lock().expect("cursor lock").pos();
                        let handled = {
                            let mut guard = self.uhid.lock().expect("uhid lock");
                            if let Some(dev) = guard.get_or_init() {
                                let _ = dev.mouse_button(wire_btn, true);
                                let _ = dev.mouse_button(wire_btn, false);
                                true
                            } else {
                                false
                            }
                        };
                        if !handled {
                            run_shell_mouse_button_fallback(wire_btn, px, py).await;
                        }
                    }
                }
                InputInjectOp::Button => {
                    let wire_btn = step.button.to_wire_u8();
                    let down = step.down.unwrap_or(true);
                    let (px, py) = self.cursor.lock().expect("cursor lock").pos();
                    let handled = {
                        let mut guard = self.uhid.lock().expect("uhid lock");
                        if let Some(dev) = guard.get_or_init() {
                            let _ = dev.mouse_button(wire_btn, down);
                            true
                        } else {
                            false
                        }
                    };
                    if !handled && down {
                        run_shell_mouse_button_fallback(wire_btn, px, py).await;
                    }
                }
                InputInjectOp::Scroll => {
                    let dx = step.dx.unwrap_or(0);
                    let dy = step.dy.unwrap_or(0);
                    let handled = {
                        let mut guard = self.uhid.lock().expect("uhid lock");
                        if let Some(dev) = guard.get_or_init() {
                            let _ = dev.mouse_scroll_steps(dy, dx);
                            true
                        } else {
                            false
                        }
                    };
                    if !handled {
                        let (px, py) = self.cursor.lock().expect("cursor lock").pos();
                        run_shell_scroll_fallback(px, py, dx, dy).await;
                    }
                }
                InputInjectOp::KeyChord | InputInjectOp::KeyTap => {
                    if let Some(chord_str) = &step.chord {
                        let chord = hid::parse_chord(chord_str).map_err(|e| {
                            LanxError::invalid_request(format!("invalid chord '{chord_str}': {e}"))
                        })?;
                        let handled = {
                            let mut guard = self.uhid.lock().expect("uhid lock");
                            if let Some(dev) = guard.get_or_init() {
                                let _ = dev.tap_chord(&chord);
                                true
                            } else {
                                false
                            }
                        };
                        if !handled {
                            run_shell_chord_fallback(&chord).await;
                        }
                    }
                }
                InputInjectOp::Text => {
                    if let Some(text) = &step.text {
                        let typed_via_uhid = {
                            let mut guard = self.uhid.lock().expect("uhid lock");
                            if let Some(dev) = guard.get_or_init() {
                                dev.type_ascii_text(text).unwrap_or(false)
                            } else {
                                false
                            }
                        };
                        if !typed_via_uhid {
                            run_shell_input_text(text).await;
                        }
                    }
                }
            }
        }

        Ok(trace_ids)
    }

    pub async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        match op {
            KvmOp::MouseMoveRel { dx, dy, .. } => {
                let dx_i32 = i32::from(*dx);
                let dy_i32 = i32::from(*dy);
                let pos = self
                    .cursor
                    .lock()
                    .expect("cursor lock")
                    .move_rel_with_accel(dx_i32, dy_i32, Instant::now());
                let mut guard = self.uhid.lock().expect("uhid lock");
                if let Some(dev) = guard.get_or_init() {
                    if let Err(err) = dev.mouse_move_rel(dx_i32, dy_i32) {
                        tracing::debug!(error = %err, "uhid MouseMoveRel write failed");
                    }
                }
                drop(guard);
                self.spawn_cursor_sync_if_needed(false);
                Ok(pos)
            }
            KvmOp::MouseMoveAbs { norm_x, norm_y, .. } => {
                let (dx, dy, cx, cy) = self
                    .cursor
                    .lock()
                    .expect("cursor lock")
                    .move_abs_norm(*norm_x, *norm_y);
                let mut guard = self.uhid.lock().expect("uhid lock");
                if let Some(dev) = guard.get_or_init() {
                    if let Err(err) = dev.mouse_move_rel(dx, dy) {
                        tracing::debug!(error = %err, "uhid MouseMoveAbs write failed");
                    }
                }
                Ok((cx, cy))
            }
            KvmOp::MouseButton { button, down, .. } => {
                let pos = self.cursor.lock().expect("cursor lock").pos();
                let handled = {
                    let mut guard = self.uhid.lock().expect("uhid lock");
                    if let Some(dev) = guard.get_or_init() {
                        if let Err(err) = dev.mouse_button(*button, *down) {
                            tracing::debug!(error = %err, "uhid MouseButton write failed");
                        }
                        true
                    } else {
                        false
                    }
                };
                if !handled && *down {
                    run_shell_mouse_button_fallback(*button, pos.0, pos.1).await;
                }
                Ok(pos)
            }
            KvmOp::MouseScroll { dx_q4, dy_q4, unit } => {
                let pos = self.cursor.lock().expect("cursor lock").pos();
                let handled = {
                    let mut guard = self.uhid.lock().expect("uhid lock");
                    if let Some(dev) = guard.get_or_init() {
                        if let Err(err) = dev.mouse_scroll_kvm(*dx_q4, *dy_q4, *unit) {
                            tracing::debug!(error = %err, "uhid MouseScroll write failed");
                        }
                        true
                    } else {
                        false
                    }
                };
                if !handled {
                    let step_x = i32::from(*dx_q4) / 16;
                    let step_y = i32::from(*dy_q4) / 16;
                    if step_x != 0 || step_y != 0 {
                        run_shell_scroll_fallback(pos.0, pos.1, step_x, step_y).await;
                    }
                }
                Ok(pos)
            }
            KvmOp::KeyEvent {
                hid_page,
                hid_usage,
                down,
                mods,
            } => {
                let pos = self.cursor.lock().expect("cursor lock").pos();
                let handled = {
                    let mut guard = self.uhid.lock().expect("uhid lock");
                    if let Some(dev) = guard.get_or_init() {
                        if let Err(err) = dev.key_event(*hid_page, *hid_usage, *down, *mods) {
                            tracing::debug!(error = %err, "uhid KeyEvent write failed");
                        }
                        true
                    } else {
                        false
                    }
                };
                if !handled && *down {
                    if let Some(keycode) = hid_to_android_keycode(*hid_page, *hid_usage) {
                        run_shell_keyevent(keycode).await;
                    }
                }
                Ok(pos)
            }
            KvmOp::EnterScreen { .. } => {
                let mut guard = self.uhid.lock().expect("uhid lock");
                if let Some(dev) = guard.get_or_init() {
                    let _ = dev.wake_pointer();
                }
                drop(guard);
                // Android's relative `/dev/uhid` mouse cannot teleport the visible OS pointer on
                // entry; preserve our real tracked coordinates and immediately trigger an async
                // `dumpsys input` ground-truth sync so moving upward from mid-screen never returns
                // prematurely to the host.
                self.spawn_cursor_sync_if_needed(true);
                Ok(self.cursor.lock().expect("cursor lock").pos())
            }
            KvmOp::LeaveScreen { .. } | KvmOp::ResetAllInputs { .. } => {
                let pos = self.cursor.lock().expect("cursor lock").pos();
                let mut guard = self.uhid.lock().expect("uhid lock");
                if let UhidSlot::Ready(dev) = &mut *guard {
                    if let Err(err) = dev.release_all() {
                        tracing::debug!(error = %err, "uhid release_all write failed");
                    }
                }
                Ok(pos)
            }
            KvmOp::TelemetryAck { .. } | KvmOp::Unknown { .. } => {
                Ok(self.cursor.lock().expect("cursor lock").pos())
            }
        }
    }

    pub fn start_kvm_capture(
        &self,
        _gate: std::sync::Arc<lanx_proto::AtomicKvmGate>,
        _event_tx: tokio::sync::mpsc::UnboundedSender<lanx_proto::CapturedInputEvent>,
    ) -> Result<Box<dyn lanx_proto::KvmCaptureGuard>, LanxError> {
        Ok(Box::new(lanx_proto::NoopCaptureGuard))
    }

    pub fn warp_cursor(&self, _x: i32, _y: i32) -> Result<(), LanxError> {
        // Android `/dev/uhid` relative pointer cannot be warped by the daemon; keep `CursorTracker`
        // aligned to Android's true visible OS pointer instead of overwriting it with synthetic coords.
        Ok(())
    }

    pub fn set_cursor_captured(&self, _captured: bool) -> Result<(), LanxError> {
        Ok(())
    }

    /// Triggers Android MediaScanner on a newly received file so it appears immediately in
    /// Android Files and Gallery apps (`cmd activity broadcast` with `am broadcast` fallback).
    #[allow(dead_code)]
    pub async fn trigger_media_scan(&self, path: &Path) -> Result<(), LanxError> {
        trigger_media_scan(path).await
    }
}

// ============================================================================
// Android system audio (shell app_process, REMOTE_SUBMIX)
// ============================================================================

const ANDROID_AUDIO_DEX: &[u8] = include_bytes!("../assets/lanx_audio_capture.dex");
const AUDIO_DEX_PATH: &str = "/data/local/tmp/lanx-audio-capture.dex";

fn find_app_process() -> Option<&'static str> {
    ["/system/bin/app_process64", "/system/bin/app_process"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
}

fn audio_helper_command(program: &str) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn materialize_audio_dex(path: &Path) -> std::io::Result<()> {
    use std::fs;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = path.symlink_metadata() {
        if meta.is_file()
            && meta.len() == ANDROID_AUDIO_DEX.len() as u64
            && blake3::hash(&fs::read(path)?) == blake3::hash(ANDROID_AUDIO_DEX)
        {
            #[cfg(unix)]
            if meta.permissions().mode() & 0o7777 != 0o644 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
            }
            return Ok(());
        }
    }

    // Publish a complete file even if two requests start together. Never
    // truncate the inode that an existing app_process may have mapped.
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let (tmp, mut file) = loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("dex.{}.{id}.tmp", std::process::id()));
        match fs::File::create_new(&tmp) {
            Ok(file) => break (tmp, file),
            // A killed daemon may have left a staging file with a reused PID.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let result = (|| {
        file.write_all(ANDROID_AUDIO_DEX)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn audio_start_error(reason: impl std::fmt::Display, diagnostics: &str) -> LanxError {
    let diagnostics = diagnostics.trim();
    let separator = if diagnostics.is_empty() { "" } else { "\n" };
    LanxError::Other(format!(
        "Android 音频采集启动失败: {reason}{separator}{diagnostics}"
    ))
}

async fn wait_for_audio_ready<R: AsyncBufRead + Unpin>(
    lines: &mut Split<R>,
) -> Result<(), LanxError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut diagnostics = String::new();
    loop {
        // EOF also covers early process exit. Read to EOF before reporting
        // failure so the last lines of a Java exception are not lost.
        match tokio::time::timeout_at(deadline, lines.next_segment()).await {
            Ok(Ok(Some(line))) => {
                let line = line.strip_suffix(b"\r").unwrap_or(&line);
                if line == b"LANX_AUDIO_READY" {
                    return Ok(());
                }
                if diagnostics.len() < 16 * 1024 {
                    diagnostics.push_str(&String::from_utf8_lossy(line));
                    diagnostics.push('\n');
                }
            }
            Ok(Ok(None)) => return Err(audio_start_error("未收到就绪信号", &diagnostics)),
            Ok(Err(err)) => return Err(audio_start_error(err, &diagnostics)),
            Err(_) => return Err(audio_start_error("等待就绪超时 (4s)", &diagnostics)),
        }
    }
}

async fn read_audio_frames(
    mut stdout: impl AsyncRead + Unpin,
    tx: mpsc::Sender<Vec<u8>>,
    stopped: Arc<AtomicBool>,
) {
    let mut frame = [0u8; AUDIO_FRAME_PCM_BYTES];
    while !stopped.load(Ordering::Acquire) {
        if let Err(err) = stdout.read_exact(&mut frame).await {
            if !stopped.load(Ordering::Acquire) {
                tracing::warn!(%err, "Android audio stream ended");
            }
            break;
        }
        // A slow network consumer must never back up the PCM pipe.
        if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(frame.to_vec()) {
            break;
        }
    }
}

struct AndroidAudioCaptureGuard {
    stopped: Arc<AtomicBool>,
    child: Mutex<Option<Child>>,
}

fn wait_for_volume_command(mut child: std::process::Child, timeout: Duration) -> Result<(), LanxError> {
    let deadline = Instant::now() + timeout;
    let error = loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(LanxError::Other(format!("Android 媒体静音失败 ({status})")));
            }
            Ok(None) if Instant::now() >= deadline => {
                break LanxError::Timeout("Android 媒体静音超时".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(err) => break err.into(),
        }
    };
    // Never wait indefinitely for a stuck service call, even after sending SIGKILL.
    let _ = child.kill();
    let _ = std::thread::Builder::new().spawn(move || child.wait());
    Err(error)
}

impl AudioCaptureGuard for AndroidAudioCaptureGuard {
    fn mute_system_output(&self) -> Result<(), LanxError> {
        let launch = |program: &str| {
            std::process::Command::new(program)
                .args(["media_session", "volume", "--stream", "3", "--set", "0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        };
        let child = launch("/system/bin/cmd").or_else(|_| launch("cmd"))?;
        wait_for_volume_command(child, Duration::from_millis(1500))
    }

    fn stop(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(mut child) = self.child.lock().expect("Android audio child").take() {
            // start_kill sends SIGKILL synchronously on Unix. Only reaping
            // runs in the background, outside the audio service's lock.
            if let Err(err) = child.start_kill() {
                tracing::warn!(%err, "could not terminate Android audio helper");
            }
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let _ = child.wait().await;
                });
            }
        }
    }

    fn set_mute_local_speaker(&self, _mute: bool) -> Result<(), LanxError> {
        // REMOTE_SUBMIX controls local routing for the lifetime of the record.
        Ok(())
    }
}

impl Drop for AndroidAudioCaptureGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

impl AndroidPlatform {
    pub(crate) fn audio_capture_supported(&self) -> bool {
        find_app_process().is_some()
    }

    pub(crate) async fn start_audio_capture(
        &self,
        opts: AudioCaptureOptions,
    ) -> Result<AudioCaptureStart, LanxError> {
        if (opts.sample_rate_hz, opts.channels, opts.frame_ms)
            != (AUDIO_SAMPLE_RATE_HZ, AUDIO_CHANNELS, AUDIO_FRAME_MS)
        {
            return Err(LanxError::invalid_request("expected 48 kHz stereo, 5 ms"));
        }
        let app_process =
            find_app_process().ok_or_else(|| audio_start_error("找不到 app_process", ""))?;
        let dex_path = Path::new(AUDIO_DEX_PATH);
        tokio::task::spawn_blocking(move || materialize_audio_dex(dex_path))
            .await
            .map_err(|err| audio_start_error(err, ""))?
            .map_err(|err| audio_start_error(err, AUDIO_DEX_PATH))?;

        let mut child = audio_helper_command(app_process)
            .env("CLASSPATH", dex_path)
            .args(["/", "LanxAudioCapture"])
            .spawn()
            .map_err(|err| audio_start_error(err, app_process))?;
        let stdout = child.stdout.take().expect("piped stdout");
        // Split bytes so even non-UTF-8 diagnostics from a ROM keep draining.
        let mut lines = BufReader::new(child.stderr.take().expect("piped stderr")).split(b'\n');
        wait_for_audio_ready(&mut lines).await?;
        // Keep the same buffered reader so diagnostics following READY in
        // the same OS read are preserved.
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_segment().await {
                tracing::warn!(line = %String::from_utf8_lossy(&line), "Android audio helper");
            }
        });

        let stopped = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(read_audio_frames(stdout, tx, Arc::clone(&stopped)));
        Ok(AudioCaptureStart {
            rx,
            guard: Box::new(AndroidAudioCaptureGuard {
                stopped,
                child: Mutex::new(Some(child)),
            }),
            actual_muted_local: true,
        })
    }
}

/// Broadcasts `android.intent.action.MEDIA_SCANNER_SCAN_FILE` for `path` so files written under
/// `/sdcard/Download/Lanx/` become visible immediately in Android Files and Gallery.
#[allow(dead_code)]
pub async fn trigger_media_scan(path: &Path) -> Result<(), LanxError> {
    let uri = format_media_scan_uri(path);
    let primary = Command::new("cmd")
        .args([
            "activity",
            "broadcast",
            "-a",
            "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
            "-d",
            &uri,
        ])
        .output()
        .await;

    if let Ok(out) = primary {
        if out.status.success() {
            tracing::debug!(uri = %uri, "triggered Android media scan via cmd activity");
            return Ok(());
        }
    }

    let fallback = Command::new("am")
        .args([
            "broadcast",
            "-a",
            "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
            "-d",
            &uri,
        ])
        .output()
        .await
        .map_err(LanxError::Io)?;

    if !fallback.status.success() {
        let stderr = String::from_utf8_lossy(&fallback.stderr);
        return Err(LanxError::Other(format!(
            "Android media scan broadcast failed for '{uri}': {}",
            stderr.trim()
        )));
    }
    tracing::debug!(uri = %uri, "triggered Android media scan via am broadcast");
    Ok(())
}

/// Formats a filesystem path into a percent-encoded `file://...` URI for Android media scanner.
#[allow(dead_code)]
pub(crate) fn format_media_scan_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut encoded = String::with_capacity(raw.len() + 8);
    encoded.push_str("file://");
    if !raw.starts_with('/') {
        encoded.push('/');
    }
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut encoded, "%{b:02X}");
            }
        }
    }
    encoded
}

// ============================================================================
// Android Shell Inspection & Fallback Helpers
// ============================================================================

async fn query_android_prop(prop: &str) -> Option<String> {
    Command::new("getprop")
        .arg(prop)
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct AndroidInputPointerInfo {
    pub pointer_pos: Option<(f64, f64)>,
    pub vel_params: Option<PointerVelocityParams>,
    pub logical_size: Option<(u32, u32)>,
}

async fn query_android_input_pointer() -> Option<AndroidInputPointerInfo> {
    let out = Command::new("dumpsys")
        .arg("input")
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    Some(parse_dumpsys_input_pointer(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

type InputDisplayTransform = [[f64; 3]; 2];
const INPUT_DISPLAY_IDENTITY: InputDisplayTransform = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]];

#[derive(Default)]
struct InputDisplayGeometry {
    logical_size: Option<(u32, u32)>,
    transform: Option<InputDisplayTransform>,
}

fn parse_input_display_size(line: &str) -> Option<(u32, u32)> {
    if let Some(size) = line.strip_prefix("logicalSize=") {
        return parse_wxh(size);
    }
    let (width, height) = line.strip_prefix("Width=")?.split_once(',')?;
    let width = width.trim().parse().ok()?;
    let height = height.trim().strip_prefix("Height=")?.trim().parse().ok()?;
    (width > 0 && height > 0).then_some((width, height))
}

fn parse_input_display_transform(
    header: &str,
    mut rows: std::str::Lines<'_>,
) -> Option<InputDisplayTransform> {
    if header.contains("(IDENTITY)") {
        return Some(INPUT_DISPLAY_IDENTITY);
    }

    let mut transform = [[0.0; 3]; 2];
    for row in &mut transform {
        let mut columns = rows.next()?.split_whitespace();
        for entry in row.iter_mut() {
            *entry = columns.next()?.parse::<f64>().ok()?;
            if !entry.is_finite() {
                return None;
            }
        }
        if columns.next().is_some() {
            return None;
        }
    }
    Some(transform)
}

fn parse_input_display_block(output: &str, header: &str) -> InputDisplayGeometry {
    let mut lines = output.lines();
    let mut geometry = InputDisplayGeometry::default();
    let Some(heading) = lines.find(|line| line.trim() == header) else {
        return geometry;
    };
    let indent = heading.len() - heading.trim_start().len();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.starts_with("Windows:")
            || trimmed.starts_with("Display: ")
            || trimmed.starts_with("DisplayViewport[")
        {
            break;
        }
        if let Some(size) = parse_input_display_size(trimmed) {
            geometry.logical_size.get_or_insert(size);
        } else if trimmed.starts_with("Transform (") || trimmed.starts_with("transform (") {
            geometry.transform = geometry
                .transform
                .or_else(|| parse_input_display_transform(trimmed, lines.clone()));
        } else if !trimmed.is_empty() && line.len() - line.trim_start().len() <= indent {
            break;
        }
        if geometry.logical_size.is_some() && geometry.transform.is_some() {
            break;
        }
    }
    geometry
}

fn parse_input_internal_viewport(output: &str) -> Option<((u32, u32), InputDisplayTransform)> {
    let viewport = output.lines().find_map(|line| {
        line.split_once("Viewport INTERNAL: displayId=0,")
            .map(|(_, viewport)| viewport)
    })?;
    let (_, orientation) = viewport.split_once("orientation=")?;
    let (orientation, _) = orientation.split_once(',')?;
    let (_, frame) = viewport.split_once("logicalFrame=[")?;
    let (frame, _) = frame.split_once(']')?;
    let mut coordinates = frame.split(',');
    let mut coordinate = || coordinates.next()?.trim().parse::<i64>().ok();
    let (left, top, right, bottom) = (coordinate()?, coordinate()?, coordinate()?, coordinate()?);
    let width = u32::try_from(right.checked_sub(left)?).ok()?;
    let height = u32::try_from(bottom.checked_sub(top)?).ok()?;
    if width == 0 || height == 0 {
        return None;
    }

    let w = f64::from(width);
    let h = f64::from(height);
    let transform = match orientation.trim() {
        "0" => INPUT_DISPLAY_IDENTITY,
        "1" => [[0.0, 1.0, 0.0], [-1.0, 0.0, h]],
        "2" => [[-1.0, 0.0, w], [0.0, -1.0, h]],
        "3" => [[0.0, -1.0, w], [1.0, 0.0, 0.0]],
        _ => return None,
    };
    Some(((width, height), transform))
}

/// Parses live mouse pointer coordinates, display geometry, and pointer velocity parameters
/// from `dumpsys input`. Pointer positions are returned in logical display coordinates.
pub(crate) fn parse_dumpsys_input_pointer(output: &str) -> AndroidInputPointerInfo {
    let mut raw_pointer: Option<(f64, f64)> = None;
    let mut vel_params: Option<PointerVelocityParams> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if vel_params.is_none() {
            if let Some(rest) = trimmed.strip_prefix("PointerVelocityControlParameters:") {
                let mut params = PointerVelocityParams::default();
                let mut matched_any = false;
                for part in rest.split(',') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        if let Ok(val) = v.trim().parse::<f64>() {
                            match k.trim() {
                                "scale" => {
                                    params.scale = val;
                                    matched_any = true;
                                }
                                "lowThreshold" => {
                                    params.low_threshold = val;
                                    matched_any = true;
                                }
                                "highThreshold" => {
                                    params.high_threshold = val;
                                    matched_any = true;
                                }
                                "acceleration" => {
                                    params.acceleration = val;
                                    matched_any = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if matched_any {
                    vel_params = Some(params);
                }
            }
        }

        if raw_pointer.is_none() {
            if let Some(idx) = trimmed.find("MOUSE) at (") {
                let after = &trimmed[idx + "MOUSE) at (".len()..];
                if let Some(end) = after.find(')') {
                    if let Some((xs, ys)) = after[..end].split_once(',') {
                        if let (Ok(x), Ok(y)) =
                            (xs.trim().parse::<f64>(), ys.trim().parse::<f64>())
                        {
                            if x.is_finite() && y.is_finite() {
                                raw_pointer = Some((x, y));
                            }
                        }
                    }
                }
            }
        }

        if raw_pointer.is_some() && vel_params.is_some() {
            break;
        }
    }

    let mut display = parse_input_display_block(output, "DisplayViewport[id=0]");
    if display.logical_size.is_none() || display.transform.is_none() {
        let dispatcher = parse_input_display_block(output, "Display: 0");
        display.logical_size = display.logical_size.or(dispatcher.logical_size);
        display.transform = display.transform.or(dispatcher.transform);
    }
    if display.logical_size.is_none() || display.transform.is_none() {
        if let Some((size, transform)) = parse_input_internal_viewport(output) {
            display.logical_size.get_or_insert(size);
            display.transform.get_or_insert(transform);
        }
    }

    let [[m00, m01, m02], [m10, m11, m12]] = display.transform.unwrap_or(INPUT_DISPLAY_IDENTITY);
    let pointer_pos = raw_pointer.and_then(|(rx, ry)| {
        let x = m00 * rx + m01 * ry + m02;
        let y = m10 * rx + m11 * ry + m12;
        (x.is_finite() && y.is_finite()).then_some((x, y))
    });
    AndroidInputPointerInfo {
        pointer_pos,
        vel_params,
        logical_size: display.logical_size,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AndroidDisplayMetrics {
    pub width: u32,
    pub height: u32,
    pub density_dpi: Option<u32>,
    pub rotation_deg: u16,
}

async fn query_android_display_metrics() -> Option<AndroidDisplayMetrics> {
    let out = Command::new("dumpsys")
        .args(["window", "displays"])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    parse_dumpsys_window_display(&String::from_utf8_lossy(&out.stdout))
}

/// Parses the primary display (`mDisplayId=0` or first display section) from
/// `dumpsys window displays`, extracting live orientation-aware `cur=WxH` dimensions
/// (automatically swapped between portrait e.g. `1200x2670` and landscape `2670x1200`),
/// display DPI (`480dpi`), and `mCurrentRotation`.
pub(crate) fn parse_dumpsys_window_display(output: &str) -> Option<AndroidDisplayMetrics> {
    let mut in_primary = false;
    let mut saw_display_header = false;
    let mut cur_dims: Option<(u32, u32)> = None;
    let mut init_dims: Option<(u32, u32)> = None;
    let mut density_dpi: Option<u32> = None;
    let mut rotation_deg: u16 = 0;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Display: mDisplayId=") {
            let id_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let id = id_str.parse::<u32>().ok();
            if saw_display_header && in_primary {
                // Reached a secondary display after parsing primary display 0.
                break;
            }
            saw_display_header = true;
            in_primary = id == Some(0);
            continue;
        }
        if saw_display_header && !in_primary {
            continue;
        }

        for token in trimmed.split_whitespace() {
            if let Some(rhs) = token.strip_prefix("cur=") {
                if let Some(dims) = parse_wxh(rhs) {
                    cur_dims = Some(dims);
                }
            } else if let Some(rhs) = token.strip_prefix("init=") {
                if let Some(dims) = parse_wxh(rhs) {
                    init_dims = Some(dims);
                }
            } else if let Some(dpi_str) = token.strip_suffix("dpi") {
                if let Ok(dpi) = dpi_str.parse::<u32>() {
                    if dpi > 0 {
                        density_dpi = Some(dpi);
                    }
                }
            } else if let Some(rot_str) = token.strip_prefix("mCurrentRotation=") {
                rotation_deg = parse_android_rotation_deg(rot_str);
            }
        }
    }

    let (width, height) = if let Some((w, h)) = cur_dims {
        (w, h)
    } else if let Some((iw, ih)) = init_dims {
        if rotation_deg == 90 || rotation_deg == 270 {
            (ih, iw)
        } else {
            (iw, ih)
        }
    } else {
        return None;
    };

    Some(AndroidDisplayMetrics {
        width,
        height,
        density_dpi,
        rotation_deg,
    })
}

fn parse_wxh(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.trim().split_once('x')?;
    let w = w.trim().parse::<u32>().ok()?;
    let h = h.trim().parse::<u32>().ok()?;
    if w > 0 && h > 0 {
        Some((w, h))
    } else {
        None
    }
}

fn parse_android_rotation_deg(raw: &str) -> u16 {
    let token = raw.trim().trim_end_matches([',', ')']);
    match token {
        "ROTATION_90" | "1" => 90,
        "ROTATION_180" | "2" => 180,
        "ROTATION_270" | "3" => 270,
        _ => 0,
    }
}

async fn query_android_display_size() -> Option<(u32, u32)> {
    let out = Command::new("wm").arg("size").output().await.ok()?;
    parse_wm_size(&String::from_utf8_lossy(&out.stdout))
}

async fn query_android_density() -> Option<u32> {
    let out = Command::new("wm").arg("density").output().await.ok()?;
    parse_wm_density(&String::from_utf8_lossy(&out.stdout))
}

async fn query_android_battery_percent() -> Option<u8> {
    let out = Command::new("dumpsys")
        .arg("battery")
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    parse_dumpsys_battery_percent(&String::from_utf8_lossy(&out.stdout))
}

pub(crate) fn parse_wm_size(output: &str) -> Option<(u32, u32)> {
    // Prefer `Override size:` (printed after `Physical size:`) by iterating in reverse.
    for line in output.lines().rev() {
        if let Some((_, rhs)) = line.split_once(':') {
            if let Some((w, h)) = rhs.trim().split_once('x') {
                if let (Ok(w), Ok(h)) = (w.trim().parse::<u32>(), h.trim().parse::<u32>()) {
                    if w > 0 && h > 0 {
                        return Some((w, h));
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn parse_wm_density(output: &str) -> Option<u32> {
    for line in output.lines().rev() {
        if let Some((_, rhs)) = line.split_once(':') {
            if let Ok(dpi) = rhs.trim().parse::<u32>() {
                if dpi > 0 {
                    return Some(dpi);
                }
            }
        }
    }
    None
}

pub(crate) fn parse_dumpsys_battery_percent(output: &str) -> Option<u8> {
    let mut level: Option<u32> = None;
    let mut scale: Option<u32> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            match k.trim() {
                "level" => level = v.trim().parse::<u32>().ok(),
                "scale" => scale = v.trim().parse::<u32>().ok(),
                _ => {}
            }
        }
    }

    let lvl = level?;
    let scl = scale.filter(|&s| s > 0).unwrap_or(100);
    Some(((lvl.saturating_mul(100)) / scl).min(100) as u8)
}

/// Parses UTF-16LE string data returned by `service call clipboard` Binder `Parcel(...)` output.
pub(crate) fn parse_service_call_clipboard_parcel(output: &str) -> Option<String> {
    // Extract 32-bit hex words from lines like `0x00000010: 00650048 006c006c 0000006f 'H.e.l.l.o...'`.
    let mut bytes = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((_, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let hex_part = rest.split('\'').next().unwrap_or(rest);
        for token in hex_part.split_whitespace() {
            if token.len() == 8 {
                if let Ok(word) = u32::from_str_radix(token, 16) {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
            }
        }
    }
    if bytes.len() < 8 {
        return None;
    }

    // Scan for the longest printable UTF-16LE run preceded by a matching u32 character length.
    let mut best: Option<String> = None;
    let mut offset = 0usize;
    while offset + 4 <= bytes.len() {
        let char_len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let byte_len = char_len.saturating_mul(2);
        let data_start = offset + 4;
        if char_len > 0 && char_len <= 16_384 && data_start + byte_len <= bytes.len() {
            let mut units = Vec::with_capacity(char_len);
            for chunk in bytes[data_start..data_start + byte_len].chunks_exact(2) {
                units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            if let Ok(candidate) = String::from_utf16(&units) {
                let valid = !candidate.is_empty()
                    && !candidate.starts_with("android.")
                    && !candidate.starts_with("text/")
                    && candidate
                        .chars()
                        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
                if valid && best.as_ref().map_or(true, |b| candidate.len() > b.len()) {
                    best = Some(candidate);
                }
            }
        }
        offset += 4;
    }
    best
}

async fn run_shell_input_tap(x: i32, y: i32) {
    let _ = Command::new("input")
        .args(["tap", &x.to_string(), &y.to_string()])
        .output()
        .await;
}

async fn run_shell_input_text(text: &str) {
    // Android `input text` interprets `%s` as space and strips unescaped spaces.
    let escaped = text.replace(' ', "%s");
    let _ = Command::new("input")
        .args(["text", &escaped])
        .output()
        .await;
}

async fn run_shell_keyevent(keycode: u32) {
    let _ = Command::new("input")
        .args(["keyevent", &keycode.to_string()])
        .output()
        .await;
}

async fn run_shell_mouse_button_fallback(wire_button: u8, x: i32, y: i32) {
    match wire_button {
        1 => run_shell_input_tap(x, y).await,
        4 => run_shell_keyevent(4).await,   // KEYCODE_BACK
        5 => run_shell_keyevent(125).await, // KEYCODE_FORWARD
        _ => {}
    }
}

async fn run_shell_scroll_fallback(x: i32, y: i32, dx: i32, dy: i32) {
    let step_px = 120;
    let x2 = (x + dx.clamp(-5, 5) * step_px).max(0);
    let y2 = (y + dy.clamp(-5, 5) * step_px).max(0);
    if x2 != x || y2 != y {
        let _ = Command::new("input")
            .args([
                "swipe",
                &x.to_string(),
                &y.to_string(),
                &x2.to_string(),
                &y2.to_string(),
                "120",
            ])
            .output()
            .await;
    }
}

async fn run_shell_chord_fallback(chord: &hid::KeyChord) {
    let Some(primary) = hid_to_android_keycode(chord.hid_page, chord.hid_usage) else {
        return;
    };
    if chord.modifiers.is_empty() {
        run_shell_keyevent(primary).await;
        return;
    }
    let mut args = vec!["keycombination".to_string()];
    if chord.modifiers.has_ctrl() {
        args.push("113".to_string()); // KEYCODE_CTRL_LEFT
    }
    if chord.modifiers.has_alt() {
        args.push("57".to_string()); // KEYCODE_ALT_LEFT
    }
    if chord.modifiers.has_shift() {
        args.push("59".to_string()); // KEYCODE_SHIFT_LEFT
    }
    if chord.modifiers.has_meta() {
        args.push("117".to_string()); // KEYCODE_META_LEFT
    }
    args.push(primary.to_string());
    let _ = Command::new("input").args(&args).output().await;
}

/// Maps USB HID Usage Page `0x07` / `0x0C` codes to Android `KeyEvent.KEYCODE_*` integers
/// for graceful `input keyevent` fallback when `/dev/uhid` cannot be opened.
pub(crate) fn hid_to_android_keycode(hid_page: u16, hid_usage: u16) -> Option<u32> {
    match hid_page {
        HID_PAGE_KEYBOARD => match hid_usage {
            key::A..=key::Z => Some(29 + u32::from(hid_usage - key::A)),
            key::NUM_1..=key::NUM_9 => Some(8 + u32::from(hid_usage - key::NUM_1)),
            key::NUM_0 => Some(7),
            key::ENTER => Some(66),
            key::ESCAPE => Some(111),
            key::BACKSPACE => Some(67),
            key::TAB => Some(61),
            key::SPACE => Some(62),
            key::MINUS => Some(69),
            key::EQUAL => Some(70),
            key::LEFT_BRACKET => Some(71),
            key::RIGHT_BRACKET => Some(72),
            key::BACKSLASH => Some(73),
            key::SEMICOLON => Some(74),
            key::APOSTROPHE => Some(75),
            key::GRAVE => Some(68),
            key::COMMA => Some(55),
            key::PERIOD => Some(56),
            key::SLASH => Some(76),
            key::CAPS_LOCK => Some(115),
            key::F1..=key::F12 => Some(131 + u32::from(hid_usage - key::F1)),
            key::INSERT => Some(124),
            key::HOME => Some(122),
            key::PAGE_UP => Some(92),
            key::DELETE => Some(112),
            key::END => Some(123),
            key::PAGE_DOWN => Some(93),
            key::RIGHT => Some(22),
            key::LEFT => Some(21),
            key::DOWN => Some(20),
            key::UP => Some(19),
            key::LEFT_CTRL => Some(113),
            key::LEFT_SHIFT => Some(59),
            key::LEFT_ALT => Some(57),
            key::LEFT_META => Some(117),
            key::RIGHT_CTRL => Some(114),
            key::RIGHT_SHIFT => Some(60),
            key::RIGHT_ALT => Some(58),
            key::RIGHT_META => Some(118),
            _ => None,
        },
        HID_PAGE_CONSUMER => match hid_usage {
            consumer::AC_BACK => Some(4),        // KEYCODE_BACK
            consumer::AC_HOME => Some(3),        // KEYCODE_HOME
            consumer::AC_FORWARD => Some(125),   // KEYCODE_FORWARD
            consumer::AC_SEARCH => Some(84),     // KEYCODE_SEARCH
            consumer::AC_APP_SWITCH => Some(187),// KEYCODE_APP_SWITCH
            consumer::VOLUME_UP => Some(24),     // KEYCODE_VOLUME_UP
            consumer::VOLUME_DOWN => Some(25),   // KEYCODE_VOLUME_DOWN
            consumer::MUTE => Some(164),         // KEYCODE_VOLUME_MUTE
            consumer::PLAY_PAUSE => Some(85),    // KEYCODE_MEDIA_PLAY_PAUSE
            consumer::NEXT_TRACK => Some(87),    // KEYCODE_MEDIA_NEXT
            consumer::PREV_TRACK => Some(88),    // KEYCODE_MEDIA_PREVIOUS
            consumer::STOP => Some(86),          // KEYCODE_MEDIA_STOP
            _ => None,
        },
        _ => None,
    }
}

/// Maps printable ASCII characters (plus `\n` and `\t`) to `(modifier_byte, hid_page_07_usage)`.
pub(crate) fn ascii_to_hid(ch: char) -> Option<(u8, u8)> {
    let shift = ModifierMask::LSHIFT.bits() as u8;
    let pair = match ch {
        'a'..='z' => (0, (key::A as u8) + (ch as u8 - b'a')),
        'A'..='Z' => (shift, (key::A as u8) + (ch as u8 - b'A')),
        '1'..='9' => (0, (key::NUM_1 as u8) + (ch as u8 - b'1')),
        '0' => (0, key::NUM_0 as u8),
        '\n' | '\r' => (0, key::ENTER as u8),
        '\t' => (0, key::TAB as u8),
        ' ' => (0, key::SPACE as u8),
        '-' => (0, key::MINUS as u8),
        '_' => (shift, key::MINUS as u8),
        '=' => (0, key::EQUAL as u8),
        '+' => (shift, key::EQUAL as u8),
        '[' => (0, key::LEFT_BRACKET as u8),
        '{' => (shift, key::LEFT_BRACKET as u8),
        ']' => (0, key::RIGHT_BRACKET as u8),
        '}' => (shift, key::RIGHT_BRACKET as u8),
        '\\' => (0, key::BACKSLASH as u8),
        '|' => (shift, key::BACKSLASH as u8),
        ';' => (0, key::SEMICOLON as u8),
        ':' => (shift, key::SEMICOLON as u8),
        '\'' => (0, key::APOSTROPHE as u8),
        '"' => (shift, key::APOSTROPHE as u8),
        '`' => (0, key::GRAVE as u8),
        '~' => (shift, key::GRAVE as u8),
        ',' => (0, key::COMMA as u8),
        '<' => (shift, key::COMMA as u8),
        '.' => (0, key::PERIOD as u8),
        '>' => (shift, key::PERIOD as u8),
        '/' => (0, key::SLASH as u8),
        '?' => (shift, key::SLASH as u8),
        '!' => (shift, key::NUM_1 as u8),
        '@' => (shift, key::NUM_2 as u8),
        '#' => (shift, key::NUM_3 as u8),
        '$' => (shift, key::NUM_4 as u8),
        '%' => (shift, key::NUM_5 as u8),
        '^' => (shift, key::NUM_6 as u8),
        '&' => (shift, key::NUM_7 as u8),
        '*' => (shift, key::NUM_8 as u8),
        '(' => (shift, key::NUM_9 as u8),
        ')' => (shift, key::NUM_0 as u8),
        _ => return None,
    };
    Some(pair)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::mem::{align_of, offset_of, size_of};

    // Test-only SHA-1 for the DEX signature. The PAL has no SHA-1 dependency.
    fn dex_sha1(input: &[u8]) -> [u8; 20] {
        let mut padded = input.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&(input.len() as u64 * 8).to_be_bytes());
        let mut state = [
            0x67452301u32,
            0xefcdab89,
            0x98badcfe,
            0x10325476,
            0xc3d2e1f0,
        ];
        for block in padded.chunks_exact(64) {
            let mut w = [0u32; 80];
            for (out, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
                *out = u32::from_be_bytes(bytes.try_into().unwrap());
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = state;
            for (i, word) in w.into_iter().enumerate() {
                let (f, k) = match i {
                    0..20 => ((b & c) | (!b & d), 0x5a827999),
                    20..40 => (b ^ c ^ d, 0x6ed9eba1),
                    40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                    _ => (b ^ c ^ d, 0xca62c1d6),
                };
                let next = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(word);
                [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
            }
            for (sum, word) in state.iter_mut().zip([a, b, c, d, e]) {
                *sum = sum.wrapping_add(word);
            }
        }
        let mut digest = [0; 20];
        for (chunk, word) in digest.chunks_exact_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    #[test]
    fn embedded_audio_dex_header_signature_and_checksum() {
        let dex = ANDROID_AUDIO_DEX;
        let word = |at| u32::from_le_bytes(dex[at..at + 4].try_into().unwrap());
        assert_eq!(&dex[..8], b"dex\n035\0");
        assert_eq!(word(32) as usize, dex.len());
        assert_eq!(word(36), 0x70);
        assert_eq!(word(40), 0x12345678);
        assert_eq!(word(96), 2);
        assert_eq!(&dex[12..32], dex_sha1(&dex[32..]));
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in &dex[12..] {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        assert_eq!(word(8), (b << 16) | a);
    }

    #[test]
    fn audio_dex_reuses_identical_file_and_replaces_corrupt_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.dex");
        materialize_audio_dex(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), ANDROID_AUDIO_DEX);
        let old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        materialize_audio_dex(&path).unwrap();
        assert_eq!(path.metadata().unwrap().modified().unwrap(), old);
        let mut damaged = ANDROID_AUDIO_DEX.to_vec();
        damaged[100] ^= 1;
        std::fs::write(&path, damaged).unwrap();
        materialize_audio_dex(&path).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), ANDROID_AUDIO_DEX);
    }

    #[tokio::test]
    async fn audio_ready_requires_exact_line_and_preserves_diagnostics() {
        let mut lines =
            BufReader::new(&b"warning\xff\nLANX_AUDIO_READY\r\nlater\n"[..]).split(b'\n');
        wait_for_audio_ready(&mut lines).await.unwrap();
        assert_eq!(lines.next_segment().await.unwrap().unwrap(), b"later");

        let trace = "java.lang.SecurityException: LANX_AUDIO_READY\n\tat LanxAudioCapture.main";
        let mut lines = BufReader::new(trace.as_bytes()).split(b'\n');
        let err = wait_for_audio_ready(&mut lines).await.unwrap_err();
        assert!(err.to_string().starts_with("Android 音频采集启动失败: "));
        assert!(err.to_string().ends_with(trace));
        let mut empty = tokio::io::empty().split(b'\n');
        assert!(wait_for_audio_ready(&mut empty).await.is_err());
    }

    #[tokio::test]
    async fn audio_ready_times_out_with_startup_diagnostics() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"ROM warning\n").await.unwrap();
        let mut lines = BufReader::new(reader).split(b'\n');
        let err = wait_for_audio_ready(&mut lines).await.unwrap_err();
        assert!(err.to_string().contains("超时"));
        assert!(err.to_string().contains("ROM warning"));
    }

    #[tokio::test]
    async fn audio_capture_rejects_unsupported_formats_before_launch() {
        let platform = AndroidPlatform::new();
        for (sample_rate_hz, channels, frame_ms) in [(44100, 2, 5), (48000, 1, 5), (48000, 2, 10)] {
            let result = platform
                .start_audio_capture(AudioCaptureOptions {
                    sample_rate_hz,
                    channels,
                    frame_ms,
                    mute_local_speaker: false,
                })
                .await;
            assert!(matches!(result, Err(LanxError::Rpc(_))));
        }
    }

    #[tokio::test]
    async fn audio_frames_drop_overflow_and_partial_tail_without_blocking() {
        let mut pcm = vec![42; AUDIO_FRAME_PCM_BYTES];
        pcm.extend(vec![99; AUDIO_FRAME_PCM_BYTES + 1]);
        for capacity in [1, 3] {
            let (tx, mut rx) = mpsc::channel(capacity);
            let stopped = Arc::new(AtomicBool::new(false));
            tokio::time::timeout(
                Duration::from_secs(1),
                read_audio_frames(pcm.as_slice(), tx, stopped),
            )
            .await
            .unwrap();
            assert_eq!(rx.recv().await.unwrap(), vec![42; AUDIO_FRAME_PCM_BYTES]);
            if capacity > 1 {
                assert_eq!(rx.recv().await.unwrap(), vec![99; AUDIO_FRAME_PCM_BYTES]);
            }
            assert_eq!(rx.recv().await, None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn volume_command_waits_for_exit_and_terminates_on_timeout() {
        use std::os::windows::process::CommandExt;
        let launch = |args: &[&str]| {
            std::process::Command::new("cmd.exe")
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
                .args(["/D", "/Q"])
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        };
        let timeout = Duration::from_secs(2);
        wait_for_volume_command(launch(&["/C", "exit 0"]), timeout).unwrap();
        assert!(matches!(
            wait_for_volume_command(launch(&["/C", "exit 1"]), timeout),
            Err(LanxError::Other(_))
        ));
        let mut child = launch(&["/K"]);
        let mut stdin = child.stdin.take().unwrap();
        assert!(matches!(
            wait_for_volume_command(child, Duration::from_millis(50)),
            Err(LanxError::Timeout(_))
        ));
        let deadline = Instant::now() + timeout;
        while std::io::Write::write_all(&mut stdin, b"\r\n").is_ok() {
            assert!(Instant::now() < deadline, "timed-out process still running");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn audio_guard_kills_waiting_child_on_stop_and_drop() {
        for explicit_stop in [true, false] {
            // An idle shell with an open stdin models a helper stuck in read().
            // Keep stdin open until the child closes its end of the stdout pipe.
            let mut child = audio_helper_command("cmd.exe")
                .args(["/D", "/Q", "/K"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let _stdin = child.stdin.take().unwrap();
            let mut stdout = child.stdout.take().unwrap();
            let stopped = Arc::new(AtomicBool::new(false));
            let guard = AndroidAudioCaptureGuard {
                stopped: Arc::clone(&stopped),
                child: Mutex::new(Some(child)),
            };
            if explicit_stop {
                guard.stop();
                guard.stop();
            } else {
                drop(guard);
            }
            assert!(stopped.load(Ordering::Acquire));
            tokio::time::timeout(Duration::from_secs(2), stdout.read_to_end(&mut Vec::new()))
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn uhid_kernel_abi_sizes_and_offsets_match_linux_uapi() {
        // Verify exact <uapi/linux/uhid.h> packed struct sizes and field offsets for aarch64.
        assert_eq!(size_of::<UhidCreate2Req>(), 4372);
        assert_eq!(size_of::<UhidInput2Req>(), 4098);
        assert_eq!(size_of::<UhidEventUnion>(), 4372);
        assert_eq!(size_of::<UhidEvent>(), 4376);
        assert_eq!(align_of::<UhidEvent>(), 1);

        assert_eq!(offset_of!(UhidEvent, event_type), 0);
        assert_eq!(offset_of!(UhidEvent, u), 4);

        assert_eq!(offset_of!(UhidCreate2Req, name), 0);
        assert_eq!(offset_of!(UhidCreate2Req, phys), 128);
        assert_eq!(offset_of!(UhidCreate2Req, uniq), 192);
        assert_eq!(offset_of!(UhidCreate2Req, rd_size), 256);
        assert_eq!(offset_of!(UhidCreate2Req, bus), 258);
        assert_eq!(offset_of!(UhidCreate2Req, vendor), 260);
        assert_eq!(offset_of!(UhidCreate2Req, product), 264);
        assert_eq!(offset_of!(UhidCreate2Req, version), 268);
        assert_eq!(offset_of!(UhidCreate2Req, country), 272);
        assert_eq!(offset_of!(UhidCreate2Req, rd_data), 276);

        assert_eq!(offset_of!(UhidInput2Req, size), 0);
        assert_eq!(offset_of!(UhidInput2Req, data), 2);
    }

    #[test]
    fn uhid_event_constructors_encode_exact_bytes() {
        // UHID_CREATE2
        let create = UhidCreate2Req::new(
            "LANX Virtual Keyboard+Mouse",
            "lanx/uhid0",
            "lanx-virtual-hid-01",
            BUS_VIRTUAL,
            0x1D6B,
            0x5269,
            0x0100,
            0,
            COMPOSITE_HID_REPORT_DESC,
        )
        .unwrap();
        let ev_create = UhidEvent::create2(create);
        let bytes = ev_create.as_bytes();
        assert_eq!(bytes.len(), UHID_EVENT_SIZE);
        assert_eq!(
            u32::from_ne_bytes(bytes[0..4].try_into().unwrap()),
            UHID_CREATE2
        );
        assert!(bytes[4..4 + 27].starts_with(b"LANX Virtual Keyboard+Mouse"));
        assert_eq!(bytes[4 + 27], 0);
        assert_eq!(
            u16::from_ne_bytes(bytes[4 + 256..4 + 258].try_into().unwrap()),
            COMPOSITE_HID_REPORT_DESC.len() as u16
        );
        assert_eq!(
            u16::from_ne_bytes(bytes[4 + 258..4 + 260].try_into().unwrap()),
            BUS_VIRTUAL
        );
        assert_eq!(
            &bytes[4 + 276..4 + 276 + COMPOSITE_HID_REPORT_DESC.len()],
            COMPOSITE_HID_REPORT_DESC
        );

        // UHID_INPUT2
        let report = [REPORT_ID_KEYBOARD, 0x01, 0x00, key::C as u8, 0, 0, 0, 0, 0];
        let ev_in = UhidEvent::input2(&report).unwrap();
        let in_bytes = ev_in.as_bytes();
        assert_eq!(in_bytes.len(), UHID_EVENT_SIZE);
        assert_eq!(
            u32::from_ne_bytes(in_bytes[0..4].try_into().unwrap()),
            UHID_INPUT2
        );
        assert_eq!(
            u16::from_ne_bytes(in_bytes[4..6].try_into().unwrap()),
            report.len() as u16
        );
        assert_eq!(&in_bytes[6..6 + report.len()], &report);
        // Trailing bytes beyond report must be zeroed.
        assert!(in_bytes[6 + report.len()..].iter().all(|&b| b == 0));

        // UHID_DESTROY
        let ev_destroy = UhidEvent::destroy();
        let d_bytes = ev_destroy.as_bytes();
        assert_eq!(
            u32::from_ne_bytes(d_bytes[0..4].try_into().unwrap()),
            UHID_DESTROY
        );
        assert!(d_bytes[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn composite_hid_report_descriptor_is_structurally_valid() {
        // Minimal USB HID 1.11 short-item parser verifying:
        // 1. All items have valid sizes and consume the descriptor completely.
        // 2. Collection / End Collection pairs are strictly balanced.
        // 3. Logical Min <= Logical Max on every Input item (catching signed-byte traps).
        // 4. Report IDs 1, 2, 3 exist and have exact bit lengths 40 (5B), 64 (8B), 16 (2B)
        //    excluding the 1-byte Report ID prefix.
        let desc = COMPOSITE_HID_REPORT_DESC;
        let mut i = 0usize;
        let mut depth = 0i32;
        let mut report_id: u8 = 0;
        let mut report_size: u32 = 0;
        let mut report_count: u32 = 0;
        let mut logical_min: i32 = 0;
        let mut logical_max: i32 = 0;
        let mut bits_per_report: BTreeMap<u8, u32> = BTreeMap::new();

        while i < desc.len() {
            let prefix = desc[i];
            assert_ne!(prefix, 0xFE, "unexpected long HID item");
            let size_code = prefix & 0x03;
            let data_len: usize = match size_code {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 4,
                _ => unreachable!(),
            };
            assert!(
                i + 1 + data_len <= desc.len(),
                "truncated HID item at offset {i}"
            );
            let data = &desc[i + 1..i + 1 + data_len];
            let unsigned_val: u32 = match data_len {
                0 => 0,
                1 => u32::from(data[0]),
                2 => u32::from(u16::from_le_bytes([data[0], data[1]])),
                4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
                _ => unreachable!(),
            };
            let signed_val: i32 = match data_len {
                0 => 0,
                1 => i32::from(data[0] as i8),
                2 => i32::from(i16::from_le_bytes([data[0], data[1]])),
                4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
                _ => unreachable!(),
            };

            let item_type = (prefix >> 2) & 0x03; // 0=Main, 1=Global, 2=Local
            let item_tag = (prefix >> 4) & 0x0F;

            match (item_type, item_tag) {
                (0, 0x0A) => depth += 1, // Collection
                (0, 0x0C) => {
                    depth -= 1;
                    assert!(depth >= 0, "unbalanced End Collection at offset {i}");
                }
                (0, 0x08) => {
                    // Input item
                    assert!(
                        logical_min <= logical_max,
                        "invalid logical range {logical_min}..={logical_max} for Report ID {report_id}"
                    );
                    assert!(report_id > 0, "Input item outside Report ID");
                    *bits_per_report.entry(report_id).or_insert(0) += report_size * report_count;
                }
                (1, 0x01) => logical_min = signed_val,
                (1, 0x02) => logical_max = signed_val,
                (1, 0x07) => report_size = unsigned_val,
                (1, 0x08) => report_id = unsigned_val as u8,
                (1, 0x09) => report_count = unsigned_val,
                _ => {}
            }

            i += 1 + data_len;
        }

        assert_eq!(i, desc.len());
        assert_eq!(depth, 0, "unclosed HID Collection");
        assert_eq!(bits_per_report.get(&REPORT_ID_MOUSE), Some(&40)); // 5 bytes + 1 ID = 6
        assert_eq!(bits_per_report.get(&REPORT_ID_KEYBOARD), Some(&64)); // 8 bytes + 1 ID = 9
        assert_eq!(bits_per_report.get(&REPORT_ID_CONSUMER), Some(&16)); // 2 bytes + 1 ID = 3
    }

    #[test]
    fn keyboard_6kro_press_release_overflow_and_release_all() {
        let mut st = VirtualHidState::new();

        // Modifier bits match ModifierMask bit-for-bit.
        let r = st
            .apply_kvm_key(HID_PAGE_KEYBOARD, key::LEFT_CTRL, true, ModifierMask::LCTRL.bits())
            .unwrap();
        assert_eq!(
            r,
            HidReport::Keyboard([REPORT_ID_KEYBOARD, 0x01, 0, 0, 0, 0, 0, 0, 0])
        );

        let r = st
            .apply_kvm_key(
                HID_PAGE_KEYBOARD,
                key::RIGHT_META,
                true,
                (ModifierMask::LCTRL | ModifierMask::RMETA).bits(),
            )
            .unwrap();
        assert_eq!(
            r,
            HidReport::Keyboard([REPORT_ID_KEYBOARD, 0x81, 0, 0, 0, 0, 0, 0, 0])
        );

        // Press 6 distinct keys -> fills all 6KRO slots cleanly.
        let six = [key::A, key::B, key::C, key::D, key::E, key::F];
        for &k in &six {
            assert!(st.press_hid_key(k as u8));
        }
        // Duplicate press does not consume another slot.
        assert!(st.press_hid_key(key::C as u8));
        assert_eq!(
            st.keyboard_report(),
            [
                REPORT_ID_KEYBOARD,
                0x81,
                0x00,
                key::A as u8,
                key::B as u8,
                key::C as u8,
                key::D as u8,
                key::E as u8,
                key::F as u8,
            ]
        );

        // 7th key overflows 6KRO -> returns false and leaves active 6 slots intact.
        assert!(!st.press_hid_key(key::G as u8));
        assert_eq!(st.keys[5], key::F as u8);

        // Releasing a middle key compacts left and frees slot 5 for key::G.
        assert!(st.release_hid_key(key::C as u8));
        assert_eq!(
            st.keys,
            [
                key::A as u8,
                key::B as u8,
                key::D as u8,
                key::E as u8,
                key::F as u8,
                0
            ]
        );
        assert!(st.press_hid_key(key::G as u8));
        assert_eq!(st.keys[5], key::G as u8);

        // Press a mouse button and consumer key too, then verify ReleaseAll clears all 3 reports.
        st.set_mouse_button(1, true);
        st.set_mouse_button(4, true);
        st.apply_kvm_key(HID_PAGE_CONSUMER, consumer::AC_BACK, true, 0);

        let (m0, k0, c0) = st.release_all();
        assert_eq!(m0, [REPORT_ID_MOUSE, 0, 0, 0, 0, 0]);
        assert_eq!(k0, [REPORT_ID_KEYBOARD, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(c0, [REPORT_ID_CONSUMER, 0, 0]);
    }

    #[test]
    fn mouse_delta_chunking_preserves_exact_sum_without_overflow() {
        assert!(chunk_rel_deltas(0, 0).is_empty());
        assert_eq!(chunk_rel_deltas(127, -127), vec![(127, -127)]);

        for (dx, dy) in [
            (500, -300),
            (-1024, 2048),
            (i32::from(i16::MAX), i32::from(i16::MIN)),
            (13, 0),
            (0, -255),
        ] {
            let chunks = chunk_rel_deltas(dx, dy);
            assert!(!chunks.is_empty());
            let mut sum_x = 0i32;
            let mut sum_y = 0i32;
            for (cx, cy) in chunks {
                assert!((-127..=127).contains(&cx));
                assert!((-127..=127).contains(&cy));
                sum_x += i32::from(cx);
                sum_y += i32::from(cy);
            }
            assert_eq!((sum_x, sum_y), (dx, dy));
        }

        let mut st = VirtualHidState::new();
        let btn = st.set_mouse_button(2, true); // Right button (bit 1 = 0x02)
        assert_eq!(btn, [REPORT_ID_MOUSE, 0x02, 0, 0, 0, 0]);

        let move_reports = st.encode_mouse_move_rel(200, -150);
        assert_eq!(move_reports.len(), 2);
        assert_eq!(
            move_reports[0],
            [REPORT_ID_MOUSE, 0x02, 127u8, (-127i8) as u8, 0, 0]
        );
        assert_eq!(
            move_reports[1],
            [REPORT_ID_MOUSE, 0x02, 73u8, (-23i8) as u8, 0, 0]
        );
    }

    #[test]
    fn consumer_control_report_encodes_little_endian_android_nav_and_media_usages() {
        let mut st = VirtualHidState::new();

        let cases = [
            (consumer::AC_BACK, [REPORT_ID_CONSUMER, 0x24, 0x02]),
            (consumer::AC_HOME, [REPORT_ID_CONSUMER, 0x23, 0x02]),
            (consumer::AC_APP_SWITCH, [REPORT_ID_CONSUMER, 0x9D, 0x02]),
            (consumer::PLAY_PAUSE, [REPORT_ID_CONSUMER, 0xCD, 0x00]),
            (consumer::VOLUME_UP, [REPORT_ID_CONSUMER, 0xE9, 0x00]),
            (consumer::VOLUME_DOWN, [REPORT_ID_CONSUMER, 0xEA, 0x00]),
            (consumer::MUTE, [REPORT_ID_CONSUMER, 0xE2, 0x00]),
        ];

        for (usage, expected) in cases {
            let down = st
                .apply_kvm_key(HID_PAGE_CONSUMER, usage, true, 0)
                .unwrap();
            assert_eq!(down, HidReport::Consumer(expected));

            let up = st
                .apply_kvm_key(HID_PAGE_CONSUMER, usage, false, 0)
                .unwrap();
            assert_eq!(up, HidReport::Consumer([REPORT_ID_CONSUMER, 0x00, 0x00]));
        }
    }

    #[test]
    fn scroll_accumulator_and_horizontal_pan_encoding() {
        let mut st = VirtualHidState::new();
        // Two half-notch WheelNotch events (8 + 8 = 16 -> +1 vertical wheel step).
        assert!(st.encode_kvm_scroll(0, 8, ScrollUnit::WheelNotch).is_empty());
        let reports = st.encode_kvm_scroll(16, 8, ScrollUnit::WheelNotch);
        assert_eq!(reports, vec![[REPORT_ID_MOUSE, 0, 0, 0, 1, 1]]);
    }

    #[test]
    fn android_shell_parsers_and_cursor_bounds() {
        let wm_size_out = "Physical size: 1080x2400\nOverride size: 720x1600\n";
        assert_eq!(parse_wm_size(wm_size_out), Some((720, 1600)));

        let wm_density_out = "Physical density: 420\nOverride density: 360\n";
        assert_eq!(parse_wm_density(wm_density_out), Some(360));

        let battery_out = "Current Battery Service state:\n  level: 83\n  scale: 100\n";
        assert_eq!(parse_dumpsys_battery_percent(battery_out), Some(83));

        let parcel_out = "\
Result: Parcel(
  0x00000000: 00000000 00000005 00650048 006c006c '........H.e.l.l.'
  0x00000010: 0000006f                            'o...            ')";
        assert_eq!(
            parse_service_call_clipboard_parcel(parcel_out).as_deref(),
            Some("Hello")
        );

        assert_eq!(
            format_media_scan_uri(Path::new("/sdcard/Download/Lanx/my photo (1).png")),
            "file:///sdcard/Download/Lanx/my%20photo%20%281%29.png"
        );

        let mut cur = CursorTracker::default();
        cur.set_bounds(1080, 2400);
        assert_eq!(cur.enter_edge(ScreenEdge::Left, 32768), (0, 1200));
        assert_eq!(cur.move_rel(-50, 5000), (0, 2399));
        assert_eq!(cur.enter_edge(ScreenEdge::Right, 0), (1079, 0));

        assert_eq!(hid_to_android_keycode(HID_PAGE_CONSUMER, consumer::AC_BACK), Some(4));
        assert_eq!(hid_to_android_keycode(HID_PAGE_CONSUMER, consumer::AC_HOME), Some(3));
        assert_eq!(hid_to_android_keycode(HID_PAGE_KEYBOARD, key::ENTER), Some(66));
    }

    #[test]
    fn parses_android_portrait_and_landscape_display_metrics() {
        let portrait = "\
  Display: mDisplayId=0 (organized)
    init=1200x2670 480dpi mMinSizeOfResizeableTaskDp=200 cur=1200x2670 app=1200x2670 rng=1200x1200-2670x2670
      mCurrentRotation=ROTATION_0
  Display: mDisplayId=2 (virtual)
    init=800x600 160dpi cur=800x600
      mCurrentRotation=ROTATION_90
";
        assert_eq!(
            parse_dumpsys_window_display(portrait),
            Some(AndroidDisplayMetrics {
                width: 1200,
                height: 2670,
                density_dpi: Some(480),
                rotation_deg: 0,
            })
        );

        let landscape = "\
  Display: mDisplayId=0 (organized)
    init=1200x2670 480dpi cur=2670x1200 app=2670x1200
      mCurrentRotation=ROTATION_90
";
        assert_eq!(
            parse_dumpsys_window_display(landscape),
            Some(AndroidDisplayMetrics {
                width: 2670,
                height: 1200,
                density_dpi: Some(480),
                rotation_deg: 90,
            })
        );

        let init_only_rot270 = "\
  Display: mDisplayId=0 (organized)
    init=1080x2400 420dpi
      mCurrentRotation=ROTATION_270
";
        assert_eq!(
            parse_dumpsys_window_display(init_only_rot270),
            Some(AndroidDisplayMetrics {
                width: 2400,
                height: 1080,
                density_dpi: Some(420),
                rotation_deg: 270,
            })
        );
    }

    #[test]
    fn parses_android_dumpsys_input_pointer_and_velocity_params() {
        let sample = "\
    PointerVelocityControlParameters: scale=1.000, lowThreshold=500.000, highThreshold=3000.000, acceleration=3.000
        0 : name='[Gesture Monitor] WMShell', mDeviceStates=13:[touchingPointers=[], hoveringPointers=[Pointer(id=0, MOUSE) at (120.706, 1380.08)], pilferingPointerIds=<none>]
";
        let info = parse_dumpsys_input_pointer(sample);
        assert_eq!(info.pointer_pos, Some((120.706, 1380.08)));
        assert_eq!(
            info.vel_params,
            Some(PointerVelocityParams {
                scale: 1.0,
                low_threshold: 500.0,
                high_threshold: 3000.0,
                acceleration: 3.0,
            })
        );

        let mut cur = CursorTracker::default();
        cur.set_bounds(1200, 2670);
        let t0 = Instant::now();
        // Fast downward burst should accelerate > 1.0x matching AOSP VelocityControl.
        cur.move_rel_with_accel(0, 40, t0);
        let (_, y1) = cur.move_rel_with_accel(0, 40, t0 + Duration::from_millis(8));
        assert!(y1 > 1280, "expected velocity acceleration > 1.0x, got y1={y1}");

        // Ground-truth sync snaps cleanly to real OS pointer position.
        let cum_start = cur.cum_displacement();
        cur.apply_ground_truth(120.706, 1380.08, cum_start);
        assert_eq!(cur.pos(), (121, 1380));
    }

    const TABLET_LANDSCAPE_VIEWPORT: &str = "
      DisplayViewport[id=0]
        Width=2560, Height=1600
        Transform (ROT_270) (ROTATE TRANSLATE)
            0.0000  1.0000  0.0000
            -1.0000  0.0000  1600.0000
            0.0000  0.0000  1.0000
";

    const TABLET_LANDSCAPE_INPUT: &str = r#"
    PointerVelocityControlParameters: scale=1.000, lowThreshold=500.000, highThreshold=3000.000, acceleration=3.000
      viewport: Viewport INTERNAL: displayId=0, uniqueId=local:1000000000000001, port=1, orientation=1, logicalFrame=[0, 0, 2560, 1600], physicalFrame=[0, 0, 2560, 1600], deviceSize=[2560, 1600], isActive=[1]
TouchStatesByDisplay:
  0 :     Windows:
      0 : name='win0001', hoveringPointers=[Pointer(id=0, MOUSE) at (1036.35, 0)], pilferingPointerIds=<none>
Display: 0
  logicalSize=2560x1600
    transform (ROT_270) (ROTATE TRANSLATE)
        0.0000  1.0000  0.0000
        -1.0000  0.0000  1600.0000
        0.0000  0.0000  1.0000
  Windows:
    0: name=win0002 ScreenDecorOverlayBottom
      transform (ROT_270) (ROTATE TRANSLATE)
          0.0000  1.0000  -2510.0000
          -1.0000  0.0000  1600.0000
          0.0000  0.0000  1.0000
RecentQueue:
    Display: 0
      logicalSize=1600x2560
      transform (ROT_0) (IDENTITY)
"#;

    #[test]
    fn transforms_tablet_landscape_pointer_to_logical_edges() {
        let dump = format!("{TABLET_LANDSCAPE_VIEWPORT}{TABLET_LANDSCAPE_INPUT}");
        for (raw, expected) in [
            ("1036.35, 0", (0.0, 563.65)),
            ("1600.0, 1280.0", (1280.0, 0.0)),
            ("0.0, 1280.0", (1280.0, 1600.0)),
        ] {
            let info = parse_dumpsys_input_pointer(&dump.replace("1036.35, 0", raw));
            assert_eq!(info.logical_size, Some((2560, 1600)));
            let actual = info.pointer_pos.unwrap();
            assert!((actual.0 - expected.0).abs() < 1e-3, "x was {}", actual.0);
            assert!((actual.1 - expected.1).abs() < 1e-3, "y was {}", actual.1);
        }

        let viewport_only = format!(
            "{TABLET_LANDSCAPE_VIEWPORT}hoveringPointers=[Pointer(id=0, MOUSE) at (1600, 1280)]"
        );
        let info = parse_dumpsys_input_pointer(&viewport_only);
        assert_eq!(info.logical_size, Some((2560, 1600)));
        assert_eq!(info.pointer_pos, Some((1280.0, 0.0)));
    }

    #[test]
    fn parses_portrait_pointer_with_identity_transform() {
        let dump = r#"
      DisplayViewport[id=0]
        Width=1600, Height=2560
        Transform (ROT_0) (IDENTITY)
TouchStatesByDisplay:
  0 :     Windows:
      0 : touchingPointers=[Pointer(id=0, MOUSE) at (123.25, 2345.75)]
"#;
        let info = parse_dumpsys_input_pointer(dump);
        assert_eq!(info.logical_size, Some((1600, 2560)));
        assert_eq!(info.pointer_pos, Some((123.25, 2345.75)));
    }

    #[test]
    fn falls_back_to_first_dispatcher_display_before_windows_and_history() {
        let dispatcher_only = TABLET_LANDSCAPE_INPUT
            .lines()
            .filter(|line| !line.contains("Viewport INTERNAL:"))
            .collect::<Vec<_>>()
            .join("\n");
        let info = parse_dumpsys_input_pointer(&dispatcher_only);
        assert_eq!(info.logical_size, Some((2560, 1600)));
        let (x, y) = info.pointer_pos.unwrap();
        assert!(x.abs() < 1e-3);
        assert!((y - 563.65).abs() < 1e-3);

        let live_matrix = "\n    transform (ROT_270) (ROTATE TRANSLATE)\n        0.0000  1.0000  0.0000\n        -1.0000  0.0000  1600.0000\n        0.0000  0.0000  1.0000";
        let without_live_matrix = TABLET_LANDSCAPE_INPUT.replace(live_matrix, "");
        let info_from_orientation = parse_dumpsys_input_pointer(&without_live_matrix);
        assert_eq!(info_from_orientation, info);
    }

    #[test]
    fn falls_back_to_internal_viewport_orientation() {
        for (orientation, frame, size, expected) in [
            (0, "0, 0, 1600, 2560", (1600, 2560), (125.0, 300.0)),
            (1, "0, 0, 2560, 1600", (2560, 1600), (300.0, 1475.0)),
            (2, "0, 0, 1600, 2560", (1600, 2560), (1475.0, 2260.0)),
            (3, "5, 10, 2565, 1610", (2560, 1600), (2260.0, 125.0)),
        ] {
            let dump = format!(
                "viewport: Viewport INTERNAL: displayId=0, orientation={orientation}, logicalFrame=[{frame}], isActive=[1]\n\
                 hoveringPointers=[Pointer(id=0, MOUSE) at (125, 300)]"
            );
            let info = parse_dumpsys_input_pointer(&dump);
            assert_eq!(info.logical_size, Some(size), "orientation {orientation}");
            assert_eq!(
                info.pointer_pos,
                Some(expected),
                "orientation {orientation}"
            );
        }
    }
}
