//! Lock-free KVM capture gate and raw OS input event contracts shared between
//! `lanx-pal` (Win32/macOS hooks), `lanx-kvm` (topology/watchdog), and `lanx-core`.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::hid::ModifierMask;

/// Monotonic-like millisecond timestamp helper usable in lock-free hook/watchdog paths.
pub fn now_mono_ms() -> u64 {
    // Use an anchor `Instant` initialized once per process for true monotonicity.
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Monotonic microsecond timestamp since process start.
pub fn now_mono_us() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// Epoch milliseconds helper.
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Current local input routing state of the OS hook gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KvmGateMode {
    Local = 0,
    Remote = 1,
}

impl KvmGateMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Remote,
            _ => Self::Local,
        }
    }
}

/// Reason why the KVM capture gate returned control to the local OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PanicReason {
    None = 0,
    HardwareChord = 1,
    WatchdogTimeout = 2,
    ExplicitRelease = 3,
    PeerDisconnected = 4,
}

impl PanicReason {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::HardwareChord,
            2 => Self::WatchdogTimeout,
            3 => Self::ExplicitRelease,
            4 => Self::PeerDisconnected,
            _ => Self::None,
        }
    }
}

/// Lock-free gate shared directly with OS low-level input hooks (`< 10 µs` check)
/// and the independent 250 ms OS watchdog thread.
#[derive(Debug)]
pub struct AtomicKvmGate {
    mode: AtomicU8,
    last_heartbeat_ms: AtomicU64,
    last_panic_reason: AtomicU8,
    panic_count: AtomicU64,
}

impl Default for AtomicKvmGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicKvmGate {
    pub fn new() -> Self {
        Self {
            mode: AtomicU8::new(KvmGateMode::Local as u8),
            last_heartbeat_ms: AtomicU64::new(now_mono_ms()),
            last_panic_reason: AtomicU8::new(PanicReason::None as u8),
            panic_count: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn mode(&self) -> KvmGateMode {
        KvmGateMode::from_u8(self.mode.load(Ordering::Acquire))
    }

    #[inline]
    pub fn is_remote(&self) -> bool {
        self.mode.load(Ordering::Acquire) == KvmGateMode::Remote as u8
    }

    /// Transitions gate to `Remote` and refreshes the watchdog heartbeat.
    #[inline]
    pub fn enter_remote(&self) {
        self.last_heartbeat_ms
            .store(now_mono_ms(), Ordering::Release);
        self.mode
            .store(KvmGateMode::Remote as u8, Ordering::Release);
    }

    /// Immediately restores `Local` control without blocking or allocating.
    /// Returns `true` if the gate transitioned from `Remote` -> `Local`.
    #[inline]
    pub fn release_local(&self, reason: PanicReason) -> bool {
        let prev = self
            .mode
            .swap(KvmGateMode::Local as u8, Ordering::AcqRel);
        if reason != PanicReason::None {
            self.last_panic_reason
                .store(reason as u8, Ordering::Release);
            if matches!(
                reason,
                PanicReason::HardwareChord | PanicReason::WatchdogTimeout
            ) {
                self.panic_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        prev == KvmGateMode::Remote as u8
    }

    /// Touches the async runtime heartbeat checked by the independent OS watchdog thread.
    #[inline]
    pub fn touch_heartbeat(&self) {
        self.last_heartbeat_ms
            .store(now_mono_ms(), Ordering::Release);
    }

    /// Returns elapsed milliseconds since the last async runtime heartbeat.
    #[inline]
    pub fn heartbeat_age_ms(&self) -> u64 {
        let now = now_mono_ms();
        let last = self.last_heartbeat_ms.load(Ordering::Acquire);
        now.saturating_sub(last)
    }

    #[inline]
    pub fn last_panic_reason(&self) -> PanicReason {
        PanicReason::from_u8(self.last_panic_reason.load(Ordering::Acquire))
    }

    #[inline]
    pub fn panic_count(&self) -> u64 {
        self.panic_count.load(Ordering::Relaxed)
    }
}

/// Raw OS input event emitted by a native capture hook (`Win32` / `macOS`) or synthetic test harness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapturedInputEvent {
    MouseMoveRel {
        dx: i32,
        dy: i32,
        abs_x: i32,
        abs_y: i32,
        mono_us: u64,
    },
    MouseButton {
        button: u8,
        pressed: bool,
        mono_us: u64,
    },
    MouseScroll {
        dx: i32,
        dy: i32,
        mono_us: u64,
    },
    Key {
        usage_page: u16,
        usage_id: u16,
        pressed: bool,
        modifiers: ModifierMask,
        mono_us: u64,
    },
    PanicTriggered {
        reason: PanicReason,
        mono_us: u64,
    },
}

/// RAII guard keeping a native OS KVM capture hook thread alive until dropped or stopped.
pub trait KvmCaptureGuard: Send + Sync {
    fn stop(&self);
}

/// No-op capture guard returned by platforms/mocks without native OS hooks.
pub struct NoopCaptureGuard;

impl KvmCaptureGuard for NoopCaptureGuard {
    fn stop(&self) {}
}
