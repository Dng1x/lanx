//! Independent OS-thread dead-man's-switch watchdog for KVM panic safety.
//!
//! Runs on a dedicated `std::thread` (completely independent of Tokio!) polling
//! `Arc<AtomicKvmGate>` every `25 ms`. If the gate is in `Remote` mode and the async
//! runtime heartbeat age exceeds `watchdog_timeout_ms` (default `250 ms`), it
//! immediately restores `Local` control and invokes the synchronous unlock callback.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use lanx_proto::{AtomicKvmGate, PanicReason};

/// Default dead-man's-switch timeout (`250 ms` per `ARCHITECTURE.md §7`).
pub const DEFAULT_WATCHDOG_TIMEOUT_MS: u64 = 250;

/// Default OS thread poll cadence (`25 ms`).
pub const DEFAULT_WATCHDOG_POLL_MS: u64 = 25;

/// RAII handle for the independent OS watchdog thread; cleanly stops and joins on `Drop`.
pub struct KvmWatchdog {
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl KvmWatchdog {
    /// Spawns the independent OS watchdog thread with the default `25 ms` poll interval.
    pub fn spawn(
        gate: Arc<AtomicKvmGate>,
        watchdog_timeout_ms: u64,
        on_watchdog_trip: Arc<dyn Fn(PanicReason) + Send + Sync>,
    ) -> Self {
        Self::spawn_with_interval(
            gate,
            watchdog_timeout_ms,
            DEFAULT_WATCHDOG_POLL_MS,
            on_watchdog_trip,
        )
    }

    /// Spawns the independent OS watchdog thread with explicit timeout and poll interval.
    pub fn spawn_with_interval(
        gate: Arc<AtomicKvmGate>,
        watchdog_timeout_ms: u64,
        poll_interval_ms: u64,
        on_watchdog_trip: Arc<dyn Fn(PanicReason) + Send + Sync>,
    ) -> Self {
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let signal_bg = Arc::clone(&stop_signal);
        let poll = Duration::from_millis(poll_interval_ms.max(1));

        let handle = thread::Builder::new()
            .name("lanx-kvm-watchdog".to_string())
            .spawn(move || {
                let (lock, cvar) = &*signal_bg;
                loop {
                    {
                        let guard = lock.lock().expect("watchdog stop mutex");
                        if *guard {
                            break;
                        }
                        let (guard, _) = cvar
                            .wait_timeout(guard, poll)
                            .expect("watchdog stop condvar");
                        if *guard {
                            break;
                        }
                    }

                    if gate.is_remote() && gate.heartbeat_age_ms() > watchdog_timeout_ms {
                        if gate.release_local(PanicReason::WatchdogTimeout) {
                            tracing::warn!(
                                timeout_ms = watchdog_timeout_ms,
                                "KVM OS watchdog tripped: restored LOCAL input control"
                            );
                            (on_watchdog_trip)(PanicReason::WatchdogTimeout);
                        }
                    }
                }
            })
            .expect("failed to spawn lanx-kvm-watchdog OS thread");

        Self {
            stop_signal,
            handle: Some(handle),
        }
    }

    /// Explicitly stops and joins the watchdog OS thread.
    pub fn stop(&mut self) {
        let (lock, cvar) = &*self.stop_signal;
        {
            let mut stopped = lock.lock().expect("watchdog stop mutex");
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for KvmWatchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    use lanx_proto::KvmGateMode;

    use super::*;

    #[test]
    fn watchdog_restores_local_within_timeout_when_heartbeats_freeze() {
        let gate = Arc::new(AtomicKvmGate::new());
        let unlocked = Arc::new(AtomicBool::new(false));
        let trip_count = Arc::new(AtomicUsize::new(0));

        let unlocked_cb = Arc::clone(&unlocked);
        let count_cb = Arc::clone(&trip_count);
        let watchdog = KvmWatchdog::spawn(
            Arc::clone(&gate),
            DEFAULT_WATCHDOG_TIMEOUT_MS,
            Arc::new(move |reason| {
                assert_eq!(reason, PanicReason::WatchdogTimeout);
                unlocked_cb.store(true, Ordering::SeqCst);
                count_cb.fetch_add(1, Ordering::SeqCst);
            }),
        );

        let started = Instant::now();
        gate.enter_remote();
        assert!(gate.is_remote());

        // Intentionally stop touching heartbeats (simulating a frozen Tokio runtime!).
        while gate.is_remote() && started.elapsed() < Duration::from_millis(500) {
            thread::sleep(Duration::from_millis(5));
        }
        let elapsed = started.elapsed();

        assert_eq!(gate.mode(), KvmGateMode::Local);
        assert_eq!(gate.last_panic_reason(), PanicReason::WatchdogTimeout);
        assert!(
            elapsed < Duration::from_millis(350),
            "watchdog took too long: {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(240),
            "watchdog tripped prematurely: {elapsed:?}"
        );

        // Give callback a tiny moment if needed (it runs synchronously right after release_local).
        for _ in 0..20 {
            if unlocked.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(unlocked.load(Ordering::SeqCst));
        assert_eq!(trip_count.load(Ordering::SeqCst), 1);

        drop(watchdog);
    }

    #[test]
    fn watchdog_does_not_trip_while_heartbeats_continue() {
        let gate = Arc::new(AtomicKvmGate::new());
        let tripped = Arc::new(AtomicBool::new(false));
        let tripped_cb = Arc::clone(&tripped);

        let watchdog = KvmWatchdog::spawn(
            Arc::clone(&gate),
            150,
            Arc::new(move |_| {
                tripped_cb.store(true, Ordering::SeqCst);
            }),
        );

        gate.enter_remote();
        for _ in 0..8 {
            thread::sleep(Duration::from_millis(40));
            gate.touch_heartbeat();
            assert!(gate.is_remote());
        }
        assert!(!tripped.load(Ordering::SeqCst));

        gate.release_local(PanicReason::ExplicitRelease);
        drop(watchdog);
    }
}
