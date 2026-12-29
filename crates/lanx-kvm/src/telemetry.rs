//! Bounded input telemetry ring buffer and statistical summary computation.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use tokio::sync::broadcast;

use lanx_proto::rpc::{
    InputTelemetryRecord, TailInputEventsResponse, TelemetryEventKind, TelemetrySummary,
};
use lanx_proto::{NodeId, TraceId};

/// Default ring buffer capacity per `ARCHITECTURE.md §4.4`.
pub const DEFAULT_TELEMETRY_CAPACITY: usize = 4096;

/// Thread-safe bounded ring buffer with live broadcast subscribers.
pub struct TelemetryRingBuffer {
    capacity: usize,
    records: RwLock<VecDeque<InputTelemetryRecord>>,
    next_seq: AtomicU64,
    tx: broadcast::Sender<InputTelemetryRecord>,
}

impl Default for TelemetryRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_TELEMETRY_CAPACITY)
    }
}

impl TelemetryRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        let (tx, _) = broadcast::channel(512);
        Self {
            capacity: cap,
            records: RwLock::new(VecDeque::with_capacity(cap.min(1024))),
            next_seq: AtomicU64::new(1),
            tx,
        }
    }

    /// Records a telemetry event, assigning a monotonic `seq` if `record.seq == 0`,
    /// evicting the oldest record if full, and notifying live subscribers.
    pub fn push(&self, mut record: InputTelemetryRecord) -> InputTelemetryRecord {
        if record.seq == 0 {
            record.seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        } else {
            let mut cur = self.next_seq.load(Ordering::SeqCst);
            while record.seq >= cur {
                match self.next_seq.compare_exchange_weak(
                    cur,
                    record.seq + 1,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }

        {
            let mut guard = self.records.write().expect("telemetry ring write lock");
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(record.clone());
        }

        let _ = self.tx.send(record.clone());
        record
    }

    /// Correlates a remote `TelemetryAck` with the matching in-buffer record by `trace_id`.
    pub fn apply_ack(
        &self,
        trace_id: TraceId,
        rtt_est_us: u64,
        cursor_after: [i32; 2],
        clamped_edge: Option<String>,
        ok: bool,
    ) -> bool {
        let mut guard = self.records.write().expect("telemetry ring write lock");
        if let Some(rec) = guard.iter_mut().rev().find(|r| r.trace_id == trace_id) {
            rec.remote_inject.ack_received = true;
            rec.remote_inject.rtt_est_us = Some(rtt_est_us);
            rec.remote_inject.one_way_est_us = Some(rtt_est_us / 2);
            rec.remote_inject.cursor_after = Some(cursor_after);
            rec.remote_inject.clamped_edge = clamped_edge;
            rec.remote_inject.ok = ok;
            return true;
        }
        false
    }

    pub fn subscribe(&self) -> broadcast::Receiver<InputTelemetryRecord> {
        self.tx.subscribe()
    }

    /// Queries the ring buffer with filtering and computes aggregate gain/latency/rule statistics.
    pub fn query(
        &self,
        since_seq: Option<u64>,
        target_device: Option<NodeId>,
        kinds: &[TelemetryEventKind],
        max_events: usize,
    ) -> TailInputEventsResponse {
        let since = since_seq.unwrap_or(0);
        let limit = max_events.clamp(1, 1000);

        let guard = self.records.read().expect("telemetry ring read lock");
        let filtered: Vec<InputTelemetryRecord> = guard
            .iter()
            .filter(|r| r.seq > since)
            .filter(|r| target_device.map_or(true, |tid| r.target_device == tid))
            .filter(|r| kinds.is_empty() || kinds.contains(&r.kind))
            .take(limit)
            .cloned()
            .collect();

        let next_seq = filtered
            .last()
            .map(|r| r.seq)
            .or_else(|| guard.back().map(|r| r.seq))
            .unwrap_or(since);
        drop(guard);

        let summary = compute_summary(&filtered);
        TailInputEventsResponse {
            next_seq,
            events: filtered,
            summary,
        }
    }
}

/// Computes rolling gain, latency percentiles, ack loss rate, and hotkey rule hit counts.
pub fn compute_summary(events: &[InputTelemetryRecord]) -> TelemetrySummary {
    let mut gains = Vec::new();
    let mut one_ways = Vec::new();
    let mut matched_hotkey_rules: BTreeMap<String, usize> = BTreeMap::new();
    let mut ack_missing = 0usize;

    for r in events {
        if let Some(g) = r.transform.applied_gain {
            if g.is_finite() {
                gains.push(g);
            }
        }
        if let Some(rule) = &r.transform.matched_hotkey_rule {
            *matched_hotkey_rules.entry(rule.clone()).or_insert(0) += 1;
        }
        if r.remote_inject.ack_received {
            if let Some(ow) = r.remote_inject.one_way_est_us {
                one_ways.push(ow);
            }
        } else {
            ack_missing += 1;
        }
    }

    one_ways.sort_unstable();

    let max_applied_gain = gains.iter().copied().reduce(f64::max);
    let mean_applied_gain = if gains.is_empty() {
        None
    } else {
        let avg = gains.iter().sum::<f64>() / gains.len() as f64;
        Some(match max_applied_gain {
            Some(max_g) => avg.min(max_g),
            None => avg,
        })
    };
    let p50_one_way_us = if one_ways.is_empty() {
        None
    } else {
        Some(one_ways[one_ways.len() / 2])
    };
    let p95_one_way_us = if one_ways.is_empty() {
        None
    } else {
        let idx = ((one_ways.len() - 1) * 95) / 100;
        Some(one_ways[idx])
    };
    let ack_loss_rate = if events.is_empty() {
        0.0
    } else {
        ack_missing as f64 / events.len() as f64
    };

    TelemetrySummary {
        event_count: events.len(),
        mean_applied_gain,
        max_applied_gain,
        p50_one_way_us,
        p95_one_way_us,
        ack_loss_rate,
        matched_hotkey_rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanx_proto::rpc::{CaptureTelemetry, RemoteInjectTelemetry, TransformTelemetry};

    fn dummy_record(target: NodeId, kind: TelemetryEventKind, gain: Option<f64>) -> InputTelemetryRecord {
        InputTelemetryRecord {
            seq: 0,
            trace_id: TraceId::new(1),
            timestamp_ms: 1000,
            source_device: NodeId::new_random(),
            target_device: target,
            synthetic: true,
            kind,
            capture: CaptureTelemetry::default(),
            transform: TransformTelemetry {
                applied_gain: gain,
                ..Default::default()
            },
            remote_inject: RemoteInjectTelemetry {
                ack_received: true,
                rtt_est_us: Some(600),
                one_way_est_us: Some(300),
                cursor_after: None,
                clamped_edge: None,
                ok: true,
            },
        }
    }

    #[test]
    fn ring_evicts_oldest_and_filters_by_seq_target_and_kind() {
        let ring = TelemetryRingBuffer::new(16);
        let t1 = NodeId::new_random();
        let t2 = NodeId::new_random();

        for i in 0..20 {
            let target = if i % 2 == 0 { t1 } else { t2 };
            let kind = if i % 3 == 0 {
                TelemetryEventKind::Key
            } else {
                TelemetryEventKind::MouseMove
            };
            ring.push(dummy_record(target, kind, Some(1.5)));
        }

        let all = ring.query(None, None, &[], 100);
        assert_eq!(all.events.len(), 16);
        assert_eq!(all.events[0].seq, 5);
        assert_eq!(all.next_seq, 20);

        let only_t1_keys = ring.query(Some(10), Some(t1), &[TelemetryEventKind::Key], 100);
        assert!(only_t1_keys
            .events
            .iter()
            .all(|e| e.seq > 10 && e.target_device == t1 && e.kind == TelemetryEventKind::Key));
    }
}
