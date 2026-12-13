//! Process totals for the private control socket. Never retain an event,
//! subscription, peer address, device key, room name or database path.
use super::*;
use std::collections::VecDeque;

const SAMPLE_COUNT: usize = 1024;

#[derive(Default)]
pub(super) struct Metrics {
    pub received: AtomicU64,
    pub delivered: AtomicU64,
    pub refused: AtomicU64,
    pub auth: AtomicU64,
    pub rate: AtomicU64,
    pub subscriptions: AtomicU64,
    pub lagged: AtomicU64,
    pub peak_pending: AtomicU64,
    pub renewals: AtomicU64,
    pub rejected_syncs: AtomicU64,
    stored: AtomicU64,
    duplicates: AtomicU64,
    ephemeral: AtomicU64,
    latencies: Mutex<VecDeque<u64>>,
}

impl Metrics {
    pub fn accepted(&self, outcome: PutOutcome) {
        match outcome {
            PutOutcome::Stored => &self.stored,
            PutOutcome::Duplicate => &self.duplicates,
            PutOutcome::Ephemeral => &self.ephemeral,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record(&self, start: Instant) {
        let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let mut samples = self.latencies.lock().unwrap_or_else(|e| e.into_inner());
        if samples.len() == SAMPLE_COUNT {
            samples.pop_front();
        }
        samples.push_back(micros);
    }

    fn percentiles(&self) -> Value {
        let mut samples: Vec<_> = self
            .latencies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect();
        samples.sort_unstable();
        let rank = |p: usize| samples.get((samples.len() * p).div_ceil(100).saturating_sub(1));
        json!({"samples":samples.len(),"p50":rank(50),"p95":rank(95),"p99":rank(99)})
    }
}

impl Host {
    pub(super) fn status(&self, relay: &RoomRelay) -> Result<Value, RoomError> {
        let mut result = relay.status()?;
        let m = &self.metrics;
        let r = &self.refusals;
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let (database, wal) = relay.file_bytes()?;
        let pending = self
            .live
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(std::sync::Weak::upgrade)
            .map(|feed| feed.len())
            .max()
            .unwrap_or(0);
        result["metrics"] = json!({
            "activeConnections": self.limits.connections - self.slots.available_permits(),
            "connectionLimit": self.limits.connections,
            "eventsReceived":read(&m.received),
            "eventsStored":read(&m.stored),
            "duplicates":read(&m.duplicates),
            "ephemeral":read(&m.ephemeral),
            "eventsDelivered":read(&m.delivered),
            "writeLatencyUs":m.percentiles(),
            "queueDepth":pending,
            "queueLimit":QUEUE_LIMIT,
            "peakReaderBacklog":read(&m.peak_pending),
            "laggedConnections":read(&m.lagged),
            "databaseBytes":database,
            "walBytes":wal,
            "leaseRemainingMs":relay.lease_remaining_ms(),
            "leaseRenewals":read(&m.renewals),
            "leaseRefusals":read(&m.rejected_syncs),
            "refusals":{
                "capacity":read(&r.full),"addressRate":read(&r.fast),
                "askCapacity":read(&r.asks),"silent":read(&r.silent),
                "auth":read(&m.auth),"frameRate":read(&m.rate),
                "event":read(&m.refused),"subscription":read(&m.subscriptions)
            }
        });
        Ok(result)
    }
}

#[test]
fn latency_window_is_bounded_and_uses_nearest_ranks() {
    let m = Metrics::default();
    assert!(m.percentiles()["p95"].is_null());
    m.latencies.lock().unwrap().extend((1..=1024).rev());
    assert_eq!(
        m.percentiles(),
        json!({"samples":1024,"p50":512,"p95":973,"p99":1014})
    );
    m.record(Instant::now());
    assert_eq!(m.percentiles()["samples"], 1024);
}
