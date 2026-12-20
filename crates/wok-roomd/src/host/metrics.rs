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
    pub idle: AtomicU64,
    pub query: Window,
    pub delivery: Window,
    pub expiry: Window,
    write: Window,
    growth: Mutex<Growth>,
}

#[derive(Default)]
pub(super) struct Window {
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
        self.write.record(start);
    }
}

impl Window {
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
        let storage = relay.storage_metrics()?;
        let growth = m.growth.lock().unwrap_or_else(|e| e.into_inner()).observe(
            Instant::now(),
            result["usedBytes"].as_u64().ok_or(RoomError::Unavailable)?,
            storage["remainingBytes"].as_u64(),
            storage["availableBytes"].as_u64(),
        );
        result["metrics"] = json!({
            "activeConnections": self.limits.connections - self.slots.available_permits(),
            "connectionLimit": self.limits.connections,
            "eventsReceived":read(&m.received),
            "eventsStored":read(&m.stored),
            "duplicates":read(&m.duplicates),
            "ephemeral":read(&m.ephemeral),
            "eventsDelivered":read(&m.delivered),
            "writeLatencyUs":m.write.percentiles(),
            "queryLatencyUs":m.query.percentiles(),
            "deliveryLatencyUs":m.delivery.percentiles(),
            "expiryLatencyUs":m.expiry.percentiles(),
            "idleChecks":read(&m.idle),
            "storage":storage,
            "forecast":growth,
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
    let m = Window::default();
    assert!(m.percentiles()["p95"].is_null());
    m.latencies.lock().unwrap().extend((1..=1024).rev());
    assert_eq!(
        m.percentiles(),
        json!({"samples":1024,"p50":512,"p95":973,"p99":1014})
    );
    m.record(Instant::now());
    assert_eq!(m.percentiles()["samples"], 1024);
}

/// Two independent trends. Free space includes other users of this volume.
/// Compare status samples at least a minute apart and forget stale trends
/// immediately after reclamation. Nothing is written to disk.
#[derive(Default)]
struct Growth {
    logical: Trend,
    physical: Trend,
}

#[derive(Default)]
struct Trend {
    start: Option<(Instant, i128)>,
    last: Option<i128>,
    rate: Option<f64>,
}

impl Trend {
    fn sample(&mut self, now: Instant, usage: i128, remaining: Option<u64>) -> Value {
        let (at, base) = *self.start.get_or_insert((now, usage));
        let elapsed = now.saturating_duration_since(at).as_secs_f64();
        let reclaimed = self.last.replace(usage).is_some_and(|last| usage < last);
        if reclaimed {
            self.rate = None;
        } else if elapsed >= 60.0 {
            self.rate = Some((usage - base) as f64 / elapsed);
        }
        let rate = self.rate;
        let seconds = match (remaining, rate) {
            (Some(0), _) => Some(0.0),
            (Some(headroom), Some(rate)) if rate > 0.0 => Some(headroom as f64 / rate),
            _ => None,
        };
        let state = match rate {
            _ if reclaimed => "reclaimed",
            None => "insufficient",
            Some(0.0) => "flat",
            Some(_) => "growing",
        };
        if reclaimed || elapsed >= 60.0 {
            self.start = Some((now, usage));
        }
        json!({"state":state,"bytesPerSecond":rate,"secondsRemaining":seconds})
    }
}

impl Growth {
    fn observe(
        &mut self,
        now: Instant,
        used: u64,
        remaining: Option<u64>,
        available: Option<u64>,
    ) -> Value {
        let logical = self.logical.sample(now, used.into(), remaining);
        let physical = match available {
            Some(space) => self.physical.sample(now, -i128::from(space), available),
            None => {
                self.physical = Trend::default();
                Value::Null
            }
        };
        json!({"logical":logical,"physical":physical})
    }
}

#[test]
fn forecasts_use_distinct_rates_and_reset_on_reclamation_or_restart() {
    let mut m = Growth::default();
    let t = Instant::now();
    let at = |n| t + Duration::from_secs(n);
    let first = m.observe(t, 100, Some(900), Some(9000));
    assert_eq!(first["logical"]["state"], "insufficient");
    assert!(first["logical"]["secondsRemaining"].is_null());
    assert!(m.observe(at(5), 105, Some(895), Some(9000))["physical"]["bytesPerSecond"].is_null());
    let next = m.observe(at(60), 160, Some(840), Some(8880));
    assert_eq!(next["logical"]["secondsRemaining"], 840.0);
    assert_eq!(next["physical"]["secondsRemaining"], 4440.0);
    let after = m.observe(at(61), 50, Some(950), Some(8990));
    assert_eq!(after["logical"]["state"], "reclaimed");
    assert!(after["physical"]["secondsRemaining"].is_null());
    let flat = m.observe(at(121), 50, Some(950), None);
    assert_eq!(flat["logical"]["state"], "flat");
    assert!(flat["logical"]["secondsRemaining"].is_null());
    assert!(flat["physical"].is_null());
    assert_eq!(
        Growth::default().observe(at(125), 52, Some(948), Some(8900))["logical"],
        first["logical"]
    );
}
