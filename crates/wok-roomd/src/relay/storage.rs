//! The room turn covers quota, commit and ordered publication. Readers use
//! the store's WAL snapshots and never need the turn. Only admitted writes
//! can join another caller's batch, since asks and supervisor traffic have
//! their own state transitions under the host's exclusive snapshot lock.
use super::*;
use std::collections::VecDeque;
use std::sync::{
    RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    mpsc,
};

const GROUP_EVENTS: usize = 16;
const GROUP_WEIGHT: usize = 1024 * 1024;

struct Submit {
    access: Access,
    put: PreparedPut,
    reply: mpsc::Sender<Result<PutOutcome>>,
    queued_at: Instant,
}

struct Room {
    db: SqliteEventStore,
    writer: Mutex<()>,
    queued: Mutex<VecDeque<Submit>>,
}

impl Room {
    fn take_batch(&self) -> Result<Vec<Submit>> {
        let mut queue = self.queued.lock().map_err(|_| RoomError::Unavailable)?;
        let mut weight = 0;
        let mut events = 0;
        for item in queue.iter().take(GROUP_EVENTS) {
            weight += item.put.weight();
            if events > 0 && weight > GROUP_WEIGHT {
                break;
            }
            events += 1;
        }
        Ok(queue.drain(..events).collect())
    }
}

#[derive(Default)]
pub(super) struct Storage {
    rooms: BTreeMap<String, Room>,
    // An exclusive lock drains reservations before spending the last bytes.
    writers: RwLock<()>,
    budget: Mutex<Budget>,
    sweep: VecDeque<(String, u8)>,
    pending: AtomicUsize,
    peak_pending: AtomicUsize,
    queue: Timing,
    commit: Timing,
    peak: AtomicUsize,
}

#[derive(Default)]
struct Timing {
    samples: AtomicU64,
    total: AtomicU64,
    max: AtomicU64,
}

impl Timing {
    fn record(&self, start: Instant) {
        let micros = start.elapsed().as_micros() as u64;
        self.samples.fetch_add(1, Relaxed);
        self.total.fetch_add(micros, Relaxed);
        self.max.fetch_max(micros, Relaxed);
    }

    fn snapshot(&self) -> Value {
        json!({
            "samples": self.samples.load(Relaxed),
            "totalMicros": self.total.load(Relaxed),
            "maxMicros": self.max.load(Relaxed),
        })
    }
}

#[derive(Default)]
struct Budget {
    // Includes stores absent from the supervisor's latest snapshot.
    bytes: BTreeMap<String, u64>,
    reserved: u64,
}

impl Budget {
    fn used(&self) -> u64 {
        self.bytes.values().copied().fold(0, u64::saturating_add)
    }

    fn remaining(&self, hash: &str, max: u64) -> u64 {
        self.bytes
            .iter()
            .filter(|(id, _)| id.as_str() != hash)
            .fold(max, |left, (_, bytes)| left.saturating_sub(*bytes))
    }
}

impl Storage {
    pub(super) fn len(&self) -> usize {
        self.rooms.len()
    }

    pub(super) fn contains_key(&self, hash: &str) -> bool {
        self.rooms.contains_key(hash)
    }

    pub(super) fn insert(&mut self, hash: String, db: SqliteEventStore) -> Result<()> {
        let bytes = db.logical_bytes()?;
        self.budget
            .get_mut()
            .map_err(|_| RoomError::Unavailable)?
            .bytes
            .insert(hash.clone(), bytes);
        self.rooms.insert(
            hash,
            Room {
                db,
                writer: Mutex::new(()),
                queued: Mutex::new(VecDeque::new()),
            },
        );
        Ok(())
    }

    pub(super) fn used(&self) -> Result<u64> {
        Ok(self
            .budget
            .lock()
            .map_err(|_| RoomError::Unavailable)?
            .used())
    }

    fn room(&self, hash: &str) -> Result<&Room> {
        self.rooms.get(hash).ok_or(RoomError::Unavailable)
    }

    #[cfg(test)]
    pub(super) fn hold_writer(&self, hash: &str) -> std::sync::MutexGuard<'_, ()> {
        self.room(hash).unwrap().writer.lock().unwrap()
    }

    #[cfg(test)]
    pub(super) fn queued_ids(&self, hash: &str) -> Vec<nostr::event::EventId> {
        self.room(hash)
            .unwrap()
            .queued
            .lock()
            .unwrap()
            .iter()
            .map(|item| item.put.event().id)
            .collect()
    }

    pub(super) fn get(&self, hash: &str) -> Result<&SqliteEventStore> {
        Ok(&self.room(hash)?.db)
    }

    // Lock order is one room turn, then writers, then budget. Do not hold
    // the accounting mutex across a database call. A shared reservation of
    // 1 MiB per event covers even 256 KiB of JSON repeated as indexed tags
    // and coordinates, plus fixed charges for all 512 tags and tombstones.
    // Reserve before a whole group so a partial commit is never replayed.
    fn with_budget<T>(
        &self,
        hash: &str,
        max: u64,
        cap: u64,
        count: usize,
        commit: impl FnOnce(&SqliteEventStore, u64) -> Result<T>,
    ) -> Result<T> {
        let db = self.get(hash)?;
        let shared = self.writers.read().map_err(|_| RoomError::Unavailable)?;
        let reservation = {
            let mut budget = self.budget.lock().map_err(|_| RoomError::Unavailable)?;
            let before = budget.bytes[hash];
            let slice = (count as u64 * 1024 * 1024).min(cap.saturating_sub(before));
            if max
                .saturating_sub(budget.used())
                .saturating_sub(budget.reserved)
                >= slice
            {
                budget.reserved += slice;
                Some(((before + slice).min(cap), slice))
            } else {
                None
            }
        };
        let run = |limit, reserved| {
            let result = commit(db, limit);
            // A read failure after COMMIT must neither turn an accepted
            // event into a refusal nor lend its space to another writer.
            let bytes = db.logical_bytes();
            let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
            budget.reserved -= reserved;
            let before = budget.bytes.get_mut(hash).expect("registered room");
            *before = bytes.unwrap_or(limit.max(*before));
            result
        };
        if let Some((limit, reserved)) = reservation {
            return run(limit, reserved);
        }
        drop(shared);
        let _exclusive = self.writers.write().map_err(|_| RoomError::Unavailable)?;
        let limit = self
            .budget
            .lock()
            .map_err(|_| RoomError::Unavailable)?
            .remaining(hash, max);
        run(limit.min(cap), 0)
    }

    pub(super) fn purge(&mut self, hash: &str) -> Result<u64> {
        let Some(store) = self.rooms.get_mut(hash) else {
            return Ok(0);
        };
        let count = store.db.purge_room_database()?;
        self.rooms.remove(hash);
        self.sweep.retain(|(room, _)| room != hash);
        self.budget
            .get_mut()
            .map_err(|_| RoomError::Unavailable)?
            .bytes
            .remove(hash);
        Ok(count)
    }

    pub(super) fn expire_slice(&mut self, now: u64) -> Result<bool> {
        if self.sweep.is_empty() {
            self.sweep
                .extend(self.rooms.keys().cloned().map(|hash| (hash, 32)));
        }
        let Some((hash, turns)) = self.sweep.pop_front() else {
            return Ok(false);
        };
        let db = &self.rooms[&hash].db;
        let removed = db.expire(now)?;
        if removed == MAX_EXPIRE_EVENTS && turns > 1 {
            self.sweep.push_back((hash.clone(), turns - 1));
        }
        // Also reconcile a conservative charge from a prior read failure.
        self.budget
            .get_mut()
            .map_err(|_| RoomError::Unavailable)?
            .bytes
            .insert(hash, db.logical_bytes()?);
        Ok(!self.sweep.is_empty())
    }
}

impl RoomRelay {
    pub(crate) fn storage_metrics(&self) -> Result<Value> {
        let budget = self
            .stores
            .budget
            .lock()
            .map_err(|_| RoomError::Unavailable)?;
        let remaining = self
            .max_bytes
            .saturating_sub(budget.used())
            .saturating_sub(budget.reserved);
        drop(budget);
        Ok(json!({
            "maxBytes": self.max_bytes,
            "remainingBytes": remaining,
            "availableBytes": fs2::available_space(&self.root).ok().map(|bytes| bytes.saturating_sub(self.min_free_bytes)),
            "limitedRooms": self.rooms.values().filter(|r| r.max_bytes.is_some()).count(),
            "memberBatches": self.stores.commit.samples.load(Relaxed),
            "queue": self.stores.queue.snapshot(),
            "commit": self.stores.commit.snapshot(),
            "peakBatchEvents": self.stores.peak.load(Relaxed),
            "pendingMemberWrites": self.stores.pending.load(Relaxed),
            "peakPendingMemberWrites": self.stores.peak_pending.load(Relaxed),
        }))
    }

    fn ceiling(&self, room: &str) -> Result<u64> {
        let spec = self.rooms.get(room).ok_or(RoomError::Removed)?;
        Ok(spec.max_bytes.unwrap_or(self.max_bytes))
    }

    /// The supervisor and ask door hold the exclusive snapshot. No other
    /// room writer can run, even while they publish a committed pair.
    pub(super) fn write_exclusive<T>(
        &self,
        room: &str,
        count: usize,
        commit: impl FnOnce(&SqliteEventStore, u64) -> Result<T>,
    ) -> Result<T> {
        self.stores.with_budget(
            &self.hash(room),
            self.max_bytes,
            self.ceiling(room)?,
            count,
            commit,
        )
    }

    /// No collecting delay. Whichever publisher has the turn takes only
    /// work already queued, in FIFO order. The host allows one outstanding
    /// write per connection. Every submitter holds a shared snapshot until
    /// it has its answer, so purge and grant replacement cannot race a turn.
    pub(crate) fn publish_member(
        &self,
        access: &Access,
        event: &Event,
        clock: impl Fn() -> u64,
        mut deliver: impl FnMut(Live),
    ) -> Result<PutOutcome> {
        if access.door != Door::Room {
            return Err(RoomError::Invalid);
        }
        let now = clock();
        self.check(access, now, true)?;
        self.validate(access, event, now)?;
        let put = Self::prepare(access, event, now)?;
        let hash = self.hash(&access.room);
        let room = self.stores.room(&hash)?;
        let cap = self.ceiling(&access.room)?;
        let (reply, result) = mpsc::channel();
        {
            let mut queue = room.queued.lock().map_err(|_| RoomError::Unavailable)?;
            queue.push_back(Submit {
                access: access.clone(),
                put,
                reply,
                queued_at: Instant::now(),
            });
            let pending = self.stores.pending.fetch_add(1, Relaxed) + 1;
            self.stores.peak_pending.fetch_max(pending, Relaxed);
        }
        loop {
            let _turn = room.writer.lock().map_err(|_| RoomError::Unavailable)?;
            match result.try_recv() {
                Ok(outcome) => return outcome,
                Err(mpsc::TryRecvError::Disconnected) => return Err(RoomError::Unavailable),
                Err(mpsc::TryRecvError::Empty) => (),
            }
            let batch = room.take_batch()?;
            self.stores.pending.fetch_sub(batch.len(), Relaxed);
            let committed =
                self.stores
                    .with_budget(&hash, self.max_bytes, cap, batch.len(), |db, limit| {
                        let mut puts = Vec::with_capacity(batch.len());
                        let mut recipients = Vec::with_capacity(batch.len());
                        for Submit {
                            access,
                            mut put,
                            reply,
                            queued_at,
                        } in batch
                        {
                            self.stores.queue.record(queued_at);
                            let at = clock();
                            let recheck = self.check(&access, at, true).and_then(|_| {
                                self.validate(&access, put.event(), at)?;
                                let expires = put.event().tags.expiration().map(|t| t.as_secs());
                                self.deadline(&access, expires)
                            });
                            let deadline = match recheck {
                                Ok(deadline) => deadline,
                                Err(error) => {
                                    let _ = reply.send(Err(error));
                                    continue;
                                }
                            };
                            // The snapshot cannot change under a shared lock, but a
                            // grant, lease or event can expire while SQLite is busy.
                            put = put.with_recheck(Arc::new(move |_| Instant::now() < deadline));
                            put.set_byte_ceiling(limit);
                            recipients.push((access, reply));
                            puts.push(put);
                        }
                        let results = if puts.is_empty() {
                            Vec::new()
                        } else {
                            self.stores.peak.fetch_max(puts.len(), Relaxed);
                            let start = Instant::now();
                            let results = db.put_prepared_batch(&puts);
                            self.stores.commit.record(start);
                            results
                        };
                        Ok(puts.into_iter().zip(recipients).zip(results))
                    })?;
            // The room turn still orders delivery, but other rooms can
            // already spend the unneeded portion of this reservation.
            for ((put, (access, reply)), outcome) in committed {
                if matches!(outcome, Ok(PutOutcome::Stored | PutOutcome::Ephemeral)) {
                    deliver(Live::new(&access, put));
                }
                let _ = reply.send(outcome.map_err(RoomError::from));
            }
            if let Ok(outcome) = result.try_recv() {
                return outcome;
            }
        }
    }
}
