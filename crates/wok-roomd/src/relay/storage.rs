//! Room databases have independent writer locks. Ordinary commits reserve a
//! small slice of the remaining node quota while SQLite is busy. A large
//! commit or a nearly full node gets the entire remaining allowance instead.
use super::*;
use std::sync::{MutexGuard, RwLock};

#[derive(Default)]
pub(super) struct Storage {
    rooms: BTreeMap<String, Mutex<SqliteEventStore>>,
    // An exclusive lock drains reservations before spending the last bytes.
    writers: RwLock<()>,
    budget: Mutex<Budget>,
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
        self.rooms.insert(hash, Mutex::new(db));
        Ok(())
    }

    pub(super) fn used(&self) -> Result<u64> {
        Ok(self.account()?.used())
    }

    fn account(&self) -> Result<MutexGuard<'_, Budget>> {
        self.budget.lock().map_err(|_| RoomError::Unavailable)
    }

    pub(super) fn get(&self, hash: &str) -> Result<MutexGuard<'_, SqliteEventStore>> {
        self.rooms
            .get(hash)
            .ok_or(RoomError::Unavailable)?
            .lock()
            .map_err(|_| RoomError::Unavailable)
    }

    // Lock order is always one room, then writers, then the budget. No
    // database call takes place while holding the accounting mutex.
    // Return the room guard so the caller can deliver in commit order.
    pub(super) fn write<T>(
        &self,
        hash: &str,
        max: u64,
        mut commit: impl FnMut(&SqliteEventStore) -> Result<T>,
    ) -> Result<(T, MutexGuard<'_, SqliteEventStore>)> {
        const SLICE: u64 = 1024 * 1024;
        let mut db = self.get(hash)?;
        let shared = self.writers.read().map_err(|_| RoomError::Unavailable)?;
        let limit = {
            let mut budget = self.account()?;
            if max
                .saturating_sub(budget.used())
                .saturating_sub(budget.reserved)
                >= SLICE
            {
                budget.reserved += SLICE;
                Some(budget.bytes[hash] + SLICE)
            } else {
                None
            }
        };
        let mut run = |limit, reserved| {
            db.set_byte_ceiling(limit);
            let result = commit(&db);
            // A read failure after COMMIT must neither turn an accepted
            // event into a refusal nor lend its space to another writer.
            let bytes = db.logical_bytes();
            let mut budget = self.account()?;
            budget.reserved -= reserved;
            let before = budget.bytes[hash];
            budget
                .bytes
                .insert(hash.to_owned(), bytes.unwrap_or(limit.max(before)));
            result
        };
        if let Some(limit) = limit {
            match run(limit, SLICE) {
                Err(RoomError::Store(EventStoreError::Full)) => (),
                result => return Ok((result?, db)),
            }
        }
        drop(shared);
        let _exclusive = self.writers.write().map_err(|_| RoomError::Unavailable)?;
        let limit = self.account()?.remaining(hash, max);
        Ok((run(limit, 0)?, db))
    }

    pub(super) fn purge(&mut self, hash: &str) -> Result<u64> {
        let Some(store) = self.rooms.get_mut(hash) else {
            return Ok(0);
        };
        let count = store
            .get_mut()
            .map_err(|_| RoomError::Unavailable)?
            .purge_room_database()?;
        self.rooms.remove(hash);
        self.budget
            .get_mut()
            .map_err(|_| RoomError::Unavailable)?
            .bytes
            .remove(hash);
        Ok(count)
    }

    pub(super) fn expire(&mut self, now: u64) -> Result<()> {
        let budget = self.budget.get_mut().map_err(|_| RoomError::Unavailable)?;
        for (hash, store) in &mut self.rooms {
            let db = store.get_mut().map_err(|_| RoomError::Unavailable)?;
            for _ in 0..32 {
                if db.expire(now)? < MAX_EXPIRE_EVENTS {
                    break;
                }
            }
            budget.bytes.insert(hash.clone(), db.logical_bytes()?);
        }
        Ok(())
    }
}
