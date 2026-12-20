//! Recovery sees only the authorised room partition. An ask connection
//! does not have a room history, even when its key also has a grant.
use super::*;
use wok_store::{HistoryCursor, HistoryPage, relay::MAX_NEGENTROPY_EVENTS};

impl RoomRelay {
    fn readable_room(&self, access: &Access, now: u64) -> Result<&SqliteEventStore> {
        self.check(access, now, false)?;
        if access.door != Door::Room {
            return Err(RoomError::Removed);
        }
        self.stores.get(&self.hash(&access.room))
    }

    pub(crate) fn page(
        &self,
        access: &Access,
        filters: &[Filter],
        now: u64,
        after: Option<&HistoryCursor>,
        overhead: usize,
    ) -> Result<HistoryPage> {
        Ok(self.readable_room(access, now)?.history_page(
            access.visibility(),
            filters,
            now,
            after,
            overhead,
        )?)
    }

    pub(crate) fn reconciliation_keys(
        &self,
        access: &Access,
        filter: &Filter,
        now: u64,
    ) -> Result<Vec<(u64, [u8; 32])>> {
        let mut keys = Vec::new();
        let mut invalid = false;
        self.readable_room(access, now)?.query_stored_each(
            access.visibility(),
            filter,
            now,
            &mut |row| {
                let mut id = [0; 32];
                if hex::decode_to_slice(&row.id, &mut id).is_err() {
                    invalid = true;
                    return false;
                }
                keys.push((row.created_at, id));
                keys.len() <= MAX_NEGENTROPY_EVENTS
            },
        )?;
        if invalid {
            return Err(RoomError::Unavailable);
        }
        Ok(keys)
    }
}
