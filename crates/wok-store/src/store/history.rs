//! Seek within a bounded history reply. The host retains the cursor with the
//! authorised filters. It is never accepted as evidence of permission.
use super::*;
use nostr::filter::MatchEventOptions;
use nostr::key::PublicKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryCursor {
    pub(super) created_at: i64,
    pub(super) id: [u8; 32],
}

/// A bounded prefix of the ordered union. A continuation is present only
/// when another eligible key existed in this read snapshot.
pub struct HistoryPage {
    pub events: Vec<StoredEvent>,
    pub next: Option<HistoryCursor>,
}

type Key = (Reverse<i64>, [u8; 32]);

enum Source {
    Event(i64),
    Receipt,
}

const RECEIPT_KEYS: &str = "SELECT created_at,id FROM local_receipts INDEXED BY local_page
 WHERE recipient=?1 AND kind=?2 AND created_at BETWEEN ?3 AND ?4
 AND received_at<=?5 AND expires_at>?5
 AND (created_at<?6 OR (created_at=?6 AND id>?7))
 ORDER BY created_at DESC,id LIMIT ?8";

impl SqliteEventStore {
    /// Read an ordered page with a per-filter limit and a shared byte budget.
    /// Include the size of the wire envelope for each event in `overhead`.
    pub fn history_page(
        &self,
        visibility: Visibility,
        filters: &[Filter],
        now: u64,
        after: Option<&HistoryCursor>,
        overhead: usize,
    ) -> Result<HistoryPage, EventStoreError> {
        self.read_page(visibility, filters, now, after, overhead, None)
    }

    pub(super) fn read_page(
        &self,
        visibility: Visibility,
        filters: &[Filter],
        now: u64,
        after: Option<&HistoryCursor>,
        overhead: usize,
        inbox: Option<(&PublicKey, InboxPage)>,
    ) -> Result<HistoryPage, EventStoreError> {
        if !(1..=8).contains(&filters.len()) {
            return Err(EventStoreError::Query);
        }
        let mut queries = Vec::new();
        let mut bound = MAX_QUERY_EVENTS;
        if let Some((_, p)) = inbox {
            if filters.len() != 1 || !(1..=MAX_QUERY_EVENTS).contains(&p.limit) || p.until < p.since
            {
                return Err(EventStoreError::Query);
            }
            bound = p.limit.min(filters[0].limit.unwrap_or(MAX_QUERY_EVENTS));
        }
        for filter in filters {
            if filter.search.is_some() {
                return Err(EventStoreError::Query);
            }
            let n = filter.limit.unwrap_or(bound).min(bound);
            if n == 0 {
                continue;
            }
            let drive = self.drive(visibility, filter)?;
            if let Some(q) = build_query_at(
                visibility,
                filter,
                now,
                n + 1,
                drive,
                QueryColumns::Keys,
                after,
            )? {
                queries.push((q, n));
            }
        }
        self.with_reader(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut keys = BTreeMap::<Key, Source>::new();
            let mut stop = None;
            for ((sql, values), n) in queries {
                let mut stmt = tx.prepare_cached(&sql)?;
                let mut rows = stmt.query(params_from_iter(values))?;
                let mut count = 0;
                while let Some(row) = rows.next()? {
                    let key = (Reverse(row.get(0)?), row.get(1)?);
                    // A short filter must not let a longer branch move the
                    // cursor past its first unreturned match.
                    if count == n {
                        stop = Some(stop.map_or(key, |old: Key| old.min(key)));
                        break;
                    }
                    keys.insert(key, Source::Event(row.get(2)?));
                    count += 1;
                }
            }
            if let Some((recipient, p)) = inbox
                && bound > 0
            {
                let mut stmt = tx.prepare_cached(RECEIPT_KEYS)?;
                let mut rows = stmt.query(params![
                    recipient.as_bytes(),
                    p.kind,
                    i64::try_from(p.since).map_err(|_| EventStoreError::Query)?,
                    i64::try_from(p.until).map_err(|_| EventStoreError::Query)?,
                    i64::try_from(now).map_err(|_| EventStoreError::Query)?,
                    after.map_or(i64::MAX, |c| c.created_at),
                    after.map_or(&[][..], |c| &c.id[..]),
                    (bound + 1) as i64,
                ])?;
                while let Some(row) = rows.next()? {
                    let key = (Reverse(row.get(0)?), row.get(1)?);
                    keys.insert(key, Source::Receipt);
                }
            }
            let mut events = Vec::new();
            let mut bytes = 0usize;
            let mut last = None;
            let mut more = false;
            for (key, source) in keys {
                if events.len() == bound || stop.is_some_and(|end| key >= end) {
                    more = true;
                    break;
                }
                let (Reverse(at), id) = key;
                let json: String = match source {
                    Source::Event(seq) => tx
                        .prepare_cached("SELECT json FROM events WHERE seq=? AND visibility=?")?
                        .query_row(params![seq, visibility.key()], |r| r.get(0))?,
                    Source::Receipt => {
                        let (recipient, p) = inbox.ok_or(EventStoreError::Corrupt)?;
                        let mut statement = tx.prepare_cached(
                            "SELECT json FROM local_receipts WHERE id=? AND recipient=? AND kind=?",
                        )?;
                        let text: String = statement
                            .query_row(params![id, recipient.as_bytes(), p.kind], |r| r.get(0))?;
                        let event: Event =
                            serde_json::from_str(&text).map_err(|_| EventStoreError::Corrupt)?;
                        if event.verify().is_err()
                            || event.kind.as_u16() != p.kind
                            || !filters[0].match_event(&event, MatchEventOptions::default())
                        {
                            return Err(EventStoreError::Corrupt);
                        }
                        text
                    }
                };
                bytes = bytes.saturating_add(json.len()).saturating_add(overhead);
                if bytes > crate::relay::MAX_REQ_REPLY_BYTES {
                    more = true;
                    break;
                }
                let event = StoredEvent::from_stored(json)?;
                if i64::try_from(event.created_at).ok() != Some(at)
                    || hex_key(&event.id) != Some(id)
                {
                    return Err(EventStoreError::Corrupt);
                }
                events.push(event);
                last = Some(HistoryCursor { created_at: at, id });
            }
            more |= stop.is_some();
            if more && last.is_none() {
                return Err(EventStoreError::Query);
            }
            tx.commit()?;
            Ok(HistoryPage {
                events,
                next: if more { last } else { None },
            })
        })
    }
}
