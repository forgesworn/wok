//! What each limited author has been charged, kept in memory beside the writer
//! connection.
//!
//! Nothing is stored for it. An author's total is summed from their rows when
//! a write with an author ceiling first needs it, and from then on moves with
//! every change the writer commits. A store none of whose writes carries such
//! a ceiling holds no total and does no work here.
use super::*;
use std::collections::HashMap;

/// One author within one partition.
pub(super) type AuthorKey = (i64, [u8; 32]);

/// The most totals held at once. When another would pass it they are all
/// dropped, and each is counted again when it is next needed, so the number of
/// authors a store meets does not decide the memory it holds.
const MAX_TRACKED_AUTHORS: usize = 4096;

/// The charge of one row, for a statement that only adds rows up.
/// `octet_length` takes a value's length from the row's header, where the
/// triggers' cast would read all of a long event from the disk.
fn row_costs() -> [(&'static str, String); 5] {
    charge_costs_by(|column| format!("octet_length({column})"))
}

/// The statements whose results add up to one author's total. `?1` is the
/// partition and `?2` the author.
pub(super) fn total_sql() -> [String; 5] {
    row_costs().map(|(table, cost)| match table {
        "events" => format!(
            "SELECT coalesce(sum({cost}),0) FROM events AS ROW INDEXED BY events_author_kind \
             WHERE ROW.visibility=?1 AND ROW.author=?2"
        ),
        "tags" => format!(
            "SELECT coalesce(sum({cost}),0) FROM events AS e INDEXED BY events_author_kind \
             CROSS JOIN tags AS ROW ON ROW.seq=e.seq WHERE e.visibility=?1 AND e.author=?2"
        ),
        _ => format!(
            "SELECT coalesce(sum({cost}),0) FROM {table} AS ROW \
             WHERE ROW.visibility=?1 AND ROW.author=?2"
        ),
    })
}

/// The events `EXPIRE_SQL` deletes for the same two values, each with its
/// author and what it and its tags are charged. A coordinate's head outlives
/// its event, so an author stays charged for that.
pub(super) fn expiring_sql() -> String {
    let [(_, event), (_, tag), ..] = row_costs();
    let (event, tag) = (event.replace("ROW.", "e."), tag.replace("ROW.", "t."));
    format!(
        "SELECT e.visibility,e.author,\
         ({event})+(SELECT coalesce(sum({tag}),0) FROM tags AS t WHERE t.seq=e.seq) \
         FROM events AS e INDEXED BY events_expiry \
         WHERE e.expires_at IS NOT NULL AND e.expires_at<=? ORDER BY e.expires_at LIMIT ?"
    )
}

/// Sum one author's charges from the rows themselves.
fn count(conn: &Connection, (scope, author): &AuthorKey) -> Result<u64, rusqlite::Error> {
    let mut total = 0_u64;
    for sql in total_sql() {
        let bytes: i64 = conn.query_row(&sql, params![scope, author], |row| row.get(0))?;
        total = total.saturating_add(bytes.max(0) as u64);
    }
    Ok(total)
}

fn key(put: &PreparedPut) -> AuthorKey {
    (put.visibility.key(), *put.event.pubkey.as_bytes())
}

/// The totals held now. Every one of them is what its author's committed rows
/// add up to: anything that cannot say exactly what it changed drops them.
#[derive(Default)]
pub(super) struct AuthorTotals {
    bytes: HashMap<AuthorKey, u64>,
}

impl AuthorTotals {
    /// Drop every total, so that each is counted again when next needed.
    pub(super) fn forget(&mut self) {
        self.bytes = HashMap::new();
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Move a held total by what a committed change came to. One that would
    /// leave the range of a total was wrong, so it is dropped instead.
    fn apply(&mut self, author: &AuthorKey, change: i64) {
        if let Some(total) = self.bytes.get_mut(author) {
            match total.checked_add_signed(change) {
                Some(moved) => *total = moved,
                None => {
                    self.bytes.remove(author);
                }
            }
        }
    }

    /// Take off what a committed expiry sweep freed.
    pub(super) fn credit(&mut self, freed: &Freed) {
        for (author, bytes) in &freed.events {
            self.apply(author, -bytes);
        }
    }

    #[cfg(test)]
    pub(super) fn held(&mut self) -> &mut HashMap<AuthorKey, u64> {
        &mut self.bytes
    }
}

/// What one expiry sweep takes from the authors of the events it deletes.
pub(super) struct Freed {
    events: Vec<(AuthorKey, i64)>,
    used_before: u64,
}

impl Freed {
    /// Read what the sweep is about to delete, inside its transaction.
    pub(super) fn read(tx: &Connection, now: i64) -> Result<Self, rusqlite::Error> {
        let events = tx
            .prepare(&expiring_sql())?
            .query_map(params![now, MAX_EXPIRE_EVENTS as i64], |row| {
                Ok(((row.get(0)?, row.get(1)?), row.get(2)?))
            })?
            .collect::<Result<_, _>>()?;
        Ok(Self {
            events,
            used_before: usage(tx)?,
        })
    }

    /// This again, if the sweep deleted as many events as were read and freed
    /// what they came to.
    pub(super) fn checked(
        self,
        tx: &Connection,
        deleted: usize,
    ) -> Result<Option<Self>, rusqlite::Error> {
        let expected: i64 = self.events.iter().map(|(_, bytes)| bytes).sum();
        let freed = self.used_before as i64 - usage(tx)? as i64;
        Ok((deleted == self.events.len() && freed == expected).then_some(self))
    }
}

/// The totals as one pass over a batch sees them. Its events see each other's
/// changes, and the totals see none of them until [`Pass::committed`].
pub(super) struct Pass<'a> {
    totals: &'a mut AuthorTotals,
    changes: HashMap<AuthorKey, i64>,
}

impl<'a> Pass<'a> {
    /// Begin a pass over `puts`, counting the authors a ceiling applies to
    /// that no total is held for. Call it before the pass's transaction opens:
    /// a first count reads all of an author's rows, and need not be repeated
    /// if the pass is.
    pub(super) fn begin<'p>(
        totals: &'a mut AuthorTotals,
        conn: &Connection,
        puts: impl Iterator<Item = &'p PreparedPut>,
    ) -> Result<Self, rusqlite::Error> {
        let limited: BTreeSet<AuthorKey> = puts
            .filter(|put| put.author_ceiling.is_some())
            .map(key)
            .collect();
        let missing = |totals: &AuthorTotals| {
            limited
                .iter()
                .filter(|author| !totals.bytes.contains_key(*author))
                .copied()
                .collect::<Vec<_>>()
        };
        let mut wanted = missing(totals);
        if !wanted.is_empty() && totals.bytes.len() + wanted.len() > MAX_TRACKED_AUTHORS {
            totals.forget();
            wanted = missing(totals);
        }
        for author in wanted {
            let bytes = count(conn, &author)?;
            totals.bytes.insert(author, bytes);
        }
        Ok(Self {
            totals,
            changes: HashMap::new(),
        })
    }

    /// What `put`'s author is charged now, this pass's own changes included.
    /// `None` when no total is held for them.
    pub(super) fn total(&self, put: &PreparedPut) -> Option<u64> {
        let author = key(put);
        let held = *self.totals.bytes.get(&author)?;
        held.checked_add_signed(self.changes.get(&author).copied().unwrap_or(0))
    }

    /// Note what applying `put` changed. A put with no ceiling of its own
    /// still moves its author's total, if one is held.
    pub(super) fn changed(&mut self, put: &PreparedPut, change: i64) {
        let author = key(put);
        if self.totals.bytes.contains_key(&author) {
            let changed = self.changes.entry(author).or_default();
            *changed = changed.saturating_add(change);
        }
    }

    /// The pass's transaction committed.
    pub(super) fn committed(self) {
        for (author, change) in &self.changes {
            self.totals.apply(author, *change);
        }
    }

    /// The pass's commit failed, so what the rows hold now is not known.
    pub(super) fn uncertain(self) {
        self.totals.forget();
    }
}
