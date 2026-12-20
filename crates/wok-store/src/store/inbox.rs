//! Addressed local receipts. These never enter events, tags, reconciliation,
//! export, live delivery or the ordinary query and count paths. The host
//! supplies the authenticated actor, authorised recipient and retention policy.
use super::*;
use nostr::key::PublicKey;

pub(super) const SCHEMA: &str = "
CREATE TABLE local_receipts (
    id BLOB PRIMARY KEY CHECK(length(id)=32),
    actor BLOB NOT NULL CHECK(length(actor)=32),
    recipient BLOB NOT NULL CHECK(length(recipient)=32),
    grant_id BLOB NOT NULL CHECK(length(grant_id)=16),
    kind INTEGER NOT NULL, created_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    charge INTEGER NOT NULL CHECK(charge>0), json TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX local_page ON local_receipts(recipient,kind,created_at DESC,id);
CREATE INDEX local_expiry ON local_receipts(expires_at);
CREATE TRIGGER local_charge_insert AFTER INSERT ON local_receipts
    BEGIN UPDATE usage SET bytes=bytes+NEW.charge WHERE id=1; END;
CREATE TRIGGER local_charge_delete AFTER DELETE ON local_receipts
    BEGIN UPDATE usage SET bytes=bytes-OLD.charge WHERE id=1; END;
CREATE TRIGGER local_immutable BEFORE UPDATE ON local_receipts
    BEGIN SELECT RAISE(ABORT,'immutable local receipt'); END;";

pub(super) fn validate(conn: &Connection) -> Result<(), EventStoreError> {
    conn.prepare(
        "SELECT id,actor,recipient,grant_id,kind,created_at,received_at,expires_at,charge,json
                  FROM local_receipts LIMIT 0",
    )
    .map_err(|_| EventStoreError::Schema)?;
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE tbl_name='local_receipts'
         AND ((type='trigger' AND name IN ('local_charge_insert','local_charge_delete','local_immutable'))
          OR (type='index' AND name IN ('local_page','local_expiry')))",[],|r| r.get(0))?;
    if n != 5 {
        return Err(EventStoreError::Schema);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Allowance {
    pub items: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub struct InboxLimits {
    pub ttl: u64,
    pub max_age: u64,
    pub future_skew: u64,
    pub window: u64,
    /// Applied independently to the grant and to the actor across grants.
    pub per_window: Allowance,
    pub per_grant: Allowance,
    pub per_actor: Allowance,
    pub per_recipient: Allowance,
    pub total: Allowance,
}

pub struct Deposit<'a> {
    pub actor: &'a PublicKey,
    pub recipient: &'a PublicKey,
    pub grant_id: [u8; 16],
    pub event: &'a Event,
    pub now: u64,
    pub limits: InboxLimits,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InboxPage {
    pub kind: u16,
    pub since: u64,
    pub until: u64,
    pub limit: usize,
}

/// Only an authorised session may call these methods. Ordinary readers,
/// including other keepers, have no view of these records.
pub trait LocalInbox: Send + Sync {
    fn deposit(&self, request: Deposit<'_>) -> Result<PutOutcome, EventStoreError>;
    /// Read a keeper's exact page together with the ordinary sheltered rows.
    /// Backends without an atomic merged read do not offer continuation.
    fn history(
        &self,
        _recipient: &PublicKey,
        _page: InboxPage,
        _filter: &Filter,
        _now: u64,
        _after: Option<&HistoryCursor>,
        _overhead: usize,
    ) -> Result<HistoryPage, EventStoreError> {
        Err(EventStoreError::Query)
    }
    fn page(
        &self,
        recipient: &PublicKey,
        page: InboxPage,
        now: u64,
    ) -> Result<Vec<Event>, EventStoreError>;
}

fn seconds(n: u64) -> Result<i64, EventStoreError> {
    i64::try_from(n).map_err(|_| EventStoreError::Invalid)
}

// A pile of expired receipts can wait for collection. Only in that case is
// a lookup in the primary key for every live row worth the cost. Otherwise
// walk the table once in key order. Unary + excludes the expiry index from
// this plan. Both timestamps in the comparison are integers.
pub(super) const BACKLOG: &str = "SELECT EXISTS(SELECT 1 FROM local_receipts
    INDEXED BY local_expiry WHERE expires_at<=? LIMIT 1 OFFSET 63)";
pub(super) const ACTIVE: &str = "SELECT actor=?1,recipient=?2,grant_id=?3,received_at>?4,charge
    FROM local_receipts INDEXED BY local_expiry WHERE expires_at>?5";
pub(super) const SEQUENTIAL: &str = "SELECT actor=?1,recipient=?2,grant_id=?3,received_at>?4,charge
    FROM local_receipts WHERE +expires_at>?5";

fn capacity(
    tx: &Connection,
    request: &Deposit<'_>,
    charge: u64,
    max_bytes: u64,
) -> Result<(), EventStoreError> {
    let limits = request.limits;
    let cutoff = seconds(request.now.saturating_sub(limits.window))?;
    // One pass over a small, bounded table. No ciphertext is selected.
    let mut usage = [(0_u64, 0_u64); 6];
    let now = seconds(request.now)?;
    let backlog: bool = tx.prepare_cached(BACKLOG)?.query_row([now], |r| r.get(0))?;
    let mut stmt = tx.prepare_cached(if backlog { ACTIVE } else { SEQUENTIAL })?;
    let mut rows = stmt.query(params![
        request.actor.as_bytes(),
        request.recipient.as_bytes(),
        request.grant_id.as_slice(),
        cutoff,
        now
    ])?;
    while let Some(row) = rows.next()? {
        let actor: bool = row.get(0)?;
        let recipient: bool = row.get(1)?;
        let grant = recipient && row.get::<_, bool>(2)?;
        let recent: bool = row.get(3)?;
        let bytes = u64::try_from(row.get::<_, i64>(4)?).map_err(|_| EventStoreError::Corrupt)?;
        for (sum, counts) in usage.iter_mut().zip([
            actor && recent,
            grant && recent,
            grant,
            actor,
            recipient,
            true,
        ]) {
            if counts {
                sum.0 += 1;
                sum.1 = sum.1.saturating_add(bytes);
            }
        }
    }
    let total = Allowance {
        items: limits.total.items,
        bytes: limits.total.bytes.min(max_bytes / 4),
    };
    for ((count, bytes), cap) in usage.into_iter().zip([
        limits.per_window,
        limits.per_window,
        limits.per_grant,
        limits.per_actor,
        limits.per_recipient,
        total,
    ]) {
        if count >= cap.items || bytes.saturating_add(charge) > cap.bytes {
            return Err(EventStoreError::Full);
        }
    }
    if logical_bytes(tx)?.saturating_add(charge) > max_bytes - max_bytes / REPLICA_RESERVE_DIVISOR {
        return Err(EventStoreError::Full);
    }
    Ok(())
}

impl LocalInbox for SqliteEventStore {
    fn deposit(&self, req: Deposit<'_>) -> Result<PutOutcome, EventStoreError> {
        let event = req.event;
        let limits = req.limits;
        let created = event.created_at.as_secs();
        // The full timestamp window must be shorter than retention. After
        // expiry and collection an old wrap cannot be deposited afresh.
        if limits.ttl <= limits.max_age.saturating_add(limits.future_skew)
            || limits.ttl < limits.window
            || limits.window == 0
            || created > req.now.saturating_add(limits.future_skew)
            || event.verify().is_err()
        {
            return Err(EventStoreError::Invalid);
        }
        let received = seconds(req.now)?;
        let expires = seconds(req.now.saturating_add(limits.ttl))?;
        let json = serde_json::to_string(event).map_err(|_| EventStoreError::Invalid)?;
        if json.len() > MAX_EVENT_BYTES {
            return Err(EventStoreError::Oversize);
        }
        let id = event.id.as_bytes();
        let actor = req.actor.as_bytes();
        let recipient = req.recipient.as_bytes();
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(bool,i64,i64)>=tx.query_row(
            "SELECT actor=? AND recipient=? AND json=?,received_at,expires_at FROM local_receipts WHERE id=?",
            params![actor,recipient,json,id],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((same, start, end)) = existing {
            if !same || start > received {
                return Err(EventStoreError::Invalid);
            }
            if end <= received {
                return Err(EventStoreError::Expired);
            }
            return Ok(PutOutcome::Duplicate);
        }
        if created < req.now.saturating_sub(limits.max_age) {
            return Err(EventStoreError::Expired);
        }
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE visibility IN (0,1) AND id=?)
                    OR EXISTS(SELECT 1 FROM deleted_ids WHERE visibility IN (0,1) AND author=? AND id=?)",
            params![id,event.pubkey.as_bytes(),id],|r|r.get::<_,bool>(0))? {
            return Err(EventStoreError::Retired);
        }
        let charge = json.len() as u64 + 1536;
        capacity(&tx, &req, charge, self.max_bytes)?;
        if !self.has_headroom(true, REPLICA_DISK_RESERVE_BYTES)? {
            return Err(EventStoreError::Full);
        }
        tx.execute(
            "INSERT INTO local_receipts
                (id,actor,recipient,grant_id,kind,created_at,received_at,expires_at,charge,json)
                VALUES(?,?,?,?,?,?,?,?,?,?)",
            params![
                id,
                actor,
                recipient,
                req.grant_id.as_slice(),
                event.kind.as_u16(),
                seconds(created)?,
                received,
                expires,
                charge as i64,
                json
            ],
        )?;
        tx.commit()?;
        self.enforce_wal_ceiling(&conn);
        Ok(PutOutcome::Stored)
    }

    fn history(
        &self,
        recipient: &PublicKey,
        page: InboxPage,
        filter: &Filter,
        now: u64,
        after: Option<&HistoryCursor>,
        overhead: usize,
    ) -> Result<HistoryPage, EventStoreError> {
        self.read_page(
            Visibility::Sheltered,
            std::slice::from_ref(filter),
            now,
            after,
            overhead,
            Some((recipient, page)),
        )
    }

    fn page(
        &self,
        recipient: &PublicKey,
        page: InboxPage,
        now: u64,
    ) -> Result<Vec<Event>, EventStoreError> {
        if !(1..=MAX_QUERY_EVENTS).contains(&page.limit) || page.until < page.since {
            return Err(EventStoreError::Query);
        }
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id,json FROM local_receipts INDEXED BY local_page
                 WHERE recipient=? AND kind=? AND created_at BETWEEN ? AND ?
                 AND received_at<=? AND expires_at>? ORDER BY created_at DESC,id LIMIT ?",
            )?;
            let now = seconds(now)?;
            let mut rows = stmt.query(params![
                recipient.as_bytes(),
                page.kind,
                seconds(page.since)?,
                seconds(page.until)?,
                now,
                now,
                page.limit as i64
            ])?;
            let mut events = Vec::new();
            let mut bytes = 0;
            while let Some(row) = rows.next()? {
                let json: String = row.get(1)?;
                bytes += json.len();
                if bytes > crate::relay::MAX_REQ_REPLY_BYTES {
                    break;
                }
                let event: Event =
                    serde_json::from_str(&json).map_err(|_| EventStoreError::Corrupt)?;
                if event.verify().is_err()
                    || row.get::<_, Vec<u8>>(0)? != event.id.as_bytes()
                    || event.kind.as_u16() != page.kind
                    || !(page.since..=page.until).contains(&event.created_at.as_secs())
                {
                    return Err(EventStoreError::Corrupt);
                }
                events.push(event);
            }
            Ok(events)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::event::{EventBuilder, FinalizeEvent};
    use nostr::key::Keys;
    use nostr::types::Timestamp;
    use tempfile::TempDir;

    const NOW: u64 = 1_900_000_000;
    const WIDE: Allowance = Allowance {
        items: 64,
        bytes: 1024 * 1024,
    };
    const LIMITS: InboxLimits = InboxLimits {
        ttl: 7 * 86400,
        max_age: 2 * 86400 + 300,
        future_skew: 300,
        window: 3600,
        per_window: Allowance {
            items: 2,
            bytes: 256 * 1024,
        },
        per_grant: WIDE,
        per_actor: WIDE,
        per_recipient: WIDE,
        total: WIDE,
    };
    const PAGE: InboxPage = InboxPage {
        kind: 1059,
        since: NOW - 86400,
        until: NOW + 300,
        limit: 64,
    };

    fn wrap(at: u64) -> Event {
        EventBuilder::new(Kind::from(1059u16), "synthetic encrypted body")
            .custom_created_at(Timestamp::from_secs(at))
            .finalize(&Keys::generate())
            .unwrap()
    }
    fn deposit<'a>(
        event: &'a Event,
        actor: &'a PublicKey,
        recipient: &'a PublicKey,
    ) -> Deposit<'a> {
        Deposit {
            actor,
            recipient,
            event,
            grant_id: [1; 16],
            limits: LIMITS,
            now: NOW,
        }
    }
    fn key() -> PublicKey {
        Keys::generate().public_key()
    }

    #[test]
    fn local_receipts_stay_private_preserve_signed_bytes_and_expire_once() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("events.sqlite");
        let actor = key();
        let recipient = key();
        let first = wrap(NOW);
        let request = || deposit(&first, &actor, &recipient);
        let bytes = {
            let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
            assert_eq!(db.deposit(request()).unwrap(), PutOutcome::Stored);
            assert!(db.logical_bytes().unwrap() > 1536);
            for scope in [Visibility::Public, Visibility::Sheltered] {
                assert_eq!(
                    export_stored(&path, scope, NOW, |_| panic!("local receipt exported")).unwrap(),
                    0
                );
                assert!(db.query(scope, &Filter::new(), NOW).unwrap().is_empty());
                assert_eq!(db.count(scope, &[Filter::new()], NOW).unwrap(), 0);
                assert!(db.put(scope, &first, NOW).is_err());
                assert!(db.put_replicated(scope, &first, NOW).is_err());
            }
            db.logical_bytes().unwrap()
        };
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        assert_eq!(
            db.deposit(Deposit {
                now: NOW + 4 * 86400,
                grant_id: [3; 16],
                ..request()
            })
            .unwrap(),
            PutOutcome::Duplicate
        );
        assert!(
            db.deposit(Deposit {
                actor: &key(),
                ..request()
            })
            .is_err()
        );
        assert!(
            db.deposit(Deposit {
                recipient: &key(),
                ..request()
            })
            .is_err()
        );
        assert!(
            db.deposit(Deposit {
                now: NOW - 1,
                ..request()
            })
            .is_err()
        );
        assert_eq!(db.logical_bytes().unwrap(), bytes);
        assert_eq!(
            db.page(&recipient, PAGE, NOW).unwrap().as_slice(),
            std::slice::from_ref(&first)
        );
        assert!(db.page(&key(), PAGE, NOW).unwrap().is_empty());
        let expiry = NOW + LIMITS.ttl;
        assert!(db.page(&recipient, PAGE, expiry).unwrap().is_empty());
        assert!(
            db.deposit(Deposit {
                now: expiry,
                ..request()
            })
            .is_err()
        );
        assert_eq!(db.expire(expiry).unwrap(), 1);
        assert_eq!(db.logical_bytes().unwrap(), 0);
        assert!(
            db.deposit(Deposit {
                now: expiry,
                ..request()
            })
            .is_err()
        );
    }

    #[test]
    fn local_actor_window_survives_restart_and_rotation_and_pages_are_bounded() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("events.sqlite");
        let actor = key();
        let recipient = key();
        let first = wrap(NOW - 1);
        let second = wrap(NOW);
        let third = wrap(NOW + 1);
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        db.deposit(deposit(&first, &actor, &recipient)).unwrap();
        db.deposit(deposit(&second, &actor, &recipient)).unwrap();
        drop(db);
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        let other = key();
        let rotated = || Deposit {
            grant_id: [3; 16],
            ..deposit(&third, &actor, &other)
        };
        assert!(matches!(db.deposit(rotated()), Err(EventStoreError::Full)));
        assert_eq!(
            db.page(&recipient, InboxPage { limit: 1, ..PAGE }, NOW)
                .unwrap(),
            [second]
        );
        assert_eq!(
            db.page(
                &recipient,
                InboxPage {
                    until: NOW - 1,
                    ..PAGE
                },
                NOW
            )
            .unwrap(),
            [first]
        );
        assert_eq!(
            db.deposit(Deposit {
                now: NOW + LIMITS.window,
                ..rotated()
            })
            .unwrap(),
            PutOutcome::Stored
        );
    }

    #[test]
    fn local_receipt_failures_never_charge_or_replace_ordinary_events() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("events.sqlite");
        let actor = key();
        let recipient = key();
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        let first = wrap(NOW);
        db.put(Visibility::Sheltered, &first, NOW).unwrap();
        let before = db.logical_bytes().unwrap();
        assert!(db.deposit(deposit(&first, &actor, &recipient)).is_err());
        let mut bad = wrap(NOW);
        bad.content.clear();
        for invalid in [
            bad,
            wrap(NOW - 1 - LIMITS.max_age),
            wrap(NOW + 1 + LIMITS.future_skew),
        ] {
            assert!(db.deposit(deposit(&invalid, &actor, &recipient)).is_err());
        }
        let second = wrap(NOW);
        let small = Allowance {
            items: 64,
            bytes: 1024,
        };
        for limits in [
            InboxLimits {
                per_window: small,
                ..LIMITS
            },
            InboxLimits {
                per_grant: small,
                ..LIMITS
            },
            InboxLimits {
                per_actor: small,
                ..LIMITS
            },
            InboxLimits {
                per_recipient: small,
                ..LIMITS
            },
            InboxLimits {
                total: small,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                db.deposit(Deposit {
                    limits,
                    ..deposit(&second, &actor, &recipient)
                }),
                Err(EventStoreError::Full)
            ));
        }
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER injected AFTER INSERT ON local_receipts BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;").unwrap();
        assert!(db.deposit(deposit(&second, &actor, &recipient)).is_err());
        assert_eq!(db.logical_bytes().unwrap(), before);
        assert!(db.page(&recipient, PAGE, NOW).unwrap().is_empty());
        conn.execute_batch("DROP TRIGGER injected;").unwrap();
        assert_eq!(
            db.deposit(deposit(&second, &actor, &recipient)).unwrap(),
            PutOutcome::Stored
        );
        assert_eq!(
            db.query(Visibility::Sheltered, &Filter::new(), NOW)
                .unwrap(),
            [first]
        );
    }

    #[test]
    fn local_capacity_matches_a_model_before_and_after_an_expiry_backlog() {
        let tmp = TempDir::new().unwrap();
        let db = SqliteEventStore::open(&tmp.path().join("inbox.sqlite"), 10_000_000).unwrap();
        let actors = [key(), key(), key()];
        let recipients = [key(), key()];
        let wide = Allowance {
            items: 1000,
            bytes: 10_000_000,
        };
        let limits = InboxLimits {
            per_window: wide,
            per_grant: wide,
            per_actor: wide,
            per_recipient: wide,
            total: wide,
            ..LIMITS
        };
        let expiry = NOW + LIMITS.ttl;
        let mut receipts = Vec::new();
        for i in 0..96 {
            let now = if i < 64 {
                NOW
            } else {
                expiry - ((i % 5) * 900) as u64
            };
            let actor = actors[i % 3];
            let recipient = recipients[i % 2];
            let grant_id = [(i % 7) as u8; 16];
            let event = wrap(now);
            assert_eq!(
                db.deposit(Deposit {
                    now,
                    actor: &actor,
                    recipient: &recipient,
                    grant_id,
                    event: &event,
                    limits
                })
                .unwrap(),
                PutOutcome::Stored
            );
            receipts.push((
                actor,
                recipient,
                grant_id,
                now,
                serde_json::to_vec(&event).unwrap().len() as u64 + 1536,
            ));
        }
        let event = wrap(expiry);
        let used = db.logical_bytes().unwrap();
        let conn = db.lock().unwrap();
        for now in [expiry - 1, expiry, expiry + 1, expiry + LIMITS.window] {
            let backlog: bool = conn.query_row(BACKLOG, [now as i64], |r| r.get(0)).unwrap();
            assert_eq!(backlog, now >= expiry);
            for grant in [0, 5, 99] {
                let mut request = Deposit {
                    now,
                    grant_id: [grant; 16],
                    limits,
                    ..deposit(&event, &actors[0], &recipients[0])
                };
                let charge = 2017;
                // Calculate the six totals independently from the accepted
                // inputs. In particular the actor spans grants and the same
                // grant number for another recipient is unrelated.
                let mut totals = [(0, 0); 6];
                for &(actor, recipient, id, received, cost) in &receipts {
                    if received + limits.ttl <= now {
                        continue;
                    }
                    let mut add = |i: usize| {
                        totals[i].0 += 1;
                        totals[i].1 += cost;
                    };
                    add(5);
                    let recent = received + limits.window > now;
                    if actor == *request.actor {
                        add(3);
                        if recent {
                            add(0);
                        }
                    }
                    if recipient == *request.recipient {
                        add(4);
                        if id == request.grant_id {
                            add(2);
                            if recent {
                                add(1);
                            }
                        }
                    }
                }
                // One cap applies independently to actor and grant windows.
                let windows = (totals[0].0.max(totals[1].0), totals[0].1.max(totals[1].1));
                for (group, (count, bytes)) in [windows, totals[2], totals[3], totals[4], totals[5]]
                    .into_iter()
                    .enumerate()
                {
                    for cap in [
                        Allowance {
                            items: count,
                            ..wide
                        },
                        Allowance {
                            bytes: bytes + charge - 1,
                            ..wide
                        },
                        Allowance {
                            items: count + 1,
                            bytes: bytes + charge,
                        },
                    ] {
                        request.limits = limits;
                        match group {
                            0 => request.limits.per_window = cap,
                            1 => request.limits.per_grant = cap,
                            2 => request.limits.per_actor = cap,
                            3 => request.limits.per_recipient = cap,
                            _ => request.limits.total = cap,
                        }
                        let result = capacity(&conn, &request, charge, 10_000_000);
                        assert!(matches!(result, Ok(()) | Err(EventStoreError::Full)));
                        assert_eq!(
                            result.is_ok(),
                            count < cap.items && bytes + charge <= cap.bytes,
                            "group={group} grant={grant} now={now}"
                        );
                    }
                }
                request.limits = limits;
                assert!(matches!(
                    capacity(&conn, &request, charge, used),
                    Err(EventStoreError::Full)
                ));
            }
        }
    }

    #[test]
    fn local_capacity_serialises_competing_deposits_at_the_disk_reserve() {
        struct Space(AtomicU64);
        impl FreeSpace for Space {
            fn available_bytes(&self, _: &Path) -> std::io::Result<u64> {
                Ok(self.0.load(AtomicOrdering::Relaxed))
            }
        }
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("inbox.sqlite");
        let threshold = TRANSACTION_GUARD_BYTES + REPLICA_DISK_RESERVE_BYTES;
        let available = Arc::new(Space(AtomicU64::new(threshold - 1)));
        let open =
            || SqliteEventStore::open_with_space(&path, 10_000_000, 0, available.clone()).unwrap();
        let stores = [open(), open()];
        let actor = key();
        let recipient = key();
        let events = [wrap(NOW), wrap(NOW)];
        assert!(matches!(
            stores[0].deposit(deposit(&events[0], &actor, &recipient)),
            Err(EventStoreError::Full)
        ));
        assert_eq!(stores[0].logical_bytes().unwrap(), 0);
        available.0.store(threshold, AtomicOrdering::Relaxed);
        let barrier = std::sync::Barrier::new(2);
        let compete = |i: usize| {
            barrier.wait();
            stores[i].deposit(Deposit {
                limits: InboxLimits {
                    total: Allowance { items: 1, ..WIDE },
                    ..LIMITS
                },
                ..deposit(&events[i], &actor, &recipient)
            })
        };
        std::thread::scope(|scope| {
            let other = scope.spawn(|| compete(1));
            let results = [compete(0), other.join().unwrap()];
            assert!(matches!(
                results,
                [Ok(PutOutcome::Stored), Err(EventStoreError::Full)]
                    | [Err(EventStoreError::Full), Ok(PutOutcome::Stored)]
            ));
        });
        assert_eq!(stores[0].page(&recipient, PAGE, NOW).unwrap().len(), 1);
    }

    #[test]
    fn local_capacity_quarter_limit_and_logical_usage_across_restart() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("inbox.sqlite");
        let first = wrap(NOW);
        let second = wrap(NOW);
        let third = wrap(NOW);
        let charge = serde_json::to_vec(&first).unwrap().len() as u64 + 1536;
        let db = SqliteEventStore::open(&path, 8 * charge).unwrap();
        db.put(Visibility::Sheltered, &wrap(NOW), NOW).unwrap();
        let ordinary = db.logical_bytes().unwrap();
        let recipient = key();
        let actor = key();
        let limits = InboxLimits {
            per_window: WIDE,
            ..LIMITS
        };
        for event in [&first, &second] {
            assert_eq!(
                db.deposit(Deposit {
                    limits,
                    ..deposit(event, &actor, &recipient)
                })
                .unwrap(),
                PutOutcome::Stored
            );
        }
        assert!(matches!(
            db.deposit(Deposit {
                limits,
                ..deposit(&third, &key(), &key())
            }),
            Err(EventStoreError::Full)
        ));
        assert_eq!(
            db.deposit(Deposit {
                grant_id: [9; 16],
                ..deposit(&first, &actor, &recipient)
            })
            .unwrap(),
            PutOutcome::Duplicate
        );
        drop(db);
        let db = SqliteEventStore::open(&path, 8 * charge).unwrap();
        let expiry = NOW + limits.ttl;
        // The quarter limit counts only live receipts. Until collection,
        // the expired ones are still charged against the logical budget.
        db.deposit(Deposit {
            now: expiry,
            ..deposit(&wrap(expiry), &actor, &recipient)
        })
        .unwrap();
        assert_eq!(db.logical_bytes().unwrap(), ordinary + 3 * charge);
        assert_eq!(db.expire(expiry).unwrap(), 2);
        assert_eq!(db.logical_bytes().unwrap(), ordinary + charge);
    }

    #[test]
    fn local_receipts_migrate_version_five_and_refuse_incomplete_version_six() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("events.sqlite");
        let event = wrap(NOW);
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        db.put(Visibility::Sheltered, &event, NOW).unwrap();
        let bytes = db.logical_bytes().unwrap();
        drop(db);
        Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TABLE local_receipts; PRAGMA user_version=5;")
            .unwrap();
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        assert_eq!(db.logical_bytes().unwrap(), bytes);
        assert_eq!(
            db.query(Visibility::Sheltered, &Filter::new(), NOW)
                .unwrap(),
            [event]
        );
        drop(db);
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            6
        );
        conn.execute_batch("DROP TRIGGER local_charge_delete;")
            .unwrap();
        assert!(matches!(
            SqliteEventStore::open(&path, 10_000_000),
            Err(EventStoreError::Schema)
        ));
        conn.execute_batch("DROP TABLE local_receipts;").unwrap();
        assert!(matches!(
            SqliteEventStore::open(&path, 10_000_000),
            Err(EventStoreError::Schema)
        ));
    }
}
