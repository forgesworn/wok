//! History continuations and NIP-77 are private to an authenticated
//! connection. Re-read the eligible set on every reconciliation round.
use super::*;
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::filter::Filter;
use wok_store::{
    HistoryCursor,
    relay::{
        MAX_NEGENTROPY_EVENTS, MAX_NEGENTROPY_MESSAGE_BYTES, MAX_NEGENTROPY_ROUNDS_PER_MINUTE,
        MAX_NEGENTROPY_SUBSCRIPTIONS, decode_negentropy_message, filter_fault,
    },
};

struct Page {
    id: String,
    filters: Vec<Filter>,
    after: HistoryCursor,
}

struct Round {
    filter: Filter,
    keys: Vec<(u64, [u8; 32])>,
    state: Negentropy<'static, NegentropyStorageVector>,
}

#[derive(Default)]
pub(super) struct Recovery {
    page: Option<Page>,
    rounds: HashMap<String, Round>,
    pub turns: u32,
}

fn parse(raw: &Value) -> Result<Filter, &'static str> {
    if let Some(reason) = filter_fault(raw) {
        return Err(reason);
    }
    serde_json::from_value(raw.clone()).map_err(|_| "invalid: filter")
}

impl Recovery {
    pub fn close(&mut self, id: &str) {
        if self.page.as_ref().is_some_and(|p| p.id == id) {
            self.page = None;
        }
    }

    pub fn close_round(&mut self, id: &str) {
        self.rounds.remove(id);
    }

    pub async fn page(
        &mut self,
        host: &Host,
        access: &Access,
        id: &str,
        parts: &[Value],
    ) -> Result<(Vec<String>, bool), RoomError> {
        let (filters, after) = match (parts[0].as_str(), parts.len()) {
            (Some("PAGE"), 3..=10) => {
                self.page = None;
                (
                    parts[2..]
                        .iter()
                        .map(parse)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| RoomError::Invalid)?,
                    None,
                )
            }
            (Some("NEXT"), 2) => {
                let page = self
                    .page
                    .take()
                    .filter(|p| p.id == id)
                    .ok_or(RoomError::Invalid)?;
                (page.filters, Some(page.after))
            }
            _ => {
                self.close(id);
                return Err(RoomError::Invalid);
            }
        };
        let who = access.clone();
        let overhead = event_frame(id, "").len();
        let (filters, result) = work(host, move |relay| {
            let page = relay.page(&who, &filters, now(), after.as_ref(), overhead)?;
            Ok((filters, page))
        })
        .await?;
        let more = result.next.is_some();
        self.page = result.next.map(|after| Page {
            id: id.to_owned(),
            filters,
            after,
        });
        Ok((result.events.into_iter().map(|e| e.json).collect(), more))
    }

    pub async fn negotiate(
        &mut self,
        host: &Host,
        access: &Access,
        id: &str,
        parts: &[Value],
    ) -> Result<String, &'static str> {
        let prior = self.rounds.remove(id);
        if self.turns >= MAX_NEGENTROPY_ROUNDS_PER_MINUTE {
            return Err("rate-limited: slow down");
        }
        self.turns += 1;
        if self.rounds.len() >= MAX_NEGENTROPY_SUBSCRIPTIONS {
            return Err("restricted: too many subscriptions");
        }
        let (filter, prior, message) = match (parts[0].as_str(), parts.len()) {
            (Some("NEG-OPEN"), 4) => {
                let filter = parse(&parts[2])?;
                if filter.limit.is_some() {
                    return Err("restricted: use an untruncated range");
                }
                (filter, None, &parts[3])
            }
            (Some("NEG-MSG"), 3) => {
                let prior = prior.ok_or("error: subscription not found")?;
                (prior.filter.clone(), Some(prior), &parts[2])
            }
            _ => return Err("invalid: negentropy request"),
        };
        let input = decode_negentropy_message(message).ok_or("invalid: negentropy message")?;
        let who = access.clone();
        let (keys, filter) = work(host, move |relay| {
            Ok((relay.reconciliation_keys(&who, &filter, now())?, filter))
        })
        .await
        .map_err(|_| "restricted: history unavailable")?;
        if keys.len() > MAX_NEGENTROPY_EVENTS {
            return Err("restricted: narrow the range or use PAGE");
        }
        let mut state = if let Some(previous) = prior {
            if previous.keys != keys {
                return Err("error: history changed, reopen");
            }
            previous.state
        } else {
            let mut storage = NegentropyStorageVector::with_capacity(keys.len());
            for &(time, id) in &keys {
                storage
                    .insert(time, Id::from_byte_array(id))
                    .map_err(|_| "error: index unavailable")?;
            }
            storage.seal().map_err(|_| "error: index unavailable")?;
            Negentropy::owned(storage, MAX_NEGENTROPY_MESSAGE_BYTES as u64)
                .map_err(|_| "error: index unavailable")?
        };
        let response = state
            .reconcile(&input)
            .map_err(|_| "invalid: negentropy message")?;
        if response.len() > MAX_NEGENTROPY_MESSAGE_BYTES {
            return Err("restricted: message too large");
        }
        self.rounds.insert(
            id.to_owned(),
            Round {
                filter,
                keys,
                state,
            },
        );
        Ok(hex::encode(response))
    }
}
