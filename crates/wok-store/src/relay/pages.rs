//! The only paged session route in the generic relay is the keeper's
//! opt-in local inbox. Ordinary REQ and replica semantics stay unchanged.
use super::*;
use crate::HistoryCursor;

pub(super) struct Pending {
    id: String,
    keeper: PublicKey,
    raw: Value,
    page: crate::InboxPage,
    after: HistoryCursor,
}

impl RelaySession {
    pub(super) fn discard_page(&mut self, id: &str) {
        if self.page.as_ref().is_some_and(|p| p.id == id) {
            self.page = None;
        }
    }

    pub(super) fn inbox_turn(&mut self, parts: &[Value], now: u64) -> Vec<String> {
        let Some(id) = parts.get(1).and_then(subscription_id) else {
            return vec![notice("invalid: page id")];
        };
        let old = self.page.take();
        let fail = || vec![closed(id, "restricted: inbox page unavailable")];
        if self.subscriptions.contains_key(id) {
            return vec![notice("invalid: page needs a separate id")];
        }
        if !self.authorised()
            || !self.exact_route
            || self.visibility != Visibility::Sheltered
            || !self.authenticated_as_keeper
        {
            return fail();
        }
        let (Some(key), Some(policy), Some(inbox)) = (
            self.identity(),
            self.inbox(),
            self.relay.store.local_inbox(),
        ) else {
            return fail();
        };
        let (raw, previous) = match (parts[0].as_str(), parts.len()) {
            (Some("PAGE"), 3) => (parts[2].clone(), None),
            (Some("NEXT"), 2) => {
                let Some(p) = old.filter(|p| p.id == id && p.keeper == key) else {
                    return fail();
                };
                (p.raw, Some((p.page, p.after)))
            }
            _ => return fail(),
        };
        let allowed = || policy.page(&self.relay_url, &key, &raw);
        let Some(page) = allowed() else { return fail() };
        if previous.as_ref().is_some_and(|(before, _)| *before != page)
            || filter_fault(&raw).is_some()
        {
            return fail();
        }
        let Ok(filter) = serde_json::from_value::<Filter>(raw.clone()) else {
            return fail();
        };
        let escaped = escaped_subscription(id);
        let overhead = escaped_event_frame(&escaped, "").len();
        let Ok(result) = inbox.history(
            &key,
            page,
            &filter,
            now,
            previous.as_ref().map(|(_, a)| a),
            overhead,
        ) else {
            return fail();
        };
        if result.events.len()
            > page
                .limit
                .min(filter.limit.unwrap_or(MAX_QUERY_EVENTS))
                .min(MAX_QUERY_EVENTS)
        {
            return fail();
        }
        let mut replies = Vec::new();
        let mut bytes = 0usize;
        for row in result.events {
            let reply = escaped_event_frame(&escaped, &row.json);
            bytes = bytes.saturating_add(reply.len());
            if bytes > MAX_REQ_REPLY_BYTES {
                return fail();
            }
            replies.push(reply);
        }
        if !self.authorised() || allowed() != Some(page) {
            return fail();
        }
        replies.push(frame(json!(["END", id, result.next.is_some()])));
        self.page = result.next.map(|after| Pending {
            id: id.into(),
            keeper: key,
            raw,
            page,
            after,
        });
        replies
    }
}
