//! A connection's place in the door's connection budget, and who makes way
//! for a newcomer when the budget is full.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};

/// One place in the connection budget, given back when dropped.
pub(crate) enum Place {
    /// Held until the connection ends.
    Kept(#[allow(dead_code)] OwnedSemaphorePermit),
    /// Held until the connection authenticates, when it is kept, or until a
    /// newcomer takes it.
    Unauthenticated(Ticket),
}

impl Place {
    /// Keep this place until the connection ends, now that the connection has
    /// authenticated. False if a newcomer has already taken it, and the
    /// connection must close.
    pub(crate) fn keep(&mut self) -> bool {
        let Self::Unauthenticated(ticket) = self else {
            return true;
        };
        let Some(entry) = ticket.waiting.lock().places.remove(&ticket.id) else {
            return false;
        };
        *self = Self::Kept(entry.permit);
        true
    }

    /// Completes once a newcomer has taken this place, and never if it is
    /// kept.
    pub(crate) fn replaced(&self) -> impl Future<Output = ()> + Send + use<> {
        let replaced = match self {
            Self::Kept(_) => None,
            Self::Unauthenticated(ticket) => Some(Arc::clone(&ticket.replaced)),
        };
        async move {
            match replaced {
                // A place taken before anyone waits here is not missed:
                // `notify_one` leaves its permit for the first to ask.
                Some(replaced) => replaced.notified().await,
                None => std::future::pending().await,
            }
        }
    }
}

/// The connections that hold a place and have not authenticated, oldest
/// first. Each one's permit is held here, not by the connection, so whoever
/// takes an entry out owns its place and the budget is never exceeded.
#[derive(Default)]
pub(crate) struct Unauthenticated {
    waiting: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    next: u64,
    places: BTreeMap<u64, Entry>,
}

struct Entry {
    permit: OwnedSemaphorePermit,
    replaced: Arc<Notify>,
}

impl Unauthenticated {
    /// A place for a new connection: a free one, otherwise the one held
    /// longest by a connection that has not authenticated. `None` when
    /// connections that have authenticated hold them all, or when the budget
    /// is closed.
    ///
    /// The search for a free place and the replacement share one lock, and an
    /// unauthenticated connection gives its place back under the same lock.
    /// So a newcomer never finds the budget full and nobody to replace while
    /// such a place is on its way back.
    pub(crate) fn enter(self: &Arc<Self>, budget: &Arc<Semaphore>) -> Option<Place> {
        let mut waiting = self.lock();
        let permit = match Arc::clone(budget).try_acquire_owned() {
            Ok(permit) => permit,
            // Shutting down: a newcomer would be closed at once.
            Err(TryAcquireError::Closed) => return None,
            Err(TryAcquireError::NoPermits) => {
                let (_, oldest) = waiting.places.pop_first()?;
                oldest.replaced.notify_one();
                oldest.permit
            }
        };
        let id = waiting.next;
        waiting.next += 1;
        let replaced = Arc::new(Notify::new());
        waiting.places.insert(
            id,
            Entry {
                permit,
                replaced: Arc::clone(&replaced),
            },
        );
        Some(Place::Unauthenticated(Ticket {
            waiting: Arc::clone(self),
            id,
            replaced,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An unauthenticated connection's claim on its entry.
pub(crate) struct Ticket {
    waiting: Arc<Unauthenticated>,
    id: u64,
    replaced: Arc<Notify>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut waiting = self.waiting.lock();
        // Nothing is left here once the place was kept or taken. Otherwise
        // the permit goes back before the lock does; see `enter`.
        let _entry = waiting.places.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt as _;

    fn budget(places: usize) -> (Arc<Unauthenticated>, Arc<Semaphore>) {
        (Arc::default(), Arc::new(Semaphore::new(places)))
    }

    fn is_replaced(place: &Place) -> bool {
        place.replaced().now_or_never().is_some()
    }

    #[test]
    fn a_full_budget_gives_the_oldest_unauthenticated_place_to_a_newcomer() {
        let (waiting, budget) = budget(2);
        let mut first = waiting.enter(&budget).unwrap();
        let mut second = waiting.enter(&budget).unwrap();
        assert!(
            !is_replaced(&first),
            "nobody makes way while a place is free"
        );

        let third = waiting.enter(&budget).unwrap();
        assert!(is_replaced(&first), "the oldest makes way");
        assert!(!is_replaced(&second));
        assert!(!first.keep(), "a place that was taken cannot be kept");
        assert_eq!(budget.available_permits(), 0);

        drop(first);
        assert_eq!(
            budget.available_permits(),
            0,
            "a connection that made way has no place to give back"
        );
        assert!(second.keep());
        drop(second);
        drop(third);
        assert_eq!(budget.available_permits(), 2);
    }

    #[test]
    fn an_authenticated_connection_never_makes_way() {
        let (waiting, budget) = budget(2);
        let mut oldest = waiting.enter(&budget).unwrap();
        assert!(oldest.keep());
        assert!(oldest.keep(), "keeping a kept place changes nothing");
        let mut second = waiting.enter(&budget).unwrap();

        let mut third = waiting.enter(&budget).unwrap();
        assert!(!is_replaced(&oldest), "the oldest of all has authenticated");
        assert!(is_replaced(&second));
        assert!(!second.keep());

        assert!(third.keep());
        assert!(
            waiting.enter(&budget).is_none(),
            "authenticated connections hold every place"
        );
        drop(oldest);
        assert!(waiting.enter(&budget).is_some());
    }

    #[test]
    fn a_connection_that_leaves_gives_its_own_place_back() {
        let (waiting, budget) = budget(2);
        let first = waiting.enter(&budget).unwrap();
        let second = waiting.enter(&budget).unwrap();
        drop(first);
        assert_eq!(budget.available_permits(), 1);
        let _third = waiting.enter(&budget).unwrap();
        assert!(!is_replaced(&second), "the newcomer took the free place");
    }

    #[test]
    fn places_are_neither_lost_nor_doubled_under_contention() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const PLACES: usize = 3;
        let (waiting, budget) = budget(PLACES);
        let kept = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let (waiting, budget, kept) = (&waiting, &budget, &kept);
                scope.spawn(move || {
                    for turn in 0..2_000 {
                        let Some(mut place) = waiting.enter(budget) else {
                            continue;
                        };
                        std::thread::yield_now();
                        if (thread + turn) % 3 == 0 && place.keep() {
                            assert!(kept.fetch_add(1, Ordering::SeqCst) < PLACES);
                            std::thread::yield_now();
                            kept.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        assert_eq!(budget.available_permits(), PLACES);
        assert!(waiting.lock().places.is_empty());
    }

    #[test]
    fn a_closed_budget_replaces_nobody() {
        let (waiting, budget) = budget(1);
        let mut only = waiting.enter(&budget).unwrap();
        budget.close();
        assert!(waiting.enter(&budget).is_none());
        assert!(!is_replaced(&only));
        assert!(only.keep());
    }
}
