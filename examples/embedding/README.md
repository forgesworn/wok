# Embedding Wok

Use `wok-store` to store and query signed Nostr events in-process. Add
`wok-ws` when the application needs to serve them over WebSockets. These
examples use checkout paths so CI exercises proposed changes and resolves
them in a separate Cargo workspace. In another project, pin both
dependencies to the same Wok tag, as Bothy does.

```toml
[dependencies]
wok-store = { git = "https://github.com/forgesworn/wok", tag = "v0.10.0" }
wok-ws = { git = "https://github.com/forgesworn/wok", tag = "v0.10.0" }
```

## Storage only

```sh
cargo run --manifest-path examples/embedding/Cargo.toml --example store
```

The [storage example](examples/store.rs) stores a signed event in a temporary
database, reopens it and reads the event from the caller-selected partition.
For a persistent store, pick an application-owned path and a storage ceiling.
On a phone, pass `StoreOptions::phone()` to
`SqliteEventStore::open_with_options`. The profile budgets 1.75 MiB for page
caches per store. It groups quiet-period WAL cleanup across writes made
within 30 seconds and checkpoints when it reaches the size threshold or
the store closes.

Call the synchronous store API on a thread that may block. Async hosts can
use `spawn_blocking` and bound how many calls reach the blocking pool.

## Sheltered WebSocket relay

```sh
cargo run --manifest-path examples/embedding/Cargo.toml \
  --features websocket --example sheltered
```

The [Axum example](examples/sheltered.rs) merges `/events` into the host's
router, binds an ephemeral loopback port, authenticates with a throwaway
keeper key and publishes an event. The host supplies `Admission` from trusted
connection information and `KeeperAccess` from its own membership state.
Use `Door::with_history_limits` to bound simultaneous catch-up replies.
The example allows two sheltered history replies at a time.
Every admitted socket still authenticates with NIP-42. The canonical URL
must be the `/events` URL clients name in AUTH, including when a TLS proxy
terminates their connection.

Drive expiry on a host-owned task. Signal `Door::shutdown` while the host
runtime is still running so upgraded sockets can close. In a long-running
host, wait for connection tasks to release their admission guards before
flushing pending writes off the async worker threads and dropping the relay.

## Continuing history in an embedding

The current checkout adds `SqliteEventStore::history_page`. Pass the
caller-selected visibility, original filters, current time, an optional
reference to the last returned `HistoryCursor`, and the per-event size of
the wire envelope. Start with `None`. Stop when `HistoryPage::next` is
`None`. Keep this state with the authorised session. A cursor contains
ordering information only. Recheck authority before reading and before
releasing replies. Each call uses a fresh SQLite snapshot.

On a sheltered relay with an explicit `InboxPolicy`, a keeper may use the
[PAGE and NEXT protocol](../../crates/wok-roomd/RECOVERY.md#walk-the-ordered-history)
on the exact authenticated route with **one** filter recognised by
`InboxPolicy::page`. Keep that policy a pure function of the route,
identity and complete filter. Set fixed time bounds and a limit between
1 and 128. The relay rechecks the policy on every turn and buffers the
merged ordinary and private replies until the final authority check.
A different keeper, a deposit-only session or another route cannot
continue the walk. Receipts stay out of live delivery, ordinary filters,
export, counts and reconciliation. Repeat the keeper walk to discover
receipts that arrived ahead of the cursor.

A backend implementing `LocalInbox` must implement `history` to enable this
extension. The default refuses it. Keep the existing `page` implementation
for legacy `REQ` clients. Neither a public connection nor a generic
sheltered session without this policy gains a new history route.
