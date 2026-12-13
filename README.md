# Wok

Wok is a Nostr relay core in Rust. It is being moved out of the Bothy node,
where it was built as Bothy's event shelter, so that other applications can
run the same relay.

The `wok-store` crate holds the storage half and, since 0.3.0, the session
engine that serves clients from it.

- **Event store.** Nostr events in SQLite, split into a public and a sheltered
  partition. The caller chooses the partition; the store never infers it from
  an event's tags. Queries take ordinary NIP-01 filters, deletion follows
  NIP-09, and expired events are removed in bounded passes. Counts serve
  NIP-45.
- **Writer.** One writer thread with group commit. Connections prepare and
  verify events on their own threads; the writer stores whatever is queued in
  one transaction and only then answers each caller.
- **Live fan-out.** Committed events are delivered to attached connections,
  each with its own queue bounded by bytes. A reader that falls behind is
  dropped as lagged instead of holding memory for everyone.
- **Session engine** (`wok_store::relay`). One session per connection turns
  client frames into replies: NIP-01 `EVENT`, `REQ` and `CLOSE`, NIP-42
  `AUTH`, NIP-45 `COUNT` and NIP-77 reconciliation, each bounded per frame,
  filter, reply and minute. A public door serves anyone and takes only
  keeper-authored events of a short list of public kinds; a sheltered door
  serves authenticated keepers and guests.

The `wok-ws` crate, since 0.4.0, carries those frames over WebSockets.

- **Doors.** A `Door` holds one relay's connection and work budgets and hands
  out unbound axum routers: a public one, which also serves the NIP-11 relay
  information document, and a sheltered one, which serves that document only
  if asked to and then says every read and write needs NIP-42. Each
  connection's writes are
  pipelined to the writer and answered in order, live events follow their
  own `OK`, and a closing connection answers every frame it has read.
- **Admission.** The sheltered router is built only with an `Admission`,
  which decides from the request's extensions (an authenticated peer, a
  connecting address) whether a connection may open, and holds what it
  returns for the connection's life. A request it cannot place is refused.
  NIP-42 is still required on every connection it admits.

`wok-store` and `wok-ws` are libraries. They open no port and hold no
policy of their own: the application says who its keepers are
(`KeeperAccess`), which guests may read and write which kinds in which rooms
(`GuestAuthority`), which events carry authority to install rather than
content to store (`AuthorityEvents`) and who may connect to the sheltered
door (`Admission`), and it binds the listeners itself. Every operation asks
again, so a withdrawn key or scope stops working at once.

The `wokd` crate, since 0.5.0, is a program built on them: a members-only
relay that its operator runs for one group, with a removal command for that
operator. Whoever runs an instance operates it; see
[`crates/wokd/README.md`](crates/wokd/README.md).

## Storage compatibility

This candidate uses schema version 6. Opening version 4 first builds the
kind index introduced in version 5. Opening either version adds a table
for local receipts, two indexes and accounting triggers. The table and
version change commit together. Older builds refuse the upgraded database.
Use disposable databases for testing. Export and import can move ordinary
events back to an older version. They deliberately omit local receipts.

Hosts can opt in to local receipt delivery by providing an inbox policy on
the sheltered door. The host recognises the exact authenticated route,
checks the device grant at each deposit, and restricts the keeper's pull
to a single bounded filter. Depositing alone grants no read access. The
store checks signatures, freshness, retention and capacity. It keeps local
receipts out of live delivery, ordinary event queries, counts and replica
reconciliation. The expiry sweep shares its existing per-call work limit
across events and receipts. Hosts without a policy keep the ordinary relay
behaviour.

## Performance

The store has been benchmarked, including against another relay
implementation, but only inside Bothy and with Bothy's relay on top. Those results have not yet been reproduced from
this repository, and no performance claim is made for Wok itself until they
are.

## Build and test

Rust 1.94.1 (pinned in `rust-toolchain.toml`).

```
cargo test --locked
```

`scripts/check` runs formatting, Clippy, the tests and the docs, as CI does.

## Support development

Wok is part of [ForgeSworn](https://github.com/forgesworn), maintained by
TheCryptoDonkey. Donations support development, testing and documentation.

- [GitHub Sponsors](https://github.com/sponsors/TheCryptoDonkey)
- [Ko-fi](https://ko-fi.com/brays)
- [ForgeSworn on Geyser](https://geyser.fund/project/forgesworn)
- Lightning: `profusemeat89@walletofsatoshi.com`

See [support and donation details](SUPPORT.md), including Nostr zaps.
Donations are optional and do not buy relay access or a service guarantee.

## Licence

MIT, copyright 2026 TheCryptoDonkey. See `LICENSE`.
