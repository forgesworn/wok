# Recovering room history

A reader that was offline needs both retained history and any new live
events. Connect to the room door and complete its signed NIP-42 challenge.
An ask connection cannot page room history or reconcile room events.
All examples below are JSON messages on this one authenticated socket.

Try the [consumer example](examples/catch_up.rs) on Unix from the workspace
root. It starts a disposable loopback node, signs in with a throwaway key,
stores five events in the same second and walks three pages. The reader
already knows one event and stores it only once.

```sh
cargo run --locked -p wok-roomd --example catch_up
```

## Start live delivery first

Send `["REQ","live",{"kinds":[1460],"limit":0}]` and wait for
`["EOSE","live"]`. Keep processing frames for this subscription while
catching up on a separate id. Verify each signature, check the requested
scope and write events idempotently by id within that scope. Keep the same
deduplication state across retries. Handle a replacement, expiry, deletion
or a withdrawal of access according to the application's retention policy.

## Walk the ordered history

```json
["PAGE","past",{"kinds":[1460],"limit":64}]
```

A supported request produces zero or more ordinary `EVENT` frames for
`past` followed by `["END","past",true]` or `["END","past",false]`.
The boolean answers whether more eligible keys remained in that read
snapshot. If true, send `["NEXT","past"]` and keep reading. False ends
this walk. A short page can still have more events. Only the final
`END` with false confirms completion. A page creates no live subscription.

`PAGE` and `NEXT` are Wok extensions. The first `PAGE` doubles as the
capability probe. There is no NIP-11 advertisement on this door. Treat an
unsupported-request `NOTICE`, a refusal, a disconnect or a timeout as
incomplete. Older relays still serve ordinary `REQ` with `EOSE`. Narrow
the filter or fetch known ids explicitly. Inclusive `until` can repeat a
full second and subtracting one can skip events. A legacy client cannot
prove completeness using timestamps alone when a single second overflows.

- A connection holds one pending walk with its original filters. Use a
  distinct, non-empty id of at most 64 bytes. A new `PAGE` replaces the
  walk. `CLOSE` or `REQ` for its id discards it. Keep `NEXT` to two fields.
  Changing an id or sending malformed continuation data can end the walk.
- Supply one to eight filters. Positive limits apply per filter per page.
  A limit of zero contributes no history. The relay merges eligible events
  newest first, with lower hexadecimal ids first on a tie, and emits a
  duplicate only once. The next page starts **after** the last delivered
  pair, at an older time or the same time with a greater id. A short
  branch can end a page early to avoid skipping any of its remaining keys.
- A page contains at most 128 events and at most 2 MiB of serialised
  `EVENT` frames including the subscription id. An event that would cross
  the byte limit stays eligible for the next page. Pace requests within
  the connection's 120 frames per minute including control frames.
- The cursor never leaves the connection. The relay checks current
  membership, room, grant and supervisor lease on each request. After a
  restart, interruption or lost `END`, authenticate again and start
  `PAGE` from the beginning. Do not assume a repeated `NEXT` replays a page.

Each page uses a fresh SQLite snapshot. A late arrival behind the cursor
can appear on a later page. A late arrival ahead of it, including a
replacement with a newer time, needs live delivery or another walk.
Expired and removed events disappear from later reads. Where a complete
retained set matters, reconcile again after writes settle. Rebuild the
eligible set for the requested window, keeping it separate from any local
outbox. Ephemeral events are available only while connected.

## Reconcile smaller ranges with NIP-77

Use a NIP-77 client to build an inventory of locally known timestamps
and ids for one filter. Send `NEG-OPEN` with the id, the filter **without
a limit**, and the client's initial lower-case hexadecimal message. Pass
each `NEG-MSG` through that client, sending the next `NEG-MSG` as needed.
Use `NEG-CLOSE` to release the id. Fetch missing bodies through bounded
`REQ` calls by id and verify them. Reconcile again if the set changes.
An inventory never transfers event bodies.

The room door supports four open exchanges per connection, 16 opening or
continuation frames per minute and 64 KiB per decoded message. A set of
128 or more matches produces `NEG-ERR` to avoid a false match on a
truncated set. Split the time range or use the ordered walk above, even
when every event has the same timestamp. A changed set between rounds
ends the exchange. Reopen after writes settle. If the client lacks NIP-77,
start directly with `PAGE`. If the relay lacks both extensions, follow
the legacy guidance above.
