# wok-roomd

`wok-roomd` is a room relay built on Wok's event store. One instance serves
several rooms, each in a database of its own. It keeps no member list in a
file: a supervisor on the same machine tells it which rooms exist and which
devices are admitted, over a private Unix socket, and says so again every few
seconds. ForgeSworn publishes the software and runs no instance of it.
Whoever runs one operates it, and is responsible for it.

It is a different program from [`wokd`](../wokd/README.md). `wokd` reads its
members from a file and installs signed grants itself. This one is told its
whole allowlist by another process, purges a room when told to, and has a
door for people who have not been admitted yet. It uses Wok's store and not
its WebSocket doors or session engine.

It runs on Unix-like systems only, because the control channel is a Unix
socket. On anything else the binary says so and exits.

## What it does

- Every connection is sent a NIP-42 challenge and has ten seconds to answer.
  The AUTH event is an ordinary kind 22242 with two more signed tags: `room`,
  a room id, and `mode`, which is `room` or `ask`. That choice holds for the
  life of the connection. A refused `room` login is refused; it never
  becomes an `ask` login.
- **The room door** is for admitted devices. The key that signs AUTH must
  hold a current grant for that room, with `read` to sign in and query and
  `write` to publish. What it publishes may be signed by any key, because
  rooms use rotating and one-time authors: the connection's room decides
  where an event is stored, and nothing in the event can choose another
  room.
- **The ask door** is for a key that has not been admitted. See the next
  section for exactly what it allows.
- New rooms require one future NIP-40 `expiration`, no later than the
  room's end if it has one, otherwise at most 30 days after event creation.
  For a keeper-authorised migration the supervisor can mark a room
  `existing`. Its member door accepts the original signed retention policy,
  including a missing expiry. Any supplied expiry must still be valid and
  respect the room's end. The ask door always requires an expiry.
  Ephemeral events go to matching live subscriptions and are never stored.
- History and live delivery check the current allowlist at the start of
  each batch, on a supervisor change and at least every 250 ms during a
  long send. Idle connections wake when the supervisor changes the
  snapshot or the earliest grant, room or lease deadline arrives. A
  missing renewal closes an idle connection even without new traffic.
- A room's database is named by a salted hash of its id, so the directory
  does not list room ids.
- While it runs it writes at most one line a minute to standard error, and
  only when it turned connections away or closed ones that had gone silent:
  how many and why, never a key, a room id or an address. It sends nothing
  anywhere: no telemetry, no update check, no contact with ForgeSworn.

Both doors answer `EVENT`, `REQ` and `CLOSE`. The room door also offers
[history paging and NIP-77 reconciliation](RECOVERY.md). It has no `COUNT`
or NIP-11 document.

## What somebody who has not been admitted can do

Anyone who knows a room's id and this relay's address can authenticate at
the ask door, with any key, while the room is in the supervisor's list. That
connection can then do two things and no more:

- store kind 1059 events that carry exactly one `p` tag naming the room's
  inviter and an `expiration` no more than ten minutes ahead;
- read kind 1059 events whose `p` tag names its own key.

The inviter, signing in at the same door, reads what is addressed to it and
may answer only a key whose ask has not yet expired. Nobody at the ask door
can read or write the room itself. Asks are kept apart from room events,
expire within ten minutes and go when the room is purged.

So the relay stores sealed messages from strangers, briefly, for one named
recipient in each room. The bounds on that are three quarters of
`--max-connections` at the ask door at once, 96 by default,
1,024 askers waiting for an answer, and the storage ceiling everything else
shares.

## Running it

```
wok-roomd --data ./private/rooms --control ./private/relay.sock \
  --url wss://node.example/events --listen 127.0.0.1:3745 \
  --max-bytes 1073741824 --min-free-bytes 1073741824 --max-rooms 32
```

| Flag | Meaning |
|------|---------|
| `--data` | Directory for the room stores. Made if missing, and set to mode 0700. |
| `--control` | Path of the control socket, made with mode 0600. Its parent directory must be private, with no access for group or others: make it before the first start. |
| `--url` | The exact public address clients use. It must be `wss://`, with the path `/events` and no credentials, query or fragment. Their AUTH must name it. |
| `--listen` | Where the WebSocket listener binds. Loopback only. Default `127.0.0.1:3745`. |
| `--max-bytes` | The most all rooms together may store. No default. |
| `--min-free-bytes` | Free space intake leaves on the volume. No default. |
| `--max-rooms` | The most rooms at once, 1 to 64. Default 32. |
| `--max-connections` | The most WebSocket connections at once, 1 to 256, of which three quarters may be at the ask door, so members keep at least a quarter. Default 128. Each open room uses one connection per device. Measure idle and burst load on your node before raising the default. |
| `--local-test` | Allow a `ws://` URL, for a test on one machine. The listener stays on loopback. |

The process serves plain `ws://` on loopback. A TLS proxy in front owns the
public listener, its certificates and its logs. Connections are counted by
source address in memory, for the upgrade limit below; behind a proxy on
loopback that address is the last `X-Forwarded-For` entry, so the proxy must
append the real one.

Only one process can hold a data directory. A second one started on it
exits. A control socket left behind by a process that was killed is replaced
at the next start; a path that is anything other than a socket is left alone
and the start refused.

It stops on SIGTERM or Ctrl-C and removes its socket. The exit code is 0
after a signal, 2 for a mistake on the command line and 1 for anything else
that kept it from running.

The list of rooms and devices is held in memory only. After a restart every
door refuses with `node reconnecting` until the supervisor sends the list
again. The room databases are found again at start, so they still count
towards `--max-bytes` and `--max-rooms` and are still swept for expired
events, whether or not the new list names them. A store goes only when its
room is purged.

## Stopping and recovery

SIGTERM and Ctrl-C stop intake. The relay signals existing sessions to
close between requests, allows up to six seconds for accepted operations
and acknowledgements, removes the control socket and gives the runtime
up to two more seconds for blocking tasks. Budget extra time for process
startup and shutdown in a supervisor. An `OK` for a stored event follows
commit. An ephemeral event still has no durable copy. If the connection
ends before `OK`, the outcome is uncertain. Reconnect, authenticate, check
history and retry the same signed bytes for an event still eligible to
be stored. A retained duplicate is acknowledged without a second live
delivery. Reconstruct the allowlist and limits from current supervisor
records on every restart. There is no active lease until a successful sync.

Use the [operator backup and restore guide](../../BACKUP.md) for live
copies and offline recovery. Reconcile purges before admitting users.

## Local control

The supervisor connects to the control socket, writes one JSON document of
at most 1 MiB, and closes its writing side. It has five seconds. The reply
is `{"v":1,"ok":true,"result":{...}}`, or `{"v":1,"ok":false,"error":"..."}`
with a fixed text. Whoever owns the socket is trusted completely: it is that
process's job to verify a keeper's signed grants before it passes them on.

- `{"v":1,"op":"sync","rooms":[...],"grants":[...]}` replaces the whole
  allowlist and renews its 15-second lease. The reply is `leaseSeconds`.
  - A room is `room` and `inviter` (64 lower-case hex characters each) and
    `ends` (Unix seconds, at most 30 days ahead, or `null`). `existing: true`
    marks a room moved here with its history, whose older events may have no
    expiry. Optional `maxBytes` is a positive integer up to the node
    ceiling. Omit it to use the node ceiling. Send the desired limit on
    **every** sync. Older binaries reject unknown fields, so upgrade
    the relay before adding this field.
  - A grant is `room`, `device`, `expires` (at most 90 days ahead), `read`
    and `write`.
  - A list that fails any check changes nothing, and neither does one that
    names a room purged in the last 30 days.
- `{"v":1,"op":"publish","room":"...","events":[...]}` stores one or two
  closing events (kinds 1461 and 1462) that the room's inviter has already
  signed. The signature and expiry checks are the room door's. The reply
  lists the ids `accepted`. Both events commit together, before either is
  sent live. If one fails, no new event is stored or delivered. A repeat
  is accepted without a second live delivery.
- `{"v":1,"op":"purge","room":"..."}` records a tombstone for the room,
  removes its access, deletes its events with their replacement and deletion
  records, truncates the write-ahead log and removes the database file. The
  reply is `eventsDeleted`. A repeat returns zero. Other rooms are not
  touched. For 30 days afterwards the room's id is refused with `room
  closed`, so a device that was offline learns that the room ended.
- `{"v":1,"op":"status"}` returns `rooms`, `devices`, `usedBytes`,
  `leaseActive` and `metrics`. The control socket is the only place to
  read these totals. There is no public metrics endpoint.

### Sharing capacity across rooms

A room's `maxBytes` covers both doors and supervisor publications. The
node ceiling always applies. For example, on a 100 MiB node give each of
two rooms `52428800` bytes to protect a 50 MiB share for each. Include
all stores, even rooms omitted from the latest snapshot, when budgeting.
A ceiling alone creates no reservation. If ceilings exceed the node
limit in total, free space is shared first come, first served. A volume
running low on space can stop intake earlier. Lowering a ceiling preserves
existing history and permits reclamation. Expiry and purge return space
to the node. Omission leaves a store and its charge in place.

A member writer takes up to 16 already queued events from one room,
up to 1 MiB of prepared work, with an oversized first event taken alone.
It never waits to fill the group. It reserves up to 1 MiB of logical
headroom per event, checks access after waiting and returns unused
space after commit. Near the node ceiling, writers wait for the exact
balance. Closing pairs keep their separate atomic transaction. Independent
room writes can proceed together. History uses SQLite read snapshots.
Expiry takes at most 128 removals from one room per turn, rotates to
the next room and releases exclusive access between turns.

### Reading the private metrics

Counts start at process launch and survive the one-minute log reports.
Snapshots can include work in progress. They contain no identifiers.

| Fields under `metrics` | Meaning |
| --- | --- |
| `activeConnections`, `connectionLimit` | Occupied slots, including pending AUTH, and configured capacity |
| `eventsReceived`, `eventsStored`, `duplicates`, `ephemeral` | Submitted events including closing events, new durable writes, accepted repeats and ephemeral accepts |
| `eventsDelivered` | Successful history and live frame sends, once per matching subscription |
| `writeLatencyUs` | Nearest-rank p50, p95 and p99 in microseconds for the last 1,024 accepted write requests including queueing, with sample count. Empty percentiles are null. A closing pair is one request |
| `queryLatencyUs`, `deliveryLatencyUs`, `expiryLatencyUs` | The same window and units for history or reconciliation work, writing a ready burst, and one expiry turn |
| `idleChecks` | Connection checks triggered by supervisor changes and access deadlines, including renewals |
| `storage` | Node ceiling, logical bytes remaining after reservations, volume bytes above the free-space floor, number of capped rooms, member queue and group commit statistics |
| `forecast` | Separate logical quota and physical volume trends computed from private status requests |
| `queueDepth`, `queueLimit`, `peakReaderBacklog`, `laggedConnections` | Largest current room or ask queue, capacity per queue, highest observed reader backlog and connections closed after lag |
| `databaseBytes`, `walBytes` | Total lengths of the metadata and room SQLite files and their write-ahead logs. `usedBytes` remains the logical quota charge |
| `leaseRemainingMs`, `leaseRenewals`, `leaseRefusals` | Time left on the supervisor lease, successful syncs including the first, and rejected sync requests |
| `refusals` | Counts by capacity, address rate, ask capacity, silence, authentication, frame rate, event or subscription refusal |

Under `storage`, compare `remainingBytes` with `availableBytes`. The latter
is null if volume information is unavailable. `pendingMemberWrites` is
the number waiting to join a batch. `peakPendingMemberWrites`,
`peakBatchEvents` and `memberBatches` describe process lifetime activity.
`queue` records time from enqueue to receiving a turn for each member
event. `commit` times SQLite work per group. Both give `samples`,
`totalMicros` and `maxMicros`.

Request `status` at least twice, at least 60 seconds apart, to establish a
trend. `forecast.logical` uses changes in charged bytes. `forecast.physical`
uses changes in free volume bytes, including other applications. A trend
reports `state`, `bytesPerSecond` and `secondsRemaining`. A completed rate
is reused between minute samples. After restart or reclamation the rate
needs fresh observations. Flat or unknown growth gives a null time, and
exhausted headroom gives zero. A missing volume sample clears its trend.
These are projections at the last observed rate. A room can reach its
own ceiling sooner.

A new `REQ` with the same subscription id replaces its previous filters.
If the replacement is refused, `CLOSED` ends the old subscription too. Each
filter selects its own limited page. The relay merges the pages newest
first, breaking ties by event id and sending each event once. It applies the
history limits below to this merged result. Live events are queued per room
and door, so a busy room cannot displace another room's queued events.

## Limits

| | |
|---|---|
| Connections | `--max-connections` in all, 128 by default, of which three quarters at the ask door |
| A connection that has gone | pinged every 30 seconds, and closed once it has sent nothing, not even a pong, for 90 |
| New connections | 60 a minute from one source address |
| Frames | 120 a minute on a connection, 257 KiB each |
| Subscriptions | 16 on a connection, up to 8 filters each |
| One history reply | 128 events or 2 MiB |
| Live events queued for a connection | 128 on its room and door. A connection that falls further behind is told to reconnect and closed |
| Device grants in a list | 1,024 |
| Control requests in progress | 8 |

## What it keeps, and what purge does not reach

Events are stored as clients send them. The process sees device keys, room
ids, connecting addresses and whatever the events carry; it logs none of
them, and the addresses are held only in the in-memory table that counts new
connections. The tombstone for a purged room is a salted hash and a time.

A purge deletes rows and truncates the log with SQLite's secure deletion on.
That is not a promise about snapshots a hosting provider takes, backups, or
what the storage device keeps underneath.

## Your responsibilities

Running a relay for other people can bring legal duties, and they fall on
whoever runs it. [`wokd`'s README](../wokd/README.md#your-responsibilities)
lists things to check if you or your users are in the UK. Those notes were
written for a relay only listed members can use. This one also stores
messages from people you have not admitted, at the ask door, so read them
with that in mind. None of this is legal advice.

## Tests

The unit tests cover the two doors, rotating authors, room separation,
purge, restart, withdrawal and expiry, and the name a room's store is given.
`tests/roomd.rs` runs the built binary: its command line, the control
socket, AUTH over a real WebSocket, a second process on the same directory,
and a restart after being killed.

```
cargo test --locked -p wok-roomd
```

These run on one machine. They say nothing about a relay on the internet
behind a proxy, a mobile network or a particular phone.

### Load, interruption and recovery

`scripts/check-roomd` checks a Linux x86-64 candidate against two earlier
releases, 0.13.0 for speed and 0.9.1 for the upgrade from schema 5, whose
archive and executable digests are pinned. On another platform set
`WOK_PREVIOUS_ROOMD` and `WOK_SCHEMA_5_ROOMD` to the absolute paths of
verified 0.13.0 and 0.9.1 binaries. The comparison runs both versions in turn
on the same host, with 128 clients in four rooms, and discards a warm-up.
The timed interval runs from the first writes until all acknowledgements and
expected deliveries arrive. It excludes setup.

Each round asks whether the candidate took over 25% longer than the earlier
release. The check stops once one answer leads by eight rounds. To pass, the
candidate's fastest run must also be within 25% of the earlier release's.
Noise on the host can hold up either version, so it mostly costs extra rounds.
With no answer after 100 rounds the check fails and prints both versions'
times. A slowdown that shows in only about half the rounds, or in fewer, can
still pass.

Separate 128- and 256-connection runs verify event ids and delivery order.
The reconnect test drops a WebSocket, changes its simulated proxy address,
checks missed history and tries again after withdrawal. The recovery tests
exercise a stopped copy and the live backup command. Both retain the salt
and tombstones and require a new supervisor lease after restoration. The
upgrade test writes through the 0.9.1 daemon, opens the store with the
candidate, checks that the old daemon refuses the newer schema and then
reopens it with the candidate.

Run the two extra socket tests separately. One fills all 128 default slots.
The other stops reading a socket with 16 subscriptions and checks that the
write timeout frees its slot while another reader keeps up.

```sh
ulimit -n 10240
cargo test --release --locked -p wok-roomd --lib -- --ignored --test-threads=1 --nocapture
```

For a separate comparison of competing publishers and a quiet neighbour,
set `WOK_BASE_ROOMD` to the absolute path of an earlier comparable build
and run the following on an otherwise quiet host.

```sh
ulimit -n 10240
cargo test --release --locked -p wok-roomd --test roomd contention::four_room_contention -- --ignored --nocapture
```

The harness checks every delivery against the published IDs, compares
reader order and measures send-to-OK and send-to-reader latency. The
256-connection idle phase includes one lease renewal in six seconds.
Older binaries expose no check counter, so the harness estimates their
timer checks from the 250 ms interval. CPU and resident memory come
from the relay process via `ps`. A short sample can be below its resolution.

The soak runs for 30 minutes by default. CI sets `WOK_SOAK_SECONDS=65`
for a short sample. To run the soak alone, use the command below on a Unix
host with `ps` available. On the 0.9.0 tag, set `WOK_SOAK_SECONDS=1800`
explicitly for the same half-hour run.

The test starts its own relay, renews the lease, sends
a signed event every two seconds and checks every live id. It prints
resident memory in KiB and delivery latency in microseconds every 30
messages. Retain the output with the commit and executable digest.

```sh
cargo test --release --locked -p wok-roomd --test roomd -- --ignored --exact qualification::room_soak --nocapture
```
