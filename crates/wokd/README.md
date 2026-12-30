# wokd

`wokd` is a members-only Nostr relay built on Wok. One instance serves one
group: you list its keeper public keys, which have full access, and those
keepers can sign room-scoped grants for guests. ForgeSworn publishes the
software and runs no instance of it. Whoever runs one operates it, and is
responsible for it.

See [live backup and offline recovery](../../BACKUP.md) for the local
`wokd backup` and `wokd restore` commands. Keep the current keeper
configuration and revocation records separately.

## What it does

- Every read, write, count and reconciliation needs NIP-42 authentication as
  a listed keeper or a guest with a current grant. A key with neither is
  refused when it authenticates, and gets nothing. It is not challenged again,
  so a client does not keep signing: everything else it sends on that
  connection is refused as `restricted:`, and a key with access can still
  authenticate there.
- A keeper's signed kind-24242 `t=event-grant` event names this relay's exact
  `ws://` or `wss://` `/events` URL, one room, a guest persona and device, the
  allowed kinds and an expiry. The relay installs it as authority, never as
  room history. Ordinary rooms currently read kinds 1460, 1462 and 20461 and
  write kinds 1460 and 20461; calls, new invitations, rekeys and protected MLS
  are outside this guest profile. Exact retries are safe. A newer grant,
  terminal revocation, expiry or removal of its keeper takes away the access.
- It listens on loopback (`127.0.0.1:7447`) unless you say otherwise. Anyone
  who can reach the address can open a connection and receive the AUTH
  challenge; only members can authenticate.
- There is no open mode and no public door.
- It answers a NIP-11 request for its relay information document with the
  same static document for everyone: the NIPs it supports, its limits, and
  that every read and write needs NIP-42. The document names no member, no
  operator and no address. It tells a client no more than the AUTH challenge
  any connection is sent, and it lets a browser page read that without
  opening a socket. `relay_information = false` turns it off.
- It sends nothing anywhere: no telemetry, no update check, no contact with
  ForgeSworn.

## Running it

```
wokd --config wokd.toml
```

Copy [`wokd.example.toml`](wokd.example.toml) and fill it in. Every field is
read and checked at start; an unknown field, an empty member list or a
malformed key stops it, and no error repeats a key. Members are listed as `npub` public
keys only. If you paste an `nsec` by mistake, `wokd` refuses it: treat that
secret key as exposed.

`wokd check --config wokd.toml` makes the same checks without starting a
relay, and exits 0 if the file passes and 2 if it does not. It reads the file
and nothing else, so it cannot tell you whether the data directory can be
used, whether `listen` is free or whether `url` is the address clients reach.
`wokd --version` prints the version. These two and `wokd status`, below, need
version 0.13.0 or later.

`wokd` serves plain `ws://`. For clients on other machines, put a TLS proxy
in front and set `url` to the `wss://` address clients use; their AUTH must
name it, and its path must be `/events`. The proxy, its certificates and its
logs are yours. A client that names another address (the one behind the
proxy, or the host without its port) is refused and not challenged again,
so its client does not keep signing. The reply to its AUTH, and to the reads
and ordinary events it sends until it names the right address, is:

```
restricted: authentication was for a different relay address; check the address with the operator
```

`wokd` also logs a warning that AUTH named a relay URL other than `url`, with
a count and nothing the client sent. Anyone who can connect can cause that
warning, so it points at `url` only when your members' clients are the ones
failing. A client that takes `restricted:` as final may need restarting once
the address is right.

Several groups means one instance each.

The repository root also has a production Docker image definition. It builds
only `wokd`, runs it as uid 10001 and keeps state in `/data`; it is not the
benchmark image. CI publishes it for amd64 and arm64 as
`ghcr.io/forgesworn/wok`: each release tag as its version (`0.13.0` for
`v0.13.0`), the newest release as `latest`, and `main` as `main`. Pin a
version: a newer build can upgrade the store, which an older one then refuses
to open. The image's SQLite is built without the extensions `wokd` never uses
(full-text search, R-tree, JSON and the like); the `Dockerfile` lists them.
Its base is distroless: `wokd` is the only program in it, so there is no shell
to `docker exec` into, and anything you run in it is a `wokd` command. Or
build it yourself:

```sh
docker build -t localhost/wokd:dev .
docker run --rm -p 127.0.0.1:7447:7447 \
  -v "$PWD/wokd.toml:/etc/wokd/wokd.toml:ro" \
  -v wok-data:/data localhost/wokd:dev
```

In that configuration, use `data_dir = "/data"`, `listen = "0.0.0.0:7447"`
and `sockets_per_address = 256`. Inside a container, loopback is the
container's own, so a relay left on the default `127.0.0.1:7447` cannot be
reached through the published port, and every client on the host has the same
address, which the default cap would hold to 8 sockets between them. The
`-p 127.0.0.1:7447:7447` above still keeps it on the host's loopback. The
[Compose deployment bundle](../../deploy/README.md) adds TLS and keeps this
listener private; do not expose plain `ws://` beyond loopback or a
deliberately isolated network.

For a health check, `wokd probe --config <file>` exits 0 when the relay that
file configures accepts a connection within five seconds, on loopback if its
`listen` address is unspecified, and 1 otherwise. It reads the file and
nothing else, so it runs beside the relay, and it needs no shell. It is available
from version 0.8.4.

```yaml
healthcheck:
  test: ["CMD", "/usr/local/bin/wokd", "probe", "--config", "/etc/wokd/wokd.toml"]
```

## Asking a running relay

```
$ wokd status --config wokd.toml
wokd <version>, running for 3 d 4 h
members: 12
connections: 5 of 32
store: 734003200 of 1073741824 bytes (68%)
disk: 52428800000 bytes free; the store leaves at least 268435456
AUTH attempts naming another URL: 0
last reload: 2 min 5 s ago, applied: members added 1, removed 2
changed, but only a restart applies it: relay_information
```

`connections` includes those that have not authenticated. `store` is the
relay's own count towards `max_store_bytes`, not the size of its files. AUTH
attempts naming another URL are refused, so if that count grows while members
cannot get in, compare `url` with the address they use. The last line is there
only while the file the relay last took has settings that are waiting for a
restart.

- Run it as the user the relay runs as. It asks over a socket, `wokd.sock`,
  which the relay makes in the data directory for that user alone. The relay
  reads nothing from it.
- It exits 0 if the relay answered, 1 if not, and 2 for a wrong command line
  or a file that does not give the data directory. The text is for people and
  can change between versions, so a script should go by the exit status.
- It takes only `data_dir` from the file, so it works while the file is one
  the relay has refused. It looks for a relative `data_dir` from the directory
  you run it in, not the one the relay was started in.
- If the file is not even TOML, or no longer names the running relay's data
  directory, name the directory yourself: `wokd status --data <data directory>`.
- A relay that cannot make the socket says so in its log and serves its
  members all the same. The data directory's path may be too long for one
  (the limit is about 100 characters), for instance.

Windows has no such socket, so there `wokd status` only says so.

## Changing the members

Edit `members` and send `wokd` SIGHUP (`kill -HUP <pid>`; under systemd,
`ExecReload=kill -HUP $MAINPID`). It reads the file again and applies the
new list without a restart:

- A removed key's open subscriptions are closed with `CLOSED`
  (`restricted: sheltered authority changed`), then its connection. Nothing
  more is read or stored for it, and it is refused if it comes back. Grants it
  issued stop counting too, so its guests lose their scoped access. What the
  key stored stays in the store, and what it was sent stays with its clients;
  `wokd remove` is for the first.
- An added key can authenticate, on a new connection or on one that had not
  yet authenticated. A client that key used before the reload was refused
  and, as stock clients do, will not try again on that connection: it needs
  to reconnect.
- Members on both lists are not disturbed.
- A file that cannot be read or does not pass the checks changes nothing.
  The error is logged, without repeating a key.
- Every other setting takes a restart. A reload that changes one says so in
  the log and goes on as before.

SIGHUP gives no answer of its own, so run `wokd status` after a reload,
especially after removing someone, and read its `last reload` line:

- `applied`, with the members you added and removed: the new list is in force.
- `applied: members unchanged`: the file the relay read has the list it
  already had.
- `refused`: the old list is still in force. The line says why.
- An earlier reload: the relay had not finished this one, so ask again.

The log says the same: `membership changed` or `reload refused`.

In a container, restart the relay instead of sending SIGHUP. A signal sent
with `docker kill` can leave the relay down after a later failure, and an
edited file may not reach a running container. The
[Compose guide](../../deploy/README.md) has the steps.

SIGHUP does not stop `wokd`, so closing the terminal it runs in leaves it
running; stop it with SIGTERM or Ctrl-C. On Windows there is no SIGHUP, and
a change of members takes a restart.

## What members, guests and the operator can see

- Every keeper reads everything the group stores. A guest reads only the
  rooms and kinds its current grants name, and writes only with the granted
  device key. The relay never fans a grant out as content.
- Events are stored as clients send them. Unless a client encrypts an event
  (a NIP-59 gift wrap, say, which still shows its outer event), its content
  can be read by you, by anyone with the data directory or its backups, and
  by every member.
- A keeper can store an event signed by any key, including keys outside the
  group. NIP-09 deletion is its author's alone, so nobody can delete such an
  event over the protocol; you can, with `wokd remove`.
- On Unix-like systems, a data directory `wokd` creates is readable by its
  owner only; an existing one is used as it is, with a warning if others can
  read it. `events.sqlite` holds room events and `room-authority.sqlite`
  holds signed grants, their exact receipts and replay watermarks. Back up
  both together. `wokd remove` removes content, not authority; revoke a grant
  with its signed terminal or remove its keeper.
- `wokd status` gives counts, the names of settings and why a reload was
  refused, never a key.

## Removing content

Stop the relay, remove, start it again:

```
wokd remove --config wokd.toml --id <event id> [--id <event id> ...]
wokd remove --config wokd.toml --author <npub>
```

With the container image, run the removal as its own container on the
stopped relay's configuration and volume:

```sh
docker run --rm -v "$PWD/wokd.toml:/etc/wokd/wokd.toml:ro" -v wok-data:/data \
  localhost/wokd:dev remove --config /etc/wokd/wokd.toml --id <event id>
```

- A removal is refused while the relay is running on that data directory.
- Each removed event is barred from being stored again: a client that
  re-publishes it is refused. The bar is per event, so a re-signed copy is a
  new event. The store does not record which member sent an event, so
  finding who stores such copies is up to you.
- `--author` removes what that key has signed so far, not what it signs
  later; to stop a member, take the key out of `members` and reload or
  restart.
- An id that is not stored is reported, and the command exits 3. Nothing can
  be barred for it.
- It clears this store only. Backups, your proxy's logs and members' own
  clients keep whatever copies they have. If it reports that the
  write-ahead log could not be truncated, the removed bytes stay there until
  the relay next truncates it.

## Limits

These are the limits Wok's doors keep, and they bound how large a group one
instance suits: 32 connections in all (`max_connections`, up to 256), 120
frames a minute for each, at most 128 events for each query. A connection has
15 seconds to authenticate (`auth_deadline_secs`).

When every connection is taken, a new one gets the place of the one that has
gone longest without authenticating, which is closed with code 1013. A
connection that has authenticated keeps its place, and a new one is refused
with 503 only when they all have. So strangers cannot use up the relay's
connections by opening them and saying nothing. By opening them fast enough
they can still push out a member who is part way through authenticating:
limit how fast connections arrive in your proxy. A member whose signer is
waiting for its owner's approval is the easiest to push out.

Each remote address may hold 8 sockets at once (`sockets_per_address`).
Loopback is not capped. In a container, or behind a proxy on another host,
every client may reach the relay from the same address. There, set
`sockets_per_address` to at least `max_connections`, which turns the cap off.
With less, strangers can use up that address's sockets and keep members out.

Each connection takes an open file and some memory, so check the open-file
limit (`ulimit -n`) before raising `max_connections` far.

`max_store_bytes` limits the whole store, and one member can fill it for
everyone unless you also set `max_member_bytes`. With that set:

- Events signed by any one keeper, or by any one guest's device, take up at
  most that many bytes. It can be from 1048576 (1 MiB), enough for any one
  event, to a quarter of `max_store_bytes`.
- Only events that a keeper both signs and sends may use the last part of the
  store, which is `max_member_bytes` and an eighth of `max_store_bytes`
  together. Everything else shares what comes before it: guests' events, and
  whatever a keeper sends that another key signed, gift wraps included.

So whatever one member sends, an eighth of the store is left for events the
other keepers sign and send themselves. The store does not record who sent an
event, though, so this does not limit what each member sends:

- One keeper can still fill the shared part with events signed by other keys.
  Then nobody can store a gift wrap and no guest can write, until some of
  those events expire or you remove them.
- A keeper can use up another's allowance by sending copies of events the
  other signed. Whoever signed them can delete them.

A refused event is answered `restricted:` and the limit it met. A keeper at
the limit makes room by deleting events of their own, though the record of a
deletion counts too. A guest cannot delete, so its events count until they
expire or you remove them.

Setting the limit removes nothing. A key already over it cannot add to what it
has stored until enough of that is gone, and in a store that is already nearly
full, the eighth is left only once that much is free.

After the relay starts, a key's first event waits while what that key has
stored is added up, and so do other events that arrive meanwhile. That is brief
unless the key has stored a great deal, or the disk is slow.

The relay runs on 2 worker threads (`workers`) rather than one per core,
with its store's work on threads of its own. Signature checks and each
connection's store steps share a pool of at most 8 more, however many frames
are in flight. On Linux with glibc it caps
the allocator at 2 arenas at start-up, unless `MALLOC_ARENA_MAX` is already
set in its environment, in which case that value stands. There it also hands
the allocator's free memory back to the kernel every 30 seconds, so what a
burst of writes used does not stay resident.

## Testing a container image

From the repository root on macOS or Linux, run the CI smoke tests against a
local image. The first starts two containers in turn with the same volume.
It checks keeper and guest access, then verifies that the event and grant
revocation survive replacing the first container. The second stores an event
with 500 tags and a deletion of 40 events, the writes that need a temporary
file, then runs `wokd remove` in the image on the stopped relay's volume.

```sh
WOK_TEST_IMAGE=localhost/wokd:dev cargo test --locked -p wokd --test wokd -- \
  --ignored --exact container::packaged_relay_preserves_member_events \
  container::packaged_relay_takes_wide_writes_and_an_operators_removal
```

To check an upgrade, set `WOK_TEST_PREVIOUS_IMAGE` as well: the first test
then writes with that image and reads the same volume with `WOK_TEST_IMAGE`.

## Your responsibilities

Running a relay can bring legal duties. They depend on who your members are
and where you and they are, more than on the software. This is not legal
advice, and ForgeSworn does not decide it for you. Things to check, if you
or your members are in the UK:

- **Online safety.**
  - A relay used only by the people who work on your business or project,
    volunteers and contractors included, as a tool for that work, and run by
    whoever carries on that work, may fall under the internal business
    exemption (Online Safety Act 2023, Schedule 1 paragraph 7). It holds only
    while every listed key belongs to those people. Whether an unpaid
    open-source project counts as a business here is not settled.
  - No exemption names a relay for family and friends. Whether one for a
    handful of people is regulated turns on its links with the UK, and no
    decision on such a service has been found. A relay only you use is
    probably outside the Act, since nobody else can encounter its content;
    that too is a reading.
  - If yours is regulated, the duties include:
    - carrying out an illegal content risk assessment and keeping a written
      record of it;
    - assessing whether children can use it;
    - a way to report illegal content and to complain;
    - removing illegal content swiftly once you know of it, and saying how
      you do so;
    - reporting child sexual abuse content you become aware of to the
      National Crime Agency (register with it first). Keep that content and
      what you reported for a year: do not rely on `wokd remove` alone.
  - If children could be members, a regulated service owes them more, and
    further rules on under-16s are expected.
- **Data protection.** You hold members' public keys, the public keys of
  anyone whose signed events members store, a record of the id and author of
  each event you remove, connecting addresses in any logs you or your proxy
  keep, and whatever members store. Running it purely for your own private
  and household life is probably outside UK data protection law; running it
  for a project or a business probably is not, and then you may owe a
  privacy notice and the data protection fee. Neither reading is settled.
- **Lawful requests.** Running a store of messages for people in the UK very
  probably makes you a telecommunications operator under the Investigatory
  Powers Act 2016; that is a reading, not a ruling. An operator can be served
  a notice that it may not reveal. If one arrives, the next step is a
  solicitor.

Other countries' rules differ.
