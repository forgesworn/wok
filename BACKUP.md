# Live backups and offline recovery

Run the matching daemon's local command as the data owner. These commands
open files only. They add no network or control socket operation. Use trusted,
private directories on a local filesystem with reliable SQLite locking. Keep
the originals, backup and recovery copy separate. Choose a **new directory
name** for each command and create only its parent. On Unix the parent must
deny all group and other access. Elsewhere restrict its access list first.
Do not use symbolic links for the source directory, databases, backup
or destination parent. Backup requires write access to the live databases
to reserve their writers. Use the flag order shown. `wok-roomd` runs on
Unix-like systems only.

For a supervised room relay, use the same data directory as the running
process. For a group relay, use its current configuration and working
directory so that a relative `data_dir` resolves correctly.

```sh
umask 077
mkdir -m 700 /srv/wok-copies
wok-roomd backup --data /srv/node/rooms --to /srv/wok-copies/rooms-001
wokd backup --config /srv/group/wokd.toml --to /srv/wok-copies/group-001
```

The distroless image takes these commands as arguments to its `wokd`
entry point. Run a separate container with the same image and configuration,
the live data mounted read-write for SQLite locking, and a private copy
volume outside `/data`. Prepare the mount parents on the host for uid 10001
with mode 0700. The image has no shell.

Save the current configuration, supervisor policy and records of removals,
purges and revocations separately. The backup contains no configuration,
member list, supervisor lease, live sessions, control socket or process lock.
It does contain the following private data.

- `wok-roomd` includes every room store on disk, up to the daemon limit of 64,
  even those outside the latest sync. It saves the original room salt and
  the closed-room tombstones.
- `wokd` includes the event store with its operator removal records and the
  separate authority database with signed room grants, revocations and
  replay limits.
- Both copy the complete SQLite stores, including deletion records, logical
  quota charges and any local inbox receipts with their original recipients,
  grant identifiers and expiry times. **Never share a backup as an event
  export.** Ordinary event export excludes private receipts.

The copy is unencrypted. Protect it in transit and at rest, including the
manifest and salt. Use a retention and disposal policy that covers every copy.
A purge or expiry in the live relay cannot erase older backups.
See the responsibilities of [group](crates/wokd/README.md#your-responsibilities)
and [room](crates/wok-roomd/README.md#your-responsibilities) operators.

## Snapshot boundary and failure handling

A backup can run while the relay accepts traffic. It briefly reserves the
SQLite writers in filename order, pins a read transaction on every database
while the reservations overlap, and releases the reservations before copying
pages with SQLite's backup API. The boundary includes commits already made
at that point. It excludes later commits, including queued writes still
awaiting acknowledgement. The manifest records the time in Unix seconds
for orientation. Do not use a timestamp to decide which writes succeeded.
The readers and writers share a 500 ms SQLite lock wait budget during
capture. Live event stores and group authority use WAL, allowing new writes
during copying. A rollback-journal database such as `closed.sqlite` may
delay writes until its copy completes. Metadata is copied first.

Run one backup at a time. Leave space for the entire copy and for live WAL
growth while read transactions are pinned. A separate volume helps protect
the live relay's free space. The commands require the current store schema.
They check the file set, SQLite integrity and foreign keys, schema versions
and logical quota totals. A room store alongside its own tombstone is refused.
Retry an interrupted purge through the supervisor before taking a new backup.
If a writer is busy or a room is added or removed during capture, retry
during a quieter interval.

Success is exit status zero, operational failure is 1 and usage or configuration
error is 2. A finished backup contains `manifest.json` with format version 1,
the relay type, snapshot time and file digests, plus a `COMPLETE` digest
of the manifest. These SHA-256 checks detect damage. They cannot establish
who supplied a backup. Restore only
from a trusted copy. The destination appears by a single rename from a
private sibling after verification. After interruption, check that the
command has stopped. Discard only its abandoned `.wok-staging-<pid>-<stamp>`
directory, then retry with a fresh name. A failure after rename can leave
the requested destination in place. Keep it isolated and use a fresh name
for the retry. Neither command replaces an existing destination.

## Rehearse recovery

Keep the recovery instance isolated. Stop any process intended to use the
recovery destination. Restore into a new directory outside the backup.
Do not copy live SQLite files, WAL files or sockets over the result.

```sh
umask 077
mkdir -m 700 /srv/wok-recovery
wok-roomd restore --from /srv/wok-copies/rooms-001 --data /srv/wok-recovery/rooms
wokd restore --from /srv/wok-copies/group-001 --data /srv/wok-recovery/group
```

Restore verifies the backup format, daemon, complete inventory and file
digests against the staged bytes. It repeats the database checks before
publishing the recovered directory. A missing file, altered checksum,
unexpected file, incompatible schema or bad total fails recovery. Retain
the original data until the recovery has been verified.
Restore verifies the stored charges against the rows. It has no live capacity
policy. Check volume free space, room count and configured ceilings before
starting the daemon. It will enforce the current settings. The authority
check verifies SQLite integrity, schema version 1 and the grant columns.
Reconcile the grants themselves against trusted records.

1. Establish the changes since the backup from an independent, current
   record. Room tombstones expire after 30 days. Include removals,
   closed rooms, expired access and revoked
   grants. If this record is incomplete, keep the instance isolated.
   Rolling back can otherwise revive purged data or revoked access.
2. For rooms, start an isolated `wok-roomd` with `--data` set to the restored
   directory. Point its supervisor at the new private control socket.
   Verify that authentication fails before sync. Replay all intervening
   purges **before** the first sync. Check that a closed room still refuses
   sync. Send only the current rooms, device grants and room ceilings to
   establish a fresh lease. Check the supervisor's charged byte totals.
3. For a group relay, point a copy of the **current** configuration at
   the restored directory. Bind `listen` to an isolated loopback interface.
   Keep the original relay URL for signed grants. Reapply later operator
   removals with the relay stopped. If `wokd remove --id` exits 3, a missing
   event has no new bar against republication. This includes events first
   created after the snapshot. Resolve any such gaps before proceeding.
   Before exposing
   any listener to clients, use an isolated keeper connection to replay
   subsequent signed revocations and reconcile the active grants. Check that
   withdrawn guests cannot authenticate or read the affected rooms.
4. Using authorised test clients, compare the exact expected retained event
   IDs for each room and scope, accounting for expiry and subsequent
   removals. Check that other rooms and local receipts stay out of ordinary
   history. Only reconnect clients after the checks pass and the old
   instance has stopped.
