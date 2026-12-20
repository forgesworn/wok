# Store capacity benchmarks

Build `wok-bench` on its own. Including `wokd` in the same build enables
smaller secp256k1 tables and changes the cost of signature verification.

```sh
cargo build --locked --release -p wok-bench --example capacity
bench=target/release/examples/capacity
scratch=$(mktemp -d)
"$bench" seed "$scratch/corpus"
for profile in room phone server
do
    "$bench" kinds "$scratch/corpus" "$profile" > "$scratch/kinds-$profile.jsonl"
    "$bench" inbox "$profile" > "$scratch/inbox-$profile.jsonl"
done
```

Use a new directory and disposable stores. Keep the results you need, then
remove the temporary directory. To compare revisions, build the same example
with each, reuse the seeded stores, and alternate which binary goes first in
at least five pairs. Record system load and peak resident memory separately,
for example with `uptime` and `/usr/bin/time -l` on macOS.

## What a sample includes

* `kinds` times a call to `query_stored_any_each` including ID collection.
  Every result must exactly match the ordered IDs calculated in Rust from
  the original signed events. Each sheltered store has eight events per
  timestamp. The oldest three events have kinds 1461, 1462 and 1461. Then
  every fifth event is kind 7 and the rest are kind 1460. One rare event
  and some common events expire between the two query clocks.
* The workload alternates similarly shaped queries before warming both
  readers again for each timed case. This measures repeated reads on one
  open store. Each size has 1,000 common and mixed queries apiece and 48
  sparse and empty queries apiece. Controls include overlapping filters,
  limits, time windows, expiry, IDs, authors and tags. The elapsed times
  exclude the Rust reference calculation and comparison.
* `inbox` times deposits into a fresh store, including
  signature verification and commit. The caller supplies synthetic actor
  and recipient keys. It uses eight receipts per grant and actor within
  one hour, 256 per recipient, seven days of retention and a total limit
  of 1,024. It checks refusal of receipt 1,025 before doubling only the
  item limit for the larger synthetic run. All receipt bodies are synthetic.
  Ordinary writes before and after the deposits provide a control.
* Each timing line gives raw nanoseconds, a median and a nearest-rank p99.
  Each `deposit` line covers the last 64 deposits ending at the named row
  count. Pool the raw samples over runs before interpreting a tail at that
  size. The `all-deposits` line contains all 2,048 samples, including those
  windows. The final line reports logical bytes, WAL bytes just before
  close and database bytes after close.

Keys, timestamps, contents, event IDs and lengths are deterministic. Signing
draws fresh randomness. The runs use local storage with direct store calls.
They exclude transport, authentication handshakes and delivery to readers.

## Choosing a store profile

| Setting | room | phone | server |
| --- | ---: | ---: | ---: |
| Rust constructor on `StoreOptions` | `small_node()` | `phone()` | `server()` |
| Writer cache | 64 KiB | 1 MiB | 1 MiB |
| Cache per reader | 64 KiB | 256 KiB | 256 KiB |
| Writer memory map on 64-bit hosts | Off | 128 MiB | 512 MiB |
| Checkpoints | Automatic on writer | Background, 500 pages | Background, 1,000 pages |

The room relay keeps a store for each room. Its small caches and absence of a
checkpoint thread or memory map limit the cost of idle rooms. An automatic
checkpoint can add latency to a write. The phone profile limits the map and
starts a background checkpoint sooner. The server profile remains the default
for a store opened without explicit options. Mapping limits describe address
space. Resident memory depends on pages actually touched.

## Store measurements

These are simulated configurations on one shared 16 GB Apple M1, running
the workspace release profile and Rust 1.94.1. The phone and small-node
settings ran on the same Mac. Measure on the intended hardware before
sizing a deployment. The load average during the five alternating pairs
ranged from 8.24 to 11.86. The tables give medians of the five runs.

The comparison uses the same benchmark on `cee7530` and that revision with
only the store query and receipt scan changes. At 65,536 rows in the room
profile, three old matches took 19.15 ms before and 12.00 µs after. An
absent pair took 19.32 ms before and 8.75 µs after. The common pair moved
from 92.79 to 94.96 µs and the mixed pair from 96.12 to 101.79 µs.
The 32-result window moved from 20.50 to 21.67 µs and a one-result
query bounded at the first second from 3.25 to 3.42 µs.

| Profile | Common query p50 | Rare query p50 | Peak RSS, queries | Peak RSS, deposits | Deposits/s | WAL before close |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| room | 94.96 µs | 12.00 µs | 7.8 MiB | 8.0 MiB | 1,439 | 4.0 MiB |
| phone | 81.83 µs | 11.92 µs | 8.0 MiB | 11.0 MiB | 1,227 | 16.1 MiB |
| server | 81.50 µs | 12.25 µs | 9.2 MiB | 10.6 MiB | 1,509 | 32.0 MiB |

RSS includes the whole benchmark process. The rate divides 2,048 by the
sum of the timed deposit calls, excluding generation and signing. The
WAL figure is file length at one instant. It includes recyclable space
and is no guarantee of a maximum. In all profiles and both builds the
closed file occupied 2,412,544 bytes and accounted for 5,498,690 logical
bytes including the ordinary writes.

| Profile | 64 receipts | 256 receipts | 1,024 receipts | 2,048 receipts |
| --- | ---: | ---: | ---: | ---: |
| room | 136 → 140 µs | 270 → 242 µs | 745 → 561 µs | 1,468 → 984 µs |
| phone | 222 → 230 µs | 365 → 297 µs | 665 → 527 µs | 1,883 → 1,008 µs |
| server | 203 → 202 µs | 339 → 283 µs | 642 → 435 µs | 1,860 → 1,057 µs |

The short initial windows varied widely. At 64 receipts the phone p50
ranged from 181 to 279 µs before and 165 to 391 µs after. Ordinary write
medians after 2,048 deposits moved from 130 to 132 µs in the room profile,
120 to 118 µs on phone settings and 126 to 124 µs on server settings.
The receipt scan changed no ordinary write statements or on-disk schema.

### Dense query tails

For a longer check, we repeated the two dense cases in 20 alternating
blocks per run. Each block had 1,000 queries of each case. At 65,536 rows
this gave 100,000 samples per case, build and profile over five pairs.
The p50 figures below are medians of the five runs. The p99 figures pool
all the samples. One-minute load ranged from 5.68 to 13.20.

| Profile | Common p50 | Mixed p50 | Common p99 | Mixed p99 |
| --- | ---: | ---: | ---: | ---: |
| room | 93.88 → 90.71 µs | 102.00 → 98.33 µs | 451 → 284 µs | 467 → 323 µs |
| phone | 82.96 → 82.21 µs | 88.54 → 87.38 µs | 419 → 373 µs | 458 → 349 µs |
| server | 79.38 → 83.04 µs | 85.04 → 88.33 µs | 330 → 457 µs | 374 → 524 µs |

The server tail worsened in this run. Its common-query p99 ranged from
98 to 671 µs before and 150 to 1,108 µs after. Involuntary context switches
also varied widely on this shared host. In the shorter all-case run,
the room mixed median rose by 5.9% and its pooled p99 rose from 264 to
462 µs. The two runs disagree on the direction of that change.

We repeated the longer test with our builds stopped, again with 100,000
samples per case and build. One-minute load ranged from 8.18 to 11.46.
Server common and mixed medians rose 2.1% and 0.6%. Their pooled p99
moved from 236 to 241 µs and from 273 to 283 µs. The corresponding room
medians fell 2.6% and 2.3%, with pooled p99 moving from 364 to 288 µs
and from 453 to 374 µs. The variation between runs precludes a consistent
tail latency claim on this machine.

### Why these costs change

A short list of two to eight kinds with no IDs, authors or tag conditions
usually gets a bounded probe of the kind index. A time-bounded query for
one item or a window of at most 60 seconds keeps the original time walk.
This avoids the probe for short reads. An unusually dense second or a
single-item search over a long period can still require a long scan.
When one kind looks dense, SQLite walks in time order until it fills
the page. The store remembers one positive estimate for 250 ms, scoped
to the partition and kind, for queries with no time bounds. Sparse
queries seek each kind separately, merge their ordered keys and apply
one global limit before fetching the bodies. Every strategy still
enforces all predicates and expiration.

For an inbox deposit, capacity accounting checks at most 64 expired
entries before choosing a scan. It walks the receipt table in primary
key order when few entries have expired. If a backlog exists, it uses
the expiry index to read only active entries. Each deposit still counts
all active receipts under the same write transaction. The design saves
index lookups and adds no persisted counters to recover after a crash.
