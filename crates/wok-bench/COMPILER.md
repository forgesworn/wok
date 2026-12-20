# Native release builds and profile-guided optimisation

Rust already compiles these programs to native machine code. Profile-guided
optimisation (PGO) lets LLVM use branch and call frequencies from a training
run when it optimises a second build.

**Keep the portable release build.** The profiled build acknowledged more
writes per second in the median run. The same comparison reversed in some
pairs and the average cost of queries rose. The extra build cost and the
variation across runs warrant another test on a dedicated machine with
actual daemon traffic before changing the release process.

## Results on one Apple M1

Each cell gives the median and range of five runs. The last column compares
the two medians. We discarded a warm-up per build and alternated which
build went first in each pair. One-minute load ranged from 11.2 to 15.2.

| Measure | Portable | PGO | Change |
| --- | ---: | ---: | ---: |
| Public writes acknowledged/s | 21,311 (11,023–22,925) | 24,573 (18,537–27,782) | +15.3% |
| Sheltered writes acknowledged/s | 22,150 (12,495–25,225) | 25,041 (16,329–26,693) | +13.1% |
| Public acknowledgement p99 | 4.90 ms (2.96–10.80) | 3.81 ms (2.54–5.25) | −22.4% |
| Sheltered acknowledgement p99 | 3.79 ms (2.96–10.07) | 3.00 ms (2.77–5.93) | −20.9% |
| Mean query time | 102 µs (86–143) | 113 µs (83–168) | +10.6% |
| Engine CPU time | 2.07 s (1.93–2.14) | 1.99 s (1.86–2.04) | −4.2% |
| Query CPU time | 1.21 s (1.17–1.44) | 1.22 s (1.11–1.32) | +0.4% |

The ranges overlap. In paired comparisons PGO increased sheltered write
throughput three times out of five. The changes ranged from −26% to +100%.
The mean query time weights 11 shapes equally in each of two partitions.
There were 5,632 timed calls per run. The paired changes in their mean
ranged from −19% to +32%.
Each acknowledgement p99 covers 512 writes per door per run. CPU times
cover the whole scenario, including corpus generation and checking.

## Build cost and coverage

| Build | Executable bytes | Build time | Build CPU time |
| --- | ---: | ---: | ---: |
| Portable | 6,933,600 | 154 s | 97 s |
| Instrumented for training | 9,695,728 | 174 s | 102 s |
| Rebuilt using the profile | 6,916,992 | 150 s | 92 s |

With third-party dependencies already built, the two PGO builds together
used about twice the compiler CPU time of the ordinary build. Training took
another 2.1 seconds. The optimised benchmark saved 16,608 bytes (0.24%).
Each build was timed once on a shared machine. These sizes are for
`wok-bench`. Measure daemon artefacts separately.

In the initial release run, parsing and signature checks averaged 74 µs
per public write and 62 µs per sheltered write. Queue and commit times
averaged 4.10 and 1.95 ms respectively. These are overlapping stages
with multiple writes in flight. Time waiting for a commit includes work
on subsequent events and scheduling delays. This profile gives no reason
to replace signature verification or add handwritten assembly or SIMD.

## Method

The source was `cee7530`, before the query and inbox changes. One Apple M1
running macOS arm64 built `wok-bench` alone with Rust 1.94.1 and LLVM
21.1.8. Both variants used optimisation level 3, fat LTO, one code generation
unit and stripping. Neither used `target-cpu=native` or `wokd`'s small
secp256k1 tables. The SQLite and signature libraries kept the same build
options and verification was enabled.

An initial experiment passed profile flags only to the final benchmark
crate with `cargo rustc`. The profile covered callers and some generic
code but missed most of the store. Across five pairs this reduced binary
size by 1% and showed 4.5% lower public and 3.2% lower sheltered write
throughput. The ranges overlapped. The main comparison above instrumented
all three Wok crates. The merged profile showed activity in 22 symbols
for `SqliteEventStore`, including reads and batch writes. The workloads
used no sockets and did not exercise `wok-ws`.

Each run used fresh stores, 16 authors, 160-byte content, 16 filter variants,
the server profile and `--settle-ms 0`. The two scenarios were `query`
and `engine`. The latter used four connections, a window of 16, two workers,
64 subscribers and 32 publications. Each scenario checks its results.
The seed determines event IDs and partitions. Signed bytes vary with fresh
signing randomness.

| Run | Seed | Events | Queries per shape | Engine writes per door |
| --- | ---: | ---: | ---: | ---: |
| Initial portable profile | 9 | 2,048 | 100 | 256 |
| Training | 11 | 2,048 | 100 | 256 |
| Evaluation | 27 | 4,096 | 256 | 512 |

The training corpus digest was `8119167cad6ba234`. Every measured pair
reported `6450286af6ecdb03` on both builds for both scenarios.

## Repeating the comparison

Use a disposable copy of the same source, an absolute path to a private
working directory and an empty profile directory. The experiment used
a separate binary target name for the same `src/main.rs` to keep the results
apart from other builds. Use the same target name in every phase. Build
only `wok-bench`.

1. Use one `RUSTC_WORKSPACE_WRAPPER` for every build. For `wok_store`,
   `wok_ws` and the benchmark, forward the invocation unchanged in the
   portable phase, then append `-Cprofile-generate=<raw-dir>` in the training
   phase and `-Cprofile-use=<merged-file>` in the final phase. Forward all
   other calls unchanged.
2. Force those three workspace crates to recompile each time. For example,
   touch both library roots and the benchmark's main file in the disposable
   copy. Use `cargo rustc --release --locked -p wok-bench --bin wok-bench -- -Copt-level=3`
   and save each executable separately. Check all three crates are rebuilt.
3. Run the training scenarios before the final build. Use
   `llvm-profdata merge -o <merged-file> <raw-dir>` with the LLVM version
   reported by `rustc -Vv`. Check `llvm-profdata show --all-functions --counts`
   on the merged file to confirm the relevant operations were exercised.
4. Run the evaluation scenarios with each binary. Keep one seed and sizes
   across all comparisons. Check the corpus digest and record host load.
