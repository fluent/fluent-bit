# Network-input connection admission — performance evaluation and root-cause analysis

**Patch comparison, 2026-12-03.** Section 12 compares the unmodified and patched builds of `56897ce0c2` on completed ingestion and listener recovery. Sections 1–11 describe the earlier evaluation at `984519cb4e`. [Initial comparison](#12-same-commit-comparison-after-mitigation) · [Attribution and revised results](#attribution-and-rerun-after-the-forward-buffer-change)

- **Finding evaluated:** `acf_2aa8a3c4…` / `csf_9dc18fff5715a544d078a11e` — *"Network inputs default to
  unbounded connection admission with large per-client allocations"* (rule
  `resource-exhaustion.unbounded-input-connections`, CWE-770), scan `3c3a3748`, commit `54b97f8`.
- **Scope requested:** evaluate the *performance* characteristics and perform root-cause analysis.
  Sections 1–11 used the unmodified binary and an out-of-tree harness. Section 12 records
  the patch comparisons and the [in-tree command verification](#reproducing-the-confirmation-with-the-in-tree-driver).
- **Target revision:** working tree at `984519cb4e67041bdf1517bd5183cc063aa203e8`. Every cited line was
  re-read at this revision; the finding's four code excerpts still match verbatim.
- **Binary under test:** in-tree `build/bin/fluent-bit` — `Fluent Bit v5.2.2`, Git commit
  `984519cb4e…` (identical to HEAD), glibc malloc (`FLB_JEMALLOC:INTERNAL=OFF`).
- **Host:** Linux 7.0.0-44-generic, 16 cores, 62 GiB RAM, `ulimit -n` = 524288,
  `vm.overcommit_memory = 0`. Measurements set `MALLOC_ARENA_MAX=1`; kernel accounting only
  (`/proc/<pid>/{status,stat,maps,fd}`), no instrumentation of the binary.

---

## Verdict

**The finding is technically correct on every assertion, and from a performance standpoint it understates
the worst case while overstating the cost that actually matters.** Four corrections, all measured rather
than inferred:

1. **The 512 KiB HTTP read buffer is real but almost free; the accumulation ceiling is what costs.**
   An idle connection with its 512 KiB read buffer resident-ises only **~35 kB**; the same connection
   trickling a request body accumulates **1 byte of RSS per wire byte** up to `buffer_max_size`. For
   `in_opentelemetry` that ceiling is **64 MiB + 64 KiB**, measured exactly: one unauthenticated
   connection reached **+66,620 kB RSS at 64 MiB sent** and was then closed. The report's headline number
   (512 KiB) is ~1/128 of the real per-connection ceiling on the most-deployed HTTP input. [§3](#3-http-path), [§4](#4-the-dominant-cost-request-accumulation-not-the-read-buffer)
2. **Allocation happens at accept, not "on the first read".** No client byte is required: with
   `http_server.buffer_chunk_size 8M`, a *single* connection that sends nothing grows the heap by
   **7.9 MB**. The trigger is the unconditional first callback in
   `flb_downstream_conn_async_event_loop()`. This makes admission cost strictly unavoidable, and it also
   means the finding's "after the first read" phrasing hides how cheap the attack is. [§3.2](#32-the-buffer-is-allocated-at-accept-not-on-data-arrival)
3. **Lifetime bounds are asymmetric between the two families.** HTTP's `idle_timeout` (10 s) does reap —
   810 descriptors fell back to 42 within 10 s of silence — but it is activity-based, so **one byte every
   5 s holds a connection forever** (verified for 35 s with stable footprint). Stream inputs have *no*
   bound at all (`net.io_timeout` default `0s`): 5,916 descriptors stayed pinned through a 30 s soak. [§5](#5-lifetime-bounds)
4. **No CPU amplification remains in the HTTP ingest path at this revision.** 8,192 fragments of a 4 MiB
   body cost **0.41 s** total (0.05 ms per fragment, flat) — linear. The quadratic reparse documented in
   `security-assessment/http1-fragmented-reparse-risk-evaluation.md` was fixed by
   `2ea175924 http_server: bound incremental HTTP/1 header scanning`; do not carry it forward as part of
   this finding. [§6](#6-what-is-not-a-performance-problem-measured)

**Net performance judgement:** this is a **memory-and-descriptor capacity problem, not a throughput or CPU
problem**. Idle connections are essentially free in CPU (0.05 s at 8k parked connections) and do not reduce
ingest throughput; the exposure is that cost-per-connection is a large fixed constant charged at accept time
with no finite budget, multiplied by an unbounded connection count, with per-connection ceilings as high as
64 MiB on OTLP. The only CPU/latency damage found is secondary: at the descriptor ceiling the process spins
at **0.12–0.16 cores emitting ~143k–196k stderr lines/s** from an unthrottled warning path. [§7](#7-failure-path-amplification-at-the-descriptor-ceiling)

---

## 1. Affected surfaces confirmed in source

| Family | Entry point | Per-connection allocation at accept | Default lifetime bound |
| --- | --- | --- | --- |
| Shared HTTP server | `flb_http_server_client_connection_initialize()` → `session_read()` | `buffer_chunk_size`, **512 KiB** effective default | `http_server.idle_timeout` = 10 s (activity-based) |
| `in_forward` | `fw_conn_add()` | `ctx->buffer_chunk_size` = **1,024,000 B**, before secure-forward auth completes | `net.io_timeout` = **`0s`** → none |
| `in_tcp` / `in_syslog` / `in_mqtt` | plugin `*_conn_add()` | 32 KiB chunk (per prior measurement at this commit) | same, `0s` |

HTTP inputs carrying the `http_server.*` config map (`src/flb_input.c:1494`, flag
`FLB_INPUT_HTTP_SERVER`): **`in_http`, `in_opentelemetry`, `in_elasticsearch`,
`in_prometheus_remote_write`, `in_splunk`**.

Admission branch at the measured revision — [src/http_server/flb_http_server.c:170–172](https://github.com/fluent/fluent-bit/blob/984519cb4e67041bdf1517bd5183cc063aa203e8/src/http_server/flb_http_server.c#L170-L172):

```c
if (server->max_connections == 0) {
    return FLB_TRUE;                     /* configured default is 0 => no server-side bound */
}
```

and the stream side has **no** connection-count control at all on this revision: `net.*` offers only
`share_port`, `backlog` (128), `io_timeout` (`0s`), `accept_timeout` (10 s, establishment/TLS only),
`accept_timeout_log_error`, `keepalive` — verified by running the binary with an unknown property:

```
[error] [config] tcp: unknown configuration property 'net.max_connections'. The following properties are
allowed: net.share_port, net.backlog, net.io_timeout, net.accept_timeout, net.accept_timeout_log_error,
and net.keepalive.
```

---

## 2. Baseline cost of an accepted connection (idle, zero bytes)

`in_http`, default configuration, ramp with `settle 1.5 s`:

| connections | ΔRSS | ΔRSS/conn | ΔVSZ | ΔVSZ/conn | server fds | CPU |
| --- | --- | --- | --- | --- | --- | --- |
| 256 | +8,912 kB | **34.8 kB** | +154,364 kB | 603 kB | 298 | 0.00 s |
| 512 | +17,856 kB | **34.9 kB** | +308,580 kB | 603 kB | 554 | 0.00 s |
| 768 | +26,808 kB | **34.9 kB** | +462,860 kB | 603 kB | 810 | 0.01 s |

`in_forward`, default configuration (re-measured on this binary; matches the earlier sibling study):

| connections held | ΔRSS/conn | ΔVSZ/conn | fds | CPU over ~40 s |
| --- | --- | --- | --- | --- |
| 768 (of 1,024 attempted) | 9.0 kB | 1,007 kB | 768 | 0.01 s |
| 2,419 (of 4,096) | 9.3 kB | 1,047 kB | 2,419 | 0.02 s |
| 5,916 (of 8,192) | **9.4 kB** | **1,058 kB** | 5,916 | 0.05 s |

Readings:

- Perfectly linear in both families; nothing bends at 8k connections.
- The per-connection buffer is **reserved but untouched**: a 1 MB Forward reservation and a 512 KiB HTTP
  reservation cost *different* RSS (9.4 vs 34.9 kB) that tracks session bookkeeping, not buffer size.
  Physical exhaustion therefore needs either many connections or client traffic — the report's "≈1 MB per
  connection" is an address-space figure, not a resident one.
- Descriptors are the first hard wall for stream inputs: at this host's `ulimit -n` (524288) that is ~500k
  connections, but at the very common container default of **1024** it is ~980 — reachable in milliseconds
  by one client.

---

## 3. HTTP path

### 3.1 Effective chunk size is 512 KiB (three sources of truth disagree)

The finding cites a "512 KiB read buffer", and that is what ships, but the constant is defined three times:

| Source | Value |
| --- | --- |
| `include/fluent-bit/http_server/flb_http_server_config.h:23` — `HTTP_SERVER_INITIAL_BUFFER_SIZE` | **10 KiB** |
| `flb_http_server_config_init()` (`flb_http_server_config_map.c:36`) and both `options_init*` paths | 10 KiB |
| config map default `http_server.buffer_chunk_size` (`flb_http_server_config_map.c:75`) | **512K** ← wins at runtime |

Empirical confirmation of which one reaches the session (heap growth per *idle* connection):

| configuration | heap Δ for 8 idle conns | implied per-conn allocation |
| --- | --- | --- |
| default (`buffer_chunk_size` unset) | +4,840 kB | ≈ **605 kB** → the 512 KiB config-map default |
| `http_server.buffer_chunk_size 8M` | +31,680 kB (1 conn: +7,936 kB) | ≈ **7.9 MB** → property is honoured exactly |

This inconsistency is worth fixing on its own merits: a reader of the header constant would size capacity
51× too low, and any future caller that skips the config map silently gets 10 KiB behaviour.

### 3.2 The buffer is allocated at accept, not on data arrival

With `http_server.buffer_chunk_size 8M`, **one** connection that sends nothing:

```
baseline          heap=   816 kB rss= 21704 kB
after 1 idle      heap=  8752 kB rss= 22312 kB     <- +7.9 MB address space, +608 kB resident
after headers     heap=  8752 kB rss= 22516 kB     <- no further chunk allocation
```

Mechanism: `downstream_conn_event_start()` registers the fd and then calls
[flb_downstream.c:76-97](https://github.com/fluent/fluent-bit/blob/984519cb4e67041bdf1517bd5183cc063aa203e8/src/flb_downstream.c#L76-L97) `flb_downstream_conn_async_event_loop()`, which
invokes `connection->event_callback(connection)` **once unconditionally** before waiting for a readiness
edge. For HTTP that is the activity handler → `flb_http_server_session_read()` → the chunk allocation at
[flb_http_server.c:279-294](https://github.com/fluent/fluent-bit/blob/984519cb4e67041bdf1517bd5183cc063aa203e8/src/http_server/flb_http_server.c#L279-L294). Consequence for capacity
planning and for the finding's threat model: **completing a TCP handshake is sufficient to incur the full
per-client allocation**; no request bytes, no TLS, no authentication.

---

## 4. The dominant cost: request accumulation, not the read buffer

`session->incoming_data` (an SDS) accumulates every received byte until the request completes and
`http1_evict_request()` trims it; the only ceiling is `buffer_max_size`. Defaults differ per plugin:

| input | `buffer_max_size` default | measured resident cost on one connection |
| --- | --- | --- |
| `in_http` (and generic HTTP server) | 4 MiB (`HTTP_SERVER_MAXIMUM_BUFFER_SIZE`) | grows ~1:1 to ≈4 MiB, then closed at the limit |
| **`in_opentelemetry`** | **64 MiB + 64 KiB** (`FLB_OTEL_REQUEST_MAX_SIZE`, `opentelemetry.c:111-126`) | **+66,620 kB RSS at exactly 64 MiB sent**, then closed |

Single OTLP connection, 2 MiB steps (RSS delta), no authentication performed:

```
sent   2097152 B  rss d  +2832 kB      sent  14680064 B  rss d +15232 kB
sent   8388608 B  rss d  +9088 kB      sent  25165824 B  rss d +25472 kB
sent  67108864 B  rss d +66620 kB  ->  connection closed by the server (buffer limit)
```

Aggregate, `in_opentelemetry`, 32 connections each trickling 1 MiB rounds:

| per-connection body | ΔRSS total | ΔRSS/conn | CPU |
| --- | --- | --- | --- |
| headers only | +1,336 kB | 41.8 kB | ~0 s |
| 2 MiB | +83,148 kB | 2,598 kB | |
| 4 MiB | +148,800 kB | 4,650 kB | |
| **8 MiB** | **+279,884 kB** | **8,746 kB** | **0.08 s for the whole 256 MB drip** |

Extrapolation: **100 slow OTLP clients at their ceiling ≈ 6.4 GB resident**, driven by ~0 CPU. Memory is
the constraint; the process will be OOM-killed long before descriptors run out on this host.

Two mitigating facts, measured (so reviewers can weigh them):

- **No leak on close.** After closing all 32 connections RSS fell back to +17,612 kB — **~6 % of peak
  retained**. Large SDS blocks go through `mmap`, so pages return to the kernel. This differs sharply from
  the stream path (below).
- **Stream-path retention is a ratchet.** For `in_forward`, closing all clients released descriptors
  immediately but left RSS at **+57,308 kB** against a peak of +55,764 kB — i.e. ~100 % retained. One storm
  permanently raises the pod's footprint until restart (allocator retention, not a leak).

---

## 5. Lifetime bounds

| behaviour | measurement |
| --- | --- |
| HTTP reaps silent connections at `idle_timeout` = 10 s | 810 held fds → **42** within the first 10 s of an otherwise idle soak; CPU during soak 0.01 s |
| The timeout is activity-based, so it is defeatable | 64 connections sent **1 byte every 5 s**: `server_fds` stayed 106 for 35 s with RSS pinned at +2,576 kB (~40 kB/conn), i.e. indefinitely |
| Stream inputs have no bound | `in_forward`: 5,916 fds unchanged across a 30 s soak (`t=5,10,…,30 s` all 5,916) with zero client traffic; `net.io_timeout` default is `0s` |
| No absolute completion deadline exists | the only reaper for HTTP is idle-based; each positive read refreshes the clock (prior study: `src/flb_io.c` reset on any positive read) |

So the report's "disabled or refreshable lifetime" is accurate, and the two halves behave very differently:
HTTP needs *activity* to hold a slot (cheap for an attacker: 1 byte/5 s ≈ 0.16 B/s per connection), stream
inputs need nothing at all.

---

## 6. What is *not* a performance problem (measured)

- **Idle connections do not burn CPU.** `in_forward` with 5,916 parked connections: 0.05 s over ~40 s; the
  only O(N) work is the 250 ms maintenance sweep (~40 ns per connection per tick). The sibling study also
  measured ingest throughput unchanged (≈288k rec/s with 0, 4,096 or 8,192 idle connections), so any fix
  should target **admission and lifetime**, not the hot path.
- **No quadratic reparse in HTTP/1 ingest at this revision.** Dripping a body in many fragments costs flat
  CPU per fragment:

  | body | fragment size | fragments | server CPU | CPU/fragment |
  | --- | --- | --- | --- | --- |
  | 1 MiB | 16 KiB | 64 | 0.00 s | ~0 ms |
  | 1 MiB | 2 KiB | 512 | 0.06 s | 0.117 ms |
  | 4 MiB | 512 B | ~7,800 delivered (server closed at the 4 MiB cap) | **0.41 s** | **~0.053 ms** |

  Header scanning is incremental (`header_scan_offset`, bounded by `http1_max_header_size`) and the body
  path uses content-length bookkeeping rather than rescanning, so accumulated bytes are not re-parsed per
  read. Back-to-back sends without a drip interval coalesce in the kernel buffer and cost ~0 CPU — worth
  remembering when reproducing: **use a gap between fragments or you will measure nothing.**
- **Compressed-body inflation did not add resident memory in this probe** (4 connections × 63.7 KiB gzip →
  +1.6 MB RSS). Auto-inflate amplification is tracked separately with its own measurements in
  [http-auto-inflate-decompression-evaluation.md](http-auto-inflate-decompression-evaluation.md) and
  should not be double-counted here; note only that `in_opentelemetry` sets
  `max_decoded_body_size = request_max_size`, so the inflate budget rides on the same 64 MiB ceiling.

---

## 7. Failure-path amplification at the descriptor ceiling

`in_http` with `RLIMIT_NOFILE=1024` and 2,500–3,000 clients held open (client-side limit untouched; stderr
drained through an in-memory counter, never written to disk):

| phase | CPU | stderr rate | recovery |
| --- | --- | --- | --- |
| at ceiling (`server_fds` pinned at 1024) | **0.12–0.16 cores** | **143k–196k lines/s** (~1.0 M lines in 5 s) | — |
| after releasing clients | 0.00 cores | 0 lines | **20/20 fresh connects served** |

The flood is not the `accept4` path here but an unthrottled warning per failed wake-up injection,
[src/flb_downstream.c:459-461](https://github.com/fluent/fluent-bit/blob/984519cb4e67041bdf1517bd5183cc063aa203e8/src/flb_downstream.c#L459-L461):

```c
ret = mk_event_inject(connection->evl, &connection->event, connection->event.mask, FLB_TRUE);
if (ret == -1) {
    flb_warn("[downstream] could not inject wake-up event for connection #%i", connection->fd);
}
```

Last lines observed while pinned at the ceiling were all of this form (`connection #1018 … #1023`). The
prior sibling study documented the companion defect on stream listeners — `flb_net_accept()` reporting any
non-`EWOULDBLOCK` failure through an unconditional `perror("accept4")` with no `EMFILE` backoff, which spun
a **full core at ~1.07 M lines/s** and produced 7.5 GB of stderr in about a minute when redirected to a
file. Both are log-I/O-bound spin loops reachable from any fd consumer, independent of admission control.

---

## 8. Root-cause analysis (performance framing)

| # | Root cause | Where | Why it is a capacity defect rather than a tuning nit |
| --- | --- | --- | --- |
| **R1** | Admission has no finite default budget | `flb_http_server_connection_slot_reserve()` treats `max_connections == 0` as unlimited (config-map default `0`); stream inputs have no connection property at all | Cost is charged per admission with no ceiling, so total cost = N × constant and N is bounded only by the OS. Two independent knobs (`http_server.max_connections`, none for streams) means there is no single place a deployment can reason about fan-in |
| **R2** | Allocation-at-admit instead of allocation-at-need | `flb_downstream_conn_async_event_loop()` runs the read callback once at accept → 512 KiB chunk; `fw_conn_add()` mallocs 1,024,000 B before secure-forward auth completes | The full per-client cost is paid by a peer that has sent **zero bytes** and, for Forward, not yet authenticated. Buffer size is decoupled from demonstrated client need — there is no small-start/grow-on-demand strategy |
| **R3** | Per-connection accumulation ceiling is plugin-set, high, and uncoordinated | `buffer_max_size` 4 MiB generic; `in_opentelemetry` raises it to 64 MiB + 64 KiB and ties `max_decoded_body_size` to the same value | Measured 1 byte RSS per wire byte. There is **no global budget** across connections, so worst-case footprint = conns × plugin ceiling with no interaction between them; one input's generosity sets the whole process's exposure |
| **R4** | Lifetime bounds are activity-based or absent | `http_server.idle_timeout` 10 s refreshed by any positive read (defeated by 1 byte/5 s); `net.io_timeout` default `0s`; no absolute handshake/request-completion deadline anywhere | A holder's cost is ~0.16 B/s per connection while the server keeps a fixed allocation alive — an arbitrarily favourable cost ratio for the attacker, and permanent pinning on stream inputs |
| **R5** | Failure paths amplify rather than degrade | unthrottled `flb_warn` per failed `mk_event_inject`; `perror("accept4")` with no `EMFILE`/`ENFILE` special case and no listener pause/backoff | Under the exact condition it should be shedding load, the process spends 0.12–1.0 cores writing ~10⁵–10⁶ lines/s: log I/O becomes the bottleneck, disks fill, and useful diagnostics are buried |
| **R6** | Allocator retention on the stream path | glibc malloc (`FLB_JEMALLOC=OFF`); per-connection 1 MB chunks freed to the arena but not returned | Peak becomes permanent footprint (~100 % retained after a storm on `in_forward`, vs ~6 % on the HTTP path where large blocks use `mmap`). Capacity planning must assume worst-case-ever, not steady-state |

**Causal chain, measured end-to-end:** unbounded admission (R1) → fixed large allocation charged at accept
with no client bytes spent (R2) → per-connection accumulation to a plugin ceiling of up to 64 MiB with no
global budget (R3) → slot never reclaimed because the lifetime bound is refreshed by trivial activity or
absent entirely (R4) → memory and descriptors accumulate linearly, and once descriptors run out the shed
path itself burns CPU and floods logs (R5), while freed memory keeps the high-water mark (R6).

---

## 9. Performance-oriented remediation directions (not applied)

Ordered by measured leverage:

1. **Bound accumulation globally before bounding connections.** A process-wide budget over live
   `incoming_data` (and decoded-body) bytes, with deterministic shedding when exceeded, removes the worst
   term (64 MiB × N). Revisit whether an OTLP default of 64 MiB per connection is defensible without such a
   budget.
2. **Finite defaults for admission in both families**, plus one shared knob so HTTP and stream inputs can be
   reasoned about together; document explicitly whether the cap is per worker or per process (the sibling
   study measured per-worker semantics: `workers 4` → 4× held connections).
3. **Grow-on-demand buffers**: start at a few KiB and grow toward the chunk size only as bytes actually
   arrive, so cost tracks demonstrated need instead of connection count; this also collapses R2's zero-byte
   attack cost to near the observed idle floor (~9–35 kB).
4. **Absolute deadlines independent of activity**: handshake deadline plus request-completion deadline, so
   1 byte/5 s cannot hold a slot forever. Prefer progress-based eviction over pure idle timers — but note
   the sibling study's finding that recycling at ~0.7 connections/s is matched by an attacker's reconnect
   rate and can evict legitimate sparse clients above half capacity.
5. **Backoff on resource failure**: on `EMFILE`/`ENFILE`, pause the listener or unregister it briefly, and
   rate-limit the message (both sites in R5). This converts a log-flood/CPU spin into quiet shedding.
6. **Retention policy for stream inputs**: jemalloc/tcmalloc, `MALLOC_ARENA_MAX`, or explicit trimming if a
   storm must not permanently raise the pod footprint; document whichever is chosen.

---

## 10. Historical harness and current reproduction commands

The original measurements in §§1–9 used out-of-tree scripts on `984519cb4e`.
Their idle ramps, partial-body measurements and descriptor-ceiling soak are historical.
For the same-commit confirmation in §12, use the [in-tree benchmark commands](../../benchmarks/network_input/README.md#run-the-comparisons).
The recovery workload injects three listener errors into a child process and measures the return to service.


---

## 11. Verification status and caveats

- **No repository source file was modified.** `git status` shows only this new untracked document plus the
  dirt that pre-existed in the worktree (`in_splunk` edits, other scratch files) — none of it touched here.
- **Binary identity verified before every run**: `fluent-bit --version` → v5.2.2 / commit `984519cb4e`,
  matching HEAD; `FLB_JEMALLOC:INTERNAL=OFF`. The shared `build/` tree is used by other in-flight work, so
  re-check `$FB_BIN` before trusting any future numbers.
- **Not run: `ctest` and the `tests/integration` scenarios (including the Valgrind memory-checker pass).**
  This task changed no code, so there is no touched component to cover; the repository's focused-scenario +
  platform-memory-checker requirement applies to whatever patch lands for this finding. If a patch follows,
  the matching scenarios are `tests/integration/scenarios/in_http`, `.../in_opentelemetry`, `.../in_forward`,
  `.../in_tcp`, `.../in_syslog`, and the memory-safety pass is
  `VALGRIND=1 VALGRIND_STRICT=1 tests/integration/.venv/bin/python -m pytest <scenario> -q` on Linux.
- **Stress harness results are not `ctest` evidence**; they are kernel-accounting measurements against the
  unmodified binary. RSS deltas are process-wide and include allocator effects, so per-connection figures
  are linear-fit values (they agree to ±0.1 kB/conn across three sample points), not exact allocations.
- **Single-host, single-worker.** All runs used `http_server.workers` default 1; multi-worker fan-out,
  TLS listeners, and HTTP/2 multiplexing were not measured. `in_syslog` UDP mode has no connection concept
  and is unaffected by this finding (fixed 32 KiB listener buffer, no per-source accounting).
- **Cross-references:** [stream-input-unbounded-connections-stress-reproduction.md](<stream-input-unbounded-connections-stress-reproduction.md>)
  (sibling finding: forward/tcp/syslog admission, mitigation coverage, recycling dynamics — its numbers were
  independently re-derived here for `in_forward`), and
  [http-auto-inflate-decompression-evaluation.md](<http-auto-inflate-decompression-evaluation.md>)
  (compressed-body inflation, tracked separately; do not double-count against this finding).

---

## 12. Same-commit comparison after mitigation

The [in-tree benchmark toolset](../../benchmarks/network_input/README.md) reproduces the paired completed transfers, synthetic listener recovery and OTLP read profiles below.

On 2026-12-03, both builds ran on Linux 7.0.0-44-generic at v5.2.2 commit `56897ce0c2dbf7f36746be8f748def0b24712710`. The baseline already includes stream admission limits. The historical measurements in §§1–11 used `984519cb4e`.

### Completed transfers

Each cell reads **unmodified → patched**. Rates and server CPU are medians of four fresh-process runs per build. Peak RSS is the largest process high-water mark across the four runs. Peak fd is the largest sampled descriptor count.

| Workload | Records/s | Rate change | Server CPU (s) | Peak RSS (MiB) | Peak fd |
|---|---:|---:|---:|---:|---:|
| Forward, 500k records | 428,157 → 478,100 | +11.7% | 1.160 → 1.030 | 31.03 → 32.99 | 47 → 48 |
| Forward, 500k records + 8 idle | 581,206 → 453,248 | -22.0% | 0.850 → 1.095 | 36.27 → 36.15 | 55 → 56 |
| HTTP, 4,096 POSTs + 8 idle | 11,885 → 10,349 | -12.9% | 0.130 → 0.145 | 26.79 → 26.73 | 55 → 57 |
| HTTP, 32,768 POSTs + 8 idle | 12,300 → 11,171 | -9.2% | 1.005 → 1.125 | 41.86 → 42.57 | 55 → 57 |
| OTLP/HTTP, 32 × 1 MiB logs | 535.9 → 479.5 | -10.5% | 0.060 → 0.065 | 61.53 → 61.65 | 47 → 49 |

With eight idle peers, both the Forward run and the 4,096-POST HTTP run lost throughput in all four pairs. The longer HTTP run lost throughput in three pairs. Forward without idle peers and OTLP changed direction across trials. The largest difference in observed peak RSS across these completed-transfer workloads was 1.96 MiB. These measurements do not isolate which patch change accounts for the throughput differences.

Each percentage below compares executions from the same trial.

| Workload | Trial 1 | Trial 2 | Trial 3 | Trial 4 |
|---|---:|---:|---:|---:|
| Forward, 500k records | +194.3% | -2.5% | +34.8% | -6.0% |
| Forward, 500k records + 8 idle | -2.9% | -20.4% | -23.8% | -18.8% |
| HTTP, 4,096 POSTs + 8 idle | -7.6% | -40.1% | -17.3% | -25.7% |
| HTTP, 32,768 POSTs + 8 idle | -12.5% | -9.7% | -2.2% | +3.3% |
| OTLP/HTTP, 32 × 1 MiB logs | -44.2% | +34.3% | -8.0% | +13.1% |

The OTLP input accepted and flushed all 32 records per run. Each JSON body contained one 1 MiB string (1,048,728 wire-body bytes per request). Median wire-body throughput was 536.0 → 479.6 MiB/s. Median RSS after output flush and client close was 22.99 → 26.13 MiB.

The instrumented processes returned to their pre-workload descriptor counts in every completed-transfer run. Forward started at 46 → 47 descriptors and HTTP at 46 → 48 with the monitoring server enabled. The patch creates a maintenance timer descriptor for each active shared HTTP listener on Linux.

### Recovery after descriptor errors

An accept interposer returned `EMFILE` on three consecutive accepts at the input port. A health request was already pending. After its first HTTP 200, the client opened 20 fresh connections and required HTTP 200 on each. Four trials per build produced the following results.

| Metric | Unmodified | Patched |
|---|---:|---:|
| Median time to first HTTP 200 | 0.63 ms | 2.580 s |
| Range of first HTTP 200 | 0.55–0.68 ms | 2.564–2.591 s |
| Successful fresh connections after recovery | 80/80 | 80/80 |
| Descriptor-error log lines per trial | 3 | 3 |
| Highest RSS through recovery | 22.61 MiB | 22.34 MiB |
| Highest sampled fd / fd after release | 46 / 46 | 48 / 48 |
| Server CPU over recovery and 20 follow-ups | below one 10 ms tick in every run | below one 10 ms tick in every run |

The baseline retried immediately. The patched listener waited for timer ticks before resuming accepts. A fixed count of injected errors measures the latency cost of backoff and whether service resumes. Sustained-pressure CPU and warning rates require a different measurement.

### Method and scope

- Built the unmodified executable from a detached checkout, saved it, applied the eight production-file diffs, and rebuilt in the same directory using identical Ninja/CMake settings, compiler, LLVM 17, and glibc allocator. Both executables reported the full commit above. SHA-256 hashes were `0b84248120ef1988e9a671702c691afd1743f8929aa60e5cc7bb14641f3650f1` (baseline) and `1871e4da5a83bbd86e3af08de28d4ac7ef72a0095f26d99a6ce5f477b3ec5334` (patched). The production diff hashed to `9a6c49b7448663a9fac949061c189b614acb22ec6d15d914ed6b15652e7a79bc`.
- Used one Fluent Bit process at a time, default input settings, a null output, a one-second flush, loopback, and `MALLOC_ARENA_MAX=1`. The monitoring endpoint had to publish its first metrics snapshot before measurement. Execution order alternated by trial (baseline first in 1 and 3).
- Forward used the original 500,000-record count and 64 KiB client send buffer. The replacement driver sent valid MessagePack messages, with an acknowledgement at the end of each 1,000-record batch. HTTP sent one JSON record containing a 1,000-byte string per POST over a reusable connection. OTLP used one completed JSON logs request at a time. The driver checked every acknowledgement or HTTP 201 and verified the full output record count after flushing.
- Throughput runs from the first send through the last acknowledgement or response. CPU is the change in server user plus system time over that interval, sampled from `/proc/PID/stat` at 100 ticks/s. RSS uses `VmHWM` read immediately afterward and includes startup. Descriptors were sampled approximately every 10 ms, so short-lived sockets, especially in the recovery test, can fall between samples.
- This is a bounded, same-commit comparison. The original scratchpad harness was unavailable in the searched locations. The historical high-connection ramps, partial-body and fragmented-send workloads, and actual descriptor-ceiling soak were not repeated. The values above do not establish peak RSS or CPU at exhaustion, or a sustained warning rate.

### Attribution and rerun after the Forward buffer change

The original §12 tables above describe the first mitigation. The rerun below uses the same baseline and adds one production change to Forward. All admission, wire-buffer, and request-time limits are enabled at the same values as in the first patch.

**Forward.** The first patch grew the initial 4 KiB buffer only when parsed data still occupied every byte at the next read. A batch of individually complete MessagePack records fills a read, but the parser consumes the records immediately. The next read therefore asks for 4 KiB again. The change doubles capacity after a full successful read, up to the smaller of the configured chunk size and maximum. Silent clients keep the small initial buffer. A failed optional allocation leaves the old buffer usable.

With eight idle peers and the same 500,000 messages, a receive-call counter recorded 3,539–3,540 successful process-wide reads on the first patch and 540–544 on the revised build, including monitoring traffic. The unmodified build took about 540. In three alternating, instrumented pairs on fixed cores, the revised build gained 2.4%, 7.7%, and 9.7% over the first patch. Median server CPU fell from 0.67 s to 0.64 s. The controlled measurements establish the cost of the growth policy. The size of the original 22% gap also varied with the run.

**HTTP.** The driver and server ran on separate physical cores (CPU 4 and CPU 2) for the controls. The following tests changed one setting at a time on the first patched executable, rotating run order over five blocks. Percentages are the median *within-block* throughput changes against the first patch at its default settings. The diagnostic overrides apply only to those runs.

| Control | 4,096 POSTs | 32,768 POSTs |
|---|---:|---:|
| Original binary | -1.3% (2/5 faster) | -2.9% (2/5 faster) |
| Read chunk configured to 512K | -1.8% (2/5 faster) | +2.2% (4/5 faster) |
| Request deadline disabled | +3.0% (4/5 faster) | +4.3% (4/5 faster) |
| Aggregate receive budget disabled | +3.0% (4/5 faster) | -0.2% (2/5 faster) |

In a separate four-pair fixed-core comparison of the short workload, the original mitigation was slower in all four pairs (median rates 20,997 → 19,252 POSTs/s, −8.3%). The rotating five-block comparison above changed the direction of that result in three blocks. Disabling the request deadline produced the most consistent modest gain across both request counts. Neither read chunk size nor aggregate budgeting explained the historical short and long losses consistently.

The long HTTP test used roughly 65,000 successful socket reads on either build. Reusing the already-recorded network I/O timestamp, with the absolute deadline still enforced, changed median throughput by −0.5% versus the first patch across six interleaved runs. Median CPU was 0.50 s for both. That experimental code was discarded.

Core placement alone had a larger effect on this host than the original long-HTTP gap. On the original mitigation the long test produced about 24k POSTs/s on the 5.09 GHz maximum-frequency pair and 16k/s on a separate 3.51 GHz pair, with the same payload and limits. In three additional unpinned, receive-instrumented pairs the original mitigation was faster than the unmodified build each time. The original trials did not record CPU placement, so its contribution to those particular trials is unknown.

**Same-driver rerun.** Four fresh-process pairs per workload, original execution order, CPU affinity unrestricted, no receive-call instrumentation. Every ingestion run flushed its expected output count. Rates and CPU are medians. RSS and sampled fds are maxima. Each pair below reads **unmodified → revised**.

| Workload | Records/s | Rate change | CPU (s) | Peak RSS (MiB) | Peak fd |
|---|---:|---:|---:|---:|---:|
| Forward, 500k | 767,597 → 761,105 | -0.8% | 0.640 → 0.655 | 36.77 → 36.11 | 47 → 48 |
| Forward, 500k + 8 idle | 764,029 → 773,549 | +1.2% | 0.650 → 0.640 | 36.19 → 35.81 | 55 → 56 |
| HTTP, 4,096 + 8 idle | 17,623 → 18,320 | +4.0% | 0.095 → 0.095 | 26.69 → 26.70 | 55 → 57 |
| HTTP, 32,768 + 8 idle | 21,793 → 21,967 | +0.8% | 0.625 → 0.605 | 44.59 → 44.49 | 55 → 57 |
| OTLP/HTTP, 32 × 1 MiB | 678 → 626 | -7.6% | 0.050 → 0.050 | 61.52 → 61.73 | 47 → 49 |

All completed-transfer runs returned to their starting descriptor count. After three injected descriptor errors per trial, the first HTTP 200 took 0.67 ms on the baseline and 2.592 s on the revised build (medians). Both served 80/80 fresh follow-up requests. Recovery peak RSS was 22.36 → 22.39 MiB and the highest sampled fd count was 46 → 49.

The revised executable SHA-256 is `a1fdf2bdf2872b397bbcc78efe58615867333797c271f97c88e85b298bb4f87e`. The production diff against `56897ce0c2` hashes to `4a03a8e7fae6ee712bc6b4e5a8ada88cae4f974f71d043b0415e27bb6b5987a8`.

**Verification.** The Forward runtime and internal HTTP server CTests passed. Nine focused integration cases passed normally and under strict Linux Valgrind. The new Forward regression delivered 160 ordered records across buffer growth and verified rejection of a record exceeding a 6,000-byte wire limit with a 16,000-byte configured chunk. The selection also covered secure Forward authentication, stream slot recovery, the HTTP request deadline, and aggregate-budget rejection.

### Fixed-core profile of 4,096 HTTP POSTs with eight idle peers

The earlier 8.3% fixed-core loss did not repeat consistently. With ordinary client writes and no per-request timing probes, the revised build was slower in five of eight pairs. The median paired loss was 2.2%. Scheduler delay explains much of the variation between those pairs, including the largest loss.

The driver ran on CPU 4 and Fluent Bit on CPU 2 (separate physical cores, shared host). Each run started a fresh server, opened eight silent peers, then sent 4,096 serial JSON POSTs on one keep-alive connection. Every POST returned 201, the null output counted exactly 4,096 records, and all eight peers were still connected at the end of the timed loop. The revised binary used a 60 s request deadline and a 256 MiB aggregate buffer budget throughout. The clean build of the same commit predates those options. Both binaries are the ones identified above.

| Native client mode, eight pairs each | Baseline POSTs/s | Revised POSTs/s | Median paired rate change (range) | Median server CPU, baseline → revised |
|---|---:|---:|---:|---:|
| Original header and body writes | 19,511 | 19,034 | −2.2% (−11.4% to +4.8%) | 78.1 → 74.5 ms |
| Same writes, timed client stages | 18,145 | 18,907 | +1.0% (−6.9% to +12.9%) | 76.7 → 75.6 ms |
| Header and body sent together, timed stages | 18,801 | 18,503 | −0.4% (−15.1% to +1.3%) | 68.4 → 67.6 ms |

Rates and CPU columns are per-build medians. Paired changes use adjacent baseline and revised runs within each block. The one-write control lowered server CPU for both binaries while large swings in elapsed time persisted.

**Where elapsed time went.** In the slowest original-write pair, the revised run took 28.0 ms longer. Across its server threads, Linux `schedstat` recorded 22.4 ms more runnable queue time and 4.9 ms more execution time. Across the eight pairs, the correlation between paired elapsed-time and queue-time differences was 0.94. Pinned threads still compete for CPU. In the separate timed-client runs, the largest slowdown took 16.7 ms, including 14.5 ms in `getresponse()` (waiting for and parsing the response headers). These clocks overlap and should not be added.

**What the limits cost.** In one server-side Callgrind pair, the timed workload used 530,836,491 → 531,282,430 user-space instructions (+0.084%). The revised read path called the clock 4,104 times. The aggregate budget checked available capacity on ingest, but needed only two atomic reservation attempts across the run. The direct instruction increases in `flb_http_server_session_read` and `flb_http_server_session_ingest` were about 213,000 and 78,000 respectively. Callgrind changes client/server pacing and read fragmentation, so these counts describe the instrumented run. Native timings above measure throughput.

**Timing inside the server.** A separate native probe timestamped the first successful read of each POST and the call that sent its 201 response. It matched all 4,096 requests in every run. Ten blocks alternated clean/revised/revised and revised/revised/clean. Comparing the adjacent unlike binaries, median accumulated read-to-send time was 49.8 → 48.3 ms per workload. From the *last* request read to the response send it was 37.8 → 37.1 ms. Both builds usually received the header and body in separate reads. In the pair with the largest wall-clock loss (+7.8 ms), the revised build spent 0.9 ms less inside the read-to-send interval and 8.7 ms more outside it. That remainder includes client execution, socket delivery and scheduling on either side of the measured interval.

Consecutive runs of the **same revised executable** in those ten blocks differed by −8.7% to +15.1% in throughput (second run relative to first). That control reproduced a loss as large as the earlier 8.3% fixed-core result with identical code and limits. The profiles localize the observed swings to serial round-trip timing, particularly CPU scheduling in the uninstrumented pairs. They show modest additional work in the protected read path without a repeatable server-processing slowdown. The earlier runs did not record scheduler or per-request timings, so their exact breakdown cannot be recovered.

All 80 historical runs passed their response, output-count and idle-peer checks. The in-tree driver's `--cases http8 --pairs 8 --client-cpu 4 --server-cpu 2` reruns the ordinary fixed-core throughput comparison. The split/joined client writes, scheduler queue attribution and same-binary controls above used separate diagnostic instrumentation.

### Fixed-core profile of 32 × 1 MiB OTLP/HTTP POSTs

The change from a `512K` default HTTP read chunk (512,000 bytes) to 10 KiB (10,240 bytes) makes a large OTLP request take many more receive and parse calls. On a persistent connection the revised build also releases the accumulated request buffer after each completed request if its capacity exceeds the chunk size. The next request must grow and charge that buffer again. Both effects are visible before OTLP dispatch.

The driver ran on CPU 4 and Fluent Bit on CPU 2, using the same clean and revised executables as the short HTTP profile. The driver sent 32 serial `POST /v1/logs` requests on one HTTP/1.1 connection with zero idle peers. Each JSON body was 1,048,728 bytes and contained one log record with a 1 MiB string value. The timer covered the first connection through the last response body. Every revised run explicitly configured a 60 s request deadline and a 268,435,456-byte aggregate receive budget. The clean build predates those settings.

**Server instruction profile.** Callgrind counters were zeroed before the transfer and dumped after the last response. Each cell shows clean → revised for one pair.

| Across all 32 POSTs | Shipped defaults | Both configured to `512K` |
|---|---:|---:|
| HTTP/1 parser calls | 103 → 3,324 | 111 → 112 |
| Calls to grow an SDS buffer (process-wide) | 258 → 3,578 | 258 → 366 |
| Atomic reservation attempts directly from HTTP ingest | 0 → 3,324 | 0 → 112 |
| Completed-request buffer releases via the new helper | 0 → 32 | 0 → 32 |
| Server user-space instructions | 206.73M → 280.96M (+35.9%) | 207.13M → 208.41M (+0.6%) |

When the body is incomplete, the HTTP/1 handler resets parser pointers because the receive buffer can move. Subsequent reads parse the bounded headers again. At shipped defaults, the parser itself accounted for 18.5M extra instructions. Process-wide copy and zero-fill routines accounted for another 23.9M and 13.8M respectively. Those totals include multiple call sites. At matched `512K`, both builds needed only a few reads per body, even though the revised build still released all 32 oversized buffers. Callgrind describes work performed under instrumentation. The throughput comparison below uses native processes.

**Native paired measurements.** Eight fresh-process pairs per setting, alternating binary order and rotating settings between blocks. Rates and server CPU are per-build medians. The change column is the median of the eight within-pair rate changes.

| Read chunk | Records/s, clean → revised | Paired change (range) | Server CPU per 32 POSTs, clean → revised |
|---|---:|---:|---:|
| Shipped defaults | 694.7 → 660.3 | −5.95% (−8.9% to +1.8%) | 40.37 → 42.93 ms |
| Both `10K` (10,000 bytes) | 687.9 → 679.3 | −0.91% (−4.5% to +8.5%) | 42.72 → 42.72 ms |
| Both `512K` | 707.7 → 730.8 | +2.57% (−13.8% to +9.8%) | 39.79 → 39.85 ms |
| Both `2M` | 701.9 → 692.7 | −0.65% (−20.0% to +6.1%) | 40.29 → 40.41 ms |

The smaller default accounts for a repeatable server CPU cost on large completed bodies. Matching the chunk size in either direction reduced the median CPU gap from 2.56 ms to at most 0.12 ms. In particular, the `512K` control retained the deadline, aggregate accounting and post-request release on the revised binary. The ranges show why the historical 7.6% should be read as a workload observation rather than a fixed penalty.

**Where the extra time went.** A separate native socket probe matched all 32 POSTs and responses in each of four pairs per setting. At shipped defaults, median successful request reads rose from 484.5 to 3,348 per workload. Accumulated wall time from the first to the last successful read of each request rose from 4.82 to 7.45 ms (+2.63 ms). The interval from the last read to the 201 response send was 36.22 → 35.20 ms. With both builds at `512K`, the same probe counted 483.5 → 479.5 reads and measured 4.59 → 4.62 ms from first to last read. This localizes the excess to receiving and accumulating the HTTP body. The OTLP processing that follows the last read showed no corresponding slowdown. Native and Callgrind read counts differ because instrumentation changes how much data is waiting at each read.

All 84 runs returned HTTP 201 for every POST and delivered exactly 32 records to the null output. To repeat the chunk-size comparison on that revision, use the [OTLP confirmation command](../../benchmarks/network_input/README.md#run-the-comparisons) with the preceding protected executable as `CANDIDATE`. The shipped-default comparison uses `--chunks default`; the matched-size controls use `512K`, `2M` and `10K`. The driver's `--probe` and `--callgrind` options select the socket and instruction profiles in separate runs.

### OTLP/HTTP after adaptive read growth

The OTLP input now increases the next HTTP/1 read size after the headers are complete and the buffered request exceeds the ordinary 10 KiB read chunk. The next read can be as large as the data already received, up to 128 KiB. Each listener worker allocates one reusable scratch buffer on demand. A silent connection uses the existing 256-byte stack probe and allocates no heap read buffer. A connection that fills the probe can retain the ordinary per-session chunk. After a large transfer, the worker can retain 128 KiB until destruction regardless of how many peers are idle.

An explicit `http_server.buffer_chunk_size` or its compatibility alias selects the existing fixed-size behavior. HTTP/2 uses its existing reader. Every adaptive read goes through the existing deadline check, shared receive-capacity reservation and completed-request buffer release. In the measured build the aggregate budget covered accumulated HTTP/1 request capacity. A subsequent review change also charges persistent per-session read buffers. The bounded worker scratch is separate. If the scratch is busy or its allocation fails, the connection uses its ordinary buffer.

**Fixed-core comparison.** The clean executable was the same unmodified build of `56897ce0c2`. The adaptive executable's SHA-256 was `0ca1666f0363d67fb1cd6c253af05cc00f6b54727dd9866c020862c303601d8b`. CPU 4 drove 32 serial 1 MiB log records over one HTTP/1.1 connection to Fluent Bit on CPU 2. The adaptive binary used the 60 s deadline and 256 MiB aggregate budget. The table uses eight alternating pairs per setting, per-build medians for rates and CPU, and within-pair differences for the percentage column.

| Read chunk | Records/s, clean → adaptive build | Median paired change (range) | Server CPU per batch, clean → adaptive build |
|---|---:|---:|---:|
| Shipped defaults | 699.2 → 727.3 | +5.13% (−5.9% to +13.5%) | 40.26 → 39.28 ms |
| Both `10K` | 668.7 → 675.4 | −0.59% (−8.1% to +17.2%) | 42.51 → 43.52 ms |
| Both `512K` | 724.8 → 688.6 | −4.85% (−22.5% to +10.3%) | 39.49 → 40.18 ms |
| Both `2M` | 672.2 → 707.0 | +4.11% (−14.4% to +19.2%) | 40.47 → 40.21 ms |

At defaults the adaptive build was faster in five of eight pairs. The explicit-size controls bypass adaptive reads and show substantial variation over these short transfers.

A direct comparison against the previous protected executable held both limits constant. Across eight additional alternating pairs, adaptive reads increased throughput in six and raised the median paired rate by 3.03% (range −4.7% to +15.7%). Rates were 662.8 → 691.3 records/s and server CPU fell from 42.50 to 40.92 ms. All 91 benchmark and profile runs in this follow-up returned 201 for every POST and delivered exactly 32 records.

**Read counts and idle allocation.** In four socket-instrumented pairs, median successful reads per batch were 491.5 on clean and 531.5 on adaptive, versus 3,348 in the earlier protected default run. First-to-last-read time was 4.50 → 5.68 ms, compared with 7.45 ms before adaptation. The probe itself gave a −9.67% median paired wall-rate change, so the positive native timing should not be taken as a guaranteed speedup. One Callgrind pair counted 105 → 398 parser calls and 206.75M → 232.46M instructions. The prior protected profile counted 3,324 parser calls and 280.96M instructions. The maximum native default-run RSS was 61.54 → 62.04 MiB.

A separate two-phase Callgrind run accepted eight silent peers and verified the eight added descriptors. Neither the session read-buffer allocator nor the worker scratch allocator ran during that phase. With those peers still connected, a ninth connection completed all 32 POSTs: the ordinary read-buffer allocation and worker scratch allocation each ran once.

**Verification.** The HTTP server CTest passed. Five focused integration cases passed normally and under strict Linux Valgrind. They covered interleaved large bodies with byte-for-byte output checks, large protobuf logs, batched logs with multiple workers, the shared HTTP request deadline, and aggregate budget rejection. All five Valgrind logs reported zero errors and zero definitely lost bytes.

```sh
cmake --build build -j8 --target fluent-bit-bin flb-it-http_server
ctest --test-dir build -R '^flb-it-http_server$' --output-on-failure
run_focused_tests() {
  tests/integration/.venv/bin/python -c 'import sys; sys.modules["google._upb._message"] = None; import pytest; sys.exit(pytest.main())' -q \
    tests/integration/scenarios/in_opentelemetry/tests/test_in_opentelemetry_001.py \
    tests/integration/scenarios/in_http/tests/test_http1_header_limits.py \
    -k 'interleaved_large_http_bodies or large_protobuf_logs or batched_protobuf_logs_with_workers or http1_request_deadline or http1_buffer_budget'
}
run_focused_tests
VALGRIND=1 VALGRIND_STRICT=1 run_focused_tests
```

### Reproducing the confirmation with the in-tree driver

Run from the candidate checkout using the [setup and executable selection](../../benchmarks/network_input/README.md#setup) and the [benchmark commands](../../benchmarks/network_input/README.md#run-the-comparisons). Each invocation writes its own manifest, raw JSONL, summary and per-run server configurations. The following runs used the clean, earlier protected and adaptive executables identified above. Native timings, socket probes and instruction counts were collected in separate processes.

All six benchmark invocations in the README completed, for 154 fresh-process runs. The saved manifests matched the documented arguments, binary hashes and CPU placement. Each summary below was checked against its individual trial rows. Throughput is the per-build median in records/s; the percentage is the median within-pair change.

| Native comparison | Pairs | Baseline → candidate, records/s | Paired change |
|---|---:|---:|---:|
| OTLP fixed cores, default | 8 | 680.1 → 663.0 | -0.59% |
| OTLP fixed cores, 512K | 8 | 702.2 → 684.0 | +0.28% |
| OTLP fixed cores, 2M | 8 | 685.5 → 663.8 | -1.55% |
| OTLP fixed cores, 10K | 8 | 636.9 → 644.8 | +2.93% |
| OTLP fixed cores, earlier protected → adaptive | 8 | 643.4 → 693.8 | +6.75% |
| HTTP fixed cores, 4,096 POSTs + 8 idle | 8 | 18,467.9 → 19,158.6 | +2.81% |
| Unrestricted CPUs, `forward` | 4 | 592,034.6 → 597,539.1 | +0.98% |
| Unrestricted CPUs, `forward8` | 4 | 594,242.8 → 580,599.9 | -1.88% |
| Unrestricted CPUs, `http8` | 4 | 16,523.2 → 16,743.0 | -1.35% |
| Unrestricted CPUs, `http-long8` | 4 | 17,186.7 → 16,527.7 | -0.87% |
| Unrestricted CPUs, `otlp` | 4 | 655.3 → 578.7 | -14.49% |

In the four recovery pairs, each process received three synthetic descriptor errors and served 20/20 fresh follow-ups (80/80 per build). Median time to the first HTTP 200 was 0.75 ms on clean and 2.573 s on adaptive.

Across four separate socket-probe pairs, median successful reads per 32 OTLP records were 410 → 526.5. The two-phase Callgrind command produced both idle and transfer profiles on each binary, and `callgrind_annotate` read the candidate transfer dump. All ingestion runs, including the instrumented runs, passed their response and output-count checks.
