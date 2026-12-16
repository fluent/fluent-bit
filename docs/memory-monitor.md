# Process memory monitor

On Linux, Fluent Bit can slow ingestion as its anonymous resident memory
approaches a service-wide budget. The monitor is opt-in. Without a limit,
Fluent Bit reports memory usage on each metrics scrape and runs no periodic
memory check.

```yaml
service:
  memory.limit: 80%
  memory.spike_reserve: 20%
  memory.check_interval: 0.5
```

| Property | Behavior |
| --- | --- |
| `memory.limit` | A positive byte count, a decimal size such as `512M`, or a percentage up to 100% of the smaller of physical RAM and the lowest visible cgroup memory limit. |
| `memory.spike_reserve` | Headroom as a positive size or a percentage of `memory.limit`. Defaults to 20% and cannot exceed half the budget. |
| `memory.check_interval` | Positive sampling interval in seconds. Defaults to 0.5. Values below 0.05 are rounded up to 0.05. |

Size suffixes use decimal units. For example, `512M` and `512MB` both mean
512,000,000 bytes. A reserve must resolve to at least one byte.

Use `fluent-bit --dry-run -c fluent-bit.yaml` to check the settings before
deployment. Invalid memory settings reject a reload and leave the running
pipeline in place. Removing `memory.limit` on reload disables the monitor.

Fluent Bit resolves percentage budgets at startup and on reload. It reads the
limits of the current cgroup and its visible ancestors in v1 and v2 hierarchies.
If no finite cgroup limit is visible, the percentage applies to physical RAM.
Check the startup log for the selected base. Use an explicit byte limit when
the process cannot see the container's memory ceiling.

## Pressure and recovery

The first pressure check runs before input collectors start. Each later check
can move directly to a more severe state. With the default reserve, the
thresholds are as follows.

| State | Entry | Immediate recovery below | Action |
| --- | ---: | ---: | --- |
| 0 · Normal | — | — | Accept input as usual. |
| 1 · Reclaim | 70% | 65% | Ask the allocator to release unused pages when supported. |
| 2 · Throttle | 80% | 75% | Pause local producers. Network servers and `fluentbit_metrics` continue. |
| 3 · Refuse | 95% | 90% | Gate all external inputs, including network servers and `fluentbit_metrics`. |

For a budget `L` and reserve `R`, the three entry thresholds are
`L - R - R/2`, `L - R`, and `L - R/4`. The recovery margin is `R/4`.
A single sample can clear multiple stages. If usage settles inside the
recovery margin for throttle or refuse, five seconds of successful samples
below that stage's entry threshold also release that stage. A failed sample
retains the previous decision and restarts the five-second wait.

Reclaim uses jemalloc purge or glibc `malloc_trim()` when available. When
reclaim succeeds, the monitor samples again before pausing inputs. Reclaim
attempts are spaced 5 to 60 seconds apart, with longer waits when little
memory is released.

## Delivery and sizing

Threaded input ring buffers, worker queues, internal relays and filesystem
backlog processing can drain accepted data while the monitor gates new input.
A synchronous read already in progress can finish its batch. Per-input buffer
limits, storage pressure, rate limits and emitter pauses still apply.

Delivery depends on the input and sender. Tail can generally resume reading if
its files remain available. Network servers may reject new data or disconnect
clients. Datagram senders can lose records. Use buffering and sender retries
where delivery matters.

The budget is a soft limit. Fluent Bit estimates anonymous resident memory
from the resident and shared page counts in `/proc/self/statm`. File-backed
pages such as mapped filesystem chunks and shared memory are excluded.
Bursts between samples, active requests, retries and other cgroup charges
can still exhaust memory. Leave room for these costs. Measure the idle
pipeline first and keep its working set below the throttle threshold.
If usage stays above a pause threshold after the pipeline drains, raise the
budget or reduce the working set.

On Linux a configured budget requires a readable `/proc/self/statm`. Other
platforms cannot resolve percentage budgets and warn that byte limits will
not be enforced.

## Metrics

The built-in HTTP server exposes the following metrics at
`/api/v2/metrics/prometheus`.

| Metric | Meaning |
| --- | --- |
| `fluentbit_memory_usage_bytes` | Last process memory reading. |
| `fluentbit_memory_limit_bytes` | Resolved memory budget, or zero when unset. |
| `fluentbit_memory_pressure` | Usage divided by the budget, or zero when unset. Can exceed 1. |
| `fluentbit_memory_state` | Current stage, from 0 through 3. |
| `fluentbit_memory_paused_inputs` | Inputs gated by the monitor. A threaded input can acknowledge the pause later. |
| `fluentbit_memory_reclaims_total` | Allocator reclaim attempts. |
| `fluentbit_memory_sample_errors_total` | Failed periodic process memory readings. |
| `fluentbit_memory_cgroup_limit_bytes` | Lowest visible finite cgroup limit when a budget is configured. |
| `fluentbit_memory_cgroup_usage_bytes` | Total charge of that group, when readable. |

The cgroup gauges help track shared headroom. Pressure decisions use the
process reading. During refusal, use the HTTP endpoint to observe recovery
while the `fluentbit_metrics` input is paused.
