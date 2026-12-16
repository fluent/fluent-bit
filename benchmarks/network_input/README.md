# Paired network input benchmarks

Reproduce the completed-transfer and listener-recovery comparisons in
[§12 of the admission report](../../docs/security/network-input-admission-performance-evaluation-2026-12-03.md#12-same-commit-comparison-after-mitigation).
The driver starts both executables locally, one fresh process per sample, and
checks each response or Forward acknowledgement and the exact null-output record
count. An A/B pair uses the same payload and configuration on both builds,
except for the two HTTP protection settings described below.

## Setup

Use Linux with Python 3.8+, procfs, and two Fluent Bit executables built with
matching compiler, CMake settings, plugins and allocator. The report used
`56897ce0c2` for the clean source and glibc malloc for both builds. The
candidate must support `http_server.request_timeout` and
`http_server.buffer_budget`. Forward also requires Python's `msgpack` package
(available in the integration suite's virtualenv). Fixed-core runs use
`taskset`. The optional socket probe and recovery case need a C compiler and
glibc's dynamically linked socket functions. Instruction profiles need
`valgrind` and `callgrind_control`.

To build a fresh pair, start in the candidate checkout and use the same CMake
arguments for both source trees. For example, on a host with Ninja and LLVM 17
installed at the path below:

```sh
git worktree add --detach ../flb-input-base 56897ce0c2
for tree in ../flb-input-base .; do
  cmake -S "$tree" -B "$tree/build-input-bench" -G Ninja \
    -DLLVM_DIR=/usr/lib/llvm-17/cmake -DFLB_JEMALLOC=OFF \
    -DFLB_TESTS_RUNTIME=On -DFLB_TESTS_INTERNAL=On
  cmake --build "$tree/build-input-bench" --target fluent-bit-bin -j8
done
```

Run from the candidate checkout root. Set these to the executables being compared:

```sh
export BASELINE=$PWD/../flb-input-base/build-input-bench/bin/fluent-bit
export CANDIDATE=$PWD/build-input-bench/bin/fluent-bit
export PYTHON=$PWD/tests/integration/.venv/bin/python
```

## Run the comparisons

**OTLP confirmation.** The original driver used client CPU 4 and server CPU 2.
Choose two allowed CPUs on different physical cores on your host
(`taskset -pc $$` and `lscpu -e=CPU,CORE,SOCKET`). Use a new output directory
for every invocation.

```sh
"$PYTHON" benchmarks/network_input/run.py --baseline "$BASELINE" --candidate "$CANDIDATE" \
  --cases otlp --pairs 8 --client-cpu 4 --server-cpu 2 \
  --chunks default 512K 2M 10K --output /tmp/flb-otlp-pairs
```

`default` omits the read-chunk setting and exercises adaptive reads on the final
candidate. Each explicit size exercises its fixed-size control. The driver
rotates the control order each round and reverses binary order in alternate
pairs. On HTTP inputs it explicitly sets the candidate deadline to 60 s and the
aggregate buffer budget to 268,435,456 bytes. To measure the adaptive change directly, set `PROTECTED` to the earlier
executable with the deadline and budget enabled and fixed-size OTLP reads.
The original executable's SHA-256 is recorded in §12. For a fresh control,
build `49f85afe3` using the setup above; this revision contains the protections
and precedes the OTLP adaptive-read opt-in. Set `PROTECTED` to its
`bin/fluent-bit`. Keep `BASELINE` pointing at the clean binary for the other commands.

```sh
"$PYTHON" benchmarks/network_input/run.py --baseline "$PROTECTED" --candidate "$CANDIDATE" \
  --protected-baseline --cases otlp --pairs 8 --client-cpu 4 --server-cpu 2 \
  --output /tmp/flb-protected-pairs
```

**Forward, HTTP and recovery.** This command reproduces the unrestricted CPU
placement of the four-pair comparison:

```sh
"$PYTHON" benchmarks/network_input/run.py --baseline "$BASELINE" --candidate "$CANDIDATE" \
  --cases forward forward8 http8 http-long8 otlp recovery --pairs 4 \
  --output /tmp/flb-input-pairs
```

| Case | Work per sample |
|---|---|
| `forward`, `forward8` | 500,000 MessagePack records, acknowledgement every 1,000, zero or eight idle peers |
| `http8`, `http-long8` | 4,096 or 32,768 serial JSON POSTs on one keep-alive connection with eight idle peers |
| `otlp` | 32 serial HTTP/1.1 POSTs to `/v1/logs`, one 1 MiB string per log record, 1,048,728 JSON body bytes per POST |
| `recovery` | Three synthetic `EMFILE` returns on the child input listener, then one successful health request and 20 fresh successful connections |

The recovery case measures backoff and service resumption under a fixed number
of injected errors. The host descriptor limit and the monitoring listener are
unaffected.

**Fixed-core short HTTP comparison.** This selects the 4,096-POST workload
with eight idle peers, using the ordinary client writes.

```sh
"$PYTHON" benchmarks/network_input/run.py --baseline "$BASELINE" --candidate "$CANDIDATE" \
  --cases http8 --pairs 8 --client-cpu 4 --server-cpu 2 --output /tmp/flb-http8-pairs
```

**Profile the default OTLP case.** Run these separately from the native throughput
comparison. The socket probe measures successful reads per batch, accumulated
first-to-last-read time, and last-read-to-response-send time. It checks that all
32 requests matched. Callgrind profiles the server only. With eight silent
peers the driver dumps the idle interval to `profile.1`, zeroes counters,
then dumps the transfer to `profile.2` in each run's directory. Without idle
peers, `profile.1` contains the transfer.

```sh
"$PYTHON" benchmarks/network_input/run.py --baseline "$BASELINE" --candidate "$CANDIDATE" \
  --probe --pairs 4 --client-cpu 4 --server-cpu 2 --output /tmp/flb-otlp-reads
"$PYTHON" benchmarks/network_input/run.py --baseline "$BASELINE" --candidate "$CANDIDATE" \
  --callgrind --otlp-idle --pairs 1 --client-cpu 4 --server-cpu 2 --output /tmp/flb-otlp-ir
callgrind_annotate --inclusive=no /tmp/flb-otlp-ir/otlp-default-1-candidate/profile.2
```

## Interpret the output

- `manifest.json` identifies both executables by SHA-256, version, path, host
  platform, available CPUs and arguments. Each trial retains the exact server
  configuration and log. The server uses loopback, a one-second flush and
  `MALLOC_ARENA_MAX=1`.
- `runs.jsonl` records one row after each verified run. Timing starts before
  connecting the active client and ends after the last response or ack.
  Validation of the flushed record count occurs outside the timed interval.
  Server CPU is summed thread execution time from Linux `schedstat`; peak RSS
  is the process high-water mark in KiB. Descriptor counts include a peak
  sampled every 10 ms and a final sample 200 ms after clients close. Very
  short-lived descriptors can fall between samples.
- `summary.json` reports per-build median rates and CPU, maximum RSS and fd
  counts, and the median and range of within-pair percentage changes. Rates
  are records/s for ingestion. For recovery, compare `median_first_ok_seconds`
  and the raw follow-up success count. A failed verification exits nonzero;
  completed rows and logs remain available.

Use multiple pairs for performance conclusions. Socket instrumentation and
Callgrind alter delivery timing and read fragmentation. Compare their counts
within the same profiling mode; use native runs for throughput.
