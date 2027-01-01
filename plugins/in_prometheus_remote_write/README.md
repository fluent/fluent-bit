# Prometheus remote write request limits

The input decodes complete time series into batches. Each batch uses at most
`max_decode_allocation_size` (default `64M`) for charged protobuf allocations,
the request metadata index and reservations for the metrics model. When the
next series does not fit, decoding continues in a fresh batch. One series and
the shared metadata must fit together. Metadata may follow its series on the
wire.

`max_request_decode_allocation_size` bounds cumulative decode work across
batches, including allocations spent retrying a series. Its default is the
larger of `256M` and the batch budget. Both options take positive byte sizes
with optional decimal suffixes. An indivisible series, metadata index or
request exceeding its budget receives HTTP 413.

The HTTP server inflates compressed requests before decoding. Use
`http_server.max_decoded_body_size` to cap the decoded HTTP body for both compressed and raw requests.
Process RSS also includes the body, encoder buffers, allocator overhead,
concurrent listeners and Fluent Bit's input and output chunks.

## Staging and acknowledgment

The default single listener decodes and appends on the input event loop.
A request that fits one batch goes directly to the input append function.
Larger requests are staged as MessagePack batches in an automatically removed
temporary file. This requires writable temporary storage. A malformed later
series discards earlier staged batches before any append.

With a single listener, HTTP success follows the last successful local append.
For a threaded input, local append hands data to the engine's ring buffer.
A read, allocation or append failure during replay returns HTTP 500.
Earlier batches may already have been appended, so retrying the full request
can duplicate those batches. Large requests can delay other work on the input
loop while decoding and replay run.

With multiple HTTP workers, decoding runs off the input loop. HTTP success
acknowledges admission of the entire request to the input queue. A single
batch stays in memory as a decoded context. Its queue charge is the decoded
HTTP body size, which can be smaller than the memory used by the context.
For split requests the queue charges the larger of the body and staged file
sizes. If deferred replay cannot allocate a frame buffer, the engine retries
up to three times with a one-to-two-second delay. If retries run out, scheduling
fails, or a read or append fails, the engine discards the remaining batches.
Output delivery follows Fluent Bit's normal storage and retry policy.

## Admission limits

Only a metrics input processor requires the listener to verify that each
staged batch can be decoded before admission. The CMetrics MessagePack reader
accepts at most 65,535 entries per array. A larger array can cause HTTP 413
even when the request fits the byte budgets. Logs, traces and profiles
processors do not trigger this check. Downstream readers can still have their
own limits.

Both listener modes limit the decoded body and staged file to the smaller
positive value of `http_server.ingress_queue_byte_limit` (default `256M`) and
`mem_buf_limit`. Each listener reserves space before writing each frame.
Concurrent requests share that limit with queued events. Separate inputs
have independent limits even when they use the same temporary volume.
Queue pressure returns HTTP 503. If one request exceeds the limit on an
empty queue, reduce the sender's batch size or increase the limiting setting.

During graceful shutdown the listener stops accepting requests and the engine
drains admitted batches within the service grace period. The queue and temporary
files do not survive a forced stop or restart. Set `grace` long enough for
replay and output delivery.

```yaml
pipeline:
  inputs:
    - name: prometheus_remote_write
      max_decode_allocation_size: 4M
      max_request_decode_allocation_size: 256M
      http_server.max_decoded_body_size: 32M
```
