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

A request that fits one batch uses the in-memory ingress queue. For larger
requests the listener stages MessagePack batches in an automatically removed
temporary file. Staging needs writable temporary storage. Each listener reserves space
against its input's ingress queue byte limit before writing each frame.
Concurrent requests share that limit with queued events. Separate inputs
have independent limits even when they use the same temporary volume. After the
entire request validates, one queue event admits all staged batches. The
queue charges the larger of the decoded HTTP body and staged file sizes.
Queue pressure returns HTTP 503. A malformed later series discards earlier
staged batches. An HTTP success acknowledges local queue admission. Output
delivery follows Fluent Bit's normal storage and retry policy.

```yaml
pipeline:
  inputs:
    - name: prometheus_remote_write
      max_decode_allocation_size: 4M
      max_request_decode_allocation_size: 256M
      http_server.max_decoded_body_size: 32M
```
