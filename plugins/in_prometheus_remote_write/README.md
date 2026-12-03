# Prometheus remote write request limits

The input accepts a positive `max_decode_allocation_size` in bytes or with
a decimal size suffix. The default is `64M` (64,000,000 bytes).

CMetrics charges the request for protobuf unpacking and reserves space for
the metric families, labels, samples and histogram buckets it will create.
Two requests of equal wire size can consume different budgets. In particular,
each sample in a series needs its own label values. A batch that previously
fit a protobuf-only budget can now receive HTTP 413. Send smaller batches or
increase the budget to accommodate a representative large batch.

For compressed requests the HTTP listener first limits the inflated body to
the smaller of `http_server.max_decoded_body_size` and
`max_decode_allocation_size`. The body and the decoded model can coexist.
Allow additional memory for the body, allocator overhead, concurrent listeners
and queued metrics when sizing the process.

Even with one listener, decompression and decoding run on a listener thread.
Successful requests hand metrics to the deferred ingress queue. Queue pressure
can produce HTTP 503. Its byte limit accounts for source payload bytes.

```yaml
pipeline:
  inputs:
    - name: prometheus_remote_write
      max_decode_allocation_size: 64M
      http_server.max_decoded_body_size: 8M
```
