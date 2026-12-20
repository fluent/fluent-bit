# Tensorust watch input

The `tensorust` input reads a public [Tensorust research watch](https://tools.tensorust.com/research-watches)
and emits one Fluent Bit log record per retained event. Route LinkedIn job
changes and Instagram post updates with ordinary tags and outputs. This
input requires a TLS build and makes no requests unless configured.

```yaml
pipeline:
  inputs:
    - name: tensorust
      tag: jobs.software
      watch_id: us-software-jobs
      scrape_interval: 1h
    - name: tensorust
      tag: posts.nasa
      watch_id: nasa-posts
  outputs:
    - name: stdout
      match: '*'
```

## Configuration

| Key | Meaning |
| --- | --- |
| `watch_id` | Required. Use `us-software-jobs`, `nasa-posts` or an existing public ID starting with `w-` followed by 32 lowercase hexadecimal digits. |
| `scrape_interval` | Time between requests. Defaults to one hour. Minimum five minutes. More frequent reads can return the same observations. |

The collector reads from `https://tools.tensorust.com/watches/{watch_id}`
after startup and then on its timer. Only provide a public watch ID.
Each read reveals the selected watch to Tensorust. The plugin never
publishes a search or sends local events to the endpoint.

## Record handling

The body contains `watch_id`, `product`, `truncated` and `event`.
The event contains the source observation time, stable ID, sequence, item
and observed field changes. Use `event.initial` to distinguish the starting
sample from later observations. Missing listings can fall outside the
sample and do not establish removal.

The first read includes available events from the past 24 hours
(up to 500 retained events). Each instance tracks its own cursor in memory
and submits events oldest first. It advances after a complete successful
append or an empty valid response. On restart the window can replay.
Use `event.id` to deduplicate in a persistent destination.

A stale response leaves the cursor unchanged. A retention gap or sequence
reset logs a warning and sets `truncated` on recovered events. The collector
continues from the available window. It cannot reconstruct missing history.

The public feed is for personal and internal use. Commercial redistribution
requires a separate [application license and audience reporting](https://tools.tensorust.com/commercial).
This input uses the public interface only.
