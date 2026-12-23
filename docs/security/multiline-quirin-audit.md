# Multiline sender custody and Quirin audit

23 December 2026 · Fluent Bit `e7117a6d3` → `07204b414` · fix `04a546a13`

When two threaded inputs used the same tag and partial ID, a timeout could
register only the most recent input with the emitter. Both records could
arrive while backpressure reached just one sender. The regression test
observed this before shutdown, when a pause has a specific cause.

## Who owns the state

| State | Owner and lifetime |
| --- | --- |
| Legacy filter context | The [engine drains threaded inputs](../../src/flb_input_chunk.c#L3667) before [legacy dispatch](../../src/flb_filter.c#L122). A shared context alone does not establish overlapping calls. |
| Processor context | The [processor unit lock](../../src/flb_processor.c#L2355) serializes dispatch for that unit. A scheduler callback runs outside that dispatch. |
| Buffered sender | Each parser stream or partial packer owns a copy of the input name. [emit_record](../../plugins/filter_multiline/ml.c#L254) tries inline ingestion first, then resolves the original input from the registry. A missing sender produces a warning and failure. The filter no longer retains the last caller's pointer. |
| Partial timer | [Initialization](../../plugins/filter_multiline/ml.c#L546) registers one periodic callback. [The callback](../../plugins/filter_multiline/ml.c#L759) skips a busy processor unit and participates in the shutdown gate so the final drain waits for active work. |

## Parallel race audit

The same Quirin executable analyzed tracked `plugins/` snapshots under three
versions of the Fluent Bit worker contract. The original contract flagged
nine accesses involving `i_ins` and two involving `timer_created`. All eleven
disappeared with the code change under that same contract.

| Contract revision | Concurrent callback assumptions | Before | After | Exit before / after |
| --- | --- | ---: | ---: | --- |
| `e4e4a77ec` | Includes processors and legacy filters | 130 | 119 | 1 / 1 |
| `f258add9d` | Accounts for processor unit serialization | 27 | 16 | 1 / 1 |
| `e25db466b` | Also accounts for legacy filter handoff | 0 | 0 | 0 / 0 |

The first row retained 103 TDA, 7 AWS and 9 ECS diagnostics. The second
retained the AWS and ECS diagnostics. These are model results. The current
provider excludes both callback classes from concurrent descriptor entries,
so its `Safe` result on both snapshots cannot demonstrate the fix. Workers
count modeled entries. The earlier evaluation reported 45 workers with 130
diagnostics. Replaying its source revision `a62da1f5b` with the original
contract reproduced 130 diagnostics with 50 entries.

### Captured output

**Fluent Bit `e7117a6d3`** · contract order as above, followed by the default run

```text
[parallel-races] complete in 191 ms: verdict=Unsafe workers=50 checked_functions=460 diagnostics=130
[parallel-races] complete in 194 ms: verdict=Unsafe workers=45 checked_functions=435 diagnostics=27
[parallel-races] complete in 189 ms: verdict=Safe workers=22 checked_functions=195 diagnostics=0
[parallel-races] complete in 215 ms: verdict=Safe workers=22 checked_functions=195 diagnostics=0
parallel-races: verdict=Safe workers=22 checked_functions=195 diagnostics=0
  Unsafe:       0
    Critical:   0
    High:       0
    Medium:     0
    Low:        0
  Unknown:      0
```

**Fluent Bit `07204b414`** · contract order as above, followed by the default run

```text
[parallel-races] complete in 204 ms: verdict=Unsafe workers=50 checked_functions=460 diagnostics=119
[parallel-races] complete in 198 ms: verdict=Unsafe workers=45 checked_functions=435 diagnostics=16
[parallel-races] complete in 198 ms: verdict=Safe workers=22 checked_functions=195 diagnostics=0
[parallel-races] complete in 179 ms: verdict=Safe workers=22 checked_functions=195 diagnostics=0
parallel-races: verdict=Safe workers=22 checked_functions=195 diagnostics=0
  Unsafe:       0
    Critical:   0
    High:       0
    Medium:     0
    Low:        0
  Unknown:      0
```

<details>
<summary>All 11 multiline diagnostics before the fix, original contract</summary>

```text
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1013): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1014)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1013): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1019)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1014): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1014)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1014): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1016)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1014): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1018)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1014): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1019)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1016): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1019)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1018): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1019)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1019): unsynchronized concurrent access to `i_ins` (conflicts with cb_ml_filter:1019)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::ml_filter_partial (plugins/filter_multiline/ml.c:821): unsynchronized concurrent access to `timer_created` (conflicts with ml_filter_partial:834)
  Unsafe [Unclassified] plugins/filter_multiline/ml.c::ml_filter_partial (plugins/filter_multiline/ml.c:834): unsynchronized concurrent access to `timer_created` (conflicts with ml_filter_partial:834)
```

</details>

## Resource custody audit

Quirin `current` evaluated **34 functions at `07204b414`** under the Fluent
Bit source profile. Both translation units remain **Unknown**. The run
completed with exit 0 and returned 7 Safe, 27 Unknown, 0 Pending and
0 Unsafe functions. Six Safe results depend on declared assumptions.
This is a post-change measurement only. The 27 Unknown functions here
are independent of the 27 race diagnostics under the intermediate contract.

The entry and exit helpers for the shutdown gate received Safe verdicts.
Quirin could not identify the context behind the opaque `data` argument
in `partial_timer_cb` or `cb_emitter_pause`. It lacked a contract for
`ingest_inline` in `emit_record` and could not track the packer's list
membership across functions. The runtime test establishes sender behavior
in this scenario. Resource ownership across the entire path remains unproven.

```text
[current-audit] sync pre-pass: 0 test root(s) and 3 spawned entry(ies) hit a path budget; every release they reach is unresolved
current revision: 2 source file(s), 2 configuration(s): 0 Safe / 0 Pending / 0 provisional Unsafe / 2 Unknown / 0 data-only / 0 gateway failures
[current-audit] starting final step: 34 audited function(s) across 2 unit(s) [Safe=7 Pending=0 Unknown=27 Unsafe=0]
  unit fluent_bit/plugins/filter_multiline/ml.c: verdict=Unknown [Safe=5 Pending=0 Unknown=15 Unsafe=0]
  unit fluent_bit/plugins/filter_multiline/ml_concat.c: verdict=Unknown [Safe=2 Pending=0 Unknown=12 Unsafe=0]
contract dependencies: 7 Safe row(s): 1 on no declaration, 0 only on validated declarations, 0 on a partly validated declaration, 6 on a declared assumption, 0 consulting a held or withdrawn declaration, 0 only on a null premise (0 carrying one); 77 declaration(s) consulted (5 validated, 1 partly validated)
```

<details>
<summary>Quirin resource log for all 34 functions</summary>

```text
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml.c::active_callback_enter
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml.c::active_callback_leave
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::cb_emitter_pause (plugins/filter_multiline/ml.c:78: unknown_alias: unresolved resource identity `data` | struct ml_ctx *ctx = data;)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::cb_ml_exit (plugins/filter_multiline/ml.c:1165: unknown_alias: unresolved resource identity `data` | struct ml_ctx *ctx = data;)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::cb_ml_filter (plugins/filter_multiline/ml.c:1008: unknown_alias: unresolved resource identity `filter_context` | ctx = (struct ml_ctx *) filter_context;)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::cb_ml_init (plugins/filter_multiline/ml.c:370: unknown_alias: unresolved resource identity `ins` | ctx->ins = ins;)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::emit_record (plugins/filter_multiline/ml.c:260: unsupported: call to uncontracted function `ingest_inline` in branch condition)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::emitter_create (plugins/filter_multiline/ml.c:114: unsupported: unmodeled call, aggregate or indirect access in branch condition)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::flush_callback (plugins/filter_multiline/ml.c:325: unknown_alias: unresolved resource identity `data` | struct ml_ctx *ctx = data;)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::flush_pending_partial_messages (plugins/filter_multiline/ml.c:317: unsupported: call to uncontracted function `flush_split_message_packer` | flush_split_message_packer(ctx, packer);)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::flush_split_message_packer (plugins/filter_multiline/ml.c:285: unsupported: unlink by `mk_list_del` of `packer`, which this function has not published | mk_list_del(&packer->_head);)
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml.c::get_by_id
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::get_or_create_stream (plugins/filter_multiline/ml.c:655: unknown_alias: unresolved resource identity `ctx`)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::ingest_inline (plugins/filter_multiline/ml.c:239: unsupported: call to uncontracted function `flb_input_log_append_skip_processor_stages` | result = flb_input_log_append_skip_processor_stages()
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::ml_filter_partial (plugins/filter_multiline/ml.c:810: unknown_alias: unresolved resource identity `filter_context` | struct ml_ctx *ctx = filter_context;)
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml.c::ml_stream_destroy
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::multiline_load_parsers (plugins/filter_multiline/ml.c:198: unsupported: braced initializer, expression, or declaration is not modeled)
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml.c::partial_pending_has_room
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::partial_timer_cb (plugins/filter_multiline/ml.c:761: unknown_alias: unresolved resource identity `data` | struct ml_ctx *ctx = data;)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml.c::partial_truncated_metric (plugins/filter_multiline/ml.c:731: unsupported: braced initializer, expression, or declaration is not modeled | cmt_counter_inc(ctx->cmt_truncated, ts, 1, (char *[]) {name});)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_append_complete_record (plugins/filter_multiline/ml_concat.c:474: unsupported: call to uncontracted function `flb_log_event_encoder_set_metadata_from_msgpack_object` | ret = flb_log_event_encoder_set_metadata_from_msgpack_object()
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_create_packer (plugins/filter_multiline/ml_concat.c:212: unsupported: indirect memory access is outside the resource projection | packer->input_name = tmp;)
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml_concat.c::ml_current_timestamp
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_get_key (plugins/filter_multiline/ml_concat.c:50: unsupported: indirect memory access is outside the resource projection | key = (kv+i)->key;)
[current-audit]   Safe fluent_bit/plugins/filter_multiline/ml_concat.c::ml_get_packer
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_get_partial_id (plugins/filter_multiline/ml_concat.c:126: unsupported: call to uncontracted function `ml_get_key`)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_is_partial (plugins/filter_multiline/ml_concat.c:109: unsupported: call to uncontracted function `ml_key_is_true`)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_is_partial_last (plugins/filter_multiline/ml_concat.c:114: unsupported: call to uncontracted function `ml_key_is_true`)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_key_is_true (plugins/filter_multiline/ml_concat.c:81: unsupported: call to uncontracted function `ml_get_key` | kv = ml_get_key(map, key);)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_split_message_packer_complete (plugins/filter_multiline/ml_concat.c:436: unsupported: indirect memory access is outside the resource projection)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_split_message_packer_destroy (plugins/filter_multiline/ml_concat.c:529: unsupported: call to uncontracted function `flb_log_event_encoder_destroy` | flb_log_event_encoder_destroy(&packer->log_encoder);)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_split_message_packer_exceeds (plugins/filter_multiline/ml_concat.c:400: unsupported: call to uncontracted function `ml_get_key` | kv = ml_get_key(map, multiline_key_content);)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_split_message_packer_truncated (plugins/filter_multiline/ml_concat.c:428: unsupported: call to uncontracted function `flb_log_event_encoder_append_metadata_values_unsafe`)
[current-audit]   Unknown fluent_bit/plugins/filter_multiline/ml_concat.c::ml_split_message_packer_write (plugins/filter_multiline/ml_concat.c:350: unsupported: call to uncontracted function `ml_get_key` | kv = ml_get_key(map, multiline_key_content);)
```

</details>

Captured JSON report SHA-256
`301545145904d745709bc32d671835c101de987eddf1e67c0ab385549f9578fd`.
The digest identifies the original report, which includes local build paths.

## Runtime evidence

The [two-input test](../../tests/integration/scenarios/filter_multiline/tests/test_filter_multiline_001.py#L245)
checks pause signals before stopping Fluent Bit, then requires both records
exactly once. Shutdown itself pauses all inputs, so later lines are excluded.

Before the fix

```text
[2026/12/23 17:05:49.223] [ warn] [input] emitter_for_multiline.0 paused (mem buf overlimit - event of size 65B exceeded limit 1 to 65B)
[2026/12/23 17:05:49.223] [debug] [input:dummy:dummy.1] thread pause instance
E       TimeoutError: Timed out waiting for log text '[input:dummy:dummy.0] thread pause instance'
```

After the fix

```text
[2026/12/23 17:06:50.223] [ warn] [input] emitter_for_multiline.0 paused (mem buf overlimit - event of size 65B exceeded limit 1 to 65B)
[2026/12/23 17:06:50.223] [debug] [input:dummy:dummy.0] thread pause instance
[2026/12/23 17:06:50.224] [debug] [input:dummy:dummy.1] thread pause instance
```

The AWS, ECS, ring-buffer and multiline CTest targets all passed. The
multiline integration suite passed 7/7 normally (22.23 s) and 7/7 with
strict Valgrind (31.91 s). All seven Valgrind logs reported zero errors.
Memcheck checks memory use. ThreadSanitizer was not run.

```sh
tests/integration/.venv/bin/python -m pytest tests/integration/scenarios/filter_multiline -q
VALGRIND=1 VALGRIND_STRICT=1 tests/integration/.venv/bin/python -m pytest tests/integration/scenarios/filter_multiline -q
```

## Reproduce the audits

Use a clean Fluent Bit checkout at `07204b414` with the historical revisions
available. Set `Q` to the absolute path of a Quirin checkout at
`e25db466b117b3dbde705f483966bc59d2d1ef4f`. The release executable used
here had SHA-256
`4044c6868f3aaa756a43f54e39ad424a81b3ccc9f16c6fa357e6b4f245deaa17`.
Only the worker contract changes between replays. The executable and
built-in libc and Windows providers stay fixed.

The first attempt included an unsupported provider selector named
`plugin` and exited 1 before analysis. The commands below use the three
registered providers. Inspect the verdict alongside the exit code to
distinguish a completed audit with findings from a rejected invocation.

```bash
set -eo pipefail
: "${Q:?Set Q to the absolute path of the Quirin checkout}"
audit="$Q/target/release/quirin-audit"
work=$(mktemp -d)
echo "$work"
contract=providers/quirin-parallel-provider-fluent-bit/contracts/fluent_bit/worker_parallel.qv
for model in e4e4a77ec f258add9d e25db466b; do
    mkdir "$work/$model"
    git -C "$Q" show "$model:$contract" > "$work/$model/worker_parallel.qv"
done

run_parallel() {
    local log=$1 rc=0
    shift
    "$audit" parallel-races --source-dir plugins --verbose "$@" > "$log" 2>&1 || rc=$?
    echo "$PWD/$log exit=$rc"
    grep '^parallel-races: verdict=' "$log"
}

for rev in e7117a6d3 07204b414; do
    mkdir "$work/$rev"
    git archive "$rev" plugins | tar -xf - -C "$work/$rev"
    (
        cd "$work/$rev"
        for model in e4e4a77ec f258add9d e25db466b; do
            run_parallel "$model.log" --parallel-provider libc --parallel-provider windows \
                --parallel-provider "$work/$model"
        done
        run_parallel default.log
    )
done
```

The resource audit requires a Clang database. The existing GCC database
was rejected as `Unknown` (exit 1). The first Clang run exited 0 but returned
`Unknown` for both units and audited zero functions because the compiler
command omitted an explicit dialect. The final build spells out Clang 21's
GNU C17 default. Use the same shell variables as above.

```bash
cmake -S . -B "$work/clang" -DCMAKE_C_COMPILER=/usr/lib/llvm-21/bin/clang \
    -DCMAKE_CXX_COMPILER=/usr/lib/llvm-21/bin/clang++ -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_C_FLAGS=-std=gnu17
cmake --build "$work/clang" --target flb-plugin-filter_multiline -j8
cat > "$work/selection.json" <<'JSON'
{"schema_version":1,"name":"multiline","groups":[{"library":"fluent_bit","files":["plugins/filter_multiline/ml.c","plugins/filter_multiline/ml_concat.c"]}]}
JSON
"$audit" current --checkout "$PWD" --profile-directory "$Q/contract/profiles/fluent-bit" \
    --compile-database "$work/clang/compile_commands.json" --selection "$work/selection.json" \
    --report "$work/gnu17.json" --jobs 12 --verbose
```
