# Changelog

This file records the notable changes in each CFL release.

## Unreleased

- Map views, from the review of the Fluent Bit upgrade to this version:
  `cfl_view_kvlist_load()` with a `NULL` list now detaches the view, so a
  later commit cannot apply pending edits to the list it was loaded over;
  and a variant that a commit moves into the list gets its own copy of the
  string and bytes payloads it references, which could point at a key the
  same commit renames or a pair it removes.
- Fixed defects found by an audit of the interfaces other than map views:
  - The nesting limit of arrays and kvlists now also applies to a value that
    was built before it is attached, so a graph cannot get deeper than the
    limit and destroying or printing one cannot exhaust the stack. Attaching
    such a value fails like any other rejected insert. `struct cfl_array` and
    `struct cfl_kvlist` have a new `nesting` member.
  - `cfl_variant_create_from_array()` and `cfl_variant_create_from_kvlist()`
    return `NULL` for a container that lives in an arena, which closed the
    one path that attached arena data to a heap graph. `cfl_object_set()`
    wraps a container with a variant of the container's allocator.
  - Arena strings grow by doubling. Appending to one no longer leaves a full
    copy behind on every call.
  - `cfl_list_cat()` with an empty source list no longer corrupts it.
  - Arenas append new chunks at the end of their chunk list, so a request
    that needs a new chunk does not walk every full chunk first.
  - `cfl_utils_split()` no longer returns an empty entry for separators at
    the end of the input, and the entry that holds the rest of the line does
    not start with a separator.
  - `cfl_kvlist_rename_s()` renames the first pair whose key is exactly the
    one given, the pair a case-sensitive fetch returns; it compares bytes,
    while the default fetch ignores case. An empty bytes value prints as
    `""`, and a variant without
    its container prints as `null`. The `cfl_container_*_contains_*()` walks
    count one level per container.
  - The runtime error report prints the right text when built with
    `_GNU_SOURCE`.
  - Documented: `cfl_sds_printf()` arguments must not point into the string,
    what `cfl_arena_bytes_used()` counts, the pair `cfl_kvpair_take_value()`
    leaves behind, and that `cfl_kv` stores an empty value as `NULL`.
- Added map views (`cfl_view.h`, documented in `VIEW.md`): a
  performance optimization for high-load data transformation. A view is a
  string-keyed map interface over data that stays where it already is, such
  as the bytes it arrived in or a native `cfl_kvlist`, so pairs are edited
  without building an object for each one. Views support lookup,
  typed append and replace, rename, remove, optional copying of keys and
  values, owned CFL objects, materialization into a kvlist or arena, and
  committing edits back to a kvlist.
- Hardened map views before their first release: loaders no longer leave a
  stale `cache` reference in a reused entry, appending the value of an entry
  and replacing a string object with its own bytes are safe, a failed
  `cfl_view_kvlist_load()` leaves an empty view instead of a partial one, an
  empty key may be `NULL`, copy storage above 64 KiB is given back on release,
  and materialized arrays keep their `resizable` setting. Backends now declare
  `struct_size`, and `cfl_view_load_span()` and `cfl_view_modified_clear()`
  were added.
- Map views are a stable interface. A second review before the release fixed
  the following: the `value` of an entry that holds a CFL object is now a
  readable value (the object itself is `source.variant`), where it used to
  be read as a scalar it was not; a commit no longer frees an object it
  copied while other pairs still borrow its bytes, and gives it back to its
  entry when the commit fails; entries created by an edit or a commit have
  an empty `cache`; copied fixed arrays keep their free slots; a view
  rejects the list it is loaded over as a value; callbacks are only read
  from a backend whose `struct_size` covers them; `cfl_view_destroy()`
  accepts `NULL`.
- Added public request-lifetime arena allocation, duplication helpers,
  allocator callbacks, and optional bounded geometric chunk growth.
- Reduced arena memory for CFL object graphs: objects use their natural
  alignment instead of the raw allocation alignment, and owned SDS strings use
  finer size classes. Decoded log records use 27 to 31 percent less arena
  memory. Owned SDS blocks are no longer zeroed before initialization.
- Added a bump-allocation fast path for the current arena chunk.
- Fixed the alignment of external arena allocations, which returned storage
  at a misaligned offset for large owned SDS strings.
- Added the `cfl-benchmark-arena-records` benchmark for decoded record
  batches.

## 1.0.0 - 2026-07-11

The first stable CFL release establishes the variant, container, utility, and
optional arena interfaces used by Fluent Bit and its companion telemetry
libraries.

### Highlights

- Added optional arena allocation for strings, variants, arrays, and key/value
  lists, including reset, cache control, ownership validation, benchmarks, and
  lifecycle documentation.
- Added case-sensitive and case-insensitive key/value lookup variants.
- Strengthened container ownership and cycle validation for mutable variant
  graphs.
- Improved allocation failure handling and made dynamic-string formatting
  preserve the original value when growth fails.
- Improved portability across GNU C99 and GNU C17, ARM64, Windows, macOS, and
  supported Linux environments.
- Expanded sanitizer, Valgrind, installed-consumer, and downstream validation
  for Fluent Bit, cmetrics, ctraces, and cprofiles.
- Installed the bundled xxHash archive with its headers so installed consumers
  can use CFL's public hash interface.

### Behavior changes

- `cfl_array_remove_by_reference()` now returns `-1` when the supplied variant
  is not present in the array.
