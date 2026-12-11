# Repository Guidelines

## Skills
- Task-specific guidance lives in `skills/`. Before changing code, read
  `skills/fluent-bit/SKILL.md` and follow its reading order for the task:
  plugin authoring, testing, verification with the real binary, patch and
  review workflow, and pipeline architecture.
- This file states the repository rules. When a skill and this file disagree,
  this file wins; fix the skill.

## Preferred Commands
- Configure: `cmake -S . -B build -DFLB_TESTS_RUNTIME=On -DFLB_TESTS_INTERNAL=On`
- Configure on Windows:
  `cmake -S . -B build -DFLB_TESTS_RUNTIME=On -DFLB_TESTS_INTERNAL=On`
- Build: `cmake --build build -j8`
- Test: `ctest --test-dir build --output-on-failure`
- Prefer targeted tests with `ctest --test-dir build -R <name> --output-on-failure`
  when the affected area is known, because the full enabled suite can be slow.
- Windows supports building and running runtime tests. Prefer focused
  `flb-rt-*` targets or CTest matches because the full runtime suite can be
  slow. The GitHub Actions unit-test workflow enables runtime execution only
  for x64 to control CI running time. Do not apply that CI-only restriction to
  local agents or AI cloud builds.
- Run a focused integration test with
  `ctest --test-dir build -R flb-it-opentelemetry --output-on-failure`
- Run the in-tree Python integration suite with:
  `cd tests/integration && ./setup-venv.sh && ./run_tests.py`
- List available Python integration scenarios with:
  `cd tests/integration && ./run_tests.py --list`
- Run locally with `./build/bin/fluent-bit -c conf/fluent-bit.conf`

## Project Structure & Module Organization
Fluent Bit is a C/C++ monorepo built with CMake.

- `src/`: core engine/runtime (`flb_*` components, schedulers, routing, I/O).
- `include/fluent-bit/`: public/internal headers used by core and plugins.
- `plugins/`: input/filter/processor/output plugins (`in_*`, `filter_*`, `processor_*`, `out_*`).
- `lib/`: bundled libraries (e.g., `cprofiles`, `ctraces`, `cmetrics`, `chunkio`).
- `tests/`: integration/runtime tests and fixtures.
- `tests/integration/`: in-tree Python integration test suite for end-to-end
  plugin and protocol validation; introduced from the original
  `github.com/fluent/fluent-bit-test-suite` project.
- `conf/`: sample configurations for local validation.

Keep changes scoped: plugin logic in its plugin directory, shared behavior in `src/` or `lib/`.

## FTS API Definitions
- Whenever touching FTS, including `plugins/processor_fts/`, `packs/fts/`,
  `tools/fts/`, or FTS tests, agents must check `docs/fts/fluentbit.d.lua` against the affected
  implementation. Update declarations and `docs/fts/README.md` when exported
  functions, constants, methods, record fields, callback contracts, argument or
  return types, nil-safety, error behavior, or signal/pack availability change.
- Verify exports in the C bindings and embedded Lua helpers; do not infer API
  availability solely from the declarations. Keep private `_` helpers excluded.
- Regenerate the API manifest and verify the exporter from the checkout root:
  `python3 tools/fts/export_api_schema.py`
  `python3 tools/fts/export_api_schema.py --check`
  `python3 -m unittest discover -s tools/fts/tests -v`
  Keep generated `build/fts_api.json` out of commits.
- Run `tests/integration/scenarios/processor_fts/tests/test_fts_api_definitions.py`
  against a binary built from the matching source, normally and with the platform
  memory checker as required below. Add focused contract coverage when necessary.
  Report any verification blocker and whether definitions needed an update.

## Bundled Library Changes
- Treat `lib/` as bundled third-party or separately maintained code unless the
  specific path is clearly Fluent Bit-owned.
- Before editing bundled library code, ask for explicit user confirmation. If
  the agent environment supports confirmation popups, use one; otherwise ask in
  chat before writing files.
- Prefer changes that can be sent upstream as a focused patch. Keep bundled
  library patches isolated from Fluent Bit glue code, and document the upstream
  project/path in the close-out.
- Do not mix bundled library edits with unrelated Fluent Bit core, plugin,
  documentation, or test changes in the same commit unless the user explicitly
  asks for that structure.

## Build, Test, and Development Commands
- `cmake -S . -B build -DFLB_TESTS_RUNTIME=On -DFLB_TESTS_INTERNAL=On`:
  configure runtime and internal tests, including on Windows.
- `cmake --build build -j8`: compile Fluent Bit and tests.
- `ctest --test-dir build --output-on-failure`: run enabled tests.
- `ctest --test-dir build -R flb-it-opentelemetry --output-on-failure`: run a focused integration test.
- `cd tests/integration && ./setup-venv.sh`: create the local virtualenv for
  the Python integration suite.
- `cd tests/integration && ./run_tests.py --list`: list available Python
  integration scenarios.
- `cd tests/integration && ./run_tests.py`: run the full Python integration
  suite against `build/bin/fluent-bit`.
- `cd tests/integration && FLUENT_BIT_BINARY=/path/to/fluent-bit ./run_tests.py`:
  run the Python integration suite against a specific binary.
- `./build/bin/fluent-bit -c conf/fluent-bit.conf`: run locally with a config.

## Coding Style & Naming Conventions
- Follow Apache-style C conventions used by Fluent Bit.
- Follow the [C indentation rules](CONTRIBUTING.md#indentation). Use four
  spaces per block level and align wrapped arguments and parameters with the
  first argument or parameter.
- Target 100 chars per line, with a 120-character maximum.
- Always use braces for `if/else/while/do` blocks.
- Put function opening braces on the next line:
  `int fn(void)\n{ ... }`
- Keep short boolean conditions on one line when they fit within 100 chars.
- Wrap conditions only when needed, and break at logical operators (`&&`, `||`);
  do not force one operand per line when readability does not improve.
- Keep short function calls on one line when they fit; avoid splitting each
  argument into separate lines unless line length or clarity requires it.
- Declare variables at the start of functions, not mid-block.
- Leave a blank line between the variable declaration block and the first statement.
- Call `flb_errno()` right after a failed allocation or a failed call that sets `errno`,
  before the error return. Socket errors on Windows do not use `errno`: follow the handling
  already present in the file being changed.
- Prefer descriptive `snake_case` for functions/variables and `flb_*`/`cprof_*` prefixes.
- Use `/* ... */` comments (single or multiline), with wrapped long comments.

## Testing Guidelines
- Add or update tests for behavior changes, especially protocol parsing and encoder/decoder paths.
- Prefer targeted tests close to the changed module (`tests/internal`, plugin runtime tests).
- Prefer focused `ctest -R ...` runs or specific test binaries when the touched area is known.
- Windows supports `tests/runtime`, `flb-rt-*` targets, and runtime CTest
  matches. Configure with `-DFLB_TESTS_RUNTIME=On` and run applicable focused
  runtime coverage. In `.github/workflows/call-windows-unit-tests.yaml`, keep
  runtime execution disabled for x86 and ARM64 unless the workflow scope
  explicitly changes; that exclusion controls GitHub Actions running time only.
  It does not apply to local agents or AI cloud builds.
- Use `tests/integration` when validating end-to-end plugin behavior, network
  protocols, downstream request generation, or local fake-server interactions
  that are awkward to cover in `ctest` binaries alone.
- The Python integration suite is not part of the default CMake `ctest` targets;
  run it explicitly from `tests/integration`.
- Do not skip focused integration coverage for a touched component when that
  component has a corresponding `tests/integration` scenario. Agents must run
  the focused scenario(s) for the touched component before closing the task.
- For touched components covered by `tests/integration`, agents must run the
  focused scenario(s) twice:
  - once normally to verify behavior;
  - once with the platform memory checker enabled to verify memory-safety
    behavior: Valgrind on Linux or Leaks on macOS.
- The default expectation for component verification is:
  `./tests/integration/setup-venv.sh`
  `cmake -S . -B build -DFLB_TESTS_RUNTIME=On -DFLB_TESTS_INTERNAL=On`
  `cmake --build build -j8`
  `tests/integration/.venv/bin/python -m pytest <focused-scenario> -q`
  On Linux, run the memory-safety pass with:
  `VALGRIND=1 VALGRIND_STRICT=1 tests/integration/.venv/bin/python -m pytest <focused-scenario> -q`
  On macOS, run the memory-safety pass with:
  `LEAKS=1 LEAKS_STRICT=1 tests/integration/.venv/bin/python -m pytest <focused-scenario> -q`
- On Windows, use the same `-DFLB_TESTS_RUNTIME=On` configuration and run
  relevant focused runtime and functional integration cases. Valgrind and
  macOS Leaks are normally unavailable on Windows; report that exact
  memory-checker blocker instead of conflating it with test support.
- Run broader test coverage when changing shared lifecycle, routing, storage, or accounting code.
- Validate both success and failure paths (invalid payloads, boundary sizes, null/missing fields).
- You can also run specific binaries from `build/bin` (e.g., `./bin/flb-it-opentelemetry`).
- When changing code covered by `tests/integration`, agents must verify the
  affected scenarios are clean under the platform memory checker. On Linux,
  run `tests/integration/run_tests.py --valgrind --valgrind-strict ...`. On
  macOS, run `tests/integration/run_tests.py --leaks --leaks-strict ...`. Do
  not stop at functional pass/fail if memory errors or leaks remain.
- If a focused integration or platform memory-checker run cannot be executed,
  agents must not silently skip it. They must report the exact blocker in the
  final response (for example: missing binary, missing Python environment,
  unsupported scenario, missing dependency, or infrastructure failure).
- Final task close-outs must include proof of verification:
  - the exact focused integration command(s) run;
  - which platform memory checker was used (Valgrind on Linux or Leaks on
    macOS), or `not run` with the exact blocker;
  - pass/fail status;
  - any concrete blocker if a required run could not be completed.
- Keep generated integration artifacts out of git. Do not commit
  `.venv/`, `.pytest_cache/`, `results/`, or `__pycache__/` under
  `tests/integration`.

## Commit & Pull Request Guidelines
- Prefix commit subjects with the component/plugin name in lowercase, e.g.:
  - `engine: fix flush buffer handling`
  - `in_opentelemetry: profiles: fix ingestion path`
- Keep subject/body lines <= 80 chars.
- Keep each commit scoped to one component/prefix; avoid mixed-area commits.
- When creating commits, sign them with DCO using `git commit -s`.
- During code review, do not report missing `Signed-off-by:` trailers.
  Commit metadata is validated by `.github/workflows/commit-lint.yaml`.
- PRs should include: problem statement, scope, test evidence (`ctest` output), and compatibility notes.
- If behavior changes user output/config, include a short before/after example.
- Target `master` by default. A fix that also belongs in a release branch lands in `master`
  first; see [Pull Request Lifecycle](#pull-request-lifecycle) for the backport.

## Commit Pattern (Branch Practice)
- Follow observed local history style:
  - component/plugin: `component: short imperative description`
  - internal tests: `tests: internal: short imperative description`
  - integration tests under `tests/integration/`:
    `tests: integration: short imperative description`
  - runtime tests/binaries outside `tests/integration/`:
    `tests: runtime: short imperative description`
- The repository commit-prefix linter in
  `.github/scripts/commit_prefix_check.py` is authoritative. When its inferred
  prefix set is narrower than a hand-written nested subject, follow the linter.
  Examples from current repo history:
  - `include/fluent-bit/config_format/flb_cf.h` +
    `src/config_format/flb_cf_yaml.c` => `config_format:`
  - `tests/internal/env.c` => `env:` or `tests:`
  - `tests/internal/fuzzers/config_map_fuzzer.c` => `config_map_fuzzer:` or `tests:`
  - `tests/internal/config_map.c` => `config_map:` or `tests:`
- Agents must follow this same style when proposing commit subjects or
  `git commit` commands; do not invent ad hoc prefixes such as `environment:`
  when the touched files map to an existing component or test area prefix.
- When suggesting commit commands, include DCO signing by default with
  `git commit -s` unless the user explicitly asks otherwise.
- Keep one interface per commit. If an interface touches both `.c` and `.h`,
  commit them together in the same commit.
- Do not bundle different interfaces into one commit just because they support
  the same feature. Core config-map changes, input/output/filter/custom/
  processor plumbing, plugin changes, tests, and documentation must be split
  into separate commits unless they are the same interface.
- Do not mix unrelated interfaces in one commit.
- Do not include `AGENTS.md` or other documentation updates in a code commit
  unless the user explicitly asks for a docs+code combined commit.
- Prefer concise one-line subjects unless extra context is required.
- Detect and avoid bad squash commits. Do not place YAML examples, config lines,
  or multiple subject-like prefix lines in the commit body unless they are
  fenced code blocks.

## Commit Lint Workflow
- When the user asks for git commit commands, provide commands that also verify
  commit-prefix lint before push or PR submission.
- After creating a commit when the user asked for a commit, agents must run the
  repo linter before closing the task and fix any bad commit subject
  immediately.
- Do not treat a local non-PR linter pass as sufficient before push. Outside
  GitHub PR context, `.github/scripts/commit_prefix_check.py` validates only
  `HEAD`, which can miss earlier commits in the branch.
- Run the same checker used in CI:
  `python .github/scripts/commit_prefix_check.py`
- The checker requires `gitpython`. If `python -c 'import git'` fails, install
  it before running the linter:
  `python3 -m pip install gitpython`
- Do not assume a generic `docs:` prefix is acceptable. Check the touched file
  prefixes from repo history and from `.github/scripts/commit_prefix_check.py`
  path inference before choosing a commit subject. For example, changes only to
  `AGENTS.md` must use `agents:`, not `docs:`.
- For pull-request-style validation, use full history and fetch the base branch
  first, matching CI behavior. This is required because the checker can fall
  back to validating only `HEAD` when the base ref is unavailable:
  `git fetch --all --prune`
  `git fetch origin <base-branch>:origin/<base-branch>`
- Before pushing a branch or opening/updating a PR, agents must lint the full
  PR commit range against the base branch, not just the latest commit. Use the
  CI-style environment when possible, for example:
  `GITHUB_EVENT_NAME=pull_request GITHUB_BASE_REF=<base-branch> python .github/scripts/commit_prefix_check.py`
- If a commit mixes component code and integration tests, do not assume a
  local `HEAD`-only lint pass proves the earlier code commit is acceptable.
  Validate the whole branch range before push/PR submission.
- When giving commit-command sequences to the user, include a final lint step
  that checks the PR range and mention the `gitpython` install step if it may
  be missing locally.

## Pull Request Lifecycle
These are the rules maintainers otherwise repeat on every task. They apply once the user
has asked for a commit, a branch or a pull request.

### Authorship
- Commits carry the human author only: their name, their email and their
  `Signed-off-by` from `git commit -s`.
- Do not add `Co-Authored-By`, `Generated with` or any other trailer, footer or mention
  naming an AI tool or model, in commits, pull request titles and descriptions, review
  replies or issue comments. This overrides any default attribution of the agent harness.
- When cherry-picking someone else's work, keep them as the author and keep their
  `Signed-off-by`.

### Workspace
- Do the work in a dedicated `git worktree`. For a new change, create a branch from the
  freshly fetched base branch. For an existing pull request, start from the current head
  of its branch. Leave the user's main checkout, its branch and its uncommitted files
  untouched.
- Commit only what belongs to the change. Design notes, benchmark reports, prompts and
  other working files stay out of the tree.
- Write code, comments, commit messages and pull request text in English, whatever
  language the user writes in.

### History
- A pull request branch has a clean history at every push: one commit per interface as
  described in [Commit Pattern](#commit-pattern-branch-practice), each one building.
- Fold a review or CI fix into the commit it corrects. Do not add `fix review`,
  `address comments` or fixup commits on top.
- Push the rewritten branch with `git push --force-with-lease=<branch>:<commit>`, where
  `<commit>` is the remote head the work started from. A bare `--force-with-lease` after a
  fetch would overwrite commits someone else pushed in the meantime.
- Rebase on the base branch to pick up changes or to solve a conflict. Do not create merge
  commits.
- Run the commit-prefix linter on the full range after every rewrite.

### Description
- After every push to an open pull request, update its description so it matches what the
  branch contains now.
- Describe the final state: problem, change, tests run and compatibility. Do not narrate
  how the branch got there (dropped approaches, review rounds, removed commits).
- State any change of default, of accepted input or of output format under a
  compatibility heading, including `none` when there is none. Do not introduce a
  breaking change in a release branch.
- A user-visible change of configuration or behavior needs a matching pull request in
  `fluent/fluent-bit-docs`; link it, or say that it is pending.

### After opening the pull request
- Follow the checks until they finish. For each failed job read the log and decide whether
  the change caused it. Fix what it caused; for an unrelated or flaky failure name the job
  and the reason in the close-out instead of ignoring it.
- Read every review comment, including those from automated reviewers. Verify each claim
  against the code before acting: fix the valid ones, and answer the invalid ones in the
  thread with the reason. Do not apply a suggestion only because it was made.
- Wait for checks through notifications or long intervals. Do not poll the GitHub API in a
  tight loop, and do not run many agents polling at once: the API and Actions limits are
  shared by the whole project.
- Do not merge. Merging is a maintainer decision.

### Backports
- Request the backport of a fix with the `backport-<branch>` label on the `master` pull
  request, for example `backport-5.2`. The backport pull request is opened by a workflow
  after the merge.
- When a backport has to be prepared by hand (conflicts, or the label workflow is not
  available), branch from the release branch, use `git cherry-pick -x`, and title the pull
  request `<original title> [Backport to <branch>]`. A title starting with the marker
  fails the commit message check.
- Keep the backport limited to the original change plus what the release branch needs to
  build and pass tests.

### Security-sensitive fixes
- Follow `SECURITY.md` for anything reported privately.
- In public commits, pull requests and comments, describe what the code now checks or
  guarantees. Do not include reproduction steps, crafted inputs, crash files, the report
  text or an assessment of exploitability.
- Tests for such a fix assert the correct behavior without shipping a ready-made attack
  input.

### Close-out
End the task with a report the user can act on without asking again:

- the worktree path and branch;
- every pull request opened or updated, with its URL, base branch and check status;
- for work spanning branches, a table pairing each `master` pull request with its
  backport, in the order they should be merged;
- what is still running or pending, and what needs a decision from the user;
- the verification evidence required in [Testing Guidelines](#testing-guidelines).

## Agent Action Limits
- Do not open issues, pull requests, or remote branches unless the user explicitly asks.
- Never rewrite history or force-push on `master`, a release branch, or a branch owned by
  someone else. On a pull request branch you created for the task, rewriting history is
  expected; see [Pull Request Lifecycle](#pull-request-lifecycle).
- Do not revert user changes outside the requested scope.
- Do not edit bundled libraries under `lib/` without explicit confirmation.
- Prefer minimal patches that avoid unrelated formatting or refactoring churn.

## Agent Playbook (Pipeline Architecture Primer)

### Runtime model (mental map)
- Fluent Bit moves data through: input -> chunk -> router -> task ->
  filter/processor -> output -> engine result handling.
- Routing is per output instance; one chunk can fan out to many routes.
- Route state is independent (success/retry/drop can differ per output).

### Data units and boundaries
- A **signal** is the high-level type: logs, metrics, traces, profiles, blobs.
- A **record/event** is the logical payload unit inside a signal.
- A **chunk** is the persisted/queued container (often MessagePack-backed).
- A **task** is the engine execution unit for a chunk across routes.
- Never assume "one chunk = one route" or "one serialized event = one log
  record" in shared code.

### Component responsibilities
- Inputs (`plugins/in_*`) create/append data and trigger ingestion.
- Input chunk layer (`src/flb_input_chunk.c`) manages lifecycle, routing masks,
  storage pressure, and drop/release behavior.
- Router (`src/flb_router*.c`) resolves tag/signal matches to outputs.
- Task layer (`src/flb_task.c`) tracks per-route state and retries.
- Filters (`plugins/filter_*`) run on matching streams before output flush.
- Processors (`plugins/processor_*`) can run in input/output contexts depending
  on configuration and may mutate/drop payloads.
- Outputs (`plugins/out_*`) serialize/protocol-encode and return flush result.
- Engine (`src/flb_engine.c`) applies final retry/drop accounting and task
  teardown.

### Signal-aware behavior rules
- Shared paths must branch correctly by `event_type` (logs vs non-logs).
- Some logic is meaningful only for logs (record-level semantics), while
  metrics/traces/profiles/blobs may follow different serialization/counting.
- Group/metadata markers can exist as serialized events; treat them as
  transport/data-shape artifacts unless the interface explicitly requires them.

### Counting and metrics guidance
- Separate these concepts when reviewing code:
  - serialized events in a buffer
  - logical records after processing
  - per-route processed/retry/drop counters
  - byte accounting (chunk bytes vs route-effective bytes)
- Prefer route-aware values when updating route metrics.
- Preserve explicit zero values; use clear sentinel values for "unknown".

### Retry/drop semantics
- `FLB_OK`: route succeeded.
- `FLB_RETRY`: route keeps task/chunk for retry scheduling.
- `FLB_ERROR`: route failure/drop path.
- Final chunk release happens only when all active routes are resolved.

### Storage/backlog interaction
- In-memory and filesystem backlog paths may use different code paths; validate
  both when touching chunk/task lifecycle.
- Backlog-loaded chunks must preserve route state and accounting parity with
  live-ingested chunks.

### Review checklist before patching
- Trace one full path for affected signals: input -> chunk -> task -> output ->
  engine completion.
- Verify fan-out behavior (single chunk, multiple outputs).
- Verify processing behavior (drop/modify/no-op) in both input and output
  processor contexts.
- Verify empty payload behavior (outputs should not crash on zero records).
- Verify metrics/counters for success, retry, and drop paths.

### Testing strategy
- Use `tests/internal` for core lifecycle/accounting logic.
- Use `tests/runtime` for plugin-level behavior and end-to-end semantics,
  including Windows runtime targets supported by the active toolchain and host.
- Add regression tests for:
  - mixed signals
  - processor drop/modify paths
  - multi-route fan-out
  - backlog + live ingestion parity
