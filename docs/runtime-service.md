# Private runtime service

Updated: 2026-11-05

## Boundary

The `acativa` process wraps `StrategyStore` over a trusted parent-owned
stdin/stdout pipe. Its protocol is `acativa.runtime.v1`, not JSON-RPC or MCP.
It is not a public listener and provides no remote authentication boundary.
The parent must restrict access to the pipe and database.

The process compiles admitted workflows and persists state, claims,
authorization checks and opaque receipts. It never executes an Agent,
subprocess, script, model or network transport. The host owns effect dispatch,
credential custody, binding selection, authorization decisions and database
migration. Returned commands describe work for the host; they do not indicate
that the service has performed that work.

## CLI and database ownership

```text
acativa schema
acativa serve --database PATH --workflow-schema ID --projection-schema ID --ephemeral-prefix PREFIX
acativa --help
```

From a source checkout, use:

```sh
cargo run -p acativa --bin acativa -- --help
```

Every `serve` option is required, must have a nonempty value and may appear
only once. Unknown options and missing values are rejected. There is no
default database, environment-based configuration or custody discovery.
Schema IDs and the ephemeral definition prefix are explicit host bindings.
An admitted workflow's metadata ID must start with the supplied prefix.

`schema` writes only the canonical empty-schema SQL exported by
`acativa::store::schema_sql()`. Acativa owns its table layouts and seed facts.
The export supplies neither a transaction wrapper nor a `user_version`
assignment. The host owns migration ordering, transactions and the database's
`user_version`; the export is not an upgrade script for an existing schema.

`serve` calls `StrategyStore::open_existing_database` with the supplied path.
It validates the required layouts read-only before using read/write connections
without SQLite's create flag. It does not create another database, migrate
tables, change file permissions or assign `user_version`. The host must
prepare and protect the shared file before launch.

The service never overrides the file's persisted `journal_mode`: a database
prepared for WAL keeps WAL, and a database in any other mode stays in that
mode. Backup custody follows the chosen mode — under WAL, a safe copy needs
the database file plus its `-wal`/`-shm` sidecars or a completed checkpoint;
under a rollback journal the closed file alone is complete.

The CLI has no transition observer, so it explicitly suppresses new transition
intents. The Rust `RuntimeProtocol::new(store)` constructor and `serve` function
preserve the observer setting of the store supplied by their caller.

Usage, startup and pipe failures exit unsuccessfully with static stderr
messages only; arguments, database paths, SQL and raw errors are not printed.
Ordinary operation responses are written only to stdout.

## Framing and envelopes

Send one UTF-8 JSON request per line:

```json
{"protocol":"acativa.runtime.v1","id":1,"operation":"describe","payload":{}}
```

`protocol`, `id`, `operation` and `payload` are required. `id` is an unsigned
64-bit integer. Unknown envelope fields are rejected. Request IDs correlate
responses; they are not durable operation identities.

Each response is one JSON line, flushed before the next request is read:

```json
{"protocol":"acativa.runtime.v1","id":1,"result":{"protocol":"acativa.runtime.v1","version":"0.3.0","workflowSchema":"acativa.workflow.v1","projectionSchema":"acativa.strategy-state.v1","operations":["describe","admit","snapshot","lookup","definition","claim","event","complete","receipt","authorize","renew","recover","prune"]}}
```

A response has exactly one of `result` and `error`. A successful `null` result
is still present. Malformed JSON or an invalid envelope returns `id: null`.
A valid envelope with a wrong protocol retains its numeric ID and is refused.
Malformed frames do not prevent later complete frames from being handled.
EOF ends serving normally; a final nonempty line is processed even without
a trailing newline.

```json
{"protocol":"acativa.runtime.v1","id":2,"error":{"code":"runtime_refused","reason":"strategy_lease_lost"}}
```

The service never echoes rejected payloads or raw failures in an error.
Successful snapshots, definitions and receipts contain host-supplied state,
so both ends must keep their pipe and retained responses private.

## Operations

Operation payload objects use camelCase field names and reject unknown fields.
All listed fields are required. Identifiers are strings; `leaseUntilUnixMs`
is a signed 64-bit Unix timestamp in milliseconds. Arbitrary JSON fields must
be present, including when their value is explicitly `null`.

The embedded `WorkflowDefinition`, `BindingValue` and `ReducerEvent`, and
returned `RunSnapshot`, `RunCommand` and `StrategyDefinition`, use their
existing Rust SDK serialization. Their canonical definitions are in
[`workflow/ir.rs`](../crates/acativa/src/workflow/ir.rs),
[`workflow/strategy.rs`](../crates/acativa/src/workflow/strategy.rs) and
[`workflow/machine.rs`](../crates/acativa/src/workflow/machine.rs).
In particular, reducer events have a kebab-case `type` tag and snake_case
variant fields such as `command_id` and `attempt_token`.

| Operation | Payload fields | Result |
| --- | --- | --- |
| `describe` | None: `{}` | `protocol`, crate `version`, bound `workflowSchema`, bound `projectionSchema`, supported `operations`; no filesystem path |
| `admit` | `revisionDigest`, `semanticsDigest`, `workflow` (`WorkflowDefinition`), `bindings` (`BindingValue[]`), `input` (JSON), `idempotencyKey`, `contextId`, `runBinding` (JSON) | `{snapshot: RunSnapshot, created: boolean}` |
| `snapshot` | `runId` | `RunSnapshot` |
| `lookup` | `idempotencyKey` | Persisted run ID or `null` |
| `definition` | `revisionDigest` | `StrategyDefinition`, including its actual recorded authorization when present, not an authorization preview |
| `claim` | `runId`, `claimant`, `leaseUntilUnixMs` | Claimed `RunCommand` or `null` |
| `event` | `runId`, `claimant`, `event` (`ReducerEvent`) | `RunSnapshot` |
| `complete` | `runId`, `claimant`, `event` (`ReducerEvent`), `receipt` (JSON) | `RunSnapshot` committed with the receipt |
| `receipt` | `runId`, `commandId`, `attemptToken` | Stored opaque receipt or `null` |
| `authorize` | `runId`, `commandId`, `attemptToken`, `expectedAuthorizationDigest`, `claimant`, `leaseUntilUnixMs` | `null` after the store's authority and ownership checks |
| `renew` | `commandId`, `claimant`, `leaseUntilUnixMs` | `null` after lease renewal |
| `recover` | `runId` | `{snapshot: RunSnapshot, nextClaimExpiryUnixMs: integer \| null}` |
| `prune` | `keepTerminalRuns`, `keepEventsPerRun`, `vacuum` | `PruneReport` of the deleted terminal runs, events, receipts, definitions and intents, plus whether the file was vacuumed |

The implementation authority is
[`runtime/protocol.rs`](../crates/acativa/src/runtime/protocol.rs).
The Rust entry points are `RuntimeProtocol::new(store)`,
`RuntimeProtocol::handle(Request)` and
`serve(reader: impl BufRead, writer: impl Write, store)`.

## Admission and effect completion

`admit` atomically freezes the ephemeral definition, bindings, authorization
and run. Repeating an equivalent admission with the same `idempotencyKey`
returns the same run with `created: false`. A conflicting request with that key
is refused. Use `lookup` to retrieve the persisted run identity after a
connection is lost.

For a pending effect, the host:

1. Claims a command with its own `claimant` identity and lease.
2. Sends `event` with the command's exact ID and attempt token:

   ```json
   {"type":"command-started","command_id":"synthetic-command","attempt_token":"synthetic-token"}
   ```

3. Reads the actual grant from `definition` and calls `authorize` immediately
   before dispatch, supplying that grant's `authorizationDigest`. A stale
   token, lost lease, wrong owner or stale authority is refused.
4. Performs the effect through its own execution and custody boundary.
5. Submits the known outcome through `complete`, including an opaque receipt.

`complete` accepts success, failure and cancellation outcome events supported
by the store, not arbitrary lifecycle events. The reducer event and receipt
commit in the same transaction before a response is written. A failed effect
can retain a partial receipt; that receipt does not turn the run into a success.
The service does not interpret receipt contents or turn them into credentials
or execution instructions. A serialized receipt is capped at 32 KiB — a
receipt is the host's opaque record of one outcome, not a payload channel —
and an oversized one is refused with `strategy_receipt_too_large` before any
state commits.

An exact duplicate completion preserves the snapshot and event sequence.
A conflicting outcome, altered receipt or stale attempt token is refused.
A duplicate completion is also refused if the earlier outcome was committed
without a receipt. `event` remains the receipt-free SDK event operation; use
`complete` when recording an effect outcome whose receipt must be durable
with it.

A terminal report on an in-doubt position settles it rather than being
refused. A run nobody cancelled follows the reported outcome through the
declared edges like a first-hand report — success resumes the graph, a
failure takes the declared failure edge, and an acknowledgement that the
effect provably did not run resolves the position `Cancelled` and the
run `Failed` when the doubt alone was holding it. A run still cancelling
records the outcome and its declared shared writes without resuming the
graph. Only a report conflicting with an already-terminal position is
refused, and a settlement replayed is a no-op.

A broken output pipe stops serving after any operation that has already
committed. There is no rollback or automatic request replay. A missing reply
is not evidence that an effect failed and is never permission to rerun paid
work. Reconnect to the same database and inspect `snapshot`, `lookup` and
`receipt` before deciding what remains outstanding.

## Claims and recovery

The parent controls lease timestamps and renewals. A claim expiry is an
ownership/recovery boundary, not a task timeout. The service imposes no task
deadline, turn limit, process-death shortcut or automatic effect retry.

`recover` drains the store's existing expired-command recovery operation,
then returns the current snapshot and the next held claim expiry, if any:

- **Held:** an unexpired claim remains held by its recorded owner even after
  the service or host process restarts. Another claimant receives no duplicate
  command.
- **Reclaimable:** an expired claim that never recorded a start is settled
  as a transient failure and retried through the attempt budget: the store
  issues a new command at the next attempt number under a fresh identity and
  fencing token, and the expired attempt is never reissued under the same
  identity. The store cannot prove the expired claim's effect was never
  dispatched, so each reclaim consumes one attempt — a worker that keeps
  losing its start commits exhausts `maxAttempts` and fails the run.
- **InDoubt:** an expired, already-started effect remains fail-closed. It is
  not issued again merely because its lease expired or its process disappeared.

Recovery changes durable dispatch state only. It never executes an effect or
adds a new retry policy. `nextClaimExpiryUnixMs` allows the host to schedule
its next recovery check without repeatedly polling a held claim.

## Maintenance

Definitions, run snapshots, command rows, transition events and receipts grow
forever unless the host prunes them. `prune` bounds retained state in one
transaction on whatever cadence the host's storage budget allows — after each
batch of runs reaches a terminal state, or on a daily schedule for a busy
store:

- `keepTerminalRuns` is the nonzero number of newest terminal runs retained,
  ordered by last update. Older terminal runs are deleted and their command
  rows, event log and receipts leave through the declared cascades;
  transition intents of deleted runs are dropped, and ephemeral definitions
  no run still references are removed with their bindings and
  authorizations. A terminal run is never doomed while it still owns a
  `claimed`, `running`, `cancel-requested` or `in-doubt` command — a
  `CancelInDoubt` run's command row is the only durable record that an
  external effect may already have executed, and it stays until every
  position resolves. Resolution is the host reporting the verified outcome
  through the ordinary callback events: `CommandSucceeded` or
  `CommandFailed` when the effect provably ran, or
  `CancellationAcknowledged` when it provably did not. A run still
  cancelling records the outcome and its declared shared writes without
  resuming the graph, and leaves `CancelInDoubt` for `Cancelled` once
  every position resolves. A run nobody cancelled follows the reported
  outcome through its declared edges instead — `Failed` when the doubt
  alone was holding it, resumed otherwise. Either way a resolved run
  prunes like any other terminal run.
- `keepEventsPerRun` caps each retained terminal run's event log at its newest
  entries. Both keep values are validated against a fixed ceiling of 8192 and
  refuse with `strategy_prune_bounds_invalid`, so a configuration mistake
  cannot turn pruning into unbounded retention.
- `vacuum` additionally checkpoints a WAL-mode file and `VACUUM`s it to
  return freed pages to the filesystem. Vacuuming rewrites the database, so
  schedule it when no other writer is active.

Non-terminal runs and their history are never pruned: a live run's audit
trail is still load-bearing, and pending transition intents of retained runs
are unacknowledged deliveries, not history. The same `prune` is available on
`StrategyStore::prune` for hosts embedding the store directly.

## Error vocabulary

| Code | Meaning |
| --- | --- |
| `invalid_request` | Invalid JSON, envelope or protocol identity |
| `invalid_payload` | Payload does not deserialize as the operation's DTO |
| `unsupported_operation` | Unknown operation name |
| `runtime_refused` | Store operation or result encoding failed |

The optional `reason` is emitted only when the store error exactly equals one
of these static strings:

```text
strategy_idempotency_conflict
strategy_callback_stale
strategy_callback_conflict
strategy_lease_lost
strategy_authorization_stale
strategy_authorization_required
strategy_receipt_conflict
strategy_receipt_missing
strategy_receipt_event_invalid
strategy_receipt_too_large
strategy_prune_bounds_invalid
strategy_run_not_found
strategy_definition_not_found
```

All other runtime failures omit `reason`. The host must not infer success,
effect failure or retry permission from an absent reason.

## Executable synthetic walkthrough

The `wire_admission_authorization_completion_and_receipt_survive_restart`
[wire test](../crates/acativa/tests/runtime_protocol.rs) is an executable
consumer example and contract. Run it from the repository root:

```sh
cargo test -p acativa --test runtime_protocol wire_admission_authorization_completion_and_receipt_survive_restart -- --exact
```

It starts the real local CLI on disposable synthetic storage and exercises
admission, claiming, authorization, durable completion and restart. It does
not run an Agent or provider, and closes its CLI children when finished.

## Current receipt limitation

The current store retains one immutable opaque receipt per attempt. Recording an
in-doubt or cancellation-unknown receipt consumes that same receipt key. A later
completion carrying a different receipt is refused with
`strategy_receipt_conflict`; reusing the original receipt does not replace its
payload. Consumers must not treat a retained uncertain payload as a new final
business result merely because the run subsequently becomes terminal.
