# Quota suspension and cooldowns

Updated: 2026-11-15

A run can stop making progress for two different reasons, and the engine keeps
them distinct instead of flattening both into `Failed` or into an unbounded
retry loop.

## Retry-ready: `Retryable`

A transient effect failure (`FailureClass::Transient`) or a retryable
authority, runtime or sandbox failure settles the command as `Retryable` and
parks the run in `StrategyRunStatus::Retryable`. This is the retry-ready path:
the host may issue `RetryRequested`, and the machine reissues the command under
a new attempt identity within the declared retry budget.

## Quota-blocked: `Blocked`

A `FailureClass::Permanent` failure whose code is `quota_exhausted` is not a
transient. If a declared fallback candidate can still absorb it, the existing
fallback path runs unchanged. If no fallback remains, the machine:

- settles the command as `Failed`,
- parks the run in `StrategyRunStatus::Blocked`, and
- leaves `diagnosticCode` as `quota_exhausted`.

The graph's generic failure edge is deliberately not taken, because a graph
cannot know that the provider quota recovered. A workset behaves the same way
once every sibling position has settled; an unresolved sibling keeps the visit
open rather than stranding an in-flight effect.

`RunSnapshot::quota_suspended()` is the predicate a host reads to distinguish
this path from the retry-ready path. `QUOTA_EXHAUSTED_CODE` names the failure
code without a host having to repeat the literal.

## Per-context cooldown gate

`StrategyStore` arms a durable cooldown when it applies the transition that
parks a quota-blocked run. The gate is keyed by the run's host-supplied
`context_id` — a project, tenant, channel or document — and it is scoped to
that key alone:

- `start_run` and `admit_ephemeral_run` refuse a new run for the context with
  `strategy_context_quota_blocked` while the window is open;
- `claim_next_command` returns no work for any run of that context, even one
  admitted before the window opened;
- every other context keeps admitting and claiming normally;
- `context_quota_block(context_id, now)` reports the open window (with its
  deadline and reason),
- `clear_context_quota_block(context_id)` releases it early, and
- the window is half-open: at `blocked_until_unix_ms` it is already closed.

The default window is `DEFAULT_CONTEXT_QUOTA_COOLDOWN_MS` (60 seconds). A host
with a different quota-refill cadence configures it once:

```rust
let store = StrategyStore::open(&root, &dialect)?
    .with_quota_cooldown_ms(15 * 60_000);
```

A run with no `context_id` still parks in `Blocked`; there is no project key to
gate, so only that run is suspended.

The gate is intentionally not a global breaker: one project's exhausted quota
must not deadlock the host or trigger a whole-project avalanche of retries.
