# Acativa

Updated: 2026-10-31

**Acativa — Multi-Agent Collaboration Strategy Compiler.** A generic Rust
runtime that compiles multi-agent collaboration strategies into immutable plans
and executes them as durable state machines. It covers both centralized and
decentralized collaboration topologies: pipelines, branching flows,
self-looping agent cycles and custom routing strategies are all expressed in
the same strategy model and compiled through the same engine.

Acativa is host-agnostic. It carries no product schema, package format or
host-vocabulary dependency — a host binds its own schema identity, persisted
vocabulary and effect implementations at every admission boundary through the
port traits the engine defines.

## What it provides

- **Strategy compilation** (`acativa::workflow`) — a canonical strategy
  definition language with source parsing, diagnostics, semantic analysis and
  one-pass lowering into an immutable `CompiledWorkflow` plan. Plan identity
  separates content digest, compiler semantics and interpreter profile, so runs
  stay bound to the exact revision and semantics they were admitted under.
- **Durable state machines** (`acativa::store`) — persisted run reduction,
  dispatch intents, claim leases, queues, routing and subscriptions on SQLite
  (WAL). Runs survive process restarts; recovery re-derives dispatch state from
  the store rather than from memory.
- **Runtime & ports** (`acativa::runtime`) — effect drivers, node execution,
  adapters and the `ports` contract surface a host implements: actor turns,
  wake notification, cancellation and recheck. The engine never talks to an
  agent, model or transport directly — effects flow through host-owned ports.
- **Private runtime process** (`acativa` CLI) — NDJSON access to an explicitly
  supplied, already-migrated SQLite database. The process persists state and
  receipts; the parent host dispatches effects.
- **Safe primitives** (`acativa::util`) — append-locked files, atomic
  replacement, path hardening, safe ZIP archive extraction and SQLite
  contract helpers, usable by hosts building their own persistence or
  package import.

## Layering

```text
host            ──►  acativa::runtime  ──►  acativa::store  ──►  acativa::workflow
(composes ports)     (executes effects)     (persists state)     (pure machine)
```

`workflow` is a pure machine — deterministic, no I/O. `store` owns durable
state and dispatch intent. `runtime` executes effects through the host's
ports. A host composes the three; it does not modify them.

## Minimal usage

```rust
use acativa::{compile_workflow, SchemaId, WorkflowDefinition};

// Parse/validate a host-defined strategy definition and lower it to a plan.
let definition: WorkflowDefinition = /* host-supplied definition */;
let plan = compile_workflow(
    definition,
    &SchemaId::new("your-product.workflow.v1"),
)?;
```

The host then opens a `store` instance under its own schema identity, admits
runs against the compiled plan, and drives `runtime::service` with port
implementations that reach its own agents, models and transports.

For process integration, start with the [documentation index](docs/README.md)
and its private runtime API reference. Run
`cargo run -p acativa --bin acativa -- --help` for CLI usage.

## Repository layout

```text
crates/acativa/src/
├── workflow/   IR, syntax, diagnostics, analysis, compile, dispatch, machine
├── store/      admission, commit, conformance, control, queue, routing,
│               subscriptions, durable store
├── runtime/    adapters, drivers, node execution, ports, recheck, private protocol
└── util/       file security, safe archives, SQLite contracts, model naming
```

Tests live in `crates/acativa/tests/` — the `causality` suite proves the
state-machine invariants over all observable orderings, the `compile` suite
pins plan-identity and lowering-semantics behavior, and the `shared_store`
and `concurrent_claim` suites pin durable receipt/recovery behavior and
exclusive WAL claim semantics under multi-worker contention.

## Guarantees

- **Immutable revisions** — a compiled plan and every binding on it are
  content-addressed; a run is bound to the exact revision it authorized.
- **Durable reduction** — run state is rebuilt from persisted events, not
  from process memory.
- **Bounded effects** — dispatch is lease-based with explicit verdicts; a
  crashed claim is recovered, never duplicated silently.
- **Zero host coupling** — the crate depends only on general-purpose
  libraries (`serde`, `rusqlite`, `sha2`, `thiserror`, `anyhow`, `zip`,
  `flate2`, `uuid`, `nix`); every product identifier enters as a parameter.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).

## Embeddable decision kernel (WASM)

The `acativa` crate's `workflow` module is pure Rust with no native
dependencies; building with `default-features = false` drops the `native`
feature (runtime, store and util) and keeps only the pure decision surface.
Two companion crates package that surface for embedding:

- `acativa-wasm` — a `cdylib`/`rlib` that compiles the durable dispatch,
  claim, recover and settle decisions to `wasm32-unknown-unknown`. It
  exposes the `acativa.kernel.v1` envelope protocol (`describe`, `dispatch`,
  `claim`, `recover`, `settle` only) plus a small `sb_*` buffer ABI.
- `acativa-sdk` — a Rust host library (`Kernel::new`/`invoke`/`call`) that
  embeds the artifact with `wasmi`. A Go host SDK lives under `sdk/go`
  (`github.com/Unka-Malloc/Acativa/sdk/go`, built on `wazero`).

The kernel performs no I/O of its own and has no WASI imports: the host
reads the `.wasm` bytes once, instantiates it, and passes one JSON request
per call. It is a pure decision surface — it is not a transaction or lease
store, it does not execute effects, and it never retries on its own.

Build the artifact and package the host SDK locally:

```sh
sh scripts/package-sdk.sh
```

This produces the kernel artifact at
`target/wasm32-unknown-unknown/release/acativa_wasm.wasm` and the host SDK
crate at `target/package/acativa-sdk-0.1.0.crate`.

Rust host:

```rust
let wasm = std::fs::read("acativa_wasm.wasm")?;
let mut kernel = acativa_sdk::Kernel::new(&wasm)?;
let result = kernel.call("describe", serde_json::json!({}))?;
```

Go host:

```go
func describeKernel(ctx context.Context, path string) (json.RawMessage, error) {
    wasm, err := os.ReadFile(path)
    if err != nil {
        return nil, err
    }
    kernel, err := acativa.New(ctx, wasm)
    if err != nil {
        return nil, err
    }
    defer kernel.Close(context.Background())
    return kernel.Call(ctx, "describe", json.RawMessage(`{}`))
}
```
