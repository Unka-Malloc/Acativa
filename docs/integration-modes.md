# Integration modes

Updated: 2026-11-05

The [portable decision SDK](../README.md#embeddable-decision-kernel-wasm) is a
separate, narrower surface: Rust and Go execute the same WASM for dispatch,
claim, recovery and settlement decisions. It does not replace the full
native store/runtime modes below.

Two ways to consume the acativa runtime, one semantics. A Rust host embeds
the crate and owns the strategy store, ports and run lifecycle in-process; a
host in any other language spawns `acativa serve` and speaks
`acativa.runtime.v1` — the same `StrategyStore`, claims, authorization
checks and durable receipts apply on both paths.

## Native library — embed the crate

```toml
[dependencies]
acativa = "0.2"
```

```rust
use acativa::runtime::{HostPorts, install_host_ports};
use acativa::store::{StoreDialect, StrategyStore};
use acativa::{SchemaId, compile_workflow};

// The host binds its own schema identity; nothing here names a fixed home.
let dialect = StoreDialect {
    state_root: "client-state/acativa".into(),
    workflow_schema: SchemaId::new("host.workflow.v1"),
    projection_schema: SchemaId::new("host.state.v1"),
    ephemeral_definition_prefix: Some("host-ephemeral".into()),
};
let store = StrategyStore::open(&portable_root, &dialect)?; // owns strategies.sqlite3
install_host_ports(ports);                                 // once, at the crate root
let compiled = compile_workflow(definition, &dialect.workflow_schema)?;
```

The store carries the durable lifecycle — definition registration, run
admission, claims, authorization checks, event application and opaque
receipts. `runtime::ports` is the only seam that reaches the host's agents,
models and transports: a process that installs no `HostPorts` keeps every
read absent and every effect refused. `runtime::service`, `driver`, `node`
and `adapter` drive admitted runs over the installed ports; `runtime::protocol`
can serve the same store surface as the sidecar from inside the process.

## Sidecar — `acativa serve`

```sh
acativa schema
acativa serve --database PATH --workflow-schema ID --projection-schema ID --ephemeral-prefix PREFIX
```

An `acativa.runtime.v1` NDJSON service over a parent-owned stdin/stdout
pipe: the parent migrates a database with the `schema` export, launches
`serve` against it, and drives the run lifecycle through `admit`, `claim`,
`event`/`complete` and `receipt` frames while dispatching every effect
itself. The process never executes an agent, model or transport — see
[the private runtime service reference](runtime-service.md) for framing,
operations and recovery semantics.

## Skills

- `skills/sdk/` — embedded-store guidance (dialect, store lifecycle,
  ports, receipts).
- `skills/sidecar/` — sidecar guidance (schema export, `serve`, the
  `acativa.runtime.v1` operation vocabulary).
