//! Concurrent claim proofs over a real SQLite WAL database.
//!
//! `StrategyStore` opens one connection per operation, so a cloned handle in
//! each worker thread is exactly the shape a host with several dispatch
//! workers uses. These tests pin the two properties the store's lease claim
//! must keep under that contention:
//!
//! - one effect attempt is claimed by exactly one worker, and
//! - a claim pool is drained without losing or replaying a command.

use acativa::store::{StoreDialect, StrategyStore};
use acativa::util::file_security::ensure_private_dir;
use acativa::{
    ActorSlot, CommandStatus, GraphState, GraphStateKind, ReducerEvent, RetryPolicy, RunCommand,
    StrategyRunStatus, Transition, TransitionEvent, TransitionMode, WorkflowDefinition,
    WorkflowLimits, WorkflowMetadata, WorksetTemplate,
};
use serde_json::json;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const REVISION: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const WORKERS: usize = 16;
const POOL_ITEMS: usize = 64;
const ROUNDS: usize = 5;
const CLAIM_DEADLINE: Duration = Duration::from_secs(30);

struct WalFixture {
    root: PathBuf,
    store: StrategyStore,
}

impl WalFixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("acativa-concurrent-claim-{}", Uuid::new_v4()));
        ensure_private_dir(&root).expect("private synthetic directory");
        let store = StrategyStore::open(&root, &StoreDialect::generic())
            .expect("store creates its own WAL database");
        let fixture = Self { root, store };
        let mode: String = fixture
            .store
            .with_connection(|connection| {
                Ok(connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?)
            })
            .expect("read journal mode");
        assert_eq!(
            mode.to_lowercase(),
            "wal",
            "this proof must run over SQLite WAL"
        );
        fixture
    }
}

impl Drop for WalFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn state(id: &str, kind: GraphStateKind, binding: Option<&str>) -> GraphState {
    GraphState {
        id: id.into(),
        kind,
        label: id.into(),
        instruction: String::new(),
        binding: binding.map(str::to_owned),
        runtime: None,
        entry: None,
        workset: None,
        retry: RetryPolicy {
            max_attempts: 1,
            transient_only: true,
        },
    }
}

fn edge(id: &str, from: &str, to: &str, event: TransitionEvent) -> Transition {
    Transition {
        id: id.into(),
        from: from.into(),
        to: to.into(),
        event,
        mode: TransitionMode::Flow,
        guard: None,
    }
}

/// A workset that admits one independent effect command per item, so a claim
/// pool has many commands for several workers to contend over.
fn pool_workflow() -> WorkflowDefinition {
    WorkflowDefinition {
        schema: acativa::GENERIC_WORKFLOW_SCHEMA.into(),
        metadata: WorkflowMetadata {
            id: "shared-claim-pool".into(),
            name: "Shared claim pool".into(),
            version: "1".into(),
            description: String::new(),
        },
        limits: WorkflowLimits::default(),
        actor_slots: vec![ActorSlot::required_actor("worker", "Worker")],
        runtimes: vec![],
        worksets: vec![WorksetTemplate {
            id: "tasks".into(),
            item_binding: "id".into(),
            predecessor_field: "prerequisites".into(),
        }],
        initial: "tasks".into(),
        states: vec![
            GraphState {
                workset: Some("tasks".into()),
                ..state("tasks", GraphStateKind::Workset, Some("worker"))
            },
            state("done", GraphStateKind::Succeed, None),
            state("failed", GraphStateKind::Fail, None),
        ],
        transitions: vec![
            edge("tasks-done", "tasks", "done", TransitionEvent::Success),
            edge("tasks-failed", "tasks", "failed", TransitionEvent::Failure),
        ],
    }
}

fn install_workflow(store: &StrategyStore) {
    let workflow = pool_workflow();
    store
        .register_definition(REVISION, REVISION, &workflow, 1, 1)
        .expect("register synthetic definition");
    store
        .update_binding(REVISION, "worker", "agent:synthetic", "", "", None)
        .expect("bind synthetic worker");
    let preview = store
        .authorization_preview(REVISION)
        .expect("authorization preview");
    store
        .grant_authorization(REVISION, &preview.authorization_digest)
        .expect("grant authorization");
}

fn start_pool(
    store: &StrategyStore,
    items: usize,
    idempotency_key: &str,
) -> (String, BTreeSet<String>) {
    let input = json!({
        "worksets": {
            "tasks": (0..items)
                .map(|index| json!({"id": format!("item-{index}")}))
                .collect::<Vec<_>>(),
        }
    });
    let snapshot = store
        .start_run(REVISION, input, idempotency_key, None, None)
        .expect("start synthetic pool");
    let pending: BTreeSet<String> = snapshot
        .commands
        .values()
        .filter(|command| command.status == CommandStatus::Pending)
        .map(|command| command.id.clone())
        .collect();
    assert_eq!(
        pending.len(),
        items,
        "every workset item must be admitted as one pending command"
    );
    (snapshot.run_id, pending)
}

fn future_lease() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as i64
        + 600_000
}

fn succeed(store: &StrategyStore, run_id: &str, claimant: &str, command: &RunCommand) {
    store
        .apply_owned_event(
            run_id,
            claimant,
            ReducerEvent::CommandSucceeded {
                command_id: command.id.clone(),
                attempt_token: command.attempt_token.clone(),
                output: json!({"synthetic": "result"}),
            },
        )
        .expect("the exclusive claimant must settle its own command");
}

/// The strict exclusivity property: for one pending command, many workers
/// race one claim each, and exactly one of them receives the lease.
#[test]
fn wal_exclusive_lease_admits_exactly_one_worker_per_command() {
    let fixture = WalFixture::new();
    install_workflow(&fixture.store);
    let (run_id, pending) = start_pool(&fixture.store, 1, "single-command-race");
    let expected = pending.into_iter().next().expect("one pending command");
    let lease = future_lease();
    let barrier = Arc::new(Barrier::new(WORKERS));
    let results = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));

    let mut handles = Vec::new();
    for worker in 0..WORKERS {
        let store = fixture.store.clone();
        let run_id = run_id.clone();
        let expected = expected.clone();
        let barrier = Arc::clone(&barrier);
        let results = Arc::clone(&results);
        handles.push(std::thread::spawn(move || {
            let claimant = format!("worker-{worker}");
            barrier.wait();
            let claimed = store
                .claim_next_command(&run_id, &claimant, lease)
                .expect("a concurrent claim must not fail")
                .map(|command| {
                    assert_eq!(command.id, expected);
                    command.id
                });
            results.lock().unwrap().push((claimant, claimed));
        }));
    }
    for handle in handles {
        handle.join().expect("claiming worker must not panic");
    }

    let results = results.lock().unwrap();
    let winners: Vec<&String> = results
        .iter()
        .filter_map(|(_, claimed)| claimed.as_ref())
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one worker may claim the command, got {winners:?}"
    );
    let winner = results
        .iter()
        .find(|(_, claimed)| claimed.is_some())
        .expect("a winner");
    let loser_count = results
        .iter()
        .filter(|(_, claimed)| claimed.is_none())
        .count();
    assert_eq!(loser_count, WORKERS - 1);

    let (status, owner, lease_until): (String, Option<String>, Option<i64>) = fixture
        .store
        .with_connection(|connection| {
            Ok(connection.query_row(
                "SELECT status, lease_owner, lease_until FROM strategy_commands
                 WHERE command_id=?1",
                [&expected],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?)
        })
        .expect("read durable claim row");
    assert_eq!(status, "claimed");
    assert_eq!(owner.as_deref(), Some(winner.0.as_str()));
    assert!(lease_until.expect("claimed row carries a lease") > 0);
    assert_eq!(
        fixture
            .store
            .claim_next_command(&run_id, "late-worker", lease)
            .expect("an empty pending set is not an error"),
        None,
        "the claim must not be replayed to a later worker"
    );
}

/// The pool property: repeated rounds of many workers race a workset claim
/// pool. Every admitted command is claimed exactly once, settled by its own
/// claimant, and the run finishes with no command left behind.
#[test]
fn wal_default_multi_worker_claim_pool_never_double_claims_or_loses_work() {
    let fixture = WalFixture::new();
    install_workflow(&fixture.store);

    for round in 0..ROUNDS {
        let (run_id, expected) =
            start_pool(&fixture.store, POOL_ITEMS, &format!("pool-round-{round}"));
        let claimed = Arc::new(Mutex::new(Vec::<String>::new()));
        let settled = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(WORKERS));
        let lease = future_lease();
        let mut handles = Vec::new();

        for worker in 0..WORKERS {
            let store = fixture.store.clone();
            let run_id = run_id.clone();
            let claimed = Arc::clone(&claimed);
            let settled = Arc::clone(&settled);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || -> Result<(), String> {
                let claimant = format!("round-{round}-worker-{worker}");
                barrier.wait();
                let started = Instant::now();
                while settled.load(Ordering::SeqCst) < POOL_ITEMS {
                    if started.elapsed() > CLAIM_DEADLINE {
                        return Err(format!(
                            "{claimant} timed out with {} commands settled",
                            settled.load(Ordering::SeqCst)
                        ));
                    }
                    match store.claim_next_command(&run_id, &claimant, lease) {
                        Ok(Some(command)) => {
                            // Settle with the same claimant before making
                            // capacity available for the next worker.
                            succeed(&store, &run_id, &claimant, &command);
                            claimed.lock().unwrap().push(command.id);
                            settled.fetch_add(1, Ordering::SeqCst);
                        }
                        // Either every live slot is occupied or the pool is
                        // momentarily empty; another worker frees capacity.
                        Ok(None) => std::thread::yield_now(),
                        Err(error) => return Err(error.to_string()),
                    }
                }
                Ok(())
            }));
        }

        for handle in handles {
            handle
                .join()
                .expect("claiming worker must not panic")
                .unwrap_or_else(|error| panic!("round {round} worker failed: {error}"));
        }

        let claimed = claimed.lock().unwrap();
        assert_eq!(
            claimed.len(),
            POOL_ITEMS,
            "round {round}: every command must be claimed once"
        );
        let unique: HashSet<&String> = claimed.iter().collect();
        assert_eq!(
            unique.len(),
            POOL_ITEMS,
            "round {round}: a command was claimed by more than one worker"
        );
        let claimed_set: BTreeSet<String> = claimed.iter().cloned().collect();
        assert_eq!(
            claimed_set, expected,
            "round {round}: the claimed set must equal the admitted command set"
        );

        let snapshot = fixture.store.run(&run_id).expect("final run snapshot");
        assert_eq!(snapshot.status, StrategyRunStatus::Completed);
        assert!(
            snapshot
                .commands
                .values()
                .all(|command| command.status == CommandStatus::Succeeded),
            "round {round}: every command must be settled exactly once"
        );
        assert_eq!(
            snapshot.commands.len(),
            POOL_ITEMS,
            "round {round}: no extra command may appear"
        );
    }

    let mode: String = fixture
        .store
        .with_connection(|connection| {
            Ok(connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?)
        })
        .expect("read journal mode after the race");
    assert_eq!(mode.to_lowercase(), "wal");
}

/// A claim that cannot make progress must report that without queueing for the
/// write lock. Otherwise every idle worker in a pool competes with the
/// settlements that free its capacity, and the busy timeout can turn a healthy
/// pool into `SQLITE_BUSY`. Holding an unrelated write transaction open makes
/// that distinction observable: the old path waits for the lock and fails, the
/// preflight path answers from its read snapshot and returns no work.
#[test]
fn wal_claim_at_the_effect_ceiling_does_not_wait_for_an_unrelated_writer() {
    let fixture = WalFixture::new();
    install_workflow(&fixture.store);
    let (run_id, _pending) = start_pool(&fixture.store, 16, "ceiling-probe");
    for _ in 0..acativa::MAX_ACTIVE_EFFECTS {
        assert!(
            fixture
                .store
                .claim_next_command(&run_id, "ceiling-claimer", future_lease())
                .expect("filling the engine ceiling must not fail")
                .is_some(),
            "the engine ceiling must admit every slot before the probe"
        );
    }

    let holder = rusqlite::Connection::open(fixture.store.db_path()).expect("holder opens");
    holder
        .execute_batch("BEGIN IMMEDIATE")
        .expect("holder takes an unrelated write lock");
    let result = fixture
        .store
        .claim_next_command(&run_id, "late-claimer", future_lease());
    holder
        .execute_batch("ROLLBACK")
        .expect("holder releases its write lock");

    assert!(
        result
            .expect("a full ceiling is no work, not a storage error")
            .is_none(),
        "a claimant beyond the ceiling must not receive a command"
    );
}
