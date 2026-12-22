//! Black-box durability checks for the SQLite WAL-backed strategy store.
//!
//! These tests use a real temporary database on disk, close the store handle,
//! and open it again as a replacement host process would. They do not inspect
//! private store internals; direct SQL is limited to forcing lease expiry and
//! counting persisted rows as external evidence.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use acativa::store::{StoreDialect, StrategyStore};
use acativa::{
    ActorSlot, CommandStatus, GraphState, GraphStateKind, ReducerEvent, RetryPolicy,
    StrategyRunStatus, Transition, TransitionEvent, TransitionMode, WorkflowDefinition,
    WorkflowLimits, WorkflowMetadata,
};
use serde_json::json;

const REVISION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SEMANTICS: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(test: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is after the Unix epoch")
            .as_nanos();
        Self {
            path: std::env::temp_dir()
                .join(format!("acativa-{test}-{}-{unique}", std::process::id())),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is after the Unix epoch")
            .as_millis(),
    )
    .expect("the current Unix milliseconds fit in SQLite integers")
}

fn workflow() -> WorkflowDefinition {
    WorkflowDefinition {
        schema: acativa::GENERIC_WORKFLOW_SCHEMA.into(),
        metadata: WorkflowMetadata {
            id: "wal.recovery".into(),
            name: "WAL recovery".into(),
            version: "1".into(),
            description: String::new(),
        },
        limits: WorkflowLimits::default(),
        actor_slots: vec![ActorSlot::required_actor("worker", "Worker")],
        runtimes: vec![],
        worksets: vec![],
        initial: "work".into(),
        states: vec![
            GraphState {
                id: "work".into(),
                kind: GraphStateKind::Actor,
                label: "Work".into(),
                instruction: String::new(),
                binding: Some("worker".into()),
                runtime: None,
                entry: None,
                workset: None,
                retry: RetryPolicy {
                    max_attempts: 2,
                    transient_only: true,
                },
            },
            GraphState {
                id: "done".into(),
                kind: GraphStateKind::Succeed,
                label: "Done".into(),
                instruction: String::new(),
                binding: None,
                runtime: None,
                entry: None,
                workset: None,
                retry: RetryPolicy::default(),
            },
            GraphState {
                id: "fail".into(),
                kind: GraphStateKind::Fail,
                label: "Fail".into(),
                instruction: String::new(),
                binding: None,
                runtime: None,
                entry: None,
                workset: None,
                retry: RetryPolicy::default(),
            },
        ],
        transitions: vec![
            Transition {
                id: "done".into(),
                from: "work".into(),
                to: "done".into(),
                event: TransitionEvent::Success,
                mode: TransitionMode::Flow,
                guard: None,
            },
            Transition {
                id: "failed".into(),
                from: "work".into(),
                to: "fail".into(),
                event: TransitionEvent::Failure,
                mode: TransitionMode::Flow,
                guard: None,
            },
        ],
    }
}

fn open_store(root: &TempRoot) -> StrategyStore {
    StrategyStore::open(root.path(), &StoreDialect::generic()).expect("the disk store opens")
}

fn admit_workflow(store: &StrategyStore) {
    store
        .register_definition(REVISION, SEMANTICS, &workflow(), 1, 1)
        .expect("the workflow registers");
    store
        .update_binding(REVISION, "worker", "agent:wal", "", "", None)
        .expect("the worker binding registers");
    let preview = store
        .authorization_preview(REVISION)
        .expect("the authorization preview computes");
    store
        .grant_authorization(REVISION, &preview.authorization_digest)
        .expect("the authorization grants");
}

fn start_run(store: &StrategyStore, key: &str) -> acativa::RunSnapshot {
    store
        .start_run(
            REVISION,
            json!({"task": "wal recovery"}),
            key,
            Some("context:wal"),
            None,
        )
        .expect("the run starts")
}

fn row_count(store: &StrategyStore, sql: &str) -> i64 {
    store
        .with_connection(|connection| {
            let count = connection.query_row(sql, [], |row| row.get::<_, i64>(0))?;
            Ok(count)
        })
        .expect("the evidence query succeeds")
}

fn table_counts(store: &StrategyStore) -> (i64, i64, i64) {
    (
        row_count(store, "SELECT COUNT(*) FROM strategy_runs"),
        row_count(store, "SELECT COUNT(*) FROM strategy_commands"),
        row_count(store, "SELECT COUNT(*) FROM strategy_run_events"),
    )
}

fn sqlite_wal_path(database: &Path) -> PathBuf {
    let mut wal = database.as_os_str().to_os_string();
    wal.push("-wal");
    PathBuf::from(wal)
}

#[test]
fn wal_restart_round_trips_state_and_idempotent_admission_does_not_duplicate() {
    let root = TempRoot::new("wal-idempotency");
    let store = open_store(&root);
    let journal_mode: String = store
        .with_connection(|connection| {
            let mode = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            Ok(mode)
        })
        .expect("the journal mode is readable");
    assert_eq!(journal_mode, "wal");

    // Keep a second SQLite connection in an open read transaction across
    // writes. Its read snapshot prevents writer-close checkpointing from
    // removing the WAL before the test can prove that the temporary database
    // really is operating through that file.
    let database = store.db_path().to_path_buf();
    let wal_path = sqlite_wal_path(&database);
    let mut reader = rusqlite::Connection::open(&database).expect("the evidence connection opens");
    let read_transaction = reader
        .transaction()
        .expect("the evidence read transaction opens");
    let _: i64 = read_transaction
        .query_row("SELECT COUNT(*) FROM strategy_meta", [], |row| row.get(0))
        .expect("the evidence read transaction holds a snapshot");

    admit_workflow(&store);
    let before = start_run(&store, "wal-idempotency-key");
    assert_eq!(before.status, StrategyRunStatus::Running);
    assert_eq!(before.commands.len(), 1);
    let counts_before = table_counts(&store);
    assert_eq!(counts_before.0, 1);
    assert!(wal_path.exists(), "the disk database has a live WAL file");

    drop(store);
    let reopened = open_store(&root);
    let after = reopened.run(&before.run_id).expect("the run reloads");
    assert_eq!(
        after, before,
        "restart must not lose or mutate persisted state"
    );
    assert_eq!(
        reopened
            .run_id_by_idempotency_key("wal-idempotency-key")
            .expect("the idempotency index reads")
            .as_deref(),
        Some(before.run_id.as_str())
    );

    let replayed = start_run(&reopened, "wal-idempotency-key");
    assert_eq!(replayed, before);
    assert_eq!(
        table_counts(&reopened),
        counts_before,
        "idempotent admission must not duplicate runs, commands, or events"
    );
    drop(read_transaction);
    drop(reader);
}

#[test]
fn wal_restart_preserves_live_lease_fencing_until_the_owner_continues() {
    let root = TempRoot::new("wal-live-lease");
    let store = open_store(&root);
    admit_workflow(&store);
    let run = start_run(&store, "wal-live-lease-key");
    let claimed = store
        .claim_next_command(&run.run_id, "worker-a", now_ms() + 60_000)
        .expect("the claim transaction succeeds")
        .expect("one command is claimable");
    let counts_before_rejection = table_counts(&store);

    let wrong_owner = store
        .apply_owned_event(
            &run.run_id,
            "worker-b",
            ReducerEvent::CommandStarted {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
            },
        )
        .expect_err("a competing claimant must not start a live leased command");
    assert!(
        format!("{wrong_owner:#}").contains("strategy_lease_lost"),
        "the rejection is lease fencing, not an unrelated failure: {wrong_owner:#}"
    );
    assert_eq!(
        table_counts(&store),
        counts_before_rejection,
        "a fenced event must roll back without persisting a transition"
    );

    drop(store);
    let reopened = open_store(&root);
    let persisted = reopened.run(&run.run_id).expect("the claimed run reloads");
    assert_eq!(
        persisted.commands[&claimed.id].status,
        CommandStatus::Claimed
    );
    assert!(
        !reopened
            .recover_next_expired_command(&run.run_id)
            .expect("recovery evaluation succeeds"),
        "an unexpired lease survives host replacement and is never preempted as abandoned"
    );
    let wrong_owner_after_restart = reopened
        .apply_owned_event(
            &run.run_id,
            "worker-b",
            ReducerEvent::CommandStarted {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
            },
        )
        .expect_err("lease fencing must survive reopening the store");
    assert!(format!("{wrong_owner_after_restart:#}").contains("strategy_lease_lost"));

    let started = reopened
        .apply_owned_event(
            &run.run_id,
            "worker-a",
            ReducerEvent::CommandStarted {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
            },
        )
        .expect("the recorded owner continues the command");
    assert_eq!(started.commands[&claimed.id].status, CommandStatus::Running);

    drop(reopened);
    let continuation = open_store(&root);
    let continued = continuation
        .run(&run.run_id)
        .expect("the running command reloads");
    assert_eq!(
        continued.commands[&claimed.id].status,
        CommandStatus::Running
    );
    assert!(
        !continued
            .commands
            .values()
            .any(|command| command.attempt == 2),
        "restart continuation must not replay an in-flight effect as a second attempt"
    );

    let completed = continuation
        .apply_owned_event(
            &run.run_id,
            "worker-a",
            ReducerEvent::CommandSucceeded {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
                output: json!({"ok": true}),
            },
        )
        .expect("the owner settles its own leased command");
    assert_eq!(completed.status, StrategyRunStatus::Completed);
}

#[test]
fn wal_restart_recovers_an_expired_running_effect_once_without_replay() {
    let root = TempRoot::new("wal-expired-lease");
    let store = open_store(&root);
    admit_workflow(&store);
    let run = start_run(&store, "wal-expired-lease-key");
    let claimed = store
        .claim_next_command(&run.run_id, "worker-a", now_ms() + 60_000)
        .expect("the claim transaction succeeds")
        .expect("one command is claimable");
    store
        .apply_owned_event(
            &run.run_id,
            "worker-a",
            ReducerEvent::CommandStarted {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
            },
        )
        .expect("the owner starts the command");

    // Persist lease expiry, then drop and reopen the store before recovery: the
    // replacement process must reconstruct the same interrupted state from the
    // SQLite files rather than from memory.
    store
        .with_connection(|connection| {
            connection.execute(
                "UPDATE strategy_commands SET lease_until=0 WHERE command_id=?1",
                [claimed.id.as_str()],
            )?;
            Ok(())
        })
        .expect("the expiry fixture writes to disk");
    drop(store);

    let reopened = open_store(&root);
    let interrupted = reopened
        .run(&run.run_id)
        .expect("the interrupted run reloads");
    assert_eq!(
        interrupted.commands[&claimed.id].status,
        CommandStatus::Running
    );
    assert!(
        reopened
            .recover_next_expired_command(&run.run_id)
            .expect("the expired claim is recoverable")
    );
    let recovered = reopened
        .run(&run.run_id)
        .expect("the recovered run reloads");
    assert_eq!(recovered.status, StrategyRunStatus::CancelInDoubt);
    assert_eq!(
        recovered.commands[&claimed.id].status,
        CommandStatus::InDoubt
    );
    assert!(
        !recovered
            .commands
            .values()
            .any(|command| command.attempt == 2),
        "an in-flight effect with unknown outcome must not be retried"
    );
    let counts_after_recovery = table_counts(&reopened);

    drop(reopened);
    let verification = open_store(&root);
    assert_eq!(
        verification
            .run(&run.run_id)
            .expect("the fenced state reloads"),
        recovered,
        "recovery state must itself survive another restart"
    );
    assert!(
        !verification
            .recover_next_expired_command(&run.run_id)
            .expect("recovery remains idempotent"),
        "expired-lease recovery must be applied once"
    );

    let settled = verification
        .apply_owned_event(
            &run.run_id,
            "worker-a",
            ReducerEvent::CommandSucceeded {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
                output: json!({"late": true}),
            },
        )
        .expect("a verified late completion settles the in-doubt effect");
    assert_eq!(settled.status, StrategyRunStatus::Completed);
    assert_eq!(
        settled.commands[&claimed.id].status,
        CommandStatus::Succeeded
    );
    assert!(
        !settled
            .commands
            .values()
            .any(|command| command.attempt == 2),
        "settling the interrupted effect must not create a replacement attempt"
    );
    let counts_after_settlement = table_counts(&verification);
    assert!(
        counts_after_settlement.2 > counts_after_recovery.2,
        "the first verified settlement commits a durable reducer event"
    );

    let replayed = verification
        .apply_owned_event(
            &run.run_id,
            "worker-a",
            ReducerEvent::CommandSucceeded {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
                output: json!({"late": true}),
            },
        )
        .expect("an exact settlement replay is idempotent");
    assert_eq!(replayed, settled);
    assert_eq!(
        table_counts(&verification),
        counts_after_settlement,
        "replaying the verified result must not append state, commands, or events"
    );

    let conflicting = verification
        .apply_owned_event(
            &run.run_id,
            "worker-a",
            ReducerEvent::CommandSucceeded {
                command_id: claimed.id.clone(),
                attempt_token: claimed.attempt_token.clone(),
                output: json!({"late": false}),
            },
        )
        .expect_err("a conflicting report must not rewrite the settled effect");
    assert!(
        format!("{conflicting:#}").contains("strategy_callback_conflict"),
        "the conflicting completion is rejected by the reducer fence: {conflicting:#}"
    );
    assert_eq!(
        verification
            .run(&run.run_id)
            .expect("the rejected completion rolls back"),
        settled
    );
    assert_eq!(
        table_counts(&verification),
        counts_after_settlement,
        "a conflicting completion must not append state, commands, or events"
    );
}
