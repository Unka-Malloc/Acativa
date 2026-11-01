use acativa::store::{StoreDialect, StrategyStore, schema_sql};
use acativa::util::{ensure_private_dir, harden_private_path, sqlite_contract};
use acativa::{
    ActorSlot, CommandStatus, FailureClass, GraphState, GraphStateKind, ReducerEvent, RetryPolicy,
    RunCommand, RunSnapshot, StrategyRunStatus, Transition, TransitionEvent, TransitionMode,
    WorkflowDefinition, WorkflowLimits, WorkflowMetadata,
};
use rusqlite::{Connection, OpenFlags, types::Value as SqlValue};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const REVISION: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CLAIMANT: &str = "synthetic-host";

struct DatabaseFixture {
    root: PathBuf,
    path: PathBuf,
}

impl DatabaseFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("acativa-shared-test-{}", Uuid::new_v4()));
        ensure_private_dir(&root).unwrap();
        let fixture = Self {
            path: root.join("host.sqlite3"),
            root,
        };
        let connection = Connection::open(&fixture.path).unwrap();
        connection.execute_batch(&schema_sql().unwrap()).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE host_owned(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO host_owned VALUES ('synthetic-key', 'synthetic-value');
                 PRAGMA user_version=73;",
            )
            .unwrap();
        harden_private_path(&fixture.path).unwrap();
        fixture
    }

    fn connection(&self) -> Connection {
        Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap()
    }

    fn open(&self) -> StrategyStore {
        StrategyStore::open_existing_database(&self.path, &StoreDialect::generic()).unwrap()
    }
}

impl Drop for DatabaseFixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn workflow() -> WorkflowDefinition {
    let state = |id: &str, kind, binding: Option<&str>| GraphState {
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
    };
    WorkflowDefinition {
        schema: acativa::GENERIC_WORKFLOW_SCHEMA.into(),
        metadata: WorkflowMetadata {
            id: "shared-store-fixture".into(),
            name: "Shared store fixture".into(),
            version: "1".into(),
            description: String::new(),
        },
        limits: WorkflowLimits {
            max_attempts: 1,
            ..WorkflowLimits::default()
        },
        actor_slots: vec![ActorSlot::required_actor("worker", "Worker")],
        runtimes: vec![],
        worksets: vec![],
        initial: "work".into(),
        states: vec![
            state("work", GraphStateKind::Actor, Some("worker")),
            state("done", GraphStateKind::Succeed, None),
            state("failed", GraphStateKind::Fail, None),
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
                to: "failed".into(),
                event: TransitionEvent::Failure,
                mode: TransitionMode::Flow,
                guard: None,
            },
        ],
    }
}

fn start_run(store: &StrategyStore) -> String {
    store
        .register_definition(REVISION, REVISION, &workflow(), 1, 1)
        .unwrap();
    store
        .update_binding(REVISION, "worker", "agent:synthetic", "", "", None)
        .unwrap();
    let preview = store.authorization_preview(REVISION).unwrap();
    store
        .grant_authorization(REVISION, &preview.authorization_digest)
        .unwrap();
    store
        .start_run(REVISION, json!({}), "synthetic-run", None, None)
        .unwrap()
        .run_id
}

fn claim(store: &StrategyStore, run_id: &str) -> RunCommand {
    assert_eq!(store.next_claim_expiry(run_id).unwrap(), None);
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 600_000;
    let command = store
        .claim_next_command(run_id, CLAIMANT, expiry)
        .unwrap()
        .unwrap();
    assert_eq!(store.next_claim_expiry(run_id).unwrap(), Some(expiry));
    assert_eq!(
        store.next_claim_expiry("unrelated-synthetic-run").unwrap(),
        None
    );
    command
}

fn start_command(store: &StrategyStore, run_id: &str) -> RunCommand {
    let command = claim(store, run_id);
    let expiry = store.next_claim_expiry(run_id).unwrap();
    store
        .apply_owned_event(
            run_id,
            CLAIMANT,
            ReducerEvent::CommandStarted {
                command_id: command.id.clone(),
                attempt_token: command.attempt_token.clone(),
            },
        )
        .unwrap();
    assert_eq!(store.next_claim_expiry(run_id).unwrap(), expiry);
    command
}

fn success(command: &RunCommand) -> ReducerEvent {
    ReducerEvent::CommandSucceeded {
        command_id: command.id.clone(),
        attempt_token: command.attempt_token.clone(),
        output: json!({"synthetic": "result"}),
    }
}

fn durable_state(store: &StrategyStore) -> Vec<Vec<Vec<SqlValue>>> {
    store
        .with_connection(|connection| {
            let mut state = Vec::new();
            for table in [
                "strategy_runs",
                "strategy_run_events",
                "strategy_commands",
                "strategy_command_receipts",
                "workflow_transition_intents",
            ] {
                let mut statement =
                    connection.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
                let columns = statement.column_count();
                state.push(
                    statement
                        .query_map([], |row| (0..columns).map(|index| row.get(index)).collect())?
                        .collect::<rusqlite::Result<Vec<Vec<SqlValue>>>>()?,
                );
            }
            Ok(state)
        })
        .unwrap()
}

fn assert_refused_unchanged(
    store: &StrategyStore,
    run_id: &str,
    event: ReducerEvent,
    receipt: Value,
    expected: &str,
) {
    let before = durable_state(store);
    let error = store
        .apply_owned_event_with_receipt(run_id, CLAIMANT, event, receipt)
        .unwrap_err();
    assert_eq!(error.to_string(), expected);
    assert_eq!(durable_state(store), before);
}

#[test]
fn exported_schema_round_trips_canonical_layouts_and_seed_rows() {
    let canonical = StrategyStore::open_in_memory().unwrap();
    let exported = schema_sql().unwrap();
    assert!(!exported.contains("user_version"));
    assert!(!exported.contains("BEGIN"));
    let restored = Connection::open_in_memory().unwrap();
    restored.execute_batch(&exported).unwrap();
    canonical
        .with_connection(|reference| {
            let tables = sqlite_contract::tables(reference)?;
            assert_eq!(sqlite_contract::tables(&restored)?, tables);
            assert!(
                tables
                    .iter()
                    .any(|table| table == "strategy_command_receipts")
            );
            for table in tables {
                sqlite_contract::validate_table(&restored, reference, &table, None, &[])?;
            }
            for table in [
                "strategy_meta",
                "workflow_store_meta",
                "workflow_queue_meta",
            ] {
                let query = format!("SELECT quote(key), quote(value) FROM {table} ORDER BY key");
                let seed_rows =
                    |connection: &Connection| -> rusqlite::Result<Vec<(String, String)>> {
                        connection
                            .prepare(&query)?
                            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                            .collect()
                    };
                let expected = seed_rows(reference)?;
                assert!(!expected.is_empty());
                assert_eq!(seed_rows(&restored)?, expected);
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn existing_database_accepts_full_shape_without_changing_host_data_or_version() {
    let fixture = DatabaseFixture::new();
    let before = fs::read(&fixture.path).unwrap();
    let permissions = fs::metadata(&fixture.path).unwrap().permissions();
    let store = fixture.open();
    assert_eq!(store.db_path(), fixture.path);
    assert_eq!(fs::read(&fixture.path).unwrap(), before);
    assert_eq!(
        fs::metadata(&fixture.path).unwrap().permissions(),
        permissions
    );
    let run_id = start_run(&store);
    assert_eq!(
        store.run(&run_id).unwrap().status,
        StrategyRunStatus::Running
    );
    let connection = fixture.connection();
    let host_rows: Vec<(String, String)> = connection
        .prepare("SELECT key, value FROM host_owned")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        host_rows,
        vec![("synthetic-key".into(), "synthetic-value".into())]
    );
    assert_eq!(
        connection
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        73
    );
}

#[test]
fn missing_database_is_never_created() {
    let fixture = DatabaseFixture::new();
    for missing in [
        fixture.root.join("absent.sqlite3"),
        fixture.root.join("missing").join("absent.sqlite3"),
    ] {
        assert!(StrategyStore::open_existing_database(&missing, &StoreDialect::generic()).is_err());
        assert!(!missing.exists());
    }
    assert!(!fixture.root.join("missing").exists());
}

#[test]
fn existing_database_requires_auxiliary_tables_without_repair() {
    for table in ["workflow_queue", "strategy_command_receipts"] {
        let fixture = DatabaseFixture::new();
        fixture
            .connection()
            .execute_batch(&format!("DROP TABLE {table}"))
            .unwrap();
        let before = fs::read(&fixture.path).unwrap();
        assert!(
            StrategyStore::open_existing_database(&fixture.path, &StoreDialect::generic()).is_err()
        );
        assert_eq!(fs::read(&fixture.path).unwrap(), before);
        assert!(
            !sqlite_contract::tables(&fixture.connection())
                .unwrap()
                .contains(&table.into())
        );
    }
}

#[test]
fn foreign_meta_version_is_refused_without_writes() {
    let fixture = DatabaseFixture::new();
    fixture
        .connection()
        .execute(
            "UPDATE strategy_meta SET value='foreign-fixture' WHERE key='version'",
            [],
        )
        .unwrap();
    let before = fs::read(&fixture.path).unwrap();
    let error =
        StrategyStore::open_existing_database(&fixture.path, &StoreDialect::generic()).unwrap_err();
    assert_eq!(error.to_string(), "unsupported_state_shape");
    assert_eq!(fs::read(&fixture.path).unwrap(), before);
}

#[test]
fn removed_shared_database_is_not_recreated_by_later_calls() {
    let fixture = DatabaseFixture::new();
    let store = fixture.open();
    fs::remove_file(&fixture.path).unwrap();
    assert_eq!(
        store
            .next_claim_expiry("synthetic-run")
            .unwrap_err()
            .to_string(),
        "strategy_database_open_failed"
    );
    assert!(!fixture.path.exists());
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 0);
}

#[test]
fn success_and_permanent_failure_receipts_are_immutable_and_durable() {
    for succeeded in [true, false] {
        let fixture = DatabaseFixture::new();
        let store = fixture.open();
        let run_id = start_run(&store);
        let command = start_command(&store, &run_id);
        assert_eq!(
            store
                .command_receipt(&run_id, &command.id, &command.attempt_token)
                .unwrap(),
            None
        );
        let event = if succeeded {
            success(&command)
        } else {
            ReducerEvent::CommandFailed {
                command_id: command.id.clone(),
                attempt_token: command.attempt_token.clone(),
                class: FailureClass::Permanent,
                code: "synthetic_failure".into(),
            }
        };
        let receipt = json!({"syntheticReceipt": {"succeeded": succeeded}});
        let settled = store
            .apply_owned_event_with_receipt(&run_id, CLAIMANT, event.clone(), receipt.clone())
            .unwrap();
        assert_eq!(
            settled.status,
            if succeeded {
                StrategyRunStatus::Completed
            } else {
                StrategyRunStatus::Failed
            }
        );
        assert_eq!(
            settled.commands[&command.id].status,
            if succeeded {
                CommandStatus::Succeeded
            } else {
                CommandStatus::Failed
            }
        );
        assert_eq!(store.next_claim_expiry(&run_id).unwrap(), None);
        let committed = durable_state(&store);
        assert_eq!(
            store
                .apply_owned_event_with_receipt(&run_id, CLAIMANT, event.clone(), receipt.clone())
                .unwrap(),
            settled
        );
        assert_eq!(durable_state(&store), committed);
        assert_refused_unchanged(
            &store,
            &run_id,
            event.clone(),
            json!({"different": "receipt"}),
            "strategy_receipt_conflict",
        );
        let mut stale = command.clone();
        stale.attempt_token = "synthetic-stale-token".into();
        assert_refused_unchanged(
            &store,
            &run_id,
            success(&stale),
            receipt.clone(),
            "strategy_callback_stale",
        );
        drop(store);
        let reopened = fixture.open();
        assert_eq!(
            reopened
                .command_receipt(&run_id, &command.id, &command.attempt_token)
                .unwrap(),
            Some(receipt.clone())
        );
        assert_eq!(
            reopened
                .command_receipt(&run_id, &command.id, "synthetic-stale-token")
                .unwrap(),
            None
        );
        assert_eq!(
            reopened
                .apply_owned_event_with_receipt(&run_id, CLAIMANT, event, receipt)
                .unwrap(),
            settled
        );
        assert_eq!(durable_state(&reopened), committed);
    }
}

#[test]
fn receipt_insert_failure_rolls_back_the_entire_transition() {
    let fixture = DatabaseFixture::new();
    let store = fixture.open();
    let run_id = start_run(&store);
    let command = start_command(&store, &run_id);
    fixture
        .connection()
        .execute_batch(
            "CREATE TRIGGER fixture_receipt_abort BEFORE INSERT ON strategy_command_receipts
             BEGIN SELECT RAISE(ABORT, 'synthetic_receipt_abort'); END;",
        )
        .unwrap();
    assert_refused_unchanged(
        &store,
        &run_id,
        success(&command),
        json!({"synthetic": true}),
        "synthetic_receipt_abort",
    );
    assert_eq!(
        store
            .command_receipt(&run_id, &command.id, &command.attempt_token)
            .unwrap(),
        None
    );
    fixture
        .connection()
        .execute_batch("DROP TRIGGER fixture_receipt_abort")
        .unwrap();
    let settled = store
        .apply_owned_event_with_receipt(
            &run_id,
            CLAIMANT,
            success(&command),
            json!({"synthetic": true}),
        )
        .unwrap();
    assert_eq!(settled.status, StrategyRunStatus::Completed);
    assert_eq!(
        store
            .command_receipt(&run_id, &command.id, &command.attempt_token)
            .unwrap(),
        Some(json!({"synthetic": true}))
    );
}

#[test]
fn receipt_cannot_be_retrofitted_onto_a_plain_completion() {
    let fixture = DatabaseFixture::new();
    let store = fixture.open();
    let run_id = start_run(&store);
    let command = start_command(&store, &run_id);
    store
        .apply_owned_event(&run_id, CLAIMANT, success(&command))
        .unwrap();
    assert_refused_unchanged(
        &store,
        &run_id,
        success(&command),
        json!({"synthetic": true}),
        "strategy_receipt_missing",
    );
}

#[test]
fn applied_event_checks_existing_receipt_by_json_value() {
    let fixture = DatabaseFixture::new();
    let store = fixture.open();
    let run_id = start_run(&store);
    let command = start_command(&store, &run_id);
    fixture
        .connection()
        .execute(
            "INSERT INTO strategy_command_receipts(run_id, command_id, attempt_token, receipt_json)
             VALUES (?1, ?2, ?3, ?4)",
            [
                &run_id,
                &command.id,
                &command.attempt_token,
                r#"{"synthetic":false}"#,
            ],
        )
        .unwrap();
    assert_refused_unchanged(
        &store,
        &run_id,
        success(&command),
        json!({"synthetic": true}),
        "strategy_receipt_conflict",
    );
    fixture
        .connection()
        .execute(
            "UPDATE strategy_command_receipts SET receipt_json=' { \"synthetic\" : true } '",
            [],
        )
        .unwrap();
    let settled = store
        .apply_owned_event_with_receipt(
            &run_id,
            CLAIMANT,
            success(&command),
            json!({"synthetic": true}),
        )
        .unwrap();
    assert_eq!(settled.status, StrategyRunStatus::Completed);
}

#[test]
fn receipts_require_authenticated_outcomes_not_nonterminal_events_or_claim_release() {
    let fixture = DatabaseFixture::new();
    let store = fixture.open();
    let run_id = start_run(&store);
    assert_refused_unchanged(
        &store,
        &run_id,
        ReducerEvent::CancelRequested,
        json!({}),
        "strategy_receipt_event_invalid",
    );
    let command = claim(&store, &run_id);
    assert_refused_unchanged(
        &store,
        &run_id,
        ReducerEvent::CommandStarted {
            command_id: command.id.clone(),
            attempt_token: command.attempt_token.clone(),
        },
        json!({}),
        "strategy_receipt_event_invalid",
    );
    let before = durable_state(&store);
    assert_eq!(
        store
            .apply_owned_event_with_receipt(
                &run_id,
                "other-synthetic-host",
                success(&command),
                json!({})
            )
            .unwrap_err()
            .to_string(),
        "strategy_lease_lost"
    );
    assert_eq!(durable_state(&store), before);
    // An expired-claim failure is a settled outcome like any other: the
    // event commits the attempt's failure and its receipt, it does not
    // release the claim back to pending.
    let release: RunSnapshot = store
        .apply_owned_event_with_receipt(
            &run_id,
            CLAIMANT,
            ReducerEvent::CommandFailed {
                command_id: command.id.clone(),
                attempt_token: command.attempt_token.clone(),
                class: FailureClass::Transient,
                code: acativa::LEASE_EXPIRED_BEFORE_START_CODE.into(),
            },
            json!({"released": true}),
        )
        .unwrap();
    assert_eq!(release.commands[&command.id].status, CommandStatus::Failed);
    assert_eq!(release.status, StrategyRunStatus::Failed);
    assert_eq!(
        store
            .command_receipt(&run_id, &command.id, &command.attempt_token)
            .unwrap(),
        Some(json!({"released": true}))
    );
}

#[test]
fn cancel_doubt_positions_settle_on_late_results_and_replay_idempotently() {
    for acknowledged in [true, false] {
        let fixture = DatabaseFixture::new();
        let store = fixture.open();
        let run_id = start_run(&store);
        let command = start_command(&store, &run_id);
        store
            .apply_event(&run_id, ReducerEvent::CancelRequested)
            .unwrap();
        assert_eq!(store.next_claim_expiry(&run_id).unwrap(), None);
        let cancellation = |acknowledged: bool, attempt_token: &str| {
            if acknowledged {
                ReducerEvent::CancellationAcknowledged {
                    command_id: command.id.clone(),
                    attempt_token: attempt_token.to_owned(),
                }
            } else {
                ReducerEvent::CancellationUnknown {
                    command_id: command.id.clone(),
                    attempt_token: attempt_token.to_owned(),
                }
            }
        };
        let event = cancellation(acknowledged, &command.attempt_token);
        let receipt = json!({"syntheticCancellation": acknowledged});
        let settled: RunSnapshot = store
            .apply_owned_event_with_receipt(&run_id, CLAIMANT, event.clone(), receipt.clone())
            .unwrap();
        assert_eq!(
            settled.status,
            if acknowledged {
                StrategyRunStatus::Cancelled
            } else {
                StrategyRunStatus::CancelInDoubt
            }
        );
        assert_eq!(
            settled.commands[&command.id].status,
            if acknowledged {
                CommandStatus::Cancelled
            } else {
                CommandStatus::InDoubt
            }
        );
        assert_eq!(
            store
                .command_receipt(&run_id, &command.id, &command.attempt_token)
                .unwrap(),
            Some(receipt.clone())
        );
        let committed = durable_state(&store);
        assert_eq!(
            store
                .apply_owned_event_with_receipt(&run_id, CLAIMANT, event.clone(), receipt.clone())
                .unwrap(),
            settled
        );
        assert_eq!(durable_state(&store), committed);
        assert_refused_unchanged(
            &store,
            &run_id,
            event,
            json!({"different": "receipt"}),
            "strategy_receipt_conflict",
        );
        assert_refused_unchanged(
            &store,
            &run_id,
            cancellation(acknowledged, "synthetic-stale-token"),
            receipt.clone(),
            "strategy_callback_stale",
        );
        if acknowledged {
            assert_refused_unchanged(
                &store,
                &run_id,
                cancellation(false, &command.attempt_token),
                receipt.clone(),
                "strategy_callback_conflict",
            );
            assert_refused_unchanged(
                &store,
                &run_id,
                success(&command),
                receipt.clone(),
                "strategy_callback_conflict",
            );
            assert_eq!(store.run(&run_id).unwrap(), settled);
            assert_eq!(
                store
                    .command_receipt(&run_id, &command.id, &command.attempt_token)
                    .unwrap(),
                Some(receipt)
            );
            assert_eq!(durable_state(&store), committed);
        } else {
            // The cancel-doubt shape: a verified outcome on the in-doubt
            // position settles it instead of being refused — the
            // acknowledgement reports the effect provably did not run,
            // the position lands `Cancelled`, and the cancelling run
            // finalises. Further reports meet a terminal command.
            let resolved: RunSnapshot = store
                .apply_owned_event_with_receipt(
                    &run_id,
                    CLAIMANT,
                    cancellation(true, &command.attempt_token),
                    receipt.clone(),
                )
                .unwrap();
            assert_eq!(
                resolved.commands[&command.id].status,
                CommandStatus::Cancelled
            );
            assert_eq!(resolved.status, StrategyRunStatus::Cancelled);
            assert_refused_unchanged(
                &store,
                &run_id,
                success(&command),
                receipt.clone(),
                "strategy_callback_conflict",
            );
        }
    }
}

#[test]
fn natural_doubt_positions_settle_on_late_results_and_replay_idempotently() {
    let fixture = DatabaseFixture::new();
    let store = fixture.open();
    let run_id = start_run(&store);
    let command = start_command(&store, &run_id);
    let lease_until = store.next_claim_expiry(&run_id).unwrap().unwrap();
    let failure = |class, code: &str, attempt_token: &str| ReducerEvent::CommandFailed {
        command_id: command.id.clone(),
        attempt_token: attempt_token.to_owned(),
        class,
        code: code.to_owned(),
    };
    let event = failure(
        FailureClass::InDoubt,
        "synthetic_outcome_unknown",
        &command.attempt_token,
    );
    let receipt = json!({"syntheticPartial": {"completed": 1, "outcome": null}});
    let settled = store
        .apply_owned_event_with_receipt(&run_id, CLAIMANT, event.clone(), receipt.clone())
        .unwrap();
    assert_eq!(settled.status, StrategyRunStatus::CancelInDoubt);
    assert_eq!(settled.commands[&command.id].status, CommandStatus::InDoubt);
    assert_eq!(
        settled.commands[&command.id].failure_class,
        Some(FailureClass::InDoubt)
    );
    assert_eq!(
        settled.commands[&command.id].failure_code.as_deref(),
        Some("synthetic_outcome_unknown")
    );
    let committed = durable_state(&store);
    assert_eq!(
        store
            .apply_owned_event_with_receipt(&run_id, CLAIMANT, event.clone(), receipt.clone())
            .unwrap(),
        settled
    );
    assert_eq!(durable_state(&store), committed);
    // Reporting the outcome as still unknowable changes nothing, whatever
    // code it carries: the position stays in doubt and the run's durable
    // state is untouched.
    let still_unknown = store
        .apply_owned_event_with_receipt(
            &run_id,
            CLAIMANT,
            failure(
                FailureClass::InDoubt,
                "synthetic_different_outcome",
                &command.attempt_token,
            ),
            receipt.clone(),
        )
        .unwrap();
    assert_eq!(
        still_unknown.commands[&command.id].status,
        CommandStatus::InDoubt
    );
    assert_eq!(still_unknown.status, StrategyRunStatus::CancelInDoubt);
    assert_eq!(durable_state(&store), committed);
    // The natural-doubt shape — no cancel was ever requested: a verified
    // report settles the position to the reported terminal and the run
    // follows that outcome through the declared failure edge, leaving
    // `CancelInDoubt` for `Failed`. Further reports on the now-terminal
    // command conflict as usual.
    let resolved = store
        .apply_owned_event_with_receipt(
            &run_id,
            CLAIMANT,
            failure(
                FailureClass::Permanent,
                "synthetic_outcome_unknown",
                &command.attempt_token,
            ),
            receipt.clone(),
        )
        .unwrap();
    assert_eq!(resolved.commands[&command.id].status, CommandStatus::Failed);
    assert_eq!(resolved.status, StrategyRunStatus::Failed);
    assert_refused_unchanged(
        &store,
        &run_id,
        success(&command),
        receipt.clone(),
        "strategy_callback_conflict",
    );
    // Once the position is terminal, replays of the doubt-creating event
    // meet the callback contract rather than the receipt one.
    assert_refused_unchanged(
        &store,
        &run_id,
        event,
        json!({"different": "receipt"}),
        "strategy_callback_conflict",
    );
    assert_refused_unchanged(
        &store,
        &run_id,
        failure(
            FailureClass::InDoubt,
            "synthetic_outcome_unknown",
            "synthetic-stale-token",
        ),
        receipt.clone(),
        "strategy_callback_stale",
    );
    assert_refused_unchanged(
        &store,
        &run_id,
        ReducerEvent::CancellationUnknown {
            command_id: command.id.clone(),
            attempt_token: command.attempt_token.clone(),
        },
        receipt.clone(),
        "strategy_callback_conflict",
    );
    assert_eq!(store.next_claim_expiry(&run_id).unwrap(), None);
    assert_eq!(
        store
            .claim_next_command(&run_id, CLAIMANT, lease_until)
            .unwrap(),
        None
    );
    assert_eq!(store.run(&run_id).unwrap(), resolved);
    assert_eq!(
        store
            .command_receipt(&run_id, &command.id, &command.attempt_token)
            .unwrap(),
        Some(receipt)
    );
}
