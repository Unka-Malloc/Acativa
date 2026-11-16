use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use super::{
    BindingCandidate, BindingValue, StrategyAuthorization, StrategyDefinition,
    StrategyDefinitionSummary, StrategyDiagnostic, StrategyProjection,
};
use crate::util::file_security;
use crate::util::sqlite_contract;
use crate::{
    CommandStatus, FailureClass, LEASE_EXPIRED_BEFORE_START_CODE, ReducerEvent, RunCommand,
    RunSnapshot, StrategyRunStatus, WorkflowDefinition, compile_workflow, reduce,
};

const DATABASE_FILE: &str = "strategies.sqlite3";

/// The persisted meta version of this build's strategy schema. It is `1`:
/// the engine owns no legacy layout, so any other value is a foreign or
/// future database and is refused rather than repaired.
const META_VERSION: &str = "1";

/// The ceiling [`StrategyStore::prune`] keep bounds are validated against:
/// retention stays bounded by contract, not by configuration accident.
pub const PRUNE_KEEP_CEILING: u64 = 8_192;

/// The per-terminal-run event-log prune shared by `prune_terminal_events`
/// and [`StrategyStore::prune`]: rows older than the newest `?1` sequences
/// of their terminal run go; everything at or above that watermark stays.
const TERMINAL_EVENT_PRUNE_SQL: &str = "DELETE FROM strategy_run_events
     WHERE run_id IN (SELECT run_id FROM strategy_runs WHERE terminal=1)
       AND sequence < COALESCE(
           (SELECT MIN(sequence) FROM (
               SELECT sequence FROM strategy_run_events retained
               WHERE retained.run_id = strategy_run_events.run_id
               ORDER BY sequence DESC LIMIT ?1)),
           9223372036854775807)";

/// The doomed-run set [`StrategyStore::prune`] deletes: terminal runs beyond
/// the newest `?1`-run window that own no command whose effect may still be
/// in flight. `claimed`, `running`, `cancel-requested` and `in-doubt` rows
/// are unresolved provider calls — like the usage ledger's reserved/unknown
/// reservations they survive their run's prune, so a late result still has
/// the durable record it settles against and the maintenance reader keeps
/// reporting the blocker.
const DOOMED_RUNS_SQL: &str = "SELECT run_id FROM strategy_runs
     WHERE terminal=1
       AND run_id NOT IN (
           SELECT run_id FROM strategy_runs WHERE terminal=1
           ORDER BY updated_at DESC, run_id ASC LIMIT ?1)
       AND NOT EXISTS (
           SELECT 1 FROM strategy_commands
           WHERE strategy_commands.run_id = strategy_runs.run_id
             AND status IN ('claimed', 'running', 'cancel-requested', 'in-doubt'))";

/// What [`StrategyStore::prune`] removed, for the host's maintenance ledger.
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneReport {
    /// Terminal runs deleted, with their command rows, receipts and events.
    pub runs_pruned: u64,
    /// Event rows dropped from the terminal runs that were retained.
    pub events_pruned: u64,
    /// Receipts that left with the pruned runs.
    pub receipts_pruned: u64,
    /// Run-scoped ephemeral definitions left with no run, removed.
    pub definitions_pruned: u64,
    /// Transition intents deleted because their run no longer exists.
    pub intents_pruned: u64,
    /// Whether the file was checkpointed and vacuumed afterwards.
    pub vacuumed: bool,
}

/// The host-bound identity of one strategy database.
///
/// Everything persisted that names the host arrives here: the state directory
/// under the portable root, the schema stamped onto projection documents, the
/// workflow schema admitted definitions compile under, and the
/// ephemeral-definition id prefix the host reserves. The engine owns the table
/// names and the strategy vocabulary; the host owns these values.
#[derive(Clone, Debug)]
pub struct StoreDialect {
    /// Directory under the host's portable root that owns `strategies.sqlite3`.
    pub state_root: String,
    /// The schema stamped onto every [`StrategyProjection`] this store
    /// projects.
    pub projection_schema: crate::SchemaId,
    /// The workflow schema identity every admitted definition compiles under.
    pub workflow_schema: crate::SchemaId,
    /// The id prefix the host reserves for ephemeral definitions it creates
    /// inside one run rather than imports. `None` admits no ephemeral
    /// definition at all.
    pub ephemeral_definition_prefix: Option<String>,
}

impl StoreDialect {
    /// The dialect this crate's own fixtures and tests use. It is the
    /// engine's generic identity, not a product's: a host binds its own
    /// values at the same parameters.
    pub fn generic() -> Self {
        Self {
            state_root: "client-state/acativa".to_owned(),
            projection_schema: crate::SchemaId::new(crate::GENERIC_PROJECTION_SCHEMA),
            workflow_schema: crate::SchemaId::new(crate::GENERIC_WORKFLOW_SCHEMA),
            ephemeral_definition_prefix: Some("acativa-temporary".to_owned()),
        }
    }

    /// The directory under `portable_root` this dialect's database owns.
    pub fn state_dir(&self, portable_root: &Path) -> PathBuf {
        portable_root.join(&self.state_root)
    }
}

/// Removes an in-memory store's private scratch directory once the last
/// handle drops. Each clone shares the guard, so the directory outlives every
/// connection and is reclaimed when the store itself is gone.
#[derive(Debug)]
struct ScratchDir {
    path: PathBuf,
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Debug)]
pub struct StrategyStore {
    db_path: PathBuf,
    dialect: StoreDialect,
    open_flags: rusqlite::OpenFlags,
    /// Held only for its `Drop`: the private scratch directory of an
    /// in-memory store is removed when the last handle goes away.
    #[allow(dead_code)]
    scratch_dir: Option<std::sync::Arc<ScratchDir>>,
    /// Transition intents persist by default: they are the durable outbox
    /// a `TransitionDecorator` reconciles, including transitions committed
    /// before the decorator attached. A host that will never attach an
    /// observer disables the outbox explicitly through
    /// `suppress_transition_intents`.
    transition_intents: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The project-scoped cooldown a quota-blocked run arms for its
    /// `context_id`; zero disables the durable gate.
    quota_cooldown_ms: i64,
}

impl StrategyStore {
    /// Open this dialect's database under `portable_root`, creating it when it
    /// does not exist. An existing file must carry this build's schema exactly:
    /// the engine owns no legacy layout, so a foreign version is refused rather
    /// than repaired.
    pub fn open(portable_root: &Path, dialect: &StoreDialect) -> Result<Self> {
        let root = dialect.state_dir(portable_root);
        let db_path = root.join(DATABASE_FILE);
        preflight_existing_store(&db_path)?;
        if let Some(parent) = root.parent() {
            file_security::ensure_private_dir(parent)?;
        }
        file_security::ensure_private_dir(&root)?;
        let existed = db_path.exists();
        let store = Self {
            db_path,
            dialect: dialect.clone(),
            open_flags: rusqlite::OpenFlags::default(),
            scratch_dir: None,
            transition_intents: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            quota_cooldown_ms: super::quota::DEFAULT_CONTEXT_QUOTA_COOLDOWN_MS,
        };
        store.with_connection(|connection| {
            if existed {
                validate_current_schema(connection)
            } else {
                initialize_schema(connection)
            }
        })?;
        file_security::harden_private_path(&store.db_path)?;
        Ok(store)
    }

    pub fn open_existing_database(path: &Path, dialect: &StoreDialect) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "unsupported_state_shape"
        );
        preflight_existing_store(path)?;
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut reference = Connection::open_in_memory()?;
        initialize_schema(&mut reference)?;
        for table in sqlite_contract::tables(&reference)? {
            // The cooldown gate is created on demand by its owner, so a
            // host-prepared database that predates it is still a valid input.
            if table == super::quota::TABLE {
                continue;
            }
            sqlite_contract::validate_table(&connection, &reference, &table, None, &[])?;
        }
        Ok(Self {
            db_path: path.to_owned(),
            dialect: dialect.clone(),
            scratch_dir: None,
            transition_intents: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            open_flags: rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            quota_cooldown_ms: super::quota::DEFAULT_CONTEXT_QUOTA_COOLDOWN_MS,
        })
    }

    /// An in-memory store under this crate's generic dialect, for tests and
    /// hosts that do not need durability.
    pub fn open_in_memory() -> Result<Self> {
        Self::open_in_memory_as(&StoreDialect::generic())
    }

    /// An in-memory store under an explicit dialect.
    ///
    /// The database lives in a private scratch directory that only this user
    /// can read and that is removed when the last store handle drops; a file
    /// name in the shared temp root would be readable by other processes and
    /// would linger after use.
    pub fn open_in_memory_as(dialect: &StoreDialect) -> Result<Self> {
        let root = std::env::temp_dir().join(format!("acativa-memory-{}", Uuid::new_v4()));
        file_security::ensure_private_dir(&root)?;
        let store = Self {
            db_path: root.join(DATABASE_FILE),
            dialect: dialect.clone(),
            open_flags: rusqlite::OpenFlags::default(),
            transition_intents: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            scratch_dir: Some(std::sync::Arc::new(ScratchDir { path: root })),
            quota_cooldown_ms: super::quota::DEFAULT_CONTEXT_QUOTA_COOLDOWN_MS,
        };
        store.with_connection(initialize_schema)?;
        file_security::harden_private_path(&store.db_path)?;
        Ok(store)
    }

    /// The dialect this store was opened under.
    pub fn dialect(&self) -> &StoreDialect {
        &self.dialect
    }

    /// Configure the project-scoped cooldown armed when a run's quota is
    /// exhausted. Zero disables the durable gate; the run still parks in
    /// [`StrategyRunStatus::Blocked`], but the host owns any retry timing.
    pub fn with_quota_cooldown_ms(mut self, cooldown_ms: i64) -> Self {
        self.quota_cooldown_ms = cooldown_ms.max(0);
        self
    }

    /// The project-scoped cooldown currently configured for this store.
    pub fn quota_cooldown_ms(&self) -> i64 {
        self.quota_cooldown_ms
    }

    /// The open quota cooldown for one host context at an explicit instant.
    ///
    /// The explicit clock keeps the read deterministic for a host that owns a
    /// durable clock: a caller asks "is this project still suspended at the
    /// instant I am about to dispatch?" rather than implicitly reading the
    /// wall clock twice.
    pub fn context_quota_block(
        &self,
        context_id: &str,
        now_unix_ms: i64,
    ) -> Result<Option<super::quota::ContextQuotaBlock>> {
        validate_opaque_id(context_id, "strategy_context_id_invalid")?;
        self.with_connection(|connection| {
            super::quota::active_block(connection, Some(context_id), now_unix_ms)
        })
    }

    /// Release a project's quota cooldown before it expires. Returns whether
    /// an open record existed.
    pub fn clear_context_quota_block(&self, context_id: &str) -> Result<bool> {
        validate_opaque_id(context_id, "strategy_context_id_invalid")?;
        self.with_connection(|connection| super::quota::clear(connection, context_id))
    }

    /// Stop persisting transition intents: a host on the direct event API
    /// that never attaches an observer uses this to bound the outbox table
    /// instead of accumulating rows nothing will acknowledge. Existing
    /// rows are untouched; subsequent transitions skip the outbox insert.
    /// Attaching a `TransitionDecorator` observer re-enables persistence.
    pub fn suppress_transition_intents(&self) {
        self.transition_intents
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn observe_transitions(&self) {
        self.transition_intents
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn expects_transition_observers(&self) -> bool {
        self.transition_intents
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn durable_queue(&self) -> super::DurableQueue {
        super::DurableQueue::from_store(self.clone())
    }

    pub fn durable_subscriptions(&self) -> super::DurableSubscriptionStore {
        super::DurableSubscriptionStore::from_store(self.clone())
    }

    pub fn durable_control(&self) -> super::DurableControlledStore {
        super::DurableControlledStore::from_store(self.clone())
    }

    pub fn with_connection<T>(
        &self,
        operation: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        self.with_connection_typed(operation)
    }

    pub(crate) fn with_connection_typed<T, E>(
        &self,
        operation: impl FnOnce(&mut Connection) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E>
    where
        E: From<anyhow::Error>,
    {
        let mut connection = Connection::open_with_flags(&self.db_path, self.open_flags)
            .map_err(|_| E::from(anyhow!("strategy_database_open_failed")))?;
        configure_connection(&connection).map_err(E::from)?;
        operation(&mut connection)
    }

    pub fn register_definition(
        &self,
        revision_digest: &str,
        semantics_digest: &str,
        workflow: &WorkflowDefinition,
        asset_count: usize,
        imported_at_unix_ms: i64,
    ) -> Result<StrategyDefinition> {
        let compiled = compile_workflow(workflow.clone(), &self.dialect.workflow_schema)?;
        let workflow_json = serde_json::to_string(compiled.definition())?;
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute(
                "INSERT INTO strategy_definitions(
                   definition_id, revision_digest, semantics_digest, name, version,
                   workflow_json, asset_count, imported_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(revision_digest) DO NOTHING",
                params![
                    compiled.definition().metadata.id,
                    revision_digest,
                    semantics_digest,
                    compiled.definition().metadata.name,
                    compiled.definition().metadata.version,
                    workflow_json,
                    asset_count as i64,
                    imported_at_unix_ms,
                ],
            )?;
            let existing: Option<(String, String)> = transaction
                .query_row(
                    "SELECT definition_id, semantics_digest FROM strategy_definitions
                     WHERE revision_digest=?1",
                    params![revision_digest],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            ensure!(
                existing
                    == Some((
                        compiled.definition().metadata.id.clone(),
                        semantics_digest.to_owned()
                    )),
                "strategy_revision_conflict"
            );
            transaction.commit()?;
            self.definition_by_revision(revision_digest)
        })
    }

    /// Imported definitions, newest first. Definitions under the dialect's
    /// ephemeral prefix are the host's run-scoped internals, not a catalog
    /// entry, so they are never listed.
    pub fn list_definitions(&self) -> Result<Vec<StrategyDefinitionSummary>> {
        let ephemeral_like = self
            .dialect
            .ephemeral_definition_prefix
            .as_deref()
            .map(|prefix| format!("{prefix}%"));
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT definition_id, revision_digest, semantics_digest, name, version, imported_at,
                        EXISTS(
                          SELECT 1 FROM strategy_authorizations
                          WHERE revision_digest=strategy_definitions.revision_digest AND active=1
                        )
                 FROM strategy_definitions
                 WHERE (?1 IS NULL OR definition_id NOT LIKE ?1)
                 ORDER BY imported_at DESC, revision_digest ASC",
            )?;
            let rows = statement.query_map(params![ephemeral_like], summary_from_row)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        })
    }

    pub fn definition_by_revision(&self, revision_digest: &str) -> Result<StrategyDefinition> {
        self.with_connection(|connection| definition_by_revision(connection, revision_digest))
    }

    pub fn latest_definition(&self, definition_id: &str) -> Result<StrategyDefinition> {
        self.with_connection(|connection| {
            let revision: Option<String> = connection
                .query_row(
                    "SELECT revision_digest FROM strategy_definitions
                     WHERE definition_id=?1 ORDER BY imported_at DESC, revision_digest ASC LIMIT 1",
                    params![definition_id],
                    |row| row.get(0),
                )
                .optional()?;
            definition_by_revision(
                connection,
                revision
                    .as_deref()
                    .ok_or_else(|| anyhow!("strategy_definition_not_found"))?,
            )
        })
    }

    pub fn update_binding(
        &self,
        revision_digest: &str,
        slot_id: &str,
        value_id: &str,
        model: &str,
        reasoning_effort: &str,
        expected_revision: Option<u64>,
    ) -> Result<BindingValue> {
        self.replace_slot_bindings(
            revision_digest,
            slot_id,
            &[BindingCandidate {
                value_id: value_id.to_owned(),
                model: model.to_owned(),
                reasoning_effort: reasoning_effort.to_owned(),
            }],
            expected_revision,
        )?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("strategy_binding_incomplete"))
    }

    pub fn replace_slot_bindings(
        &self,
        revision_digest: &str,
        slot_id: &str,
        candidates: &[BindingCandidate],
        expected_revision: Option<u64>,
    ) -> Result<Vec<BindingValue>> {
        validate_opaque_id(slot_id, "strategy_binding_slot_invalid")?;
        ensure!(candidates.len() <= 16, "strategy_binding_limit");
        for candidate in candidates {
            validate_opaque_id(&candidate.value_id, "strategy_binding_value_invalid")?;
            validate_optional_text(&candidate.model, "strategy_binding_model_invalid")?;
            validate_optional_text(
                &candidate.reasoning_effort,
                "strategy_binding_reasoning_effort_invalid",
            )?;
        }
        let definition = self.definition_by_revision(revision_digest)?;
        ensure!(
            definition
                .workflow
                .actor_slots
                .iter()
                .any(|slot| slot.id == slot_id),
            "strategy_binding_slot_unknown"
        );
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current: Option<u64> = transaction
                .query_row(
                    "SELECT MAX(revision) FROM strategy_bindings
                     WHERE revision_digest=?1 AND slot_id=?2",
                    params![revision_digest, slot_id],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .map(|value| value as u64);
            if let Some(expected) = expected_revision {
                ensure!(current.unwrap_or(0) == expected, "strategy_revision_conflict");
            }
            let revision = current.unwrap_or(0) + 1;
            transaction.execute(
                "DELETE FROM strategy_bindings WHERE revision_digest=?1 AND slot_id=?2",
                params![revision_digest, slot_id],
            )?;
            let mut values = Vec::with_capacity(candidates.len());
            for (ordinal, candidate) in candidates.iter().enumerate() {
                let ordinal = u8::try_from(ordinal).map_err(|_| anyhow!("strategy_binding_limit"))?;
                transaction.execute(
                    "INSERT INTO strategy_bindings(
                       revision_digest, slot_id, ordinal, value_id, model, reasoning_effort, revision
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        revision_digest,
                        slot_id,
                        ordinal as i64,
                        candidate.value_id,
                        candidate.model,
                        candidate.reasoning_effort,
                        revision as i64
                    ],
                )?;
                values.push(BindingValue {
                    slot_id: slot_id.to_owned(),
                    ordinal,
                    value_id: candidate.value_id.clone(),
                    model: candidate.model.clone(),
                    reasoning_effort: candidate.reasoning_effort.clone(),
                    revision,
                });
            }
            transaction.execute(
                "UPDATE strategy_authorizations SET active=0 WHERE revision_digest=?1 AND active=1",
                params![revision_digest],
            )?;
            transaction.commit()?;
            Ok(values)
        })
    }

    pub fn remove_binding(
        &self,
        revision_digest: &str,
        slot_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        validate_opaque_id(slot_id, "strategy_binding_slot_invalid")?;
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current: Option<u64> = transaction
                .query_row(
                    "SELECT MAX(revision) FROM strategy_bindings
                     WHERE revision_digest=?1 AND slot_id=?2",
                    params![revision_digest, slot_id],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .map(|value| value as u64);
            if let Some(expected) = expected_revision {
                ensure!(
                    current.unwrap_or(0) == expected,
                    "strategy_revision_conflict"
                );
            }
            transaction.execute(
                "DELETE FROM strategy_bindings WHERE revision_digest=?1 AND slot_id=?2",
                params![revision_digest, slot_id],
            )?;
            transaction.execute(
                "UPDATE strategy_authorizations SET active=0
                 WHERE revision_digest=?1 AND active=1",
                params![revision_digest],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn authorization_preview(&self, revision_digest: &str) -> Result<StrategyAuthorization> {
        let definition = self.definition_by_revision(revision_digest)?;
        ensure!(
            bindings_complete(&definition),
            "strategy_binding_incomplete"
        );
        let binding_digest = binding_digest(&definition.bindings)?;
        let next_revision = definition
            .authorization
            .as_ref()
            .map_or(1, |authorization| authorization.revision + 1);
        let authorization_digest = authorization_digest(
            revision_digest,
            &definition.summary.semantics_digest,
            &binding_digest,
            next_revision,
        );
        Ok(StrategyAuthorization {
            definition_digest: revision_digest.to_owned(),
            semantics_digest: definition.summary.semantics_digest,
            binding_digest,
            authorization_digest,
            revision: next_revision,
            active: false,
        })
    }

    pub fn grant_authorization(
        &self,
        revision_digest: &str,
        expected_authorization_digest: &str,
    ) -> Result<StrategyAuthorization> {
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let definition = definition_by_revision(&transaction, revision_digest)?;
            ensure!(
                bindings_complete(&definition),
                "strategy_binding_incomplete"
            );
            let binding_digest = binding_digest(&definition.bindings)?;
            let next_revision = definition
                .authorization
                .as_ref()
                .map_or(1, |authorization| authorization.revision + 1);
            let authorization_digest = authorization_digest(
                revision_digest,
                &definition.summary.semantics_digest,
                &binding_digest,
                next_revision,
            );
            ensure!(
                authorization_digest == expected_authorization_digest,
                "strategy_authorization_stale"
            );
            transaction.execute(
                "UPDATE strategy_authorizations SET active=0 WHERE revision_digest=?1 AND active=1",
                params![revision_digest],
            )?;
            transaction.execute(
                "INSERT INTO strategy_authorizations(
                   revision_digest, revision, semantics_digest, binding_digest,
                   authorization_digest, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                params![
                    revision_digest,
                    next_revision as i64,
                    definition.summary.semantics_digest,
                    binding_digest,
                    authorization_digest,
                    now_ms(),
                ],
            )?;
            transaction.commit()?;
            Ok(StrategyAuthorization {
                definition_digest: revision_digest.to_owned(),
                semantics_digest: definition.summary.semantics_digest,
                binding_digest,
                authorization_digest,
                revision: next_revision,
                active: true,
            })
        })
    }

    pub fn revoke_authorization(&self, revision_digest: &str) -> Result<()> {
        self.with_connection(|connection| {
            connection.execute(
                "UPDATE strategy_authorizations SET active=0 WHERE revision_digest=?1 AND active=1",
                params![revision_digest],
            )?;
            Ok(())
        })
    }

    /// Admit one run of an authorized definition.
    ///
    /// `context_id` is the durable, indexed host grouping key the run answers
    /// to (a channel, a tenant, a document); the engine stores it without
    /// interpreting it.
    pub fn start_run(
        &self,
        revision_digest: &str,
        input: Value,
        idempotency_key: &str,
        context_id: Option<&str>,
        cwd: Option<String>,
    ) -> Result<RunSnapshot> {
        self.start_run_with_binding(
            revision_digest,
            input,
            idempotency_key,
            context_id,
            None,
            cwd,
        )
    }

    /// The binding-admitting variant. `run_binding` is the opaque host binding
    /// the snapshot persists (a routing receipt, a member identity); the
    /// engine never reads it.
    pub fn start_run_with_binding(
        &self,
        revision_digest: &str,
        input: Value,
        idempotency_key: &str,
        context_id: Option<&str>,
        run_binding: Option<Value>,
        cwd: Option<String>,
    ) -> Result<RunSnapshot> {
        validate_opaque_id(idempotency_key, "strategy_idempotency_key_invalid")?;
        if let Some(context_id) = context_id {
            validate_opaque_id(context_id, "strategy_context_id_invalid")?;
        }
        let input_bytes = serde_json::to_vec(&input)?;
        let mut digest_source = Vec::from(revision_digest.as_bytes());
        digest_source.push(0);
        digest_source.extend_from_slice(&input_bytes);
        digest_source.push(0);
        digest_source.extend_from_slice(context_id.unwrap_or("").as_bytes());
        digest_source.push(0);
        digest_source.extend_from_slice(cwd.as_deref().unwrap_or("").as_bytes());
        digest_source.push(0);
        digest_source.extend_from_slice(&serde_json::to_vec(&run_binding)?);
        let request_digest = sha256_hex(&digest_source);
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing: Option<(String, String)> = transaction
                .query_row(
                    "SELECT run_id, request_digest FROM strategy_runs WHERE idempotency_key=?1",
                    params![idempotency_key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((run_id, existing_digest)) = existing {
                ensure!(
                    existing_digest == request_digest,
                    "strategy_idempotency_conflict"
                );
                let snapshot = load_run(&transaction, &run_id)?;
                transaction.commit()?;
                return Ok(snapshot);
            }

            // A project whose quota cooldown is still open admits no new
            // work. The gate is keyed by the host's context, so only that
            // project waits: every other context keeps admitting.
            if let Some(context_id) = context_id {
                ensure!(
                    super::quota::active_block(&transaction, Some(context_id), now_ms())?.is_none(),
                    "strategy_context_quota_blocked"
                );
            }

            // Authorization, exact bindings, reduction, and insertion share
            // one write transaction. A concurrent revoke or binding update
            // therefore happens wholly before or wholly after this admission.
            let definition = definition_by_revision(&transaction, revision_digest)?;
            ensure!(
                bindings_complete(&definition),
                "strategy_binding_incomplete"
            );
            let authorization = current_authorization(&definition)?;
            ensure!(
                authorization.binding_digest == binding_digest(&definition.bindings)?,
                "strategy_authorization_stale"
            );
            let slot_candidate_counts = slot_candidate_counts(&definition.bindings);
            let semantics_digest = definition.summary.semantics_digest.clone();
            let compiled = compile_workflow(definition.workflow, &self.dialect.workflow_schema)?;
            let run_id = format!("run-{}", Uuid::new_v4());
            let empty = RunSnapshot::empty(&run_id, revision_digest, &semantics_digest);
            let event = ReducerEvent::Start { input };
            let output = reduce(&compiled, &empty, event.clone())?;
            let mut snapshot = output.snapshot;
            snapshot.context_id = context_id.map(str::to_owned);
            snapshot.run_binding = run_binding;
            snapshot.cwd = cwd;
            snapshot.slot_candidate_counts = slot_candidate_counts;
            let now = now_ms();
            transaction.execute(
                "INSERT INTO strategy_runs(
                   run_id, revision_digest, semantics_digest, idempotency_key,
                   request_digest, snapshot_json, context_id, terminal,
                   created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    run_id,
                    revision_digest,
                    semantics_digest,
                    idempotency_key,
                    request_digest,
                    serde_json::to_string(&snapshot)?,
                    snapshot.context_id,
                    i64::from(run_is_terminal(snapshot.status)),
                    now,
                ],
            )?;
            persist_event_and_commands(
                &transaction,
                &empty,
                &snapshot,
                &event,
                &output.emitted_commands,
                now,
                self.expects_transition_observers(),
            )?;
            transaction.commit()?;
            Ok(snapshot)
        })
    }

    /// Atomically freezes one ephemeral definition, its exact bindings, its
    /// authorization and one run snapshot — the admission a host performs when
    /// it authors a definition inside a run rather than importing it. The
    /// definition's id must carry the dialect's ephemeral prefix; the
    /// definition digest already commits to the run binding, so existing rows
    /// must be byte-for-byte equivalent and can never be rebound.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_ephemeral_run(
        &self,
        revision_digest: &str,
        semantics_digest: &str,
        workflow: &WorkflowDefinition,
        bindings: &[BindingValue],
        input: Value,
        idempotency_key: &str,
        context_id: &str,
        run_binding: Value,
    ) -> Result<(RunSnapshot, bool)> {
        validate_opaque_id(idempotency_key, "strategy_idempotency_key_invalid")?;
        validate_opaque_id(context_id, "strategy_context_id_invalid")?;
        let ephemeral_prefix = self
            .dialect
            .ephemeral_definition_prefix
            .as_deref()
            .ok_or_else(|| anyhow!("graph_identity_rejected"))?;
        ensure!(
            workflow.metadata.id.starts_with(ephemeral_prefix),
            "graph_identity_rejected"
        );
        let compiled = compile_workflow(workflow.clone(), &self.dialect.workflow_schema)?;
        let workflow_json = serde_json::to_string(compiled.definition())?;
        let mut expected_bindings = bindings.to_vec();
        expected_bindings.sort_by(|left, right| {
            left.slot_id
                .cmp(&right.slot_id)
                .then_with(|| left.ordinal.cmp(&right.ordinal))
        });
        for binding in &expected_bindings {
            validate_opaque_id(&binding.slot_id, "strategy_binding_slot_invalid")?;
            validate_opaque_id(&binding.value_id, "strategy_binding_value_invalid")?;
            ensure!(binding.ordinal < 16, "strategy_binding_limit");
            validate_optional_text(&binding.model, "strategy_binding_model_invalid")?;
            validate_optional_text(
                &binding.reasoning_effort,
                "strategy_binding_reasoning_effort_invalid",
            )?;
        }
        let mut request_source = Vec::from(revision_digest.as_bytes());
        request_source.push(0);
        request_source.extend_from_slice(&serde_json::to_vec(&input)?);
        request_source.push(0);
        request_source.extend_from_slice(context_id.as_bytes());
        request_source.push(0);
        request_source.extend_from_slice(&serde_json::to_vec(&run_binding)?);
        let request_digest = sha256_hex(&request_source);
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing: Option<(String, String)> = transaction
                .query_row(
                    "SELECT run_id, request_digest FROM strategy_runs WHERE idempotency_key=?1",
                    params![idempotency_key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((run_id, existing_digest)) = existing {
                ensure!(
                    existing_digest == request_digest,
                    "strategy_idempotency_conflict"
                );
                let snapshot = load_run(&transaction, &run_id)?;
                transaction.commit()?;
                return Ok((snapshot, false));
            }
            ensure!(
                super::quota::active_block(&transaction, Some(context_id), now_ms())?.is_none(),
                "strategy_context_quota_blocked"
            );

            transaction.execute(
                "INSERT INTO strategy_definitions(
                   definition_id, revision_digest, semantics_digest, name, version,
                   workflow_json, asset_count, imported_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)
                 ON CONFLICT(revision_digest) DO NOTHING",
                params![
                    compiled.definition().metadata.id,
                    revision_digest,
                    semantics_digest,
                    compiled.definition().metadata.name,
                    compiled.definition().metadata.version,
                    workflow_json,
                    now_ms(),
                ],
            )?;
            let stored_identity: (String, String, String) = transaction.query_row(
                "SELECT definition_id, semantics_digest, workflow_json
                 FROM strategy_definitions WHERE revision_digest=?1",
                params![revision_digest],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            ensure!(
                stored_identity
                    == (
                        compiled.definition().metadata.id.clone(),
                        semantics_digest.to_owned(),
                        serde_json::to_string(compiled.definition())?,
                    ),
                "strategy_revision_conflict"
            );
            for binding in &expected_bindings {
                transaction.execute(
                    "INSERT OR IGNORE INTO strategy_bindings(
                       revision_digest, slot_id, ordinal, value_id, model,
                       reasoning_effort, revision
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                    params![
                        revision_digest,
                        binding.slot_id,
                        binding.ordinal as i64,
                        binding.value_id,
                        binding.model,
                        binding.reasoning_effort,
                    ],
                )?;
            }
            let definition = definition_by_revision(&transaction, revision_digest)?;
            let mut stored_bindings = definition.bindings.clone();
            stored_bindings.sort_by(|left, right| {
                left.slot_id
                    .cmp(&right.slot_id)
                    .then_with(|| left.ordinal.cmp(&right.ordinal))
            });
            ensure!(
                stored_bindings.len() == expected_bindings.len()
                    && stored_bindings
                        .iter()
                        .zip(&expected_bindings)
                        .all(|(stored, expected)| {
                            stored.slot_id == expected.slot_id
                                && stored.ordinal == expected.ordinal
                                && stored.value_id == expected.value_id
                                && stored.model == expected.model
                                && stored.reasoning_effort == expected.reasoning_effort
                        })
                    && bindings_complete(&definition),
                "strategy_revision_conflict"
            );
            let frozen_binding_digest = binding_digest(&stored_bindings)?;
            let frozen_authorization_digest =
                authorization_digest(revision_digest, semantics_digest, &frozen_binding_digest, 1);
            transaction.execute(
                "INSERT OR IGNORE INTO strategy_authorizations(
                   revision_digest, revision, semantics_digest, binding_digest,
                   authorization_digest, active, created_at
                 ) VALUES (?1, 1, ?2, ?3, ?4, 1, ?5)",
                params![
                    revision_digest,
                    semantics_digest,
                    frozen_binding_digest,
                    frozen_authorization_digest,
                    now_ms(),
                ],
            )?;
            let authorization = load_authorization(&transaction, revision_digest)?
                .ok_or_else(|| anyhow!("strategy_authorization_stale"))?;
            ensure!(
                authorization.active
                    && authorization.revision == 1
                    && authorization.semantics_digest == semantics_digest
                    && authorization.binding_digest == frozen_binding_digest
                    && authorization.authorization_digest == frozen_authorization_digest,
                "strategy_authorization_stale"
            );

            let slot_candidate_counts = slot_candidate_counts(&stored_bindings);
            let run_id = format!("run-{}", Uuid::new_v4());
            let empty = RunSnapshot::empty(&run_id, revision_digest, semantics_digest);
            let event = ReducerEvent::Start { input };
            let output = reduce(&compiled, &empty, event.clone())?;
            let mut snapshot = output.snapshot;
            snapshot.context_id = Some(context_id.to_owned());
            snapshot.run_binding = Some(run_binding);
            snapshot.slot_candidate_counts = slot_candidate_counts;
            let now = now_ms();
            transaction.execute(
                "INSERT INTO strategy_runs(
                   run_id, revision_digest, semantics_digest, idempotency_key,
                   request_digest, snapshot_json, context_id, terminal,
                   created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    run_id,
                    revision_digest,
                    semantics_digest,
                    idempotency_key,
                    request_digest,
                    serde_json::to_string(&snapshot)?,
                    context_id,
                    i64::from(run_is_terminal(snapshot.status)),
                    now,
                ],
            )?;
            persist_event_and_commands(
                &transaction,
                &empty,
                &snapshot,
                &event,
                &output.emitted_commands,
                now,
                self.expects_transition_observers(),
            )?;
            transaction.commit()?;
            Ok((snapshot, true))
        })
    }

    pub fn run_id_by_idempotency_key(&self, idempotency_key: &str) -> Result<Option<String>> {
        validate_opaque_id(idempotency_key, "strategy_idempotency_key_invalid")?;
        self.with_connection(|connection| {
            connection
                .query_row(
                    "SELECT run_id FROM strategy_runs WHERE idempotency_key=?1",
                    params![idempotency_key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(Into::into)
        })
    }

    pub fn run(&self, run_id: &str) -> Result<RunSnapshot> {
        self.with_connection(|connection| load_run(connection, run_id))
    }

    /// Prune retained event payloads for terminal runs, keeping the newest
    /// `keep_per_run` rows of each.
    ///
    /// Retention contract: event history is an audit trail the host owns —
    /// the store appends every transition so `history_count` and replay
    /// tooling stay complete for as long as the host needs them, and the
    /// host bounds that growth by calling this on whatever cadence its
    /// storage budget allows. Pending transition intents are deliberately
    /// untouched: they are unacknowledged deliveries, not history, and a
    /// later reconcile still owns them. Non-terminal runs are never
    /// touched either — a live run's history is still load-bearing.
    pub fn prune_terminal_events(&self, keep_per_run: u64) -> Result<u64> {
        self.with_connection(|connection| {
            let keep = keep_per_run.min(i64::MAX as u64) as i64;
            connection
                .execute(TERMINAL_EVENT_PRUNE_SQL, params![keep])
                .map(|deleted| deleted as u64)
                .map_err(Into::into)
        })
    }

    /// Bound retained strategy state in one transaction: drop terminal runs
    /// beyond the newest `keep_terminal_runs`, cap every remaining terminal
    /// run's event log at `keep_events_per_run`, and reclaim the file with a
    /// checkpoint and `VACUUM` when `vacuum` is set.
    ///
    /// Command rows, receipts and the event log leave with their run through
    /// the declared cascades. A terminal run is never doomed while it still
    /// owns a `claimed`, `running`, `cancel-requested` or `in-doubt`
    /// command: that row is the only durable record that an external effect
    /// may already have executed, and deleting it would strand a late
    /// provider result as `strategy_run_not_found` — a `CancelInDoubt` run
    /// stays until every position resolves. Transition intents name their
    /// run without a foreign key, so intents whose run no longer exists are
    /// deleted explicitly; pending intents of retained runs stay — they are
    /// unacknowledged deliveries, not history. Ephemeral definitions are
    /// run-scoped internals: one left with no run at all is removed with its
    /// bindings and authorizations, while the host's imported catalog is
    /// never touched. Non-terminal runs and their history are never pruned —
    /// a live run's audit trail is still load-bearing.
    ///
    /// The host calls this on whatever cadence its storage budget allows;
    /// the keep bounds are validated against [`PRUNE_KEEP_CEILING`] so a
    /// configuration mistake cannot turn pruning into unbounded retention,
    /// and `keep_terminal_runs` must be nonzero so a prune can never erase
    /// every settled record at once.
    pub fn prune(
        &self,
        keep_terminal_runs: u64,
        keep_events_per_run: u64,
        vacuum: bool,
    ) -> Result<PruneReport> {
        ensure!(
            (1..=PRUNE_KEEP_CEILING).contains(&keep_terminal_runs)
                && keep_events_per_run <= PRUNE_KEEP_CEILING,
            "strategy_prune_bounds_invalid"
        );
        self.with_connection(|connection| {
            let keep_runs = keep_terminal_runs.min(i64::MAX as u64) as i64;
            let keep_events = keep_events_per_run.min(i64::MAX as u64) as i64;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let doomed = DOOMED_RUNS_SQL;
            let receipts_pruned: i64 = transaction.query_row(
                &format!(
                    "SELECT COUNT(*) FROM strategy_command_receipts WHERE run_id IN ({doomed})"
                ),
                params![keep_runs],
                |row| row.get(0),
            )?;
            let runs_pruned = transaction.execute(
                &format!("DELETE FROM strategy_runs WHERE run_id IN ({doomed})"),
                params![keep_runs],
            )?;
            let intents_pruned = transaction.execute(
                "DELETE FROM workflow_transition_intents
                 WHERE run_id NOT IN (SELECT run_id FROM strategy_runs)",
                [],
            )?;
            let events_pruned =
                transaction.execute(TERMINAL_EVENT_PRUNE_SQL, params![keep_events])?;
            let definitions_pruned = match &self.dialect.ephemeral_definition_prefix {
                Some(prefix) if !prefix.is_empty() => transaction.execute(
                    "DELETE FROM strategy_definitions
                     WHERE substr(definition_id, 1, ?1) = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM strategy_runs
                         WHERE revision_digest = strategy_definitions.revision_digest)",
                    params![prefix.len() as i64, prefix],
                )?,
                _ => 0,
            };
            transaction.commit()?;
            if vacuum {
                // Checkpointing is only meaningful when the host prepared the
                // file for WAL; on any other journal mode it is skipped and
                // `VACUUM` alone rebuilds the file.
                let journal_mode: String =
                    connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
                if journal_mode == "wal" {
                    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
                }
                connection.execute_batch("VACUUM")?;
            }
            Ok(PruneReport {
                runs_pruned: runs_pruned as u64,
                events_pruned: events_pruned as u64,
                receipts_pruned: receipts_pruned as u64,
                definitions_pruned: definitions_pruned as u64,
                intents_pruned: intents_pruned as u64,
                vacuumed: vacuum,
            })
        })
    }

    pub fn apply_event(&self, run_id: &str, event: ReducerEvent) -> Result<RunSnapshot> {
        let committed = self.apply_event_with_commit(run_id, event)?;
        match committed {
            Some((_, after)) => Ok(after),
            None => self.run(run_id),
        }
    }

    /// Apply a command lifecycle event on behalf of the claim's recorded
    /// owner. Ownership is compared against the persisted lease inside the
    /// same transaction that commits the transition: a settlement carrying a
    /// valid attempt token still fails when the live lease names another
    /// claimant. Events for commands that hold no live lease (pending work
    /// that was never claimed, or an expired claim) settle through the plain
    /// [`Self::apply_event`] path exactly like before.
    pub fn apply_owned_event(
        &self,
        run_id: &str,
        claimant: &str,
        event: ReducerEvent,
    ) -> Result<RunSnapshot> {
        let committed = self.apply_event_inner(run_id, event, Some(claimant))?;
        match committed {
            Some((_, after)) => Ok(after),
            None => self.run(run_id),
        }
    }

    pub fn apply_owned_event_with_receipt(
        &self,
        run_id: &str,
        claimant: &str,
        event: ReducerEvent,
        receipt: Value,
    ) -> Result<RunSnapshot> {
        let committed =
            self.apply_event_inner_with_receipt(run_id, event, Some(claimant), Some(receipt))?;
        match committed {
            Some((_, after)) => Ok(after),
            None => self.run(run_id),
        }
    }

    pub fn command_receipt(
        &self,
        run_id: &str,
        command_id: &str,
        attempt_token: &str,
    ) -> Result<Option<Value>> {
        self.with_connection(|connection| {
            super::receipts::lookup(connection, run_id, command_id, attempt_token)
        })
    }

    pub fn next_claim_expiry(&self, run_id: &str) -> Result<Option<i64>> {
        self.with_connection(|connection| {
            Ok(connection.query_row(
                "SELECT MIN(lease_until) FROM strategy_commands
                 WHERE run_id=?1 AND status IN ('claimed', 'running') AND lease_until IS NOT NULL",
                params![run_id],
                |row| row.get(0),
            )?)
        })
    }

    pub(crate) fn apply_event_with_commit(
        &self,
        run_id: &str,
        event: ReducerEvent,
    ) -> Result<Option<(super::CommittedTransition, RunSnapshot)>> {
        self.apply_event_inner(run_id, event, None)
    }

    pub(crate) fn apply_event_inner(
        &self,
        run_id: &str,
        event: ReducerEvent,
        claimant: Option<&str>,
    ) -> Result<Option<(super::CommittedTransition, RunSnapshot)>> {
        self.apply_event_inner_with_receipt(run_id, event, claimant, None)
    }

    fn apply_event_inner_with_receipt(
        &self,
        run_id: &str,
        event: ReducerEvent,
        claimant: Option<&str>,
        receipt: Option<Value>,
    ) -> Result<Option<(super::CommittedTransition, RunSnapshot)>> {
        let receipt_identity = receipt
            .as_ref()
            .map(|_| super::receipts::event_identity(&event))
            .transpose()?;
        if let Some(claimant) = claimant {
            validate_opaque_id(claimant, "strategy_claimant_invalid")?;
        }
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            authenticate_command_event(&transaction, run_id, &event, claimant)?;
            let previous = load_run(&transaction, run_id)?;
            let workflow = workflow_for_revision(&transaction, &previous.definition_digest)?;
            let compiled = compile_workflow(workflow, &self.dialect.workflow_schema)?;
            let output = reduce(&compiled, &previous, event.clone())?;
            if let Some((command_id, attempt_token)) = receipt_identity.as_ref() {
                let command = output
                    .snapshot
                    .commands
                    .get(command_id)
                    .ok_or_else(|| anyhow!("strategy_receipt_event_invalid"))?;
                ensure!(
                    command.attempt_token == *attempt_token
                        && !matches!(
                            command.status,
                            CommandStatus::Pending
                                | CommandStatus::Claimed
                                | CommandStatus::Running
                        ),
                    "strategy_receipt_event_invalid"
                );
            }
            if output.applied {
                let now = now_ms();
                persist_event_and_commands(
                    &transaction,
                    &previous,
                    &output.snapshot,
                    &event,
                    &output.emitted_commands,
                    now,
                    self.expects_transition_observers(),
                )?;
                transaction.execute(
                    "UPDATE strategy_runs SET snapshot_json=?2, context_id=?3,
                     terminal=?4, updated_at=?5 WHERE run_id=?1",
                    params![
                        run_id,
                        serde_json::to_string(&output.snapshot)?,
                        output.snapshot.context_id,
                        i64::from(run_is_terminal(output.snapshot.status)),
                        now
                    ],
                )?;
                // A quota exhaustion parks this run *and* arms the project's
                // durable cooldown gate in the same transaction, so a crash
                // can never leave the run blocked without its project window
                // (or a window without a durable reason).
                super::quota::arm(&transaction, &output.snapshot, now, self.quota_cooldown_ms)?;
            }
            if let (Some((command_id, attempt_token)), Some(receipt)) =
                (receipt_identity.as_ref(), receipt.as_ref())
            {
                super::receipts::persist(
                    &transaction,
                    run_id,
                    command_id,
                    attempt_token,
                    receipt,
                    output.applied,
                )?;
            }
            transaction.commit()?;
            if output.applied {
                let after = output.snapshot;
                let intent = super::CommittedTransition {
                    run_id: run_id.to_owned(),
                    sequence: after.sequence,
                    event,
                    before: transition_delta(&previous, &after),
                    after: transition_delta(&after, &previous),
                    created_at_unix_ms: now_ms(),
                };
                Ok(Some((intent, after)))
            } else {
                Ok(None)
            }
        })
    }

    pub fn claim_next_command(
        &self,
        run_id: &str,
        claimant: &str,
        lease_until_unix_ms: i64,
    ) -> Result<Option<RunCommand>> {
        validate_opaque_id(claimant, "strategy_claimant_invalid")?;
        let now = now_ms();
        ensure!(lease_until_unix_ms > now, "strategy_lease_invalid");
        self.with_connection(|connection| {
            // A probe that can only report "no work" must not queue for the
            // write lock: idle workers in a pool would otherwise starve the
            // settlements that free capacity. The transaction below repeats
            // every check, so this read is advisory.
            if !claim_probe_has_work(connection, run_id, now)? {
                return Ok(None);
            }
            // Take the write lock before reading the pending set. Selection,
            // reduction, and the status update must be one serialized step:
            // with a deferred transaction two workers on separate connections
            // could both read the same pending command before either writes.
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let active: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM strategy_commands
                 WHERE status IN ('claimed', 'running') AND lease_until>?1",
                params![now],
                |row| row.get(0),
            )?;
            if active >= crate::MAX_ACTIVE_EFFECTS as i64 {
                transaction.commit()?;
                return Ok(None);
            }
            let previous = load_run(&transaction, run_id)?;
            // A project in its quota cooldown dispatches no new work, even
            // when this run was admitted before the window opened. Returning
            // no work (rather than an error) leaves the run live for the host
            // to re-claim once the window closes.
            if super::quota::active_block(&transaction, previous.context_id.as_deref(), now)?
                .is_some()
            {
                transaction.commit()?;
                return Ok(None);
            }
            if !matches!(
                previous.status,
                StrategyRunStatus::Running
                    | StrategyRunStatus::Waiting
                    | StrategyRunStatus::Retryable
            ) {
                transaction.commit()?;
                return Ok(None);
            }
            let workflow = workflow_for_revision(&transaction, &previous.definition_digest)?;
            let compiled = compile_workflow(workflow, &self.dialect.workflow_schema)?;
            let run_active: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM strategy_commands
                 WHERE run_id=?1 AND status IN ('claimed', 'running') AND lease_until>?2",
                params![run_id, now],
                |row| row.get(0),
            )?;
            if run_active >= compiled.definition().limits.max_parallelism as i64 {
                transaction.commit()?;
                return Ok(None);
            }
            let value: Option<String> = transaction
                .query_row(
                    "SELECT command_json FROM strategy_commands
                     WHERE run_id=?1 AND status='pending' AND kind!='authorization'
                     ORDER BY command_id ASC LIMIT 1",
                    params![run_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(value) = value else {
                transaction.commit()?;
                return Ok(None);
            };
            let command: RunCommand = serde_json::from_str(&value)?;
            let event = ReducerEvent::CommandClaimed {
                command_id: command.id.clone(),
                attempt_token: command.attempt_token.clone(),
            };
            let output = reduce(&compiled, &previous, event.clone())?;
            ensure!(output.applied, "strategy_command_not_claimable");
            persist_event_and_commands(
                &transaction,
                &previous,
                &output.snapshot,
                &event,
                &output.emitted_commands,
                now,
                self.expects_transition_observers(),
            )?;
            transaction.execute(
                "UPDATE strategy_runs SET snapshot_json=?2, context_id=?3,
                 terminal=?4, updated_at=?5 WHERE run_id=?1",
                params![
                    run_id,
                    serde_json::to_string(&output.snapshot)?,
                    output.snapshot.context_id,
                    i64::from(run_is_terminal(output.snapshot.status)),
                    now
                ],
            )?;
            transaction.execute(
                "UPDATE strategy_commands SET status='claimed', lease_owner=?2,
                 lease_until=?3, command_json=?4, updated_at=?5 WHERE command_id=?1",
                params![
                    command.id,
                    claimant,
                    lease_until_unix_ms,
                    serde_json::to_string(&output.snapshot.commands[&command.id])?,
                    now,
                ],
            )?;
            let claimed = output.snapshot.commands.get(&command.id).cloned();
            transaction.commit()?;
            Ok(claimed)
        })
    }

    pub fn renew_command_lease(
        &self,
        command_id: &str,
        claimant: &str,
        lease_until_unix_ms: i64,
    ) -> Result<()> {
        validate_opaque_id(claimant, "strategy_claimant_invalid")?;
        ensure!(lease_until_unix_ms > now_ms(), "strategy_lease_invalid");
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE strategy_commands SET lease_until=?3, updated_at=?4
                 WHERE command_id=?1 AND lease_owner=?2
                   AND status IN ('claimed', 'running')",
                params![command_id, claimant, lease_until_unix_ms, now_ms()],
            )?;
            ensure!(changed == 1, "strategy_lease_lost");
            Ok(())
        })
    }

    /// Revalidate the exact command and authorization immediately before an
    /// effect permit is issued. The write lock serializes this admission with
    /// binding updates and authorization revocation; a later revoke does not
    /// retroactively invalidate the already-issued one-shot permit.
    pub fn authorize_effect(
        &self,
        run_id: &str,
        command_id: &str,
        attempt_token: &str,
        expected_authorization_digest: &str,
        claimant: &str,
        lease_until_unix_ms: i64,
    ) -> Result<()> {
        validate_opaque_id(claimant, "strategy_claimant_invalid")?;
        let now = now_ms();
        ensure!(lease_until_unix_ms > now, "strategy_lease_invalid");
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let lease: Option<(String, String, Option<String>, Option<i64>)> = transaction
                .query_row(
                    "SELECT status, attempt_token, lease_owner, lease_until
                     FROM strategy_commands WHERE command_id=?1 AND run_id=?2",
                    params![command_id, run_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            ensure!(
                lease.is_some_and(|(status, token, owner, lease_until)| {
                    status == "running"
                        && token == attempt_token
                        && owner.as_deref() == Some(claimant)
                        && lease_until.is_some_and(|value| value > now)
                }),
                "strategy_lease_lost"
            );
            let snapshot = load_run(&transaction, run_id)?;
            let command = snapshot
                .commands
                .get(command_id)
                .filter(|command| {
                    command.status == CommandStatus::Running
                        && command.attempt_token == attempt_token
                })
                .ok_or_else(|| anyhow!("strategy_callback_stale"))?;
            ensure!(command.id == command_id, "strategy_callback_stale");
            let definition = definition_by_revision(&transaction, &snapshot.definition_digest)?;
            ensure!(
                definition.summary.semantics_digest == snapshot.semantics_digest,
                "strategy_authorization_stale"
            );
            ensure!(
                bindings_complete(&definition),
                "strategy_binding_incomplete"
            );
            let authorization = current_authorization(&definition)?;
            ensure!(
                authorization.binding_digest == binding_digest(&definition.bindings)?
                    && authorization.authorization_digest == expected_authorization_digest,
                "strategy_authorization_stale"
            );
            let renewed = transaction.execute(
                "UPDATE strategy_commands SET lease_until=?4, updated_at=?5
                 WHERE command_id=?1 AND run_id=?2 AND lease_owner=?3
                   AND status='running' AND lease_until>?5",
                params![command_id, run_id, claimant, lease_until_unix_ms, now],
            )?;
            ensure!(renewed == 1, "strategy_lease_lost");
            transaction.commit()?;
            Ok(())
        })
    }

    /// Atomically fence and recover the next expired effect claim of one run.
    ///
    /// Lease renewal and this recovery both require the same SQLite write
    /// lock. The winner observes and commits one state transition; the loser
    /// cannot act on a stale pre-lock observation. Claimed-before-start work
    /// is retried in the same transaction, while expired running work is
    /// retained as in-doubt and is never blindly retried.
    ///
    /// A previous host process disappearing is **not** an input here. There is
    /// no abandoned-host path: an unexpired claim stays held by its recorded
    /// owner, so process exit is neither lease revocation nor authority to
    /// repeat an external effect. Only the persisted lease clock resolves a
    /// claim, and only in one of two ways: a claim whose effect never recorded
    /// a start is settled as a transient failure and immediately retried
    /// through the attempt lineage — a new command at the next attempt number
    /// under a fresh identity and fencing token. The store cannot prove that
    /// claim's effect was never dispatched, so the reclaim consumes the run's
    /// attempt budget; a worker that keeps losing the start commit exhausts
    /// `maxAttempts` and fails the run instead of reclaiming forever. A claim
    /// whose effect was already in flight stays in doubt and is never blindly
    /// repeated.
    pub fn recover_next_expired_command(&self, run_id: &str) -> Result<bool> {
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Selection and transition run under the same write lock: a lease
            // renewal that commits first makes the claim unexpired and it is
            // never selected, so a renewed claim cannot be retried or marked
            // in-doubt behind its owner's back.
            let value: Option<(String, String)> = transaction
                .query_row(
                    "SELECT command_json, status FROM strategy_commands
                     WHERE run_id=?1 AND status IN ('claimed', 'running')
                       AND lease_until IS NOT NULL AND lease_until<=?2
                     ORDER BY command_id ASC LIMIT 1",
                    params![run_id, now_ms()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((command_json, persisted_status)) = value else {
                transaction.commit()?;
                return Ok(false);
            };
            let command: RunCommand = serde_json::from_str(&command_json)?;
            let expected_status = enum_wire(command.status)?;
            ensure!(
                expected_status == persisted_status
                    && matches!(
                        command.status,
                        CommandStatus::Claimed | CommandStatus::Running
                    ),
                "strategy_recovery_state_conflict"
            );
            let previous = load_run(&transaction, run_id)?;
            ensure!(
                previous.commands.get(&command.id).is_some_and(|current| {
                    current.status == command.status
                        && current.attempt_token == command.attempt_token
                }),
                "strategy_recovery_state_conflict"
            );
            let workflow = workflow_for_revision(&transaction, &previous.definition_digest)?;
            let compiled = compile_workflow(workflow, &self.dialect.workflow_schema)?;
            let (class, code) = match command.status {
                CommandStatus::Claimed => {
                    (FailureClass::Transient, LEASE_EXPIRED_BEFORE_START_CODE)
                }
                _ => (FailureClass::InDoubt, "effect_outcome_unknown"),
            };
            let failure_event = ReducerEvent::CommandFailed {
                command_id: command.id.clone(),
                attempt_token: command.attempt_token.clone(),
                class,
                code: code.to_owned(),
            };
            let failure = reduce(&compiled, &previous, failure_event.clone())?;
            let now = now_ms();
            persist_event_and_commands(
                &transaction,
                &previous,
                &failure.snapshot,
                &failure_event,
                &failure.emitted_commands,
                now,
                self.expects_transition_observers(),
            )?;
            let final_snapshot = if failure
                .snapshot
                .commands
                .get(&command.id)
                .is_some_and(|current| current.status == CommandStatus::Retryable)
            {
                let retry_event = ReducerEvent::RetryRequested {
                    command_id: command.id.clone(),
                };
                let retry = reduce(&compiled, &failure.snapshot, retry_event.clone())?;
                persist_event_and_commands(
                    &transaction,
                    &failure.snapshot,
                    &retry.snapshot,
                    &retry_event,
                    &retry.emitted_commands,
                    now,
                    self.expects_transition_observers(),
                )?;
                retry.snapshot
            } else {
                failure.snapshot
            };
            transaction.execute(
                "UPDATE strategy_runs SET snapshot_json=?2, context_id=?3,
                 terminal=?4, updated_at=?5 WHERE run_id=?1",
                params![
                    run_id,
                    serde_json::to_string(&final_snapshot)?,
                    final_snapshot.context_id,
                    i64::from(run_is_terminal(final_snapshot.status)),
                    now
                ],
            )?;
            transaction.execute(
                "UPDATE strategy_commands SET lease_owner=NULL, lease_until=NULL
                 WHERE command_id=?1",
                params![&command.id],
            )?;
            transaction.commit()?;
            Ok(true)
        })
    }

    pub fn projection_for_definition(&self, revision_digest: &str) -> Result<StrategyProjection> {
        let definition = self.definition_by_revision(revision_digest)?;
        let complete = bindings_complete(&definition);
        let mut allowed = BTreeSet::from([
            "strategy.definition.inspect".into(),
            "strategy.binding.update".into(),
            "strategy.binding.replace".into(),
            "strategy.authorization.preview".into(),
        ]);
        let status = if complete {
            if definition
                .authorization
                .as_ref()
                .is_some_and(|value| value.active)
            {
                allowed.extend([
                    "strategy.authorization.revoke".into(),
                    "strategy.run.start".into(),
                ]);
                StrategyRunStatus::Pending
            } else {
                allowed.insert("strategy.authorization.grant".into());
                StrategyRunStatus::AuthorizationRequired
            }
        } else {
            StrategyRunStatus::Pending
        };
        Ok(StrategyProjection {
            schema: self.dialect.projection_schema.to_string(),
            definition: definition.summary,
            run_id: None,
            status,
            current_states: BTreeSet::new(),
            neighbor_states: BTreeSet::new(),
            allowed_operations: allowed,
            bindings: definition.bindings,
            diagnostic: if complete {
                None
            } else {
                Some(StrategyDiagnostic {
                    code: "binding_incomplete".into(),
                    component: "strategy_binding".into(),
                    retryable: true,
                    recovery: "Bind every required actor and runtime slot.".into(),
                    arguments: BTreeMap::new(),
                })
            },
            history_count: 0,
            fallbacks: Vec::new(),
            pending_callbacks: Vec::new(),
            needs_human_input: false,
            entry_session_id: None,
        })
    }

    pub fn projection_for_run(&self, run_id: &str) -> Result<StrategyProjection> {
        let snapshot = self.run(run_id)?;
        let definition = self.definition_by_revision(&snapshot.definition_digest)?;
        let compiled =
            compile_workflow(definition.workflow.clone(), &self.dialect.workflow_schema)?;
        let neighbors = snapshot
            .active_states
            .iter()
            .flat_map(|state| {
                compiled
                    .outgoing(state)
                    .map(|transition| transition.to.clone())
            })
            .collect();
        let mut allowed = BTreeSet::from(["strategy.run.inspect".into()]);
        match snapshot.status {
            StrategyRunStatus::AuthorizationRequired
            | StrategyRunStatus::RuntimeMissing
            | StrategyRunStatus::Waiting => {
                allowed.insert("strategy.run.resume".into());
                allowed.insert("strategy.run.cancel".into());
            }
            StrategyRunStatus::Running => {
                allowed.insert("strategy.run.resume".into());
                allowed.insert("strategy.run.cancel".into());
            }
            StrategyRunStatus::Retryable => {
                allowed.insert("strategy.run.retry".into());
                allowed.insert("strategy.run.cancel".into());
            }
            StrategyRunStatus::CancelRequested => {
                allowed.insert("strategy.run.inspect".into());
            }
            _ => {}
        }
        let history_count = self.with_connection(|connection| -> Result<u64> {
            connection
                .query_row(
                    "SELECT COUNT(*) FROM strategy_run_events WHERE run_id=?1",
                    params![run_id],
                    |row| row.get::<_, i64>(0).map(|value| value as u64),
                )
                .map_err(Into::into)
        })?;
        let pending_callbacks = snapshot.pending_callbacks.clone();
        Ok(StrategyProjection {
            schema: self.dialect.projection_schema.to_string(),
            definition: definition.summary,
            run_id: Some(run_id.to_owned()),
            status: snapshot.status,
            current_states: snapshot.active_states,
            neighbor_states: neighbors,
            allowed_operations: allowed,
            bindings: definition.bindings,
            diagnostic: snapshot.diagnostic_code.map(|code| StrategyDiagnostic {
                component: "strategy_runtime".into(),
                retryable: matches!(
                    snapshot.status,
                    StrategyRunStatus::Retryable
                        | StrategyRunStatus::RuntimeMissing
                        | StrategyRunStatus::AuthorizationRequired
                ),
                recovery: recovery_for_status(snapshot.status).into(),
                code,
                arguments: BTreeMap::new(),
            }),
            history_count,
            fallbacks: snapshot.fallbacks,
            pending_callbacks: pending_callbacks.clone(),
            needs_human_input: !pending_callbacks.is_empty()
                || matches!(
                    snapshot.status,
                    StrategyRunStatus::AuthorizationRequired
                        | StrategyRunStatus::RuntimeMissing
                        | StrategyRunStatus::Waiting
                        | StrategyRunStatus::Retryable
                ),
            entry_session_id: definition
                .workflow
                .actor_slots
                .iter()
                .find(|slot| slot.kind == crate::BindingKind::Actor && slot.entry)
                .and_then(|slot| {
                    let prefix = format!("{}\0", slot.id);
                    snapshot
                        .actor_sessions
                        .iter()
                        .filter(|(key, _)| key.starts_with(&prefix))
                        .filter_map(|(key, session)| {
                            snapshot
                                .merge_sources
                                .get(&format!("session\0{key}"))
                                .map(|source| (source, key, session))
                        })
                        .max_by(|left, right| left.0.cmp(right.0).then(left.1.cmp(right.1)))
                        .map(|(_, _, session)| session.clone())
                }),
        })
    }

    /// The live (non-terminal) run bound to one host context under one
    /// revision, when there is one.
    pub fn active_run_for_context(
        &self,
        revision_digest: &str,
        context_id: &str,
    ) -> Result<Option<RunSnapshot>> {
        validate_opaque_id(context_id, "strategy_context_id_invalid")?;
        self.with_connection(|connection| {
            connection
                .query_row(
                    "SELECT snapshot_json FROM strategy_runs
                     WHERE revision_digest=?1 AND context_id=?2 AND terminal=0
                     ORDER BY updated_at DESC LIMIT 1",
                    params![revision_digest, context_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .map(|snapshot_json| serde_json::from_str(&snapshot_json).map_err(Into::into))
                .transpose()
        })
    }

    /// Bind one run to its host context when it was admitted without one. A
    /// run that already names a context keeps it: binding is fill-once, never
    /// a re-association.
    pub fn bind_context_if_absent(&self, run_id: &str, context_id: &str) -> Result<()> {
        validate_opaque_id(context_id, "strategy_context_id_invalid")?;
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut snapshot = load_run(&transaction, run_id)?;
            if snapshot
                .context_id
                .as_deref()
                .is_some_and(|value| !value.is_empty())
            {
                transaction.commit()?;
                return Ok(());
            }
            snapshot.context_id = Some(context_id.to_owned());
            transaction.execute(
                "UPDATE strategy_runs SET snapshot_json=?2, context_id=?3, updated_at=?4
                 WHERE run_id=?1",
                params![
                    run_id,
                    serde_json::to_string(&snapshot)?,
                    snapshot.context_id,
                    now_ms()
                ],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }
}

pub fn schema_sql() -> Result<String> {
    let mut reference = Connection::open_in_memory()?;
    initialize_schema(&mut reference)?;
    let mut sql = String::new();
    let mut statement = reference.prepare(
        "SELECT sql FROM sqlite_schema
         WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
         ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'view' THEN 2 ELSE 3 END, name",
    )?;
    for ddl in statement.query_map([], |row| row.get::<_, String>(0))? {
        sql.push_str(&ddl?);
        sql.push_str(";\n");
    }
    for table in [
        "strategy_meta",
        "workflow_store_meta",
        "workflow_queue_meta",
    ] {
        let mut statement = reference.prepare(&format!(
            "SELECT quote(key), quote(value) FROM {table} ORDER BY key"
        ))?;
        for row in statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (key, value) = row?;
            sql.push_str(&format!(
                "INSERT INTO {table}(key,value) VALUES ({key},{value});\n"
            ));
        }
    }
    Ok(sql)
}

fn initialize_schema(connection: &mut Connection) -> Result<()> {
    // WAL is chosen once, here, for databases this store itself creates.
    // `journal_mode` is persisted in the file, not per connection, so no
    // later connection ever reasserts it — a host-managed database opened
    // through `open_existing_database` keeps whatever mode its owner
    // prepared, with no `-wal`/`-shm` custody surprise it never opted into.
    connection.execute_batch("PRAGMA journal_mode=WAL;")?;
    initialize_schema_through(connection)?;
    super::queue::initialize_schema(connection)?;
    super::subscriptions::initialize_schema(connection)?;
    super::commit::initialize_schema(connection)?;
    super::controlled::initialize_schema(connection)?;
    super::receipts::initialize_schema(connection)?;
    super::quota::initialize_schema(connection)?;
    Ok(())
}

fn initialize_schema_through(connection: &mut Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS strategy_meta(
           key TEXT PRIMARY KEY, value TEXT NOT NULL
         );
         INSERT INTO strategy_meta(key, value) VALUES ('version', '1')
           ON CONFLICT(key) DO NOTHING;
         CREATE TABLE IF NOT EXISTS strategy_definitions(
           definition_id TEXT NOT NULL,
           revision_digest TEXT PRIMARY KEY,
           semantics_digest TEXT NOT NULL,
           name TEXT NOT NULL,
           version TEXT NOT NULL,
           workflow_json TEXT NOT NULL,
           asset_count INTEGER NOT NULL,
           imported_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS strategy_definitions_id_idx
           ON strategy_definitions(definition_id, imported_at DESC);
         CREATE TABLE IF NOT EXISTS strategy_bindings(
           revision_digest TEXT NOT NULL REFERENCES strategy_definitions(revision_digest) ON DELETE CASCADE,
           slot_id TEXT NOT NULL,
           ordinal INTEGER NOT NULL DEFAULT 0,
           value_id TEXT NOT NULL,
           model TEXT NOT NULL DEFAULT '',
           reasoning_effort TEXT NOT NULL DEFAULT '',
           revision INTEGER NOT NULL,
           PRIMARY KEY(revision_digest, slot_id, ordinal)
         );
         CREATE TABLE IF NOT EXISTS strategy_authorizations(
           revision_digest TEXT NOT NULL REFERENCES strategy_definitions(revision_digest) ON DELETE CASCADE,
           revision INTEGER NOT NULL,
           semantics_digest TEXT NOT NULL,
           binding_digest TEXT NOT NULL,
           authorization_digest TEXT NOT NULL,
           active INTEGER NOT NULL,
           created_at INTEGER NOT NULL,
           PRIMARY KEY(revision_digest, revision)
         );
         CREATE UNIQUE INDEX IF NOT EXISTS strategy_authorization_active_idx
           ON strategy_authorizations(revision_digest) WHERE active=1;
         CREATE TABLE IF NOT EXISTS strategy_runs(
           run_id TEXT PRIMARY KEY,
           revision_digest TEXT NOT NULL REFERENCES strategy_definitions(revision_digest),
           semantics_digest TEXT NOT NULL,
           idempotency_key TEXT NOT NULL UNIQUE,
           request_digest TEXT NOT NULL,
           snapshot_json TEXT NOT NULL,
           context_id TEXT,
           terminal INTEGER NOT NULL,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS strategy_runs_revision_idx
           ON strategy_runs(revision_digest, updated_at DESC);
         CREATE TABLE IF NOT EXISTS strategy_run_events(
           run_id TEXT NOT NULL REFERENCES strategy_runs(run_id) ON DELETE CASCADE,
           sequence INTEGER NOT NULL,
           event_type TEXT NOT NULL,
           event_json TEXT NOT NULL,
           created_at INTEGER NOT NULL,
           PRIMARY KEY(run_id, sequence)
         );
         CREATE TABLE IF NOT EXISTS strategy_commands(
           command_id TEXT PRIMARY KEY,
           run_id TEXT NOT NULL REFERENCES strategy_runs(run_id) ON DELETE CASCADE,
           state_id TEXT NOT NULL,
           kind TEXT NOT NULL,
           status TEXT NOT NULL,
           attempt INTEGER NOT NULL,
           attempt_token TEXT NOT NULL,
           command_json TEXT NOT NULL,
           lease_owner TEXT,
           lease_until INTEGER,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS strategy_commands_ready_idx
           ON strategy_commands(status, command_id);
         CREATE INDEX IF NOT EXISTS strategy_commands_run_pending_idx
           ON strategy_commands(run_id, command_id)
           WHERE status='pending' AND kind!='authorization';
         CREATE INDEX IF NOT EXISTS strategy_commands_lease_idx
           ON strategy_commands(lease_until) WHERE status IN ('claimed', 'running');
         CREATE INDEX IF NOT EXISTS strategy_commands_run_lease_idx
           ON strategy_commands(run_id, lease_until) WHERE status IN ('claimed', 'running');
         CREATE INDEX IF NOT EXISTS strategy_commands_run_idx
           ON strategy_commands(run_id);",
    )?;
    connection.execute_batch(
        "CREATE INDEX IF NOT EXISTS strategy_runs_active_context_idx
           ON strategy_runs(revision_digest, context_id, terminal, updated_at DESC);",
    )?;
    Ok(())
}

fn validate_current_schema(connection: &mut Connection) -> Result<()> {
    configure_connection(connection)?;
    let version: String = connection.query_row(
        "SELECT value FROM strategy_meta WHERE key='version'",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        version == META_VERSION,
        "strategy_schema_migration_required"
    );
    // Index-only refinements are safe to apply in place on a file this store
    // manages: `IF NOT EXISTS` upgrades an earlier layout without touching
    // its rows, and the strict `open_existing_database` contract still owns
    // host-prepared files. Every name here is declared in
    // `INDEX_REFINEMENTS` so the published-layout check admits either side
    // of the upgrade.
    connection.execute_batch(
        "CREATE INDEX IF NOT EXISTS strategy_commands_run_lease_idx
           ON strategy_commands(run_id, lease_until) WHERE status IN ('claimed', 'running');
         CREATE INDEX IF NOT EXISTS strategy_commands_run_idx
           ON strategy_commands(run_id);",
    )?;
    super::queue::initialize_schema(connection)?;
    super::subscriptions::initialize_schema(connection)?;
    super::commit::initialize_schema(connection)?;
    super::controlled::initialize_schema(connection)?;
    super::receipts::initialize_schema(connection)?;
    super::quota::initialize_schema(connection)?;
    Ok(())
}

pub(crate) fn preflight_existing_store(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "unsupported_state_shape"
    );
    let connection = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let version: String = connection.query_row(
        "SELECT value FROM strategy_meta WHERE key='version'",
        [],
        |row| row.get(0),
    )?;
    ensure!(version == META_VERSION, "unsupported_state_shape");
    validate_published_core_layout(&connection, &version)
}

/// Read-only validation of this build's published core layout.
///
/// The caller names the `strategy_meta.version` it classified the file as.
/// The tables, columns, keys, foreign keys, uniqueness constraints and named
/// indexes are then checked exactly, so a database that merely carries a
/// version row — or one whose primary key or unique authorization index is
/// missing — is refused without writing a byte. The non-unique indexes in
/// [`INDEX_REFINEMENTS`] are the one softness: they arrive through the
/// in-place upgrade [`StrategyStore::open`] runs after this check, so their
/// absence does not make the file foreign.
pub fn validate_published_core_layout(
    connection: &Connection,
    expected_meta_version: &str,
) -> Result<()> {
    let version: Option<String> = connection
        .query_row(
            "SELECT value FROM strategy_meta WHERE key='version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    ensure!(
        version.as_deref() == Some(expected_meta_version),
        "unsupported_state_shape"
    );
    // Validate all write semantics, including tables created on demand by
    // their owners. An absent auxiliary table is created by startup; a
    // malformed existing table is never repaired by CREATE IF NOT EXISTS.
    let mut reference = Connection::open_in_memory()?;
    initialize_schema_through(&mut reference)?;
    let required = sqlite_contract::tables(&reference)?;
    super::queue::initialize_schema(&reference)?;
    super::subscriptions::initialize_schema(&reference)?;
    super::commit::initialize_schema(&reference)?;
    super::controlled::initialize_schema(&reference)?;
    super::receipts::initialize_schema(&reference)?;
    let existing = sqlite_contract::tables(connection)?;
    for table in sqlite_contract::tables(&reference)? {
        if !existing.contains(&table) && !required.contains(&table) {
            continue;
        }
        sqlite_contract::validate_table(connection, &reference, &table, None, INDEX_REFINEMENTS)?;
    }
    Ok(())
}

/// Non-unique indexes added to the strategy layout after it was first
/// published: [`StrategyStore::open`] applies them in place through
/// `validate_current_schema`, so a store-managed file may or may not carry
/// them when it is next opened. They are performance refinements only — a
/// constraint index is write semantics and can never arrive this way.
const INDEX_REFINEMENTS: &[&str] = &[
    "strategy_commands_run_lease_idx",
    "strategy_commands_run_idx",
];

fn run_is_terminal(status: StrategyRunStatus) -> bool {
    matches!(
        status,
        StrategyRunStatus::Completed
            | StrategyRunStatus::Failed
            | StrategyRunStatus::Cancelled
            | StrategyRunStatus::Blocked
            | StrategyRunStatus::CancelInDoubt
    )
}

/// Whether [`StrategyStore::claim_next_command`] has anything it could claim,
/// read without taking a write lock.
///
/// A claim opens `BEGIN IMMEDIATE` before it can decide to return no work, so
/// a pool with more workers than the engine-wide effect ceiling serializes its
/// idle probes against the settlements that release capacity. Under that
/// churn a live settlement can wait past the connection's `busy_timeout` and
/// fail with `SQLITE_BUSY` even though the pool is healthy. The reads here
/// never block behind a writer; the transaction in `claim_next_command`
/// re-checks the same conditions, so a stale `true` costs one probe and a
/// stale `false` only defers a claim to the caller's next poll.
fn claim_probe_has_work(connection: &Connection, run_id: &str, now_unix_ms: i64) -> Result<bool> {
    let run_exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM strategy_runs WHERE run_id=?1)",
        params![run_id],
        |row| row.get(0),
    )?;
    if !run_exists {
        // An unknown run is an error, not "no work". Fall through so the
        // transaction reports the canonical strategy_run_not_found instead of
        // silently swallowing a caller's stale run id.
        return Ok(true);
    }
    let active: i64 = connection.query_row(
        "SELECT COUNT(*) FROM strategy_commands
         WHERE status IN ('claimed', 'running') AND lease_until>?1",
        params![now_unix_ms],
        |row| row.get(0),
    )?;
    if active >= crate::MAX_ACTIVE_EFFECTS as i64 {
        return Ok(false);
    }
    let pending: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM strategy_commands
         WHERE run_id=?1 AND status='pending' AND kind!='authorization')",
        params![run_id],
        |row| row.get(0),
    )?;
    if !pending {
        return Ok(false);
    }
    // The run-level cap is caller-declared and may be lower than the engine
    // ceiling, so probe it too. The compiled definition is what the write
    // transaction loads; parsing its persisted JSON here avoids doing that
    // work under the write lock just to discover the run is already full.
    let workflow_json: Option<String> = connection
        .query_row(
            "SELECT definition.workflow_json
             FROM strategy_runs run
             JOIN strategy_definitions definition
               ON definition.revision_digest = run.revision_digest
             WHERE run.run_id=?1",
            params![run_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(workflow_json) = workflow_json else {
        // The run's definition is missing: let the write path report it as
        // strategy_definition_not_found rather than pretending it is no work.
        return Ok(true);
    };
    let workflow: WorkflowDefinition = serde_json::from_str(&workflow_json)?;
    let run_active: i64 = connection.query_row(
        "SELECT COUNT(*) FROM strategy_commands
         WHERE run_id=?1 AND status IN ('claimed', 'running') AND lease_until>?2",
        params![run_id, now_unix_ms],
        |row| row.get(0),
    )?;
    Ok(run_active < workflow.limits.max_parallelism as i64)
}

fn configure_connection(connection: &Connection) -> Result<()> {
    // `journal_mode` is deliberately absent: it persists in the file, so a
    // per-connection pragma would silently override the host's chosen mode
    // on a database this store did not create. Files the store creates get
    // WAL at initialization (see `initialize_schema`); host-supplied files
    // keep the mode their owner prepared.
    connection.execute_batch(
        "PRAGMA foreign_keys=ON;
         PRAGMA synchronous=FULL;
         PRAGMA busy_timeout=5000;",
    )?;
    Ok(())
}

type DefinitionRow = (String, String, String, String, String, String, i64, i64);

fn definition_by_revision(connection: &Connection, revision: &str) -> Result<StrategyDefinition> {
    let base: Option<DefinitionRow> = connection
        .query_row(
            "SELECT definition_id, revision_digest, semantics_digest, name, version,
             workflow_json, asset_count, imported_at FROM strategy_definitions
             WHERE revision_digest=?1",
            params![revision],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()?;
    let Some((
        definition_id,
        revision_digest,
        semantics_digest,
        name,
        version,
        workflow_json,
        asset_count,
        imported_at,
    )) = base
    else {
        return Err(anyhow!("strategy_definition_not_found"));
    };
    let workflow: WorkflowDefinition = serde_json::from_str(&workflow_json)?;
    let bindings = load_bindings(connection, &revision_digest)?;
    let authorization = load_authorization(connection, &revision_digest)?;
    Ok(StrategyDefinition {
        summary: StrategyDefinitionSummary {
            definition_id,
            revision_digest,
            semantics_digest,
            name,
            version,
            imported_at_unix_ms: imported_at,
            authorized: authorization.as_ref().is_some_and(|value| value.active),
        },
        workflow,
        asset_count: asset_count as usize,
        bindings,
        authorization,
    })
}

fn summary_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StrategyDefinitionSummary> {
    Ok(StrategyDefinitionSummary {
        definition_id: row.get(0)?,
        revision_digest: row.get(1)?,
        semantics_digest: row.get(2)?,
        name: row.get(3)?,
        version: row.get(4)?,
        imported_at_unix_ms: row.get(5)?,
        authorized: row
            .get::<_, i64>(6)
            .map(|value| value != 0)
            .unwrap_or(false),
    })
}

fn load_bindings(connection: &Connection, revision: &str) -> Result<Vec<BindingValue>> {
    let mut statement = connection.prepare(
        "SELECT slot_id, ordinal, value_id, model, reasoning_effort, revision
         FROM strategy_bindings
         WHERE revision_digest=?1 ORDER BY slot_id ASC, ordinal ASC",
    )?;
    let rows = statement.query_map(params![revision], |row| {
        Ok(BindingValue {
            slot_id: row.get(0)?,
            ordinal: row.get::<_, i64>(1)? as u8,
            value_id: row.get(2)?,
            model: row.get(3)?,
            reasoning_effort: row.get(4)?,
            revision: row.get::<_, i64>(5)? as u64,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

fn load_authorization(
    connection: &Connection,
    revision: &str,
) -> Result<Option<StrategyAuthorization>> {
    connection
        .query_row(
            "SELECT revision, semantics_digest, binding_digest, authorization_digest, active
             FROM strategy_authorizations WHERE revision_digest=?1
             ORDER BY revision DESC LIMIT 1",
            params![revision],
            |row| {
                Ok(StrategyAuthorization {
                    definition_digest: revision.to_owned(),
                    revision: row.get::<_, i64>(0)? as u64,
                    semantics_digest: row.get(1)?,
                    binding_digest: row.get(2)?,
                    authorization_digest: row.get(3)?,
                    active: row.get::<_, i64>(4)? != 0,
                })
            },
        )
        .optional()
        .map_err(Into::into)
}

fn current_authorization(definition: &StrategyDefinition) -> Result<&StrategyAuthorization> {
    definition
        .authorization
        .as_ref()
        .filter(|authorization| {
            authorization.active
                && authorization.definition_digest == definition.summary.revision_digest
                && authorization.semantics_digest == definition.summary.semantics_digest
        })
        .ok_or_else(|| anyhow!("strategy_authorization_required"))
}

fn bindings_complete(definition: &StrategyDefinition) -> bool {
    let bound = definition
        .bindings
        .iter()
        .filter(|binding| binding.ordinal == 0)
        .map(|binding| binding.slot_id.as_str())
        .collect::<BTreeSet<_>>();
    definition
        .workflow
        .actor_slots
        .iter()
        .filter(|slot| slot.required)
        .all(|slot| bound.contains(slot.id.as_str()))
}

fn binding_digest(bindings: &[BindingValue]) -> Result<String> {
    let mut sorted = bindings.to_vec();
    sorted.sort_by(|left, right| {
        left.slot_id
            .cmp(&right.slot_id)
            .then(left.ordinal.cmp(&right.ordinal))
    });
    Ok(sha256_hex(&serde_json::to_vec(&sorted)?))
}

fn slot_candidate_counts(bindings: &[BindingValue]) -> BTreeMap<String, u8> {
    let mut counts = BTreeMap::new();
    for binding in bindings {
        let entry = counts.entry(binding.slot_id.clone()).or_insert(0);
        *entry = (*entry).max(binding.ordinal.saturating_add(1));
    }
    counts
}

fn authorization_digest(
    revision: &str,
    semantics: &str,
    bindings: &str,
    authorization_revision: u64,
) -> String {
    sha256_hex(
        format!(
            "acativa.strategy-authorization.v1\0{revision}\0{semantics}\0{bindings}\0{authorization_revision}"
        )
        .as_bytes(),
    )
}

fn workflow_for_revision(connection: &Connection, revision: &str) -> Result<WorkflowDefinition> {
    let value: String = connection
        .query_row(
            "SELECT workflow_json FROM strategy_definitions WHERE revision_digest=?1",
            params![revision],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| anyhow!("strategy_definition_not_found"))?;
    serde_json::from_str(&value).map_err(Into::into)
}

fn load_run(connection: &Connection, run_id: &str) -> Result<RunSnapshot> {
    let value: Option<String> = connection
        .query_row(
            "SELECT snapshot_json FROM strategy_runs WHERE run_id=?1",
            params![run_id],
            |row| row.get(0),
        )
        .optional()?;
    serde_json::from_str(
        value
            .as_deref()
            .ok_or_else(|| anyhow!("strategy_run_not_found"))?,
    )
    .map_err(Into::into)
}

fn persist_event_and_commands(
    transaction: &Transaction<'_>,
    before: &RunSnapshot,
    snapshot: &RunSnapshot,
    event: &ReducerEvent,
    emitted: &[RunCommand],
    now: i64,
    record_intent: bool,
) -> Result<()> {
    let event_json = serde_json::to_string(event)?;
    let event_type = event_json.split('"').nth(3).unwrap_or("event").to_owned();
    transaction.execute(
        "INSERT INTO strategy_run_events(run_id, sequence, event_type, event_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            snapshot.run_id,
            snapshot.sequence as i64,
            event_type,
            event_json,
            now
        ],
    )?;
    if record_intent {
        super::commit::insert_intent(
            transaction,
            &snapshot.run_id,
            snapshot.sequence,
            event,
            before,
            snapshot,
            now,
        )?;
    }
    for command in emitted {
        transaction.execute(
            "INSERT INTO strategy_commands(
               command_id, run_id, state_id, kind, status, attempt,
               attempt_token, command_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                command.id,
                snapshot.run_id,
                command.state_id,
                enum_wire(command.kind)?,
                enum_wire(command.status)?,
                command.attempt as i64,
                command.attempt_token,
                serde_json::to_string(command)?,
                now,
            ],
        )?;
    }
    // Only the commands this event touched are rewritten; updating every
    // accumulated row per event would turn a long run's persistence quadratic.
    let emitted_ids = emitted
        .iter()
        .map(|command| command.id.as_str())
        .collect::<BTreeSet<_>>();
    for command in snapshot.commands.values().filter(|command| {
        !emitted_ids.contains(command.id.as_str())
            && before.commands.get(&command.id) != Some(command)
    }) {
        transaction.execute(
            "UPDATE strategy_commands SET status=?2, command_json=?3, updated_at=?4,
             attempt_token=?5 WHERE command_id=?1",
            params![
                command.id,
                enum_wire(command.status)?,
                serde_json::to_string(command)?,
                now,
                command.attempt_token,
            ],
        )?;
    }
    Ok(())
}

/// Authenticate a command lifecycle event against the persisted lease inside
/// the committing transaction.
///
/// The attempt token alone is not authority: a caller that learned one (logs,
/// an older lease, a replayed message) could otherwise settle a command it
/// does not own. While a claim's lease is live the persisted `lease_owner`
/// must equal the presented claimant; an expired or absent lease admits the
/// event on the token the reducer still checks. `CommandClaimed` is refused
/// outright here because a claim is only durable through the lease-writing
/// [`StrategyStore::claim_next_command`] path.
fn authenticate_command_event(
    transaction: &Transaction<'_>,
    run_id: &str,
    event: &ReducerEvent,
    claimant: Option<&str>,
) -> Result<()> {
    let (command_id, attempt_token) = match event {
        ReducerEvent::CommandClaimed { .. } => {
            return Err(anyhow!("strategy_claim_requires_lease"));
        }
        ReducerEvent::CommandStarted {
            command_id,
            attempt_token,
        }
        | ReducerEvent::CommandSucceeded {
            command_id,
            attempt_token,
            ..
        }
        | ReducerEvent::CommandFailed {
            command_id,
            attempt_token,
            ..
        }
        | ReducerEvent::CancellationAcknowledged {
            command_id,
            attempt_token,
        }
        | ReducerEvent::CancellationUnknown {
            command_id,
            attempt_token,
        } => (command_id, Some(attempt_token.as_str())),
        ReducerEvent::RetryRequested { command_id } => (command_id, None),
        _ => return Ok(()),
    };
    let lease: Option<(String, Option<String>, Option<i64>)> = transaction
        .query_row(
            "SELECT attempt_token, lease_owner, lease_until FROM strategy_commands
             WHERE command_id=?1 AND run_id=?2",
            params![command_id, run_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((persisted_token, owner, lease_until)) = lease else {
        // A command row the event names but the store never recorded is the
        // reducer's problem: it reports the stale callback itself.
        return Ok(());
    };
    if let Some(token) = attempt_token {
        ensure!(persisted_token == token, "strategy_callback_stale");
    }
    if let (Some(owner), Some(until)) = (owner, lease_until)
        && until > now_ms()
    {
        ensure!(claimant == Some(owner.as_str()), "strategy_lease_lost");
    }
    Ok(())
}

/// The observer-facing half of a committed transition: the full run-level
/// state of `snapshot`, but only the commands whose record differs in
/// `other`. Persisting and dispatching this delta keeps each transition's
/// cost proportional to the work it changed, not to the whole accumulated
/// ledger.
pub(crate) fn transition_delta(snapshot: &RunSnapshot, other: &RunSnapshot) -> RunSnapshot {
    let mut delta = snapshot.clone();
    delta.commands = snapshot
        .commands
        .iter()
        .filter(|(id, command)| other.commands.get(*id) != Some(command))
        .map(|(id, command)| (id.clone(), command.clone()))
        .collect();
    delta
}

fn enum_wire(value: impl serde::Serialize) -> Result<String> {
    serde_json::to_value(value)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("strategy_enum_invalid"))
}

fn validate_opaque_id(value: &str, code: &'static str) -> Result<()> {
    ensure!(
        value == value.trim()
            && !value.is_empty()
            && value.len() <= 160
            && !value.chars().any(char::is_control),
        code
    );
    Ok(())
}

fn validate_optional_text(value: &str, code: &'static str) -> Result<()> {
    ensure!(
        value == value.trim() && value.len() <= 160 && !value.chars().any(char::is_control),
        code
    );
    Ok(())
}

fn recovery_for_status(status: StrategyRunStatus) -> &'static str {
    match status {
        StrategyRunStatus::AuthorizationRequired => "Review and authorize the current semantics.",
        StrategyRunStatus::RuntimeMissing => "Bind an available verified local runtime.",
        StrategyRunStatus::Retryable => "Retry the failed command.",
        StrategyRunStatus::CancelInDoubt => "Inspect the external effect before continuing.",
        _ => "Inspect the run history.",
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActorSlot, GraphState, GraphStateKind, RetryPolicy, Transition, TransitionEvent,
        TransitionMode, WorkflowLimits, WorkflowMetadata,
    };
    use serde_json::json;

    fn workflow() -> WorkflowDefinition {
        WorkflowDefinition {
            schema: crate::GENERIC_WORKFLOW_SCHEMA.into(),
            metadata: WorkflowMetadata {
                id: "test".into(),
                name: "Test".into(),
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

    /// Two actor branches entered together through one fork, so a single run
    /// can hold two in-flight commands — the shape a partially acknowledged
    /// cancellation leaves behind.
    fn fork_workflow() -> WorkflowDefinition {
        let actor = |id: &str| GraphState {
            id: id.into(),
            kind: GraphStateKind::Actor,
            label: id.into(),
            instruction: String::new(),
            binding: Some("worker".into()),
            runtime: None,
            entry: None,
            workset: None,
            retry: RetryPolicy {
                max_attempts: 1,
                transient_only: true,
            },
        };
        let terminal = |id: &str, kind: GraphStateKind| GraphState {
            id: id.into(),
            kind,
            label: id.into(),
            instruction: String::new(),
            binding: None,
            runtime: None,
            entry: None,
            workset: None,
            retry: RetryPolicy::default(),
        };
        let edge = |id: &str, from: &str, to: &str, event: TransitionEvent| Transition {
            id: id.into(),
            from: from.into(),
            to: to.into(),
            event,
            mode: TransitionMode::Flow,
            guard: None,
        };
        WorkflowDefinition {
            schema: crate::GENERIC_WORKFLOW_SCHEMA.into(),
            metadata: WorkflowMetadata {
                id: "test-fork".into(),
                name: "Test Fork".into(),
                version: "1".into(),
                description: String::new(),
            },
            limits: WorkflowLimits::default(),
            actor_slots: vec![ActorSlot::required_actor("worker", "Worker")],
            runtimes: vec![],
            worksets: vec![],
            initial: "fork".into(),
            states: vec![
                terminal("fork", GraphStateKind::Fork),
                actor("a"),
                actor("b"),
                terminal("join", GraphStateKind::Join),
                terminal("done", GraphStateKind::Succeed),
            ],
            transitions: vec![
                edge("fa", "fork", "a", TransitionEvent::Complete),
                edge("fb", "fork", "b", TransitionEvent::Complete),
                edge("as", "a", "join", TransitionEvent::Success),
                edge("af", "a", "join", TransitionEvent::Failure),
                edge("bs", "b", "join", TransitionEvent::Success),
                edge("bf", "b", "join", TransitionEvent::Failure),
                edge("jd", "join", "done", TransitionEvent::Complete),
            ],
        }
    }

    #[test]
    fn open_rejects_a_foreign_meta_version() {
        let root =
            std::env::temp_dir().join(format!("acativa-strategy-foreign-{}", Uuid::new_v4()));
        let database = root.join("client-state/acativa/strategies.sqlite3");
        fs::create_dir_all(database.parent().unwrap()).unwrap();
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE strategy_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO strategy_meta(key, value) VALUES ('version', '0');",
            )
            .unwrap();
        drop(connection);
        // A version this build did not write is a foreign database, not a
        // migration input: the engine owns no legacy layout to convert.
        assert!(StrategyStore::open(&root, &StoreDialect::generic()).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn event_snapshot_and_outbox_commit_together() {
        let store = StrategyStore::open_in_memory().unwrap();
        store
            .register_definition(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        let binding = store
            .update_binding(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "worker",
                "agent:test",
                "gpt-5",
                "high",
                None,
            )
            .unwrap();
        assert_eq!(binding.model, "gpt-5");
        assert_eq!(binding.reasoning_effort, "high");
        let persisted = store
            .definition_by_revision(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap();
        assert_eq!(persisted.bindings[0].ordinal, 0);
        assert_eq!(persisted.bindings[0].model, "gpt-5");
        assert_eq!(persisted.bindings[0].reasoning_effort, "high");
        let chain = store
            .replace_slot_bindings(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "worker",
                &[
                    BindingCandidate {
                        value_id: "agent:primary".into(),
                        model: "model-a".into(),
                        reasoning_effort: "high".into(),
                    },
                    BindingCandidate {
                        value_id: "agent:fallback".into(),
                        model: "model-b".into(),
                        reasoning_effort: String::new(),
                    },
                ],
                Some(binding.revision),
            )
            .unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].ordinal, 0);
        assert_eq!(chain[1].ordinal, 1);
        assert_eq!(chain[1].value_id, "agent:fallback");
        let preview = store
            .authorization_preview(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap();
        store
            .grant_authorization(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &preview.authorization_digest,
            )
            .unwrap();
        let run = store
            .start_run(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                json!({}),
                "idempotency-test",
                Some("context:test"),
                None,
            )
            .unwrap();
        assert_eq!(run.commands.len(), 1);
        assert_eq!(
            store
                .active_run_for_context(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "context:test",
                )
                .unwrap()
                .map(|snapshot| snapshot.run_id),
            Some(run.run_id.clone())
        );
        let indexed: (String, i64) = store
            .with_connection(|connection| {
                connection
                    .query_row(
                        "SELECT context_id, terminal FROM strategy_runs WHERE run_id=?1",
                        params![run.run_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(indexed, ("context:test".to_owned(), 0));
        let replay = store
            .start_run(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                json!({}),
                "idempotency-test",
                Some("context:test"),
                None,
            )
            .unwrap();
        assert_eq!(run, replay);
    }

    /// The durable half of the Ready-vs-Blocked boundary: a quota-exhausted
    /// run parks in `Blocked` and arms a cooldown for *its own* context only.
    /// The suspended project refuses new admission and new claims; a sibling
    /// project keeps admitting and claiming; the window closes on its own at
    /// its deadline and an operator can release it early.
    #[test]
    fn quota_suspension_is_scoped_to_its_context_and_expires() {
        let store = StrategyStore::open_in_memory()
            .unwrap()
            .with_quota_cooldown_ms(60_000);
        let revision = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();

        let suspended = store
            .start_run(
                revision,
                json!({}),
                "quota-suspended",
                Some("project:a"),
                None,
            )
            .unwrap();
        let sibling = store
            .start_run(
                revision,
                json!({}),
                "quota-sibling",
                Some("project:b"),
                None,
            )
            .unwrap();
        // A run admitted before the window opened is still not dispatchable
        // while its project is suspended.
        let suspended_sibling = store
            .start_run(
                revision,
                json!({}),
                "quota-suspended-sibling",
                Some("project:a"),
                None,
            )
            .unwrap();

        let command = store
            .claim_next_command(&suspended.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &suspended.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: command.id.clone(),
                    attempt_token: command.attempt_token.clone(),
                },
            )
            .unwrap();
        let blocked = store
            .apply_owned_event(
                &suspended.run_id,
                "claimant",
                ReducerEvent::CommandFailed {
                    command_id: command.id.clone(),
                    attempt_token: command.attempt_token.clone(),
                    class: FailureClass::Permanent,
                    code: crate::QUOTA_EXHAUSTED_CODE.into(),
                },
            )
            .unwrap();
        assert_eq!(blocked.status, StrategyRunStatus::Blocked);
        assert_eq!(
            blocked.diagnostic_code.as_deref(),
            Some(crate::QUOTA_EXHAUSTED_CODE)
        );

        let now = now_ms();
        let window = store
            .context_quota_block("project:a", now)
            .unwrap()
            .expect("the suspended project has an open window");
        assert_eq!(window.reason, crate::QUOTA_EXHAUSTED_CODE);
        assert!(window.blocked_until_unix_ms > now);
        assert!(
            store
                .context_quota_block("project:b", now)
                .unwrap()
                .is_none(),
            "one project's quota window must not suspend another"
        );
        assert!(
            store
                .claim_next_command(&suspended_sibling.run_id, "claimant", now_ms() + 60_000)
                .unwrap()
                .is_none(),
            "a run admitted before the window opened must not dispatch during it"
        );

        // The suspended project admits no new run while the window is open,
        // but the sibling project still does, and its live run still claims.
        let refused = store
            .start_run(
                revision,
                json!({}),
                "quota-retry-a",
                Some("project:a"),
                None,
            )
            .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("strategy_context_quota_blocked"),
            "unexpected refusal: {refused}"
        );
        let sibling_again = store
            .start_run(
                revision,
                json!({}),
                "quota-retry-b",
                Some("project:b"),
                None,
            )
            .unwrap();
        assert_eq!(sibling_again.context_id.as_deref(), Some("project:b"));
        assert!(
            store
                .claim_next_command(&sibling.run_id, "claimant", now_ms() + 60_000)
                .unwrap()
                .is_some(),
            "the unaffected project must keep dispatching"
        );

        // The window is a half-open interval: at its deadline it is closed.
        assert!(
            store
                .context_quota_block("project:a", window.blocked_until_unix_ms)
                .unwrap()
                .is_none()
        );

        // An operator release reopens the project without waiting: the
        // previously admitted run becomes claimable again and new admission
        // is permitted.
        assert!(store.clear_context_quota_block("project:a").unwrap());
        assert!(
            store
                .claim_next_command(&suspended_sibling.run_id, "claimant", now_ms() + 60_000)
                .unwrap()
                .is_some(),
            "releasing the window must resume the project's dispatch"
        );
        let reopened = store
            .start_run(
                revision,
                json!({}),
                "quota-reopened-a",
                Some("project:a"),
                None,
            )
            .unwrap();
        assert_eq!(reopened.context_id.as_deref(), Some("project:a"));
    }

    #[test]
    fn effect_authorization_revalidates_digest_owner_and_live_lease() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        let authorization = store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "authorization-fence", None, None)
            .unwrap();
        let command = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: command.id.clone(),
                    attempt_token: command.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .authorize_effect(
                &run.run_id,
                &command.id,
                &command.attempt_token,
                &authorization.authorization_digest,
                "claimant",
                now_ms() + 60_000,
            )
            .unwrap();
        assert!(
            store
                .authorize_effect(
                    &run.run_id,
                    &command.id,
                    &command.attempt_token,
                    &authorization.authorization_digest,
                    "other-claimant",
                    now_ms() + 60_000,
                )
                .is_err()
        );
        store.revoke_authorization(revision).unwrap();
        assert!(
            store
                .authorize_effect(
                    &run.run_id,
                    &command.id,
                    &command.attempt_token,
                    &authorization.authorization_digest,
                    "claimant",
                    now_ms() + 60_000,
                )
                .is_err()
        );
        let next = store.authorization_preview(revision).unwrap();
        let next = store
            .grant_authorization(revision, &next.authorization_digest)
            .unwrap();
        assert!(
            store
                .authorize_effect(
                    &run.run_id,
                    &command.id,
                    &command.attempt_token,
                    &authorization.authorization_digest,
                    "claimant",
                    now_ms() + 60_000,
                )
                .is_err()
        );
        store
            .authorize_effect(
                &run.run_id,
                &command.id,
                &command.attempt_token,
                &next.authorization_digest,
                "claimant",
                now_ms() + 60_000,
            )
            .unwrap();
        let connection = Connection::open(store.db_path()).unwrap();
        connection
            .execute(
                "UPDATE strategy_commands SET lease_until=0 WHERE command_id=?1",
                params![&command.id],
            )
            .unwrap();
        assert!(
            store
                .authorize_effect(
                    &run.run_id,
                    &command.id,
                    &command.attempt_token,
                    &next.authorization_digest,
                    "claimant",
                    now_ms() + 60_000,
                )
                .is_err(),
            "an expired running lease must never issue an effect permit"
        );
    }

    #[test]
    fn expired_claim_recovery_is_atomic_and_retries_before_start() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        store
            .register_definition(
                revision,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "recovery-test", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        let connection = Connection::open(store.db_path()).unwrap();
        connection
            .execute(
                "UPDATE strategy_commands SET lease_until=0 WHERE command_id=?1",
                params![claimed.id],
            )
            .unwrap();

        assert!(store.recover_next_expired_command(&run.run_id).unwrap());
        assert!(!store.recover_next_expired_command(&run.run_id).unwrap());
        assert!(
            store
                .renew_command_lease(&claimed.id, "claimant", now_ms() + 60_000)
                .is_err()
        );
        let recovered = store.run(&run.run_id).unwrap();
        // The expired attempt is settled, never reissued under the same
        // identity: the reclaim consumed one attempt of the run's budget and
        // retried through the lineage, so the replacement is a new command
        // at the next attempt number under a fresh fencing token.
        assert_eq!(recovered.commands.len(), 2);
        assert_eq!(
            recovered.commands[&claimed.id].status,
            CommandStatus::Cancelled
        );
        let pending = recovered
            .commands
            .values()
            .find(|command| command.status == CommandStatus::Pending)
            .expect("the reclaim emitted the next attempt");
        assert_ne!(pending.id, claimed.id);
        assert_eq!(pending.attempt, claimed.attempt + 1);
        assert_ne!(pending.attempt_token, claimed.attempt_token);
        let reclaimed = store
            .claim_next_command(&run.run_id, "new-claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        assert_eq!(reclaimed.id, pending.id);
        assert_eq!(reclaimed.attempt_token, pending.attempt_token);
        assert!(
            store
                .renew_command_lease(&claimed.id, "claimant", now_ms() + 60_000)
                .is_err()
        );
    }

    /// A store-managed file written before a refinement index existed is
    /// upgraded in place on `open`, never refused: the published-layout
    /// check admits either side of a declared refinement, then
    /// `validate_current_schema` applies it without touching rows. Any
    /// other missing index remains a foreign shape.
    #[test]
    fn open_applies_refinement_indexes_to_existing_stores() {
        let root = std::env::temp_dir().join(format!("acativa-strategy-index-{}", Uuid::new_v4()));
        let store = StrategyStore::open(&root, &StoreDialect::generic()).unwrap();
        let path = store.db_path().to_owned();
        drop(store);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "DROP INDEX strategy_commands_run_lease_idx;
                 DROP INDEX strategy_commands_run_idx;",
            )
            .unwrap();
        drop(connection);
        let reopened = StrategyStore::open(&root, &StoreDialect::generic()).unwrap();
        let restored = reopened
            .with_connection(|connection| {
                Ok(connection.query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name IN
                       ('strategy_commands_run_lease_idx', 'strategy_commands_run_idx')",
                    [],
                    |row| row.get::<_, i64>(0),
                )?)
            })
            .unwrap();
        assert_eq!(restored, 2, "refinement indexes are applied on open");
        drop(reopened);
        // Tolerance is scoped to the declared refinements: a file missing a
        // required index is still refused without a repair attempt.
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("DROP INDEX strategy_commands_ready_idx;")
            .unwrap();
        drop(connection);
        assert!(StrategyStore::open(&root, &StoreDialect::generic()).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn prune_removes_terminal_state_and_keeps_live_runs() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        let authorization = store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();

        // Two terminal runs; each settled outcome leaves a durable receipt.
        let mut terminal = Vec::new();
        for key in ["prune-oldest", "prune-newest"] {
            let run = store
                .start_run(revision, json!({}), key, None, None)
                .unwrap();
            let command = store
                .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
                .unwrap()
                .unwrap();
            store
                .apply_owned_event(
                    &run.run_id,
                    "claimant",
                    ReducerEvent::CommandStarted {
                        command_id: command.id.clone(),
                        attempt_token: command.attempt_token.clone(),
                    },
                )
                .unwrap();
            store
                .authorize_effect(
                    &run.run_id,
                    &command.id,
                    &command.attempt_token,
                    &authorization.authorization_digest,
                    "claimant",
                    now_ms() + 60_000,
                )
                .unwrap();
            let settled = store
                .apply_owned_event_with_receipt(
                    &run.run_id,
                    "claimant",
                    ReducerEvent::CommandSucceeded {
                        command_id: command.id.clone(),
                        attempt_token: command.attempt_token.clone(),
                        output: json!({"key": key}),
                    },
                    json!({"receipt": key}),
                )
                .unwrap();
            assert_eq!(settled.status, StrategyRunStatus::Completed);
            terminal.push((run.run_id.clone(), command));
        }
        let live = store
            .start_run(revision, json!({}), "prune-live", None, None)
            .unwrap();

        // Deterministic ordering: the first completed run is the oldest.
        let connection = Connection::open(store.db_path()).unwrap();
        connection
            .execute(
                "UPDATE strategy_runs SET updated_at=1 WHERE run_id=?1",
                params![terminal[0].0],
            )
            .unwrap();
        drop(connection);

        for (keep_runs, keep_events) in [
            (PRUNE_KEEP_CEILING + 1, 1),
            (1, PRUNE_KEEP_CEILING + 1),
            // Zero retained runs would erase every settled record at once.
            (0, 1),
        ] {
            assert_eq!(
                store
                    .prune(keep_runs, keep_events, false)
                    .unwrap_err()
                    .to_string(),
                "strategy_prune_bounds_invalid"
            );
        }
        let report = store.prune(1, 1, true).unwrap();
        assert_eq!(report.runs_pruned, 1);
        assert_eq!(report.receipts_pruned, 1);
        assert!(report.vacuumed);
        assert!(store.run(&terminal[0].0).is_err());
        assert!(
            store
                .command_receipt(
                    &terminal[0].0,
                    &terminal[0].1.id,
                    &terminal[0].1.attempt_token
                )
                .unwrap()
                .is_none(),
            "a receipt leaves with its pruned run"
        );
        assert_eq!(
            store.run(&terminal[1].0).unwrap().status,
            StrategyRunStatus::Completed
        );
        assert!(
            store
                .command_receipt(
                    &terminal[1].0,
                    &terminal[1].1.id,
                    &terminal[1].1.attempt_token
                )
                .unwrap()
                .is_some()
        );
        assert!(store.run(&live.run_id).is_ok());
    }

    /// A `CancelInDoubt` run is terminal but still owns unresolved positions:
    /// its command rows are the only durable record that an external effect
    /// may already have executed. Prune keeps such runs out of the doomed
    /// set — like the usage ledger keeps unresolved reservations — so a late
    /// provider result still has something to settle against and the
    /// maintenance reader keeps reporting the blocker.
    #[test]
    fn prune_keeps_cancel_in_doubt_runs_settleable() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "5555555555555555555555555555555555555555555555555555555555555555";
        let fork_revision = "6666666666666666666666666666666666666666666666666666666666666666";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .register_definition(fork_revision, fork_revision, &fork_workflow(), 1, 1)
            .unwrap();
        for rev in [revision, fork_revision] {
            store
                .update_binding(rev, "worker", "agent:test", "", "", None)
                .unwrap();
            let preview = store.authorization_preview(rev).unwrap();
            store
                .grant_authorization(rev, &preview.authorization_digest)
                .unwrap();
        }

        // Two completed runs; the doomed one is older than the kept one.
        let mut terminal = Vec::new();
        for key in ["prune-doomed", "prune-kept"] {
            let run = store
                .start_run(revision, json!({}), key, None, None)
                .unwrap();
            let command = store
                .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
                .unwrap()
                .unwrap();
            store
                .apply_owned_event(
                    &run.run_id,
                    "claimant",
                    ReducerEvent::CommandStarted {
                        command_id: command.id.clone(),
                        attempt_token: command.attempt_token.clone(),
                    },
                )
                .unwrap();
            let settled = store
                .apply_owned_event(
                    &run.run_id,
                    "claimant",
                    ReducerEvent::CommandSucceeded {
                        command_id: command.id.clone(),
                        attempt_token: command.attempt_token.clone(),
                        output: json!({"key": key}),
                    },
                )
                .unwrap();
            assert_eq!(settled.status, StrategyRunStatus::Completed);
            terminal.push(run.run_id.clone());
        }

        // The fork run holds two in-flight positions: one turns in-doubt,
        // the other stays cancel-requested — so the run is terminal
        // (CancelInDoubt) while still owning a live provider call.
        let doubt = store
            .start_run(fork_revision, json!({}), "prune-in-doubt", None, None)
            .unwrap();
        let mut claimed = Vec::new();
        for _ in 0..2 {
            claimed.push(
                store
                    .claim_next_command(&doubt.run_id, "claimant", now_ms() + 60_000)
                    .unwrap()
                    .unwrap(),
            );
        }
        for command in &claimed {
            store
                .apply_owned_event(
                    &doubt.run_id,
                    "claimant",
                    ReducerEvent::CommandStarted {
                        command_id: command.id.clone(),
                        attempt_token: command.attempt_token.clone(),
                    },
                )
                .unwrap();
        }
        store
            .apply_event(&doubt.run_id, ReducerEvent::CancelRequested)
            .unwrap();
        store
            .apply_owned_event(
                &doubt.run_id,
                "claimant",
                ReducerEvent::CancellationUnknown {
                    command_id: claimed[0].id.clone(),
                    attempt_token: claimed[0].attempt_token.clone(),
                },
            )
            .unwrap();
        let snapshot = store.run(&doubt.run_id).unwrap();
        assert_eq!(snapshot.status, StrategyRunStatus::CancelInDoubt);
        assert_eq!(
            snapshot.commands[&claimed[0].id].status,
            CommandStatus::InDoubt
        );
        assert_eq!(
            snapshot.commands[&claimed[1].id].status,
            CommandStatus::CancelRequested
        );

        // Ordering: the in-doubt run is the oldest terminal run, the doomed
        // completed run next, the kept completed run newest.
        let connection = Connection::open(store.db_path()).unwrap();
        for (stamp, run_id) in [(1, &doubt.run_id), (2, &terminal[0]), (3, &terminal[1])] {
            connection
                .execute(
                    "UPDATE strategy_runs SET updated_at=?2 WHERE run_id=?1",
                    params![run_id, stamp],
                )
                .unwrap();
        }
        drop(connection);

        let report = store.prune(1, 1, false).unwrap();
        assert_eq!(report.runs_pruned, 1, "only the settled run is doomed");
        assert!(store.run(&terminal[0]).is_err());
        let surviving = store.run(&doubt.run_id).unwrap();
        assert_eq!(surviving.status, StrategyRunStatus::CancelInDoubt);
        assert_eq!(
            surviving.commands[&claimed[1].id].status,
            CommandStatus::CancelRequested,
            "the blocker stays reported"
        );

        // The late provider result still settles: the surviving
        // cancel-requested position acknowledges, while the in-doubt one
        // keeps the run honest.
        let resolved = store
            .apply_owned_event(
                &doubt.run_id,
                "claimant",
                ReducerEvent::CancellationAcknowledged {
                    command_id: claimed[1].id.clone(),
                    attempt_token: claimed[1].attempt_token.clone(),
                },
            )
            .unwrap();
        assert_eq!(resolved.status, StrategyRunStatus::CancelInDoubt);
        assert_eq!(
            resolved.commands[&claimed[1].id].status,
            CommandStatus::Cancelled
        );
        assert_eq!(
            resolved.commands[&claimed[0].id].status,
            CommandStatus::InDoubt
        );
    }

    #[test]
    fn oversized_receipts_are_refused_before_any_commit() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        let authorization = store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "receipt-cap", None, None)
            .unwrap();
        let command = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: command.id.clone(),
                    attempt_token: command.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .authorize_effect(
                &run.run_id,
                &command.id,
                &command.attempt_token,
                &authorization.authorization_digest,
                "claimant",
                now_ms() + 60_000,
            )
            .unwrap();
        let oversized = json!({"blob": "x".repeat(64 * 1024)});
        assert_eq!(
            store
                .apply_owned_event_with_receipt(
                    &run.run_id,
                    "claimant",
                    ReducerEvent::CommandSucceeded {
                        command_id: command.id.clone(),
                        attempt_token: command.attempt_token.clone(),
                        output: json!({}),
                    },
                    oversized,
                )
                .unwrap_err()
                .to_string(),
            "strategy_receipt_too_large"
        );
        // The refusal happened inside the transaction: no outcome and no
        // receipt committed, so the attempt is still running.
        let snapshot = store.run(&run.run_id).unwrap();
        assert_eq!(
            snapshot.commands[&command.id].status,
            CommandStatus::Running
        );
        assert!(
            store
                .command_receipt(&run.run_id, &command.id, &command.attempt_token)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn expired_running_effect_is_fenced_in_doubt_without_retry() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        store
            .register_definition(
                revision,
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "running-recovery-test", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        let connection = Connection::open(store.db_path()).unwrap();
        connection
            .execute(
                "UPDATE strategy_commands SET lease_until=0 WHERE command_id=?1",
                params![claimed.id],
            )
            .unwrap();

        assert!(store.recover_next_expired_command(&run.run_id).unwrap());
        let recovered = store.run(&run.run_id).unwrap();
        assert_eq!(recovered.status, StrategyRunStatus::CancelInDoubt);
        assert_eq!(
            recovered.commands[&claimed.id].status,
            CommandStatus::InDoubt
        );
        assert!(
            !recovered
                .commands
                .values()
                .any(|command| command.attempt == 2)
        );
    }

    #[test]
    fn an_unexpired_claim_stays_held_when_this_host_becomes_the_driver() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        store
            .register_definition(
                revision,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "abandoned-host-recovery", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();

        // A previous host process disappearing is not lease revocation, so the
        // still-valid claim is neither released nor retried.
        assert!(!store.recover_next_expired_command(&run.run_id).unwrap());
        let held = store.run(&run.run_id).unwrap();
        assert_eq!(held.commands[&claimed.id].status, CommandStatus::Running);
        assert!(held.commands[&claimed.id].failure_code.is_none());
        assert!(
            !held.commands.values().any(|command| command.attempt == 2),
            "an unexpired in-flight effect is never repeated"
        );
        assert_eq!(held.status, StrategyRunStatus::Running);
    }

    #[test]
    fn a_released_unexpired_claim_never_becomes_retryable() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "5656565656565656565656565656565656565656565656565656565656565656";
        store
            .register_definition(
                revision,
                "7878787878787878787878787878787878787878787878787878787878787878",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "held-claim", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();

        // The owner settles its own attempt; nothing else may report on it.
        assert!(
            store
                .apply_owned_event(
                    &run.run_id,
                    "claimant",
                    ReducerEvent::CommandSucceeded {
                        command_id: claimed.id.clone(),
                        attempt_token: "attempt:someone-else".into(),
                        output: json!({ "ok": true }),
                    },
                )
                .is_err(),
            "a stale owner result cannot settle an attempt it does not own"
        );
        let unchanged = store.run(&run.run_id).unwrap();
        assert_eq!(
            unchanged.commands[&claimed.id].status,
            CommandStatus::Running
        );
        assert!(unchanged.commands[&claimed.id].output_digest.is_none());
    }

    #[test]
    fn bind_context_if_absent_fills_an_unbound_run() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "1111111111111111111111111111111111111111111111111111111111111111";
        store
            .register_definition(
                revision,
                "2222222222222222222222222222222222222222222222222222222222222222",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "bind-context", None, None)
            .unwrap();
        assert!(run.context_id.is_none());
        store
            .bind_context_if_absent(&run.run_id, "context:group")
            .unwrap();
        store
            .bind_context_if_absent(&run.run_id, "context:other")
            .unwrap();
        let bound = store.run(&run.run_id).unwrap();
        assert_eq!(bound.context_id.as_deref(), Some("context:group"));
    }

    /// Recovery selects and transitions the expired claim inside one
    /// immediate transaction, so a lease renewal that committed first is
    /// observed under the same write lock and the claim is never retried or
    /// marked in-doubt behind its owner's back.
    #[test]
    fn a_renewed_claim_is_never_recovered() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "renewal-fence", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .renew_command_lease(&claimed.id, "claimant", now_ms() + 120_000)
            .unwrap();
        assert!(!store.recover_next_expired_command(&run.run_id).unwrap());
        let held = store.run(&run.run_id).unwrap();
        assert_eq!(held.commands[&claimed.id].status, CommandStatus::Running);
    }

    /// A command whose effect outcome is unknowable cannot be cancelled into
    /// a clean `Cancelled` report: the run stays `CancelInDoubt` until every
    /// position is resolved.
    #[test]
    fn an_in_doubt_position_holds_cancellation_open() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "cancel-in-doubt-single", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .apply_event(&run.run_id, ReducerEvent::CancelRequested)
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CancellationUnknown {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        // A second cancel request re-evaluates; the in-doubt position keeps
        // the run open instead of being reported cancelled.
        store
            .apply_event(&run.run_id, ReducerEvent::CancelRequested)
            .unwrap();
        let snapshot = store.run(&run.run_id).unwrap();
        assert_eq!(snapshot.status, StrategyRunStatus::CancelInDoubt);
        assert_eq!(
            snapshot.commands[&claimed.id].status,
            CommandStatus::InDoubt
        );
    }

    /// The host's verified report on an in-doubt position settles it
    /// through the ordinary callback events: the position lands on the
    /// reported terminal and the cancelling run leaves `CancelInDoubt`
    /// instead of waiting on an answer that may never arrive.
    #[test]
    fn a_verified_outcome_settles_an_in_doubt_position() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "7777777777777777777777777777777777777777777777777777777777777777";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "settle-in-doubt", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .apply_event(&run.run_id, ReducerEvent::CancelRequested)
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CancellationUnknown {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        assert_eq!(
            store.run(&run.run_id).unwrap().status,
            StrategyRunStatus::CancelInDoubt
        );

        // The host inspected the external effect and reports the verified
        // failure: the position settles and the cancellation finalises.
        let settled = store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandFailed {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                    class: FailureClass::Permanent,
                    code: "verified_misfire".to_string(),
                },
            )
            .unwrap();
        assert_eq!(settled.commands[&claimed.id].status, CommandStatus::Failed);
        assert_eq!(settled.status, StrategyRunStatus::Cancelled);

        // The same verified-success report on an acknowledged position
        // settles it as `Cancelled`, likewise releasing the run.
        let run = store
            .start_run(revision, json!({}), "settle-in-doubt-ack", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .apply_event(&run.run_id, ReducerEvent::CancelRequested)
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CancellationUnknown {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        let settled = store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CancellationAcknowledged {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        assert_eq!(
            settled.commands[&claimed.id].status,
            CommandStatus::Cancelled
        );
        assert_eq!(settled.status, StrategyRunStatus::Cancelled);
    }

    /// An in-doubt position that did not come from a cancel resolves to
    /// the verified outcome instead of holding the run forever: a
    /// reported success drives the state machine onward like any other.
    #[test]
    fn a_verified_success_unblocks_a_natural_in_doubt() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "8888888888888888888888888888888888888888888888888888888888888888";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let run = store
            .start_run(revision, json!({}), "natural-in-doubt", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&run.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        let doubted = store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandFailed {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                    class: FailureClass::InDoubt,
                    code: "effect_outcome_unknown".to_string(),
                },
            )
            .unwrap();
        assert_eq!(doubted.status, StrategyRunStatus::CancelInDoubt);
        assert_eq!(doubted.commands[&claimed.id].status, CommandStatus::InDoubt);

        // The host verified the effect did complete: the ordinary success
        // report settles the position and drives the run to completion.
        let settled = store
            .apply_owned_event(
                &run.run_id,
                "claimant",
                ReducerEvent::CommandSucceeded {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                    output: json!({"verified": true}),
                },
            )
            .unwrap();
        assert_eq!(
            settled.commands[&claimed.id].status,
            CommandStatus::Succeeded
        );
        assert_eq!(settled.status, StrategyRunStatus::Completed);
    }

    /// A run loses its retention exemption once its in-doubt positions
    /// settle: with nothing in flight it is ordinary terminal history and
    /// prunes by the same keep bound as every other finished run.
    #[test]
    fn a_settled_in_doubt_run_becomes_prunable() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "9999999999999999999999999999999999999999999999999999999999999999";
        store
            .register_definition(revision, revision, &workflow(), 1, 1)
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let preview = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &preview.authorization_digest)
            .unwrap();
        let doubt = store
            .start_run(revision, json!({}), "prune-settled-in-doubt", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&doubt.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &doubt.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .apply_event(&doubt.run_id, ReducerEvent::CancelRequested)
            .unwrap();
        store
            .apply_owned_event(
                &doubt.run_id,
                "claimant",
                ReducerEvent::CancellationUnknown {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        let settled = store
            .apply_owned_event(
                &doubt.run_id,
                "claimant",
                ReducerEvent::CancellationAcknowledged {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        assert_eq!(settled.status, StrategyRunStatus::Cancelled);

        let kept = store
            .start_run(revision, json!({}), "prune-kept-terminal", None, None)
            .unwrap();
        let command = store
            .claim_next_command(&kept.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &kept.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: command.id.clone(),
                    attempt_token: command.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .apply_owned_event(
                &kept.run_id,
                "claimant",
                ReducerEvent::CommandSucceeded {
                    command_id: command.id.clone(),
                    attempt_token: command.attempt_token.clone(),
                    output: json!({}),
                },
            )
            .unwrap();

        // The settled run is the older terminal row; the completed one is
        // the newest and stays under keep_terminal_runs.
        let connection = Connection::open(store.db_path()).unwrap();
        for (stamp, run_id) in [(1, &doubt.run_id), (2, &kept.run_id)] {
            connection
                .execute(
                    "UPDATE strategy_runs SET updated_at=?2 WHERE run_id=?1",
                    params![run_id, stamp],
                )
                .unwrap();
        }
        drop(connection);

        let report = store.prune(1, 1, false).unwrap();
        assert_eq!(
            report.runs_pruned, 1,
            "the resolved run is ordinary history"
        );
        assert!(store.run(&doubt.run_id).is_err());
        assert_eq!(
            store.run(&kept.run_id).unwrap().status,
            StrategyRunStatus::Completed
        );
    }

    /// The in-memory store's scratch file lives in a directory only this user
    /// can read and disappears with the last handle.
    #[test]
    fn in_memory_store_scratch_dir_is_private_and_removed() {
        let store = StrategyStore::open_in_memory().unwrap();
        let dir = store.db_path().parent().unwrap().to_owned();
        assert!(store.db_path().exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        drop(store);
        assert!(!dir.exists(), "scratch directory removed with the store");
    }

    #[test]
    fn terminal_event_history_prunes_without_touching_live_runs() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        store
            .register_definition(
                revision,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let authorization = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &authorization.authorization_digest)
            .unwrap();
        let done = store
            .start_run(revision, json!({}), "prune-terminal", None, None)
            .unwrap();
        let live = store
            .start_run(revision, json!({}), "prune-live", None, None)
            .unwrap();
        let claimed = store
            .claim_next_command(&done.run_id, "claimant", now_ms() + 60_000)
            .unwrap()
            .unwrap();
        store
            .apply_owned_event(
                &done.run_id,
                "claimant",
                ReducerEvent::CommandStarted {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                },
            )
            .unwrap();
        store
            .authorize_effect(
                &done.run_id,
                &claimed.id,
                &claimed.attempt_token,
                &authorization.authorization_digest,
                "claimant",
                now_ms() + 60_000,
            )
            .unwrap();
        store
            .apply_owned_event(
                &done.run_id,
                "claimant",
                ReducerEvent::CommandSucceeded {
                    command_id: claimed.id.clone(),
                    attempt_token: claimed.attempt_token.clone(),
                    output: json!({"ok": true}),
                },
            )
            .unwrap();
        assert_eq!(
            store.run(&done.run_id).unwrap().status,
            StrategyRunStatus::Completed
        );

        let count = |run_id: &str| -> i64 {
            store
                .with_connection(|connection| {
                    connection
                        .query_row(
                            "SELECT COUNT(*) FROM strategy_run_events WHERE run_id=?1",
                            params![run_id],
                            |row| row.get(0),
                        )
                        .map_err(Into::into)
                })
                .unwrap()
        };
        let terminal_events = count(&done.run_id);
        let live_events = count(&live.run_id);
        assert!(terminal_events > 2 && live_events > 0);

        // Keep only the newest event on the terminal run; the live run's
        // history is still load-bearing and must be untouched.
        let pruned = store.prune_terminal_events(1).unwrap();
        assert_eq!(pruned, terminal_events as u64 - 1);
        assert_eq!(count(&done.run_id), 1);
        assert_eq!(count(&live.run_id), live_events);
        // Idempotent: nothing left beyond the retained window.
        assert_eq!(store.prune_terminal_events(1).unwrap(), 0);
    }

    #[test]
    fn suppressed_outbox_persists_no_transition_intents() {
        let store = StrategyStore::open_in_memory().unwrap();
        let revision = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        store
            .register_definition(
                revision,
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                &workflow(),
                1,
                1,
            )
            .unwrap();
        store
            .update_binding(revision, "worker", "agent:test", "", "", None)
            .unwrap();
        let authorization = store.authorization_preview(revision).unwrap();
        store
            .grant_authorization(revision, &authorization.authorization_digest)
            .unwrap();

        // Default: the outbox is on so a decorator attached later can still
        // reconcile this transition's backlog.
        let observed = store
            .start_run(revision, json!({}), "outbox-on", None, None)
            .unwrap();
        assert!(!store.pending_transition_intents().unwrap().is_empty());

        // Suppressed: a host on the direct API that never observes stops
        // accumulating rows nothing would acknowledge.
        store.suppress_transition_intents();
        store
            .start_run(revision, json!({}), "outbox-off", None, None)
            .unwrap();
        let pending = store.pending_transition_intents().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].run_id, observed.run_id);
    }

    #[test]
    fn a_claim_for_an_unknown_run_still_reports_not_found() {
        let store = StrategyStore::open_in_memory().unwrap();
        let error = store
            .claim_next_command("run:unknown", "claimant", now_ms() + 60_000)
            .expect_err("an unknown run must not be reported as no work");
        assert!(
            error.to_string().contains("strategy_run_not_found"),
            "the preflight must not swallow a stale run id: {error}"
        );
    }
}
