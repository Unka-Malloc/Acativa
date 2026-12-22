//! Per-context quota cooldown gates.
//!
//! A quota exhaustion suspends *one project*, not the host: the run that hit it
//! parks in [`crate::StrategyRunStatus::Blocked`], and the store records a
//! cooldown window keyed by the run's host-supplied `context_id` (the grouping
//! key a host uses for a project, tenant, channel or document). While that
//! window is open:
//!
//! * a new run for the same context is refused at admission, and
//! * a claim for another live run of that context returns no work,
//!
//! so a burst of quota failures cannot turn into a host-wide deadlock or a
//! whole-tenant avalanche. Every other context keeps admitting and claiming
//! normally, and the gate expires on its own when the window closes.
//!
//! The table is created on demand by its owner rather than being part of the
//! published core layout: an existing store gains it on its next write without
//! a schema-version migration, and a read-only store with no table simply
//! reports no active block.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::workflow::machine::{QUOTA_EXHAUSTED_CODE, RunSnapshot};

/// The default project-scoped cooldown armed by a quota-blocked run. A host
/// that runs on a different quota-refill cadence overrides it with
/// [`crate::store::StrategyStore::with_quota_cooldown_ms`].
pub const DEFAULT_CONTEXT_QUOTA_COOLDOWN_MS: i64 = 60_000;

/// Durable record of one context's open quota cooldown window.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextQuotaBlock {
    pub context_id: String,
    pub blocked_until_unix_ms: i64,
    pub reason: String,
}

pub(crate) const TABLE: &str = "strategy_context_quota_blocks";

pub(crate) fn initialize_schema(connection: &Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS strategy_context_quota_blocks(
           context_id TEXT PRIMARY KEY,
           blocked_until INTEGER NOT NULL,
           reason TEXT NOT NULL,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS strategy_context_quota_blocks_until
           ON strategy_context_quota_blocks(blocked_until);",
    )?;
    Ok(())
}

fn table_exists(connection: &Connection) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        params![TABLE],
        |row| row.get(0),
    )?)
}

/// Arm (or extend) the cooldown for the context a quota-blocked run names.
///
/// The extension is monotone: a second observation inside the same window can
/// never shorten it. A run with no `context_id` has only its own `Blocked`
/// state; there is no project to gate.
pub(crate) fn arm(
    connection: &Connection,
    snapshot: &RunSnapshot,
    now_unix_ms: i64,
    cooldown_ms: i64,
) -> Result<()> {
    if !snapshot.quota_suspended() || cooldown_ms <= 0 {
        return Ok(());
    }
    let Some(context_id) = snapshot.context_id.as_deref() else {
        return Ok(());
    };
    initialize_schema(connection)?;
    let blocked_until = now_unix_ms.saturating_add(cooldown_ms);
    connection.execute(
        "INSERT INTO strategy_context_quota_blocks(
           context_id, blocked_until, reason, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT(context_id) DO UPDATE SET
           blocked_until=excluded.blocked_until,
           reason=excluded.reason,
           updated_at=excluded.updated_at
         WHERE excluded.blocked_until > strategy_context_quota_blocks.blocked_until",
        params![context_id, blocked_until, QUOTA_EXHAUSTED_CODE, now_unix_ms],
    )?;
    Ok(())
}

/// The context's cooldown window when it is still open at `now_unix_ms`.
pub(crate) fn active_block(
    connection: &Connection,
    context_id: Option<&str>,
    now_unix_ms: i64,
) -> Result<Option<ContextQuotaBlock>> {
    let Some(context_id) = context_id else {
        return Ok(None);
    };
    if !table_exists(connection)? {
        return Ok(None);
    }
    let row: Option<(i64, String)> = connection
        .query_row(
            "SELECT blocked_until, reason FROM strategy_context_quota_blocks
             WHERE context_id=?1",
            params![context_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(row
        .filter(|(blocked_until, _)| *blocked_until > now_unix_ms)
        .map(|(blocked_until_unix_ms, reason)| ContextQuotaBlock {
            context_id: context_id.to_owned(),
            blocked_until_unix_ms,
            reason,
        }))
}

/// Remove a context's cooldown before it expires (operator release).
pub(crate) fn clear(connection: &Connection, context_id: &str) -> Result<bool> {
    initialize_schema(connection)?;
    Ok(connection.execute(
        "DELETE FROM strategy_context_quota_blocks WHERE context_id=?1",
        params![context_id],
    )? == 1)
}
