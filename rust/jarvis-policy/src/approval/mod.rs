//! In-memory approval workflow.
//!
//! A request registers a pending entry and waits until a decision is made
//! (via the HTTP approve/deny endpoints) or the configured timeout elapses.
//! Decisions are held in memory; an opt-in PostgreSQL backend
//! ([`crate::persistence::PgApprovalPersistence`]) can durably CAS the decision
//! and write the audit row in one transaction when `pg_url` is configured.
//! On startup, [`ApprovalStore::reconcile_pending`] loads undecided durable
//! rows: live holds are re-registered without a waiter and expired holds are
//! settled with an audit record, so stale approvals never linger in the UI.
//! Recovery honours `max_pending`; the surplus is settled as `Expired` with an
//! audit row rather than silently exceeding the cap. Recovered holds have no
//! timer of their own: the lazy `prune` sweep is their timeout path, and it
//! commits [`ApprovalPersistence::mark_expired`] before evicting
//! an expired entry so no durable row is left undecided and unaudited. A
//! failed commit leaves the entry Pending so a later sweep can retry the
//! audit write instead of silently losing it. R5-C: the sweep classifies in a
//! short locked section, commits with the store lock released (so a hanging
//! backend cannot block `status`/`decide`/`list_pending`), then stamps and
//! evicts in a second short section.
//!
//! R4-C / I46-B: the `deciding` claim is owned by an RAII [`DecidingGuard`]
//! backed by a generation token in a shared atomic. Each guard releases only
//! its own generation, so a second guard created while the first is still in
//! flight cannot have its flag cleared by the first guard's `Drop`. Its `Drop`
//! releases that generation synchronously, so a `decide` (or timeout) future
//! cancelled mid-commit always leaves the entry `Pending` instead of stranding
//! a flag that blocks both `prune` and later `decide` calls until restart. A
//! time-based stale-claim heuristic was considered and rejected: a grace window
//! that expires while a legitimate durable commit is still in flight could
//! split brain (durable `Approved` vs memory `Expired`). `apply_prune` also
//! preserves any decision stamped by a competing winner while its durable
//! commit was in flight, instead of sending `Expired` over it and evicting it.
//! I48-C extends that same winner-preservation rule to `decide`'s post-commit
//! publish: a decision stamped by a concurrent timeout/prune/lost-ack recovery
//! is kept, and the losing decide reports `AlreadyDecided` without a second
//! watch send. User notification (HA/phone) will be layered on top later.
//!
//! Approval is intentionally HTTP-only: the gRPC surface is limited to
//! authorization and kill-switch operations so a long-running human decision
//! never occupies a gRPC stream.

mod decide_and_prune;
mod persistence;
mod request;
mod state;

#[cfg(test)]
mod tests;

pub use persistence::{
    ApprovalError, ApprovalPersistence, LoadedDecision, NoopPersistence, QUEUE_FULL_REASON,
};
pub use request::{ApprovalStore, DEFAULT_MAX_PENDING};
