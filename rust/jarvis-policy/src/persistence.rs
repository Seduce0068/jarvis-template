//! PostgreSQL-backed approval persistence (I30-A, 案A).
//!
//! This module reuses the schema from `rust/migrations/001_initial.sql` living
//! in the shared JARVIS database: `approval_requests` for the durable CAS and
//! `audit_log` for the compliance record. A decision is committed in **one**
//! transaction: the `UPDATE ... WHERE decided_at IS NULL RETURNING ...` CAS and
//! the `audit_log` INSERT either both succeed or both roll back.
//!
//! The [`ApprovalStore`](crate::approval::ApprovalStore) publishes the decision
//! to its `watch` channel only after [`ApprovalPersistence::record_decision`]
//! returns `Ok`, which for this backend means after `Transaction::commit`.
//! At startup the same transaction is reused by `mark_expired` to settle holds
//! that expired while the service was down.
//!
//! I32-C: the single `tokio_postgres::Client` is treated as a replaceable
//! *connection generation*. A PostgreSQL restart closes that one socket, after
//! which every later operation would fail forever. On a transport error the
//! generation is discarded and a fresh connection is opened, under a bounded
//! retry budget ([`MAX_DB_ATTEMPTS`]), so decisions recover automatically while
//! a genuine outage still ends in the `Persistence`/HTTP 503 channel.
//!
//! I34-D: a successful `commit` whose acknowledgement is lost used to be
//! retried; the retry's zero-row CAS was then reported as `AlreadyDecided`
//! even though this very call had committed (DB `approved`, waiter `Expired`,
//! operator 409). The committed state is now read back both when a transaction
//! attempt fails and when the CAS finds no undecided row: a row carrying the
//! decision we attempted is our own success, while a different decision still
//! reports `AlreadyDecided`. No second audit row is written on that path.
//!
//! I36-B: a transport error that may have hidden a successful `commit` used to
//! give up in two places — a failed reconnect returned `Persistence` before the
//! read-back probe ran, and the probe treated its own errors as `Undecided`,
//! returning `Persistence` on the final attempt without ever opening a fresh
//! connection generation. The post-error read-back now runs on every attempt
//! (including the last) — on a fresh generation while the shared budget allows
//! (I41-D), and on the current generation otherwise, except that the final
//! attempt's one-shot retry keeps a reserved slot for a fresh generation
//! (I42-C) — and a failed reconnect is not fatal to the probe. A genuine
//! inability to read the durable state still ends in `Persistence`.
//!
//! I38-A: the read-back used to loop [`MAX_DB_ATTEMPTS`] generations *inside*
//! each of the `MAX_DB_ATTEMPTS` transaction attempts (up to nine TCP
//! connections before a 503). Probe and transaction now share one budget: the
//! initial generation is already open and each reconnect consumes one slot, so
//! the whole operation touches at most `MAX_DB_ATTEMPTS` generations (the
//! initial one plus `MAX_DB_ATTEMPTS - 1` reconnects). A retry's zero-row CAS
//! plus in-transaction read still detects our own lost commit, and the
//! `OurCommit` / `CompetingDecision` classification is unchanged. The new
//! [`ApprovalPersistence::load_decision`] seam also lets the approval store
//! re-read the authoritative decision after a lost expiry CAS.
//!
//! I40-A (a): the final transaction attempt gets one dedicated extra read-back
//! probe when its regular probe hits a transport error. This restores the
//! I36-B "lost ack is success" contract even when every per-attempt probe lost
//! its socket, without raising the [`MAX_DB_ATTEMPTS`] cap.
//!
//! I41-D: the shared budget is now explicit ([`GenerationBudget`]) and also
//! covers reconnects *requested by the probes*. A failing attempt's probe may
//! spend a slot before the next attempt starts, but never the last one: a
//! single reconnect stays reserved for the final attempt. A fully dead DB
//! therefore touches at most `MAX_DB_ATTEMPTS` generations, not
//! `MAX_DB_ATTEMPTS + 2`.
//!
//! I42-C: the reserved slot is spent *only* by the final attempt's one-shot
//! retry. That retry now probes a different connection generation than the
//! first (transport-failed) probe, so a dead DB can no longer hide our commit
//! behind two probes on the same broken socket and degrade a lost ack into
//! `Persistence`/503. The total generation cap is unchanged.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::approval::{ApprovalError, ApprovalPersistence, LoadedDecision};
use crate::policy::{ApprovalDecision, ApprovalRequest};

/// Upper bound on connection generations touched by a single persistence
/// operation: the generation already open when the call starts plus at most
/// `MAX_DB_ATTEMPTS - 1` reconnects. Transaction attempts and their read-back
/// probes draw from this one budget ([`GenerationBudget`]), so a dead
/// PostgreSQL cannot multiply TCP connects before the call fails closed with a
/// transient [`ApprovalError::Persistence`] (HTTP 503, retry later).
const MAX_DB_ATTEMPTS: usize = 3;

/// Pure retry decision, split out from I/O so it is unit-testable without a
/// database: retry only while another attempt remains in the budget.
fn should_retry(attempt_no: usize, max_attempts: usize) -> bool {
    attempt_no < max_attempts
}

/// Shared, pure accounting of a single operation's connection-generation
/// budget (I41-D, I42-C). The initial generation is already open when the
/// operation starts, so only `total_generations - 1` reconnects may be granted.
/// Every reconnect request — whether it refreshes the generation for a
/// transaction, for a read-back probe, or for the final attempt's one-shot
/// retry — draws from this one counter, which is what keeps the whole operation
/// within [`MAX_DB_ATTEMPTS`] generations. One slot is held back from ordinary
/// probes so the final retry can always reach a different generation; a failed
/// connect still consumes a slot, so a dead DB cannot turn into an unbounded
/// sequence of connection attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GenerationBudget {
    remaining_reconnects: usize,
}

impl GenerationBudget {
    /// `total_generations` includes the generation already open at call time.
    fn new(total_generations: usize) -> Self {
        Self {
            remaining_reconnects: total_generations.saturating_sub(1),
        }
    }

    /// Spend any remaining slot, including the one held in reserve for the
    /// final attempt's one-shot retry (I42-C). Only that retry should call this;
    /// ordinary probes call [`Self::take_for_probe`] so the reserved slot is
    /// still available when the final attempt needs it.
    fn take(&mut self) -> bool {
        if self.remaining_reconnects == 0 {
            false
        } else {
            self.remaining_reconnects -= 1;
            true
        }
    }

    /// Grant a reconnect slot for an ordinary read-back probe while keeping one
    /// slot in reserve for the final attempt's one-shot retry (I42-C).
    ///
    /// Spending the last slot here would leave the final retry probing the same
    /// broken generation that just failed — the exact lost-ack regression this
    /// method prevents — so the last slot is never granted to a probe.
    fn take_for_probe(&mut self) -> bool {
        if self.remaining_reconnects > 1 {
            self.remaining_reconnects -= 1;
            true
        } else {
            false
        }
    }
}

/// The committed decision of one `approval_requests` row, read back from the
/// durable store. `decided_at IS NOT NULL` is the commit marker written by the
/// CAS; the value columns identify *which* decision won, so a lost commit
/// acknowledgement can be told apart from a competing decider.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedDecision {
    decision: String,
    decided_by: Option<String>,
    reason: Option<String>,
}

/// Resolution of a durable-state read after an ambiguous outcome (a lost
/// commit acknowledgement or a zero-row CAS). Pure so it is testable without a
/// database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurableResolution {
    /// The row is committed with exactly the decision we attempted: our commit
    /// won even though we never observed its acknowledgement.
    OurCommit,
    /// The row is committed with a different decision: a competing decider won.
    CompetingDecision,
    /// No committed decision is visible yet: retry/failure handling continues.
    Undecided,
}

/// Whether a committed row represents the decision this call tried to write.
///
/// `decided_at` is deliberately not compared: it is the commit marker, not an
/// identity token, and a retry can carry a freshly stamped timestamp. Matching
/// the decision label plus its payload is enough to identify "our" commit;
/// when two attempts write the same decision the published value is identical
/// either way, so reporting success is safe and avoids a split brain.
fn is_our_decision(
    recorded: &RecordedDecision,
    decision_label: &str,
    decided_by: Option<&str>,
    reason: Option<&str>,
) -> bool {
    recorded.decision == decision_label
        && recorded.decided_by.as_deref() == decided_by
        && recorded.reason.as_deref() == reason
}

/// Classify a durable-state read against the decision we attempted. The single
/// entry point for both the zero-row CAS path and the post-error probe, so the
/// observable behavior is identical in either case.
fn classify_recorded(
    recorded: Option<&RecordedDecision>,
    decision_label: &str,
    decided_by: Option<&str>,
    reason: Option<&str>,
) -> DurableResolution {
    match recorded {
        None => DurableResolution::Undecided,
        Some(existing) if is_our_decision(existing, decision_label, decided_by, reason) => {
            DurableResolution::OurCommit
        }
        Some(_) => DurableResolution::CompetingDecision,
    }
}

/// Pure decision for one attempt's post-error durable read-back.
///
/// `Ok(recorded)` is a definitive answer from a working connection generation:
/// classify it (reusing [`classify_recorded`]) and stop probing with that
/// resolution — even when it is `Undecided` (a working read showed no committed
/// row, so probing more generations cannot reveal a commit that is not there).
/// `Err(())` is a probe transport error: return `None` so the caller retries the
/// transaction on another generation within the shared [`MAX_DB_ATTEMPTS`]
/// budget (I38-A).
fn probe_iteration_resolution(
    probe: &Result<Option<RecordedDecision>, ()>,
    decision_label: &str,
    decided_by: Option<&str>,
    reason: Option<&str>,
) -> Option<DurableResolution> {
    match probe {
        Ok(recorded) => Some(classify_recorded(
            recorded.as_ref(),
            decision_label,
            decided_by,
            reason,
        )),
        Err(()) => None,
    }
}

/// Pure resolution of the final-attempt read-back with its one-shot retry
/// budget (I40-A (a)). `retry` is consulted only when the first probe was
/// inconclusive because of a transport error; a definitive first read — even
/// an `Undecided` one — is returned as-is because another generation cannot
/// reveal a row a working read did not see. Pure so it is testable without a
/// database.
fn probe_with_final_retry_resolution(
    first: &Result<Option<RecordedDecision>, ()>,
    retry: Option<&Result<Option<RecordedDecision>, ()>>,
    decision_label: &str,
    decided_by: Option<&str>,
    reason: Option<&str>,
) -> Option<DurableResolution> {
    probe_iteration_resolution(first, decision_label, decided_by, reason).or_else(|| {
        retry
            .and_then(|probe| probe_iteration_resolution(probe, decision_label, decided_by, reason))
    })
}

/// `decided_at IS NOT NULL` is exactly the state left by a successful CAS +
/// audit commit, so a matching row proves the decision is durable. No URL,
/// payload or reason is ever logged from this read.
const READ_DECISION_SQL: &str = "SELECT decision, decided_by, reason \
                                  FROM approval_requests \
                                 WHERE id = $1 AND decided_at IS NOT NULL";

/// Authoritative decision read for [`ApprovalPersistence::load_decision`]
/// (I38-A). `decided_at` is selected so `Approved.approved_at` can be rebuilt;
/// the `decided_at IS NOT NULL` predicate guarantees only a committed row is
/// returned. No URL, SQL text or decision body is ever logged from this path.
const LOAD_DECISION_SQL: &str = "SELECT decision, decided_by, reason, decided_at \
                                   FROM approval_requests \
                                  WHERE id = $1 AND decided_at IS NOT NULL";

fn recorded_from_row(row: &tokio_postgres::Row) -> Result<RecordedDecision, tokio_postgres::Error> {
    Ok(RecordedDecision {
        decision: row.try_get("decision")?,
        decided_by: row.try_get("decided_by")?,
        reason: row.try_get("reason")?,
    })
}

/// Probe on the connection generation that just ran the (failed) transaction.
async fn read_decision_on_client(
    client: &tokio_postgres::Client,
    id: Uuid,
) -> Result<Option<RecordedDecision>, tokio_postgres::Error> {
    let row = client.query_opt(READ_DECISION_SQL, &[&id]).await?;
    row.as_ref().map(recorded_from_row).transpose()
}

/// Probe inside the still-open transaction of a zero-row CAS. Reading through
/// `tx` keeps the check on the same connection/snapshot without writing
/// anything; dropping `tx` afterwards rolls the empty transaction back.
async fn read_decision_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    id: Uuid,
) -> Result<Option<RecordedDecision>, tokio_postgres::Error> {
    let row = tx.query_opt(READ_DECISION_SQL, &[&id]).await?;
    row.as_ref().map(recorded_from_row).transpose()
}

/// One connection generation: the client plus the task driving its socket.
///
/// Both are kept together so a broken generation can be replaced atomically
/// under the outer mutex. Keeping the driver outside the mutex would leave a
/// stale task behind on reconnect (dropping a `JoinHandle` only detaches it).
struct Connection {
    client: tokio_postgres::Client,
    driver: tokio::task::JoinHandle<()>,
}

impl Connection {
    /// Open a fresh generation. The URL is never echoed into the returned
    /// error: connection strings may embed credentials.
    async fn open(pg_url: &str) -> anyhow::Result<Self> {
        let (client, connection) = tokio_postgres::connect(pg_url, tokio_postgres::NoTls)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "failed to connect to PostgreSQL for approval persistence; \
                     check JARVIS_POLICY_PG_URL"
                )
            })?;

        let driver = tokio::spawn(async move {
            if connection.await.is_err() {
                // Fixed vocabulary only (I47-A): the driver error can embed
                // connection detail, so the value is deliberately discarded.
                db_error(DbOperation::ConnectionTask);
            }
        });

        Ok(Self { client, driver })
    }

    /// Discard this (broken) generation and install a freshly opened one.
    ///
    /// Why reconnect instead of surfacing a permanent error: a
    /// `tokio_postgres::Client` is bound to a single TCP connection, so after a
    /// PostgreSQL restart every later `transaction()`/`execute()`/`query()` on
    /// that client fails forever and all `decide` calls would stay at HTTP 503
    /// indefinitely. The URL is retained solely so the generation can be
    /// rebuilt, and retries are bounded, so a real outage still terminates in
    /// the `Persistence`/503 contract rather than looping forever.
    async fn reconnect(&mut self, pg_url: &str) -> Result<(), ApprovalError> {
        // I45-C (b): fully open the replacement generation BEFORE mutating this
        // one. The TCP connect is the only await point in this method; if the
        // caller cancels the future while it is in flight, `self` is still the
        // original, intact generation (its driver NOT aborted) and no
        // replacement driver has been spawned to be detached. The old order
        // aborted first, so a cancelled connect left the mutex holding a client
        // whose driver was already dead with no rescue path.
        let fresh = Self::open(pg_url).await.map_err(|_| {
            // Fixed vocabulary only (I47-A): neither the URL nor any connect
            // error text (both may carry credentials) reaches a log record.
            db_error(DbOperation::Reconnect);
            ApprovalError::Persistence
        })?;

        // Short, await-free critical section: swap the whole generation in a
        // single `mem::replace`, then abort the outgoing driver so no task
        // lingers (dropping a `JoinHandle` alone merely detaches it). There is
        // no cancellation point between the open completing and this swap, so
        // the old abort-then-detach window is closed.
        let Connection { client, driver } = fresh;
        let old = std::mem::replace(self, Connection { client, driver });
        old.driver.abort();
        Ok(())
    }
}

/// Outcome of one transactional decision attempt, before mapping to
/// [`ApprovalError`]. Both `Already*` variants are legitimate CAS results and
/// are never retried; only transport/SQL errors trigger a reconnect.
enum TransactionOutcome {
    Committed,
    /// An earlier attempt (or this call's lost-acknowledgement commit) already
    /// wrote the very decision being attempted; safe to report success.
    AlreadyCommittedByUs,
    AlreadyDecided,
}

/// PostgreSQL implementation of [`ApprovalPersistence`].
///
/// A dedicated `tokio_postgres::Client` is held rather than a pool so the CAS
/// and the audit INSERT always run on the same connection (a transaction cannot
/// span connections). Approval traffic is human-paced, so a single connection
/// is sufficient and keeps atomicity trivial. The mutex guards that one
/// *connection generation*: on a transport failure the whole generation
/// (client + driver) is swapped for a fresh one, so the CAS + audit INSERT
/// still run on one connection across any reconnect.
pub struct PgApprovalPersistence {
    /// Retained only to rebuild a broken generation. Never logged and never
    /// included in an error: the URL may carry credentials.
    pg_url: String,
    /// `tokio_postgres::Client::transaction` needs `&mut self`, but the
    /// `ApprovalPersistence` trait is object-safe with `&self`; the mutex
    /// reconciles the two while keeping CAS + audit INSERT on one connection.
    connection: tokio::sync::Mutex<Connection>,
}

impl std::fmt::Debug for PgApprovalPersistence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print connection details: the URL can carry credentials.
        f.debug_struct("PgApprovalPersistence")
            .field("connected", &true)
            .finish_non_exhaustive()
    }
}

impl PgApprovalPersistence {
    /// Open a connection and spawn the driver task required by tokio-postgres.
    ///
    /// The URL is never echoed into the returned error: connection strings may
    /// embed credentials, and startup logs must not leak them.
    pub async fn connect(pg_url: &str) -> anyhow::Result<Self> {
        let connection = Connection::open(pg_url).await?;
        Ok(Self {
            pg_url: pg_url.to_owned(),
            connection: tokio::sync::Mutex::new(connection),
        })
    }

    /// Resolve one ambiguous transaction outcome with durable reads, using a
    /// fresh generation only while the shared budget allows (I38-A, I40-A,
    /// tightened by I41-D and corrected by I42-C).
    ///
    /// `commit_decision` calls this at most once per transaction attempt and
    /// threads one [`GenerationBudget`] through every call, so the reconnect
    /// budget is the *same* [`MAX_DB_ATTEMPTS`] as the transaction retries —
    /// there is no nested probe loop that could multiply TCP connections before
    /// returning 503. A failing attempt's probe may refresh the generation, but
    /// never spends the last slot: that slot is reserved for the final attempt.
    /// A failed reconnect is *not* fatal to the probe: probing still runs on the
    /// current (possibly stale) generation (I36-B). A probe transport error is
    /// reported as `Undecided`, which lets the caller retry the transaction
    /// (whose zero-row CAS then detects our own lost commit) or fail closed on
    /// the last try.
    ///
    /// On the final attempt only, `retry_on_transport_error` spends one
    /// dedicated extra probe when the first probe hit a transport error. That
    /// retry uses the reserved slot to open a *different* generation than the
    /// failed first probe, so a lost commit acknowledgement is still reported as
    /// success even when every earlier generation's socket is broken. The
    /// `MAX_DB_ATTEMPTS` generation cap is unchanged (I42-C).
    ///
    /// No URL, SQL, decision label or payload is logged: a probe error is
    /// discarded and a reconnect failure is logged through the fixed-vocabulary
    /// [`db_error`] seam (I47-A).
    // The shared budget and the lost-ack retry flag are deliberately passed
    // explicitly: bundling them would hide the transaction/probe budget split.
    #[allow(clippy::too_many_arguments)]
    async fn read_back_once(
        &self,
        guard: &mut Connection,
        budget: &mut GenerationBudget,
        id: Uuid,
        decision_label: &str,
        decided_by: Option<&str>,
        reason: Option<&str>,
        retry_on_transport_error: bool,
    ) -> DurableResolution {
        // Refresh the generation for this ordinary probe only while a slot
        // beyond the reserved one remains (I42-C). By the final attempt only
        // the reserved slot is left, so this first probe deliberately runs on
        // the current generation and the one-shot retry below opens a different
        // one. Never propagate the reconnect error here: probing must still run
        // (I36-B).
        if budget.take_for_probe() {
            let _ = guard.reconnect(&self.pg_url).await;
        }

        let first = read_decision_on_client(&guard.client, id)
            .await
            .map_err(|_| ());
        // Spend the extra probe budget only for a transport error. A definitive
        // `Ok(None)` already proved there is no committed row; another read
        // could not reveal one. The retry consumes the slot held back by
        // `take_for_probe`, so it probes a different generation from the failed
        // first probe — the exact loss this bug used to hide (I42-C) — without
        // growing the generation count. With a degenerate budget of zero slots
        // there is nothing to reserve: the retry then re-runs on the current
        // generation and the "no new generation on the final attempt" contract
        // applies verbatim instead of being hidden.
        let retry = if retry_on_transport_error
            && probe_iteration_resolution(&first, decision_label, decided_by, reason).is_none()
        {
            if budget.take() {
                let _ = guard.reconnect(&self.pg_url).await;
            }
            Some(
                read_decision_on_client(&guard.client, id)
                    .await
                    .map_err(|_| ()),
            )
        } else {
            None
        };

        probe_with_final_retry_resolution(
            &first,
            retry.as_ref(),
            decision_label,
            decided_by,
            reason,
        )
        .unwrap_or(DurableResolution::Undecided)
    }

    /// Run the CAS + audit INSERT in a single transaction.
    ///
    /// Returns `Ok(())` only after the commit is known to be durable. A
    /// zero-row CAS normally returns [`ApprovalError::AlreadyDecided`], but a
    /// row committed with the very decision attempted (a lost acknowledgement)
    /// is our own success. Any other database failure is mapped by
    /// [`db_failure`] to [`ApprovalError::Persistence`] (HTTP 503, retry later),
    /// which is distinct from [`ApprovalError::QueueFull`] so callers can tell a
    /// persistence outage from queue exhaustion. Raw database text is never
    /// carried in the error, nor in any log record (I47-A): every log site in
    /// this module goes through a fixed-vocabulary helper.
    ///
    /// A failed transaction (or a broken connection at `transaction()` time) is
    /// retried up to [`MAX_DB_ATTEMPTS`] times; the whole transaction is redone
    /// because the failed one was rolled back. Transaction attempts and their
    /// read-back probes share one [`GenerationBudget`] (I41-D, I42-C): each
    /// failing attempt's probe may spend a reconnect slot, but one slot stays
    /// reserved so the final attempt's I40-A one-shot retry can probe on a
    /// fresh generation instead of reusing the broken one. The operation never
    /// opens more than [`MAX_DB_ATTEMPTS`] generations. A commit whose
    /// acknowledgement was lost is still reported as success instead of
    /// degrading into `AlreadyDecided` / `Expired` split brain or a spurious
    /// `Persistence`.
    async fn commit_decision(
        &self,
        id: Uuid,
        decision: &ApprovalDecision,
        decided_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        let (decision_label, decided_by, reason) = decision_columns(decision);
        // One budget for the whole operation: reconnects asked for by the
        // transaction retries and by the read-back probes are the same slots.
        let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);

        for attempt_no in 1..=MAX_DB_ATTEMPTS {
            let mut guard = self.connection.lock().await;

            // One whole transaction. `AlreadyDecided` is returned as a success
            // of the *attempt* so it is not retried; a `tokio_postgres::Error`
            // from any step drops `tx` (rolling back) and triggers a reconnect.
            // Any tokio-postgres error is discarded here (I47-A): it may echo
            // statement or constraint detail, so only a fixed category and the
            // attempt number are logged. Retry/read-back logic is unchanged.
            let outcome: Result<TransactionOutcome, tokio_postgres::Error> = async {
                let tx = guard.client.transaction().await?;

                // CAS: a concurrent decider that committed first makes this
                // UPDATE touch zero rows, because the WHERE condition is
                // re-evaluated after the row lock is released. Dropping `tx` on
                // the zero-row path rolls back.
                let updated = tx
                    .query_opt(
                        "UPDATE approval_requests
                            SET decision = $2, decided_at = $3, decided_by = $4, reason = $5
                          WHERE id = $1 AND decided_at IS NULL
                      RETURNING principal, action, resource, context",
                        &[&id, &decision_label, &decided_at, &decided_by, &reason],
                    )
                    .await?;

                let Some(row) = updated else {
                    // Zero rows means either a competing decider committed
                    // first, OR a previous attempt of THIS call committed and
                    // only its acknowledgement was lost (the retry now sees
                    // the decided row). Read the committed value inside this
                    // transaction to tell the two apart; the read is read-only
                    // and `tx` is rolled back on return, so no audit row can be
                    // duplicated.
                    let recorded = read_decision_in_tx(&tx, id).await?;
                    return Ok(
                        match classify_recorded(
                            recorded.as_ref(),
                            decision_label,
                            decided_by,
                            reason,
                        ) {
                            DurableResolution::OurCommit => {
                                TransactionOutcome::AlreadyCommittedByUs
                            }
                            DurableResolution::CompetingDecision | DurableResolution::Undecided => {
                                TransactionOutcome::AlreadyDecided
                            }
                        },
                    );
                };

                let principal: String = row.try_get("principal")?;
                let action: String = row.try_get("action")?;
                let resource: String = row.try_get("resource")?;
                let context: serde_json::Value = row.try_get("context")?;
                let event_id = Uuid::new_v4();
                let correlation_id = id.to_string();

                // The audit row is written inside the same transaction as the
                // CAS, so a failure here rolls the decision back as well.
                // `decided_by` is added by migration 003 (ADD COLUMN IF NOT
                // EXISTS, replay safe).
                tx.execute(
                    "INSERT INTO audit_log
                        (event_id, correlation_id, timestamp, principal, action,
                         resource, decision, decided_by, context)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    &[
                        &event_id,
                        &correlation_id,
                        &decided_at,
                        &principal,
                        &action,
                        &resource,
                        &decision_label,
                        &decided_by,
                        &context,
                    ],
                )
                .await?;

                // The caller publishes to `watch` only after this succeeds.
                tx.commit().await?;
                Ok(TransactionOutcome::Committed)
            }
            .await;

            match outcome {
                Ok(TransactionOutcome::Committed)
                | Ok(TransactionOutcome::AlreadyCommittedByUs) => return Ok(()),
                Ok(TransactionOutcome::AlreadyDecided) => {
                    return Err(ApprovalError::AlreadyDecided(id));
                }
                Err(_error) => {
                    db_attempt_warn(DbOperation::Transaction, attempt_no);
                    // The error is ambiguous: the server may have committed and
                    // only the acknowledgement was lost. Resolve it with a
                    // read-back probe (I38-A), plus one dedicated extra probe on
                    // the final attempt if that probe hit a transport error
                    // (I40-A (a)). Probe and transaction share one
                    // [`GenerationBudget`] capped at MAX_DB_ATTEMPTS generations:
                    // ordinary probes never spend the last slot, so the final
                    // retry can open a different generation (I42-C). A real
                    // outage still ends in Persistence after at most
                    // MAX_DB_ATTEMPTS generations, never MAX_DB_ATTEMPTS + 2. A
                    // failed reconnect does not skip the probe (I36-B).
                    let resolution = self
                        .read_back_once(
                            &mut guard,
                            &mut budget,
                            id,
                            decision_label,
                            decided_by,
                            reason,
                            attempt_no == MAX_DB_ATTEMPTS,
                        )
                        .await;
                    match resolution {
                        DurableResolution::OurCommit => return Ok(()),
                        DurableResolution::CompetingDecision => {
                            return Err(ApprovalError::AlreadyDecided(id));
                        }
                        DurableResolution::Undecided => {
                            // Either a working generation showed no committed
                            // row, or this generation's probe hit a transport
                            // error. Retry the whole transaction while the
                            // shared budget remains; a retry's zero-row CAS and
                            // in-transaction read also detect our own lost
                            // commit. Otherwise this is genuinely undecidable
                            // -> Persistence.
                            if should_retry(attempt_no, MAX_DB_ATTEMPTS) {
                                continue;
                            }
                            return Err(db_failure(DbOperation::Transaction));
                        }
                    }
                }
            }
        }
        unreachable!("the final attempt always returns")
    }
}

/// Interpret the auto-committed `record_request` INSERT result (R2 / V-40).
///
/// `ON CONFLICT (id) DO NOTHING` reports `rows_affected() == 0` when a row with
/// this id already exists — notably a decided hold left behind by an earlier
/// registration. Treating that as success would bind the new in-memory entry
/// to the stale durable row, whose later `decide` CAS finds no undecided row
/// and is misreported as `AlreadyDecided` (HTTP 409) with no audit trail. Fail
/// closed instead: the store rolls the registration back and answers with a
/// retryable persistence failure.
fn record_request_insert_result(rows_affected: u64) -> Result<(), ApprovalError> {
    if rows_affected == 0 {
        Err(ApprovalError::Persistence)
    } else {
        Ok(())
    }
}

#[async_trait::async_trait]
impl ApprovalPersistence for PgApprovalPersistence {
    /// Persist the pending request with a single auto-committed INSERT.
    ///
    /// This runs before the store starts waiting (and therefore before any
    /// `decide` CAS), so on the success path the row exists when the decision
    /// arrives. A zero-row INSERT (`ON CONFLICT (id) DO NOTHING`) is handled the
    /// same way: an existing row with this id must not silently own the new hold.
    /// On a failed INSERT, [`db_failure`] logs a fixed-vocabulary
    /// failure and returns [`ApprovalError::Persistence`]; the store then rolls
    /// back the in-memory registration and answers HTTP 503 (retry). This
    /// fail-closed choice (R4-PERSIST) prevents an orphan hold whose later `decide` would hit a
    /// zero-row CAS and surface as `AlreadyDecided` (409) with no audit row.
    async fn record_request(
        &self,
        request: &ApprovalRequest,
        deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        for attempt_no in 1..=MAX_DB_ATTEMPTS {
            let mut guard = self.connection.lock().await;
            let result = guard
                .client
                .execute(
                    "INSERT INTO approval_requests
                        (id, principal, action, resource, context, requested_at, expires_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (id) DO NOTHING",
                    &[
                        &request.id,
                        &request.principal,
                        &request.action,
                        &request.resource,
                        &request.context,
                        &request.requested_at,
                        &deadline,
                    ],
                )
                .await;

            match result {
                Ok(rows_affected) => return record_request_insert_result(rows_affected),
                Err(_error) => {
                    // Fixed vocabulary only (I47-A): the raw error is discarded
                    // before the attempt is logged.
                    db_attempt_warn(DbOperation::RecordRequest, attempt_no);
                    if should_retry(attempt_no, MAX_DB_ATTEMPTS) {
                        guard.reconnect(&self.pg_url).await?;
                    } else {
                        return Err(db_failure(DbOperation::RecordRequest));
                    }
                }
            }
        }
        unreachable!("the final attempt always returns")
    }

    /// CAS + audit INSERT + commit in one transaction (see `commit_decision`).
    async fn record_decision(
        &self,
        id: Uuid,
        decision: &ApprovalDecision,
        decided_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.commit_decision(id, decision, decided_at).await
    }

    /// Return every undecided row, including holds whose `expires_at` has
    /// passed. `ApprovalStore::reconcile_pending` keeps those with
    /// `expires_at > now` as "no waiter" entries and settles the rest through
    /// `mark_expired`; narrowing this query to live rows would leave expired
    /// holds undecided and unaudited after a restart.
    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError> {
        for attempt_no in 1..=MAX_DB_ATTEMPTS {
            let mut guard = self.connection.lock().await;
            let result = guard
                .client
                .query(
                    "SELECT id, principal, action, resource, context, requested_at, expires_at
                       FROM approval_requests
                      WHERE decided_at IS NULL",
                    &[],
                )
                .await;

            match result {
                Ok(rows) => {
                    let mut pending = Vec::with_capacity(rows.len());
                    for row in rows {
                        let Ok(id) = row.try_get("id") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        let Ok(principal) = row.try_get("principal") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        let Ok(action) = row.try_get("action") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        let Ok(resource) = row.try_get("resource") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        let Ok(context) = row.try_get("context") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        let Ok(requested_at) = row.try_get("requested_at") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        let Ok(expires_at) = row.try_get("expires_at") else {
                            return Err(db_failure(DbOperation::LoadPending));
                        };
                        pending.push(ApprovalRequest {
                            id,
                            principal,
                            action,
                            resource,
                            context,
                            requested_at,
                            expires_at,
                        });
                    }
                    return Ok(pending);
                }
                Err(_error) => {
                    // Fixed vocabulary only (I47-A): the raw error is discarded
                    // before the attempt is logged.
                    db_attempt_warn(DbOperation::LoadPending, attempt_no);
                    if should_retry(attempt_no, MAX_DB_ATTEMPTS) {
                        guard.reconnect(&self.pg_url).await?;
                    } else {
                        return Err(db_failure(DbOperation::LoadPending));
                    }
                }
            }
        }
        unreachable!("the final attempt always returns")
    }

    /// Re-read the committed decision for `id` (I38-A).
    ///
    /// This is the durable authority consulted by the approval store after a
    /// lost expiry CAS. Only rows with `decided_at IS NOT NULL` can match, so a
    /// pending hold is never mistaken for a decision. It now delegates to
    /// [`ApprovalPersistence::load_decision_with_time`] so the caller can also
    /// obtain the authoritative `decided_at` (I40-A (c)). Retry/reconnect
    /// behavior mirrors `load_pending` and stays inside the single
    /// `MAX_DB_ATTEMPTS` budget; a genuine outage surfaces as
    /// `ApprovalError::Persistence`. Operation errors are logged without the
    /// URL, SQL text or decision body.
    async fn load_decision(&self, id: Uuid) -> Result<Option<ApprovalDecision>, ApprovalError> {
        Ok(self
            .load_decision_with_time(id)
            .await?
            .map(|loaded| loaded.decision))
    }

    /// Authoritative re-read that also carries the durable `decided_at`
    /// (I40-A (c)). Rows with `decided_at IS NOT NULL` only; the commit time is
    /// returned verbatim so the in-memory entry is never stamped with the local
    /// timeout instant. Retry/reconnect stays inside `MAX_DB_ATTEMPTS`. No URL,
    /// SQL or decision body is logged.
    async fn load_decision_with_time(
        &self,
        id: Uuid,
    ) -> Result<Option<LoadedDecision>, ApprovalError> {
        for attempt_no in 1..=MAX_DB_ATTEMPTS {
            let mut guard = self.connection.lock().await;
            let result = guard.client.query_opt(LOAD_DECISION_SQL, &[&id]).await;

            match result {
                Ok(Some(row)) => {
                    let Ok(Some(decision)) = row.try_get::<_, Option<String>>("decision") else {
                        return Ok(None);
                    };
                    let Ok(decided_by) = row.try_get::<_, Option<String>>("decided_by") else {
                        return Ok(None);
                    };
                    let Ok(reason) = row.try_get::<_, Option<String>>("reason") else {
                        return Ok(None);
                    };
                    let Ok(decided_at) = row.try_get::<_, DateTime<Utc>>("decided_at") else {
                        return Ok(None);
                    };
                    let rebuilt = decision_from_columns(
                        &decision,
                        decided_by.as_deref(),
                        reason.as_deref(),
                        decided_at,
                    );
                    return Ok(rebuilt.map(|decision| LoadedDecision {
                        decision,
                        decided_at,
                    }));
                }
                Ok(None) => return Ok(None),
                Err(_error) => {
                    // Fixed-vocabulary log only (I47-A): the tokio-postgres
                    // error is not accepted by the logging seam, so no URL, SQL
                    // or decision body can reach a log record from here.
                    db_attempt_warn(DbOperation::LoadDecision, attempt_no);
                    if should_retry(attempt_no, MAX_DB_ATTEMPTS) {
                        guard.reconnect(&self.pg_url).await?;
                    } else {
                        return Err(db_failure(DbOperation::LoadDecision));
                    }
                }
            }
        }
        unreachable!("the final attempt always returns")
    }

    /// Record a timeout the same way as any other decision, with a single
    /// transactional CAS + audit INSERT. The store does not send a watch update
    /// on this path (the timing-out waiter already returns `Expired`).
    async fn mark_expired(&self, id: Uuid, expired_at: DateTime<Utc>) -> Result<(), ApprovalError> {
        self.commit_decision(id, &ApprovalDecision::Expired, expired_at)
            .await
    }
}

/// Project a decision onto the `decision` / `decided_by` / `reason` columns used
/// by both `approval_requests` and `audit_log`.
fn decision_columns(decision: &ApprovalDecision) -> (&'static str, Option<&str>, Option<&str>) {
    match decision {
        ApprovalDecision::Approved { approved_by, .. } => {
            ("approved", Some(approved_by.as_str()), None)
        }
        ApprovalDecision::Denied { reason } => ("denied", None, Some(reason.as_str())),
        ApprovalDecision::Expired => ("expired", None, None),
        ApprovalDecision::Pending => ("pending", None, None),
    }
}

/// Rebuild a canonical [`ApprovalDecision`] from the durable columns selected
/// by [`LOAD_DECISION_SQL`] (I38-A). Only a committed row reaches here, but an
/// unexpected label is treated as "no authoritative decision" (`None`) rather
/// than fabricating a value — the caller keeps its fail-safe `Expired` path.
/// The same applies when a committed label is missing its required payload: a
/// NULL or blank `decided_by` / `reason` must not become an empty approver or
/// reason (R2-DI01).
fn decision_from_columns(
    decision: &str,
    decided_by: Option<&str>,
    reason: Option<&str>,
    decided_at: DateTime<Utc>,
) -> Option<ApprovalDecision> {
    match decision {
        "approved" => match decided_by {
            Some(approved_by) if !approved_by.trim().is_empty() => {
                Some(ApprovalDecision::Approved {
                    approved_by: approved_by.to_owned(),
                    approved_at: decided_at,
                })
            }
            _ => None,
        },
        "denied" => match reason {
            Some(reason) if !reason.trim().is_empty() => Some(ApprovalDecision::Denied {
                reason: reason.to_owned(),
            }),
            _ => None,
        },
        "expired" => Some(ApprovalDecision::Expired),
        _ => None,
    }
}

/// Closed set of operations that may be named in a persistence log record.
///
/// A variant carries no data, so a `tokio_postgres::Error`, connection URL, SQL
/// statement or decision payload has no representation here. Together with the
/// fixed `error_kind = "postgres"` marker and an optional attempt number, these
/// labels are the entire log vocabulary of this module (I47-A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DbOperation {
    ConnectionTask,
    Reconnect,
    Transaction,
    RecordRequest,
    LoadPending,
    LoadDecision,
}

impl DbOperation {
    #[cfg(test)]
    const ALL: [Self; 6] = [
        Self::ConnectionTask,
        Self::Reconnect,
        Self::Transaction,
        Self::RecordRequest,
        Self::LoadPending,
        Self::LoadDecision,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionTask => "connection_task",
            Self::Reconnect => "reconnect",
            Self::Transaction => "commit_decision",
            Self::RecordRequest => "record_request",
            Self::LoadPending => "load_pending",
            Self::LoadDecision => "load_decision",
        }
    }
}

/// Error-level, fixed-vocabulary database log record.
///
/// This is one of only two places in this module that reach `tracing` (the
/// other is [`db_attempt_warn`]). Its signature accepts only a closed enum
/// label, so raw error text, URLs, SQL and payloads cannot be logged here.
fn db_error(operation: DbOperation) {
    tracing::error!(
        error_kind = "postgres",
        operation = operation.as_str(),
        "approval persistence database operation failed"
    );
}

/// Warn-level, fixed-vocabulary log record for a failed database attempt.
///
/// Only the closed operation label and the attempt number are emitted; the
/// `tokio_postgres::Error` that triggered the retry is deliberately discarded.
fn db_attempt_warn(operation: DbOperation, attempt_no: usize) {
    tracing::warn!(
        error_kind = "postgres",
        operation = operation.as_str(),
        attempt_no,
        "approval persistence database attempt failed"
    );
}

/// Terminal database failure: fixed vocabulary only, no raw error text.
///
/// Callers pass only the operation that failed. The `tokio_postgres::Error`
/// itself is never accepted, so statement text, constraint-violation detail,
/// connection URLs and decision payloads cannot reach a log record from here.
fn db_failure(operation: DbOperation) -> ApprovalError {
    db_error(operation);
    ApprovalError::Persistence
}

#[cfg(test)]
mod tests;
