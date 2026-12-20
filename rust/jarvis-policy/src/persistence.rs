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
mod tests {
    use super::*;

    /// R2 / V-40: a zero-row INSERT (`ON CONFLICT (id) DO NOTHING`) must never
    /// be treated as a successful `record_request`. Binding a new entry to a
    /// stale decided row makes the later `decide` CAS report `AlreadyDecided`
    /// with no audit trail, so the zero-row case is a persistence failure.
    #[test]
    fn record_request_zero_rows_are_a_persistence_failure() {
        assert!(matches!(
            record_request_insert_result(0),
            Err(ApprovalError::Persistence)
        ));
        assert!(record_request_insert_result(1).is_ok());
    }

    #[test]
    fn decision_columns_match_audit_vocabulary() {
        let approved = ApprovalDecision::Approved {
            approved_by: "alice".into(),
            approved_at: Utc::now(),
        };
        let (label, by, reason) = decision_columns(&approved);
        assert_eq!(label, "approved");
        assert_eq!(by, Some("alice"));
        assert_eq!(reason, None);

        let denied = ApprovalDecision::Denied {
            reason: "policy".into(),
        };
        let (label, by, reason) = decision_columns(&denied);
        assert_eq!(label, "denied");
        assert_eq!(by, None);
        assert_eq!(reason, Some("policy"));

        let (label, by, reason) = decision_columns(&ApprovalDecision::Expired);
        assert_eq!(label, "expired");
        assert_eq!(by, None);
        assert_eq!(reason, None);
    }

    /// Pure retry-budget tests: no database, no connection, no mock. The budget
    /// is `MAX_DB_ATTEMPTS` total tries, so reconnects happen after attempts
    /// 1 and 2 and stop before attempt 3 (which reports `Persistence`).
    #[test]
    fn retry_budget_allows_two_reconnects_then_stops() {
        assert_eq!(MAX_DB_ATTEMPTS, 3);
        assert!(should_retry(1, MAX_DB_ATTEMPTS));
        assert!(should_retry(2, MAX_DB_ATTEMPTS));
        assert!(!should_retry(3, MAX_DB_ATTEMPTS));
        assert!(!should_retry(4, MAX_DB_ATTEMPTS));
    }

    /// The decision is generic over the budget: a budget of one means no
    /// reconnect, and the first failure is surfaced immediately.
    #[test]
    fn retry_budget_respects_explicit_limits() {
        assert!(!should_retry(1, 1));
        assert!(should_retry(1, 2));
        assert!(!should_retry(2, 2));
        assert!(!should_retry(0, 0));
    }

    // ---- I34-D lost-commit-acknowledgement regression (pure, no real DB) ---

    /// A committed row must only be accepted as "our" commit when the decision
    /// label and its payload match what this call attempted. Every other
    /// combination is a competing decision and must keep the `AlreadyDecided`
    /// semantics (HTTP 409).
    #[test]
    fn recorded_decision_identity_is_decision_and_payload_only() {
        let approved = RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("alice".into()),
            reason: None,
        };
        assert!(is_our_decision(&approved, "approved", Some("alice"), None));
        assert!(!is_our_decision(&approved, "denied", None, Some("policy")));
        assert!(!is_our_decision(&approved, "approved", Some("bob"), None));
        assert!(!is_our_decision(&approved, "approved", None, None));

        let denied = RecordedDecision {
            decision: "denied".into(),
            decided_by: None,
            reason: Some("policy".into()),
        };
        assert!(is_our_decision(&denied, "denied", None, Some("policy")));
        assert!(!is_our_decision(&denied, "denied", None, Some("other")));

        let expired = RecordedDecision {
            decision: "expired".into(),
            decided_by: None,
            reason: None,
        };
        assert!(is_our_decision(&expired, "expired", None, None));
        assert!(!is_our_decision(&expired, "approved", Some("alice"), None));
    }

    /// The exact regression: the first attempt committed `approved` but its
    /// acknowledgement was lost; the retry's zero-row CAS must be classified
    /// as `OurCommit` (→ `Ok`, no second audit row), not `AlreadyDecided`.
    /// A different committed decision and an undecided row keep their original
    /// `AlreadyDecided` / retry behavior.
    #[test]
    fn lost_commit_acknowledgement_is_classified_as_our_commit() {
        let committed = RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("operator".into()),
            reason: None,
        };
        assert_eq!(
            classify_recorded(Some(&committed), "approved", Some("operator"), None),
            DurableResolution::OurCommit
        );
        assert_eq!(
            classify_recorded(Some(&committed), "denied", None, Some("policy")),
            DurableResolution::CompetingDecision
        );
        assert_eq!(
            classify_recorded(None, "approved", Some("operator"), None),
            DurableResolution::Undecided
        );
    }

    /// Simulates the durable round-trip without a database: every decision
    /// projected by `decision_columns` (the very values written by the CAS and
    /// the audit INSERT) must be recognised as our own commit once read back.
    /// This guards the `decision` / `decided_by` / `reason` column mapping the
    /// probe relies on, including the `Expired` path used by `mark_expired`.
    #[test]
    fn every_decision_column_projection_round_trips_as_our_commit() {
        let decisions = [
            ApprovalDecision::Approved {
                approved_by: "alice".into(),
                approved_at: Utc::now(),
            },
            ApprovalDecision::Denied {
                reason: "policy".into(),
            },
            ApprovalDecision::Expired,
            ApprovalDecision::Pending,
        ];
        for decision in &decisions {
            let (label, by, reason) = decision_columns(decision);
            let recorded = RecordedDecision {
                decision: label.into(),
                decided_by: by.map(str::to_owned),
                reason: reason.map(str::to_owned),
            };
            assert_eq!(
                classify_recorded(Some(&recorded), label, by, reason),
                DurableResolution::OurCommit,
                "a committed row must round-trip through the same projection: {decision:?}"
            );
        }
    }

    /// The probe SQL must key on `decided_at IS NOT NULL`: an undecided row is
    /// not a commit, even if a stale `decision` value were present. This is a
    /// source-level assertion that stays valid without a live database.
    #[test]
    fn probe_sql_uses_decided_at_as_the_commit_marker() {
        let sql = READ_DECISION_SQL.to_ascii_lowercase();
        assert!(sql.contains("decided_at is not null"));
        assert!(sql.contains("select decision, decided_by, reason"));
        assert!(sql.contains("where id = $1"));
    }

    // ---- I36-B / I38-A lost-ack read-back across attempts (pure, no DB) ---

    /// Drive the pure per-attempt read-back decision over a sequence of
    /// simulated probe outcomes (one per transaction attempt, each on its own
    /// fresh generation) and return the final resolution. Mirrors the single
    /// shared `MAX_DB_ATTEMPTS` budget of `commit_decision` + `read_back_once`
    /// without I/O, so the retry semantics are regression-testable without a
    /// database.
    fn resolve_probe_sequence(
        probes: &[Result<Option<RecordedDecision>, ()>],
        label: &str,
        by: Option<&str>,
        reason: Option<&str>,
    ) -> DurableResolution {
        for probe in probes.iter().take(MAX_DB_ATTEMPTS) {
            if let Some(resolution) = probe_iteration_resolution(probe, label, by, reason) {
                return resolution;
            }
        }
        DurableResolution::Undecided
    }

    #[test]
    fn probe_transport_error_then_fresh_generation_finds_our_commit() {
        let committed = Some(RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("operator".into()),
            reason: None,
        });
        // Generation 1: probe/reconnect transport error -> keep trying.
        // Generation 2: a fresh generation reads the committed approved row.
        let probes = [Err(()), Ok(committed)];
        assert_eq!(
            resolve_probe_sequence(&probes, "approved", Some("operator"), None),
            DurableResolution::OurCommit
        );
    }

    #[test]
    fn probe_keeps_trying_generations_after_each_reconnect_failure() {
        let committed = Some(RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("operator".into()),
            reason: None,
        });
        // Two failed generations/reconnects, then success on the third — still
        // within MAX_DB_ATTEMPTS, so a transient outage cannot lose our commit.
        let probes = [Err(()), Err(()), Ok(committed)];
        assert_eq!(
            resolve_probe_sequence(&probes, "approved", Some("operator"), None),
            DurableResolution::OurCommit
        );
    }

    #[test]
    fn probe_exhausting_budget_stays_undecided_for_persistence() {
        // Every generation's probe fails at the transport level: genuinely
        // undecidable after MAX_DB_ATTEMPTS -> the caller returns Persistence.
        let probes = [Err(()), Err(()), Err(())];
        assert_eq!(
            resolve_probe_sequence(&probes, "approved", Some("operator"), None),
            DurableResolution::Undecided
        );
    }

    #[test]
    fn final_generation_probe_is_not_skipped_and_keeps_competing_semantics() {
        // A definitive read on the last available generation must resolve
        // OurCommit even when no transaction retry budget remains.
        let probes = [
            Err(()),
            Err(()),
            Ok(Some(RecordedDecision {
                decision: "approved".into(),
                decided_by: Some("operator".into()),
                reason: None,
            })),
        ];
        assert_eq!(
            resolve_probe_sequence(&probes, "approved", Some("operator"), None),
            DurableResolution::OurCommit
        );
        // A competing decision on any generation still keeps AlreadyDecided.
        let competing = Ok(Some(RecordedDecision {
            decision: "denied".into(),
            decided_by: None,
            reason: Some("policy".into()),
        }));
        assert_eq!(
            resolve_probe_sequence(&[competing], "approved", Some("operator"), None),
            DurableResolution::CompetingDecision
        );
    }

    // ---- I38-A durable re-read seam (pure, no DB) --------------------------

    /// The re-read SQL must select only committed rows (`decided_at IS NOT
    /// NULL`) and must return the columns needed to rebuild a canonical
    /// decision, including `decided_at` for `Approved.approved_at`. Source-level
    /// assertion that stays valid without a live database.
    #[test]
    fn load_decision_sql_reads_only_committed_rows() {
        let sql = LOAD_DECISION_SQL.to_ascii_lowercase();
        assert!(sql.contains("where id = $1 and decided_at is not null"));
        assert!(sql.contains("select decision, decided_by, reason, decided_at"));
        assert!(sql.contains("from approval_requests"));
    }

    /// Every decision projection written by the CAS must round-trip through the
    /// re-read reconstruction: the value the timeout path returns is the same
    /// one the operator committed. An unknown label is rejected (`None`) rather
    /// than fabricated, so the caller keeps its fail-safe `Expired` fallback.
    #[test]
    fn decision_from_columns_round_trips_the_audit_vocabulary() {
        let decided_at = Utc::now();
        let decisions = [
            ApprovalDecision::Approved {
                approved_by: "alice".into(),
                approved_at: decided_at,
            },
            ApprovalDecision::Denied {
                reason: "policy".into(),
            },
            ApprovalDecision::Expired,
        ];
        for decision in &decisions {
            let (label, by, reason) = decision_columns(decision);
            let rebuilt = decision_from_columns(label, by, reason, decided_at);
            assert_eq!(
                rebuilt.as_ref(),
                Some(decision),
                "committed decision must round-trip through the re-read seam: {decision:?}"
            );
        }
        assert_eq!(
            decision_from_columns("unknown", None, None, decided_at),
            None,
            "an unexpected label must not fabricate a decision"
        );
    }

    /// A committed label whose required payload is NULL or blank must not be
    /// rebuilt with a fabricated empty approver/reason (R2-DI01). `None` keeps
    /// the caller's fail-safe path instead of presenting an empty actor as
    /// authoritative; valid payloads still reconstruct to `Some`.
    #[test]
    fn decision_from_columns_rejects_missing_or_blank_required_payload() {
        let decided_at = Utc::now();

        assert_eq!(
            decision_from_columns("approved", None, None, decided_at),
            None,
            "NULL decided_by must not become an empty approver"
        );
        assert_eq!(
            decision_from_columns("approved", Some(""), None, decided_at),
            None,
            "empty decided_by must be rejected"
        );
        assert_eq!(
            decision_from_columns("approved", Some("   "), None, decided_at),
            None,
            "whitespace-only decided_by must be rejected"
        );

        assert_eq!(
            decision_from_columns("denied", None, None, decided_at),
            None,
            "NULL reason must not become an empty reason"
        );
        assert_eq!(
            decision_from_columns("denied", None, Some(""), decided_at),
            None,
            "empty reason must be rejected"
        );
        assert_eq!(
            decision_from_columns("denied", None, Some("   "), decided_at),
            None,
            "whitespace-only reason must be rejected"
        );

        assert_eq!(
            decision_from_columns("approved", Some("alice"), None, decided_at),
            Some(ApprovalDecision::Approved {
                approved_by: "alice".into(),
                approved_at: decided_at,
            }),
            "a valid approver must still round-trip"
        );
        assert_eq!(
            decision_from_columns("denied", None, Some("policy"), decided_at),
            Some(ApprovalDecision::Denied {
                reason: "policy".into(),
            }),
            "a valid reason must still round-trip"
        );

        assert_eq!(
            decision_from_columns("expired", None, None, decided_at),
            Some(ApprovalDecision::Expired),
            "expired stays unchanged"
        );
        assert_eq!(
            decision_from_columns("unknown", Some("alice"), Some("policy"), decided_at),
            None,
            "unknown labels stay unchanged"
        );
    }

    // ---- I40-A (a) final-attempt probe retry (pure, no real DB) -----------

    /// A probe transport error on the final attempt must not degrade a lost
    /// commit acknowledgement into `Persistence`. The dedicated one-shot retry
    /// finds our committed row and reports success; it uses the reserved slot to
    /// probe a different generation (I42-C), which this pure resolution test is
    /// agnostic to.
    #[test]
    fn final_attempt_probe_transport_error_retry_detects_our_commit() {
        let committed = Some(RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("operator".into()),
            reason: None,
        });

        // First probe lost its socket; the fresh-generation retry reads the
        // committed row -> OurCommit (reported as success, not Persistence).
        let first = Err(());
        let retry = Ok(committed);
        assert_eq!(
            probe_with_final_retry_resolution(
                &first,
                Some(&retry),
                "approved",
                Some("operator"),
                None
            ),
            Some(DurableResolution::OurCommit),
            "a lost ack must still be reported as success on the final attempt"
        );

        // Earlier attempts have no retry budget: the transport error stays
        // inconclusive so the caller retries the transaction within the cap.
        assert_eq!(
            probe_with_final_retry_resolution(&first, None, "approved", Some("operator"), None),
            None
        );

        // A definitive first read is never retried, even when a retry is
        // offered: a working read that saw no row cannot be contradicted.
        let definitive_none = Ok(None);
        assert_eq!(
            probe_with_final_retry_resolution(
                &definitive_none,
                Some(&retry),
                "approved",
                Some("operator"),
                None
            ),
            Some(DurableResolution::Undecided)
        );
    }

    // ---- I41-D shared connection-generation budget (pure, no real DB) -----

    /// The budget starts with the already-open generation, so a cap of N grants
    /// at most N-1 reconnects through `take`. Ordinary probes use
    /// `take_for_probe`, which never grants the last slot, so one reconnect
    /// stays available for the final attempt's retry (I42-C). A failed connect
    /// still consumes a slot: that is what bounds connection attempts against a
    /// dead DB.
    #[test]
    fn generation_budget_grants_exactly_cap_minus_one_reconnects() {
        let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);
        assert_eq!(MAX_DB_ATTEMPTS, 3);
        assert_eq!(budget.remaining_reconnects, 2);
        assert!(budget.take());
        assert!(budget.take());
        assert!(!budget.take());
        assert!(!budget.take());
    }

    /// Pure model of the whole `commit_decision` generation usage: one initial
    /// generation plus a reconnect per granted probe refresh (which never
    /// spends the reserved slot) and, on the final attempt, one extra request
    /// for the I40-A retry that does spend it (I42-C). It mirrors the real
    /// control flow without I/O so the connection budget stays regression
    /// testable without a database.
    fn operation_generations(
        max_attempts: usize,
        probe_requests: usize,
        final_retry_requested: bool,
    ) -> usize {
        let mut budget = GenerationBudget::new(max_attempts);
        let mut generations = 1usize; // generation opened at connect time
        for _ in 0..probe_requests {
            if budget.take_for_probe() {
                generations += 1;
            }
        }
        // The final-attempt retry is the only caller allowed to spend the
        // reserved slot (I42-C).
        if final_retry_requested && budget.take() {
            generations += 1;
        }
        generations
    }

    /// Worst case for a dead DB: every transaction attempt fails, every probe
    /// asks for a fresh generation and the final attempt asks for the I40-A
    /// retry too. The operation must touch at most MAX_DB_ATTEMPTS generations,
    /// not MAX_DB_ATTEMPTS + 2 as the pre-I41-D code did; the reserved retry slot
    /// is the last of those generations (I42-C).
    #[test]
    fn dead_db_never_exceeds_the_generation_budget() {
        let generations = operation_generations(MAX_DB_ATTEMPTS, MAX_DB_ATTEMPTS, true);
        assert_eq!(generations, MAX_DB_ATTEMPTS);
        assert!(generations <= MAX_DB_ATTEMPTS);
    }

    /// The cap holds for any budget size and any number of reconnect requests,
    /// so extra probe/retry requests can never push the count over the limit.
    #[test]
    fn generation_budget_holds_for_any_requests_and_cap() {
        for total in 1..=6 {
            for requests in 0..=8 {
                for final_retry in [false, true] {
                    let generations = operation_generations(total, requests, final_retry);
                    assert!(
                        generations <= total,
                        "cap {total}, requests {requests}, opened {generations}"
                    );
                }
            }
        }
    }

    /// With all MAX_DB_ATTEMPTS attempts failing, an ordinary probe may refresh
    /// the generation once, but the last slot is held back so the final
    /// attempt's I40-A retry still opens a fresh generation (I42-C). The total
    /// stays at MAX_DB_ATTEMPTS — the off-by-two I41-D fixed is preserved.
    #[test]
    fn final_attempt_retry_reserves_a_fresh_generation() {
        let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);
        // Attempt 1's probe may refresh the generation.
        assert!(budget.take_for_probe());
        // Attempt 2's probe and the final attempt's first probe leave the
        // reserved slot untouched, so both run on the current generation.
        assert!(!budget.take_for_probe());
        assert!(!budget.take_for_probe());
        // The final attempt's one-shot retry spends exactly that reserved slot.
        assert!(budget.take());
        assert!(!budget.take());
    }

    // ---- I42-C final-attempt retry on a different generation (pure, no DB) -

    /// The exact I42-C regression on a fully broken connection: the final
    /// attempt's first probe and its one-shot retry must not land on the same
    /// generation. The first probe stays on the current one, the retry spends
    /// the reserved slot to reach a different one, and the total still respects
    /// the cap — so a lost ack is detected instead of degrading into 503.
    #[test]
    fn final_retry_probes_a_different_generation_within_the_cap() {
        let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);
        let mut current_generation = 1usize; // already open at call time

        // Attempt 1: a transport error refreshes the generation for its probe.
        assert!(budget.take_for_probe());
        current_generation += 1;

        // Attempt 2: transport error, but no slot may be spent here.
        assert!(!budget.take_for_probe());

        // Final attempt: the first probe stays on the current generation ...
        let first_probe_generation = current_generation;
        assert!(!budget.take_for_probe());

        // ... and the one-shot retry opens the reserved, different generation.
        assert!(budget.take());
        let retry_generation = current_generation + 1;

        assert_ne!(retry_generation, first_probe_generation);
        assert!(retry_generation <= MAX_DB_ATTEMPTS);
    }

    /// A transport-failed first probe on the final attempt must still resolve
    /// to `OurCommit` through the reserved-slot retry. This is the resolution
    /// half of I42-C; the budget half is covered by the test above.
    #[test]
    fn final_retry_on_fresh_generation_recovers_lost_ack() {
        let committed = Some(RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("operator".into()),
            reason: None,
        });
        // Both probes run on the same broken generation pre-fix; the reserved
        // slot guarantees the retry sees a different one and reads the row.
        let first = Err(());
        let retry = Ok(committed);
        assert_eq!(
            probe_with_final_retry_resolution(
                &first,
                Some(&retry),
                "approved",
                Some("operator"),
                None
            ),
            Some(DurableResolution::OurCommit)
        );
    }

    // ---- I47-A fixed-vocabulary logging / PROBE non-leak regression --------

    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt;

    /// In-memory sink for the JSON formatter, mirroring the OTLP-bound output.
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer mutex poisoned")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Render the real JSON log lines a caller emits into an in-memory buffer.
    fn capture_db_logs<F: FnOnce()>(f: F) -> String {
        let buffer = LogBuffer::default();
        {
            let subscriber = tracing_subscriber::registry().with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(buffer.clone()),
            );
            tracing::subscriber::with_default(subscriber, f);
        }
        String::from_utf8(buffer.0.lock().expect("log buffer mutex poisoned").clone())
            .expect("captured log must be UTF-8")
    }

    /// No persistence log record may carry a token, a credential-bearing URL,
    /// SQL text, a driver DETAIL or a decision payload. The control event first
    /// proves the JSON capture observes those values, so the production
    /// assertions cannot pass on an empty capture. This is the PROBE regression
    /// for the review finding that `db_failure` (and the attempt warnings)
    /// interpolated the raw `tokio_postgres::Error` into tracing.
    #[test]
    fn persistence_logs_never_leak_token_url_sql_or_payload() {
        const SENSITIVE: [&str; 5] = [
            "sk-jarvis-probe-token-4711",
            "postgresql://policy:probe-secret@127.0.0.1:5432/jarvis",
            "UPDATE approval_requests SET decision",
            "DETAIL:  Key (id)=(00000000-0000-0000-0000-000000000001) already exists",
            "alice@example.com",
        ];

        let (token, url, sql, detail, payload) = (
            SENSITIVE[0],
            SENSITIVE[1],
            SENSITIVE[2],
            SENSITIVE[3],
            SENSITIVE[4],
        );
        let control = capture_db_logs(|| {
            tracing::info!(token, url, sql, detail, payload, "probe control event");
        });
        assert!(
            control.contains(SENSITIVE[0]),
            "control event must be observable, otherwise this test proves nothing: {control}"
        );

        // Every production logging seam, every closed label, first and last
        // attempt numbers, plus the terminal failure helper.
        let log = capture_db_logs(|| {
            for op in DbOperation::ALL {
                db_error(op);
                db_attempt_warn(op, 1);
                db_attempt_warn(op, MAX_DB_ATTEMPTS);
                assert!(matches!(db_failure(op), ApprovalError::Persistence));
            }
        });

        assert!(log.contains("\"error_kind\":\"postgres\""), "{log}");
        assert!(log.contains("\"operation\":\"commit_decision\""), "{log}");
        assert!(log.contains("\"attempt_no\":1"), "{log}");
        assert!(log.contains("\"attempt_no\":3"), "{log}");
        for secret in SENSITIVE {
            assert!(!log.contains(secret), "log leaked {secret}: {log}");
        }
    }

    /// Structural guard: all production logging is routed through the two
    /// fixed-vocabulary helpers. Neither accepts an error value, a URL or a SQL
    /// string, so no call site can reintroduce raw interpolation (I47-A).
    ///
    /// This is a structural check, not a raw count of `tracing::` occurrences:
    /// each helper body must own exactly one logging call, and once both bodies
    /// are removed the rest of production must not reach `tracing` at all. A
    /// new direct log call outside the helpers therefore fails the test, while
    /// adding a new *helper* no longer shifts a brittle magic number.
    #[test]
    fn persistence_logging_is_centralized_in_fixed_vocabulary_helpers() {
        // The probe literal lives here in the test module, i.e. past `cut`, so
        // it can never self-match against the production slice being scanned.
        const LOG_PREFIX: &str = "tracing::";

        let source = include_str!("persistence.rs");
        // Split at the test module itself, not at the earlier `#[cfg(test)]`
        // on the test-only `DbOperation::ALL` constant.
        let cut = source
            .find("\n#[cfg(test)]\nmod tests")
            .expect("test module marker");
        let production = &source[..cut];

        // Extract one helper from its signature through its column-0 closing
        // brace. Fail closed if the definition is missing or reshaped.
        fn helper_body(production: &str, signature: &str) -> String {
            let start = production
                .find(signature)
                .unwrap_or_else(|| panic!("missing helper definition: {signature}"));
            let body_start = start + signature.len();
            let tail = &production[body_start..];
            let end = tail
                .find("\n}")
                .unwrap_or_else(|| panic!("unterminated helper body: {signature}"));
            production[start..body_start + end + "\n}".len()].to_owned()
        }

        let error_body = helper_body(production, "\nfn db_error(");
        let warn_body = helper_body(production, "\nfn db_attempt_warn(");

        // Each fixed-vocabulary helper owns exactly one logging call.
        assert_eq!(
            error_body.matches(LOG_PREFIX).count(),
            1,
            "db_error must contain exactly one logging call: {error_body}"
        );
        assert_eq!(
            warn_body.matches(LOG_PREFIX).count(),
            1,
            "db_attempt_warn must contain exactly one logging call: {warn_body}"
        );

        // With both helper bodies removed, no other production code may reach
        // tracing directly. A new log call outside the helpers fails here.
        let remainder = production
            .replace(error_body.as_str(), "")
            .replace(warn_body.as_str(), "");
        assert_eq!(
            remainder.matches(LOG_PREFIX).count(),
            0,
            "only db_error and db_attempt_warn may reach tracing: {remainder}"
        );
    }
}
