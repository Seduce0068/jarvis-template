mod core_and_queue;
mod lost_ack_and_grace;
mod persistence_and_reconcile;
mod prune_and_races;

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

use super::request::RECOVERY_GRACE;
use super::state::{Entry, new_deciding};
use super::*;
use crate::policy::{ApprovalDecision, ApprovalRequest};

pub(super) fn make_request() -> ApprovalRequest {
    let now = Utc::now();
    ApprovalRequest {
        id: Uuid::new_v4(),
        principal: "jarvis".into(),
        action: "tool:git.commit".into(),
        resource: "repo".into(),
        context: json!({}),
        requested_at: now,
        expires_at: now + chrono::Duration::seconds(60),
    }
}

pub(super) fn approved() -> ApprovalDecision {
    ApprovalDecision::Approved {
        approved_by: "tester".into(),
        approved_at: Utc::now(),
    }
}

pub(super) async fn decide_after_registration(
    store: &ApprovalStore,
    id: Uuid,
    decision: ApprovalDecision,
) {
    for _ in 0..200 {
        match store.decide(id, decision.clone()).await {
            Ok(()) => return,
            Err(ApprovalError::NotFound(_)) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => panic!("unexpected decide error: {error}"),
        }
    }
    panic!("waiter never registered the request");
}

#[derive(Debug, Default)]
pub(super) struct RecordingPersistence {
    pub(super) requests: tokio::sync::Mutex<Vec<Uuid>>,
    pub(super) decisions: tokio::sync::Mutex<Vec<Uuid>>,
    pub(super) expired: tokio::sync::Mutex<Vec<Uuid>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for RecordingPersistence {
    async fn record_request(
        &self,
        request: &ApprovalRequest,
        _deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.requests.lock().await.push(request.id);
        Ok(())
    }

    async fn record_decision(
        &self,
        id: Uuid,
        _decision: &ApprovalDecision,
        _decided_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.decisions.lock().await.push(id);
        Ok(())
    }

    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError> {
        Ok(Vec::new())
    }

    async fn load_decision(&self, _id: Uuid) -> Result<Option<ApprovalDecision>, ApprovalError> {
        Ok(None)
    }

    async fn mark_expired(
        &self,
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.expired.lock().await.push(id);
        Ok(())
    }
}

pub(super) async fn wait_for_registration(store: &ApprovalStore, id: Uuid) {
    for _ in 0..200 {
        if store.status(id).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("waiter never registered the request");
}
