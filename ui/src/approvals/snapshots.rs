//! Zero-dependency deterministic YAML snapshot tests for the GPUI approval
//! queue view contracts (`approvals.rs`) and `PolicyClient` token redaction.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use serde_json::json;

use super::{
    CoreApprovalDecision, decision_target, format_args, halt_was_pinned, is_expired,
    status_for_outcome,
};
use crate::policy_client::{ApprovalRequest, DecisionOutcome, PolicyClient};

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fixed_now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-25T00:00:00Z")
        .expect("valid fixed timestamp")
        .with_timezone(&Utc)
}

fn capture_decision_status_matrix_snapshot() -> String {
    let now = fixed_now();
    let decisions: [(&str, CoreApprovalDecision); 4] = [
        (
            "approved",
            CoreApprovalDecision::Approved {
                approved_by: "operator".into(),
                approved_at: now,
            },
        ),
        (
            "denied",
            CoreApprovalDecision::Denied {
                reason: "policy denied".into(),
            },
        ),
        ("pending", CoreApprovalDecision::Pending),
        ("expired", CoreApprovalDecision::Expired),
    ];

    let mut out = String::new();
    let _ = writeln!(out, "decided:");
    for (label, decision) in &decisions {
        let _ = writeln!(out, "  {label}:");
        let _ = writeln!(
            out,
            "    normal: {}",
            yaml_quote(&status_for_outcome(
                &DecisionOutcome::Decided(decision.clone()),
                false,
            ))
        );
        let _ = writeln!(
            out,
            "    kill_switch: {}",
            yaml_quote(&status_for_outcome(
                &DecisionOutcome::Decided(decision.clone()),
                true,
            ))
        );
        let _ = writeln!(
            out,
            "    halt_pinned_normal: {}",
            halt_was_pinned(decision, false)
        );
        let _ = writeln!(
            out,
            "    halt_pinned_kill_switch: {}",
            halt_was_pinned(decision, true)
        );
    }

    let _ = writeln!(out, "already_decided_409:");
    for (label, decision) in &decisions {
        let _ = writeln!(out, "  {label}:");
        let _ = writeln!(
            out,
            "    normal: {}",
            yaml_quote(&status_for_outcome(
                &DecisionOutcome::AlreadyDecided(decision.clone()),
                false,
            ))
        );
        let _ = writeln!(
            out,
            "    kill_switch: {}",
            yaml_quote(&status_for_outcome(
                &DecisionOutcome::AlreadyDecided(decision.clone()),
                true,
            ))
        );
    }

    let _ = writeln!(out, "kill_switch_blocked:");
    let _ = writeln!(
        out,
        "  normal: {}",
        yaml_quote(&status_for_outcome(
            &DecisionOutcome::KillSwitchBlocked,
            false,
        ))
    );
    let _ = writeln!(
        out,
        "  kill_switch: {}",
        yaml_quote(&status_for_outcome(
            &DecisionOutcome::KillSwitchBlocked,
            true,
        ))
    );
    out
}

fn capture_queue_rows_snapshot(now: DateTime<Utc>, rows: &[ApprovalRequest]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "row_count: {}", rows.len());
    let _ = writeln!(out, "rows:");
    for row in rows {
        let expired = is_expired(row, now);
        let target_ok = decision_target(rows, &row.id).is_ok();
        let args_rendered = format_args(&row.context);
        let _ = writeln!(out, "  - id: {}", yaml_quote(&row.id));
        let _ = writeln!(out, "    principal: {}", yaml_quote(&row.principal));
        let _ = writeln!(out, "    action: {}", yaml_quote(&row.action));
        let _ = writeln!(out, "    resource: {}", yaml_quote(&row.resource));
        let _ = writeln!(out, "    is_expired: {expired}");
        let _ = writeln!(out, "    decision_target_ok: {target_ok}");
        let _ = writeln!(
            out,
            "    args_starts_with_prefix: {}",
            args_rendered.starts_with("args: ")
        );
        let _ = writeln!(out, "    args_len: {}", args_rendered.len());
    }
    out
}

fn snapshot_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("{name}.snap.yaml"))
}

fn assert_semantic_snapshot(name: &str, actual: &str) {
    let path = snapshot_path(name);
    if std::env::var("UPDATE_SNAPSHOTS").ok().as_deref() == Some("1") {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create snapshot directory");
        }
        fs::write(&path, actual).expect("write golden snapshot");
        return;
    }

    let expected = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "missing golden snapshot {} ({err}); run with UPDATE_SNAPSHOTS=1 to generate",
            path.display()
        )
    });
    assert_eq!(
        actual, expected,
        "semantic jarvis-ui snapshot mismatch for {name} (run with UPDATE_SNAPSHOTS=1 to update)"
    );
}

#[test]
fn semantic_snapshot_decision_status_and_kill_switch_matrix() {
    let yaml = capture_decision_status_matrix_snapshot();
    assert!(
        yaml.contains("承認済み・実行は非常停止中")
            && yaml.contains("非常停止中：承認・却下は実行されません")
            && !yaml.contains("既に決定済み: 期限切れ"),
        "approval decision status invariants violated:\n{yaml}"
    );
    assert_semantic_snapshot("decision_status_and_kill_switch_matrix", &yaml);
}

#[test]
fn semantic_snapshot_approval_queue_rows_and_redaction() {
    let now = fixed_now();
    let rows = vec![
        ApprovalRequest {
            id: "11111111-1111-4111-8111-111111111111".into(),
            principal: "agent:opencode".into(),
            action: "execute".into(),
            resource: "tool:shell".into(),
            context: json!({ "cmd": "git status --short" }),
            requested_at: Some(now - Duration::seconds(10)),
            expires_at: Some(now + Duration::seconds(60)),
        },
        ApprovalRequest {
            id: "22222222-2222-4222-8222-222222222222".into(),
            principal: "agent:dsh".into(),
            action: "execute".into(),
            resource: "tool:deploy".into(),
            context: json!({ "target": "staging" }),
            requested_at: Some(now - Duration::seconds(30)),
            expires_at: Some(now),
        },
        ApprovalRequest {
            id: "33333333-3333-4333-8333-333333333333".into(),
            principal: "agent:dsh".into(),
            action: "execute".into(),
            resource: "tool:delete".into(),
            context: json!({ "path": "/tmp/demo" }),
            requested_at: Some(now - Duration::seconds(120)),
            expires_at: Some(now - Duration::seconds(1)),
        },
        ApprovalRequest {
            id: "malformed-legacy-id".into(),
            principal: "agent:legacy".into(),
            action: "read".into(),
            resource: "tool:status".into(),
            context: json!({}),
            requested_at: None,
            expires_at: None,
        },
    ];

    let api_secret = "synthetic-jarvis-api-token-01";
    let admin_secret = "synthetic-jarvis-admin-token-02";
    let client = PolicyClient::new_with_tokens(
        "http://127.0.0.1:8081",
        Some(api_secret.into()),
        Some(admin_secret.into()),
    );
    let debug_repr = format!("{client:?}");
    assert!(
        !debug_repr.contains(api_secret) && !debug_repr.contains(admin_secret),
        "PolicyClient Debug leaked raw approval tokens: {debug_repr}"
    );

    let mut yaml = capture_queue_rows_snapshot(now, &rows);
    let _ = writeln!(out_section(&mut yaml), "policy_client_redaction:");
    let _ = writeln!(
        out_section(&mut yaml),
        "  leaks_api_token: {}",
        debug_repr.contains(api_secret)
    );
    let _ = writeln!(
        out_section(&mut yaml),
        "  leaks_admin_token: {}",
        debug_repr.contains(admin_secret)
    );
    assert_semantic_snapshot("approval_queue_rows_and_redaction", &yaml);
}

fn out_section(buf: &mut String) -> &mut String {
    buf
}

#[test]
fn semantic_snapshot_detects_expiry_and_kill_switch_regressions() {
    let now = fixed_now();
    let req = ApprovalRequest {
        id: "44444444-4444-4444-8444-444444444444".into(),
        principal: "agent:dsh".into(),
        action: "execute".into(),
        resource: "tool:shell".into(),
        context: json!({ "cmd": "echo ok" }),
        requested_at: Some(now - Duration::seconds(10)),
        expires_at: Some(now + Duration::seconds(5)),
    };

    let active_snap = capture_queue_rows_snapshot(now, std::slice::from_ref(&req));
    let expired_snap =
        capture_queue_rows_snapshot(now + Duration::seconds(10), std::slice::from_ref(&req));
    assert_ne!(active_snap, expired_snap);
    assert!(active_snap.contains("is_expired: false"));
    assert!(expired_snap.contains("is_expired: true"));

    let approved = CoreApprovalDecision::Approved {
        approved_by: "operator".into(),
        approved_at: now,
    };
    let normal_status = status_for_outcome(&DecisionOutcome::Decided(approved.clone()), false);
    let halted_status = status_for_outcome(&DecisionOutcome::Decided(approved), true);
    assert_ne!(normal_status, halted_status);
}
