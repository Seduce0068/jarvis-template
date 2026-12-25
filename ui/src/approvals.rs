//! Approval queue view: lists pending `jarvis-policy` approval requests and
//! lets the operator approve or deny each one.

use gpui::{
    AsyncApp, ClickEvent, Context, IntoElement, KeyBinding, ParentElement, Render, Role,
    SharedString, Styled, WeakEntity, Window, actions, div, prelude::*, rgb,
};

use crate::policy_client::{ApprovalRequest, DecisionOutcome, PolicyClient, request_to_core};
use anyhow::Context as _;
use jarvis_core::approval::ApprovalDecision as CoreApprovalDecision;
use std::collections::HashSet;

// Tab navigation for the focusable approval buttons. GPUI has no default Tab
// binding, so these are registered here to keep the console's keyboard support
// self-contained (the app entry point does not bind any keys).
actions!(approvals, [Tab, TabPrev]);

/// Background refresh cadence for the pending queue.
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

pub struct ApprovalsView {
    client: PolicyClient,
    pending: Vec<ApprovalRequest>,
    status: SharedString,
    /// Last polling error, shown in the header until it clears.
    error: Option<SharedString>,
    /// Set once the first poll completes so the first frame shows a hint.
    loaded: bool,
    /// True while `status` reflects an operator decision (P0-8): the next
    /// poll must not overwrite it with a queue count.
    action_status: bool,
    /// Last observed `jarvis-policy` emergency-stop state (I48-D). A decision
    /// published just before the stop still yields HTTP 200/Approved, but the
    /// tool execution is fail-closed at `jarvis-mcp-gw`. Kept separate from
    /// `status`/`error` so existing approval display logic is unchanged.
    kill_switch_active: bool,
    /// Sticky confirmation from a kill-switch 409 body (I54-A). OR-ed into
    /// every observation so the authoritative 409 body outranks a racing or
    /// transient probe result. Cleared only by a definitive healthy /health
    /// answer from a probe started after the latch was confirmed (I56-B).
    kill_switch_blocked: bool,
    /// Generation of the 409-confirmed latch. A probe that started before the
    /// current generation is a stale observation; when its result is applied
    /// after the latch it must not clear it (I56-B TOCTOU).
    kill_switch_latch_generation: u64,
    /// Independent pin for the "approved, execution halted" row status
    /// (I50-C (a)). While this and `kill_switch_active` are both true, polls
    /// must not overwrite `status` with the queue count. Deliberately separate
    /// from `action_status`, whose one-poll clearing contract still governs
    /// ordinary decision/error messages.
    halted_decision_status: bool,
    /// I83-D: row ids whose decision POST is currently in flight. A second
    /// click on the same row is dropped until the first task finishes, so two
    /// concurrent POSTs cannot race to overwrite the operator-visible status.
    in_flight: HashSet<String>,
    /// I86-D: the only GPUI-facing part of a decision. Production dispatches
    /// through GPUI's executor; tests install the synchronous double from the
    /// `tests` module so the real `decide` runs without GPUI's `test-support`.
    decision_seam: Box<dyn DecisionSeam>,
}

/// I86-D: the three loopback results of a decision, kept as one value so the
/// completion path is shared byte-for-byte by production and the test double.
struct DecisionWorkResult {
    outcome: anyhow::Result<DecisionOutcome>,
    refresh: anyhow::Result<Vec<ApprovalRequest>>,
    kill_switch_active: bool,
}

/// I86-D: everything `decide` needs from GPUI. Keeping this boundary narrow is
/// what lets a plain unit test drive the real `decide` (including the in-flight
/// guard and both `finish_decision` calls) synchronously.
type DecisionWork = Box<dyn FnOnce() -> DecisionWorkResult + Send>;
type DecisionFinish = Box<dyn FnOnce(DecisionWorkResult, &mut ApprovalsView) + Send>;

trait DecisionSeam {
    /// Launch the loopback work and, once it completes, fold the result into
    /// the view. The test double queues both steps until explicitly drained.
    fn dispatch(&self, work: DecisionWork, finish: DecisionFinish);

    /// Repaint after a synchronous status change (target-resolution failure).
    fn notify(&self);
}

/// Production seam: GPUI foreground task + background loopback calls.
struct GpuiDecisionSeam {
    cx: AsyncApp,
    weak: WeakEntity<ApprovalsView>,
}

impl DecisionSeam for GpuiDecisionSeam {
    fn dispatch(
        &self,
        work: Box<dyn FnOnce() -> DecisionWorkResult + Send>,
        finish: DecisionFinish,
    ) {
        let cx = self.cx.clone();
        let weak = self.weak.clone();
        cx.spawn(async move |cx| {
            let task = cx.background_executor().spawn(async move { work() });
            let result = task.await;
            let _ = weak.update(cx, |view, cx| {
                finish(result, view);
                cx.notify();
            });
        })
        .detach();
    }

    fn notify(&self) {
        // Re-entering the app from inside the click handler that called
        // `decide` would hit an active App borrow, so schedule the repaint on
        // the foreground executor instead. It runs right after this dispatch.
        let cx = self.cx.clone();
        let weak = self.weak.clone();
        cx.spawn(async move |cx| {
            let _ = weak.update(cx, |_view, cx| cx.notify());
        })
        .detach();
    }
}

/// A `/health` observation paired with the latch generation observed when the
/// probe was *started* (I56-B). A definitive "ok" answer may clear a 409 latch
/// only when the probe began after that latch was confirmed; an older probe
/// whose result is applied late is stale and must be ignored for release.
#[derive(Debug, Clone, Copy)]
struct KillSwitchProbe {
    active: bool,
    generation: u64,
}

impl ApprovalsView {
    pub fn new(base_url: String, token: Option<String>, cx: &mut Context<Self>) -> Self {
        // Without a Tab binding the focusable buttons below are unreachable by
        // keyboard, which would make Enter/Space activation useless in practice.
        cx.bind_keys([
            KeyBinding::new("tab", Tab, None),
            KeyBinding::new("shift-tab", TabPrev, None),
        ]);

        let view = Self {
            client: PolicyClient::new_with_token(base_url, token),
            pending: Vec::new(),
            status: "承認要求を読み込み中…".into(),
            error: None,
            loaded: false,
            action_status: false,
            kill_switch_active: false,
            kill_switch_blocked: false,
            kill_switch_latch_generation: 0,
            halted_decision_status: false,
            in_flight: HashSet::new(),
            decision_seam: Box::new(GpuiDecisionSeam {
                cx: cx.to_async(),
                weak: cx.weak_entity(),
            }),
        };
        view.spawn_poller(cx);
        view
    }

    /// Poll the policy service until the window goes away.
    fn spawn_poller(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |weak, cx| {
            loop {
                // Window closed: stop polling.
                let Some(entity) = weak.upgrade() else {
                    return;
                };
                // Snapshot the latch generation together with the client: this
                // marks when the probe starts, so a result applied after a 409
                // latch can be recognised as stale and denied release (I56-B).
                let (client, probe_generation) = entity.read_with(cx, |view, _| {
                    (view.client.clone(), view.kill_switch_latch_generation)
                });
                // The health probe is a second, independent loopback call; a
                // failure there must not change the queue result or its error.
                let probe_client = client.clone();
                // Blocking HTTP must run on the background thread pool, never
                // on GPUI's foreground executor (it would freeze the window).
                let result = cx
                    .background_executor()
                    .spawn(async move { client.pending() })
                    .await;
                let kill_switch_active = cx
                    .background_executor()
                    .spawn(async move { probe_client.kill_switch_active() })
                    .await;

                let stopped = weak
                    .update(cx, |view, cx| {
                        view.apply_poll(result);
                        view.apply_kill_switch(KillSwitchProbe {
                            active: kill_switch_active,
                            generation: probe_generation,
                        });
                        cx.notify();
                    })
                    .is_err();
                if stopped {
                    return;
                }

                cx.background_executor().timer(POLL_INTERVAL).await;
            }
        })
        .detach();
    }

    /// Fold a poll result into the view state.
    ///
    /// This only updates the queue; `status` / `error` are owned by the most
    /// recent operator action. Clearing `error` here would hide an approve/
    /// deny failure on the very next 3-second refresh (P0-8). The one-poll
    /// `action_status` contract is unchanged; an independent halt pin keeps
    /// the "approved, execution halted" status visible while the switch stays
    /// active (I50-C (a)).
    fn apply_poll(&mut self, result: anyhow::Result<Vec<ApprovalRequest>>) {
        self.loaded = true;
        let pinned = self.kill_switch_active && self.halted_decision_status;
        match result {
            Ok(pending) => {
                if !pinned {
                    // Preserve a status/error set by `decide`; only report the
                    // count when nothing more important is pending.
                    if !self.action_status {
                        self.status = format!("保留中: {} 件", pending.len()).into();
                    } else {
                        // The decision message has been shown for one refresh
                        // cycle; subsequent polls report the queue count again.
                        self.action_status = false;
                    }
                }
                self.pending = pending;
            }
            Err(error) => {
                // Keep the last known list visible, but surface the failure so
                // a stale queue is not mistaken for an empty one. The error is
                // still recorded while the halt status is pinned.
                if !pinned {
                    self.status = "jarvis-policy に接続できません".into();
                }
                self.error = Some(format!("{error:#}").into());
            }
        }
    }

    /// Fold a freshly observed kill-switch state into the view. When the switch
    /// lifts, the independent halt pin is released so the queue count can be
    /// reported again on subsequent polls (I50-C (a)).
    ///
    /// A kill-switch 409 latches `kill_switch_blocked` independently of the
    /// probe (I54-A), so the fixed 409 body wins over a racing or transient
    /// probe result. `kill_switch_active()` fails closed, therefore an
    /// `active: false` observation is an explicit healthy /health answer and
    /// is the only signal that clears the latch (I54-A release contract).
    ///
    /// I56-B: the probe carries the latch generation observed at its start.
    /// A probe started before the current latch is stale: even if its result
    /// is applied after the 409 latched the halt, it may not clear the latch.
    /// This closes the TOCTOU where a /health 200 captured before the 409 was
    /// applied later and silently dropped the halt pin. An active observation
    /// (fail-closed error, timeout, or degraded reason) always folds in.
    fn apply_kill_switch(&mut self, probe: KillSwitchProbe) {
        let can_clear = !probe.active && probe.generation >= self.kill_switch_latch_generation;
        if can_clear {
            self.kill_switch_blocked = false;
        }
        let effective = probe.active || self.kill_switch_blocked;
        self.kill_switch_active = effective;
        if !effective {
            self.halted_decision_status = false;
        }
    }

    /// Confirm a kill-switch 409 from the authoritative response body. Bumps
    /// the latch generation so only probes started from this point on may
    /// release it (I56-B), then folds the halt into the view.
    fn latch_kill_switch_blocked(&mut self) {
        self.kill_switch_blocked = true;
        self.kill_switch_latch_generation = self.kill_switch_latch_generation.wrapping_add(1);
        self.apply_kill_switch(KillSwitchProbe {
            active: true,
            generation: self.kill_switch_latch_generation,
        });
    }

    /// I83-D: reserve `id` as the single in-flight decision for its row.
    /// Returns `false` when a decision is already pending, in which case the
    /// caller must return without starting another POST.
    fn begin_decision(&mut self, id: &str) -> bool {
        self.in_flight.insert(id.to_string())
    }

    /// I83-D: release the reservation once the decision task finishes. Called
    /// on both the success and failure paths so a later click is accepted.
    fn finish_decision(&mut self, id: &str) {
        self.in_flight.remove(id);
    }

    /// Apply an operator decision, then refresh immediately.
    ///
    /// I86-D: every state transition below (the in-flight guard, both
    /// `finish_decision` calls, the status/error updates) is the real
    /// production path. Only the GPUI plumbing is behind [`DecisionSeam`], so a
    /// plain unit test can drive this method synchronously.
    fn decide(&mut self, id: String, approve: bool) {
        // C97-R2-01: re-check the deadline at decision time, not only when the
        // row was rendered. An elapsed deadline drops the decision before any
        // loopback work (and therefore any POST) is enqueued; the policy
        // service's post-hoc 410 is the second line of defence, not the only
        // one. Keep the notice fixed — no id, token or payload is echoed. A
        // missing row is left to the existing `decision_target` fail-closed
        // path below.
        let expired = self
            .pending
            .iter()
            .find(|request| request.id == id)
            .is_some_and(|request| is_expired(request, chrono::Utc::now()));
        if expired {
            self.status = "期限切れのため承認・却下を送信しませんでした".into();
            self.error = None;
            self.action_status = true;
            self.halted_decision_status = false;
            self.decision_seam.notify();
            return;
        }
        // I83-D: drop rapid duplicate clicks on the same row while its first
        // POST is still in flight; the last response must not win the race.
        if !self.begin_decision(&id) {
            return;
        }
        let label: SharedString = if approve { "承認" } else { "却下" }.into();
        // Project the target through the canonical request boundary at decision
        // time: the row id is a tolerant wire value, the POST URL needs the
        // canonical UUID. Fail closed when the row vanished or its id is bad.
        let canonical_id = match decision_target(&self.pending, &id) {
            Ok(id) => id,
            Err(error) => {
                self.finish_decision(&id);
                self.status = format!("{label}に失敗しました").into();
                self.error = Some(format!("{error:#}").into());
                self.action_status = true;
                self.halted_decision_status = false;
                self.decision_seam.notify();
                return;
            }
        };
        let client = self.client.clone();
        // Snapshot the latch generation when this probe is started: only a
        // healthy answer observed from here on may release a latch that the
        // 409 confirms later in this same task (I56-B).
        let probe_generation = self.kill_switch_latch_generation;
        // Name the operator's intent with the canonical core decision type.
        // Only the fields consumed by the unchanged HTTP body are read below.
        let intent = operator_decision(approve);
        self.status = format!("{label}を送信中… ({id})").into();
        // A new decision supersedes any previous halt-pinned status until its
        // outcome is known (I50-C (a)).
        self.halted_decision_status = false;

        // The three loopback calls stay sequential and in the original order;
        // packaging them as one closure lets the test double execute the exact
        // same work without GPUI's executor.
        let work = Box::new(move || {
            let decide_client = client.clone();
            let probe_client = client.clone();
            let decide_id = canonical_id.clone();
            let outcome = match &intent {
                CoreApprovalDecision::Approved { approved_by, .. } => {
                    decide_client.approve_outcome(&decide_id, approved_by)
                }
                CoreApprovalDecision::Denied { reason } => {
                    decide_client.deny_outcome(&decide_id, reason)
                }
                CoreApprovalDecision::Pending | CoreApprovalDecision::Expired => {
                    unreachable!("an operator action is never Pending or Expired")
                }
            };
            let refresh = client.pending();
            // A stop landing mid-commit still yields a published 200/Approved
            // decision. Probe the service so the operator sees that the tool
            // execution will be fail-closed at the gateway (I48-D).
            let kill_switch_active = probe_client.kill_switch_active();
            DecisionWorkResult {
                outcome,
                refresh,
                kill_switch_active,
            }
        });

        let finish_id = id.clone();
        let finish_label = label.to_string();
        let finish = Box::new(
            move |result: DecisionWorkResult, view: &mut ApprovalsView| {
                // I83-D: release the reservation on every completion path so
                // the operator can decide this row again after the outcome.
                view.finish_decision(&finish_id);
                // Refresh the queue first; then set the decision outcome so
                // the poll result cannot overwrite it (P0-8).
                view.apply_poll(result.refresh);
                view.apply_kill_switch(KillSwitchProbe {
                    active: result.kill_switch_active,
                    generation: probe_generation,
                });
                match result.outcome {
                    Ok(outcome) => {
                        // The service's tagged decision JSON crossed the core
                        // boundary in the client; project the winner onto the
                        // UI view instead of echoing the pre-send intent. A
                        // 409 with the already-decided body is a winner, not a
                        // failure (I50-C (b)). A 409 with the kill-switch body
                        // is not a decision at all: pin the emergency-stop
                        // display even if the follow-up probe transiently
                        // disagrees (I52-A (a)).
                        let kill_switch_blocked =
                            matches!(&outcome, DecisionOutcome::KillSwitchBlocked);
                        if kill_switch_blocked {
                            // The 409 body is authoritative: latch it last so
                            // no probe started earlier can drop the pin, and
                            // advance the generation so only later probes may
                            // release it (I54-A / I56-B).
                            view.latch_kill_switch_blocked();
                        }
                        let halt_pinned = match outcome.decision() {
                            Some(decision) => halt_was_pinned(decision, view.kill_switch_active),
                            None => kill_switch_blocked,
                        };
                        view.status = status_for_outcome(&outcome, view.kill_switch_active).into();
                        view.error = None;
                        view.action_status = true;
                        view.halted_decision_status = halt_pinned;
                    }
                    Err(error) => {
                        // A genuine failure (unreachable service, bad decision
                        // JSON, unreadable winner) still surfaces as a failure;
                        // it is never pinned as a halted-approval status.
                        view.status = format!("{finish_label}に失敗しました").into();
                        view.error = Some(format!("{error:#}").into());
                        view.action_status = true;
                        view.halted_decision_status = false;
                    }
                }
            },
        );
        self.decision_seam.dispatch(work, finish);
    }

    fn render_row(&self, request: &ApprovalRequest, cx: &mut Context<Self>) -> impl IntoElement {
        let expires = request
            .expires_at
            .map(|t| t.format("%H:%M:%S").to_string())
            .unwrap_or_else(|| "-".to_string());
        // An elapsed deadline is easy to miss in a dense queue; highlight it
        // so the operator does not approve a stale command by accident. This
        // is not display-only any more: `decide` re-checks `is_expired` before
        // dispatch and drops the decision without a POST when the deadline has
        // elapsed, so a highlighted row can no longer be approved or denied by
        // click or keyboard. The on_click handlers still call decide unchanged.
        let expired = is_expired(request, chrono::Utc::now());

        let approve_id = request.id.clone();
        let deny_id = request.id.clone();

        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_3()
            .p_3()
            .bg(if expired {
                rgb(0x3a2020)
            } else {
                rgb(0x2a2a2a)
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_lg()
                            .child(format!("{}  ·  {}", request.principal, request.resource)),
                    )
                    .when(expired, |col| {
                        col.child(
                            div()
                                .px_2()
                                .py_1()
                                .bg(rgb(0x8b2f2f))
                                .text_color(rgb(0xffffff))
                                .text_sm()
                                .child("期限切れ"),
                        )
                    })
                    .child(muted(format!(
                        "action={}  期限={}  id={}",
                        request.action, expires, request.id
                    )))
                    // Show the full argument payload: truncating here would
                    // let an operator approve a command they never saw.
                    .child(muted(format_args(&request.context))),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .child(
                        div()
                            .id(SharedString::from(format!("approve-{}", request.id)))
                            // GPUI synthesizes a click from Enter/Space while a
                            // focusable element with click listeners is focused,
                            // so the existing on_click handler covers keyboard
                            // activation too. Adding on_key_down here would
                            // submit the decision twice.
                            .focusable()
                            .tab_stop(true)
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!("承認: {}", request.id)))
                            .focus_visible(|style| style.bg(rgb(0x1b5e20)))
                            .px_3()
                            .py_1()
                            .bg(rgb(0x2e7d32))
                            .text_color(rgb(0xffffff))
                            .cursor_pointer()
                            .child("承認")
                            .on_click(cx.listener(move |view, _: &ClickEvent, _window, _cx| {
                                view.decide(approve_id.clone(), true)
                            })),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("deny-{}", request.id)))
                            .focusable()
                            .tab_stop(true)
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!("却下: {}", request.id)))
                            .focus_visible(|style| style.bg(rgb(0xa52626)))
                            .px_3()
                            .py_1()
                            .bg(rgb(0x8b2f2f))
                            .text_color(rgb(0xffffff))
                            .cursor_pointer()
                            .child("却下")
                            .on_click(cx.listener(move |view, _: &ClickEvent, _window, _cx| {
                                view.decide(deny_id.clone(), false)
                            })),
                    ),
            )
    }
}

impl Render for ApprovalsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Clone so the row listeners can take `cx` mutably while rendering.
        let pending = self.pending.clone();

        let mut list = div()
            .id(SharedString::from("approval-list"))
            .flex()
            .flex_col()
            .gap_2()
            .overflow_y_scroll();
        if !self.loaded {
            list = list.child(muted("読み込み中…"));
        } else if pending.is_empty() {
            list = list.child(muted("保留中の承認要求はありません。"));
        } else {
            for request in &pending {
                list = list.child(self.render_row(request, cx));
            }
        }

        div()
            .on_action(cx.listener(|_, _: &Tab, window, cx| window.focus_next(cx)))
            .on_action(cx.listener(|_, _: &TabPrev, window, cx| window.focus_prev(cx)))
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(0x1e1e1e))
            .text_color(rgb(0xe0e0e0))
            .p_4()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_xl().child("JARVIS 承認コンソール"))
                    .child(muted(self.status.clone())),
            )
            .child(match &self.error {
                Some(error) => div().bg(rgb(0x4a1f1f)).p_2().text_sm().child(error.clone()),
                None => div(),
            })
            .child(if self.kill_switch_active {
                div()
                    .bg(rgb(0x5a3a10))
                    .p_2()
                    .text_sm()
                    .child("非常停止中：承認済みのツール実行も mcp-gw の再判定で拒否されます")
            } else {
                div()
            })
            .child(div().flex_1().child(list))
    }
}

fn muted(text: impl Into<SharedString>) -> impl IntoElement {
    div().text_sm().text_color(rgb(0x9a9a9a)).child(text.into())
}

/// Format the approval payload for display. Deliberately untruncated: an
/// operator must see the whole command before deciding.
fn format_args(context: &serde_json::Value) -> String {
    let body = serde_json::to_string_pretty(context).unwrap_or_else(|_| context.to_string());
    format!("args: {body}")
}

/// Resolve the operator's target through the canonical request boundary.
///
/// Row ids originate in the tolerant UI wire DTO, so they are projected onto
/// the core request type at decision time. A stale or malformed id fails
/// closed instead of being interpolated into a POST URL as-is.
fn decision_target(pending: &[ApprovalRequest], id: &str) -> anyhow::Result<String> {
    let wire = pending
        .iter()
        .find(|request| request.id == id)
        .context("approval request is no longer pending")?;
    Ok(request_to_core(wire)?.id.to_string())
}

/// UI-facing projection of the canonical core decision.
///
/// `decision_from_json` parses the POST response into the core type; this is
/// the UI-side view used to render the operator status text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiDecision {
    Approved,
    Denied,
    Pending,
    Expired,
}

impl From<&CoreApprovalDecision> for UiDecision {
    fn from(decision: &CoreApprovalDecision) -> Self {
        match decision {
            CoreApprovalDecision::Approved { .. } => Self::Approved,
            CoreApprovalDecision::Denied { .. } => Self::Denied,
            CoreApprovalDecision::Pending => Self::Pending,
            CoreApprovalDecision::Expired => Self::Expired,
        }
    }
}

/// Operator-visible status for the canonical decision returned by the service.
fn status_for_decision(decision: &CoreApprovalDecision) -> &'static str {
    match UiDecision::from(decision) {
        UiDecision::Approved => "承認しました",
        UiDecision::Denied => "却下しました",
        UiDecision::Pending => "保留中",
        UiDecision::Expired => "期限切れ",
    }
}

/// Operator-visible status that also accounts for the emergency-stop state
/// observed after a decision (I48-D). A commit landed mid-stop is still
/// published as HTTP 200 + Approved; `jarvis-mcp-gw` re-checks the kill switch
/// before executing the tool and fails closed. Report both facts instead of
/// presenting a plain success that the operator would trust.
fn status_for_decision_with_kill_switch(
    decision: &CoreApprovalDecision,
    kill_switch_active: bool,
) -> &'static str {
    if kill_switch_active && matches!(decision, CoreApprovalDecision::Approved { .. }) {
        "承認済み・実行は非常停止中"
    } else {
        status_for_decision(decision)
    }
}

/// Whether an approved decision's status must be pinned across polls while the
/// emergency stop is active (I50-C (a)).
fn halt_was_pinned(decision: &CoreApprovalDecision, kill_switch_active: bool) -> bool {
    kill_switch_active && matches!(decision, CoreApprovalDecision::Approved { .. })
}

/// Operator-visible status for a full decision outcome (I50-C (b), I52-A (a)).
///
/// A fresh 2xx commit keeps its existing text; a 409 winner-preservation is
/// marked "既に決定済み" followed by the authoritative winner status. A
/// kill-switch 409 is not a decision at all, so it pins the emergency-stop
/// display instead of claiming a durable outcome. Only fixed status strings
/// are used — no reason body, token or operator input is shown.
///
/// I60-B adopted policy: the backend separates expiry (HTTP 410) from a real
/// winner (HTTP 409 with the shared already-decided body), and this display is
/// the second line of defence. If an older peer still returns the benign 409
/// for a post-deadline decide, its winner readback can only be `Pending` or
/// `Expired` — no decision was ever stamped. Those two statuses are shown as
/// "保留中" / "期限切れ", never as "既に決定済み: ...". The 409 classification,
/// ApiOrAdmin winner scope, sticky halt latch and RAII generation guard are
/// otherwise unchanged.
fn status_for_outcome(outcome: &DecisionOutcome, kill_switch_active: bool) -> String {
    match outcome {
        DecisionOutcome::KillSwitchBlocked => "非常停止中：承認・却下は実行されません".to_string(),
        DecisionOutcome::Decided(decision) => {
            status_for_decision_with_kill_switch(decision, kill_switch_active).to_string()
        }
        DecisionOutcome::AlreadyDecided(decision) => match decision {
            CoreApprovalDecision::Pending | CoreApprovalDecision::Expired => {
                status_for_decision(decision).to_string()
            }
            _ => format!(
                "既に決定済み: {}",
                status_for_decision_with_kill_switch(decision, kill_switch_active)
            ),
        },
    }
}

/// Represent the operator action with the canonical core decision type.
///
/// The values read from this type are exactly the ones the existing HTTP
/// contract sends (`approve`: `approved_by`, `deny`: `reason`). The endpoint
/// paths, body shapes, status strings and expiry logic are unchanged.
fn operator_decision(approve: bool) -> CoreApprovalDecision {
    if approve {
        CoreApprovalDecision::Approved {
            approved_by: "testuser".into(),
            approved_at: chrono::Utc::now(),
        }
    } else {
        CoreApprovalDecision::Denied {
            reason: "operator denied".into(),
        }
    }
}

/// Pure expiry predicate shared by row rendering and regression tests.
/// A deadline exactly equal to `now` is still considered valid.
fn is_expired(request: &ApprovalRequest, now: chrono::DateTime<chrono::Utc>) -> bool {
    request
        .expires_at
        .is_some_and(|expires_at| expires_at < now)
}

#[cfg(test)]
mod snapshots;
#[cfg(test)]
mod tests;
