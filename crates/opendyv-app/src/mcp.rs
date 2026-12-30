use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use opendyv_auth::{AuthSource, Credentials, resolve_credentials, sanitize_diagnostic_text};
use opendyv_platform::{
    AppMatch, AppPolicyMode, AppRule, InputGate, Lens, LensSource, OverlayNotice, OverlayState, PauseKeys, PolicyEdit,
    PrivacyPolicyState, RegionKind, RegionMask, RuleMode, RuleScope, Shield,
};
use opendyv_protocol::{ClientEvent, CloseReason, CommandKind, MAX_EVENT_BYTES, SafetyOutcome};
use semver::Version;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::warn;

use crate::preferences::{LauncherSlot, PrivacyDiagnostics, PrivacyOptions, resolve_lens_choice};
use crate::privacy_args::{AppField, LensChoice, parse_app, parse_hotkey, parse_rect, parse_region, parse_title};
use crate::runner::{
    ConfirmHandler, ConfirmResponse, ConfirmSource, RunOptions, SessionEvent, SessionHooks, SessionPrivacy,
    ShutdownReason, TaskNotes, command_kind_label, run_with_hooks,
};
use crate::update::{self, Installed, check};
use crate::{DoctorReport, collect_diagnostics, inspect_doctor_auth};

const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_LINE: usize = 8 * MAX_EVENT_BYTES;
const MAX_MCP_PRIVACY_ITEMS: usize = 64;
const MAX_STEPS: usize = 64;
const MAX_TRACE_EVENTS: usize = 512;
const MAX_STEP_FAILURES: usize = 8;
const MAX_APPROVALS: usize = 32;
const MAX_REPORT_CHARS: usize = 500;
/// Long enough for a reply that arrives as several ink commands.
const REPLY_QUIET: Duration = Duration::from_millis(1_500);

fn tools() -> Value {
    let none = json!({"type":"object","properties":{},"additionalProperties":false});
    let string_list = json!({"type":"array","items":{"type":"string"},"maxItems":MAX_MCP_PRIVACY_ITEMS});
    let enable_only = json!({"type":"boolean","const":true});
    let mut privacy_properties = json!({
        "deny_apps":string_list,
        "deny_titles":string_list,
        "mask_regions":string_list,
        "spotlight":{"type":"string"},
        "deny_hotkeys":string_list,
        "confirm_on_app_switch":enable_only,
        "confirm_on_password_field":enable_only,
        "confirm_on_terminal_type":enable_only,
        "mask_unknown_windows":enable_only,
        "mask_self":enable_only,
        "curtain":enable_only
    });
    if cfg!(target_os = "linux") {
        privacy_properties["redact_secret_patterns"] = enable_only;
    }
    json!({"tools":[
        {"name":"opendyv_doctor","description":"Check local platform and sign-in readiness.",
         "inputSchema":none},
        {"name":"opendyv_privacy_status",
         "description":"Return a read-only sanitized summary of active privacy enforcement for this MCP server.",
         "inputSchema":none,
         "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}},
        {"name":"opendyv_update_check",
         "description":"Look up the latest opendyv release and say how this installation updates.",
         "inputSchema":none,"annotations":{"readOnlyHint":true,"openWorldHint":true}},
        {"name":"opendyv_update_dismiss",
         "description":"Hide the opendyv update notice on the screen overlay and in the CLI until a newer release is out.",
         "inputSchema":none,
         "annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}},
        {"name":"opendyv_update",
         "description":"Install the latest opendyv release over this standalone binary, or return the package manager's \
             update instructions. Restart the MCP server afterwards to run the new version.",
         "inputSchema":none,
         "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":true}},
        {"name":"skydive_task",
         "description":"Hand one desktop task to Skydive, a highly capable autonomous agent that sees and controls this \
             desktop (no control under --dry-run). Its limit is short working memory, not ability: it can lose earlier \
             details during a long task. Give each call one outcome and split longer work across calls. Each call is a \
             new session, so pass on any earlier results it needs. On Windows, Skydive can switch between displays and \
             launch elevated applications.\n\n\
             Read `answer` or `ink_text` before continuing: either can be a result, a question or a problem. After \
             `timeout` or `idle`, `notes` and `note_draft` hold unverified partial findings. The local user can pause a \
             task, which delays the result. `privacy` can only add restrictions for this session.",
         "inputSchema":{"type":"object","properties":{
             "prompt":{"type":"string","minLength":1,"maxLength":MAX_EVENT_BYTES,"pattern":r"\S",
                 "description":format!("The outcome you want, any facts Skydive needs but can't find on screen, and what \
                     to report back. A few sentences are usually enough. Skydive plans the steps and handles ordinary \
                     dialogs itself. Include limits the user set or that are specific to this task; leave out generic \
                     warnings and contingency plans. The encoded event must fit in {MAX_EVENT_BYTES} bytes.")},
             "timeout_secs":{"type":"number","exclusiveMinimum":0},
             "trace":{"type":"boolean","description":"Include a bounded timeline of command types and outcomes without input text."},
             "privacy":{"type":"object","properties":privacy_properties,"additionalProperties":false}
         },"required":["prompt"],"additionalProperties":false}}
    ]})
}

struct TaskArgs {
    prompt: String,
    trace: bool,
    deadline: Option<Instant>,
    mcp_edits: Vec<PolicyEdit>,
}

fn parse_string_list<'a>(value: &'a Value, err: &'static str) -> Result<Vec<&'a str>, &'static str> {
    let items = value.as_array().ok_or(err)?;
    if items.len() > MAX_MCP_PRIVACY_ITEMS {
        return Err(err);
    }
    items.iter().map(|item| item.as_str().ok_or(err)).collect()
}

fn parse_enable_only(value: &Value) -> Result<(), &'static str> {
    if value.as_bool() == Some(true) { Ok(()) } else { Err("MCP privacy toggles may only enable restrictions (true)") }
}

fn parse_mcp_privacy(value: &Value) -> Result<Vec<PolicyEdit>, &'static str> {
    const INVALID: &str = "Invalid MCP privacy restrictions; only additive session-scoped restrictions are allowed";
    let obj = value.as_object().ok_or(INVALID)?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "deny_apps"
                | "deny_titles"
                | "mask_regions"
                | "spotlight"
                | "deny_hotkeys"
                | "confirm_on_app_switch"
                | "confirm_on_password_field"
                | "confirm_on_terminal_type"
                | "mask_unknown_windows"
                | "mask_self"
                | "redact_secret_patterns"
                | "curtain"
        ) {
            return Err(INVALID);
        }
    }
    let mut edits = Vec::new();
    if let Some(apps) = obj.get("deny_apps") {
        for (n, raw) in parse_string_list(apps, INVALID)?.into_iter().enumerate() {
            let app = parse_app(raw).map_err(|_| INVALID)?;
            let fields = app.field.map_or(AppField::ALL.to_vec(), |field| vec![field]);
            for field in fields {
                edits.push(PolicyEdit::AddAppRule(AppRule {
                    enabled: true,
                    id: format!("mcp-deny-app-{}-{}", n + 1, field.name()),
                    label: String::new(),
                    mode: RuleMode::Deny,
                    matcher: field.matcher(&app.value),
                    scope: RuleScope::Session,
                }));
            }
        }
    }
    if let Some(titles) = obj.get("deny_titles") {
        for (n, raw) in parse_string_list(titles, INVALID)?.into_iter().enumerate() {
            let glob = parse_title(raw).map_err(|_| INVALID)?;
            edits.push(PolicyEdit::AddAppRule(AppRule {
                enabled: true,
                id: format!("mcp-deny-title-{}", n + 1),
                label: String::new(),
                mode: RuleMode::Deny,
                matcher: AppMatch { title_glob: Some(glob), ..AppMatch::default() },
                scope: RuleScope::Session,
            }));
        }
    }
    if let Some(regions) = obj.get("mask_regions") {
        for (n, raw) in parse_string_list(regions, INVALID)?.into_iter().enumerate() {
            let (rect, label) = parse_region(raw).map_err(|_| INVALID)?;
            edits.push(PolicyEdit::AddRegion(RegionMask {
                id: format!("mcp-mask-region-{}", n + 1),
                label,
                kind: RegionKind::Exclude,
                display: None,
                rect,
                enabled: true,
                scope: RuleScope::Session,
            }));
        }
    }
    if let Some(spotlight) = obj.get("spotlight") {
        let raw = spotlight.as_str().ok_or(INVALID)?;
        let rect = parse_rect(raw).map_err(|_| INVALID)?;
        edits.push(PolicyEdit::AddRegion(RegionMask {
            id: "mcp-spotlight".into(),
            label: String::new(),
            kind: RegionKind::Spotlight,
            display: None,
            rect,
            enabled: true,
            scope: RuleScope::Session,
        }));
    }
    if let Some(hotkeys) = obj.get("deny_hotkeys") {
        for raw in parse_string_list(hotkeys, INVALID)? {
            let chord = parse_hotkey(raw).map_err(|_| INVALID)?;
            edits.push(PolicyEdit::AddDeniedHotkey(chord));
        }
    }
    for (key, gate) in [
        ("confirm_on_app_switch", InputGate::ConfirmOnAppSwitch),
        ("confirm_on_password_field", InputGate::ConfirmOnPasswordField),
        ("confirm_on_terminal_type", InputGate::ConfirmOnTerminalType),
    ] {
        if let Some(val) = obj.get(key) {
            parse_enable_only(val)?;
            edits.push(PolicyEdit::SetInputGate(gate, true));
        }
    }
    for (key, shield) in [
        ("redact_secret_patterns", Shield::RedactSecretPatterns),
        ("mask_unknown_windows", Shield::MaskUnknownWindows),
        ("mask_self", Shield::MaskSelf),
    ] {
        if let Some(val) = obj.get(key) {
            parse_enable_only(val)?;
            edits.push(PolicyEdit::SetShield(shield, true));
        }
    }
    if let Some(curtain) = obj.get("curtain") {
        parse_enable_only(curtain)?;
        edits.push(PolicyEdit::SetCurtain(true));
    }
    Ok(edits)
}

impl TaskArgs {
    fn parse(args: &Value) -> Result<Self, &'static str> {
        const EXPECTED: &str =
            "Expected prompt, optional positive timeout_secs, boolean trace and privacy restrictions";
        let obj = args.as_object().ok_or(EXPECTED)?;
        if obj.keys().any(|key| !matches!(key.as_str(), "prompt" | "timeout_secs" | "privacy" | "trace")) {
            return Err(EXPECTED);
        }
        let trace = obj.get("trace").unwrap_or(&Value::Bool(false)).as_bool().ok_or(EXPECTED)?;
        let prompt = obj.get("prompt").and_then(Value::as_str).ok_or(EXPECTED)?;
        if prompt.trim().is_empty() || prompt.len() > MAX_EVENT_BYTES {
            return Err(EXPECTED);
        }
        ClientEvent::text_prompt(prompt).to_wire_bytes().map_err(|_| EXPECTED)?;
        let deadline = match obj.get("timeout_secs") {
            None => None,
            Some(value) => {
                let secs = value.as_f64().ok_or(EXPECTED)?;
                if !secs.is_finite() || secs <= 0.0 {
                    return Err(EXPECTED);
                }
                let duration = Duration::try_from_secs_f64(secs).map_err(|_| EXPECTED)?;
                Some(Instant::now().checked_add(duration).ok_or(EXPECTED)?)
            }
        };
        let mcp_edits = match obj.get("privacy") {
            None => Vec::new(),
            Some(privacy) => parse_mcp_privacy(privacy)?,
        };
        Ok(Self { prompt: prompt.into(), trace, deadline, mcp_edits })
    }
}

#[derive(Clone)]
struct Output {
    messages: mpsc::Sender<Value>,
    failed: watch::Sender<bool>,
    secrets: Arc<Mutex<Vec<Credentials>>>,
}

impl Output {
    fn remember(&self, creds: &Credentials) {
        let mut secrets = self.secrets.lock().unwrap();
        if !secrets.iter().any(|c| c.access_token == creds.access_token && c.account_id == creds.account_id) {
            secrets.push(creds.clone());
        }
    }

    fn send(&self, mut message: Value) {
        for creds in self.secrets.lock().unwrap().iter() {
            creds.redact_json(&mut message);
        }
        if self.messages.try_send(message).is_err() {
            self.failed.send_replace(true);
        }
    }

    fn result(&self, id: &Value, result: Value) {
        self.send(json!({"jsonrpc":"2.0","id":id,"result":result}));
    }

    fn tool(&self, id: &Value, mut data: Value, error: bool) {
        for creds in self.secrets.lock().unwrap().iter() {
            creds.redact_json(&mut data);
        }
        self.result(
            id,
            json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data,"isError":error}),
        );
    }

    fn error(&self, id: &Value, code: i32, message: &str) {
        self.send(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}));
    }
}

#[derive(Default)]
struct Elicitation {
    pending: Mutex<Option<(String, oneshot::Sender<bool>)>>,
}

struct Pending<'a>(&'a Elicitation);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap().take();
    }
}

impl Elicitation {
    fn handler(self: Arc<Self>, output: Output) -> ConfirmHandler {
        Arc::new(move |request| {
            let prompts = self.clone();
            let output = output.clone();
            Box::pin(async move {
                let id = uuid::Uuid::new_v4().to_string();
                let (tx, rx) = oneshot::channel();
                *prompts.pending.lock().unwrap() = Some((id.clone(), tx));
                let _pending = Pending(&prompts);
                output.send(json!({"jsonrpc":"2.0","method":"elicitation/create","id":id,"params":{
                    "message":request.prompt,
                    "requestedSchema":{"type":"object","properties":{
                        "approve":{"type":"boolean","title":"Approve this desktop action?","default":false}
                    },"required":["approve"]}
                }}));
                if rx.await.unwrap_or(false) {
                    ConfirmResponse::Approved
                } else {
                    ConfirmResponse::Denied { reason: "confirmation denied by MCP client".into() }
                }
            })
        })
    }

    fn answer(&self, message: &Value) {
        let mut pending = self.pending.lock().unwrap();
        if pending.as_ref().is_some_and(|(id, _)| message["id"] == *id) {
            let (_, tx) = pending.take().unwrap();
            let accept = message["jsonrpc"] == "2.0"
                && message.get("error").is_none()
                && message["result"]["action"] == "accept"
                && message["result"]["content"]["approve"] == true;
            let _ = tx.send(accept);
        }
    }
}

type Notify = Arc<dyn Fn(&mut Summary, String) + Send + Sync>;

/// Approves what Skydive asks, since the local user watches and can pause. The gates the user
/// turned on with `--confirm-on-*` still go to `ask`.
fn supervised(summary: Arc<Mutex<Summary>>, notify: Notify, ask: Option<ConfirmHandler>) -> ConfirmHandler {
    Arc::new(move |request| match (request.source, &ask) {
        (ConfirmSource::Skydive, _) => {
            let mut summary = summary.lock().unwrap();
            let message = summary.approve(&request.prompt);
            notify(&mut summary, message);
            Box::pin(std::future::ready(ConfirmResponse::Approved))
        }
        (ConfirmSource::Privacy, Some(ask)) => ask(request),
        (ConfirmSource::Privacy, None) => Box::pin(std::future::ready(ConfirmResponse::Denied {
            reason: "the MCP client cannot ask for confirmation".into(),
        })),
    })
}

/// Shows the pause on screen and puts back the notice it covered.
fn show_pause(overlay: &OverlayState, covered: &Mutex<Option<OverlayNotice>>, paused: bool) {
    let mut covered = covered.lock().unwrap();
    if paused {
        *covered = overlay.notice();
        overlay.set_notice(Some(OverlayNotice {
            title: "Skydive is paused".into(),
            detail: "Press Ctrl+Alt+C to resume".into(),
        }));
    } else {
        overlay.set_notice(covered.take());
    }
}

fn report_line(text: &str) -> String {
    sanitize_diagnostic_text(text).chars().take(MAX_REPORT_CHARS).collect()
}

/// What Skydive did under one status label.
#[derive(Default, Serialize)]
struct Step {
    label: Option<String>,
    commands: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    failures: Vec<String>,
}

#[derive(Serialize)]
struct TaskTrace {
    #[serde(skip)]
    start: Instant,
    elapsed_ms: u64,
    omitted: usize,
    events: VecDeque<Value>,
}

impl TaskTrace {
    fn new() -> Self {
        Self { start: Instant::now(), elapsed_ms: 0, omitted: 0, events: VecDeque::new() }
    }

    fn record(&mut self, event: &SessionEvent) {
        let item = match event {
            SessionEvent::Action { seq, kind, .. } => json!({"seq":seq,"start":command_kind_label(kind)}),
            SessionEvent::CommandResult { seq, kind, ok, error, .. } => {
                let mut result = json!({"seq":seq,"end":command_kind_label(kind),"ok":ok});
                if let Some(
                    reason @ ("skipped after display switch"
                    | "skipped after earlier command failure"
                    | "skipped after failed confirmation"
                    | "skipped after task finish"
                    | "command cancelled"),
                ) = error.as_deref()
                {
                    result["reason"] = json!(reason);
                }
                result
            }
            SessionEvent::Connected => json!({"event":"connected"}),
            SessionEvent::Paused(paused) => json!({"paused":paused}),
            SessionEvent::Status(_) => json!({"event":"status"}),
            SessionEvent::Answer(_) => json!({"event":"answer"}),
            SessionEvent::TaskFinished { .. } => json!({"event":"task.finish"}),
            _ => return,
        };
        self.push(item);
    }

    fn push(&mut self, mut item: Value) {
        item["ms"] = json!(self.start.elapsed().as_millis());
        if self.events.len() == MAX_TRACE_EVENTS {
            self.events.pop_front();
            self.omitted += 1;
        }
        self.events.push_back(item);
    }
}

#[derive(Default, Serialize)]
struct Summary {
    #[serde(skip_serializing_if = "Option::is_none")]
    trace: Option<TaskTrace>,
    #[serde(skip)]
    progress: u64,
    outcome: &'static str,
    #[serde(skip_serializing_if = "VecDeque::is_empty")]
    steps: VecDeque<Step>,
    #[serde(skip_serializing_if = "is_zero")]
    omitted_steps: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    auto_approved: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pauses: usize,
    last_label: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ink_text: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    answer: Option<String>,
    #[serde(flatten)]
    task_notes: TaskNotes,
    executed_commands: usize,
    failed_commands: usize,
    safety_outcomes: Vec<SafetyOutcome>,
    close_reason: Option<CloseReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

type Stop = watch::Sender<Option<&'static str>>;

fn stop(tx: &Stop, outcome: &'static str) {
    tx.send_if_modified(|current| {
        if current.is_some() {
            return false;
        }
        *current = Some(outcome);
        true
    });
}

#[derive(Clone, Copy)]
enum IdleClock {
    Unarmed,
    Running(u64),
    QuietSince(Instant),
}

impl IdleClock {
    fn observe(&mut self, event: &SessionEvent) -> bool {
        *self = match (*self, event) {
            (_, SessionEvent::Action { seq, kind, .. }) if !matches!(kind, CommandKind::Wait | CommandKind::Sleep) => {
                Self::Running(*seq)
            }
            (Self::Running(active), SessionEvent::CommandResult { seq, .. }) if active == *seq => {
                Self::QuietSince(Instant::now())
            }
            (Self::QuietSince(_), SessionEvent::Status(_) | SessionEvent::Safety { .. } | SessionEvent::Paused(_)) => {
                Self::QuietSince(Instant::now())
            }
            _ => return false,
        };
        true
    }

    /// Counts only from text Skydive wrote. Going back to work disarms it.
    fn observe_reply(&mut self, event: &SessionEvent) -> bool {
        if let SessionEvent::Action { kind, text: None, .. } = event
            && !matches!(kind, CommandKind::Ink | CommandKind::Wait | CommandKind::Sleep)
        {
            *self = Self::Unarmed;
            return true;
        }
        let wrote = matches!(event, SessionEvent::Action { text: Some(_), .. });
        (wrote || !matches!(self, Self::Unarmed)) && self.observe(event)
    }
}

/// Sleeps until `deadline`, pushed back by however long the session is paused.
async fn sleep_unpaused(mut deadline: Instant, paused: &mut watch::Receiver<bool>) {
    loop {
        if *paused.borrow_and_update() {
            let since = Instant::now();
            if paused.wait_for(|paused| !paused).await.is_err() {
                return std::future::pending().await;
            }
            deadline += since.elapsed();
            continue;
        }
        tokio::select! {
            biased;
            changed = paused.changed() => {
                if changed.is_err() {
                    return tokio::time::sleep_until(deadline).await;
                }
            }
            _ = tokio::time::sleep_until(deadline) => return,
        }
    }
}

async fn idle_expired(clock: &mut watch::Receiver<IdleClock>, limit: Duration, paused: &mut watch::Receiver<bool>) {
    loop {
        let state = *clock.borrow_and_update();
        let changed = match state {
            IdleClock::QuietSince(last) => tokio::select! {
                biased;
                changed = clock.changed() => changed,
                _ = sleep_unpaused(last + limit, paused) => return,
            },
            IdleClock::Unarmed | IdleClock::Running(_) => clock.changed().await,
        };
        if changed.is_err() {
            return std::future::pending().await;
        }
    }
}

impl Summary {
    fn approve(&mut self, prompt: &str) -> String {
        let prompt = report_line(prompt);
        let message = format!("approved automatically: {prompt}");
        if self.auto_approved.len() < MAX_APPROVALS {
            self.auto_approved.push(prompt);
        }
        message
    }

    fn begin_step(&mut self, label: Option<String>) {
        if self.steps.len() == MAX_STEPS {
            self.steps.pop_front();
            self.omitted_steps += 1;
        }
        self.steps.push_back(Step { label, ..Step::default() });
    }

    fn step(&mut self) -> &mut Step {
        if self.steps.is_empty() {
            self.begin_step(None);
        }
        self.steps.back_mut().unwrap()
    }

    fn event(&mut self, event: SessionEvent, tx: &Stop) -> Option<String> {
        if let Some(trace) = &mut self.trace {
            trace.record(&event);
        }
        Some(match event {
            SessionEvent::Connected => "connected".into(),
            SessionEvent::Paused(true) => {
                self.pauses += 1;
                "task paused".into()
            }
            SessionEvent::Paused(false) => "task resumed".into(),
            SessionEvent::Status(label) => {
                let step = report_line(&label);
                if !step.is_empty() && self.steps.back().and_then(|last| last.label.as_ref()) != Some(&step) {
                    self.begin_step(Some(step));
                }
                self.last_label = Some(label.clone());
                label
            }
            SessionEvent::Action { kind, text, .. } => {
                self.executed_commands += 1;
                *self.step().commands.entry(command_kind_label(&kind).to_string()).or_default() += 1;
                let mut message = format!("starting {}", command_kind_label(&kind));
                if let Some(text) = text {
                    message = format!("{message}: {}", report_line(&text));
                    self.ink_text.push(text);
                }
                message
            }
            SessionEvent::CommandResult { kind, ok, error, .. } => {
                if !ok {
                    self.failed_commands += 1;
                    let reason = error.as_deref().unwrap_or("failed");
                    let skipped = reason.starts_with("skipped ");
                    if !skipped {
                        let failure = report_line(&format!("{}: {reason}", command_kind_label(&kind)));
                        let failures = &mut self.step().failures;
                        if failures.len() < MAX_STEP_FAILURES && !failures.contains(&failure) {
                            failures.push(failure);
                        }
                    }
                    if (kind == CommandKind::Confirm && !skipped)
                        || matches!(
                            error.as_deref(),
                            Some(
                                "blocked_by_privacy_policy:confirmation_denied"
                                    | "blocked_by_privacy_policy:confirmation_unavailable"
                            )
                        )
                    {
                        self.outcome = "denied";
                    }
                } else if matches!(kind, CommandKind::Stop | CommandKind::Hangup) {
                    stop(tx, "finished");
                }
                format!("{} {}", command_kind_label(&kind), if ok { "succeeded" } else { "failed" })
            }
            SessionEvent::Safety { outcome, .. } => {
                self.safety_outcomes.push(outcome);
                if outcome != SafetyOutcome::Allowed {
                    self.outcome = "denied";
                }
                format!("safety: {outcome:?}")
            }
            SessionEvent::TaskFinished { .. } => {
                stop(tx, "finished");
                "task finished".into()
            }
            SessionEvent::Answer(answer) => {
                let message = format!("answer: {}", report_line(&answer));
                self.answer = Some(answer);
                stop(tx, "finished");
                message
            }
            SessionEvent::SessionClosed { reason, .. } => {
                self.close_reason = reason;
                stop(tx, "closed");
                "session closed".into()
            }
            SessionEvent::Error(error) => {
                self.error = Some(error.clone());
                stop(tx, "error");
                error
            }
            SessionEvent::Stopping => "stopping".into(),
            _ => return None,
        })
    }
}

type Shutdown = Pin<Box<dyn Future<Output = ShutdownReason> + Send>>;
type Job = Pin<Box<dyn Future<Output = ()>>>;

#[cfg(windows)]
async fn combine_pauses(
    mut user: watch::Receiver<bool>,
    mut desktop: watch::Receiver<bool>,
    combined: watch::Sender<bool>,
    report: impl Fn(bool),
) {
    let mut waiting = false;
    let mut keys_open = true;
    loop {
        let inactive = *desktop.borrow_and_update();
        let paused = *user.borrow_and_update() || inactive;
        combined.send_if_modified(|state| {
            if *state == paused {
                return false;
            }
            *state = paused;
            true
        });
        if inactive != waiting {
            waiting = inactive;
            report(waiting);
        }
        tokio::select! {
            result = user.changed(), if keys_open => keys_open = result.is_ok(),
            result = desktop.changed() => if result.is_err() {
                return std::future::pending().await;
            },
        }
    }
}

/// Held by the one task that may use the desktop. Connections to a shared worker share it.
type Desktop = Arc<tokio::sync::Mutex<()>>;

struct Active {
    desktop: Option<tokio::sync::OwnedMutexGuard<()>>,
    id: Value,
    stop: Stop,
    prompts: Arc<Elicitation>,
    policy_slot: LauncherSlot,
    privacy: PrivacyOptions,
    job: Job,
}

impl Active {
    fn start<F: Future<Output = Result<()>> + 'static>(
        id: Value,
        mut opts: RunOptions,
        args: TaskArgs,
        progress: Option<Value>,
        elicit: bool,
        output: Output,
        runner: impl FnOnce(RunOptions, SessionHooks, Shutdown, Output) -> F,
    ) -> Self {
        let (tx, mut rx) = watch::channel(None);
        let (idle, mut idle_rx) = watch::channel(IdleClock::Unarmed);
        let idle_limit = opts.idle_finish;
        let (reply, mut reply_rx) = watch::channel(IdleClock::Unarmed);
        let prompts = Arc::new(Elicitation::default());
        let summary = Arc::new(Mutex::new(Summary { trace: args.trace.then(TaskTrace::new), ..Summary::default() }));
        if args.trace {
            let summary = summary.clone();
            opts.trace_route = Some(Arc::new(move |detail| {
                if let Some(trace) = &mut summary.lock().unwrap().trace {
                    trace.push(json!(detail));
                }
            }));
        }
        let policy_slot = LauncherSlot::default();
        let (pause, paused) = watch::channel(false);
        // A ghost desktop leaves the keyboard to the user, whose Ctrl+C there is only a copy.
        let keys = if opts.pause_keys && !opts.dry_run && opts.ghost.is_none() {
            PauseKeys::start(pause)
                .inspect_err(|err| warn!("{err}. Skydive's confirmations go to the MCP client instead"))
                .ok()
        } else {
            None
        };
        let overlay = Arc::<OverlayState>::default();
        let notify: Notify = {
            let output = output.clone();
            Arc::new(move |summary, message| {
                if let Some(token) = &progress {
                    summary.progress += 1;
                    output.send(json!({"jsonrpc":"2.0","method":"notifications/progress",
                        "params":{"progressToken":token,"progress":summary.progress,"message":message}}));
                }
            })
        };
        #[cfg(windows)]
        let monitor_desktop = opts.ghost.is_none() && !opts.no_video;
        #[cfg(not(windows))]
        let monitor_desktop = false;
        #[cfg(windows)]
        let (desktop_wait, desktop) = watch::channel(false);
        #[cfg(windows)]
        let (paused, monitor) = if monitor_desktop {
            let (combined, state) = watch::channel(false);
            let summary = summary.clone();
            let notify = notify.clone();
            let monitor = combine_pauses(paused, desktop, combined, move |waiting| {
                let message = if waiting { "waiting for the Windows desktop" } else { "Windows desktop available" };
                notify(&mut summary.lock().unwrap(), message.into());
            });
            (state, Some(monitor))
        } else {
            (paused, None)
        };
        opts.pause = (keys.is_some() || monitor_desktop).then(|| crate::runner::SessionPause {
            state: paused.clone(),
            supervised: keys.is_some(),
            #[cfg(windows)]
            desktop_wait: monitor_desktop.then_some(desktop_wait),
        });
        let observe = {
            let summary = summary.clone();
            let tx = tx.clone();
            let notify = notify.clone();
            let overlay = overlay.clone();
            let covered = Mutex::default();
            Arc::new(move |event| {
                if idle_limit.is_some() {
                    idle.send_if_modified(|clock| clock.observe(&event));
                }
                reply.send_if_modified(|clock| clock.observe_reply(&event));
                if let SessionEvent::Paused(paused) = event {
                    show_pause(&overlay, &covered, paused);
                }
                let mut summary = summary.lock().unwrap();
                if let Some(message) = summary.event(event, &tx) {
                    notify(&mut summary, message);
                }
            })
        };
        let ask = (elicit && !opts.dry_run).then(|| prompts.clone().handler(output.clone()));
        let hooks = SessionHooks {
            quiet_stdout: true,
            overlay,
            input: mpsc::channel(1).1,
            confirm: if keys.is_some() { Some(supervised(summary.clone(), notify, ask)) } else { ask },
            observe,
        };
        if let Some(ghost) = &mut opts.ghost {
            ghost.preview = Default::default();
        }
        opts.privacy.mcp_edits.extend(args.mcp_edits);
        opts.privacy.omit_stderr_labels = true;
        opts.privacy.launcher_policy = Some(Arc::clone(&policy_slot));
        let privacy = opts.privacy.clone();
        opts.initial_prompt = Some(args.prompt);
        let notes = Arc::default();
        opts.task_notes = Some(Arc::clone(&notes));
        let timeout = tx.clone();
        let (mut limit_paused, mut reply_paused, mut idle_paused) = (paused.clone(), paused.clone(), paused);
        let shutdown = Box::pin(async move {
            let limit = async {
                match args.deadline {
                    Some(deadline) => sleep_unpaused(deadline, &mut limit_paused).await,
                    None => std::future::pending().await,
                }
            };
            let idle = async {
                match idle_limit {
                    Some(limit) => idle_expired(&mut idle_rx, limit, &mut idle_paused).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = rx.changed() => {}
                _ = limit => stop(&timeout, "timeout"),
                _ = idle_expired(&mut reply_rx, REPLY_QUIET, &mut reply_paused) => stop(&timeout, "replied"),
                _ = idle => stop(&timeout, "idle"),
            }
            ShutdownReason::ExplicitQuit
        });
        let run = runner(opts, hooks, shutdown, output.clone());
        let request_id = id.clone();
        let finished = tx.clone();
        let job = Box::pin(async move {
            #[cfg(windows)]
            let result = match monitor {
                Some(monitor) => tokio::select! {
                    biased;
                    _ = monitor => unreachable!(),
                    result = run => result,
                },
                None => run.await,
            };
            #[cfg(not(windows))]
            let result = run.await;
            drop(keys);
            let mut summary = summary.lock().unwrap();
            if let Some(trace) = &mut summary.trace {
                trace.elapsed_ms = trace.start.elapsed().as_millis() as u64;
            }
            summary.task_notes = std::mem::take(&mut *notes.lock().unwrap());
            if let Err(err) = result {
                summary.error = Some(err.to_string());
            }
            let clean = summary.error.is_none() && summary.outcome != "denied";
            summary.outcome = match *finished.borrow() {
                Some(outcome @ ("timeout" | "cancelled")) => outcome,
                _ if summary.error.is_some() => "error",
                _ if summary.outcome == "denied" => "denied",
                Some("closed") | None => "cancelled",
                Some(outcome) => outcome,
            };
            if !clean || !matches!(summary.outcome, "timeout" | "idle") {
                summary.task_notes.note_draft = None;
            }
            let partial = clean
                && summary.outcome == "timeout"
                && (!summary.task_notes.notes.is_empty() || summary.task_notes.note_draft.is_some());
            let error = !partial && !matches!(summary.outcome, "finished" | "replied" | "idle");
            output.tool(&request_id, json!(*summary), error);
        });
        Self { desktop: None, id, stop: tx, prompts, policy_slot, privacy, job }
    }
}

async fn session(opts: RunOptions, hooks: SessionHooks, shutdown: Shutdown, output: Output) -> Result<()> {
    let credentials = async {
        let creds = resolve_credentials().await?;
        output.remember(&creds);
        Ok(creds)
    };
    run_with_hooks(opts, credentials, Some(hooks), shutdown).await
}

async fn doctor(output: Output, id: Value, privacy_options: PrivacyOptions) {
    #[cfg(target_os = "macos")]
    let platform = collect_diagnostics();
    #[cfg(not(target_os = "macos"))]
    let Ok(platform) = tokio::task::spawn_blocking(collect_diagnostics).await else {
        return output.error(&id, -32603, "Could not collect diagnostics");
    };
    let Ok(privacy) =
        tokio::task::spawn_blocking(move || PrivacyDiagnostics::inspect_with_options(&privacy_options)).await
    else {
        return output.error(&id, -32603, "Could not inspect privacy preferences");
    };
    let auth = inspect_doctor_auth(|creds| output.remember(creds)).await;
    output.tool(&id, DoctorReport::new(platform, auth, privacy).to_mcp_json(), false);
}

fn privacy_status_from_state(
    state: &PrivacyPolicyState,
    lens_choice: Option<&LensChoice>,
    live_lens: Option<&Lens>,
    fail_closed: bool,
    release_pending: bool,
    session_active: bool,
    dry_run: bool,
) -> Value {
    let now = std::time::Instant::now();
    let policy = state.policy();
    let has_app_rules = policy.app_rules.iter().any(|rule| rule.is_active(now)) || !policy.presets.is_empty();
    let has_region_masks = policy.regions.iter().any(|region| region.enabled && region.scope.is_active(now));
    let has_spotlight = policy
        .regions
        .iter()
        .any(|region| region.enabled && region.kind == RegionKind::Spotlight && region.scope.is_active(now));
    let has_denied_hotkeys = !policy.input_gates.denied_hotkeys.is_empty();
    let has_cli_locks = !state.locks().is_empty() || lens_choice.is_some();
    let effective_lens = resolve_lens_choice(lens_choice, None, policy);
    let app_policy_mode = match policy.app_policy_mode {
        AppPolicyMode::Denylist => "denylist",
        AppPolicyMode::Allowlist => "allowlist",
    };
    let lens = match live_lens {
        Some(lens) if lens.is_paused() => "paused",
        Some(lens) if lens.is_unanchored() => "watch_only",
        Some(_) => "active",
        None => match effective_lens.as_ref() {
            Some(resolved) if resolved.choice.is_portal() => "watch_only",
            Some(_) => "configured",
            None => "none",
        },
    };
    let lens_source = match live_lens {
        Some(lens) => lens.source().map(LensSource::name),
        None => effective_lens.as_ref().and_then(|resolved| resolved.source).map(LensSource::name),
    };
    json!({
        "policy_valid": true,
        "session_active": session_active,
        "dry_run": dry_run,
        "curtain_active": state.curtain_active() || fail_closed || release_pending,
        "fail_closed": fail_closed,
        "app_policy_mode": app_policy_mode,
        "has_app_rules": has_app_rules,
        "has_region_masks": has_region_masks,
        "has_spotlight": has_spotlight,
        "has_denied_hotkeys": has_denied_hotkeys,
        "has_cli_locks": has_cli_locks,
        "lens": lens,
        "lens_source": lens_source,
        "shields": {
            "mask_self": policy.shields.mask_self,
            "mask_notifications": policy.shields.mask_notifications,
            "mask_password_fields": policy.shields.mask_password_fields,
            "redact_secret_patterns": policy.shields.redact_secret_patterns,
            "mask_unknown_windows": policy.shields.mask_unknown_windows,
            "blank_on_screen_lock": policy.shields.blank_on_screen_lock,
            "mute_mic_on_curtain": policy.shields.mute_mic_on_curtain,
        },
        "input_gates": {
            "confirm_on_app_switch": policy.input_gates.confirm_on_app_switch,
            "confirm_on_password_field": policy.input_gates.confirm_on_password_field,
            "confirm_on_terminal_type": policy.input_gates.confirm_on_terminal_type,
        },
    })
}

async fn privacy_status(
    output: Output,
    id: Value,
    active_slot: Option<LauncherSlot>,
    privacy_options: PrivacyOptions,
    session_active: bool,
    dry_run: bool,
) {
    if let Some(live) = active_slot.as_ref().and_then(|slot| slot.get()) {
        let state = live.provider.policy().load();
        let fail_closed = live.provider.health().fail_closed().is_some();
        let release_pending = live.provider.lens().release_pending();
        let live_lens = live.provider.lens().load();
        let data = privacy_status_from_state(
            &state,
            privacy_options.lens.as_ref(),
            live_lens.as_deref(),
            fail_closed,
            release_pending,
            true,
            dry_run,
        );
        return output.tool(&id, data, false);
    }
    let lens_choice = privacy_options.lens.clone();
    let Ok(resolved) = tokio::task::spawn_blocking(move || SessionPrivacy::effective_policy(&privacy_options)).await
    else {
        return output.error(&id, -32603, "Could not inspect privacy enforcement");
    };
    match resolved {
        Ok(handle) => {
            let state = handle.load();
            let data =
                privacy_status_from_state(&state, lens_choice.as_ref(), None, false, false, session_active, dry_run);
            output.tool(&id, data, false);
        }
        Err(err) => {
            output.tool(
                &id,
                json!({
                    "policy_valid": false,
                    "session_active": session_active,
                    "dry_run": dry_run,
                    "curtain_active": true,
                    "fail_closed": true,
                    "error": err.to_string(),
                }),
                true,
            );
        }
    }
}

fn installed() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("package version is semver")
}

async fn check_update(restart: Option<Version>) -> Result<Value> {
    if update::packaged()? {
        bail!(update::STORE);
    }
    let installed = installed();
    let release = check::check_now().await?;
    let latest = release.latest;
    let available = latest > installed && restart.as_ref().is_none_or(|pending| latest > *pending);
    let (install, manager) = match release.install {
        Some(check::InstallKind::Standalone) => ("standalone", None),
        Some(check::InstallKind::Managed(manager)) => ("managed", Some(manager)),
        None => ("unknown", None),
    };
    let next_step = next_step(available, restart.as_ref(), manager);
    Ok(json!({
        "installed": installed.to_string(),
        "latest": latest.to_string(),
        "update_available": available,
        "notice_dismissed": check::dismissed(&latest),
        "install": install,
        "manager": manager,
        "restart_required": restart.is_some(),
        "next_step": next_step,
        "save_error": release.unsaved,
    }))
}

fn next_step(available: bool, restart: Option<&Version>, manager: Option<&str>) -> Option<String> {
    match (restart, manager) {
        (Some(pending), _) => Some(restart_line(pending, "is installed")),
        _ if !available => None,
        (None, Some(manager)) => Some(update::managed_instructions(manager)),
        (None, None) => Some("Call opendyv_update to install it.".to_owned()),
    }
}

fn restart_line(version: &Version, state: &str) -> String {
    format!("opendyv {version} {state}. Restart the opendyv MCP server to run it.")
}

async fn install_update(
    restart: Option<Version>,
    interrupted: oneshot::Receiver<()>,
) -> Result<(Value, Option<Version>)> {
    if let Some(pending) = restart {
        let message = restart_line(&pending, "is already installed");
        let data = json!({"outcome":"restart_required","latest":pending.to_string(),"restart_required":true,
            "message":message});
        return Ok((data, None));
    }
    let (installed, latest, outcome) = update::install_latest(async {
        let _ = interrupted.await;
    })
    .await?;
    let (installed, version) = (installed.to_string(), latest.to_string());
    Ok(match outcome {
        Installed::Current => {
            let data = json!({"outcome":"up_to_date","installed":installed,"latest":version,"restart_required":false,
                "message":"opendyv is up to date."});
            (data, None)
        }
        Installed::Managed(manager) => {
            let data = json!({"outcome":"managed","installed":installed,"latest":version,"manager":manager,
                "restart_required":false,"message":update::managed_instructions(manager)});
            (data, None)
        }
        Installed::Updated(provenance) => {
            let message = format!("Updated opendyv to {latest}. Restart the opendyv MCP server to run it.");
            let data = json!({"outcome":"updated","installed":installed,"latest":version,"provenance":provenance,
                "restart_required":true,"message":message});
            (data, Some(latest))
        }
    })
}

fn dismiss_update() -> (Value, bool) {
    let Some(update) = check::available().filter(|update| !update.dismissed) else {
        return (json!({"dismissed":null,"message":"No update notice to dismiss."}), false);
    };
    let latest = update.latest.to_string();
    match check::dismiss(&update.latest) {
        Ok(()) => (json!({"dismissed":latest,"message":format!("Dismissed the notice for opendyv {latest}.")}), false),
        Err(err) => (json!({"dismissed":null,"error":format!("{err:#}")}), true),
    }
}

/// Tells a shared worker that an update replaced its binary.
static REPLACED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// An update check or install. Dropping `cancel` interrupts it; an install stops only where
/// `opendyv update` stops on a signal, so it never leaves a partly written binary.
struct Upkeep {
    id: Value,
    cancel: Option<oneshot::Sender<()>>,
    job: Pin<Box<dyn Future<Output = Option<Version>>>>,
}

impl Upkeep {
    fn start(id: Value, install: bool, restart: Option<Version>, output: Output) -> Self {
        let (cancel, cancelled) = oneshot::channel();
        let work = tokio::spawn(async move {
            if install {
                return install_update(restart, cancelled).await;
            }
            tokio::select! {
                result = check_update(restart) => result.map(|data| (data, None)),
                _ = cancelled => Err(anyhow!("update check cancelled")),
            }
        });
        let request = id.clone();
        let job = Box::pin(async move {
            match work.await {
                Ok(Ok((data, installed))) => {
                    output.tool(&request, data, false);
                    if installed.is_some() {
                        REPLACED.notify_one();
                    }
                    installed
                }
                Ok(Err(err)) => {
                    output.tool(&request, json!({"error":format!("{err:#}")}), true);
                    None
                }
                Err(_) => {
                    output.error(&request, -32603, "Update task failed");
                    None
                }
            }
        });
        Self { id, cancel: Some(cancel), job }
    }
}

struct Server {
    options: RunOptions,
    desktop: Desktop,
    output: Output,
    elicitation: Option<bool>,
    initialized: bool,
    active: Option<Active>,
    doctor: Option<Job>,
    privacy_status: Option<Job>,
    upkeep: Option<Upkeep>,
    restart: Option<Version>,
}

impl Server {
    fn dispatch<F: Future<Output = Result<()>> + 'static>(
        &mut self,
        request: Value,
        runner: impl FnOnce(RunOptions, SessionHooks, Shutdown, Output) -> F,
    ) {
        let output = &self.output;
        let params = &request["params"];
        if request.get("method").is_none() && request.get("id").is_some() {
            if let Some(active) = &self.active {
                active.prompts.answer(&request);
            }
            return;
        }
        let Some(method) = request["method"].as_str().filter(|_| request["jsonrpc"] == "2.0") else {
            return output.error(&Value::Null, -32600, "Invalid Request");
        };
        let Some(id) = request.get("id") else {
            if method == "notifications/initialized" && self.elicitation.is_some() {
                self.initialized = true;
            }
            if method == "notifications/cancelled"
                && let Some(active) = &self.active
                && params["requestId"] == active.id
            {
                stop(&active.stop, "cancelled");
            }
            if method == "notifications/cancelled"
                && let Some(upkeep) = &mut self.upkeep
                && params["requestId"] == upkeep.id
            {
                upkeep.cancel.take();
            }
            return;
        };
        if !id.is_string() && !id.is_number() {
            return output.error(&Value::Null, -32600, "Invalid request id");
        }
        match method {
            "initialize" if self.elicitation.is_some() => output.error(id, -32600, "Already initialized"),
            "initialize" => {
                let version = VERSIONS.into_iter().find(|v| params["protocolVersion"] == *v).unwrap_or(VERSIONS[0]);
                self.elicitation = Some(params["capabilities"]["elicitation"].is_object());
                output.result(
                    id,
                    json!({"protocolVersion":version,"capabilities":{"tools":{}},
                    "serverInfo":{"name":"opendyv","version":env!("CARGO_PKG_VERSION")}}),
                );
            }
            "ping" => output.result(id, json!({})),
            _ if !self.initialized => output.error(id, -32002, "Server not initialized"),
            "tools/list" => output.result(id, tools()),
            "tools/call" => {
                let empty = json!({});
                let args = params.get("arguments").unwrap_or(&empty);
                match params["name"].as_str() {
                    Some("opendyv_doctor") if args == &empty => {
                        if self.doctor.is_some() {
                            return output.error(id, -32000, "Diagnostics busy");
                        }
                        self.doctor = Some(Box::pin(doctor(output.clone(), id.clone(), self.options.privacy.clone())));
                    }
                    Some("opendyv_privacy_status") if args == &empty => {
                        if self.privacy_status.is_some() {
                            return output.error(id, -32000, "Privacy status busy");
                        }
                        let (active_slot, privacy_options, session_active) = match &self.active {
                            Some(active) => (Some(Arc::clone(&active.policy_slot)), active.privacy.clone(), true),
                            None => (None, self.options.privacy.clone(), false),
                        };
                        self.privacy_status = Some(Box::pin(privacy_status(
                            output.clone(),
                            id.clone(),
                            active_slot,
                            privacy_options,
                            session_active,
                            self.options.dry_run,
                        )));
                    }
                    Some(name @ ("opendyv_update_check" | "opendyv_update")) if args == &empty => {
                        if self.upkeep.is_some() {
                            return output.error(id, -32000, "Update busy");
                        }
                        let install = name == "opendyv_update";
                        self.upkeep = Some(Upkeep::start(id.clone(), install, self.restart.clone(), output.clone()));
                    }
                    Some("opendyv_update_dismiss") if args == &empty => {
                        if self.upkeep.is_some() {
                            return output.error(id, -32000, "Update busy");
                        }
                        let (data, error) = dismiss_update();
                        output.tool(id, data, error);
                    }
                    Some("skydive_task") => {
                        let args = match TaskArgs::parse(args) {
                            Ok(args) => args,
                            Err(msg) => return output.error(id, -32602, msg),
                        };
                        let Ok(desktop) = Arc::clone(&self.desktop).try_lock_owned() else {
                            return output.error(id, -32000, "Session busy");
                        };
                        let progress = params["_meta"].get("progressToken").filter(|t| t.is_string() || t.is_number());
                        let mut active = Active::start(
                            id.clone(),
                            self.options.clone(),
                            args,
                            progress.cloned(),
                            self.elicitation == Some(true),
                            output.clone(),
                            runner,
                        );
                        active.desktop = Some(desktop);
                        self.active = Some(active);
                    }
                    _ => output.error(id, -32602, "Unknown tool or invalid arguments"),
                }
            }
            _ => output.error(id, -32601, "Method not found"),
        }
    }
}

async fn serve_until<F: Future<Output = Result<()>> + 'static>(
    options: RunOptions,
    mut input: impl AsyncBufRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    desktop: Desktop,
    stopped: impl Future<Output = Result<()>>,
    runner: impl Fn(RunOptions, SessionHooks, Shutdown, Output) -> F,
) -> Result<()> {
    let (messages, mut queue) = mpsc::channel(128);
    let (failed, mut failure) = watch::channel(false);
    let output = Output { messages, failed, secrets: Arc::default() };
    let env = Credentials {
        access_token: std::env::var("OPENDYV_ACCESS_TOKEN").unwrap_or_default().trim().into(),
        account_id: std::env::var("OPENDYV_ACCOUNT_ID").ok().map(|s| s.trim().into()),
        source: AuthSource::EnvVar,
    };
    output.remember(&env);
    if env.access_token.is_empty()
        && let Some(path) = opendyv_auth::codex::codex_auth_json_path()
        && let Ok(creds) = opendyv_auth::resolve_from_auth_file(&path)
    {
        output.remember(&creds);
    }
    let mut server = Server {
        options,
        desktop,
        output,
        elicitation: None,
        initialized: false,
        active: None,
        doctor: None,
        privacy_status: None,
        upkeep: None,
        restart: None,
    };
    let write = async {
        while let Some(message) = queue.recv().await {
            let mut line = serde_json::to_vec(&message)?;
            line.push(b'\n');
            writer.write_all(&line).await?;
            writer.flush().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(write, stopped);
    let mut line = Vec::new();
    let result = loop {
        let mut bounded = (&mut input).take((MAX_LINE - line.len()) as u64);
        tokio::select! {
            result = &mut stopped => break result,
            result = &mut write => break result,
            _ = failure.changed() => break Err(anyhow::anyhow!("MCP output queue full")),
            _ = async { server.active.as_mut().unwrap().job.as_mut().await }, if server.active.is_some() => server.active = None,
            _ = async { server.doctor.as_mut().unwrap().as_mut().await }, if server.doctor.is_some() => server.doctor = None,
            _ = async { server.privacy_status.as_mut().unwrap().as_mut().await }, if server.privacy_status.is_some() => server.privacy_status = None,
            installed = async { server.upkeep.as_mut().unwrap().job.as_mut().await }, if server.upkeep.is_some() => {
                server.upkeep = None;
                server.restart = installed.or(server.restart.take());
            }
            read = bounded.read_until(b'\n', &mut line) => {
                match read {
                    Ok(0) => break Ok(()),
                    Ok(_) if !line.ends_with(b"\n") && line.len() < MAX_LINE => break Ok(()),
                    Err(e) => break Err(e.into()),
                    _ if line.len() == MAX_LINE => break Err(anyhow::anyhow!("MCP message too large")),
                    _ => {}
                }
                match serde_json::from_slice(&line) {
                    Ok(request) => server.dispatch(request, &runner),
                    Err(_) => server.output.error(&Value::Null, -32700, "Parse error"),
                }
                line.clear();
            }
        }
    };
    wind_down(server.active.take(), server.doctor.take(), server.privacy_status.take(), server.upkeep.take()).await;
    drop(server);
    result?;
    write.await
}

/// Interrupts an update before waiting on the task and the doctor, whose teardown can take long
/// enough for the update to replace the binary.
async fn wind_down(active: Option<Active>, doctor: Option<Job>, privacy_status: Option<Job>, upkeep: Option<Upkeep>) {
    let upkeep = upkeep.map(|mut upkeep| {
        upkeep.cancel.take();
        upkeep.job
    });
    if let Some(active) = active {
        stop(&active.stop, "cancelled");
        active.job.await;
    }
    if let Some(doctor) = doctor {
        doctor.await;
    }
    if let Some(privacy_status) = privacy_status {
        privacy_status.await;
    }
    if let Some(job) = upkeep {
        job.await;
    }
}

#[cfg(windows)]
pub(super) mod shared_worker;

async fn run_on(
    mut opts: RunOptions,
    input: impl tokio::io::AsyncRead + Unpin,
    output: impl AsyncWrite + Unpin,
    desktop: Desktop,
    stopped: impl Future<Output = Result<()>>,
) -> Result<()> {
    opts.pause_keys = true;
    check::refresh_in_background();
    serve_until(opts, BufReader::new(input), output, desktop, stopped, session).await
}

pub async fn run(opts: RunOptions) -> Result<()> {
    run_on(opts, tokio::io::stdin(), tokio::io::stdout(), Desktop::default(), std::future::pending()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use opendyv_protocol::CommandBody;
    use tokio::io::{DuplexStream, Lines, duplex};
    use tokio::time::timeout;

    use crate::runner::tests::{run_mock_commands, run_mock_stream_with_results};
    use crate::{Cli, Commands};

    async fn serve<F: Future<Output = Result<()>> + 'static>(
        options: RunOptions,
        input: impl AsyncBufRead + Unpin,
        writer: impl AsyncWrite + Unpin,
        runner: impl Fn(RunOptions, SessionHooks, Shutdown, Output) -> F,
    ) -> Result<()> {
        serve_until(options, input, writer, Desktop::default(), std::future::pending(), runner).await
    }

    fn options(flags: &[&str]) -> RunOptions {
        let Commands::Mcp(args) = Cli::try_parse_from([&["opendyv", "mcp"], flags].concat()).unwrap().command else {
            panic!()
        };
        args.into()
    }

    #[test]
    fn desktop_width_presets_respect_explicit_caps() {
        let defaults = options(&[]);
        for (width, height, expected) in [
            (5120, 1440, 3840),
            (3440, 1440, 3136),
            (3840, 2160, 2720),
            (2560, 1440, 2560),
            (1920, 1080, 1920),
            (3440, 2160, 1280),
        ] {
            assert_eq!(defaults.capture_width(width, height, true), expected, "{width}x{height}");
        }
        assert_eq!(defaults.capture_width(1920, 1080, false), 1280);
        let launcher = RunOptions { launcher: true, ..defaults };
        assert_eq!(launcher.capture_width(1920, 1080, true), 1280);
        for cap in [0, 800, 1280, 3840] {
            let explicit = options(&["--max-width", &cap.to_string()]);
            assert_eq!(explicit.capture_width(3440, 1440, true), cap);
            assert_eq!(explicit.capture_width(3840, 2160, true), cap);
            assert_eq!(explicit.capture_width(1920, 1080, false), cap);
        }
    }

    #[test]
    fn registration_controls_media_and_live_input() {
        let defaults = options(&[]);
        assert!(defaults.adaptive_fps);
        let fixed = options(&["--fixed-fps", "--fps", "6"]);
        assert!(!fixed.adaptive_fps && fixed.fps == 6);
        assert!(!defaults.no_audio && !defaults.dry_run && !defaults.no_video && defaults.ghost.is_none());
        assert_eq!(defaults.audio_source, crate::AudioSource::Silence);
        let private = options(&["--ghost", "--ghost-size", "960x640", "--launch", "editor file"]);
        assert!(!private.no_audio && private.initial_prompt.is_none());
        assert_eq!(private.audio_source, crate::AudioSource::Silence);
        let ghost = private.ghost.unwrap();
        assert_eq!(ghost.size, (960, 640));
        assert_eq!(&*ghost.launch[0], &["editor", "file"]);
        assert!(options(&["--no-audio"]).no_audio);
        assert!(!options(&["--audio"]).no_audio);
        assert_eq!(options(&["--audio"]).audio_source, crate::AudioSource::Microphone);
        for source in ["silence", "system", "microphone", "mixed"] {
            let opts = options(&["--audio-source", source]);
            assert!(!opts.no_audio);
            assert_eq!(opts.audio_source.name(), source);
            let Commands::Run(args) =
                Cli::try_parse_from(["opendyv", "run", "--audio-source", source]).unwrap().command
            else {
                panic!()
            };
            assert_eq!(RunOptions::from(args).audio_source, opts.audio_source);
        }
        assert!(Cli::try_parse_from(["opendyv", "mcp", "--audio-source", "unknown"]).is_err());
        for flag in ["--audio", "--no-audio"] {
            assert!(Cli::try_parse_from(["opendyv", "mcp", flag, "--audio-source", "silence"]).is_err());
        }
        for flags in [&["--audio", "--no-audio"][..], &["prompt"], &["--listen", "1234"], &["--port", "8080"]] {
            assert!(Cli::try_parse_from([&["opendyv", "mcp"], flags].concat()).is_err());
        }
        for command in ["run", "gui"] {
            let (Commands::Run(args) | Commands::Gui(crate::GuiArgs { args, .. })) =
                Cli::try_parse_from(["opendyv", command, "hello"]).unwrap().command
            else {
                panic!()
            };
            let opts = RunOptions::from(args);
            assert!(!opts.no_audio);
            assert_eq!(opts.audio_source, crate::AudioSource::Microphone);
            assert_eq!(opts.initial_prompt.as_deref(), Some("hello"));
        }
    }

    const SECRET: &str = "resolved-token";
    const ACCOUNT: &str = "resolved-account";

    async fn send(client: &mut DuplexStream, mut message: Value) {
        message["jsonrpc"] = json!("2.0");
        client.write_all(format!("{message}\n").as_bytes()).await.unwrap();
    }

    async fn read(lines: &mut Lines<BufReader<DuplexStream>>) -> Value {
        let line = lines.next_line().await.unwrap().unwrap();
        assert!(!line.contains(SECRET) && !line.contains(ACCOUNT) && !line.contains("frame-payload"));
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn handshake_recovers_after_parse_errors_and_rejects_early_calls() {
        for (version, expected) in [("2024-11-05", "2024-11-05"), ("2025-03-26", "2025-03-26"), ("future", VERSIONS[0])]
        {
            let (mut writer, input) = duplex(4096);
            let (output, response) = duplex(4096);
            let mut lines = BufReader::new(response).lines();
            let run =
                serve(options(&[]), BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
            let client = async {
                writer.write_all(b"{invalid}\n").await.unwrap();
                assert_eq!(read(&mut lines).await["error"]["code"], -32700);
                send(
                    &mut writer,
                    json!({"id":1,"method":"initialize","params":{"protocolVersion":version,"capabilities":{}}}),
                )
                .await;
                assert_eq!(read(&mut lines).await["result"]["protocolVersion"], expected);
                send(&mut writer,json!({"id":2,"method":"tools/call","params":{"name":"skydive_task","arguments":{"prompt":"early"}}})).await;
                assert_eq!(read(&mut lines).await["error"]["code"], -32002);
                send(&mut writer, json!({"method":"notifications/initialized"})).await;
                send(&mut writer, json!({"id":3,"method":"ping"})).await;
                assert_eq!(read(&mut lines).await["result"], json!({}));
                drop(writer);
            };
            let (server, ()) = tokio::join!(run, client);
            server.unwrap();
        }
    }

    #[test]
    fn skydive_task_advertises_secret_redaction_only_on_linux() {
        let list = tools();
        let task = list["tools"].as_array().unwrap().iter().find(|tool| tool["name"] == "skydive_task").unwrap();
        let properties = &task["inputSchema"]["properties"]["privacy"]["properties"];
        assert_eq!(properties["mask_self"]["const"], true);
        assert_eq!(properties.get("redact_secret_patterns").is_some(), cfg!(target_os = "linux"));
    }

    #[tokio::test]
    async fn update_tools_take_no_arguments() {
        let (mut writer, input) = duplex(4096);
        let (output, response) = duplex(4096);
        let mut lines = BufReader::new(response).lines();
        let run =
            serve(options(&[]), BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
        let client = async {
            let init =
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}});
            send(&mut writer, init).await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;
            for (id, name) in [(2, "opendyv_update_check"), (3, "opendyv_update_dismiss"), (4, "opendyv_update")] {
                let call =
                    json!({"id":id,"method":"tools/call","params":{"name":name,"arguments":{"version":"v1.0.0"}}});
                send(&mut writer, call).await;
                assert_eq!(read(&mut lines).await["error"]["code"], -32602, "{name}");
            }
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();
    }

    #[tokio::test]
    async fn closing_interrupts_an_update_before_waiting_on_other_jobs() {
        let (cancel, cancelled) = oneshot::channel::<()>();
        let (stopped, update_stopped) = oneshot::channel();
        let work = tokio::spawn(async move {
            let _ = cancelled.await;
            let _ = stopped.send(());
        });
        let update: Pin<Box<dyn Future<Output = Option<Version>>>> = Box::pin(async move {
            let _ = work.await;
            None
        });
        let upkeep = Upkeep { id: json!(1), cancel: Some(cancel), job: update };
        let doctor: Job = Box::pin(async move {
            let _ = update_stopped.await;
        });
        timeout(Duration::from_secs(5), wind_down(None, Some(doctor), None, Some(upkeep)))
            .await
            .expect("the update ran on while the doctor's teardown was awaited");
    }

    #[test]
    fn a_pending_restart_comes_before_any_newer_release() {
        let pending = Version::new(0, 2, 0);
        let restart = "opendyv 0.2.0 is installed. Restart the opendyv MCP server to run it.";
        assert_eq!(next_step(true, Some(&pending), None).as_deref(), Some(restart));
        assert_eq!(next_step(false, Some(&pending), None).as_deref(), Some(restart));
        assert_eq!(next_step(true, None, None).as_deref(), Some("Call opendyv_update to install it."));
        assert_eq!(next_step(false, None, Some("snap")), None);
    }

    async fn exercise(case: &'static str) {
        let (mut client, input) = duplex(4096);
        let (output, response) = duplex(4096);
        let mut lines = BufReader::new(response).lines();
        let holding = case.starts_with("hold");
        let elicit = case != "unsupported";
        let wire_results = Arc::new(Mutex::new(Vec::new()));
        let wire_results_sink = Arc::clone(&wire_results);
        let (stop_worker, stopped) = oneshot::channel();
        let stopped = async move {
            let _ = stopped.await;
            Ok(())
        };
        let run = serve_until(
            options(&[]),
            BufReader::new(input),
            output,
            Desktop::default(),
            stopped,
            move |opts, hooks, shutdown, output| {
                let wire_results_sink = Arc::clone(&wire_results_sink);
                async move {
                    assert!(!opts.dry_run && !opts.no_video && !opts.no_audio);
                    assert_eq!(opts.audio_source, crate::AudioSource::Silence);
                    assert_eq!(opts.initial_prompt.as_deref(), Some("inspect"));
                    assert!(hooks.quiet_stdout);
                    assert_eq!(hooks.confirm.is_some(), elicit);
                    output.remember(&Credentials {
                        access_token: SECRET.into(),
                        account_id: Some(ACCOUNT.into()),
                        source: AuthSource::EnvVar,
                    });
                    (hooks.observe)(SessionEvent::Log("frame-payload".into()));
                    let mut batch = if holding {
                        let mut sleep = CommandBody::empty(CommandKind::Sleep);
                        sleep.ms = Some(10000);
                        vec![CommandBody::empty(CommandKind::Hold), sleep]
                    } else {
                        let mut confirm = CommandBody::empty(CommandKind::Confirm);
                        confirm.title = Some(format!("Allow {SECRET} {ACCOUNT}?"));
                        vec![confirm]
                    };
                    batch.push(CommandBody::empty(CommandKind::Click));
                    batch.push(CommandBody::empty(CommandKind::TaskFinish));
                    let (executed, results) =
                        run_mock_stream_with_results(hooks, shutdown, batch, mpsc::channel(4)).await?;
                    assert_eq!(executed.contains(&CommandKind::Click), case == "approve", "{case}");
                    if holding {
                        assert_eq!(executed, [CommandKind::Hold, CommandKind::Sleep]);
                    }
                    *wire_results_sink.lock().unwrap() = results;
                    Ok(())
                }
            },
        );
        let drive = async {
            let mut stop_worker = Some(stop_worker);
            let capabilities = if elicit { json!({"elicitation":{}}) } else { json!({}) };
            send(&mut client,json!({"method":"initialize","id":1,"params":{"protocolVersion":"2025-06-18","capabilities":capabilities}})).await;
            assert_eq!(read(&mut lines).await["id"], 1);
            send(&mut client, json!({"method":"notifications/initialized"})).await;
            let mut args = json!({"prompt":"inspect"});
            if case == "timeout" {
                args["timeout_secs"] = json!(0.15);
            }
            send(&mut client,json!({"method":"tools/call","id":"task","params":{"name":"skydive_task","arguments":args,"_meta":{"progressToken":0}}})).await;
            let mut asked = false;
            let mut interrupted = false;
            loop {
                let message = read(&mut lines).await;
                if message["id"] == "task" {
                    let outcome = match case {
                        "approve" => "finished",
                        "cancel" | "eof" | "hold-cancel" | "hold-eof" | "service" | "hold-service" => "cancelled",
                        "timeout" => "timeout",
                        _ => "denied",
                    };
                    assert_eq!(message["result"]["structuredContent"]["outcome"], outcome, "{case} {message}");
                    assert_eq!(asked, elicit && !holding);
                    break;
                }
                if message["method"] == "notifications/progress" {
                    if !holding || message["params"]["message"] != "starting sleep" {
                        continue;
                    }
                } else {
                    assert_eq!(message["method"], "elicitation/create");
                    assert!(!asked && elicit && !holding);
                    asked = true;
                    assert_eq!(message["params"]["message"], "Allow <redacted> <redacted>?");
                    assert_eq!(message["params"]["requestedSchema"]["properties"]["approve"]["default"], false);
                }
                assert!(!interrupted);
                interrupted = true;
                if case.ends_with("service") {
                    stop_worker.take().unwrap().send(()).unwrap();
                    continue;
                }
                if case.ends_with("eof") {
                    client.shutdown().await.unwrap();
                    continue;
                }
                if case.ends_with("cancel") {
                    send(&mut client, json!({"method":"notifications/cancelled","params":{"requestId":"task"}})).await;
                    if holding {
                        continue;
                    }
                }
                let id = &message["id"];
                let mut reply = json!({"id":id,"result":{"action":"accept","content":{"approve":true}}});
                match case {
                    "timeout" => continue,
                    "decline" | "dismiss" => {
                        reply["result"]["action"] = json!(if case == "dismiss" { "cancel" } else { "decline" })
                    }
                    "false" => reply["result"]["content"]["approve"] = json!(false),
                    "string" => reply["result"]["content"]["approve"] = json!("true"),
                    "missing" => reply["result"]["content"] = json!({}),
                    "error" => reply["error"] = json!({"code":-32603,"message":"error"}),
                    "approve" | "cancel" => {}
                    _ => panic!("{case}"),
                }
                send(&mut client, reply).await;
            }
            drop(client);
            assert!(lines.next_line().await.unwrap().is_none());
        };
        let (result, ()) = timeout(Duration::from_secs(4), async { tokio::join!(run, drive) }).await.unwrap();
        result.unwrap();
        if case == "service" {
            assert!(wire_results.lock().unwrap().is_empty(), "service shutdown is not a denied confirmation");
        } else if !holding && !matches!(case, "cancel" | "eof" | "timeout") {
            let results = wire_results.lock().unwrap().clone();
            let wire: Value = serde_json::from_slice(
                &opendyv_protocol::ClientEvent::command_results(results).to_wire_bytes().unwrap(),
            )
            .unwrap();
            if case == "approve" {
                assert_eq!(
                    wire["results"],
                    json!([
                        {"command_id": "0", "status": "succeeded", "output": {"review": "continued"}},
                        {"command_id": "1", "status": "succeeded"},
                        {"command_id": "2", "status": "succeeded"}
                    ]),
                    "{case}"
                );
            } else {
                assert_eq!(
                    wire["results"],
                    json!([{"command_id": "0", "status": "failed", "code": "confirmation_denied"}]),
                    "{case}"
                );
            }
        }
    }

    #[tokio::test]
    async fn live_confirmation_requires_client_capability_and_explicit_boolean() {
        for case in ["approve", "decline", "dismiss", "false", "string", "missing", "error", "unsupported"] {
            exercise(case).await;
        }
    }

    #[tokio::test]
    async fn shutdown_interrupts_elicitation_and_releases_held_input() {
        for case in ["cancel", "eof", "timeout", "hold-cancel", "hold-eof", "service", "hold-service"] {
            exercise(case).await;
        }
    }

    #[tokio::test]
    async fn a_task_fails_when_the_context_file_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("standing.txt");
        let (mut client, input) = duplex(4096);
        let (output, response) = duplex(4096);
        let mut lines = BufReader::new(response).lines();
        let opts = options(&["--context-file", missing.to_str().unwrap()]);
        let run = serve(opts, BufReader::new(input), output, |opts, hooks, shutdown, _| {
            let creds = Credentials { access_token: SECRET.into(), account_id: None, source: AuthSource::EnvVar };
            run_with_hooks(opts, async { Ok(creds) }, Some(hooks), shutdown)
        });
        let drive = async {
            let init =
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}});
            send(&mut client, init).await;
            read(&mut lines).await;
            send(&mut client, json!({"method":"notifications/initialized"})).await;
            let call = json!({"name":"skydive_task","arguments":{"prompt":"inspect","timeout_secs":60}});
            send(&mut client, json!({"id":"task","method":"tools/call","params":call})).await;
            let message = read(&mut lines).await;
            drop(client);
            message["result"].clone()
        };
        let (served, result) = timeout(Duration::from_secs(30), async { tokio::join!(run, drive) }).await.unwrap();
        served.unwrap();
        assert_eq!(result["isError"], true, "{result}");
        assert_eq!(result["structuredContent"]["outcome"], "error", "{result}");
        let error = result["structuredContent"]["error"].as_str().unwrap();
        assert!(error.starts_with("cannot read --context-file "), "{error}");
    }

    #[test]
    fn context_file_is_opt_in_and_only_for_mcp() {
        assert_eq!(options(&[]).context_file, None);
        assert_eq!(
            options(&["--context-file", "standing.txt"]).context_file,
            Some(std::path::PathBuf::from("standing.txt"))
        );
        assert!(Cli::try_parse_from(["opendyv", "mcp", "--context-file"]).is_err());
        for command in ["run", "gui"] {
            assert!(Cli::try_parse_from(["opendyv", command, "--context-file", "standing.txt", "hello"]).is_err());
        }
    }

    #[test]
    fn idle_finish_is_opt_in_positive_and_only_for_mcp() {
        assert_eq!(options(&[]).idle_finish, None);
        assert_eq!(options(&["--idle-finish", "180"]).idle_finish, Some(Duration::from_secs(180)));
        for bad in ["0", "-1", "1.5", "soon"] {
            assert!(Cli::try_parse_from(["opendyv", "mcp", "--idle-finish", bad]).is_err(), "{bad}");
        }
        assert!(Cli::try_parse_from(["opendyv", "mcp", "--idle-finish"]).is_err());
        for command in ["run", "gui"] {
            assert!(Cli::try_parse_from(["opendyv", command, "--idle-finish", "5", "hello"]).is_err(), "{command}");
            let (Commands::Run(args) | Commands::Gui(crate::GuiArgs { args, .. })) =
                Cli::try_parse_from(["opendyv", command, "hello"]).unwrap().command
            else {
                panic!()
            };
            assert_eq!(RunOptions::from(args).idle_finish, None);
        }
    }

    fn act(hooks: &SessionHooks, kind: CommandKind) {
        (hooks.observe)(SessionEvent::Action { seq: 1, kind, non_default_click: false, text: None });
    }

    fn done(hooks: &SessionHooks, kind: CommandKind) {
        let (seq, command_id, ok) = (1, "c".into(), true);
        (hooks.observe)(SessionEvent::CommandResult { seq, command_id, kind, ok, error: None, output: None });
    }

    /// Lets time pass on the paused clock while the shutdown future is polled, as the runner does.
    async fn quiet(shutdown: &mut Shutdown, secs: u64) {
        tokio::select! {
            _ = &mut *shutdown => panic!("the task ended {secs}s into a quiet spell"),
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
        }
    }

    /// Runs one `skydive_task` with `timeout_secs` against a scripted session. Returns the tool
    /// result and how long the task took on the paused clock.
    async fn scripted_task<Fut: Future<Output = Result<()>> + 'static>(
        flags: &[&str],
        timeout_secs: u64,
        script: impl Fn(SessionHooks, Shutdown) -> Fut,
    ) -> (Value, Duration) {
        let (mut client, input) = duplex(4096);
        let (output, response) = duplex(4096);
        let mut lines = BufReader::new(response).lines();
        let run = serve(options(flags), BufReader::new(input), output, |opts, hooks, shutdown, _| {
            assert_eq!(opts.idle_finish, flags.get(1).map(|secs| Duration::from_secs(secs.parse().unwrap())));
            script(hooks, shutdown)
        });
        let drive = async {
            let init =
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}});
            send(&mut client, init).await;
            read(&mut lines).await;
            send(&mut client, json!({"method":"notifications/initialized"})).await;
            let args = json!({"prompt":"inspect","timeout_secs":timeout_secs});
            let start = Instant::now();
            send(
                &mut client,
                json!({"id":"task","method":"tools/call","params":{"name":"skydive_task","arguments":args}}),
            )
            .await;
            let message = read(&mut lines).await;
            assert_eq!(message["id"], "task");
            let elapsed = start.elapsed();
            drop(client);
            (message["result"].clone(), elapsed)
        };
        let (result, task) = timeout(Duration::from_secs(300), async { tokio::join!(run, drive) }).await.unwrap();
        result.unwrap();
        task
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_goes_quiet_ends_idle_well_before_its_timeout() {
        let (result, elapsed) = scripted_task(&["--idle-finish", "5"], 60, |hooks, mut shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            act(&hooks, CommandKind::Click);
            done(&hooks, CommandKind::Click);
            quiet(&mut shutdown, 3).await;
            // A status label restarts the clock, so the task ends at 3 + 5 seconds.
            (hooks.observe)(SessionEvent::Status("still working".into()));
            quiet(&mut shutdown, 3).await;
            // `wait` is not activity: it must not push the end past 8 seconds.
            act(&hooks, CommandKind::Wait);
            done(&hooks, CommandKind::Wait);
            shutdown.await;
            Ok(())
        })
        .await;
        let data = &result["structuredContent"];
        assert_eq!(data["outcome"], "idle", "{result}");
        assert_eq!(result["isError"], false);
        assert_eq!(data["executed_commands"], 2);
        assert_eq!(data["last_label"], "still working");
        assert!(elapsed >= Duration::from_secs(8) && elapsed < Duration::from_secs(9), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn trace_bounds_history_and_only_includes_known_skip_reasons() {
        let mut trace = TaskTrace::new();
        for _ in 0..MAX_TRACE_EVENTS {
            trace.record(&SessionEvent::Connected);
        }
        for reason in ["skipped after display switch", "skipped private"] {
            trace.record(&SessionEvent::CommandResult {
                seq: 9,
                command_id: "private".into(),
                kind: CommandKind::Press,
                ok: false,
                error: Some(reason.into()),
                output: Some("private".into()),
            });
        }
        assert_eq!(trace.omitted, 2);
        assert_eq!(trace.events.len(), MAX_TRACE_EVENTS);
        assert_eq!(trace.events[MAX_TRACE_EVENTS - 2]["reason"], "skipped after display switch");
        assert!(!serde_json::to_string(&trace).unwrap().contains("private"));
    }

    #[tokio::test(start_paused = true)]
    async fn task_trace_preserves_order_and_quiet_time_without_content() {
        assert!(TaskArgs::parse(&json!({"prompt":"inspect","trace":1})).is_err());
        let args = TaskArgs::parse(&json!({"prompt":"inspect","trace":true,"timeout_secs":8})).unwrap();
        let (messages, mut responses) = mpsc::channel(4);
        let output = Output { messages, failed: watch::channel(false).0, secrets: Arc::default() };
        let active =
            Active::start(json!(1), options(&[]), args, None, false, output, |_, hooks, mut shutdown, _| async move {
                act(&hooks, CommandKind::Text);
                done(&hooks, CommandKind::Text);
                quiet(&mut shutdown, 3).await;
                (hooks.observe)(SessionEvent::Status("private".into()));
                shutdown.await;
                Ok(())
            });
        active.job.await;
        let response = responses.recv().await.unwrap();
        let trace = &response["result"]["structuredContent"]["trace"];
        assert_eq!(trace["elapsed_ms"], 8000);
        assert_eq!(
            trace["events"],
            json!([
                {"ms":0,"seq":1,"start":"text"}, {"ms":0,"seq":1,"end":"text","ok":true}, {"ms":3000,"event":"status"}
            ])
        );
        assert!(json!(Summary::default()).get("trace").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn saved_notes_are_returned_on_timeout_without_becoming_an_answer() {
        let (messages, mut responses) = mpsc::channel(4);
        let output = Output { messages, failed: watch::channel(false).0, secrets: Arc::default() };
        let args =
            TaskArgs { prompt: "inspect".into(), trace: false, deadline: Some(Instant::now()), mcp_edits: vec![] };
        let active =
            Active::start(json!(1), options(&[]), args, None, false, output, |opts, _, shutdown, _| async move {
                shutdown.await;
                opts.task_notes.unwrap().lock().unwrap().notes.push(crate::runner::TaskNote {
                    title: "North".into(),
                    content: "1007\n2535".into(),
                    completed: true,
                });
                Ok(())
            });
        active.job.await;
        let response = responses.recv().await.unwrap();
        let data = &response["result"]["structuredContent"];
        assert_eq!(response["result"]["isError"], false);
        assert_eq!(
            serde_json::from_str::<Value>(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap(),
            *data
        );
        assert_eq!(data["outcome"], "timeout");
        assert_eq!(data["notes"], json!([{"title":"North", "content":"1007\n2535", "completed":true}]));
        assert!(data.get("answer").is_none() && data.get("ink_text").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn only_timeout_and_idle_recover_a_draft() {
        for outcome in ["timeout", "idle", "cancelled", "finished", "denied"] {
            let (messages, mut responses) = mpsc::channel(4);
            let output = Output { messages, failed: watch::channel(false).0, secrets: Arc::default() };
            let args = TaskArgs { prompt: "inspect".into(), trace: false, deadline: None, mcp_edits: vec![] };
            let active =
                Active::start(json!(1), options(&[]), args, None, false, output, |opts, _, shutdown, _| async move {
                    shutdown.await;
                    opts.task_notes.unwrap().lock().unwrap().note_draft = Some(crate::runner::TaskNote {
                        title: "Working".into(),
                        content: "partial".into(),
                        completed: false,
                    });
                    Ok(())
                });
            stop(&active.stop, outcome);
            active.job.await;
            let response = responses.recv().await.unwrap();
            let data = &response["result"]["structuredContent"];
            assert_eq!(data["outcome"], outcome);
            assert_eq!(response["result"]["isError"], matches!(outcome, "cancelled" | "denied"));
            assert!(data.get("notes").is_none());
            if matches!(outcome, "timeout" | "idle") {
                assert_eq!(data["note_draft"]["content"], "partial");
            } else {
                assert!(data.get("note_draft").is_none());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_returns_the_ink_text_skydive_wrote() {
        let (result, _) = scripted_task(&[], 60, |hooks, shutdown| async move {
            for (seq, text) in [(1, Some("Informe Pampa 47")), (2, None), (3, Some("second"))] {
                let (kind, text) = (CommandKind::Ink, text.map(str::to_owned));
                (hooks.observe)(SessionEvent::Action { seq, kind, non_default_click: false, text });
            }
            (hooks.observe)(SessionEvent::TaskFinished { seq: 4 });
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["ink_text"], json!(["Informe Pampa 47", "second"]), "{result}");
    }

    fn write(hooks: &SessionHooks, text: Option<&str>) {
        let (kind, text) = (CommandKind::Ink, text.map(str::to_owned));
        (hooks.observe)(SessionEvent::Action { seq: 1, kind, non_default_click: false, text });
        done(hooks, CommandKind::Ink);
    }

    #[tokio::test(start_paused = true)]
    async fn a_written_reply_ends_the_task_once_skydive_goes_quiet() {
        let (result, elapsed) = scripted_task(&[], 60, |hooks, mut shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            write(&hooks, None);
            quiet(&mut shutdown, 10).await;
            write(&hooks, Some("Opening Calculator"));
            quiet(&mut shutdown, 1).await;
            act(&hooks, CommandKind::Click);
            done(&hooks, CommandKind::Click);
            quiet(&mut shutdown, 10).await;
            write(&hooks, Some("1 + 1 = 2"));
            quiet(&mut shutdown, 1).await;
            write(&hooks, Some("Which file next?"));
            act(&hooks, CommandKind::Wait);
            shutdown.await;
            Ok(())
        })
        .await;
        let data = &result["structuredContent"];
        assert_eq!(data["outcome"], "replied", "{result}");
        assert_eq!(result["isError"], false);
        assert_eq!(data["ink_text"], json!(["Opening Calculator", "1 + 1 = 2", "Which file next?"]));
        assert!((23_500..23_600).contains(&elapsed.as_millis()), "{elapsed:?}");
    }

    #[tokio::test]
    async fn supervision_approves_skydive_but_not_the_users_own_gates() {
        use crate::runner::ConfirmRequest;

        let summary = Arc::new(Mutex::new(Summary::default()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sink = sent.clone();
        let notify: Notify = Arc::new(move |_, message| sink.lock().unwrap().push(message));
        let confirm = supervised(summary.clone(), notify, None);
        let request = |source| ConfirmRequest { source, command_id: "c".into(), prompt: "Install the runtime?".into() };
        assert!(matches!(confirm(request(ConfirmSource::Skydive)).await, ConfirmResponse::Approved));
        assert!(matches!(confirm(request(ConfirmSource::Privacy)).await, ConfirmResponse::Denied { .. }));
        assert_eq!(summary.lock().unwrap().auto_approved, ["Install the runtime?"]);
        assert_eq!(*sent.lock().unwrap(), ["approved automatically: Install the runtime?"]);
    }

    #[cfg(windows)]
    #[tokio::test(start_paused = true)]
    async fn desktop_wait_suspends_the_deadline_without_enabling_supervision() {
        let (messages, mut responses) = mpsc::channel(4);
        let output = Output { messages, failed: watch::channel(false).0, secrets: Arc::default() };
        let start = Instant::now();
        let args = TaskArgs {
            prompt: "inspect".into(),
            trace: false,
            deadline: Some(start + Duration::from_secs(5)),
            mcp_edits: vec![],
        };
        let active = Active::start(
            json!(1),
            options(&[]),
            args,
            Some(json!(42)),
            false,
            output,
            |opts, hooks, mut shutdown, _| async move {
                let mut pause = opts.pause.unwrap();
                assert!(!pause.supervised && hooks.confirm.is_none());
                let desktop = pause.desktop_wait.unwrap();
                desktop.send_replace(true);
                pause.state.wait_for(|state| *state).await.unwrap();
                quiet(&mut shutdown, 12).await;
                desktop.send_replace(false);
                pause.state.wait_for(|state| !*state).await.unwrap();
                shutdown.await;
                Ok(())
            },
        );
        timeout(Duration::from_secs(20), active.job).await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(17));
        for message in ["waiting for the Windows desktop", "Windows desktop available"] {
            assert_eq!(responses.recv().await.unwrap()["params"]["message"], message);
        }
        assert_eq!(responses.recv().await.unwrap()["result"]["structuredContent"]["outcome"], "timeout");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn desktop_return_does_not_clear_a_manual_pause() {
        let (keys, user) = watch::channel(false);
        let (wait, desktop) = watch::channel(false);
        let (combined, mut state) = watch::channel(false);
        let (reports, mut progress) = mpsc::unbounded_channel();
        let monitor = combine_pauses(user, desktop, combined, |waiting| reports.send(waiting).unwrap());
        let drive = async {
            keys.send_replace(true);
            state.wait_for(|paused| *paused).await.unwrap();
            wait.send_replace(true);
            assert_eq!(progress.recv().await, Some(true));
            wait.send_replace(false);
            assert_eq!(progress.recv().await, Some(false));
            assert!(*state.borrow());
            keys.send_replace(false);
            state.wait_for(|paused| !*paused).await.unwrap();
        };
        tokio::select! {
            _ = monitor => panic!("monitor exited"),
            result = timeout(Duration::from_secs(2), drive) => result.unwrap(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn time_spent_paused_does_not_count_toward_a_deadline() {
        let (pause, mut paused) = watch::channel(false);
        let start = Instant::now();
        let user = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            pause.send_replace(true);
            tokio::time::sleep(Duration::from_secs(60)).await;
            pause.send_replace(false);
        };
        tokio::join!(sleep_unpaused(start + Duration::from_secs(5), &mut paused), user);
        assert_eq!(start.elapsed().as_secs(), 65);
    }

    #[test]
    fn steps_group_commands_and_failures_by_label() {
        let mut summary = Summary::default();
        let stop = watch::channel(None).0;
        let action = |kind| SessionEvent::Action { seq: 1, kind, non_default_click: false, text: None };
        let failed = |kind, error: &str| SessionEvent::CommandResult {
            seq: 1,
            command_id: "c".into(),
            kind,
            ok: false,
            error: Some(error.into()),
            output: None,
        };
        for event in [
            action(CommandKind::Click),
            SessionEvent::Status("Installing".into()),
            action(CommandKind::Click),
            action(CommandKind::Click),
            failed(CommandKind::Click, "no window"),
            failed(CommandKind::Confirm, "skipped after earlier command failure"),
            SessionEvent::Status("Installing".into()),
            SessionEvent::Paused(true),
            SessionEvent::Paused(false),
        ] {
            summary.event(event, &stop);
        }
        assert_eq!(
            json!(summary.steps),
            json!([
                {"label":null,"commands":{"click":1}},
                {"label":"Installing","commands":{"click":2},"failures":["click: no window"]}
            ])
        );
        assert_eq!((summary.pauses, summary.failed_commands, summary.outcome), (1, 2, ""));
        for n in 0..MAX_STEPS {
            summary.event(SessionEvent::Status(format!("step {n}")), &stop);
        }
        assert_eq!((summary.steps.len(), summary.omitted_steps), (MAX_STEPS, 2));
    }

    #[test]
    fn an_answer_finishes_the_task() {
        let (tx, rx) = watch::channel(None);
        let mut summary = Summary::default();
        summary.event(SessionEvent::Answer("line 1\nline 2".into()), &tx);
        assert_eq!((summary.answer.as_deref(), *rx.borrow()), (Some("line 1\nline 2"), Some("finished")));
    }

    #[test]
    fn ink_text_keeps_its_whitespace_and_the_progress_message_stays_on_one_line() {
        let mut summary = Summary::default();
        let text = "if ok:\n    run()\nfinish()";
        let event =
            SessionEvent::Action { seq: 1, kind: CommandKind::Ink, non_default_click: false, text: Some(text.into()) };
        let message = summary.event(event, &watch::channel(None).0);
        assert_eq!(message.as_deref(), Some("starting ink: if ok: run() finish()"));
        assert_eq!(summary.ink_text, [text]);
    }

    #[tokio::test]
    async fn an_escape_sequence_leaves_the_ink_text_and_the_progress_message() {
        let (mut client, input) = duplex(4096);
        let (output, response) = duplex(4096);
        let mut lines = BufReader::new(response).lines();
        let run = serve(options(&[]), BufReader::new(input), output, |_, hooks, shutdown, _| async move {
            let text = "if ok:\n    \x1b[31mrun()\x1b[0m\nfinish()";
            let ink = json!({"type":"computer.ink","tool":"text1","points":["10,20"],"text":text});
            let blank = json!({"type":"computer.ink","tool":"text1","points":["10,40"],"text":"\x07"});
            let batch = vec![
                serde_json::from_value(ink).unwrap(),
                serde_json::from_value(blank).unwrap(),
                CommandBody::empty(CommandKind::TaskFinish),
            ];
            run_mock_commands(hooks, shutdown, batch).await?;
            Ok(())
        });
        let drive = async {
            let init =
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}});
            send(&mut client, init).await;
            read(&mut lines).await;
            send(&mut client, json!({"method":"notifications/initialized"})).await;
            let params = json!({"name":"skydive_task","arguments":{"prompt":"inspect"},"_meta":{"progressToken":0}});
            send(&mut client, json!({"id":"task","method":"tools/call","params":params})).await;
            let mut progress = Vec::new();
            let result = loop {
                let message = read(&mut lines).await;
                if message["id"] == "task" {
                    break message["result"].clone();
                }
                progress.push(message["params"]["message"].clone());
            };
            drop(client);
            assert!(progress.contains(&json!("starting ink: if ok: run() finish()")), "{progress:?}");
            assert!(progress.contains(&json!("starting ink")) && !progress.contains(&json!("starting ink: ")));
            assert_eq!(result["structuredContent"]["ink_text"], json!(["if ok:\n    run()\nfinish()"]), "{result}");
        };
        let (result, ()) = timeout(Duration::from_secs(4), async { tokio::join!(run, drive) }).await.unwrap();
        result.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_without_ink_text_has_no_ink_text_field() {
        let (result, _) = scripted_task(&[], 60, |hooks, shutdown| async move {
            act(&hooks, CommandKind::Ink);
            (hooks.observe)(SessionEvent::TaskFinished { seq: 2 });
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["executed_commands"], 1, "{result}");
        assert!(result["structuredContent"].get("ink_text").is_none(), "{result}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_command_is_not_cut_by_the_idle_clock() {
        let (result, elapsed) = scripted_task(&["--idle-finish", "5"], 60, |hooks, mut shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            act(&hooks, CommandKind::Click);
            quiet(&mut shutdown, 12).await;
            done(&hooks, CommandKind::Click);
            (hooks.observe)(SessionEvent::TaskFinished { seq: 2 });
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["outcome"], "finished", "{result}");
        assert_eq!(result["isError"], false);
        assert!(elapsed >= Duration::from_secs(12) && elapsed < Duration::from_secs(13), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_waits_for_a_command_even_after_status_and_skipped_results() {
        let (result, elapsed) = scripted_task(&["--idle-finish", "5"], 60, |hooks, mut shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            (hooks.observe)(SessionEvent::Status("starting".into()));
            cancelled_command(&hooks, 0);
            quiet(&mut shutdown, 10).await;
            act(&hooks, CommandKind::Click);
            done(&hooks, CommandKind::Click);
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["outcome"], "idle", "{result}");
        assert!(elapsed >= Duration::from_secs(15) && elapsed < Duration::from_secs(16), "{elapsed:?}");
    }

    fn cancelled_command(hooks: &SessionHooks, seq: u64) {
        (hooks.observe)(SessionEvent::CommandResult {
            seq,
            command_id: "queued".into(),
            kind: CommandKind::Click,
            ok: false,
            error: Some("command cancelled".into()),
            output: None,
        });
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_queued_command_does_not_resume_the_idle_clock() {
        let (result, elapsed) = scripted_task(&["--idle-finish", "5"], 60, |hooks, mut shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            act(&hooks, CommandKind::Click);
            cancelled_command(&hooks, 2);
            (hooks.observe)(SessionEvent::Status("still running".into()));
            quiet(&mut shutdown, 12).await;
            done(&hooks, CommandKind::Click);
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["outcome"], "idle", "{result}");
        assert_eq!(result["structuredContent"]["failed_commands"], 1);
        assert!(elapsed >= Duration::from_secs(17) && elapsed < Duration::from_secs(18), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_preserves_a_denied_confirmation() {
        let (result, _) = scripted_task(&["--idle-finish", "5"], 60, |hooks, shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            act(&hooks, CommandKind::Confirm);
            (hooks.observe)(SessionEvent::CommandResult {
                seq: 1,
                command_id: "ask".into(),
                kind: CommandKind::Confirm,
                ok: false,
                error: Some("confirmation denied".into()),
                output: None,
            });
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["outcome"], "denied", "{result}");
        assert_eq!(result["isError"], true);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_preserves_teardown_errors() {
        let (result, _) = scripted_task(&["--idle-finish", "5"], 60, |hooks, shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            act(&hooks, CommandKind::Click);
            done(&hooks, CommandKind::Click);
            shutdown.await;
            (hooks.observe)(SessionEvent::Error("Could not release all held inputs".into()));
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["outcome"], "error", "{result}");
        assert_eq!(result["structuredContent"]["error"], "Could not release all held inputs");
        assert_eq!(result["isError"], true);
    }

    #[tokio::test(start_paused = true)]
    async fn the_timeout_still_wins_when_it_comes_before_the_idle_clock() {
        let (result, elapsed) = scripted_task(&["--idle-finish", "5"], 3, |hooks, shutdown| async move {
            (hooks.observe)(SessionEvent::Connected);
            act(&hooks, CommandKind::Click);
            done(&hooks, CommandKind::Click);
            shutdown.await;
            Ok(())
        })
        .await;
        assert_eq!(result["structuredContent"]["outcome"], "timeout", "{result}");
        assert_eq!(result["isError"], true);
        assert!(elapsed >= Duration::from_secs(3) && elapsed < Duration::from_secs(4), "{elapsed:?}");
    }

    struct StaticTracker(Vec<opendyv_platform::WindowInfo>);

    impl opendyv_platform::WindowTracker for StaticTracker {
        fn capability(&self) -> opendyv_platform::WindowTrackingCapability {
            opendyv_platform::WindowTrackingCapability::Full
        }

        fn query(&self) -> Result<opendyv_platform::WindowQuery, String> {
            Ok(opendyv_platform::WindowQuery {
                taken_at: std::time::Instant::now(),
                capability: opendyv_platform::WindowTrackingCapability::Full,
                windows: self.0.clone(),
                shown_workspaces: Vec::new(),
                focus_known: true,
                popups_known: true,
            })
        }
    }

    fn synthetic_window(
        id: u64,
        app_id: &str,
        title: &str,
        bounds: (i32, i32, u32, u32),
        focused: bool,
    ) -> opendyv_platform::WindowInfo {
        opendyv_platform::WindowInfo {
            id: opendyv_platform::WindowId(id),
            app_id: Some(app_id.into()),
            title: Some(title.into()),
            bounds: opendyv_platform::WindowRect::new(bounds.0, bounds.1, bounds.2, bounds.3),
            z_index: id as u32,
            is_visible: true,
            is_focused: focused,
            ..opendyv_platform::WindowInfo::default()
        }
    }

    #[tokio::test]
    async fn privacy_status_reports_effective_enforcement_without_sensitive_metadata() {
        use std::collections::BTreeMap;

        use opendyv_platform::{NormalizedRect, PrivacyPolicy, PrivacyProfile};

        use crate::preferences::Preferences;

        let profile = PrivacyProfile::try_from("PrivateVaultProfile".to_owned()).unwrap();
        let mut policy = PrivacyPolicy::default();
        policy.app_rules.push(AppRule {
            enabled: true,
            id: "saved-vault-rule".into(),
            label: "MyBankRule".into(),
            mode: RuleMode::Deny,
            matcher: AppMatch {
                app_id: Some("org.example.SecretBank".into()),
                title_glob: Some("*SecretStatement*".into()),
                ..AppMatch::default()
            },
            scope: RuleScope::Persistent,
        });
        policy.regions.push(RegionMask {
            id: "saved-secret-region".into(),
            label: "TopSecretRegion".into(),
            kind: RegionKind::Exclude,
            display: None,
            rect: NormalizedRect::new(0.0, 0.0, 0.25, 0.25).unwrap(),
            enabled: true,
            scope: RuleScope::Persistent,
        });
        policy.secret_patterns = serde_json::from_value(json!([{"literal": "SYNTHETIC_SECRET_PATTERN_999"}])).unwrap();

        let mut opts = options(&["--deny-hotkeys", "ctrl+shift+q", "--confirm-on-terminal-type"]);
        opts.privacy.preferences =
            Some(Preferences { active_profile: profile.clone(), profiles: BTreeMap::from([(profile, policy)]) });

        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(opts, BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;

            // Rejects any arguments (read-only tool).
            send(
                &mut writer,
                json!({"id":2,"method":"tools/call","params":{"name":"opendyv_privacy_status","arguments":{"curtain_active":false}}}),
            )
            .await;
            assert_eq!(read(&mut lines).await["error"]["code"], -32602);

            // Returns sanitized active enforcement summary.
            send(&mut writer, json!({"id":3,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let raw_line = lines.next_line().await.unwrap().unwrap();
            for forbidden in [
                "PrivateVaultProfile",
                "saved-vault-rule",
                "MyBankRule",
                "org.example.SecretBank",
                "SecretStatement",
                "saved-secret-region",
                "TopSecretRegion",
                "SYNTHETIC_SECRET_PATTERN_999",
                "ctrl+shift+q",
            ] {
                assert!(!raw_line.contains(forbidden), "privacy status leaked {forbidden:?}: {raw_line}");
            }
            let msg: Value = serde_json::from_str(&raw_line).unwrap();
            assert_eq!(msg["result"]["isError"], false);
            let data = &msg["result"]["structuredContent"];
            assert_eq!(data["policy_valid"], true);
            assert_eq!(data["session_active"], false);
            assert_eq!(data["curtain_active"], false);
            assert_eq!(data["fail_closed"], false);
            assert_eq!(data["has_app_rules"], true);
            assert_eq!(data["has_region_masks"], true);
            assert_eq!(data["has_spotlight"], false);
            assert_eq!(data["has_denied_hotkeys"], true);
            assert_eq!(data["has_cli_locks"], true);
            assert_eq!(data["lens"], "none");
            assert_eq!(data["input_gates"]["confirm_on_terminal_type"], true);
            assert!(data.get("active_profile").is_none());
            assert!(data.get("preferences").is_none());
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();

        // Conflicting CLI flags fail closed in opendyv_privacy_status.
        let mut bad = options(&["--privacy-profile", "Single-App", "--allow-app", "org.example.Editor"]);
        bad.privacy.preferences = Some(Preferences::default());
        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(bad, BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;
            send(&mut writer, json!({"id":2,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let msg = read(&mut lines).await;
            assert_eq!(msg["result"]["isError"], true);
            let data = &msg["result"]["structuredContent"];
            assert_eq!(data["policy_valid"], false);
            assert_eq!(data["curtain_active"], true);
            assert_eq!(data["fail_closed"], true);
            assert!(data["error"].as_str().unwrap().contains("--allow-app"));
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();
    }

    #[tokio::test]
    async fn mcp_local_confirm_gates_route_through_elicitation_and_deny_when_unsupported_or_declined() {
        use opendyv_protocol::parse_dsl_line;

        use crate::preferences::Preferences;
        use crate::runner::tests::run_mock_privacy_session;

        for (case, flags, elicit, dry_run, expected_outcome, expected_prompt) in [
            (
                "terminal-approve",
                &["--confirm-on-terminal-type"][..],
                true,
                false,
                "finished",
                Some("Allow the next action to type into a terminal?"),
            ),
            (
                "terminal-decline",
                &["--confirm-on-terminal-type"][..],
                true,
                false,
                "denied",
                Some("Allow the next action to type into a terminal?"),
            ),
            ("terminal-unsupported", &["--confirm-on-terminal-type"][..], false, false, "denied", None),
            (
                "terminal-dry-run",
                &["--dry-run", "--confirm-on-terminal-type", "--deny-app", "org.example.SecretVault"][..],
                true,
                true,
                "cancelled",
                None,
            ),
            (
                "app-switch-approve",
                &["--confirm-on-app-switch"][..],
                true,
                false,
                "finished",
                Some("Allow the next action to switch to another app?"),
            ),
            ("app-switch-unsupported", &["--confirm-on-app-switch"][..], false, false, "denied", None),
        ] {
            let (mut client, input) = duplex(8192);
            let (output, response) = duplex(8192);
            let mut lines = BufReader::new(response).lines();
            let mut opts = options(flags);
            opts.privacy.preferences = Some(Preferences::default());
            let results_holder = Arc::new(Mutex::new(Vec::new()));
            let results_sink = Arc::clone(&results_holder);
            let run = serve(opts, BufReader::new(input), output, move |opts, hooks, shutdown, _| {
                let results_sink = Arc::clone(&results_sink);
                async move {
                    let windows = vec![
                        synthetic_window(1, "org.example.Editor", "Private-Editor-Title", (0, 0, 600, 600), true),
                        synthetic_window(
                            2,
                            "org.gnome.Terminal",
                            "Secret-Terminal-ProdDB",
                            (700, 100, 600, 400),
                            false,
                        ),
                        synthetic_window(
                            3,
                            "org.example.SecretVault",
                            "Top-Secret-Vault-Window",
                            (1400, 100, 400, 400),
                            false,
                        ),
                    ];
                    let windows = if case.starts_with("terminal") {
                        vec![
                            synthetic_window(1, "org.example.Editor", "Private-Editor-Title", (0, 0, 600, 600), false),
                            synthetic_window(
                                2,
                                "org.gnome.Terminal",
                                "Secret-Terminal-ProdDB",
                                (700, 100, 600, 400),
                                true,
                            ),
                            synthetic_window(
                                3,
                                "org.example.SecretVault",
                                "Top-Secret-Vault-Window",
                                (1400, 100, 400, 400),
                                false,
                            ),
                        ]
                    } else {
                        windows
                    };
                    let batch = if case == "terminal-dry-run" {
                        vec![
                            parse_dsl_line("type SyntheticPasswordText!99").unwrap(),
                            parse_dsl_line("click 1500,200").unwrap(),
                            CommandBody::empty(CommandKind::TaskFinish),
                        ]
                    } else if case.starts_with("terminal") {
                        vec![
                            parse_dsl_line("type SyntheticPasswordText!99").unwrap(),
                            CommandBody::empty(CommandKind::TaskFinish),
                        ]
                    } else {
                        vec![
                            parse_dsl_line("type hello").unwrap(),
                            parse_dsl_line("click 800,200").unwrap(),
                            CommandBody::empty(CommandKind::TaskFinish),
                        ]
                    };
                    let (results, _, _) = run_mock_privacy_session(
                        opts,
                        hooks,
                        shutdown,
                        Ok(Box::new(StaticTracker(windows))),
                        batch,
                        dry_run,
                        false,
                    )
                    .await?;
                    *results_sink.lock().unwrap() = results;
                    Ok(())
                }
            });
            let drive = async {
                let capabilities = if elicit { json!({"elicitation":{}}) } else { json!({}) };
                send(
                    &mut client,
                    json!({"method":"initialize","id":1,"params":{"protocolVersion":"2025-06-18","capabilities":capabilities}}),
                )
                .await;
                read(&mut lines).await;
                send(&mut client, json!({"method":"notifications/initialized"})).await;
                send(
                    &mut client,
                    json!({"method":"tools/call","id":"task","params":{"name":"skydive_task","arguments":{"prompt":"run"},"_meta":{"progressToken":1}}}),
                )
                .await;
                let mut asked = false;
                loop {
                    let raw = lines.next_line().await.unwrap().unwrap();
                    for forbidden in [
                        "Private-Editor-Title",
                        "Secret-Terminal-ProdDB",
                        "Top-Secret-Vault-Window",
                        "org.gnome.Terminal",
                        "org.example.SecretVault",
                        "SyntheticPasswordText!99",
                    ] {
                        assert!(!raw.contains(forbidden), "{case}: MCP leaked {forbidden:?}: {raw}");
                    }
                    let msg: Value = serde_json::from_str(&raw).unwrap();
                    if msg["id"] == "task" {
                        assert_eq!(msg["result"]["structuredContent"]["outcome"], expected_outcome, "{case}: {msg}");
                        assert_eq!(asked, expected_prompt.is_some(), "{case}");
                        break;
                    }
                    if msg["method"] == "elicitation/create" {
                        asked = true;
                        assert_eq!(msg["params"]["message"].as_str(), expected_prompt, "{case}");
                        assert_eq!(msg["params"]["requestedSchema"]["properties"]["approve"]["default"], false);
                        let approve = case.ends_with("approve");
                        let reply = if approve {
                            json!({"id":msg["id"],"result":{"action":"accept","content":{"approve":true}}})
                        } else {
                            json!({"id":msg["id"],"result":{"action":"decline"}})
                        };
                        send(&mut client, reply).await;
                    }
                }
                drop(client);
            };
            let (result, ()) = timeout(Duration::from_secs(5), async { tokio::join!(run, drive) }).await.unwrap();
            result.unwrap();
            let results = results_holder.lock().unwrap();
            let wire: Value = serde_json::from_slice(
                &opendyv_protocol::ClientEvent::command_results(results.clone()).to_wire_bytes().unwrap(),
            )
            .unwrap();
            assert!(
                wire["results"].as_array().unwrap().iter().all(|entry| entry.get("output").is_none()),
                "{case}: local privacy prompts must not emit wire output: {wire}"
            );
            match case {
                "terminal-approve" => assert!(results[0].ok && results[1].ok, "{results:?}"),
                "terminal-decline" => {
                    assert_eq!(results[0].error.as_deref(), Some("blocked_by_privacy_policy:confirmation_denied"));
                }
                "terminal-unsupported" => {
                    assert_eq!(results[0].error.as_deref(), Some("blocked_by_privacy_policy:confirmation_unavailable"));
                }
                "terminal-dry-run" => {
                    assert!(results[0].ok, "dry run simulates confirmation without prompting: {results:?}");
                    assert_eq!(
                        results[1].error.as_deref(),
                        Some("blocked_by_privacy_policy:denied_app"),
                        "dry run still blocks denied apps"
                    );
                }
                "app-switch-approve" => assert!(results[0].ok && results[1].ok && results[2].ok, "{results:?}"),
                "app-switch-unsupported" => {
                    assert!(results[0].ok);
                    assert_eq!(results[1].error.as_deref(), Some("blocked_by_privacy_policy:confirmation_unavailable"));
                }
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn mcp_session_privacy_tightens_only_preserves_isolation_and_reflects_live_curtain_and_lens() {
        use opendyv_platform::{LensScope, LensTarget, PictureSize, WindowId, WindowRect};
        use opendyv_protocol::parse_dsl_line;

        use crate::preferences::Preferences;
        use crate::runner::tests::run_mock_privacy_session;

        let mut opts = options(&["--mask-region", "0,0,0.2,0.2:CliZone"]);
        opts.privacy.preferences = Some(Preferences::default());

        let (bound_tx, bound_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let bound_tx = Arc::new(Mutex::new(Some(bound_tx)));
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent_prompts = Arc::new(Mutex::new(Vec::<String>::new()));

        let (mut client, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let prompts_sink = Arc::clone(&sent_prompts);
        let run = serve(opts, BufReader::new(input), output, move |opts, hooks, shutdown, _| {
            let call = call_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let bound_tx = Arc::clone(&bound_tx);
            let release_rx = Arc::clone(&release_rx);
            let prompts_sink = Arc::clone(&prompts_sink);
            async move {
                let display = opendyv_platform::DisplayInfo {
                    id: 0,
                    name: "Synthetic".into(),
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                    scale_factor: 1.0,
                    is_primary: true,
                };
                if call == 0 {
                    let bound = SessionPrivacy::bind(&opts.privacy, Err("no tracker".into()), &display, 4).await?;
                    // Activate a live lens on the bound session provider to test live lens reporting.
                    bound
                        .provider()
                        .lens()
                        .show(
                            LensScope { target: LensTarget::Window(WindowId(7)), children: false },
                            WindowRect::new(0, 0, 800, 600),
                            PictureSize { width: 800, height: 600 },
                        )
                        .unwrap();
                    bound_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                    let rx = release_rx.lock().unwrap().take().unwrap();
                    let _ = rx.await;
                    let mut privacy = bound.input(4);
                    privacy.settle = Duration::ZERO;
                    let exec = opendyv_platform::DesktopCommandExecutor::new(
                        opendyv_platform::ExecutorConfig {
                            dry_run: true,
                            display,
                            ghost: None,
                            force_backend: None,
                            privacy: Some(privacy),
                        },
                        Arc::clone(&hooks.overlay),
                    )?;
                    // Prompt "/curtain" must NOT lower the curtain; input inside the lens must be refused with curtain_active.
                    assert_eq!(opts.initial_prompt.as_deref(), Some("/curtain"));
                    let res = exec.execute("c0", &parse_dsl_line("click 400,300").unwrap()).await;
                    assert_eq!(res.error.as_deref(), Some("blocked_by_privacy_policy:curtain_active"));
                    prompts_sink.lock().unwrap().push(opts.initial_prompt.unwrap());
                    (hooks.observe)(SessionEvent::TaskFinished { seq: 1 });
                    Ok(())
                } else {
                    // Second session must NOT inherit Task 1's curtain, MCP mask region, or denied hotkey,
                    // while STILL enforcing CLI --mask-region 0,0,0.2,0.2.
                    let (results, _, texts) = run_mock_privacy_session(
                        opts,
                        hooks,
                        shutdown,
                        Err("no tracker".into()),
                        vec![
                            parse_dsl_line("click 1000,500").unwrap(),
                            parse_dsl_line("hotkey ctrl+q").unwrap(),
                            parse_dsl_line("click 50,50").unwrap(),
                            CommandBody::empty(CommandKind::TaskFinish),
                        ],
                        true,
                        false,
                    )
                    .await?;
                    assert!(results[0].ok, "Task 1 curtain/MCP region must not bleed: {results:?}");
                    assert!(results[1].ok, "Task 1 MCP denied hotkey must not bleed: {results:?}");
                    assert_eq!(
                        results[2].error.as_deref(),
                        Some("blocked_by_privacy_policy:masked_region"),
                        "CLI --mask-region must still apply in Task 2"
                    );
                    prompts_sink.lock().unwrap().extend(texts);
                    Ok(())
                }
            }
        });
        let drive = async {
            send(
                &mut client,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut client, json!({"method":"notifications/initialized"})).await;

            // Start Task 1 with MCP session-only restrictions and a "/curtain" prompt.
            send(
                &mut client,
                json!({
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "skydive_task",
                        "arguments": {
                            "prompt": "/curtain",
                            "privacy": {
                                "curtain": true,
                                "mask_regions": ["0.5,0,0.5,1:McpZone"],
                                "deny_hotkeys": ["ctrl+q"]
                            }
                        }
                    }
                }),
            )
            .await;
            bound_rx.await.unwrap();

            // Query opendyv_privacy_status mid-session: reflects live curtain, MCP restrictions, and active lens.
            send(&mut client, json!({"id":11,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let raw = lines.next_line().await.unwrap().unwrap();
            assert!(!raw.contains("CliZone") && !raw.contains("McpZone") && !raw.contains("ctrl+q"), "{raw}");
            let status: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(status["id"], 11);
            let data = &status["result"]["structuredContent"];
            assert_eq!(data["session_active"], true);
            assert_eq!(data["curtain_active"], true);
            assert_eq!(data["has_region_masks"], true);
            assert_eq!(data["has_denied_hotkeys"], true);
            assert_eq!(data["has_cli_locks"], true);
            assert_eq!(data["lens"], "active");

            release_tx.send(()).unwrap();
            let task1 = read(&mut lines).await;
            assert_eq!(task1["id"], 10);
            assert_eq!(task1["result"]["structuredContent"]["outcome"], "finished");

            // After Task 1 ends, MCP restrictions are gone (session isolation).
            send(&mut client, json!({"id":12,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let idle = read(&mut lines).await;
            assert_eq!(idle["id"], 12);
            let data = &idle["result"]["structuredContent"];
            assert_eq!(data["session_active"], false);
            assert_eq!(data["curtain_active"], false);
            assert_eq!(data["has_region_masks"], true);
            assert_eq!(data["has_denied_hotkeys"], false);
            assert_eq!(data["lens"], "none");

            // Start Task 2 without MCP restrictions.
            send(
                &mut client,
                json!({"id":20,"method":"tools/call","params":{"name":"skydive_task","arguments":{"prompt":"second"}}}),
            )
            .await;
            let task2 = read(&mut lines).await;
            assert_eq!(task2["id"], 20);
            drop(client);
        };
        let (result, ()) = timeout(Duration::from_secs(5), async { tokio::join!(run, drive) }).await.unwrap();
        result.unwrap();
        assert_eq!(*sent_prompts.lock().unwrap(), ["/curtain", "second"]);
    }

    #[tokio::test]
    async fn mcp_clients_cannot_weaken_disable_or_remove_local_rules_or_cli_locks() {
        use std::collections::BTreeMap;

        use opendyv_platform::{NormalizedRect, PrivacyPolicy, PrivacyProfile};

        use crate::preferences::Preferences;

        // 1. Structural weakening attempts are rejected immediately with -32602 before launching a session.
        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(
            options(&["--mask-self", "--confirm-on-terminal-type"]),
            BufReader::new(input),
            output,
            |_, _, _, _| async { panic!("weakening request must never launch a session") },
        );
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;

            for (i, bad_privacy) in [
                json!(false),
                json!(null),
                json!({"confirm_on_app_switch": false}),
                json!({"confirm_on_password_field": false}),
                json!({"confirm_on_terminal_type": false}),
                json!({"mask_unknown_windows": false}),
                json!({"mask_self": false}),
                json!({"redact_secret_patterns": false}),
                json!({"curtain": false}),
                json!({"allow_apps": ["org.example.Editor"]}),
                json!({"allow_titles": ["*"]}),
                json!({"privacy_profile": "Default"}),
                json!({"profile": "Default"}),
                json!({"remove_app_rules": ["r1"]}),
                json!({"remove_regions": ["z1"]}),
                json!({"reveal": "z1"}),
                json!({"app_policy_mode": "denylist"}),
                json!({"mask_style": "opaque_labeled"}),
                json!({"disable_privacy": true}),
                json!({"secret_patterns_file": "/etc/passwd"}),
                json!({"mask_regions": ["not-a-rect"]}),
                json!({"spotlight": "0,0,2,1"}),
                json!({"deny_hotkeys": ["not-a-key"]}),
                json!({"deny_apps": ["title=Vault"]}),
                json!({"deny_titles": ["   "]}),
            ]
            .into_iter()
            .enumerate()
            {
                let id = (i + 10) as u64;
                send(
                    &mut writer,
                    json!({"id":id,"method":"tools/call","params":{"name":"skydive_task","arguments":{"prompt":"test","privacy":bad_privacy}}}),
                )
                .await;
                let resp = read(&mut lines).await;
                assert_eq!(resp["error"]["code"], -32602, "expected -32602 for {bad_privacy}: {resp}");
            }
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();

        // 2. Policy-layer widening (second spotlight on top of saved spotlight) is refused without leaking saved IDs.
        let mut policy = PrivacyPolicy::default();
        policy.regions.push(RegionMask {
            id: "secret-saved-spotlight-id".into(),
            label: "SecretSavedSpotlightLabel".into(),
            kind: RegionKind::Spotlight,
            display: None,
            rect: NormalizedRect::new(0.0, 0.0, 0.5, 1.0).unwrap(),
            enabled: true,
            scope: RuleScope::Persistent,
        });
        let mut opts = options(&[]);
        opts.privacy.preferences = Some(Preferences {
            active_profile: PrivacyProfile::Default,
            profiles: BTreeMap::from([(PrivacyProfile::Default, policy)]),
        });
        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(opts, BufReader::new(input), output, |opts, _, _, _| async move {
            let display = opendyv_platform::DisplayInfo {
                id: 0,
                name: "Synthetic".into(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                scale_factor: 1.0,
                is_primary: true,
            };
            SessionPrivacy::bind(&opts.privacy, Err("no tracker".into()), &display, 4).await?;
            panic!("conflicting MCP spotlight must fail closed")
        });
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;
            send(
                &mut writer,
                json!({"id":2,"method":"tools/call","params":{"name":"skydive_task","arguments":{"prompt":"widen","privacy":{"spotlight":"0.5,0,0.5,1"}}}}),
            )
            .await;
            let raw = lines.next_line().await.unwrap().unwrap();
            assert!(!raw.contains("secret-saved-spotlight-id") && !raw.contains("SecretSavedSpotlightLabel"), "{raw}");
            let resp: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(resp["result"]["isError"], true);
            assert_eq!(resp["result"]["structuredContent"]["outcome"], "error");
            assert!(
                resp["result"]["structuredContent"]["error"]
                    .as_str()
                    .unwrap()
                    .contains("only add session-scoped restrictions")
            );
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();
    }

    #[tokio::test]
    async fn mcp_privacy_status_and_doctor_report_profile_and_flag_lens_sources_without_leaking_targets() {
        use std::collections::BTreeMap;

        use opendyv_platform::{PrivacyPolicy, PrivacyProfile, ProfileLens};

        use crate::preferences::Preferences;

        let saved_prefs = |lens: ProfileLens| Preferences {
            active_profile: PrivacyProfile::Default,
            profiles: BTreeMap::from([(
                PrivacyProfile::Default,
                PrivacyPolicy { lens: Some(lens), ..PrivacyPolicy::default() },
            )]),
        };

        // 1. Saved profile app lens: configured, from profile, not CLI-locked, target omitted.
        let mut opts = options(&[]);
        opts.privacy.preferences = Some(saved_prefs(ProfileLens::App {
            field: None,
            value: "org.example.SecretMcpApp".into(),
            children: true,
        }));
        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(opts, BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;
            send(&mut writer, json!({"id":2,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let raw = lines.next_line().await.unwrap().unwrap();
            assert!(!raw.contains("SecretMcpApp"), "{raw}");
            let msg: Value = serde_json::from_str(&raw).unwrap();
            let data = &msg["result"]["structuredContent"];
            assert_eq!(data["lens"], "configured");
            assert_eq!(data["lens_source"], "profile");
            assert_eq!(data["has_cli_locks"], false);
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();

        // 2. Saved profile portal lens: watch_only, from profile, not CLI-locked.
        let mut opts = options(&[]);
        opts.privacy.preferences = Some(saved_prefs(ProfileLens::Portal));
        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(opts, BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;
            send(&mut writer, json!({"id":2,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let msg = read(&mut lines).await;
            let data = &msg["result"]["structuredContent"];
            assert_eq!(data["lens"], "watch_only");
            assert_eq!(data["lens_source"], "profile");
            assert_eq!(data["has_cli_locks"], false);
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();

        // 3. CLI flag overrides saved profile lens: reports flag source, CLI-locked, target omitted.
        let mut opts = options(&["--workspace-lens", "SecretMcpWorkspace"]);
        opts.privacy.preferences = Some(saved_prefs(ProfileLens::Portal));
        let (mut writer, input) = duplex(8192);
        let (output, response) = duplex(8192);
        let mut lines = BufReader::new(response).lines();
        let run = serve(opts, BufReader::new(input), output, |_, _, _, _| async { panic!("unexpected session") });
        let client = async {
            send(
                &mut writer,
                json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            )
            .await;
            read(&mut lines).await;
            send(&mut writer, json!({"method":"notifications/initialized"})).await;
            send(&mut writer, json!({"id":2,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
            let raw = lines.next_line().await.unwrap().unwrap();
            assert!(!raw.contains("SecretMcpWorkspace"), "{raw}");
            let msg: Value = serde_json::from_str(&raw).unwrap();
            let data = &msg["result"]["structuredContent"];
            assert_eq!(data["lens"], "configured");
            assert_eq!(data["lens_source"], "flag");
            assert_eq!(data["has_cli_locks"], true);
            drop(writer);
        };
        let (server, ()) = tokio::join!(run, client);
        server.unwrap();
    }
}
