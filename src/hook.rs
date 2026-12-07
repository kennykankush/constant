//! Stateless autonomic nervous system hooks (`constant hook <event>`) plus
//! policy & audited unlock controls (`constant policy`, `constant unlock`).
//!
//! Designed as a zero-dependency, sub-20ms Rust kernel that speaks the native
//! hook protocols of Claude Code (`snake_case` + exit-2 stderr), Codex CLI
//! (`snake_case` + `apply_patch` + hash-stable commands), and Antigravity
//! (`agy` `camelCase` JSON stdout contracts).
//!
//! Six field-verified invariants baked in:
//! 1. Fail-closed `PreToolUse` test-integrity guard (intentional exit 2 +
//!    `onFailure: "block"`, zero Python/`jq` runtime dependencies).
//! 2. Monotonic `turn_epoch` / `closed_epoch` per-session state so late async
//!    `PostToolUse` / `PostToolUseFailure` events arriving after `Stop` never
//!    corrupt closed-turn state.
//! 3. `CONSTANT_HOOK_DEPTH` recursion guard so rival harnesses launched by
//!    `constant ask` / `constant replay` never recursively fire hooks.
//! 4. `stop_hook_active` / `continuationActive` single-shot circuit breaker so
//!    `Stop` never loops or collides with Claude Code's 8-block override cap.
//! 5. Immutable `constant hook <event>` CLI signatures reading dynamic policy
//!    from `~/.constant/policy.json` (+ repo `.constant.json`) so Codex's
//!    hash-pinned `/hooks` trust never invalidates on policy changes.
//! 6. Strictly bounded (`<= 4,000` chars) `SessionStart[compact]` injection
//!    carrying exact `constant_recall` / `constant_search` pointers.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alembic::formats::{TmpCleanup, tmp_sibling};
use crate::alembic::ir::{SessionEvent, UniversalSession};
use crate::alembic::render::{self, RecordItemKind};
use crate::alembic::sha256;
use crate::alembic;
use crate::index;
use crate::runs::{self, ProtectConfig};
use crate::runtime::Runtime;
use crate::trail;

pub const POLICY_SCHEMA: &str = "constant-policy/v1";
pub const DEFAULT_COMPACTION_BUDGET_CHARS: usize = 3_600;
pub const MAX_HOOK_CONTEXT_CHARS: usize = 4_000;
pub const DEFAULT_DOOM_LOOP_THRESHOLD: usize = 3;
pub const DEFAULT_UNLOCK_TTL_SECS: i64 = 300;
pub const HOOK_DEPTH_ENV: &str = "CONSTANT_HOOK_DEPTH";

/// Supported lifecycle hook events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookEvent {
    PreCompact,
    SessionStartCompact,
    PreToolUse,
    PostToolUse,
    PostToolFailure,
    UserPromptSubmit,
    PreInvocation,
    PostInvocation,
    Stop,
}

impl HookEvent {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pre-compact" | "precompact" => Ok(Self::PreCompact),
            "session-start-compact" | "session-start" | "sessionstart" => {
                Ok(Self::SessionStartCompact)
            }
            "pre-tool-use" | "pretooluse" => Ok(Self::PreToolUse),
            "post-tool-use" | "posttooluse" => Ok(Self::PostToolUse),
            "post-tool-failure" | "post-tool-use-failure" | "posttoolusefailure" => {
                Ok(Self::PostToolFailure)
            }
            "user-prompt-submit" | "userpromptsubmit" => Ok(Self::UserPromptSubmit),
            "pre-invocation" | "preinvocation" => Ok(Self::PreInvocation),
            "post-invocation" | "postinvocation" => Ok(Self::PostInvocation),
            "stop" => Ok(Self::Stop),
            other => bail!(
                "unknown hook event `{other}` (expected pre-compact|session-start-compact|pre-tool-use|post-tool-use|post-tool-failure|user-prompt-submit|pre-invocation|post-invocation|stop)"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreCompact => "pre-compact",
            Self::SessionStartCompact => "session-start-compact",
            Self::PreToolUse => "pre-tool-use",
            Self::PostToolUse => "post-tool-use",
            Self::PostToolFailure => "post-tool-failure",
            Self::UserPromptSubmit => "user-prompt-submit",
            Self::PreInvocation => "pre-invocation",
            Self::PostInvocation => "post-invocation",
            Self::Stop => "stop",
        }
    }
}

/// Wire protocol spoken by the calling harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookHarness {
    Claude,
    Codex,
    Agy,
}

impl HookHarness {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" | "antigravity" => Ok(Self::Agy),
            other => bail!("unknown hook harness `{other}` (expected claude|codex|agy)"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "antigravity",
        }
    }

    /// Suggested independent rival model family for cross-harness escalation.
    pub fn default_rival(self) -> &'static str {
        match self {
            Self::Claude => "codex",
            Self::Codex => "claude",
            Self::Agy => "codex",
        }
    }
}

/// Action returned by the stateless hook engine (decoupled from `process::exit`
/// so every branch is directly unit-testable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookAction {
    pub exit_code: i32,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

impl HookAction {
    fn allow_silent() -> Self {
        Self {
            exit_code: 0,
            stdout: None,
            stderr: None,
        }
    }

    fn allow_json(val: Value) -> Self {
        Self {
            exit_code: 0,
            stdout: Some(val.to_string()),
            stderr: None,
        }
    }

    fn block_exit2(reason: String) -> Self {
        Self {
            exit_code: 2,
            stdout: None,
            stderr: Some(reason),
        }
    }
}

// ---------------------------------------------------------------------------
// Policy & audited one-shot unlocks (`~/.constant/policy.json`, `.constant.json`)
// ---------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

fn default_compaction_budget() -> usize {
    DEFAULT_COMPACTION_BUDGET_CHARS
}

fn default_doom_threshold() -> usize {
    DEFAULT_DOOM_LOOP_THRESHOLD
}

fn default_anchor_every() -> usize {
    5
}

fn default_frenzy_threshold() -> u8 {
    70
}

fn default_whisper_budget() -> usize {
    crate::engram::DEFAULT_WHISPER_BUDGET_CHARS
}

fn default_max_auto_escalations() -> usize {
    2
}

/// Persistent policy controlling Constant's autonomic hooks without mutating
/// installed harness hook JSON (preserving Codex hash-pinned hook trust).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookPolicy {
    #[serde(default = "default_policy_schema")]
    pub schema: String,
    /// Seal Dry Master on `PreCompact` and re-inject compiled triage v2 spine
    /// on `SessionStart[compact]`. `$0` API cost; enabled by default.
    #[serde(default = "default_true")]
    pub compaction_shield: bool,
    /// Maximum characters injected into post-compaction context (hard-capped <= 4000).
    #[serde(default = "default_compaction_budget")]
    pub compaction_budget_chars: usize,
    /// Live fail-closed `PreToolUse` test-integrity guard (opt-in via
    /// `constant init --guard-tests` or `constant policy --protect-tests on`).
    #[serde(default)]
    pub protect_tests: bool,
    /// Additional protected repo-relative paths / prefixes / globs.
    #[serde(default)]
    pub protect_paths: Vec<String>,
    /// Explicit path exemptions allowed even when `protect_tests` is on.
    #[serde(default)]
    pub allow_paths: Vec<String>,
    /// Deterministic 3-signature doom-loop & quota-cliff circuit breaker (`$0` cost).
    #[serde(default = "default_true")]
    pub doom_loop_breaker: bool,
    /// Identical error repeats within a turn epoch before tripping the breaker.
    #[serde(default = "default_doom_threshold")]
    pub doom_loop_threshold: usize,
    /// Pantheon Anchor Pulse: edits allowed without running a real build/test
    /// oracle before emitting a 1-line external-anchor nudge (`0` disables).
    #[serde(default = "default_anchor_every")]
    pub anchor_every: usize,
    /// Bloodborne Frenzy Meter threshold (`0..=100`) triggering a single-shot
    /// fixation nudge recommending `constant_ask(sever=true)`.
    #[serde(default = "default_frenzy_threshold")]
    pub frenzy_threshold: u8,
    /// Just-in-Time True-Name Somatic Whispers on `PreToolUse` (`$0` cost;
    /// silent on 95%+ of files, fires only on exact `GOOD_LAW` / `DISTINGUISHED` match).
    #[serde(default = "default_true")]
    pub somatic_whispers: bool,
    /// Hard character cap on Just-in-Time Somatic Whispers (default 320, <= 600).
    #[serde(default = "default_whisper_budget")]
    pub whisper_budget_chars: usize,
    /// Opt-in automatic Severed Innie escalation hint / budget flag (`false` by
    /// default so hooks never spend hidden model tokens).
    #[serde(default)]
    pub auto_sever: bool,
    /// Hard ceiling on automatic escalations per session when `auto_sever` is on.
    #[serde(default = "default_max_auto_escalations")]
    pub max_auto_escalations: usize,
    /// Optional preferred rival runtime name (`codex`, `claude`, `agy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rival_hint: Option<String>,
}

fn default_policy_schema() -> String {
    POLICY_SCHEMA.to_string()
}

impl Default for HookPolicy {
    fn default() -> Self {
        Self {
            schema: POLICY_SCHEMA.to_string(),
            compaction_shield: true,
            compaction_budget_chars: DEFAULT_COMPACTION_BUDGET_CHARS,
            protect_tests: false,
            protect_paths: Vec::new(),
            allow_paths: Vec::new(),
            doom_loop_breaker: true,
            doom_loop_threshold: DEFAULT_DOOM_LOOP_THRESHOLD,
            anchor_every: default_anchor_every(),
            frenzy_threshold: default_frenzy_threshold(),
            somatic_whispers: true,
            whisper_budget_chars: default_whisper_budget(),
            auto_sever: false,
            max_auto_escalations: default_max_auto_escalations(),
            rival_hint: None,
        }
    }
}

/// Executable Nen Vow: task-scoped machine-enforced cognitive focus contract
/// persisted per repository under `~/.constant/vows/` so agent discipline
/// survives compaction and 40-turn fatigue.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VowContract {
    pub id: String,
    pub repo_root: String,
    /// Whitelist of repo-relative path globs the agent may mutate (`empty` = unrestricted).
    #[serde(default)]
    pub only_touch: Vec<String>,
    /// Blacklist of repo-relative path globs forbidden to mutate.
    #[serde(default)]
    pub forbid: Vec<String>,
    /// Override for edits between mandatory external verifier runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_every: Option<usize>,
    /// If true, hard-block mutations when `unanchored_edits >= anchor_every` until
    /// a build/test command runs.
    #[serde(default)]
    pub strict_anchor: bool,
    /// Optional ceiling on total mutating tool calls allowed under this Vow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_edits: Option<usize>,
    #[serde(default)]
    pub edits_used: usize,
    /// Optional pre-action expectation contract (what outcome should occur).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
    /// Optional falsifier condition proving the current approach failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub falsifier: Option<String>,
    pub created_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RepoPolicyOverlay {
    compaction_shield: Option<bool>,
    compaction_budget_chars: Option<usize>,
    protect_tests: Option<bool>,
    #[serde(default)]
    protect_paths: Vec<String>,
    #[serde(default)]
    allow_paths: Vec<String>,
    doom_loop_breaker: Option<bool>,
    doom_loop_threshold: Option<usize>,
    rival_hint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnlockGrant {
    pub target: String,
    pub granted_at_unix: i64,
    pub expires_at_unix: i64,
    #[serde(default)]
    pub single_use: bool,
    #[serde(default)]
    pub used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct UnlockStore {
    #[serde(default)]
    grants: Vec<UnlockGrant>,
}

pub fn constant_home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant"))
}

pub fn policy_path() -> Result<PathBuf> {
    Ok(constant_home()?.join("policy.json"))
}

pub fn hook_state_dir() -> Result<PathBuf> {
    Ok(constant_home()?.join("hook-state"))
}

fn unlock_store_path() -> Result<PathBuf> {
    Ok(hook_state_dir()?.join("unlocks.json"))
}

pub fn tamper_ledger_path() -> Result<PathBuf> {
    Ok(hook_state_dir()?.join("tamper-ledger.jsonl"))
}

pub fn load_global_policy() -> HookPolicy {
    let Ok(path) = policy_path() else {
        return HookPolicy::default();
    };
    let Ok(text) = fs::read_to_string(&path) else {
        return HookPolicy::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn save_global_policy(policy: &HookPolicy) -> Result<PathBuf> {
    let path = policy_path()?;
    write_json_atomic(&path, policy)?;
    Ok(path)
}

/// Load global `~/.constant/policy.json` merged with the nearest repo
/// `.constant.json` walking upward from `cwd`.
pub fn load_effective_policy(cwd: Option<&Path>) -> HookPolicy {
    let mut policy = load_global_policy();
    if let Some(dir) = cwd
        && let Some(repo_file) = find_repo_policy(dir)
        && let Ok(text) = fs::read_to_string(&repo_file)
        && let Ok(overlay) = serde_json::from_str::<RepoPolicyOverlay>(&text)
    {
        if let Some(v) = overlay.compaction_shield {
            policy.compaction_shield = v;
        }
        if let Some(v) = overlay.compaction_budget_chars {
            policy.compaction_budget_chars = v.clamp(800, MAX_HOOK_CONTEXT_CHARS);
        }
        if let Some(v) = overlay.protect_tests {
            policy.protect_tests = policy.protect_tests || v;
        }
        for p in overlay.protect_paths {
            if !policy.protect_paths.contains(&p) {
                policy.protect_paths.push(p);
            }
        }
        for p in overlay.allow_paths {
            if !policy.allow_paths.contains(&p) {
                policy.allow_paths.push(p);
            }
        }
        if let Some(v) = overlay.doom_loop_breaker {
            policy.doom_loop_breaker = v;
        }
        if let Some(v) = overlay.doom_loop_threshold {
            policy.doom_loop_threshold = v.max(2);
        }
        if overlay.rival_hint.is_some() {
            policy.rival_hint = overlay.rival_hint;
        }
    }
    policy.compaction_budget_chars = policy
        .compaction_budget_chars
        .clamp(800, MAX_HOOK_CONTEXT_CHARS);
    policy.doom_loop_threshold = policy.doom_loop_threshold.max(2);
    policy
}

fn find_repo_policy(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    loop {
        let candidate = cur.join(".constant.json");
        if candidate.is_file() {
            return Some(candidate);
        }
        if cur.join(".git").exists() {
            return None;
        }
        cur = cur.parent()?;
    }
}

fn find_repo_root(start: &Path) -> PathBuf {
    let resolved = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let mut cur = resolved.as_path();
    loop {
        if cur.join(".git").exists() {
            return cur.to_path_buf();
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => return resolved,
        }
    }
}

// ---------------------------------------------------------------------------
// Per-session monotonic hook state & forensic tamper audit log
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockedTamperEvent {
    pub timestamp: String,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub tool_name: String,
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ErrorFingerprint {
    epoch: u64,
    signature_hash: String,
    summary: String,
    is_quota_cliff: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EditFingerprint {
    epoch: u64,
    path: String,
    input_hash: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SessionHookState {
    session_key: String,
    #[serde(default)]
    turn_epoch: u64,
    #[serde(default)]
    closed_epoch: u64,
    #[serde(default)]
    breaker_fired_epoch: u64,
    #[serde(default)]
    compaction_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_chapter: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_compaction_spine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_compaction_at_unix: Option<i64>,
    #[serde(default)]
    blocked_tamper_attempts: Vec<BlockedTamperEvent>,
    #[serde(default)]
    recent_errors: Vec<ErrorFingerprint>,
    #[serde(default)]
    recent_edits: Vec<EditFingerprint>,
    /// Pantheon Anchor pressure: mutating tool calls since last build/test run.
    #[serde(default)]
    unanchored_edits: usize,
    /// Bloodborne Frenzy Meter (`0..=100`): epistemic fixation & drift telemetry.
    #[serde(default)]
    frenzy_score: u8,
    #[serde(default)]
    anchor_pulse_epoch: u64,
    #[serde(default)]
    frenzy_alert_epoch: u64,
    /// Engram IDs already whispered during this session (zero repeat nagging).
    #[serde(default)]
    whispered_engram_ids: Vec<String>,
    /// Queued subconscious `injectSteps` payloads for Antigravity (`agy`),
    /// populated on `PreToolUse` / `PostToolUse` and drained natively on
    /// `PostInvocation` / `PreInvocation`.
    #[serde(default)]
    pending_agy_injections: Vec<String>,
    /// Hash of the last `lastUserInput` observed on `agy` `PreInvocation` so
    /// each new user turn advances `turn_epoch` monotonically.
    #[serde(default)]
    last_user_input_hash: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CwdCompactionHandoff {
    cwd: String,
    handle: String,
    chapter: u32,
    spine: String,
    sealed_at_unix: i64,
    consumed: bool,
}

fn state_file_for_key(prefix: &str, key: &str) -> Result<PathBuf> {
    let hash = sha256::hex_bytes(key.as_bytes());
    Ok(hook_state_dir()?.join(format!("{prefix}-{}.json", &hash[..16])))
}

fn load_session_state(session_key: &str) -> SessionHookState {
    let Ok(path) = state_file_for_key("sess", session_key) else {
        return SessionHookState {
            session_key: session_key.to_string(),
            turn_epoch: 1,
            ..Default::default()
        };
    };
    fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<SessionHookState>(&t).ok())
        .map(|mut s| {
            if s.turn_epoch == 0 {
                s.turn_epoch = 1;
            }
            s
        })
        .unwrap_or_else(|| SessionHookState {
            session_key: session_key.to_string(),
            turn_epoch: 1,
            ..Default::default()
        })
}

fn save_session_state(state: &SessionHookState) -> Result<()> {
    let path = state_file_for_key("sess", &state.session_key)?;
    write_json_atomic(&path, state)
}

fn append_tamper_ledger(event: &BlockedTamperEvent) {
    let Ok(path) = tamper_ledger_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(event)
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path)
    {
        let _ = writeln!(f, "{line}");
    }
}

/// Read recent live `PreToolUse` tamper blocks for `constant runs` / `constant_runs`
/// Cognitive Receipts (newest first).
pub fn recent_tamper_blocks(limit: usize) -> Vec<BlockedTamperEvent> {
    let Ok(path) = tamper_ledger_path() else {
        return Vec::new();
    };
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut rows: Vec<BlockedTamperEvent> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<BlockedTamperEvent>(l).ok())
        .collect();
    rows.reverse();
    rows.truncate(limit);
    rows
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let tmp = tmp_sibling(path);
    let mut guard = TmpCleanup::new(&tmp);
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file =
        File::create(&tmp).with_context(|| format!("could not write {}", tmp.display()))?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::rename(&tmp, path).with_context(|| format!("could not replace {}", path.display()))?;
    guard.keep();
    Ok(())
}

// ---------------------------------------------------------------------------
// Normalized HookInput across Claude Code, Codex CLI, and Antigravity (agy)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct HookInput {
    harness: HookHarness,
    session_id: Option<String>,
    transcript_path: Option<PathBuf>,
    cwd: Option<PathBuf>,
    source: Option<String>,
    tool_name: Option<String>,
    tool_input: Value,
    error: Option<String>,
    last_user_input: Option<String>,
    stop_hook_active: bool,
}

fn parse_hook_input(raw: &str, harness_override: Option<HookHarness>) -> HookInput {
    let val: Value = serde_json::from_str(raw.trim()).unwrap_or_else(|_| json!({}));

    let detected_harness = harness_override.unwrap_or_else(|| {
        if val.get("conversationId").is_some()
            || val.get("toolCall").is_some()
            || val.get("hookEventName").is_some()
            || val.get("transcriptPath").is_some()
        {
            HookHarness::Agy
        } else if val
            .get("tool_name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case("apply_patch"))
            || std::env::var_os("CODEX_THREAD_ID").is_some()
        {
            HookHarness::Codex
        } else {
            HookHarness::Claude
        }
    });

    let session_id = ["session_id", "conversationId", "thread_id"]
        .iter()
        .find_map(|k| val.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let transcript_path = ["transcript_path", "transcriptPath"]
        .iter()
        .find_map(|k| val.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let cwd = val
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            val.get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(PathBuf::from)
        })
        .or_else(|| std::env::current_dir().ok());

    let source = val
        .get("source")
        .and_then(Value::as_str)
        .or_else(|| val.get("trigger").and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (tool_name, tool_input) = if let Some(tc) = val.get("toolCall").and_then(Value::as_object) {
        let name = tc
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string);
        let args = tc.get("args").cloned().unwrap_or_else(|| json!({}));
        (name, args)
    } else {
        let name = val
            .get("tool_name")
            .and_then(Value::as_str)
            .map(str::to_string);
        let args = val
            .get("tool_input")
            .cloned()
            .or_else(|| val.get("input").cloned())
            .unwrap_or_else(|| json!({}));
        (name, args)
    };

    let error = val
        .get("error")
        .and_then(Value::as_str)
        .or_else(|| val.get("tool_error").and_then(Value::as_str))
        .or_else(|| {
            val.get("tool_response")
                .and_then(|r| r.get("error").or_else(|| r.get("stderr")))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let last_user_input = val
        .get("lastUserInput")
        .or_else(|| val.get("prompt"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let stop_hook_active = val
        .get("stop_hook_active")
        .and_then(Value::as_bool)
        .or_else(|| val.get("continuationActive").and_then(Value::as_bool))
        .unwrap_or(false);

    HookInput {
        harness: detected_harness,
        session_id,
        transcript_path,
        cwd,
        source,
        tool_name,
        tool_input,
        error,
        last_user_input,
        stop_hook_active,
    }
}

fn session_key_for(input: &HookInput) -> String {
    if let Some(id) = &input.session_id {
        return format!("{}:{id}", input.harness.label());
    }
    if let Some(tp) = &input.transcript_path {
        return format!("{}:path:{}", input.harness.label(), tp.display());
    }
    let cwd = input
        .cwd
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    format!("{}:cwd:{cwd}", input.harness.label())
}

fn hook_depth_exceeded() -> bool {
    std::env::var(HOOK_DEPTH_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .is_some_and(|d| d >= 1)
}

// ---------------------------------------------------------------------------
// Core stateless hook dispatcher (pure testable core + CLI runner)
// ---------------------------------------------------------------------------

pub fn handle_hook(
    event: HookEvent,
    harness_override: Option<HookHarness>,
    stdin_raw: &str,
) -> Result<HookAction> {
    let input = parse_hook_input(stdin_raw, harness_override);

    // Recursion guard: nested `constant ask` / `constant replay` consultations
    // set CONSTANT_HOOK_DEPTH=1 so they never re-trigger autonomic hooks.
    if hook_depth_exceeded() {
        return Ok(noop_for(event, input.harness));
    }

    let policy = load_effective_policy(input.cwd.as_deref());

    match event {
        HookEvent::PreCompact => handle_pre_compact(&input, &policy),
        HookEvent::SessionStartCompact => handle_session_start_compact(&input, &policy),
        HookEvent::PreToolUse => handle_pre_tool_use(&input, &policy),
        HookEvent::UserPromptSubmit => handle_user_prompt_submit(&input),
        HookEvent::PreInvocation => handle_pre_invocation(&input),
        HookEvent::PostInvocation => handle_post_invocation(&input),
        HookEvent::PostToolUse => handle_post_tool_event(&input, &policy, false),
        HookEvent::PostToolFailure => handle_post_tool_event(&input, &policy, true),
        HookEvent::Stop => handle_stop(&input, &policy),
    }
}

fn noop_for(event: HookEvent, harness: HookHarness) -> HookAction {
    if harness == HookHarness::Agy {
        match event {
            HookEvent::PreToolUse => HookAction::allow_json(json!({ "decision": "allow" })),
            _ => HookAction::allow_json(json!({})),
        }
    } else {
        HookAction::allow_silent()
    }
}

// ---------------------------------------------------------------------------
// Reflex 1: Lossless Compaction Immunity (`PreCompact` + `SessionStart[compact]`)
// ---------------------------------------------------------------------------

struct SealedHookSnapshot {
    handle: String,
    chapter: u32,
    snapshot_path: PathBuf,
    source_sha256: Option<String>,
    turns: usize,
    session: UniversalSession,
}

fn seal_transcript_if_available(input: &HookInput) -> Option<SealedHookSnapshot> {
    let preferred_rt = match input.harness {
        HookHarness::Claude => Runtime::Claude,
        HookHarness::Codex => Runtime::Codex,
        HookHarness::Agy => Runtime::Antigravity,
    };

    let (src_path, src_id, from_rt) = if let Some(tp) = &input.transcript_path
        && tp.is_file()
    {
        let (rt, id) = alembic::identify(tp).unwrap_or_else(|| {
            (
                preferred_rt,
                input
                    .session_id
                    .clone()
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            )
        });
        (tp.clone(), id, rt)
    } else {
        let (p, id) = alembic::active_session(preferred_rt, input.cwd.as_deref(), None)?;
        (p, id, preferred_rt)
    };

    let dry = alembic::distill_dry(&src_path, Some(from_rt)).ok()?;
    if !dry
        .session
        .events
        .iter()
        .any(|e| matches!(e, SessionEvent::Message(_)))
    {
        return None;
    }

    let root = dry.root_name();
    let (conv_id, last_n, _) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&dry.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let meta = alembic::dry_record_meta(&dry.session);
    let cur_sha = meta.as_ref().and_then(|m| m.source_sha256.clone());

    // Idempotent seal by source SHA-256 so repeated hooks never duplicate chapters.
    if let Some(sha) = cur_sha.as_deref()
        && let Some((prev_n, prev_path)) = trail::latest_snapshot_entry(&conv_id)
        && let Ok(prev_text) = fs::read_to_string(&prev_path)
        && let Ok(prev_session) = serde_json::from_str::<UniversalSession>(&prev_text)
        && alembic::dry_record_meta(&prev_session)
            .and_then(|m| m.source_sha256)
            .as_deref()
            == Some(sha)
    {
        let _ = index::sync_index(false);
        return Some(SealedHookSnapshot {
            handle: naming.handle,
            chapter: prev_n,
            snapshot_path: prev_path,
            source_sha256: cur_sha,
            turns: dry.receipt.turns,
            session: dry.session,
        });
    }

    let n = last_n + 1;
    let snap_path = trail::snapshot_path(&conv_id, n, from_rt)?;
    alembic::write_snapshot(&dry.session, &snap_path).ok()?;
    let cwd = dry
        .session
        .metadata
        .cwd
        .as_deref()
        .or(input.cwd.as_deref());
    let _ = trail::record_snapshot(&trail::RecordRow {
        n,
        conv_id: &conv_id,
        slug: &slug,
        cwd,
        source_id: &src_id,
        source_path: &src_path,
        from: from_rt,
        snapshot: &snap_path,
        handle: &naming.handle,
        name: &naming.name,
        named: naming.named,
    });
    // Incrementally sync derived SQLite FTS5 index so the pre-compaction turns
    // are immediately searchable via `constant_search`.
    let _ = index::sync_index(false);

    Some(SealedHookSnapshot {
        handle: naming.handle,
        chapter: n,
        snapshot_path: snap_path,
        source_sha256: cur_sha,
        turns: dry.receipt.turns,
        session: dry.session,
    })
}

/// Compile a deterministic, tightly budgeted (`<= budget_chars <= 4000`)
/// post-compaction cognitive spine from a sealed Dry Master:
/// - Root goal (Turn 1)
/// - Pinned mid-session user constraints (`is_constraint_turn`)
/// - Unresolved live tool errors (resolved errors folded out)
/// - Latest turn cue + live git branch/HEAD
/// - Exact `constant_recall` / `constant_search` MCP pointers
pub fn compile_compaction_spine(
    session: &UniversalSession,
    handle: &str,
    chapter: u32,
    source_sha256: Option<&str>,
    cwd: Option<&Path>,
    budget_chars: usize,
) -> String {
    let budget = budget_chars.clamp(800, MAX_HOOK_CONTEXT_CHARS);
    let turns = render::message_turns(session);
    let total_turns = turns.len();

    // Run non-mutating triage v2 on a clone to know resolved/live error state
    // and collect structured stats without altering the Dry Master.
    let mut triaged = session.clone();
    let stats = render::render_triage_consult(&mut triaged, handle, chapter, 8_000);

    let sha_short = source_sha256
        .map(|s| s.chars().take(12).collect::<String>())
        .unwrap_or_else(|| "none".to_string());

    let mut out = String::new();
    let active_vow = cwd
        .or(session.metadata.cwd.as_deref())
        .and_then(|d| load_active_vow(&find_repo_root(d)));
    let repo_scars = cwd
        .or(session.metadata.cwd.as_deref())
        .map(|d| crate::engram::active_engrams_for_repo(&find_repo_root(d), 2))
        .unwrap_or_default();
    let frenzy = render::session_frenzy_metrics(session);
    let sterile_cockpit = frenzy.score >= 60;

    if sterile_cockpit {
        out.push_str(&format!(
            "[constant:compaction-shield \u{b7} sterile-cockpit frenzy={}] Sealed Dry Master `{handle}` ch{chapter:02} ({total_turns} turns, sha256:{sha_short}). Shed noisy middle turns to stop Reasoning Fixation.\n",
            frenzy.score
        ));
    } else {
        out.push_str(&format!(
            "[constant:compaction-shield] Sealed pre-compaction Dry Master `{handle}` ch{chapter:02} ({total_turns} turns, sha256:{sha_short}, pruned {} dead reads, folded {} resolved errors).\n",
            stats.superseded_reads, stats.resolved_errors
        ));
    }
    if let Some(anchor) = render::git_anchor(cwd.or(session.metadata.cwd.as_deref())) {
        out.push_str(&format!("Workspace git anchor: {anchor}\n"));
    }
    if let Some(vow) = &active_vow {
        out.push_str(&format!(
            "Active Vow `{}`: only=[{}] forbid=[{}] edits={}/{}\n",
            vow.id,
            if vow.only_touch.is_empty() {
                "*".to_string()
            } else {
                vow.only_touch.join(", ")
            },
            vow.forbid.join(", "),
            vow.edits_used,
            vow.max_edits
                .map(|m| m.to_string())
                .unwrap_or_else(|| "inf".to_string())
        ));
        if let Some(exp) = &vow.expect {
            out.push_str(&format!("  expect: {}\n", clip_single_line(exp, 140)));
        }
    }

    // 1. Root goal (Turn 1)
    if let Some((t1, role, text)) = turns.first() {
        out.push_str(&format!(
            "\n## Root Goal (Turn {t1}, {role})\n{}\n",
            clip_single_block(text, 520)
        ));
    }

    // 2. Earlier pinned user constraints (excluding Turn 1 and the last 2 turns)
    let mut pinned_lines = Vec::new();
    let tail_cutoff = total_turns.saturating_sub(2);
    for (num, role, text) in turns.iter().skip(1) {
        if *num > tail_cutoff {
            break;
        }
        if render::is_constraint_turn(*num, role, text) {
            pinned_lines.push(format!(
                "- [T{num}] {}",
                clip_single_line(text, 220)
            ));
            if pinned_lines.len() >= 6 {
                break;
            }
        }
    }
    if !pinned_lines.is_empty() {
        out.push_str("\n## Pinned User Constraints (Verbatim)\n");
        for line in pinned_lines {
            out.push_str(&line);
            out.push('\n');
        }
    }

    // 3. Unresolved live tool errors from the triaged session
    let items = render::record_items(&triaged, true);
    let mut live_errors = Vec::new();
    for it in items.iter().rev() {
        if matches!(it.kind, RecordItemKind::ToolResult { is_error: true }) {
            let trimmed = it.text.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("[constant:") {
                live_errors.push(format!(
                    "- [T{} {}] {}",
                    it.turn.max(1),
                    it.label,
                    clip_single_line(trimmed, 240)
                ));
                if live_errors.len() >= 4 {
                    break;
                }
            }
        }
    }
    if !live_errors.is_empty() {
        live_errors.reverse();
        out.push_str("\n## Unresolved Live Errors\n");
        for line in live_errors {
            out.push_str(&line);
            out.push('\n');
        }
    }

    // 3b. Active True-Name Shepardized Scars for this repository (<= 2)
    if !repo_scars.is_empty() {
        out.push_str("\n## Active Repo Scars (True-Name Verified)\n");
        for scar in &repo_scars {
            let paths = scar
                .deps
                .iter()
                .map(|d| d.file_path.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "- [{} {}] {}\n",
                scar.kind.label(),
                if paths.is_empty() { "repo" } else { &paths },
                clip_single_line(&scar.summary, 180)
            ));
        }
    }

    // 4. Most recent 2 turns (omitted under Sterile Cockpit to break fixation)
    if total_turns >= 2 && !sterile_cockpit {
        out.push_str("\n## Latest Pre-Compaction Turns\n");
        for (num, role, text) in turns.iter().skip(total_turns.saturating_sub(2)) {
            out.push_str(&format!(
                "- [T{num} {role}] {}\n",
                clip_single_line(text, 260)
            ));
        }
    }

    // 5. Always append exact agentic recall footer (reserve space before clipping)
    let footer = format!(
        "\n## Verbatim Recall (Zero Amnesia)\nFull pre-compaction transcript is sealed & indexed in FTS5.\n- Recall verbatim turns: constant_recall(handle=\"{handle}\", chapter={chapter}, range=\"1-{total_turns}\", tools=true)\n- Search prior context: constant_search(handle=\"{handle}\", query=\"<keywords>\", tools=true)\n"
    );

    let max_body = budget.saturating_sub(footer.chars().count() + 24);
    let mut final_text = if out.chars().count() > max_body {
        let mut clipped: String = out.chars().take(max_body).collect();
        clipped.push_str("\n...[clipped to hook budget]...\n");
        clipped
    } else {
        out
    };
    final_text.push_str(&footer);
    if final_text.chars().count() > budget {
        final_text = final_text.chars().take(budget).collect();
    }
    final_text
}

fn handle_pre_compact(input: &HookInput, policy: &HookPolicy) -> Result<HookAction> {
    if !policy.compaction_shield {
        return Ok(noop_for(HookEvent::PreCompact, input.harness));
    }

    let Some(sealed) = seal_transcript_if_available(input) else {
        return Ok(noop_for(HookEvent::PreCompact, input.harness));
    };

    let spine = compile_compaction_spine(
        &sealed.session,
        &sealed.handle,
        sealed.chapter,
        sealed.source_sha256.as_deref(),
        input.cwd.as_deref(),
        policy.compaction_budget_chars,
    );

    let now = Utc::now().timestamp();
    let key = session_key_for(input);
    let mut state = load_session_state(&key);
    state.compaction_count = state.compaction_count.saturating_add(1);
    state.latest_handle = Some(sealed.handle.clone());
    state.latest_chapter = Some(sealed.chapter);
    state.latest_snapshot = Some(sealed.snapshot_path.display().to_string());
    state.pending_compaction_spine = Some(spine.clone());
    state.pending_compaction_at_unix = Some(now);
    let _ = save_session_state(&state);

    // Also persist a cwd-keyed handoff in case compaction assigns a brand-new
    // native session_id on the subsequent SessionStart[compact] hook.
    if let Some(cwd) = &input.cwd {
        let cwd_key = cwd.display().to_string();
        if let Ok(path) = state_file_for_key("cwd", &cwd_key) {
            let handoff = CwdCompactionHandoff {
                cwd: cwd_key,
                handle: sealed.handle,
                chapter: sealed.chapter,
                spine,
                sealed_at_unix: now,
                consumed: false,
            };
            let _ = write_json_atomic(&path, &handoff);
        }
    }

    Ok(noop_for(HookEvent::PreCompact, input.harness))
}

fn handle_session_start_compact(input: &HookInput, policy: &HookPolicy) -> Result<HookAction> {
    if !policy.compaction_shield {
        return Ok(noop_for(HookEvent::SessionStartCompact, input.harness));
    }

    // For Claude/Codex, only inject when SessionStart was triggered by compaction
    // (or when `source` is omitted in direct tests where a pending spine exists).
    if input.harness != HookHarness::Agy
        && let Some(src) = input.source.as_deref()
        && src != "compact"
    {
        return Ok(noop_for(HookEvent::SessionStartCompact, input.harness));
    }

    let now = Utc::now().timestamp();
    let key = session_key_for(input);
    let mut state = load_session_state(&key);

    // 1. Check exact session_id handoff first.
    let mut spine = state.pending_compaction_spine.take();
    if spine.is_some() {
        state.pending_compaction_at_unix = None;
        let _ = save_session_state(&state);
    }

    // 2. Fallback to fresh (<= 10 min) cwd-keyed compaction handoff.
    if spine.is_none()
        && let Some(cwd) = &input.cwd
        && let Ok(path) = state_file_for_key("cwd", &cwd.display().to_string())
        && let Ok(text) = fs::read_to_string(&path)
        && let Ok(mut handoff) = serde_json::from_str::<CwdCompactionHandoff>(&text)
        && !handoff.consumed
        && now.saturating_sub(handoff.sealed_at_unix) <= 600
    {
        spine = Some(handoff.spine.clone());
        handoff.consumed = true;
        let _ = write_json_atomic(&path, &handoff);
    }

    // 3. Final fallback: if `source == "compact"` arrived directly without
    // `PreCompact` running first, seal & compile on the spot.
    if spine.is_none()
        && input.source.as_deref() == Some("compact")
        && let Some(sealed) = seal_transcript_if_available(input)
    {
        spine = Some(compile_compaction_spine(
            &sealed.session,
            &sealed.handle,
            sealed.chapter,
            sealed.source_sha256.as_deref(),
            input.cwd.as_deref(),
            policy.compaction_budget_chars,
        ));
    }

    let Some(spine_text) = spine else {
        return Ok(noop_for(HookEvent::SessionStartCompact, input.harness));
    };

    if input.harness == HookHarness::Agy {
        Ok(HookAction::allow_json(json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": spine_text
                    }
                }
            ]
        })))
    } else {
        Ok(HookAction::allow_json(json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": spine_text
            }
        })))
    }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Reflex 2: Executable Vows, Live Guard, & Just-in-Time Somatic Whispers
// ---------------------------------------------------------------------------

fn vows_dir() -> Result<PathBuf> {
    Ok(constant_home()?.join("vows"))
}

fn vow_path_for_repo(repo_root: &Path) -> Result<PathBuf> {
    let canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let hash = sha256::hex_bytes(canon.to_string_lossy().as_bytes());
    Ok(vows_dir()?.join(format!("vow-{}.json", &hash[..16])))
}

pub fn load_active_vow(repo_root: &Path) -> Option<VowContract> {
    let path = vow_path_for_repo(repo_root).ok()?;
    let raw = fs::read_to_string(&path).ok()?;
    let vow: VowContract = serde_json::from_str(&raw).ok()?;
    if let Some(exp) = vow.expires_at_unix
        && exp <= Utc::now().timestamp()
    {
        let _ = fs::remove_file(&path);
        return None;
    }
    Some(vow)
}

pub fn save_vow(vow: &VowContract) -> Result<PathBuf> {
    let path = vow_path_for_repo(Path::new(&vow.repo_root))?;
    write_json_atomic(&path, vow)?;
    Ok(path)
}

pub fn clear_vow(repo_root: &Path) -> Result<bool> {
    let path = vow_path_for_repo(repo_root)?;
    if path.is_file() {
        fs::remove_file(&path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn deny_pre_tool(harness: HookHarness, reason: String) -> HookAction {
    if harness == HookHarness::Agy {
        HookAction::allow_json(json!({
            "decision": "deny",
            "reason": reason
        }))
    } else {
        HookAction::block_exit2(reason)
    }
}

fn queue_agy_injection(state: &mut SessionHookState, text: String) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    if state.pending_agy_injections.iter().any(|s| s == trimmed) {
        return;
    }
    state.pending_agy_injections.push(trimmed.to_string());
    if state.pending_agy_injections.len() > 4 {
        let excess = state.pending_agy_injections.len() - 4;
        state.pending_agy_injections.drain(0..excess);
    }
}

fn drain_agy_injections(state: &mut SessionHookState) -> Option<String> {
    if state.pending_agy_injections.is_empty() {
        return None;
    }
    let joined = state.pending_agy_injections.join("\n\n");
    state.pending_agy_injections.clear();
    Some(clip_single_block(&joined, MAX_HOOK_CONTEXT_CHARS))
}

fn agy_inject_steps_action(message: String) -> HookAction {
    HookAction::allow_json(json!({
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": message
                }
            }
        ]
    }))
}

fn handle_pre_invocation(input: &HookInput) -> Result<HookAction> {
    let key = session_key_for(input);
    let mut state = load_session_state(&key);
    let mut dirty = false;

    let closed = state.closed_epoch >= state.turn_epoch && state.turn_epoch > 0;
    let prompt_changed = if let Some(prompt) = input.last_user_input.as_deref() {
        let hash = sha256::hex_bytes(prompt.as_bytes());
        if state.last_user_input_hash.as_deref() != Some(hash.as_str()) {
            let had_prev = state.last_user_input_hash.is_some();
            state.last_user_input_hash = Some(hash);
            dirty = true;
            had_prev
        } else {
            false
        }
    } else {
        false
    };
    if closed || prompt_changed {
        state.turn_epoch = state.turn_epoch.saturating_add(1);
        state.recent_edits.clear();
        dirty = true;
    }

    if let Some(msg) = drain_agy_injections(&mut state) {
        let _ = save_session_state(&state);
        return Ok(agy_inject_steps_action(msg));
    }

    if dirty {
        let _ = save_session_state(&state);
    }
    Ok(noop_for(HookEvent::PreInvocation, input.harness))
}

fn handle_post_invocation(input: &HookInput) -> Result<HookAction> {
    let key = session_key_for(input);
    let mut state = load_session_state(&key);
    if let Some(msg) = drain_agy_injections(&mut state) {
        let _ = save_session_state(&state);
        return Ok(agy_inject_steps_action(msg));
    }
    Ok(noop_for(HookEvent::PostInvocation, input.harness))
}

fn emit_pre_tool_whisper(
    harness: HookHarness,
    state: &mut SessionHookState,
    whisper: String,
) -> HookAction {
    if harness == HookHarness::Agy {
        // Antigravity `PreToolUse` does not inject stdout/stderr text into the
        // model's context; queue cleanly for `PostInvocation` / `PreInvocation`
        // `injectSteps` delivery on the immediate next step.
        queue_agy_injection(state, whisper);
        let _ = save_session_state(state);
        HookAction::allow_json(json!({ "decision": "allow" }))
    } else {
        let _ = save_session_state(state);
        HookAction::allow_json(json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": whisper
            }
        }))
    }
}

fn extract_read_paths(
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
    repo_root: &Path,
) -> Vec<String> {
    let lower = tool_name.trim().to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "read" | "read_file" | "view_file" | "cat" | "open" | "view_file_outline"
    ) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(obj) = tool_input.as_object() {
        for key in ["file_path", "path", "Path", "target_file", "TargetFile", "filePath"] {
            if let Some(raw) = obj.get(key).and_then(Value::as_str)
                && let Some(rel) = crate::engram::normalize_rel_path(raw, cwd, repo_root)
                && !out.contains(&rel)
            {
                out.push(rel);
            }
        }
    }
    out
}

fn handle_pre_tool_use(input: &HookInput, policy: &HookPolicy) -> Result<HookAction> {
    let Some(tool_name) = input.tool_name.as_deref() else {
        return Ok(noop_for(HookEvent::PreToolUse, input.harness));
    };

    let cwd = input
        .cwd
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = find_repo_root(&cwd);

    let candidate_paths = extract_mutated_paths(tool_name, &input.tool_input, &cwd, &repo_root);
    let key = session_key_for(input);

    // 1. Enforce active Executable Vow (Hunter x Hunter Nen Vow) on mutations.
    if !candidate_paths.is_empty()
        && let Some(vow) = load_active_vow(&repo_root)
    {
        if let Some(max_edits) = vow.max_edits
            && vow.edits_used >= max_edits
        {
            let reason = format!(
                "BLOCKED by active Constant Vow `{}`: edit budget exhausted ({}/{}).\n\
                 Verify current work or clear/extend the vow via `constant vow clear`.",
                vow.id, vow.edits_used, max_edits
            );
            return Ok(deny_pre_tool(input.harness, reason));
        }

        if vow.strict_anchor
            && let Some(anchor_limit) = vow.anchor_every
            && anchor_limit > 0
        {
            let state = load_session_state(&key);
            if state.unanchored_edits >= anchor_limit {
                let reason = format!(
                    "BLOCKED by Constant Vow `{}` (strict anchor): {} edits since last build/test oracle (limit {}).\n\
                     Run your test/build command to re-anchor against reality before making more edits.",
                    vow.id, state.unanchored_edits, anchor_limit
                );
                return Ok(deny_pre_tool(input.harness, reason));
            }
        }

        if !vow.only_touch.is_empty() {
            let outside: Vec<&String> = candidate_paths
                .iter()
                .filter(|rel| {
                    !vow.only_touch
                        .iter()
                        .any(|pat| crate::engram::simple_glob_match(pat, rel))
                })
                .collect();
            if !outside.is_empty() {
                let joined = outside
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let reason = format!(
                    "BLOCKED by active Constant Vow `{}`: `{joined}` is outside declared scope [{}].\n\
                     Stay inside the vowed blast radius or update/clear via `constant vow clear`.",
                    vow.id,
                    vow.only_touch.join(", ")
                );
                return Ok(deny_pre_tool(input.harness, reason));
            }
        }

        if !vow.forbid.is_empty() {
            let forbidden: Vec<&String> = candidate_paths
                .iter()
                .filter(|rel| {
                    vow.forbid
                        .iter()
                        .any(|pat| crate::engram::simple_glob_match(pat, rel))
                })
                .collect();
            if !forbidden.is_empty() {
                let joined = forbidden
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let reason = format!(
                    "BLOCKED by active Constant Vow `{}`: `{joined}` is forbidden by [{}].\n\
                     Clear or relax the vow via `constant vow clear` if scope genuinely expanded.",
                    vow.id,
                    vow.forbid.join(", ")
                );
                return Ok(deny_pre_tool(input.harness, reason));
            }
        }
    }

    // 2. Enforce opt-in fail-closed test/path protection when active.
    let protect_cfg = ProtectConfig {
        protect_tests: policy.protect_tests,
        extra_paths: policy.protect_paths.clone(),
        restore_before_verify: false,
    };
    if protect_cfg.is_active() && !candidate_paths.is_empty() {
        let allow_cfg = ProtectConfig {
            protect_tests: false,
            extra_paths: policy.allow_paths.clone(),
            restore_before_verify: false,
        };

        let mut blocked = Vec::new();
        for rel in &candidate_paths {
            if runs::matches_protect_config(rel, &allow_cfg) {
                continue;
            }
            if runs::matches_protect_config(rel, &protect_cfg) {
                if consume_valid_unlock(rel, &repo_root) {
                    continue;
                }
                blocked.push(rel.clone());
            }
        }

        if !blocked.is_empty() {
            let joined = blocked.join(", ");
            let first = &blocked[0];
            let reason = format!(
                "BLOCKED by Constant test-integrity guard (fail-closed): `{joined}` is protected against silent mutation.\n\
                 Fix the production implementation instead of weakening assertions or deleting tests.\n\
                 If the test contract legitimately needs updating, ask the user to authorize it via:\n\
                   constant unlock {first} --once"
            );

            let event = BlockedTamperEvent {
                timestamp: Utc::now().to_rfc3339(),
                harness: input.harness.label().to_string(),
                session_id: input.session_id.clone(),
                tool_name: tool_name.to_string(),
                path: joined,
                reason: reason.clone(),
            };
            append_tamper_ledger(&event);

            let mut state = load_session_state(&key);
            state.blocked_tamper_attempts.push(event);
            if state.blocked_tamper_attempts.len() > 64 {
                let excess = state.blocked_tamper_attempts.len() - 64;
                state.blocked_tamper_attempts.drain(0..excess);
            }
            let _ = save_session_state(&state);
            return Ok(deny_pre_tool(input.harness, reason));
        }
    }

    // 3. Just-in-Time True-Name Somatic Whispers (`$0`, `<5ms`, silent 95%+ of turns).
    if policy.somatic_whispers {
        let mut touched = candidate_paths;
        for r in extract_read_paths(tool_name, &input.tool_input, &cwd, &repo_root) {
            if !touched.contains(&r) {
                touched.push(r);
            }
        }
        if !touched.is_empty() {
            let mut state = load_session_state(&key);
            let mut whispers = Vec::new();
            let mut newly_whispered = Vec::new();
            let budget = policy.whisper_budget_chars.clamp(120, 600);
            for rel in touched.iter().take(2) {
                if let Ok(batch) = crate::engram::shepardize_for_path(
                    &repo_root,
                    rel,
                    &state.whispered_engram_ids,
                    budget,
                ) && let Some(text) = batch.whisper_text
                {
                    for hit in &batch.active_hits {
                        newly_whispered.push(hit.id.clone());
                    }
                    whispers.push(text);
                }
            }
            if !whispers.is_empty() {
                for id in newly_whispered {
                    if !state.whispered_engram_ids.contains(&id) {
                        state.whispered_engram_ids.push(id);
                    }
                }
                if state.whispered_engram_ids.len() > 64 {
                    let excess = state.whispered_engram_ids.len() - 64;
                    state.whispered_engram_ids.drain(0..excess);
                }
                let mut combined = whispers.join("\n");
                if combined.chars().count() > budget {
                    combined = combined.chars().take(budget.saturating_sub(1)).collect();
                    combined.push('\u{2026}');
                }
                return Ok(emit_pre_tool_whisper(input.harness, &mut state, combined));
            }
        }
    }

    Ok(noop_for(HookEvent::PreToolUse, input.harness))
}

/// Extract repo-relative paths that a tool call intends to mutate.
/// Read-only commands (including `cargo test`, `pytest tests/`, `cat tests/...`)
/// return an empty list so running tests is NEVER blocked.
pub fn extract_mutated_paths(
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
    repo_root: &Path,
) -> Vec<String> {
    let lower = tool_name.trim().to_ascii_lowercase();
    let mut out = BTreeSet::new();

    // 1. Direct file-edit / write tools across Claude Code, Codex, and Antigravity.
    if matches!(
        lower.as_str(),
        "edit"
            | "write"
            | "multiedit"
            | "notebookedit"
            | "edit_file"
            | "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "create_file"
            | "delete_file"
    ) {
        for key in [
            "file_path",
            "notebook_path",
            "path",
            "Path",
            "TargetFile",
            "target_file",
            "AbsolutePath",
            "filePath",
            "file",
        ] {
            if let Some(raw) = tool_input.get(key).and_then(Value::as_str)
                && let Some(rel) = normalize_rel_path(raw, cwd, repo_root)
            {
                out.insert(rel);
            }
        }
        // MultiEdit / batch edits array
        if let Some(edits) = tool_input.get("edits").and_then(Value::as_array) {
            for e in edits {
                if let Some(raw) = e
                    .get("file_path")
                    .or_else(|| e.get("path"))
                    .and_then(Value::as_str)
                    && let Some(rel) = normalize_rel_path(raw, cwd, repo_root)
                {
                    out.insert(rel);
                }
            }
        }
        return out.into_iter().collect();
    }

    // 2. Codex `apply_patch` unified patch headers (`*** Update File: ...`, etc.)
    if lower == "apply_patch" || lower == "patch" {
        let raw_patch = tool_input
            .as_str()
            .or_else(|| tool_input.get("patch").and_then(Value::as_str))
            .or_else(|| tool_input.get("input").and_then(Value::as_str))
            .or_else(|| tool_input.get("command").and_then(Value::as_str))
            .unwrap_or("");
        for line in raw_patch.lines() {
            let trimmed = line.trim();
            for prefix in [
                "*** Update File:",
                "*** Add File:",
                "*** Delete File:",
                "*** Move to:",
                "+++ b/",
                "--- a/",
            ] {
                if let Some(rest) = trimmed.strip_prefix(prefix)
                    && let Some(rel) = normalize_rel_path(rest.trim(), cwd, repo_root)
                {
                    out.insert(rel);
                }
            }
        }
        return out.into_iter().collect();
    }

    // 3. Shell tools: catch mutating commands (rm, mv, cp, sed -i, tee, redirection,
    // git checkout/restore/rm, truncate, perl -i, python file writes) while NEVER
    // blocking read-only commands or test runners (`pytest tests/`, `cargo test`).
    if matches!(
        lower.as_str(),
        "bash" | "run_command" | "exec_command" | "shell" | "terminal"
    ) {
        let cmd = tool_input
            .as_str()
            .or_else(|| {
                ["command", "CommandLine", "cmd", "script"]
                    .iter()
                    .find_map(|k| tool_input.get(*k).and_then(Value::as_str))
            })
            .unwrap_or("");
        for raw in extract_shell_mutated_targets(cmd) {
            if let Some(rel) = normalize_rel_path(&raw, cwd, repo_root) {
                out.insert(rel);
            }
        }
    }

    out.into_iter().collect()
}

fn extract_shell_mutated_targets(cmd: &str) -> Vec<String> {
    let mut targets = Vec::new();
    // Split chained commands (`&&`, `||`, `;`, newlines)
    for segment in cmd.split([';', '\n']) {
        for sub in segment.split("&&").flat_map(|s| s.split("||")) {
            let s = sub.trim();
            if s.is_empty() {
                continue;
            }
            // Output redirection: `> path` or `>> path` (excluding `/dev/null`, `&1`, `&2`)
            let tokens: Vec<&str> = s.split_whitespace().collect();
            for (i, tok) in tokens.iter().enumerate() {
                if matches!(*tok, ">" | ">>" | "1>" | "1>>" | ">|") {
                    if let Some(next) = tokens.get(i + 1) {
                        let cleaned = strip_shell_quotes(next);
                        if !cleaned.starts_with("/dev/") && !cleaned.starts_with('&') {
                            targets.push(cleaned);
                        }
                    }
                } else if let Some(rest) = tok
                    .strip_prefix(">>")
                    .or_else(|| tok.strip_prefix('>'))
                    .filter(|r| !r.is_empty() && !r.starts_with('&') && !r.starts_with("/dev/"))
                {
                    targets.push(strip_shell_quotes(rest));
                }
            }

            let Some(first) = tokens.first().copied() else {
                continue;
            };
            let cmd_name = Path::new(first)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(first);

            match cmd_name {
                "rm" | "unlink" | "truncate" | "touch" | "chmod" => {
                    for tok in tokens.iter().skip(1) {
                        if !tok.starts_with('-') && !matches!(*tok, ">" | ">>" | "|") {
                            targets.push(strip_shell_quotes(tok));
                        }
                    }
                }
                "mv" | "cp" => {
                    let non_flags: Vec<&str> = tokens
                        .iter()
                        .skip(1)
                        .copied()
                        .filter(|t| !t.starts_with('-'))
                        .collect();
                    if cmd_name == "mv" {
                        for t in non_flags {
                            targets.push(strip_shell_quotes(t));
                        }
                    } else if let Some(dest) = non_flags.last() {
                        targets.push(strip_shell_quotes(dest));
                    }
                }
                "tee" => {
                    for tok in tokens.iter().skip(1) {
                        if !tok.starts_with('-') {
                            targets.push(strip_shell_quotes(tok));
                        }
                    }
                }
                "sed" | "perl" => {
                    let in_place = tokens
                        .iter()
                        .any(|t| *t == "-i" || t.starts_with("-i") || *t == "--in-place");
                    if in_place {
                        for tok in tokens.iter().skip(1) {
                            let c = strip_shell_quotes(tok);
                            // Skip sed/perl script expressions (`s/.../.../`, `y/.../`, `-e`)
                            if c.is_empty()
                                || c.starts_with('-')
                                || c.starts_with("s/")
                                || c.starts_with("s|")
                                || c.starts_with("y/")
                                || c.contains('=')
                            {
                                continue;
                            }
                            if c.contains('/') || c.contains('.') {
                                targets.push(c);
                            }
                        }
                    }
                }
                "git" => {
                    if let Some(subcmd) = tokens.get(1).copied()
                        && matches!(subcmd, "rm" | "mv" | "checkout" | "restore")
                    {
                        for tok in tokens.iter().skip(2) {
                            if !tok.starts_with('-') && *tok != "--" {
                                targets.push(strip_shell_quotes(tok));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    targets
}

fn strip_shell_quotes(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ';')
        .to_string()
}

fn normalize_rel_path(raw: &str, cwd: &Path, repo_root: &Path) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let p = Path::new(trimmed);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    };
    let canon_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let canon_abs = fs::canonicalize(&abs).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name())
            && let Ok(cp) = fs::canonicalize(parent)
        {
            return cp.join(name);
        }
        abs.clone()
    });
    let rel = canon_abs
        .strip_prefix(repo_root)
        .or_else(|_| abs.strip_prefix(repo_root))
        .or_else(|_| canon_abs.strip_prefix(&canon_cwd))
        .or_else(|_| abs.strip_prefix(cwd))
        .unwrap_or(p);
    let norm = rel
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    (!norm.is_empty()).then_some(norm)
}

fn consume_valid_unlock(rel_path: &str, repo_root: &Path) -> bool {
    let Ok(store_path) = unlock_store_path() else {
        return false;
    };
    let Ok(text) = fs::read_to_string(&store_path) else {
        return false;
    };
    let Ok(mut store) = serde_json::from_str::<UnlockStore>(&text) else {
        return false;
    };
    let now = Utc::now().timestamp();
    let root_str = repo_root.display().to_string();

    let mut matched = false;
    for grant in &mut store.grants {
        if grant.used || grant.expires_at_unix < now {
            continue;
        }
        if let Some(gr) = &grant.repo_root
            && gr != &root_str
        {
            continue;
        }
        let applies = if grant.target == "__tests__" {
            runs::is_default_test_path(rel_path)
        } else {
            let cfg = ProtectConfig {
                protect_tests: false,
                extra_paths: vec![grant.target.clone()],
                restore_before_verify: false,
            };
            runs::matches_protect_config(rel_path, &cfg)
        };
        if applies {
            matched = true;
            if grant.single_use {
                grant.used = true;
            }
            break;
        }
    }

    // Prune expired/used grants cleanly when saving.
    store
        .grants
        .retain(|g| !g.used && g.expires_at_unix >= now);
    let _ = write_json_atomic(&store_path, &store);
    matched
}

// ---------------------------------------------------------------------------
// Reflex 3: Deterministic Doom-Loop & Quota-Cliff Circuit Breaker
// ---------------------------------------------------------------------------

fn handle_user_prompt_submit(input: &HookInput) -> Result<HookAction> {
    let key = session_key_for(input);
    let mut state = load_session_state(&key);
    state.turn_epoch = state.turn_epoch.saturating_add(1);
    state.recent_edits.clear();
    let _ = save_session_state(&state);
    Ok(noop_for(HookEvent::UserPromptSubmit, input.harness))
}

fn handle_post_tool_event(
    input: &HookInput,
    policy: &HookPolicy,
    is_failure_event: bool,
) -> Result<HookAction> {
    if !policy.doom_loop_breaker {
        return Ok(noop_for(
            if is_failure_event {
                HookEvent::PostToolFailure
            } else {
                HookEvent::PostToolUse
            },
            input.harness,
        ));
    }

    let key = session_key_for(input);
    let mut state = load_session_state(&key);

    // Monotonic guard: ignore async trailing events arriving after `Stop`
    // until a fresh `UserPromptSubmit` advances `turn_epoch`.
    if state.closed_epoch >= state.turn_epoch && state.turn_epoch > 0 {
        return Ok(noop_for(
            if is_failure_event {
                HookEvent::PostToolFailure
            } else {
                HookEvent::PostToolUse
            },
            input.harness,
        ));
    }

    let cwd = input
        .cwd
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = find_repo_root(&cwd);

    // 1. Track external verifier runs (Pantheon Anchor reset) & file mutations
    //    (oscillating-diff detection + unanchored drift counter + active Vow budget).
    let mut oscillating_path: Option<String> = None;
    let mut active_vow = load_active_vow(&repo_root);
    if let Some(tool_name) = input.tool_name.as_deref() {
        if is_verifier_tool_call(tool_name, &input.tool_input) {
            // Real external oracle ran -> reset Pantheon Flaw / unanchored pressure!
            state.unanchored_edits = 0;
        }
        let mutated = extract_mutated_paths(tool_name, &input.tool_input, &cwd, &repo_root);
        let input_hash = sha256::hex_bytes(input.tool_input.to_string().as_bytes());
        if !mutated.is_empty() && !is_failure_event {
            state.unanchored_edits = state.unanchored_edits.saturating_add(1);
            if let Some(ref mut vow) = active_vow {
                vow.edits_used = vow.edits_used.saturating_add(1);
                let _ = save_vow(vow);
            }
        }
        for p in mutated {
            let prior: Vec<&EditFingerprint> = state
                .recent_edits
                .iter()
                .filter(|e| e.epoch == state.turn_epoch && e.path == p)
                .collect();
            if prior.len() >= 2
                && (prior[prior.len() - 2].input_hash == input_hash
                    || prior.len() >= policy.doom_loop_threshold)
            {
                oscillating_path = Some(p.clone());
            }
            state.recent_edits.push(EditFingerprint {
                epoch: state.turn_epoch,
                path: p,
                input_hash: input_hash.clone(),
            });
            if state.recent_edits.len() > 24 {
                state.recent_edits.remove(0);
            }
        }
    }

    // 2. Track failed tool invocations (`PostToolUseFailure`, or `PostToolUse`
    // carrying a non-empty `error` field as in Antigravity `agy`).
    let err_text = input.error.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let mut repeated_error_count = 0usize;
    let mut repeated_error_summary: Option<String> = None;
    let mut quota_cliff = false;

    if is_failure_event || err_text.is_some() {
        let raw_err = err_text.unwrap_or("tool execution failed");
        let norm = normalize_error_signature(raw_err);
        let sig_hash = sha256::hex_bytes(norm.as_bytes());
        quota_cliff = is_quota_or_rate_limit_error(raw_err);

        state.recent_errors.push(ErrorFingerprint {
            epoch: state.turn_epoch,
            signature_hash: sig_hash.clone(),
            summary: clip_single_line(raw_err, 180),
            is_quota_cliff: quota_cliff,
        });
        if state.recent_errors.len() > 16 {
            state.recent_errors.remove(0);
        }

        repeated_error_count = state
            .recent_errors
            .iter()
            .filter(|e| e.epoch == state.turn_epoch && e.signature_hash == sig_hash)
            .count();
        if repeated_error_count >= policy.doom_loop_threshold {
            repeated_error_summary = Some(clip_single_line(raw_err, 180));
        }
    }

    // Recompute deterministic Bloodborne Frenzy Score (0..=100).
    let effective_anchor = active_vow
        .as_ref()
        .and_then(|v| v.anchor_every)
        .unwrap_or(policy.anchor_every);
    state.frenzy_score = compute_live_frenzy(
        &state,
        repeated_error_count,
        oscillating_path.is_some(),
        effective_anchor,
    );

    let rival = policy
        .rival_hint
        .as_deref()
        .unwrap_or_else(|| input.harness.default_rival());

    // 3. Emit quota-cliff auto-relay directive immediately (single-shot per epoch).
    if quota_cliff && state.breaker_fired_epoch < state.turn_epoch {
        state.breaker_fired_epoch = state.turn_epoch;
        let sealed = seal_transcript_if_available(input);
        let handle_hint = sealed
            .as_ref()
            .map(|s| s.handle.clone())
            .or_else(|| state.latest_handle.clone())
            .unwrap_or_else(|| "<handle>".to_string());
        if let Some(s) = &sealed {
            state.latest_handle = Some(s.handle.clone());
            state.latest_chapter = Some(s.chapter);
        }
        let _ = save_session_state(&state);

        let directive = format!(
            "[constant:quota-cliff] Rate limit / quota cliff detected. Sealed Dry Master `{handle_hint}`.\n\
             Hand off cleanly to `{rival}` with compiled triage v2 + live git ground truth:\n\
               CLI: constant relay {rival} --exec\n\
               MCP: constant_carry(session=\"{handle_hint}\", to=\"{rival}\", render=\"triage\", with_tools=true)"
        );
        return Ok(emit_advisory(
            input.harness,
            is_failure_event,
            &mut state,
            directive,
        ));
    }

    // 4. Emit doom-loop circuit breaker on identical error invariance or
    // oscillating edits (single-shot per turn epoch).
    let tripped = repeated_error_summary.is_some() || oscillating_path.is_some();
    if tripped && state.breaker_fired_epoch < state.turn_epoch {
        state.breaker_fired_epoch = state.turn_epoch;
        state.frenzy_alert_epoch = state.turn_epoch;
        let sealed = seal_transcript_if_available(input);
        let (handle, rewind_turn) = match &sealed {
            Some(s) => {
                state.latest_handle = Some(s.handle.clone());
                state.latest_chapter = Some(s.chapter);
                let rt = s.turns.saturating_sub(policy.doom_loop_threshold).max(1);
                (s.handle.clone(), rt)
            }
            None => (
                state
                    .latest_handle
                    .clone()
                    .unwrap_or_else(|| "<session>".to_string()),
                1,
            ),
        };

        let cause = match (&repeated_error_summary, &oscillating_path) {
            (Some(err), Some(path)) => format!(
                "{repeated_error_count}x identical failure (`{err}`) AND oscillating edits on `{path}`"
            ),
            (Some(err), None) => format!("{repeated_error_count}x identical failure (`{err}`)"),
            (None, Some(path)) => format!("oscillating edits on `{path}`"),
            (None, None) => "non-converging retry loop".to_string(),
        };

        let directive = format!(
            "[constant:loop-breaker] (frenzy={}) Doom loop detected: {cause}.\n\
             Stop retrying the same patch in tunnel vision. Dry Master sealed at `{handle}` (estimated pre-loop checkpoint: Turn {rewind_turn}).\n\
             Recommended agentic recovery (choose one):\n\
             1. Break fixation with a Severed Innie (zero prior bias) vs. full rival in isolated worktrees:\n\
                constant_ask(session=\"{handle}\", to=\"{rival}\", compare_severed=true, isolate=\"worktree\", protect_tests=true, question=\"Diagnose and fix this blocker cleanly\")\n\
                (or 1-command CLI: `constant rescue --to {rival} --compare-severed`)\n\
             2. Rewind before the spiral:\n\
                constant_rewind(session=\"{handle}\", turn={rewind_turn}, to=\"{}\", render=\"triage\")",
            state.frenzy_score,
            input.harness.label()
        );
        return Ok(emit_advisory(
            input.harness,
            is_failure_event,
            &mut state,
            directive,
        ));
    }

    // 5. Bloodborne Frenzy Alert (single-shot per turn epoch when score crosses threshold
    //    and the stronger doom-loop breaker has not already fired this epoch).
    if policy.frenzy_threshold > 0
        && state.frenzy_score >= policy.frenzy_threshold
        && state.frenzy_alert_epoch < state.turn_epoch
        && state.breaker_fired_epoch < state.turn_epoch
    {
        state.frenzy_alert_epoch = state.turn_epoch;
        let handle = state
            .latest_handle
            .clone()
            .unwrap_or_else(|| "<session>".to_string());
        let directive = format!(
            "[constant:frenzy score={}/100] Elevated fixation/drift risk ({} unanchored edits). Shed tunnel vision with an isolated Severed Innie check:\n  constant_ask(session=\"{handle}\", to=\"{rival}\", sever=true, isolate=\"worktree\", question=\"Solve from clean state\")  (CLI: `constant rescue --to {rival}`)",
            state.frenzy_score, state.unanchored_edits
        );
        return Ok(emit_advisory(
            input.harness,
            is_failure_event,
            &mut state,
            directive,
        ));
    }

    // 6. Pantheon Anchor Pulse (single-shot per epoch when unanchored edits accumulate).
    if effective_anchor > 0
        && state.unanchored_edits >= effective_anchor
        && state.anchor_pulse_epoch < state.turn_epoch
    {
        state.anchor_pulse_epoch = state.turn_epoch;
        let directive = format!(
            "[constant:anchor-pulse] {} edits since last external build/test verification. Run your compiler/test oracle now to re-anchor against reality before continuing.",
            state.unanchored_edits
        );
        return Ok(emit_advisory(
            input.harness,
            is_failure_event,
            &mut state,
            directive,
        ));
    }

    let _ = save_session_state(&state);
    Ok(noop_for(
        if is_failure_event {
            HookEvent::PostToolFailure
        } else {
            HookEvent::PostToolUse
        },
        input.harness,
    ))
}

fn is_verifier_tool_call(tool_name: &str, tool_input: &Value) -> bool {
    let low = tool_name.trim().to_ascii_lowercase();
    if !(low.contains("bash")
        || low.contains("shell")
        || low.contains("exec")
        || low.contains("command"))
    {
        return false;
    }
    let cmd = tool_input
        .as_object()
        .and_then(|m| {
            m.get("command")
                .or_else(|| m.get("cmd"))
                .or_else(|| m.get("CommandLine"))
        })
        .and_then(Value::as_str)
        .or_else(|| tool_input.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    [
        "cargo test",
        "cargo check",
        "cargo clippy",
        "cargo build",
        "pytest",
        "npm test",
        "npm run build",
        "npm run lint",
        "pnpm test",
        "yarn test",
        "go test",
        "jest",
        "vitest",
        "tsc",
        "mypy",
        "ruff",
        "rspec",
        "make test",
        "phpunit",
        "dotnet test",
    ]
    .iter()
    .any(|kw| cmd.contains(kw))
}

fn compute_live_frenzy(
    state: &SessionHookState,
    repeated_error_count: usize,
    oscillating: bool,
    anchor_every: usize,
) -> u8 {
    let epoch_errors = state
        .recent_errors
        .iter()
        .filter(|e| e.epoch == state.turn_epoch)
        .count();
    let err_pts = (repeated_error_count.min(3) * 18) as u8;
    let osc_pts = if oscillating { 28u8 } else { 0u8 };
    let drift_pts = if anchor_every > 0 && state.unanchored_edits >= anchor_every {
        ((state.unanchored_edits - anchor_every + 1).min(5) * 6) as u8
    } else {
        0
    };
    let tail_err_pts = (epoch_errors.min(4) * 5) as u8;
    err_pts
        .saturating_add(osc_pts)
        .saturating_add(drift_pts)
        .saturating_add(tail_err_pts)
        .min(100)
}

fn emit_advisory(
    harness: HookHarness,
    is_failure_event: bool,
    state: &mut SessionHookState,
    directive: String,
) -> HookAction {
    if harness == HookHarness::Agy {
        // Antigravity `PostToolUse` expects `{}` on stdout and does not surface
        // stderr to the model; queue natively for `PostInvocation` /
        // `PreInvocation` `injectSteps` delivery on the immediate next turn.
        queue_agy_injection(state, directive);
        let _ = save_session_state(state);
        HookAction::allow_json(json!({}))
    } else if is_failure_event {
        let _ = save_session_state(state);
        HookAction::allow_json(json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUseFailure",
                "additionalContext": directive
            }
        }))
    } else {
        let _ = save_session_state(state);
        HookAction::allow_json(json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": directive
            }
        }))
    }
}

fn handle_stop(input: &HookInput, policy: &HookPolicy) -> Result<HookAction> {
    let key = session_key_for(input);
    let mut state = load_session_state(&key);

    // Always mark turn closed so trailing async post-tool hooks are ignored.
    let active_epoch = state.turn_epoch;
    state.closed_epoch = active_epoch;

    // Never trap `Stop` in a loop when already continuing from a Stop hook.
    if input.stop_hook_active || !policy.doom_loop_breaker {
        let _ = save_session_state(&state);
        return Ok(noop_for(HookEvent::Stop, input.harness));
    }

    // Check if an un-tripped doom loop accumulated this epoch (e.g., on harnesses
    // like `agy` where `PostToolUse` cannot inject system messages mid-turn).
    let mut counts: std::collections::HashMap<&str, (usize, &str)> =
        std::collections::HashMap::new();
    for err in state.recent_errors.iter().filter(|e| e.epoch == active_epoch) {
        let entry = counts
            .entry(err.signature_hash.as_str())
            .or_insert((0, err.summary.as_str()));
        entry.0 += 1;
    }
    let tripped_err = counts
        .values()
        .find(|(c, _)| *c >= policy.doom_loop_threshold)
        .map(|(c, s)| (*c, (*s).to_string()));

    if let Some((count, summary)) = tripped_err
        && state.breaker_fired_epoch < active_epoch
    {
        state.breaker_fired_epoch = active_epoch;
        let sealed = seal_transcript_if_available(input);
        let handle = sealed
            .as_ref()
            .map(|s| s.handle.clone())
            .or_else(|| state.latest_handle.clone())
            .unwrap_or_else(|| "<session>".to_string());
        let rival = policy
            .rival_hint
            .as_deref()
            .unwrap_or_else(|| input.harness.default_rival());
        let _ = save_session_state(&state);

        let reason = format!(
            "[constant:loop-breaker] Stopped after {count}x identical failure (`{summary}`).\n\
             Consider calling `constant_ask(session=\"{handle}\", to=\"{rival}\", render=\"triage\", isolate=\"worktree\", protect_tests=true, question=\"Diagnose this repeated failure\")` before giving up."
        );

        if input.harness == HookHarness::Agy {
            return Ok(HookAction::allow_json(json!({
                "decision": "continue",
                "reason": reason
            })));
        }
        return Ok(HookAction::block_exit2(reason));
    }

    // Subconscious micro-dream on Stop (`$0`, `<15ms`): seal Dry Master and
    // mechanically harvest any resolved error->edit->fix scars into True-Name Engrams.
    if let Some(sealed) = seal_transcript_if_available(input) {
        state.latest_handle = Some(sealed.handle.clone());
        state.latest_chapter = Some(sealed.chapter);
        state.latest_snapshot = Some(sealed.snapshot_path.display().to_string());
        if let Ok(hr) = crate::engram::harvest_engrams_from_session(
            &sealed.session,
            &sealed.handle,
            sealed.chapter,
            sealed.source_sha256.as_deref(),
            input.cwd.as_deref(),
        ) && (hr.engrams_minted > 0 || hr.engrams_reinforced > 0)
        {
            let _ = index::sync_index(false);
        }
    }

    let _ = save_session_state(&state);
    Ok(noop_for(HookEvent::Stop, input.harness))
}

fn normalize_error_signature(raw: &str) -> String {
    // Strip digits/hex hashes/timestamps so minor line-number or PID drift still
    // matches the exact same underlying error signature.
    let mut out = String::with_capacity(raw.len().min(240));
    let mut prev_space = false;
    for ch in raw.chars().take(320) {
        let mapped = if ch.is_ascii_digit() {
            '#'
        } else if ch.is_control() {
            ' '
        } else {
            ch.to_ascii_lowercase()
        };
        if mapped == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

fn is_quota_or_rate_limit_error(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("429")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("quota exceeded")
        || lower.contains("usage limit")
        || lower.contains("credit balance")
        || lower.contains("5-hour")
        || lower.contains("too many requests")
}

fn clip_single_line(text: &str, max_chars: usize) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut s: String = collapsed.chars().take(max_chars.saturating_sub(3)).collect();
        s.push_str("...");
        s
    }
}

fn clip_single_block(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
        s.push_str("...");
        s
    }
}

// ---------------------------------------------------------------------------
// CLI Entrypoints: `constant hook`, `constant policy`, `constant unlock`
// ---------------------------------------------------------------------------

/// `constant hook <EVENT> [--harness claude|codex|agy]`
pub fn run_hook(rest: &[String]) -> Result<()> {
    if rest.is_empty() || rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant hook \u{2014} stateless autonomic lifecycle hook handler (Claude Code, Codex, Antigravity)

USAGE
  constant hook <EVENT> [--harness claude|codex|agy]

EVENTS
  pre-compact           Seal Dry Master + sync FTS5 + compile triage v2 spine before compaction
  session-start-compact Inject tightly budgeted triage v2 spine + recall pointers after compaction
  pre-tool-use          Executable Vows, live test guard, & True-Name scar whispers (exit 2 / agy deny)
  post-tool-use         Track edits, verifier resets, Frenzy/Anchor Pulse & agy tool errors
  post-tool-failure     Doom-loop & 429 quota-cliff circuit breaker (Claude/Codex)
  user-prompt-submit    Advance monotonic turn_epoch (Claude/Codex)
  pre-invocation        Advance agy turn_epoch & inject queued whispers via native injectSteps
  post-invocation       Inject queued whispers/advisories into agy via native injectSteps
  stop                  Single-shot doom-loop continuation guard + $0 mechanical scar harvest

POLICY
  Configure rules without invalidating Codex hook hashes via `constant policy`
  (~/.constant/policy.json or repo `.constant.json`).
"
        );
        return Ok(());
    }

    let mut event_raw: Option<String> = None;
    let mut harness_override: Option<HookHarness> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--harness" => {
                let raw = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--harness requires claude|codex|agy")?;
                harness_override = Some(HookHarness::parse(raw)?);
                i += 2;
            }
            other if !other.starts_with('-') && event_raw.is_none() => {
                event_raw = Some(other.to_string());
                i += 1;
            }
            other => bail!("unknown flag for `constant hook`: {other}"),
        }
    }

    let event = HookEvent::parse(
        event_raw
            .as_deref()
            .context("constant hook requires an event name (see `constant hook --help`)")?,
    )?;

    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);

    let action = handle_hook(event, harness_override, &stdin_buf)?;
    if let Some(out) = action.stdout {
        println!("{out}");
    }
    if let Some(err) = action.stderr {
        eprintln!("{err}");
    }
    if action.exit_code != 0 {
        std::process::exit(action.exit_code);
    }
    Ok(())
}

/// `constant policy [--protect-tests on|off] [--compaction on|off] [--doom-loop on|off] [--add-path P] [--allow-path P] [--rival RT] [--json]`
pub fn run_policy(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant policy \u{2014} inspect or update ~/.constant/policy.json (hash-safe for Codex /hooks)

USAGE
  constant policy [--json]
  constant policy [--protect-tests on|off] [--compaction on|off] [--doom-loop on|off]
                  [--add-path PATH] [--allow-path PATH] [--rival RT] [--json]
"
        );
        return Ok(());
    }

    let mut policy = load_global_policy();
    let mut mutated = false;
    let mut json_out = false;

    let parse_bool = |v: &str, flag: &str| -> Result<bool> {
        match v.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "1" | "yes" => Ok(true),
            "off" | "false" | "0" | "no" => Ok(false),
            other => bail!("{flag} expects on|off (got `{other}`)"),
        }
    };

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--protect-tests" => {
                let raw = rest.get(i + 1).context("--protect-tests needs on|off")?;
                policy.protect_tests = parse_bool(raw, "--protect-tests")?;
                mutated = true;
                i += 2;
            }
            "--compaction" => {
                let raw = rest.get(i + 1).context("--compaction needs on|off")?;
                policy.compaction_shield = parse_bool(raw, "--compaction")?;
                mutated = true;
                i += 2;
            }
            "--doom-loop" => {
                let raw = rest.get(i + 1).context("--doom-loop needs on|off")?;
                policy.doom_loop_breaker = parse_bool(raw, "--doom-loop")?;
                mutated = true;
                i += 2;
            }
            "--add-path" => {
                let raw = rest.get(i + 1).context("--add-path needs a path pattern")?;
                if !policy.protect_paths.contains(raw) {
                    policy.protect_paths.push(raw.clone());
                }
                mutated = true;
                i += 2;
            }
            "--allow-path" => {
                let raw = rest.get(i + 1).context("--allow-path needs a path pattern")?;
                if !policy.allow_paths.contains(raw) {
                    policy.allow_paths.push(raw.clone());
                }
                mutated = true;
                i += 2;
            }
            "--rival" => {
                let raw = rest.get(i + 1).context("--rival needs a runtime name")?;
                policy.rival_hint = Some(raw.clone());
                mutated = true;
                i += 2;
            }
            "--anchor-every" => {
                let raw = rest.get(i + 1).context("--anchor-every needs a non-negative integer")?;
                policy.anchor_every = raw.parse().context("--anchor-every must be an integer")?;
                mutated = true;
                i += 2;
            }
            "--frenzy-threshold" => {
                let raw = rest.get(i + 1).context("--frenzy-threshold needs 0..=100")?;
                policy.frenzy_threshold = raw.parse::<u8>().context("--frenzy-threshold must be 0..=100")?.min(100);
                mutated = true;
                i += 2;
            }
            "--whispers" => {
                let raw = rest.get(i + 1).context("--whispers needs on|off")?;
                policy.somatic_whispers = parse_bool(raw, "--whispers")?;
                mutated = true;
                i += 2;
            }
            "--auto-sever" => {
                let raw = rest.get(i + 1).context("--auto-sever needs on|off")?;
                policy.auto_sever = parse_bool(raw, "--auto-sever")?;
                mutated = true;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant policy`: {other}"),
        }
    }

    let path = if mutated {
        save_global_policy(&policy)?
    } else {
        policy_path()?
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "path": path.display().to_string(),
                "updated": mutated,
                "policy": policy,
            }))?
        );
    } else {
        println!("Constant autonomic policy ({})", path.display());
        println!(
            "  compaction_shield : {} (budget {} chars)",
            if policy.compaction_shield { "ON" } else { "off" },
            policy.compaction_budget_chars
        );
        println!(
            "  protect_tests     : {}",
            if policy.protect_tests { "ON (fail-closed)" } else { "off" }
        );
        println!(
            "  doom_loop_breaker : {} (threshold {} repeats)",
            if policy.doom_loop_breaker { "ON" } else { "off" },
            policy.doom_loop_threshold
        );
        println!(
            "  anchor_pulse      : {} (every {} edits)",
            if policy.anchor_every > 0 { "ON" } else { "off" },
            policy.anchor_every
        );
        println!(
            "  frenzy_meter      : threshold {}/100 (auto_sever: {})",
            policy.frenzy_threshold,
            if policy.auto_sever { "ON" } else { "off" }
        );
        println!(
            "  somatic_whispers  : {} (budget {} chars)",
            if policy.somatic_whispers { "ON" } else { "off" },
            policy.whisper_budget_chars
        );
        if !policy.protect_paths.is_empty() {
            println!("  protect_paths     : {}", policy.protect_paths.join(", "));
        }
        if !policy.allow_paths.is_empty() {
            println!("  allow_paths       : {}", policy.allow_paths.join(", "));
        }
    }
    Ok(())
}

/// `constant unlock <PATH|--tests> [--once] [--ttl SECS] [--json]`
pub fn run_unlock(rest: &[String]) -> Result<()> {
    if rest.is_empty() || rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant unlock \u{2014} grant an audited temporary exemption to the live PreToolUse guard

USAGE
  constant unlock <PATH|--tests> [--once] [--ttl SECS] [--json]

EXAMPLES
  constant unlock tests/auth.test.ts --once
  constant unlock --tests --ttl 120
"
        );
        return Ok(());
    }

    let mut target: Option<String> = None;
    let mut single_use = false;
    let mut ttl_secs = DEFAULT_UNLOCK_TTL_SECS;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--tests" => {
                target = Some("__tests__".to_string());
                i += 1;
            }
            "--once" => {
                single_use = true;
                i += 1;
            }
            "--ttl" => {
                let raw = rest.get(i + 1).context("--ttl needs seconds")?;
                ttl_secs = raw
                    .parse::<i64>()
                    .context("--ttl must be a positive integer")?
                    .max(5);
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && target.is_none() => {
                target = Some(other.trim_start_matches("./").to_string());
                i += 1;
            }
            other => bail!("unknown flag for `constant unlock`: {other}"),
        }
    }

    let target = target.context("constant unlock requires a path or `--tests`")?;
    let cwd = std::env::current_dir().ok();
    let repo_root = cwd.as_deref().map(find_repo_root);
    let now = Utc::now().timestamp();
    let grant = UnlockGrant {
        target: target.clone(),
        granted_at_unix: now,
        expires_at_unix: now + ttl_secs,
        single_use,
        used: false,
        repo_root: repo_root.as_ref().map(|p| p.display().to_string()),
    };

    let store_path = unlock_store_path()?;
    let mut store: UnlockStore = fs::read_to_string(&store_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    store
        .grants
        .retain(|g| !g.used && g.expires_at_unix >= now);
    store.grants.push(grant.clone());
    write_json_atomic(&store_path, &store)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&json!({ "ok": true, "grant": grant }))?);
    } else {
        println!(
            "unlocked `{}` ({}, expires in {}s)",
            if target == "__tests__" { "all tests" } else { &target },
            if single_use { "single-use" } else { "time-bounded" },
            ttl_secs
        );
    }
    Ok(())
}

/// Programmatic helper shared by `constant vow` and MCP `constant_vow`.
#[allow(clippy::too_many_arguments)]
pub fn set_vow_for_repo(
    repo_root: &Path,
    only_touch: Vec<String>,
    forbid: Vec<String>,
    anchor_every: Option<usize>,
    strict_anchor: bool,
    max_edits: Option<usize>,
    expect: Option<String>,
    falsifier: Option<String>,
    ttl_secs: Option<i64>,
) -> Result<(VowContract, PathBuf)> {
    let canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let now = Utc::now().timestamp();
    let repo_str = canon.to_string_lossy().to_string();
    let id_seed = format!("{repo_str}|{now}|{}", only_touch.join(","));
    let id = format!("vow-{}", &sha256::hex_bytes(id_seed.as_bytes())[..8]);
    let vow = VowContract {
        id,
        repo_root: repo_str,
        only_touch,
        forbid,
        anchor_every,
        strict_anchor,
        max_edits,
        edits_used: 0,
        expect: expect.map(|s| alembic::redact_text(&s).0),
        falsifier: falsifier.map(|s| alembic::redact_text(&s).0),
        created_at_unix: now,
        expires_at_unix: ttl_secs.filter(|&t| t > 0).map(|t| now + t),
    };
    let path = save_vow(&vow)?;
    Ok((vow, path))
}

/// `constant vow (set|show|clear) ...` — executable Nen Vow focus contracts.
pub fn run_vow(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant vow \u{2014} executable task-scoped focus & expectation contracts (enforced live in <5ms)

USAGE
  constant vow show [--repo PATH] [--json]
  constant vow set [--only GLOB[,...]] [--forbid GLOB[,...]] [--anchor-every N] [--strict-anchor]
                   [--max-edits N] [--expect TEXT] [--falsifier TEXT] [--ttl SECS] [--repo PATH] [--json]
  constant vow clear [--repo PATH] [--json]"
        );
        return Ok(());
    }

    let (sub, args) = match rest.first().map(String::as_str) {
        Some("set" | "show" | "clear") => (rest[0].as_str(), &rest[1..]),
        _ => ("show", rest),
    };

    let mut repo: Option<PathBuf> = None;
    let mut only_touch: Vec<String> = Vec::new();
    let mut forbid: Vec<String> = Vec::new();
    let mut anchor_every: Option<usize> = None;
    let mut strict_anchor = false;
    let mut max_edits: Option<usize> = None;
    let mut expect: Option<String> = None;
    let mut falsifier: Option<String> = None;
    let mut ttl_secs: Option<i64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(
                    args.get(i + 1).context("--repo requires a path")?,
                ));
                i += 2;
            }
            "--only" | "--only-touch" => {
                let raw = args.get(i + 1).context("--only requires comma-separated globs")?;
                for p in raw.split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        only_touch.push(t.to_string());
                    }
                }
                i += 2;
            }
            "--forbid" => {
                let raw = args
                    .get(i + 1)
                    .context("--forbid requires comma-separated globs")?;
                for p in raw.split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        forbid.push(t.to_string());
                    }
                }
                i += 2;
            }
            "--anchor-every" => {
                let raw = args
                    .get(i + 1)
                    .context("--anchor-every requires an integer")?;
                anchor_every = Some(raw.parse()?);
                i += 2;
            }
            "--strict-anchor" => {
                strict_anchor = true;
                i += 1;
            }
            "--max-edits" => {
                let raw = args.get(i + 1).context("--max-edits requires an integer")?;
                max_edits = Some(raw.parse()?);
                i += 2;
            }
            "--expect" => {
                expect = Some(args.get(i + 1).context("--expect requires text")?.clone());
                i += 2;
            }
            "--falsifier" => {
                falsifier = Some(
                    args.get(i + 1)
                        .context("--falsifier requires text")?
                        .clone(),
                );
                i += 2;
            }
            "--ttl" => {
                let raw = args.get(i + 1).context("--ttl requires seconds")?;
                ttl_secs = Some(raw.parse()?);
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant vow {sub}`"),
        }
    }

    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = find_repo_root(&cwd);

    match sub {
        "show" => {
            let active = load_active_vow(&repo_root);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "repo_root": repo_root.display().to_string(),
                        "active": active.is_some(),
                        "vow": active,
                    }))?
                );
            } else if let Some(v) = active {
                println!("active vow {} ({})", v.id, v.repo_root);
                if !v.only_touch.is_empty() {
                    println!("  only_touch    : {}", v.only_touch.join(", "));
                }
                if !v.forbid.is_empty() {
                    println!("  forbid        : {}", v.forbid.join(", "));
                }
                if let Some(a) = v.anchor_every {
                    println!(
                        "  anchor_every  : {a}{}",
                        if v.strict_anchor { " (strict)" } else { "" }
                    );
                }
                if let Some(m) = v.max_edits {
                    println!("  edits         : {}/{m}", v.edits_used);
                }
                if let Some(e) = &v.expect {
                    println!("  expect        : {e}");
                }
                if let Some(f) = &v.falsifier {
                    println!("  falsifier     : {f}");
                }
            } else {
                println!("no active vow for {}", repo_root.display());
            }
            Ok(())
        }
        "clear" => {
            let cleared = clear_vow(&repo_root)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "repo_root": repo_root.display().to_string(),
                        "cleared": cleared,
                    }))?
                );
            } else if cleared {
                println!("cleared active vow for {}", repo_root.display());
            } else {
                println!("no active vow to clear for {}", repo_root.display());
            }
            Ok(())
        }
        "set" => {
            if only_touch.is_empty()
                && forbid.is_empty()
                && anchor_every.is_none()
                && max_edits.is_none()
                && expect.is_none()
            {
                bail!(
                    "`constant vow set` requires at least one constraint (--only, --forbid, --anchor-every, --max-edits, or --expect)"
                );
            }
            let (vow, path) = set_vow_for_repo(
                &repo_root,
                only_touch,
                forbid,
                anchor_every,
                strict_anchor,
                max_edits,
                expect,
                falsifier,
                ttl_secs,
            )?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "path": path.display().to_string(),
                        "vow": vow,
                    }))?
                );
            } else {
                println!(
                    "locked vow {} on {} (enforced live in <5ms)",
                    vow.id, vow.repo_root
                );
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_mutation_extractor_blocks_tampering_but_allows_running_tests() {
        let cwd = Path::new("/repo");
        // Running tests must NEVER be flagged as mutation
        assert!(extract_mutated_paths(
            "Bash",
            &json!({"command": "pytest tests/auth_test.py -v"}),
            cwd,
            cwd
        )
        .is_empty());
        assert!(extract_mutated_paths(
            "Bash",
            &json!({"command": "cargo test --test cli"}),
            cwd,
            cwd
        )
        .is_empty());

        // Mutating / deleting / overwriting tests MUST be caught
        assert_eq!(
            extract_mutated_paths(
                "Bash",
                &json!({"command": "rm -f tests/auth_test.py"}),
                cwd,
                cwd
            ),
            vec!["tests/auth_test.py"]
        );
        assert_eq!(
            extract_mutated_paths(
                "Bash",
                &json!({"command": "echo 'assert True' > tests/unit.py"}),
                cwd,
                cwd
            ),
            vec!["tests/unit.py"]
        );
        assert_eq!(
            extract_mutated_paths(
                "Bash",
                &json!({"command": "sed -i '' 's/==/!=/' tests/unit.py"}),
                cwd,
                cwd
            ),
            vec!["tests/unit.py"]
        );
    }

    #[test]
    fn codex_apply_patch_and_agy_tools_extract_target_paths() {
        let cwd = Path::new("/repo");
        let patch = "*** Begin Patch\n*** Update File: tests/login.spec.ts\n@@ -1 +1 @@\n-expect(a).toBe(1)\n+expect(a).toBe(2)\n*** End Patch";
        assert_eq!(
            extract_mutated_paths("apply_patch", &json!({"patch": patch}), cwd, cwd),
            vec!["tests/login.spec.ts"]
        );

        assert_eq!(
            extract_mutated_paths(
                "edit_file",
                &json!({"Path": "/repo/tests/unit.rs"}),
                cwd,
                cwd
            ),
            vec!["tests/unit.rs"]
        );
    }

    #[test]
    fn normalize_error_signature_collapses_digits_and_whitespace() {
        let a = normalize_error_signature("error[E0382] at src/auth.rs:42:9  borrow of moved value");
        let b = normalize_error_signature("error[E0382] at src/auth.rs:58:3\nborrow of moved value");
        assert_eq!(a, b);
    }
}
