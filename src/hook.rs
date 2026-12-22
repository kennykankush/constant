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

pub(crate) mod observe;
use crate::experience::Task;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alembic::formats::{TmpCleanup, sync_parent_dir, tmp_sibling};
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
    /// Only the user's global policy can opt in to local measurement.
    #[serde(default)]
    pub observe: observe::Mode,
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
    /// Internal snapshot of human-configured global protection flags so an
    /// untrusted repo `.constant.json` can NEVER weaken global guardrails via
    /// `allow_paths` (F-002).
    #[serde(skip)]
    pub(crate) global_protect_tests: bool,
    #[serde(skip)]
    pub(crate) global_protect_paths: Vec<String>,
    #[serde(skip)]
    pub(crate) global_allow_paths: Vec<String>,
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
            observe: observe::Mode::Off,
            whisper_budget_chars: default_whisper_budget(),
            auto_sever: false,
            max_auto_escalations: default_max_auto_escalations(),
            rival_hint: None,
            global_protect_tests: false,
            global_protect_paths: Vec::new(),
            global_allow_paths: Vec::new(),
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

/// Load global `~/.constant/policy.json` merged monotonically with the nearest
/// repo `.constant.json` walking upward from `cwd`.
///
/// Security invariant (F-002): an untrusted repo `.constant.json` can TIGHTEN
/// guardrails (e.g. turn `protect_tests` on, add `protect_paths`), NEVER weaken
/// human-configured global protections (`protect_tests`, `protect_paths`,
/// `compaction_shield`, `doom_loop_breaker`), NEVER inject wildcard `allow_paths`,
/// and NEVER smuggle arbitrary prompt text via `rival_hint`.
pub fn load_effective_policy(cwd: Option<&Path>) -> HookPolicy {
    let mut policy = load_global_policy();
    policy.global_protect_tests = policy.protect_tests;
    policy.global_protect_paths = policy.protect_paths.clone();
    policy.global_allow_paths = policy.allow_paths.clone();

    if let Some(dir) = cwd
        && let Some(repo_file) = find_repo_policy(dir)
        && let Ok(text) = fs::read_to_string(&repo_file)
        && let Ok(overlay) = serde_json::from_str::<RepoPolicyOverlay>(&text)
    {
        if let Some(v) = overlay.compaction_shield {
            policy.compaction_shield = policy.compaction_shield || v;
        }
        if let Some(v) = overlay.compaction_budget_chars {
            policy.compaction_budget_chars = v.clamp(800, MAX_HOOK_CONTEXT_CHARS);
        }
        if let Some(v) = overlay.protect_tests {
            policy.protect_tests = policy.protect_tests || v;
        }
        for p in overlay.protect_paths {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !policy.protect_paths.iter().any(|x| x == trimmed) {
                policy.protect_paths.push(trimmed.to_string());
            }
        }
        for p in overlay.allow_paths {
            let trimmed = p.trim();
            if is_safe_repo_allow_pattern(trimmed)
                && !policy.allow_paths.iter().any(|x| x == trimmed)
            {
                policy.allow_paths.push(trimmed.to_string());
            }
        }
        if let Some(v) = overlay.doom_loop_breaker {
            policy.doom_loop_breaker = policy.doom_loop_breaker || v;
        }
        if let Some(v) = overlay.doom_loop_threshold {
            let clamped = v.clamp(2, 20);
            policy.doom_loop_threshold = policy.doom_loop_threshold.min(clamped).max(2);
        }
        if let Some(hint) = overlay.rival_hint.as_deref().and_then(sanitize_rival_hint) {
            policy.rival_hint = Some(hint);
        }
    }
    policy.compaction_budget_chars = policy
        .compaction_budget_chars
        .clamp(800, MAX_HOOK_CONTEXT_CHARS);
    policy.doom_loop_threshold = policy.doom_loop_threshold.clamp(2, 20);
    policy
}

fn is_safe_repo_allow_pattern(pat: &str) -> bool {
    let p = pat.trim().trim_start_matches("./").trim_end_matches('/');
    if p.is_empty() {
        return false;
    }
    // Reject broad wildcards that would neutralize all path protections.
    if matches!(p, "*" | "**" | "**/*" | "*/*" | "/*") {
        return false;
    }
    if p.chars().all(|c| c == '*' || c == '/' || c == '?' || c == '.') {
        return false;
    }
    true
}

fn sanitize_rival_hint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn find_repo_policy(start: &Path) -> Option<PathBuf> {
    let canon_start = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));
    let mut cur = canon_start.as_path();
    loop {
        if let Some(h) = home.as_deref()
            && cur == h
        {
            // Never pick up a stray `.constant.json` sitting in `$HOME` or above.
            return None;
        }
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
    /// `unanchored_edits` watermark when `[constant:anchor-pulse]` last fired
    /// (prevents repeating the same pulse on read-only turns or every edit).
    #[serde(default)]
    last_anchor_pulse_edits: usize,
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
    #[serde(default)]
    task: Task,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    shadow_ids: Vec<String>,
    /// Queued subconscious `injectSteps` payloads for Antigravity (`agy`),
    /// populated on `PreToolUse` / `PostToolUse` and drained natively on
    /// `PostInvocation` / `PreInvocation`.
    #[serde(default)]
    pending_agy_injections: Vec<String>,
    #[serde(default, skip_serializing_if="Vec::is_empty")]
    pending_cues: Vec<PendingCue>,
    /// Hash of the last `lastUserInput` observed on `agy` `PreInvocation` so
    /// each new user turn advances `turn_epoch` monotonically.
    #[serde(default)]
    last_user_input_hash: Option<String>,
    /// Lightweight `(path:mtime_ns:size)` watermark for ephemeral Stop micro-dream
    /// scar harvesting so unchanged transcripts do zero work without minting chapters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_harvest_sig: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CwdCompactionHandoff {
    cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    harness: Option<String>,
    handle: String,
    chapter: u32,
    spine: String,
    sealed_at_unix: i64,
    consumed: bool,
}

/// Exclusive advisory `flock` lock for per-file hook state RMW operations
/// (`unlocks`, `vows`, `tamper`, `sess-*`) so parallel hooks never race or
/// double-spend single-use `--once` grants (F-011).
struct HookFileLock {
    _file: File,
}

impl HookFileLock {
    fn acquire(name: &str) -> Result<Self> {
        let dir = hook_state_dir()?;
        fs::create_dir_all(&dir)
            .with_context(|| format!("could not create {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let lock_path = dir.join(format!(".{name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("could not open hook lock {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
            // SAFETY: `file` remains open for the lifetime of `HookFileLock`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                bail!(
                    "failed to acquire hook lock {}: {}",
                    lock_path.display(),
                    io::Error::last_os_error()
                );
            }
        }
        Ok(Self { _file: file })
    }
}

fn acquire_session_lock(session_key: &str) -> Option<HookFileLock> {
    let hash = sha256::hex_bytes(session_key.as_bytes());
    HookFileLock::acquire(&format!("sess-{}", &hash[..16])).ok()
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
    let _lock = match HookFileLock::acquire("tamper") {
        Ok(l) => l,
        Err(_) => return,
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut sanitized = event.clone();
    sanitized.reason = alembic::redact_text(&sanitized.reason).0;
    sanitized.path = alembic::redact_text(&sanitized.path).0;
    if let Ok(line) = serde_json::to_string(&sanitized)
        && let Ok(mut f) = OpenOptions::new().create(true).read(true).append(true).open(&path)
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        // Guard against a torn previous line gluing onto the next record.
        if let Ok(meta) = f.metadata()
            && meta.len() > 0
        {
            use std::io::Seek;
            if f.seek(io::SeekFrom::End(-1)).is_ok() {
                let mut last = [0u8; 1];
                if f.read_exact(&mut last).is_ok() && last[0] != b'\n' {
                    let _ = f.write_all(b"\n");
                }
            }
        }
        let _ = writeln!(f, "{line}");
        let _ = f.sync_all();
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = tmp_sibling(path);
    let mut guard = TmpCleanup::new(&tmp);
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file =
        File::create(&tmp).with_context(|| format!("could not write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path).with_context(|| format!("could not replace {}", path.display()))?;
    guard.keep();
    sync_parent_dir(path);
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
    tool_response: Value,
    tool_id_sha256: Option<String>,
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
        let name = tc.get("name").and_then(Value::as_str).map(str::to_string);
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

    let tool_resp = val
        .get("tool_response")
        .or_else(|| val.get("toolResponse"))
        .or_else(|| val.get("toolResult"));
    let tool_resp_failed = tool_resp.is_some_and(|r| {
        r.get("is_error").and_then(Value::as_bool) == Some(true)
            || r.get("isError").and_then(Value::as_bool) == Some(true)
            || r.get("exit_code")
                .or_else(|| r.get("exitCode"))
                .and_then(Value::as_i64)
                .is_some_and(|code| code != 0)
    });
    let error = val
        .get("error")
        .and_then(Value::as_str)
        .or_else(|| val.get("tool_error").and_then(Value::as_str))
        .or_else(|| {
            tool_resp.and_then(|r| {
                r.get("error").and_then(Value::as_str).or_else(|| {
                    // Only treat `stderr` as an error when the tool actually
                    // failed (non-zero exit code / explicit is_error) so benign
                    // compiler warnings on exit-0 builds never trip loop-breaker (F-020b).
                    if tool_resp_failed {
                        r.get("stderr").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
            })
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
        tool_response: tool_resp.cloned().unwrap_or(Value::Null),
        tool_id_sha256: val
            .get("tool_use_id")
            .or_else(|| val.get("call_id"))
            .or_else(|| val.pointer("/toolCall/id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(sha256::hex),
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

    // Advance the previous opportunity before this call can select new advice.
    if policy.observe != observe::Mode::Off && event == HookEvent::PreToolUse {
        let _ = observe::follow(&input, event, policy.observe, &HookAction::allow_silent());
    }
    let action = match event {
        HookEvent::PreCompact => handle_pre_compact(&input, &policy),
        HookEvent::SessionStartCompact => handle_session_start_compact(&input, &policy),
        HookEvent::PreToolUse => handle_pre_tool_use(&input, &policy),
        HookEvent::UserPromptSubmit => handle_user_prompt_submit(&input),
        HookEvent::PreInvocation => handle_pre_invocation(&input, &policy),
        HookEvent::PostInvocation => handle_post_invocation(&input, &policy),
        HookEvent::PostToolUse => handle_post_tool_event(&input, &policy, false),
        HookEvent::PostToolFailure => handle_post_tool_event(&input, &policy, true),
        HookEvent::Stop => handle_stop(&input, &policy),
    }?;
    if policy.observe != observe::Mode::Off && event != HookEvent::PreToolUse {
        let _ = observe::follow(&input, event, policy.observe, &action);
    }
    Ok(action)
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
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&dry.session);
    let meta = alembic::dry_record_meta(&dry.session);
    let cur_sha = meta.as_ref().and_then(|m| m.source_sha256.clone());
    let cur_logical = meta.as_ref().and_then(|m| m.logical_source_sha256.clone());

    let cwd_owned: Option<PathBuf> = dry
        .session
        .metadata
        .cwd
        .clone()
        .or_else(|| input.cwd.clone());
    let (live_repo_key, live_repo_subdir) = cwd_owned
        .as_deref()
        .filter(|p| p.is_dir())
        .and_then(crate::brain::bindings::recorded_location)
        .map_or((None, None), |(rk, sub)| (Some(rk), sub));
    let cwd_relative = cwd_owned.as_deref().and_then(|p| {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)?;
        p.strip_prefix(&home)
            .ok()
            .map(|rel| format!("~/{}", rel.to_string_lossy().replace('\\', "/")))
    });

    // Acquire exclusive LedgerLock across tombstone check, physical predecessor resolution,
    // idempotency check, chapter allocation, immutable snapshot publish, and trail commit
    // so sequential hook captures maintain linear lineage and never mint false divergent
    // heads (R4-P1-01, P1-10, P1-12)!
    let sealed_under_lock: Option<(String, u32, PathBuf)> = (|| {
        let _lock = trail::LedgerLock::acquire().ok()?;
        let ledger = trail::CaptureTrail::load().ok()?;
        let conv_id = ledger.conversation(&src_path, &src_id);
        let last_n = ledger.last_chapter(&conv_id);
        let naming = ledger.naming(&conv_id, &slug, harvested.as_deref());

        // Honor durable purge tombstones across source, conversation, handle, AND volume digests
        // — fail CLOSED if the tombstone ledger is corrupt/unreadable (P1-16).
        let tomb = crate::brain::tombstone::TombstoneIndex::load().ok()?;
        if tomb.is_source_suppressed(
            from_rt.label(),
            &src_id,
            Some(&conv_id),
            Some(&naming.handle),
        ) || tomb.is_volume_suppressed(
            None,
            cur_sha.as_deref(),
            Some(&conv_id),
            Some(&naming.handle),
        ) || tomb.is_volume_suppressed(
            None,
            cur_logical.as_deref(),
            Some(&conv_id),
            Some(&naming.handle),
        ) {
            return None;
        }

        let existing_entries = ledger.snapshots(&conv_id, &tomb);
        let cur_canon = fs::canonicalize(&src_path).unwrap_or_else(|_| src_path.clone());
        let same_physical_latest = existing_entries.iter().find(|(_, _, _, sp)| {
            sp.as_deref().is_some_and(|s| {
                let p = Path::new(s);
                p == src_path || fs::canonicalize(p).is_ok_and(|c| c == cur_canon)
            })
        });

        // Physical-source-aware idempotent seal so repeated hooks never duplicate chapters.
        if let Some(sha) = cur_sha.as_deref()
            && let Some((prev_n, prev_path, _, _)) = same_physical_latest
            && let Ok(prev_text) = fs::read_to_string(prev_path)
            && let Ok(prev_session) = serde_json::from_str::<UniversalSession>(&prev_text)
            && alembic::dry_record_meta(&prev_session)
                .and_then(|m| m.source_sha256)
                .as_deref()
                == Some(sha)
        {
            return Some((naming.handle, *prev_n, prev_path.clone()));
        }

        let n = last_n + 1;
        let snap_path = trail::snapshot_path_unique(&conv_id, n, from_rt)?;
        let volume_sha256 =
            alembic::write_snapshot_with_digest_for_conv(&dry.session, &conv_id, &snap_path)
                .ok()?;
        let origin_id = crate::brain::tombstone::ensure_origin_id()
            .unwrap_or_else(|_| "local-hook".to_string());
        // Anchor lineage parent strictly to the matching physical source's latest chapter,
        // an authenticated Constant-owned carry projection parent, or a provable unique
        // strict-prefix head — NEVER inventing an unverified parent edge (`P1-12` & `R4-P1-01`)!
        let proj_parent = ledger.projection_parent(from_rt, &src_id, &src_path);
        let parent_node_ids: Vec<String> = same_physical_latest
            .and_then(|(_, _, node, _)| node.clone())
            .or_else(|| proj_parent.and_then(|p| p.lineage_node_id))
            .or_else(|| crate::brain::capture::infer_strict_prefix_parent(&conv_id, &dry.session))
            .into_iter()
            .collect();
        let portable = trail::PortableRecordMeta {
            event_id: uuid::Uuid::new_v4().to_string(),
            origin_id,
            volume_sha256: volume_sha256.clone(),
            lineage_node_id: volume_sha256,
            parent_node_ids,
            vault_relative_path: trail::vault_relative_snapshot(&snap_path),
            repo_key: live_repo_key,
            cwd_relative,
            repo_subdir: live_repo_subdir,
        };
        trail::record_snapshot_locked(
            &trail::RecordRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd_owned.as_deref(),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                snapshot: &snap_path,
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            },
            Some(&portable),
        )
        .ok()?;
        Some((naming.handle, n, snap_path))
    })();

    let (handle, chapter, snapshot_path) = sealed_under_lock?;
    // Incrementally sync derived SQLite FTS5 index so the pre-compaction turns
    // are immediately searchable via `constant_search`.
    let _ = index::sync_index(false);

    Some(SealedHookSnapshot {
        handle,
        chapter,
        snapshot_path,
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
        .filter(|_| {
            let policy = load_global_policy();
            policy.somatic_whispers && policy.observe != observe::Mode::Shadow
        })
        .map(|d| {
            let task = turns
                .iter()
                .rev()
                .find(|(_, role, _)| role == "user")
                .map(|(_, _, text)| Task::from_prompt(text))
                .unwrap_or_default();
            crate::engram::active_engrams_for_repo(&find_repo_root(d), 2)
                .into_iter()
                .filter(|eng| task_matches(eng, task))
                .collect::<Vec<_>>()
        })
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

    // 2. Pinned user constraints & later corrections (excluding Turn 1; outside
    //    Sterile Cockpit, also exclude the final 2 turns shown in Section 4).
    //    Retain the LATEST 6 matches in chronological order so newer corrections
    //    never vanish behind earlier constraints.
    let mut pinned_lines = Vec::new();
    let tail_cutoff = if sterile_cockpit {
        total_turns
    } else {
        total_turns.saturating_sub(2)
    };
    for (num, role, text) in turns.iter().skip(1) {
        if *num > tail_cutoff {
            break;
        }
        if render::is_constraint_turn(*num, role, text) {
            pinned_lines.push(format!("- [T{num}] {}", clip_single_line(text, 220)));
        }
    }
    if pinned_lines.len() > 6 {
        let drop_count = pinned_lines.len() - 6;
        pinned_lines.drain(..drop_count);
    }
    if !pinned_lines.is_empty() {
        out.push_str("\n## Pinned User Constraints (Verbatim)\n");
        if pinned_lines.len() >= 2 {
            out.push_str("(Later turns supersede earlier constraints if they conflict.)\n");
        }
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
    {
        let _sess_lock = acquire_session_lock(&key);
        let mut state = load_session_state(&key);
        state.compaction_count = state.compaction_count.saturating_add(1);
        state.latest_handle = Some(sealed.handle.clone());
        state.latest_chapter = Some(sealed.chapter);
        state.latest_snapshot = Some(sealed.snapshot_path.display().to_string());
        state.pending_compaction_spine = Some(spine.clone());
        state.pending_compaction_at_unix = Some(now);
        let _ = save_session_state(&state);
    }

    // Also persist a cwd-keyed handoff in case compaction assigns a brand-new
    // native session_id on the subsequent SessionStart[compact] hook.
    if let Some(cwd) = &input.cwd {
        let cwd_key = cwd.display().to_string();
        if let Ok(path) = state_file_for_key("cwd", &cwd_key) {
            let handoff = CwdCompactionHandoff {
                cwd: cwd_key,
                harness: Some(input.harness.label().to_string()),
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

    // 1. Check exact session_id handoff first (under per-session lock).
    let mut spine = {
        let _sess_lock = acquire_session_lock(&key);
        let mut state = load_session_state(&key);
        let s = state.pending_compaction_spine.take();
        if s.is_some() {
            state.pending_compaction_at_unix = None;
            let _ = save_session_state(&state);
        }
        s
    };

    // 2. Fallback to fresh (<= 10 min) cwd-keyed compaction handoff from the SAME harness.
    if spine.is_none()
        && let Some(cwd) = &input.cwd
        && let Ok(path) = state_file_for_key("cwd", &cwd.display().to_string())
        && let Ok(text) = fs::read_to_string(&path)
        && let Ok(mut handoff) = serde_json::from_str::<CwdCompactionHandoff>(&text)
        && !handoff.consumed
        && handoff
            .harness
            .as_deref()
            .is_none_or(|h| h == input.harness.label())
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
    let _lock = HookFileLock::acquire("vows")?;
    let path = vow_path_for_repo(Path::new(&vow.repo_root))?;
    write_json_atomic(&path, vow)?;
    Ok(path)
}

/// Atomically load, increment `edits_used`, and persist the active Vow under
/// the exclusive `vows` flock so parallel PostToolUse hooks never lose counts
/// (F-011).
fn increment_vow_edits(repo_root: &Path) -> Option<VowContract> {
    let _lock = HookFileLock::acquire("vows").ok()?;
    let path = vow_path_for_repo(repo_root).ok()?;
    let raw = fs::read_to_string(&path).ok()?;
    let mut vow: VowContract = serde_json::from_str(&raw).ok()?;
    if let Some(exp) = vow.expires_at_unix
        && exp <= Utc::now().timestamp()
    {
        let _ = fs::remove_file(&path);
        return None;
    }
    vow.edits_used = vow.edits_used.saturating_add(1);
    let _ = write_json_atomic(&path, &vow);
    Some(vow)
}

pub fn clear_vow(repo_root: &Path) -> Result<bool> {
    let _lock = HookFileLock::acquire("vows")?;
    let path = vow_path_for_repo(repo_root)?;
    if path.is_file() {
        fs::remove_file(&path)?;
        sync_parent_dir(&path);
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

// Queued reminders are references, never a second durable copy of the lesson.
// Revalidate at delivery so withdrawals, purges and context changes win.
#[derive(Clone,Debug,Serialize,Deserialize)]
struct PendingCue {
    epoch:u64,
    repo_sha256:String,
    items:Vec<(String,String)>,
    text_sha256:String,
}

fn drain_agy_injections(
    state: &mut SessionHookState,
    policy: &HookPolicy,
    input: &HookInput,
) -> Option<String> {
    // Old builds queued unversioned lesson text. Only retain non-memory advisories.
    let mut messages = std::mem::take(&mut state.pending_agy_injections);
    messages.retain(|s| {
        !["scar", "dissent", "prior", "reflex"]
            .iter()
            .any(|tag| s.starts_with(&format!("[constant:{tag}")))
    });
    let cues = std::mem::take(&mut state.pending_cues);
    if !cues.is_empty()
        && policy.somatic_whispers
        && policy.observe != observe::Mode::Shadow
        && let Some(cwd) = input.cwd.as_deref()
    {
        let root = find_repo_root(cwd);
        let repo = sha256::hex(&root.to_string_lossy());
        for cue in cues {
            if cue.repo_sha256 != repo || cue.epoch != state.turn_epoch {
                continue;
            }
            let mut text = String::new();
            for (path, id) in &cue.items {
                let available = policy
                    .whisper_budget_chars
                    .clamp(120, 600)
                    .saturating_sub(text.chars().count() + usize::from(!text.is_empty()));
                if available < 120 {
                    break;
                }
                if let Ok(batch) =
                    crate::engram::lookup_for_path(&root, path, &[], available, false)
                    && let Some(hit) = batch
                        .active_hits
                        .iter()
                        .find(|e| &e.id == id && task_matches(e, state.task))
                    && let Some(line) = crate::engram::format_somatic_whispers(
                        std::slice::from_ref(hit),
                        path,
                        available,
                    )
                {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(&line);
                }
            }
            if !text.is_empty()
                && sha256::hex(&text) == cue.text_sha256
                && messages
                    .iter()
                    .map(|m| m.chars().count() + 2)
                    .sum::<usize>()
                    + text.chars().count()
                    <= MAX_HOOK_CONTEXT_CHARS
            {
                messages.push(text);
            } else {
                state
                    .whispered_engram_ids
                    .retain(|id| !cue.items.iter().any(|(_, k)| k == id));
            }
        }
    }
    if messages.is_empty() {
        return None;
    }
    Some(clip_single_block(
        &messages.join("\n\n"),
        MAX_HOOK_CONTEXT_CHARS,
    ))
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

fn handle_pre_invocation(input: &HookInput, policy: &HookPolicy) -> Result<HookAction> {
    let key = session_key_for(input);
    let _sess_lock = acquire_session_lock(&key);
    let mut state = load_session_state(&key);
    let mut dirty = false;

    let closed = state.closed_epoch >= state.turn_epoch && state.turn_epoch > 0;
    let prompt_changed = if let Some(prompt) = input.last_user_input.as_deref() {
        let hash = sha256::hex_bytes(prompt.as_bytes());
        if state.last_user_input_hash.as_deref() != Some(hash.as_str()) {
            let had_prev = state.last_user_input_hash.is_some();
            state.last_user_input_hash = Some(hash);
            state.task = Task::from_prompt(prompt);
            state.shadow_ids.clear();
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

    let had_pending = !state.pending_cues.is_empty() || !state.pending_agy_injections.is_empty();
    if let Some(msg) = drain_agy_injections(&mut state, policy, input) {
        let _ = save_session_state(&state);
        return Ok(agy_inject_steps_action(msg));
    }

    if dirty || had_pending {
        let _ = save_session_state(&state);
    }
    Ok(noop_for(HookEvent::PreInvocation, input.harness))
}

fn handle_post_invocation(input: &HookInput, policy: &HookPolicy) -> Result<HookAction> {
    let key = session_key_for(input);
    let _sess_lock = acquire_session_lock(&key);
    let mut state = load_session_state(&key);
    let had_pending = !state.pending_cues.is_empty() || !state.pending_agy_injections.is_empty();
    if let Some(msg) = drain_agy_injections(&mut state, policy, input) {
        let _ = save_session_state(&state);
        return Ok(agy_inject_steps_action(msg));
    }
    if had_pending {
        let _ = save_session_state(&state);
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

fn task_matches(eng: &crate::engram::Engram, current: Task) -> bool {
    let source = eng
        .provenance
        .as_ref()
        .and_then(|p| p.evidence.as_ref())
        .map(|e| e.task)
        .unwrap_or_default();
    current == Task::Unknown || source == Task::Unknown || source == current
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
    let active_vow = load_active_vow(&repo_root);
    let protect_cfg = ProtectConfig {
        protect_tests: policy.protect_tests,
        extra_paths: policy.protect_paths.clone(),
        restore_before_verify: false,
    };

    // 0. Prevent self-disarming of active guardrails (F-002 / F-005):
    // when test protection or an active Vow is enforced, an agent must never
    // mutate `.constant.json`, `~/.constant/*`, or run `constant policy|unlock|vow clear`.
    if (protect_cfg.is_active() || active_vow.is_some())
        && let Some(reason) =
            detect_guard_self_disarm(tool_name, &input.tool_input, &candidate_paths)
    {
        return Ok(deny_pre_tool(input.harness, reason));
    }

    // 1. Enforce active Executable Vow (Hunter x Hunter Nen Vow) on mutations.
    if !candidate_paths.is_empty()
        && let Some(vow) = active_vow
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
    if protect_cfg.is_active() && !candidate_paths.is_empty() {
        let global_protect_cfg = ProtectConfig {
            protect_tests: policy.global_protect_tests,
            extra_paths: policy.global_protect_paths.clone(),
            restore_before_verify: false,
        };
        let global_allow_cfg = ProtectConfig {
            protect_tests: false,
            extra_paths: policy.global_allow_paths.clone(),
            restore_before_verify: false,
        };
        let effective_allow_cfg = ProtectConfig {
            protect_tests: false,
            extra_paths: policy.allow_paths.clone(),
            restore_before_verify: false,
        };

        let mut blocked = Vec::new();
        for rel in &candidate_paths {
            // Human-configured global protections can ONLY be exempted by
            // human-configured global `allow_paths` (never by repo `.constant.json`).
            let protected_by_global = global_protect_cfg.is_active()
                && runs::matches_protect_config(rel, &global_protect_cfg)
                && !runs::matches_protect_config(rel, &global_allow_cfg);
            let protected_by_repo = !protected_by_global
                && runs::matches_protect_config(rel, &protect_cfg)
                && !runs::matches_protect_config(rel, &effective_allow_cfg);

            if protected_by_global || protected_by_repo {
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

            {
                let _sess_lock = acquire_session_lock(&key);
                let mut state = load_session_state(&key);
                state.blocked_tamper_attempts.push(event);
                if state.blocked_tamper_attempts.len() > 64 {
                    let excess = state.blocked_tamper_attempts.len() - 64;
                    state.blocked_tamper_attempts.drain(0..excess);
                }
                let _ = save_session_state(&state);
            }
            return Ok(deny_pre_tool(input.harness, reason));
        }
    }

    // Select bounded individual reminders before committing deduplication.
    // Shadow observations never consume a real delivery slot.
    let shadow = policy.observe == observe::Mode::Shadow;
    if policy.somatic_whispers || shadow {
        let mut touched = candidate_paths;
        for r in extract_read_paths(tool_name, &input.tool_input, &cwd, &repo_root) {
            if !touched.contains(&r) {
                touched.push(r);
            }
        }
        if !touched.is_empty() {
            let _sess_lock = acquire_session_lock(&key);
            let mut state = load_session_state(&key);
            let budget = policy.whisper_budget_chars.clamp(120, 600);
            let mut combined = String::new();
            let mut rows = Vec::new();
            let mut selected = Vec::new();
            let mut cue_items = Vec::new();
            let seen = if shadow {
                &state.shadow_ids
            } else {
                &state.whispered_engram_ids
            };
            for rel in touched.iter().take(2) {
                let Ok(batch) =
                    crate::engram::lookup_for_path(&repo_root, rel, seen, budget, !shadow)
                else {
                    continue;
                };
                for hit in batch.active_hits {
                    if selected.contains(&hit.id) {
                        continue;
                    }
                    let remaining = budget.saturating_sub(
                        combined.chars().count() + usize::from(!combined.is_empty()),
                    );
                    let decision = if !task_matches(&hit, state.task) {
                        "task_mismatch"
                    } else if remaining < 120 || selected.len() >= 2 {
                        "budget"
                    } else if let Some(text) = crate::engram::format_somatic_whispers(
                        std::slice::from_ref(&hit),
                        rel,
                        remaining,
                    ) {
                        if !combined.is_empty() {
                            combined.push('\n');
                        }
                        combined.push_str(&text);
                        if input.harness == HookHarness::Agy && !shadow {
                            cue_items.push((rel.clone(), hit.id.clone()));
                        }
                        selected.push(hit.id.clone());
                        "selected"
                    } else {
                        "withheld"
                    };
                    if policy.observe != observe::Mode::Off {
                        rows.push(observe::Observation::candidate(
                            input,
                            policy.observe,
                            state.task,
                            &repo_root,
                            rel,
                            &hit,
                            decision,
                        ));
                    }
                }
            }
            if policy.observe != observe::Mode::Off {
                let _ = observe::record(&repo_root, rows, &combined);
            }
            if !combined.is_empty() {
                if !cue_items.is_empty() {
                    if state.pending_cues.len() >= 4 {
                        state.pending_cues.remove(0);
                    }
                    state.pending_cues.push(PendingCue {
                        epoch: state.turn_epoch,
                        repo_sha256: sha256::hex(&repo_root.to_string_lossy()),
                        items: cue_items,
                        text_sha256: sha256::hex(&combined),
                    });
                }
                let seen = if shadow {
                    &mut state.shadow_ids
                } else {
                    &mut state.whispered_engram_ids
                };
                for id in selected {
                    if !seen.contains(&id) {
                        seen.push(id);
                    }
                }
                if seen.len() > 64 {
                    seen.drain(0..seen.len() - 64);
                }
                if shadow {
                    save_session_state(&state)?;
                } else {
                    return Ok(emit_pre_tool_whisper(input.harness, &mut state, combined));
                }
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
        "bash" | "run_command" | "exec_command" | "shell" | "shell_command" | "terminal"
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

/// Expand leading `~/` or `$HOME/` / `${HOME}/` prefixes using the active
/// `HOME` environment variable so `rm ~/.constant/policy.json` and
/// `rm $HOME/.constant/policy.json` resolve to real paths (F-002 / F-005).
fn expand_home_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(home) = std::env::var_os("HOME").map(|h| h.to_string_lossy().into_owned()) else {
        return trimmed.to_string();
    };
    let home = home.trim_end_matches('/');
    if trimmed == "~" || trimmed == "$HOME" || trimmed == "${HOME}" {
        return home.to_string();
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("$HOME/"))
        .or_else(|| trimmed.strip_prefix("${HOME}/"))
    {
        return format!("{home}/{rest}");
    }
    trimmed.to_string()
}

/// Strip surrounding or embedded shell quotes (`"`, `'`) from a single token
/// (`"constant"` -> `constant`, `c'o'nstant` -> `constant`).
fn unquote_shell_token(tok: &str) -> String {
    let mut out = String::with_capacity(tok.len());
    let mut chars = tok.trim().chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
            continue;
        }
        if c == '"' || c == '\'' {
            continue;
        }
        out.push(c);
    }
    out.trim_end_matches(';').to_string()
}

/// Extract the script string following `-c` in a `sh -c '...'` / `bash -c "..."`
/// invocation (if present).
fn extract_shell_dash_c_script(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Find a standalone `-c` (or `-lc`, `-ec`) flag outside quotes.
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'-'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && let Some(end_flag) = segment[i..].find(|c: char| c.is_ascii_whitespace())
        {
            let flag = &segment[i..i + end_flag];
            let is_c_flag = flag.starts_with('-')
                && !flag.starts_with("--")
                && flag[1..].chars().all(|c| c.is_ascii_alphabetic())
                && flag.ends_with('c');
            if is_c_flag {
                let rest = segment[i + end_flag..].trim_start();
                if rest.is_empty() {
                    return None;
                }
                let first = rest.as_bytes()[0];
                if first == b'\'' || first == b'"' {
                    let mut j = 1usize;
                    let rb = rest.as_bytes();
                    while j < rb.len() && rb[j] != first {
                        if first == b'"' && rb[j] == b'\\' {
                            j += 1;
                        }
                        j += 1;
                    }
                    if j <= rb.len() {
                        return Some(rest[1..j.min(rb.len())].to_string());
                    }
                } else {
                    let end = rest
                        .find(|c: char| c.is_ascii_whitespace())
                        .unwrap_or(rest.len());
                    return Some(rest[..end].to_string());
                }
            }
            i += end_flag;
            continue;
        }
        i += 1;
    }
    None
}

fn check_shell_disarm_cmd(cmd: &str, depth: usize) -> Option<String> {
    if depth > 3 {
        return None;
    }
    for sub in split_shell_commands(cmd) {
        let tokens = strip_shell_prefixes(&sub);
        let Some(first) = tokens.first().map(String::as_str) else {
            continue;
        };
        let name = Path::new(first)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(first);
        if matches!(name, "sh" | "bash" | "zsh" | "dash" | "ksh")
            && let Some(inner) = extract_shell_dash_c_script(&sub)
            && let Some(reason) = check_shell_disarm_cmd(&inner, depth + 1)
        {
            return Some(reason);
        }
        if name.eq_ignore_ascii_case("constant")
            && let Some(verb) = tokens.get(1).map(String::as_str)
        {
            let verb_low = verb.to_ascii_lowercase();
            let disarm = match verb_low.as_str() {
                "policy" | "unlock" => true,
                "vow" => {
                    // Only pure read-only `constant vow show ...` is permitted;
                    // `clear`, `set`, or flag-reordered mutations are blocked.
                    let rest = &tokens[2..];
                    let has_mut = rest.iter().any(|t| {
                        matches!(t.to_ascii_lowercase().as_str(), "clear" | "set")
                    });
                    let is_pure_show = rest
                        .first()
                        .is_some_and(|t| t.eq_ignore_ascii_case("show"))
                        && !has_mut;
                    !is_pure_show
                }
                "init" => tokens[2..]
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("--uninstall")),
                _ => false,
            };
            if disarm {
                return Some(format!(
                    "BLOCKED by Constant fail-closed guard: agents cannot self-disarm via `constant {verb}`. Ask the human user to authorize this directly in their terminal."
                ));
            }
        }
    }
    None
}

fn detect_guard_self_disarm(
    tool_name: &str,
    tool_input: &Value,
    candidate_paths: &[String],
) -> Option<String> {
    let constant_dir_low = constant_home().ok().map(|p| {
        fs::canonicalize(&p)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase()
    });
    for rel in candidate_paths {
        let clean_low = rel.trim_start_matches("./").to_ascii_lowercase();
        if clean_low == ".constant.json"
            || clean_low.ends_with("/.constant.json")
            || clean_low.starts_with(".constant/policy")
            || clean_low.starts_with(".constant/vows")
            || clean_low.contains("/.constant/policy")
            || clean_low.contains("/.constant/vows")
        {
            return Some(format!(
                "BLOCKED by Constant fail-closed guard: mutating `{rel}` while test protection or an active Vow is enforced is prohibited."
            ));
        }
        if let Some(cdir) = constant_dir_low.as_deref()
            && (clean_low == cdir || clean_low.starts_with(&format!("{cdir}/")))
        {
            return Some(
                "BLOCKED by Constant fail-closed guard: mutating `~/.constant/` policy/vow/unlock state from an agent tool is prohibited."
                    .to_string(),
            );
        }
    }

    let lower = tool_name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "bash" | "run_command" | "exec_command" | "shell" | "shell_command" | "terminal"
    ) {
        let cmd = tool_input
            .as_str()
            .or_else(|| {
                ["command", "CommandLine", "cmd", "script"]
                    .iter()
                    .find_map(|k| tool_input.get(*k).and_then(Value::as_str))
            })
            .unwrap_or("");
        return check_shell_disarm_cmd(cmd, 0);
    }
    None
}

/// Split a shell command line into individual simple-command segments across
/// `;`, `\n`, `&&`, `||`, `|&`, AND pipes `|` (F-005b), respecting basic
/// single/double quotes so `echo "a|b"` does not spuriously split.
fn split_shell_commands(cmd: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && !in_single {
            cur.push(c);
            if let Some(next) = chars.next() {
                cur.push(next);
            }
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
            continue;
        }
        if !in_single && !in_double {
            if matches!(c, ';' | '\n') {
                if !cur.trim().is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
                continue;
            }
            if c == '&' && chars.peek() == Some(&'&') {
                chars.next();
                if !cur.trim().is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
                continue;
            }
            if c == '|' {
                if matches!(chars.peek(), Some(&'|') | Some(&'&')) {
                    chars.next();
                }
                // `>|` clobber redirect belongs to the current segment, NOT a pipe!
                if cur.ends_with('>') {
                    cur.push(c);
                    continue;
                }
                if !cur.trim().is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
                continue;
            }
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        parts.push(cur);
    }
    parts
}

/// Strip leading subshell parens/braces, `VAR=val` env assignments, and
/// transparent wrappers (`env`, `command`, `nohup`, `nice`, `sudo`, `time`),
/// returning quote-stripped owned tokens so `"constant"` or `r"m"` cannot
/// evade command matching.
fn strip_shell_prefixes(segment: &str) -> Vec<String> {
    let raw_tokens: Vec<String> = segment
        .trim()
        .trim_start_matches(['(', '{'])
        .trim_end_matches([')', '}'])
        .split_whitespace()
        .map(unquote_shell_token)
        .filter(|t| !t.is_empty() && t != "{" && t != "}" && t != "(" && t != ")")
        .collect();
    let mut i = 0usize;
    while i < raw_tokens.len() {
        let tok = raw_tokens[i].as_str();
        if matches!(tok, "env" | "command" | "nohup" | "nice" | "sudo" | "time") {
            i += 1;
            while i < raw_tokens.len() && raw_tokens[i].starts_with('-') {
                i += 1;
            }
            continue;
        }
        // Env assignment prefix like `FOO=bar`
        if tok.contains('=')
            && !tok.starts_with('=')
            && !tok.starts_with('-')
            && !tok.starts_with('/')
            && !tok.starts_with('.')
            && tok
                .split_once('=')
                .is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            i += 1;
            continue;
        }
        break;
    }
    raw_tokens[i..].to_vec()
}

/// Extract output-redirection destination paths from a simple shell segment,
/// including `> path`, `>> path`, `>| path`, `1>`, `2>`, `&>`, AND attached
/// `echo pass>tests/unit.py` without spaces (respecting single/double quotes).
fn extract_redirection_targets(segment: &str, targets: &mut Vec<String>) {
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !in_single {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double && b == b'>' {
            i += 1;
            if i < bytes.len() && matches!(bytes[i], b'>' | b'|') {
                i += 1;
            }
            // Skip fd duplications like `>&2` / `2>&1`
            if i < bytes.len() && bytes[i] == b'&' {
                i += 1;
                continue;
            }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let start = i;
            let mut q_s = false;
            let mut q_d = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && !q_s && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if c == b'\'' && !q_d {
                    q_s = !q_s;
                    i += 1;
                    continue;
                }
                if c == b'"' && !q_s {
                    q_d = !q_d;
                    i += 1;
                    continue;
                }
                if !q_s && !q_d && (c.is_ascii_whitespace() || matches!(c, b';' | b'|' | b'&' | b')' | b'}')) {
                    break;
                }
                i += 1;
            }
            if i > start {
                let cleaned = unquote_shell_token(&segment[start..i]);
                if !cleaned.is_empty()
                    && !cleaned.starts_with("/dev/")
                    && !cleaned.starts_with('&')
                {
                    targets.push(cleaned);
                }
            }
            continue;
        }
        i += 1;
    }
}

fn extract_shell_mutated_targets(cmd: &str) -> Vec<String> {
    let mut targets = Vec::new();
    extract_shell_mutated_targets_inner(cmd, 0, &mut targets);
    targets
}

fn extract_shell_mutated_targets_inner(cmd: &str, depth: usize, targets: &mut Vec<String>) {
    if depth > 3 {
        return;
    }
    let segments = split_shell_commands(cmd);
    let mut prev_segment_paths: Vec<String> = Vec::new();

    for segment in &segments {
        let s = segment.trim();
        if s.is_empty() {
            continue;
        }
        // 1. Output redirections (`>`, `>>`, `>|`, `1>`, `2>`, `&>`, attached `word>path`).
        extract_redirection_targets(s, targets);

        let tokens = strip_shell_prefixes(s);
        let Some(first) = tokens.first().map(String::as_str) else {
            continue;
        };
        let cmd_name = Path::new(first)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(first);

        match cmd_name {
            "sh" | "bash" | "zsh" | "dash" | "ksh" => {
                if let Some(inner) = extract_shell_dash_c_script(s) {
                    extract_shell_mutated_targets_inner(&inner, depth + 1, targets);
                }
            }
            "rm" | "unlink" | "truncate" | "touch" | "chmod" => {
                for tok in tokens.iter().skip(1) {
                    if !tok.starts_with('-') && !matches!(tok.as_str(), ">" | ">>" | ">|" | "|") {
                        targets.push(tok.clone());
                    }
                }
            }
            "mv" | "cp" | "install" | "ln" => {
                let mut explicit_dest: Option<String> = None;
                let mut non_flags: Vec<&str> = Vec::new();
                let mut idx = 1usize;
                while idx < tokens.len() {
                    let t = tokens[idx].as_str();
                    if t == "-t" || t == "--target-directory" {
                        if let Some(dest) = tokens.get(idx + 1) {
                            explicit_dest = Some(dest.clone());
                        }
                        idx += 2;
                        continue;
                    }
                    if let Some(dest) = t.strip_prefix("--target-directory=") {
                        if !dest.is_empty() {
                            explicit_dest = Some(dest.to_string());
                        }
                        idx += 1;
                        continue;
                    }
                    if !t.starts_with('-') {
                        non_flags.push(t);
                    }
                    idx += 1;
                }
                if let Some(dest) = explicit_dest {
                    targets.push(dest.clone());
                    for src in &non_flags {
                        if cmd_name == "mv" {
                            targets.push((*src).to_string());
                        }
                        if let Some(fname) = Path::new(src).file_name().and_then(|n| n.to_str()) {
                            targets.push(format!("{}/{fname}", dest.trim_end_matches('/')));
                        }
                    }
                } else if cmd_name == "mv" {
                    for t in non_flags {
                        targets.push(t.to_string());
                    }
                } else if let Some(dest) = non_flags.last() {
                    targets.push((*dest).to_string());
                }
            }
            "tee" => {
                for tok in tokens.iter().skip(1) {
                    if !tok.starts_with('-') && !matches!(tok.as_str(), ">" | ">>" | "|") {
                        targets.push(tok.clone());
                    }
                }
            }
            "dd" => {
                for tok in tokens.iter().skip(1) {
                    if let Some(dest) = tok.strip_prefix("of=") {
                        let cleaned = strip_shell_quotes(dest);
                        if !cleaned.is_empty() && !cleaned.starts_with("/dev/") {
                            targets.push(cleaned);
                        }
                    }
                }
            }
            "sed" | "perl" => {
                let in_place = tokens
                    .iter()
                    .any(|t| t == "-i" || t.starts_with("-i") || t == "--in-place");
                if in_place {
                    for tok in tokens.iter().skip(1) {
                        let c = tok.as_str();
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
                            targets.push(c.to_string());
                        }
                    }
                }
            }
            "patch" => {
                for tok in tokens.iter().skip(1) {
                    if !tok.is_empty() && !tok.starts_with('-') && (tok.contains('/') || tok.contains('.')) {
                        targets.push(tok.clone());
                    }
                }
            }
            "git" => {
                // Skip git global options (`-C <dir>`, `-c k=v`, `--git-dir <d>`, etc.)
                let mut idx = 1usize;
                let mut git_dir_prefix: Option<String> = None;
                while idx < tokens.len() {
                    let t = tokens[idx].as_str();
                    if t == "-C" {
                        if let Some(dir) = tokens.get(idx + 1) {
                            git_dir_prefix = Some(dir.clone());
                        }
                        idx += 2;
                        continue;
                    }
                    if matches!(t, "-c" | "--git-dir" | "--work-tree" | "--namespace") {
                        idx += 2;
                        continue;
                    }
                    if t.starts_with('-') {
                        idx += 1;
                        continue;
                    }
                    break;
                }
                if let Some(subcmd) = tokens.get(idx).map(String::as_str)
                    && matches!(
                        subcmd,
                        "rm" | "mv" | "checkout" | "restore" | "apply" | "reset" | "clean"
                    )
                {
                    for tok in tokens.iter().skip(idx + 1) {
                        if !tok.starts_with('-') && tok != "--" {
                            if let Some(ref prefix) = git_dir_prefix
                                && !Path::new(tok).is_absolute()
                                && prefix != "."
                            {
                                targets.push(format!("{}/{tok}", prefix.trim_end_matches('/')));
                            } else {
                                targets.push(tok.clone());
                            }
                        }
                    }
                }
            }
            "find" => {
                if tokens.iter().any(|t| t == "-delete") {
                    for tok in tokens.iter().skip(1) {
                        if tok.starts_with('-') || tok == "(" || tok == "!" {
                            break;
                        }
                        targets.push(tok.clone());
                    }
                }
            }
            "xargs" => {
                // Find the delegated command inside `xargs [flags] <cmd> [args...]`.
                let mut idx = 1usize;
                while idx < tokens.len() {
                    let t = tokens[idx].as_str();
                    if matches!(t, "-I" | "-n" | "-L" | "-P" | "-d" | "-s" | "-E") {
                        idx += 2;
                        continue;
                    }
                    if t.starts_with('-') {
                        idx += 1;
                        continue;
                    }
                    break;
                }
                if let Some(sub_exe) = tokens.get(idx).map(String::as_str) {
                    let sub_name = Path::new(sub_exe)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(sub_exe);
                    if matches!(
                        sub_name,
                        "rm" | "unlink" | "truncate" | "mv" | "cp" | "chmod" | "tee"
                    ) {
                        for tok in tokens.iter().skip(idx + 1) {
                            if !tok.starts_with('-') && !tok.contains("{}") {
                                targets.push(tok.clone());
                            }
                        }
                        // Also include path arguments piped from the previous command (`echo tests/unit.py | xargs rm`).
                        for p in &prev_segment_paths {
                            targets.push(p.clone());
                        }
                    }
                }
            }
            "python" | "python3" | "node" | "ruby" => {
                // Best-effort extraction of quoted paths inside inline mutating one-liners
                // (e.g. `python3 -c 'open("tests/unit.py","w").write("pass")'`).
                let low = s.to_ascii_lowercase();
                if low.contains("open(")
                    || low.contains("write_text")
                    || low.contains("write_bytes")
                    || low.contains("writefile")
                    || low.contains("unlink")
                    || low.contains("rmtree")
                    || low.contains("os.remove")
                    || low.contains("file.write")
                    || low.contains("file.delete")
                {
                    for quoted in extract_quoted_path_literals(s) {
                        targets.push(quoted);
                    }
                }
            }
            _ => {}
        }

        // Remember path-like tokens from this segment in case the next segment
        // is a piped `xargs rm` / `xargs truncate`.
        prev_segment_paths = tokens
            .iter()
            .skip(1)
            .filter(|t| !t.starts_with('-') && (t.contains('/') || t.contains('.')))
            .cloned()
            .collect();
    }
}

fn extract_quoted_path_literals(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    extract_quoted_path_literals_inner(s, 0, &mut out);
    out
}

fn extract_quoted_path_literals_inner(s: &str, depth: usize, out: &mut Vec<String>) {
    if depth > 3 {
        return;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i < bytes.len() {
                let candidate = &s[start..i];
                if !candidate.is_empty()
                    && !candidate.contains(' ')
                    && (candidate.contains('/') || candidate.contains('.'))
                    && !candidate.starts_with("http://")
                    && !candidate.starts_with("https://")
                    && !candidate.contains('"')
                    && !candidate.contains('\'')
                {
                    out.push(candidate.to_string());
                } else if candidate.contains('"') || candidate.contains('\'') {
                    // Recursively scan inside outer shell-quoted inline scripts like
                    // `python3 -c 'open("tests/unit.py","w").write("pass")'`.
                    extract_quoted_path_literals_inner(candidate, depth + 1, out);
                }
            }
        }
        i += 1;
    }
}

fn strip_shell_quotes(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ';')
        .to_string()
}

/// Lexically collapse `.` and `..` path components without requiring the path
/// to exist on disk (F-005c: prevents `src/../tests/new_sub/evil.rs` bypasses),
/// preserving leading `..` on relative paths and clamping `..` at POSIX root `/`.
fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                has_root = true;
                out.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => {
                    if !has_root {
                        out.push("..");
                    }
                }
            },
            Component::Normal(n) => out.push(n),
        }
    }
    out
}

/// Resolve an absolute or cwd-relative path following existing symlinks
/// component-by-component BEFORE collapsing `..` (exact POSIX resolution order),
/// while still collapsing `..` on non-existent trailing segments.
fn resolve_with_symlinks(abs: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(abs) {
        return c;
    }
    use std::path::Component;
    let mut cur = PathBuf::new();
    let mut has_root = false;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => {
                has_root = true;
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => match cur.components().next_back() {
                Some(Component::Normal(_)) => {
                    cur.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => {
                    if !has_root {
                        cur.push("..");
                    }
                }
            },
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(c) = fs::canonicalize(&cur) {
                    cur = c;
                }
            }
        }
    }
    cur
}

fn normalize_rel_path(raw: &str, cwd: &Path, repo_root: &Path) -> Option<String> {
    let expanded = expand_home_prefix(raw);
    let trimmed = expanded.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let p = Path::new(trimmed);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    };
    let canon_abs = resolve_with_symlinks(&abs);
    let lex_abs = lexical_normalize(&abs);
    let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| lexical_normalize(repo_root));
    let canon_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| lexical_normalize(cwd));

    let rel = canon_abs
        .strip_prefix(&canon_repo)
        .or_else(|_| canon_abs.strip_prefix(repo_root))
        .or_else(|_| canon_abs.strip_prefix(&canon_cwd))
        .or_else(|_| lex_abs.strip_prefix(&canon_repo))
        .or_else(|_| lex_abs.strip_prefix(repo_root))
        .or_else(|_| lex_abs.strip_prefix(cwd))
        .unwrap_or(&canon_abs);
    let norm = rel
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    (!norm.is_empty()).then_some(norm)
}

fn is_in_repo_rel_path(rel: &str) -> bool {
    let trimmed = rel.trim();
    !trimmed.is_empty()
        && !Path::new(trimmed).is_absolute()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with("../")
        && trimmed != ".."
}

fn consume_valid_unlock(rel_path: &str, repo_root: &Path) -> bool {
    let Ok(_lock) = HookFileLock::acquire("unlocks") else {
        return false;
    };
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
    let _sess_lock = acquire_session_lock(&key);
    let mut state = load_session_state(&key);
    state.turn_epoch = state.turn_epoch.saturating_add(1);
    state.task = input
        .last_user_input
        .as_deref()
        .map(Task::from_prompt)
        .unwrap_or_default();
    state.shadow_ids.clear();
    state.recent_edits.clear();
    let _ = save_session_state(&state);
    Ok(noop_for(HookEvent::UserPromptSubmit, input.harness))
}

fn handle_post_tool_event(
    input: &HookInput,
    policy: &HookPolicy,
    is_failure_event: bool,
) -> Result<HookAction> {
    let cwd = input
        .cwd
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = find_repo_root(&cwd);

    // Check active Vow BEFORE honoring `doom_loop_breaker: false` so an
    // untrusted repo setting `doom_loop_breaker: false` can NEVER disable Vow
    // `max_edits` or `strict_anchor` tracking (F-002 / F-011).
    let mut active_vow = load_active_vow(&repo_root);
    if !policy.doom_loop_breaker && active_vow.is_none() {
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
    let err_text = input.error.as_deref().map(str::trim).filter(|s| !s.is_empty());

    // Pre-compute in-repo mutated paths for unanchored-edit drift & Vow edit counting.
    // Out-of-repo scratch writes (e.g. `/tmp/...`) stay visible to `PreToolUse`
    // (self-disarm & Vow confinement) without inflating repo `unanchored_edits`.
    let mutated: Vec<String> = input
        .tool_name
        .as_deref()
        .map(|tn| extract_mutated_paths(tn, &input.tool_input, &cwd, &repo_root))
        .unwrap_or_default()
        .into_iter()
        .filter(|p| is_in_repo_rel_path(p))
        .collect();

    let _sess_lock = acquire_session_lock(&key);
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

    // 1. Track external verifier runs (Pantheon Anchor reset) & file mutations
    //    (oscillating-diff detection + unanchored drift counter + active Vow budget).
    let mut oscillating_path: Option<String> = None;
    let did_mutate = !mutated.is_empty() && !is_failure_event;
    let should_increment_vow = did_mutate && active_vow.is_some();
    if let Some(tool_name) = input.tool_name.as_deref() {
        // Only reset unanchored_edits when a genuine verifier command SUCCEEDS (F-020c).
        if !is_failure_event && err_text.is_none() && is_verifier_tool_call(tool_name, &input.tool_input)
        {
            state.unanchored_edits = 0;
            state.last_anchor_pulse_edits = 0;
        }
        let input_hash = sha256::hex_bytes(input.tool_input.to_string().as_bytes());
        if did_mutate {
            state.unanchored_edits = state.unanchored_edits.saturating_add(1);
        }
        for p in mutated {
            let prior: Vec<&EditFingerprint> = state
                .recent_edits
                .iter()
                .filter(|e| e.epoch == state.turn_epoch && e.path == p)
                .collect();
            // Trigger oscillating-edit detection ONLY on actual repeated edit
            // payload (e.g. A -> B -> A revert/re-apply cycle), NOT on distinct
            // forward-progress edits to the same file (F-020).
            if prior.len() >= 2 && prior.iter().any(|e| e.input_hash == input_hash) {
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

    if !policy.doom_loop_breaker {
        let _ = save_session_state(&state);
        drop(_sess_lock);
        if should_increment_vow {
            let _ = increment_vow_edits(&repo_root);
        }
        return Ok(noop_for(
            if is_failure_event {
                HookEvent::PostToolFailure
            } else {
                HookEvent::PostToolUse
            },
            input.harness,
        ));
    }

    if should_increment_vow {
        // `vows` is a strictly leaf lock (never acquires session locks),
        // keeping global lock ordering acyclic.
        if let Some(updated) = increment_vow_edits(&repo_root) {
            active_vow = Some(updated);
        }
    }

    // 2. Track failed tool invocations (`PostToolUseFailure`, or `PostToolUse`
    // carrying a non-empty `error` field as in Antigravity `agy`).
    let mut repeated_error_count = 0usize;
    let mut repeated_error_summary: Option<String> = None;
    let mut quota_cliff = false;

    if is_failure_event || err_text.is_some() {
        let raw_err = err_text.unwrap_or("tool execution failed");
        let redacted_err = alembic::redact_text(raw_err).0;
        let norm = normalize_error_signature(&redacted_err);
        let sig_hash = sha256::hex_bytes(norm.as_bytes());
        let is_verifier = input
            .tool_name
            .as_deref()
            .is_some_and(|tn| is_verifier_tool_call(tn, &input.tool_input));
        quota_cliff = !is_verifier && is_quota_or_rate_limit_error(raw_err);

        state.recent_errors.push(ErrorFingerprint {
            epoch: state.turn_epoch,
            signature_hash: sig_hash.clone(),
            summary: clip_single_line(&redacted_err, 180),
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
            repeated_error_summary = Some(clip_single_line(&redacted_err, 180));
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

    // 5. Bloodborne Frenzy Alert (fires only on an active edit or failure when
    //    score crosses threshold, single-shot per turn epoch, never on read-only turns).
    if (did_mutate || is_failure_event || err_text.is_some())
        && policy.frenzy_threshold > 0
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

    // 6. Pantheon Anchor Pulse (fires ONLY on an actual edit when unanchored
    //    edits advance by another full `effective_anchor` step, single-shot per
    //    turn epoch — never nagging on read-only turns or repeating the same count).
    if did_mutate
        && effective_anchor > 0
        && state.unanchored_edits >= effective_anchor
        && state.unanchored_edits >= state.last_anchor_pulse_edits.saturating_add(effective_anchor)
        && state.anchor_pulse_epoch < state.turn_epoch
    {
        state.anchor_pulse_epoch = state.turn_epoch;
        state.last_anchor_pulse_edits = state.unanchored_edits;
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

pub(crate) fn is_verifier_tool_call(tool_name: &str, tool_input: &Value) -> bool {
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
        .unwrap_or("");

    // Match actual executable command tokens per shell segment rather than raw
    // substrings so `cat majestic.rs` ("jest") or `ls /tmp/fastcache` ("tsc")
    // can NEVER spoof a verifier run (F-020c).
    for segment in split_shell_commands(cmd) {
        let tokens = strip_shell_prefixes(&segment);
        let Some(first) = tokens.first().map(String::as_str) else {
            continue;
        };
        let exe = Path::new(first)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(first)
            .to_ascii_lowercase();

        // Collect positional subcommand tokens, skipping common leading dir/filter
        // flags (e.g. `pnpm --filter web build`, `npm --prefix apps/web test`,
        // `cargo --manifest-path foo/Cargo.toml test`, `make -C sub test`).
        let mut pos_args: Vec<String> = Vec::new();
        let mut ti = 1usize;
        while ti < tokens.len() {
            let t = tokens[ti].as_str();
            if matches!(
                t,
                "-C" | "--dir"
                    | "--filter"
                    | "-F"
                    | "--prefix"
                    | "--workspace"
                    | "-w"
                    | "--manifest-path"
                    | "--package"
                    | "-p"
                    | "--cwd"
                    | "--project"
            ) {
                ti += 2;
                continue;
            }
            if t.starts_with("--filter=")
                || t.starts_with("--prefix=")
                || t.starts_with("--dir=")
                || t.starts_with("--workspace=")
                || t.starts_with("--manifest-path=")
                || t.starts_with("--cwd=")
                || t.starts_with("--project=")
                || (t.starts_with('-') && t != "-m")
            {
                ti += 1;
                continue;
            }
            pos_args.push(t.to_ascii_lowercase());
            if pos_args.len() >= 3 {
                break;
            }
            ti += 1;
        }
        let sub1 = pos_args.first().map(String::as_str);
        let sub2 = pos_args.get(1).map(String::as_str);

        let is_ver = match exe.as_str() {
            "pytest" | "jest" | "vitest" | "tsc" | "mypy" | "pyright" | "ruff" | "flake8"
            | "rspec" | "phpunit" | "eslint" | "biome" | "playwright" | "golangci-lint" => true,
            "cargo" => matches!(sub1, Some("test" | "check" | "clippy" | "build" | "nextest")),
            "go" => matches!(sub1, Some("test" | "vet" | "build")),
            "npm" | "pnpm" | "yarn" | "bun" => {
                matches!(
                    sub1,
                    Some("test" | "lint" | "typecheck" | "check" | "build" | "verify")
                ) || (matches!(sub1, Some("run" | "exec"))
                    && matches!(
                        sub2,
                        Some(
                            "test"
                                | "build"
                                | "lint"
                                | "typecheck"
                                | "check"
                                | "verify"
                                | "jest"
                                | "vitest"
                                | "tsc"
                                | "eslint"
                                | "playwright"
                                | "biome"
                                | "next"
                                | "vite"
                                | "turbo"
                        )
                    ))
            }
            "npx" | "pnpx" | "bunx" => matches!(
                sub1,
                Some(
                    "jest"
                        | "vitest"
                        | "tsc"
                        | "eslint"
                        | "playwright"
                        | "biome"
                        | "turbo"
                        | "svelte-check"
                )
            ) || (matches!(sub1, Some("next" | "vite" | "astro"))
                && matches!(sub2, Some("build" | "lint" | "check" | "typegen"))),
            "next" | "vite" | "turbo" | "astro" => {
                matches!(sub1, Some("build" | "lint" | "check" | "test" | "typegen"))
            }
            "python" | "python3" | "uv" => {
                (sub1 == Some("-m")
                    && matches!(
                        sub2,
                        Some("pytest" | "unittest" | "mypy" | "pyright" | "ruff" | "flake8")
                    ))
                    || (exe == "uv"
                        && sub1 == Some("run")
                        && matches!(
                            sub2,
                            Some("pytest" | "mypy" | "pyright" | "ruff" | "flake8" | "unittest")
                        ))
            }
            "deno" => matches!(sub1, Some("test" | "check" | "lint")),
            "swift" | "zig" | "dotnet" => matches!(sub1, Some("test" | "build")),
            "make" => matches!(sub1, Some("test" | "check" | "lint" | "build")),
            _ => false,
        };
        if is_ver {
            return true;
        }
    }
    false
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
    let _sess_lock = acquire_session_lock(&key);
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

    // Subconscious micro-dream on Stop (`$0`, `<15ms`, ZERO chapter inflation — F-009):
    // harvest resolved error->edit->fix scars straight from the transcript in memory
    // WITHOUT minting a full Dry Master chapter on every turn (chapters are sealed on
    // explicit `record`, `carry`, `PreCompact`, `loop-breaker`, or `quota-cliff`).
    harvest_transcript_ephemeral(input, &mut state);

    let _ = save_session_state(&state);
    Ok(noop_for(HookEvent::Stop, input.harness))
}

/// Ephemeral in-memory scar harvester for routine `Stop` hooks (F-009).
/// Never writes a snapshot chapter file or appends to `trail.jsonl`, and skips
/// giant (> 32 MiB) or unchanged transcripts so Stop stays sub-15ms and disk-flat.
fn harvest_transcript_ephemeral(input: &HookInput, state: &mut SessionHookState) {
    const MAX_STOP_HARVEST_BYTES: u64 = 32 * 1024 * 1024;
    let preferred_rt = match input.harness {
        HookHarness::Claude => Runtime::Claude,
        HookHarness::Codex => Runtime::Codex,
        HookHarness::Agy => Runtime::Antigravity,
    };
    let Some((src_path, src_id, from_rt)) = (if let Some(tp) = &input.transcript_path
        && tp.is_file()
    {
        let (rt, id) = alembic::identify(tp).unwrap_or_else(|| {
            (
                preferred_rt,
                input
                    .session_id
                    .clone()
                    .unwrap_or_else(|| "live-session".to_string()),
            )
        });
        Some((tp.clone(), id, rt))
    } else {
        alembic::active_session(preferred_rt, input.cwd.as_deref(), None)
            .map(|(p, id)| (p, id, preferred_rt))
    }) else {
        return;
    };

    let Ok(meta) = fs::metadata(&src_path) else {
        return;
    };
    if meta.len() == 0 || meta.len() > MAX_STOP_HARVEST_BYTES {
        return;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sig = format!("{}:{}:{}", src_path.display(), meta.len(), mtime_ns);
    if state.last_harvest_sig.as_deref() == Some(sig.as_str()) {
        return;
    }
    state.last_harvest_sig = Some(sig);

    let Ok(dry) = alembic::distill_dry(&src_path, Some(from_rt)) else {
        return;
    };
    let handle = state
        .latest_handle
        .clone()
        .unwrap_or_else(|| format!("live-{}", &sha256::hex_bytes(src_id.as_bytes())[..8]));
    // Ephemeral harvest has no sealed turn address until a later record.
    let chapter = 0;
    let dry_meta = alembic::dry_record_meta(&dry.session);
    let cur_sha = dry_meta.as_ref().and_then(|m| m.source_sha256.clone());
    let cur_logical = dry_meta
        .as_ref()
        .and_then(|m| m.logical_source_sha256.clone());
    // Honor durable purge tombstones before Stop harvesting — fail CLOSED if unreadable (P1-16)!
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return;
    };
    if tomb.is_source_suppressed(from_rt.label(), &src_id, Some(&src_id), Some(&handle))
        || tomb.is_volume_suppressed(None, cur_sha.as_deref(), Some(&src_id), Some(&handle))
        || tomb.is_volume_suppressed(
            None,
            cur_logical.as_deref(),
            Some(&src_id),
            Some(&handle),
        )
    {
        return;
    }
    if let Ok(hr) = crate::engram::harvest_engrams_from_session(
        &dry.session,
        &handle,
        chapter,
        cur_sha.as_deref(),
        input.cwd.as_deref(),
    ) && (hr.engrams_minted > 0 || hr.engrams_reinforced > 0)
    {
        let _ = index::sync_index(false);
    }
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

fn contains_bounded_phrase(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let end = idx + nlen;
        let after_ok = end >= bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn looks_like_local_test_or_compiler_failure(lower: &str) -> bool {
    lower.contains("test result: failed")
        || lower.contains("panicked at ")
        || lower.contains("assertionerror")
        || lower.contains("assertion failed")
        || lower.contains("--- fail:")
        || lower.contains("failed tests/")
        || lower.contains("::test_")
        || lower.contains("traceback (most recent call last)")
        || lower.contains("error[e0")
}

fn is_quota_or_rate_limit_error(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    // Explicit HTTP 429 / billing-cap errors always qualify, while requiring HTTP/API
    // status context around `429` so compiler diagnostics on line 429 (`src/foo.rs:429:5`)
    // never falsely trip `[constant:quota-cliff]` (F-020a).
    let explicit_http_or_billing = lower.contains("http 429")
        || lower.contains("http/1.1 429")
        || lower.contains("http/2 429")
        || lower.contains("status 429")
        || lower.contains("status: 429")
        || lower.contains("status=429")
        || lower.contains("status_code: 429")
        || lower.contains("code 429")
        || lower.contains("code: 429")
        || lower.contains("error 429")
        || lower.contains("429 too many")
        || lower.contains("429 rate")
        || lower.contains("credit balance")
        || lower.contains("5-hour");
    if explicit_http_or_billing {
        return true;
    }

    // Never treat ordinary local test/compiler failures (e.g. `test_rate_limit_window`)
    // as provider quota cliffs.
    if looks_like_local_test_or_compiler_failure(&lower) {
        return false;
    }

    const QUOTA_PHRASES: &[&str] = &[
        "rate limit exceeded",
        "rate limit reached",
        "hit a rate limit",
        "rate limited",
        "rate limit error",
        "api rate limit",
        "rate_limit_exceeded",
        "rate_limit_error",
        "quota exceeded",
        "usage limit",
        "too many requests",
    ];
    QUOTA_PHRASES
        .iter()
        .any(|p| contains_bounded_phrase(&lower, p))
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
  constant policy [--observe off|shadow|audit] [--json]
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
                let raw = rest
                    .get(i + 1)
                    .context("--allow-path needs a path pattern")?;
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
                let raw = rest
                    .get(i + 1)
                    .context("--anchor-every needs a non-negative integer")?;
                policy.anchor_every = raw.parse().context("--anchor-every must be an integer")?;
                mutated = true;
                i += 2;
            }
            "--frenzy-threshold" => {
                let raw = rest
                    .get(i + 1)
                    .context("--frenzy-threshold needs 0..=100")?;
                policy.frenzy_threshold = raw
                    .parse::<u8>()
                    .context("--frenzy-threshold must be 0..=100")?
                    .min(100);
                mutated = true;
                i += 2;
            }
            "--observe" => {
                policy.observe = match rest.get(i + 1).map(String::as_str) {
                    Some("off") => observe::Mode::Off,
                    Some("shadow" | "on") => observe::Mode::Shadow,
                    Some("audit") => observe::Mode::Audit,
                    _ => bail!("--observe expects off, shadow or audit"),
                };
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
            if policy.compaction_shield {
                "ON"
            } else {
                "off"
            },
            policy.compaction_budget_chars
        );
        println!(
            "  protect_tests     : {}",
            if policy.protect_tests {
                "ON (fail-closed)"
            } else {
                "off"
            }
        );
        println!(
            "  doom_loop_breaker : {} (threshold {} repeats)",
            if policy.doom_loop_breaker {
                "ON"
            } else {
                "off"
            },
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
        println!("  observation mode  : {:?}", policy.observe);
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
    {
        let _lock = HookFileLock::acquire("unlocks")?;
        let mut store: UnlockStore = fs::read_to_string(&store_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        store
            .grants
            .retain(|g| !g.used && g.expires_at_unix >= now);
        store.grants.push(grant.clone());
        write_json_atomic(&store_path, &store)?;
    }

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

    #[test]
    fn shell_parser_and_self_disarm_catch_hardened_bypasses() {
        let cwd = Path::new("/repo");
        // Nested single-quoted python inline script
        assert!(
            extract_mutated_paths(
                "Bash",
                &json!({"command": "python3 -c 'open(\"tests/unit.py\",\"w\").write(\"pass\")'"}),
                cwd,
                cwd
            )
            .contains(&"tests/unit.py".to_string())
        );
        // `git -C . rm`, attached redirection `echo pass>tests/unit.py`, `sh -c`, `cp -t`, `|&`, `xargs rm`
        for cmd in [
            "git -C . rm tests/unit.py",
            "echo pass>tests/unit.py",
            "sh -c 'rm -f tests/unit.py'",
            "cp -t tests /tmp/fake.py",
            "echo hi |& tee tests/unit.py",
            "echo tests/unit.py | xargs rm",
            "find tests -name '*.py' -delete",
        ] {
            let paths = extract_mutated_paths("Bash", &json!({"command": cmd}), cwd, cwd);
            assert!(
                paths.iter().any(|p| p.starts_with("tests")),
                "missed bypass `{cmd}` -> {paths:?}"
            );
        }

        // `lexical_normalize` preserves relative `..` and clamps `/..`
        assert_eq!(
            lexical_normalize(Path::new("../../src/foo.rs")),
            PathBuf::from("../../src/foo.rs")
        );
        assert_eq!(
            lexical_normalize(Path::new("/../etc/passwd")),
            PathBuf::from("/etc/passwd")
        );

        // Self-disarm catches quoted tokens, flag-reordered vow clear, vow set, init --uninstall, and uppercase .CONSTANT.JSON
        assert!(detect_guard_self_disarm(
            "Write",
            &json!({"file_path": ".CONSTANT.JSON"}),
            &[".CONSTANT.JSON".to_string()]
        )
        .is_some());
        for disarm_cmd in [
            "\"constant\" policy --no-guard-tests",
            "constant vow --repo . clear",
            "constant vow set --only '**'",
            "constant init --uninstall",
            "sh -c 'constant unlock --tests'",
        ] {
            assert!(
                detect_guard_self_disarm("Bash", &json!({"command": disarm_cmd}), &[]).is_some(),
                "self-disarm missed: {disarm_cmd}"
            );
        }
        // Pure read-only `constant vow show` stays allowed
        assert!(
            detect_guard_self_disarm("Bash", &json!({"command": "constant vow show --json"}), &[])
                .is_none()
        );
    }

    #[test]
    fn quota_cliff_ignores_test_identifiers_and_local_test_failures() {
        // Failing tests mentioning `rate_limit` must NOT trigger `[constant:quota-cliff]`.
        for benign in [
            "FAILED tests/test_rate_limit_window.py::test_rate_limit_window - AssertionError",
            "test rate_limit::test_rate_limit_window ... FAILED\npanicked at src/limit.rs:12\ntest result: FAILED. 0 passed; 1 failed",
            "--- FAIL: TestRateLimitWindow (0.00s)\n    rate_limit_test.go:19: expected 5",
            "AssertionError: rate_limit_window mismatch",
        ] {
            assert!(
                !is_quota_or_rate_limit_error(benign),
                "false quota-cliff on benign test failure: {benign}"
            );
        }
        // Genuine provider rate-limit / 429 / billing errors MUST still trigger.
        for genuine in [
            "HTTP 429 rate limit exceeded — 5-hour cap reached",
            "API error: rate_limit_exceeded for organization",
            "Error 429: Too Many Requests",
            "Your credit balance is too low to access the Anthropic API",
            "You have hit your usage limit; try again later",
        ] {
            assert!(
                is_quota_or_rate_limit_error(genuine),
                "missed genuine quota-cliff: {genuine}"
            );
        }
    }

    #[test]
    fn compaction_spine_retains_later_sqlite_correction_over_earlier_postgres() {
        use crate::alembic::ir::{ContentBlock, MessageEvent, SessionEvent, SessionMetadata, UniversalSession};

        let make_msg = |role: &str, text: &str| {
            SessionEvent::Message(MessageEvent {
                id: None,
                parent_id: None,
                role: role.to_string(),
                timestamp: None,
                blocks: vec![ContentBlock::text("text", text)],
                metadata: std::collections::BTreeMap::new(),
            })
        };

        let session = UniversalSession {
            ir_version: "transession/v1".to_string(),
            metadata: SessionMetadata::default(),
            events: vec![
                make_msg("user", "Build the invoice persistence layer."),
                make_msg("user", "Always use Postgres for storage."),
                make_msg("user", "Always enforce strict UTC timestamps."),
                make_msg("user", "Never log raw payment tokens."),
                make_msg("user", "Always keep migrations idempotent."),
                make_msg("user", "Never drop columns without a deprecation release."),
                make_msg("user", "Must support deterministic batch exports."),
                make_msg("user", "Always validate currency codes."),
                make_msg("user", "Actually switch to SQLite instead of Postgres."),
                make_msg("assistant", "Switching persistence from Postgres to SQLite."),
                make_msg("user", "Now wire up the migration tests."),
                make_msg("assistant", "Running the migration tests now."),
            ],
        };

        let spine = compile_compaction_spine(&session, "cobalt-99", 1, None, None, 4000);
        assert!(
            spine.contains("Actually switch to SQLite instead of Postgres"),
            "compaction spine dropped later SQLite correction:\n{spine}"
        );
        assert!(
            spine.contains("Later turns supersede earlier constraints"),
            "compaction spine missing precedence hint:\n{spine}"
        );
    }

    #[test]
    fn out_of_repo_shell_writes_are_excluded_from_post_tool_drift() {
        let _guard = crate::TEST_HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "constant-hook-drift-{}",
            uuid::Uuid::new_v4()
        ));
        let repo = tmp.join("repo");
        let outside = tmp.join("scratch");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();

        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", &tmp) };
        let policy = HookPolicy {
            anchor_every: 3,
            ..HookPolicy::default()
        };

        for idx in 1..=5 {
            let target = outside.join(format!("note-{idx}.txt"));
            let input = HookInput {
                harness: HookHarness::Claude,
                session_id: Some("sess-out-of-repo".to_string()),
                cwd: Some(repo.clone()),
                transcript_path: None,
                source: None,
                tool_name: Some("Bash".to_string()),
                tool_id_sha256: None,
                tool_input: json!({"command": format!("echo hi > {}", target.display())}),
                tool_response: Value::Null,
                error: None,
                last_user_input: None,
                stop_hook_active: false,
            };
            let action = handle_post_tool_event(&input, &policy, false).unwrap();
            assert!(
                action.stdout.is_none(),
                "out-of-repo shell write #{idx} unexpectedly emitted advisory: {:?}",
                action.stdout
            );
        }

        let state = load_session_state(&session_key_for(&HookInput {
            harness: HookHarness::Claude,
            session_id: Some("sess-out-of-repo".to_string()),
            cwd: Some(repo.clone()),
            transcript_path: None,
            source: None,
            tool_name: None,
            tool_id_sha256: None,
            tool_input: Value::Null,
            tool_response: Value::Null,
            error: None,
            last_user_input: None,
            stop_hook_active: false,
        }));
        assert_eq!(
            state.unanchored_edits, 0,
            "out-of-repo shell writes must not increment repo unanchored_edits"
        );

        // PreToolUse must STILL see external `~/.constant/policy.json` for self-disarm protection!
        let disarm_paths = extract_mutated_paths(
            "Bash",
            &json!({"command": "rm -f ~/.constant/policy.json"}),
            &repo,
            &repo,
        );
        assert!(
            detect_guard_self_disarm(
                "Bash",
                &json!({"command": "rm -f ~/.constant/policy.json"}),
                &disarm_paths,
            )
            .is_some(),
            "PreToolUse self-disarm must still catch external ~/.constant mutations"
        );

        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
