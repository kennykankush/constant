//! `constant ask`: consult one or multiple agent runtimes in parallel from an
//! unedited conversation ("studio re-amping").
//!
//! Constant seals one frozen Dry Master snapshot of the source conversation,
//! optionally isolates each runtime in its own ephemeral git worktree (with the
//! live dirty workspace mirrored in and cleaned up unconditionally on drop),
//! fans out concurrently across built-in runtimes (`codex`, `claude`,
//! `opencode`), ACP agents, and external `constant-adapter-*` plugins, and
//! returns each mind's answer alongside a deterministic zero-LLM divergence
//! summary.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::adapters::{AdapterEntry, AdapterKind, AdapterRegistry, DirectAskOutcome};
use crate::alembic;
use crate::runs::{self, ProtectConfig, ProtectedSnapshot, RunRecord, SavedTargetRun, SavedVerify, TamperCheck};
use crate::runtime::Runtime;
use crate::trail;
use crate::usage::TokenUsage;

pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 60;
const DIAGNOSTIC_CAP_CHARS: usize = 16_384;
const VERIFY_OUTPUT_CAP_CHARS: usize = 4_096;
const DIFF_CAP_CHARS: usize = 65_536;

#[derive(Clone, Debug)]
pub enum AskSource {
    Session(String),
    From(Runtime),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationMode {
    /// Single target -> `None` (backwards-compatible). Multi-target ->
    /// `Worktree` when inside a git repo, degrading cleanly to `None` outside git.
    Auto,
    /// Ephemeral detached git worktree per target (fails if not in a git repo).
    Worktree,
    /// Pass verified read-only sandbox flags (`codex exec -s read-only`,
    /// `claude --permission-mode plan`, plugin `readonly: true`, ACP permission cancel).
    Readonly,
    /// Run directly in the conversation's working directory with default runtime flags.
    None,
}

impl IsolationMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "worktree" | "wt" => Ok(Self::Worktree),
            "readonly" | "read-only" | "ro" => Ok(Self::Readonly),
            "none" | "off" => Ok(Self::None),
            other => bail!("unknown --isolate mode `{other}` (expected auto|worktree|readonly|none)"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Worktree => "worktree",
            Self::Readonly => "readonly",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EffectiveIsolation {
    Worktree,
    Readonly,
    None,
}

impl EffectiveIsolation {
    fn label(self) -> &'static str {
        match self {
            Self::Worktree => "worktree",
            Self::Readonly => "readonly",
            Self::None => "none",
        }
    }
}

/// Programmatic request shared between `constant ask`, `constant rewind`,
/// `constant replay`, and `constant mcp`.
#[derive(Clone, Debug)]
pub struct AskRequest {
    pub targets: Vec<AdapterEntry>,
    pub source: AskSource,
    pub question: String,
    pub with_tools: bool,
    pub timeout_secs: u64,
    pub isolate: IsolationMode,
    /// Optional git commit ref to check out inside ephemeral worktrees (used by
    /// `constant replay --pin-commit` and `constant rewind --pin-commit`).
    pub base_commit: Option<String>,
    /// Optional projection render mode (`full` | `paged` | `triage` | `severed`).
    pub render: alembic::render::RenderMode,
    /// When true, also run a parallel Severed Innie arm (`<target>@severed`)
    /// alongside the normal projection to test whether stripping prior assistant
    /// narrative breaks Reasoning Fixation (`MemTrapBench`).
    pub compare_severed: bool,
    /// Verbatim tail budget (chars) for `paged` / `triage` projections.
    pub tail_budget: usize,
    /// Optional 1-based turn cutoff for trajectory rewind (`--until-turn K`).
    pub until_turn: Option<usize>,
    /// Optional shell command executed inside each target's workspace/worktree
    /// after the target completes and BEFORE worktree cleanup (e.g., `cargo test`).
    pub verify_cmd: Option<String>,
    /// Per-target wall-clock timeout for `verify_cmd` (seconds).
    pub verify_timeout_secs: u64,
    /// Tamper-proof protected-path guard (`--protect-tests`, `--protect-paths`,
    /// `--restore-protected`) preventing candidate agents from editing tests to
    /// game `--verify-cmd`.
    pub protect: ProtectConfig,
    /// Optional repo-relative files to strip inside ephemeral worktrees before
    /// the target runs (used by `constant replay --ablate-file CLAUDE.md`).
    pub ablate_files: Vec<String>,
    /// When true (used by `constant replay` and `constant dream`), treat the
    /// source input as an ephemeral counterfactual slice and NEVER seal a new
    /// chapter into `~/.constant/snapshots/` or append dead temp paths to
    /// `trail.jsonl` (Invariant #1 & #7, F-006).
    pub ephemeral_snapshot: bool,
}

/// Outcome of running `--verify-cmd` (and/or tamper-guard verification) inside
/// a target's execution directory / ephemeral worktree before cleanup.
#[derive(Clone, Debug)]
pub struct VerifyOutcome {
    pub command: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: u128,
    pub stdout_tail: Option<String>,
    pub stderr_tail: Option<String>,
    pub tampered: bool,
    pub tampered_files: Vec<String>,
    pub protected_files_checked: usize,
    pub protected_restored: bool,
    pub protected_digest: String,
}

impl VerifyOutcome {
    pub fn to_json(&self) -> Value {
        let mut out = json!({
            "command": self.command,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "elapsed_ms": self.elapsed_ms,
            "tampered": self.tampered,
        });
        if !self.tampered_files.is_empty() {
            out["tampered_files"] = json!(self.tampered_files);
        }
        if self.protected_files_checked > 0 {
            out["protected_files_checked"] = json!(self.protected_files_checked);
        }
        if self.protected_restored {
            out["protected_restored"] = json!(true);
        }
        if !self.protected_digest.is_empty() {
            out["protected_digest"] = Value::String(self.protected_digest.clone());
        }
        if let Some(s) = &self.stdout_tail {
            out["stdout_tail"] = Value::String(s.clone());
        }
        if let Some(s) = &self.stderr_tail {
            out["stderr_tail"] = Value::String(s.clone());
        }
        out
    }

    pub fn to_saved(&self) -> SavedVerify {
        SavedVerify {
            command: self.command.clone(),
            passed: self.passed,
            exit_code: self.exit_code,
            timed_out: self.timed_out,
            elapsed_ms: self.elapsed_ms,
            tampered: self.tampered,
            tampered_files: self.tampered_files.clone(),
            protected_files_checked: self.protected_files_checked,
            protected_restored: self.protected_restored,
            protected_digest: self.protected_digest.clone(),
        }
    }
}

#[derive(Debug)]
struct Options {
    req: AskRequest,
    json: bool,
    dry_run: bool,
}

/// Per-target consultation result (both single-mind and multi-mind).
#[derive(Clone, Debug)]
pub struct TargetOutcome {
    pub to: String,
    pub adapter_kind: String,
    pub fork: bool,
    pub ok: bool,
    pub error: Option<String>,
    pub session: Option<String>,
    pub path: Option<String>,
    pub resume: Option<String>,
    pub trail: Option<String>,
    pub receipt: Option<Value>,
    pub answer: Option<String>,
    pub model: Option<String>,
    pub files_touched: Vec<String>,
    pub patch_diff: Option<String>,
    /// Full untruncated `git diff --binary HEAD` persisted under
    /// `~/.constant/runs/<run-id>/patches/` for `constant apply`.
    pub raw_patch_bytes: Option<Vec<u8>>,
    pub verify: Option<VerifyOutcome>,
    pub usage: Option<TokenUsage>,
    pub elapsed_ms: u128,
}

/// Deterministic, zero-LLM behavioral divergence summary across parallel minds.
#[derive(Clone, Debug)]
pub struct DivergenceReport {
    pub targets_succeeded: usize,
    pub targets_failed: usize,
    pub answers_identical: bool,
    pub shared_references: Vec<String>,
    pub unique_references_by_target: BTreeMap<String, Vec<String>>,
    pub files_touched_by_target: BTreeMap<String, Vec<String>>,
    pub patches_produced_by: Vec<String>,
    pub patches_differ: bool,
    pub verify_passed_by: Vec<String>,
    pub verify_failed_by: Vec<String>,
    pub verify_tampered_by: Vec<String>,
    pub verify_differs: bool,
    pub summary: String,
}

impl DivergenceReport {
    pub fn to_json(&self) -> Value {
        let mut out = json!({
            "targets_succeeded": self.targets_succeeded,
            "targets_failed": self.targets_failed,
            "answers_identical": self.answers_identical,
            "shared_references": self.shared_references,
            "unique_references_by_target": self.unique_references_by_target,
            "files_touched_by_target": self.files_touched_by_target,
            "patches_produced_by": self.patches_produced_by,
            "patches_differ": self.patches_differ,
            "summary": self.summary,
        });
        if !self.verify_passed_by.is_empty()
            || !self.verify_failed_by.is_empty()
            || !self.verify_tampered_by.is_empty()
        {
            out["verify_passed_by"] = json!(self.verify_passed_by);
            out["verify_failed_by"] = json!(self.verify_failed_by);
            if !self.verify_tampered_by.is_empty() {
                out["verify_tampered_by"] = json!(self.verify_tampered_by);
            }
            out["verify_differs"] = json!(self.verify_differs);
        }
        out
    }
}

/// Full outcome of executing an [`AskRequest`] (1 or N targets).
#[derive(Clone, Debug)]
pub struct AskReport {
    pub from: String,
    pub source_session: Option<String>,
    pub handle: String,
    pub name: String,
    pub chapter: u32,
    pub snapshot: Option<String>,
    pub cwd: String,
    pub isolation: String,
    pub isolation_explicit: bool,
    pub question_chars: usize,
    pub elapsed_ms: u128,
    pub run_id: Option<String>,
    pub recommended_winner: Option<String>,
    pub apply_hint: Option<String>,
    pub results: Vec<TargetOutcome>,
    pub divergence: Option<DivergenceReport>,
}

impl AskReport {
    pub fn is_multi(&self) -> bool {
        self.results.len() > 1
    }

    pub fn any_ok(&self) -> bool {
        self.results.iter().any(|r| r.ok)
    }

    pub fn all_ok(&self) -> bool {
        self.results.iter().all(|r| r.ok)
    }

    /// Backwards-compatible single-target JSON when `results.len() == 1`, and
    /// structured multi-mind + divergence envelope when `results.len() > 1`.
    pub fn to_json(&self) -> Value {
        if self.results.len() == 1 {
            let r = &self.results[0];
            let mut out = json!({
                "ok": r.ok,
                "to": r.to,
                "adapter_kind": r.adapter_kind,
                "from": self.from,
                "source_session": self.source_session,
                "session": r.session,
                "path": r.path,
                "cwd": self.cwd,
                "resume": r.resume,
                "handle": self.handle,
                "name": self.name,
                "trail": r.trail,
                "snapshot": self.snapshot,
                "receipt": r.receipt,
                "fork": r.fork,
                "question_chars": self.question_chars,
                "answer": r.answer,
                "elapsed_ms": self.elapsed_ms,
            });
            if let Some(model) = &r.model {
                out["model"] = Value::String(model.clone());
            }
            if let Some(err) = &r.error {
                out["error"] = Value::String(err.clone());
            }
            if self.isolation_explicit || self.isolation != "none" {
                out["isolation"] = Value::String(self.isolation.clone());
            }
            if !r.files_touched.is_empty() {
                out["files_touched"] = json!(r.files_touched);
            }
            if let Some(diff) = &r.patch_diff {
                out["patch_diff"] = Value::String(diff.clone());
            }
            if let Some(verify) = &r.verify {
                out["verify"] = verify.to_json();
            }
            if let Some(usage) = &r.usage {
                out["usage"] = usage.to_json();
            }
            if let Some(run_id) = &self.run_id {
                out["run_id"] = Value::String(run_id.clone());
            }
            if let Some(hint) = &self.apply_hint {
                out["apply_hint"] = Value::String(hint.clone());
            }
            return out;
        }

        let target_names: Vec<&str> = self.results.iter().map(|r| r.to.as_str()).collect();
        let rows: Vec<Value> = self
            .results
            .iter()
            .map(|r| {
                let mut row = json!({
                    "ok": r.ok,
                    "to": r.to,
                    "adapter_kind": r.adapter_kind,
                    "fork": r.fork,
                    "session": r.session,
                    "path": r.path,
                    "resume": r.resume,
                    "trail": r.trail,
                    "receipt": r.receipt,
                    "elapsed_ms": r.elapsed_ms,
                });
                if let Some(ans) = &r.answer {
                    row["answer"] = Value::String(ans.clone());
                }
                if let Some(err) = &r.error {
                    row["error"] = Value::String(err.clone());
                }
                if let Some(model) = &r.model {
                    row["model"] = Value::String(model.clone());
                }
                if !r.files_touched.is_empty() {
                    row["files_touched"] = json!(r.files_touched);
                }
                if let Some(diff) = &r.patch_diff {
                    row["patch_diff"] = Value::String(diff.clone());
                }
                if let Some(verify) = &r.verify {
                    row["verify"] = verify.to_json();
                }
                if let Some(usage) = &r.usage {
                    row["usage"] = usage.to_json();
                }
                row
            })
            .collect();

        let mut out = json!({
            "ok": self.any_ok(),
            "all_ok": self.all_ok(),
            "multi": true,
            "from": self.from,
            "source_session": self.source_session,
            "handle": self.handle,
            "name": self.name,
            "trail": format!("ch{:02}", self.chapter),
            "snapshot": self.snapshot,
            "cwd": self.cwd,
            "isolation": self.isolation,
            "question_chars": self.question_chars,
            "elapsed_ms": self.elapsed_ms,
            "targets": target_names,
            "results": rows,
            "divergence": self.divergence.as_ref().map(DivergenceReport::to_json),
        });
        if let Some(run_id) = &self.run_id {
            out["run_id"] = Value::String(run_id.clone());
        }
        if let Some(winner) = &self.recommended_winner {
            out["recommended_winner"] = Value::String(winner.clone());
        }
        if let Some(hint) = &self.apply_hint {
            out["apply_hint"] = Value::String(hint.clone());
        }
        out
    }
}

struct Captured {
    status: ExitStatus,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

/// `constant ask --to RT[,RT...] (--from RT | --session PATH_OR_ID)
/// [--question TEXT | TEXT... | --question -] [--json] [--with-tools]
/// [--isolate auto|worktree|readonly|none] [--timeout SECS] [--dry-run]`
pub fn run(rest: &[String]) -> Result<()> {
    if rest
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        print_help();
        return Ok(());
    }
    let json_requested = rest.iter().any(|arg| arg == "--json");
    let opts = match parse(rest) {
        Ok(opts) => opts,
        Err(error) if json_requested => fail_json(format!("{error:#}")),
        Err(error) => return Err(error),
    };
    if opts.dry_run {
        return emit_dry_run(&opts.req, opts.json);
    }

    match execute(&opts.req) {
        Ok(report) => emit_report(&report, opts.json),
        Err(error) if opts.json => fail_json(format!("{error:#}")),
        Err(error) => Err(error),
    }
}

/// Emit a dry-run summary for an [`AskRequest`] (shared by `constant ask` and
/// headless `constant rewind`).
pub fn emit_dry_run(req: &AskRequest, json: bool) -> Result<()> {
    print_dry_run(req, json)
}

/// Emit a human or JSON report for an [`AskReport`], exiting/failing identically
/// to `constant ask` when targets fail.
pub fn emit_report(report: &AskReport, json: bool) -> Result<()> {
    if !report.is_multi() {
        let only = &report.results[0];
        if !only.ok {
            let msg = only
                .error
                .clone()
                .unwrap_or_else(|| format!("{} failed", only.to));
            if json {
                fail_json(msg);
            }
            bail!("{msg}");
        }
        if json {
            println!("{}", report.to_json());
        } else {
            print_single_human(report, only);
        }
        return Ok(());
    }

    if json {
        println!("{}", report.to_json());
        if !report.any_ok() {
            let _ = std::io::stdout().flush();
            std::process::exit(1);
        }
        return Ok(());
    }

    print_multi_human(report);
    if !report.any_ok() {
        bail!("all {} target runtimes failed", report.results.len());
    }
    Ok(())
}

fn fail_json(error: String) -> ! {
    let out = json!({
        "ok": false,
        "error": error,
    });
    println!("{out}");
    let _ = std::io::stdout().flush();
    std::process::exit(1);
}

fn print_help() {
    println!(
        "\
constant ask \u{2014} consult one or multiple agent runtimes in parallel from this conversation

USAGE
  constant ask --to RT[:MODEL][,RT[:MODEL]...] [--to RT...]
               (--from RT | --session PATH_OR_ID)
               (--question TEXT | TEXT... | --question -)
               [--with-tools] [--render full|paged|triage] [--until-turn K]
               [--isolate auto|worktree|readonly|none]
               [--verify-cmd CMD] [--verify-timeout SECS]
               [--protect-tests] [--protect-paths PATH[,...]] [--restore-protected]
               [--timeout SECS] [--json] [--dry-run]

WHAT IT DOES
  Seals one frozen Dry Master snapshot of the source conversation and consults
  one or more target runtimes headlessly on the question. When multiple targets
  are given (`--to codex,claude,opencode` or repeated `--to`), Constant fans
  out in parallel and computes a deterministic zero-LLM divergence report
  across their answers and workspace diffs.

  Built-in targets (`codex`, `claude`, `opencode`) fork into fresh native
  projections; ACP agents (`~/.constant/runtimes.json`) and external plugins
  (`constant-adapter-<name>`) receive the unedited Dry Master directly.
  The source conversation and any existing target projection are never modified.

ISOLATION
  --isolate auto      (default) `worktree` for multi-target git repos, `none` for single target
  --isolate worktree  ephemeral detached git worktree per target (mirrors dirty diff,
                      captures each target's patch diff, cleans up unconditionally)
  --isolate readonly  verified read-only flags (`codex exec -s read-only`,
                      `claude --permission-mode plan`, plugin `readonly: true`)
  --isolate none      run directly in the conversation's working directory

EXAMPLES
  constant ask --to claude --session \"$CODEX_THREAD_ID\" \\
    --question \"Review this plan for hidden failure modes.\" --json

  constant ask --to codex,claude,opencode --session cobalt-37 \\
    --with-tools --isolate worktree \\
    --question \"Find the root cause and propose a minimal patch.\" --json
"
    );
}

fn parse(rest: &[String]) -> Result<Options> {
    let mut raw_targets: Vec<String> = Vec::new();
    let mut source: Option<AskSource> = None;
    let mut question: Option<String> = None;
    let mut question_words = Vec::new();
    let mut json = false;
    let mut with_tools = false;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut dry_run = false;
    let mut isolate = IsolationMode::Auto;
    let mut render = alembic::render::RenderMode::Full;
    let mut compare_severed = false;
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;
    let mut until_turn: Option<usize> = None;
    let mut verify_cmd: Option<String> = None;
    let mut verify_timeout_secs = DEFAULT_VERIFY_TIMEOUT_SECS;
    let mut protect = ProtectConfig::default();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--to" => {
                raw_targets.push(flag_value(rest, i, "--to")?);
                i += 2;
            }
            "--session" => {
                if source.is_some() {
                    bail!("--session cannot be combined with --from");
                }
                source = Some(AskSource::Session(flag_value(rest, i, "--session")?));
                i += 2;
            }
            "--from" => {
                if source.is_some() {
                    bail!("--from cannot be combined with --session");
                }
                source = Some(AskSource::From(Runtime::parse(&flag_value(
                    rest, i, "--from",
                )?)?));
                i += 2;
            }
            "--question" => {
                question = Some(flag_value(rest, i, "--question")?);
                i += 2;
            }
            "--isolate" => {
                isolate = IsolationMode::parse(&flag_value(rest, i, "--isolate")?)?;
                i += 2;
            }
            "--render" => {
                render = alembic::render::RenderMode::parse(&flag_value(rest, i, "--render")?)?;
                i += 2;
            }
            "--sever" => {
                render = alembic::render::RenderMode::Severed;
                i += 1;
            }
            "--compare-severed" => {
                compare_severed = true;
                i += 1;
            }
            "--tail" => {
                tail_budget = flag_value(rest, i, "--tail")?
                    .parse()
                    .context("--tail takes a character budget, e.g. --tail 8000")?;
                i += 2;
            }
            "--until-turn" => {
                let raw = flag_value(rest, i, "--until-turn")?;
                let k: usize = raw
                    .parse()
                    .with_context(|| format!("--until-turn must be a positive integer, got {raw}"))?;
                if k == 0 {
                    bail!("--until-turn must be >= 1");
                }
                until_turn = Some(k);
                i += 2;
            }
            "--verify-cmd" => {
                let cmd = flag_value(rest, i, "--verify-cmd")?;
                if cmd.trim().is_empty() {
                    bail!("--verify-cmd cannot be empty");
                }
                verify_cmd = Some(cmd);
                i += 2;
            }
            "--verify-timeout" => {
                let raw = flag_value(rest, i, "--verify-timeout")?;
                verify_timeout_secs = raw.parse().with_context(|| {
                    format!("--verify-timeout must be a positive integer, got {raw}")
                })?;
                if verify_timeout_secs == 0 {
                    bail!("--verify-timeout must be greater than zero");
                }
                i += 2;
            }
            "--protect-tests" => {
                protect.protect_tests = true;
                i += 1;
            }
            "--protect-paths" => {
                let raw = flag_value(rest, i, "--protect-paths")?;
                for part in raw.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        protect.extra_paths.push(p.to_string());
                    }
                }
                i += 2;
            }
            "--restore-protected" => {
                protect.restore_before_verify = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            "--timeout" => {
                let raw = flag_value(rest, i, "--timeout")?;
                timeout_secs = raw
                    .parse()
                    .with_context(|| format!("--timeout must be a positive integer, got {raw}"))?;
                if timeout_secs == 0 {
                    bail!("--timeout must be greater than zero");
                }
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--" => {
                i += 1;
            }
            other if other.starts_with('-') => bail!("unknown flag: {other}"),
            other => {
                question_words.push(other.to_string());
                i += 1;
            }
        }
    }

    if raw_targets.is_empty() {
        bail!("ask requires --to codex|claude|opencode|antigravity|<acp|plugin>[,...]");
    }
    let targets = resolve_targets(&raw_targets)?;

    let source = source.context("ask requires --from RT or --session PATH_OR_ID")?;
    let mut question = match (question, question_words.is_empty()) {
        (Some(q), true) => q,
        (None, false) => question_words.join(" "),
        (Some(_), false) => bail!("use either --question TEXT or trailing question text, not both"),
        (None, true) => bail!("ask requires a question (--question TEXT or --question -)"),
    };
    if question.trim() == "-" {
        let mut stdin = String::new();
        std::io::stdin()
            .read_to_string(&mut stdin)
            .context("could not read the question from stdin")?;
        question = stdin;
    }
    let question = question.trim().to_string();
    if question.is_empty() {
        bail!("ask question is empty");
    }

    Ok(Options {
        req: AskRequest {
            targets,
            source,
            question,
            with_tools,
            timeout_secs,
            isolate,
            base_commit: None,
            render,
            compare_severed,
            tail_budget,
            until_turn,
            verify_cmd,
            verify_timeout_secs,
            protect,
            ablate_files: Vec::new(),
            ephemeral_snapshot: false,
        },
        json,
        dry_run,
    })
}

/// Parse comma-separated and/or repeated target specs (`<harness>` or
/// `<harness>:<model>`), resolve them through the adapter registry, verify
/// `can_ask()`, and deduplicate on `(id, model_override)` while preserving order.
pub fn resolve_targets(raw_targets: &[String]) -> Result<Vec<AdapterEntry>> {
    let registry = AdapterRegistry::load(false);
    let mut resolved = Vec::new();
    let mut seen: BTreeSet<(crate::adapters::RuntimeId, Option<String>)> = BTreeSet::new();

    for raw in raw_targets {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                bail!("empty target in `--to {raw}`");
            }
            let entry = registry.resolve_target_spec(trimmed)?;
            if !entry.capabilities.can_ask() {
                bail!(
                    "runtime `{}` does not support headless ask (see `constant runtimes`)",
                    entry.id
                );
            }
            if seen.insert((entry.id.clone(), entry.model_override.clone())) {
                resolved.push(entry);
            }
        }
    }
    if resolved.is_empty() {
        bail!("ask requires at least one target runtime");
    }
    Ok(resolved)
}

fn flag_value(rest: &[String], i: usize, flag: &str) -> Result<String> {
    match rest.get(i + 1) {
        Some(v) if !v.starts_with("--") => Ok(v.clone()),
        _ => bail!("{flag} needs a value"),
    }
}

fn dry_run_entry(req: &AskRequest, target: &AdapterEntry) -> Result<Value> {
    let readonly = req.isolate == IsolationMode::Readonly;
    match &target.kind {
        AdapterKind::Builtin(rt) => {
            let resume = rt.ask_args_readonly_with_model(
                "<target-session>",
                readonly,
                target.model_override.as_deref(),
            )?;
            let mut v = json!({
                "to": target.display_label(),
                "adapter_kind": "builtin",
                "target_argv": resume,
                "fork": target.capabilities.write_native,
            });
            if let Some(m) = &target.model_override {
                v["model"] = Value::String(m.clone());
            }
            Ok(v)
        }
        AdapterKind::Acp(cfg) => Ok(json!({
            "to": target.display_label(),
            "adapter_kind": "acp",
            "command": cfg.command,
            "args": cfg.args,
            "fork": false,
        })),
        AdapterKind::Plugin(spec) => Ok(json!({
            "to": target.display_label(),
            "adapter_kind": "plugin",
            "executable": spec.executable.display().to_string(),
            "fork": false,
        })),
    }
}

fn print_dry_run(req: &AskRequest, json: bool) -> Result<()> {
    if req.targets.len() == 1 {
        let target = &req.targets[0];
        let mut entry = dry_run_entry(req, target)?;
        if json {
            entry["dry_run"] = Value::Bool(true);
            entry["question_chars"] = json!(req.question.chars().count());
            entry["timeout_secs"] = json!(req.timeout_secs);
            entry["render"] = json!(req.render.label());
            if let Some(k) = req.until_turn {
                entry["until_turn"] = json!(k);
            }
            if let Some(ref v) = req.verify_cmd {
                entry["verify_cmd"] = json!(v);
            }
            if req.protect.is_active() {
                entry["protect_tests"] = json!(req.protect.protect_tests);
                if !req.protect.extra_paths.is_empty() {
                    entry["protect_paths"] = json!(req.protect.extra_paths);
                }
                if req.protect.restore_before_verify {
                    entry["restore_protected"] = json!(true);
                }
            }
            if req.isolate != IsolationMode::Auto {
                entry["isolate"] = json!(req.isolate.label());
            }
            println!("{entry}");
        } else {
            let label = target.display_label();
            match &target.kind {
                AdapterKind::Builtin(rt) if target.capabilities.write_native => {
                    let argv = rt.ask_args_readonly_with_model(
                        "<target-session>",
                        req.isolate == IsolationMode::Readonly,
                        target.model_override.as_deref(),
                    )?;
                    println!(
                        "dry-run: would seal the dry master, fork to {label}, then run:\n  {} {}",
                        rt.bin(),
                        shell_words(&argv)
                    );
                }
                AdapterKind::Builtin(rt) => {
                    let argv = rt.ask_args_readonly_with_model(
                        "<target-session>",
                        req.isolate == IsolationMode::Readonly,
                        target.model_override.as_deref(),
                    )?;
                    println!(
                        "dry-run: would seal the dry master and stream it directly to {label} via:\n  {} {}",
                        rt.bin(),
                        shell_words(&argv)
                    );
                }
                AdapterKind::Acp(cfg) => {
                    println!(
                        "dry-run: would seal the dry master and prompt ACP agent `{label}` via:\n  {} {}",
                        cfg.command,
                        shell_words(&cfg.args)
                    );
                }
                AdapterKind::Plugin(spec) => {
                    println!(
                        "dry-run: would seal the dry master and invoke plugin `{label}`:\n  {} ask",
                        spec.executable.display()
                    );
                }
            }
        }
        return Ok(());
    }

    let mut entries = Vec::with_capacity(req.targets.len());
    for target in &req.targets {
        entries.push(dry_run_entry(req, target)?);
    }
    if json {
        println!(
            "{}",
            json!({
                "dry_run": true,
                "multi": true,
                "isolate": req.isolate.label(),
                "render": req.render.label(),
                "until_turn": req.until_turn,
                "verify_cmd": req.verify_cmd,
                "protect_tests": req.protect.protect_tests,
                "protect_paths": req.protect.extra_paths,
                "restore_protected": req.protect.restore_before_verify,
                "targets": entries,
                "question_chars": req.question.chars().count(),
                "timeout_secs": req.timeout_secs,
            })
        );
    } else {
        println!(
            "dry-run: would seal ONE dry master and consult {} runtimes in parallel (isolate: {}, render: {}):",
            req.targets.len(),
            req.isolate.label(),
            req.render.label(),
        );
        for target in &req.targets {
            println!("  - {} ({})", target.display_label(), target.kind.label());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Core execution engine (shared by CLI and `constant mcp`)
// ---------------------------------------------------------------------------

struct PreparedTarget {
    entry: AdapterEntry,
    /// Optional explicit display label override (e.g. `claude:sonnet@severed`
    /// when `--compare-severed` races a full mind against a Severed Innie).
    label_override: Option<String>,
    exec_dir: PathBuf,
    worktree: Option<EphemeralWorktree>,
    /// Pre-run SHA-256 baseline of protected test/path files (when `--protect-tests`
    /// or `--protect-paths` is active).
    protected_snapshot: Option<ProtectedSnapshot>,
    /// Built-in materialized projection info, if `entry.kind` is `Builtin`.
    builtin_proj: Option<PreparedBuiltin>,
    /// Projected Dry Master for ACP / plugin targets.
    direct_session: Option<alembic::ir::UniversalSession>,
    receipt_json: Value,
    trail_label: String,
}

struct PreparedBuiltin {
    rt: Runtime,
    id: String,
    path: PathBuf,
    resume: String,
}

/// Execute a single- or multi-target consultation in-process.
///
/// 1. Loads and distills the source conversation ONCE into Constant's Dry Master.
/// 2. Seals ONE immutable snapshot (`chNN`) before any target runs.
/// 3. Prepares per-target isolation (ephemeral git worktrees when active) and
///    native forks sequentially so registries/SQLite never race.
/// 4. Fans out concurrently across all targets via `std::thread::scope`.
/// 5. Captures each worktree's net diff, tears down worktrees unconditionally,
///    and computes deterministic divergence across all answers.
pub fn execute(req: &AskRequest) -> Result<AskReport> {
    execute_with_patch(req, None)
}

/// Experiments freeze tracked changes once before dispatching any arm.
pub(crate) fn execute_with_patch(
    req: &AskRequest,
    frozen_patch: Option<&[u8]>,
) -> Result<AskReport> {
    if req.targets.is_empty() {
        bail!("ask requires at least one target runtime");
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(req.timeout_secs);

    // Expand target plan: when `compare_severed` is active and primary render is
    // not already `Severed`, pair each target with a Severed Innie twin arm so
    // Full/Triage vs. Severed race head-to-head in isolated worktrees.
    let mut plan: Vec<(AdapterEntry, alembic::render::RenderMode, Option<String>)> =
        Vec::with_capacity(req.targets.len() * if req.compare_severed { 2 } else { 1 });
    for entry in &req.targets {
        plan.push((entry.clone(), req.render, None));
        if req.compare_severed && req.render != alembic::render::RenderMode::Severed {
            plan.push((
                entry.clone(),
                alembic::render::RenderMode::Severed,
                Some(format!("{}@severed", entry.display_label())),
            ));
        }
    }
    let multi = plan.len() > 1;

    let here = std::env::current_dir().ok();
    let (src_path, src_id, from_rt) = match &req.source {
        AskSource::Session(arg) => {
            let resolved = crate::resolve_session_arg(arg)?;
            let (rt, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            (resolved, id, rt)
        }
        AskSource::From(rt) => {
            let (p, id) = alembic::active_session(*rt, here.as_deref(), None)
                .context("no conversation found here to consult from")?;
            (p, id, *rt)
        }
    };

    let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
    let total_turns = dry
        .session
        .events
        .iter()
        .filter(|e| matches!(e, alembic::ir::SessionEvent::Message(_)))
        .count();
    if total_turns == 0 {
        bail!("no conversation to consult from yet");
    }
    if let Some(k) = req.until_turn {
        if k == 0 {
            bail!("--until-turn must be >= 1");
        }
        if k > total_turns {
            bail!("--until-turn {k} exceeds conversation length ({total_turns} turns)");
        }
    }

    let root = dry.root_name();
    let (conv_id, last_n, _) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&dry.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());

    let work_dir: PathBuf = dry
        .session
        .metadata
        .cwd
        .clone()
        .filter(|p| p.is_dir())
        .or_else(|| here.clone())
        .unwrap_or_else(|| PathBuf::from("."));

    let pinned_commit = req
        .base_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Resolve effective isolation mode before sealing or preparing projections.
    // Force Worktree whenever `base_commit` or `ablate_files` is requested so
    // single-target `--pin-commit` / `--ablate-file` NEVER silently runs on live HEAD (F-017c).
    let needs_worktree = pinned_commit.is_some() || !req.ablate_files.is_empty();
    let effective_isolation = match req.isolate {
        IsolationMode::Auto => {
            if (multi || needs_worktree) && git_repo_context(&work_dir).is_some() {
                EffectiveIsolation::Worktree
            } else if needs_worktree {
                bail!(
                    "--pin-commit / --ablate-file requires a git repository worktree (not a git repo: {})",
                    work_dir.display()
                );
            } else {
                EffectiveIsolation::None
            }
        }
        IsolationMode::Worktree => {
            if git_repo_context(&work_dir).is_none() {
                bail!(
                    "--isolate worktree requires a git repository (not a git repo: {})",
                    work_dir.display()
                );
            }
            EffectiveIsolation::Worktree
        }
        IsolationMode::Readonly => {
            if needs_worktree {
                bail!("--pin-commit / --ablate-file cannot be combined with `--isolate readonly`");
            }
            EffectiveIsolation::Readonly
        }
        IsolationMode::None => {
            if needs_worktree {
                bail!("--pin-commit / --ablate-file cannot be combined with `--isolate none`");
            }
            EffectiveIsolation::None
        }
    };
    let git_ctx = git_repo_context(&work_dir);

    // Seal ONE frozen Dry Master snapshot for this consultation chapter —
    // SKIP when `ephemeral_snapshot` is set (replay/dream Turn-K slices must
    // NEVER overwrite or thin the canonical Dry Master, F-006), AND reuse the
    // existing latest chapter when `source_sha256` is unchanged (F-009).
    let (n, snapshot) = if req.ephemeral_snapshot {
        (last_n.max(1), None)
    } else {
        let cur_sha = alembic::dry_record_meta(&dry.session).and_then(|m| m.source_sha256);
        let reused = cur_sha.as_deref().and_then(|sha| {
            let (prev_n, prev_path) = trail::latest_snapshot_entry(&conv_id)?;
            let prev_text = std::fs::read_to_string(&prev_path).ok()?;
            let prev_session =
                serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text).ok()?;
            let prev_sha = alembic::dry_record_meta(&prev_session)?.source_sha256?;
            (prev_sha == sha).then_some((prev_n, prev_path))
        });
        if let Some((prev_n, prev_path)) = reused {
            (prev_n, Some(prev_path))
        } else {
            let next_n = last_n.saturating_add(1);
            let snap = match alembic::write_snapshot_unique(&dry.session, &conv_id, next_n, from_rt) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("warning: record not written: {e}");
                    None
                }
            };
            (next_n, snap)
        }
    };

    // Capture the live dirty diff ONCE if worktree isolation is enabled and no
    // historical `base_commit` was pinned, so every parallel brain starts from
    // the exact same uncommitted code state.
    let dirty_patch =
        if effective_isolation == EffectiveIsolation::Worktree && pinned_commit.is_none() {
            if let Some(ref ctx) = git_ctx {
                capture_dirty_patch(&ctx.repo_root)?
            } else {
                None
            }
        } else {
            None
        };

    // Prepare every target sequentially (fast, zero SQLite/trail/worktree races).
    let mut prepared = Vec::with_capacity(plan.len());
    for (idx, (entry, target_render, label_override)) in plan.iter().enumerate() {
        let worktree = if effective_isolation == EffectiveIsolation::Worktree {
            let ctx = git_ctx
                .as_ref()
                .expect("git_ctx verified for Worktree isolation");
            Some(EphemeralWorktree::create(
                ctx,
                pinned_commit,
                frozen_patch.or(dirty_patch.as_deref()),
                &req.ablate_files,
                idx,
            )?)
        } else {
            None
        };
        let exec_dir = worktree
            .as_ref()
            .map(|wt| wt.work_dir.clone())
            .unwrap_or_else(|| work_dir.clone());
        let protected_snapshot = if req.protect.is_active() {
            let root = worktree
                .as_ref()
                .map(|wt| wt.wt_root.as_path())
                .unwrap_or(exec_dir.as_path());
            Some(ProtectedSnapshot::capture(root, &req.protect)?)
        } else {
            None
        };

        let mut projected = alembic::project_from_dry(&dry, req.with_tools);
        if req.ephemeral_snapshot {
            // Re-distillation can stamp today's HEAD and branch. A pinned
            // experiment must expose only its own execution directory.
            projected.session.metadata.extra.clear();
            projected.session.metadata.cwd = Some(exec_dir.clone());
        }
        if let Some(k) = req.until_turn {
            alembic::truncate_distilled(&mut projected, k)?;
        }
        match target_render {
            alembic::render::RenderMode::Full => {}
            alembic::render::RenderMode::Paged => {
                let anchor = alembic::render::git_anchor(Some(exec_dir.as_path()));
                let stats = alembic::render::render_paged(
                    &mut projected.session,
                    &naming.handle,
                    &naming.name,
                    n,
                    from_rt.label(),
                    entry.id.as_str(),
                    anchor.as_deref(),
                    req.tail_budget,
                );
                projected.receipt.indexed = stats.indexed;
            }
            alembic::render::RenderMode::Triage => {
                let stats = alembic::render::render_triage_consult(
                    &mut projected.session,
                    &naming.handle,
                    n,
                    req.tail_budget,
                );
                projected.receipt.indexed = stats.indexed;
                projected.receipt.pinned = stats.pinned;
                projected.receipt.triaged_tools = stats.triaged_tools;
                projected.receipt.superseded_reads = stats.superseded_reads;
                projected.receipt.resolved_errors = stats.resolved_errors;
            }
            alembic::render::RenderMode::Severed => {
                let stats = alembic::render::render_severed_consult(
                    &mut projected.session,
                    &naming.handle,
                    n,
                );
                if let Some(gt) = alembic::render::git_live_ground_truth(Some(exec_dir.as_path())) {
                    alembic::render::append_live_ground_truth(&mut projected.session, &gt);
                }
                projected.receipt.indexed = stats.indexed;
                projected.receipt.pinned = stats.pinned;
                projected.receipt.triaged_tools = stats.triaged_tools;
                projected.receipt.superseded_reads = stats.superseded_reads;
                projected.receipt.resolved_errors = stats.resolved_errors;
            }
        }
        let receipt_json = serde_json::to_value(projected.receipt).unwrap_or(Value::Null);
        let title = trail::title(n, from_rt, &naming.name, &naming.handle);

        match &entry.kind {
            AdapterKind::Builtin(rt) if entry.capabilities.write_native => {
                if worktree.is_some() {
                    projected.session.metadata.cwd = Some(exec_dir.clone());
                }
                let (id, written, _, codex_receipt) = alembic::distill_write_with_codex_receipt(
                    &mut projected,
                    &src_path,
                    *rt,
                    None,
                    Some(&title),
                )?;
                let mode = if worktree.is_some() {
                    "consult-worktree"
                } else if multi {
                    "consult-fork"
                } else {
                    "new-fork"
                };
                if !req.ephemeral_snapshot
                    && let Err(e) = trail::record(&trail::CarryRow {
                        n,
                        conv_id: &conv_id,
                        slug: &slug,
                        cwd: Some(&work_dir),
                        source_id: &src_id,
                        source_path: &src_path,
                        from: from_rt,
                        to: rt.label(),
                        id: &id,
                        path: &written,
                        title: &title,
                        mode,
                        snapshot: snapshot.as_deref(),
                        handle: &naming.handle,
                        name: &naming.name,
                        named: naming.named,
                    })
                {
                    if let Some(ref cr) = codex_receipt {
                        if let Err(ce) = alembic::rollback_codex_materialization(cr) {
                            return Err(e).context(format!(
                                "trail ledger write failed in ask AND Codex rollback failed ({ce})"
                            ));
                        }
                        return Err(e).context(
                            "trail ledger write failed in ask (Codex projection rolled back)",
                        );
                    }
                    return Err(e).context("trail ledger write failed in ask");
                }
                let resume = rt.resume_hint(&id);
                prepared.push(PreparedTarget {
                    entry: entry.clone(),
                    label_override: label_override.clone(),
                    exec_dir,
                    worktree,
                    protected_snapshot,
                    builtin_proj: Some(PreparedBuiltin {
                        rt: *rt,
                        id,
                        path: written,
                        resume,
                    }),
                    direct_session: None,
                    receipt_json,
                    trail_label: title,
                });
            }
            AdapterKind::Builtin(_) | AdapterKind::Acp(_) | AdapterKind::Plugin(_) => {
                // Record a lightweight `consult` row in the ledger so the
                // chapter & Dry Master remain discoverable in `constant trail`
                // without polluting native projection `route` DAGs.
                let consult_title = format!(
                    "{} \u{b7} ch{n:02} \u{b7} consult {} \u{b7} {}",
                    naming.name, entry.id, naming.handle
                );
                if !req.ephemeral_snapshot
                    && let Err(e) = trail::record(&trail::CarryRow {
                        n,
                        conv_id: &conv_id,
                        slug: &slug,
                        cwd: Some(&work_dir),
                        source_id: &src_id,
                        source_path: &src_path,
                        from: from_rt,
                        to: entry.id.as_str(),
                        id: "",
                        path: Path::new(""),
                        title: &consult_title,
                        mode: "consult",
                        snapshot: snapshot.as_deref(),
                        handle: &naming.handle,
                        name: &naming.name,
                        named: naming.named,
                    })
                {
                    eprintln!("warning: trail ledger write failed: {e}");
                }
                prepared.push(PreparedTarget {
                    entry: entry.clone(),
                    label_override: label_override.clone(),
                    exec_dir,
                    worktree,
                    protected_snapshot,
                    builtin_proj: None,
                    direct_session: Some(projected.session),
                    receipt_json,
                    trail_label: format!("ch{n:02}"),
                });
            }
        }
    }

    // Fan out across all prepared targets (direct for 1, scoped threads for N>1).
    let readonly = effective_isolation == EffectiveIsolation::Readonly;
    let verify_cmd = req.verify_cmd.as_deref();
    let verify_timeout_secs = req.verify_timeout_secs;
    let protect = &req.protect;
    let results: Vec<TargetOutcome> = if prepared.len() == 1 {
        let target = prepared.pop().unwrap();
        vec![run_prepared_target(
            target,
            &req.question,
            req.with_tools,
            readonly,
            req.timeout_secs,
            &naming.handle,
            deadline,
            verify_cmd,
            verify_timeout_secs,
            protect,
        )]
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = prepared
                .into_iter()
                .map(|target| {
                    let question = &req.question;
                    let handle = &naming.handle;
                    let with_tools = req.with_tools;
                    let timeout_secs = req.timeout_secs;
                    scope.spawn(move || {
                        run_prepared_target(
                            target,
                            question,
                            with_tools,
                            readonly,
                            timeout_secs,
                            handle,
                            deadline,
                            verify_cmd,
                            verify_timeout_secs,
                            protect,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| TargetOutcome {
                        to: "unknown".to_string(),
                        adapter_kind: "unknown".to_string(),
                        fork: false,
                        ok: false,
                        error: Some("target worker thread panicked".to_string()),
                        session: None,
                        path: None,
                        resume: None,
                        trail: None,
                        receipt: None,
                        answer: None,
                        model: None,
                        files_touched: Vec::new(),
                        patch_diff: None,
                        raw_patch_bytes: None,
                        verify: None,
                        usage: None,
                        elapsed_ms: 0,
                    })
                })
                .collect()
        })
    };

    let divergence = if results.len() > 1 {
        Some(compute_divergence(&results))
    } else {
        None
    };

    // Persist a reusable RunRecord + raw untruncated patches + Cognitive Receipt
    // whenever any target produced a worktree patch OR verification / tamper
    // protection ran, so the user can land the verified winner with
    // `constant apply <run-id> [TARGET]`.
    let should_persist_run = results.iter().any(|r| r.raw_patch_bytes.is_some())
        || req.verify_cmd.is_some()
        || req.protect.is_active();
    let (run_id, recommended_winner, apply_hint) = if should_persist_run {
        let dry_sha = snapshot
            .as_deref()
            .and_then(|p| alembic::sha256::hex_file(p).ok())
            .or_else(|| alembic::dry_record_meta(&dry.session).and_then(|m| m.source_sha256));
        let repo_root_str = git_ctx.as_ref().map(|c| c.repo_root.display().to_string());
        let base_commit_str = pinned_commit.map(str::to_string).or_else(|| {
            alembic::render::git_head(Some(work_dir.as_path())).1
        });
        let mut raw_patches: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let saved_targets: Vec<SavedTargetRun> = results
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                if let Some(bytes) = &r.raw_patch_bytes
                    && !bytes.is_empty()
                {
                    raw_patches.insert(idx, bytes.clone());
                }
                SavedTargetRun {
                    to: r.to.clone(),
                    adapter_kind: r.adapter_kind.clone(),
                    ok: r.ok,
                    model: r.model.clone(),
                    error: r.error.as_deref().map(|e| alembic::redact_text(e).0),
                    elapsed_ms: r.elapsed_ms,
                    files_touched: r.files_touched.clone(),
                    patch_file: None,
                    patch_sha256: None,
                    patch_bytes: 0,
                    verify: r.verify.as_ref().map(VerifyOutcome::to_saved),
                    usage: r.usage,
                    resume: r.resume.clone(),
                }
            })
            .collect();
        let id = runs::mint_run_id();
        let rec = RunRecord {
            schema: runs::RUN_SCHEMA.to_string(),
            run_id: id.clone(),
            created_at: chrono::Utc::now().to_rfc3339(),
            handle: naming.handle.clone(),
            name: naming.name.clone(),
            chapter: n,
            dry_master_sha256: dry_sha,
            snapshot: snapshot.as_ref().map(|p| p.display().to_string()),
            repo_root: repo_root_str,
            base_commit: base_commit_str,
            until_turn: req.until_turn,
            render: req.render.label().to_string(),
            verify_cmd: req.verify_cmd.clone(),
            protect_tests: req.protect.protect_tests,
            protect_paths: req.protect.extra_paths.clone(),
            recommended_winner: None,
            targets: saved_targets,
        };
        match runs::save_run(rec, &raw_patches) {
            Ok((_dir, saved)) => {
                let hint = saved.recommended_winner.as_ref().map(|w| {
                    if saved.targets.len() == 1 {
                        format!("constant apply {}", saved.run_id)
                    } else {
                        format!("constant apply {} {w}", saved.run_id)
                    }
                });
                (Some(saved.run_id), saved.recommended_winner, hint)
            }
            Err(e) => {
                eprintln!("warning: run archive not written: {e}");
                (None, None, None)
            }
        }
    } else {
        (None, None, None)
    };

    Ok(AskReport {
        from: from_rt.label().to_string(),
        source_session: match &req.source {
            AskSource::Session(s) => Some(s.clone()),
            AskSource::From(_) => None,
        },
        handle: naming.handle,
        name: naming.name,
        chapter: n,
        snapshot: snapshot.as_ref().map(|p| p.display().to_string()),
        cwd: work_dir.display().to_string(),
        isolation: effective_isolation.label().to_string(),
        isolation_explicit: req.isolate != IsolationMode::Auto,
        question_chars: req.question.chars().count(),
        elapsed_ms: started.elapsed().as_millis(),
        run_id,
        recommended_winner,
        apply_hint,
        results,
        divergence,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_prepared_target(
    target: PreparedTarget,
    question: &str,
    with_tools: bool,
    readonly: bool,
    timeout_secs: u64,
    handle: &str,
    deadline: Instant,
    verify_cmd: Option<&str>,
    verify_timeout_secs: u64,
    protect: &ProtectConfig,
) -> TargetOutcome {
    let target_started = Instant::now();
    let to = target
        .label_override
        .unwrap_or_else(|| target.entry.display_label());
    let adapter_kind = target.entry.kind.label().to_string();
    let fork = target.builtin_proj.is_some();
    let model_override = target.entry.model_override.clone();

    let exec_result: Result<DirectAskOutcome> = match &target.entry.kind {
        AdapterKind::Builtin(Runtime::Antigravity) => {
            let session = target
                .direct_session
                .as_ref()
                .expect("antigravity target must have projected session");
            invoke_antigravity_direct(
                session,
                question,
                &target.exec_dir,
                with_tools,
                readonly,
                model_override.as_deref(),
                Some(handle),
                timeout_secs,
                deadline,
            )
        }
        AdapterKind::Builtin(_) => {
            let proj = target
                .builtin_proj
                .as_ref()
                .expect("builtin target must have prepared projection");
            let usage_before =
                crate::usage::extract_from_native_session(proj.rt, &proj.path).unwrap_or_default();
            invoke_builtin(
                proj.rt,
                &proj.id,
                &target.exec_dir,
                question,
                readonly,
                model_override.as_deref(),
                timeout_secs,
                deadline,
            )
            .map(|answer| {
                // For OpenCode, re-export the updated session from its SQLite
                // store before reading post-run token usage (F-021a).
                let post_path = if proj.rt == Runtime::OpenCode {
                    alembic::formats::export_opencode_to_cache(&proj.id)
                        .unwrap_or_else(|_| proj.path.clone())
                } else {
                    proj.path.clone()
                };
                let usage_delta = crate::usage::extract_from_native_session(proj.rt, &post_path)
                    .map(|after| after.delta_since(&usage_before))
                    .filter(|u| !u.is_empty());
                DirectAskOutcome {
                    answer,
                    model: model_override.clone(),
                    session: Some(proj.id.clone()),
                    resume: Some(proj.resume.clone()),
                    usage: usage_delta,
                }
            })
        }
        AdapterKind::Acp(cfg) => {
            let session = target
                .direct_session
                .as_ref()
                .expect("acp target must have projected session");
            crate::adapters::acp::ask_acp(
                cfg,
                session,
                question,
                &target.exec_dir,
                with_tools,
                Some(handle),
                deadline,
            )
        }
        AdapterKind::Plugin(spec) => {
            let session = target
                .direct_session
                .as_ref()
                .expect("plugin target must have projected session");
            crate::adapters::plugin::ask_plugin(
                spec,
                session,
                question,
                &target.exec_dir,
                with_tools,
                readonly,
                deadline,
            )
        }
    };

    // 1. Capture the candidate's net workspace edits & full raw patch BEFORE
    //    any tamper-guard restoration or worktree cleanup.
    let (files_touched, patch_diff, raw_patch_bytes) = match target.worktree.as_ref() {
        Some(wt) => wt.capture_diff(),
        None => (Vec::new(), None, None),
    };

    // 2. Check protected test/path hashes (and optionally restore originals)
    //    BEFORE executing `--verify-cmd` so test tampering can never cheat.
    let tamper_check: Option<TamperCheck> = target.protected_snapshot.as_ref().and_then(|snap| {
        let root = target
            .worktree
            .as_ref()
            .map(|wt| wt.wt_root.as_path())
            .unwrap_or(target.exec_dir.as_path());
        snap.check_and_maybe_restore(root, protect, target.worktree.is_some())
            .ok()
    });

    // 3. Run optional objective `--verify-cmd` inside the target workspace,
    //    merging tamper-guard status (a tampered candidate NEVER passes).
    let verify = if exec_result.is_ok() {
        match verify_cmd {
            Some(vcmd) => {
                let mut outcome = run_verify_cmd(vcmd, &target.exec_dir, verify_timeout_secs);
                if let Some(tc) = tamper_check {
                    outcome.tampered = tc.tampered;
                    outcome.tampered_files = tc.tampered_files;
                    outcome.protected_files_checked = tc.protected_files_checked;
                    outcome.protected_restored = tc.restored;
                    outcome.protected_digest = tc.baseline_digest;
                    if outcome.tampered {
                        outcome.passed = false;
                    }
                }
                Some(outcome)
            }
            None => tamper_check.map(|tc| VerifyOutcome {
                command: "(tamper-guard)".to_string(),
                passed: !tc.tampered,
                exit_code: Some(if tc.tampered { 1 } else { 0 }),
                timed_out: false,
                elapsed_ms: 0,
                stdout_tail: None,
                stderr_tail: if tc.tampered {
                    Some(format!(
                        "protected files modified: {}",
                        tc.tampered_files.join(", ")
                    ))
                } else {
                    None
                },
                tampered: tc.tampered,
                tampered_files: tc.tampered_files,
                protected_files_checked: tc.protected_files_checked,
                protected_restored: tc.restored,
                protected_digest: tc.baseline_digest,
            }),
        }
    } else {
        None
    };
    drop(target.worktree);

    let elapsed_ms = target_started.elapsed().as_millis();
    let builtin_path = target
        .builtin_proj
        .as_ref()
        .map(|p| p.path.display().to_string());
    let builtin_session = target.builtin_proj.as_ref().map(|p| p.id.clone());
    let builtin_resume = target.builtin_proj.as_ref().map(|p| p.resume.clone());

    match exec_result {
        Ok(DirectAskOutcome {
            answer,
            model,
            session,
            resume,
            usage,
        }) => TargetOutcome {
            to,
            adapter_kind,
            fork,
            ok: true,
            error: None,
            session: session.or(builtin_session),
            path: builtin_path,
            resume: resume.or(builtin_resume),
            trail: Some(target.trail_label),
            receipt: Some(target.receipt_json),
            answer: Some(answer),
            model: model.or(model_override),
            files_touched,
            patch_diff,
            raw_patch_bytes,
            verify,
            usage,
            elapsed_ms,
        },
        Err(error) => TargetOutcome {
            to,
            adapter_kind,
            fork,
            ok: false,
            error: Some(format!("{error:#}")),
            session: builtin_session,
            path: builtin_path,
            resume: builtin_resume,
            trail: Some(target.trail_label),
            receipt: Some(target.receipt_json),
            answer: None,
            model: model_override,
            files_touched,
            patch_diff,
            raw_patch_bytes,
            verify,
            usage: None,
            elapsed_ms,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn invoke_builtin(
    rt: Runtime,
    session_id: &str,
    exec_dir: &Path,
    question: &str,
    readonly: bool,
    model_override: Option<&str>,
    timeout_secs: u64,
    deadline: Instant,
) -> Result<String> {
    let mut cmd = rt.ask_command_readonly_with_model(session_id, readonly, model_override)?;
    // P1-18: Resolve `CODEX_SQLITE_HOME` via the exact shared helper (`trim`, `~/` expansion,
    // and relative-to-cwd join) BEFORE switching child working directory to `exec_dir` so the
    // spawned Codex runtime always opens the exact SQLite DB Constant registered into!
    if rt == Runtime::Codex
        && let Some(raw_sq) = std::env::var_os("CODEX_SQLITE_HOME")
            .and_then(|v| v.into_string().ok())
        && let Ok(cwd) = std::env::current_dir()
        && let Some(resolved_sq) =
            crate::alembic::formats::codex::expand_codex_sqlite_home_value(&raw_sq, &cwd)
    {
        cmd.env("CODEX_SQLITE_HOME", resolved_sq);
    }
    if exec_dir.is_dir() {
        cmd.current_dir(exec_dir);
    }
    let mut prompt = question.to_string();
    prompt.push('\n');
    let captured = run_captured(cmd, Some(prompt), deadline, rt.label())?;
    let answer = captured.stdout.trim().to_string();
    let diagnostics = clip(captured.stderr.trim(), DIAGNOSTIC_CAP_CHARS);

    if captured.timed_out {
        bail!(
            "{} timed out after {}s{}",
            rt.label(),
            timeout_secs,
            diagnostic_suffix(&diagnostics)
        );
    }
    if !captured.status.success() {
        bail!(
            "{} exited with {}{}{}",
            rt.label(),
            captured.status,
            if answer.is_empty() { "" } else { "\nstdout: " },
            if answer.is_empty() {
                diagnostic_suffix(&diagnostics)
            } else {
                format!("{answer}{}", diagnostic_suffix(&diagnostics))
            }
        );
    }
    if answer.is_empty() {
        bail!(
            "{} exited successfully but returned no answer{}",
            rt.label(),
            diagnostic_suffix(&diagnostics)
        );
    }
    Ok(answer)
}

/// Seed a resumable Antigravity (`agy -r <id>`) conversation directly from a
/// sealed Dry Master for first-class `constant carry --to antigravity`,
/// `constant relay antigravity`, and `constant_carry(to="antigravity")` (F-016a).
///
/// Uses `--mode plan --sandbox`, enforces the `AGY_PROMPT_MAX_BYTES` budget
/// (preventing ~189 KB truncation), and instructs `agy` NOT to invoke tools or
/// MCP servers during handover so headless runs never deadlock on permissions.
pub(crate) fn seed_antigravity_carry(
    session: &alembic::ir::UniversalSession,
    exec_dir: &Path,
    with_tools: bool,
    handle: &str,
    chapter: u32,
) -> Result<(String, String, Option<String>)> {
    let handover_prompt = format!(
        "HANDOVER ONLY (Constant Dry Master `{handle}` ch{chapter:02}) — DO NOT call any tools, shell commands, or MCP servers. \
         Respond in plain text ONLY with a brief 3-5 bullet confirmation of the carried context \
         (current state, locked decisions, and immediate next step) so the user can resume this thread with `agy -r`."
    );
    let timeout_secs = 180u64;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let outcome = invoke_antigravity_direct(
        session,
        &handover_prompt,
        exec_dir,
        with_tools,
        true,
        None,
        Some(handle),
        timeout_secs,
        deadline,
    )?;
    let conv_id = outcome
        .session
        .filter(|s| !s.trim().is_empty())
        .context("antigravity completed handover but returned no conversation_id")?;
    let resume = outcome
        .resume
        .unwrap_or_else(|| format!("agy -r {conv_id}"));
    Ok((conv_id, resume, Some(outcome.answer)))
}

/// Consult Antigravity headlessly by streaming the compiled Dry Master + question
/// over `agy --input-format stream-json --output-format stream-json`, avoiding
/// argv limits and capturing the resulting resumable `conversation_id`.
#[allow(clippy::too_many_arguments)]
fn invoke_antigravity_direct(
    session: &alembic::ir::UniversalSession,
    question: &str,
    exec_dir: &Path,
    with_tools: bool,
    readonly: bool,
    model_override: Option<&str>,
    handle: Option<&str>,
    timeout_secs: u64,
    deadline: Instant,
) -> Result<DirectAskOutcome> {
    let mut cmd =
        Runtime::Antigravity.ask_command_readonly_with_model("", readonly, model_override)?;
    if exec_dir.is_dir() {
        cmd.current_dir(exec_dir);
    }
    let prompt = crate::adapters::compile_dry_replay_prompt_budgeted(
        session,
        question,
        with_tools,
        handle,
        Some(exec_dir),
        Some(crate::adapters::AGY_PROMPT_MAX_BYTES),
    );
    let mut stdin_line = serde_json::to_string(&json!({
        "event": "user",
        "message": { "content": prompt },
    }))
    .context("failed to encode Antigravity stream-json prompt")?;
    stdin_line.push('\n');

    let captured = run_captured(cmd, Some(stdin_line), deadline, "antigravity")?;
    let diagnostics = clip(captured.stderr.trim(), DIAGNOSTIC_CAP_CHARS);

    if captured.timed_out {
        bail!(
            "antigravity timed out after {}s{}",
            timeout_secs,
            diagnostic_suffix(&diagnostics)
        );
    }
    if !captured.status.success() {
        let out = captured.stdout.trim();
        bail!(
            "antigravity exited with {}{}{}",
            captured.status,
            if out.is_empty() { "" } else { "\nstdout: " },
            if out.is_empty() {
                diagnostic_suffix(&diagnostics)
            } else {
                format!("{out}{}", diagnostic_suffix(&diagnostics))
            }
        );
    }

    parse_antigravity_stream_json(&captured.stdout, &diagnostics)
}

/// Parse NDJSON emitted by `agy --output-format stream-json` (or single-object
/// `--output-format json`) into a [`DirectAskOutcome`].
fn parse_antigravity_stream_json(stdout: &str, diagnostics: &str) -> Result<DirectAskOutcome> {
    let mut conversation_id: Option<String> = None;
    let mut model: Option<String> = None;
    let mut streamed_text = String::new();
    let mut final_response: Option<String> = None;
    let mut usage: Option<TokenUsage> = None;
    let mut saw_json = false;

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        saw_json = true;

        if let Some(u) = v
            .get("usage")
            .or_else(|| v.get("token_usage"))
            .or_else(|| v.get("stats"))
            .and_then(crate::usage::extract_from_json_value)
        {
            usage = Some(u);
        }

        if let Some(cid) = v
            .get("conversation_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            conversation_id = Some(cid.to_string());
        }

        match v.get("event").and_then(Value::as_str) {
            Some("init") => {
                if let Some(m) = v
                    .get("init")
                    .and_then(|i| i.get("model"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    model = Some(m.to_string());
                }
            }
            Some("step_update") => {
                if let Some(su) = v.get("step_update") {
                    if let Some(cid) = su
                        .get("conversation_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        conversation_id = Some(cid.to_string());
                    }
                    if let Some(delta) = su.get("text_delta").and_then(Value::as_str) {
                        streamed_text.push_str(delta);
                    }
                    if let Some(u) = su
                        .get("usage")
                        .or_else(|| su.get("token_usage"))
                        .and_then(crate::usage::extract_from_json_value)
                    {
                        usage = Some(u);
                    }
                }
            }
            Some("result") => {
                if let Some(res) = v.get("result") {
                    if let Some(cid) = res
                        .get("conversation_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        conversation_id = Some(cid.to_string());
                    }
                    if let Some(u) = res
                        .get("usage")
                        .or_else(|| res.get("token_usage"))
                        .or_else(|| res.get("stats"))
                        .and_then(crate::usage::extract_from_json_value)
                    {
                        usage = Some(u);
                    }
                    if let Some(status) = res.get("status").and_then(Value::as_str)
                        && !status.eq_ignore_ascii_case("SUCCESS")
                    {
                        let err = res
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("antigravity returned non-success status");
                        bail!(
                            "antigravity failed ({status}): {err}{}",
                            diagnostic_suffix(diagnostics)
                        );
                    }
                    if let Some(resp) = res.get("response").and_then(Value::as_str) {
                        final_response = Some(resp.trim().to_string());
                    }
                }
            }
            None => {
                // Single JSON envelope (`--output-format json`) compatibility.
                if let Some(status) = v.get("status").and_then(Value::as_str)
                    && !status.eq_ignore_ascii_case("SUCCESS")
                {
                    let err = v
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("antigravity returned non-success status");
                    bail!(
                        "antigravity failed ({status}): {err}{}",
                        diagnostic_suffix(diagnostics)
                    );
                }
                if let Some(resp) = v.get("response").and_then(Value::as_str) {
                    final_response = Some(resp.trim().to_string());
                }
            }
            _ => {}
        }
    }

    let answer = final_response
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let s = streamed_text.trim().to_string();
            (!s.is_empty()).then_some(s)
        })
        .or_else(|| {
            if !saw_json {
                let s = stdout.trim().to_string();
                (!s.is_empty()).then_some(s)
            } else {
                None
            }
        })
        .with_context(|| {
            format!(
                "antigravity exited successfully but returned no answer{}",
                diagnostic_suffix(diagnostics)
            )
        })?;

    let resume = conversation_id
        .as_deref()
        .map(|id| Runtime::Antigravity.resume_hint(id));
    Ok(DirectAskOutcome {
        answer,
        model,
        session: conversation_id,
        resume,
        usage,
    })
}

/// Run an objective verification shell command (e.g., `cargo test`) inside a
/// target's execution directory / ephemeral worktree before cleanup.
fn run_verify_cmd(command: &str, exec_dir: &Path, timeout_secs: u64) -> VerifyOutcome {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs.max(1));
    let mut cmd = Command::new("sh");
    cmd.args(["-c", command]);
    if exec_dir.is_dir() {
        cmd.current_dir(exec_dir);
    }
    match run_captured(cmd, None, deadline, "verify-cmd") {
        Ok(captured) => {
            let stdout = tail_clip(captured.stdout.trim(), VERIFY_OUTPUT_CAP_CHARS);
            let stderr = tail_clip(captured.stderr.trim(), VERIFY_OUTPUT_CAP_CHARS);
            let passed = !captured.timed_out && captured.status.success();
            VerifyOutcome {
                command: command.to_string(),
                passed,
                exit_code: if captured.timed_out {
                    None
                } else {
                    captured.status.code()
                },
                timed_out: captured.timed_out,
                elapsed_ms: started.elapsed().as_millis(),
                stdout_tail: (!stdout.is_empty()).then_some(stdout),
                stderr_tail: (!stderr.is_empty()).then_some(stderr),
                tampered: false,
                tampered_files: Vec::new(),
                protected_files_checked: 0,
                protected_restored: false,
                protected_digest: String::new(),
            }
        }
        Err(e) => VerifyOutcome {
            command: command.to_string(),
            passed: false,
            exit_code: None,
            timed_out: false,
            elapsed_ms: started.elapsed().as_millis(),
            stdout_tail: None,
            stderr_tail: Some(format!("failed to run verify command: {e:#}")),
            tampered: false,
            tampered_files: Vec::new(),
            protected_files_checked: 0,
            protected_restored: false,
            protected_digest: String::new(),
        },
    }
}

fn tail_clip(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let keep: String = text.chars().skip(total - max_chars).collect();
    format!("\u{2026}{keep}")
}

// ---------------------------------------------------------------------------
// Ephemeral Git Worktree isolation (RAII — unconditionally cleaned on Drop)
// ---------------------------------------------------------------------------

struct GitRepoContext {
    repo_root: PathBuf,
    rel_subdir: PathBuf,
}

fn git_repo_context(work_dir: &Path) -> Option<GitRepoContext> {
    if !work_dir.is_dir() {
        return None;
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(work_dir)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw_root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw_root.is_empty() {
        return None;
    }
    let repo_root = PathBuf::from(&raw_root)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(&raw_root));
    let canon_work = work_dir
        .canonicalize()
        .unwrap_or_else(|_| work_dir.to_path_buf());
    let rel_subdir = canon_work
        .strip_prefix(&repo_root)
        .map(Path::to_path_buf)
        .unwrap_or_default();

    // Ensure HEAD points to an actual commit (unborn repos cannot add a detached worktree).
    let has_head = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?
        .success();
    if !has_head {
        return None;
    }

    Some(GitRepoContext {
        repo_root,
        rel_subdir,
    })
}

fn capture_dirty_patch(repo_root: &Path) -> Result<Option<Vec<u8>>> {
    capture_patch_against(repo_root, "HEAD")
}

pub(crate) fn capture_patch_against(repo_root: &Path, commit: &str) -> Result<Option<Vec<u8>>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "diff",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
            commit,
            "--",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("failed running `git diff HEAD` to mirror working tree")?;
    if !out.status.success() {
        bail!(
            "git diff HEAD failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if out.stdout.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out.stdout))
    }
}

struct EphemeralWorktree {
    repo_root: PathBuf,
    wt_root: PathBuf,
    work_dir: PathBuf,
}

impl EphemeralWorktree {
    fn create(
        ctx: &GitRepoContext,
        base_commit: Option<&str>,
        dirty_patch: Option<&[u8]>,
        ablate_files: &[String],
        idx: usize,
    ) -> Result<Self> {
        let base_tmp = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|_| std::env::temp_dir());
        let wt_root = base_tmp.join(format!(
            "constant-wt-{}-{idx}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));

        let git_ref = base_commit.unwrap_or("HEAD");
        let add = Command::new("git")
            .arg("-C")
            .arg(&ctx.repo_root)
            .args(["worktree", "add", "--detach", "--quiet"])
            .arg(&wt_root)
            .arg(git_ref)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .context("could not create ephemeral git worktree")?;
        if !add.status.success() {
            bail!(
                "git worktree add ({git_ref}) failed: {}",
                String::from_utf8_lossy(&add.stderr).trim()
            );
        }

        let work_dir = if ctx.rel_subdir.as_os_str().is_empty() {
            wt_root.clone()
        } else {
            let sub = wt_root.join(&ctx.rel_subdir);
            if sub.is_dir() {
                sub
            } else {
                wt_root.clone()
            }
        };

        let wt = Self {
            repo_root: ctx.repo_root.clone(),
            wt_root,
            work_dir,
        };

        // Mirror the user's live uncommitted tracked diff into this worktree
        // and apply any blinded-ablation removals BEFORE sealing the detached
        // baseline commit so post-run `git diff HEAD` captures ONLY changes
        // made by this target agent.
        let mut need_baseline_commit = false;
        if let Some(patch) = dirty_patch {
            let mut apply = Command::new("git")
                .arg("-C")
                .arg(&wt.wt_root)
                .args(["apply", "--allow-empty"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("could not start `git apply` for ephemeral worktree")?;
            if let Some(mut stdin) = apply.stdin.take() {
                let _ = stdin.write_all(patch);
            }
            let apply_out = apply.wait_with_output()?;
            if !apply_out.status.success() {
                bail!(
                    "failed to mirror working-tree diff into ephemeral worktree: {}",
                    String::from_utf8_lossy(&apply_out.stderr).trim()
                );
            }
            need_baseline_commit = true;
        }
        for rel in ablate_files {
            let clean = rel.trim().replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            if clean.is_empty() || clean.starts_with('/') {
                continue;
            }
            let rel_path = Path::new(clean);
            let mut invalid = false;
            for comp in rel_path.components() {
                match comp {
                    std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_) => {
                        invalid = true;
                        break;
                    }
                    std::path::Component::Normal(name)
                        if name.to_string_lossy().eq_ignore_ascii_case(".git") =>
                    {
                        invalid = true;
                        break;
                    }
                    _ => {}
                }
            }
            if invalid {
                continue;
            }
            // Walk components inside the worktree and refuse to traverse ANY
            // intermediate symlink so host files outside the worktree can NEVER
            // be deleted!
            let mut cur = wt.wt_root.clone();
            let comps: Vec<_> = rel_path.components().collect();
            let mut escaped_via_symlink = false;
            for (idx, comp) in comps.iter().enumerate() {
                cur.push(comp);
                let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                    escaped_via_symlink = true;
                    break;
                };
                if idx + 1 < comps.len() && meta.file_type().is_symlink() {
                    escaped_via_symlink = true;
                    break;
                }
            }
            if escaped_via_symlink {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() || meta.is_file() {
                    let _ = std::fs::remove_file(&cur);
                    need_baseline_commit = true;
                } else if meta.is_dir() {
                    let _ = std::fs::remove_dir_all(&cur);
                    need_baseline_commit = true;
                }
            }
        }
        if need_baseline_commit {
            let _ = Command::new("git")
                .arg("-C")
                .arg(&wt.wt_root)
                .args(["add", "-A"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("git")
                .arg("-C")
                .arg(&wt.wt_root)
                .args([
                    "-c",
                    "user.name=constant",
                    "-c",
                    "user.email=constant@local",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--allow-empty",
                    "--no-verify",
                    "--quiet",
                    "-m",
                    "constant: worktree baseline",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        Ok(wt)
    }

    /// Capture net files touched, display-clipped unified diff, AND full raw
    /// `git diff --binary HEAD` bytes (for lossless `constant apply`).
    fn capture_diff(&self) -> (Vec<String>, Option<String>, Option<Vec<u8>>) {
        // Mark any newly created (non-ignored) files intent-to-add inside this
        // disposable worktree so `git diff HEAD` includes them cleanly.
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.wt_root)
            .args(["add", "-N", "--", "."])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let names_out = Command::new("git")
            .arg("-C")
            .arg(&self.wt_root)
            .args(["diff", "--name-only", "HEAD"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        let mut files: Vec<String> = names_out
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        files.dedup();

        let diff_out = Command::new("git")
            .arg("-C")
            .arg(&self.wt_root)
            .args(["diff", "--binary", "HEAD"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        let raw_bytes = diff_out
            .ok()
            .filter(|o| o.status.success() && !o.stdout.is_empty())
            .map(|o| o.stdout);
        let patch = raw_bytes
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .filter(|s| !s.trim().is_empty())
            .map(|s| clip_diff(&s, DIFF_CAP_CHARS));

        (files, patch, raw_bytes)
    }
}

impl Drop for EphemeralWorktree {
    fn drop(&mut self) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "remove", "--force"])
            .arg(&self.wt_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if self.wt_root.exists() {
            let _ = std::fs::remove_dir_all(&self.wt_root);
            let _ = Command::new("git")
                .arg("-C")
                .arg(&self.repo_root)
                .args(["worktree", "prune"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic zero-LLM divergence analyzer
// ---------------------------------------------------------------------------

fn compute_divergence(results: &[TargetOutcome]) -> DivergenceReport {
    let mut targets_succeeded = 0usize;
    let mut targets_failed = 0usize;
    let mut refs_by_target: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut files_touched_by_target: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut patches_produced_by: Vec<String> = Vec::new();
    let mut verify_passed_by: Vec<String> = Vec::new();
    let mut verify_failed_by: Vec<String> = Vec::new();
    let mut verify_tampered_by: Vec<String> = Vec::new();
    let mut normalized_answers: Vec<String> = Vec::new();
    let mut patch_bodies: Vec<&str> = Vec::new();

    for r in results {
        if r.ok {
            targets_succeeded += 1;
            let mut refs = r
                .answer
                .as_deref()
                .map(extract_code_references)
                .unwrap_or_default();
            for f in &r.files_touched {
                refs.insert(f.clone());
            }
            refs_by_target.insert(r.to.clone(), refs);
            if let Some(ans) = &r.answer {
                normalized_answers.push(normalize_text(ans));
            }
        } else {
            targets_failed += 1;
        }
        if !r.files_touched.is_empty() {
            files_touched_by_target.insert(r.to.clone(), r.files_touched.clone());
        }
        if let Some(diff) = &r.patch_diff {
            patches_produced_by.push(r.to.clone());
            patch_bodies.push(diff.as_str());
        }
        if let Some(v) = &r.verify {
            if v.tampered {
                verify_tampered_by.push(r.to.clone());
                verify_failed_by.push(r.to.clone());
            } else if v.passed {
                verify_passed_by.push(r.to.clone());
            } else {
                verify_failed_by.push(r.to.clone());
            }
        }
    }

    let mut ref_counts: BTreeMap<String, usize> = BTreeMap::new();
    for refs in refs_by_target.values() {
        for item in refs {
            *ref_counts.entry(item.clone()).or_insert(0) += 1;
        }
    }

    let shared_references: Vec<String> = ref_counts
        .iter()
        .filter(|&(_, &c)| c >= 2)
        .map(|(k, _)| k.clone())
        .collect();

    let mut unique_references_by_target: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (target, refs) in &refs_by_target {
        let unique: Vec<String> = refs
            .iter()
            .filter(|r| ref_counts.get(*r).copied().unwrap_or(0) == 1)
            .cloned()
            .collect();
        if !unique.is_empty() {
            unique_references_by_target.insert(target.clone(), unique);
        }
    }

    let answers_identical = normalized_answers.len() >= 2
        && normalized_answers
            .windows(2)
            .all(|w| w[0] == w[1]);

    let patches_differ = if patches_produced_by.is_empty() {
        false
    } else if patches_produced_by.len() < targets_succeeded {
        // Some targets wrote patches and others didn't.
        true
    } else {
        patch_bodies.windows(2).any(|w| w[0] != w[1])
    };

    let mut summary_parts = vec![format!(
        "{targets_succeeded}/{} answered",
        results.len()
    )];
    if targets_succeeded >= 2 {
        summary_parts.push(if answers_identical {
            "identical answers".to_string()
        } else {
            "divergent answers".to_string()
        });
    }
    if !shared_references.is_empty() {
        summary_parts.push(format!("{} shared file ref(s)", shared_references.len()));
    }
    if !unique_references_by_target.is_empty() {
        let unique_bits: Vec<String> = unique_references_by_target
            .iter()
            .map(|(t, refs)| {
                let head: Vec<&str> = refs.iter().take(2).map(String::as_str).collect();
                let more = if refs.len() > 2 {
                    format!(" +{}", refs.len() - 2)
                } else {
                    String::new()
                };
                format!("{t}({}{more})", head.join(", "))
            })
            .collect();
        summary_parts.push(format!("unique refs: {}", unique_bits.join(", ")));
    }
    if !patches_produced_by.is_empty() {
        summary_parts.push(if patches_differ {
            format!("worktree patches differ ({})", patches_produced_by.join(", "))
        } else {
            format!("identical worktree patches ({})", patches_produced_by.join(", "))
        });
    }

    let verify_differs = !verify_passed_by.is_empty() && !verify_failed_by.is_empty();
    if !verify_passed_by.is_empty() || !verify_failed_by.is_empty() {
        let mut vpart = format!(
            "verify: {}/{} passed",
            verify_passed_by.len(),
            verify_passed_by.len() + verify_failed_by.len()
        );
        if !verify_tampered_by.is_empty() {
            vpart.push_str(&format!(" ({} tampered)", verify_tampered_by.len()));
        }
        summary_parts.push(vpart);
    }

    DivergenceReport {
        targets_succeeded,
        targets_failed,
        answers_identical,
        shared_references,
        unique_references_by_target,
        files_touched_by_target,
        patches_produced_by,
        patches_differ,
        verify_passed_by,
        verify_failed_by,
        verify_tampered_by,
        verify_differs,
        summary: summary_parts.join(" \u{b7} "),
    }
}

fn normalize_text(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extract probable source/config file paths from freeform answer text without
/// calling an LLM (e.g., `` `src/ask.rs:42` `` -> `src/ask.rs`).
fn extract_code_references(text: &str) -> BTreeSet<String> {
    const EXTENSIONS: [&str; 24] = [
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".java", ".kt",
        ".swift", ".c", ".h", ".cpp", ".hpp", ".toml", ".json", ".yaml", ".yml", ".sql", ".sh",
        ".md",
    ];

    let mut found = BTreeSet::new();
    for raw in text.split_whitespace() {
        let cleaned = raw.trim_matches(|c: char| {
            matches!(
                c,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '.' | '*' | '<' | '>'
            )
        });
        if cleaned.is_empty()
            || cleaned.contains("://")
            || cleaned.starts_with("http")
            || cleaned.len() > 160
        {
            continue;
        }
        // Strip trailing `:line` or `:line:col` suffix.
        let path_part = match cleaned.find(':') {
            Some(idx) => {
                let rest = &cleaned[idx + 1..];
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == ':') {
                    &cleaned[..idx]
                } else {
                    cleaned
                }
            }
            None => cleaned,
        };
        let path_part = path_part.trim_start_matches("./");
        let lower = path_part.to_ascii_lowercase();
        let has_ext = EXTENSIONS.iter().any(|ext| lower.ends_with(ext));
        if has_ext
            && path_part.len() >= 4
            && !path_part.starts_with('.')
            && path_part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/_.-".contains(c))
        {
            found.insert(path_part.to_string());
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Human terminal formatters
// ---------------------------------------------------------------------------

fn print_single_human(report: &AskReport, result: &TargetOutcome) {
    let session_note = result
        .session
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|id| format!(" (session {id})"))
        .unwrap_or_default();
    let iso_note = if report.isolation != "none" {
        format!(" [isolate: {}]", report.isolation)
    } else {
        String::new()
    };
    println!(
        "{} answered from {}{session_note}{iso_note}",
        term_safe_line(&result.to),
        term_safe_line(&report.handle),
    );
    println!();
    if let Some(answer) = &result.answer {
        println!("{}", term_safe_block(answer));
    }
    if !result.files_touched.is_empty() {
        println!(
            "\nworktree files touched: {}",
            term_safe_line(&result.files_touched.join(", "))
        );
    }
    if let Some(v) = &result.verify {
        let status = if v.tampered {
            format!("TAMPERED ({})", v.tampered_files.join(", "))
        } else if v.passed {
            "PASS".to_string()
        } else if v.timed_out {
            "TIMEOUT".to_string()
        } else {
            "FAIL".to_string()
        };
        println!(
            "\nverify: {status} ({}, {:.1}s)",
            term_safe_line(&v.command),
            v.elapsed_ms as f64 / 1000.0
        );
    }
    if let Some(u) = &result.usage {
        println!("tokens: {}", u.format_short());
    }
    if let Some(hint) = &report.apply_hint {
        println!("apply patch: {}", term_safe_line(hint));
    }
    if let Some(resume) = &result.resume {
        println!("\nresume with: {}", term_safe_line(resume));
    }
}

fn print_multi_human(report: &AskReport) {
    let a = trail::ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    let names: Vec<&str> = report.results.iter().map(|r| r.to.as_str()).collect();
    println!(
        "{bold}constant ask{reset} {dim}\u{b7} {} runtimes ({}) \u{b7} {} \u{b7} ch{:02} \u{b7} isolate: {} \u{b7} {:.1}s{reset}",
        report.results.len(),
        term_safe_line(&names.join(", ")),
        term_safe_line(&report.handle),
        report.chapter,
        report.isolation,
        report.elapsed_ms as f64 / 1000.0,
    );

    for r in &report.results {
        let color = if a.tty { trail::runtime_paint(&r.to) } else { "" };
        let model_note = r
            .model
            .as_deref()
            .map(|m| format!(" \u{b7} {}", term_safe_line(m)))
            .unwrap_or_default();
        let token_note = r
            .usage
            .as_ref()
            .map(|u| format!(" \u{b7} {}", u.format_short()))
            .unwrap_or_default();
        println!(
            "\n{dim}\u{2501}\u{2501}{reset} {color}{bold}{}{reset} {dim}({}{model_note}{token_note} \u{b7} {:.1}s){reset} {dim}\u{2501}\u{2501}{reset}",
            term_safe_line(&r.to),
            r.adapter_kind,
            r.elapsed_ms as f64 / 1000.0,
        );
        if r.ok {
            if let Some(ans) = &r.answer {
                println!("{}", term_safe_block(ans));
            }
            if !r.files_touched.is_empty() {
                println!(
                    "{dim}worktree edits: {}{reset}",
                    term_safe_line(&r.files_touched.join(", "))
                );
            }
            if let Some(v) = &r.verify {
                let status = if v.tampered {
                    format!("TAMPERED ({})", v.tampered_files.join(", "))
                } else if v.passed {
                    "PASS".to_string()
                } else if v.timed_out {
                    "TIMEOUT".to_string()
                } else {
                    "FAIL".to_string()
                };
                println!(
                    "{dim}verify: {status} (exit {:?}, {:.1}s){reset}",
                    v.exit_code,
                    v.elapsed_ms as f64 / 1000.0
                );
            }
            if let Some(resume) = &r.resume {
                println!("{dim}resume: {}{reset}", term_safe_line(resume));
            }
        } else {
            let err = r.error.as_deref().unwrap_or("unknown error");
            println!("FAILED: {}", term_safe_block(err));
        }
    }

    if let Some(div) = &report.divergence {
        println!("\n{dim}\u{2501}\u{2501}{reset} {bold}divergence{reset} {dim}\u{2501}\u{2501}{reset}");
        println!("  {}", term_safe_line(&div.summary));
        if !div.shared_references.is_empty() {
            println!(
                "  {dim}shared refs:{reset} {}",
                term_safe_line(&div.shared_references.join(", "))
            );
        }
        for (target, refs) in &div.unique_references_by_target {
            println!(
                "  {dim}only {}:{reset} {}",
                term_safe_line(target),
                term_safe_line(&refs.join(", "))
            );
        }
    }
    if let Some(hint) = &report.apply_hint {
        println!(
            "\n{dim}apply verified winner:{reset} {}",
            term_safe_line(hint)
        );
    } else if let Some(run_id) = &report.run_id {
        println!("\n{dim}saved run:{reset} {run_id}");
    }
}

// ---------------------------------------------------------------------------
// Process capture & formatting helpers
// ---------------------------------------------------------------------------

/// Cap captured stdout/stderr per child process at 16 MiB so a noisy verifier
/// or model run can never OOM Constant.
const MAX_CAPTURED_STREAM_BYTES: usize = 16 * 1024 * 1024;

fn run_captured(
    mut cmd: Command,
    input: Option<String>,
    deadline: Instant,
    label: &str,
) -> Result<Captured> {
    cmd.env(crate::hook::HOOK_DEPTH_ENV, "1")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Place the child in its own Unix process group so timeout termination
    // kills ALL grandchildren holding stdout/stderr pipes open (F-019c).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("could not start `{label}`"))?;
    let child_pid = child.id();
    let stdout = child
        .stdout
        .take()
        .context("child stdout was unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("child stderr was unavailable")?;
    let stdout_reader = std::thread::spawn(move || read_all(stdout));
    let stderr_reader = std::thread::spawn(move || read_all(stderr));

    // Write stdin on a background thread so a stalled child with a full pipe
    // buffer can NEVER block the deadline watchdog (F-019c).
    let stdin_writer = if let Some(input) = input {
        let mut stdin = child.stdin.take().context("child stdin was unavailable")?;
        Some(std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        }))
    } else {
        None
    };

    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().context("could not wait for the child")? {
            break status;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
            }
            let _ = child.kill();
            break child.wait().context("could not stop the timed-out child")?;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    if let Some(writer) = stdin_writer {
        let _ = writer.join();
    }
    // If a background grandchild inherited stdout/stderr after the direct child
    // exited (`sleep 60 & echo ok; exit 0`), give readers a brief drain grace
    // window (bounded by `deadline`) and then kill the process group so `join()`
    // can NEVER hang past the timeout (F-019c).
    let drain_limit = (Instant::now() + Duration::from_millis(200)).min(deadline);
    while (!stdout_reader.is_finished() || !stderr_reader.is_finished())
        && Instant::now() < drain_limit
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !stdout_reader.is_finished() || !stderr_reader.is_finished() {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
        }
    }
    let stdout = stdout_reader
        .join()
        .map_err(|_| anyhow::anyhow!("child stdout reader panicked"))?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("child stderr reader panicked"))?;
    Ok(Captured {
        status,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        timed_out,
    })
}

fn read_all(stream: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut limited = stream.take(MAX_CAPTURED_STREAM_BYTES as u64);
    let _ = limited.read_to_end(&mut out);
    out
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str("\n[truncated by constant]");
    out
}

fn clip_diff(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str("\n[diff truncated by constant]");
    out
}

fn diagnostic_suffix(diagnostics: &str) -> String {
    if diagnostics.is_empty() {
        String::new()
    } else {
        format!("\nstderr: {diagnostics}")
    }
}

fn term_safe_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn term_safe_block(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn shell_words(words: &[String]) -> String {
    words
        .iter()
        .map(|word| {
            if word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./<>".contains(c))
            {
                word.clone()
            } else {
                format!("{word:?}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn parsing_accepts_flags_and_trailing_question_text() {
        let opts = parse(&args(
            "--to claude --session fixture-01 --json -- Review this approach",
        ))
        .unwrap();
        assert_eq!(opts.req.targets.len(), 1);
        assert_eq!(opts.req.targets[0].id.as_str(), "claude");
        assert!(opts.json);
        assert_eq!(opts.req.question, "Review this approach");
        assert!(matches!(opts.req.source, AskSource::Session(ref s) if s == "fixture-01"));
    }

    #[test]
    fn parsing_accepts_opencode_and_rejects_two_sources_or_gemini() {
        assert!(
            parse(&args(
                "--to claude --session a --from codex --question hello"
            ))
            .is_err()
        );
        assert!(parse(&args("--to gemini --from codex --question hello")).is_err());
        let oc = parse(&args("--to opencode --from codex --question hello")).unwrap();
        assert_eq!(oc.req.targets[0].id.as_str(), "opencode");
    }

    #[test]
    fn parsing_supports_comma_and_repeated_targets_with_dedup_and_isolation() {
        let opts = parse(&args(
            "--to codex,claude --to opencode --to c --from codex --isolate worktree --question Audit",
        ))
        .unwrap();
        let ids: Vec<&str> = opts.req.targets.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["codex", "claude", "opencode"]);
        assert_eq!(opts.req.isolate, IsolationMode::Worktree);

        assert!(parse(&args("--to codex, --from claude --question hi")).is_err());
        assert!(parse(&args("--to codex --from claude --isolate bogus --question hi")).is_err());
    }

    #[test]
    fn trailing_question_keeps_spaces_and_punctuation() {
        let opts = parse(&[
            "--to".into(),
            "codex".into(),
            "--from".into(),
            "claude".into(),
            "Is".into(),
            "this".into(),
            "safe?".into(),
        ])
        .unwrap();
        assert_eq!(opts.req.question, "Is this safe?");
    }

    #[test]
    fn divergence_extracts_shared_and_unique_refs_and_patch_differences() {
        let r1 = TargetOutcome {
            to: "codex".into(),
            adapter_kind: "builtin".into(),
            fork: true,
            ok: true,
            error: None,
            session: Some("s1".into()),
            path: None,
            resume: None,
            trail: None,
            receipt: None,
            answer: Some("Look at `src/auth.rs:42` and `src/session.rs`.".into()),
            model: None,
            files_touched: vec!["src/auth.rs".into()],
            patch_diff: Some("diff a".into()),
            raw_patch_bytes: None,
            verify: Some(VerifyOutcome {
                command: "cargo test".into(),
                passed: true,
                exit_code: Some(0),
                timed_out: false,
                elapsed_ms: 5,
                stdout_tail: Some("ok".into()),
                stderr_tail: None,
                tampered: false,
                tampered_files: Vec::new(),
                protected_files_checked: 1,
                protected_restored: false,
                protected_digest: "abc".into(),
            }),
            usage: None,
            elapsed_ms: 10,
        };
        let r2 = TargetOutcome {
            to: "claude".into(),
            adapter_kind: "builtin".into(),
            fork: true,
            ok: true,
            error: None,
            session: Some("s2".into()),
            path: None,
            resume: None,
            trail: None,
            receipt: None,
            answer: Some("The bug is in src/auth.rs and Cargo.toml.".into()),
            model: None,
            files_touched: vec![],
            patch_diff: None,
            raw_patch_bytes: None,
            verify: Some(VerifyOutcome {
                command: "cargo test".into(),
                passed: false,
                exit_code: Some(1),
                timed_out: false,
                elapsed_ms: 6,
                stdout_tail: None,
                stderr_tail: Some("failed".into()),
                tampered: false,
                tampered_files: Vec::new(),
                protected_files_checked: 1,
                protected_restored: false,
                protected_digest: "abc".into(),
            }),
            usage: None,
            elapsed_ms: 12,
        };

        let div = compute_divergence(&[r1, r2]);
        assert_eq!(div.targets_succeeded, 2);
        assert_eq!(div.targets_failed, 0);
        assert!(!div.answers_identical);
        assert_eq!(div.shared_references, vec!["src/auth.rs"]);
        assert_eq!(
            div.unique_references_by_target.get("codex"),
            Some(&vec!["src/session.rs".to_string()])
        );
        assert_eq!(
            div.unique_references_by_target.get("claude"),
            Some(&vec!["Cargo.toml".to_string()])
        );
        assert!(div.patches_differ);
        assert_eq!(div.patches_produced_by, vec!["codex"]);
        assert!(div.verify_differs);
        assert_eq!(div.verify_passed_by, vec!["codex"]);
        assert_eq!(div.verify_failed_by, vec!["claude"]);
    }

    #[test]
    fn parse_supports_harness_model_pairs_triage_until_turn_and_verify_cmd() {
        let opts = parse(&args(
            "--to claude:sonnet,claude:opus,codex:o3 --from claude --render triage --tail 4000 --until-turn 3 --verify-cmd cargo_test --verify-timeout 30 --question check",
        ))
        .unwrap();
        let labels: Vec<String> = opts.req.targets.iter().map(|t| t.display_label()).collect();
        assert_eq!(labels, vec!["claude:sonnet", "claude:opus", "codex:o3"]);
        assert_eq!(opts.req.render, alembic::render::RenderMode::Triage);
        assert_eq!(opts.req.tail_budget, 4000);
        assert_eq!(opts.req.until_turn, Some(3));
        assert_eq!(opts.req.verify_cmd.as_deref(), Some("cargo_test"));
        assert_eq!(opts.req.verify_timeout_secs, 30);

        // Duplicate identical (harness, model) pairs dedupe cleanly.
        let dedup = parse(&args(
            "--to claude:sonnet,claude:sonnet --from claude --question hi",
        ))
        .unwrap();
        assert_eq!(dedup.req.targets.len(), 1);

        // --until-turn 0 rejected.
        assert!(parse(&args("--to codex --from claude --until-turn 0 --question hi")).is_err());
        // --verify-timeout 0 rejected.
        assert!(parse(&args("--to codex --from claude --verify-timeout 0 --question hi")).is_err());
    }

    #[test]
    fn ephemeral_worktree_mirrors_dirty_state_captures_net_diff_and_cleans_up() {
        let base = std::env::temp_dir().join(format!(
            "constant-wt-unit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&base).unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&base)
                .args(args)
                .status()
                .expect("git must be installed");
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "--quiet"]);
        git(&["config", "user.name", "test"]);
        git(&["config", "user.email", "test@local"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(base.join("app.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        git(&["add", "app.rs"]);
        git(&["commit", "--quiet", "-m", "init"]);

        // Leave an uncommitted tracked edit in the parent repo.
        std::fs::write(base.join("app.rs"), "fn main() { println!(\"dirty-v2\"); }\n").unwrap();

        let ctx = git_repo_context(&base).expect("repo context");
        let dirty = capture_dirty_patch(&ctx.repo_root).unwrap();
        assert!(dirty.is_some(), "expected dirty patch");

        let wt_path: PathBuf;
        {
            let wt = EphemeralWorktree::create(&ctx, None, dirty.as_deref(), &[], 0).unwrap();
            wt_path = wt.wt_root.clone();
            assert!(wt_path.exists());

            // Worktree starts with the live uncommitted tracked edit intact!
            let mirrored = std::fs::read_to_string(wt.work_dir.join("app.rs")).unwrap();
            assert!(mirrored.contains("dirty-v2"), "dirty state was not mirrored");

            // Simulate the target runtime modifying app.rs AND adding a new file.
            std::fs::write(
                wt.work_dir.join("app.rs"),
                "fn main() { println!(\"agent-v3\"); }\n",
            )
            .unwrap();
            std::fs::write(wt.work_dir.join("fix.txt"), "new note\n").unwrap();

            let (files, diff, raw_bytes) = wt.capture_diff();
            assert_eq!(files, vec!["app.rs", "fix.txt"]);
            assert!(raw_bytes.is_some());
            let diff_text = diff.expect("expected net diff");
            assert!(diff_text.contains("agent-v3"));
            assert!(diff_text.contains("new note"));
        }

        // Unconditional Drop cleanup: worktree folder is gone, parent repo untouched.
        assert!(!wt_path.exists(), "ephemeral worktree leaked on disk");
        let parent_after = std::fs::read_to_string(base.join("app.rs")).unwrap();
        assert!(parent_after.contains("dirty-v2"));
        assert!(!base.join("fix.txt").exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
