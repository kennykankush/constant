//! `constant replay`: counterfactual differential replay & benchmark harness.
//!
//! Takes one or more archived Dry Master records (handles, snapshot files, or a
//! corpus directory), truncates each conversation at Turn K (or automatically
//! right before the final user turn), optionally pins ephemeral git worktrees
//! to the exact `git_commit` stamped in the Dry Master's subconscious metadata,
//! replays the exact prompt across multiple candidate runtimes/models/plugins
//! in parallel, and emits an auditable comparative report.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::adapters::AdapterEntry;
use crate::alembic;
use crate::alembic::ir::{SessionEvent, UniversalSession};
use crate::ask::{self, AskRequest, AskSource, IsolationMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TurnSelection {
    Auto,
    Exact(usize),
}

impl TurnSelection {
    fn parse(raw: &str) -> Result<Self> {
        if raw.trim().eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        let k: usize = raw
            .trim()
            .parse()
            .with_context(|| format!("--turn must be `auto` or a positive integer, got `{raw}`"))?;
        if k == 0 {
            bail!("--turn must be >= 1 or `auto`");
        }
        Ok(Self::Exact(k))
    }

    fn label(self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Exact(k) => k.to_string(),
        }
    }
}

struct Options {
    corpus_args: Vec<String>,
    targets: Vec<AdapterEntry>,
    turn: TurnSelection,
    question: Option<String>,
    with_tools: bool,
    render: alembic::render::RenderMode,
    tail_budget: usize,
    isolate: IsolationMode,
    pin_commit: bool,
    verify_cmd: Option<String>,
    verify_timeout_secs: u64,
    timeout_secs: u64,
    out_path: Option<PathBuf>,
    json: bool,
    dry_run: bool,
}

#[derive(Clone, Debug)]
struct CorpusItem {
    case_id: String,
    source_path: PathBuf,
}

#[derive(Clone, Debug)]
struct SlicedCase {
    truncated: UniversalSession,
    total_turns: usize,
    kept_turns: usize,
    question: String,
    baseline_answer: Option<String>,
}

struct TempIrFile {
    path: PathBuf,
}

impl TempIrFile {
    fn write(session: &UniversalSession) -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "constant-replay-{}-{}.ir.json",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let body = serde_json::to_string(session)?;
        fs::write(&path, body)
            .with_context(|| format!("could not write temporary replay IR {}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempIrFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// `constant replay --corpus HANDLE|PATH|DIR[,...] --targets RT[,RT...]
/// [--turn K|auto] [--question TEXT|-] [--with-tools]
/// [--isolate auto|worktree|readonly|none] [--pin-commit]
/// [--timeout SECS] [--out FILE] [--json] [--dry-run]`
pub fn run(rest: &[String]) -> Result<()> {
    if rest
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        print_help();
        return Ok(());
    }
    let opts = parse(rest)?;
    let corpus = resolve_corpus(&opts.corpus_args)?;
    if corpus.is_empty() {
        bail!("no replayable sessions found in --corpus");
    }

    if opts.dry_run {
        return print_dry_run(&opts, &corpus);
    }

    let started = Instant::now();
    let mut cases_json: Vec<Value> = Vec::with_capacity(corpus.len());

    #[derive(Default)]
    struct TargetStats {
        succeeded: usize,
        failed: usize,
        total_elapsed_ms: u128,
        total_patches: usize,
        unique_ref_cases: usize,
        verify_passed: usize,
        verify_failed: usize,
    }
    let mut stats: BTreeMap<String, TargetStats> = BTreeMap::new();
    for t in &opts.targets {
        stats.insert(t.display_label(), TargetStats::default());
    }
    let mut divergent_cases = 0usize;

    for item in &corpus {
        let dry = alembic::distill_dry(&item.source_path, None)
            .with_context(|| format!("failed to load corpus item {}", item.source_path.display()))?;
        let meta = alembic::dry_record_meta(&dry.session);
        let original_runtime = meta
            .as_ref()
            .map(|m| m.subconscious.runtime.clone())
            .or_else(|| {
                dry.session.metadata.source_format.map(|f| {
                    match f {
                        alembic::ir::SessionFormat::Codex => "codex",
                        alembic::ir::SessionFormat::Claude => "claude",
                        alembic::ir::SessionFormat::OpenCode => "opencode",
                        alembic::ir::SessionFormat::Antigravity => "antigravity",
                        alembic::ir::SessionFormat::Gemini => "gemini",
                        alembic::ir::SessionFormat::Ir => "ir",
                    }
                    .to_string()
                })
            })
            .unwrap_or_else(|| "unknown".to_string());
        let original_model = meta
            .as_ref()
            .and_then(|m| m.subconscious.model.clone())
            .or_else(|| dry.session.metadata.model.clone());
        let recorded_commit = meta
            .as_ref()
            .and_then(|m| m.subconscious.git_commit.clone());

        let sliced = slice_for_replay(&dry.session, opts.turn, opts.question.as_deref())
            .with_context(|| format!("could not slice corpus item `{}`", item.case_id))?;

        let tmp = TempIrFile::write(&sliced.truncated)?;
        let base_commit = if opts.pin_commit {
            recorded_commit.clone()
        } else {
            None
        };

        let report = ask::execute(&AskRequest {
            targets: opts.targets.clone(),
            source: AskSource::Session(tmp.path.display().to_string()),
            question: sliced.question.clone(),
            with_tools: opts.with_tools,
            render: opts.render,
            tail_budget: opts.tail_budget,
            until_turn: None,
            timeout_secs: opts.timeout_secs,
            isolate: opts.isolate,
            base_commit: base_commit.clone(),
            verify_cmd: opts.verify_cmd.clone(),
            verify_timeout_secs: opts.verify_timeout_secs,
        })
        .with_context(|| format!("replay failed on corpus item `{}`", item.case_id))?;

        for r in &report.results {
            let entry = stats.entry(r.to.clone()).or_default();
            if r.ok {
                entry.succeeded += 1;
            } else {
                entry.failed += 1;
            }
            entry.total_elapsed_ms += r.elapsed_ms;
            if r.patch_diff.is_some() {
                entry.total_patches += 1;
            }
            if let Some(ref v) = r.verify {
                if v.passed {
                    entry.verify_passed += 1;
                } else {
                    entry.verify_failed += 1;
                }
            }
        }
        if let Some(ref div) = report.divergence {
            if !div.answers_identical || div.patches_differ || div.verify_differs {
                divergent_cases += 1;
            }
            for target_name in div.unique_references_by_target.keys() {
                if let Some(entry) = stats.get_mut(target_name) {
                    entry.unique_ref_cases += 1;
                }
            }
        }

        cases_json.push(json!({
            "case_id": item.case_id,
            "source": item.source_path.display().to_string(),
            "original_runtime": original_runtime,
            "original_model": original_model,
            "pinned_commit": base_commit,
            "total_turns": sliced.total_turns,
            "replayed_after_turn": sliced.kept_turns,
            "question": sliced.question,
            "baseline_answer": sliced.baseline_answer,
            "report": report.to_json(),
        }));
    }

    let per_target: BTreeMap<String, Value> = stats
        .into_iter()
        .map(|(name, st)| {
            let total = (st.succeeded + st.failed).max(1) as u128;
            (
                name,
                json!({
                    "succeeded": st.succeeded,
                    "failed": st.failed,
                    "avg_elapsed_ms": st.total_elapsed_ms / total,
                    "total_patches": st.total_patches,
                    "unique_ref_cases": st.unique_ref_cases,
                    "verify_passed": st.verify_passed,
                    "verify_failed": st.verify_failed,
                }),
            )
        })
        .collect();

    let target_names: Vec<String> = opts.targets.iter().map(|t| t.display_label()).collect();
    let payload = json!({
        "constant_replay": 1,
        "elapsed_ms": started.elapsed().as_millis(),
        "turn_mode": opts.turn.label(),
        "with_tools": opts.with_tools,
        "render": opts.render.label(),
        "isolate": opts.isolate.label(),
        "pin_commit": opts.pin_commit,
        "verify_cmd": opts.verify_cmd,
        "targets": target_names,
        "summary": {
            "total_cases": cases_json.len(),
            "divergent_cases": divergent_cases,
            "per_target": per_target,
        },
        "cases": cases_json,
    });

    if let Some(out_path) = &opts.out_path {
        write_json_atomic(out_path, &payload)?;
    }

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print_human_report(&payload, opts.out_path.as_deref());
    }
    Ok(())
}

fn print_help() {
    println!(
        "\
constant replay \u{2014} counterfactual differential replay across archived Dry Masters

USAGE
  constant replay --corpus HANDLE|PATH|DIR[,...] [--corpus ...]
                  --targets RT[:MODEL][,RT[:MODEL]...] [--targets ...]
                  [--turn auto|K] [--question TEXT | --question -]
                  [--with-tools] [--render full|paged|triage] [--tail CHARS]
                  [--isolate auto|worktree|readonly|none] [--pin-commit]
                  [--verify-cmd CMD] [--verify-timeout SECS]
                  [--timeout SECS] [--out FILE] [--json] [--dry-run]

WHAT IT DOES
  Replays archived conversations (handles, Dry Master snapshot files, or an
  entire corpus directory) from Turn K across multiple candidate runtimes,
  harness:model pairs (e.g. claude:sonnet,claude:opus,codex:o3), ACP agents,
  or plugins in parallel, capturing answers, baseline replies, isolated
  worktree diffs, optional objective `--verify-cmd` outcomes, and divergence.

  In `--turn auto` mode (default), when `--question` is omitted, Constant
  truncates right before the last user turn, replays that exact user prompt
  against every candidate runtime, and records the original runtime's reply
  as `baseline_answer`.

EXAMPLES
  constant replay --corpus ./eval-corpus/ \\
    --targets claude:sonnet,claude:opus,codex:o3 \\
    --with-tools --render triage --isolate worktree \\
    --verify-cmd \"cargo test\" --out replay-report.json

  constant replay --corpus cobalt-37 --turn 6 --targets claude,antigravity \\
    --pin-commit --json
"
    );
}

fn parse(rest: &[String]) -> Result<Options> {
    let mut corpus_args = Vec::new();
    let mut raw_targets = Vec::new();
    let mut turn = TurnSelection::Auto;
    let mut question: Option<String> = None;
    let mut with_tools = false;
    let mut render = alembic::render::RenderMode::Full;
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;
    let mut isolate = IsolationMode::Auto;
    let mut pin_commit = false;
    let mut verify_cmd: Option<String> = None;
    let mut verify_timeout_secs = ask::DEFAULT_VERIFY_TIMEOUT_SECS;
    let mut timeout_secs = ask::DEFAULT_TIMEOUT_SECS;
    let mut out_path: Option<PathBuf> = None;
    let mut json = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--corpus" => {
                let raw = flag_value(rest, i, "--corpus")?;
                for part in raw.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        corpus_args.push(p.to_string());
                    }
                }
                i += 2;
            }
            "--targets" | "--to" => {
                raw_targets.push(flag_value(rest, i, rest[i].as_str())?);
                i += 2;
            }
            "--turn" => {
                turn = TurnSelection::parse(&flag_value(rest, i, "--turn")?)?;
                i += 2;
            }
            "--question" => {
                question = Some(flag_value(rest, i, "--question")?);
                i += 2;
            }
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            "--render" => {
                render = alembic::render::RenderMode::parse(&flag_value(rest, i, "--render")?)?;
                i += 2;
            }
            "--tail" => {
                tail_budget = flag_value(rest, i, "--tail")?
                    .parse()
                    .context("--tail takes a character budget, e.g. --tail 8000")?;
                i += 2;
            }
            "--isolate" => {
                isolate = IsolationMode::parse(&flag_value(rest, i, "--isolate")?)?;
                i += 2;
            }
            "--pin-commit" => {
                pin_commit = true;
                i += 1;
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
                    format!("--verify-timeout must be a positive integer, got `{raw}`")
                })?;
                if verify_timeout_secs == 0 {
                    bail!("--verify-timeout must be greater than zero");
                }
                i += 2;
            }
            "--timeout" => {
                let raw = flag_value(rest, i, "--timeout")?;
                timeout_secs = raw
                    .parse()
                    .with_context(|| format!("--timeout must be positive integer, got `{raw}`"))?;
                if timeout_secs == 0 {
                    bail!("--timeout must be greater than zero");
                }
                i += 2;
            }
            "--out" => {
                out_path = Some(PathBuf::from(flag_value(rest, i, "--out")?));
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant replay`: {other}"),
        }
    }

    if corpus_args.is_empty() {
        bail!("replay requires `--corpus HANDLE|PATH|DIR`");
    }
    if raw_targets.is_empty() {
        bail!("replay requires `--targets RT[,RT...]`");
    }
    let targets = ask::resolve_targets(&raw_targets)?;

    let question = match question {
        Some(q) if q.trim() == "-" => {
            let mut stdin = String::new();
            std::io::stdin()
                .read_to_string(&mut stdin)
                .context("could not read --question from stdin")?;
            let trimmed = stdin.trim().to_string();
            if trimmed.is_empty() {
                bail!("--question from stdin was empty");
            }
            Some(trimmed)
        }
        Some(q) => {
            let trimmed = q.trim().to_string();
            if trimmed.is_empty() {
                bail!("--question cannot be empty");
            }
            Some(trimmed)
        }
        None => None,
    };

    Ok(Options {
        corpus_args,
        targets,
        turn,
        question,
        with_tools,
        render,
        tail_budget,
        isolate,
        pin_commit,
        verify_cmd,
        verify_timeout_secs,
        timeout_secs,
        out_path,
        json,
        dry_run,
    })
}

fn flag_value(rest: &[String], i: usize, flag: &str) -> Result<String> {
    match rest.get(i + 1) {
        Some(v) if !v.starts_with("--") => Ok(v.clone()),
        _ => bail!("{flag} needs a value"),
    }
}

fn resolve_corpus(items: &[String]) -> Result<Vec<CorpusItem>> {
    let mut out = Vec::new();
    for raw in items {
        let p = Path::new(raw);
        if p.is_dir() {
            let mut files: Vec<PathBuf> = fs::read_dir(p)
                .with_context(|| format!("could not read corpus directory {}", p.display()))?
                .flatten()
                .map(|e| e.path())
                .filter(|path| {
                    path.is_file()
                        && matches!(
                            path.extension().and_then(|e| e.to_str()),
                            Some("json" | "jsonl")
                        )
                })
                .collect();
            files.sort();
            for file in files {
                let case_id = file
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("case")
                    .to_string();
                out.push(CorpusItem {
                    case_id,
                    source_path: file,
                });
            }
            continue;
        }
        if p.is_file() {
            let case_id = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("case")
                .to_string();
            out.push(CorpusItem {
                case_id,
                source_path: p.to_path_buf(),
            });
            continue;
        }
        // Try resolving as a Constant handle first (uses its latest Dry Master
        // snapshot volume), falling back to general session argument resolution.
        if let Ok(conv) = crate::resolve_trail_conversation(raw)
            && let Ok((_ch, vol)) = crate::resolve_record_volume(&conv, None)
        {
            out.push(CorpusItem {
                case_id: conv.handle,
                source_path: vol,
            });
            continue;
        }
        let resolved = crate::resolve_session_arg(raw)?;
        out.push(CorpusItem {
            case_id: raw.clone(),
            source_path: resolved,
        });
    }
    Ok(out)
}

/// Truncate a Dry Master session at the requested turn and determine the
/// counterfactual question + optional original baseline answer.
fn slice_for_replay(
    session: &UniversalSession,
    turn: TurnSelection,
    explicit_question: Option<&str>,
) -> Result<SlicedCase> {
    let msg_positions: Vec<(usize, String, String)> = session
        .events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| match ev {
            SessionEvent::Message(m) => {
                let text = m
                    .blocks
                    .iter()
                    .filter_map(|b| b.text.as_deref())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .trim()
                    .to_string();
                Some((idx, m.role.clone(), text))
            }
            _ => None,
        })
        .collect();
    let total_turns = msg_positions.len();
    if total_turns == 0 {
        bail!("session holds no conversational turns");
    }

    // Decide `(kept_turns, question, baseline_answer)`.
    let (kept_turns, question, baseline_answer) = match (turn, explicit_question) {
        (TurnSelection::Auto, Some(q)) => (total_turns, q.to_string(), None),
        (TurnSelection::Auto, None) => {
            let last_user_idx = msg_positions
                .iter()
                .rposition(|(_, role, text)| role == "user" && !text.is_empty())
                .context("no user turn found to replay automatically (pass `--question`)")?;
            let baseline = msg_positions
                .get(last_user_idx + 1)
                .filter(|(_, role, _)| role == "assistant")
                .map(|(_, _, text)| text.clone());
            if last_user_idx == 0 {
                // Only one user turn at index 0: keep it as the conversation
                // seed so the target still sees a non-empty thread.
                (
                    1,
                    "Provide your complete response to the user's request above.".to_string(),
                    baseline,
                )
            } else {
                (
                    last_user_idx, // 1-based count of turns before `last_user_idx`
                    msg_positions[last_user_idx].2.clone(),
                    baseline,
                )
            }
        }
        (TurnSelection::Exact(k), Some(q)) => {
            if k > total_turns {
                bail!("--turn {k} exceeds conversation length ({total_turns} turns)");
            }
            (k, q.to_string(), None)
        }
        (TurnSelection::Exact(k), None) => {
            if k > total_turns {
                bail!("--turn {k} exceeds conversation length ({total_turns} turns)");
            }
            if let Some((_, role, text)) = msg_positions.get(k)
                && role == "user"
                && !text.is_empty()
            {
                let baseline = msg_positions
                    .get(k + 1)
                    .filter(|(_, r, _)| r == "assistant")
                    .map(|(_, _, t)| t.clone());
                (k, text.clone(), baseline)
            } else if msg_positions[k - 1].1 == "user" && k > 1 {
                let baseline = msg_positions
                    .get(k)
                    .filter(|(_, r, _)| r == "assistant")
                    .map(|(_, _, t)| t.clone());
                (k - 1, msg_positions[k - 1].2.clone(), baseline)
            } else {
                bail!(
                    "turn {} is not followed by a user prompt; pass `--question TEXT`",
                    k
                );
            }
        }
    };

    // Keep every event up to (but not including) Message turn `kept_turns + 1`,
    // preserving tool calls/results attached to turns `1..=kept_turns`.
    let event_cutoff = msg_positions
        .get(kept_turns)
        .map(|(idx, _, _)| *idx)
        .unwrap_or(session.events.len());

    let mut truncated = session.clone();
    truncated.events.truncate(event_cutoff);

    Ok(SlicedCase {
        truncated,
        total_turns,
        kept_turns,
        question,
        baseline_answer,
    })
}

fn write_json_atomic(path: &Path, payload: &Value) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let tmp = alembic::formats::tmp_sibling(path);
    let mut guard = alembic::formats::TmpCleanup::new(&tmp);
    let mut f =
        File::create(&tmp).with_context(|| format!("could not create {}", tmp.display()))?;
    let bytes = serde_json::to_vec_pretty(payload)?;
    f.write_all(&bytes)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("could not move report to {}", path.display()))?;
    guard.keep();
    Ok(())
}

fn print_dry_run(opts: &Options, corpus: &[CorpusItem]) -> Result<()> {
    let target_names: Vec<String> = opts.targets.iter().map(|t| t.display_label()).collect();
    if opts.json {
        let items: Vec<Value> = corpus
            .iter()
            .map(|c| {
                json!({
                    "case_id": c.case_id,
                    "source": c.source_path.display().to_string(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dry_run": true,
                "cases": items,
                "targets": target_names,
                "turn_mode": opts.turn.label(),
                "with_tools": opts.with_tools,
                "render": opts.render.label(),
                "isolate": opts.isolate.label(),
                "pin_commit": opts.pin_commit,
                "verify_cmd": opts.verify_cmd,
                "out": opts.out_path.as_ref().map(|p| p.display().to_string()),
            }))?
        );
    } else {
        println!(
            "dry-run: would replay {} case(s) across [{}] (turn: {}, render: {}, isolate: {}, pin_commit: {}{}):",
            corpus.len(),
            target_names.join(", "),
            opts.turn.label(),
            opts.render.label(),
            opts.isolate.label(),
            opts.pin_commit,
            opts.verify_cmd
                .as_deref()
                .map(|c| format!(", verify: {}", crate::term_safe(c)))
                .unwrap_or_default(),
        );
        for c in corpus {
            println!("  - {}  ({})", crate::term_safe(&c.case_id), c.source_path.display());
        }
    }
    Ok(())
}

fn print_human_report(payload: &Value, out_path: Option<&Path>) {
    let a = crate::trail::ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    let total = payload["summary"]["total_cases"].as_u64().unwrap_or(0);
    let divergent = payload["summary"]["divergent_cases"].as_u64().unwrap_or(0);
    let elapsed = payload["elapsed_ms"].as_u64().unwrap_or(0) as f64 / 1000.0;
    println!(
        "{bold}constant replay{reset} {dim}\u{b7} {total} case(s) \u{b7} {divergent} divergent \u{b7} {elapsed:.1}s{reset}\n"
    );
    if let Some(per_target) = payload["summary"]["per_target"].as_object() {
        for (name, st) in per_target {
            let ok = st["succeeded"].as_u64().unwrap_or(0);
            let fail = st["failed"].as_u64().unwrap_or(0);
            let avg = st["avg_elapsed_ms"].as_u64().unwrap_or(0) as f64 / 1000.0;
            let patches = st["total_patches"].as_u64().unwrap_or(0);
            let uniq = st["unique_ref_cases"].as_u64().unwrap_or(0);
            let vp = st["verify_passed"].as_u64().unwrap_or(0);
            let vf = st["verify_failed"].as_u64().unwrap_or(0);
            let verify_str = if vp + vf > 0 {
                format!(" \u{b7} verify {vp}/{} pass", vp + vf)
            } else {
                String::new()
            };
            println!(
                "  {:<18} {ok} ok / {fail} fail  {dim}avg {avg:.1}s \u{b7} {patches} patch(es) \u{b7} {uniq} unique-ref case(s){verify_str}{reset}",
                crate::term_safe(name),
            );
        }
    }
    if let Some(cases) = payload["cases"].as_array() {
        println!();
        for c in cases {
            let cid = c["case_id"].as_str().unwrap_or("?");
            let after = c["replayed_after_turn"].as_u64().unwrap_or(0);
            let total_t = c["total_turns"].as_u64().unwrap_or(0);
            let summary = c["report"]["divergence"]["summary"]
                .as_str()
                .unwrap_or("single target");
            println!(
                "  {bold}{}{reset} {dim}(turn {after}/{total_t}){reset}  {}",
                crate::term_safe(cid),
                crate::term_safe(summary),
            );
        }
    }
    if let Some(p) = out_path {
        println!("\n{dim}report written: {}{reset}", p.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alembic::ir::{ContentBlock, MessageEvent, ToolCallEvent, ToolResultEvent};

    fn sample_session() -> UniversalSession {
        let mut s = UniversalSession::new("rep-1".into());
        s.events.push(SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: "user".into(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", "First question")],
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: "assistant".into(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", "First reply")],
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "c1".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: json!({"cmd": "cargo test"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "c1".into(),
            timestamp: None,
            output: json!("ok"),
            is_error: false,
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: "user".into(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", "Final counterfactual prompt")],
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: "assistant".into(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", "Original runtime answer")],
            metadata: Default::default(),
        }));
        s
    }

    #[test]
    fn auto_slice_truncates_before_last_user_turn_and_captures_baseline() {
        let s = sample_session();
        let sliced = slice_for_replay(&s, TurnSelection::Auto, None).unwrap();
        assert_eq!(sliced.total_turns, 4);
        assert_eq!(sliced.kept_turns, 2);
        assert_eq!(sliced.question, "Final counterfactual prompt");
        assert_eq!(
            sliced.baseline_answer.as_deref(),
            Some("Original runtime answer")
        );
        // Kept turn 1, turn 2, PLUS the paired tool call/result attached to turn 2.
        assert_eq!(sliced.truncated.events.len(), 4);
    }

    #[test]
    fn exact_turn_slice_uses_next_user_turn_or_explicit_question() {
        let s = sample_session();
        let implicit = slice_for_replay(&s, TurnSelection::Exact(2), None).unwrap();
        assert_eq!(implicit.kept_turns, 2);
        assert_eq!(implicit.question, "Final counterfactual prompt");
        assert_eq!(
            implicit.baseline_answer.as_deref(),
            Some("Original runtime answer")
        );

        let explicit = slice_for_replay(&s, TurnSelection::Exact(1), Some("Custom?")).unwrap();
        assert_eq!(explicit.kept_turns, 1);
        assert_eq!(explicit.question, "Custom?");
        assert_eq!(explicit.truncated.events.len(), 1);
        assert!(explicit.baseline_answer.is_none());

        assert!(slice_for_replay(&s, TurnSelection::Exact(99), None).is_err());
    }
}
