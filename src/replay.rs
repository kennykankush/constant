//! `constant replay`: counterfactual differential replay, blinded ablation &
//! render-comparison benchmark harness.
//!
//! Takes one or more archived Dry Master records (handles, snapshot files, or a
//! corpus directory), truncates each conversation at Turn K (or automatically
//! right before the final user turn), optionally pins ephemeral git worktrees
//! to the exact `git_commit` stamped in the Dry Master's subconscious metadata,
//! replays the exact prompt across multiple candidate runtimes/models/plugins
//! in parallel, supports tamper-proof `--protect-tests`, blinded instruction
//! ablation (`--ablate-file CLAUDE.md`), and side-by-side render comparison
//! (`--compare-renders full,triage`), and emits an auditable comparative report.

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
use crate::alembic::render::RenderMode;
use crate::ask::{self, AskRequest, AskSource, IsolationMode};
#[cfg(test)]
use crate::experiment::case::slice_for_replay;
use crate::experiment::{FrozenCase, Observation, Pair, Schedule, Summary, TurnSelection};
use crate::runs::ProtectConfig;
use crate::usage::TokenUsage;

struct Options {
    corpus_args: Vec<String>,
    targets: Vec<AdapterEntry>,
    turn: TurnSelection,
    question: Option<String>,
    with_tools: bool,
    render: RenderMode,
    compare_renders: Vec<RenderMode>,
    tail_budget: usize,
    isolate: IsolationMode,
    pin_commit: bool,
    decision_commit: Option<String>,
    trials: usize,
    max_runs: Option<usize>,
    verify_cmd: Option<String>,
    verify_timeout_secs: u64,
    protect: ProtectConfig,
    ablate_files: Vec<String>,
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
struct ExperimentArm {
    label: String,
    render: RenderMode,
    ablate_files: Vec<String>,
    is_ablated: bool,
}

#[derive(Default, Clone)]
struct TargetStats {
    succeeded: usize,
    failed: usize,
    total_elapsed_ms: u128,
    total_patches: usize,
    unique_ref_cases: usize,
    verify_passed: usize,
    verify_failed: usize,
    verify_tampered: usize,
    usage: TokenUsage,
}

impl TargetStats {
    fn to_json(&self) -> Value {
        let total = (self.succeeded + self.failed).max(1) as u128;
        let mut out = json!({
            "succeeded": self.succeeded,
            "failed": self.failed,
            "avg_elapsed_ms": self.total_elapsed_ms / total,
            "total_patches": self.total_patches,
            "unique_ref_cases": self.unique_ref_cases,
            "verify_passed": self.verify_passed,
            "verify_failed": self.verify_failed,
            "verify_tampered": self.verify_tampered,
        });
        if !self.usage.is_empty() {
            out["usage"] = self.usage.to_json();
        }
        out
    }
}

fn build_arms(opts: &Options) -> Vec<ExperimentArm> {
    let renders: Vec<RenderMode> = if opts.compare_renders.is_empty() {
        vec![opts.render]
    } else {
        opts.compare_renders.clone()
    };
    let has_ablation = !opts.ablate_files.is_empty();
    let multi_render = renders.len() > 1;

    let mut arms = Vec::new();
    for r in renders {
        if has_ablation {
            let base_label = if multi_render {
                format!("{}:baseline", r.label())
            } else {
                "baseline".to_string()
            };
            let abl_label = if multi_render {
                format!("{}:ablated", r.label())
            } else {
                "ablated".to_string()
            };
            arms.push(ExperimentArm {
                label: base_label,
                render: r,
                ablate_files: Vec::new(),
                is_ablated: false,
            });
            arms.push(ExperimentArm {
                label: abl_label,
                render: r,
                ablate_files: opts.ablate_files.clone(),
                is_ablated: true,
            });
        } else {
            arms.push(ExperimentArm {
                label: if multi_render {
                    r.label().to_string()
                } else {
                    "default".to_string()
                },
                render: r,
                ablate_files: Vec::new(),
                is_ablated: false,
            });
        }
    }
    arms
}

fn estimate_projected_chars(
    session: &UniversalSession,
    with_tools: bool,
    render: RenderMode,
    tail_budget: usize,
) -> usize {
    let mut clone = session.clone();
    if !with_tools {
        clone
            .events
            .retain(|e| matches!(e, SessionEvent::Message(_)));
    }
    match render {
        RenderMode::Full => alembic::render::rendered_char_size(&clone),
        RenderMode::Paged => {
            let _ = alembic::render::render_paged(
                &mut clone,
                "replay",
                "replay",
                1,
                "source",
                "target",
                None,
                tail_budget,
            );
            alembic::render::rendered_char_size(&clone)
        }
        RenderMode::Triage => {
            let _ = alembic::render::render_triage_consult(&mut clone, "replay", 1, tail_budget);
            alembic::render::rendered_char_size(&clone)
        }
        RenderMode::Severed => {
            let _ = alembic::render::render_severed_consult(&mut clone, "replay", 1);
            alembic::render::rendered_char_size(&clone)
        }
    }
}

/// Run `constant replay` across one or more archived Dry Masters.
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

    let arms = build_arms(&opts);
    let schedule = Schedule::new(corpus.len(), opts.targets.len(), opts.trials, arms.len())?;
    if opts.pin_commit && opts.decision_commit.is_some() {
        bail!("choose --pin-commit or --decision-commit");
    }
    if opts.dry_run {
        return print_dry_run(&opts, &corpus, &arms, schedule.runs);
    }
    if opts.max_runs.is_some_and(|cap| cap < schedule.runs) {
        bail!(
            "incomplete replay: --max-runs cannot cover {} planned executions, no targets started",
            schedule.runs
        );
    }

    let started = Instant::now();
    let multi_arm = arms.len() > 1;
    let controlled =
        multi_arm || opts.trials > 1 || opts.pin_commit || opts.decision_commit.is_some();
    if controlled && matches!(opts.isolate, IsolationMode::None | IsolationMode::Readonly) {
        bail!("matched or pinned replay requires isolated worktrees");
    }
    let effective_isolate = if (controlled || opts.targets.len() > 1 || opts.verify_cmd.is_some())
        && opts.isolate == IsolationMode::Auto
    {
        IsolationMode::Worktree
    } else {
        opts.isolate
    };

    let frozen = corpus
        .iter()
        .map(|item| {
            FrozenCase::prepare(
                &item.source_path,
                opts.turn,
                opts.question.as_deref(),
                effective_isolate == IsolationMode::Worktree,
                opts.pin_commit,
                opts.decision_commit.as_deref(),
            )
            .with_context(|| format!("prepare replay case {}", item.case_id))
        })
        .collect::<Result<Vec<_>>>()?;
    // Execute in matched blocks, but keep report order stable for readers.
    #[derive(Default)]
    struct RenderAgg {
        cases: usize,
        chars_sum: usize,
        verify_passed: usize,
        verify_failed: usize,
        verify_tampered: usize,
        total_tokens: u64,
        elapsed_ms: u128,
    }
    let mut arm_outputs: Vec<Value> = Vec::with_capacity(arms.len());
    let mut arm_stats_by_label: BTreeMap<String, BTreeMap<String, TargetStats>> = BTreeMap::new();
    let mut render_agg: BTreeMap<String, RenderAgg> = BTreeMap::new();
    let mut first_arm_cases: Vec<Value> = Vec::new();
    let mut first_arm_divergent = 0usize;
    let mut first_arm_stats: BTreeMap<String, TargetStats> = BTreeMap::new();

    #[derive(Default)]
    struct Results {
        cases: Vec<Value>,
        stats: BTreeMap<String, TargetStats>,
        projected: usize,
        divergent: usize,
    }
    let mut results = (0..arms.len())
        .map(|_| Results::default())
        .collect::<Vec<_>>();
    let mut pairs: BTreeMap<String, Vec<Pair>> = BTreeMap::new();
    let mut render_pairs: BTreeMap<String, Vec<Pair>> = BTreeMap::new();
    for (index, (item, case)) in corpus.iter().zip(&frozen).enumerate() {
        let sliced = &case.sliced;
        for trial in 1..=schedule.trials {
            let mut block = vec![Vec::new(); arms.len()];
            for (position, arm_ix) in schedule.order(index, trial).into_iter().enumerate() {
                let arm = &arms[arm_ix];
                let result = &mut results[arm_ix];
                let stats = &mut result.stats;
                let proj_chars = estimate_projected_chars(
                    &sliced.truncated,
                    opts.with_tools,
                    arm.render,
                    opts.tail_budget,
                );
                result.projected += proj_chars;
                let report = ask::execute_with_patch(
                    &AskRequest {
                        targets: opts.targets.clone(),
                        source: AskSource::Session(case.path.display().to_string()),
                        question: sliced.question.clone(),
                        with_tools: opts.with_tools,
                        render: arm.render,
                        compare_severed: false,
                        tail_budget: opts.tail_budget,
                        until_turn: None,
                        timeout_secs: opts.timeout_secs,
                        isolate: effective_isolate,
                        base_commit: case.base.clone(),
                        verify_cmd: opts.verify_cmd.clone(),
                        verify_timeout_secs: opts.verify_timeout_secs,
                        protect: opts.protect.clone(),
                        ablate_files: arm.ablate_files.clone(),
                        ephemeral_snapshot: true,
                    },
                    case.patch.as_deref(),
                )
                .with_context(|| {
                    format!(
                        "replay failed on corpus item `{}` (arm `{}`)",
                        item.case_id, arm.label
                    )
                })?;

                let r_entry = render_agg
                    .entry(arm.render.label().to_string())
                    .or_default();
                r_entry.cases += 1;
                r_entry.chars_sum += proj_chars;

                for r in &report.results {
                    let entry = stats.entry(r.to.clone()).or_default();
                    if r.ok {
                        entry.succeeded += 1;
                    } else {
                        entry.failed += 1;
                    }
                    entry.total_elapsed_ms += r.elapsed_ms;
                    r_entry.elapsed_ms += r.elapsed_ms;
                    if r.patch_diff.is_some() {
                        entry.total_patches += 1;
                    }
                    if let Some(u) = &r.usage {
                        entry.usage.add_assign(u);
                        r_entry.total_tokens =
                            r_entry.total_tokens.saturating_add(u.total_tokens());
                    }
                    let observation = Observation::from_target(
                        r,
                        opts.verify_cmd.as_deref(),
                        opts.protect.is_active(),
                    );
                    if observation.scored() {
                        if observation.tampered() {
                            entry.verify_tampered += 1;
                            r_entry.verify_tampered += 1;
                        }
                        if observation.passed() {
                            entry.verify_passed += 1;
                            r_entry.verify_passed += 1;
                        } else {
                            entry.verify_failed += 1;
                            r_entry.verify_failed += 1;
                        }
                    }
                    block[arm_ix].push(observation);
                }
                if let Some(ref div) = report.divergence {
                    if !div.answers_identical || div.patches_differ || div.verify_differs {
                        result.divergent += 1;
                    }
                    for target_name in div.unique_references_by_target.keys() {
                        if let Some(entry) = stats.get_mut(target_name) {
                            entry.unique_ref_cases += 1;
                        }
                    }
                }

                result.cases.push(json!({
                    "trial":trial,
                    "position":position+1,
                    "experiment":case.receipt,
                    "observations":block[arm_ix],
                    "case_id": item.case_id,
                    "source": item.source_path.display().to_string(),
                    "arm": arm.label,
                    "render": arm.render.label(),
                    "ablated": arm.is_ablated,
                    "projected_chars": proj_chars,
                    "original_runtime": case.original_runtime,
                    "original_model": case.original_model,
                    "pinned_commit": case.base,
                    "total_turns": sliced.total_turns,
                    "replayed_after_turn": sliced.kept_turns,
                    "question": sliced.question,
                    "baseline_answer": sliced.baseline_answer,
                    "report": report.to_json(),
                }));
            }

            for (idx, arm) in arms.iter().enumerate() {
                // Compare within render for ablation, within ablation state for render.
                for (is_render, control) in [
                    (
                        false,
                        arms.iter().position(|a| {
                            a.is_ablated && !arm.is_ablated && a.render == arm.render
                        }),
                    ),
                    (
                        true,
                        arms.iter().position(|a| {
                            a.is_ablated == arm.is_ablated && a.render == arms[0].render
                        }),
                    ),
                ] {
                    let Some(other) = control.filter(|&j| j != idx) else {
                        continue;
                    };
                    for (left, right) in block[other].iter().zip(&block[idx]) {
                        let (group, stratum) = if is_render {
                            (
                                render_pairs
                                    .entry(format!(
                                        "{} vs {} @ {}",
                                        arm.label, arms[other].label, left.target
                                    ))
                                    .or_default(),
                                arm.label.clone(),
                            )
                        } else {
                            (
                                pairs.entry(left.target.clone()).or_default(),
                                arm.render.label().to_owned(),
                            )
                        };
                        group.push(Pair {
                            case_sha256: case.fingerprint.clone(),
                            trial,
                            stratum,
                            control: left.clone(),
                            treatment: right.clone(),
                        });
                    }
                }
            }
        }
    }
    for (arm_ix, (arm, result)) in arms.iter().zip(results).enumerate() {
        let Results {
            cases: cases_json,
            stats,
            projected: arm_projected_chars_sum,
            divergent: divergent_cases,
        } = result;
        let per_target_arm: BTreeMap<String, Value> = stats
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        arm_stats_by_label.insert(arm.label.clone(), stats.clone());
        arm_outputs.push(json!({
            "arm": arm.label,
            "render": arm.render.label(),
            "ablated": arm.is_ablated,
            "ablate_files": arm.ablate_files,
            "avg_projected_chars": arm_projected_chars_sum / cases_json.len().max(1),
            "divergent_cases": divergent_cases,
            "per_target": per_target_arm,
            "cases": cases_json,
        }));

        if arm_ix == 0 {
            first_arm_cases = arm_outputs[0]["cases"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            first_arm_divergent = divergent_cases;
            first_arm_stats = stats;
        }
    }

    let per_target: BTreeMap<String, Value> = first_arm_stats
        .into_iter()
        .map(|(name, st)| (name, st.to_json()))
        .collect();

    let target_names: Vec<String> = opts.targets.iter().map(|t| t.display_label()).collect();
    let mut payload = json!({
        "constant_replay": 1,
        "trials":opts.trials,
        "max_runs":opts.max_runs,
        "runs_executed":schedule.runs,
        "order_seed":schedule.seed,
        "render_pairs":render_pairs.iter().map(|(k,p)|(k,json!({"statistics":Summary::from_pairs(p),"pairs":p}))).collect::<BTreeMap<_,_>>(),
        "elapsed_ms": started.elapsed().as_millis(),
        "turn_mode": opts.turn.label(),
        "with_tools": opts.with_tools,
        "render": opts.render.label(),
        "isolate": effective_isolate.label(),
        "pin_commit": opts.pin_commit,
        "decision_commit": opts.decision_commit,
        "verify_cmd": opts.verify_cmd.as_ref().map(|v|alembic::redact_text(v).0),
        "protect_tests": opts.protect.protect_tests,
        "protect_paths": opts.protect.extra_paths,
        "targets": target_names,
        "summary": {
            "total_cases": corpus.len(),
            "case_trials": first_arm_cases.len(),
            "divergent_cases": first_arm_divergent,
            "per_target": per_target,
        },
        "cases": first_arm_cases,
    });

    if multi_arm {
        payload["arms"] = Value::Array(arm_outputs);
    }

    // Blinded ablation verdict (`--ablate-file`).
    if !opts.ablate_files.is_empty() {
        payload["ablate_files"] = json!(opts.ablate_files);
        let mut ablation_by_target: BTreeMap<String, Value> = BTreeMap::new();
        for t in &target_names {
            let mut base_pass = 0usize;
            let mut base_fail = 0usize;
            let mut base_tok = 0u64;
            let mut abl_pass = 0usize;
            let mut abl_fail = 0usize;
            let mut abl_tok = 0u64;

            for arm in &arms {
                if let Some(st) = arm_stats_by_label.get(&arm.label).and_then(|m| m.get(t)) {
                    if arm.is_ablated {
                        abl_pass += st.verify_passed;
                        abl_fail += st.verify_failed;
                        abl_tok = abl_tok.saturating_add(st.usage.total_tokens());
                    } else {
                        base_pass += st.verify_passed;
                        base_fail += st.verify_failed;
                        base_tok = base_tok.saturating_add(st.usage.total_tokens());
                    }
                }
            }
            let pass_delta = base_pass as i64 - abl_pass as i64;
            let token_delta_pct = if abl_tok > 0 {
                let diff = base_tok as f64 - abl_tok as f64;
                ((diff / abl_tok as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let matched = pairs.get(t).map(Vec::as_slice).unwrap_or_default();
            let summary = Summary::from_pairs(matched);
            let cost_comparable = matched
                .iter()
                .all(|p| p.control.tokens.is_some() && p.treatment.tokens.is_some());
            let verdict = if summary.invalid > 0
                || summary.matched != corpus.len() * opts.trials * (arms.len() / 2)
            {
                "INCONCLUSIVE"
            } else if pass_delta > 0
                || (pass_delta == 0 && cost_comparable && base_pass > 0 && token_delta_pct <= -10.0)
            {
                "HELPS"
            } else if pass_delta < 0 || (cost_comparable && token_delta_pct >= 10.0) {
                "HURTS"
            } else {
                "NEUTRAL"
            };
            ablation_by_target.insert(
                t.clone(),
                json!({
                    "statistics":summary,
                    "pairs":matched,
                    "baseline_verify_passed": base_pass,
                    "baseline_verify_failed": base_fail,
                    "ablated_verify_passed": abl_pass,
                    "ablated_verify_failed": abl_fail,
                    "pass_delta": (summary.invalid==0).then_some(pass_delta),
                    "baseline_tokens": base_tok,
                    "ablated_tokens": abl_tok,
                    "token_delta_pct": (summary.invalid==0 && cost_comparable).then_some(token_delta_pct),
                    "verdict": verdict,
                }),
            );
        }
        payload["ablation_summary"] = json!(ablation_by_target);
    }

    // Side-by-side render comparison (`--compare-renders`).
    if !opts.compare_renders.is_empty() {
        let mut r_cmp: BTreeMap<String, Value> = BTreeMap::new();
        for (mode, agg) in render_agg {
            let denom = agg.cases.max(1);
            let run_denom = (agg.cases * target_names.len()).max(1) as u128;
            r_cmp.insert(
                mode,
                json!({
                    "avg_projected_chars": agg.chars_sum / denom,
                    "verify_passed": agg.verify_passed,
                    "verify_failed": agg.verify_failed,
                    "verify_tampered": agg.verify_tampered,
                    "total_tokens": agg.total_tokens,
                    "avg_elapsed_ms": agg.elapsed_ms / run_denom,
                }),
            );
        }
        payload["render_comparison"] = json!(r_cmp);
    }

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
constant replay \u{2014} counterfactual differential replay, blinded ablation & render benchmark

USAGE
  constant replay --corpus HANDLE|PATH|DIR[,...] [--corpus ...]
                  --targets RT[:MODEL][,RT[:MODEL]...] [--targets ...]
                  [--turn auto|K] [--question TEXT | --question -]
                  [--with-tools] [--render full|paged|triage]
                  [--compare-renders full,triage] [--tail CHARS]
                  [--isolate auto|worktree|readonly|none] [--pin-commit | --decision-commit SHA]
                  [--trials N] [--max-runs N]
                  [--verify-cmd CMD] [--verify-timeout SECS]
                  [--protect-tests] [--protect-paths PATH[,...]] [--restore-protected]
                  [--ablate-file REL_PATH[,...]]
                  [--timeout SECS] [--out FILE] [--json] [--dry-run]

WHAT IT DOES
  Replays archived conversations from Turn K across multiple candidate
  `<harness>:<model>` cells, ACP agents, or plugins in parallel, capturing
  answers, worktree diffs, tamper-proof `--verify-cmd` outcomes, and exact
  per-cell token/cache receipts.

  `--ablate-file CLAUDE.md` runs blinded A/B arms (file intact vs stripped
  inside isolated worktrees) and reports whether the file HELPS, HURTS, or is
  NEUTRAL on verified pass rate and token burn. Unmatched or unverified
  comparisons are INCONCLUSIVE.

  Auto cuts before the final user decision, even with a replacement question.
  --pin-commit requires a stored commit. --decision-commit selects a known
  commit by SHA. Live worktree comparisons freeze tracked changes once.
  --trials (1-20) repeats each case. --max-runs must cover the entire plan.

  `--compare-renders full,triage` runs side-by-side render arms to measure
  context compression and verification retention empirically.

EXAMPLES
  constant replay --corpus ./eval-corpus/ \\
    --targets claude:sonnet,codex:gpt-5.4 --with-tools --isolate worktree \\
    --protect-tests --verify-cmd \"cargo test\" --ablate-file CLAUDE.md \\
    --compare-renders full,triage --out replay-report.json
"
    );
}

fn parse(rest: &[String]) -> Result<Options> {
    let mut corpus_args = Vec::new();
    let mut raw_targets = Vec::new();
    let mut turn = TurnSelection::Auto;
    let mut question: Option<String> = None;
    let mut with_tools = false;
    let mut render = RenderMode::Full;
    let mut compare_renders: Vec<RenderMode> = Vec::new();
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;
    let mut isolate = IsolationMode::Auto;
    let mut pin_commit = false;
    let mut decision_commit = None;
    let mut trials = 1;
    let mut max_runs = None;
    let mut verify_cmd: Option<String> = None;
    let mut verify_timeout_secs = ask::DEFAULT_VERIFY_TIMEOUT_SECS;
    let mut protect = ProtectConfig::default();
    let mut ablate_files: Vec<String> = Vec::new();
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
                render = RenderMode::parse(&flag_value(rest, i, "--render")?)?;
                i += 2;
            }
            "--compare-renders" => {
                let raw = flag_value(rest, i, "--compare-renders")?;
                for part in raw.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        let m = RenderMode::parse(p)?;
                        if !compare_renders.contains(&m) {
                            compare_renders.push(m);
                        }
                    }
                }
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
            "--decision-commit" => {
                decision_commit = Some(flag_value(rest, i, "--decision-commit")?);
                i += 2;
            }
            "--trials" => {
                trials = flag_value(rest, i, "--trials")?.parse()?;
                i += 2;
            }
            "--max-runs" => {
                max_runs = Some(flag_value(rest, i, "--max-runs")?.parse()?);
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
            "--ablate-file" => {
                let raw = flag_value(rest, i, "--ablate-file")?;
                for part in raw.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        if p.starts_with('/') || p.contains("..") {
                            bail!("--ablate-file must be a repo-relative path, got `{p}`");
                        }
                        ablate_files.push(p.to_string());
                    }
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
        compare_renders,
        tail_budget,
        isolate,
        pin_commit,
        decision_commit,
        trials,
        max_runs,
        verify_cmd,
        verify_timeout_secs,
        protect,
        ablate_files,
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
                        && (alembic::formats::rollout::candidate(path)
                            || path.extension().is_some_and(|ext| ext == "json"))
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
    fs::rename(&tmp, path)
        .with_context(|| format!("could not move report to {}", path.display()))?;
    guard.keep();
    Ok(())
}

fn print_dry_run(
    opts: &Options,
    corpus: &[CorpusItem],
    arms: &[ExperimentArm],
    runs: usize,
) -> Result<()> {
    let target_names: Vec<String> = opts.targets.iter().map(|t| t.display_label()).collect();
    let arm_labels: Vec<&str> = arms.iter().map(|a| a.label.as_str()).collect();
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
                "estimated_runs":runs,
                "trials":opts.trials,
                "max_runs":opts.max_runs,
                "decision_commit":opts.decision_commit,
                "within_budget":opts.max_runs.is_none_or(|cap|cap>=runs),
                "cases": items,
                "targets": target_names,
                "arms": arm_labels,
                "turn_mode": opts.turn.label(),
                "with_tools": opts.with_tools,
                "render": opts.render.label(),
                "compare_renders": opts.compare_renders.iter().map(|r| r.label()).collect::<Vec<_>>(),
                "ablate_files": opts.ablate_files,
                "protect_tests": opts.protect.protect_tests,
                "protect_paths": opts.protect.extra_paths,
                "isolate": opts.isolate.label(),
                "pin_commit": opts.pin_commit,
                "verify_cmd": opts.verify_cmd,
                "out": opts.out_path.as_ref().map(|p| p.display().to_string()),
            }))?
        );
    } else {
        println!(
            "dry-run: {runs} executions to replay {} case(s) across [{}] ({} arm(s): {}, turn: {}, isolate: {}, pin_commit: {}{}):",
            corpus.len(),
            target_names.join(", "),
            arms.len(),
            arm_labels.join(", "),
            opts.turn.label(),
            opts.isolate.label(),
            opts.pin_commit,
            opts.verify_cmd
                .as_deref()
                .map(|c| format!(", verify: {}", crate::term_safe(c)))
                .unwrap_or_default(),
        );
        for c in corpus {
            println!(
                "  - {}  ({})",
                crate::term_safe(&c.case_id),
                c.source_path.display()
            );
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
            let vt = st["verify_tampered"].as_u64().unwrap_or(0);
            let verify_str = if vp + vf > 0 {
                let tamp = if vt > 0 {
                    format!(", {vt} tampered")
                } else {
                    String::new()
                };
                format!(" \u{b7} verify {vp}/{} pass{tamp}", vp + vf)
            } else {
                String::new()
            };
            let tok_str = st
                .get("usage")
                .and_then(|u| u.get("total_tokens"))
                .and_then(Value::as_u64)
                .map(|t| format!(" \u{b7} {t} tok"))
                .unwrap_or_default();
            println!(
                "  {:<18} {ok} ok / {fail} fail  {dim}avg {avg:.1}s \u{b7} {patches} patch(es) \u{b7} {uniq} unique-ref case(s){verify_str}{tok_str}{reset}",
                crate::term_safe(name),
            );
        }
    }
    if let Some(ablation) = payload.get("ablation_summary").and_then(Value::as_object) {
        println!("\n{bold}blinded ablation{reset}");
        for (target, row) in ablation {
            let verdict = row["verdict"].as_str().unwrap_or("NEUTRAL");
            let bp = row["baseline_verify_passed"].as_u64().unwrap_or(0);
            let ap = row["ablated_verify_passed"].as_u64().unwrap_or(0);
            let tdelta = row["token_delta_pct"]
                .as_f64()
                .map(|n| format!("{n:+.1}%"))
                .unwrap_or_else(|| "unknown".into());
            println!(
                "  {:<18} {bold}{verdict}{reset}  {dim}baseline pass:{bp} vs ablated pass:{ap} \u{b7} token delta:{tdelta}{reset}",
                crate::term_safe(target)
            );
        }
    }
    if let Some(rcmp) = payload.get("render_comparison").and_then(Value::as_object) {
        println!("\n{bold}render comparison{reset}");
        for (mode, row) in rcmp {
            let chars = row["avg_projected_chars"].as_u64().unwrap_or(0);
            let vp = row["verify_passed"].as_u64().unwrap_or(0);
            let vf = row["verify_failed"].as_u64().unwrap_or(0);
            println!(
                "  {:<18} avg {chars} chars  {dim}verify {vp}/{} pass{reset}",
                crate::term_safe(mode),
                vp + vf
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
        assert_eq!(sliced.truncated.events.len(), 4);
    }

    #[test]
    fn wave_one_question_override_must_not_reveal_future_answer() {
        let s = sample_session();
        let case = slice_for_replay(&s, TurnSelection::Auto, Some("Alternative?")).unwrap();
        assert_eq!(case.question, "Alternative?");
        assert_eq!(case.kept_turns, 2);
        assert!(
            !serde_json::to_string(&case.truncated)
                .unwrap()
                .contains("Original runtime answer")
        );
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

    #[test]
    fn parse_and_build_arms_for_ablation_and_render_comparison() {
        let args: Vec<String> = "--corpus foo.json --targets claude:sonnet --protect-tests --ablate-file CLAUDE.md --compare-renders full,triage --dry-run"
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let opts = parse(&args).unwrap();
        assert!(opts.protect.protect_tests);
        assert_eq!(opts.ablate_files, vec!["CLAUDE.md"]);
        assert_eq!(opts.compare_renders, vec![RenderMode::Full, RenderMode::Triage]);

        let arms = build_arms(&opts);
        let labels: Vec<&str> = arms.iter().map(|a| a.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "full:baseline",
                "full:ablated",
                "triage:baseline",
                "triage:ablated"
            ]
        );

        // Reject path traversal in --ablate-file
        let bad: Vec<String> = "--corpus foo.json --targets claude --ablate-file ../etc/passwd"
            .split_whitespace()
            .map(str::to_string)
            .collect();
        assert!(parse(&bad).is_err());
    }
}
