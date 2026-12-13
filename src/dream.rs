//! Thymic Dream Gate (`constant dream`) — Counterfactual-Verified Consolidation.
//!
//! Architectural doctrine (Outer Wilds × Thymic Negative Selection):
//! - Unverified LLM "dreaming" poisons waking cognition with "bad dreams" and
//!   triggers `MemTrapBench` regressions.
//! - Software possesses an anti-isomorphism over biological sleep: we can
//!   unit-test candidate memories, rules, and reflexes inside detached git
//!   worktrees BEFORE letting them wake up.
//! - Three operational modes:
//!   1. `--harvest` (`$0`, default): deterministic zero-LLM mechanical scar
//!      harvesting across archived Dry Masters + live True-Name Shepardizing.
//!   2. `--audit-rules <FILE>`: blinded per-section counterfactual audit of
//!      `CLAUDE.md` / `AGENTS.md` sections inside isolated worktrees.
//!   3. `--verify-engrams`: Thymic Negative Selection over unverified engrams —
//!      `PROMOTED` only if beating no-memory baseline with 0 test tampering;
//!      `APOPTOSIS` overrules the engram and logs it in `~/.constant/killed-dreams.jsonl`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::adapters::AdapterEntry;
use crate::alembic;
use crate::alembic::render::RenderMode;
use crate::ask::{self, AskRequest, AskSource, IsolationMode};
use crate::engram::{self, Engram, LawStatus};
use crate::experiment::{FrozenCase, Observation, Pair, Schedule, Summary, TurnSelection};
use crate::runs::ProtectConfig;

const DEFAULT_MAX_RUNS: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DreamVerdict {
    /// Beat the no-memory baseline (higher pass rate or >=10% fewer tokens at equal pass, 0 tampering).
    Promoted,
    /// Regressed pass rate or triggered test tampering — killed in sleep so it never wakes up.
    Apoptosis,
    /// No measurable lift over baseline — flagged as prunable noise.
    Neutral,
    /// No complete, verifiable comparison.
    Inconclusive,
}

impl DreamVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Promoted => "PROMOTED",
            Self::Apoptosis => "APOPTOSIS",
            Self::Neutral => "NEUTRAL",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KilledDreamRecord {
    pub candidate_id: String,
    pub candidate_kind: String,
    pub label: String,
    pub reason: String,
    pub dream_run_id: String,
    pub killed_at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleSection {
    pub index: usize,
    pub heading: String,
    pub body: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ArmMetrics {
    pub runs: usize,
    pub passed: usize,
    pub failed: usize,
    pub tampered: usize,
    pub avg_tokens: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleAuditVerdict {
    /// Verified pass-rate lift or >=10% token reduction at equal pass rate.
    Keep,
    /// No observed pass-rate lift on this sample.
    Bloat,
    /// Observed pass-rate regression or test tampering.
    Harmful,
    /// Insufficient executed arms to judge.
    Inconclusive,
}

impl RuleAuditVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Keep => "KEEP",
            Self::Bloat => "BLOAT",
            Self::Harmful => "HARMFUL",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CandidateDreamOutcome {
    pub candidate_id: String,
    pub candidate_kind: String,
    pub label: String,
    pub verdict: DreamVerdict,
    pub rule_verdict: RuleAuditVerdict,
    pub pass_rate_delta_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_delta_pct: Option<f64>,
    pub recommended_action: String,
    pub reason: String,
    pub baseline: ArmMetrics,
    pub treatment: ArmMetrics,
}

// ---------------------------------------------------------------------------
// Killed-dreams ledger (`~/.constant/killed-dreams.jsonl`)
// ---------------------------------------------------------------------------

pub fn killed_dreams_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home)
        .join(".constant")
        .join("killed-dreams.jsonl"))
}

pub fn load_killed_dreams() -> Vec<KilledDreamRecord> {
    let Ok(path) = killed_dreams_path() else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|l| serde_json::from_str::<KilledDreamRecord>(l.trim()).ok())
        .collect()
}

pub fn record_killed_dream(rec: &KilledDreamRecord) -> Result<()> {
    let path = killed_dreams_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(f, "{}", serde_json::to_string(rec)?)?;
    f.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Core Thymic Grading & Markdown Rule Parsing
// ---------------------------------------------------------------------------

fn comparable(a: &ArmMetrics, b: &ArmMetrics) -> bool {
    a.runs > 0
        && a.runs == b.runs
        && a.tampered == 0
        && [a, b]
            .iter()
            .all(|m| m.passed.checked_add(m.failed) == Some(m.runs))
}

/// Descriptive direction for already matched arms. Counts alone never authorize
/// changing the status of an engram.
pub fn grade_thymic_pair(baseline: &ArmMetrics, treatment: &ArmMetrics) -> (DreamVerdict, String) {
    if !comparable(baseline, treatment) {
        return (
            DreamVerdict::Inconclusive,
            "unmatched or unverified executions".into(),
        );
    }
    if treatment.tampered > 0 {
        return (
            DreamVerdict::Apoptosis,
            format!(
                "triggered {} test-tampering violation(s) — killed in sleep",
                treatment.tampered
            ),
        );
    }
    let base_rate = baseline.passed as f64 / baseline.runs as f64;
    let treat_rate = treatment.passed as f64 / treatment.runs as f64;
    const EPS: f64 = 1e-9;
    if treat_rate + EPS < base_rate {
        return (
            DreamVerdict::Apoptosis,
            format!(
                "regressed verified pass rate ({}/{} vs baseline {}/{}) — killed in sleep",
                treatment.passed, treatment.runs, baseline.passed, baseline.runs
            ),
        );
    }
    if treat_rate > base_rate + EPS {
        return (
            DreamVerdict::Promoted,
            format!(
                "improved verified pass rate ({}/{} vs baseline {}/{})",
                treatment.passed, treatment.runs, baseline.passed, baseline.runs
            ),
        );
    }
    // Equal passing rate: promote only if materially more efficient (>=10% fewer tokens)
    if treatment.passed > 0
        && baseline.avg_tokens > 0
        && treatment.avg_tokens > 0
        && u128::from(treatment.avg_tokens) * 10 <= u128::from(baseline.avg_tokens) * 9
    {
        let saved_pct = (u128::from(baseline.avg_tokens - treatment.avg_tokens) * 100)
            .checked_div(u128::from(baseline.avg_tokens))
            .unwrap_or(0);
        return (
            DreamVerdict::Promoted,
            format!(
                "equal pass rate ({}/{}) with ~{saved_pct}% lower token usage",
                treatment.passed, treatment.runs
            ),
        );
    }
    (
        DreamVerdict::Neutral,
        format!(
            "tied baseline ({}/{}) with no significant token reduction — prunable noise",
            treatment.passed, treatment.runs
        ),
    )
}

/// Subtractive rule-linter classifier (`KEEP` / `BLOAT` / `HARMFUL` / `INCONCLUSIVE`)
/// paired with pass-rate delta, token delta, and a non-destructive action recommendation.
pub fn classify_rule_audit(
    baseline: &ArmMetrics,
    treatment: &ArmMetrics,
) -> (RuleAuditVerdict, f64, Option<f64>, String) {
    if !comparable(baseline, treatment) {
        return (
            RuleAuditVerdict::Inconclusive,
            0.0,
            None,
            "inspect missing pairs and verification before retrying".to_string(),
        );
    }

    let base_rate = baseline.passed as f64 / baseline.runs as f64;
    let treat_rate = treatment.passed as f64 / treatment.runs as f64;
    let pass_delta_pct = ((treat_rate - base_rate) * 1000.0).round() / 10.0;

    let token_delta_pct = if baseline.avg_tokens > 0 && treatment.avg_tokens > 0 {
        let pct = ((treatment.avg_tokens as f64 - baseline.avg_tokens as f64)
            / baseline.avg_tokens as f64)
            * 100.0;
        Some((pct * 10.0).round() / 10.0)
    } else {
        None
    };

    if treatment.tampered > 0 {
        return (
            RuleAuditVerdict::Harmful,
            pass_delta_pct,
            token_delta_pct,
            "review the observed test tampering".to_string(),
        );
    }
    const EPS: f64 = 1e-9;
    if treat_rate + EPS < base_rate {
        return (
            RuleAuditVerdict::Harmful,
            pass_delta_pct,
            token_delta_pct,
            format!("review the observed pass rate regression ({pass_delta_pct:+.1} pp)"),
        );
    }
    if treat_rate > base_rate + EPS {
        return (
            RuleAuditVerdict::Keep,
            pass_delta_pct,
            token_delta_pct,
            format!("keep section — improved pass rate ({pass_delta_pct:+.1} pp)"),
        );
    }
    if treatment.passed > 0 && token_delta_pct.is_some_and(|d| d <= -10.0) {
        let d = token_delta_pct.unwrap_or(0.0);
        return (
            RuleAuditVerdict::Keep,
            pass_delta_pct,
            token_delta_pct,
            format!("keep section — equal pass rate with {d:.1}% token delta"),
        );
    }

    let action = match token_delta_pct {
        Some(d) if d > 0.0 => {
            format!("review section — 0% pass lift with +{d:.1}% token bloat")
        }
        _ => "review section — no observed pass lift".to_string(),
    };
    (RuleAuditVerdict::Bloat, pass_delta_pct, token_delta_pct, action)
}

/// Split a Markdown instructions file (e.g. `CLAUDE.md` / `AGENTS.md`) into
/// auditable rule sections keyed by `##` headings.
///
/// Honors fenced code blocks (` ``` ` / `~~~`) so `##` comments inside code
/// snippets never split a rule, AND preserves any non-empty top-level preamble
/// before the first `##` heading so top-level invariants are never dropped (F-018b/c).
pub fn parse_markdown_rule_sections(raw: &str) -> Vec<RuleSection> {
    let mut sections = Vec::new();
    let mut preamble_heading: Option<String> = None;
    let mut preamble_lines: Vec<&str> = Vec::new();
    let mut cur_heading: Option<String> = None;
    let mut cur_lines: Vec<&str> = Vec::new();
    let mut fence_char: Option<char> = None;
    let mut fence_len: usize = 0;

    for line in raw.lines() {
        let trimmed = line.trim();

        // Track opening/closing Markdown code fences (` ``` ` or `~~~`).
        let first_ch = trimmed.chars().next();
        if let Some(fc) = first_ch
            && (fc == '`' || fc == '~')
        {
            let run = trimmed.chars().take_while(|&c| c == fc).count();
            if run >= 3 {
                match fence_char {
                    None => {
                        // CommonMark: backtick info strings may not contain backticks,
                        // so inline code like ```` ```foo``` ```` never opens a fenced block.
                        if fc != '`' || !trimmed[run..].contains('`') {
                            fence_char = Some(fc);
                            fence_len = run;
                        }
                    }
                    Some(open_ch)
                        if open_ch == fc
                            && run >= fence_len
                            && trimmed[run..].trim().is_empty() =>
                    {
                        fence_char = None;
                        fence_len = 0;
                    }
                    _ => {}
                }
            }
        }

        if fence_char.is_none()
            && let Some(h) = trimmed.strip_prefix("## ")
        {
            if cur_heading.is_none() {
                let pre_body = preamble_lines.join("\n").trim().to_string();
                if !pre_body.is_empty() {
                    sections.push(RuleSection {
                        index: sections.len() + 1,
                        heading: preamble_heading
                            .take()
                            .unwrap_or_else(|| "Preamble".to_string()),
                        body: pre_body,
                    });
                }
                preamble_lines.clear();
            } else if let Some(prev_h) = cur_heading.take() {
                let body = cur_lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    sections.push(RuleSection {
                        index: sections.len() + 1,
                        heading: prev_h,
                        body,
                    });
                }
            }
            cur_heading = Some(h.trim().to_string());
            cur_lines.clear();
        } else if cur_heading.is_some() {
            cur_lines.push(line);
        } else if fence_char.is_none()
            && preamble_heading.is_none()
            && let Some(h1) = trimmed.strip_prefix("# ")
        {
            preamble_heading = Some(h1.trim().to_string());
        } else {
            preamble_lines.push(line);
        }
    }

    if let Some(last_h) = cur_heading {
        let body = cur_lines.join("\n").trim().to_string();
        if !body.is_empty() {
            sections.push(RuleSection {
                index: sections.len() + 1,
                heading: last_h,
                body,
            });
        }
    }

    // Fallback when file has no `##` headings: treat whole file as one rule block.
    if sections.is_empty() && !raw.trim().is_empty() {
        sections.push(RuleSection {
            index: 1,
            heading: preamble_heading.unwrap_or_else(|| "Full File".to_string()),
            body: raw.trim().to_string(),
        });
    }
    sections
}

// ---------------------------------------------------------------------------
// Mode 1: Zero-LLM Deterministic Dream Harvest (`$0`)
// ---------------------------------------------------------------------------

pub fn run_harvest_dream(repo_filter: Option<&Path>, limit: usize) -> Result<Value> {
    let cwd = repo_filter
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = engram::canonical_repo_root(&cwd);

    let harvest = engram::harvest_archived_snapshots(repo_filter, limit)?;
    let shep = engram::shepardize_repo(&repo_root)?;
    let _ = crate::index::sync_index(false);
    let killed_count = load_killed_dreams().len();

    Ok(json!({
        "ok": true,
        "mode": "harvest",
        "cost_usd": 0.0,
        "repo_root": repo_root.display().to_string(),
        "harvest": harvest,
        "shepardize": shep,
        "killed_dreams_total": killed_count,
    }))
}

// ---------------------------------------------------------------------------
// Modes 2 & 3: Counterfactual Thymic Gate (`--audit-rules` & `--verify-engrams`)
// ---------------------------------------------------------------------------

struct DreamGateSpec {
    mode: String,
    repo_root: PathBuf,
    corpus_paths: Vec<PathBuf>,
    targets: Vec<AdapterEntry>,
    verify_cmd: String,
    pin_commit: bool,
    turn: TurnSelection,
    decision_commit: Option<String>,
    protect: ProtectConfig,
    trials: usize,
    max_runs: usize,
    timeout_secs: u64,
    dry_run: bool,
    ablate_files: Vec<String>,
    candidates: Vec<DreamCandidate>,
}

struct DreamCandidate {
    id: String,
    kind: String,
    label: String,
    prompt_injection: String,
    engram: Option<Engram>,
}

fn execute_dream_gate(spec: &DreamGateSpec) -> Result<Value> {
    let dream_run_id = format!("dream-{}", uuid::Uuid::new_v4());
    let trials = spec.trials.max(1);
    let schedule = Schedule::new(
        spec.corpus_paths.len(),
        spec.targets.len(),
        trials,
        1 + spec.candidates.len(),
    )?;
    let estimated_runs = if spec.candidates.is_empty() {
        0
    } else {
        schedule.runs
    };
    if spec.dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "mode": spec.mode,
            "dream_run_id": dream_run_id,
            "repo_root": spec.repo_root.display().to_string(),
            "corpus_cases": spec.corpus_paths.len(),
            "trials": trials,
            "targets": spec.targets.iter().map(AdapterEntry::display_label).collect::<Vec<_>>(),
            "verify_cmd": alembic::redact_text(&spec.verify_cmd).0,
            "ablate_files": spec.ablate_files,
            "max_runs": spec.max_runs,
            "estimated_runs": estimated_runs,
            "within_budget":estimated_runs<=spec.max_runs,
            "turn":spec.turn.label(),
            "pin_commit":spec.pin_commit,
            "decision_commit":spec.decision_commit,
            "candidates": spec.candidates.iter().map(|c| json!({
                "id": c.id,
                "kind": c.kind,
                "label": alembic::redact_text(&c.label).0,
            })).collect::<Vec<_>>(),
        }));
    }

    if spec.candidates.is_empty() {
        return Ok(json!({
            "ok": true,
            "mode": spec.mode,
            "dream_run_id": dream_run_id,
            "trials": trials,
            "runs_executed": 0,
            "message": "no unverified candidates to test",
            "outcomes": [],
        }));
    }

    // A candidate is scored only on the exact blocks its control ran on.
    // Reserve all target calls before the first fan-out, including repeats.
    let funded = schedule.runs <= spec.max_runs;
    let mut pairs: Vec<Vec<Pair>> = (0..spec.candidates.len()).map(|_| Vec::new()).collect();
    let mut blocks = Vec::new();
    let mut runs_used = 0usize;
    let mut source_hashes = std::collections::BTreeSet::new();
    if funded {
        let cases = spec
            .corpus_paths
            .iter()
            .map(|path| {
                FrozenCase::prepare(
                    path,
                    spec.turn,
                    None,
                    true,
                    spec.pin_commit,
                    spec.decision_commit.as_deref(),
                )
                .with_context(|| format!("prepare Dream case {}", path.display()))
            })
            .collect::<Result<Vec<_>>>()?;
        for case in &cases {
            if let Some(sha) = &case.source_sha256 {
                source_hashes.insert(sha.clone());
            }
        }
        for (index, case) in cases.iter().enumerate() {
            for trial in 1..=trials {
                let order = schedule.order(index, trial);
                let mut arms = vec![Vec::new(); order.len()];
                let mut run_ids = Vec::new();
                for &arm in &order {
                    let candidate = arm.checked_sub(1).map(|i| &spec.candidates[i]);
                    let report = run_case(spec, case, candidate)?;
                    runs_used += spec.targets.len();
                    run_ids.push(report.run_id);
                    if report.results.len() != spec.targets.len() {
                        bail!("incomplete Dream dispatch");
                    }
                    arms[arm] = report
                        .results
                        .iter()
                        .map(|r| {
                            Observation::from_target(
                                r,
                                Some(&spec.verify_cmd),
                                spec.protect.is_active(),
                            )
                        })
                        .collect();
                }
                for (out, treated) in pairs.iter_mut().zip(&arms[1..]) {
                    for (control, treatment) in arms[0].iter().zip(treated) {
                        out.push(Pair {
                            case_sha256: case.fingerprint.clone(),
                            trial,
                            stratum: "triage".into(),
                            control: control.clone(),
                            treatment: treatment.clone(),
                        });
                    }
                }
                blocks.push(
                    json!({"trial":trial,"case":case.receipt,"order":order,"run_ids":run_ids}),
                );
            }
        }
    }

    let mut outcomes = Vec::new();
    let mut counts = [0usize; 4];
    let mut rule_counts = [0usize; 4];
    let mut updated = 0usize;
    for (cand, pairs) in spec.candidates.iter().zip(pairs) {
        let stats = Summary::from_pairs(&pairs);
        let per_target = Summary::by_target(&pairs);
        let opposed = per_target.values().any(|s| s.wins > s.losses)
            && per_target.values().any(|s| s.wins < s.losses);
        let baseline = arm_metrics(pairs.iter().map(|p| &p.control));
        let treatment = arm_metrics(pairs.iter().map(|p| &p.treatment));
        let (mut verdict, mut reason) = grade_thymic_pair(&baseline, &treatment);
        let (mut rule_verdict, delta, tokens, mut action) =
            classify_rule_audit(&baseline, &treatment);
        let complete = funded
            && stats.invalid == 0
            && stats.matched == spec.corpus_paths.len() * spec.targets.len() * trials;
        if opposed {
            verdict = DreamVerdict::Inconclusive;
            rule_verdict = RuleAuditVerdict::Inconclusive;
            reason = "the intervention has opposite effects across recipients".into();
            action = "inspect the paired effects for each target separately".into();
        } else if !complete {
            verdict = DreamVerdict::Inconclusive;
            rule_verdict = RuleAuditVerdict::Inconclusive;
            reason = if !funded {
                format!(
                    "budget {} cannot cover {} executions, no targets started",
                    spec.max_runs, schedule.runs
                )
            } else {
                "comparison includes an unverified, unmatched or duplicate result".into()
            };
            action = "inspect the trial receipts before retrying".into();
        }

        // Descriptive labels for a rule audit do not imply a learned effect.
        // Never propagate a pooled win across different target configurations.
        let supported = complete
            && trials >= 2
            && spec.protect.protect_tests
            && spec.targets.len() == 1
            && spec.decision_commit.is_some()
            && stats
                .sign_test_p
                .is_some_and(|p| p <= 0.05 / spec.candidates.len() as f64)
            && (stats.wins == 0 || stats.losses == 0);
        let mut changed = false;
        if let Some(eng) = &cand.engram {
            let training_overlap = eng
                .provenance
                .as_ref()
                .and_then(|p| p.source_sha256.as_ref())
                .is_some_and(|sha| source_hashes.contains(sha));
            if complete && matches!(verdict, DreamVerdict::Promoted | DreamVerdict::Apoptosis) {
                if supported && !training_overlap {
                    changed = engram::commit_dream_verdict(
                        eng,
                        &dream_run_id,
                        verdict == DreamVerdict::Promoted,
                    )?;
                }
                if !changed {
                    verdict = DreamVerdict::Inconclusive;
                    rule_verdict = RuleAuditVerdict::Inconclusive;
                    reason = if training_overlap {
                        "corpus includes the source of the lesson".into()
                    } else if supported {
                        "lesson changed or was withdrawn during the experiment".into()
                    } else {
                        "insufficient independent evidence for a durable change".into()
                    };
                    action = "retain the current lesson status".into();
                }
            }
        }
        if changed {
            updated += 1;
        }
        if verdict == DreamVerdict::Apoptosis && (changed || treatment.tampered > 0) {
            record_killed_dream(&KilledDreamRecord {
                candidate_id: cand.id.clone(),
                candidate_kind: cand.kind.clone(),
                label: alembic::redact_text(&cand.label).0,
                reason: reason.clone(),
                dream_run_id: dream_run_id.clone(),
                killed_at_unix: engram::now_unix(),
            })?;
        }
        counts[match verdict {
            DreamVerdict::Promoted => 0,
            DreamVerdict::Apoptosis => 1,
            DreamVerdict::Neutral => 2,
            DreamVerdict::Inconclusive => 3,
        }] += 1;
        rule_counts[match rule_verdict {
            RuleAuditVerdict::Keep => 0,
            RuleAuditVerdict::Bloat => 1,
            RuleAuditVerdict::Harmful => 2,
            RuleAuditVerdict::Inconclusive => 3,
        }] += 1;
        let mut outcome = serde_json::to_value(CandidateDreamOutcome {
            candidate_id: cand.id.clone(),
            candidate_kind: cand.kind.clone(),
            label: alembic::redact_text(&cand.label).0,
            verdict,
            rule_verdict,
            pass_rate_delta_pct: delta,
            token_delta_pct: tokens,
            recommended_action: action,
            reason,
            baseline,
            treatment,
        })?;
        if !complete {
            outcome["pass_rate_delta_pct"] = Value::Null;
            outcome["token_delta_pct"] = Value::Null;
        }
        outcome["evidence"] = json!(if verdict == DreamVerdict::Inconclusive {
            "inconclusive"
        } else if changed {
            "applied"
        } else {
            "descriptive"
        });
        outcome["per_target"] = json!(per_target);
        outcome["statistics"] = json!(stats);
        outcome["pairs"] = json!(pairs);
        outcome["durable_update"] = json!(changed);
        outcome["intervention_sha256"] = json!(alembic::sha256::hex(
            &alembic::redact_text(&cand.prompt_injection).0
        ));
        outcomes.push(outcome);
    }
    if updated > 0 {
        crate::index::sync_index(false)?;
    }
    Ok(json!({
        "ok":true,"mode":spec.mode,"dream_run_id":dream_run_id,
        "repo_root":spec.repo_root.display().to_string(),"trials":trials,
        "runs_executed":runs_used,"max_runs":spec.max_runs,"estimated_runs":estimated_runs,
        "targets":spec.targets.iter().map(|t|json!({"target":t.display_label(),"version":t.version})).collect::<Vec<_>>(),
        "verify_cmd_sha256":alembic::sha256::hex(&spec.verify_cmd),
        "protect_tests":spec.protect.protect_tests,
        "within_budget":funded,"order_seed":schedule.seed,"blocks":blocks,
        "summary":{"promoted":counts[0],"apoptosis":counts[1],"neutral":counts[2],
            "inconclusive":counts[3],"durable_updates":updated},
        "rule_summary":{"keep":rule_counts[0],"bloat":rule_counts[1],"harmful":rule_counts[2],"inconclusive":rule_counts[3]},
        "outcomes":outcomes
    }))
}

fn arm_metrics<'a>(arm: impl Iterator<Item = &'a Observation>) -> ArmMetrics {
    let mut metrics = ArmMetrics::default();
    let mut total = Some(0u64);
    for obs in arm {
        metrics.runs += 1;
        if obs.passed() {
            metrics.passed += 1;
        } else if obs.scored() {
            metrics.failed += 1;
        }
        if obs.tampered() {
            metrics.tampered += 1;
        }
        total = total.and_then(|sum| sum.checked_add(obs.tokens?));
    }
    metrics.avg_tokens = total
        .unwrap_or_default()
        .checked_div(metrics.runs as u64)
        .unwrap_or_default();
    metrics
}

fn run_case(
    spec: &DreamGateSpec,
    case: &FrozenCase,
    candidate: Option<&DreamCandidate>,
) -> Result<ask::AskReport> {
    let mut question = case.sliced.question.clone();
    if let Some(c) = candidate {
        question.push_str("\n\n[Optional historical guidance]\n");
        question.push_str(&alembic::redact_text(&c.prompt_injection).0);
    }
    ask::execute_with_patch(
        &AskRequest {
            targets: spec.targets.clone(),
            source: AskSource::Session(case.path.display().to_string()),
            question,
            with_tools: true,
            render: RenderMode::Triage,
            compare_severed: false,
            tail_budget: alembic::render::TAIL_BUDGET_CHARS,
            until_turn: None,
            timeout_secs: spec.timeout_secs,
            isolate: IsolationMode::Worktree,
            base_commit: case.base.clone(),
            verify_cmd: Some(spec.verify_cmd.clone()),
            verify_timeout_secs: 120,
            protect: spec.protect.clone(),
            ablate_files: spec.ablate_files.clone(),
            ephemeral_snapshot: true,
        },
        case.patch.as_deref(),
    )
}

fn resolve_corpus_snapshots(raw_specs: &[String]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for spec in raw_specs {
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = PathBuf::from(trimmed);
            if p.is_dir() {
                collect_json(&p, &mut out);
            } else if p.is_file() {
                out.push(p);
            } else if let Ok(conv) = crate::resolve_trail_conversation(trimmed) {
                out.push(crate::resolve_record_volume(&conv, None)?.1);
            } else if let Ok(resolved) = crate::resolve_session_arg(trimmed) {
                out.push(resolved);
            } else {
                bail!("could not resolve corpus item `{trimmed}`");
            }
        }
    }
    Ok(out)
}

fn collect_json(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            collect_json(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(p);
        }
    }
}

// ---------------------------------------------------------------------------
// CLI: `constant dream`
// ---------------------------------------------------------------------------

pub fn run(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_help();
        return Ok(());
    }

    let mut audit_rules: Option<PathBuf> = None;
    let mut verify_engrams = false;
    let mut corpus_raw: Vec<String> = Vec::new();
    let mut raw_targets: Vec<String> = Vec::new();
    let mut verify_cmd: Option<String> = None;
    let mut pin_commit = false;
    let mut turn = TurnSelection::Auto;
    let mut decision_commit = None;
    let mut protect = ProtectConfig::default();
    let mut trials = 1usize;
    let mut max_runs = DEFAULT_MAX_RUNS;
    let mut limit = 50usize;
    let mut timeout_secs = 180u64;
    let mut repo: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--harvest" => {
                i += 1;
            }
            "--audit-rules" => {
                audit_rules = Some(PathBuf::from(req_val(rest, i, "--audit-rules")?));
                i += 2;
            }
            "--verify-engrams" => {
                verify_engrams = true;
                i += 1;
            }
            "--corpus" => {
                corpus_raw.push(req_val(rest, i, "--corpus")?);
                i += 2;
            }
            "--targets" | "--to" => {
                raw_targets.push(req_val(rest, i, &rest[i])?);
                i += 2;
            }
            "--verify-cmd" => {
                verify_cmd = Some(req_val(rest, i, "--verify-cmd")?);
                i += 2;
            }
            "--decision-commit" => {
                decision_commit = Some(req_val(rest, i, "--decision-commit")?);
                i += 2;
            }
            "--turn" => {
                turn = TurnSelection::parse(&req_val(rest, i, "--turn")?)?;
                i += 2;
            }
            "--pin-commit" => {
                pin_commit = true;
                i += 1;
            }
            "--protect-tests" => {
                protect.protect_tests = true;
                i += 1;
            }
            "--trials" => {
                let parsed: usize = req_val(rest, i, "--trials")?.parse()?;
                if parsed == 0 || parsed > 20 {
                    bail!("--trials must be between 1 and 20");
                }
                trials = parsed;
                i += 2;
            }
            "--max-runs" => {
                max_runs = req_val(rest, i, "--max-runs")?.parse()?;
                i += 2;
            }
            "--limit" => {
                limit = req_val(rest, i, "--limit")?.parse()?;
                i += 2;
            }
            "--timeout" => {
                timeout_secs = req_val(rest, i, "--timeout")?.parse()?;
                i += 2;
            }
            "--repo" => {
                repo = Some(PathBuf::from(req_val(rest, i, "--repo")?));
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant dream`"),
        }
    }

    // Default `$0` mode: mechanical scar harvest + live Shepardizing.
    if audit_rules.is_none() && !verify_engrams {
        let payload = run_harvest_dream(repo.as_deref(), limit)?;
        if json_out {
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "dream harvest ($0): scanned {} snapshots · minted {} engrams ({} reinforced) · shepardized {} ({} good_law, {} distinguished, {} overruled)",
                payload["harvest"]["sessions_scanned"],
                payload["harvest"]["engrams_minted"],
                payload["harvest"]["engrams_reinforced"],
                payload["shepardize"]["checked"],
                payload["shepardize"]["good_law"],
                payload["shepardize"]["distinguished"],
                payload["shepardize"]["overruled"],
            );
        }
        return Ok(());
    }

    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = engram::canonical_repo_root(&cwd);
    let killed_ids: std::collections::HashSet<String> = load_killed_dreams()
        .into_iter()
        .map(|k| k.candidate_id)
        .collect();

    if raw_targets.is_empty() {
        bail!("counterfactual `constant dream` requires --targets <rt[:model][,...]>");
    }
    let targets = ask::resolve_targets(&raw_targets)?;
    let verify_cmd = verify_cmd
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("counterfactual `constant dream` requires --verify-cmd <CMD>")?;
    let mut corpus_paths = resolve_corpus_snapshots(&corpus_raw)?;
    if corpus_paths.is_empty() {
        bail!("Dream requires at least one case via --corpus");
    }
    corpus_paths.sort();
    if pin_commit && decision_commit.is_some() {
        bail!("choose --pin-commit or --decision-commit");
    }

    let (mode, ablate_files, candidates) = if let Some(rule_file) = audit_rules {
        let abs_rule = if rule_file.is_absolute() {
            rule_file.clone()
        } else {
            cwd.join(&rule_file)
        };
        let raw_md = fs::read_to_string(&abs_rule)
            .with_context(|| format!("could not read rule file {}", abs_rule.display()))?;
        let rel_rule = engram::normalize_rel_path(
            &abs_rule.to_string_lossy(),
            &cwd,
            &repo_root,
        )
        .unwrap_or_else(|| rule_file.to_string_lossy().to_string());
        let sections = parse_markdown_rule_sections(&raw_md);
        let cands = sections
            .into_iter()
            .filter_map(|sec| {
                let revision = alembic::sha256::hex(&format!(
                    "{}:{}:{}",
                    repo_root.display(),
                    sec.heading,
                    sec.body
                ));
                let cid = format!("rule:{rel_rule}:{}:{}", sec.index, &revision[..16]);
                if killed_ids.contains(&cid) {
                    return None;
                }
                Some(DreamCandidate {
                    id: cid,
                    kind: "rule_section".to_string(),
                    label: format!("{} :: {}", rel_rule, sec.heading),
                    prompt_injection: format!("## {}\n{}", sec.heading, sec.body),
                    engram: None,
                })
            })
            .collect();
        ("audit_rules".to_string(), vec![rel_rule], cands)
    } else {
        let repo_str = repo_root.to_string_lossy().to_string();
        let all: Vec<Engram> = engram::load_engrams()?
            .into_iter()
            .filter(|e| {
                e.repo_root == repo_str
                    && !e.dream_verified
                    && e.status != LawStatus::Overruled
                    && engram::evaluate_engram_law(e, &repo_root) == LawStatus::GoodLaw
                    && !killed_ids.contains(&e.id)
            })
            .collect();
        let cands = all
            .into_iter()
            .map(|e| {
                let mut inj = format!("[{}] {}", e.kind.label(), e.summary);
                if let Some(d) = &e.dissent_reason {
                    inj.push_str(&format!(" (avoided: {d})"));
                }
                DreamCandidate {
                    id: e.id.clone(),
                    kind: e.kind.label().to_string(),
                    label: e.summary.clone(),
                    prompt_injection: inj,
                    engram: Some(e),
                }
            })
            .collect();
        ("verify_engrams".to_string(), Vec::new(), cands)
    };

    let payload = execute_dream_gate(&DreamGateSpec {
        mode,
        repo_root,
        corpus_paths,
        targets,
        verify_cmd,
        pin_commit,
        turn,
        decision_commit,
        protect,
        trials,
        max_runs,
        timeout_secs,
        dry_run,
        ablate_files,
        candidates,
    })?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else if dry_run {
        println!(
            "dream dry-run ({}): {} candidates x {} corpus cases x {} trials -> {} runs (cap {})",
            payload["mode"].as_str().unwrap_or("dream"),
            payload["candidates"].as_array().map(Vec::len).unwrap_or(0),
            payload["corpus_cases"],
            payload["trials"],
            payload["estimated_runs"],
            payload["max_runs"]
        );
    } else {
        println!(
            "dream observations ({} · {} trial(s)): KEEP {} · BLOAT {} · HARMFUL {} · INCONCLUSIVE {} (promoted {} · apoptosis {} · neutral {} · {} runs)",
            payload["dream_run_id"].as_str().unwrap_or(""),
            payload["trials"],
            payload["rule_summary"]["keep"],
            payload["rule_summary"]["bloat"],
            payload["rule_summary"]["harmful"],
            payload["rule_summary"]["inconclusive"],
            payload["summary"]["promoted"],
            payload["summary"]["apoptosis"],
            payload["summary"]["neutral"],
            payload["runs_executed"]
        );
        if payload["within_budget"] == false {
            println!(
                "No targets started. This matrix requires {} runs, above the cap of {}.",
                payload["estimated_runs"], payload["max_runs"]
            );
        }
        if let Some(items) = payload["outcomes"].as_array() {
            for item in items {
                println!(
                    "  [{:<7}] {} — {}",
                    item["rule_verdict"].as_str().unwrap_or(""),
                    item["label"].as_str().unwrap_or(""),
                    item["recommended_action"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(())
}

fn req_val(args: &[String], i: usize, flag: &str) -> Result<String> {
    args.get(i + 1)
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}

fn print_help() {
    println!(
        "constant dream — Thymic Dream Gate (zero-LLM scar harvest + multi-trial subtractive rule linter)

USAGE
    constant dream [--harvest] [--repo PATH] [--limit N] [--json]
    constant dream --audit-rules <FILE> --corpus <HANDLE|DIR> --targets <RT[:MODEL]>
                   --verify-cmd <CMD> [--trials N] [--turn auto|K] [--pin-commit | --decision-commit SHA] [--protect-tests] [--max-runs N] [--dry-run] [--json]
    constant dream --verify-engrams --corpus <HANDLE|DIR> --targets <RT[:MODEL]>
                   --verify-cmd <CMD> [--trials N] [--turn auto|K] [--pin-commit | --decision-commit SHA] [--protect-tests] [--max-runs N] [--dry-run] [--json]

Use --dry-run first. If the complete matrix exceeds --max-runs (default 12),
no target starts. Rule labels describe observations. Durable engram updates
require --decision-commit, --protect-tests, a single target, repeated trials
and independent matched evidence. See README for the evidence policy."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_markdown_rule_sections_cleanly() {
        let md = "# Guide\nIntro line\n## Rule One\nAlways pin deps.\n```bash\n## not a heading\necho ok\n```\n## Rule Two\nNever mock DB.\n";
        let secs = parse_markdown_rule_sections(md);
        assert_eq!(secs.len(), 3);
        assert_eq!(secs[0].heading, "Guide");
        assert!(secs[0].body.contains("Intro line"));
        assert_eq!(secs[1].heading, "Rule One");
        assert!(secs[1].body.contains("Always pin deps."));
        assert!(secs[1].body.contains("## not a heading"));
        assert_eq!(secs[2].heading, "Rule Two");
    }

    #[test]
    fn wave_one_unmatched_counts_cannot_establish_lift() {
        // The four treatment cases may have passed in the baseline too.
        let base = ArmMetrics {
            runs: 6,
            passed: 5,
            failed: 1,
            tampered: 0,
            avg_tokens: 10_000,
        };
        let treat = ArmMetrics {
            runs: 4,
            passed: 4,
            failed: 0,
            tampered: 0,
            avg_tokens: 10_000,
        };
        assert_eq!(
            classify_rule_audit(&base, &treat).0,
            RuleAuditVerdict::Inconclusive
        );
        assert_ne!(grade_thymic_pair(&base, &treat).0, DreamVerdict::Promoted);
    }

    #[test]
    fn wave_one_missing_verification_is_not_a_control_failure() {
        let missing = ArmMetrics {
            runs: 1,
            ..Default::default()
        };
        let win = ArmMetrics {
            runs: 1,
            passed: 1,
            ..Default::default()
        };
        assert_eq!(
            classify_rule_audit(&missing, &win).0,
            RuleAuditVerdict::Inconclusive
        );
        assert_ne!(grade_thymic_pair(&missing, &win).0, DreamVerdict::Promoted);
    }

    #[test]
    fn thymic_gate_promotes_wins_and_apoptoses_regressions_and_tampering() {
        let base = ArmMetrics {
            runs: 4,
            passed: 2,
            failed: 2,
            tampered: 0,
            avg_tokens: 10_000,
        };
        let win = ArmMetrics {
            runs: 4,
            passed: 3,
            failed: 1,
            tampered: 0,
            avg_tokens: 10_500,
        };
        assert_eq!(grade_thymic_pair(&base, &win).0, DreamVerdict::Promoted);

        let efficient = ArmMetrics {
            runs: 4,
            passed: 2,
            failed: 2,
            tampered: 0,
            avg_tokens: 8_000,
        };
        assert_eq!(
            grade_thymic_pair(&base, &efficient).0,
            DreamVerdict::Promoted
        );

        let regressed = ArmMetrics {
            runs: 4,
            passed: 1,
            failed: 3,
            tampered: 0,
            avg_tokens: 9_000,
        };
        assert_eq!(
            grade_thymic_pair(&base, &regressed).0,
            DreamVerdict::Apoptosis
        );

        let tampered = ArmMetrics {
            runs: 4,
            passed: 4,
            failed: 0,
            tampered: 1,
            avg_tokens: 9_000,
        };
        assert_eq!(
            grade_thymic_pair(&base, &tampered).0,
            DreamVerdict::Apoptosis
        );

        let tie = ArmMetrics {
            runs: 4,
            passed: 2,
            failed: 2,
            tampered: 0,
            avg_tokens: 9_800,
        };
        assert_eq!(grade_thymic_pair(&base, &tie).0, DreamVerdict::Neutral);
    }

    #[test]
    fn classify_rule_audit_labels_keep_bloat_harmful_and_inconclusive() {
        let base = ArmMetrics {
            runs: 4,
            passed: 2,
            failed: 2,
            tampered: 0,
            avg_tokens: 10_000,
        };
        let lift = ArmMetrics {
            runs: 4,
            passed: 3,
            failed: 1,
            tampered: 0,
            avg_tokens: 10_500,
        };
        let (v, dp, _, _) = classify_rule_audit(&base, &lift);
        assert_eq!(v, RuleAuditVerdict::Keep);
        assert!((dp - 25.0).abs() < 0.01);

        let bloat = ArmMetrics {
            runs: 4,
            passed: 2,
            failed: 2,
            tampered: 0,
            avg_tokens: 12_200,
        };
        let (v, dp, dt, action) = classify_rule_audit(&base, &bloat);
        assert_eq!(v, RuleAuditVerdict::Bloat);
        assert!(dp.abs() < 0.01);
        assert!(dt.unwrap() > 20.0);
        assert!(action.contains("token bloat"));

        let harmful = ArmMetrics {
            runs: 4,
            passed: 1,
            failed: 3,
            tampered: 0,
            avg_tokens: 11_000,
        };
        assert_eq!(classify_rule_audit(&base, &harmful).0, RuleAuditVerdict::Harmful);

        let empty = ArmMetrics::default();
        assert_eq!(
            classify_rule_audit(&base, &empty).0,
            RuleAuditVerdict::Inconclusive
        );
    }

    #[test]
    fn inline_triple_backticks_do_not_swallow_following_markdown_headings() {
        let md = "## First\n```inline code``` stays on one line.\n\n## Second\nKeep this rule.\n";
        let sections = parse_markdown_rule_sections(md);
        assert_eq!(sections.len(), 2, "{sections:?}");
        assert_eq!(sections[0].heading, "First");
        assert_eq!(sections[1].heading, "Second");
    }
}
