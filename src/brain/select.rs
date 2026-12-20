//! Phase 3 Milestone 2: Read-only shadow-mode conditional selection, scoped exception
//! handling, causal revision/withdrawal lifecycle, and privacy-safe shadow receipts
//! (`constant brain select --shadow`).
//!
//! Architectural principles:
//! 1. **Preserve meaning:** Conditions, exceptions, and instructions stay inseparable in
//!    one atomic unit (`ScopedRuleRecord` / `unit_sha256`). A rule is evaluated and
//!    rendered with its exceptions intact, or withheld entirely.
//! 2. **Prefer uncertainty over guessing:** Ambiguous task signals return `wait_for_signal`;
//!    unverified checkouts return `withheld_unverified_checkout`; partial local overlaps
//!    surface `uncertain_matches` instead of claiming `already_covered`.
//! 3. **Separate evidence from authority:** Historical conversation evidence (`EvidenceOnly`)
//!    establishes what was said, never what governs future behavior. Only `Accepted` rules
//!    can reach `eligible_shadow`, and tombstoned/purged evidence suppresses dependent rules.
//! 4. **Selective applicability & wall-clock-free causality:** Supersession (`replaces_revisions`),
//!    durable withdrawal (`RuleWithdrawal`), and concurrent revision forks never depend on
//!    wall-clock timestamps.
//! 5. **Shadow mode only:** Automatic application, hook injection, live migration, and hosted
//!    inference remain disabled. Default invocation is 100% read-only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::alembic::sha256;
use crate::brain::archive::{MAX_CONFIG_MEMBER_BYTES, read_regular_bounded_no_follow};
use crate::brain::bindings::{BindingsStore, RepoBinding, fingerprint_repo};
use crate::brain::pack::RuntimePaths;
use crate::brain::sync::{
    EquivalenceUncertainty, ParsedInstructionItem, ScopedRuleConflict, SyncRuntime,
    canonical_positive_scope, collect_runtime_authored_sources, contains_phrase_word_bounded,
    detect_runtime_version, detect_value_slot_conflict, evaluate_target_semantics,
    extract_inline_condition, extract_polarity_stem, parse_structured_instructions,
    strip_generated_and_quoted_delivery_authority, unresolved_scope_overlap,
};
use crate::brain::tombstone::TombstoneIndex;
use crate::brain::unpack::validate_binding_live;
use crate::brain::wiring::residual_secret_scan;

pub const BRAIN_RULESET_SCHEMA: &str = "constant-brain-rules/v1";
pub const BRAIN_SHADOW_SELECT_SCHEMA: &str = "constant-brain-shadow-select/v1";
pub const BRAIN_SHADOW_RECEIPT_SCHEMA: &str = "constant-brain-shadow-receipt/v1";
const DEFAULT_RULESET_REL: &str = "brain/rules.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAuthority {
    /// Explicitly accepted by the user to govern future behavior within its declared scope.
    Accepted,
    /// Observed in a conversation, search hit, or unaccepted assistant suggestion only.
    /// Establishes what was said; NEVER governs future behavior.
    EvidenceOnly,
    /// Candidate rule with incomplete scope or awaiting explicit user acceptance.
    PendingAcceptance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleLifecycleStatus {
    Active,
    Withdrawn,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleScope {
    Global,
    Project {
        repo_key: String,
        #[serde(default)]
        workspace_subdir: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCondition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Full Markdown heading hierarchy (e.g. `["## Billing", "### Invoices"]`) when derived from
    /// nested headings so `atomic_rendered_unit` and coverage checks preserve the exact hierarchy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heading_lines: Vec<String>,
    /// Relative file paths / directory prefixes / glob patterns where this rule applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_globs: Vec<String>,
    /// Alternative task/module terms confirming applicability (word-bounded, case-insensitive; OR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_terms: Vec<String>,
    /// Conjunctive task terms that MUST ALL appear in `--task` when non-empty
    /// (word-bounded, case-insensitive; AND). Missing any required term ALWAYS withholds, even if
    /// `path_globs` matches. When `task_terms` is empty, satisfying all `required_task_terms` is
    /// sufficient; when `task_terms` is non-empty, `path_globs` or `task_terms` must also match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_task_terms: Vec<String>,
    /// Broader topic terms that indicate relevance WITHOUT confirming the specific module
    /// or non-exception target — triggers `wait_for_signal` instead of guessing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_domain_terms: Vec<String>,
}

impl RuleCondition {
    pub fn has_applicability_predicate(&self) -> bool {
        !self.path_globs.is_empty()
            || !self.task_terms.is_empty()
            || !self.required_task_terms.is_empty()
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleException {
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_terms: Vec<String>,
    /// True when an exception was authored in free-form prose whose condition could not be
    /// cleanly isolated from its action — forces `wait_for_signal` instead of guessing it does not apply!
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_structured_predicate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidencePointer {
    pub volume_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_range: Option<(usize, usize)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaker_role: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFilePin {
    pub path: String,
    pub expected_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRuleRecord {
    pub rule_id: String,
    pub revision_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces_revisions: Vec<String>,
    pub authority: RuleAuthority,
    pub status: RuleLifecycleStatus,
    pub statement: String,
    pub scope: RuleScope,
    #[serde(default)]
    pub condition: RuleCondition,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<RuleException>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidencePointer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_pin: Option<SourceFilePin>,
    /// True when a foreign `source_pin` was stripped on portable export (or relayed before
    /// local resolution); local approval requires explicit `--rebind-pin` or `--clear-pin`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_local_rebind: bool,
    /// Informational timestamp only — NEVER used for causal ordering or conflict resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<String>,
}

impl ScopedRuleRecord {
    /// Render the instruction together with its condition heading(s) and ALL exceptions as one
    /// inseparable Markdown unit (preserving meaning atomically).
    pub fn atomic_rendered_unit(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        if !self.condition.heading_lines.is_empty() {
            for h in &self.condition.heading_lines {
                let trimmed = h.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_string());
                }
            }
        } else if let Some(ref lbl) = self.condition.label {
            let trimmed = lbl.trim();
            if !trimmed.is_empty() {
                if trimmed.starts_with('#') {
                    lines.push(trimmed.to_string());
                } else {
                    lines.push(format!("## {trimmed}"));
                }
            }
        }
        let stmt = self.statement.trim();
        if stmt.starts_with("- ") || stmt.starts_with("* ") {
            lines.push(stmt.to_string());
        } else {
            lines.push(format!("- {stmt}"));
        }
        for ex in &self.exceptions {
            let ex_lbl = ex.label.trim();
            if !ex_lbl.is_empty() {
                if ex_lbl.to_ascii_lowercase().starts_with("exception:") {
                    lines.push(format!("  - {ex_lbl}"));
                } else {
                    lines.push(format!("  - Exception: {ex_lbl}"));
                }
            }
        }
        lines.join("\n")
    }

    /// Deterministic SHA-256 digest of EVERY applicability condition, scope, and exception field
    /// (`scope`, `label`, `heading_lines`, `path_globs`, `task_terms`, `required_task_terms`,
    /// `ambiguous_domain_terms`, and `exceptions`).
    /// Invariant under unrelated file edits or unrelated prose changes.
    pub fn scope_digest(&self) -> String {
        let heading_lines_norm: Vec<String> = self
            .condition
            .heading_lines
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let mut cond_globs: Vec<String> = self
            .condition
            .path_globs
            .iter()
            .map(|g| normalize_rel_path(g))
            .collect();
        cond_globs.sort();
        let mut cond_terms: Vec<String> = self
            .condition
            .task_terms
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        cond_terms.sort();
        let mut req_terms: Vec<String> = self
            .condition
            .required_task_terms
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        req_terms.sort();
        let mut amb_terms: Vec<String> = self
            .condition
            .ambiguous_domain_terms
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        amb_terms.sort();
        let mut exc_norm: Vec<(String, Vec<String>, Vec<String>, bool)> = self
            .exceptions
            .iter()
            .map(|e| {
                let mut pg: Vec<String> =
                    e.path_globs.iter().map(|g| normalize_rel_path(g)).collect();
                pg.sort();
                let mut tt: Vec<String> = e
                    .task_terms
                    .iter()
                    .map(|t| t.trim().to_ascii_lowercase())
                    .collect();
                tt.sort();
                (
                    e.label.trim().to_ascii_lowercase(),
                    pg,
                    tt,
                    e.requires_structured_predicate,
                )
            })
            .collect();
        exc_norm.sort();
        let payload = serde_json::json!({
            "scope": &self.scope,
            "condition_label": self.condition.label.as_deref().map(|s| s.trim().to_ascii_lowercase()),
            "condition_heading_lines": heading_lines_norm,
            "condition_globs": cond_globs,
            "condition_terms": cond_terms,
            "condition_required_terms": req_terms,
            "condition_ambiguous_domain_terms": amb_terms,
            "exceptions": exc_norm,
        });
        sha256::hex_bytes(payload.to_string().as_bytes())
    }

    /// Deterministic SHA-256 digest of EVERY decision-affecting field of this rule revision
    /// (excluding purely informational wall-clock `recorded_at`).
    pub fn revision_digest(&self) -> String {
        let mut replaces_sorted = self.replaces_revisions.clone();
        replaces_sorted.sort();
        let payload = serde_json::json!({
            "rule_id": &self.rule_id,
            "revision_id": &self.revision_id,
            "replaces_revisions": replaces_sorted,
            "authority": &self.authority,
            "status": &self.status,
            "unit": self.atomic_rendered_unit(),
            "scope_digest": self.scope_digest(),
            "evidence": &self.evidence,
            "source_pin": &self.source_pin,
        });
        sha256::hex_bytes(payload.to_string().as_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleWithdrawal {
    pub withdrawal_id: String,
    pub rule_id: String,
    /// Specific revision IDs to withdraw, or empty to withdraw every revision of `rule_id`
    /// that does not causally supersede `withdrawal_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withdrawn_revisions: Vec<String>,
    pub authority: RuleAuthority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrainRulesetV1 {
    pub schema: String,
    #[serde(default)]
    pub rules: Vec<ScopedRuleRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withdrawals: Vec<RuleWithdrawal>,
    /// Quarantined revisions awaiting missing causal ancestry (persisted atomically inside the
    /// single canonical `rules.json` generation so metadata can never split-brain from rules).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined: Vec<crate::brain::rules::QuarantinedRuleEntry>,
    /// Optional expected companion archive/bundle pairing persisted atomically inside `rules.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pairing: Option<crate::brain::rules::ExpectedBundlePairing>,
}

impl Default for BrainRulesetV1 {
    fn default() -> Self {
        Self {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: Vec::new(),
            withdrawals: Vec::new(),
            quarantined: Vec::new(),
            expected_pairing: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionDisposition {
    /// Accepted, current, bound, condition-matched, non-exception, uncovered, non-conflicting.
    /// Shadow mode ONLY — never auto-applied or injected.
    EligibleShadow,
    /// Active native instructions for the target runtime already cover the full rule+exception unit.
    AlreadyCovered,
    /// An explicit exception matched the current task or target path -> stay silent.
    WithheldException,
    /// Insufficient or ambiguous module/task signal -> wait instead of guessing.
    WaitForSignal,
    /// Project identity or task/path condition does not match -> stay silent.
    WithheldScopeMismatch,
    /// Project checkout is unbound or failed live Git fingerprint re-validation -> stay silent.
    WithheldUnverifiedCheckout,
    /// Historical conversation / unaccepted suggestion (`EvidenceOnly`) -> no governing authority.
    WithheldUnacceptedEvidence,
    /// Incomplete scope or awaiting explicit user acceptance (`PendingAcceptance`) -> no authority.
    WithheldPendingAcceptance,
    /// Explicitly withdrawn -> remains withdrawn even if older archives reappear.
    WithheldWithdrawn,
    /// Explicitly replaced by a newer causal successor revision -> history only.
    WithheldSuperseded,
    /// Concurrent independent revisions forked the same `rule_id` -> both suspended (no wall-clock win).
    WithheldConcurrentRevisionConflict,
    /// Supporting Dry Master evidence is suppressed by `~/.constant/tombstones.jsonl`.
    WithheldEvidencePurged,
    /// Pinned native source file is missing or its SHA-256 drifted.
    WithheldSourceDrifted,
    /// Conflicts with local native guidance or another eligible candidate (polarity or mutually exclusive values).
    WithheldConflict,
    /// Rule delivery is suspended because an expected companion archive/bundle pairing is missing,
    /// stale, or mismatched.
    WithheldPairingSuspended,
}

impl SelectionDisposition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EligibleShadow => "eligible_shadow",
            Self::AlreadyCovered => "already_covered",
            Self::WithheldException => "withheld_exception",
            Self::WaitForSignal => "wait_for_signal",
            Self::WithheldScopeMismatch => "withheld_scope_mismatch",
            Self::WithheldUnverifiedCheckout => "withheld_unverified_checkout",
            Self::WithheldUnacceptedEvidence => "withheld_unaccepted_evidence",
            Self::WithheldPendingAcceptance => "withheld_pending_acceptance",
            Self::WithheldWithdrawn => "withheld_withdrawn",
            Self::WithheldSuperseded => "withheld_superseded",
            Self::WithheldConcurrentRevisionConflict => "withheld_concurrent_revision_conflict",
            Self::WithheldEvidencePurged => "withheld_evidence_purged",
            Self::WithheldSourceDrifted => "withheld_source_drifted",
            Self::WithheldConflict => "withheld_conflict",
            Self::WithheldPairingSuspended => "withheld_pairing_suspended",
        }
    }
}

/// Privacy-safe shadow receipt: contains ZERO raw prompts, ZERO raw filesystem paths,
/// and ZERO raw instruction prose. Separates delivery, context observation, and effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowReceipt {
    pub schema: String,
    pub rule_id_sha256: String,
    pub rule_revision_sha256: String,
    pub scope_digest: String,
    pub runtime: SyncRuntime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    pub event: String,
    pub disposition: SelectionDisposition,
    pub reason_code: String,
    pub delivery_mode: String,
    pub emitted_to_runtime: bool,
    pub observed_in_context: Option<bool>,
    pub applied_correctly: Option<bool>,
    pub candidate_bytes: usize,
    pub elapsed_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleSelectionDecision {
    pub rule_id: String,
    pub revision_id: String,
    pub authority: RuleAuthority,
    pub disposition: SelectionDisposition,
    pub reason_code: String,
    pub explanation: String,
    pub scope_digest: String,
    pub revision_digest: String,
    pub atomic_unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_exception: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrent_heads: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidencePointer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ScopedRuleConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertain_matches: Vec<EquivalenceUncertainty>,
    pub receipt: ShadowReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeShadowReport {
    pub runtime: SyncRuntime,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    pub eligible_count: usize,
    pub silent_or_withheld_count: usize,
    pub decisions: Vec<RuleSelectionDecision>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShadowSelectReport {
    pub schema: String,
    pub shadow_mode: bool,
    pub auto_apply_disabled: bool,
    pub hook_injection_disabled: bool,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_repo_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_workspace_subdir: Option<String>,
    pub rules_evaluated: usize,
    pub runtimes: Vec<RuntimeShadowReport>,
}

#[derive(Clone, Debug)]
pub struct ShadowSelectOptions {
    /// Path to a `constant-brain-rules/v1` JSON file (defaults to `~/.constant/brain/rules.json` if present).
    pub rules_file: Option<PathBuf>,
    /// Optional Markdown instruction file evaluated through the shared structure-preserving parser.
    pub source_md: Option<PathBuf>,
    /// Target runtimes to inspect native coverage/conflicts against (defaults to `[Claude]`).
    pub targets: Vec<SyncRuntime>,
    /// Candidate checkout directory (verified live against `BindingsStore` for project-scoped rules).
    pub cwd: Option<PathBuf>,
    /// Optional task/prompt description (evaluated locally in memory; NEVER stored in `ShadowReceipt`).
    pub task: Option<String>,
    /// Optional candidate relative file path(s) being modified or inspected.
    pub target_paths: Vec<String>,
    /// Include expanded `"why"` details in human output.
    pub why: bool,
}

impl Default for ShadowSelectOptions {
    fn default() -> Self {
        Self {
            rules_file: None,
            source_md: None,
            targets: vec![SyncRuntime::Claude],
            cwd: None,
            task: None,
            target_paths: Vec::new(),
            why: false,
        }
    }
}

/// Execute strictly read-only Milestone 2 shadow-mode selection across the requested runtimes.
/// Never creates `~/.constant`, never mutates runtime files, and never injects into hooks/context.
pub fn run_shadow_select(opts: &ShadowSelectOptions) -> Result<ShadowSelectReport> {
    let paths = RuntimePaths::discover()?;
    run_shadow_select_with_paths(&paths, opts)
}

pub(crate) fn run_shadow_select_with_paths(
    paths: &RuntimePaths,
    opts: &ShadowSelectOptions,
) -> Result<ShadowSelectReport> {
    let (report, _observed_pins) = run_shadow_select_with_pin_observations(paths, opts)?;
    Ok(report)
}

/// Read-only shadow selection returning both the `ShadowSelectReport` and the exact observed
/// file-state tags for every `source_pin` referenced by the evaluated ruleset (used by governed
/// delivery to guarantee zero-TOCTOU mutable-dependency verification before persisting `Claimed`).
pub(crate) fn run_shadow_select_with_pin_observations(
    paths: &RuntimePaths,
    opts: &ShadowSelectOptions,
) -> Result<(ShadowSelectReport, BTreeMap<PathBuf, String>)> {
    let bindings = BindingsStore::load_from(&paths.constant_home.join("bindings.json"))?;
    let tombstones = TombstoneIndex::load_from(&paths.constant_home.join("tombstones.jsonl"))?;

    let (mut ruleset, loaded_from_canonical) = load_ruleset(paths, opts)?;
    let canonical_rule_count = if loaded_from_canonical {
        ruleset.rules.len()
    } else {
        0
    };
    let pairing_suspension = if loaded_from_canonical {
        ruleset
            .expected_pairing
            .as_ref()
            .and_then(|p| p.suspension_reason())
            .or(crate::brain::rules::check_rules_delivery_suspension(
                &paths.constant_home,
            )?)
    } else {
        None
    };

    if let Some(ref md_path) = opts.source_md {
        let md_rules = load_rules_from_markdown(md_path)?;
        ruleset.rules.extend(md_rules);
    }

    let cwd_canon = match opts.cwd.as_deref() {
        Some(c) => {
            if !c.is_dir() {
                bail!(
                    "--cwd does not exist or is not a directory: {}",
                    c.display()
                );
            }
            Some(fs::canonicalize(c).unwrap_or_else(|_| c.to_path_buf()))
        }
        None => None,
    };

    // Live-verify checkout identity via `BindingsStore` (NEVER basename matching!).
    let verified_binding: Option<&RepoBinding> = cwd_canon
        .as_deref()
        .and_then(|cwd| resolve_verified_binding(paths, &bindings, cwd));

    let selected_targets: Vec<SyncRuntime> = if opts.targets.is_empty() {
        vec![SyncRuntime::Claude]
    } else {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for &rt in &opts.targets {
            if seen.insert(rt) {
                out.push(rt);
            }
        }
        out
    };

    // Precompute causal DAG lifecycle state ONCE (zero wall-clock comparisons!).
    let lifecycle = resolve_causal_lifecycle(&ruleset);

    let mut observed_pins: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut runtime_reports = Vec::with_capacity(selected_targets.len());
    for rt in selected_targets {
        let report = evaluate_shadow_for_runtime(
            rt,
            paths,
            &ruleset,
            &lifecycle,
            &tombstones,
            cwd_canon.as_deref(),
            verified_binding,
            opts.task.as_deref(),
            &opts.target_paths,
            pairing_suspension.as_deref(),
            canonical_rule_count,
            &mut observed_pins,
        )?;
        runtime_reports.push(report);
    }

    // Ensure every `source_pin` present in the loaded ruleset is tracked (even for rules whose
    // earlier gate short-circuited before pin verification).
    for rule in &ruleset.rules {
        if let Some(ref pin) = rule.source_pin {
            let p = PathBuf::from(&pin.path);
            observed_pins
                .entry(p.clone())
                .or_insert_with(|| observe_file_state_tag(&p));
        }
    }

    Ok((
        ShadowSelectReport {
            schema: BRAIN_SHADOW_SELECT_SCHEMA.to_string(),
            shadow_mode: true,
            auto_apply_disabled: true,
            hook_injection_disabled: true,
            read_only: true,
            verified_repo_key: verified_binding.map(|b| b.repo_key.clone()),
            verified_workspace_subdir: verified_binding.map(|b| b.workspace_subdir.clone()),
            rules_evaluated: ruleset.rules.len(),
            runtimes: runtime_reports,
        },
        observed_pins,
    ))
}

fn load_ruleset(
    paths: &RuntimePaths,
    opts: &ShadowSelectOptions,
) -> Result<(BrainRulesetV1, bool)> {
    let (path, from_canonical) = match opts.rules_file.as_deref() {
        Some(p) => (p.to_path_buf(), false),
        None => {
            let default_p = paths.constant_home.join(DEFAULT_RULESET_REL);
            if fs::symlink_metadata(&default_p).is_err() {
                return Ok((BrainRulesetV1::default(), true));
            }
            (default_p, true)
        }
    };

    let meta = fs::symlink_metadata(&path).with_context(|| {
        format!(
            "brain select rules file `{}` does not exist or cannot be stat'd",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing non-regular or symlinked brain select rules file {}",
            path.display()
        );
    }
    let raw = read_regular_bounded_no_follow(&path, MAX_CONFIG_MEMBER_BYTES)
        .with_context(|| format!("failed reading rules file {}", path.display()))?;
    if let Some(secret_kind) = residual_secret_scan(&raw) {
        bail!(
            "refusing brain select rules file {}: residual secret scanner flagged `{secret_kind}`",
            path.display()
        );
    }
    let ruleset: BrainRulesetV1 = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse rules file {}", path.display()))?;
    if ruleset.schema != BRAIN_RULESET_SCHEMA {
        bail!(
            "unsupported brain ruleset schema `{}` in {} (expected `{}`)",
            ruleset.schema,
            path.display(),
            BRAIN_RULESET_SCHEMA
        );
    }
    // Reject two different rule definitions claiming the exact same `(rule_id, revision_id)`!
    let mut seen_digests: BTreeMap<(&str, &str), String> = BTreeMap::new();
    for r in &ruleset.rules {
        let key = (r.rule_id.as_str(), r.revision_id.as_str());
        let dig = r.revision_digest();
        if let Some(prev) = seen_digests.get(&key) {
            if prev != &dig {
                bail!(
                    "ambiguous ruleset {}: duplicate `(rule_id, revision_id)` `{}@{}` with differing definitions",
                    path.display(),
                    r.rule_id,
                    r.revision_id
                );
            }
        } else {
            seen_digests.insert(key, dig);
        }
    }
    Ok((ruleset, from_canonical))
}

fn canonical_scope_key(raw: &str) -> String {
    let t = raw
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string();
    if t.len() >= 4
        && t.ends_with('s')
        && !t.ends_with("ss")
        && let Some(sing) = t.strip_suffix('s')
    {
        return sing.to_string();
    }
    t
}

fn push_term_with_singular(out: &mut Vec<String>, raw: &str) {
    let t = raw
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string();
    if t.is_empty() {
        return;
    }
    if !out.iter().any(|x| x == &t) {
        out.push(t.clone());
    }
    if t.len() >= 4
        && t.ends_with('s')
        && !t.ends_with("ss")
        && let Some(sing) = t.strip_suffix('s')
        && !out.iter().any(|x| x == sing)
    {
        out.push(sing.to_string());
    }
}

fn is_generic_subheading(h: &str) -> bool {
    matches!(
        h,
        "rules"
            | "instructions"
            | "guidelines"
            | "policy"
            | "policies"
            | "notes"
            | "conventions"
            | "defaults"
            | "general"
            | "current"
            | "active"
            | "active rules"
            | "current rules"
            | "current standards"
    )
}

fn strip_positive_condition_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    for p in [
        "only when ",
        "only if ",
        "only in ",
        "only for ",
        "only on ",
        "only during ",
        "only while ",
        "when ",
        "if ",
        "for ",
        "in ",
        "on ",
        "during ",
        "while ",
    ] {
        if let Some(rest) = s.strip_prefix(p) {
            s = rest.trim();
            break;
        }
    }
    // Strip a single leading gerund verb like `calculating invoices` / `editing migrations`.
    if let Some((first, rest)) = s.split_once(' ')
        && first.len() >= 5
        && first.ends_with("ing")
        && !rest.trim().is_empty()
    {
        return rest.trim();
    }
    s
}

fn strip_negative_exception_prefix(raw: &str) -> Option<&str> {
    let s = raw.trim();
    for p in [
        "except in ",
        "except for ",
        "except when ",
        "except ",
        "unless ",
        "outside of ",
        "outside ",
    ] {
        if let Some(rest) = s.strip_prefix(p) {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Extract narrow trailing `" for <target>"` or `" on <target>"` scope qualifiers inside a
/// Markdown rule (e.g. `Use half-even rounding for invoices.` -> `invoices`, with or without a
/// parent heading), without splitting value-setting verbs like `respond in JSON` or
/// `use tabs for indentation`.
fn extract_trailing_scope_qualifier(base_clause: &str) -> Option<String> {
    const NON_SCOPE_OBJECTS: &[&str] = &[
        "indentation",
        "formatting",
        "style",
        "output",
        "errors",
        "clarity",
        "safety",
        "consistency",
        "readability",
    ];
    for marker in [" for ", " on "] {
        if let Some(pos) = base_clause.rfind(marker) {
            let left = base_clause[..pos].trim();
            let right = base_clause[pos + marker.len()..]
                .trim()
                .trim_end_matches(['.', ';', '!'])
                .trim();
            let right_words = right.split_whitespace().count();
            if left.split_whitespace().count() >= 2
                && (1..=4).contains(&right_words)
                && !NON_SCOPE_OBJECTS.contains(&right)
            {
                return Some(right.to_string());
            }
        }
    }
    None
}

/// Parse an indented Markdown exception text (e.g. `"legacy exports."`,
/// `"legacy exports use half-up rounding."`, `"use plain text for CLI errors."`, or
/// `"for legacy exports, use half-up rounding."`) into a structured `RuleException` that keeps
/// the exception scope separate from its consequence/action.
/// When the exception is free-form prose whose condition cannot be deterministically isolated,
/// sets `requires_structured_predicate = true` so selection withholds (`wait_for_signal`) instead
/// of blindly assuming the exception does not apply!
fn build_markdown_exception(ex_label: String) -> RuleException {
    let norm = ex_label
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string();
    let mut terms: Vec<String> = Vec::new();

    // 1. Leading/trailing inline condition (`for legacy exports, use ...`, `... when exporting csv`).
    if let (Some(ic), _) = extract_inline_condition(&norm) {
        let cleaned = strip_positive_condition_prefix(&ic);
        if !cleaned.is_empty() && cleaned.split_whitespace().count() <= 4 {
            push_term_with_singular(&mut terms, cleaned);
        }
    }

    // 2. Trailing `" for <scope>"` or `" on <scope>"` (e.g. `use plain text for CLI errors`).
    if terms.is_empty()
        && let Some(trailing) = extract_trailing_scope_qualifier(&norm)
    {
        push_term_with_singular(&mut terms, &trailing);
    }

    // 3. Subject-before-action-verb split (e.g. `legacy exports use half-up rounding` -> `legacy exports`).
    const ACTION_VERBS: &[&str] = &[
        " use ",
        " uses ",
        " prefer ",
        " prefers ",
        " keep ",
        " keeps ",
        " emit ",
        " emits ",
        " output ",
        " outputs ",
        " format ",
        " formats ",
        " respond ",
        " responds ",
        " round ",
        " rounds ",
        " require ",
        " requires ",
        " allow ",
        " allows ",
        " skip ",
        " skips ",
        " must ",
        " should ",
        " may ",
        " do not ",
        " don't ",
        " never ",
    ];
    if terms.is_empty() {
        let mut earliest: Option<usize> = None;
        for v in ACTION_VERBS {
            if let Some(pos) = norm.find(v)
                && earliest.is_none_or(|e| pos < e)
            {
                earliest = Some(pos);
            }
        }
        if let Some(pos) = earliest {
            let subject = strip_positive_condition_prefix(norm[..pos].trim());
            let subj_words = subject.split_whitespace().count();
            if (1..=4).contains(&subj_words) {
                push_term_with_singular(&mut terms, subject);
            }
        }
    }

    // 4. Short standalone scope label with no action clause (e.g. `legacy exports`).
    if terms.is_empty() && (1..=4).contains(&norm.split_whitespace().count()) {
        push_term_with_singular(&mut terms, &norm);
    }

    let requires_structured_predicate = terms.is_empty();
    RuleException {
        label: ex_label,
        path_globs: Vec::new(),
        task_terms: terms,
        requires_structured_predicate,
    }
}

/// Convert an authored Markdown file into shadow-evaluable `ScopedRuleRecord`s using the exact
/// same Milestone 1+2 parser (preserving nested heading hierarchies, indented & inline exceptions,
/// same-line corrections, and omitting historical sections).
///
/// Crucially, when headings or inline conditions form a hierarchy (e.g. `## Billing` ->
/// `### Invoices` vs `### Legacy Exports`), ancestor headings (`billing`) populate ONLY
/// `ambiguous_domain_terms` while the most specific leaf condition (`invoices` / `legacy exports`)
/// populates `task_terms` — preventing a parent domain word from activating unrelated sibling rules!
fn load_rules_from_markdown(path: &Path) -> Result<Vec<ScopedRuleRecord>> {
    let meta = fs::symlink_metadata(path).with_context(|| {
        format!(
            "markdown rules source `{}` does not exist or cannot be stat'd",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing non-regular or symlinked markdown rules source {}",
            path.display()
        );
    }
    let raw = read_regular_bounded_no_follow(path, MAX_CONFIG_MEMBER_BYTES)?;
    let text = std::str::from_utf8(&raw).with_context(|| {
        format!(
            "markdown rules source {} is not valid UTF-8",
            path.display()
        )
    })?;
    let authored = strip_generated_and_quoted_delivery_authority(text)?;
    if let Some(secret_kind) = residual_secret_scan(authored.as_bytes()) {
        bail!(
            "refusing markdown rules source {}: residual secret scanner flagged `{secret_kind}`",
            path.display()
        );
    }
    let parsed = parse_structured_instructions(&authored, true);
    let file_tag = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rules.md");
    struct RawMdRule<'a> {
        idx: usize,
        item: &'a ParsedInstructionItem,
        heading_lines: Vec<String>,
        cond_label: Option<String>,
        exceptions: Vec<RuleException>,
        scope_chain: Vec<String>,
    }

    let mut raw_rules: Vec<RawMdRule<'_>> = Vec::with_capacity(parsed.active_items.len());
    // Track every distinct ancestor chain per canonical leaf across the document. When two or
    // more distinct ancestor chains share an identical leaf (e.g. `## Retail > ### Invoices` vs
    // `## Wholesale > ### Invoices`), parent specificity must be preserved by requiring the
    // distinguishing ancestor(s) and marking the shared leaf ambiguous until disambiguated.
    let mut ancestors_by_leaf: BTreeMap<String, BTreeSet<Vec<String>>> = BTreeMap::new();

    for (idx, item) in parsed.active_items.iter().enumerate() {
        if item.is_code_block {
            continue;
        }
        let heading_lines = item.heading_display.clone();
        let cond_label = if item.heading_display.is_empty() {
            None
        } else {
            Some(
                item.heading_display
                    .iter()
                    .map(|h| h.trim_start_matches('#').trim())
                    .collect::<Vec<_>>()
                    .join(" > "),
            )
        };

        let mut exceptions = Vec::new();
        for child_raw in item.raw_lines.iter().skip(1) {
            let ct = child_raw
                .trim()
                .trim_start_matches("- ")
                .trim_start_matches("* ")
                .trim();
            let lower = ct.to_ascii_lowercase();
            let ex_label = lower
                .strip_prefix("exception:")
                .or_else(|| lower.strip_prefix("except:"))
                .or_else(|| lower.strip_prefix("except "))
                .or_else(|| lower.strip_prefix("unless "))
                .map(|rest| {
                    let offset = ct.len() - rest.len();
                    ct[offset..].trim().to_string()
                })
                .unwrap_or_else(|| ct.to_string());
            if !ex_label.is_empty() {
                exceptions.push(build_markdown_exception(ex_label));
            }
        }

        // Build scope hierarchy: non-generic heading segments + any positive inline condition.
        // Negative inline clauses (`except ...` / `unless ...`) become structured `RuleException`s!
        let mut scope_chain: Vec<String> = item
            .heading_path
            .iter()
            .filter(|h| !h.is_empty() && !is_generic_subheading(h))
            .cloned()
            .collect();

        if let Some(ref ic) = item.inline_condition {
            if let Some(ex_clause) = strip_negative_exception_prefix(ic) {
                exceptions.push(build_markdown_exception(ex_clause.to_string()));
            } else {
                let clean = strip_positive_condition_prefix(ic).to_string();
                if !clean.is_empty() && !scope_chain.iter().any(|x| x == &clean) {
                    scope_chain.push(clean);
                }
            }
        }

        // Extract trailing `" for <target>"` or `" on <target>"` scope qualifiers whether or not
        // a parent heading is present (e.g. `- Use half-even rounding for invoices.` or
        // `## Billing\n- Use half-even rounding for invoices.`), so omitting a heading never
        // silently broadens a scoped directive into an unconditional global rule.
        if item
            .inline_condition
            .as_deref()
            .is_none_or(|ic| strip_negative_exception_prefix(ic).is_some())
            && let Some(trailing_scope) = extract_trailing_scope_qualifier(&item.base_clause_norm)
            && !scope_chain.iter().any(|x| x == &trailing_scope)
        {
            scope_chain.push(trailing_scope);
        }

        if let Some((leaf, ancestors)) = scope_chain.split_last() {
            let leaf_key = canonical_scope_key(leaf);
            let anc_keys: Vec<String> = ancestors.iter().map(|a| canonical_scope_key(a)).collect();
            ancestors_by_leaf
                .entry(leaf_key)
                .or_default()
                .insert(anc_keys);
        }

        raw_rules.push(RawMdRule {
            idx,
            item,
            heading_lines,
            cond_label,
            exceptions,
            scope_chain,
        });
    }

    let mut records = Vec::with_capacity(raw_rules.len());
    for raw_rule in raw_rules {
        let mut task_terms: Vec<String> = Vec::new();
        let mut required_task_terms: Vec<String> = Vec::new();
        let mut ambiguous_domain_terms: Vec<String> = Vec::new();
        if let Some((leaf, ancestors)) = raw_rule.scope_chain.split_last() {
            push_term_with_singular(&mut task_terms, leaf);
            for anc in ancestors {
                push_term_with_singular(&mut ambiguous_domain_terms, anc);
            }

            let leaf_key = canonical_scope_key(leaf);
            if let Some(all_anc_sets) = ancestors_by_leaf.get(&leaf_key)
                && all_anc_sets.len() > 1
            {
                let mut has_distinguishing = false;
                for anc in ancestors {
                    let anc_key = canonical_scope_key(anc);
                    let common_to_all = all_anc_sets.iter().all(|other| other.contains(&anc_key));
                    if !common_to_all {
                        let req = anc
                            .trim()
                            .to_ascii_lowercase()
                            .trim_end_matches(['.', ';', '!', ':'])
                            .trim()
                            .to_string();
                        if !req.is_empty() && !required_task_terms.iter().any(|x| x == &req) {
                            required_task_terms.push(req);
                            has_distinguishing = true;
                        }
                    }
                }
                if has_distinguishing {
                    // The shared leaf alone is ambiguous across sibling ancestor branches until a
                    // distinguishing ancestor is named in the task.
                    push_term_with_singular(&mut ambiguous_domain_terms, leaf);
                }
            }
        }

        let stmt = raw_rule
            .item
            .primary_raw_line()
            .trim_start_matches("- ")
            .trim_start_matches("* ")
            .trim()
            .to_string();
        let rev_id = format!(
            "md-{}-{}",
            raw_rule.idx + 1,
            &sha256::hex_bytes(raw_rule.item.full_canonical.as_bytes())[..12]
        );
        records.push(ScopedRuleRecord {
            rule_id: format!("md:{file_tag}:line-{}", raw_rule.item.line_number),
            revision_id: rev_id,
            replaces_revisions: Vec::new(),
            authority: RuleAuthority::Accepted,
            status: RuleLifecycleStatus::Active,
            statement: stmt,
            scope: RuleScope::Global,
            condition: RuleCondition {
                label: raw_rule.cond_label,
                heading_lines: raw_rule.heading_lines,
                path_globs: Vec::new(),
                task_terms,
                required_task_terms,
                ambiguous_domain_terms,
            },
            exceptions: raw_rule.exceptions,
            evidence: Vec::new(),
            source_pin: None,
            requires_local_rebind: false,
            recorded_at: None,
        });
    }
    Ok(records)
}

/// Find the nearest enclosing Git repository root for `cwd_canon` by checking for `.git`
/// (directory or worktree/submodule file) walking upward. Never crosses a `.git` boundary!
pub(crate) fn nearest_enclosing_git_root(cwd_canon: &Path) -> Option<PathBuf> {
    let mut cur = Some(cwd_canon);
    while let Some(dir) = cur {
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn resolve_verified_binding<'a>(
    paths: &RuntimePaths,
    bindings: &'a BindingsStore,
    cwd_canon: &Path,
) -> Option<&'a RepoBinding> {
    // Fence at the nearest Git repository boundary: an independent nested Git repo inside an
    // approved parent checkout MUST NEVER inherit its parent repo's binding or rules!
    let nearest_git = nearest_enclosing_git_root(cwd_canon);
    let live_git_fp = nearest_git
        .as_ref()
        .and_then(|_| fingerprint_repo(cwd_canon, &paths.home, &bindings.remote_aliases).ok());

    let mut best: Option<(usize, &'a RepoBinding)> = None;
    for binding in &bindings.bindings {
        let Ok(bound_canon) = fs::canonicalize(&binding.checkout) else {
            continue;
        };
        if !cwd_canon.starts_with(&bound_canon) {
            continue;
        }
        if let Some(ref git_root) = nearest_git {
            // The binding MUST be at or inside `git_root` (NEVER an ancestor outside `.git`),
            // AND the live repo identity computed at `cwd_canon` MUST match `binding.repo_key`!
            if !bound_canon.starts_with(git_root) {
                continue;
            }
            let key_matches = live_git_fp
                .as_ref()
                .is_some_and(|fp| fp.repo_key == binding.repo_key);
            if !key_matches {
                continue;
            }
        }
        if validate_binding_live(paths, bindings, binding) {
            let depth = bound_canon.components().count();
            if best.is_none_or(|(d, _)| depth > d) {
                best = Some((depth, binding));
            }
        }
    }
    best.map(|(_, b)| b)
}

#[derive(Default)]
pub(crate) struct CausalLifecycleIndex {
    /// `(rule_id, revision_id)` -> sorted list of `Accepted` successor revision IDs within the SAME `rule_id`.
    pub(crate) superseded_by: BTreeMap<(String, String), Vec<String>>,
    /// `(rule_id, revision_id)` -> explicit withdrawal reason when withdrawn within that `rule_id`.
    pub(crate) withdrawn_revisions: BTreeMap<(String, String), String>,
    /// `rule_id` -> sorted list of un-superseded active `Accepted` head revision IDs when > 1 (fork conflict!).
    pub(crate) concurrent_heads_by_rule: BTreeMap<String, Vec<String>>,
}

/// Resolve supersession, durable withdrawal, and concurrent divergent revisions strictly from
/// explicit causal parent links (`replaces_revisions`) scoped per `(rule_id, revision_id)` —
/// NEVER consulting wall-clock timestamps and NEVER leaking revision names across unrelated rules!
pub(crate) fn resolve_causal_lifecycle(ruleset: &BrainRulesetV1) -> CausalLifecycleIndex {
    let mut index = CausalLifecycleIndex::default();

    // Build causal parent map keyed strictly by `(rule_id, revision_id)`.
    let mut parents_by_key: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for r in &ruleset.rules {
        if r.authority != RuleAuthority::Accepted {
            continue;
        }
        let entry = parents_by_key
            .entry((r.rule_id.as_str(), r.revision_id.as_str()))
            .or_default();
        for p in &r.replaces_revisions {
            if !p.is_empty() && !entry.contains(&p.as_str()) {
                entry.push(p.as_str());
            }
        }
        for p in &r.replaces_revisions {
            if !p.is_empty() {
                let sup = index
                    .superseded_by
                    .entry((r.rule_id.clone(), p.clone()))
                    .or_default();
                if !sup.contains(&r.revision_id) {
                    sup.push(r.revision_id.clone());
                }
            }
        }
    }
    for v in index.superseded_by.values_mut() {
        v.sort();
    }

    let is_ancestor = |rule_id: &str, descendant_rev: &str, ancestor_id: &str| -> bool {
        let mut stack: Vec<&str> = vec![descendant_rev];
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(parents) = parents_by_key.get(&(rule_id, cur)) {
                for &p in parents {
                    if p == ancestor_id {
                        return true;
                    }
                    stack.push(p);
                }
            }
        }
        false
    };

    // Determine withdrawn revisions across BOTH `status == Withdrawn` records AND explicit
    // `RuleWithdrawal` entries (only `Accepted` withdrawals have authority, strictly per `rule_id`!).
    let accepted_withdrawn_records: Vec<&ScopedRuleRecord> = ruleset
        .rules
        .iter()
        .filter(|r| {
            r.authority == RuleAuthority::Accepted && r.status == RuleLifecycleStatus::Withdrawn
        })
        .collect();
    let accepted_withdrawals: Vec<&RuleWithdrawal> = ruleset
        .withdrawals
        .iter()
        .filter(|w| w.authority == RuleAuthority::Accepted)
        .collect();

    for r in &ruleset.rules {
        if r.authority != RuleAuthority::Accepted {
            continue;
        }
        let rev_key = (r.rule_id.clone(), r.revision_id.clone());
        if r.status == RuleLifecycleStatus::Withdrawn {
            index.withdrawn_revisions.insert(
                rev_key,
                format!(
                    "revision `{}@{}` is explicitly withdrawn",
                    r.rule_id, r.revision_id
                ),
            );
            continue;
        }
        // Check explicit `RuleWithdrawal` tombstones first (durable even when older archives arrive).
        for w in &accepted_withdrawals {
            if w.rule_id != r.rule_id {
                continue;
            }
            let targets_this = w.withdrawn_revisions.is_empty()
                || w.withdrawn_revisions
                    .iter()
                    .any(|rev| rev == &r.revision_id);
            if targets_this && !is_ancestor(&r.rule_id, &r.revision_id, &w.withdrawal_id) {
                let detail = w
                    .reason
                    .as_deref()
                    .map(|rsn| format!(" ({rsn})"))
                    .unwrap_or_default();
                index.withdrawn_revisions.insert(
                    rev_key.clone(),
                    format!(
                        "withdrawn by `{}` for rule `{}`{detail}",
                        w.withdrawal_id, w.rule_id
                    ),
                );
                break;
            }
        }
        if index.withdrawn_revisions.contains_key(&rev_key) {
            continue;
        }
        // Check `status == Withdrawn` records for the same `rule_id`.
        for wr in &accepted_withdrawn_records {
            if wr.rule_id != r.rule_id || wr.revision_id == r.revision_id {
                continue;
            }
            let targets_this = wr.replaces_revisions.is_empty()
                || wr
                    .replaces_revisions
                    .iter()
                    .any(|rev| rev == &r.revision_id)
                || is_ancestor(&r.rule_id, &wr.revision_id, &r.revision_id);
            if targets_this && !is_ancestor(&r.rule_id, &r.revision_id, &wr.revision_id) {
                index.withdrawn_revisions.insert(
                    rev_key.clone(),
                    format!(
                        "withdrawn by revision `{}` for rule `{}`",
                        wr.revision_id, wr.rule_id
                    ),
                );
                break;
            }
        }
    }

    // Detect concurrent divergent active heads per `rule_id`: if >= 2 distinct `Accepted`,
    // non-withdrawn, non-superseded revisions exist for the same `rule_id`, suspend BOTH!
    let mut active_heads: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in &ruleset.rules {
        if r.authority != RuleAuthority::Accepted || r.status != RuleLifecycleStatus::Active {
            continue;
        }
        let rev_key = (r.rule_id.clone(), r.revision_id.clone());
        if index.withdrawn_revisions.contains_key(&rev_key)
            || index.superseded_by.contains_key(&rev_key)
        {
            continue;
        }
        active_heads
            .entry(r.rule_id.clone())
            .or_default()
            .insert(r.revision_id.clone());
    }
    for (rule_id, heads) in active_heads {
        if heads.len() > 1 {
            index
                .concurrent_heads_by_rule
                .insert(rule_id, heads.into_iter().collect());
        }
    }

    index
}

fn is_evidence_purged(evidence: &[EvidencePointer], tombstones: &TombstoneIndex) -> bool {
    if evidence.is_empty() || tombstones.is_empty() {
        return false;
    }
    evidence.iter().any(|ev| {
        tombstones.is_volume_suppressed(
            Some(ev.volume_sha256.as_str()),
            None,
            ev.conversation_id.as_deref(),
            ev.handle.as_deref(),
        )
    })
}

/// Strictly non-following bounded state tag for a file dependency (`missing`, `symlink`,
/// `non_regular`, `stat_err:<kind>`, `read_err`, or `regular:<len>:<sha256>`).
pub(crate) fn observe_file_state_tag(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing".to_string(),
        Err(e) => format!("stat_err:{:?}", e.kind()),
        Ok(meta) if meta.file_type().is_symlink() => "symlink".to_string(),
        Ok(meta) if !meta.is_file() => "non_regular".to_string(),
        Ok(_) => match read_regular_bounded_no_follow(path, MAX_CONFIG_MEMBER_BYTES) {
            Ok(raw) => format!("regular:{}:{}", raw.len(), sha256::hex_bytes(&raw)),
            Err(_) => "read_err".to_string(),
        },
    }
}

fn verify_source_pin_observed(
    pin: &SourceFilePin,
    observed_pins: &mut BTreeMap<PathBuf, String>,
) -> bool {
    let p = PathBuf::from(&pin.path);
    let tag = observe_file_state_tag(&p);
    let matches = tag
        .strip_prefix("regular:")
        .and_then(|rest| rest.rsplit_once(':'))
        .is_some_and(|(_, live_sha)| live_sha.eq_ignore_ascii_case(&pin.expected_sha256));
    match observed_pins.get_mut(&p) {
        Some(prev) if *prev != tag => {
            *prev = "changed_during_eval".to_string();
        }
        Some(_) => {}
        None => {
            observed_pins.insert(p, tag);
        }
    }
    matches
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    replaced
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_ascii_lowercase()
}

/// Deterministic wildcard matcher supporting `*` (single segment) and `**` (any segments)
/// plus trailing `/` directory prefixes.
fn path_matches_pattern(path_raw: &str, pattern_raw: &str) -> bool {
    let path = normalize_rel_path(path_raw);
    let pat = normalize_rel_path(pattern_raw);
    if path.is_empty() || pat.is_empty() {
        return false;
    }
    if let Some(dir_prefix) = pat.strip_suffix('/') {
        return path == dir_prefix
            || path.starts_with(&format!("{dir_prefix}/"))
            || path.contains(&format!("/{dir_prefix}/"));
    }
    if !pat.contains('*') {
        return path == pat
            || path.ends_with(&format!("/{pat}"))
            || path.starts_with(&format!("{pat}/"));
    }
    glob_match(&pat, &path)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (m, n) = (p.len(), t.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        let is_double_star =
            p[i - 1] == '*' && ((i >= 2 && p[i - 2] == '*') || (i < m && p[i] == '*'));
        for j in 1..=n {
            if p[i - 1] == '*' {
                let match_char = is_double_star || t[j - 1] != '/';
                dp[i][j] = dp[i - 1][j] || (match_char && dp[i][j - 1]);
            } else if p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[m][n]
}

fn match_paths_or_task(
    path_globs: &[String],
    task_terms: &[String],
    target_paths: &[String],
    task_lower: Option<&str>,
) -> bool {
    for tp in target_paths {
        if path_globs.iter().any(|g| path_matches_pattern(tp, g)) {
            return true;
        }
    }
    if let Some(task) = task_lower {
        for term in task_terms {
            let t = term.trim().to_ascii_lowercase();
            if !t.is_empty() && contains_phrase_word_bounded(task, &t) {
                return true;
            }
        }
    }
    false
}

fn match_condition_predicate(
    cond: &RuleCondition,
    target_paths: &[String],
    task_lower: Option<&str>,
) -> bool {
    // Strict contract: whenever `required_task_terms` is non-empty, ALL of them MUST appear in
    // `task_lower` (word-bounded, case-insensitive). A matching `path_glob` NEVER bypasses
    // missing mandatory task terms.
    if !cond.required_task_terms.is_empty() {
        let Some(task) = task_lower else {
            return false;
        };
        let all_req = cond.required_task_terms.iter().all(|term| {
            let t = term.trim().to_ascii_lowercase();
            !t.is_empty() && contains_phrase_word_bounded(task, &t)
        });
        if !all_req {
            return false;
        }
        if cond.task_terms.is_empty() {
            return true;
        }
    }
    match_paths_or_task(&cond.path_globs, &cond.task_terms, target_paths, task_lower)
}
fn match_exception<'a>(
    exceptions: &'a [RuleException],
    target_paths: &[String],
    task_lower: Option<&str>,
) -> Option<&'a RuleException> {
    exceptions.iter().find(|ex| {
        if match_paths_or_task(&ex.path_globs, &ex.task_terms, target_paths, task_lower) {
            return true;
        }
        // Fallback: if an exception has no explicit terms/globs, match its normalized label directly.
        if ex.path_globs.is_empty()
            && ex.task_terms.is_empty()
            && let Some(task) = task_lower
        {
            let lbl = ex.label.trim().to_ascii_lowercase();
            if !lbl.is_empty() && contains_phrase_word_bounded(task, &lbl) {
                return true;
            }
        }
        false
    })
}

fn check_native_coverage_and_conflicts(
    rule: &ScopedRuleRecord,
    native_sources: &[(String, String, bool)],
) -> (bool, Vec<ScopedRuleConflict>, Vec<EquivalenceUncertainty>) {
    let unit_md = rule.atomic_rendered_unit();
    let parsed_unit = parse_structured_instructions(&unit_md, false);
    if parsed_unit.active_items.is_empty() {
        return (false, Vec::new(), Vec::new());
    }

    // For project-scoped rules, BOTH project and global native sources count as active coverage
    // for this project; for global rules, ONLY global native sources can establish global coverage.
    let coverage_sources: Vec<(String, String, bool)> = match rule.scope {
        RuleScope::Global => native_sources.to_vec(),
        RuleScope::Project { .. } => native_sources
            .iter()
            .map(|(lbl, txt, _)| (lbl.clone(), txt.clone(), true))
            .collect(),
    };
    let sem = evaluate_target_semantics(&parsed_unit.active_items, &coverage_sources);
    (sem.all_covered, sem.conflicts, sem.uncertain_matches)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_shadow_for_runtime(
    rt: SyncRuntime,
    paths: &RuntimePaths,
    ruleset: &BrainRulesetV1,
    lifecycle: &CausalLifecycleIndex,
    tombstones: &TombstoneIndex,
    cwd_canon: Option<&Path>,
    verified_binding: Option<&RepoBinding>,
    task: Option<&str>,
    target_paths: &[String],
    pairing_suspension: Option<&str>,
    canonical_rule_count: usize,
    observed_pins: &mut BTreeMap<PathBuf, String>,
) -> Result<RuntimeShadowReport> {
    let detected_version = detect_runtime_version(rt);
    let native_sources = collect_runtime_authored_sources(rt, paths, cwd_canon)?;
    let task_lower = task
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut decisions: Vec<RuleSelectionDecision> = Vec::with_capacity(ruleset.rules.len());
    // Keep parsed atomic item per decision index for Step 8 cross-candidate conflict checking.
    let mut eligible_parsed_items: Vec<(usize, ParsedInstructionItem)> = Vec::new();
    // Track which parent domain terms (`ambiguous_domain_terms`) had at least one positively
    // matched sibling rule so non-matching siblings under the same parent heading disambiguate
    // cleanly to `withheld_scope_mismatch` rather than `wait_for_signal`.
    let mut disambiguated_parent_domains: BTreeSet<String> = BTreeSet::new();
    let mut ambiguous_wait_indices: Vec<(usize, Vec<String>)> = Vec::new();

    for (rule_idx, rule) in ruleset.rules.iter().enumerate() {
        let t0 = Instant::now();
        let rev_key = (rule.rule_id.clone(), rule.revision_id.clone());
        let scope_digest = rule.scope_digest();
        let revision_digest = rule.revision_digest();
        let raw_atomic_unit = rule.atomic_rendered_unit();
        // Parse through the shared structure-preserving parser so same-line past-to-present
        // transitions preserve ONLY the active replacement and pure historical statements
        // never leak through as `EligibleShadow`.
        let parsed_unit_doc = parse_structured_instructions(&raw_atomic_unit, false);
        let atomic_unit = if !parsed_unit_doc.projected_lines.is_empty() {
            parsed_unit_doc.projected_lines.join("\n")
        } else {
            raw_atomic_unit.clone()
        };
        let candidate_bytes = atomic_unit.len();

        let mut matched_exception: Option<String> = None;
        let mut superseded_by: Vec<String> = Vec::new();
        let mut concurrent_heads: Vec<String> = Vec::new();
        let mut conflicts: Vec<ScopedRuleConflict> = Vec::new();
        let mut uncertain_matches: Vec<EquivalenceUncertainty> = Vec::new();

        // 8-step deterministic silence-first decision cascade:
        let (disposition, reason_code, explanation) = if rule_idx < canonical_rule_count
            && let Some(why) = pairing_suspension
        {
            (
                SelectionDisposition::WithheldPairingSuspended,
                "expected_bundle_pairing_suspended",
                format!(
                    "Rule delivery suspended until expected companion bundle pairing is verified: {why}"
                ),
            )
        } else if rule.authority == RuleAuthority::EvidenceOnly {
            (
                SelectionDisposition::WithheldUnacceptedEvidence,
                "unaccepted_evidence",
                "Historical conversation evidence only (`evidence_only`); never accepted to govern future behavior."
                    .to_string(),
            )
        } else if rule.authority == RuleAuthority::PendingAcceptance {
            (
                SelectionDisposition::WithheldPendingAcceptance,
                "pending_acceptance",
                "Candidate rule has incomplete scope or awaits explicit user acceptance; withheld."
                    .to_string(),
            )
        } else if is_evidence_purged(&rule.evidence, tombstones) {
            (
                SelectionDisposition::WithheldEvidencePurged,
                "evidence_purged",
                "Supporting Dry Master evidence is suppressed by a purge tombstone; rule withheld."
                    .to_string(),
            )
        } else if let Some(ref pin) = rule.source_pin
            && !verify_source_pin_observed(pin, observed_pins)
        {
            (
                SelectionDisposition::WithheldSourceDrifted,
                "source_drifted_or_missing",
                format!(
                    "Pinned authoritative source `{}` is missing or its SHA-256 drifted from expected digest.",
                    pin.path
                ),
            )
        } else if let Some(why) = lifecycle.withdrawn_revisions.get(&rev_key) {
            (
                SelectionDisposition::WithheldWithdrawn,
                "withdrawn",
                format!("Withheld: {why}. Older archives cannot revive a withdrawn rule."),
            )
        } else if let Some(succs) = lifecycle.superseded_by.get(&rev_key) {
            superseded_by = succs.clone();
            (
                SelectionDisposition::WithheldSuperseded,
                "superseded",
                format!(
                    "Superseded by newer causal revision(s) [{}]; retained as history only.",
                    succs.join(", ")
                ),
            )
        } else if let Some(heads) = lifecycle.concurrent_heads_by_rule.get(&rule.rule_id) {
            concurrent_heads = heads.clone();
            (
                SelectionDisposition::WithheldConcurrentRevisionConflict,
                "concurrent_revision_conflict",
                format!(
                    "Suspended: concurrent independent revisions [{}] exist for `{}`; refusing wall-clock tiebreak.",
                    heads.join(", "),
                    rule.rule_id
                ),
            )
        } else if parsed_unit_doc.active_items.is_empty() {
            (
                SelectionDisposition::WithheldSuperseded,
                "historical_only_statement",
                "Statement contains only historical/obsolete text and no active directive; withheld."
                    .to_string(),
            )
        } else {
            // Step 4: Project identity / live verified binding check.
            let scope_gate = match &rule.scope {
                RuleScope::Global => None,
                RuleScope::Project {
                    repo_key,
                    workspace_subdir,
                } => {
                    if cwd_canon.is_none() {
                        Some((
                            SelectionDisposition::WaitForSignal,
                            "missing_checkout_signal",
                            "Project-scoped rule requires a verified checkout (`--cwd`); waiting for project context."
                                .to_string(),
                        ))
                    } else if let Some(binding) = verified_binding {
                        let subdir_matches = if workspace_subdir.is_empty()
                            || binding.workspace_subdir == *workspace_subdir
                        {
                            true
                        } else if let (Some(cwd_c), Ok(bound_c)) =
                            (cwd_canon, fs::canonicalize(&binding.checkout))
                            && let Ok(rel) = cwd_c.strip_prefix(&bound_c)
                        {
                            let rel_str = normalize_rel_path(&rel.to_string_lossy());
                            let req_str = normalize_rel_path(workspace_subdir);
                            rel_str == req_str || rel_str.starts_with(&format!("{req_str}/"))
                        } else {
                            false
                        };
                        if binding.repo_key != *repo_key {
                            Some((
                                SelectionDisposition::WithheldScopeMismatch,
                                "project_mismatch",
                                "Active verified checkout belongs to a different repository; withholding cross-project disclosure."
                                    .to_string(),
                            ))
                        } else if !subdir_matches {
                            Some((
                                SelectionDisposition::WithheldScopeMismatch,
                                "workspace_subdir_mismatch",
                                format!(
                                    "Active checkout subdirectory does not match required workspace_subdir `{workspace_subdir}`."
                                ),
                            ))
                        } else {
                            None
                        }
                    } else {
                        Some((
                            SelectionDisposition::WithheldUnverifiedCheckout,
                            "unverified_checkout",
                            "Current directory is not an approved, live-validated repository binding; withholding project rule."
                                .to_string(),
                        ))
                    }
                }
            };

            if let Some(res) = scope_gate {
                res
            } else if let Some(ex) =
                match_exception(&rule.exceptions, target_paths, task_lower.as_deref())
            {
                // Step 5: Exception gate ALWAYS runs before positive applicability!
                matched_exception = Some(ex.label.clone());
                (
                    SelectionDisposition::WithheldException,
                    "exception_matched",
                    format!(
                        "Explicit exception `{}` matched the current task or target path; withholding governing rule.",
                        ex.label
                    ),
                )
            } else if let Some(unparsed_ex) = rule
                .exceptions
                .iter()
                .find(|ex| ex.requires_structured_predicate)
            {
                // Never guess that an unparsed free-form prose exception does not apply!
                matched_exception = Some(unparsed_ex.label.clone());
                (
                    SelectionDisposition::WaitForSignal,
                    "unparsed_exception_predicate",
                    format!(
                        "Rule declares prose exception `{}` whose applicability cannot be verified deterministically; withholding until structured predicates are supplied.",
                        unparsed_ex.label
                    ),
                )
            } else {
                // Step 6: Task/path applicability & ambiguity gate (prefer uncertainty over guessing!).
                let cond_gate = if rule.condition.has_applicability_predicate() {
                    let has_signal = task_lower.is_some() || !target_paths.is_empty();
                    if !has_signal {
                        Some((
                            SelectionDisposition::WaitForSignal,
                            "awaiting_task_or_path_signal",
                            "Conditioned rule awaits task or target path signal before selection."
                                .to_string(),
                        ))
                    } else if match_condition_predicate(
                        &rule.condition,
                        target_paths,
                        task_lower.as_deref(),
                    ) {
                        for dt in &rule.condition.ambiguous_domain_terms {
                            let d = dt.trim().to_ascii_lowercase();
                            if !d.is_empty() {
                                disambiguated_parent_domains.insert(d);
                            }
                        }
                        None
                    } else {
                        let matched_domains: Vec<String> = task_lower
                            .as_deref()
                            .map(|t| {
                                rule.condition
                                    .ambiguous_domain_terms
                                    .iter()
                                    .map(|dt| dt.trim().to_ascii_lowercase())
                                    .filter(|d| !d.is_empty() && contains_phrase_word_bounded(t, d))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !matched_domains.is_empty() {
                            ambiguous_wait_indices.push((decisions.len(), matched_domains));
                            Some((
                                SelectionDisposition::WaitForSignal,
                                "ambiguous_target_module",
                                "Task mentions this rule's broader domain without confirming the specific target module or non-exception path; waiting for a specific file or task signal."
                                    .to_string(),
                            ))
                        } else {
                            Some((
                                SelectionDisposition::WithheldScopeMismatch,
                                "condition_not_matched",
                                "Task and target paths do not match this rule's applicability condition; staying silent."
                                    .to_string(),
                            ))
                        }
                    }
                } else {
                    None
                };

                if let Some(res) = cond_gate {
                    res
                } else {
                    // Step 7: Native target instruction coverage & conflict check.
                    let (covered, local_conflicts, local_uncertain) =
                        check_native_coverage_and_conflicts(rule, &native_sources);
                    uncertain_matches = local_uncertain;
                    if !local_conflicts.is_empty() {
                        conflicts = local_conflicts;
                        (
                            SelectionDisposition::WithheldConflict,
                            "local_native_conflict",
                            format!(
                                "Withheld: conflicts with {} existing local native instruction(s) in {}.",
                                conflicts.len(),
                                rt.display_name()
                            ),
                        )
                    } else if covered {
                        let parsed = parse_structured_instructions(&atomic_unit, false);
                        if let Some(first_item) = parsed.active_items.into_iter().next() {
                            eligible_parsed_items.push((decisions.len(), first_item));
                        }
                        (
                            SelectionDisposition::AlreadyCovered,
                            "already_covered",
                            format!(
                                "Existing active native instructions in {} already cover this full rule and its exceptions; adding nothing.",
                                rt.display_name()
                            ),
                        )
                    } else {
                        let parsed = parse_structured_instructions(&atomic_unit, false);
                        if let Some(first_item) = parsed.active_items.into_iter().next() {
                            eligible_parsed_items.push((decisions.len(), first_item));
                        }
                        (
                            SelectionDisposition::EligibleShadow,
                            "eligible_shadow",
                            "Accepted, current, scope-verified, non-exception, uncovered rule eligible in shadow mode (auto-apply disabled; not emitted)."
                                .to_string(),
                        )
                    }
                }
            }
        };

        let elapsed_us = t0.elapsed().as_micros() as u64;
        let receipt = ShadowReceipt {
            schema: BRAIN_SHADOW_RECEIPT_SCHEMA.to_string(),
            rule_id_sha256: sha256::hex_bytes(rule.rule_id.as_bytes()),
            rule_revision_sha256: revision_digest.clone(),
            scope_digest: scope_digest.clone(),
            runtime: rt,
            detected_version: detected_version.clone(),
            event: "shadow_select".to_string(),
            disposition,
            reason_code: reason_code.to_string(),
            delivery_mode: "shadow_only".to_string(),
            emitted_to_runtime: false,
            observed_in_context: None,
            applied_correctly: None,
            candidate_bytes,
            elapsed_us,
        };

        decisions.push(RuleSelectionDecision {
            rule_id: rule.rule_id.clone(),
            revision_id: rule.revision_id.clone(),
            authority: rule.authority,
            disposition,
            reason_code: reason_code.to_string(),
            explanation,
            scope_digest,
            revision_digest,
            atomic_unit,
            matched_exception,
            superseded_by,
            concurrent_heads,
            evidence: rule.evidence.clone(),
            conflicts,
            uncertain_matches,
            receipt,
        });
    }

    // Sibling sub-scope disambiguation: when a sibling rule sharing the same broader parent
    // domain (e.g. `## Billing` -> `### Invoices`) positively matched its specific leaf condition,
    // non-matching siblings (`### Legacy Exports`) are `withheld_scope_mismatch` (related domain,
    // non-applicable sub-scope) rather than `wait_for_signal`.
    for (idx, matched_domains) in ambiguous_wait_indices {
        if !matched_domains.is_empty()
            && matched_domains
                .iter()
                .all(|d| disambiguated_parent_domains.contains(d))
        {
            let dec = &mut decisions[idx];
            if dec.disposition == SelectionDisposition::WaitForSignal {
                dec.disposition = SelectionDisposition::WithheldScopeMismatch;
                dec.reason_code = "sibling_subscope_selected".to_string();
                dec.explanation = "Task matched a different sibling sub-scope under the same parent domain; withholding non-applicable sibling rule.".to_string();
                dec.receipt.disposition = SelectionDisposition::WithheldScopeMismatch;
                dec.receipt.reason_code = "sibling_subscope_selected".to_string();
            }
        }
    }

    // Step 8: Cross-candidate conflict check across surviving `EligibleShadow` AND `AlreadyCovered`
    // rules using the shared pure `unresolved_scope_overlap` predicate (exact, global, ancestor
    // containment like `Billing -> Billing/Invoices`, and shared-leaf containment like
    // `Invoices -> Retail/Invoices`, unless explicitly disambiguated by an exception).
    let mut conflicted_indices: BTreeMap<usize, (bool, Vec<ScopedRuleConflict>)> = BTreeMap::new();
    for (i, (idx_a, item_a)) in eligible_parsed_items.iter().enumerate() {
        let a_canon = canonical_positive_scope(item_a);
        let a_pol = extract_polarity_stem(&item_a.base_clause_norm);
        for (idx_b, item_b) in &eligible_parsed_items[i + 1..] {
            if !unresolved_scope_overlap(item_a, item_b) {
                continue;
            }
            let b_canon = canonical_positive_scope(item_b);
            let is_overlapping_distinct_scope = a_canon != b_canon;
            let conflict_reason = if let (Some((ap, a_stem)), Some((bp, b_stem))) = (
                a_pol.as_ref(),
                extract_polarity_stem(&item_b.base_clause_norm).as_ref(),
            ) && ap != bp
                && a_stem == b_stem
            {
                if is_overlapping_distinct_scope {
                    Some(
                        "opposing polarity between competing candidates in overlapping scopes"
                            .to_string(),
                    )
                } else {
                    Some("opposing polarity between competing shadow candidates".to_string())
                }
            } else {
                detect_value_slot_conflict(
                    item_a.primary_raw_line(),
                    &item_a.base_clause_norm,
                    item_b.primary_raw_line(),
                    &item_b.base_clause_norm,
                )
                .map(|r| {
                    if is_overlapping_distinct_scope {
                        format!("{r} across overlapping scopes")
                    } else {
                        r
                    }
                })
            };

            if let Some(reason) = conflict_reason {
                let id_a = format!(
                    "{}@{}",
                    decisions[*idx_a].rule_id, decisions[*idx_a].revision_id
                );
                let id_b = format!(
                    "{}@{}",
                    decisions[*idx_b].rule_id, decisions[*idx_b].revision_id
                );
                let entry_a = conflicted_indices.entry(*idx_a).or_default();
                entry_a.0 |= is_overlapping_distinct_scope;
                entry_a.1.push(ScopedRuleConflict {
                    proposed_line: item_a.primary_raw_line().to_string(),
                    proposed_scope: item_a.display_scope(),
                    local_line: item_b.primary_raw_line().to_string(),
                    local_scope: item_b.display_scope(),
                    local_source: id_b,
                    reason: Some(reason.clone()),
                });
                let entry_b = conflicted_indices.entry(*idx_b).or_default();
                entry_b.0 |= is_overlapping_distinct_scope;
                entry_b.1.push(ScopedRuleConflict {
                    proposed_line: item_b.primary_raw_line().to_string(),
                    proposed_scope: item_b.display_scope(),
                    local_line: item_a.primary_raw_line().to_string(),
                    local_scope: item_a.display_scope(),
                    local_source: id_a,
                    reason: Some(reason),
                });
            }
        }
    }

    for (idx, (has_overlap, mut c_list)) in conflicted_indices {
        let dec = &mut decisions[idx];
        let code = if has_overlap {
            "overlapping_scope_conflict"
        } else {
            "candidate_value_or_polarity_conflict"
        };
        dec.disposition = SelectionDisposition::WithheldConflict;
        dec.reason_code = code.to_string();
        dec.explanation = if has_overlap {
            format!(
                "Withheld: conflicts with {} other active candidate rule(s) in overlapping scopes without explicit precedence or exception; emitting neither.",
                c_list.len()
            )
        } else {
            format!(
                "Withheld: conflicts with {} other active candidate rule(s) in matching scope; emitting neither.",
                c_list.len()
            )
        };
        dec.conflicts.append(&mut c_list);
        dec.receipt.disposition = SelectionDisposition::WithheldConflict;
        dec.receipt.reason_code = code.to_string();
    }

    let eligible_count = decisions
        .iter()
        .filter(|d| d.disposition == SelectionDisposition::EligibleShadow)
        .count();
    let silent_or_withheld_count = decisions.len() - eligible_count;

    Ok(RuntimeShadowReport {
        runtime: rt,
        display_name: rt.display_name().to_string(),
        detected_version,
        eligible_count,
        silent_or_withheld_count,
        decisions,
    })
}

/// Render a human-readable shadow-mode selection report and optional `"why"` view.
pub fn render_human(report: &ShadowSelectReport, show_why: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Constant Brain Select (shadow mode · read-only · auto-apply disabled) · rules={}\n",
        report.rules_evaluated
    ));
    if let Some(ref rk) = report.verified_repo_key {
        let sub = report
            .verified_workspace_subdir
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!(" (subdir: {s})"))
            .unwrap_or_default();
        out.push_str(&format!("  verified checkout: {rk}{sub}\n"));
    } else {
        out.push_str("  verified checkout: none\n");
    }
    out.push('\n');

    for rt in &report.runtimes {
        let ver = rt
            .detected_version
            .as_deref()
            .unwrap_or("binary not on PATH");
        out.push_str(&format!(
            "  {} ({ver}) — {} eligible (shadow only), {} silent/withheld\n",
            rt.display_name, rt.eligible_count, rt.silent_or_withheld_count
        ));
        for d in &rt.decisions {
            out.push_str(&format!(
                "    [{}] {}@{} — {}\n",
                d.disposition.as_str(),
                d.rule_id,
                d.revision_id,
                d.explanation
            ));
            if show_why {
                out.push_str(&format!(
                    "      authority:    {:?}\n      scope_digest: {}\n      unit:\n",
                    d.authority,
                    &d.scope_digest[..16]
                ));
                for line in d.atomic_unit.lines() {
                    out.push_str(&format!("        {line}\n"));
                }
                if let Some(ref ex) = d.matched_exception {
                    out.push_str(&format!("      exception:    {ex}\n"));
                }
                if !d.evidence.is_empty() {
                    out.push_str(&format!(
                        "      evidence:     {} Dry Master pointer(s)\n",
                        d.evidence.len()
                    ));
                }
                for c in &d.conflicts {
                    let why = c.reason.as_deref().unwrap_or("conflict");
                    out.push_str(&format!(
                        "      conflict:     `{}` vs `{}` ({}) — {why}\n",
                        c.proposed_line, c.local_line, c.local_source
                    ));
                }
                for u in &d.uncertain_matches {
                    out.push_str(&format!(
                        "      uncertain:    `{}` vs `{}` ({}) — {}\n",
                        u.proposed_line, u.local_line, u.local_source, u.reason
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_invoice_rule(rev: &str, stmt: &str, replaces: Vec<&str>) -> ScopedRuleRecord {
        ScopedRuleRecord {
            rule_id: "invoice-rounding".to_string(),
            revision_id: rev.to_string(),
            replaces_revisions: replaces.into_iter().map(str::to_string).collect(),
            authority: RuleAuthority::Accepted,
            status: RuleLifecycleStatus::Active,
            statement: stmt.to_string(),
            scope: RuleScope::Global,
            condition: RuleCondition {
                label: Some("Invoices".to_string()),
                heading_lines: Vec::new(),
                path_globs: vec!["src/invoices/".to_string()],
                task_terms: vec!["invoice".to_string(), "invoices".to_string()],
                required_task_terms: Vec::new(),
                ambiguous_domain_terms: vec!["rounding".to_string()],
            },
            exceptions: vec![RuleException {
                label: "legacy exports".to_string(),
                path_globs: vec!["legacy_exports/".to_string()],
                task_terms: vec!["legacy export".to_string(), "legacy exports".to_string()],
                requires_structured_predicate: false,
            }],
            evidence: Vec::new(),
            source_pin: None,
            requires_local_rebind: false,
            recorded_at: None,
        }
    }

    #[test]
    fn causal_lifecycle_supersedes_withdraws_and_suspends_forks_without_wall_clock() {
        let rev_a = sample_invoice_rule("rev-a", "Use half-up rounding.", vec![]);
        let rev_b = sample_invoice_rule("rev-b", "Use half-even rounding.", vec!["rev-a"]);

        // 1. Reintroducing older rev-a after rev-b keeps rev-a superseded regardless of order.
        let rs = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![rev_b.clone(), rev_a.clone()],
            withdrawals: Vec::new(),
            ..Default::default()
        };
        let lc = resolve_causal_lifecycle(&rs);
        assert!(
            lc.superseded_by
                .contains_key(&("invoice-rounding".to_string(), "rev-a".to_string()))
        );
        assert!(
            !lc.superseded_by
                .contains_key(&("invoice-rounding".to_string(), "rev-b".to_string()))
        );
        assert!(lc.concurrent_heads_by_rule.is_empty());

        // 2. Durable withdrawal blocks BOTH rev-a and rev-b even if older rev-a reappears later!
        let rs_withdrawn = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![rev_b.clone(), rev_a.clone()],
            withdrawals: vec![RuleWithdrawal {
                withdrawal_id: "w-1".to_string(),
                rule_id: "invoice-rounding".to_string(),
                withdrawn_revisions: Vec::new(),
                authority: RuleAuthority::Accepted,
                reason: Some("reverted policy".to_string()),
            }],
            ..Default::default()
        };
        let lc_w = resolve_causal_lifecycle(&rs_withdrawn);
        assert!(
            lc_w.withdrawn_revisions
                .contains_key(&("invoice-rounding".to_string(), "rev-a".to_string()))
        );
        assert!(
            lc_w.withdrawn_revisions
                .contains_key(&("invoice-rounding".to_string(), "rev-b".to_string()))
        );

        // 3. Two independent revisions replacing rev-a suspend BOTH as concurrent fork conflict!
        let rev_b1 = sample_invoice_rule("rev-b1", "Use half-even rounding.", vec!["rev-a"]);
        let rev_b2 = sample_invoice_rule("rev-b2", "Use floor rounding.", vec!["rev-a"]);
        let rs_fork = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![rev_a, rev_b1, rev_b2],
            withdrawals: Vec::new(),
            ..Default::default()
        };
        let lc_f = resolve_causal_lifecycle(&rs_fork);
        assert_eq!(
            lc_f.concurrent_heads_by_rule.get("invoice-rounding"),
            Some(&vec!["rev-b1".to_string(), "rev-b2".to_string()])
        );
    }

    #[test]
    fn revision_ids_are_isolated_across_distinct_rule_ids() {
        let mut rounding_v1 = sample_invoice_rule("v1", "Use half-even rounding.", vec![]);
        rounding_v1.rule_id = "rounding".to_string();
        let mut rounding_v2 = sample_invoice_rule("v2", "Use half-up rounding.", vec!["v1"]);
        rounding_v2.rule_id = "rounding".to_string();
        let mut spelling_v1 = sample_invoice_rule("v1", "Use American spelling.", vec![]);
        spelling_v1.rule_id = "spelling".to_string();

        // Superseding rounding@v1 with rounding@v2 MUST NOT supersede spelling@v1!
        let rs_sup = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![rounding_v1.clone(), rounding_v2, spelling_v1.clone()],
            withdrawals: Vec::new(),
            ..Default::default()
        };
        let lc_sup = resolve_causal_lifecycle(&rs_sup);
        assert!(
            lc_sup
                .superseded_by
                .contains_key(&("rounding".to_string(), "v1".to_string()))
        );
        assert!(
            !lc_sup
                .superseded_by
                .contains_key(&("spelling".to_string(), "v1".to_string()))
        );

        // Withdrawing rounding@v1 MUST NOT withdraw spelling@v1!
        let rs_wd = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![rounding_v1, spelling_v1],
            withdrawals: vec![RuleWithdrawal {
                withdrawal_id: "w-rounding".to_string(),
                rule_id: "rounding".to_string(),
                withdrawn_revisions: vec!["v1".to_string()],
                authority: RuleAuthority::Accepted,
                reason: Some("retracted rounding".to_string()),
            }],
            ..Default::default()
        };
        let lc_wd = resolve_causal_lifecycle(&rs_wd);
        assert!(
            lc_wd
                .withdrawn_revisions
                .contains_key(&("rounding".to_string(), "v1".to_string()))
        );
        assert!(
            !lc_wd
                .withdrawn_revisions
                .contains_key(&("spelling".to_string(), "v1".to_string()))
        );
    }

    #[test]
    fn digests_change_when_any_condition_or_authority_field_changes() {
        let base = sample_invoice_rule("v1", "Use half-even rounding.", vec![]);
        let mut with_diff_amb = base.clone();
        with_diff_amb
            .condition
            .ambiguous_domain_terms
            .push("billing".to_string());
        assert_ne!(base.scope_digest(), with_diff_amb.scope_digest());
        assert_ne!(base.revision_digest(), with_diff_amb.revision_digest());

        let mut with_req = base.clone();
        with_req
            .condition
            .required_task_terms
            .push("billing".to_string());
        assert_ne!(base.scope_digest(), with_req.scope_digest());
        assert_ne!(base.revision_digest(), with_req.revision_digest());

        let mut with_diff_auth = base.clone();
        with_diff_auth.authority = RuleAuthority::EvidenceOnly;
        assert_ne!(base.revision_digest(), with_diff_auth.revision_digest());

        // Informational recorded_at MUST NOT alter either digest.
        let mut with_ts = base.clone();
        with_ts.recorded_at = Some("2099-01-01T00:00:00Z".to_string());
        assert_eq!(base.scope_digest(), with_ts.scope_digest());
        assert_eq!(base.revision_digest(), with_ts.revision_digest());
    }

    #[test]
    fn glob_and_prefix_matching_are_deterministic() {
        assert!(path_matches_pattern(
            "src/invoices/calc.rs",
            "src/invoices/"
        ));
        assert!(path_matches_pattern(
            "crates/billing/legacy_exports/v1.rs",
            "legacy_exports/"
        ));
        assert!(path_matches_pattern(
            "src/legacy_export_csv.rs",
            "**/legacy*export*"
        ));
        assert!(!path_matches_pattern("src/auth/login.rs", "src/invoices/"));
    }

    #[test]
    fn atomic_unit_preserves_heading_statement_and_exception_together() {
        let r = sample_invoice_rule("rev-b", "Use half-even rounding.", vec![]);
        let unit = r.atomic_rendered_unit();
        assert_eq!(
            unit,
            "## Invoices\n- Use half-even rounding.\n  - Exception: legacy exports"
        );
    }

    #[test]
    fn required_task_terms_are_strictly_enforced_even_when_path_matches() {
        let cond = RuleCondition {
            label: Some("Invoices".to_string()),
            heading_lines: Vec::new(),
            path_globs: vec!["billing/**".to_string()],
            task_terms: Vec::new(),
            required_task_terms: vec!["retail".to_string(), "invoice".to_string()],
            ambiguous_domain_terms: Vec::new(),
        };
        assert!(match_condition_predicate(
            &cond,
            &[],
            Some("fix retail invoice")
        ));
        assert!(match_condition_predicate(
            &cond,
            &["billing/invoice.rs".to_string()],
            Some("fix retail invoice")
        ));
        assert!(!match_condition_predicate(
            &cond,
            &[],
            Some("fix wholesale invoice")
        ));
        assert!(!match_condition_predicate(
            &cond,
            &["billing/invoice.rs".to_string()],
            Some("fix wholesale invoice")
        ));
        assert!(!match_condition_predicate(
            &cond,
            &["billing/invoice.rs".to_string()],
            None
        ));
    }
}
