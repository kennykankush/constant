//! Phase 3 Milestone 3 (M3-B): Canonical single-generation causal ruleset store
//! (`~/.constant/brain/rules.json`), encrypted versioned portable rules bundles (`.crules`),
//! causal merge engine, explicit local approval & withdrawal verbs, and optional `.cbrain`
//! archive-digest pairing verification.
//!
//! Architectural guarantees:
//! - Keeps Phase 2's `.cbrain` format and `unpack.rs` transaction journal 100% frozen.
//! - Single atomic publication point: `rules`, `withdrawals`, per-rule `requires_local_rebind`,
//!   `quarantined` entries, and `expected_pairing` ALL commit in ONE atomic temp+fsync+rename
//!   publication of `~/.constant/brain/rules.json` under `.rules.lock` — eliminating split-brain
//!   windows between rules and decision-critical metadata.
//! - One canonical causal merge implementation (`merge_rulesets_causal`) with composite
//!   `(rule_id, revision_id)` identities across BOTH active rules AND quarantined entries, cycle
//!   rejection, inconsistent-duplicate rejection, missing-ancestry quarantine, concurrent fork
//!   preservation (zero wall-clock tiebreak), and monotonic durable withdrawal union.
//! - Normalizes BOTH explicit trusted `RuleWithdrawal` records AND trusted incoming
//!   `status == Withdrawn` revisions into durable monotonic negative events (never turning
//!   incoming grants into local authorization, while retiring prior approved rules immediately).
//! - Preserves unresolved `requires_local_rebind` obligations across multi-hop unapproved relays
//!   (A -> B -> C) until explicitly locally rebound (`--rebind-pin`) or cleared (`--clear-pin`).
//! - Checks the prospective accepted lifecycle state before `approve_local_rule` so a withdrawal
//!   arriving before a pending record ALWAYS prevents approval.
//! - Never exports raw local `source_pin` paths, absolute machine paths, credentials, or raw
//!   transcripts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::alembic::sha256;
use crate::brain::archive::{
    DecryptKey, EncryptTarget, create_private_dir_0700, hash_regular_file_no_follow, is_hex_sha256,
    open_lock_file_contained, read_encrypted_framed_json, read_regular_bounded_no_follow,
    write_atomic_file_mode, write_encrypted_framed_json,
};
use crate::brain::pack::RuntimePaths;
use crate::brain::select::{
    BRAIN_RULESET_SCHEMA, BrainRulesetV1, RuleAuthority, RuleLifecycleStatus, RuleWithdrawal,
    ScopedRuleRecord, SourceFilePin, resolve_causal_lifecycle,
};
use crate::brain::sync::contains_machine_local_path;
use crate::brain::tombstone::read_origin_id_readonly;
use crate::brain::wiring::residual_secret_scan;

pub const RULES_BUNDLE_MAGIC: &[u8; 10] = b"CBRULES01\0";
pub const RULES_BUNDLE_FORMAT_VERSION: u16 = 1;
pub const RULES_BUNDLE_SCHEMA: &str = "constant-brain-rules-bundle/v1";
pub const RULES_STORE_STATE_SCHEMA: &str = "constant-brain-rules-state/v1";
pub const MAX_RULES_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RULES_STORE_BYTES: u64 = 16 * 1024 * 1024;

pub fn canonical_rules_path(constant_home: &Path) -> PathBuf {
    constant_home.join("brain").join("rules.json")
}

/// Legacy companion metadata path folded read-only if present from an earlier pre-atomic store.
pub fn legacy_rules_state_path(constant_home: &Path) -> PathBuf {
    constant_home.join("brain").join("rules-state.json")
}

/// Exclusive process-wide lock (`~/.constant/brain/.rules.lock`) protecting canonical ruleset
/// store mutations, generation checks, and per-dispatch handoff revalidation in `deliver.rs`.
/// Fixed global lock order with `BrainDeliveryLock`: ALWAYS acquire `.delivery.lock` BEFORE
/// `.rules.lock` (never the reverse) so deadlock is impossible.
pub struct BrainRulesLock {
    _file: fs::File,
}

impl BrainRulesLock {
    pub fn acquire(constant_home: &Path) -> Result<Self> {
        let brain_dir = constant_home.join("brain");
        let file = open_lock_file_contained(&brain_dir, ".rules.lock")?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                bail!(
                    "failed to acquire exclusive rules store lock in {}",
                    brain_dir.display()
                );
            }
        }
        #[cfg(not(unix))]
        {
            file.lock().with_context(|| {
                format!(
                    "failed to acquire exclusive rules store lock in {}",
                    brain_dir.display()
                )
            })?;
        }
        Ok(Self { _file: file })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedRuleEntry {
    pub rule_id: String,
    pub revision_id: String,
    pub missing_parents: Vec<String>,
    pub reason: String,
    pub source_label: String,
    pub record: ScopedRuleRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedBundlePairing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_bundle_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_bundle_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_reason: Option<String>,
}

impl ExpectedBundlePairing {
    pub fn suspension_reason(&self) -> Option<String> {
        if let Some(ref why) = self.suspended_reason {
            return Some(why.clone());
        }
        if let Some(ref exp_arch) = self.expected_archive_sha256
            && self
                .verified_archive_sha256
                .as_deref()
                .is_none_or(|v| !v.eq_ignore_ascii_case(exp_arch))
        {
            return Some(format!(
                "expected paired archive digest `{exp_arch}` has not been verified by a matching rules bundle import"
            ));
        }
        if let Some(ref exp_bun) = self.expected_bundle_sha256
            && self
                .verified_bundle_sha256
                .as_deref()
                .is_none_or(|v| !v.eq_ignore_ascii_case(exp_bun))
        {
            return Some(format!(
                "expected rules bundle digest `{exp_bun}` has not been imported and verified"
            ));
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesStoreStateV1 {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined: Vec<QuarantinedRuleEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_rebind: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pairing: Option<ExpectedBundlePairing>,
}

impl Default for RulesStoreStateV1 {
    fn default() -> Self {
        Self {
            schema: RULES_STORE_STATE_SCHEMA.to_string(),
            quarantined: Vec::new(),
            requires_rebind: Vec::new(),
            expected_pairing: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableRulesBundleV1 {
    pub schema: String,
    pub format_version: u16,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_origin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_archive_sha256: Option<String>,
    /// Composite `(rule_id, revision_id)` keys whose machine-local `source_pin` was stripped
    /// during export (or carried through an unapproved relay) and therefore require explicit
    /// local rebinding before approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stripped_source_pins: Vec<(String, String)>,
    pub ruleset: BrainRulesetV1,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RulesExportReport {
    pub schema: String,
    pub out_path: String,
    pub bundle_sha256: String,
    pub plaintext_sha256: String,
    pub source_origin_id: Option<String>,
    pub paired_archive_sha256: Option<String>,
    /// Honest portability disclosure: `.crules` is a companion bundle, NOT a self-contained `.cbrain`.
    pub self_contained_brain_archive: bool,
    pub exported_rules: usize,
    pub exported_withdrawals: usize,
    pub stripped_source_pins: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RulesImportPlanReport {
    pub schema: String,
    pub bundle_path: String,
    pub bundle_sha256: String,
    pub plaintext_sha256: String,
    pub source_origin_id: Option<String>,
    pub paired_archive_sha256: Option<String>,
    pub pairing_verified: bool,
    pub self_contained_brain_archive: bool,
    pub sender_trusted: bool,
    pub dry_run: bool,
    pub applied: bool,
    pub pre_generation_sha256: String,
    pub plan_sha256: String,
    pub added_pending_rules: Vec<String>,
    pub unchanged_rules: usize,
    pub honored_withdrawals: Vec<String>,
    pub newly_withdrawn_local_rules: Vec<String>,
    pub quarantined_missing_ancestry: Vec<String>,
    pub requires_local_rebind: Vec<String>,
    pub concurrent_fork_rules: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RulesStatusReport {
    pub schema: String,
    pub rules_path: String,
    pub generation_sha256: String,
    pub total_rules: usize,
    pub accepted_rules: usize,
    pub pending_acceptance_rules: usize,
    pub evidence_only_rules: usize,
    pub withdrawn_rules: usize,
    pub total_withdrawals: usize,
    pub quarantined_count: usize,
    pub requires_rebind_count: usize,
    pub delivery_suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension_reason: Option<String>,
    pub concurrent_fork_rules: Vec<String>,
}

pub struct RulesExportOptions {
    pub out_path: PathBuf,
    pub source_rules_path: Option<PathBuf>,
    pub filter_rule_ids: Vec<String>,
    pub pair_archive: Option<String>,
    pub target: EncryptTarget,
    pub force: bool,
}

pub struct RulesImportOptions {
    pub bundle_path: PathBuf,
    pub key: DecryptKey,
    pub trust: bool,
    pub expected_sha256: Option<String>,
    pub expected_archive_sha256: Option<String>,
    pub apply: bool,
    pub approve_plan: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CausalMergeOutcome {
    pub merged_ruleset: BrainRulesetV1,
    pub added_pending_rules: Vec<String>,
    pub unchanged_rules: usize,
    pub honored_withdrawals: Vec<String>,
    pub newly_withdrawn_local_rules: Vec<String>,
    pub quarantined_missing_ancestry: Vec<String>,
    pub requires_local_rebind: Vec<String>,
    pub concurrent_fork_rules: Vec<String>,
}

/// Read-only generation SHA-256 across canonical `rules.json` (plus any legacy `rules-state.json`).
pub fn rules_store_generation_sha256(constant_home: &Path) -> Result<String> {
    let rules_p = canonical_rules_path(constant_home);
    let legacy_p = legacy_rules_state_path(constant_home);
    let rules_tag = match fs::symlink_metadata(&rules_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent".to_string(),
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", rules_p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular rules store {}",
                    rules_p.display()
                );
            }
            let bytes = read_regular_bounded_no_follow(&rules_p, MAX_RULES_STORE_BYTES)?;
            sha256::hex_bytes(&bytes)
        }
    };
    let legacy_tag = match fs::symlink_metadata(&legacy_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent".to_string(),
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", legacy_p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular legacy rules state {}",
                    legacy_p.display()
                );
            }
            let bytes = read_regular_bounded_no_follow(&legacy_p, MAX_RULES_STORE_BYTES)?;
            sha256::hex_bytes(&bytes)
        }
    };
    Ok(sha256::hex_bytes(
        format!("rules-gen/v2:{rules_tag}:{legacy_tag}").as_bytes(),
    ))
}

/// Strictly read-only loader for the canonical single-generation ruleset store (never creates
/// `~/.constant`). If an older legacy `rules-state.json` exists alongside `rules.json`, folds its
/// quarantine, rebind, and pairing metadata seamlessly in memory without mutating disk.
pub fn load_canonical_rules_readonly(constant_home: &Path) -> Result<BrainRulesetV1> {
    let rules_p = canonical_rules_path(constant_home);
    let mut ruleset = match fs::symlink_metadata(&rules_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BrainRulesetV1::default(),
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", rules_p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular rules store {}",
                    rules_p.display()
                );
            }
            let raw = read_regular_bounded_no_follow(&rules_p, MAX_RULES_STORE_BYTES)?;
            let rs: BrainRulesetV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", rules_p.display()))?;
            if rs.schema != BRAIN_RULESET_SCHEMA {
                bail!(
                    "unexpected canonical ruleset schema `{}` in {}",
                    rs.schema,
                    rules_p.display()
                );
            }
            rs
        }
    };

    // Fold any legacy `rules-state.json` if present (read-only compatibility).
    let legacy_p = legacy_rules_state_path(constant_home);
    match fs::symlink_metadata(&legacy_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", legacy_p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular legacy rules state {}",
                    legacy_p.display()
                );
            }
            let raw = read_regular_bounded_no_follow(&legacy_p, MAX_RULES_STORE_BYTES)?;
            let st: RulesStoreStateV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", legacy_p.display()))?;
            if st.schema != RULES_STORE_STATE_SCHEMA {
                bail!(
                    "unexpected legacy rules store state schema `{}` in {}",
                    st.schema,
                    legacy_p.display()
                );
            }
            let rebind_set: BTreeSet<(String, String)> = st.requires_rebind.into_iter().collect();
            for r in &mut ruleset.rules {
                if rebind_set.contains(&(r.rule_id.clone(), r.revision_id.clone())) {
                    r.requires_local_rebind = true;
                }
            }
            for q in st.quarantined {
                if !ruleset
                    .quarantined
                    .iter()
                    .any(|e| e.rule_id == q.rule_id && e.revision_id == q.revision_id)
                {
                    ruleset.quarantined.push(q);
                }
            }
            if ruleset.expected_pairing.is_none() {
                ruleset.expected_pairing = st.expected_pairing;
            }
        }
    }

    Ok(ruleset)
}

/// Single atomic generation commit: writes ALL rules, withdrawals, per-rule `requires_local_rebind`,
/// `quarantined` entries, and `expected_pairing` inside ONE atomic temp+fsync+rename publication
/// of `~/.constant/brain/rules.json`.
fn commit_canonical_rules_locked(constant_home: &Path, ruleset: &BrainRulesetV1) -> Result<()> {
    commit_canonical_rules_locked_impl(constant_home, ruleset, None)
}

fn commit_canonical_rules_locked_impl(
    constant_home: &Path,
    ruleset: &BrainRulesetV1,
    #[allow(unused_variables)] fault: Option<()>,
) -> Result<()> {
    let brain_dir = constant_home.join("brain");
    create_private_dir_0700(&brain_dir)?;
    let rules_bytes = serde_json::to_vec_pretty(ruleset)?;
    if fault.is_some() {
        bail!("injected fault before atomic rename of canonical rules.json");
    }
    write_atomic_file_mode(
        &canonical_rules_path(constant_home),
        &rules_bytes,
        0o600,
        true,
    )?;
    // Clean up any obsolete legacy `rules-state.json` ONLY AFTER the unified `rules.json` is durable.
    let legacy_p = legacy_rules_state_path(constant_home);
    if fs::symlink_metadata(&legacy_p).is_ok() {
        let _ = fs::remove_file(&legacy_p);
    }
    Ok(())
}

/// Check read-only whether canonical rule delivery is currently suspended due to an unverified,
/// stale, or mismatched expected archive/bundle pairing.
pub fn check_rules_delivery_suspension(constant_home: &Path) -> Result<Option<String>> {
    let ruleset = load_canonical_rules_readonly(constant_home)?;
    Ok(ruleset
        .expected_pairing
        .as_ref()
        .and_then(ExpectedBundlePairing::suspension_reason))
}

/// Set an explicit expected archive/bundle pairing on the receiving machine. Until a verified
/// matching bundle is imported, canonical rule delivery stays suspended fail-closed.
pub fn set_expected_bundle_pairing(
    constant_home: &Path,
    expected_archive_sha256: Option<String>,
    expected_bundle_sha256: Option<String>,
    suspended_reason: Option<String>,
) -> Result<ExpectedBundlePairing> {
    if let Some(ref a) = expected_archive_sha256
        && !is_hex_sha256(a)
    {
        bail!("invalid expected_archive_sha256 `{a}` (expected 64 hex chars)");
    }
    if let Some(ref b) = expected_bundle_sha256
        && !is_hex_sha256(b)
    {
        bail!("invalid expected_bundle_sha256 `{b}` (expected 64 hex chars)");
    }
    let _lock = BrainRulesLock::acquire(constant_home)?;
    let mut ruleset = load_canonical_rules_readonly(constant_home)?;
    let pairing = ExpectedBundlePairing {
        expected_archive_sha256: expected_archive_sha256.map(|s| s.to_ascii_lowercase()),
        expected_bundle_sha256: expected_bundle_sha256.map(|s| s.to_ascii_lowercase()),
        verified_archive_sha256: None,
        verified_bundle_sha256: None,
        suspended_reason,
    };
    ruleset.expected_pairing = Some(pairing.clone());
    commit_canonical_rules_locked(constant_home, &ruleset)?;
    Ok(pairing)
}

/// Canonical portable content digest of a `ScopedRuleRecord` covering every semantic & causal
/// field EXCEPT machine-local `source_pin`, `requires_local_rebind`, local `authority`, and
/// informational `recorded_at`. Used to detect inconsistent duplicate definitions for the same
/// `(rule_id, revision_id)` across BOTH active rules AND quarantined entries.
pub fn portable_rule_content_digest(rule: &ScopedRuleRecord) -> String {
    let mut replaces_sorted = rule.replaces_revisions.clone();
    replaces_sorted.sort();
    let payload = serde_json::json!({
        "rule_id": &rule.rule_id,
        "revision_id": &rule.revision_id,
        "replaces_revisions": replaces_sorted,
        "status": &rule.status,
        "statement": rule.statement.trim(),
        "scope_digest": rule.scope_digest(),
        "evidence": &rule.evidence,
    });
    sha256::hex_bytes(payload.to_string().as_bytes())
}

fn withdrawal_content_digest(w: &RuleWithdrawal) -> String {
    let mut revs = w.withdrawn_revisions.clone();
    revs.sort();
    let payload = serde_json::json!({
        "withdrawal_id": &w.withdrawal_id,
        "rule_id": &w.rule_id,
        "withdrawn_revisions": revs,
        "authority": &w.authority,
        "reason": w.reason.as_deref().map(str::trim),
    });
    sha256::hex_bytes(payload.to_string().as_bytes())
}

fn scan_rule_for_secrets_and_local_paths(
    rule: &ScopedRuleRecord,
    reject_local_paths: bool,
) -> Result<()> {
    if rule.rule_id.trim().is_empty() || rule.revision_id.trim().is_empty() {
        bail!("rule record has empty rule_id or revision_id");
    }
    let mut strings: Vec<(&str, &str)> = vec![
        ("rule_id", rule.rule_id.as_str()),
        ("revision_id", rule.revision_id.as_str()),
        ("statement", rule.statement.as_str()),
    ];
    if let Some(ref lbl) = rule.condition.label {
        strings.push(("condition.label", lbl.as_str()));
    }
    for h in &rule.condition.heading_lines {
        strings.push(("condition.heading_lines", h.as_str()));
    }
    for g in &rule.condition.path_globs {
        strings.push(("condition.path_globs", g.as_str()));
    }
    for t in &rule.condition.task_terms {
        strings.push(("condition.task_terms", t.as_str()));
    }
    for t in &rule.condition.required_task_terms {
        strings.push(("condition.required_task_terms", t.as_str()));
    }
    for t in &rule.condition.ambiguous_domain_terms {
        strings.push(("condition.ambiguous_domain_terms", t.as_str()));
    }
    for ex in &rule.exceptions {
        strings.push(("exception.label", ex.label.as_str()));
        for g in &ex.path_globs {
            strings.push(("exception.path_globs", g.as_str()));
        }
        for t in &ex.task_terms {
            strings.push(("exception.task_terms", t.as_str()));
        }
    }
    for ev in &rule.evidence {
        if let Some(ref c) = ev.conversation_id {
            strings.push(("evidence.conversation_id", c.as_str()));
        }
        if let Some(ref h) = ev.handle {
            strings.push(("evidence.handle", h.as_str()));
        }
        if let Some(ref r) = ev.speaker_role {
            strings.push(("evidence.speaker_role", r.as_str()));
        }
    }
    for (field, val) in strings {
        if let Some(secret_kind) = residual_secret_scan(val.as_bytes()) {
            bail!(
                "refusing rule `{}@{}`: residual secret scanner flagged `{secret_kind}` in `{field}`",
                rule.rule_id,
                rule.revision_id
            );
        }
        if reject_local_paths && contains_machine_local_path(val) {
            bail!(
                "refusing rule `{}@{}`: machine-local absolute path found in `{field}`; remove machine-specific paths before exporting",
                rule.rule_id,
                rule.revision_id
            );
        }
    }
    Ok(())
}

fn scan_withdrawal_for_secrets_and_local_paths(
    w: &RuleWithdrawal,
    reject_local_paths: bool,
) -> Result<()> {
    if w.withdrawal_id.trim().is_empty() || w.rule_id.trim().is_empty() {
        bail!("withdrawal record has empty withdrawal_id or rule_id");
    }
    if let Some(ref reason) = w.reason {
        if let Some(secret_kind) = residual_secret_scan(reason.as_bytes()) {
            bail!(
                "refusing withdrawal `{}`: residual secret scanner flagged `{secret_kind}` in `reason`",
                w.withdrawal_id
            );
        }
        if reject_local_paths && contains_machine_local_path(reason) {
            bail!(
                "refusing withdrawal `{}`: machine-local absolute path found in `reason`",
                w.withdrawal_id
            );
        }
    }
    Ok(())
}

fn detect_revision_cycles(rules: &[ScopedRuleRecord]) -> Result<()> {
    let mut adj: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for r in rules {
        let entry = adj
            .entry((r.rule_id.as_str(), r.revision_id.as_str()))
            .or_default();
        for p in &r.replaces_revisions {
            if p == &r.revision_id {
                bail!(
                    "causal revision cycle detected: `{}@{}` replaces itself",
                    r.rule_id,
                    r.revision_id
                );
            }
            entry.push(p.as_str());
        }
    }

    // 3-color DFS per `(rule_id, revision_id)`: 0 = unvisited, 1 = visiting, 2 = done.
    let mut color: BTreeMap<(&str, &str), u8> = BTreeMap::new();
    let keys: Vec<(&str, &str)> = adj.keys().copied().collect();
    for start in keys {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<((&str, &str), usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((node, next_idx)) = stack.last_mut() {
            let cur = *node;
            let parents = adj.get(&cur).map(Vec::as_slice).unwrap_or(&[]);
            if *next_idx < parents.len() {
                let parent_rev = parents[*next_idx];
                *next_idx += 1;
                let parent_key = (cur.0, parent_rev);
                match color.get(&parent_key).copied().unwrap_or(0) {
                    1 => {
                        bail!(
                            "causal revision cycle detected for rule `{}` involving `{}` -> `{}`",
                            cur.0,
                            cur.1,
                            parent_rev
                        );
                    }
                    0 if adj.contains_key(&parent_key) => {
                        color.insert(parent_key, 1);
                        stack.push((parent_key, 0));
                    }
                    _ => {}
                }
            } else {
                color.insert(cur, 2);
                stack.pop();
            }
        }
    }
    Ok(())
}

/// Collect a revision plus all transitive `replaces_revisions` ancestors for the same `rule_id`
/// in the combined revision table.
fn collect_transitive_withdrawn_revisions(
    rule: &ScopedRuleRecord,
    combined: &BTreeMap<(String, String), ScopedRuleRecord>,
) -> Vec<String> {
    if rule.replaces_revisions.is_empty() {
        return Vec::new();
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = vec![rule.revision_id.clone()];
    for p in &rule.replaces_revisions {
        if !p.trim().is_empty() {
            stack.push(p.clone());
        }
    }
    while let Some(rev) = stack.pop() {
        if !seen.insert(rev.clone()) {
            continue;
        }
        if let Some(parent_rec) = combined.get(&(rule.rule_id.clone(), rev)) {
            for gp in &parent_rec.replaces_revisions {
                if !gp.trim().is_empty() {
                    stack.push(gp.clone());
                }
            }
        }
    }
    seen.into_iter().collect()
}

/// ONE canonical causal merge engine for single-generation `BrainRulesetV1`.
///
/// Enforces:
/// - Composite `(rule_id, revision_id)` identities across BOTH active rules AND quarantined entries.
/// - Fail-closed rejection of inconsistent duplicate revisions (including against quarantined IDs!),
///   inconsistent duplicate withdrawals, cycles in `replaces_revisions`, secrets, machine-local
///   paths, and foreign `source_pin`s.
/// - Missing-ancestry quarantine (revisions citing absent parents never silently activate; their
///   original content digest & rebind obligation remain locked while quarantined).
/// - Normalizes trusted incoming `authority == Accepted && status == Withdrawn` records into
///   durable monotonic `RuleWithdrawal` events so prior approved rules retire immediately without
///   turning incoming grants into local authorization.
/// - Strict separation of transport trust vs local approval: newly imported rules ALWAYS enter
///   as `PendingAcceptance` (or stay `EvidenceOnly`), never auto-approved.
/// - Preserves `requires_local_rebind` obligations across multi-hop unapproved relays.
/// - Monotonic union of trusted withdrawals: takes immediate effect including on previously
///   imported/accepted local rules, and older replays NEVER revive withdrawn rules or approvals.
pub fn merge_rulesets_causal(
    local: &BrainRulesetV1,
    incoming: &BrainRulesetV1,
    incoming_stripped_pins: &BTreeSet<(String, String)>,
    source_label: &str,
) -> Result<CausalMergeOutcome> {
    if !local.schema.is_empty() && local.schema != BRAIN_RULESET_SCHEMA {
        bail!("unsupported local ruleset schema `{}`", local.schema);
    }
    if incoming.schema != BRAIN_RULESET_SCHEMA {
        bail!("unsupported incoming ruleset schema `{}`", incoming.schema);
    }

    // 1. Validate & index local rules, local quarantined entries, and local withdrawals.
    let mut local_by_key: BTreeMap<(String, String), ScopedRuleRecord> = BTreeMap::new();
    for r in &local.rules {
        if r.rule_id.trim().is_empty() || r.revision_id.trim().is_empty() {
            bail!("local ruleset contains empty rule_id or revision_id");
        }
        let key = (r.rule_id.clone(), r.revision_id.clone());
        let dig = portable_rule_content_digest(r);
        if let Some(prev) = local_by_key.get(&key) {
            if portable_rule_content_digest(prev) != dig {
                bail!(
                    "local ruleset contains differing definitions for `{}@{}`",
                    r.rule_id,
                    r.revision_id
                );
            }
        } else {
            local_by_key.insert(key, r.clone());
        }
    }

    let mut local_quarantined_by_key: BTreeMap<(String, String), QuarantinedRuleEntry> =
        BTreeMap::new();
    for q in &local.quarantined {
        let key = (q.rule_id.clone(), q.revision_id.clone());
        local_quarantined_by_key.insert(key, q.clone());
    }

    let mut withdrawals_by_id: BTreeMap<String, RuleWithdrawal> = BTreeMap::new();
    for w in &local.withdrawals {
        if w.withdrawal_id.trim().is_empty() || w.rule_id.trim().is_empty() {
            bail!("local ruleset contains empty withdrawal_id or rule_id");
        }
        let dig = withdrawal_content_digest(w);
        if let Some(prev) = withdrawals_by_id.get(&w.withdrawal_id) {
            if withdrawal_content_digest(prev) != dig {
                bail!(
                    "local ruleset contains differing definitions for withdrawal `{}`",
                    w.withdrawal_id
                );
            }
        } else {
            withdrawals_by_id.insert(w.withdrawal_id.clone(), w.clone());
        }
    }

    // 2. Validate incoming rules & withdrawals (strict: no secrets, no raw local paths, no foreign pins;
    //    check consistency against BOTH `local_by_key` AND `local_quarantined_by_key`!).
    let mut incoming_by_key: BTreeMap<(String, String), ScopedRuleRecord> = BTreeMap::new();
    for r in &incoming.rules {
        scan_rule_for_secrets_and_local_paths(r, true)?;
        if r.source_pin.is_some() {
            bail!(
                "refusing incoming rule `{}@{}`: portable bundle MUST NOT carry foreign machine `source_pin` paths",
                r.rule_id,
                r.revision_id
            );
        }
        let key = (r.rule_id.clone(), r.revision_id.clone());
        let dig = portable_rule_content_digest(r);
        if let Some(prev) = incoming_by_key.get(&key)
            && portable_rule_content_digest(prev) != dig
        {
            bail!(
                "incoming rules bundle contains differing definitions for `{}@{}`",
                r.rule_id,
                r.revision_id
            );
        }
        if let Some(prev_local) = local_by_key.get(&key)
            && portable_rule_content_digest(prev_local) != dig
        {
            bail!(
                "incoming rules bundle conflicts with existing local definition of `{}@{}` (inconsistent duplicate rejected)",
                r.rule_id,
                r.revision_id
            );
        }
        if let Some(prev_q) = local_quarantined_by_key.get(&key)
            && portable_rule_content_digest(&prev_q.record) != dig
        {
            bail!(
                "incoming rules bundle conflicts with existing quarantined definition of `{}@{}` (quarantined identity cannot change body)",
                r.rule_id,
                r.revision_id
            );
        }
        incoming_by_key.insert(key, r.clone());
    }

    let mut honored_withdrawals: Vec<String> = Vec::new();
    for w in &incoming.withdrawals {
        scan_withdrawal_for_secrets_and_local_paths(w, true)?;
        let dig = withdrawal_content_digest(w);
        if let Some(prev) = withdrawals_by_id.get(&w.withdrawal_id) {
            if withdrawal_content_digest(prev) != dig {
                bail!(
                    "incoming withdrawal `{}` conflicts with existing local withdrawal definition",
                    w.withdrawal_id
                );
            }
            continue;
        }
        if w.authority == RuleAuthority::Accepted {
            honored_withdrawals.push(w.withdrawal_id.clone());
            withdrawals_by_id.insert(w.withdrawal_id.clone(), w.clone());
        }
    }

    // 3. Cycle check over union of local + quarantined + incoming revisions BEFORE any promotion.
    let mut combined_for_dag: BTreeMap<(String, String), ScopedRuleRecord> = local_by_key.clone();
    for (k, q) in &local_quarantined_by_key {
        combined_for_dag
            .entry(k.clone())
            .or_insert_with(|| q.record.clone());
    }
    for (k, r) in &incoming_by_key {
        combined_for_dag
            .entry(k.clone())
            .or_insert_with(|| r.clone());
    }
    let all_candidates: Vec<ScopedRuleRecord> = combined_for_dag.values().cloned().collect();
    detect_revision_cycles(&all_candidates)?;

    // 4. Missing-ancestry quarantine fixpoint over newly arriving revisions.
    let mut valid_keys: BTreeSet<(String, String)> = local_by_key.keys().cloned().collect();
    for k in incoming_by_key.keys() {
        valid_keys.insert(k.clone());
    }
    let mut quarantined_incoming: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    loop {
        let mut changed = false;
        for (k, r) in &incoming_by_key {
            if local_by_key.contains_key(k) || quarantined_incoming.contains_key(k) {
                continue;
            }
            let missing: Vec<String> = r
                .replaces_revisions
                .iter()
                .filter(|p| !valid_keys.contains(&(r.rule_id.clone(), (*p).clone())))
                .cloned()
                .collect();
            if !missing.is_empty() {
                valid_keys.remove(k);
                quarantined_incoming.insert(k.clone(), missing);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // 5. Normalize trusted incoming `authority == Accepted && status == Withdrawn` records into
    //    durable monotonic `RuleWithdrawal` negative events (never granting new behavior while
    //    immediately retiring prior approved revisions, even across replays!).
    for (k, inc) in &incoming_by_key {
        if quarantined_incoming.contains_key(k) {
            continue;
        }
        if inc.authority == RuleAuthority::Accepted && inc.status == RuleLifecycleStatus::Withdrawn
        {
            let target_revs = collect_transitive_withdrawn_revisions(inc, &combined_for_dag);
            let id_seed = format!(
                "wd-status:{}:{}:{}",
                inc.rule_id,
                inc.revision_id,
                target_revs.join(",")
            );
            let wd_id = format!("wd-status-{}", &sha256::hex_bytes(id_seed.as_bytes())[..16]);
            if !withdrawals_by_id.contains_key(&wd_id) {
                honored_withdrawals.push(wd_id.clone());
                withdrawals_by_id.insert(
                    wd_id.clone(),
                    RuleWithdrawal {
                        withdrawal_id: wd_id,
                        rule_id: inc.rule_id.clone(),
                        withdrawn_revisions: target_revs,
                        authority: RuleAuthority::Accepted,
                        reason: Some(format!(
                            "withdrawn via accepted status=withdrawn revision `{}`",
                            inc.revision_id
                        )),
                    },
                );
            }
        }
    }

    // 6. Merge rules: local rules preserve their exact local authority and local `source_pin`;
    //    newly admitted incoming rules ALWAYS start at `PendingAcceptance` (or stay `EvidenceOnly`),
    //    carrying forward `requires_local_rebind` from BOTH `inc.requires_local_rebind`,
    //    `incoming_stripped_pins`, AND any prior quarantined provenance!
    let mut merged_rules_map = local_by_key.clone();
    let mut added_pending_rules: Vec<String> = Vec::new();
    let mut unchanged_rules: usize = 0;
    let mut newly_rebind: Vec<String> = Vec::new();

    for (k, inc) in &incoming_by_key {
        if quarantined_incoming.contains_key(k) {
            continue;
        }
        if merged_rules_map.contains_key(k) {
            unchanged_rules += 1;
            continue;
        }
        let mut imported = inc.clone();
        imported.source_pin = None;
        imported.authority = match inc.authority {
            RuleAuthority::EvidenceOnly => RuleAuthority::EvidenceOnly,
            RuleAuthority::Accepted | RuleAuthority::PendingAcceptance => {
                RuleAuthority::PendingAcceptance
            }
        };
        let prior_q_rebind = local_quarantined_by_key
            .get(k)
            .is_some_and(|q| q.record.requires_local_rebind);
        imported.requires_local_rebind =
            inc.requires_local_rebind || incoming_stripped_pins.contains(k) || prior_q_rebind;
        if imported.requires_local_rebind {
            newly_rebind.push(format!("{}@{}", k.0, k.1));
        }
        added_pending_rules.push(format!("{}@{}", k.0, k.1));
        merged_rules_map.insert(k.clone(), imported);
    }

    // Update quarantine list: keep previously quarantined entries unless admitted into
    // `merged_rules_map`, and record newly quarantined missing-ancestry entries (preserving
    // `requires_local_rebind` on quarantined records too!).
    let mut quarantined_map: BTreeMap<(String, String), QuarantinedRuleEntry> = BTreeMap::new();
    for (k, q) in local_quarantined_by_key {
        if !merged_rules_map.contains_key(&k) {
            quarantined_map.insert(k, q);
        }
    }
    let mut quarantined_missing_ancestry: Vec<String> = Vec::new();
    for (k, missing) in quarantined_incoming {
        let mut rec = incoming_by_key[&k].clone();
        rec.source_pin = None;
        rec.authority = match rec.authority {
            RuleAuthority::EvidenceOnly => RuleAuthority::EvidenceOnly,
            _ => RuleAuthority::PendingAcceptance,
        };
        rec.requires_local_rebind =
            rec.requires_local_rebind || incoming_stripped_pins.contains(&k);
        quarantined_missing_ancestry.push(format!("{}@{}", k.0, k.1));
        quarantined_map.insert(
            k.clone(),
            QuarantinedRuleEntry {
                rule_id: k.0,
                revision_id: k.1,
                missing_parents: missing,
                reason: "missing_ancestry".to_string(),
                source_label: source_label.to_string(),
                record: rec,
            },
        );
    }

    let merged_ruleset = BrainRulesetV1 {
        schema: BRAIN_RULESET_SCHEMA.to_string(),
        rules: merged_rules_map.into_values().collect(),
        withdrawals: withdrawals_by_id.into_values().collect(),
        quarantined: quarantined_map.into_values().collect(),
        expected_pairing: local.expected_pairing.clone(),
    };

    let lc_before = resolve_causal_lifecycle(local);
    let lc_after = resolve_causal_lifecycle(&merged_ruleset);
    let mut newly_withdrawn_local_rules: Vec<String> = Vec::new();
    for k in local_by_key.keys() {
        if !lc_before.withdrawn_revisions.contains_key(k)
            && lc_after.withdrawn_revisions.contains_key(k)
        {
            newly_withdrawn_local_rules.push(format!("{}@{}", k.0, k.1));
        }
    }
    let concurrent_fork_rules: Vec<String> =
        lc_after.concurrent_heads_by_rule.keys().cloned().collect();

    Ok(CausalMergeOutcome {
        merged_ruleset,
        added_pending_rules,
        unchanged_rules,
        honored_withdrawals,
        newly_withdrawn_local_rules,
        quarantined_missing_ancestry,
        requires_local_rebind: newly_rebind,
        concurrent_fork_rules,
    })
}

fn resolve_pair_archive_sha256(arg: &str) -> Result<String> {
    let trimmed = arg.trim();
    if is_hex_sha256(trimmed) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    let p = Path::new(trimmed);
    let (sha, _) = hash_regular_file_no_follow(p).with_context(|| {
        format!(
            "`--pair-archive` value `{trimmed}` is neither a 64-hex SHA-256 digest nor an existing regular file"
        )
    })?;
    Ok(sha)
}

/// Strictly read-only export of explicitly selected rules and withdrawals into an encrypted
/// `.crules` bundle (`constant-brain-rules-bundle/v1`). Strips raw local `source_pin`s AND
/// preserves unresolved `requires_local_rebind` obligations across multi-hop relays (A -> B -> C).
pub fn export_rules_bundle(opts: &RulesExportOptions) -> Result<RulesExportReport> {
    let paths = RuntimePaths::discover()?;
    let source_ruleset = if let Some(ref src_p) = opts.source_rules_path {
        let meta = fs::symlink_metadata(src_p)
            .with_context(|| format!("rules source {} cannot be stat'd", src_p.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing symlinked or non-regular rules source {}",
                src_p.display()
            );
        }
        let raw = read_regular_bounded_no_follow(src_p, MAX_RULES_STORE_BYTES)?;
        let rs: BrainRulesetV1 = serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse {}", src_p.display()))?;
        if rs.schema != BRAIN_RULESET_SCHEMA {
            bail!("unexpected ruleset schema `{}`", rs.schema);
        }
        rs
    } else {
        load_canonical_rules_readonly(&paths.constant_home)?
    };

    let filter_set: BTreeSet<String> = opts.filter_rule_ids.iter().cloned().collect();
    let mut stripped_pins: Vec<(String, String)> = Vec::new();
    let mut exported_rules: Vec<ScopedRuleRecord> = Vec::new();
    let mut seen_keys: BTreeMap<(String, String), String> = BTreeMap::new();

    for r in &source_ruleset.rules {
        if !filter_set.is_empty() && !filter_set.contains(&r.rule_id) {
            continue;
        }
        scan_rule_for_secrets_and_local_paths(r, true)?;
        let key = (r.rule_id.clone(), r.revision_id.clone());
        let dig = portable_rule_content_digest(r);
        if let Some(prev_dig) = seen_keys.get(&key) {
            if prev_dig != &dig {
                bail!(
                    "cannot export ruleset: differing definitions exist for `{}@{}`",
                    r.rule_id,
                    r.revision_id
                );
            }
            continue;
        }
        seen_keys.insert(key.clone(), dig);

        let mut clean = r.clone();
        let had_pin_or_pending_rebind =
            clean.source_pin.take().is_some() || clean.requires_local_rebind;
        if had_pin_or_pending_rebind {
            clean.requires_local_rebind = true;
            stripped_pins.push(key);
        }
        exported_rules.push(clean);
    }
    detect_revision_cycles(&exported_rules)?;

    let mut exported_withdrawals: Vec<RuleWithdrawal> = Vec::new();
    let mut seen_wd: BTreeMap<String, String> = BTreeMap::new();
    for w in &source_ruleset.withdrawals {
        if !filter_set.is_empty() && !filter_set.contains(&w.rule_id) {
            continue;
        }
        scan_withdrawal_for_secrets_and_local_paths(w, true)?;
        let dig = withdrawal_content_digest(w);
        if let Some(prev) = seen_wd.get(&w.withdrawal_id) {
            if prev != &dig {
                bail!(
                    "cannot export ruleset: differing definitions for withdrawal `{}`",
                    w.withdrawal_id
                );
            }
            continue;
        }
        seen_wd.insert(w.withdrawal_id.clone(), dig);
        exported_withdrawals.push(w.clone());
    }

    let paired_archive_sha256 = opts
        .pair_archive
        .as_deref()
        .map(resolve_pair_archive_sha256)
        .transpose()?;
    let source_origin_id = read_origin_id_readonly();

    let bundle = PortableRulesBundleV1 {
        schema: RULES_BUNDLE_SCHEMA.to_string(),
        format_version: RULES_BUNDLE_FORMAT_VERSION,
        created_at: Utc::now().to_rfc3339(),
        source_origin_id: source_origin_id.clone(),
        paired_archive_sha256: paired_archive_sha256.clone(),
        stripped_source_pins: stripped_pins.clone(),
        ruleset: BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: exported_rules,
            withdrawals: exported_withdrawals,
            quarantined: Vec::new(),
            expected_pairing: None,
        },
    };

    let (bundle_sha256, plaintext_sha256) = write_encrypted_framed_json(
        &opts.out_path,
        RULES_BUNDLE_MAGIC,
        RULES_BUNDLE_FORMAT_VERSION,
        MAX_RULES_BUNDLE_BYTES,
        &bundle,
        &opts.target,
        opts.force,
    )?;

    Ok(RulesExportReport {
        schema: "constant-brain-rules-export/v1".to_string(),
        out_path: opts.out_path.display().to_string(),
        bundle_sha256,
        plaintext_sha256,
        source_origin_id,
        paired_archive_sha256,
        self_contained_brain_archive: false,
        exported_rules: bundle.ruleset.rules.len(),
        exported_withdrawals: bundle.ruleset.withdrawals.len(),
        stripped_source_pins: stripped_pins.len(),
    })
}

fn build_import_plan(
    paths: &RuntimePaths,
    opts: &RulesImportOptions,
) -> Result<(RulesImportPlanReport, CausalMergeOutcome)> {
    let (bundle, bundle_sha256, plaintext_sha256): (PortableRulesBundleV1, String, String) =
        read_encrypted_framed_json(
            &opts.bundle_path,
            RULES_BUNDLE_MAGIC,
            RULES_BUNDLE_FORMAT_VERSION,
            MAX_RULES_BUNDLE_BYTES,
            &opts.key,
        )?;
    if bundle.schema != RULES_BUNDLE_SCHEMA {
        bail!(
            "unexpected portable rules bundle schema `{}`",
            bundle.schema
        );
    }

    if let Some(ref exp_sha) = opts.expected_sha256 {
        if !is_hex_sha256(exp_sha) {
            bail!("invalid `--expected-sha256` digest `{exp_sha}` (expected 64 hex chars)");
        }
        if !bundle_sha256.eq_ignore_ascii_case(exp_sha) {
            bail!(
                "rules bundle SHA-256 mismatch: expected `{exp_sha}`, got `{bundle_sha256}`; refusing import"
            );
        }
    }

    let sender_trusted = opts.trust || opts.expected_sha256.is_some();

    let local_rules = load_canonical_rules_readonly(&paths.constant_home)?;
    let pre_generation_sha256 = rules_store_generation_sha256(&paths.constant_home)?;

    let pending_pairing = local_rules
        .expected_pairing
        .as_ref()
        .filter(|p| p.suspension_reason().is_some());

    if let Some(ep) = pending_pairing {
        if let Some(ref exp_arch) = ep.expected_archive_sha256 {
            match bundle.paired_archive_sha256.as_deref() {
                Some(actual) if actual.eq_ignore_ascii_case(exp_arch) => {}
                Some(actual) => {
                    bail!(
                        "rules bundle archive pairing mismatch: expected archive `{exp_arch}`, bundle is paired to `{actual}`; rule delivery remains suspended"
                    );
                }
                None => {
                    bail!(
                        "rules bundle is missing required paired archive digest `{exp_arch}`; rule delivery remains suspended"
                    );
                }
            }
        }
        if let Some(ref exp_bun) = ep.expected_bundle_sha256
            && !bundle_sha256.eq_ignore_ascii_case(exp_bun)
        {
            bail!(
                "rules bundle digest `{bundle_sha256}` does not match expected bundle digest `{exp_bun}`; rule delivery remains suspended"
            );
        }
    }

    let expected_arch_eff: Option<String> = opts
        .expected_archive_sha256
        .clone()
        .or_else(|| pending_pairing.and_then(|p| p.expected_archive_sha256.clone()));
    let pairing_verified = if let Some(ref exp_arch) = expected_arch_eff {
        if !is_hex_sha256(exp_arch) {
            bail!("invalid expected archive digest `{exp_arch}`");
        }
        match bundle.paired_archive_sha256.as_deref() {
            Some(actual) if actual.eq_ignore_ascii_case(exp_arch) => true,
            Some(actual) => {
                bail!(
                    "rules bundle archive pairing mismatch: expected archive `{exp_arch}`, bundle is paired to `{actual}`; rule delivery remains suspended"
                );
            }
            None => {
                bail!(
                    "rules bundle is missing required paired archive digest `{exp_arch}`; rule delivery remains suspended"
                );
            }
        }
    } else {
        bundle.paired_archive_sha256.is_none()
    };

    let stripped_set: BTreeSet<(String, String)> =
        bundle.stripped_source_pins.iter().cloned().collect();
    let src_lbl = bundle
        .source_origin_id
        .as_deref()
        .map(|o| format!("origin:{o}"))
        .unwrap_or_else(|| format!("bundle:{}", &bundle_sha256[..12]));

    let mut outcome =
        merge_rulesets_causal(&local_rules, &bundle.ruleset, &stripped_set, &src_lbl)?;

    if pending_pairing.is_some() {
        if let Some(ref mut ep) = outcome.merged_ruleset.expected_pairing {
            if let Some(ref exp_arch) = ep.expected_archive_sha256
                && bundle
                    .paired_archive_sha256
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(exp_arch))
            {
                ep.verified_archive_sha256 = Some(exp_arch.clone());
            }
            if let Some(ref exp_bun) = ep.expected_bundle_sha256
                && bundle_sha256.eq_ignore_ascii_case(exp_bun)
            {
                ep.verified_bundle_sha256 = Some(bundle_sha256.clone());
            }
            if (ep.expected_archive_sha256.is_some() || ep.expected_bundle_sha256.is_some())
                && ep.expected_archive_sha256.as_ref() == ep.verified_archive_sha256.as_ref()
                && ep.expected_bundle_sha256.as_ref() == ep.verified_bundle_sha256.as_ref()
            {
                ep.suspended_reason = None;
            }
        }
    } else if let Some(ref cli_arch) = opts.expected_archive_sha256 {
        outcome.merged_ruleset.expected_pairing = Some(ExpectedBundlePairing {
            expected_archive_sha256: Some(cli_arch.clone()),
            expected_bundle_sha256: Some(bundle_sha256.clone()),
            verified_archive_sha256: Some(cli_arch.clone()),
            verified_bundle_sha256: Some(bundle_sha256.clone()),
            suspended_reason: None,
        });
    }

    let merged_rules_sha = sha256::hex_bytes(&serde_json::to_vec(&outcome.merged_ruleset)?);
    let plan_payload = serde_json::json!({
        "schema": "constant-brain-rules-import-plan/v2",
        "bundle_sha256": &bundle_sha256,
        "plaintext_sha256": &plaintext_sha256,
        "pre_generation_sha256": &pre_generation_sha256,
        "merged_rules_sha": merged_rules_sha,
        "pairing_verified": pairing_verified,
    });
    let plan_sha256 = sha256::hex_bytes(plan_payload.to_string().as_bytes());

    let report = RulesImportPlanReport {
        schema: "constant-brain-rules-import/v1".to_string(),
        bundle_path: opts.bundle_path.display().to_string(),
        bundle_sha256,
        plaintext_sha256,
        source_origin_id: bundle.source_origin_id,
        paired_archive_sha256: bundle.paired_archive_sha256,
        pairing_verified,
        self_contained_brain_archive: false,
        sender_trusted,
        dry_run: true,
        applied: false,
        pre_generation_sha256,
        plan_sha256,
        added_pending_rules: outcome.added_pending_rules.clone(),
        unchanged_rules: outcome.unchanged_rules,
        honored_withdrawals: outcome.honored_withdrawals.clone(),
        newly_withdrawn_local_rules: outcome.newly_withdrawn_local_rules.clone(),
        quarantined_missing_ancestry: outcome.quarantined_missing_ancestry.clone(),
        requires_local_rebind: outcome.requires_local_rebind.clone(),
        concurrent_fork_rules: outcome.concurrent_fork_rules.clone(),
    };
    Ok((report, outcome))
}

/// Preview (default read-only) or apply a verified encrypted `.crules` bundle into the single-file
/// canonical local ruleset store (`~/.constant/brain/rules.json`).
pub fn import_rules_bundle(opts: &RulesImportOptions) -> Result<RulesImportPlanReport> {
    let paths = RuntimePaths::discover()?;
    if !opts.apply {
        let (report, _) = build_import_plan(&paths, opts)?;
        return Ok(report);
    }

    if !opts.trust && opts.expected_sha256.is_none() {
        bail!(
            "`constant brain rules import --apply` requires explicit sender trust via `--trust` or `--expected-sha256 <64-hex>`"
        );
    }
    let approved = opts
        .approve_plan
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(approved_sha) = approved else {
        let (preview, _) = build_import_plan(&paths, opts)?;
        bail!(
            "`constant brain rules import --apply` requires explicit `--approve-plan {}` after reviewing the preview",
            preview.plan_sha256
        );
    };
    if !is_hex_sha256(approved_sha) {
        bail!("invalid `--approve-plan` digest `{approved_sha}` (expected 64 hex chars)");
    }

    let _lock = BrainRulesLock::acquire(&paths.constant_home)?;
    let (mut live_report, outcome) = build_import_plan(&paths, opts)?;
    if !live_report.plan_sha256.eq_ignore_ascii_case(approved_sha) {
        bail!(
            "rules import plan_sha256 mismatch (approved {approved_sha}, live {}): local rules store or bundle drifted since preview; re-run preview before applying",
            live_report.plan_sha256
        );
    }

    commit_canonical_rules_locked(&paths.constant_home, &outcome.merged_ruleset)?;
    live_report.dry_run = false;
    live_report.applied = true;
    Ok(live_report)
}

/// Explicitly approve a `PendingAcceptance` rule revision on THIS machine (never auto-promoted on
/// import). Validates the **prospective** accepted lifecycle state so a withdrawal arriving before
/// a pending record ALWAYS blocks approval, and refuses quarantined, `status == Withdrawn`,
/// `EvidenceOnly`, or unresolved `requires_local_rebind` revisions.
pub fn approve_local_rule(
    rule_id: &str,
    revision_id: &str,
    expected_scope_digest: Option<&str>,
    rebind_pin_path: Option<&Path>,
    clear_pin: bool,
) -> Result<ScopedRuleRecord> {
    let paths = RuntimePaths::discover()?;
    let _lock = BrainRulesLock::acquire(&paths.constant_home)?;
    let mut ruleset = load_canonical_rules_readonly(&paths.constant_home)?;

    if ruleset
        .quarantined
        .iter()
        .any(|q| q.rule_id == rule_id && q.revision_id == revision_id)
    {
        bail!(
            "refusing to approve quarantined rule `{rule_id}@{revision_id}`: missing causal ancestry"
        );
    }

    let idx = ruleset
        .rules
        .iter()
        .position(|r| r.rule_id == rule_id && r.revision_id == revision_id)
        .with_context(|| {
            format!("rule `{rule_id}@{revision_id}` not found in canonical rules store")
        })?;

    if ruleset.rules[idx].authority == RuleAuthority::EvidenceOnly {
        bail!(
            "refusing to approve `evidence_only` record `{rule_id}@{revision_id}`; historical conversation evidence alone cannot be promoted directly without authored scope"
        );
    }
    if ruleset.rules[idx].status == RuleLifecycleStatus::Withdrawn {
        bail!(
            "refusing to approve withdrawn rule `{rule_id}@{revision_id}` (`status == withdrawn`)"
        );
    }

    // Prospective approval validation: simulate promoting this revision to `Accepted` and evaluate
    // the full causal lifecycle BEFORE mutating disk so prior withdrawals ALWAYS reject approval!
    let mut prospective = ruleset.clone();
    prospective.rules[idx].authority = RuleAuthority::Accepted;
    let prospective_lc = resolve_causal_lifecycle(&prospective);
    let key = (rule_id.to_string(), revision_id.to_string());
    if let Some(why) = prospective_lc.withdrawn_revisions.get(&key) {
        bail!("refusing to approve withdrawn rule `{rule_id}@{revision_id}` ({why})");
    }

    if let Some(exp_sd) = expected_scope_digest {
        let actual = ruleset.rules[idx].scope_digest();
        if !actual.eq_ignore_ascii_case(exp_sd) {
            bail!(
                "scope_digest mismatch for `{rule_id}@{revision_id}` (expected `{exp_sd}`, live `{actual}`)"
            );
        }
    }

    if ruleset.rules[idx].requires_local_rebind && rebind_pin_path.is_none() && !clear_pin {
        bail!(
            "rule `{rule_id}@{revision_id}` had its source_pin stripped on export and requires local `--rebind-pin <path>` (or explicit `--clear-pin`) before approval"
        );
    }

    if let Some(pin_p) = rebind_pin_path {
        let (sha, _) = hash_regular_file_no_follow(pin_p)
            .with_context(|| format!("failed hashing local pin file {}", pin_p.display()))?;
        let canon = fs::canonicalize(pin_p)
            .with_context(|| format!("failed canonicalizing local pin file {}", pin_p.display()))?;
        ruleset.rules[idx].source_pin = Some(SourceFilePin {
            path: canon.display().to_string(),
            expected_sha256: sha,
        });
        ruleset.rules[idx].requires_local_rebind = false;
    } else if clear_pin {
        ruleset.rules[idx].source_pin = None;
        ruleset.rules[idx].requires_local_rebind = false;
    }

    ruleset.rules[idx].authority = RuleAuthority::Accepted;
    let updated = ruleset.rules[idx].clone();
    commit_canonical_rules_locked(&paths.constant_home, &ruleset)?;
    Ok(updated)
}

/// Record a durable monotonic local withdrawal for `rule_id` (optionally scoped to specific
/// `revisions`). Acquires `.rules.lock` and commits atomically via single-file `rules.json`.
pub fn withdraw_local_rule(
    rule_id: &str,
    revisions: Vec<String>,
    reason: Option<String>,
) -> Result<RuleWithdrawal> {
    let paths = RuntimePaths::discover()?;
    withdraw_local_rule_at(&paths.constant_home, rule_id, revisions, reason)
}

pub(crate) fn withdraw_local_rule_at(
    constant_home: &Path,
    rule_id: &str,
    revisions: Vec<String>,
    reason: Option<String>,
) -> Result<RuleWithdrawal> {
    if rule_id.trim().is_empty() {
        bail!("`--rule` must not be empty");
    }
    let _lock = BrainRulesLock::acquire(constant_home)?;
    let mut ruleset = load_canonical_rules_readonly(constant_home)?;

    let mut revs_sorted = revisions;
    revs_sorted.sort();
    revs_sorted.dedup();
    let id_seed = format!(
        "wd:{}:{}:{}",
        rule_id.trim(),
        revs_sorted.join(","),
        reason.as_deref().unwrap_or("")
    );
    let withdrawal_id = format!("wd-{}", &sha256::hex_bytes(id_seed.as_bytes())[..16]);
    let wd = RuleWithdrawal {
        withdrawal_id: withdrawal_id.clone(),
        rule_id: rule_id.trim().to_string(),
        withdrawn_revisions: revs_sorted,
        authority: RuleAuthority::Accepted,
        reason,
    };
    scan_withdrawal_for_secrets_and_local_paths(&wd, true)?;

    if !ruleset
        .withdrawals
        .iter()
        .any(|existing| existing.withdrawal_id == withdrawal_id)
    {
        ruleset.withdrawals.push(wd.clone());
        commit_canonical_rules_locked(constant_home, &ruleset)?;
    }
    Ok(wd)
}

/// Read-only status summary of the canonical local ruleset store.
pub fn rules_store_status() -> Result<RulesStatusReport> {
    let paths = RuntimePaths::discover()?;
    let ruleset = load_canonical_rules_readonly(&paths.constant_home)?;
    let generation_sha256 = rules_store_generation_sha256(&paths.constant_home)?;
    let lc = resolve_causal_lifecycle(&ruleset);

    let mut accepted = 0usize;
    let mut pending = 0usize;
    let mut evidence_only = 0usize;
    let mut withdrawn = 0usize;
    let mut requires_rebind_count = 0usize;
    for r in &ruleset.rules {
        let key = (r.rule_id.clone(), r.revision_id.clone());
        if lc.withdrawn_revisions.contains_key(&key) {
            withdrawn += 1;
        }
        if r.requires_local_rebind {
            requires_rebind_count += 1;
        }
        match r.authority {
            RuleAuthority::Accepted => accepted += 1,
            RuleAuthority::PendingAcceptance => pending += 1,
            RuleAuthority::EvidenceOnly => evidence_only += 1,
        }
    }
    let suspension_reason = ruleset
        .expected_pairing
        .as_ref()
        .and_then(ExpectedBundlePairing::suspension_reason);

    Ok(RulesStatusReport {
        schema: "constant-brain-rules-status/v1".to_string(),
        rules_path: canonical_rules_path(&paths.constant_home)
            .display()
            .to_string(),
        generation_sha256,
        total_rules: ruleset.rules.len(),
        accepted_rules: accepted,
        pending_acceptance_rules: pending,
        evidence_only_rules: evidence_only,
        withdrawn_rules: withdrawn,
        total_withdrawals: ruleset.withdrawals.len(),
        quarantined_count: ruleset.quarantined.len(),
        requires_rebind_count,
        delivery_suspended: suspension_reason.is_some(),
        suspension_reason,
        concurrent_fork_rules: lc.concurrent_heads_by_rule.keys().cloned().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brain::select::{RuleCondition, RuleScope};

    fn make_rule(rule_id: &str, rev: &str, stmt: &str, replaces: Vec<&str>) -> ScopedRuleRecord {
        ScopedRuleRecord {
            rule_id: rule_id.to_string(),
            revision_id: rev.to_string(),
            replaces_revisions: replaces.into_iter().map(str::to_string).collect(),
            authority: RuleAuthority::Accepted,
            status: RuleLifecycleStatus::Active,
            statement: stmt.to_string(),
            scope: RuleScope::Global,
            condition: RuleCondition {
                label: Some("Invoices".to_string()),
                task_terms: vec!["invoice".to_string()],
                ..Default::default()
            },
            exceptions: Vec::new(),
            evidence: Vec::new(),
            source_pin: None,
            requires_local_rebind: false,
            recorded_at: None,
        }
    }

    #[test]
    fn causal_merge_enforces_pending_approval_monotonic_withdrawals_cycles_duplicates_and_quarantine()
     {
        let local = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule("rounding", "v1", "Use half-up rounding.", vec![])],
            withdrawals: Vec::new(),
            ..Default::default()
        };

        let incoming = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![
                make_rule("spelling", "v1", "Use American spelling.", vec![]),
                make_rule("orphan", "v2", "Use strict mode.", vec!["v0"]),
            ],
            withdrawals: vec![RuleWithdrawal {
                withdrawal_id: "wd-round-1".to_string(),
                rule_id: "rounding".to_string(),
                withdrawn_revisions: vec!["v1".to_string()],
                authority: RuleAuthority::Accepted,
                reason: Some("retired policy".to_string()),
            }],
            ..Default::default()
        };
        let mut stripped = BTreeSet::new();
        stripped.insert(("spelling".to_string(), "v1".to_string()));
        let merged = merge_rulesets_causal(&local, &incoming, &stripped, "peer-a")
            .expect("merge must succeed");

        assert_eq!(merged.added_pending_rules, vec!["spelling@v1"]);
        assert_eq!(merged.quarantined_missing_ancestry, vec!["orphan@v2"]);
        assert_eq!(merged.newly_withdrawn_local_rules, vec!["rounding@v1"]);
        assert_eq!(merged.requires_local_rebind, vec!["spelling@v1"]);
        let sp = merged
            .merged_ruleset
            .rules
            .iter()
            .find(|r| r.rule_id == "spelling")
            .unwrap();
        assert_eq!(sp.authority, RuleAuthority::PendingAcceptance);
        assert!(sp.requires_local_rebind);
        assert!(
            !merged
                .merged_ruleset
                .rules
                .iter()
                .any(|r| r.rule_id == "orphan"),
            "quarantined rule must never enter active rules!"
        );

        // Quarantined identity MUST NOT accept a mutated body after parent arrives!
        let parent_arrives = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule("orphan", "v0", "Use lenient mode.", vec![])],
            ..Default::default()
        };
        let with_parent = merge_rulesets_causal(
            &merged.merged_ruleset,
            &parent_arrives,
            &BTreeSet::new(),
            "peer-a",
        )
        .unwrap();
        let mutated_child = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule(
                "orphan",
                "v2",
                "Use completely different text.",
                vec!["v0"],
            )],
            ..Default::default()
        };
        assert!(
            merge_rulesets_causal(
                &with_parent.merged_ruleset,
                &mutated_child,
                &BTreeSet::new(),
                "peer-evil",
            )
            .is_err(),
            "quarantined composite identity MUST NOT change body!"
        );

        // Original child body succeeds cleanly after parent arrives!
        let orig_child = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule("orphan", "v2", "Use strict mode.", vec!["v0"])],
            ..Default::default()
        };
        let admitted = merge_rulesets_causal(
            &with_parent.merged_ruleset,
            &orig_child,
            &BTreeSet::new(),
            "peer-a",
        )
        .unwrap();
        assert!(admitted.merged_ruleset.quarantined.is_empty());
        assert_eq!(admitted.added_pending_rules, vec!["orphan@v2"]);

        // Replaying an older bundle WITHOUT the withdrawal MUST NOT revive rounding@v1 or approval!
        let stale_replay = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![
                make_rule("rounding", "v1", "Use half-up rounding.", vec![]),
                make_rule("spelling", "v1", "Use American spelling.", vec![]),
            ],
            ..Default::default()
        };
        let after_replay = merge_rulesets_causal(
            &merged.merged_ruleset,
            &stale_replay,
            &BTreeSet::new(),
            "stale-peer",
        )
        .expect("replay must be idempotent");
        assert_eq!(after_replay.merged_ruleset.withdrawals.len(), 1);
        let sp_after = after_replay
            .merged_ruleset
            .rules
            .iter()
            .find(|r| r.rule_id == "spelling")
            .unwrap();
        assert_eq!(sp_after.authority, RuleAuthority::PendingAcceptance);

        // Trusted status==Withdrawn successor MUST synthesize a durable withdrawal retiring local v1!
        let mut wd_succ = make_rule("rounding", "v2", "Use half-up rounding.", vec!["v1"]);
        wd_succ.status = RuleLifecycleStatus::Withdrawn;
        let status_wd_bundle = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![wd_succ],
            ..Default::default()
        };
        let retired =
            merge_rulesets_causal(&local, &status_wd_bundle, &BTreeSet::new(), "peer-wd").unwrap();
        assert_eq!(retired.newly_withdrawn_local_rules, vec!["rounding@v1"]);
        assert!(!retired.merged_ruleset.withdrawals.is_empty());

        // Inconsistent duplicate & causal cycle MUST fail closed!
        let bad_dup = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule("rounding", "v1", "Use floor rounding.", vec![])],
            ..Default::default()
        };
        assert!(merge_rulesets_causal(&local, &bad_dup, &BTreeSet::new(), "bad-peer").is_err());

        let cyclic = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![
                make_rule("cyc", "c1", "Use YAML.", vec!["c2"]),
                make_rule("cyc", "c2", "Use TOML.", vec!["c1"]),
            ],
            ..Default::default()
        };
        assert!(merge_rulesets_causal(&local, &cyclic, &BTreeSet::new(), "cyc-peer").is_err());

        // Foreign `source_pin` in incoming bundle MUST fail closed!
        let mut with_pin = make_rule("pinned", "v1", "Use tabs.", vec![]);
        with_pin.source_pin = Some(SourceFilePin {
            path: "/Users/alice/rules.md".to_string(),
            expected_sha256: "a".repeat(64),
        });
        let bad_pin = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![with_pin],
            ..Default::default()
        };
        assert!(merge_rulesets_causal(&local, &bad_pin, &BTreeSet::new(), "pin-peer").is_err());
    }

    #[test]
    fn single_generation_commit_is_atomic_across_fault_before_rename() {
        let root =
            std::env::temp_dir().join(format!("constant-rules-atomic-{}", uuid::Uuid::new_v4()));
        let constant_home = root.join(".constant");
        let initial = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule("r1", "v1", "Initial rule.", vec![])],
            ..Default::default()
        };
        commit_canonical_rules_locked(&constant_home, &initial).unwrap();
        let before_bytes = fs::read(canonical_rules_path(&constant_home)).unwrap();

        let mut next = initial.clone();
        let mut pending = make_rule("r2", "v1", "Pending pinned rule.", vec![]);
        pending.authority = RuleAuthority::PendingAcceptance;
        pending.requires_local_rebind = true;
        next.rules.push(pending);

        // Fault BEFORE single atomic rename leaves prior `rules.json` byte-exact intact!
        assert!(commit_canonical_rules_locked_impl(&constant_home, &next, Some(()),).is_err());
        assert_eq!(
            fs::read(canonical_rules_path(&constant_home)).unwrap(),
            before_bytes
        );

        // Successful single atomic rename commits rules + rebind obligation in ONE file!
        commit_canonical_rules_locked(&constant_home, &next).unwrap();
        assert!(!legacy_rules_state_path(&constant_home).exists());
        let loaded = load_canonical_rules_readonly(&constant_home).unwrap();
        let r2 = loaded.rules.iter().find(|r| r.rule_id == "r2").unwrap();
        assert!(r2.requires_local_rebind);

        let _ = fs::remove_dir_all(&root);
    }
}
