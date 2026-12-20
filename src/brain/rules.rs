//! Phase 3 Milestone 3 (M3-B): Canonical causal ruleset store (`~/.constant/brain/rules.json`),
//! encrypted versioned portable rules bundles (`.crules`), causal merge engine, explicit local
//! approval & withdrawal verbs, and optional `.cbrain` archive-digest pairing verification.
//!
//! Architectural guarantees:
//! - Keeps Phase 2's `.cbrain` format and `unpack.rs` transaction journal 100% frozen.
//! - Uses ONE canonical causal merge implementation (`merge_rulesets_causal`) with composite
//!   `(rule_id, revision_id)` identities, cycle rejection, inconsistent-duplicate rejection,
//!   missing-ancestry quarantine, concurrent fork preservation (zero wall-clock tiebreak), and
//!   monotonic durable withdrawal union.
//! - Separates transport trust (`--trust` / `--expected-sha256`) from local approval on THIS
//!   machine: newly imported rules ALWAYS land as `PendingAcceptance` until explicitly approved
//!   locally, while trusted withdrawals take immediate effect (including on previously imported
//!   records) and replaying older bundles can NEVER resurrect withdrawals or approvals.
//! - Never exports raw local `source_pin` paths, absolute machine paths, credentials, or raw
//!   transcripts; stripped pins are tracked in `requires_rebind` so receivers must rebind locally.
//! - Reuses Constant's PQ `age` transport primitives (`archive.rs`), exclusive `flock` locking
//!   (`.rules.lock`), generation verification under lock, and atomic temp+fsync+rename commits.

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
    BRAIN_RULESET_SCHEMA, BrainRulesetV1, RuleAuthority, RuleWithdrawal, ScopedRuleRecord,
    SourceFilePin, resolve_causal_lifecycle,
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

pub fn canonical_rules_state_path(constant_home: &Path) -> PathBuf {
    constant_home.join("brain").join("rules-state.json")
}

/// Exclusive process-wide lock (`~/.constant/brain/.rules.lock`) protecting canonical ruleset
/// store mutations and generation checks.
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
    /// Composite `(rule_id, revision_id)` keys whose foreign `source_pin` was stripped on export;
    /// local approval requires explicit `--rebind-pin <path>` or `--clear-pin`.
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
    /// during export and therefore require explicit local rebinding before approval.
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
    pub merged_state: RulesStoreStateV1,
    pub added_pending_rules: Vec<String>,
    pub unchanged_rules: usize,
    pub honored_withdrawals: Vec<String>,
    pub newly_withdrawn_local_rules: Vec<String>,
    pub quarantined_missing_ancestry: Vec<String>,
    pub requires_local_rebind: Vec<String>,
    pub concurrent_fork_rules: Vec<String>,
}

/// Read-only generation SHA-256 across canonical `rules.json` and `rules-state.json`.
pub fn rules_store_generation_sha256(constant_home: &Path) -> Result<String> {
    let rules_p = canonical_rules_path(constant_home);
    let state_p = canonical_rules_state_path(constant_home);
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
    let state_tag = match fs::symlink_metadata(&state_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent".to_string(),
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", state_p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular rules state {}",
                    state_p.display()
                );
            }
            let bytes = read_regular_bounded_no_follow(&state_p, MAX_RULES_STORE_BYTES)?;
            sha256::hex_bytes(&bytes)
        }
    };
    Ok(sha256::hex_bytes(
        format!("rules-gen/v1:{rules_tag}:{state_tag}").as_bytes(),
    ))
}

/// Strictly read-only loader for the canonical ruleset store (never creates `~/.constant`).
pub fn load_canonical_rules_readonly(
    constant_home: &Path,
) -> Result<(BrainRulesetV1, RulesStoreStateV1)> {
    let rules_p = canonical_rules_path(constant_home);
    let rules = match fs::symlink_metadata(&rules_p) {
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
    let state_p = canonical_rules_state_path(constant_home);
    let state = match fs::symlink_metadata(&state_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RulesStoreStateV1::default(),
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", state_p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular rules state {}",
                    state_p.display()
                );
            }
            let raw = read_regular_bounded_no_follow(&state_p, MAX_RULES_STORE_BYTES)?;
            let st: RulesStoreStateV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", state_p.display()))?;
            if st.schema != RULES_STORE_STATE_SCHEMA {
                bail!(
                    "unexpected rules store state schema `{}` in {}",
                    st.schema,
                    state_p.display()
                );
            }
            st
        }
    };
    Ok((rules, state))
}

fn commit_canonical_rules_locked(
    constant_home: &Path,
    ruleset: &BrainRulesetV1,
    state: &RulesStoreStateV1,
) -> Result<()> {
    let brain_dir = constant_home.join("brain");
    create_private_dir_0700(&brain_dir)?;
    let rules_bytes = serde_json::to_vec_pretty(ruleset)?;
    let state_bytes = serde_json::to_vec_pretty(state)?;
    write_atomic_file_mode(
        &canonical_rules_path(constant_home),
        &rules_bytes,
        0o600,
        true,
    )?;
    write_atomic_file_mode(
        &canonical_rules_state_path(constant_home),
        &state_bytes,
        0o600,
        true,
    )?;
    Ok(())
}

/// Check read-only whether canonical rule delivery is currently suspended due to an unverified,
/// stale, or mismatched expected archive/bundle pairing.
pub fn check_rules_delivery_suspension(constant_home: &Path) -> Result<Option<String>> {
    let (_, state) = load_canonical_rules_readonly(constant_home)?;
    Ok(state
        .expected_pairing
        .as_ref()
        .and_then(ExpectedBundlePairing::suspension_reason))
}

/// Set an explicit expected archive/bundle pairing on the receiving machine. Until a verified
/// matching bundle is imported, rule delivery stays suspended fail-closed.
pub fn set_expected_bundle_pairing(
    constant_home: &Path,
    expected_archive_sha256: Option<String>,
    expected_bundle_sha256: Option<String>,
    suspended_reason: Option<String>,
) -> Result<RulesStoreStateV1> {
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
    let (rules, mut state) = load_canonical_rules_readonly(constant_home)?;
    state.expected_pairing = Some(ExpectedBundlePairing {
        expected_archive_sha256: expected_archive_sha256.map(|s| s.to_ascii_lowercase()),
        expected_bundle_sha256: expected_bundle_sha256.map(|s| s.to_ascii_lowercase()),
        verified_archive_sha256: None,
        verified_bundle_sha256: None,
        suspended_reason,
    });
    commit_canonical_rules_locked(constant_home, &rules, &state)?;
    Ok(state)
}

/// Canonical portable content digest of a `ScopedRuleRecord` covering every semantic & causal
/// field EXCEPT machine-local `source_pin`, local `authority`, and informational `recorded_at`.
/// Used to detect inconsistent duplicate definitions for the same `(rule_id, revision_id)`.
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

/// ONE canonical causal merge engine for `BrainRulesetV1` + `RulesStoreStateV1`.
///
/// Enforces:
/// - Composite `(rule_id, revision_id)` identities throughout.
/// - Fail-closed rejection of inconsistent duplicate revisions, inconsistent duplicate
///   withdrawals, cycles in `replaces_revisions`, secrets, machine-local paths, and foreign
///   `source_pin`s.
/// - Missing-ancestry quarantine (revisions citing absent parents never silently activate).
/// - Strict separation of transport trust vs local approval: newly imported rules ALWAYS enter
///   as `PendingAcceptance` (or stay `EvidenceOnly`), never auto-approved.
/// - Monotonic union of trusted withdrawals (`authority == Accepted`): takes immediate effect
///   including on previously imported/accepted local rules, and older replays NEVER revive
///   withdrawn rules or approvals.
pub fn merge_rulesets_causal(
    local: &BrainRulesetV1,
    local_state: &RulesStoreStateV1,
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

    // 1. Validate & index local rules/withdrawals.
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

    // 2. Validate incoming rules & withdrawals (strict: no secrets, no raw local paths, no foreign pins).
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
        // Only trusted (`Accepted`) withdrawals take causal effect on the destination store.
        if w.authority == RuleAuthority::Accepted {
            honored_withdrawals.push(w.withdrawal_id.clone());
            withdrawals_by_id.insert(w.withdrawal_id.clone(), w.clone());
        }
    }

    // 3. Cycle check over union of local + incoming revisions BEFORE any promotion.
    let mut all_candidates: Vec<ScopedRuleRecord> = local_by_key.values().cloned().collect();
    for (k, r) in &incoming_by_key {
        if !local_by_key.contains_key(k) {
            all_candidates.push(r.clone());
        }
    }
    detect_revision_cycles(&all_candidates)?;

    // 4. Missing-ancestry quarantine fixpoint over newly arriving revisions.
    //    Any incoming revision citing a parent absent from BOTH local rules AND valid non-quarantined
    //    incoming revisions is quarantined (never activated into `merged.rules`).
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

    // 5. Merge rules: local rules preserve their exact local authority; newly admitted incoming
    //    rules ALWAYS start at `PendingAcceptance` (or stay `EvidenceOnly`), never auto-approved!
    let mut merged_rules_map = local_by_key.clone();
    let mut added_pending_rules: Vec<String> = Vec::new();
    let mut unchanged_rules: usize = 0;

    let mut rebind_set: BTreeSet<(String, String)> =
        local_state.requires_rebind.iter().cloned().collect();
    let mut newly_rebind: Vec<String> = Vec::new();

    for (k, inc) in &incoming_by_key {
        if quarantined_incoming.contains_key(k) {
            continue;
        }
        if merged_rules_map.contains_key(k) {
            // Identical revision already present locally: never resurrect approval or clobber pin!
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
        if incoming_stripped_pins.contains(k) {
            rebind_set.insert(k.clone());
            newly_rebind.push(format!("{}@{}", k.0, k.1));
        }
        added_pending_rules.push(format!("{}@{}", k.0, k.1));
        merged_rules_map.insert(k.clone(), imported);
    }

    // Update quarantine list: keep previously quarantined entries unless now admitted into
    // `merged_rules_map`, and append/update newly quarantined missing-ancestry entries.
    let mut quarantined_map: BTreeMap<(String, String), QuarantinedRuleEntry> = BTreeMap::new();
    for q in &local_state.quarantined {
        let k = (q.rule_id.clone(), q.revision_id.clone());
        if !merged_rules_map.contains_key(&k) {
            quarantined_map.insert(k, q.clone());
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
    };

    // Determine which previously non-withdrawn local rules became withdrawn by this merge, and
    // which rules now have concurrent divergent heads.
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

    let merged_state = RulesStoreStateV1 {
        schema: RULES_STORE_STATE_SCHEMA.to_string(),
        quarantined: quarantined_map.into_values().collect(),
        requires_rebind: rebind_set.into_iter().collect(),
        expected_pairing: local_state.expected_pairing.clone(),
    };

    Ok(CausalMergeOutcome {
        merged_ruleset,
        merged_state,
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
/// `.crules` bundle (`constant-brain-rules-bundle/v1`). Never exports raw local `source_pin`s,
/// absolute machine paths, credentials, or raw transcripts.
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
        load_canonical_rules_readonly(&paths.constant_home)?.0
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
        if clean.source_pin.take().is_some() {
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
) -> Result<(RulesImportPlanReport, CausalMergeOutcome, RulesStoreStateV1)> {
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

    let (local_rules, local_state) = load_canonical_rules_readonly(&paths.constant_home)?;
    let pre_generation_sha256 = rules_store_generation_sha256(&paths.constant_home)?;

    // Verify optional archive-digest pairing (both CLI-supplied AND persisted expected pairing).
    let expected_arch_eff: Option<String> = opts.expected_archive_sha256.clone().or_else(|| {
        local_state
            .expected_pairing
            .as_ref()
            .and_then(|p| p.expected_archive_sha256.clone())
    });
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

    if let Some(ref ep) = local_state.expected_pairing
        && let Some(ref exp_bun) = ep.expected_bundle_sha256
        && !bundle_sha256.eq_ignore_ascii_case(exp_bun)
    {
        bail!(
            "rules bundle digest `{bundle_sha256}` does not match expected bundle digest `{exp_bun}`; rule delivery remains suspended"
        );
    }

    let stripped_set: BTreeSet<(String, String)> =
        bundle.stripped_source_pins.iter().cloned().collect();
    let src_lbl = bundle
        .source_origin_id
        .as_deref()
        .map(|o| format!("origin:{o}"))
        .unwrap_or_else(|| format!("bundle:{}", &bundle_sha256[..12]));

    let mut outcome = merge_rulesets_causal(
        &local_rules,
        &local_state,
        &bundle.ruleset,
        &stripped_set,
        &src_lbl,
    )?;

    // If a local expected pairing existed and this bundle matched it, mark pairing verified.
    if let Some(ref mut ep) = outcome.merged_state.expected_pairing {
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

    let merged_rules_sha = sha256::hex_bytes(&serde_json::to_vec(&outcome.merged_ruleset)?);
    let merged_state_sha = sha256::hex_bytes(&serde_json::to_vec(&outcome.merged_state)?);
    let plan_payload = serde_json::json!({
        "schema": "constant-brain-rules-import-plan/v1",
        "bundle_sha256": &bundle_sha256,
        "plaintext_sha256": &plaintext_sha256,
        "pre_generation_sha256": &pre_generation_sha256,
        "merged_rules_sha": merged_rules_sha,
        "merged_state_sha": merged_state_sha,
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
    let next_state = outcome.merged_state.clone();
    Ok((report, outcome, next_state))
}

/// Preview (default read-only) or apply a verified encrypted `.crules` bundle into the canonical
/// local ruleset store (`~/.constant/brain/rules.json`).
pub fn import_rules_bundle(opts: &RulesImportOptions) -> Result<RulesImportPlanReport> {
    let paths = RuntimePaths::discover()?;
    if !opts.apply {
        let (report, _, _) = build_import_plan(&paths, opts)?;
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
        let (preview, _, _) = build_import_plan(&paths, opts)?;
        bail!(
            "`constant brain rules import --apply` requires explicit `--approve-plan {}` after reviewing the preview",
            preview.plan_sha256
        );
    };
    if !is_hex_sha256(approved_sha) {
        bail!("invalid `--approve-plan` digest `{approved_sha}` (expected 64 hex chars)");
    }

    let _lock = BrainRulesLock::acquire(&paths.constant_home)?;
    let (mut live_report, outcome, next_state) = build_import_plan(&paths, opts)?;
    if !live_report.plan_sha256.eq_ignore_ascii_case(approved_sha) {
        bail!(
            "rules import plan_sha256 mismatch (approved {approved_sha}, live {}): local rules store or bundle drifted since preview; re-run preview before applying",
            live_report.plan_sha256
        );
    }

    commit_canonical_rules_locked(&paths.constant_home, &outcome.merged_ruleset, &next_state)?;
    live_report.dry_run = false;
    live_report.applied = true;
    Ok(live_report)
}

/// Explicitly approve a `PendingAcceptance` rule revision on THIS machine (never auto-promoted on
/// import). Refuses withdrawn, quarantined, or unbound stripped-pin rules unless rebound/cleared.
pub fn approve_local_rule(
    rule_id: &str,
    revision_id: &str,
    expected_scope_digest: Option<&str>,
    rebind_pin_path: Option<&Path>,
    clear_pin: bool,
) -> Result<ScopedRuleRecord> {
    let paths = RuntimePaths::discover()?;
    let _lock = BrainRulesLock::acquire(&paths.constant_home)?;
    let (mut ruleset, mut state) = load_canonical_rules_readonly(&paths.constant_home)?;

    if state
        .quarantined
        .iter()
        .any(|q| q.rule_id == rule_id && q.revision_id == revision_id)
    {
        bail!(
            "refusing to approve quarantined rule `{rule_id}@{revision_id}`: missing causal ancestry"
        );
    }
    let lc = resolve_causal_lifecycle(&ruleset);
    let key = (rule_id.to_string(), revision_id.to_string());
    if let Some(why) = lc.withdrawn_revisions.get(&key) {
        bail!("refusing to approve withdrawn rule `{rule_id}@{revision_id}` ({why})");
    }

    let idx = ruleset
        .rules
        .iter()
        .position(|r| r.rule_id == rule_id && r.revision_id == revision_id)
        .with_context(|| {
            format!("rule `{rule_id}@{revision_id}` not found in canonical rules store")
        })?;

    if let Some(exp_sd) = expected_scope_digest {
        let actual = ruleset.rules[idx].scope_digest();
        if !actual.eq_ignore_ascii_case(exp_sd) {
            bail!(
                "scope_digest mismatch for `{rule_id}@{revision_id}` (expected `{exp_sd}`, live `{actual}`)"
            );
        }
    }

    let needs_rebind = state.requires_rebind.iter().any(|k| k == &key);
    if needs_rebind && rebind_pin_path.is_none() && !clear_pin {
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
        state.requires_rebind.retain(|k| k != &key);
    } else if clear_pin {
        ruleset.rules[idx].source_pin = None;
        state.requires_rebind.retain(|k| k != &key);
    }

    if ruleset.rules[idx].authority == RuleAuthority::EvidenceOnly {
        bail!(
            "refusing to approve `evidence_only` record `{rule_id}@{revision_id}`; historical conversation evidence alone cannot be promoted directly without authored scope"
        );
    }
    ruleset.rules[idx].authority = RuleAuthority::Accepted;
    let updated = ruleset.rules[idx].clone();
    commit_canonical_rules_locked(&paths.constant_home, &ruleset, &state)?;
    Ok(updated)
}

/// Record a durable monotonic local withdrawal for `rule_id` (optionally scoped to specific
/// `revisions`). Takes effect immediately and cannot be undone by replaying older bundles.
pub fn withdraw_local_rule(
    rule_id: &str,
    revisions: Vec<String>,
    reason: Option<String>,
) -> Result<RuleWithdrawal> {
    if rule_id.trim().is_empty() {
        bail!("`--rule` must not be empty");
    }
    let paths = RuntimePaths::discover()?;
    let _lock = BrainRulesLock::acquire(&paths.constant_home)?;
    let (mut ruleset, state) = load_canonical_rules_readonly(&paths.constant_home)?;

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
        commit_canonical_rules_locked(&paths.constant_home, &ruleset, &state)?;
    }
    Ok(wd)
}

/// Read-only status summary of the canonical local ruleset store.
pub fn rules_store_status() -> Result<RulesStatusReport> {
    let paths = RuntimePaths::discover()?;
    let (ruleset, state) = load_canonical_rules_readonly(&paths.constant_home)?;
    let generation_sha256 = rules_store_generation_sha256(&paths.constant_home)?;
    let lc = resolve_causal_lifecycle(&ruleset);

    let mut accepted = 0usize;
    let mut pending = 0usize;
    let mut evidence_only = 0usize;
    let mut withdrawn = 0usize;
    for r in &ruleset.rules {
        let key = (r.rule_id.clone(), r.revision_id.clone());
        if lc.withdrawn_revisions.contains_key(&key) {
            withdrawn += 1;
        }
        match r.authority {
            RuleAuthority::Accepted => accepted += 1,
            RuleAuthority::PendingAcceptance => pending += 1,
            RuleAuthority::EvidenceOnly => evidence_only += 1,
        }
    }
    let suspension_reason = state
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
        quarantined_count: state.quarantined.len(),
        requires_rebind_count: state.requires_rebind.len(),
        delivery_suspended: suspension_reason.is_some(),
        suspension_reason,
        concurrent_fork_rules: lc.concurrent_heads_by_rule.keys().cloned().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brain::select::{RuleCondition, RuleLifecycleStatus, RuleScope};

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
        };
        let local_state = RulesStoreStateV1::default();

        // 1. Incoming new rule enters PendingAcceptance (NOT Accepted); incoming trusted
        //    withdrawal for local rounding@v1 takes immediate effect!
        let incoming = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![
                make_rule("spelling", "v1", "Use American spelling.", vec![]),
                // Missing parent `v0` -> quarantined!
                make_rule("orphan", "v2", "Use strict mode.", vec!["v0"]),
            ],
            withdrawals: vec![RuleWithdrawal {
                withdrawal_id: "wd-round-1".to_string(),
                rule_id: "rounding".to_string(),
                withdrawn_revisions: vec!["v1".to_string()],
                authority: RuleAuthority::Accepted,
                reason: Some("retired policy".to_string()),
            }],
        };
        let mut stripped = BTreeSet::new();
        stripped.insert(("spelling".to_string(), "v1".to_string()));
        let merged = merge_rulesets_causal(&local, &local_state, &incoming, &stripped, "peer-a")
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
        assert!(
            !merged
                .merged_ruleset
                .rules
                .iter()
                .any(|r| r.rule_id == "orphan"),
            "quarantined rule must never enter active rules!"
        );

        // 2. Replaying an older bundle WITHOUT the withdrawal MUST NOT revive rounding@v1 or
        //    promote spelling@v1 to Accepted!
        let stale_replay = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![
                make_rule("rounding", "v1", "Use half-up rounding.", vec![]),
                make_rule("spelling", "v1", "Use American spelling.", vec![]),
            ],
            withdrawals: Vec::new(),
        };
        let after_replay = merge_rulesets_causal(
            &merged.merged_ruleset,
            &merged.merged_state,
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

        // 3. Inconsistent duplicate `(rounding, v1)` MUST fail closed!
        let bad_dup = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![make_rule("rounding", "v1", "Use floor rounding.", vec![])],
            withdrawals: Vec::new(),
        };
        assert!(
            merge_rulesets_causal(&local, &local_state, &bad_dup, &BTreeSet::new(), "bad-peer")
                .is_err()
        );

        // 4. Causal cycle (`c1 -> c2 -> c1`) MUST fail closed!
        let cyclic = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![
                make_rule("cyc", "c1", "Use YAML.", vec!["c2"]),
                make_rule("cyc", "c2", "Use TOML.", vec!["c1"]),
            ],
            withdrawals: Vec::new(),
        };
        assert!(
            merge_rulesets_causal(&local, &local_state, &cyclic, &BTreeSet::new(), "cyc-peer")
                .is_err()
        );

        // 5. Foreign `source_pin` in incoming bundle MUST fail closed!
        let mut with_pin = make_rule("pinned", "v1", "Use tabs.", vec![]);
        with_pin.source_pin = Some(SourceFilePin {
            path: "/Users/alice/rules.md".to_string(),
            expected_sha256: "a".repeat(64),
        });
        let bad_pin = BrainRulesetV1 {
            schema: BRAIN_RULESET_SCHEMA.to_string(),
            rules: vec![with_pin],
            withdrawals: Vec::new(),
        };
        assert!(
            merge_rulesets_causal(&local, &local_state, &bad_pin, &BTreeSet::new(), "pin-peer")
                .is_err()
        );
    }
}
