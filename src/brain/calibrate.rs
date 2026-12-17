//! Day-14 Address Calibration (`constant brain calibrate`) & Brain Status (`constant brain status`).
//!
//! Responsibilities:
//! - Matches locally cloned checkouts against parked scopes under
//!   `~/.constant/brain/pending/` using `RepoFingerprintV1` (`bindings.rs`).
//! - Never silently binds forks, shallow clones, unmapped SSH aliases, duplicate
//!   clones, or colliding Claude memory directories/slugs.
//! - On explicit local approval (`--scan <DIR> --approve` for unique
//!   high-confidence candidates, or `--bind <SCOPE_ID> <PATH>` for explicit
//!   manual binding), commits `~/.constant/bindings.json`, activates parked Tier 1
//!   Core memories through the exact same Day-7 consistency-group + transaction
//!   journal + baseline engine, rebinds & merges parked engrams (enforcing
//!   tombstones & permanent vetoes), and removes pending payloads ONLY after
//!   durable commit.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alembic::sha256;
use crate::brain::archive::{
    MemberKind, SANITIZER_VERSION, ScopeKind, create_private_dir_0700,
    ensure_no_symlink_components_under, hash_regular_file_no_follow,
    read_regular_bounded_no_follow, read_regular_owned_single_link_bounded_no_follow,
    unlink_in_dir_fd,
};
use crate::brain::bindings::{
    BindingMatchKind, BindingsStore, RepoBinding, RepoFingerprintV1, classify_binding_match,
    fingerprint_repo, git_common_dir,
};
use crate::brain::pack::RuntimePaths;
use crate::brain::tombstone::TombstoneIndex;
use crate::brain::unpack::{
    ArtifactBaseline, ArtifactBaselinesStore, BrainTxLock, ConflictRecord, CoreNativePlan,
    MAX_PENDING_MANIFEST_BYTES, PendingScopeManifest, SyncDecision, TRANSACTION_SCHEMA,
    TransactionJournal, TxFileOp, TxJournalEvent, TxState, apply_single_file_op_durable,
    check_claude_memory_truncation, evaluate_core_file_op, park_conflict_file,
    recover_incomplete_transactions, snapshot_state_file_for_rollback,
};
use crate::engram;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CalibrationCandidate {
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_id: String,
    pub scope_kind: ScopeKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_checkout: Option<String>,
    pub match_kind: String,
    pub reason: String,
    pub parked_files: usize,
    pub parked_engrams: usize,
    pub activated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingDispositionRecord {
    pub peer_id: String,
    pub scope_id: String,
    pub artifact_id: String,
    pub revision_sha256: String,
    pub decision: String,
    pub recorded_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CalibrateReport {
    pub schema: String,
    pub action: String,
    pub approved_count: usize,
    pub files_installed: usize,
    pub files_fast_forwarded: usize,
    pub files_noop_converged: usize,
    #[serde(default)]
    pub files_kept_local: usize,
    #[serde(default)]
    pub files_preserved_deletions: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_local_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_deletion_artifacts: Vec<String>,
    pub engrams_activated: usize,
    pub engrams_suppressed: usize,
    pub conflicts: Vec<ConflictRecord>,
    pub truncation_warnings: Vec<String>,
    pub candidates: Vec<CalibrationCandidate>,
    pub remaining_pending_scopes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrainStatusReport {
    pub schema: String,
    pub bindings_count: usize,
    pub remote_aliases_count: usize,
    pub baselines_count: usize,
    pub pending_scopes: Vec<PendingScopeSummary>,
    pub conflict_transfers: Vec<String>,
    pub reauth_checklist_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingScopeSummary {
    pub scope_id: String,
    pub peer_id: String,
    pub scope_kind: ScopeKind,
    pub display_name: String,
    pub files: usize,
    pub engrams: usize,
    pub dir: String,
}

/// Read-only status summary of Constant Portable Brain state on this machine.
pub fn run_brain_status() -> Result<BrainStatusReport> {
    let paths = RuntimePaths::discover()?;
    let bindings = BindingsStore::load()?;
    let baselines = ArtifactBaselinesStore::load(&paths.constant_home)?;
    let pending = load_all_pending_scopes(&paths.constant_home)?;

    let mut conflict_transfers = Vec::new();
    let conf_root = paths.constant_home.join("brain").join("conflicts");
    if conf_root.is_dir()
        && let Ok(entries) = fs::read_dir(&conf_root)
    {
        for e in entries.flatten() {
            if e.path().is_dir()
                && let Some(name) = e.file_name().to_str()
            {
                conflict_transfers.push(name.to_string());
            }
        }
        conflict_transfers.sort();
    }

    let reauth_path = paths
        .constant_home
        .join("brain")
        .join("reauth_checklist.json");
    let reauth_checklist_count = if reauth_path.is_file() {
        read_regular_bounded_no_follow(&reauth_path, 4 * 1024 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<serde_json::Value>>(&b).ok())
            .map(|v| v.len())
            .unwrap_or(0)
    } else {
        0
    };

    let pending_scopes = pending
        .into_iter()
        .map(|(dir, m)| PendingScopeSummary {
            display_name: m
                .repo_record
                .as_ref()
                .map(|r| r.display_name.clone())
                .unwrap_or_else(|| m.scope_id.clone()),
            scope_id: m.scope_id,
            peer_id: m.peer_id,
            scope_kind: m.scope_kind,
            files: m.members.len(),
            engrams: m.engrams.len(),
            dir: dir.display().to_string(),
        })
        .collect();

    Ok(BrainStatusReport {
        schema: "constant-brain-status/v1".to_string(),
        bindings_count: bindings.bindings.len(),
        remote_aliases_count: bindings.remote_aliases.len(),
        baselines_count: baselines.entries.len(),
        pending_scopes,
        conflict_transfers,
        reauth_checklist_count,
    })
}

/// Persist an explicit local SSH host alias (`github-work` -> `github.com`) into `bindings.json`.
pub fn run_calibrate_alias(alias: &str, canonical_host: &str) -> Result<BindingsStore> {
    let a = alias.trim();
    let h = canonical_host.trim().to_ascii_lowercase();
    if a.is_empty() || h.is_empty() || a.contains('/') || h.contains('/') {
        bail!("invalid SSH alias mapping `{alias}` -> `{canonical_host}`");
    }
    let paths = RuntimePaths::discover()?;
    let _tx_lock = BrainTxLock::acquire(&paths.constant_home)?;
    let _ = recover_incomplete_transactions(&paths.constant_home)?;
    let mut store = BindingsStore::load()?;
    store
        .remote_aliases
        .retain(|key, _| !key.eq_ignore_ascii_case(a));
    store.remote_aliases.insert(a.to_ascii_lowercase(), h);
    store.save()?;
    Ok(store)
}

/// Scan `<scan_dir>` offline for local Git repositories, match them against
/// parked pending scopes (optionally filtered strictly by `--peer <PEER_ID>` — P1-38!),
/// and (when `approve == true`) activate unique high-confidence candidates cleanly.
pub fn run_calibrate_scan(
    scan_dir: &Path,
    approve: bool,
    peer_filter: Option<&str>,
) -> Result<CalibrateReport> {
    if !scan_dir.is_dir() {
        bail!(
            "--scan directory does not exist or is not a directory: {}",
            scan_dir.display()
        );
    }
    let paths = RuntimePaths::discover()?;
    // Acquire lock & recover incomplete transactions BEFORE loading bindings/baselines (P0-02 D)!
    let _tx_lock = if approve {
        Some(BrainTxLock::acquire(&paths.constant_home)?)
    } else {
        None
    };
    if approve {
        let _ = recover_incomplete_transactions(&paths.constant_home)?;
    }
    let mut bindings = BindingsStore::load()?;
    let mut baselines = ArtifactBaselinesStore::load(&paths.constant_home)?;

    let all_pending = load_all_pending_scopes(&paths.constant_home)?;
    let pending_ids: std::collections::HashSet<_> = all_pending
        .iter()
        .map(|(_, m)| m.scope_id.clone())
        .collect();
    let total_pending_before = all_pending.len();
    // Resolve `--peer <PEER_ID>` strictly BEFORE candidate selection & approval:
    // reject empty strings AND ambiguous prefixes matching multiple peers (P1-38)!
    let resolved_peer: Option<String> = if let Some(pf) = peer_filter {
        let trimmed = pf.trim();
        if trimmed.is_empty() {
            bail!("--peer cannot be empty; specify an exact peer_id or unambiguous prefix");
        }
        let exact_peers: std::collections::BTreeSet<String> = all_pending
            .iter()
            .filter(|(_, m)| m.peer_id == trimmed)
            .map(|(_, m)| m.peer_id.clone())
            .collect();
        if exact_peers.len() == 1 {
            exact_peers.into_iter().next()
        } else {
            let matched_peers: std::collections::BTreeSet<String> = all_pending
                .iter()
                .filter(|(_, m)| m.peer_id.starts_with(trimmed))
                .map(|(_, m)| m.peer_id.clone())
                .collect();
            if matched_peers.len() > 1 {
                let list: Vec<String> = matched_peers.into_iter().collect();
                bail!(
                    "ambiguous --peer prefix `{trimmed}` matches {} distinct peers ({}); specify an exact peer_id",
                    list.len(),
                    list.join(", ")
                );
            }
            Some(
                matched_peers
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| trimmed.to_string()),
            )
        }
    } else {
        None
    };
    let pending_list: Vec<(PathBuf, PendingScopeManifest)> = all_pending
        .into_iter()
        .filter(|(_, m)| resolved_peer.as_deref().is_none_or(|rp| m.peer_id == rp))
        .collect();

    // 1. Discover local Git checkouts under `scan_dir` (bounded, no symlinks).
    let mut discovered_dirs = Vec::new();
    discover_git_checkouts_bounded(scan_dir, 3, &mut discovered_dirs);
    discovered_dirs.sort();
    discovered_dirs.dedup();

    let mut local_fps: Vec<(PathBuf, RepoFingerprintV1)> = Vec::new();
    for d in discovered_dirs {
        if let Ok(fp) = fingerprint_repo(&d, &paths.home, &bindings.remote_aliases) {
            local_fps.push((d, fp));
        }
    }

    // Detect duplicate clones sharing the exact same `repo_key`!
    let mut clones_by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, (_, fp)) in local_fps.iter().enumerate() {
        if fp.is_high_confidence_git() {
            clones_by_key
                .entry(fp.repo_key.clone())
                .or_default()
                .push(idx);
        }
    }

    // Detect colliding Claude effective memory directories across matched candidates (strict — R5-P1-02)!
    let mut claude_mem_dir_users: HashMap<PathBuf, Vec<String>> = HashMap::new();
    for b in &bindings.bindings {
        let (mdir, _) =
            paths.claude_effective_memory_dir_with_settings(Path::new(&b.checkout), None)?;
        claude_mem_dir_users
            .entry(mdir)
            .or_default()
            .push(b.repo_key.clone());
    }
    for (p, fp) in &local_fps {
        if fp.is_high_confidence_git() {
            let (mdir, _) = paths.claude_effective_memory_dir_with_settings(p, None)?;
            let list = claude_mem_dir_users.entry(mdir).or_default();
            if !list.contains(&fp.repo_key) {
                list.push(fp.repo_key.clone());
            }
        }
    }

    let mut report = CalibrateReport {
        schema: "constant-brain-calibrate-report/v1".to_string(),
        action: if approve {
            "scan_approve"
        } else {
            "scan_preview"
        }
        .to_string(),
        approved_count: 0,
        files_installed: 0,
        files_fast_forwarded: 0,
        files_noop_converged: 0,
        files_kept_local: 0,
        files_preserved_deletions: 0,
        kept_local_artifacts: Vec::new(),
        preserved_deletion_artifacts: Vec::new(),
        engrams_activated: 0,
        engrams_suppressed: 0,
        conflicts: Vec::new(),
        truncation_warnings: Vec::new(),
        candidates: Vec::new(),
        remaining_pending_scopes: total_pending_before,
    };

    for (pending_dir, pending) in pending_list {
        let display_name = pending
            .repo_record
            .as_ref()
            .map(|r| r.display_name.clone())
            .unwrap_or_else(|| pending.scope_id.clone());

        if pending.scope_kind != ScopeKind::Repo {
            report.candidates.push(CalibrationCandidate {
                scope_id: pending.scope_id.clone(),
                peer_id: pending.peer_id.clone(),
                scope_kind: pending.scope_kind,
                display_name,
                matched_checkout: None,
                match_kind: "manual_only".to_string(),
                reason: "non-Git scope requires explicit `--bind <scope-id> <path>`".to_string(),
                parked_files: pending.members.len(),
                parked_engrams: pending.engrams.len(),
                activated: false,
            });
            continue;
        }

        let Some(ref source_fp) = pending
            .repo_record
            .as_ref()
            .and_then(|r| r.fingerprint.clone())
        else {
            report.candidates.push(CalibrationCandidate {
                scope_id: pending.scope_id.clone(),
                peer_id: pending.peer_id.clone(),
                scope_kind: pending.scope_kind,
                display_name,
                matched_checkout: None,
                match_kind: "pending_incomplete".to_string(),
                reason: "source repo lacked complete Git fingerprint; use `--bind`".to_string(),
                parked_files: pending.members.len(),
                parked_engrams: pending.engrams.len(),
                activated: false,
            });
            continue;
        };

        // Apply explicit local SSH host aliases to incoming pending scopes too, so a source
        // `git@work-gh:owner/repo.git` scope calibrates cleanly against a canonical local clone
        // once `constant brain calibrate --alias work-gh github.com` is registered.
        let effective_source_fp = crate::brain::bindings::resolve_fingerprint_with_aliases(
            source_fp,
            &bindings.remote_aliases,
        );

        // Evaluate all local checkouts against `effective_source_fp`.
        let mut best_auto: Vec<(PathBuf, RepoFingerprintV1, BindingMatchKind)> = Vec::new();
        let mut non_auto_reason: Option<(PathBuf, String, String)> = None;

        for (local_dir, local_fp) in &local_fps {
            let existing = bindings
                .find_by_repo_key(&pending.scope_id)
                .or_else(|| bindings.find_by_repo_key(&effective_source_fp.repo_key));
            let mut mk = classify_binding_match(&effective_source_fp, local_fp, existing);
            // An old approval can promote a verified match to reuse. It cannot
            // override changed history, an unresolved alias, or a different origin.
            if mk == BindingMatchKind::HighConfidenceCandidate
                && existing.is_some_and(|b| {
                    b.repo_key == pending.scope_id
                        && b.fingerprint_sha256 == local_fp.fingerprint_sha256
                })
            {
                mk = BindingMatchKind::ApprovedReuse;
            }
            match mk {
                BindingMatchKind::ApprovedReuse | BindingMatchKind::HighConfidenceCandidate => {
                    best_auto.push((local_dir.clone(), local_fp.clone(), mk));
                }
                BindingMatchKind::PossibleFork => {
                    non_auto_reason = Some((
                        local_dir.clone(),
                        "possible_fork".to_string(),
                        "same root commits but different canonical origin; manual `--bind` required"
                            .to_string(),
                    ));
                }
                BindingMatchKind::RewrittenHistory => {
                    non_auto_reason = Some((
                        local_dir.clone(),
                        "rewritten_history".to_string(),
                        "same origin but different root commits; manual `--bind` required"
                            .to_string(),
                    ));
                }
                BindingMatchKind::PendingIncomplete => {
                    if local_fp.shallow {
                        non_auto_reason = Some((
                            local_dir.clone(),
                            "shallow_clone".to_string(),
                            "shallow clone cannot verify complete root history; deepen clone or use `--bind`"
                                .to_string(),
                        ));
                    } else if local_fp.origin_resolution == "alias_unresolved" {
                        non_auto_reason = Some((
                            local_dir.clone(),
                            "ssh_alias_unresolved".to_string(),
                            "unresolved SSH host alias; add mapping with `constant brain calibrate --alias`"
                                .to_string(),
                        ));
                    } else if effective_source_fp.origin_resolution == "alias_unresolved"
                        && !effective_source_fp.root_commits.is_empty()
                        && effective_source_fp.root_commits == local_fp.root_commits
                    {
                        let alias_name = effective_source_fp
                            .canonical_origin
                            .as_deref()
                            .and_then(|o| o.split('/').next())
                            .unwrap_or("<alias>");
                        non_auto_reason = Some((
                            local_dir.clone(),
                            "ssh_alias_unresolved".to_string(),
                            format!(
                                "unresolved source SSH host alias `{alias_name}`; add mapping with `constant brain calibrate --alias {alias_name} <canonical-host>` or use `--bind`"
                            ),
                        ));
                    }
                }
                BindingMatchKind::NoMatch => {}
            }
        }

        // Block automatic activation if multiple clones share the same repo_key!
        if best_auto.len() > 1
            || best_auto.first().is_some_and(|(_, fp, _)| {
                clones_by_key.get(&fp.repo_key).is_some_and(|v| v.len() > 1)
            })
        {
            report.candidates.push(CalibrationCandidate {
                scope_id: pending.scope_id.clone(),
                peer_id: pending.peer_id.clone(),
                scope_kind: pending.scope_kind,
                display_name,
                matched_checkout: None,
                match_kind: "ambiguous_duplicate_clones".to_string(),
                reason:
                    "multiple independent clones share this fingerprint; choose one with `--bind`"
                        .to_string(),
                parked_files: pending.members.len(),
                parked_engrams: pending.engrams.len(),
                activated: false,
            });
            continue;
        }

        if let Some((checkout, local_fp, mk)) = best_auto.into_iter().next() {
            let (mem_dir, _) = paths.claude_effective_memory_dir_with_settings(&checkout, None)?;
            if claude_mem_dir_users
                .get(&mem_dir)
                .is_some_and(|u| u.len() > 1)
            {
                report.candidates.push(CalibrationCandidate {
                    scope_id: pending.scope_id.clone(),
                    peer_id: pending.peer_id.clone(),
                    scope_kind: pending.scope_kind,
                    display_name,
                    matched_checkout: Some(checkout.display().to_string()),
                    match_kind: "claude_memory_collision".to_string(),
                    reason: format!(
                        "multiple repositories resolve to the same Claude memory directory {}; automatic activation blocked",
                        mem_dir.display()
                    ),
                    parked_files: pending.members.len(),
                    parked_engrams: pending.engrams.len(),
                    activated: false,
                });
                continue;
            }

            let match_label = match mk {
                BindingMatchKind::ApprovedReuse => "approved_reuse",
                _ => "high_confidence_candidate",
            };

            if approve {
                let act = activate_pending_scope(
                    &paths,
                    &pending_dir,
                    &pending,
                    &checkout,
                    Some(&local_fp),
                    &mut bindings,
                    &mut baselines,
                )?;
                // Only report full activation when ZERO unhandled members, ZERO active Claude
                // consistency-group blockers, AND ZERO conflicts/drifts remain (P1-09 & R14 Blocker #8)!
                let fully_activated = act.remaining_unhandled == 0
                    && act.remaining_blockers == 0
                    && act.conflicts.is_empty();
                let had_local_precedence = !act.kept_local_artifacts.is_empty()
                    || !act.preserved_deletion_artifacts.is_empty();
                let kept_count = act.kept_local_artifacts.len();
                let del_count = act.preserved_deletion_artifacts.len();
                report.approved_count += usize::from(fully_activated);
                report.files_installed += act.installed;
                report.files_fast_forwarded += act.fast_forwarded;
                report.files_noop_converged += act.converged;
                report.files_kept_local += kept_count;
                report.files_preserved_deletions += del_count;
                report.kept_local_artifacts.extend(act.kept_local_artifacts);
                report
                    .preserved_deletion_artifacts
                    .extend(act.preserved_deletion_artifacts);
                report.engrams_activated += act.engrams_activated;
                report.engrams_suppressed += act.engrams_suppressed;
                report.conflicts.extend(act.conflicts);
                report.truncation_warnings.extend(act.truncation_warnings);
                if fully_activated {
                    report.remaining_pending_scopes =
                        report.remaining_pending_scopes.saturating_sub(1);
                }
                report.candidates.push(CalibrationCandidate {
                    scope_id: pending.scope_id.clone(),
                    peer_id: pending.peer_id.clone(),
                    scope_kind: pending.scope_kind,
                    display_name,
                    matched_checkout: Some(checkout.display().to_string()),
                    match_kind: if !fully_activated {
                        "partially_activated".to_string()
                    } else if had_local_precedence {
                        "reconciled_local_precedence".to_string()
                    } else {
                        match_label.to_string()
                    },
                    reason: if !fully_activated {
                        format!(
                            "binding saved; {} pending/conflicted member(s) and {} unresolved blocker(s) retained safely",
                            act.remaining_unhandled, act.remaining_blockers
                        )
                    } else if had_local_precedence {
                        format!(
                            "bound and reconciled ({} installed, {} kept local, {} local deletions preserved)",
                            act.installed + act.fast_forwarded,
                            kept_count,
                            del_count
                        )
                    } else {
                        "bound and activated cleanly".to_string()
                    },
                    parked_files: pending.members.len(),
                    parked_engrams: pending.engrams.len(),
                    activated: fully_activated,
                });
            } else {
                report.candidates.push(CalibrationCandidate {
                    scope_id: pending.scope_id.clone(),
                    peer_id: pending.peer_id.clone(),
                    scope_kind: pending.scope_kind,
                    display_name,
                    matched_checkout: Some(checkout.display().to_string()),
                    match_kind: match_label.to_string(),
                    reason: "ready for approval (re-run with `--approve` or `--bind`)".to_string(),
                    parked_files: pending.members.len(),
                    parked_engrams: pending.engrams.len(),
                    activated: false,
                });
            }
        } else if let Some((path, kind, reason)) = non_auto_reason {
            report.candidates.push(CalibrationCandidate {
                scope_id: pending.scope_id.clone(),
                peer_id: pending.peer_id.clone(),
                scope_kind: pending.scope_kind,
                display_name,
                matched_checkout: Some(path.display().to_string()),
                match_kind: kind,
                reason,
                parked_files: pending.members.len(),
                parked_engrams: pending.engrams.len(),
                activated: false,
            });
        } else {
            report.candidates.push(CalibrationCandidate {
                scope_id: pending.scope_id.clone(),
                peer_id: pending.peer_id.clone(),
                scope_kind: pending.scope_kind,
                display_name,
                matched_checkout: None,
                match_kind: "uncloned".to_string(),
                reason: "no matching local clone found under scan directory; remains parked"
                    .to_string(),
                parked_files: pending.members.len(),
                parked_engrams: pending.engrams.len(),
                activated: false,
            });
        }
    }

    if peer_filter.is_none() {
        match_snapshot_checkouts(
            &paths,
            &local_fps,
            &pending_ids,
            &clones_by_key,
            &claude_mem_dir_users,
            &mut bindings,
            &mut report,
            approve,
        )?;
    }
    Ok(report)
}

fn approved_binding(
    scope: &str,
    checkout: &Path,
    fp: Option<&RepoFingerprintV1>,
    memory_dir: &Path,
) -> RepoBinding {
    RepoBinding {
        repo_key: scope.to_string(),
        checkout: checkout.display().to_string(),
        git_common_dir: git_common_dir(checkout).map(|p| p.display().to_string()),
        workspace_subdir: fp.map(|f| f.workspace_subdir.clone()).unwrap_or_default(),
        fingerprint_sha256: fp
            .map(|f| f.fingerprint_sha256.clone())
            .unwrap_or_else(|| "manual".into()),
        approval: "explicit".into(),
        claude_memory_destination: Some(memory_dir.display().to_string()),
        binding_revision: 1,
    }
}

#[allow(clippy::too_many_arguments)]
fn match_snapshot_checkouts(
    paths: &RuntimePaths,
    local_fps: &[(PathBuf, RepoFingerprintV1)],
    pending_ids: &std::collections::HashSet<String>,
    clones_by_key: &HashMap<String, Vec<usize>>,
    claude_mem_dir_users: &HashMap<PathBuf, Vec<String>>,
    bindings: &mut BindingsStore,
    report: &mut CalibrateReport,
    approve: bool,
) -> Result<()> {
    // A peer-filtered scan must remain scoped to that peer's actual pending manifests.
    // With no parked payload the receiver can still approve a conversation's checkout.

    let mut possible = Vec::new();
    for (checkout, fp) in local_fps {
        if !fp.is_high_confidence_git() || bindings.find_by_checkout(checkout).is_some() {
            continue;
        }
        let mut keys = crate::brain::bindings::mapped_locations(fp, &bindings.remote_aliases);
        keys.push((fp.repo_key.clone(), fp.repo_key.clone()));
        if keys.iter().any(|(scope, _)| pending_ids.contains(scope)) {
            continue;
        }
        for (scope, hint) in keys {
            if bindings.find_by_repo_key(&scope).is_none() {
                possible.push((checkout, fp, scope, hint));
            }
        }
    }
    if possible.is_empty() {
        return Ok(());
    }
    let mut changed = false;
    let keys = crate::trail::imported_snapshot_keys(
        &possible.iter().map(|(_, _, _, key)| key.clone()).collect(),
    );
    // Compute ambiguity before mutating bindings so preview and approval
    // agree even when more than one recorded scope points at one checkout.
    let mut candidates = HashMap::new();
    for (checkout, _, _, hint) in &possible {
        if keys.contains_key(hint) {
            *candidates.entry(*checkout).or_insert(0usize) += 1;
        }
    }
    for (checkout, fp, scope, hint) in possible {
        let Some(peer) = keys.get(&hint) else {
            continue;
        };
        let (dir, _) = paths.claude_effective_memory_dir_with_settings(checkout, None)?;
        let (kind, reason, eligible) =
            if clones_by_key.get(&fp.repo_key).is_none_or(|v| v.len() != 1) {
                (
                    "ambiguous_duplicate_clones",
                    "Choose the exact checkout with --bind.",
                    false,
                )
            } else if candidates.get(checkout).is_some_and(|count| *count > 1) {
                (
                    "ambiguous_recorded_scopes",
                    "Multiple recorded scopes match this checkout. Choose one with --bind.",
                    false,
                )
            } else if claude_mem_dir_users.get(&dir).is_some_and(|v| v.len() > 1)
                || bindings.find_by_checkout(checkout).is_some()
            {
                (
                    "claude_memory_collision",
                    "A different scope already uses this checkout or memory directory.",
                    false,
                )
            } else {
                (
                    "high_confidence_candidate",
                    "Recorded conversation matches this checkout.",
                    true,
                )
            };
        let activate = eligible && approve;
        if activate {
            let canon = fs::canonicalize(checkout)?;
            let live = fingerprint_repo(&canon, &paths.home, &bindings.remote_aliases)?;
            if live.fingerprint_sha256 != fp.fingerprint_sha256 {
                bail!("checkout changed during calibration, please scan again");
            }
            bindings.upsert_binding(approved_binding(&scope, &canon, Some(fp), &dir));
            changed = true;
            report.approved_count += 1;
        }
        report.candidates.push(CalibrationCandidate {
            scope_id: scope,
            peer_id: peer.clone(),
            scope_kind: ScopeKind::Repo,
            display_name: checkout
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            matched_checkout: Some(checkout.display().to_string()),
            match_kind: kind.into(),
            reason: reason.into(),
            parked_files: 0,
            parked_engrams: 0,
            activated: activate,
        });
    }
    if changed {
        bindings.save()?;
    }
    Ok(())
}

/// Explicitly bind a parked `scope_id` (exact match or unique prefix, optionally scoped by
/// `--peer <PEER_ID>` when multiple peers have pending scopes for the same repo — P1-29)
/// to a local directory `<checkout>`, activating its parked Core memories and engrams.
pub fn run_calibrate_bind(
    scope_query: &str,
    checkout: &Path,
    peer_filter: Option<&str>,
) -> Result<CalibrateReport> {
    if !checkout.is_dir() {
        bail!(
            "binding target directory does not exist: {}",
            checkout.display()
        );
    }
    let paths = RuntimePaths::discover()?;
    let _tx_lock = BrainTxLock::acquire(&paths.constant_home)?;
    let _ = recover_incomplete_transactions(&paths.constant_home)?;
    let mut bindings = BindingsStore::load()?;
    let mut baselines = ArtifactBaselinesStore::load(&paths.constant_home)?;
    let checkout_canon = fs::canonicalize(checkout).unwrap_or_else(|_| checkout.to_path_buf());

    let pending_list = load_all_pending_scopes(&paths.constant_home)?;
    let mut matches: Vec<(PathBuf, PendingScopeManifest)> = pending_list
        .iter()
        .filter(|(_, m)| {
            let scope_ok = m.scope_id == scope_query || m.scope_id.starts_with(scope_query);
            let peer_ok = peer_filter.is_none_or(|pf| m.peer_id == pf || m.peer_id.starts_with(pf));
            scope_ok && peer_ok
        })
        .cloned()
        .collect();

    if matches.len() > 1 {
        let peers: Vec<String> = matches
            .iter()
            .map(|(_, m)| format!("scope={} peer={}", m.scope_id, m.peer_id))
            .collect();
        bail!(
            "selection `{scope_query}` is ambiguous across {} pending scopes ({}); pass exact scope_id and `--peer <PEER_ID>`",
            matches.len(),
            peers.join(", ")
        );
    }

    // Resolve the actual target `repo_key` FIRST, THEN enforce Claude memory-directory
    // collision check against the RESOLVED `repo_key` (never the raw prefix query — P1-11)!
    let resolved_repo_key = matches
        .first()
        .map(|(_, m)| m.scope_id.as_str())
        .unwrap_or(scope_query);
    let (candidate_mem_dir, _) =
        paths.claude_effective_memory_dir_with_settings(&checkout_canon, None)?;
    for b in &bindings.bindings {
        if b.repo_key != resolved_repo_key {
            let (other_mem_dir, _) =
                paths.claude_effective_memory_dir_with_settings(Path::new(&b.checkout), None)?;
            if other_mem_dir == candidate_mem_dir {
                bail!(
                    "refusing explicit bind for `{resolved_repo_key}`: Claude memory directory {} collides with already-bound repo `{}`",
                    candidate_mem_dir.display(),
                    b.repo_key
                );
            }
        }
    }

    if matches.is_empty() {
        if peer_filter.is_some() {
            bail!(
                "no pending scope matched `{scope_query}` for peer `{}`",
                peer_filter.unwrap_or("")
            );
        }
        // Also allow binding a fresh repo_key directly even if nothing is parked yet!
        let local_fp = fingerprint_repo(&checkout_canon, &paths.home, &bindings.remote_aliases)?;
        bindings.upsert_binding(approved_binding(
            scope_query,
            &checkout_canon,
            Some(&local_fp),
            &candidate_mem_dir,
        ));
        bindings.save()?;
        return Ok(CalibrateReport {
            schema: "constant-brain-calibrate-report/v1".to_string(),
            action: "bind_explicit".to_string(),
            approved_count: 1,
            files_installed: 0,
            files_fast_forwarded: 0,
            files_noop_converged: 0,
            files_kept_local: 0,
            files_preserved_deletions: 0,
            kept_local_artifacts: Vec::new(),
            preserved_deletion_artifacts: Vec::new(),
            engrams_activated: 0,
            engrams_suppressed: 0,
            conflicts: Vec::new(),
            truncation_warnings: Vec::new(),
            candidates: vec![CalibrationCandidate {
                scope_id: scope_query.to_string(),
                peer_id: String::new(),
                scope_kind: ScopeKind::Repo,
                display_name: checkout_canon
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("workspace")
                    .to_string(),
                matched_checkout: Some(checkout_canon.display().to_string()),
                match_kind: "explicit_bind".to_string(),
                reason: "explicit binding saved (no parked files pending)".to_string(),
                parked_files: 0,
                parked_engrams: 0,
                activated: true,
            }],
            remaining_pending_scopes: pending_list.len(),
        });
    }

    let (pending_dir, pending) = matches.remove(0);
    let local_fp = fingerprint_repo(&checkout_canon, &paths.home, &bindings.remote_aliases)?;
    let act = activate_pending_scope(
        &paths,
        &pending_dir,
        &pending,
        &checkout_canon,
        Some(&local_fp),
        &mut bindings,
        &mut baselines,
    )?;

    let display_name = pending
        .repo_record
        .as_ref()
        .map(|r| r.display_name.clone())
        .unwrap_or_else(|| pending.scope_id.clone());

    let fully_activated =
        act.remaining_unhandled == 0 && act.remaining_blockers == 0 && act.conflicts.is_empty();
    let had_local_precedence =
        !act.kept_local_artifacts.is_empty() || !act.preserved_deletion_artifacts.is_empty();
    let kept_count = act.kept_local_artifacts.len();
    let del_count = act.preserved_deletion_artifacts.len();
    Ok(CalibrateReport {
        schema: "constant-brain-calibrate-report/v1".to_string(),
        action: "bind_explicit".to_string(),
        approved_count: usize::from(fully_activated),
        files_installed: act.installed,
        files_fast_forwarded: act.fast_forwarded,
        files_noop_converged: act.converged,
        files_kept_local: kept_count,
        files_preserved_deletions: del_count,
        kept_local_artifacts: act.kept_local_artifacts,
        preserved_deletion_artifacts: act.preserved_deletion_artifacts,
        engrams_activated: act.engrams_activated,
        engrams_suppressed: act.engrams_suppressed,
        conflicts: act.conflicts,
        truncation_warnings: act.truncation_warnings,
        candidates: vec![CalibrationCandidate {
            scope_id: pending.scope_id.clone(),
            peer_id: pending.peer_id.clone(),
            scope_kind: pending.scope_kind,
            display_name,
            matched_checkout: Some(checkout_canon.display().to_string()),
            match_kind: if !fully_activated {
                "partially_activated".to_string()
            } else if had_local_precedence {
                "reconciled_local_precedence".to_string()
            } else {
                "explicit_bind".to_string()
            },
            reason: if !fully_activated {
                format!(
                    "binding saved; {} pending/conflicted member(s) and {} unresolved blocker(s) retained safely",
                    act.remaining_unhandled, act.remaining_blockers
                )
            } else if had_local_precedence {
                format!(
                    "explicitly bound and reconciled ({} installed, {} kept local, {} local deletions preserved)",
                    act.installed + act.fast_forwarded,
                    kept_count,
                    del_count
                )
            } else {
                "explicitly bound and activated".to_string()
            },
            parked_files: pending.members.len(),
            parked_engrams: pending.engrams.len(),
            activated: fully_activated,
        }],
        remaining_pending_scopes: if fully_activated {
            pending_list.len().saturating_sub(1)
        } else {
            pending_list.len()
        },
    })
}

struct ActivationOutcome {
    installed: usize,
    fast_forwarded: usize,
    converged: usize,
    kept_local_artifacts: Vec<String>,
    preserved_deletion_artifacts: Vec<String>,
    engrams_activated: usize,
    engrams_suppressed: usize,
    conflicts: Vec<ConflictRecord>,
    truncation_warnings: Vec<String>,
    remaining_unhandled: usize,
    remaining_blockers: usize,
}

fn activate_pending_scope(
    paths: &RuntimePaths,
    pending_dir: &Path,
    pending: &PendingScopeManifest,
    checkout: &Path,
    local_fp: Option<&RepoFingerprintV1>,
    bindings: &mut BindingsStore,
    baselines: &mut ArtifactBaselinesStore,
) -> Result<ActivationOutcome> {
    let checkout_canon = fs::canonicalize(checkout).unwrap_or_else(|_| checkout.to_path_buf());
    let transfer_id = format!("cal-{}", Uuid::new_v4());
    let (claude_mem_dir, _) =
        paths.claude_effective_memory_dir_with_settings(&checkout_canon, None)?;
    let tombstones = TombstoneIndex::load()?;

    let next_binding_rev = bindings
        .find_by_repo_key(&pending.scope_id)
        .map(|b| b.binding_revision.saturating_add(1))
        .unwrap_or(1);

    // 1. Plan Core member placement FIRST (BEFORE mutating bindings.json — P0-02!),
    //    re-verifying EVERY pending object's SHA-256 and tracking any unhandled members
    //    so calibration can NEVER silently discard uninstalled pending data (P1-09)!
    let obj_dir = pending_dir.join("objects");
    let mut plan = CoreNativePlan {
        writes: Vec::new(),
        converged: Vec::new(),
        conflicts: Vec::new(),
        kept_local: 0,
        preserved_deletions: 0,
        kept_local_artifacts: Vec::new(),
        preserved_deletion_artifacts: Vec::new(),
        pending_scopes: BTreeMap::new(),
        bound_claude_scope_blockers: BTreeMap::new(),
        truncation_warnings: Vec::new(),
        dry_run: false,
        retained_bytes: 0,
    };

    // Validate every parked engram schema upfront BEFORE creating backups or touching disk (`R7-P0-02`)!
    for (idx, eg) in pending.engrams.iter().enumerate() {
        engram::validate_engram_schema(eg).with_context(|| {
            format!(
                "refusing calibration of scope `{}` with invalid parked engram schema at index {idx} (R7-P0-02)",
                pending.scope_id
            )
        })?;
    }

    let mut members = pending.members.clone();
    members.sort_by_key(|m| (m.logical_path == "MEMORY.md", m.logical_path.clone()));
    // Preserve unresolved sibling-topic consistency-group blockers across calibration retries
    // (`R7-P1-06` & `P1-08`) so a withheld `MEMORY.md` NEVER advances while a referenced topic
    // remains locally deleted or conflicted! If a previously deleted topic was already retired
    // from `pending.members`, observe manual user restoration on disk so the blocker can clear
    // once the user actually restores the file!
    let orig_group_blockers = pending.blocked_claude_index_topics.clone();
    let orig_group_blocker_ts = pending.blocked_claude_index_topic_updated_at.clone();
    let mut active_group_blockers = orig_group_blockers.clone();
    let mut active_group_blocker_ts = orig_group_blocker_ts.clone();
    let parse_ts = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    };
    let pending_member_aids: std::collections::HashSet<&str> =
        members.iter().map(|m| m.artifact_id.as_str()).collect();
    let claude_aid_prefix = format!("core/claude/project-memory/{}/", pending.scope_id);
    // R12 Blocker #8: For any retired blocker no longer in `pending.members`, ONLY clear it when
    // the live file on disk ACTUALLY matches `blocked_rev` by SHA-256 (NEVER merely `p.is_file()`)!
    active_group_blockers.retain(|blocked_aid, blocked_rev| {
        if pending_member_aids.contains(blocked_aid.as_str()) {
            return true;
        }
        let restored_to_blocked_rev = blocked_aid
            .strip_prefix(&claude_aid_prefix)
            .filter(|rel| crate::brain::archive::validate_logical_path(rel).is_ok())
            .and_then(|rel| {
                ensure_no_symlink_components_under(&claude_mem_dir, Path::new(rel)).ok()
            })
            .is_some_and(|p| {
                p.is_file()
                    && hash_regular_file_no_follow(&p)
                        .ok()
                        .is_some_and(|(sha, _)| sha == *blocked_rev)
            });
        !restored_to_blocked_rev
    });
    active_group_blocker_ts.retain(|k, _| active_group_blockers.contains_key(k));
    let mut unhandled_members = Vec::new();
    let mut withheld_converged_ids: Vec<String> = Vec::new();

    for m in members {
        if m.kind != MemberKind::ClaudeProjectMemory {
            // Retain unhandled non-Claude members (e.g. parked Codex memory scopes) instead of deleting them (P1-09)!
            unhandled_members.push(m);
            continue;
        }
        let obj_path = obj_dir.join(&m.revision_sha256);
        if !obj_path.is_file() {
            bail!(
                "corrupted pending scope `{}`: missing object file for `{}` ({})",
                pending.scope_id,
                m.artifact_id,
                m.revision_sha256
            );
        }
        let incoming_bytes = read_regular_bounded_no_follow(&obj_path, m.kind.max_bytes())?;
        let actual_sha = sha256::hex_bytes(&incoming_bytes);
        if actual_sha != m.revision_sha256 {
            bail!(
                "corrupted pending object for `{}`: expected {}, got {}",
                m.artifact_id,
                m.revision_sha256,
                actual_sha
            );
        }
        let dest = ensure_no_symlink_components_under(&claude_mem_dir, Path::new(&m.logical_path))?;
        let dest_exists_on_disk = dest.is_file();
        let dest_live_sha = if dest_exists_on_disk {
            read_regular_bounded_no_follow(&dest, m.kind.max_bytes())
                .ok()
                .map(|raw| crate::alembic::sha256::hex_bytes(&raw))
        } else {
            None
        };

        let is_index = m.logical_path == "MEMORY.md";
        if is_index {
            check_claude_memory_truncation(
                &m.artifact_id,
                &incoming_bytes,
                &mut plan.truncation_warnings,
            );
        }

        let m_aid = m.artifact_id.clone();
        let m_rev = m.revision_sha256.clone();

        // Use ONLY exact per-member timestamp (NEVER borrow scope-wide `pending.updated_at`
        // for legacy pending manifests lacking per-member attribution — P1-06)!
        let member_ts = pending
            .member_updated_at
            .get(&m.artifact_id)
            .map(String::as_str);
        let decision = evaluate_core_file_op(
            &pending.peer_id,
            member_ts,
            m,
            dest,
            incoming_bytes,
            next_binding_rev,
            Some(claude_mem_dir.clone()),
            baselines,
            &mut plan,
        )?;
        let group_blocks_index = !active_group_blockers.is_empty();
        if is_index && group_blocks_index {
            if matches!(
                decision,
                SyncDecision::FirstInstall | SyncDecision::FastForward
            ) && let Some(blocked) = plan.writes.pop()
            {
                let cbytes = blocked
                    .incoming_portable_bytes
                    .unwrap_or(blocked.rendered_bytes);
                plan.conflicts.push(crate::brain::unpack::CoreConflictOp {
                    member: blocked.member,
                    dest_path: blocked.dest_path,
                    incoming_bytes: cbytes,
                    reason: "MEMORY.md parked because a topic file in the same consistency group conflicted or was deleted locally"
                        .to_string(),
                });
            } else if decision == SyncDecision::NoOpConverged {
                // P1-08 & R7-P1-06: Withhold converged index acknowledgement when a sibling topic
                // conflicted or was locally deleted AND retain the member in pending state!
                if let Some(popped) = plan.converged.pop() {
                    withheld_converged_ids.push(popped.member.artifact_id);
                }
            }
        }
        if !is_index {
            let member_dt = member_ts.and_then(parse_ts);
            let blocker_dt = active_group_blocker_ts
                .get(&m_aid)
                .and_then(|s| parse_ts(s));
            // R14 Blocker #8: Fail closed on timestamp supersession for legacy blockers lacking an
            // explicit `blocked_claude_index_topic_updated_at` timestamp (exact revision match or
            // live disk match still clears them cleanly!).
            let member_supersedes_blocker = if active_group_blockers.contains_key(&m_aid) {
                match (member_dt, blocker_dt) {
                    (Some(m_dt), Some(b_dt)) => m_dt >= b_dt,
                    _ => false,
                }
            } else {
                true
            };
            if matches!(
                decision,
                SyncDecision::ConflictPark | SyncDecision::PreserveLocalDeletion
            ) {
                if !active_group_blockers.contains_key(&m_aid) || member_supersedes_blocker {
                    active_group_blockers.insert(m_aid.clone(), m_rev);
                    if let Some(ts) = member_ts
                        && !ts.trim().is_empty()
                    {
                        active_group_blocker_ts.insert(m_aid, ts.to_string());
                    }
                }
            } else if decision == SyncDecision::KeepLocal {
                // Blocker #9 & R12 Blocker #8 (`R7-P1-06` & `R10-07`): `KeepLocal` on a stale
                // incoming member MUST NOT clear an unresolved conflict or local-deletion blocker
                // unless local disk actually matches the previously blocked revision!
                if let Some(blocked_rev) = active_group_blockers.get(&m_aid) {
                    if dest_live_sha.as_deref() == Some(blocked_rev.as_str()) {
                        active_group_blockers.remove(&m_aid);
                        active_group_blocker_ts.remove(&m_aid);
                    }
                } else if !dest_exists_on_disk {
                    active_group_blockers.insert(m_aid.clone(), m_rev);
                    if let Some(ts) = member_ts
                        && !ts.trim().is_empty()
                    {
                        active_group_blocker_ts.insert(m_aid, ts.to_string());
                    }
                }
            } else if matches!(
                decision,
                SyncDecision::FirstInstall
                    | SyncDecision::FastForward
                    | SyncDecision::NoOpConverged
            ) && let Some(blocked_rev) = active_group_blockers.get(&m_aid)
                && (m_rev == *blocked_rev
                    || dest_live_sha.as_deref() == Some(blocked_rev.as_str())
                    || member_supersedes_blocker)
            {
                active_group_blockers.remove(&m_aid);
                active_group_blocker_ts.remove(&m_aid);
            }
        }
    }

    // 2. Prepare rollback dir & back up ONLY Brain-exclusive state files (`bindings.json`,
    //    `baselines.json`, `pending/<hash>/manifest.json`) BEFORE entering `Applying` (P0-02 & P0-07)!
    //    `engrams.jsonl` is a shared ledger and uses surgical ID-scoped `EngramsMutated` rollback!
    let rollback_dir = TransactionJournal::dir(&paths.constant_home, &transfer_id).join("rollback");
    create_private_dir_0700(&rollback_dir)?;
    let pending_manifest_path = pending_dir.join("manifest.json");
    let disp_backup_path = paths
        .constant_home
        .join("brain")
        .join("pending")
        .join("dispositions.json");
    let state_backups = vec![
        snapshot_state_file_for_rollback(
            &paths.constant_home.join("bindings.json"),
            &rollback_dir,
            "bindings",
        )?,
        snapshot_state_file_for_rollback(
            &ArtifactBaselinesStore::path(&paths.constant_home),
            &rollback_dir,
            "baselines",
        )?,
        snapshot_state_file_for_rollback(&pending_manifest_path, &rollback_dir, "pending")?,
        snapshot_state_file_for_rollback(&disp_backup_path, &rollback_dir, "dispositions")?,
    ];
    let mut journal = TransactionJournal {
        schema: TRANSACTION_SCHEMA.to_string(),
        transfer_id: transfer_id.clone(),
        archive_sha256: pending.pack_id.clone(),
        pack_id: pending.pack_id.clone(),
        state: TxState::Prepared,
        updated_at: Utc::now().to_rfc3339(),
        bindings_backup_path: None,
        state_backups,
        created_vault_snapshots: Vec::new(),
        created_skill_links: Vec::new(),
        added_trail_event_ids: Vec::new(),
        added_tombstone_event_ids: Vec::new(),
        engram_rollbacks: Vec::new(),
        ops: plan
            .writes
            .iter()
            .enumerate()
            .map(|(i, op)| TxFileOp {
                op_index: i,
                artifact_id: op.member.artifact_id.clone(),
                dest_path: op.dest_path.display().to_string(),
                create_only: op.decision == SyncDecision::FirstInstall,
                expected_preimage_sha256: op.preimage_sha256.clone(),
                expected_preimage_dev_ino: None,
                original_mode: None,
                proposed_native_sha256: op.proposed_native_sha256.clone(),
                backup_path: None,
                staging_dev_ino: None,
                staging_path: None,
                swap_path: None,
                in_progress: false,
                refused: false,
                completed: false,
            })
            .collect(),
        quarantine_unlinks: Vec::new(),
        rollback_swaps: Vec::new(),
        pending_cleanup_dirs: Vec::new(),
    };
    journal.save(&paths.constant_home)?;

    let conflict_dir = paths
        .constant_home
        .join("brain")
        .join("conflicts")
        .join(&transfer_id);

    let mut conflicts = Vec::new();
    for c in &plan.conflicts {
        let parked = park_conflict_file(&conflict_dir, &c.member.artifact_id, &c.incoming_bytes)?;
        conflicts.push(ConflictRecord {
            artifact_id: c.member.artifact_id.clone(),
            intended_dest: c.dest_path.display().to_string(),
            parked_path: parked.display().to_string(),
            reason: c.reason.clone(),
        });
    }

    journal.state = TxState::Applying;
    journal.append_event(
        &paths.constant_home,
        TxJournalEvent::State {
            state: TxState::Applying,
        },
    )?;

    // 3. Enforce Claude memory-directory collision guard against resolved `pending.scope_id`
    //    right before persisting the binding (P1-11)!
    let claude_mem_canon =
        fs::canonicalize(&claude_mem_dir).unwrap_or_else(|_| claude_mem_dir.clone());
    if let Some(other) = bindings.bindings.iter().find(|b| {
        b.repo_key != pending.scope_id
            && b.claude_memory_destination.as_deref().is_some_and(|dest| {
                let dp = Path::new(dest);
                let dcanon = fs::canonicalize(dp).unwrap_or_else(|_| dp.to_path_buf());
                dcanon == claude_mem_canon
            })
    }) {
        bail!(
            "refusing to bind `{}`: Claude memory directory {} collides with already-bound repo `{}` ({})",
            pending.scope_id,
            claude_mem_dir.display(),
            other.repo_key,
            other.checkout
        );
    }

    // Persist canonicalized local binding inside `Applying` (rollback-protected!).
    bindings.upsert_binding(approved_binding(
        &pending.scope_id,
        &checkout_canon,
        local_fp,
        &claude_mem_dir,
    ));
    let binding_rev = bindings
        .find_by_repo_key(&pending.scope_id)
        .map(|b| b.binding_revision)
        .unwrap_or(1);
    let bbytes = serde_json::to_vec_pretty(bindings)?;
    if bbytes.len() as u64 > crate::brain::bindings::MAX_LOCAL_BINDINGS_BYTES {
        bail!(
            "serialized bindings.json ({} bytes) exceeds local readable bound ({} bytes) (R6-P0-03)",
            bbytes.len(),
            crate::brain::bindings::MAX_LOCAL_BINDINGS_BYTES
        );
    }
    crate::brain::unpack::write_state_file_atomic_with_wal(
        &mut journal,
        &paths.constant_home,
        &paths.constant_home.join("bindings.json"),
        &bbytes,
    )?;

    let mut installed = 0usize;
    let mut fast_forwarded = 0usize;
    let mut topic_failed_runtime = false;
    let mut written_topics: Vec<(PathBuf, String, ArtifactBaseline)> = Vec::new();
    let mut drifted_written: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut drifted_converged: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut deferred_member_ids: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for aid in &withheld_converged_ids {
        deferred_member_ids.insert(aid.clone());
    }
    for c in &conflicts {
        deferred_member_ids.insert(c.artifact_id.clone());
    }
    let record_apply_blocker = |blockers: &mut BTreeMap<String, String>,
                                blocker_ts: &mut BTreeMap<String, String>,
                                aid: &str,
                                rev: &str| {
        let member_ts_str = pending.member_updated_at.get(aid);
        let inc_ts = member_ts_str.and_then(|s| crate::brain::unpack::parse_rfc3339_utc(s));
        let cur_ts = blocker_ts
            .get(aid)
            .and_then(|s| crate::brain::unpack::parse_rfc3339_utc(s));
        // R16 Blocker #6: Compare against the ORIGINAL persisted blocker map BEFORE planning
        // provisionally cleared matching revisions so a failed older retry NEVER downgrades a
        // newer or legacy-un-timestamped persisted blocker!
        if let Some(orev) = orig_group_blockers.get(aid) {
            let orig_ts_str = orig_group_blocker_ts.get(aid);
            let orig_ts = orig_ts_str.and_then(|s| crate::brain::unpack::parse_rfc3339_utc(s));
            let supersedes_orig = match (inc_ts, orig_ts) {
                (Some(inc), Some(ots)) => inc >= ots && cur_ts.is_none_or(|cts| inc >= cts),
                _ => false,
            };
            if supersedes_orig {
                blockers.insert(aid.to_string(), rev.to_string());
                if let Some(ts) = member_ts_str
                    && !ts.trim().is_empty()
                {
                    blocker_ts.insert(aid.to_string(), ts.clone());
                }
            } else {
                blockers.insert(aid.to_string(), orev.clone());
                match orig_ts_str {
                    Some(ots_s) if !ots_s.trim().is_empty() => {
                        blocker_ts.insert(aid.to_string(), ots_s.clone());
                    }
                    _ => {
                        blocker_ts.remove(aid);
                    }
                }
            }
            return;
        }
        let can_update = match (blockers.contains_key(aid), inc_ts, cur_ts) {
            (false, _, _) => true,
            (true, Some(inc), Some(ext)) => inc >= ext,
            (true, _, _) => false,
        };
        if can_update {
            blockers.insert(aid.to_string(), rev.to_string());
            if let Some(ts) = member_ts_str
                && !ts.trim().is_empty()
            {
                blocker_ts.insert(aid.to_string(), ts.clone());
            }
        }
    };
    let root_claude_index_path = claude_mem_dir.join("MEMORY.md");

    for (idx, op) in plan.writes.iter().enumerate() {
        if op.member.logical_path == "MEMORY.md" {
            // Re-verify ALL converged AND already-written topic siblings on disk right
            // before publishing `MEMORY.md` (P1-08)!
            let mut dep_drifted = topic_failed_runtime;
            for conv in &plan.converged {
                if conv.member.logical_path != "MEMORY.md" {
                    let ok = conv.dest_path.is_file()
                        && hash_regular_file_no_follow(&conv.dest_path)
                            .ok()
                            .is_some_and(|(s, _)| s == conv.local_native_sha256);
                    if !ok {
                        dep_drifted = true;
                        drifted_converged.insert(conv.member.artifact_id.clone());
                        deferred_member_ids.insert(conv.member.artifact_id.clone());
                        record_apply_blocker(
                            &mut active_group_blockers,
                            &mut active_group_blocker_ts,
                            &conv.member.artifact_id,
                            &conv.member.revision_sha256,
                        );
                    }
                }
            }
            for (wp, expected_sha, wb) in &written_topics {
                let ok = wp.is_file()
                    && hash_regular_file_no_follow(wp)
                        .ok()
                        .is_some_and(|(s, _)| s == *expected_sha);
                if !ok {
                    dep_drifted = true;
                    drifted_written.insert(wb.artifact_id.clone());
                    deferred_member_ids.insert(wb.artifact_id.clone());
                    if *wp != root_claude_index_path {
                        record_apply_blocker(
                            &mut active_group_blockers,
                            &mut active_group_blocker_ts,
                            &wb.artifact_id,
                            &wb.shared_portable_sha256,
                        );
                    }
                }
            }
            if dep_drifted {
                let cbytes = op
                    .incoming_portable_bytes
                    .as_deref()
                    .unwrap_or(op.rendered_bytes.as_slice());
                let parked = park_conflict_file(&conflict_dir, &op.member.artifact_id, cbytes)?;
                conflicts.push(ConflictRecord {
                    artifact_id: op.member.artifact_id.clone(),
                    intended_dest: op.dest_path.display().to_string(),
                    parked_path: parked.display().to_string(),
                    reason: "MEMORY.md parked at apply time because a topic file in the same consistency group drifted or failed concurrently"
                        .to_string(),
                });
                deferred_member_ids.insert(op.member.artifact_id.clone());
                continue;
            }
        }
        let ok = apply_single_file_op_durable(
            &mut journal,
            idx,
            &paths.constant_home,
            &op.dest_path,
            &op.rendered_bytes,
            &op.rendered_bytes,
            &rollback_dir,
            &conflict_dir,
            &mut conflicts,
        )?;
        if ok {
            match op.decision {
                SyncDecision::FirstInstall => installed += 1,
                SyncDecision::FastForward => fast_forwarded += 1,
                _ => {}
            }
            let member_ts = pending
                .member_updated_at
                .get(&op.member.artifact_id)
                .cloned()
                .unwrap_or_default();
            // Use ONLY exact per-member pack attribution (NEVER borrow scope-wide `pending.pack_id` — P1-06)!
            let member_pack = pending
                .member_pack_id
                .get(&op.member.artifact_id)
                .cloned()
                .unwrap_or_default();
            let base_entry = ArtifactBaseline {
                peer_id: pending.peer_id.clone(),
                artifact_id: op.member.artifact_id.clone(),
                accepted_pack_id: member_pack,
                shared_portable_sha256: op.member.revision_sha256.clone(),
                installed_native_sha256: op.proposed_native_sha256.clone(),
                transformation_version: SANITIZER_VERSION.to_string(),
                binding_revision: binding_rev,
                state: "accepted".to_string(),
                accepted_pack_created_at: member_ts,
                seen_revisions: Vec::new(),
            };
            // Defer BOTH topics AND `MEMORY.md` index until atomic group verification (P1-08)!
            written_topics.push((
                op.dest_path.clone(),
                op.proposed_native_sha256.clone(),
                base_entry,
            ));
        } else {
            topic_failed_runtime = true;
            deferred_member_ids.insert(op.member.artifact_id.clone());
            if op.member.logical_path != "MEMORY.md" {
                record_apply_blocker(
                    &mut active_group_blockers,
                    &mut active_group_blocker_ts,
                    &op.member.artifact_id,
                    &op.member.revision_sha256,
                );
            }
        }
    }

    // P1-08: Atomically verify ALL written AND converged members in this Claude memory group
    // BEFORE acknowledging ANY baseline (including `MEMORY.md`)!
    let mut any_group_drifted = topic_failed_runtime;
    for (wp, expected_sha, wb) in &written_topics {
        let still_ok = !drifted_written.contains(&wb.artifact_id)
            && wp.is_file()
            && hash_regular_file_no_follow(wp)
                .ok()
                .is_some_and(|(s, _)| s == *expected_sha);
        if !still_ok {
            any_group_drifted = true;
            drifted_written.insert(wb.artifact_id.clone());
            deferred_member_ids.insert(wb.artifact_id.clone());
            if *wp != root_claude_index_path {
                record_apply_blocker(
                    &mut active_group_blockers,
                    &mut active_group_blocker_ts,
                    &wb.artifact_id,
                    &wb.shared_portable_sha256,
                );
            }
        }
    }
    for conv in &plan.converged {
        let still_matches = !drifted_converged.contains(&conv.member.artifact_id)
            && conv.dest_path.is_file()
            && hash_regular_file_no_follow(&conv.dest_path)
                .ok()
                .is_some_and(|(s, _)| s == conv.local_native_sha256);
        if !still_matches {
            any_group_drifted = true;
            drifted_converged.insert(conv.member.artifact_id.clone());
            deferred_member_ids.insert(conv.member.artifact_id.clone());
            if conv.member.logical_path != "MEMORY.md" {
                record_apply_blocker(
                    &mut active_group_blockers,
                    &mut active_group_blocker_ts,
                    &conv.member.artifact_id,
                    &conv.member.revision_sha256,
                );
            }
        }
    }
    if any_group_drifted {
        // R16 Blocker #6: Restore any original persisted blocker that planning provisionally
        // cleared (without downgrading newer/unknown timestamps!) when the group failed at apply time!
        for (k, v) in &orig_group_blockers {
            let orig_ts_str = orig_group_blocker_ts.get(k);
            let orig_ts = orig_ts_str.and_then(|s| crate::brain::unpack::parse_rfc3339_utc(s));
            let cur_ts = active_group_blocker_ts
                .get(k)
                .and_then(|s| crate::brain::unpack::parse_rfc3339_utc(s));
            let keep_cur = active_group_blockers.contains_key(k)
                && match (cur_ts, orig_ts) {
                    (Some(cts), Some(ots)) => cts >= ots,
                    _ => false,
                };
            if !keep_cur {
                active_group_blockers.insert(k.clone(), v.clone());
                match orig_ts_str {
                    Some(ots_s) if !ots_s.trim().is_empty() => {
                        active_group_blocker_ts.insert(k.clone(), ots_s.clone());
                    }
                    _ => {
                        active_group_blocker_ts.remove(k);
                    }
                }
            }
        }
        for (_, _, wb) in written_topics {
            deferred_member_ids.insert(wb.artifact_id);
        }
        for conv in &plan.converged {
            deferred_member_ids.insert(conv.member.artifact_id.clone());
        }
    } else {
        for (_, _, wb) in written_topics {
            baselines.upsert(wb);
        }
        for conv in &plan.converged {
            let member_ts = pending
                .member_updated_at
                .get(&conv.member.artifact_id)
                .cloned()
                .unwrap_or_default();
            // Use ONLY exact per-member pack attribution (NEVER borrow scope-wide `pending.pack_id` — P1-06)!
            let member_pack = pending
                .member_pack_id
                .get(&conv.member.artifact_id)
                .cloned()
                .unwrap_or_default();
            baselines.upsert(ArtifactBaseline {
                peer_id: pending.peer_id.clone(),
                artifact_id: conv.member.artifact_id.clone(),
                accepted_pack_id: member_pack,
                shared_portable_sha256: conv.member.revision_sha256.clone(),
                installed_native_sha256: conv.local_native_sha256.clone(),
                transformation_version: SANITIZER_VERSION.to_string(),
                binding_revision: binding_rev,
                state: "converged".to_string(),
                accepted_pack_created_at: member_ts,
                seen_revisions: Vec::new(),
            });
        }
    }

    // 4. Activate parked engrams through `merge_portable_engrams` (enforcing tombstones,
    //    permanent vetoes, per-engram live local evidence revalidation with fail-closed
    //    legacy default (`R6-P1-02` & `P1-24`), rebinding `repo_root`, and journaling surgical rollback — `P0-07`!).
    let mut engrams_activated = 0usize;
    let mut engrams_suppressed = 0usize;
    if !pending.engrams.is_empty() {
        let needs_any_evidence_check = pending.engrams.iter().any(|eg| {
            let is_vetoed = eg.status == crate::engram::LawStatus::Overruled
                || eg.overruled_by.is_some()
                || !eg.veto_events.is_empty();
            if is_vetoed || eg.provenance.is_none() {
                return false;
            }
            let key = crate::brain::unpack::pending_engram_evidence_key(eg);
            // Fail-closed legacy policy (`R6-P1-02`): if a pending engram lacks an explicit
            // per-engram entry in `engram_requires_local_evidence`, REQUIRE local evidence!
            pending
                .engram_requires_local_evidence
                .get(&key)
                .copied()
                .unwrap_or(true)
        });
        let local_evidence = if needs_any_evidence_check {
            Some(crate::brain::unpack::build_local_evidence_index(
                &paths.constant_home,
                &tombstones,
            )?)
        } else {
            None
        };
        let mut eligible = Vec::new();
        for eg in &pending.engrams {
            if let Some(ref prov) = eg.provenance
                && tombstones.is_volume_suppressed(
                    None,
                    prov.source_sha256.as_deref(),
                    None,
                    Some(&prov.handle),
                )
            {
                engrams_suppressed += 1;
                continue;
            }
            let is_vetoed = eg.status == crate::engram::LawStatus::Overruled
                || eg.overruled_by.is_some()
                || !eg.veto_events.is_empty();
            let key = crate::brain::unpack::pending_engram_evidence_key(eg);
            let eg_requires_evidence = pending
                .engram_requires_local_evidence
                .get(&key)
                .copied()
                .unwrap_or(true);
            if eg_requires_evidence
                && !is_vetoed
                && eg.provenance.is_some()
                && let Some(ref ev_idx) = local_evidence
            {
                let still_evidenced = eg.provenance.as_ref().is_some_and(|p| {
                    p.source_sha256.as_deref().is_some_and(|s| {
                        ev_idx.has_evidence_for(&p.handle, p.chapter, s, eg.repo_key.as_deref())
                    })
                });
                if !still_evidenced {
                    engrams_suppressed += 1;
                    continue;
                }
            }
            eligible.push(eg.clone());
        }
        if !eligible.is_empty() {
            // Write-ahead durability (P0-02, P0-07, P1-34): persist rollback preimages + WAL
            // BEFORE committing `engrams.jsonl`!
            let mutation_id = Uuid::new_v4().to_string();
            let mrep = engram::merge_portable_engrams_with_wal(
                &eligible,
                bindings,
                &mutation_id,
                |inserted_ids, merged_preimages| {
                    let rb = crate::brain::unpack::persist_engram_preimages_rollback(
                        &rollback_dir,
                        &mutation_id,
                        inserted_ids,
                        merged_preimages,
                    )?;
                    journal.append_event(&paths.constant_home, TxJournalEvent::EngramsMutated(rb))
                },
            )?;
            engrams_activated = mrep.inserted + mrep.merged;
            engrams_suppressed += mrep.suppressed_by_tombstone;
        }
    }

    // 5a. Persist explicit terminal dispositions for any kept-local / preserved-deletion
    //     pending members inside the rollback-protected transaction so no parked member is
    //     ever silently discarded without an auditable durable record (P1-09)!
    if !plan.kept_local_artifacts.is_empty() || !plan.preserved_deletion_artifacts.is_empty() {
        let disp_path = paths.constant_home.join("brain").join("dispositions.json");
        let disp_backup = crate::brain::unpack::snapshot_state_file_for_rollback(
            &disp_path,
            &rollback_dir,
            "dispositions",
        )?;
        journal.append_event(
            &paths.constant_home,
            TxJournalEvent::StateBackupAdded(disp_backup),
        )?;
        let mut records: Vec<PendingDispositionRecord> = match fs::symlink_metadata(&disp_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", disp_path.display()));
            }
            Ok(_) => {
                let raw =
                    read_regular_owned_single_link_bounded_no_follow(&disp_path, 16 * 1024 * 1024)?;
                serde_json::from_slice(&raw).with_context(|| {
                    format!(
                        "corrupted pending disposition ledger at {}; refusing to discard durable history",
                        disp_path.display()
                    )
                })?
            }
        };
        let rev_by_id: HashMap<&str, &str> = pending
            .members
            .iter()
            .map(|m| (m.artifact_id.as_str(), m.revision_sha256.as_str()))
            .collect();
        let now_ts = Utc::now().to_rfc3339();
        for (decision_label, list) in [
            ("keep_local", &plan.kept_local_artifacts),
            (
                "preserve_local_deletion",
                &plan.preserved_deletion_artifacts,
            ),
        ] {
            for aid in list {
                let rev = rev_by_id.get(aid.as_str()).copied().unwrap_or("");
                records.retain(|r| {
                    !(r.peer_id == pending.peer_id
                        && r.scope_id == pending.scope_id
                        && r.artifact_id == *aid)
                });
                records.push(PendingDispositionRecord {
                    peer_id: pending.peer_id.clone(),
                    scope_id: pending.scope_id.clone(),
                    artifact_id: aid.clone(),
                    revision_sha256: rev.to_string(),
                    decision: decision_label.to_string(),
                    recorded_at: now_ts.clone(),
                });
            }
        }
        let dbytes = serde_json::to_vec(&records)?;
        if dbytes.len() > 16 * 1024 * 1024 {
            bail!(
                "serialized pending disposition ledger ({} bytes) exceeds 16 MiB bound",
                dbytes.len()
            );
        }
        crate::brain::unpack::write_state_file_atomic_with_wal(
            &mut journal,
            &paths.constant_home,
            &disp_path,
            &dbytes,
        )?;
    }

    // 5. Retain unhandled members, conflicted/drifted members, AND any topic still holding an
    //    active blocker (`R12` Blocker #8: prevents `KeepLocal` topics retaining blockers from
    //    falling out of `pending.members` across repeated calibrations!) inside
    //    `pending_dir/manifest.json` INSIDE `Applying` (rollback-protected!) BEFORE
    //    committing `baselines.json` + `TxState::Committed` (P0-02 & P1-09)!
    for blocked_aid in active_group_blockers.keys() {
        deferred_member_ids.insert(blocked_aid.clone());
    }
    let mut retained_members = unhandled_members;
    for m in &pending.members {
        if deferred_member_ids.contains(&m.artifact_id)
            && !retained_members
                .iter()
                .any(|r| r.artifact_id == m.artifact_id)
        {
            retained_members.push(m.clone());
        }
    }
    let remaining_unhandled = retained_members.len();
    let remaining_blockers = active_group_blockers.len();
    let keep_pending_manifest = remaining_unhandled > 0 || remaining_blockers > 0;
    if !keep_pending_manifest {
        journal.append_event(
            &paths.constant_home,
            TxJournalEvent::StateBackupDeleted {
                target_path: pending_manifest_path.display().to_string(),
            },
        )?;
        unlink_in_dir_fd(&pending_manifest_path)?;
    } else {
        active_group_blocker_ts.retain(|k, _| active_group_blockers.contains_key(k));
        let mut updated = pending.clone();
        updated.members = retained_members;
        updated.engrams.clear();
        updated.engram_requires_local_evidence.clear();
        updated.engram_pack_id.clear();
        updated.blocked_claude_index_topics = active_group_blockers;
        updated.blocked_claude_index_topic_updated_at = active_group_blocker_ts;
        updated.updated_at = Utc::now().to_rfc3339();
        let mbytes = serde_json::to_vec(&updated)?;
        if mbytes.len() > MAX_PENDING_MANIFEST_BYTES {
            bail!(
                "serialized pending manifest ({} bytes) exceeds limit ({} bytes)",
                mbytes.len(),
                MAX_PENDING_MANIFEST_BYTES
            );
        }
        crate::brain::unpack::write_state_file_atomic_with_wal(
            &mut journal,
            &paths.constant_home,
            &pending_manifest_path,
            &mbytes,
        )?;
    }

    baselines.save_with_wal(&paths.constant_home, &mut journal)?;
    if !keep_pending_manifest {
        journal
            .pending_cleanup_dirs
            .push(pending_dir.display().to_string());
    }
    journal.state = TxState::Committed;
    journal.save(&paths.constant_home)?;
    if !keep_pending_manifest {
        match fs::remove_dir_all(pending_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to clean activated pending scope directory {}",
                        pending_dir.display()
                    )
                });
            }
        }
        journal.pending_cleanup_dirs.clear();
    }
    crate::brain::unpack::remove_rollback_dir_strict(&rollback_dir)?;
    journal.engram_rollbacks.clear();
    journal.rollback_swaps.clear();
    journal.quarantine_unlinks.clear();
    journal.state = TxState::Cleaned;
    journal.save(&paths.constant_home)?;
    let _ = crate::brain::archive::unlink_in_dir_fd(
        &TransactionJournal::dir(&paths.constant_home, &journal.transfer_id)
            .join(crate::brain::unpack::DISPLACED_VERIFIED_WAL_NAME),
    )?;

    Ok(ActivationOutcome {
        installed,
        fast_forwarded,
        converged: if any_group_drifted {
            0
        } else {
            plan.converged.len()
        },
        kept_local_artifacts: plan.kept_local_artifacts,
        preserved_deletion_artifacts: plan.preserved_deletion_artifacts,
        engrams_activated,
        engrams_suppressed,
        conflicts,
        truncation_warnings: plan.truncation_warnings,
        remaining_unhandled,
        remaining_blockers,
    })
}

pub fn load_all_pending_scopes(
    constant_home: &Path,
) -> Result<Vec<(PathBuf, PendingScopeManifest)>> {
    let root = constant_home.join("brain").join("pending");
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(&root).with_context(|| format!("failed to read {}", root.display()))?
    {
        let entry =
            entry.with_context(|| format!("failed to enumerate entry under {}", root.display()))?;
        dirs.push(entry.path());
    }
    dirs.sort();
    for d in dirs {
        let mpath = d.join("manifest.json");
        match fs::symlink_metadata(&mpath) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("failed to stat {}", mpath.display())),
            Ok(_) => {}
        }
        let raw = read_regular_owned_single_link_bounded_no_follow(
            &mpath,
            MAX_PENDING_MANIFEST_BYTES as u64,
        )?;
        let m = serde_json::from_slice::<PendingScopeManifest>(&raw)
            .with_context(|| format!("corrupted pending scope manifest {}", mpath.display()))?;
        for (idx, eg) in m.engrams.iter().enumerate() {
            engram::validate_engram_schema(eg).with_context(|| {
                format!(
                    "legacy or invalid engram schema at {}[engrams:{}] (R7-P0-02)",
                    mpath.display(),
                    idx
                )
            })?;
        }
        out.push((d, m));
    }
    Ok(out)
}

fn discover_git_checkouts_bounded(dir: &Path, max_depth: usize, out: &mut Vec<PathBuf>) {
    if dir.join(".git").exists() {
        out.push(dir.to_path_buf());
        return;
    }
    if max_depth == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || matches!(name, "node_modules" | "target" | "dist" | "build") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        discover_git_checkouts_bounded(&p, max_depth - 1, out);
    }
}
