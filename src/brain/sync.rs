//! Phase 3 Milestone 1: Four-runtime instruction discovery preview, marker-bound
//! reversible global preference sharing, and byte-exact removal (`constant brain sync`).
//!
//! Guarantees:
//! - Default posture (`--dry-run`) is 100% read-only: never creates `~/.constant`,
//!   never acquires write locks, and never mutates any runtime file.
//! - Distinguishes **observed** files on disk from **predicted** runtime loading
//!   (`observed_file_predicted_load`); never claims a content hash proves a runtime
//!   loaded an instruction file.
//! - Respects runtime precedence and fallback contracts before proposing edits:
//!   Codex `AGENTS.override.md` shadowing + 32 KiB budget, OpenCode `~/.claude/CLAUDE.md`
//!   fallback preservation, Claude project/ancestor instruction visibility, and
//!   Antigravity `global_rules.md` vs `GEMINI.md` discovery.
//! - Reserves `<!-- constant:start brain v1 -->` .. `<!-- constant:end -->` via
//!   `wiring.rs` so `brain pack` strips generated blocks cleanly (zero self-ingestion),
//!   preserving LF/CRLF line endings, missing trailing newlines, and every byte outside
//!   the owned region.
//! - Refuses malformed fences, legacy `<!-- constant:brain:*` markers, duplicate blocks,
//!   symlinks, unowned or locally edited blocks, secrets, and machine-local paths.
//! - Binds `--apply --approve-plan <PLAN_SHA256>` under `BrainTxLock` to live source,
//!   destination, override, and fallback digests; stops without mutating on any drift.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alembic::sha256;
use crate::brain::archive::{
    CheckedReplaceResult, MAX_CONFIG_MEMBER_BYTES, create_private_dir_0700,
    ensure_no_symlink_components_under, fsync_dir_strict, publish_atomic_no_replace_with_owner_wal,
    read_regular_bounded_no_follow, replace_atomic_checked_preimage_mode_with_full_wal,
    stat_and_hash_regular_file_stable_no_follow, stat_dev_ino_no_follow_strict,
    unlink_in_dir_fd_if_dev_ino_and_sha_with_wal, write_atomic_file_mode,
};
use crate::brain::pack::RuntimePaths;
use crate::brain::unpack::{BrainTxLock, recover_incomplete_transactions};
use crate::brain::wiring::{
    BRAIN_SYNC_END_MARKER, BRAIN_SYNC_START_MARKER, BrainSyncRemoveOutcome, BrainSyncSpliceOutcome,
    LineEnding, brain_sync_block_content_sha256, remove_brain_sync_block, residual_secret_scan,
    scan_brain_sync_block, splice_brain_sync_block, strip_constant_managed_blocks,
};

pub const BRAIN_SYNC_PLAN_SCHEMA: &str = "constant-brain-sync-plan/v1";
pub const BRAIN_SYNC_STATE_SCHEMA: &str = "constant-brain-sync-state/v1";
pub const BRAIN_SYNC_RUN_SCHEMA: &str = "constant-brain-sync-run/v1";
const CODEX_DEFAULT_BUDGET_BYTES: usize = 32 * 1024;
const DEFAULT_SHARED_RULES_REL: &str = "brain/shared_global_rules.md";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncRuntime {
    Claude,
    Codex,
    Antigravity,
    Opencode,
}

impl SyncRuntime {
    pub const fn all() -> [Self; 4] {
        [Self::Claude, Self::Codex, Self::Antigravity, Self::Opencode]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Opencode => "opencode",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity (Neon)",
            Self::Opencode => "OpenCode",
        }
    }

    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "agy",
            Self::Opencode => "opencode",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claudecode" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "antigravity" | "agy" | "neon" => Ok(Self::Antigravity),
            "opencode" | "open-code" => Ok(Self::Opencode),
            other => bail!(
                "unknown runtime `{other}` (expected one of: claude, codex, antigravity, opencode)"
            ),
        }
    }

    pub fn global_target_path(self, paths: &RuntimePaths) -> PathBuf {
        match self {
            Self::Claude => paths.claude_home.join("CLAUDE.md"),
            Self::Codex => paths.codex_home.join("AGENTS.md"),
            Self::Antigravity => paths
                .gemini_home
                .join("antigravity")
                .join("global_rules.md"),
            Self::Opencode => paths.opencode_config_home.join("AGENTS.md"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncAction {
    AuditPreview,
    Sync,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetDisposition {
    AuditObserved,
    AuthoritativeSource,
    AlreadyCovered,
    NoopConverged,
    WouldCreate,
    WouldUpdate,
    WouldRemoveBlock,
    WouldDeleteCreatedFile,
    Shadowed,
    FallbackMasked,
    ScopedConflict,
    Blocked,
}

impl TargetDisposition {
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::WouldCreate
                | Self::WouldUpdate
                | Self::WouldRemoveBlock
                | Self::WouldDeleteCreatedFile
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditObserved => "audit_observed",
            Self::AuthoritativeSource => "authoritative_source",
            Self::AlreadyCovered => "already_covered",
            Self::NoopConverged => "noop_converged",
            Self::WouldCreate => "would_create",
            Self::WouldUpdate => "would_update",
            Self::WouldRemoveBlock => "would_remove_block",
            Self::WouldDeleteCreatedFile => "would_delete_created_file",
            Self::Shadowed => "shadowed",
            Self::FallbackMasked => "fallback_masked",
            Self::ScopedConflict => "scoped_conflict",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObservedFile {
    pub path: String,
    pub role: String,
    pub exists: bool,
    pub is_symlink: bool,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRuleConflict {
    pub proposed_line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proposed_scope: Vec<String>,
    pub local_line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_scope: Vec<String>,
    pub local_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivalenceUncertainty {
    pub proposed_line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proposed_scope: Vec<String>,
    pub local_line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_scope: Vec<String>,
    pub local_source: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RejectedSourceLine {
    pub line_number: usize,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncSourceSpec {
    pub label: String,
    pub resolved_path: String,
    pub source_sha256: String,
    /// Structure-preserving active projection lines rendered verbatim into the owned
    /// `brain v1` block (preserving active headings, section breaks, indentation,
    /// nested exceptions, and fenced code blocks; never flattening scoped sections).
    pub authored_rule_lines: Vec<String>,
    /// Count of active non-heading instruction items projected from the source.
    pub active_rule_count: usize,
    /// True when the projected source includes scoped headings, conditional clauses,
    /// or indented exception sub-rules.
    pub has_scoped_or_conditional_sections: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_historical_lines: Vec<RejectedSourceLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_lines: Vec<RejectedSourceLine>,
    #[serde(skip)]
    parsed_items: Vec<ParsedInstructionItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetSyncPlan {
    pub runtime: SyncRuntime,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    pub observation_kind: String,
    pub target_path: String,
    pub target_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimage_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimage_dev_ino: Option<(u64, u64)>,
    pub disposition: TargetDisposition,
    pub summary: String,
    pub observed_files: Vec<ObservedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub precedence_notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ScopedRuleConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertain_matches: Vec<EquivalenceUncertainty>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_file_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_block_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_block_content_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_leading_sep: Option<LineEnding>,
    pub bytes_delta: isize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_preview: Option<String>,
    #[serde(skip)]
    rendered_bytes: Option<Vec<u8>>,
    #[serde(skip)]
    preimage_stat: Option<(u64, u64, u64, i64, i64)>,
    #[serde(skip)]
    preimage_mode: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncPlanReport {
    pub schema: String,
    pub action: SyncAction,
    pub dry_run: bool,
    pub applied: bool,
    pub plan_sha256: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SyncSourceSpec>,
    pub targets: Vec<TargetSyncPlan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchanged_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_targets: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SyncOptions {
    /// Authored global rule source (`claude|codex|antigravity|opencode` or file path).
    pub source: Option<String>,
    /// Subset of target runtimes (defaults to all 4).
    pub targets: Vec<SyncRuntime>,
    /// Optional project directory to inspect for precedence/coverage visibility (read-only).
    pub cwd: Option<PathBuf>,
    /// Preview or apply removal of owned `<!-- constant:start brain v1 -->` blocks.
    pub remove: bool,
    /// Apply mutations instead of read-only dry-run preview.
    pub apply: bool,
    /// Required exact 64-hex `plan_sha256` from a matching dry-run preview when `apply == true`.
    pub approve_plan: Option<String>,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            source: None,
            targets: SyncRuntime::all().to_vec(),
            cwd: None,
            remove: false,
            apply: false,
            approve_plan: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnedSyncEntry {
    runtime: SyncRuntime,
    target_path: String,
    block_sha256: String,
    block_content_sha256: String,
    last_file_sha256: String,
    source_label: String,
    source_sha256: String,
    created_file: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    added_leading_sep: Option<LineEnding>,
    updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BrainSyncStateStore {
    schema: String,
    entries: BTreeMap<String, OwnedSyncEntry>,
}

impl Default for BrainSyncStateStore {
    fn default() -> Self {
        Self {
            schema: BRAIN_SYNC_STATE_SCHEMA.to_string(),
            entries: BTreeMap::new(),
        }
    }
}

impl BrainSyncStateStore {
    fn state_path(constant_home: &Path) -> PathBuf {
        constant_home.join("brain").join("sync_state.json")
    }

    fn load_readonly(constant_home: &Path) -> Result<Self> {
        let path = Self::state_path(constant_home);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to stat brain sync state {}", path.display())
                });
            }
            Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                bail!(
                    "refusing non-regular or symlinked brain sync state {}",
                    path.display()
                );
            }
            Ok(_) => {}
        }
        let raw = read_regular_bounded_no_follow(&path, MAX_CONFIG_MEMBER_BYTES)?;
        let store: Self = serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse brain sync state {}", path.display()))?;
        if store.schema != BRAIN_SYNC_STATE_SCHEMA {
            bail!(
                "unsupported brain sync state schema `{}` in {} (expected `{}`)",
                store.schema,
                path.display(),
                BRAIN_SYNC_STATE_SCHEMA
            );
        }
        Ok(store)
    }

    fn save(&self, constant_home: &Path) -> Result<()> {
        let brain_dir = constant_home.join("brain");
        create_private_dir_0700(&brain_dir)?;
        let path = Self::state_path(constant_home);
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_file_mode(&path, &bytes, 0o600, true)
    }

    fn entry_key(path: &Path) -> String {
        fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .display()
            .to_string()
    }

    fn get_for_path(&self, path: &Path) -> Option<&OwnedSyncEntry> {
        let key = Self::entry_key(path);
        self.entries
            .get(&key)
            .or_else(|| self.entries.get(&path.display().to_string()))
    }

    fn upsert(&mut self, path: &Path, entry: OwnedSyncEntry) {
        let raw_key = path.display().to_string();
        let canon_key = Self::entry_key(path);
        if raw_key != canon_key {
            self.entries.remove(&raw_key);
        }
        self.entries.insert(canon_key, entry);
    }

    fn remove_for_path(&mut self, path: &Path) {
        let raw_key = path.display().to_string();
        let canon_key = Self::entry_key(path);
        self.entries.remove(&raw_key);
        self.entries.remove(&canon_key);
    }
}

#[derive(Serialize)]
struct PlanDigestTarget<'a> {
    runtime: SyncRuntime,
    detected_version: Option<&'a str>,
    target_path: &'a str,
    target_exists: bool,
    preimage_sha256: Option<&'a str>,
    preimage_dev_ino: Option<(u64, u64)>,
    disposition: TargetDisposition,
    proposed_file_sha256: Option<&'a str>,
    proposed_block_sha256: Option<&'a str>,
    added_leading_sep: Option<LineEnding>,
    observed_files: &'a [ObservedFile],
    conflicts: &'a [ScopedRuleConflict],
    uncertain_matches: &'a [EquivalenceUncertainty],
}

#[derive(Serialize)]
struct PlanDigestInput<'a> {
    schema: &'a str,
    action: SyncAction,
    scope: &'a str,
    source_path: Option<&'a str>,
    source_sha256: Option<&'a str>,
    source_lines: Option<&'a [String]>,
    targets: Vec<PlanDigestTarget<'a>>,
}

#[derive(Serialize)]
struct SyncRunBackupManifest {
    schema: String,
    run_id: String,
    plan_sha256: String,
    action: SyncAction,
    created_at: String,
    backups: Vec<SyncRunBackupEntry>,
}

#[derive(Serialize)]
struct SyncRunBackupEntry {
    runtime: SyncRuntime,
    target_path: String,
    preimage_sha256: Option<String>,
    backup_file: Option<String>,
}

/// Execute `constant brain sync` (strictly read-only preview unless `--apply --approve-plan`).
pub fn run_brain_sync(opts: &SyncOptions) -> Result<SyncPlanReport> {
    let paths = RuntimePaths::discover()?;
    if !opts.apply {
        return build_sync_plan(&paths, opts);
    }

    let approved = opts
        .approve_plan
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(approved_sha) = approved else {
        let preview = build_sync_plan(&paths, opts)?;
        bail!(
            "`constant brain sync --apply` requires explicit `--approve-plan {}` after reviewing the preview",
            preview.plan_sha256
        );
    };
    if approved_sha.len() != 64 || !approved_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid `--approve-plan` digest `{approved_sha}` (expected 64 lowercase hex chars)");
    }

    let _tx_lock = BrainTxLock::acquire(&paths.constant_home)?;
    let _ = recover_incomplete_transactions(&paths.constant_home)?;

    let mut live_plan = build_sync_plan(&paths, opts)?;
    if !live_plan.plan_sha256.eq_ignore_ascii_case(approved_sha) {
        bail!(
            "plan_sha256 mismatch (approved {approved_sha}, live {}): source, destination, override, or runtime state drifted since preview; re-run dry-run preview before applying",
            live_plan.plan_sha256
        );
    }

    if live_plan.action == SyncAction::AuditPreview {
        bail!(
            "cannot `--apply` an audit-only preview without `--source <claude|codex|antigravity|opencode|PATH>` or `--remove`"
        );
    }

    let mutating_indices: Vec<usize> = live_plan
        .targets
        .iter()
        .enumerate()
        .filter(|(_, t)| t.disposition.is_mutating())
        .map(|(idx, _)| idx)
        .collect();

    if mutating_indices.is_empty() {
        live_plan.dry_run = false;
        live_plan.applied = true;
        return Ok(live_plan);
    }

    // Persist private pre-apply backup snapshots before mutating any destination file.
    let run_id = Uuid::new_v4().to_string();
    let run_dir = paths
        .constant_home
        .join("brain")
        .join("sync-runs")
        .join(&run_id);
    create_private_dir_0700(&run_dir)?;

    let mut backups = Vec::new();
    for (slot, &idx) in mutating_indices.iter().enumerate() {
        let target = &live_plan.targets[idx];
        let target_path = Path::new(&target.target_path);
        let backup_file = if target.target_exists {
            let orig = read_regular_bounded_no_follow(target_path, MAX_CONFIG_MEMBER_BYTES)
                .with_context(|| {
                    format!(
                        "failed reading {} for pre-apply backup",
                        target_path.display()
                    )
                })?;
            let orig_sha = sha256::hex_bytes(&orig);
            if target
                .preimage_sha256
                .as_deref()
                .is_some_and(|exp| !exp.eq_ignore_ascii_case(&orig_sha))
            {
                let _ = fs::remove_dir_all(&run_dir);
                bail!(
                    "destination {} drifted while preparing pre-apply backup; aborting without changes",
                    target_path.display()
                );
            }
            let bname = format!("backup-{slot:02}-{}.orig", target.runtime.as_str());
            let bpath = run_dir.join(&bname);
            write_atomic_file_mode(&bpath, &orig, 0o600, true)?;
            Some(bname)
        } else {
            None
        };
        backups.push(SyncRunBackupEntry {
            runtime: target.runtime,
            target_path: target.target_path.clone(),
            preimage_sha256: target.preimage_sha256.clone(),
            backup_file,
        });
    }
    let manifest = SyncRunBackupManifest {
        schema: BRAIN_SYNC_RUN_SCHEMA.to_string(),
        run_id: run_id.clone(),
        plan_sha256: live_plan.plan_sha256.clone(),
        action: live_plan.action,
        created_at: Utc::now().to_rfc3339(),
        backups,
    };
    write_atomic_file_mode(
        &run_dir.join("manifest.json"),
        &serde_json::to_vec_pretty(&manifest)?,
        0o600,
        true,
    )?;

    let mut state = BrainSyncStateStore::load_readonly(&paths.constant_home)?;
    let mut changed_targets: Vec<String> = Vec::new();
    let source_label = live_plan
        .source
        .as_ref()
        .map(|s| s.label.clone())
        .unwrap_or_default();
    let source_sha = live_plan
        .source
        .as_ref()
        .map(|s| s.source_sha256.clone())
        .unwrap_or_default();

    for &idx in &mutating_indices {
        let target = &live_plan.targets[idx];
        let target_path = Path::new(&target.target_path);
        let apply_res = apply_single_target(target, target_path, &paths);
        if let Err(err) = apply_res {
            let changed_note = if changed_targets.is_empty() {
                "no target files were modified".to_string()
            } else {
                format!(
                    "earlier target(s) already updated: [{}]; backups preserved at {}",
                    changed_targets.join(", "),
                    run_dir.display()
                )
            };
            return Err(err).with_context(|| {
                format!(
                    "failed applying brain sync to {} ({changed_note})",
                    target_path.display()
                )
            });
        }
        changed_targets.push(target.target_path.clone());
        match target.disposition {
            TargetDisposition::WouldCreate | TargetDisposition::WouldUpdate => {
                let created_file = target.disposition == TargetDisposition::WouldCreate
                    || state
                        .get_for_path(target_path)
                        .is_some_and(|e| e.created_file);
                state.upsert(
                    target_path,
                    OwnedSyncEntry {
                        runtime: target.runtime,
                        target_path: target.target_path.clone(),
                        block_sha256: target.proposed_block_sha256.clone().unwrap_or_default(),
                        block_content_sha256: target
                            .proposed_block_content_sha256
                            .clone()
                            .unwrap_or_default(),
                        last_file_sha256: target.proposed_file_sha256.clone().unwrap_or_default(),
                        source_label: source_label.clone(),
                        source_sha256: source_sha.clone(),
                        created_file,
                        added_leading_sep: target.added_leading_sep,
                        updated_at: Utc::now().to_rfc3339(),
                    },
                );
            }
            TargetDisposition::WouldRemoveBlock | TargetDisposition::WouldDeleteCreatedFile => {
                state.remove_for_path(target_path);
            }
            _ => {}
        }
        state.save(&paths.constant_home)?;
    }

    let _ = fs::remove_dir_all(&run_dir);
    live_plan.dry_run = false;
    live_plan.applied = true;
    live_plan.changed_targets = changed_targets;
    Ok(live_plan)
}

fn apply_single_target(
    target: &TargetSyncPlan,
    target_path: &Path,
    paths: &RuntimePaths,
) -> Result<()> {
    let root = runtime_root_for_target(target.runtime, paths);
    if let Ok(rel) = target_path.strip_prefix(&root) {
        let _ = ensure_no_symlink_components_under(&root, rel)?;
    }
    match target.disposition {
        TargetDisposition::WouldCreate => {
            let bytes = target
                .rendered_bytes
                .as_deref()
                .context("missing rendered bytes for WouldCreate target")?;
            if let Some(parent) = target_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let created =
                publish_atomic_no_replace_with_owner_wal(target_path, bytes, 0o600, |_| Ok(()))?;
            if created.is_none() {
                bail!(
                    "target {} appeared concurrently before creation; aborting to preserve it",
                    target_path.display()
                );
            }
            if let Some(parent) = target_path.parent() {
                fsync_dir_strict(parent)?;
            }
        }
        TargetDisposition::WouldUpdate | TargetDisposition::WouldRemoveBlock => {
            let bytes = target
                .rendered_bytes
                .as_deref()
                .context("missing rendered bytes for update target")?;
            let pre_sha = target.preimage_sha256.as_deref();
            let res = replace_atomic_checked_preimage_mode_with_full_wal(
                target_path,
                bytes,
                target.preimage_mode,
                target.preimage_stat,
                pre_sha,
                |_, _| Ok(()),
                |_, _, _| Ok(()),
                |_, _| Ok(()),
            )?;
            if res != CheckedReplaceResult::Replaced {
                bail!(
                    "target {} drifted concurrently before atomic replacement ({res:?}); replan before retrying",
                    target_path.display()
                );
            }
        }
        TargetDisposition::WouldDeleteCreatedFile => {
            let pre_sha = target.preimage_sha256.as_deref();
            #[cfg(unix)]
            {
                let dev_ino = target
                    .preimage_dev_ino
                    .context("missing Unix (dev, ino) for WouldDeleteCreatedFile")?;
                let removed = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
                    target_path,
                    dev_ino,
                    pre_sha,
                    |_| Ok(()),
                )?;
                if !removed {
                    bail!(
                        "sync-created file {} changed concurrently before removal; preserving it",
                        target_path.display()
                    );
                }
            }
            #[cfg(not(unix))]
            {
                let _ = pre_sha;
                fs::remove_file(target_path)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn runtime_root_for_target(rt: SyncRuntime, paths: &RuntimePaths) -> PathBuf {
    match rt {
        SyncRuntime::Claude => paths.claude_home.clone(),
        SyncRuntime::Codex => paths.codex_home.clone(),
        SyncRuntime::Antigravity => paths.gemini_home.clone(),
        SyncRuntime::Opencode => paths.opencode_config_home.clone(),
    }
}

/// Build a strictly read-only four-runtime preview and deterministic `plan_sha256`.
pub fn build_sync_plan(paths: &RuntimePaths, opts: &SyncOptions) -> Result<SyncPlanReport> {
    let state = BrainSyncStateStore::load_readonly(&paths.constant_home)?;
    let selected_targets: Vec<SyncRuntime> = if opts.targets.is_empty() {
        SyncRuntime::all().to_vec()
    } else {
        let mut uniq = BTreeSet::new();
        let mut out = Vec::new();
        for &rt in &opts.targets {
            if uniq.insert(rt) {
                out.push(rt);
            }
        }
        out
    };

    let (action, source_spec, source_canon_path) = if opts.remove {
        (SyncAction::Remove, None, None)
    } else if let Some(ref src_arg) = opts.source {
        let spec = load_sync_source(paths, src_arg)?;
        let canon = fs::canonicalize(&spec.resolved_path)
            .unwrap_or_else(|_| PathBuf::from(&spec.resolved_path));
        (SyncAction::Sync, Some(spec), Some(canon))
    } else {
        let default_path = paths.constant_home.join(DEFAULT_SHARED_RULES_REL);
        if fs::symlink_metadata(&default_path).is_ok() {
            let spec = load_sync_source(paths, &default_path.display().to_string())?;
            let canon = fs::canonicalize(&spec.resolved_path)
                .unwrap_or_else(|_| PathBuf::from(&spec.resolved_path));
            (SyncAction::Sync, Some(spec), Some(canon))
        } else {
            (SyncAction::AuditPreview, None, None)
        }
    };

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

    let mut targets = Vec::with_capacity(selected_targets.len());
    for rt in selected_targets {
        let plan = evaluate_runtime_target(
            rt,
            paths,
            &state,
            action,
            source_spec.as_ref(),
            source_canon_path.as_deref(),
            cwd_canon.as_deref(),
        )?;
        targets.push(plan);
    }

    let digest_input = PlanDigestInput {
        schema: BRAIN_SYNC_PLAN_SCHEMA,
        action,
        scope: "global",
        source_path: source_spec.as_ref().map(|s| s.resolved_path.as_str()),
        source_sha256: source_spec.as_ref().map(|s| s.source_sha256.as_str()),
        source_lines: source_spec
            .as_ref()
            .map(|s| s.authored_rule_lines.as_slice()),
        targets: targets
            .iter()
            .map(|t| PlanDigestTarget {
                runtime: t.runtime,
                detected_version: t.detected_version.as_deref(),
                target_path: &t.target_path,
                target_exists: t.target_exists,
                preimage_sha256: t.preimage_sha256.as_deref(),
                preimage_dev_ino: t.preimage_dev_ino,
                disposition: t.disposition,
                proposed_file_sha256: t.proposed_file_sha256.as_deref(),
                proposed_block_sha256: t.proposed_block_sha256.as_deref(),
                added_leading_sep: t.added_leading_sep,
                observed_files: &t.observed_files,
                conflicts: &t.conflicts,
                uncertain_matches: &t.uncertain_matches,
            })
            .collect(),
    };
    let plan_sha256 = sha256::hex_bytes(&serde_json::to_vec(&digest_input)?);

    let mut unchanged_targets = Vec::new();
    let mut skipped_targets = Vec::new();
    let mut blocked_targets = Vec::new();
    for t in &targets {
        match t.disposition {
            TargetDisposition::NoopConverged | TargetDisposition::AlreadyCovered => {
                unchanged_targets.push(t.target_path.clone());
            }
            TargetDisposition::AuditObserved
            | TargetDisposition::AuthoritativeSource
            | TargetDisposition::Shadowed
            | TargetDisposition::FallbackMasked
            | TargetDisposition::ScopedConflict => {
                skipped_targets.push(t.target_path.clone());
            }
            TargetDisposition::Blocked => {
                blocked_targets.push(t.target_path.clone());
            }
            TargetDisposition::WouldCreate
            | TargetDisposition::WouldUpdate
            | TargetDisposition::WouldRemoveBlock
            | TargetDisposition::WouldDeleteCreatedFile => {}
        }
    }

    Ok(SyncPlanReport {
        schema: BRAIN_SYNC_PLAN_SCHEMA.to_string(),
        action,
        dry_run: true,
        applied: false,
        plan_sha256,
        scope: "global".to_string(),
        cwd: cwd_canon.map(|p| p.display().to_string()),
        source: source_spec,
        targets,
        changed_targets: Vec::new(),
        unchanged_targets,
        skipped_targets,
        blocked_targets,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SectionStatus {
    /// Root content or a single generic global-document H1 title (`heading_path = []`).
    ActiveUnconditional,
    /// Any H2-H6 heading, any non-generic H1, any H1 in a multi-H1 document,
    /// or any colon-terminated scoped lead-in (`For Region Alpha:`).
    ActiveScoped,
    /// Explicit historical/obsolete/deprecated/superseded/retired/archived section.
    Historical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItemQualifier {
    /// Active rule in an unconditional section with no conditional/exception cues and no nested children.
    Unconditional,
    /// Active rule under a scoped heading, with indented child exceptions/clauses, or with inline condition/exception cues.
    ConditionalOrException,
    /// Explicit obsolete/historical/deprecated/strikethrough statement (never active; never covers unconditional rules).
    Historical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoricalStrength {
    /// Explicit deprecation/obsolescence/strikethrough (`## Deprecated`, `## Obsolete`, `~~...~~`, `Deprecated:`).
    ExplicitDeprecation,
    /// Past-tense/historical narrative (`## Historical`, `Previously ...`, `We used to ...`, `Formerly ...`).
    HistoricalNarrative,
}

#[derive(Clone, Debug)]
struct HeadingFrame {
    level: u8,
    raw_lines: Vec<String>,
    display_label: String,
    norm_title: String,
    status: SectionStatus,
    historical_strength: Option<HistoricalStrength>,
    emitted: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedInstructionItem {
    pub(crate) line_number: usize,
    pub(crate) heading_path: Vec<String>,
    pub(crate) heading_display: Vec<String>,
    pub(crate) inline_condition: Option<String>,
    pub(crate) raw_lines: Vec<String>,
    pub(crate) head_norm: String,
    pub(crate) base_clause_norm: String,
    pub(crate) children_norm: Vec<String>,
    pub(crate) full_canonical: String,
    pub(crate) qualifier: ItemQualifier,
    pub(crate) historical_strength: Option<HistoricalStrength>,
    pub(crate) is_code_block: bool,
}

impl ParsedInstructionItem {
    pub(crate) fn primary_raw_line(&self) -> &str {
        self.raw_lines
            .first()
            .map(String::as_str)
            .unwrap_or("")
            .trim()
    }

    pub(crate) fn effective_scope(&self) -> Vec<String> {
        let mut scope = self.heading_path.clone();
        if let Some(ref cond) = self.inline_condition {
            scope.push(cond.clone());
        }
        scope
    }

    pub(crate) fn display_scope(&self) -> Vec<String> {
        let mut scope = self.heading_display.clone();
        if let Some(ref cond) = self.inline_condition {
            scope.push(cond.clone());
        }
        scope
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ParsedInstructionDoc {
    pub(crate) projected_lines: Vec<String>,
    pub(crate) active_items: Vec<ParsedInstructionItem>,
    pub(crate) historical_items: Vec<ParsedInstructionItem>,
    pub(crate) omitted_historical_lines: Vec<RejectedSourceLine>,
    pub(crate) rejected_lines: Vec<RejectedSourceLine>,
    pub(crate) has_scoped_or_conditional_sections: bool,
}

fn load_sync_source(paths: &RuntimePaths, src_arg: &str) -> Result<SyncSourceSpec> {
    let (label, resolved_path) = if let Ok(rt) = SyncRuntime::parse(src_arg) {
        (rt.as_str().to_string(), rt.global_target_path(paths))
    } else {
        let p = PathBuf::from(src_arg);
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("custom-rules");
        (format!("file:{name}"), p)
    };

    let meta = fs::symlink_metadata(&resolved_path).with_context(|| {
        format!(
            "brain sync source `{}` does not exist or cannot be stat'd",
            resolved_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing non-regular or symlinked brain sync source {}",
            resolved_path.display()
        );
    }

    let raw = read_regular_bounded_no_follow(&resolved_path, MAX_CONFIG_MEMBER_BYTES)
        .with_context(|| {
            format!(
                "failed reading brain sync source {}",
                resolved_path.display()
            )
        })?;
    let text = std::str::from_utf8(&raw).with_context(|| {
        format!(
            "brain sync source {} is not valid UTF-8",
            resolved_path.display()
        )
    })?;
    // Strip Constant-managed blocks AND quoted delivery echoes FIRST so generated text can
    // NEVER re-enter as authored input!
    let authored = strip_generated_and_quoted_delivery_authority(text).with_context(|| {
        format!(
            "brain sync source {} has malformed or unrecognized Constant markers",
            resolved_path.display()
        )
    })?;
    let source_sha256 = sha256::hex_bytes(authored.as_bytes());

    if let Some(secret_kind) = residual_secret_scan(authored.as_bytes()) {
        bail!(
            "refusing brain sync source {}: residual secret scanner flagged `{secret_kind}`; remove credentials before sharing globally",
            resolved_path.display(),
        );
    }

    let parsed = parse_structured_instructions(&authored, true);

    if parsed.active_items.is_empty() {
        let mut notes = Vec::new();
        if !parsed.omitted_historical_lines.is_empty() {
            notes.push(format!(
                "{} line(s) omitted as historical/obsolete",
                parsed.omitted_historical_lines.len()
            ));
        }
        if !parsed.rejected_lines.is_empty() {
            notes.push(format!(
                "{} line(s) rejected for machine-local paths",
                parsed.rejected_lines.len()
            ));
        }
        let detail = if notes.is_empty() {
            String::new()
        } else {
            format!(" ({})", notes.join("; "))
        };
        bail!(
            "brain sync source {} has zero eligible active authored global rules after stripping managed blocks, historical/obsolete sections, and machine-local paths{detail}",
            resolved_path.display()
        );
    }

    // Fail closed if the source file itself contains direct opposing polarity OR mutually
    // exclusive value directives in identical or unresolved overlapping scopes (e.g. `## Invoices`
    // vs `## Retail > ### Invoices`, or `## Billing` vs `## Billing > ### Invoices`, without an
    // explicit exception excluding the intersection). Disjoint sibling scopes (e.g.
    // `## Production` vs `## Local Tests`, `## Retail > ### Invoices` vs `## Wholesale > ### Invoices`)
    // remain valid conditional rules and are preserved intact!
    if let Some((a, b, why)) = find_internal_source_contradiction(&parsed.active_items) {
        let a_scope = format_scope_for_note(&a.display_scope());
        let b_scope = format_scope_for_note(&b.display_scope());
        let scope_note = if a_scope == b_scope {
            format!("scope `{a_scope}`")
        } else {
            format!("overlapping scopes `{a_scope}` vs `{b_scope}`")
        };
        bail!(
            "refusing brain sync source {}: self-contradictory active directives in {scope_note} ({why}): `{}` (line {}) vs `{}` (line {})",
            resolved_path.display(),
            a.primary_raw_line(),
            a.line_number,
            b.primary_raw_line(),
            b.line_number
        );
    }

    let active_rule_count = parsed.active_items.len();
    Ok(SyncSourceSpec {
        label,
        resolved_path: resolved_path.display().to_string(),
        source_sha256,
        authored_rule_lines: parsed.projected_lines,
        active_rule_count,
        has_scoped_or_conditional_sections: parsed.has_scoped_or_conditional_sections,
        omitted_historical_lines: parsed.omitted_historical_lines,
        rejected_lines: parsed.rejected_lines,
        parsed_items: parsed.active_items,
    })
}

pub(crate) fn find_internal_source_contradiction(
    items: &[ParsedInstructionItem],
) -> Option<(&ParsedInstructionItem, &ParsedInstructionItem, String)> {
    for (idx, a) in items.iter().enumerate() {
        if a.is_code_block {
            continue;
        }
        let a_pol = extract_polarity_stem(&a.base_clause_norm);
        for b in &items[idx + 1..] {
            if b.is_code_block || !unresolved_scope_overlap(a, b) {
                continue;
            }
            let same_scope = canonical_positive_scope(a) == canonical_positive_scope(b);
            if let (Some((ap, a_stem)), Some((bp, b_stem))) = (
                a_pol.as_ref(),
                extract_polarity_stem(&b.base_clause_norm).as_ref(),
            ) && ap != bp
                && a_stem == b_stem
            {
                let why = if same_scope {
                    "opposing polarity in identical scope".to_string()
                } else {
                    "opposing polarity in overlapping scopes".to_string()
                };
                return Some((a, b, why));
            }
            if let Some(val_reason) = detect_value_slot_conflict(
                a.primary_raw_line(),
                &a.base_clause_norm,
                b.primary_raw_line(),
                &b.base_clause_norm,
            ) {
                let why = if same_scope {
                    val_reason
                } else {
                    format!("{val_reason} across overlapping scopes")
                };
                return Some((a, b, why));
            }
        }
    }
    None
}

fn scan_heading_structure(lines: &[&str]) -> (usize, bool) {
    let mut h1_count = 0usize;
    let mut has_h2_or_deeper = false;
    let mut in_fence: Option<char> = None;
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(fch) = in_fence {
            if is_closing_fence(trimmed, fch) {
                in_fence = None;
            }
            i += 1;
            continue;
        }
        if let Some(fch) = opening_fence_char(trimmed) {
            in_fence = Some(fch);
            i += 1;
            continue;
        }
        if let Some((level, _)) = parse_atx_heading(trimmed) {
            if level == 1 {
                h1_count += 1;
            } else {
                has_h2_or_deeper = true;
            }
            i += 1;
            continue;
        }
        if i + 1 < lines.len()
            && let Some(level) = is_setext_heading_pair(lines[i], lines[i + 1])
        {
            if level == 1 {
                h1_count += 1;
            } else {
                has_h2_or_deeper = true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    (h1_count, has_h2_or_deeper)
}

fn opening_fence_char(trimmed: &str) -> Option<char> {
    if trimmed.starts_with("```") {
        Some('`')
    } else if trimmed.starts_with("~~~") {
        Some('~')
    } else {
        None
    }
}

fn is_closing_fence(trimmed: &str, fch: char) -> bool {
    let count = trimmed.bytes().take_while(|&b| b == fch as u8).count();
    count >= 3 && trimmed[count..].trim().is_empty()
}

fn parse_atx_heading(trimmed: &str) -> Option<(u8, String)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        return None;
    }
    Some((hashes as u8, title.to_string()))
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 3 {
        return false;
    }
    let first = compact.as_bytes()[0];
    matches!(first, b'-' | b'*' | b'_') && compact.bytes().all(|b| b == first)
}

fn is_list_item_line(trimmed: &str) -> bool {
    if trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || trimmed.starts_with("• ")
        || trimmed.starts_with("+ ")
    {
        return true;
    }
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    digits > 0
        && trimmed
            .get(digits..)
            .is_some_and(|rest| rest.starts_with(". ") || rest.starts_with(") "))
}

fn is_setext_heading_pair(line: &str, next_line: &str) -> Option<u8> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with('>')
        || is_list_item_line(trimmed)
        || opening_fence_char(trimmed).is_some()
        || (trimmed.starts_with("<!--") && trimmed.ends_with("-->"))
    {
        return None;
    }
    let nt = next_line.trim();
    if nt.len() < 3 {
        return None;
    }
    if nt.bytes().all(|b| b == b'=') {
        Some(1)
    } else if nt.bytes().all(|b| b == b'-') {
        Some(2)
    } else {
        None
    }
}

fn leading_indent_width(raw_line: &str) -> usize {
    let mut width = 0usize;
    for ch in raw_line.chars() {
        match ch {
            ' ' => width += 1,
            '\t' => width += 4,
            _ => break,
        }
    }
    width
}

fn strip_markdown_emphasis(s: &str) -> &str {
    let mut out = s.trim();
    loop {
        if let Some(inner) = out
            .strip_prefix("**")
            .and_then(|x| x.strip_suffix("**"))
            .or_else(|| out.strip_prefix("__").and_then(|x| x.strip_suffix("__")))
        {
            out = inner.trim();
            continue;
        }
        if let Some(inner) = out
            .strip_prefix('*')
            .and_then(|x| x.strip_suffix('*'))
            .or_else(|| out.strip_prefix('_').and_then(|x| x.strip_suffix('_')))
            .or_else(|| out.strip_prefix('`').and_then(|x| x.strip_suffix('`')))
        {
            out = inner.trim();
            continue;
        }
        break;
    }
    out
}

fn normalize_heading_title(raw_title: &str) -> String {
    let stripped = strip_markdown_emphasis(raw_title);
    let collapsed: String = stripped
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    collapsed
        .trim_end_matches([':', '.', ';', '!'])
        .trim()
        .to_string()
}

pub(crate) fn contains_phrase_word_bounded(haystack_lower: &str, phrase: &str) -> bool {
    let h = haystack_lower.as_bytes();
    let p = phrase.as_bytes();
    if p.is_empty() || p.len() > h.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(phrase) {
        let pos = start + rel;
        let left_ok = pos == 0 || !is_word(h[pos - 1]);
        let right_idx = pos + p.len();
        let right_ok = right_idx == h.len() || !is_word(h[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn has_historical_heading_cue(norm_heading: &str) -> Option<HistoricalStrength> {
    const EXPLICIT_DEPRECATION_HEADINGS: &[&str] = &[
        "deprecated",
        "obsolete",
        "superseded",
        "retired",
        "outdated",
        "no longer",
        "removed rules",
        "removed instructions",
        "replaced rules",
    ];
    for term in EXPLICIT_DEPRECATION_HEADINGS {
        if contains_phrase_word_bounded(norm_heading, term) {
            return Some(HistoricalStrength::ExplicitDeprecation);
        }
    }
    const HISTORICAL_NARRATIVE_HEADINGS: &[&str] = &[
        "historical",
        "history",
        "archived",
        "archive",
        "changelog",
        "old rules",
        "old instructions",
        "old guidelines",
        "old conventions",
        "old policy",
        "old policies",
        "previous rules",
        "previous instructions",
        "previous guidelines",
        "previous conventions",
        "previous policy",
        "previous policies",
        "former rules",
        "former instructions",
        "former behavior",
        "previous behavior",
        "old behavior",
        "past rules",
        "past decisions",
    ];
    for term in HISTORICAL_NARRATIVE_HEADINGS {
        if contains_phrase_word_bounded(norm_heading, term) {
            return Some(HistoricalStrength::HistoricalNarrative);
        }
    }
    None
}

fn has_conditional_cue(norm: &str) -> bool {
    const CONDITIONAL_PHRASES: &[&str] = &[
        "except",
        "unless",
        "only when",
        "only if",
        "only for",
        "only in",
        "only on",
        "only during",
        "only while",
        "when",
        "if",
        "while",
        "during",
        "in case of",
        "in case",
        "provided that",
        "subject to",
        "other than",
        "outside of",
        "outside",
        "exception",
        "exceptions",
        "caveat",
        "caveats",
        "temporarily",
        "until",
        "before",
        "after",
        "prior to",
        "for legacy",
        "for production",
        "for local",
        "for staging",
        "for test",
        "for tests",
        "but",
        "however",
        "excluding",
        "applies to",
        "restricted to",
        "scoped to",
    ];
    CONDITIONAL_PHRASES
        .iter()
        .any(|p| contains_phrase_word_bounded(norm, p))
}

fn is_generic_global_document_title(norm_title: &str) -> bool {
    if has_historical_heading_cue(norm_title).is_some() || has_conditional_cue(norm_title) {
        return false;
    }
    matches!(
        norm_title,
        "rules"
            | "global rules"
            | "shared rules"
            | "shared personal rules"
            | "personal rules"
            | "user rules"
            | "team rules"
            | "instructions"
            | "global instructions"
            | "shared instructions"
            | "user instructions"
            | "preferences"
            | "global preferences"
            | "shared preferences"
            | "user preferences"
            | "agents"
            | "agent rules"
            | "agent instructions"
            | "claude"
            | "claude global"
            | "claude authoritative"
            | "claude rules"
            | "claude instructions"
            | "codex"
            | "codex global"
            | "default codex"
            | "base codex"
            | "codex rules"
            | "codex instructions"
            | "antigravity"
            | "local antigravity"
            | "antigravity global"
            | "antigravity rules"
            | "opencode"
            | "opencode global"
            | "opencode rules"
            | "project rules"
            | "project instructions"
            | "notes"
            | "general"
            | "general rules"
    )
}

fn strip_list_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s
            .strip_prefix("- ")
            .or_else(|| s.strip_prefix("* "))
            .or_else(|| s.strip_prefix("• "))
            .or_else(|| s.strip_prefix("+ "))
        {
            s = rest.trim_start();
            continue;
        }
        let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0
            && let Some(after_num) = s.get(digits..)
            && let Some(rest) = after_num
                .strip_prefix(". ")
                .or_else(|| after_num.strip_prefix(") "))
        {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    s
}

fn unwrap_historical_decoration(raw_line: &str) -> String {
    let mut s = strip_list_prefix(raw_line).trim();
    // Unwrap outer strikethrough `~~...~~`.
    let trimmed_punct = s.trim_end_matches(['.', ';', '!']);
    if let Some(inner) = trimmed_punct
        .strip_prefix("~~")
        .and_then(|x| x.strip_suffix("~~"))
    {
        s = inner.trim();
    }
    let lower = normalize_directive_line(s);
    let mut unwrapped = lower.as_str();
    for prefix in [
        "[deprecated]",
        "[obsolete]",
        "[superseded]",
        "[retired]",
        "[archived]",
        "[historical]",
        "[history]",
        "deprecated:",
        "deprecated -",
        "deprecated —",
        "obsolete:",
        "obsolete -",
        "obsolete —",
        "superseded:",
        "retired:",
        "historical:",
        "history:",
    ] {
        if let Some(rest) = unwrapped.strip_prefix(prefix) {
            unwrapped = rest.trim();
            break;
        }
    }
    for suffix in [
        "(deprecated)",
        "(obsolete)",
        "(superseded)",
        "(retired)",
        "(no longer used)",
        "(no longer applies)",
        "(no longer active)",
        "(historical)",
        "(archived)",
        "(old rule)",
        "(previous rule)",
    ] {
        if let Some(rest) = unwrapped.strip_suffix(suffix) {
            unwrapped = rest.trim();
            break;
        }
    }
    unwrapped
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string()
}

fn classify_item_historical(raw_line: &str, norm_line: &str) -> Option<HistoricalStrength> {
    let stripped = strip_list_prefix(raw_line).trim();
    let no_punct = stripped.trim_end_matches(['.', ';', '!']);
    if no_punct.len() > 4 && no_punct.starts_with("~~") && no_punct.ends_with("~~") {
        return Some(HistoricalStrength::ExplicitDeprecation);
    }

    let clean = strip_markdown_emphasis(stripped).to_ascii_lowercase();
    for prefix in [
        "[deprecated]",
        "[obsolete]",
        "[superseded]",
        "[retired]",
        "[archived]",
        "deprecated:",
        "deprecated -",
        "deprecated —",
        "obsolete:",
        "obsolete -",
        "obsolete —",
        "superseded:",
        "retired:",
    ] {
        if clean.starts_with(prefix) || norm_line.starts_with(prefix) {
            return Some(HistoricalStrength::ExplicitDeprecation);
        }
    }
    for suffix in [
        "(deprecated)",
        "(obsolete)",
        "(superseded)",
        "(retired)",
        "(no longer used)",
        "(no longer applies)",
        "(no longer active)",
    ] {
        if norm_line.ends_with(suffix) {
            return Some(HistoricalStrength::ExplicitDeprecation);
        }
    }
    for phrase in [
        "is deprecated",
        "are deprecated",
        "was deprecated",
        "has been deprecated",
        "is obsolete",
        "are obsolete",
        "was obsolete",
        "is superseded",
        "was superseded",
        "has been superseded",
        "was retired",
        "replaced by",
        "superseded by",
    ] {
        if contains_phrase_word_bounded(norm_line, phrase) {
            return Some(HistoricalStrength::ExplicitDeprecation);
        }
    }

    for prefix in [
        "[historical]",
        "[history]",
        "historical:",
        "history:",
        "previously ",
        "previously,",
        "formerly ",
        "formerly,",
        "historically ",
        "historically,",
        "in the past ",
        "in the past,",
        "used to ",
        "we used to ",
        "we previously ",
        "we formerly ",
        "this used to ",
        "was previously ",
        "were previously ",
    ] {
        if clean.starts_with(prefix) || norm_line.starts_with(prefix) {
            return Some(HistoricalStrength::HistoricalNarrative);
        }
    }
    for suffix in [
        "(historical)",
        "(archived)",
        "(old rule)",
        "(previous rule)",
    ] {
        if norm_line.ends_with(suffix) {
            return Some(HistoricalStrength::HistoricalNarrative);
        }
    }
    None
}

pub(crate) fn extract_inline_condition(norm: &str) -> (Option<String>, String) {
    const LEADING_COND_PREFIXES: &[&str] = &[
        "only when ",
        "only if ",
        "only in ",
        "only for ",
        "only on ",
        "only during ",
        "when ",
        "if ",
        "for ",
        "in ",
        "during ",
        "while ",
        "outside of ",
        "outside ",
        "except in ",
        "except for ",
        "except when ",
        "unless ",
    ];
    for prefix in LEADING_COND_PREFIXES {
        if norm.starts_with(prefix) {
            let split_pos = norm.find(", ").or_else(|| norm.find(": "));
            if let Some(pos) = split_pos {
                let left = norm[..pos].trim();
                let right = norm[pos + 2..].trim();
                if right.split_whitespace().count() >= 2 {
                    return (Some(left.to_string()), right.to_string());
                }
            }
        }
    }

    const TRAILING_COND_MARKERS: &[&str] = &[
        " unless ",
        " except ",
        " only when ",
        " only if ",
        " only in ",
        " only for ",
        " only on ",
        " when ",
        " if ",
        " during ",
        " while ",
    ];
    let mut best_split: Option<usize> = None;
    for marker in TRAILING_COND_MARKERS {
        if let Some(pos) = norm.find(marker) {
            let left = norm[..pos].trim();
            if left.split_whitespace().count() >= 2 && best_split.is_none_or(|cur| pos < cur) {
                best_split = Some(pos);
            }
        }
    }
    if let Some(pos) = best_split {
        let left = norm[..pos].trim();
        let right = norm[pos..].trim();
        if !right.is_empty() {
            return (Some(right.to_string()), left.to_string());
        }
    }

    (None, norm.to_string())
}

fn is_section_lead_in_before_bullets(lines: &[&str], idx: usize) -> bool {
    let trimmed = lines[idx].trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with('>')
        || is_list_item_line(trimmed)
        || opening_fence_char(trimmed).is_some()
        || (trimmed.starts_with("<!--") && trimmed.ends_with("-->"))
    {
        return false;
    }
    let is_colon_lead = trimmed.ends_with(':');
    let is_bold_lead = trimmed.len() > 4
        && trimmed.starts_with("**")
        && trimmed.ends_with("**")
        && !trimmed[2..trimmed.len() - 2].contains("**");
    if !is_colon_lead && !is_bold_lead {
        return false;
    }
    lines
        .get(idx + 1)
        .is_some_and(|next| is_list_item_line(next.trim()))
}

/// Split a single line that starts with a historical narrative clause and transitions cleanly into
/// a present-tense replacement instruction (e.g. `"We used to use British spelling. Now use American spelling."`).
/// Returns `Some((historical_prefix, active_replacement_with_original_prefix))` ONLY when an
/// explicit present-tense pivot or active imperative clause follows a sentence/clause boundary.
/// Never splits inside a `## Deprecated`/`## Historical` section or a struck-through `~~...~~` line.
fn split_same_line_historical_transition(raw_line: &str) -> Option<(String, String)> {
    let body_stripped = strip_list_prefix(raw_line);
    let prefix_len = raw_line.len().checked_sub(body_stripped.len())?;
    let line_prefix = &raw_line[..prefix_len];

    // Collect explicit sentence/clause split offsets (pointing at the start of the next segment).
    let mut split_starts: Vec<usize> = Vec::new();
    let bytes = body_stripped.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let rem = &body_stripped[idx..];
        let delim_len = if rem.starts_with(". ") || rem.starts_with("; ") {
            Some(2)
        } else if rem.starts_with(" — ") {
            Some(" — ".len())
        } else if rem.starts_with(" -- ") {
            Some(4)
        } else if let Some(rest_after_comma) = rem.strip_prefix(", ") {
            let after_comma = rest_after_comma.trim_start().to_ascii_lowercase();
            if after_comma.starts_with("now ")
                || after_comma.starts_with("instead ")
                || after_comma.starts_with("today ")
                || after_comma.starts_with("currently ")
            {
                Some(2)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(dlen) = delim_len {
            let mut next = idx + dlen;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if next < bytes.len() {
                split_starts.push(next);
            }
            idx = next;
        } else {
            idx += rem.chars().next().map_or(1, char::len_utf8);
        }
    }
    if split_starts.is_empty() {
        return None;
    }

    const PRESENT_PIVOTS: &[&str] = &[
        "now ",
        "now, ",
        "today ",
        "today, ",
        "instead ",
        "instead, ",
        "currently ",
        "currently, ",
        "going forward ",
        "going forward, ",
        "from now on ",
        "from now on, ",
    ];
    const ACTIVE_IMPERATIVES: &[&str] = &[
        "always ", "never ", "prefer ", "use ", "must ", "do not ", "don't ", "require ", "forbid ",
    ];

    for split_at in split_starts {
        let hist_part = body_stripped[..split_at]
            .trim()
            .trim_end_matches([';', '—', '-'])
            .trim();
        let active_part = body_stripped[split_at..].trim();
        if hist_part.is_empty() || active_part.is_empty() {
            continue;
        }
        let hist_norm = normalize_directive_line(hist_part);
        if classify_item_historical(hist_part, &hist_norm)
            != Some(HistoricalStrength::HistoricalNarrative)
        {
            continue;
        }
        let active_norm = normalize_directive_line(active_part);
        if active_norm.is_empty() || classify_item_historical(active_part, &active_norm).is_some() {
            continue;
        }
        let has_pivot = PRESENT_PIVOTS.iter().any(|p| active_norm.starts_with(p));
        let has_imperative = ACTIVE_IMPERATIVES
            .iter()
            .any(|p| active_norm.starts_with(p));
        if has_pivot || has_imperative {
            let active_with_prefix = format!("{line_prefix}{active_part}");
            return Some((hist_part.to_string(), active_with_prefix));
        }
    }
    None
}

pub(crate) fn parse_structured_instructions(
    text: &str,
    filter_machine_paths: bool,
) -> ParsedInstructionDoc {
    let lines: Vec<&str> = text.lines().collect();
    let (h1_count, has_h2_or_deeper) = scan_heading_structure(&lines);
    let mut doc = ParsedInstructionDoc::default();
    let mut heading_stack: Vec<HeadingFrame> = Vec::new();

    let push_heading = |stack: &mut Vec<HeadingFrame>,
                        level: u8,
                        raw_lines: Vec<String>,
                        display_label: String,
                        norm_title: String| {
        while stack.last().is_some_and(|h| h.level >= level) {
            stack.pop();
        }
        let parent_hist = stack.iter().find_map(|h| h.historical_strength);
        let self_hist = has_historical_heading_cue(&norm_title);
        let historical_strength = parent_hist.or(self_hist);
        let status = if historical_strength.is_some() {
            SectionStatus::Historical
        } else if level == 1
            && h1_count == 1
            && !has_conditional_cue(&norm_title)
            && (is_generic_global_document_title(&norm_title) || has_h2_or_deeper)
        {
            SectionStatus::ActiveUnconditional
        } else {
            SectionStatus::ActiveScoped
        };
        stack.push(HeadingFrame {
            level,
            raw_lines,
            display_label,
            norm_title,
            status,
            historical_strength,
            emitted: false,
        });
    };

    let emit_pending_headings = |stack: &mut [HeadingFrame], projected: &mut Vec<String>| {
        for frame in stack.iter_mut() {
            if !frame.emitted {
                if !projected.is_empty() && projected.last().is_some_and(|l| !l.is_empty()) {
                    projected.push(String::new());
                }
                projected.extend(frame.raw_lines.iter().cloned());
                frame.emitted = true;
            }
        }
    };

    let current_section_context = |stack: &[HeadingFrame]| -> (
        SectionStatus,
        Option<HistoricalStrength>,
        Vec<String>,
        Vec<String>,
    ) {
        if let Some(hist) = stack.iter().find_map(|h| h.historical_strength) {
            let path = stack.iter().map(|h| h.norm_title.clone()).collect();
            let disp = stack.iter().map(|h| h.display_label.clone()).collect();
            return (SectionStatus::Historical, Some(hist), path, disp);
        }
        let mut path = Vec::new();
        let mut disp = Vec::new();
        let mut scoped = false;
        for h in stack {
            if h.status == SectionStatus::ActiveScoped {
                scoped = true;
                path.push(h.norm_title.clone());
                disp.push(h.display_label.clone());
            }
        }
        let status = if scoped {
            SectionStatus::ActiveScoped
        } else {
            SectionStatus::ActiveUnconditional
        };
        (status, None, path, disp)
    };

    let mut i = 0usize;
    while i < lines.len() {
        let raw_line = lines[i].trim_end();
        let trimmed = raw_line.trim();

        // Blank line closes any level-7 colon-terminated lead-in scope.
        if trimmed.is_empty() {
            while heading_stack.last().is_some_and(|h| h.level == 7) {
                heading_stack.pop();
            }
            i += 1;
            continue;
        }

        // Skip standalone HTML comments & standalone horizontal rules outside code fences.
        if (trimmed.starts_with("<!--") && trimmed.ends_with("-->")) || is_horizontal_rule(trimmed)
        {
            i += 1;
            continue;
        }

        // 1. ATX Markdown heading (`#`..`######`).
        if let Some((level, title)) = parse_atx_heading(trimmed) {
            let norm_title = normalize_heading_title(&title);
            push_heading(
                &mut heading_stack,
                level,
                vec![raw_line.to_string()],
                trimmed.to_string(),
                norm_title,
            );
            i += 1;
            continue;
        }

        // 2. Setext Markdown heading (`Heading\n===` or `Heading\n---`).
        if i + 1 < lines.len()
            && let Some(level) = is_setext_heading_pair(raw_line, lines[i + 1])
        {
            let norm_title = normalize_heading_title(trimmed);
            push_heading(
                &mut heading_stack,
                level,
                vec![raw_line.to_string(), lines[i + 1].trim_end().to_string()],
                trimmed.to_string(),
                norm_title,
            );
            i += 2;
            continue;
        }

        // 3. Colon-terminated or standalone bold condition/deprecation lead-in immediately before
        //    bullets (e.g. `Only when editing migrations:\n- ...` or `**Deprecated**\n- ...`).
        if is_section_lead_in_before_bullets(&lines, i) {
            let norm_title = normalize_heading_title(trimmed);
            push_heading(
                &mut heading_stack,
                7,
                vec![raw_line.to_string()],
                trimmed.to_string(),
                norm_title,
            );
            i += 1;
            continue;
        }

        // 4. Fenced code block (` ``` ` or `~~~`) — preserve verbatim, never misparse `#` inside it.
        if let Some(fch) = opening_fence_char(trimmed) {
            let start_line_no = i + 1;
            let mut block_lines = vec![raw_line.to_string()];
            i += 1;
            while i < lines.len() {
                let fl = lines[i].trim_end();
                block_lines.push(fl.to_string());
                if is_closing_fence(fl.trim(), fch) {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let (sec_status, sec_hist, heading_path, heading_display) =
                current_section_context(&heading_stack);
            if sec_status == SectionStatus::Historical {
                doc.omitted_historical_lines.push(RejectedSourceLine {
                    line_number: start_line_no,
                    reason: format!(
                        "code block inside historical/obsolete section `{}` (omitted from active global sync)",
                        heading_display.join(" > ")
                    ),
                });
                continue;
            }
            if filter_machine_paths && block_lines.iter().any(|l| contains_machine_local_path(l)) {
                doc.rejected_lines.push(RejectedSourceLine {
                    line_number: start_line_no,
                    reason: "code block contains machine-local absolute path (omitted from portable global sync)"
                        .to_string(),
                });
                continue;
            }
            emit_pending_headings(&mut heading_stack, &mut doc.projected_lines);
            doc.projected_lines.extend(block_lines.iter().cloned());
            let canonical = block_lines.join("\n");
            let qualifier = if sec_status == SectionStatus::ActiveScoped {
                doc.has_scoped_or_conditional_sections = true;
                ItemQualifier::ConditionalOrException
            } else {
                ItemQualifier::Unconditional
            };
            doc.active_items.push(ParsedInstructionItem {
                line_number: start_line_no,
                heading_path,
                heading_display,
                inline_condition: None,
                raw_lines: block_lines,
                head_norm: canonical.clone(),
                base_clause_norm: canonical.clone(),
                children_norm: Vec::new(),
                full_canonical: canonical,
                qualifier,
                historical_strength: sec_hist,
                is_code_block: true,
            });
            continue;
        }

        // 5. Regular instruction item (bullet, numbered item, or prose line) + any indented children.
        let start_line_no = i + 1;
        let base_indent = leading_indent_width(raw_line);
        let mut item_raw_lines = vec![raw_line.to_string()];
        let mut child_lines_with_no: Vec<(usize, String)> = Vec::new();
        i += 1;
        while i < lines.len() {
            let next_raw = lines[i].trim_end();
            let next_trim = next_raw.trim();
            if next_trim.is_empty()
                || parse_atx_heading(next_trim).is_some()
                || opening_fence_char(next_trim).is_some()
                || is_horizontal_rule(next_trim)
                || (next_trim.starts_with("<!--") && next_trim.ends_with("-->"))
            {
                break;
            }
            let next_indent = leading_indent_width(next_raw);
            if next_indent > base_indent {
                item_raw_lines.push(next_raw.to_string());
                child_lines_with_no.push((i + 1, next_raw.to_string()));
                i += 1;
            } else {
                break;
            }
        }

        let mut working_raw_head = raw_line.to_string();
        let mut working_trimmed = trimmed.to_string();
        let mut head_norm = normalize_directive_line(&working_trimmed);
        if head_norm.is_empty() {
            continue;
        }
        let (sec_status, sec_hist, heading_path, heading_display) =
            current_section_context(&heading_stack);
        let mut line_hist = classify_item_historical(&working_trimmed, &head_norm);

        // Same-line past-to-present correction (e.g. `"We used to use British spelling. Now use American spelling."`):
        // outside historical sections, split the historical lead-in into `historical_items` &
        // `omitted_historical_lines`, and preserve the active present-tense replacement!
        if sec_status != SectionStatus::Historical
            && line_hist == Some(HistoricalStrength::HistoricalNarrative)
            && let Some((hist_prefix, active_replacement)) =
                split_same_line_historical_transition(&working_raw_head)
        {
            let unwrapped_hist = unwrap_historical_decoration(&hist_prefix);
            let (_, hist_base) = extract_inline_condition(&unwrapped_hist);
            doc.omitted_historical_lines.push(RejectedSourceLine {
                line_number: start_line_no,
                reason: "historical prefix of same-line correction omitted; active replacement preserved"
                    .to_string(),
            });
            doc.historical_items.push(ParsedInstructionItem {
                line_number: start_line_no,
                heading_path: heading_path.clone(),
                heading_display: heading_display.clone(),
                inline_condition: None,
                raw_lines: vec![hist_prefix],
                head_norm: unwrapped_hist.clone(),
                base_clause_norm: hist_base,
                children_norm: Vec::new(),
                full_canonical: unwrapped_hist,
                qualifier: ItemQualifier::Historical,
                historical_strength: Some(HistoricalStrength::HistoricalNarrative),
                is_code_block: false,
            });
            working_raw_head = active_replacement;
            working_trimmed = working_raw_head.trim().to_string();
            head_norm = normalize_directive_line(&working_trimmed);
            item_raw_lines[0] = working_raw_head.clone();
            line_hist = classify_item_historical(&working_trimmed, &head_norm);
        }

        let combined_hist = sec_hist.or(line_hist);

        // Historical/obsolete sections or lines are NEVER projected as active global rules!
        if sec_status == SectionStatus::Historical || combined_hist.is_some() {
            let unwrapped_head = unwrap_historical_decoration(&working_trimmed);
            let (_, base_clause) = extract_inline_condition(&unwrapped_head);
            let children_norm: Vec<String> = child_lines_with_no
                .iter()
                .map(|(_, c)| normalize_directive_line(c))
                .filter(|c| !c.is_empty())
                .collect();
            let full_canonical = build_full_canonical(&unwrapped_head, &children_norm);
            let reason = if sec_status == SectionStatus::Historical {
                format!(
                    "inside historical/obsolete section `{}` (omitted from active global sync)",
                    heading_display.join(" > ")
                )
            } else {
                "historical/obsolete or struck-through instruction (omitted from active global sync)"
                    .to_string()
            };
            doc.omitted_historical_lines.push(RejectedSourceLine {
                line_number: start_line_no,
                reason,
            });
            doc.historical_items.push(ParsedInstructionItem {
                line_number: start_line_no,
                heading_path,
                heading_display,
                inline_condition: None,
                raw_lines: item_raw_lines,
                head_norm: unwrapped_head,
                base_clause_norm: base_clause,
                children_norm,
                full_canonical,
                qualifier: ItemQualifier::Historical,
                historical_strength: combined_hist,
                is_code_block: false,
            });
            continue;
        }

        // Filter out explicitly struck-through/historical indented children while keeping active parent,
        // and omit the ENTIRE parent+child item if ANY line contains a machine-local path (so we
        // never silently strip a nested exception and turn a conditional rule unconditional!).
        let mut kept_raw_lines = vec![item_raw_lines[0].clone()];
        let mut kept_children_norm = Vec::new();
        for (c_line_no, c_raw) in child_lines_with_no {
            let c_trim = c_raw.trim();
            let c_norm = normalize_directive_line(c_trim);
            if c_norm.is_empty() {
                continue;
            }
            if let Some(c_hist) = classify_item_historical(c_trim, &c_norm) {
                let unwrapped = unwrap_historical_decoration(c_trim);
                let (_, c_base) = extract_inline_condition(&unwrapped);
                doc.omitted_historical_lines.push(RejectedSourceLine {
                    line_number: c_line_no,
                    reason: "historical/obsolete nested sub-item (omitted from active global sync)"
                        .to_string(),
                });
                doc.historical_items.push(ParsedInstructionItem {
                    line_number: c_line_no,
                    heading_path: heading_path.clone(),
                    heading_display: heading_display.clone(),
                    inline_condition: None,
                    raw_lines: vec![c_raw],
                    head_norm: unwrapped.clone(),
                    base_clause_norm: c_base,
                    children_norm: Vec::new(),
                    full_canonical: unwrapped,
                    qualifier: ItemQualifier::Historical,
                    historical_strength: Some(c_hist),
                    is_code_block: false,
                });
                continue;
            }
            kept_raw_lines.push(c_raw);
            kept_children_norm.push(c_norm);
        }

        if filter_machine_paths
            && kept_raw_lines
                .iter()
                .any(|l| contains_machine_local_path(l))
        {
            let reason = if kept_raw_lines.len() > 1 {
                "contains machine-local absolute path (parent and nested sub-rules omitted together to avoid stripping conditions)"
            } else {
                "contains machine-local absolute path (omitted from portable global sync)"
            };
            doc.rejected_lines.push(RejectedSourceLine {
                line_number: start_line_no,
                reason: reason.to_string(),
            });
            continue;
        }

        let (inline_condition, base_clause_norm) = extract_inline_condition(&head_norm);
        let is_conditional = sec_status == SectionStatus::ActiveScoped
            || !kept_children_norm.is_empty()
            || inline_condition.is_some()
            || has_conditional_cue(&head_norm)
            || kept_children_norm.iter().any(|c| has_conditional_cue(c))
            || head_norm.contains("; ")
            || head_norm.contains(" — ");

        let qualifier = if is_conditional {
            doc.has_scoped_or_conditional_sections = true;
            ItemQualifier::ConditionalOrException
        } else {
            ItemQualifier::Unconditional
        };
        let full_canonical = build_full_canonical(&head_norm, &kept_children_norm);

        emit_pending_headings(&mut heading_stack, &mut doc.projected_lines);
        doc.projected_lines.extend(kept_raw_lines.iter().cloned());

        doc.active_items.push(ParsedInstructionItem {
            line_number: start_line_no,
            heading_path,
            heading_display,
            inline_condition,
            raw_lines: kept_raw_lines,
            head_norm,
            base_clause_norm,
            children_norm: kept_children_norm,
            full_canonical,
            qualifier,
            historical_strength: None,
            is_code_block: false,
        });
    }

    doc
}

fn build_full_canonical(head_norm: &str, children_norm: &[String]) -> String {
    if children_norm.is_empty() {
        head_norm.to_string()
    } else {
        format!("{head_norm}\n{}", children_norm.join("\n"))
    }
}

pub(crate) fn contains_machine_local_path(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    for needle in [
        "/users/",
        "/home/",
        "/private/var/",
        "/private/tmp/",
        "/var/folders/",
        "c:\\users\\",
        "c:/users/",
        "d:\\users\\",
    ] {
        if lower.contains(needle) {
            return true;
        }
    }
    false
}

fn normalize_directive_line(line: &str) -> String {
    let s = strip_list_prefix(line);
    let collapsed: String = s
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    collapsed
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string()
}

fn strip_temporal_present_pivot(norm: &str) -> &str {
    let mut s = norm.trim();
    for pivot in [
        "from now on, ",
        "from now on ",
        "going forward, ",
        "going forward ",
        "currently, ",
        "currently ",
        "instead, ",
        "instead ",
        "today, ",
        "today ",
        "now, ",
        "now ",
    ] {
        if let Some(rest) = s.strip_prefix(pivot) {
            s = rest.trim();
            break;
        }
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Polarity {
    Positive,
    Negative,
}

pub(crate) fn extract_polarity_stem(norm: &str) -> Option<(Polarity, String)> {
    let norm = strip_temporal_present_pivot(norm);
    const NEG_PREFIXES: &[&str] = &[
        "we no longer ",
        "no longer ",
        "do not ever ",
        "don't ever ",
        "must never ",
        "never ever ",
        "never ",
        "do not ",
        "don't ",
        "avoid ",
        "disable ",
        "forbid ",
        "must not ",
        "stop ",
        "no ",
    ];
    const POS_PREFIXES: &[&str] = &[
        "we always ",
        "we prefer ",
        "we use ",
        "default to ",
        "always ",
        "prefer ",
        "use ",
        "enable ",
        "keep ",
        "must ",
        "require ",
    ];
    const REDUNDANT_VERBS: &[&str] = &[
        "prefer ",
        "preferring ",
        "use ",
        "using ",
        "write ",
        "writing ",
        "enable ",
        "enabling ",
    ];

    let clean_stem = |raw: &str| -> String {
        let mut s = raw.trim();
        for v in REDUNDANT_VERBS {
            if let Some(rest) = s.strip_prefix(v) {
                s = rest.trim();
                break;
            }
        }
        s.to_string()
    };

    for p in NEG_PREFIXES {
        if let Some(rest) = norm.strip_prefix(p) {
            let stem = clean_stem(rest);
            if stem.len() >= 3 {
                return Some((Polarity::Negative, stem));
            }
        }
    }
    for p in POS_PREFIXES {
        if let Some(rest) = norm.strip_prefix(p) {
            let stem = clean_stem(rest);
            if stem.len() >= 3 {
                return Some((Polarity::Positive, stem));
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExclusiveVerbClass {
    Choice,
    OutputFormat,
    SettingAssign,
}

fn extract_exclusive_value_frame(
    raw_line: &str,
    norm_clause: &str,
) -> Option<(ExclusiveVerbClass, Vec<String>, Vec<String>)> {
    if matches!(
        extract_polarity_stem(norm_clause),
        Some((Polarity::Negative, _))
    ) {
        return None;
    }
    let clean = strip_temporal_present_pivot(norm_clause);
    const OUTPUT_PREFIXES: &[&str] = &[
        "always respond in ",
        "respond in ",
        "always format as ",
        "format as ",
        "always encode as ",
        "encode as ",
        "always indent with ",
        "indent with ",
        "always round with ",
        "round with ",
        "round using ",
        "always round ",
        "round ",
        "always emit ",
        "emit ",
        "always output ",
        "output ",
    ];
    const CHOICE_PREFIXES: &[&str] = &[
        "we always use ",
        "we always prefer ",
        "we prefer ",
        "we use ",
        "always use ",
        "always prefer ",
        "default to ",
        "prefer ",
        "use ",
    ];

    let (verb_class, payload_norm) = if let Some(rest) = clean.strip_prefix("set ")
        && rest.contains(" to ")
    {
        (ExclusiveVerbClass::SettingAssign, rest.trim())
    } else if let Some(rest) = OUTPUT_PREFIXES.iter().find_map(|p| clean.strip_prefix(p)) {
        (ExclusiveVerbClass::OutputFormat, rest.trim())
    } else if let Some(rest) = CHOICE_PREFIXES.iter().find_map(|p| clean.strip_prefix(p)) {
        (ExclusiveVerbClass::Choice, rest.trim())
    } else {
        return None;
    };

    if payload_norm.is_empty() {
        return None;
    }
    let tokenize = |s: &str, lowercase: bool| -> Vec<String> {
        s.split_whitespace()
            .map(|w| {
                w.trim_matches(|c: char| {
                    !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.'
                })
            })
            .filter(|w| !w.is_empty())
            .filter(|w| !matches!(w.to_ascii_lowercase().as_str(), "a" | "an" | "the"))
            .map(|w| {
                if lowercase {
                    w.to_ascii_lowercase()
                } else {
                    w.to_string()
                }
            })
            .collect()
    };
    let norm_toks = tokenize(payload_norm, true);
    if norm_toks.is_empty() {
        return None;
    }
    let raw_toks = tokenize(strip_list_prefix(raw_line), false);
    Some((verb_class, norm_toks, raw_toks))
}

fn is_token_capitalized_in_raw(raw_toks: &[String], norm_tok: &str) -> bool {
    raw_toks
        .iter()
        .any(|rt| rt.eq_ignore_ascii_case(norm_tok) && rt.chars().any(|c| c.is_ascii_uppercase()))
}

fn is_single_valued_setting_noun(tok: &str) -> bool {
    matches!(
        tok,
        "rounding"
            | "spelling"
            | "format"
            | "encoding"
            | "indentation"
            | "indent"
            | "style"
            | "tone"
            | "mode"
            | "quotes"
            | "endings"
            | "newlines"
            | "timezone"
            | "locale"
            | "dialect"
            | "protocol"
            | "version"
            | "compression"
            | "order"
            | "sorting"
            | "naming"
            | "casing"
            | "convention"
            | "strategy"
            | "policy"
            | "scheme"
            | "algorithm"
            | "serializer"
            | "layout"
            | "currency"
            | "units"
            | "precision"
            | "output"
            | "payloads"
            | "invoices"
            | "timestamps"
    )
}

/// Structural single-slot mutually exclusive value conflict detector (zero large dictionaries).
/// Detects competing assignments under the same scope such as:
/// - `Use half-even rounding.` vs `Use half-up rounding.`
/// - `Use British spelling.` vs `Use American spelling.`
/// - `Emit XML invoices.` vs `Emit CSV invoices.`
/// - `Set timeout to 5s.` vs `Set timeout to 30s.`
pub(crate) fn detect_value_slot_conflict(
    a_raw: &str,
    a_clause: &str,
    b_raw: &str,
    b_clause: &str,
) -> Option<String> {
    let (a_class, a_toks, a_raw_toks) = extract_exclusive_value_frame(a_raw, a_clause)?;
    let (b_class, b_toks, b_raw_toks) = extract_exclusive_value_frame(b_raw, b_clause)?;
    if a_class != b_class || a_toks.len() != b_toks.len() {
        return None;
    }
    let diffs: Vec<usize> = a_toks
        .iter()
        .zip(b_toks.iter())
        .enumerate()
        .filter(|(_, (x, y))| x != y)
        .map(|(idx, _)| idx)
        .collect();
    if diffs.len() != 1 {
        return None;
    }
    let k = diffs[0];
    let va = &a_toks[k];
    let vb = &b_toks[k];

    if a_toks.len() == 1 {
        if a_class == ExclusiveVerbClass::OutputFormat {
            return Some(format!(
                "competing mutually exclusive values (`{va}` vs `{vb}`) in matching scope"
            ));
        }
        return None;
    }

    match a_class {
        ExclusiveVerbClass::OutputFormat | ExclusiveVerbClass::SettingAssign => Some(format!(
            "competing mutually exclusive values (`{va}` vs `{vb}`) in matching scope"
        )),
        ExclusiveVerbClass::Choice => {
            let is_compound_or_numeric =
                |t: &str| t.contains('-') || t.bytes().any(|b| b.is_ascii_digit());
            let both_structured_vals = is_compound_or_numeric(va) && is_compound_or_numeric(vb);
            let both_proper_or_format = is_token_capitalized_in_raw(&a_raw_toks, va)
                && is_token_capitalized_in_raw(&b_raw_toks, vb);
            let shares_setting_noun = a_toks
                .iter()
                .enumerate()
                .any(|(idx, tok)| idx != k && is_single_valued_setting_noun(tok));
            if both_structured_vals || both_proper_or_format || shares_setting_noun {
                Some(format!(
                    "competing mutually exclusive values (`{va}` vs `{vb}`) in matching scope"
                ))
            } else {
                None
            }
        }
    }
}

fn strip_scope_filler_prefix(s: &str) -> &str {
    let mut out = s.trim();
    for prefix in [
        "only when ",
        "only if ",
        "only in ",
        "only for ",
        "only on ",
        "only ",
        "when ",
        "if ",
        "for ",
        "in ",
    ] {
        if let Some(rest) = out.strip_prefix(prefix) {
            out = rest.trim();
            break;
        }
    }
    out.trim_end_matches(" only").trim()
}

fn scope_leaf_is_negation_of(a_raw: &str, b_raw: &str) -> bool {
    let a = strip_scope_filler_prefix(a_raw);
    let b = strip_scope_filler_prefix(b_raw);
    if a.is_empty() || b.is_empty() || a == b {
        return false;
    }
    for neg in [
        "non-",
        "non ",
        "not ",
        "except in ",
        "except for ",
        "except ",
        "outside of ",
        "outside ",
        "without ",
    ] {
        if a.strip_prefix(neg).map(str::trim) == Some(b)
            || b.strip_prefix(neg).map(str::trim) == Some(a)
        {
            return true;
        }
    }
    if let (Some(wa), Some(wb)) = (a.strip_prefix("with "), b.strip_prefix("without "))
        && wa.trim() == wb.trim()
    {
        return true;
    }
    if let (Some(wb), Some(wa)) = (b.strip_prefix("with "), a.strip_prefix("without "))
        && wa.trim() == wb.trim()
    {
        return true;
    }
    matches!(
        (a, b),
        ("online", "offline")
            | ("offline", "online")
            | ("enabled", "disabled")
            | ("disabled", "enabled")
            | ("true", "false")
            | ("false", "true")
            | ("on", "off")
            | ("off", "on")
    )
}

fn scopes_are_direct_opposites(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return false;
    }
    let last = a.len() - 1;
    a[..last] == b[..last] && scope_leaf_is_negation_of(&a[last], &b[last])
}

fn strip_markdown_quote_prefixes(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix('>') {
            s = rest;
        } else {
            return trimmed;
        }
    }
}

/// Strip Constant-managed blocks AND any single or arbitrarily nested Markdown blockquote-echoed
/// delivery / provenance blocks (including spaced `> > ` prefixes) so emitted reminders, reprints,
/// and quoted echoes can NEVER become new authored rule authority.
pub(crate) fn strip_generated_and_quoted_delivery_authority(text: &str) -> Result<String> {
    let without_managed = strip_constant_managed_blocks(text)?;
    let mut out = String::with_capacity(without_managed.len());
    let mut in_quoted_delivery = false;
    for line in without_managed.split_inclusive('\n') {
        let stripped_quote = strip_markdown_quote_prefixes(line).trim();
        if stripped_quote.starts_with("<!-- constant:start") && stripped_quote.ends_with("-->") {
            in_quoted_delivery = true;
            continue;
        }
        if stripped_quote == "<!-- constant:end -->" {
            in_quoted_delivery = false;
            continue;
        }
        if in_quoted_delivery {
            continue;
        }
        if stripped_quote.starts_with("<!-- constant:provenance") && stripped_quote.ends_with("-->")
        {
            continue;
        }
        out.push_str(line);
    }
    Ok(out)
}

fn is_generic_scope_heading(seg: &str) -> bool {
    matches!(
        seg,
        "rules"
            | "rule"
            | "instructions"
            | "instruction"
            | "guidelines"
            | "guideline"
            | "policy"
            | "policies"
            | "notes"
            | "note"
            | "conventions"
            | "convention"
            | "defaults"
            | "default"
            | "general"
            | "current"
            | "active"
            | "active rules"
            | "active rule"
            | "current rules"
            | "current rule"
            | "current standards"
            | "current standard"
    )
}

fn is_negative_inline_exception(raw: &str) -> Option<&str> {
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

/// Canonicalize a single scope segment (lowercase, stripped filler prefixes, simple trailing-`s`
/// singularization) so `Invoices` / `invoice` / `Only in invoices` compare consistently across
/// both `brain sync` and `brain select`.
pub(crate) fn canonical_scope_segment(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = strip_scope_filler_prefix(&lower)
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string();
    if stripped.len() >= 4
        && stripped.ends_with('s')
        && !stripped.ends_with("ss")
        && let Some(sing) = stripped.strip_suffix('s')
    {
        return sing.to_string();
    }
    stripped
}

/// Extract canonical positive scope hierarchy for a parsed instruction item (splitting `>`-joined
/// JSON condition labels, excluding generic container headings, and keeping negative inline
/// exceptions out of positive scope).
pub(crate) fn canonical_positive_scope(item: &ParsedInstructionItem) -> Vec<String> {
    let mut out = Vec::new();
    for raw_seg in &item.heading_path {
        for part in raw_seg.split('>') {
            let norm = canonical_scope_segment(part);
            if !norm.is_empty() && !is_generic_scope_heading(&norm) {
                out.push(norm);
            }
        }
    }
    if let Some(ref ic) = item.inline_condition
        && is_negative_inline_exception(ic).is_none()
    {
        for part in ic.split('>') {
            let norm = canonical_scope_segment(part);
            if !norm.is_empty() && !is_generic_scope_heading(&norm) && !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Pure scope-containment overlap check shared by `brain sync` and `brain select`:
/// - Empty chain (global/unconditional) overlaps any scope.
/// - Exact match (`a == b`) overlaps.
/// - Ancestor/prefix containment (`Billing` vs `Billing > Invoices`) overlaps.
/// - Shared-leaf/suffix containment (`Invoices` vs `Retail > Invoices`) overlaps.
/// - Disjoint equal-depth siblings (`Retail > Invoices` vs `Wholesale > Invoices`,
///   `Billing > Invoices` vs `Billing > Legacy exports`) do NOT overlap.
pub(crate) fn scopes_overlap_canonical(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() || a == b {
        return true;
    }
    if a.len() < b.len() {
        b.starts_with(a) || b.ends_with(a)
    } else if b.len() < a.len() {
        a.starts_with(b) || a.ends_with(b)
    } else {
        false
    }
}

fn isolate_exception_scope_phrase(raw_ex: &str) -> String {
    let norm = raw_ex
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(['.', ';', '!', ':'])
        .trim()
        .to_string();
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
    let mut earliest: Option<usize> = None;
    for v in ACTION_VERBS {
        if let Some(pos) = norm.find(v)
            && earliest.is_none_or(|e| pos < e)
        {
            earliest = Some(pos);
        }
    }
    let slice = match earliest {
        Some(pos) => norm[..pos].trim(),
        None => norm.as_str(),
    };
    strip_scope_filler_prefix(slice).to_string()
}

fn canonical_phrase_tokens(phrase: &str) -> Vec<String> {
    phrase
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .filter(|w| !w.is_empty())
        .map(canonical_scope_segment)
        .filter(|w| {
            !w.is_empty() && !matches!(w.as_str(), "the" | "a" | "an" | "in" | "for" | "on")
        })
        .collect()
}

/// Returns `true` ONLY when `ex_phrase` demonstrably covers the ENTIRE distinguishing intersection
/// `extra` (or the entire `narrower_scope`) WITHOUT adding narrower sub-qualifiers like
/// `"retail refunds"` that only exempt a subset of `"retail"`.
fn exception_phrase_covers_entire_intersection(
    ex_phrase: &str,
    broader_scope: &[String],
    narrower_scope: &[String],
    extra: &[String],
) -> bool {
    let ex_toks = canonical_phrase_tokens(ex_phrase);
    if ex_toks.is_empty() {
        return false;
    }
    let extra_toks: Vec<String> = extra
        .iter()
        .flat_map(|s| canonical_phrase_tokens(s))
        .collect();
    let narrower_toks: Vec<String> = narrower_scope
        .iter()
        .flat_map(|s| canonical_phrase_tokens(s))
        .collect();
    if extra_toks.is_empty() {
        return false;
    }

    // Reject if the exception introduces ANY extra narrowing word outside `narrower_scope`
    // (e.g. `"retail refunds"` contains `"refund"`, which narrows below `Retail > Invoices`!).
    if !ex_toks.iter().all(|t| narrower_toks.contains(t)) {
        return false;
    }

    // Match 1: Exception names ALL distinguishing segment(s) (e.g. `Exception: Retail`
    // for `Invoices` vs `Retail > Invoices`), or the full narrower scope (`Exception: retail invoices`).
    if extra_toks.iter().all(|t| ex_toks.contains(t)) {
        return true;
    }

    // Match 2: For a global rule (`broader_scope.is_empty()`) overlapping a multi-segment scope
    // like `Retail > Invoices`, an exception naming the exact top-level branch (`Exception: retail`)
    // exempts that entire branch.
    if broader_scope.is_empty() && extra.len() >= 2 {
        let top_toks = canonical_phrase_tokens(&extra[0]);
        if !top_toks.is_empty()
            && top_toks.iter().all(|t| ex_toks.contains(t))
            && ex_toks.iter().all(|t| top_toks.contains(t))
        {
            return true;
        }
    }

    false
}

fn extract_explicit_exception_phrases(item: &ParsedInstructionItem) -> Vec<String> {
    let mut out = Vec::new();
    for child_raw in item.raw_lines.iter().skip(1) {
        let ct = child_raw
            .trim()
            .trim_start_matches("- ")
            .trim_start_matches("* ")
            .trim();
        let lower = ct.to_ascii_lowercase();
        if let Some(rest) = lower
            .strip_prefix("exception:")
            .or_else(|| lower.strip_prefix("except:"))
            .or_else(|| lower.strip_prefix("except in "))
            .or_else(|| lower.strip_prefix("except for "))
            .or_else(|| lower.strip_prefix("except "))
            .or_else(|| lower.strip_prefix("unless "))
        {
            let cleaned = isolate_exception_scope_phrase(rest);
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
        }
    }
    if let Some(ref ic) = item.inline_condition
        && let Some(ex_clause) = is_negative_inline_exception(ic)
    {
        let cleaned = isolate_exception_scope_phrase(ex_clause);
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

/// Returns true ONLY when `broader` (whose canonical scope strictly contains `narrower_scope`)
/// explicitly declares an exception excluding the distinguishing segment(s) of `narrower_scope`.
pub(crate) fn broader_explicitly_exempts_narrower(
    broader: &ParsedInstructionItem,
    broader_scope: &[String],
    narrower_scope: &[String],
) -> bool {
    if broader_scope.len() >= narrower_scope.len()
        || !scopes_overlap_canonical(broader_scope, narrower_scope)
    {
        return false;
    }
    let extra: &[String] = if broader_scope.is_empty() {
        narrower_scope
    } else if narrower_scope.starts_with(broader_scope) {
        &narrower_scope[broader_scope.len()..]
    } else if narrower_scope.ends_with(broader_scope) {
        &narrower_scope[..narrower_scope.len() - broader_scope.len()]
    } else {
        return false;
    };
    if extra.is_empty() {
        return false;
    }
    let exceptions = extract_explicit_exception_phrases(broader);
    exceptions.iter().any(|ex| {
        exception_phrase_covers_entire_intersection(ex, broader_scope, narrower_scope, extra)
    })
}

/// Shared unresolved scope-overlap predicate across `brain sync` and `brain select`.
/// Returns `true` when two items have overlapping scopes (exact, global, ancestor containment, or
/// shared-leaf containment) AND neither broader item explicitly exempts the narrower intersection.
pub(crate) fn unresolved_scope_overlap(
    a: &ParsedInstructionItem,
    b: &ParsedInstructionItem,
) -> bool {
    let ca = canonical_positive_scope(a);
    let cb = canonical_positive_scope(b);
    if !scopes_overlap_canonical(&ca, &cb) {
        return false;
    }
    if ca.len() < cb.len() && broader_explicitly_exempts_narrower(a, &ca, &cb) {
        return false;
    }
    if cb.len() < ca.len() && broader_explicitly_exempts_narrower(b, &cb, &ca) {
        return false;
    }
    true
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SemanticEvaluation {
    pub(crate) conflicts: Vec<ScopedRuleConflict>,
    pub(crate) uncertain_matches: Vec<EquivalenceUncertainty>,
    pub(crate) all_covered: bool,
}

fn extract_significant_tokens(norm: &str) -> Vec<String> {
    const STOPWORDS: &[&str] = &[
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "into",
        "when",
        "only",
        "must",
        "should",
        "always",
        "never",
        "prefer",
        "preferred",
        "use",
        "used",
        "using",
        "keep",
        "kept",
        "enable",
        "enabled",
        "disable",
        "disabled",
        "previously",
        "formerly",
        "historically",
        "our",
        "all",
        "not",
        "but",
        "unless",
        "except",
        "are",
        "was",
        "were",
        "have",
        "has",
        "had",
        "can",
        "will",
        "default",
    ];
    let mut out = Vec::new();
    for raw in norm.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        let tok = raw.trim();
        if tok.len() >= 3 && !STOPWORDS.contains(&tok) && !out.iter().any(|x| x == tok) {
            out.push(tok.to_string());
        }
    }
    out
}

/// Conservative content-token overlap used EXCLUSIVELY to report `EquivalenceUncertainty` on
/// historical or qualified/scoped local rules (NEVER used to claim `AlreadyCovered`!).
fn tokens_likely_overlap(proposed_clause: &str, local_clause: &str) -> bool {
    let p_toks = extract_significant_tokens(proposed_clause);
    if p_toks.is_empty() {
        return false;
    }
    let l_toks = extract_significant_tokens(local_clause);
    if l_toks.is_empty() {
        return false;
    }
    let matched = p_toks
        .iter()
        .filter(|pt| {
            l_toks.iter().any(|lt| {
                lt == *pt
                    || (pt.len() >= 4 && lt.starts_with(pt.as_str()))
                    || (lt.len() >= 4 && pt.starts_with(lt.as_str()))
            })
        })
        .count();
    matched == p_toks.len() || (matched >= 2 && matched * 5 >= p_toks.len() * 3)
}

fn format_scope_for_note(scope: &[String]) -> String {
    if scope.is_empty() {
        "global root".to_string()
    } else {
        scope.join(" > ")
    }
}

pub(crate) fn evaluate_target_semantics(
    proposed_items: &[ParsedInstructionItem],
    local_authored_sources: &[(String, String, bool)],
) -> SemanticEvaluation {
    let mut eval = SemanticEvaluation::default();
    if proposed_items.is_empty() {
        return eval;
    }

    let parsed_locals: Vec<(String, bool, ParsedInstructionDoc)> = local_authored_sources
        .iter()
        .map(|(label, text, is_global)| {
            (
                label.clone(),
                *is_global,
                parse_structured_instructions(text, false),
            )
        })
        .collect();

    let mut seen_conflicts: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut push_conflict = |c: ScopedRuleConflict| {
        let key = (
            c.proposed_line.clone(),
            c.local_line.clone(),
            c.local_source.clone(),
        );
        if seen_conflicts.insert(key) {
            eval.conflicts.push(c);
        }
    };

    // Pass A: Direct polarity conflicts, explicit local deprecations, opposing scope conditions,
    // and reversed heading/condition swaps!
    for (src_label, _is_global, local_doc) in &parsed_locals {
        // Track cross-scope directive matches within this local source to detect reversed headings.
        let mut cross_scope_matches: Vec<(&ParsedInstructionItem, &ParsedInstructionItem)> =
            Vec::new();

        for p in proposed_items {
            if p.is_code_block {
                continue;
            }
            let p_scope = p.effective_scope();
            let p_pol_stem = extract_polarity_stem(&p.base_clause_norm);

            // A1. Check active local items.
            for l in &local_doc.active_items {
                if l.is_code_block {
                    continue;
                }
                let l_scope = l.effective_scope();
                let l_pol_stem = extract_polarity_stem(&l.base_clause_norm);

                let overlapping = unresolved_scope_overlap(p, l);

                // Opposite polarity in matching or unresolved overlapping scope (exact, global,
                // ancestor containment `Billing -> Billing/Invoices`, or shared-leaf containment
                // `Invoices -> Retail/Invoices`).
                if overlapping
                    && let (Some((p_pol, p_stem)), Some((l_pol, l_stem))) =
                        (p_pol_stem.as_ref(), l_pol_stem.as_ref())
                    && p_pol != l_pol
                    && p_stem == l_stem
                {
                    push_conflict(ScopedRuleConflict {
                        proposed_line: p.primary_raw_line().to_string(),
                        proposed_scope: p.display_scope(),
                        local_line: l.primary_raw_line().to_string(),
                        local_scope: l.display_scope(),
                        local_source: src_label.clone(),
                        reason: Some(
                            "opposing polarity in matching or overlapping scope".to_string(),
                        ),
                    });
                }

                // Mutually exclusive value assignment in matching or unresolved overlapping scope
                // (e.g. `Use half-even rounding.` vs `Use half-up rounding.`).
                if overlapping
                    && let Some(val_reason) = detect_value_slot_conflict(
                        p.primary_raw_line(),
                        &p.base_clause_norm,
                        l.primary_raw_line(),
                        &l.base_clause_norm,
                    )
                {
                    push_conflict(ScopedRuleConflict {
                        proposed_line: p.primary_raw_line().to_string(),
                        proposed_scope: p.display_scope(),
                        local_line: l.primary_raw_line().to_string(),
                        local_scope: l.display_scope(),
                        local_source: src_label.clone(),
                        reason: Some(val_reason),
                    });
                }

                // Same directive under directly opposing scopes (e.g. `## Production` vs `## Non-Production`).
                let same_directive = p.full_canonical == l.full_canonical
                    || (!p.base_clause_norm.is_empty() && p.base_clause_norm == l.base_clause_norm);
                if same_directive
                    && !p_scope.is_empty()
                    && !l_scope.is_empty()
                    && p_scope != l_scope
                {
                    if scopes_are_direct_opposites(&p_scope, &l_scope) {
                        push_conflict(ScopedRuleConflict {
                            proposed_line: p.primary_raw_line().to_string(),
                            proposed_scope: p.display_scope(),
                            local_line: l.primary_raw_line().to_string(),
                            local_scope: l.display_scope(),
                            local_source: src_label.clone(),
                            reason: Some(
                                "proposed and local scopes apply the same directive under opposing conditions"
                                    .to_string(),
                            ),
                        });
                    } else {
                        cross_scope_matches.push((p, l));
                    }
                }
            }

            // A2. Check explicit local deprecations/obsolescence (`## Deprecated`, `~~...~~`, `Deprecated:`).
            for l in &local_doc.historical_items {
                if l.historical_strength != Some(HistoricalStrength::ExplicitDeprecation) {
                    continue;
                }
                let l_pol_stem = extract_polarity_stem(&l.base_clause_norm);
                let same_deprecated_stem = match (p_pol_stem.as_ref(), l_pol_stem.as_ref()) {
                    (Some((pp, ps)), Some((lp, ls))) => pp == lp && ps == ls,
                    _ => false,
                };
                let exact_deprecated = l.head_norm == p.head_norm
                    || l.base_clause_norm == p.base_clause_norm
                    || (!p.base_clause_norm.is_empty() && l.head_norm == p.base_clause_norm)
                    || same_deprecated_stem;
                if exact_deprecated {
                    push_conflict(ScopedRuleConflict {
                        proposed_line: p.primary_raw_line().to_string(),
                        proposed_scope: p.display_scope(),
                        local_line: l.primary_raw_line().to_string(),
                        local_scope: l.display_scope(),
                        local_source: src_label.clone(),
                        reason: Some(
                            "local target explicitly marks this directive deprecated/obsolete; refusing to silently reinstate it"
                                .to_string(),
                        ),
                    });
                }
            }
        }

        // A3. Detect reversed heading/condition swaps across directives (works even without polarity words!).
        for (idx, &(p1, l1)) in cross_scope_matches.iter().enumerate() {
            let p1_scope = p1.effective_scope();
            let l1_scope = l1.effective_scope();
            for &(p2, l2) in &cross_scope_matches[idx + 1..] {
                let p2_scope = p2.effective_scope();
                let l2_scope = l2.effective_scope();
                if p1_scope == l2_scope || p2_scope == l1_scope {
                    push_conflict(ScopedRuleConflict {
                        proposed_line: p1.primary_raw_line().to_string(),
                        proposed_scope: p1.display_scope(),
                        local_line: l1.primary_raw_line().to_string(),
                        local_scope: l1.display_scope(),
                        local_source: src_label.clone(),
                        reason: Some(format!(
                            "reversed heading/condition applicability detected between local `{}` and proposed `{}` scopes; refusing silent merge",
                            format_scope_for_note(&l1.display_scope()),
                            format_scope_for_note(&p1.display_scope()),
                        )),
                    });
                    push_conflict(ScopedRuleConflict {
                        proposed_line: p2.primary_raw_line().to_string(),
                        proposed_scope: p2.display_scope(),
                        local_line: l2.primary_raw_line().to_string(),
                        local_scope: l2.display_scope(),
                        local_source: src_label.clone(),
                        reason: Some(format!(
                            "reversed heading/condition applicability detected between local `{}` and proposed `{}` scopes; refusing silent merge",
                            format_scope_for_note(&l2.display_scope()),
                            format_scope_for_note(&p2.display_scope()),
                        )),
                    });
                }
            }
        }
    }

    // Pass B: Conservative exact structured coverage (ZERO substring matching!) + explicit uncertainty!
    let mut covered_count = 0usize;
    let mut seen_uncertain: BTreeSet<(String, String, String)> = BTreeSet::new();

    for p in proposed_items {
        let mut covered_globally = false;
        for (_src_label, is_global, local_doc) in &parsed_locals {
            if !*is_global {
                continue;
            }
            let matched = local_doc.active_items.iter().any(|l| {
                l.is_code_block == p.is_code_block
                    && l.heading_path == p.heading_path
                    && l.full_canonical == p.full_canonical
                    && l.qualifier == p.qualifier
            });
            if matched {
                covered_globally = true;
                break;
            }
        }
        if covered_globally {
            covered_count += 1;
            continue;
        }

        if p.is_code_block {
            continue;
        }
        let p_pol_stem = extract_polarity_stem(&p.base_clause_norm);

        // Record deterministic uncertainty whenever a local active or historical statement overlaps
        // without establishing exact equivalent active global coverage.
        for (src_label, is_global, local_doc) in &parsed_locals {
            // B1. Project-scoped exact match cannot establish global coverage.
            if !*is_global {
                for l in &local_doc.active_items {
                    if l.heading_path == p.heading_path
                        && l.full_canonical == p.full_canonical
                        && l.qualifier == p.qualifier
                    {
                        let key = (
                            p.primary_raw_line().to_string(),
                            l.primary_raw_line().to_string(),
                            src_label.clone(),
                        );
                        if seen_uncertain.insert(key) {
                            eval.uncertain_matches.push(EquivalenceUncertainty {
                                proposed_line: p.primary_raw_line().to_string(),
                                proposed_scope: p.display_scope(),
                                local_line: l.primary_raw_line().to_string(),
                                local_scope: l.display_scope(),
                                local_source: src_label.clone(),
                                reason: "directive appears in a project-scoped file rather than global instructions; cannot establish global coverage".to_string(),
                            });
                        }
                    }
                }
            }

            // B2. Historical/obsolete local statements NEVER establish active coverage.
            for l in &local_doc.historical_items {
                let overlaps = l.head_norm == p.head_norm
                    || l.base_clause_norm == p.base_clause_norm
                    || (!p.base_clause_norm.is_empty()
                        && contains_phrase_word_bounded(&l.head_norm, &p.base_clause_norm))
                    || p_pol_stem.as_ref().is_some_and(|(_, stem)| {
                        stem.len() >= 4 && contains_phrase_word_bounded(&l.head_norm, stem)
                    })
                    || tokens_likely_overlap(&p.base_clause_norm, &l.head_norm);
                if overlaps {
                    let key = (
                        p.primary_raw_line().to_string(),
                        l.primary_raw_line().to_string(),
                        src_label.clone(),
                    );
                    if seen_uncertain.insert(key) {
                        eval.uncertain_matches.push(EquivalenceUncertainty {
                            proposed_line: p.primary_raw_line().to_string(),
                            proposed_scope: p.display_scope(),
                            local_line: l.primary_raw_line().to_string(),
                            local_scope: l.display_scope(),
                            local_source: src_label.clone(),
                            reason: "local statement is historical/obsolete and cannot establish active coverage".to_string(),
                        });
                    }
                }
            }

            // B3. Active local items that differ in scope, qualification, or nested exceptions.
            for l in &local_doc.active_items {
                if l.is_code_block {
                    continue;
                }
                if *is_global
                    && l.heading_path == p.heading_path
                    && l.full_canonical == p.full_canonical
                    && l.qualifier == p.qualifier
                {
                    continue;
                }
                let l_pol_stem = extract_polarity_stem(&l.base_clause_norm);
                let same_polarity_stem = match (p_pol_stem.as_ref(), l_pol_stem.as_ref()) {
                    (Some((pp, ps)), Some((lp, ls))) => pp == lp && ps == ls,
                    _ => false,
                };
                let textual_overlap = l.head_norm == p.head_norm
                    || (!p.base_clause_norm.is_empty()
                        && (l.base_clause_norm == p.base_clause_norm
                            || contains_phrase_word_bounded(&l.head_norm, &p.base_clause_norm)
                            || contains_phrase_word_bounded(&p.head_norm, &l.base_clause_norm)))
                    || same_polarity_stem
                    || p_pol_stem.as_ref().is_some_and(|(_, stem)| {
                        stem.len() >= 4
                            && l.qualifier == ItemQualifier::ConditionalOrException
                            && contains_phrase_word_bounded(&l.head_norm, stem)
                    })
                    || (l.qualifier == ItemQualifier::ConditionalOrException
                        && tokens_likely_overlap(&p.base_clause_norm, &l.head_norm));

                if !textual_overlap {
                    continue;
                }
                // Skip if already reported as a direct conflict.
                let conflict_key = (
                    p.primary_raw_line().to_string(),
                    l.primary_raw_line().to_string(),
                    src_label.clone(),
                );
                if seen_conflicts.contains(&conflict_key) {
                    continue;
                }
                let reason = if l.heading_path != p.heading_path {
                    format!(
                        "local directive is scoped under `{}` rather than `{}`; equivalence cannot be established deterministically",
                        format_scope_for_note(&l.display_scope()),
                        format_scope_for_note(&p.display_scope()),
                    )
                } else if l.children_norm != p.children_norm {
                    "local and proposed directives differ in nested exceptions or sub-conditions; equivalence cannot be established deterministically".to_string()
                } else {
                    "local directive is qualified/conditional or worded differently; cannot establish unconditional coverage".to_string()
                };
                if seen_uncertain.insert(conflict_key) {
                    eval.uncertain_matches.push(EquivalenceUncertainty {
                        proposed_line: p.primary_raw_line().to_string(),
                        proposed_scope: p.display_scope(),
                        local_line: l.primary_raw_line().to_string(),
                        local_scope: l.display_scope(),
                        local_source: src_label.clone(),
                        reason,
                    });
                }
            }
        }
    }

    eval.all_covered = eval.conflicts.is_empty() && covered_count == proposed_items.len();
    eval
}

fn observe_path(path: &Path, role: &str) -> Result<(ObservedFile, Option<String>)> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((
            ObservedFile {
                path: path.display().to_string(),
                role: role.to_string(),
                exists: false,
                is_symlink: false,
                bytes: 0,
                sha256: None,
            },
            None,
        )),
        Err(e) => Err(e).with_context(|| format!("failed to stat {}", path.display())),
        Ok(m) if m.file_type().is_symlink() => Ok((
            ObservedFile {
                path: path.display().to_string(),
                role: role.to_string(),
                exists: true,
                is_symlink: true,
                bytes: 0,
                sha256: None,
            },
            None,
        )),
        Ok(m) if !m.is_file() => Ok((
            ObservedFile {
                path: path.display().to_string(),
                role: role.to_string(),
                exists: true,
                is_symlink: false,
                bytes: 0,
                sha256: None,
            },
            None,
        )),
        Ok(_) => {
            let raw = read_regular_bounded_no_follow(path, MAX_CONFIG_MEMBER_BYTES)?;
            let digest = sha256::hex_bytes(&raw);
            let text = std::str::from_utf8(&raw).ok().map(str::to_string);
            Ok((
                ObservedFile {
                    path: path.display().to_string(),
                    role: role.to_string(),
                    exists: true,
                    is_symlink: false,
                    bytes: raw.len(),
                    sha256: Some(digest),
                },
                text,
            ))
        }
    }
}

pub(crate) fn detect_runtime_version(rt: SyncRuntime) -> Option<String> {
    if std::env::var_os("CONSTANT_SYNC_SKIP_VERSION_PROBE")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return None;
    }
    let bin = rt.binary_name();
    let path_var = std::env::var_os("PATH")?;
    let mut found: Option<PathBuf> = None;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            found = Some(cand);
            break;
        }
    }
    let exe = found?;
    let out = Command::new(exe).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout)
    } else {
        String::from_utf8_lossy(&out.stderr)
    };
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(128).collect())
}

pub(crate) fn collect_project_ancestors(cwd: &Path, home: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut cur = Some(cwd);
    while let Some(d) = cur {
        dirs.push(d.to_path_buf());
        if d == home || d.join(".git").exists() {
            break;
        }
        cur = d.parent();
    }
    dirs.reverse();
    dirs
}

/// Strictly read-only native instruction collector for a given runtime (used by shadow selection
/// to check native coverage and conflicts without duplicating runtime precedence logic).
/// Returns `(source_path_display, stripped_authored_text, is_global)`.
pub(crate) fn collect_runtime_authored_sources(
    rt: SyncRuntime,
    paths: &RuntimePaths,
    cwd_canon: Option<&Path>,
) -> Result<Vec<(String, String, bool)>> {
    let mut sources: Vec<(String, String, bool)> = Vec::new();
    let mut push_if_readable = |p: &Path, is_global: bool| -> Result<bool> {
        let (obs, txt) = observe_path(p, "shadow_inspect")?;
        if obs.exists
            && !obs.is_symlink
            && let Some(t) = txt
            && let Ok(authored) = strip_constant_managed_blocks(&t)
            && !authored.trim().is_empty()
        {
            sources.push((p.display().to_string(), authored, is_global));
            return Ok(true);
        }
        Ok(false)
    };

    match rt {
        SyncRuntime::Claude => {
            let _ = push_if_readable(&paths.claude_home.join("CLAUDE.md"), true)?;
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    for fname in ["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"] {
                        let _ = push_if_readable(&anc.join(fname), false)?;
                    }
                }
            }
        }
        SyncRuntime::Codex => {
            let ov = paths.codex_home.join("AGENTS.override.md");
            let has_global_ov = push_if_readable(&ov, true)?;
            if !has_global_ov {
                let _ = push_if_readable(&paths.codex_home.join("AGENTS.md"), true)?;
            }
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    let pov = anc.join("AGENTS.override.md");
                    let has_pov = push_if_readable(&pov, false)?;
                    if !has_pov {
                        let _ = push_if_readable(&anc.join("AGENTS.md"), false)?;
                    }
                }
            }
        }
        SyncRuntime::Antigravity => {
            let _ = push_if_readable(
                &paths
                    .gemini_home
                    .join("antigravity")
                    .join("global_rules.md"),
                true,
            )?;
            let _ = push_if_readable(&paths.gemini_home.join("GEMINI.md"), true)?;
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    let _ = push_if_readable(&anc.join("AGENTS.md"), false)?;
                    let _ = push_if_readable(&anc.join("GEMINI.md"), false)?;
                }
            }
        }
        SyncRuntime::Opencode => {
            let oc_global = paths.opencode_config_home.join("AGENTS.md");
            let has_oc = push_if_readable(&oc_global, true)?;
            if !has_oc {
                // Respect OpenCode's `~/.claude/CLAUDE.md` fallback when AGENTS.md is absent!
                let _ = push_if_readable(&paths.claude_home.join("CLAUDE.md"), true)?;
            }
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    let has_proj_agents = push_if_readable(&anc.join("AGENTS.md"), false)?;
                    if !has_proj_agents {
                        let _ = push_if_readable(&anc.join("CLAUDE.md"), false)?;
                    }
                }
            }
        }
    }
    Ok(sources)
}

/// Strictly read-only live dependency fingerprint over every native instruction path that can
/// establish coverage or conflict for `rt` at `cwd_canon`.
///
/// Returns `(sha256_digest, indeterminate_reason)`:
/// - Any creation, edit, removal, override-file appearance, or metadata transition changes
///   `sha256_digest`.
/// - Any unreadable, oversized, symlinked, non-regular, non-UTF-8, or marker-corrupted native
///   instruction file populates `indeterminate_reason` so governed delivery fails closed
///   (withholds without claiming) instead of emitting blindly over unknown native coverage.
pub(crate) fn inspect_runtime_native_dependency_fingerprint(
    rt: SyncRuntime,
    paths: &RuntimePaths,
    cwd_canon: Option<&Path>,
) -> (String, Option<String>) {
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    match rt {
        SyncRuntime::Claude => {
            candidate_paths.push(paths.claude_home.join("CLAUDE.md"));
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    for fname in ["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"] {
                        candidate_paths.push(anc.join(fname));
                    }
                }
            }
        }
        SyncRuntime::Codex => {
            candidate_paths.push(paths.codex_home.join("AGENTS.override.md"));
            candidate_paths.push(paths.codex_home.join("AGENTS.md"));
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    candidate_paths.push(anc.join("AGENTS.override.md"));
                    candidate_paths.push(anc.join("AGENTS.md"));
                }
            }
        }
        SyncRuntime::Antigravity => {
            candidate_paths.push(
                paths
                    .gemini_home
                    .join("antigravity")
                    .join("global_rules.md"),
            );
            candidate_paths.push(paths.gemini_home.join("GEMINI.md"));
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    candidate_paths.push(anc.join("AGENTS.md"));
                    candidate_paths.push(anc.join("GEMINI.md"));
                }
            }
        }
        SyncRuntime::Opencode => {
            candidate_paths.push(paths.opencode_config_home.join("AGENTS.md"));
            candidate_paths.push(paths.claude_home.join("CLAUDE.md"));
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    candidate_paths.push(anc.join("AGENTS.md"));
                    candidate_paths.push(anc.join("CLAUDE.md"));
                }
            }
        }
    }

    let mut material = String::new();
    let mut indeterminate: Option<String> = None;
    for p in candidate_paths {
        let state = match observe_path(&p, "deliver_dep") {
            Err(e) => {
                if indeterminate.is_none() {
                    indeterminate = Some(format!(
                        "native instruction dependency `{}` is unreadable: {e}",
                        p.display()
                    ));
                }
                format!("err:{e}")
            }
            Ok((obs, txt)) => {
                if !obs.exists {
                    "missing".to_string()
                } else if obs.is_symlink {
                    if indeterminate.is_none() {
                        indeterminate = Some(format!(
                            "native instruction dependency `{}` is a symlink; refusing blind claim",
                            p.display()
                        ));
                    }
                    "symlink".to_string()
                } else if obs.sha256.is_none() {
                    if indeterminate.is_none() {
                        indeterminate = Some(format!(
                            "native instruction dependency `{}` is not a regular file",
                            p.display()
                        ));
                    }
                    "non_regular".to_string()
                } else {
                    let digest = obs.sha256.unwrap_or_default();
                    match txt {
                        None => {
                            if indeterminate.is_none() {
                                indeterminate = Some(format!(
                                    "native instruction dependency `{}` is not valid UTF-8",
                                    p.display()
                                ));
                            }
                            format!("non_utf8:{}:{digest}", obs.bytes)
                        }
                        Some(t) => match strip_constant_managed_blocks(&t) {
                            Err(e) => {
                                if indeterminate.is_none() {
                                    indeterminate = Some(format!(
                                        "native instruction dependency `{}` has invalid managed markers: {e}",
                                        p.display()
                                    ));
                                }
                                format!("corrupt_markers:{}:{digest}", obs.bytes)
                            }
                            Ok(_) => format!("regular:{}:{digest}", obs.bytes),
                        },
                    }
                }
            }
        };
        material.push_str(&p.to_string_lossy());
        material.push('\0');
        material.push_str(&state);
        material.push('\n');
    }
    (sha256::hex_bytes(material.as_bytes()), indeterminate)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_runtime_target(
    rt: SyncRuntime,
    paths: &RuntimePaths,
    state: &BrainSyncStateStore,
    action: SyncAction,
    source: Option<&SyncSourceSpec>,
    source_canon_path: Option<&Path>,
    cwd_canon: Option<&Path>,
) -> Result<TargetSyncPlan> {
    let target_path = rt.global_target_path(paths);
    let detected_version = detect_runtime_version(rt);
    let mut observed_files = Vec::new();
    let mut precedence_notes = Vec::new();
    let mut warnings = Vec::new();
    let mut local_authored_sources: Vec<(String, String, bool)> = Vec::new();

    // 1. Inspect the primary global target file itself.
    let target_meta = match fs::symlink_metadata(&target_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to stat target {}", target_path.display()));
        }
        Ok(m) => Some(m),
    };
    let target_exists = target_meta.is_some();
    let target_is_symlink = target_meta
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink());
    let target_is_non_regular = target_meta
        .as_ref()
        .is_some_and(|m| !m.file_type().is_symlink() && !m.is_file());

    let mut target_text: Option<String> = None;
    let mut preimage_sha256: Option<String> = None;
    let mut preimage_dev_ino: Option<(u64, u64)> = None;
    let mut preimage_stat: Option<(u64, u64, u64, i64, i64)> = None;
    let mut preimage_mode: u32 = 0o600;
    let mut blocked_reason: Option<String> = None;
    let mut target_bytes_len = 0usize;

    if target_is_symlink {
        blocked_reason = Some(format!(
            "target {} is a symlink; refusing ambiguous link edit",
            target_path.display()
        ));
    } else if target_is_non_regular {
        blocked_reason = Some(format!(
            "target {} exists and is not a regular file",
            target_path.display()
        ));
    } else if let Some(ref m) = target_meta {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            preimage_mode = m.permissions().mode() & 0o777;
        }
        #[cfg(not(unix))]
        let _ = m;
        match read_regular_bounded_no_follow(&target_path, MAX_CONFIG_MEMBER_BYTES) {
            Ok(raw) => {
                target_bytes_len = raw.len();
                let (stable_sha, st) = stat_and_hash_regular_file_stable_no_follow(
                    &target_path,
                    MAX_CONFIG_MEMBER_BYTES,
                )?;
                preimage_sha256 = Some(stable_sha);
                preimage_dev_ino = stat_dev_ino_no_follow_strict(&target_path)?;
                preimage_stat = st;
                match std::str::from_utf8(&raw) {
                    Ok(s) => {
                        target_text = Some(s.to_string());
                        match strip_constant_managed_blocks(s) {
                            Ok(authored) => {
                                if !authored.trim().is_empty() {
                                    local_authored_sources.push((
                                        target_path.display().to_string(),
                                        authored,
                                        true,
                                    ));
                                }
                            }
                            Err(e) => {
                                blocked_reason = Some(format!(
                                    "target {} failed managed-block validation: {e:#}",
                                    target_path.display()
                                ));
                            }
                        }
                    }
                    Err(_) => {
                        blocked_reason = Some(format!(
                            "target {} is not valid UTF-8",
                            target_path.display()
                        ));
                    }
                }
            }
            Err(e) => {
                blocked_reason = Some(format!(
                    "failed reading target {}: {e:#}",
                    target_path.display()
                ));
            }
        }
    }

    observed_files.push(ObservedFile {
        path: target_path.display().to_string(),
        role: "global_primary".to_string(),
        exists: target_exists,
        is_symlink: target_is_symlink,
        bytes: target_bytes_len,
        sha256: preimage_sha256.clone(),
    });

    // 2. Runtime-specific discovery, shadowing, fallback, and budget inspection.
    let mut codex_shadowed_by_override = false;
    let mut opencode_fallback_masked = false;

    match rt {
        SyncRuntime::Claude => {
            let settings_p = paths.claude_home.join("settings.json");
            let (settings_obs, _) = observe_path(&settings_p, "claude_settings")?;
            if settings_obs.exists {
                observed_files.push(settings_obs);
            }
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    for (fname, role) in [
                        ("CLAUDE.md", "project_claude_md"),
                        ("CLAUDE.local.md", "project_claude_local_md"),
                        ("AGENTS.md", "project_agents_md"),
                    ] {
                        let p = anc.join(fname);
                        let (obs, txt) = observe_path(&p, role)?;
                        if obs.exists {
                            if let Some(t) = txt
                                && let Ok(a) = strip_constant_managed_blocks(&t)
                                && !a.trim().is_empty()
                            {
                                local_authored_sources.push((p.display().to_string(), a, false));
                            }
                            observed_files.push(obs);
                        }
                    }
                }
                let has_proj_claude = observed_files
                    .iter()
                    .any(|f| f.role == "project_claude_md" || f.role == "project_claude_local_md");
                if has_proj_claude {
                    precedence_notes.push(
                        "Project/ancestor CLAUDE.md or CLAUDE.local.md observed; under default Claude Code settings this takes precedence over project AGENTS.md."
                            .to_string(),
                    );
                }
            }
            precedence_notes.push(
                "Observed ~/.claude/CLAUDE.md on disk; runtime loading is predicted until confirmed by Claude Code."
                    .to_string(),
            );
        }
        SyncRuntime::Codex => {
            let override_p = paths.codex_home.join("AGENTS.override.md");
            let (ov_obs, ov_txt) = observe_path(&override_p, "global_override")?;
            let ov_nonempty = ov_obs.exists
                && !ov_obs.is_symlink
                && ov_txt.as_deref().is_some_and(|t| !t.trim().is_empty());
            if ov_obs.exists {
                if ov_obs.is_symlink {
                    warnings.push(format!(
                        "Codex override {} is a symlink; refusing to predict shadowing safely.",
                        override_p.display()
                    ));
                    codex_shadowed_by_override = true;
                } else if ov_nonempty {
                    codex_shadowed_by_override = true;
                    precedence_notes.push(format!(
                        "Non-empty global override {} shadows {}; leaving both files untouched.",
                        override_p.display(),
                        target_path.display()
                    ));
                    if let Some(t) = ov_txt
                        && let Ok(a) = strip_constant_managed_blocks(&t)
                    {
                        local_authored_sources.push((override_p.display().to_string(), a, true));
                    }
                }
                observed_files.push(ov_obs);
            }
            let mut total_codex_bytes = if codex_shadowed_by_override {
                observed_files
                    .iter()
                    .find(|f| f.role == "global_override")
                    .map(|f| f.bytes)
                    .unwrap_or(0)
            } else {
                target_bytes_len
            };
            if let Some(cwd) = cwd_canon {
                for anc in collect_project_ancestors(cwd, &paths.home) {
                    let pov = anc.join("AGENTS.override.md");
                    let (pov_obs, pov_txt) = observe_path(&pov, "project_override")?;
                    let pov_active =
                        pov_obs.exists && pov_txt.as_deref().is_some_and(|t| !t.trim().is_empty());
                    if pov_obs.exists {
                        if pov_active {
                            total_codex_bytes += pov_obs.bytes;
                            if let Some(t) = pov_txt
                                && let Ok(a) = strip_constant_managed_blocks(&t)
                            {
                                local_authored_sources.push((pov.display().to_string(), a, false));
                            }
                        }
                        observed_files.push(pov_obs);
                    }
                    let pa = anc.join("AGENTS.md");
                    let (pa_obs, pa_txt) = observe_path(&pa, "project_agents_md")?;
                    if pa_obs.exists {
                        if !pov_active {
                            total_codex_bytes += pa_obs.bytes;
                            if let Some(t) = pa_txt
                                && let Ok(a) = strip_constant_managed_blocks(&t)
                            {
                                local_authored_sources.push((pa.display().to_string(), a, false));
                            }
                        } else {
                            precedence_notes.push(format!(
                                "Project {} is shadowed by non-empty {}.",
                                pa.display(),
                                pov.display()
                            ));
                        }
                        observed_files.push(pa_obs);
                    }
                }
            }
            if total_codex_bytes > CODEX_DEFAULT_BUDGET_BYTES {
                warnings.push(format!(
                    "Observed Codex instruction files total {total_codex_bytes} bytes, exceeding the documented 32 KiB default budget ({CODEX_DEFAULT_BUDGET_BYTES} bytes); truncation may occur."
                ));
            }
        }
        SyncRuntime::Antigravity => {
            let gemini_p = paths.gemini_home.join("GEMINI.md");
            let (gem_obs, gem_txt) = observe_path(&gemini_p, "gemini_global_md")?;
            if gem_obs.exists {
                if let Some(t) = gem_txt
                    && let Ok(a) = strip_constant_managed_blocks(&t)
                    && !a.trim().is_empty()
                {
                    local_authored_sources.push((gemini_p.display().to_string(), a, true));
                }
                precedence_notes.push(format!(
                    "Also observed {} alongside {}; Antigravity may load rules from both plus plugin/workspace rules.",
                    gemini_p.display(),
                    target_path.display()
                ));
                observed_files.push(gem_obs);
            }
        }
        SyncRuntime::Opencode => {
            let claude_fallback = paths.claude_home.join("CLAUDE.md");
            let (fb_obs, fb_txt) = observe_path(&claude_fallback, "opencode_claude_fallback")?;
            if fb_obs.exists {
                let fb_nonempty =
                    !fb_obs.is_symlink && fb_txt.as_deref().is_some_and(|t| !t.trim().is_empty());
                if !target_exists && (fb_nonempty || fb_obs.is_symlink) {
                    opencode_fallback_masked = true;
                    precedence_notes.push(format!(
                        "OpenCode currently falls back to {}; creating {} would mask inherited Claude guidance. Leaving fallback intact.",
                        claude_fallback.display(),
                        target_path.display()
                    ));
                }
                observed_files.push(fb_obs);
            }
            let oc_cfg = paths.opencode_config_home.join("opencode.json");
            let (cfg_obs, cfg_txt) = observe_path(&oc_cfg, "opencode_config_json")?;
            if cfg_obs.exists {
                if let Some(ref txt) = cfg_txt
                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(txt)
                    && let Some(arr) = v.get("instructions").and_then(serde_json::Value::as_array)
                    && !arr.is_empty()
                {
                    precedence_notes.push(format!(
                        "opencode.json configures {} additional `instructions` source(s).",
                        arr.len()
                    ));
                }
                observed_files.push(cfg_obs);
            }
        }
    }

    let make_base = |disposition: TargetDisposition, summary: String| TargetSyncPlan {
        runtime: rt,
        display_name: rt.display_name().to_string(),
        detected_version: detected_version.clone(),
        observation_kind: "observed_file_predicted_load".to_string(),
        target_path: target_path.display().to_string(),
        target_exists,
        preimage_sha256: preimage_sha256.clone(),
        preimage_dev_ino,
        disposition,
        summary,
        observed_files: observed_files.clone(),
        precedence_notes: precedence_notes.clone(),
        warnings: warnings.clone(),
        conflicts: Vec::new(),
        uncertain_matches: Vec::new(),
        proposed_file_sha256: None,
        proposed_block_sha256: None,
        proposed_block_content_sha256: None,
        added_leading_sep: None,
        bytes_delta: 0,
        diff_preview: None,
        rendered_bytes: None,
        preimage_stat,
        preimage_mode,
    };

    // 3. Hard block checks come first (malformed fences, legacy markers, symlinks, unreadable files).
    if let Some(reason) = blocked_reason {
        return Ok(make_base(TargetDisposition::Blocked, reason));
    }

    // Validate `brain v1` block structure whenever target exists.
    let scanned_block = match target_text.as_deref() {
        Some(txt) => match scan_brain_sync_block(txt) {
            Ok(span) => span,
            Err(e) => {
                return Ok(make_base(
                    TargetDisposition::Blocked,
                    format!("managed block validation failed: {e:#}"),
                ));
            }
        },
        None => None,
    };

    let owned_entry = state.get_for_path(&target_path);
    let expected_content_sha = owned_entry.map(|e| e.block_content_sha256.as_str());

    // 4. Dispatch by action (`AuditPreview` | `Remove` | `Sync`).
    match action {
        SyncAction::AuditPreview => {
            if codex_shadowed_by_override {
                return Ok(make_base(
                    TargetDisposition::Shadowed,
                    "Global override AGENTS.override.md shadows AGENTS.md; leave both for review."
                        .to_string(),
                ));
            }
            if opencode_fallback_masked {
                return Ok(make_base(
                    TargetDisposition::FallbackMasked,
                    "OpenCode inherits ~/.claude/CLAUDE.md fallback; creating AGENTS.md would hide it."
                        .to_string(),
                ));
            }
            let block_note = match &scanned_block {
                Some(span) => {
                    let obs_csha = brain_sync_block_content_sha256(&span.block_text);
                    if expected_content_sha.is_some_and(|e| e.eq_ignore_ascii_case(&obs_csha)) {
                        "contains owned `brain v1` block"
                    } else {
                        "contains UNOWNED or locally edited `brain v1` block (requires review)"
                    }
                }
                None if target_exists => "exists on disk (no `brain v1` block)",
                None => "absent on disk",
            };
            Ok(make_base(
                TargetDisposition::AuditObserved,
                format!("Read-only audit: target {block_note}."),
            ))
        }
        SyncAction::Remove => {
            let Some(txt) = target_text.as_deref() else {
                return Ok(make_base(
                    TargetDisposition::NoopConverged,
                    "Target file is absent; nothing to remove.".to_string(),
                ));
            };
            match remove_brain_sync_block(txt, expected_content_sha)? {
                BrainSyncRemoveOutcome::Absent => Ok(make_base(
                    TargetDisposition::NoopConverged,
                    "No `brain v1` block present; nothing to remove.".to_string(),
                )),
                BrainSyncRemoveOutcome::LocalEditConflict {
                    observed_block_text,
                    observed_block_sha256,
                    ..
                } => {
                    let mut plan = make_base(
                        TargetDisposition::Blocked,
                        format!(
                            "Refusing removal: `{BRAIN_SYNC_START_MARKER}` block (sha256:{}) is unowned or was locally edited; reconcile manually.",
                            &observed_block_sha256[..12]
                        ),
                    );
                    plan.diff_preview = Some(format!(
                        "--- observed block on disk (unowned or modified)\n{observed_block_text}"
                    ));
                    Ok(plan)
                }
                BrainSyncRemoveOutcome::Removed { remaining_file } => {
                    let created_by_sync = owned_entry.is_some_and(|e| e.created_file);
                    if created_by_sync && remaining_file.is_empty() {
                        let mut plan = make_base(
                            TargetDisposition::WouldDeleteCreatedFile,
                            "Remove sync-created file (zero authored bytes outside owned block)."
                                .to_string(),
                        );
                        plan.bytes_delta = -(target_bytes_len as isize);
                        plan.diff_preview = Some(format!(
                            "--- {}\n+++ /dev/null (sync-created file)\n",
                            target_path.display()
                        ));
                        Ok(plan)
                    } else {
                        let remaining_bytes = remaining_file.into_bytes();
                        let new_sha = sha256::hex_bytes(&remaining_bytes);
                        let delta = (remaining_bytes.len() as isize) - (target_bytes_len as isize);
                        let mut plan = make_base(
                            TargetDisposition::WouldRemoveBlock,
                            "Remove owned `brain v1` block and restore surrounding bytes verbatim."
                                .to_string(),
                        );
                        plan.proposed_file_sha256 = Some(new_sha);
                        plan.bytes_delta = delta;
                        if let Some(span) = scanned_block {
                            plan.diff_preview = Some(render_removal_diff(&span.block_text));
                        }
                        plan.rendered_bytes = Some(remaining_bytes);
                        Ok(plan)
                    }
                }
            }
        }
        SyncAction::Sync => {
            let src = source.context("internal error: SyncAction::Sync missing source spec")?;

            // Never sync a file onto itself.
            if let Some(src_canon) = source_canon_path
                && target_exists
                && fs::canonicalize(&target_path).ok().as_deref() == Some(src_canon)
            {
                return Ok(make_base(
                    TargetDisposition::AuthoritativeSource,
                    "Authoritative source for this sync plan; left untouched.".to_string(),
                ));
            }

            // Respect runtime precedence & fallback boundaries BEFORE proposing writes.
            if codex_shadowed_by_override {
                return Ok(make_base(
                    TargetDisposition::Shadowed,
                    "Global override AGENTS.override.md exists; AGENTS.md would be shadowed. Leaving both untouched."
                        .to_string(),
                ));
            }
            if opencode_fallback_masked {
                return Ok(make_base(
                    TargetDisposition::FallbackMasked,
                    "Creating ~/.config/opencode/AGENTS.md would mask OpenCode's inherited ~/.claude/CLAUDE.md fallback. Leaving fallback intact."
                        .to_string(),
                ));
            }

            // Evaluate structured conflicts, conservative exact coverage, and explicit uncertainty.
            let sem = evaluate_target_semantics(&src.parsed_items, &local_authored_sources);
            if !sem.conflicts.is_empty() {
                let mut plan = make_base(
                    TargetDisposition::ScopedConflict,
                    format!(
                        "Withheld: {} proposed rule(s) conflict with existing local authored guidance; emitting neither.",
                        sem.conflicts.len()
                    ),
                );
                let mut diff = String::new();
                for c in &sem.conflicts {
                    let why = c
                        .reason
                        .as_deref()
                        .map(|r| format!(" [{r}]"))
                        .unwrap_or_default();
                    let l_scope = if c.local_scope.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", c.local_scope.join(" > "))
                    };
                    let p_scope = if c.proposed_scope.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", c.proposed_scope.join(" > "))
                    };
                    diff.push_str(&format!(
                        "! local ({}{}): {}{}\n! proposed ({}{}): {}\n",
                        c.local_source,
                        l_scope,
                        c.local_line,
                        why,
                        src.label,
                        p_scope,
                        c.proposed_line
                    ));
                }
                plan.conflicts = sem.conflicts;
                plan.uncertain_matches = sem.uncertain_matches;
                plan.diff_preview = Some(diff);
                return Ok(plan);
            }

            // If target does not already hold a `brain v1` block and local active global authored
            // rules deterministically cover every proposed directive with identical scope & structure,
            // add nothing!
            if scanned_block.is_none() && sem.all_covered {
                return Ok(make_base(
                    TargetDisposition::AlreadyCovered,
                    "Existing authored instructions already cover all proposed rules with matching scope; zero edits."
                        .to_string(),
                ));
            }

            match splice_brain_sync_block(
                target_text.as_deref(),
                &src.label,
                &src.authored_rule_lines,
                expected_content_sha,
            )? {
                BrainSyncSpliceOutcome::Unchanged {
                    block_sha256,
                    content_sha256,
                    added_sep,
                } => {
                    let mut plan = make_base(
                        TargetDisposition::NoopConverged,
                        "Owned `brain v1` block already matches proposed rules; zero edits."
                            .to_string(),
                    );
                    plan.uncertain_matches = sem.uncertain_matches;
                    plan.proposed_file_sha256 = preimage_sha256;
                    plan.proposed_block_sha256 = Some(block_sha256);
                    plan.proposed_block_content_sha256 = Some(content_sha256);
                    plan.added_leading_sep = added_sep;
                    Ok(plan)
                }
                BrainSyncSpliceOutcome::LocalEditConflict {
                    observed_block_text,
                    observed_block_sha256,
                    ..
                } => {
                    let mut plan = make_base(
                        TargetDisposition::Blocked,
                        format!(
                            "Refusing overwrite: `{BRAIN_SYNC_START_MARKER}` block (sha256:{}) is unowned or was locally edited; reconcile manually.",
                            &observed_block_sha256[..12]
                        ),
                    );
                    plan.uncertain_matches = sem.uncertain_matches;
                    plan.diff_preview = Some(format!(
                        "--- observed block on disk (unowned or modified)\n{observed_block_text}"
                    ));
                    Ok(plan)
                }
                BrainSyncSpliceOutcome::Updated {
                    rendered_file,
                    block_text,
                    block_sha256,
                    content_sha256,
                    added_sep,
                } => {
                    let rendered_bytes = rendered_file.into_bytes();
                    let new_sha = sha256::hex_bytes(&rendered_bytes);
                    let delta = (rendered_bytes.len() as isize) - (target_bytes_len as isize);
                    let disp = if target_exists {
                        TargetDisposition::WouldUpdate
                    } else {
                        TargetDisposition::WouldCreate
                    };
                    let summary = if target_exists {
                        format!(
                            "Update owned `{BRAIN_SYNC_START_MARKER}` .. `{BRAIN_SYNC_END_MARKER}` block ({} rule(s), {:+} bytes).",
                            src.active_rule_count, delta
                        )
                    } else {
                        format!(
                            "Create global file with owned `{BRAIN_SYNC_START_MARKER}` block ({} rule(s), {} bytes).",
                            src.active_rule_count,
                            rendered_bytes.len()
                        )
                    };
                    let mut plan = make_base(disp, summary);
                    if src.has_scoped_or_conditional_sections {
                        plan.precedence_notes.push(
                            "Source contains scoped headings, conditions, or nested exceptions; all active headings and indentation are preserved verbatim inside the managed block."
                                .to_string(),
                        );
                    }
                    if !sem.uncertain_matches.is_empty() {
                        plan.warnings.push(format!(
                            "Equivalence could not be established deterministically for {} local overlap(s) (historical, scoped, or qualified); review uncertain_matches before applying.",
                            sem.uncertain_matches.len()
                        ));
                    }
                    if rt == SyncRuntime::Codex && rendered_bytes.len() > CODEX_DEFAULT_BUDGET_BYTES
                    {
                        plan.warnings.push(format!(
                            "Proposed Codex global file ({} bytes) exceeds 32 KiB default budget.",
                            rendered_bytes.len()
                        ));
                    }
                    plan.uncertain_matches = sem.uncertain_matches;
                    plan.proposed_file_sha256 = Some(new_sha);
                    plan.proposed_block_sha256 = Some(block_sha256);
                    plan.proposed_block_content_sha256 = Some(content_sha256);
                    plan.added_leading_sep = added_sep;
                    plan.bytes_delta = delta;
                    plan.diff_preview = Some(render_addition_diff(
                        scanned_block.as_ref().map(|s| s.block_text.as_str()),
                        &block_text,
                    ));
                    plan.rendered_bytes = Some(rendered_bytes);
                    Ok(plan)
                }
            }
        }
    }
}

fn render_addition_diff(old_block: Option<&str>, new_block: &str) -> String {
    let mut out = String::new();
    if let Some(old) = old_block {
        for line in old.lines() {
            out.push_str("- ");
            out.push_str(line);
            out.push('\n');
        }
    }
    for line in new_block.lines() {
        out.push_str("+ ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn render_removal_diff(old_block: &str) -> String {
    let mut out = String::new();
    for line in old_block.lines() {
        out.push_str("- ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Render a concise human-readable preview answering "What would change for me?" first.
pub fn render_human(report: &SyncPlanReport) -> String {
    let mut out = String::new();
    let mode_label = match (report.action, report.applied) {
        (SyncAction::AuditPreview, _) => "read-only 4-runtime audit preview",
        (SyncAction::Sync, false) => "dry-run sync preview",
        (SyncAction::Sync, true) => "sync applied",
        (SyncAction::Remove, false) => "dry-run removal preview",
        (SyncAction::Remove, true) => "removal applied",
    };
    out.push_str(&format!(
        "Constant Brain Sync ({mode_label}) · scope={} · plan={}\n",
        report.scope,
        &report.plan_sha256[..16]
    ));
    if let Some(ref src) = report.source {
        out.push_str(&format!(
            "  source: {} ({}, {} active rule(s), sha256:{})\n",
            src.label,
            src.resolved_path,
            src.active_rule_count,
            &src.source_sha256[..12]
        ));
        if !src.omitted_historical_lines.is_empty() {
            out.push_str(&format!(
                "  omitted {} historical/obsolete source item(s)\n",
                src.omitted_historical_lines.len()
            ));
        }
        if !src.rejected_lines.is_empty() {
            out.push_str(&format!(
                "  omitted {} source item(s) containing machine-local paths\n",
                src.rejected_lines.len()
            ));
        }
    }
    out.push('\n');
    for t in &report.targets {
        let ver = t
            .detected_version
            .as_deref()
            .unwrap_or("binary not on PATH");
        out.push_str(&format!(
            "  [{}] {} ({ver})\n    target: {}\n    action: {}\n",
            t.disposition.as_str(),
            t.display_name,
            t.target_path,
            t.summary
        ));
        for note in &t.precedence_notes {
            out.push_str(&format!("    note:   {note}\n"));
        }
        for warn in &t.warnings {
            out.push_str(&format!("    warn:   {warn}\n"));
        }
        for c in &t.conflicts {
            let reason_suffix = c
                .reason
                .as_deref()
                .map(|r| format!(" — {r}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "    conflict: local `{}` ({}) vs proposed `{}`{}\n",
                c.local_line, c.local_source, c.proposed_line, reason_suffix
            ));
        }
        for u in &t.uncertain_matches {
            out.push_str(&format!(
                "    uncertain: proposed `{}` vs local `{}` ({}) — {}\n",
                u.proposed_line, u.local_line, u.local_source, u.reason
            ));
        }
    }
    if report.dry_run && report.targets.iter().any(|t| t.disposition.is_mutating()) {
        let verb = if report.action == SyncAction::Remove {
            "--remove --apply"
        } else {
            "--apply"
        };
        out.push_str(&format!(
            "\nTo apply this exact plan:\n  constant brain sync {verb} --approve-plan {}\n",
            report.plan_sha256
        ));
    } else if report.action == SyncAction::AuditPreview {
        out.push_str(
            "\nPass `--source <claude|codex|antigravity|opencode|PATH>` to preview sharing authored global rules.\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polarity_conflict_and_coverage_detection_are_deterministic() {
        let src_doc = parse_structured_instructions(
            "# Shared Rules\n- Prefer plain text output.\n- Always keep original files intact.\n",
            true,
        );
        let covered = vec![(
            "local.md".to_string(),
            "Prefer plain text output\nAlways keep original files intact\n".to_string(),
            true,
        )];
        let cov_eval = evaluate_target_semantics(&src_doc.active_items, &covered);
        assert!(cov_eval.all_covered);
        assert!(cov_eval.conflicts.is_empty());
        assert!(cov_eval.uncertain_matches.is_empty());

        let conflicting = vec![(
            "local.md".to_string(),
            "- Never use plain text output.\n".to_string(),
            true,
        )];
        let conf_eval = evaluate_target_semantics(&src_doc.active_items, &conflicting);
        assert!(!conf_eval.all_covered);
        assert_eq!(conf_eval.conflicts.len(), 1);
        assert!(
            conf_eval.conflicts[0]
                .local_line
                .contains("Never use plain text")
        );
    }

    #[test]
    fn structured_parser_preserves_headings_exceptions_and_omits_historical() {
        let md = "\
# Team Rules

## Region Alpha
- Always respond in JSON.
  - Exception: use plain text for CLI errors.

## Deprecated
- Always emit XML.

## Region Beta
- Never respond in JSON.
- ~~Use tabs everywhere.~~
- Previously we preferred XML.
";
        let doc = parse_structured_instructions(md, true);
        assert!(doc.has_scoped_or_conditional_sections);
        assert_eq!(doc.active_items.len(), 2);
        assert_eq!(doc.omitted_historical_lines.len(), 3);
        let rendered = doc.projected_lines.join("\n");
        assert!(rendered.contains("## Region Alpha"));
        assert!(rendered.contains("  - Exception: use plain text for CLI errors."));
        assert!(rendered.contains("## Region Beta"));
        assert!(!rendered.contains("## Deprecated"));
        assert!(!rendered.contains("Always emit XML"));
        assert!(!rendered.contains("Use tabs everywhere"));
        assert!(!rendered.contains("Previously we preferred XML"));
        // Opposing directives under DIFFERENT headings are valid conditional rules, not self-contradictory.
        assert!(find_internal_source_contradiction(&doc.active_items).is_none());
    }

    #[test]
    fn historical_and_qualified_local_statements_never_establish_unconditional_coverage() {
        let src_doc = parse_structured_instructions("- Prefer plain text output.\n", true);
        for (label, local_md) in [
            (
                "historical-prose",
                "- Previously we preferred plain text output.\n",
            ),
            (
                "qualified-inline",
                "- Only in legacy exports, prefer plain text output.\n",
            ),
            (
                "scoped-heading",
                "## Legacy Exports\n- Prefer plain text output.\n",
            ),
            (
                "nested-exception",
                "- Prefer plain text output.\n  - Exception: use JSON for webhooks.\n",
            ),
        ] {
            let eval = evaluate_target_semantics(
                &src_doc.active_items,
                &[(label.to_string(), local_md.to_string(), true)],
            );
            assert!(
                !eval.all_covered,
                "[{label}] MUST NEVER establish unconditional coverage!"
            );
            assert!(
                !eval.uncertain_matches.is_empty(),
                "[{label}] MUST report explicit equivalence uncertainty!"
            );
        }

        for (label, local_md) in [
            (
                "explicit-revocation",
                "- We no longer prefer plain text output.\n",
            ),
            (
                "deprecated-section",
                "## Deprecated\n- Prefer plain text output.\n",
            ),
            ("strikethrough", "- ~~Prefer plain text output.~~\n"),
        ] {
            let eval = evaluate_target_semantics(
                &src_doc.active_items,
                &[(label.to_string(), local_md.to_string(), true)],
            );
            assert!(
                !eval.all_covered,
                "[{label}] MUST NEVER establish coverage!"
            );
            assert!(
                !eval.conflicts.is_empty(),
                "[{label}] MUST produce an explicit conflict refusal!"
            );
        }
    }

    #[test]
    fn reversed_headings_produce_different_projections_and_refuse_local_inversion() {
        let set_a =
            "## Region Alpha\n- Emit XML payloads.\n\n## Region Beta\n- Emit JSON payloads.\n";
        let set_b =
            "## Region Beta\n- Emit XML payloads.\n\n## Region Alpha\n- Emit JSON payloads.\n";

        let doc_a = parse_structured_instructions(set_a, true);
        let doc_b = parse_structured_instructions(set_b, true);
        assert_ne!(doc_a.projected_lines, doc_b.projected_lines);

        let eval = evaluate_target_semantics(
            &doc_b.active_items,
            &[("local.md".to_string(), set_a.to_string(), true)],
        );
        assert!(!eval.all_covered);
        assert!(
            !eval.conflicts.is_empty(),
            "reversed heading applicability MUST produce explicit conflict refusal!"
        );
    }

    #[test]
    fn machine_local_paths_are_rejected_from_global_rules() {
        assert!(contains_machine_local_path(
            "- Read config from /Users/alice/.config/foo"
        ));
        assert!(contains_machine_local_path(
            "- Store cache at /home/bob/cache"
        ));
        assert!(contains_machine_local_path(
            "- Use C:\\Users\\bob\\notes.md"
        ));
        assert!(!contains_machine_local_path(
            "- Keep original files intact when packing."
        ));
    }

    #[test]
    fn same_line_historical_correction_and_mutually_exclusive_values() {
        // Carried-forward acceptance case #1: same-line transition preserves the current directive.
        let trans = parse_structured_instructions(
            "We used to use British spelling. Now use American spelling.\n",
            true,
        );
        assert_eq!(trans.active_items.len(), 1);
        assert_eq!(
            trans.active_items[0].primary_raw_line(),
            "Now use American spelling."
        );
        assert_eq!(trans.omitted_historical_lines.len(), 1);
        assert_eq!(trans.historical_items.len(), 1);
        assert!(
            trans
                .projected_lines
                .iter()
                .any(|l| l == "Now use American spelling.")
        );
        assert!(
            !trans
                .projected_lines
                .iter()
                .any(|l| l.contains("British spelling"))
        );

        // Non-transition historical follow-up stays completely omitted.
        let still_hist = parse_structured_instructions(
            "We used to use British spelling. That was our old standard.\n",
            true,
        );
        assert!(still_hist.active_items.is_empty());
        assert_eq!(still_hist.omitted_historical_lines.len(), 1);

        // Carried-forward acceptance case #2: mutually exclusive values in the same scope conflict.
        let invoices = parse_structured_instructions(
            "## Invoices\n- Use half-even rounding.\n- Use half-up rounding.\n",
            true,
        );
        let contradiction = find_internal_source_contradiction(&invoices.active_items);
        assert!(
            contradiction.is_some(),
            "competing rounding values under ## Invoices MUST conflict!"
        );
        assert!(contradiction.unwrap().2.contains("half-even"));

        // Distinct scopes with different values are valid conditional rules, NOT conflicts!
        let distinct = parse_structured_instructions(
            "## Invoices\n- Use half-even rounding.\n\n## Legacy Exports\n- Use half-up rounding.\n",
            true,
        );
        assert!(find_internal_source_contradiction(&distinct.active_items).is_none());

        // Compatible non-setting adjectives MUST NOT falsely conflict.
        let compat = parse_structured_instructions(
            "- Prefer small commits.\n- Prefer reversible commits.\n",
            true,
        );
        assert!(find_internal_source_contradiction(&compat.active_items).is_none());
    }
}
