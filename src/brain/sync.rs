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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedRuleConflict {
    pub proposed_line: String,
    pub local_line: String,
    pub local_source: String,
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
    pub authored_rule_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_lines: Vec<RejectedSourceLine>,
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
    // Strip Constant-managed blocks FIRST so generated text can NEVER re-enter as authored input!
    let authored = strip_constant_managed_blocks(text).with_context(|| {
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

    let mut authored_rule_lines = Vec::new();
    let mut rejected_lines = Vec::new();
    let mut seen_norm = BTreeSet::new();

    for (idx, raw_line) in authored.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || (trimmed.starts_with("<!--") && trimmed.ends_with("-->"))
        {
            continue;
        }
        if contains_machine_local_path(trimmed) {
            rejected_lines.push(RejectedSourceLine {
                line_number: idx + 1,
                reason: "contains machine-local absolute path (omitted from portable global sync)"
                    .to_string(),
            });
            continue;
        }
        let norm = normalize_directive_line(trimmed);
        if norm.is_empty() {
            continue;
        }
        if seen_norm.insert(norm) {
            authored_rule_lines.push(trimmed.to_string());
        }
    }

    if authored_rule_lines.is_empty() {
        let rej_note = if rejected_lines.is_empty() {
            String::new()
        } else {
            format!(
                " ({} line(s) rejected for machine-local paths)",
                rejected_lines.len()
            )
        };
        bail!(
            "brain sync source {} has zero eligible authored global rule lines after stripping headings, managed blocks, and machine-local paths{rej_note}",
            resolved_path.display()
        );
    }

    Ok(SyncSourceSpec {
        label,
        resolved_path: resolved_path.display().to_string(),
        source_sha256,
        authored_rule_lines,
        rejected_lines,
    })
}

fn contains_machine_local_path(line: &str) -> bool {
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
    let mut s = line.trim();
    loop {
        if let Some(rest) = s
            .strip_prefix("- ")
            .or_else(|| s.strip_prefix("* "))
            .or_else(|| s.strip_prefix("• "))
        {
            s = rest.trim_start();
            continue;
        }
        // Strip leading numbered list prefixes like `1. ` or `2) `.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Polarity {
    Positive,
    Negative,
}

fn extract_polarity_stem(norm: &str) -> Option<(Polarity, String)> {
    const NEG_PREFIXES: &[&str] = &[
        "never ",
        "do not ",
        "don't ",
        "avoid ",
        "disable ",
        "forbid ",
        "must not ",
        "no ",
    ];
    const POS_PREFIXES: &[&str] = &[
        "always ", "prefer ", "use ", "enable ", "keep ", "must ", "require ",
    ];
    const REDUNDANT_VERBS: &[&str] = &["use ", "using ", "write ", "writing ", "enable "];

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

fn find_scoped_conflicts(
    proposed_lines: &[String],
    local_authored_sources: &[(String, String)],
) -> Vec<ScopedRuleConflict> {
    let mut conflicts = Vec::new();
    for prop in proposed_lines {
        let p_norm = normalize_directive_line(prop);
        let Some((p_pol, p_stem)) = extract_polarity_stem(&p_norm) else {
            continue;
        };
        for (src_label, text) in local_authored_sources {
            for line in text.lines() {
                let l_trim = line.trim();
                if l_trim.is_empty() || l_trim.starts_with('#') {
                    continue;
                }
                let l_norm = normalize_directive_line(l_trim);
                if let Some((l_pol, l_stem)) = extract_polarity_stem(&l_norm)
                    && l_pol != p_pol
                    && l_stem == p_stem
                {
                    conflicts.push(ScopedRuleConflict {
                        proposed_line: prop.clone(),
                        local_line: l_trim.to_string(),
                        local_source: src_label.clone(),
                    });
                }
            }
        }
    }
    conflicts
}

fn all_rules_already_covered(
    proposed_lines: &[String],
    local_authored_sources: &[(String, String)],
) -> bool {
    if proposed_lines.is_empty() {
        return false;
    }
    let mut local_norms: Vec<String> = Vec::new();
    for (_, text) in local_authored_sources {
        for line in text.lines() {
            let norm = normalize_directive_line(line);
            if !norm.is_empty() {
                local_norms.push(norm);
            }
        }
    }
    proposed_lines.iter().all(|prop| {
        let pn = normalize_directive_line(prop);
        !pn.is_empty() && local_norms.iter().any(|ln| ln == &pn || ln.contains(&pn))
    })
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

fn detect_runtime_version(rt: SyncRuntime) -> Option<String> {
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

fn collect_project_ancestors(cwd: &Path, home: &Path) -> Vec<PathBuf> {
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
    let mut local_authored_sources: Vec<(String, String)> = Vec::new();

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
                                    local_authored_sources
                                        .push((target_path.display().to_string(), authored));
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
                                local_authored_sources.push((p.display().to_string(), a));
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
                        local_authored_sources.push((override_p.display().to_string(), a));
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
                                local_authored_sources.push((pov.display().to_string(), a));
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
                                local_authored_sources.push((pa.display().to_string(), a));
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
                    local_authored_sources.push((gemini_p.display().to_string(), a));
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

            // Detect direct scoped conflicts against local authored rules.
            let conflicts =
                find_scoped_conflicts(&src.authored_rule_lines, &local_authored_sources);
            if !conflicts.is_empty() {
                let mut plan = make_base(
                    TargetDisposition::ScopedConflict,
                    format!(
                        "Withheld: {} proposed rule(s) conflict with existing local authored guidance; emitting neither.",
                        conflicts.len()
                    ),
                );
                let mut diff = String::new();
                for c in &conflicts {
                    diff.push_str(&format!(
                        "! local ({}): {}\n! proposed ({}): {}\n",
                        c.local_source, c.local_line, src.label, c.proposed_line
                    ));
                }
                plan.conflicts = conflicts;
                plan.diff_preview = Some(diff);
                return Ok(plan);
            }

            // If target does not already hold a `brain v1` block and local authored rules
            // already cover every proposed directive, add nothing!
            if scanned_block.is_none()
                && all_rules_already_covered(&src.authored_rule_lines, &local_authored_sources)
            {
                return Ok(make_base(
                    TargetDisposition::AlreadyCovered,
                    "Existing authored instructions already cover all proposed rules; zero edits."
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
                            src.authored_rule_lines.len(),
                            delta
                        )
                    } else {
                        format!(
                            "Create global file with owned `{BRAIN_SYNC_START_MARKER}` block ({} rule(s), {} bytes).",
                            src.authored_rule_lines.len(),
                            rendered_bytes.len()
                        )
                    };
                    let mut plan = make_base(disp, summary);
                    if rt == SyncRuntime::Codex && rendered_bytes.len() > CODEX_DEFAULT_BUDGET_BYTES
                    {
                        plan.warnings.push(format!(
                            "Proposed Codex global file ({} bytes) exceeds 32 KiB default budget.",
                            rendered_bytes.len()
                        ));
                    }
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
            "  source: {} ({}, {} rule(s), sha256:{})\n",
            src.label,
            src.resolved_path,
            src.authored_rule_lines.len(),
            &src.source_sha256[..12]
        ));
        if !src.rejected_lines.is_empty() {
            out.push_str(&format!(
                "  omitted {} source line(s) containing machine-local paths\n",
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
            out.push_str(&format!(
                "    conflict: local `{}` ({}) vs proposed `{}`\n",
                c.local_line, c.local_source, c.proposed_line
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
        let prop = vec![
            "- Prefer plain text output.".to_string(),
            "- Always keep original files intact.".to_string(),
        ];
        let covered = vec![(
            "local.md".to_string(),
            "Prefer plain text output\nAlways keep original files intact\n".to_string(),
        )];
        assert!(all_rules_already_covered(&prop, &covered));
        assert!(find_scoped_conflicts(&prop, &covered).is_empty());

        let conflicting = vec![(
            "local.md".to_string(),
            "- Never use plain text output.\n".to_string(),
        )];
        let conflicts = find_scoped_conflicts(&prop, &conflicting);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].local_line.contains("Never use plain text"));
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
}
