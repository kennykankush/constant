//! Verified `.cbrain` unpacker (`constant brain unpack`), hash-only Day-7
//! baseline & conflict parking, Claude memory consistency groups, Codex store
//! selection, Constant vault union, two-step `--apply-wiring --approve-plan`,
//! recoverable transaction journal, and encrypted transfer receipt emission.
//!
//! Security & consistency guarantees:
//! - Full archive decryption, authentication, manifest validation, and digest
//!   verification occur inside a private `0700` staging dir BEFORE any target
//!   file is touched.
//! - Separate trust gate: recipient encryption does NOT authenticate the sender;
//!   Core activation requires `--trust` or `--expected-sha256 <hex>` (while
//!   `--dry-run` inspects safely with zero side effects).
//! - Tier 2 Wiring NEVER activates without `--apply-wiring --approve-plan <sha>`
//!   matching the freshly computed destination preimage plan hash (any drift
//!   between preview and apply aborts cleanly).
//! - Day-7 conflicts are parked under `~/.constant/brain/conflicts/<transfer-id>/`
//!   (NEVER `.incoming.md` beside active runtime memories).
//! - Unbound / uncloned repositories stay parked under
//!   `~/.constant/brain/pending/<scope-id>/` (outside FTS5, engrams, and native
//!   runtime discovery) until Day-14 `constant brain calibrate`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alembic::sha256::{self, Sha256Hasher};
#[cfg(test)]
use crate::brain::archive::replace_atomic_checked_preimage_mode_with_swap_wal;
use crate::brain::archive::{
    ArchiveMember, ArchiveTier, BrainManifest, CheckedReplaceResult, DecryptKey, EncryptTarget,
    MAX_DRY_MASTER_BYTES, MAX_IN_MEMORY_PLAN_BYTES, MAX_STAGED_LEDGER_PARSED_BYTES,
    MemberDisposition, MemberKind, NonUnixFileMeta, PackMode, PortableRepoRecord,
    QuarantineDetachPhase, QuarantineDetachState, SANITIZER_VERSION, ScopeKind, SecretRef,
    SkillLinkState, StagedArchive, SwapBackOutcome, TRANSFER_RECEIPT_SCHEMA, TransferReceiptV1,
    apply_quarantine_state_transition, copy_file_atomic_no_replace_verified_0600_with_staging_wal,
    create_private_dir_0700, ensure_no_symlink_components_under,
    ensure_wal_fd_ends_with_newline_if_nonempty, estimated_engram_parsed_bytes,
    estimated_tombstone_parsed_bytes, estimated_trail_parsed_bytes, fsync_dir_strict,
    hash_regular_file_no_follow, is_hex_sha256, iso_sibling_path_for, iso2_sibling_path_for,
    normalize_quarantine_key_path, path_holds_any_dev_ino_strict,
    preserve_unexpected_displaced_noreplace_with_disposition,
    publish_atomic_no_replace_with_owner_and_staging_wal, read_and_stage_archive,
    read_regular_bounded_no_follow, read_regular_owned_single_link_bounded_no_follow,
    read_regular_with_stat_sha_and_mode_no_follow, read_verified_staged_member,
    reconcile_quarantine_unlink_full_with_guard_and_symlink_target,
    recover_interrupted_iso_sibling, recover_interrupted_iso_sibling_if_owned,
    replace_atomic_checked_preimage_mode_with_full_wal,
    restore_frozen_single_link_mode_if_verified, sibling_or_iso_exists_strict,
    stat_and_hash_regular_file_no_follow, stat_and_hash_regular_file_stable_no_follow,
    stat_and_hash_regular_file_stable_with_meta_no_follow, stat_dev_ino_no_follow_strict,
    swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition,
    swap_back_displaced_if_dest_owned_with_wal_and_disposition, unlink_in_dir_fd,
    unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases,
    unlink_interrupted_conflict_alias_if_preserved_with_disposition,
    unlink_restored_hardlink_alias_if_same_as_dest_with_disposition,
    unlink_same_inode_private_alias_if_nlink2_with_disposition,
    unlink_staging_hardlink_if_owned_with_mode,
    unlink_staging_hardlink_if_owned_with_mode_and_disposition,
    unlink_symlink_if_dev_ino_and_target_sha_with_wal_phases, validate_logical_path,
    validate_quarantine_same_parent, validate_quarantine_state_fields, validate_single_component,
    write_atomic_file_mode, write_atomic_file_mode_with_owner_wal, write_encrypted_receipt,
};
use crate::brain::bindings::BindingsStore;
use crate::brain::pack::RuntimePaths;
use crate::brain::tombstone::{
    TombstoneIndex, append_tombstones_with_wal, ensure_origin_id, rollback_tombstone_event_ids,
};
use crate::brain::wiring::{
    DestPathContext, apply_instruction_preserving_managed_blocks, render_claude_global_patch,
    render_codex_toml_patch, render_constant_policy_patch, render_runtime_json_for_dest,
    strip_constant_managed_blocks,
};
use crate::engram::{self, Engram, LawStatus};
use crate::{index, trail};

pub const BASELINES_SCHEMA: &str = "constant-brain-baselines/v1";
pub const PENDING_SCOPE_SCHEMA: &str = "constant-brain-pending-scope/v1";
pub const TRANSACTION_SCHEMA_V1: &str = "constant-brain-transaction/v1";
pub const TRANSACTION_SCHEMA_V2: &str = "constant-brain-transaction/v2";
pub const TRANSACTION_SCHEMA_V3: &str = "constant-brain-transaction/v3";
pub const TRANSACTION_SCHEMA: &str = "constant-brain-transaction/v4";

pub const MAX_BASELINES_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_PENDING_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_JOURNAL_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_JSONL_LINE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_LEDGER_ROWS: usize = 200_000;

pub const CLAUDE_MEMORY_MAX_LINES: usize = 200;
pub const CLAUDE_MEMORY_MAX_BYTES: usize = 25 * 1024;

/// Normalize validated 64-hex SHA-256 digests to lowercase while preserving exact case for opaque
/// non-digest identifiers (`R29` P1-D).
fn normalize_digest_or_opaque(raw: &str) -> String {
    if is_hex_sha256(raw) {
        raw.to_ascii_lowercase()
    } else {
        raw.to_string()
    }
}

/// Compare two digest-or-identifier strings case-insensitively when both are validated 64-hex
/// SHA-256 digests, and with exact case sensitivity for opaque non-digest identifiers (`R29` P1-D).
fn digest_eq(a: &str, b: &str) -> bool {
    if is_hex_sha256(a) && is_hex_sha256(b) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

// ---------------------------------------------------------------------------
// Hash-only Day-7 Artifact Baselines (`~/.constant/brain/baselines.json`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactBaseline {
    pub peer_id: String,
    pub artifact_id: String,
    pub accepted_pack_id: String,
    /// Portable payload SHA-256 (`B`) — machine-independent, managed-blocks stripped.
    pub shared_portable_sha256: String,
    /// Exact native bytes SHA-256 installed on THIS machine.
    pub installed_native_sha256: String,
    pub transformation_version: String,
    pub binding_revision: u32,
    pub state: String,
    /// RFC-3339 creation timestamp of the latest accepted pack for stale-replay protection (P1-06).
    #[serde(default)]
    pub accepted_pack_created_at: String,
    /// Bounded history of already-accepted portable digests for this peer+artifact so
    /// replaying a stale Day-0 full pack can NEVER reverse an accepted Day-7 update (P1-06).
    #[serde(default)]
    pub seen_revisions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtifactBaselinesStore {
    pub schema: String,
    #[serde(default)]
    pub entries: BTreeMap<String, ArtifactBaseline>,
}

impl Default for ArtifactBaselinesStore {
    fn default() -> Self {
        Self {
            schema: BASELINES_SCHEMA.to_string(),
            entries: BTreeMap::new(),
        }
    }
}

impl ArtifactBaselinesStore {
    pub fn path(constant_home: &Path) -> PathBuf {
        constant_home.join("brain").join("baselines.json")
    }

    pub fn load(constant_home: &Path) -> Result<Self> {
        let p = Self::path(constant_home);
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("failed to stat {}", p.display())),
            Ok(_) => {}
        }
        let raw = read_regular_owned_single_link_bounded_no_follow(&p, MAX_BASELINES_BYTES as u64)?;
        let mut s: Self = serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse {}", p.display()))?;
        if s.schema.is_empty() {
            s.schema = BASELINES_SCHEMA.to_string();
        }
        Ok(s)
    }

    pub fn save(&self, constant_home: &Path) -> Result<()> {
        let dir = constant_home.join("brain");
        create_private_dir_0700(&dir)?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_BASELINES_BYTES {
            bail!(
                "serialized baselines store ({} bytes) exceeds hard limit ({} bytes)",
                bytes.len(),
                MAX_BASELINES_BYTES
            );
        }
        write_atomic_file_mode(&Self::path(constant_home), &bytes, 0o600, true)
    }

    pub fn save_with_wal(
        &self,
        constant_home: &Path,
        journal: &mut TransactionJournal,
    ) -> Result<()> {
        let dir = constant_home.join("brain");
        create_private_dir_0700(&dir)?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_BASELINES_BYTES {
            bail!(
                "serialized baselines store ({} bytes) exceeds hard limit ({} bytes)",
                bytes.len(),
                MAX_BASELINES_BYTES
            );
        }
        write_state_file_atomic_with_wal(journal, constant_home, &Self::path(constant_home), &bytes)
    }

    pub fn key(peer_id: &str, artifact_id: &str) -> String {
        format!("{peer_id}::{artifact_id}")
    }

    /// Strictly peer-isolated lookup `(peer_id, artifact_id)` — NEVER falls back
    /// across unrelated peers (P1-07).
    pub fn get(&self, peer_id: &str, artifact_id: &str) -> Option<&ArtifactBaseline> {
        self.entries.get(&Self::key(peer_id, artifact_id))
    }

    pub fn upsert(&mut self, mut baseline: ArtifactBaseline) {
        baseline.shared_portable_sha256 =
            normalize_digest_or_opaque(&baseline.shared_portable_sha256);
        baseline.installed_native_sha256 =
            normalize_digest_or_opaque(&baseline.installed_native_sha256);
        let k = Self::key(&baseline.peer_id, &baseline.artifact_id);
        let mut history: Vec<String> = self
            .entries
            .get(&k)
            .map(|old| {
                old.seen_revisions
                    .iter()
                    .map(|s| normalize_digest_or_opaque(s))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(old) = self.entries.get(&k) {
            let old_shared = normalize_digest_or_opaque(&old.shared_portable_sha256);
            if !history.iter().any(|s| digest_eq(s, &old_shared)) {
                history.push(old_shared);
            }
            // Never let an older/stale/invalid-timestamp converged pack regress
            // `accepted_pack_created_at`, `accepted_pack_id`, OR accepted revision hashes backward (P1-06)!
            let old_dt = parse_rfc3339_utc(&old.accepted_pack_created_at);
            let new_dt = parse_rfc3339_utc(&baseline.accepted_pack_created_at);
            let regresses = match (old_dt, new_dt) {
                (Some(o), Some(n)) => n < o,
                (Some(_), None) => true,
                _ => {
                    !old.accepted_pack_created_at.is_empty()
                        && (baseline.accepted_pack_created_at.is_empty()
                            || baseline.accepted_pack_created_at < old.accepted_pack_created_at)
                }
            };
            if regresses {
                let mut preserved = old.clone();
                // R30 P1-04: Canonicalize preserved accepted digest fields even on a regressing
                // baseline update so mixed-case legacy entries never remain unnormalized!
                preserved.shared_portable_sha256 =
                    normalize_digest_or_opaque(&preserved.shared_portable_sha256);
                preserved.installed_native_sha256 =
                    normalize_digest_or_opaque(&preserved.installed_native_sha256);
                if !history
                    .iter()
                    .any(|s| digest_eq(s, &baseline.shared_portable_sha256))
                {
                    history.push(baseline.shared_portable_sha256.clone());
                }
                if history.len() > 64 {
                    let drop_n = history.len() - 64;
                    history.drain(..drop_n);
                }
                preserved.seen_revisions = history;
                self.entries.insert(k, preserved);
                return;
            }
        }
        if !history
            .iter()
            .any(|s| digest_eq(s, &baseline.shared_portable_sha256))
        {
            history.push(baseline.shared_portable_sha256.clone());
        }
        if history.len() > 64 {
            let drop_n = history.len() - 64;
            history.drain(..drop_n);
        }
        baseline.seen_revisions = history;
        self.entries.insert(k, baseline);
    }
}

/// Parse a strict RFC3339 UTC timestamp for causal ordering (P1-06).
pub(crate) fn parse_rfc3339_utc(raw: &str) -> Option<chrono::DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Day-7 three-way hash reconciliation decision (`B`, `L`, `I`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDecision {
    NoOpConverged,
    FirstInstall,
    FastForward,
    KeepLocal,
    PreserveLocalDeletion,
    ConflictPark,
}

/// Pure three-way hash comparison (`B`, `L`, `I`) with strict RFC3339 causal timestamp
/// and stale-pack replay protection (P1-06).
pub fn decide_three_way(
    baseline: Option<&ArtifactBaseline>,
    declared_base_sha: Option<&str>,
    local_portable_sha: Option<&str>,
    incoming_portable_sha: &str,
    incoming_pack_created_at: Option<&str>,
) -> SyncDecision {
    let inc_dt = incoming_pack_created_at.and_then(parse_rfc3339_utc);
    let base_dt = baseline.and_then(|b| parse_rfc3339_utc(&b.accepted_pack_created_at));

    // Freshness check precedes convergence: an older/stale pack replay NEVER gets
    // classified as `NoOpConverged` or allowed to re-acknowledge an older baseline (P1-06)!
    if let (Some(i_dt), Some(b_dt)) = (inc_dt, base_dt)
        && i_dt < b_dt
    {
        return SyncDecision::KeepLocal;
    }
    if local_portable_sha.is_some_and(|loc| digest_eq(loc, incoming_portable_sha)) {
        return SyncDecision::NoOpConverged;
    }
    match baseline {
        None => {
            if local_portable_sha.is_none() {
                SyncDecision::FirstInstall
            } else {
                // Destination exists and differs with no shared baseline -> park safely!
                SyncDecision::ConflictPark
            }
        }
        Some(b) => {
            let Some(local_sha) = local_portable_sha else {
                // Previously installed file now absent -> preserve local deletion!
                return SyncDecision::PreserveLocalDeletion;
            };
            // Stale-replay & causal-timestamp guards (P1-06):
            // 1. Pre-hardening baselines lacking valid RFC3339 `accepted_pack_created_at` with no
            //    declared base park conservatively instead of blindly fast-forwarding!
            if base_dt.is_none() && declared_base_sha.is_none() {
                return SyncDecision::ConflictPark;
            }
            // 2. Deliberate newer revert (`B -> A`): allowed ONLY when the incoming pack has a
            //    valid RFC3339 timestamp strictly newer than the accepted baseline AND explicitly
            //    declares `B` (`shared_portable_sha256`) as its base!
            let is_deliberate_newer_revert = declared_base_sha
                .is_some_and(|decl| digest_eq(decl, &b.shared_portable_sha256))
                && matches!((inc_dt, base_dt), (Some(i_dt), Some(b_dt)) if i_dt > b_dt);
            if !is_deliberate_newer_revert
                && b.seen_revisions
                    .iter()
                    .any(|s| digest_eq(s, incoming_portable_sha))
            {
                return SyncDecision::KeepLocal;
            }
            // Stale or incompatible declared base refuses automatic fast-forward.
            if let Some(decl) = declared_base_sha
                && !digest_eq(decl, &b.shared_portable_sha256)
            {
                return SyncDecision::ConflictPark;
            }
            if digest_eq(local_sha, &b.shared_portable_sha256)
                && !digest_eq(incoming_portable_sha, &b.shared_portable_sha256)
            {
                // Missing or invalid causal timestamp MUST NOT bypass freshness checks for FastForward (P1-06)!
                if inc_dt.is_none() {
                    return SyncDecision::ConflictPark;
                }
                SyncDecision::FastForward
            } else if digest_eq(incoming_portable_sha, &b.shared_portable_sha256)
                && !digest_eq(local_sha, &b.shared_portable_sha256)
            {
                SyncDecision::KeepLocal
            } else {
                SyncDecision::ConflictPark
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pending Scope Storage (`~/.constant/brain/pending/<scope-id-hash>/`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingScopeManifest {
    pub schema: String,
    pub scope_id: String,
    pub scope_kind: ScopeKind,
    pub peer_id: String,
    pub pack_id: String,
    pub updated_at: String,
    /// Per-artifact freshness timestamps so mixed scopes do not block newer siblings (P1-09).
    #[serde(default)]
    pub member_updated_at: BTreeMap<String, String>,
    /// Per-artifact origin pack identity so calibration records exact provenance per member (P1-06).
    #[serde(default)]
    pub member_pack_id: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_record: Option<PortableRepoRecord>,
    #[serde(default)]
    pub members: Vec<ArchiveMember>,
    /// Unbound-repo engrams parked until Day-14 `calibrate` binds this checkout.
    #[serde(default)]
    pub engrams: Vec<Engram>,
    /// Legacy scope-wide flag (retained solely for backward deserialization; superseded by
    /// per-engram `engram_requires_local_evidence` with fail-closed default — `R6-P1-02`).
    #[serde(default)]
    pub requires_local_evidence: bool,
    /// Per-engram lightweight evidence requirement keyed by `pending_engram_evidence_key(eg)`.
    /// Any parked provenance-bearing engram missing an explicit entry here defaults to `true`
    /// (fail-closed) at calibration time (`R6-P1-02`).
    #[serde(default)]
    pub engram_requires_local_evidence: BTreeMap<String, bool>,
    /// Per-engram originating `pack_id` keyed by `pending_engram_evidence_key(eg)` (`R6-P1-02`).
    #[serde(default)]
    pub engram_pack_id: BTreeMap<String, String>,
    /// Unresolved Claude memory consistency-group topic blockers (`topic_artifact_id ->
    /// blocked_revision_sha256`) persisted across calibration retries so a withheld `MEMORY.md`
    /// NEVER silently advances on a subsequent calibration while its sibling topic remains
    /// locally deleted or conflicted (`R7-P1-06` & `P1-08`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub blocked_claude_index_topics: BTreeMap<String, String>,
    /// Revision-specific RFC3339 timestamps for each active blocker in
    /// `blocked_claude_index_topics` (`topic_artifact_id -> blocker_created_at`) so a newer bound
    /// conflict (e.g. `T3`) is NEVER cleared by an older incoming revision (`T2`) even when
    /// `member_updated_at` still reflects an earlier parked revision (`T1`) (`R12` Blocker #8).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub blocked_claude_index_topic_updated_at: BTreeMap<String, String>,
}

/// Exact per-observation key used for pending evidence requirements & provenance maps
/// (`R6-P1-02` & `R7-P1-01`). Binds the COMPLETE canonicalized retained observation (including
/// `provenance.turn`, `provenance.evidence`, `evidence_ids`, `repo_key`, `kind`, reinforcement
/// counters, `dream_verified`, `deps`, and veto state; omitting only local-only `last_mutation_id`)
/// so a later full-pack observation differing in ANY field can NEVER exempt an earlier lightweight
/// observation!
pub fn pending_engram_evidence_key(eg: &Engram) -> String {
    let mut canonical = eg.clone();
    canonical.last_mutation_id = None;
    let mut h = Sha256Hasher::new();
    h.update(b"constant-pending-engram-obs/v3\0");
    if let Ok(encoded) = serde_json::to_vec(&canonical) {
        h.update(&encoded);
    } else {
        // Unreachable for valid `Engram` (finite f32 checked by `validate_engram_schema`);
        // still hash all identity + debug fields defensively.
        h.update(format!("{canonical:?}").as_bytes());
    }
    format!("obs:{}", h.finalize())
}

/// Namespace pending scope directories by `(peer_id, scope_id)` so two independent
/// peers never overwrite each other's parked pending scopes (P1-07).
pub fn pending_scope_dir(constant_home: &Path, peer_id: &str, scope_id: &str) -> PathBuf {
    let dir_key = sha256::hex_bytes(format!("{peer_id}\0{scope_id}").as_bytes());
    constant_home
        .join("brain")
        .join("pending")
        .join(&dir_key[..24])
}

#[allow(clippy::too_many_arguments)]
pub fn park_scope_members(
    constant_home: &Path,
    peer_id: &str,
    pack_id: &str,
    pack_created_at: &str,
    scope_id: &str,
    scope_kind: ScopeKind,
    repo_record: Option<&PortableRepoRecord>,
    members: &[ArchiveMember],
    staged_files: &BTreeMap<String, PathBuf>,
    engrams: &[Engram],
    tx_backup: Option<(&mut TransactionJournal, &Path)>,
) -> Result<PathBuf> {
    park_scope_members_with_evidence(
        constant_home,
        peer_id,
        pack_id,
        pack_created_at,
        scope_id,
        scope_kind,
        repo_record,
        members,
        staged_files,
        engrams,
        false,
        tx_backup,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn park_scope_members_with_evidence(
    constant_home: &Path,
    peer_id: &str,
    pack_id: &str,
    pack_created_at: &str,
    scope_id: &str,
    scope_kind: ScopeKind,
    repo_record: Option<&PortableRepoRecord>,
    members: &[ArchiveMember],
    staged_files: &BTreeMap<String, PathBuf>,
    engrams: &[Engram],
    requires_local_evidence: bool,
    tx_backup: Option<(&mut TransactionJournal, &Path)>,
) -> Result<PathBuf> {
    let sdir = pending_scope_dir(constant_home, peer_id, scope_id);
    let obj_dir = sdir.join("objects");
    create_private_dir_0700(&obj_dir)?;

    let mpath = sdir.join("manifest.json");
    // Fail closed on corrupted or symlinked/hard-linked existing pending manifests rather than silently resetting (P0-06 / P1-09)!
    let mut existing: PendingScopeManifest = match fs::symlink_metadata(&mpath) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PendingScopeManifest {
            schema: PENDING_SCOPE_SCHEMA.to_string(),
            scope_id: scope_id.to_string(),
            scope_kind,
            peer_id: peer_id.to_string(),
            pack_id: pack_id.to_string(),
            updated_at: String::new(),
            member_updated_at: BTreeMap::new(),
            member_pack_id: BTreeMap::new(),
            repo_record: repo_record.cloned(),
            members: Vec::new(),
            engrams: Vec::new(),
            requires_local_evidence: false,
            engram_requires_local_evidence: BTreeMap::new(),
            engram_pack_id: BTreeMap::new(),
            blocked_claude_index_topics: BTreeMap::new(),
            blocked_claude_index_topic_updated_at: BTreeMap::new(),
        },
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", mpath.display())),
        Ok(_) => {
            let raw = read_regular_owned_single_link_bounded_no_follow(
                &mpath,
                MAX_PENDING_MANIFEST_BYTES as u64,
            )?;
            let loaded: PendingScopeManifest = serde_json::from_slice(&raw)
                .with_context(|| format!("corrupted pending scope manifest {}", mpath.display()))?;
            for existing_eg in &loaded.engrams {
                engram::validate_engram_schema(existing_eg).with_context(|| {
                    format!(
                        "refusing to re-park into {} containing existing engram `{}` with invalid schema (R7-P0-02)",
                        mpath.display(),
                        existing_eg.id
                    )
                })?;
            }
            loaded
        }
    };

    let eff_ts = if !pack_created_at.trim().is_empty() {
        if parse_rfc3339_utc(pack_created_at).is_none() {
            bail!(
                "invalid RFC3339 pack_created_at `{pack_created_at}` while parking scope `{scope_id}`"
            );
        }
        pack_created_at.to_string()
    } else {
        Utc::now().to_rfc3339()
    };
    let eff_dt = parse_rfc3339_utc(&eff_ts);

    let mut mutated = false;
    for m in members {
        // Use ONLY exact per-member timestamp (NEVER borrow scope-wide `existing.updated_at` — P1-06)!
        let prev_ts = existing
            .member_updated_at
            .get(&m.artifact_id)
            .map(String::as_str);
        let is_older = match (eff_dt, prev_ts.and_then(parse_rfc3339_utc)) {
            (Some(e), Some(p)) => e < p,
            _ => match prev_ts {
                Some(p) if !pack_created_at.is_empty() && !p.is_empty() => pack_created_at < p,
                _ => false,
            },
        };
        // R9-12: Reject stale incoming revisions by per-member timestamp EVEN WHEN the retired
        // deleted topic is no longer present in `existing.members`! And NEVER clear
        // `blocked_claude_index_topics` during parking — blockers are cleared exclusively by
        // `calibrate.rs` once the dependency is demonstrably restored or installed on disk!
        if is_older {
            continue;
        }
        if let Some(src) = staged_files.get(&m.artifact_id) {
            let bytes = read_verified_staged_member(src, &m.revision_sha256, m.kind.max_bytes())?;
            let obj_path = obj_dir.join(&m.revision_sha256);
            if !obj_path.exists() {
                write_atomic_file_mode(&obj_path, &bytes, 0o600, false)?;
            }
        }
        if let Some(slot) = existing
            .members
            .iter_mut()
            .find(|em| em.artifact_id == m.artifact_id)
        {
            *slot = m.clone();
        } else {
            existing.members.push(m.clone());
        }
        existing
            .member_updated_at
            .insert(m.artifact_id.clone(), eff_ts.clone());
        existing
            .member_pack_id
            .insert(m.artifact_id.clone(), pack_id.to_string());
        mutated = true;
    }

    for eg in engrams {
        engram::validate_engram_schema(eg).with_context(|| {
            format!(
                "refusing to park engram `{}` with invalid schema (R7-P0-02)",
                eg.id
            )
        })?;
        // Bind evidence policy and deduplication strictly to the EXACT observation (identity +
        // provenance + content + veto state — `R7-P1-01`), so a later full-pack observation with
        // DIFFERENT evidence can NEVER exempt an earlier lightweight observation!
        let key = pending_engram_evidence_key(eg);
        let dup = existing
            .engrams
            .iter()
            .any(|e| pending_engram_evidence_key(e) == key);
        if !dup {
            existing.engrams.push(eg.clone());
            existing
                .engram_requires_local_evidence
                .insert(key.clone(), requires_local_evidence);
            existing.engram_pack_id.insert(key, pack_id.to_string());
            mutated = true;
        } else {
            // Exact identical observation already parked: a subsequent full-pack carrying the
            // exact same observation may safely upgrade its own policy from `true` to `false`.
            if let Some(prev) = existing.engram_requires_local_evidence.get(&key).copied() {
                if !prev && requires_local_evidence {
                    // Existing full-pack observation keeps its `false` requirement.
                } else if prev && !requires_local_evidence {
                    existing
                        .engram_requires_local_evidence
                        .insert(key.clone(), false);
                    existing.engram_pack_id.insert(key, pack_id.to_string());
                    mutated = true;
                }
            } else {
                existing
                    .engram_requires_local_evidence
                    .insert(key.clone(), requires_local_evidence);
                existing.engram_pack_id.insert(key, pack_id.to_string());
                mutated = true;
            }
        }
    }

    if !mutated && mpath.is_file() {
        return Ok(sdir);
    }

    existing.peer_id = peer_id.to_string();
    let scope_dt = parse_rfc3339_utc(&existing.updated_at);
    let advances_scope = match (eff_dt, scope_dt) {
        (Some(e), Some(s)) => e >= s,
        (Some(_), None) => true,
        _ => existing.updated_at.is_empty() || eff_ts.as_str() >= existing.updated_at.as_str(),
    };
    if advances_scope {
        existing.pack_id = pack_id.to_string();
        existing.updated_at = eff_ts;
    }
    if repo_record.is_some() {
        existing.repo_record = repo_record.cloned();
    }

    let mbytes = serde_json::to_vec(&existing)?;
    if mbytes.len() > MAX_PENDING_MANIFEST_BYTES {
        bail!(
            "serialized pending manifest for `{scope_id}` ({} bytes) exceeds limit ({} bytes)",
            mbytes.len(),
            MAX_PENDING_MANIFEST_BYTES
        );
    }

    // Back up `pending/<hash>/manifest.json` ONCE per transaction into the active WAL
    // BEFORE mutating (P0-02 & P0-10: never overwrite an already-captured preimage!).
    if let Some((journal, rollback_dir)) = tx_backup {
        let mpath_str = mpath.display().to_string();
        if !journal
            .state_backups
            .iter()
            .any(|b| b.target_path == mpath_str)
        {
            let tag = format!("pending-{}", &sha256::hex_bytes(mpath_str.as_bytes())[..16]);
            let sb = snapshot_state_file_for_rollback(&mpath, rollback_dir, &tag)?;
            journal.append_event(constant_home, TxJournalEvent::StateBackupAdded(sb))?;
        }
        write_state_file_atomic_with_wal(journal, constant_home, &mpath, &mbytes)?;
    } else {
        write_atomic_file_mode(&mpath, &mbytes, 0o600, true)?;
    }
    Ok(sdir)
}

// ---------------------------------------------------------------------------
// Recoverable Transaction Journal (`~/.constant/brain/transactions/<id>/`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TxState {
    Verified,
    Planned,
    Approved,
    Prepared,
    Applying,
    Committed,
    Cleaned,
    RolledBack,
}

/// Exclusive process-wide transaction lock (`~/.constant/brain/.tx.lock`) so
/// concurrent `unpack`/`calibrate` processes can never race or recover each
/// other's active journals (P0-02, R26 §3.8: exclusive OS lock across BOTH Unix and non-Unix!).
pub struct BrainTxLock {
    _file: fs::File,
}

impl BrainTxLock {
    pub fn acquire(constant_home: &Path) -> Result<Self> {
        let brain_dir = constant_home.join("brain");
        let file = crate::brain::archive::open_lock_file_contained(&brain_dir, ".tx.lock")?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                bail!(
                    "failed to acquire exclusive transaction lock in {}",
                    brain_dir.display()
                );
            }
        }
        #[cfg(not(unix))]
        {
            file.lock().with_context(|| {
                format!(
                    "failed to acquire exclusive transaction lock in {}",
                    brain_dir.display()
                )
            })?;
        }
        Ok(Self { _file: file })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxFileOp {
    pub op_index: usize,
    pub artifact_id: String,
    pub dest_path: String,
    pub create_only: bool,
    pub expected_preimage_sha256: Option<String>,
    /// Original preimage `(st_dev, st_ino)` captured BEFORE swap (`R8-P0-02`) so displaced
    /// artifact classification distinguishes the genuine preimage `A` from a distinct 3rd-party
    /// file `C` carrying identical bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_preimage_dev_ino: Option<(u64, u64)>,
    /// Original Unix permission bits captured BEFORE replace (`P2-01`) so rollback restores
    /// executable hooks/scripts with their original mode instead of forcing `0600`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_mode: Option<u32>,
    pub proposed_native_sha256: String,
    pub backup_path: Option<String>,
    /// Pre-publication `(st_dev, st_ino)` identity of our private staging temp file
    /// recorded in WAL BEFORE `linkat` for create-only operations (closing BOTH P0-02
    /// crash-before-OpDone AND P0-08 false-ownership deletion!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dev_ino: Option<(u64, u64)>,
    /// Private staging temp pathname recorded BEFORE `linkat` (`R10-01`) so a crash between
    /// `linkat(tmp -> dest)` and `unlinkat(tmp)` (`st_nlink == 2`) cleanly unlinks `tmp` before
    /// recovery enforces exclusive single-link ownership on `dest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_path: Option<String>,
    /// Journaled private swap path created during kernel-atomic `RENAME_SWAP` / `RENAME_EXCHANGE`
    /// replacement (`P0-03` & `P1-34`) so even an interrupted swap cleans up cleanly on restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_path: Option<String>,
    #[serde(default)]
    pub in_progress: bool,
    #[serde(default)]
    pub refused: bool,
    pub completed: bool,
}

/// One transaction-owned state-file publication intent (`R6-P0-02`).
/// Preserving ALL intents for a target path across repeated writes inside one transaction
/// ensures an interruption between intent N+1 and rename N+1 still recognizes version N on disk!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxStateVersion {
    pub written_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dev_ino: Option<(u64, u64)>,
}

/// Rollback record for Brain-exclusive state files mutated under `BrainTxLock`
/// (`baselines.json`, `bindings.json`, `reauth_checklist.json`, `pending/*/manifest.json`).
/// Shared ledgers (`trail.jsonl`, `engrams.jsonl`, `tombstones.jsonl`) are NEVER whole-file
/// overwritten — they use surgical ID-scoped rollback under their own locks (P0-07)!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxStateBackup {
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dev_ino: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub published_versions: Vec<TxStateVersion>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

/// Verified vault snapshot ownership record (`P0-02` & `P0-08`):
/// - Records pre-publication `(st_dev, st_ino)` BEFORE `linkat`, plus `published: true` after.
/// - Recovery removes `path` ONLY when its digest matches AND ownership is proven (either
///   exact `staging_dev_ino` match or `published == true` without conflicting inode)!
/// - Supports deserializing legacy Round-2 string entries (`P1-33`) safely with `legacy_unverified: true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TxCreatedSnapshot {
    pub path: String,
    pub expected_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dev_ino: Option<(u64, u64)>,
    /// Private staging temp pathname recorded BEFORE `linkat` (`R10-01`) so an interrupted
    /// hard-link publication (`st_nlink == 2`) is reconciled before enforcing `st_nlink == 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_path: Option<String>,
    #[serde(default)]
    pub published: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_unverified: bool,
}

impl<'de> Deserialize<'de> for TxCreatedSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            LegacyPath(String),
            Structured {
                path: String,
                expected_sha256: String,
                #[serde(default)]
                staging_dev_ino: Option<(u64, u64)>,
                #[serde(default)]
                staging_path: Option<String>,
                #[serde(default)]
                published: bool,
                #[serde(default)]
                legacy_unverified: bool,
            },
        }
        match Repr::deserialize(d)? {
            Repr::LegacyPath(path) => Ok(Self {
                path,
                expected_sha256: String::new(),
                staging_dev_ino: None,
                staging_path: None,
                published: false,
                legacy_unverified: true,
            }),
            Repr::Structured {
                path,
                expected_sha256,
                staging_dev_ino,
                staging_path,
                published,
                legacy_unverified,
            } => Ok(Self {
                path,
                expected_sha256,
                staging_dev_ino,
                staging_path,
                published,
                legacy_unverified,
            }),
        }
    }
}

/// Verified skill symlink ownership record (`P0-02` & `P0-08`):
/// - Records pre-publication `(st_dev, st_ino)` BEFORE `linkat`, plus `published: true` after.
/// - Supports deserializing legacy Round-2 string entries (`P1-33`) safely with `legacy_unverified: true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TxCreatedSkillLink {
    pub path: String,
    pub expected_target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dev_ino: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_path: Option<String>,
    #[serde(default)]
    pub published: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_unverified: bool,
}

impl<'de> Deserialize<'de> for TxCreatedSkillLink {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            LegacyPath(String),
            Structured {
                path: String,
                expected_target: String,
                #[serde(default)]
                staging_dev_ino: Option<(u64, u64)>,
                #[serde(default)]
                staging_path: Option<String>,
                #[serde(default)]
                published: bool,
                #[serde(default)]
                legacy_unverified: bool,
            },
        }
        match Repr::deserialize(d)? {
            Repr::LegacyPath(path) => Ok(Self {
                path,
                expected_target: String::new(),
                staging_dev_ino: None,
                staging_path: None,
                published: false,
                legacy_unverified: true,
            }),
            Repr::Structured {
                path,
                expected_target,
                staging_dev_ino,
                staging_path,
                published,
                legacy_unverified,
            } => Ok(Self {
                path,
                expected_target,
                staging_dev_ino,
                staging_path,
                published,
                legacy_unverified,
            }),
        }
    }
}

/// Surgical engram rollback batch (`P0-07`, `P1-21`, `P1-34`, `R4-P0-01`):
/// - Identifies ownership by unique 128-bit `mutation_id` (NOT 1-second timestamps!).
/// - Stores preimages ONLY in an ephemeral file inside `rollback_dir` (verified by
///   `preimages_sha256`, deleted unconditionally on cleanup).
/// - Legacy Round-3 fields (`merge_ts`, `merged_preimages`) are deserialized ONLY to detect
///   incomplete legacy transactions safely and refuse silent partial rollback (`R4-P0-01`)!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxEngramRollback {
    #[serde(default)]
    pub mutation_id: String,
    #[serde(default)]
    pub inserted_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimages_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimages_sha256: Option<String>,
    /// Legacy Round-3 timestamp field (deserialized ONLY for upgrade detection — NEVER written in v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_ts: Option<i64>,
    /// Legacy Round-3 inline preimages (deserialized ONLY for upgrade detection — NEVER written in v2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_preimages: Vec<Engram>,
}

/// Explicit direction of a journaled swap/quarantine artifact (`R10-03`).
/// Never defaulted on deserialization — an omitted direction in `v4` fails closed!
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapDirection {
    Forward,
    Rollback,
}

/// Journaled quarantine-unlink intent recorded BEFORE `renameat(target -> .target.rm-<uuid>)`
/// (`P0-08`, `R7-P0-01`, `R8-P0-02`, `R10-03`) so even a crash mid-unlink verifies BOTH inode
/// AND regular-file content SHA-256 before removing the quarantined file on restart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TxQuarantineUnlinkWire")]
pub struct TxQuarantineUnlink {
    pub target_path: String,
    pub quarantine_path: String,
    pub expected_dev_ino: (u64, u64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Explicit object kind (`Some(true)` ONLY for freshly created skill symlinks; `Some(false)`
    /// for regular files; `None` fails closed in `v4` — `R9-03` & `R10-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_symlink: Option<bool>,
    /// Explicit detach lifecycle state (`R31` P0-B / `R32` P0-01 / P1-04):
    /// - `None`: pre-detach intent (ambiguous if crash intervened before confirmation),
    /// - `Some(Detached)`: non-replacing detach succeeded AND pinned `detached_dev_ino`,
    /// - `Some(LegacyDetachedUnpinned)`: decoded from Round 31 `detach_confirmed: true`,
    /// - `Some(Failed)`: non-replacing detach failed strictly before mutation (never emitted on
    ///   post-`linkat` partial fallback failures),
    /// - `Some(Disposed)`: pinned detached object reached terminal disposition (unlinked, restored,
    ///   or preserved at conflict path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detach_state: Option<QuarantineDetachState>,
    /// Exact `(dev, ino)` pinned immediately after non-replacing `rename(target -> quarantine_path)`
    /// succeeded (`R32` P0-01). Required on Unix whenever `detach_state == Some(Detached)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_dev_ino: Option<(u64, u64)>,
    /// True iff this intent was emitted by a Round-36+ writer that guarantees `PreUnlink` is
    /// durably persisted BEFORE any destructive `unlinkat` (`R35` P0-03). Historical Round 31–35
    /// records without this flag deserialize as `false` and fail closed on digest/target mismatch!
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_unlink_guarded: bool,
    /// True ONLY when emitted by a Round-38+ writer where EVERY path that relinquishes a private
    /// quarantine/isolation name — including linked-edit rescue, error-path restoration, and
    /// conflict preservation — is strictly fenced by durable `PreUnlink` (`R37` P0-02).
    /// Historical Round 31–37 records (including Round 36 records carrying `pre_unlink_guarded:
    /// true`) omit this field (deserializing as `false`) and fail closed on digest mismatch!
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_pre_unlink_fenced: bool,
    /// Hex SHA-256 of the expected symlink target bytes (`readlinkat`) for `is_symlink == Some(true)`
    /// quarantine unlinks (`R36` P1-02), closing post-unlink symlink inode-reuse ambiguity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_symlink_target_sha256: Option<String>,
}

/// Wire representation of [`TxQuarantineUnlink`] providing explicit backward-compatible decoding of
/// Round 31 `v4` records (`detach_confirmed: Option<bool>`) while failing closed on contradictory
/// mixed legacy + modern fields (`R32` P1-04).
#[derive(Deserialize)]
struct TxQuarantineUnlinkWire {
    target_path: String,
    quarantine_path: String,
    expected_dev_ino: (u64, u64),
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    is_symlink: Option<bool>,
    #[serde(default)]
    detach_state: Option<QuarantineDetachState>,
    #[serde(default)]
    detached_dev_ino: Option<(u64, u64)>,
    #[serde(default)]
    detach_confirmed: Option<bool>,
    #[serde(default)]
    pre_unlink_guarded: bool,
    #[serde(default)]
    strict_pre_unlink_fenced: bool,
    #[serde(default)]
    expected_symlink_target_sha256: Option<String>,
}

impl TryFrom<TxQuarantineUnlinkWire> for TxQuarantineUnlink {
    type Error = String;

    fn try_from(w: TxQuarantineUnlinkWire) -> std::result::Result<Self, Self::Error> {
        let (detach_state, detached_dev_ino) = if let Some(confirmed) = w.detach_confirmed {
            if w.detach_state.is_some() || w.detached_dev_ino.is_some() {
                return Err(
                    "contradictory legacy `detach_confirmed` mixed with `detach_state`/`detached_dev_ino` (R32 P1-04)".to_string(),
                );
            }
            if confirmed {
                (Some(QuarantineDetachState::LegacyDetachedUnpinned), None)
            } else {
                (Some(QuarantineDetachState::LegacyDetachFailed), None)
            }
        } else {
            (w.detach_state, w.detached_dev_ino)
        };
        Ok(Self {
            target_path: w.target_path,
            quarantine_path: w.quarantine_path,
            expected_dev_ino: w.expected_dev_ino,
            expected_sha256: w.expected_sha256,
            is_symlink: w.is_symlink,
            detach_state,
            detached_dev_ino,
            pre_unlink_guarded: w.pre_unlink_guarded,
            strict_pre_unlink_fenced: w.strict_pre_unlink_fenced,
            expected_symlink_target_sha256: w.expected_symlink_target_sha256,
        })
    }
}

/// Journaled swap/quarantine artifact created during rollback or unsupported-filesystem fallback
/// (`R7-P0-01`, `R8-P0-01`, `R8-P0-02`, `R10-03`, `P1-34`) so restart recovery verifies ownership
/// before unlinking, requires explicit forward-vs-rollback direction without silent defaults, and
/// restores unexpected displaced files cleanly without data loss.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxRollbackSwap {
    pub target_path: String,
    pub swap_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dev_ino: Option<(u64, u64)>,
    pub replacement_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_displaced_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_displaced_dev_ino: Option<(u64, u64)>,
    /// Explicit fallback-quarantine indicator (`None` fails closed in `v4` — `R10-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_fallback_quarantine: Option<bool>,
    /// Explicit swap direction (`SwapDirection::Forward` vs `SwapDirection::Rollback`;
    /// `None` fails closed in `v4` — `R10-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<SwapDirection>,
    /// Explicit rollback-op boolean (`Some(true)` iff `direction == Some(Rollback)`;
    /// `None` or contradiction fails closed in `v4` — `R8-P0-01` & `R10-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_rollback_op: Option<bool>,
    /// Originating `.swap-*` pathname paired with an unsupported-FS fallback `.quarantine-*`
    /// record (`R29` P1-F) so fallback correlation binds to ONE specific swap attempt and NEVER
    /// aliases a later distinct attempt after inode reuse!
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_swap_path: Option<String>,
}

/// Append-only WAL event persisted in `journal.events.jsonl` (`O(1)` per op — P1-21, P0-07, P0-08).
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum TxJournalEvent {
    State {
        state: TxState,
    },
    OpStart {
        op_index: usize,
        backup_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_dev_ino: Option<(u64, u64)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swap_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preimage_dev_ino: Option<(u64, u64)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        original_mode: Option<u32>,
    },
    OpRefused {
        op_index: usize,
    },
    OpDone {
        op_index: usize,
    },
    StateBackupAdded(TxStateBackup),
    StateBackupMutated {
        target_path: String,
        written_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_dev_ino: Option<(u64, u64)>,
    },
    StateBackupDeleted {
        target_path: String,
    },
    VaultSnapshotIntent {
        path: String,
        expected_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_dev_ino: Option<(u64, u64)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_path: Option<String>,
    },
    VaultSnapshotPublished {
        path: String,
        expected_sha256: String,
    },
    /// Legacy Round-2 variant preserved for backward-compatible WAL decoding (P1-33).
    VaultSnapshotCreated {
        path: String,
    },
    SkillLinkIntent {
        path: String,
        expected_target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_dev_ino: Option<(u64, u64)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_path: Option<String>,
    },
    SkillLinkPublished {
        path: String,
        expected_target: String,
    },
    /// Legacy Round-2 variant preserved for backward-compatible WAL decoding (P1-33).
    SkillLinkCreated {
        path: String,
    },
    TrailEventsAdded {
        event_ids: Vec<String>,
    },
    TombstonesAdded {
        event_ids: Vec<String>,
    },
    EngramsMutated(TxEngramRollback),
    QuarantineUnlinkIntent(TxQuarantineUnlink),
    QuarantineDetachOutcome {
        target_path: String,
        quarantine_path: String,
        expected_dev_ino: (u64, u64),
        state: QuarantineDetachState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detached_dev_ino: Option<(u64, u64)>,
    },
    /// Legacy Round 31 `QuarantineDetachOutcome` decoded from
    /// `{"ev":"quarantine_detach_outcome","quarantine_path":"...","detached":bool}` (`R32` P1-04).
    /// Never emitted by modern writers; mapped conservatively to `Failed` (`false`) or
    /// `LegacyDetachedUnpinned` (`true`).
    LegacyQuarantineDetachOutcome {
        quarantine_path: String,
        detached: bool,
    },
    RollbackSwapRecorded(TxRollbackSwap),
    PendingDirCleanup {
        path: String,
    },
}

/// Internal wire enum mirroring [`TxJournalEvent`] for standard JSON decoding while allowing
/// explicit Round 31 `quarantine_detach_outcome` decoding without silently ignoring or stripping
/// valid legacy records (`R32` P1-04).
#[derive(Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
enum TxJournalEventWire {
    State {
        state: TxState,
    },
    OpStart {
        op_index: usize,
        backup_path: Option<String>,
        #[serde(default)]
        staging_dev_ino: Option<(u64, u64)>,
        #[serde(default)]
        staging_path: Option<String>,
        #[serde(default)]
        swap_path: Option<String>,
        #[serde(default)]
        expected_preimage_dev_ino: Option<(u64, u64)>,
        #[serde(default)]
        original_mode: Option<u32>,
    },
    OpRefused {
        op_index: usize,
    },
    OpDone {
        op_index: usize,
    },
    StateBackupAdded(TxStateBackup),
    StateBackupMutated {
        target_path: String,
        written_sha256: String,
        #[serde(default)]
        staging_dev_ino: Option<(u64, u64)>,
    },
    StateBackupDeleted {
        target_path: String,
    },
    VaultSnapshotIntent {
        path: String,
        expected_sha256: String,
        #[serde(default)]
        staging_dev_ino: Option<(u64, u64)>,
        #[serde(default)]
        staging_path: Option<String>,
    },
    VaultSnapshotPublished {
        path: String,
        expected_sha256: String,
    },
    VaultSnapshotCreated {
        path: String,
    },
    SkillLinkIntent {
        path: String,
        expected_target: String,
        #[serde(default)]
        staging_dev_ino: Option<(u64, u64)>,
        #[serde(default)]
        staging_path: Option<String>,
    },
    SkillLinkPublished {
        path: String,
        expected_target: String,
    },
    SkillLinkCreated {
        path: String,
    },
    TrailEventsAdded {
        event_ids: Vec<String>,
    },
    TombstonesAdded {
        event_ids: Vec<String>,
    },
    EngramsMutated(TxEngramRollback),
    QuarantineUnlinkIntent(TxQuarantineUnlink),
    QuarantineDetachOutcome {
        target_path: String,
        quarantine_path: String,
        expected_dev_ino: (u64, u64),
        state: QuarantineDetachState,
        #[serde(default)]
        detached_dev_ino: Option<(u64, u64)>,
    },
    RollbackSwapRecorded(TxRollbackSwap),
    PendingDirCleanup {
        path: String,
    },
}

impl<'de> Deserialize<'de> for TxJournalEvent {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let val = serde_json::Value::deserialize(deserializer)?;
        if let Some(obj) = val.as_object()
            && obj.get("ev").and_then(serde_json::Value::as_str)
                == Some("quarantine_detach_outcome")
            && obj.contains_key("detached")
        {
            if obj.contains_key("state")
                || obj.contains_key("detached_dev_ino")
                || obj.contains_key("target_path")
                || obj.contains_key("expected_dev_ino")
            {
                return Err(D::Error::custom(
                    "contradictory legacy `detached` mixed with modern QuarantineDetachOutcome fields (R32 P1-04)",
                ));
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct LegacyOutcomeWire {
                #[allow(dead_code)]
                ev: String,
                quarantine_path: String,
                detached: bool,
            }
            let leg: LegacyOutcomeWire = serde_json::from_value(val).map_err(D::Error::custom)?;
            return Ok(TxJournalEvent::LegacyQuarantineDetachOutcome {
                quarantine_path: leg.quarantine_path,
                detached: leg.detached,
            });
        }
        let wire: TxJournalEventWire = serde_json::from_value(val).map_err(D::Error::custom)?;
        Ok(match wire {
            TxJournalEventWire::State { state } => TxJournalEvent::State { state },
            TxJournalEventWire::OpStart {
                op_index,
                backup_path,
                staging_dev_ino,
                staging_path,
                swap_path,
                expected_preimage_dev_ino,
                original_mode,
            } => TxJournalEvent::OpStart {
                op_index,
                backup_path,
                staging_dev_ino,
                staging_path,
                swap_path,
                expected_preimage_dev_ino,
                original_mode,
            },
            TxJournalEventWire::OpRefused { op_index } => TxJournalEvent::OpRefused { op_index },
            TxJournalEventWire::OpDone { op_index } => TxJournalEvent::OpDone { op_index },
            TxJournalEventWire::StateBackupAdded(x) => TxJournalEvent::StateBackupAdded(x),
            TxJournalEventWire::StateBackupMutated {
                target_path,
                written_sha256,
                staging_dev_ino,
            } => TxJournalEvent::StateBackupMutated {
                target_path,
                written_sha256,
                staging_dev_ino,
            },
            TxJournalEventWire::StateBackupDeleted { target_path } => {
                TxJournalEvent::StateBackupDeleted { target_path }
            }
            TxJournalEventWire::VaultSnapshotIntent {
                path,
                expected_sha256,
                staging_dev_ino,
                staging_path,
            } => TxJournalEvent::VaultSnapshotIntent {
                path,
                expected_sha256,
                staging_dev_ino,
                staging_path,
            },
            TxJournalEventWire::VaultSnapshotPublished {
                path,
                expected_sha256,
            } => TxJournalEvent::VaultSnapshotPublished {
                path,
                expected_sha256,
            },
            TxJournalEventWire::VaultSnapshotCreated { path } => {
                TxJournalEvent::VaultSnapshotCreated { path }
            }
            TxJournalEventWire::SkillLinkIntent {
                path,
                expected_target,
                staging_dev_ino,
                staging_path,
            } => TxJournalEvent::SkillLinkIntent {
                path,
                expected_target,
                staging_dev_ino,
                staging_path,
            },
            TxJournalEventWire::SkillLinkPublished {
                path,
                expected_target,
            } => TxJournalEvent::SkillLinkPublished {
                path,
                expected_target,
            },
            TxJournalEventWire::SkillLinkCreated { path } => {
                TxJournalEvent::SkillLinkCreated { path }
            }
            TxJournalEventWire::TrailEventsAdded { event_ids } => {
                TxJournalEvent::TrailEventsAdded { event_ids }
            }
            TxJournalEventWire::TombstonesAdded { event_ids } => {
                TxJournalEvent::TombstonesAdded { event_ids }
            }
            TxJournalEventWire::EngramsMutated(x) => TxJournalEvent::EngramsMutated(x),
            TxJournalEventWire::QuarantineUnlinkIntent(x) => {
                TxJournalEvent::QuarantineUnlinkIntent(x)
            }
            TxJournalEventWire::QuarantineDetachOutcome {
                target_path,
                quarantine_path,
                expected_dev_ino,
                state,
                detached_dev_ino,
            } => TxJournalEvent::QuarantineDetachOutcome {
                target_path,
                quarantine_path,
                expected_dev_ino,
                state,
                detached_dev_ino,
            },
            TxJournalEventWire::RollbackSwapRecorded(x) => TxJournalEvent::RollbackSwapRecorded(x),
            TxJournalEventWire::PendingDirCleanup { path } => {
                TxJournalEvent::PendingDirCleanup { path }
            }
        })
    }
}

/// Enforce complete `is_symlink` vs `expected_sha256` / `expected_symlink_target_sha256`
/// consistency on a `TxQuarantineUnlink` (`R32` P1-02 / `R36` P1-02):
/// - `is_symlink` MUST be `Some(...)`,
/// - `is_symlink == Some(true)` MUST have `expected_sha256.is_none()` and optional valid 64-hex
///   `expected_symlink_target_sha256`,
/// - `is_symlink == Some(false)` MUST have valid 64-hex `expected_sha256` and
///   `expected_symlink_target_sha256.is_none()`.
fn validate_tx_quarantine_kind_and_sha(qu: &TxQuarantineUnlink, context_label: &str) -> Result<()> {
    let Some(is_sym) = qu.is_symlink else {
        bail!(
            "{context_label}: quarantine unlink for {} missing explicit `is_symlink` flag (R32 P1-02)",
            qu.target_path
        );
    };
    if is_sym {
        if qu.expected_sha256.is_some() {
            bail!(
                "{context_label}: symlink quarantine unlink for {} cannot carry regular-file `expected_sha256` (R32 P1-02)",
                qu.target_path
            );
        }
        if let Some(sym_sha) = qu.expected_symlink_target_sha256.as_deref()
            && !is_hex_sha256(sym_sha)
        {
            bail!(
                "{context_label}: symlink quarantine unlink for {} has invalid `expected_symlink_target_sha256` (R36 P1-02)",
                qu.target_path
            );
        }
    } else {
        if !qu.expected_sha256.as_deref().is_some_and(is_hex_sha256) {
            bail!(
                "{context_label}: regular-file quarantine unlink for {} requires valid 64-hex `expected_sha256` (R32 P1-02)",
                qu.target_path
            );
        }
        if qu.expected_symlink_target_sha256.is_some() {
            bail!(
                "{context_label}: regular-file quarantine unlink for {} cannot carry `expected_symlink_target_sha256` (R36 P1-02)",
                qu.target_path
            );
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionJournal {
    pub schema: String,
    pub transfer_id: String,
    pub archive_sha256: String,
    pub pack_id: String,
    pub state: TxState,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bindings_backup_path: Option<String>,
    #[serde(default)]
    pub state_backups: Vec<TxStateBackup>,
    #[serde(default)]
    pub created_vault_snapshots: Vec<TxCreatedSnapshot>,
    #[serde(default)]
    pub created_skill_links: Vec<TxCreatedSkillLink>,
    #[serde(default)]
    pub added_trail_event_ids: Vec<String>,
    #[serde(default)]
    pub added_tombstone_event_ids: Vec<String>,
    #[serde(default)]
    pub engram_rollbacks: Vec<TxEngramRollback>,
    #[serde(default)]
    pub ops: Vec<TxFileOp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantine_unlinks: Vec<TxQuarantineUnlink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollback_swaps: Vec<TxRollbackSwap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_cleanup_dirs: Vec<String>,
}

impl TransactionJournal {
    pub fn dir(constant_home: &Path, transfer_id: &str) -> PathBuf {
        constant_home
            .join("brain")
            .join("transactions")
            .join(transfer_id)
    }

    /// Persist compact JSON snapshot (`serde_json::to_vec`) with preflighted size bound (P1-21).
    pub fn save(&mut self, constant_home: &Path) -> Result<()> {
        self.updated_at = Utc::now().to_rfc3339();
        let d = Self::dir(constant_home, &self.transfer_id);
        create_private_dir_0700(&d)?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            bail!(
                "serialized transaction journal ({} bytes) exceeds hard limit ({} bytes)",
                bytes.len(),
                MAX_JOURNAL_BYTES
            );
        }
        write_atomic_file_mode(&d.join("journal.json"), &bytes, 0o600, true)
    }

    /// Append one O(1) WAL event line to `journal.events.jsonl` strictly via descriptor-relative
    /// `open_dir_fd_contained` + `openat(O_NOFOLLOW | O_APPEND)`, bounding BOTH cumulative WAL
    /// size AND reconstructed `journal.json` size within `MAX_JOURNAL_BYTES` (P0-02, P0-06, P1-21).
    pub fn append_event(&mut self, constant_home: &Path, ev: TxJournalEvent) -> Result<()> {
        use std::io::Write;
        self.validate_event_transition(&ev)?;
        let d = Self::dir(constant_home, &self.transfer_id);
        let mut line = serde_json::to_vec(&ev)?;
        line.push(b'\n');

        #[cfg(unix)]
        let (mut file, existed_before, base_json_len) = {
            use std::ffi::CString;
            use std::os::unix::io::{AsRawFd, FromRawFd};

            let dir_fd = crate::brain::archive::open_dir_fd_contained(&d, Some(0o700), true)?;
            let ev_name = CString::new("journal.events.jsonl").unwrap();
            let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
            let existed = unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    ev_name.as_ptr(),
                    &mut st_before,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0;
            let j_name = CString::new("journal.json").unwrap();
            let mut j_st: libc::stat = unsafe { std::mem::zeroed() };
            let base_len = if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    j_name.as_ptr(),
                    &mut j_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                u64::try_from(j_st.st_size).unwrap_or(0)
            } else {
                0
            };

            let raw_fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    ev_name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_APPEND
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if raw_fd < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    bail!("refusing symlinked WAL log under {}", d.display());
                }
                return Err(err)
                    .with_context(|| format!("failed to open WAL events under {}", d.display()));
            }
            let f = unsafe { fs::File::from_raw_fd(raw_fd) };
            let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed to fstat WAL events under {}", d.display()));
            }
            if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                bail!("refusing non-regular WAL events file under {}", d.display());
            }
            let euid = unsafe { libc::geteuid() };
            if euid != 0 && f_st.st_uid != euid {
                bail!(
                    "refusing WAL events file under {} owned by uid {} (expected {})",
                    d.display(),
                    f_st.st_uid,
                    euid
                );
            }
            #[allow(clippy::unnecessary_cast)]
            if (f_st.st_nlink as u64) != 1 {
                bail!(
                    "refusing hard-linked WAL events file under {} (nlink={})",
                    d.display(),
                    f_st.st_nlink
                );
            }
            (f, existed, base_len)
        };

        #[cfg(not(unix))]
        let (mut file, existed_before, base_json_len) = {
            create_private_dir_0700(&d)?;
            let ev_path = d.join("journal.events.jsonl");
            let existed = ev_path.exists();
            let base_len = fs::metadata(d.join("journal.json"))
                .map(|m| m.len())
                .unwrap_or(0);
            let f = fs::OpenOptions::new()
                .read(true)
                .create(true)
                .append(true)
                .open(&ev_path)
                .with_context(|| format!("failed to open WAL events {}", ev_path.display()))?;
            (f, existed, base_len)
        };

        // R34 P1-03: Never append onto an unrepaired partial tail missing `\n`!
        ensure_wal_fd_ends_with_newline_if_nonempty(
            &file,
            &format!("transaction WAL events under {}", d.display()),
        )?;

        // Enforce combined `journal.json + WAL` bound BEFORE appending so the reconstructed
        // journal on recovery or commit can NEVER exceed `MAX_JOURNAL_BYTES` (P1-21)!
        let current_len = file
            .metadata()
            .with_context(|| format!("failed to stat WAL events under {}", d.display()))?
            .len();
        let projected_wal = current_len.saturating_add(line.len() as u64);
        if projected_wal > MAX_JOURNAL_BYTES as u64
            || base_json_len.saturating_add(projected_wal) > MAX_JOURNAL_BYTES as u64
        {
            bail!(
                "WAL event log under {} would exceed combined journal recovery limit ({} bytes)",
                d.display(),
                MAX_JOURNAL_BYTES
            );
        }
        file.write_all(&line)?;
        file.sync_all()?;
        if !existed_before {
            fsync_dir_strict(&d)?;
        }
        self.apply_event(&ev)?;
        Ok(())
    }

    fn validate_event_transition(&self, ev: &TxJournalEvent) -> Result<()> {
        match ev {
            TxJournalEvent::QuarantineUnlinkIntent(qu) => {
                validate_quarantine_same_parent(
                    Path::new(&qu.target_path),
                    Path::new(&qu.quarantine_path),
                )?;
                validate_tx_quarantine_kind_and_sha(qu, "journal QuarantineUnlinkIntent")?;
                validate_quarantine_state_fields(
                    qu.detach_state,
                    qu.detached_dev_ino,
                    Some(qu.expected_dev_ino),
                    "journal QuarantineUnlinkIntent",
                )?;
                let norm_q = normalize_quarantine_key_path(Path::new(&qu.quarantine_path))?;
                let norm_t = normalize_quarantine_key_path(Path::new(&qu.target_path))?;
                let mut matched_existing = None;
                for e in &self.quarantine_unlinks {
                    if normalize_quarantine_key_path(Path::new(&e.quarantine_path))? == norm_q {
                        matched_existing = Some(e);
                        break;
                    }
                }
                if let Some(existing) = matched_existing {
                    let norm_et = normalize_quarantine_key_path(Path::new(&existing.target_path))?;
                    if norm_et != norm_t
                        || existing.expected_dev_ino != qu.expected_dev_ino
                        || existing.expected_sha256 != qu.expected_sha256
                        || existing.is_symlink != qu.is_symlink
                        || existing.expected_symlink_target_sha256
                            != qu.expected_symlink_target_sha256
                    {
                        bail!(
                            "conflicting duplicate quarantine_path {} in transaction journal (R32 P1-02 / R36 P1-02)",
                            qu.quarantine_path
                        );
                    }
                    if let Some(next_state) = qu.detach_state {
                        let _ = apply_quarantine_state_transition(
                            existing.detach_state,
                            existing.detached_dev_ino,
                            next_state,
                            qu.detached_dev_ino,
                            Some(existing.expected_dev_ino),
                            "journal QuarantineUnlinkIntent",
                        )?;
                    }
                } else if qu.detach_state.is_some() || qu.detached_dev_ino.is_some() {
                    bail!(
                        "first QuarantineUnlinkIntent for {} cannot start with non-initial detach_state {:?} (R32 P1-02)",
                        qu.quarantine_path,
                        qu.detach_state
                    );
                }
            }
            TxJournalEvent::QuarantineDetachOutcome {
                target_path,
                quarantine_path,
                expected_dev_ino,
                state,
                detached_dev_ino,
            } => {
                validate_quarantine_same_parent(
                    Path::new(target_path),
                    Path::new(quarantine_path),
                )?;
                validate_quarantine_state_fields(
                    Some(*state),
                    *detached_dev_ino,
                    Some(*expected_dev_ino),
                    "journal QuarantineDetachOutcome",
                )?;
                let norm_q = normalize_quarantine_key_path(Path::new(quarantine_path))?;
                let norm_t = normalize_quarantine_key_path(Path::new(target_path))?;
                let mut matched_existing = None;
                for e in &self.quarantine_unlinks {
                    if normalize_quarantine_key_path(Path::new(&e.quarantine_path))? == norm_q {
                        matched_existing = Some(e);
                        break;
                    }
                }
                let Some(existing) = matched_existing else {
                    bail!(
                        "orphan QuarantineDetachOutcome for {} without prior QuarantineUnlinkIntent (R32 P1-02)",
                        quarantine_path
                    );
                };
                let norm_et = normalize_quarantine_key_path(Path::new(&existing.target_path))?;
                if norm_et != norm_t || existing.expected_dev_ino != *expected_dev_ino {
                    bail!(
                        "mismatched QuarantineDetachOutcome binding for {} (expected target={} id={:?}, got target={} id={:?}; R32 P1-02)",
                        quarantine_path,
                        existing.target_path,
                        existing.expected_dev_ino,
                        target_path,
                        expected_dev_ino
                    );
                }
                let _ = apply_quarantine_state_transition(
                    existing.detach_state,
                    existing.detached_dev_ino,
                    *state,
                    *detached_dev_ino,
                    Some(existing.expected_dev_ino),
                    "journal QuarantineDetachOutcome",
                )?;
            }
            TxJournalEvent::LegacyQuarantineDetachOutcome {
                quarantine_path,
                detached,
            } => {
                let norm_q = normalize_quarantine_key_path(Path::new(quarantine_path))?;
                let mut matched_existing = None;
                for e in &self.quarantine_unlinks {
                    if normalize_quarantine_key_path(Path::new(&e.quarantine_path))? == norm_q {
                        matched_existing = Some(e);
                        break;
                    }
                }
                let Some(existing) = matched_existing else {
                    bail!(
                        "orphan legacy QuarantineDetachOutcome for {} without prior QuarantineUnlinkIntent (R32 P1-02 / P1-04)",
                        quarantine_path
                    );
                };
                let next_state = if *detached {
                    QuarantineDetachState::LegacyDetachedUnpinned
                } else {
                    QuarantineDetachState::LegacyDetachFailed
                };
                let _ = apply_quarantine_state_transition(
                    existing.detach_state,
                    existing.detached_dev_ino,
                    next_state,
                    None,
                    Some(existing.expected_dev_ino),
                    "legacy journal QuarantineDetachOutcome",
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_event(&mut self, ev: &TxJournalEvent) -> Result<()> {
        self.validate_event_transition(ev)?;
        match ev {
            TxJournalEvent::State { state } => {
                // Never allow an earlier WAL event to regress a terminal state!
                if !matches!(
                    self.state,
                    TxState::Committed | TxState::Cleaned | TxState::RolledBack
                ) || matches!(state, TxState::Cleaned)
                {
                    self.state = *state;
                }
            }
            TxJournalEvent::OpStart {
                op_index,
                backup_path,
                staging_dev_ino,
                staging_path,
                swap_path,
                expected_preimage_dev_ino,
                original_mode,
            } => {
                let mut fallback_swap = None;
                if let Some(op) = self.ops.get_mut(*op_index) {
                    op.backup_path = backup_path.clone();
                    if staging_dev_ino.is_some() {
                        op.staging_dev_ino = *staging_dev_ino;
                    }
                    if staging_path.is_some() {
                        op.staging_path = staging_path.clone();
                    }
                    if expected_preimage_dev_ino.is_some() {
                        op.expected_preimage_dev_ino = *expected_preimage_dev_ino;
                    }
                    if original_mode.is_some() {
                        op.original_mode = *original_mode;
                    }
                    if let Some(sp) = swap_path {
                        if op.swap_path.is_none() {
                            op.swap_path = Some(sp.clone());
                        } else if op.swap_path.as_deref() != Some(sp.as_str()) {
                            fallback_swap = Some(TxRollbackSwap {
                                target_path: op.dest_path.clone(),
                                swap_path: sp.clone(),
                                staging_dev_ino: op.staging_dev_ino,
                                replacement_sha256: op.proposed_native_sha256.clone(),
                                expected_displaced_sha256: op.expected_preimage_sha256.clone(),
                                expected_displaced_dev_ino: op.expected_preimage_dev_ino,
                                is_fallback_quarantine: Some(true),
                                direction: Some(SwapDirection::Forward),
                                is_rollback_op: Some(false),
                                paired_swap_path: op.swap_path.clone(),
                            });
                        }
                    }
                    op.in_progress = true;
                    op.refused = false;
                }
                if let Some(rs) = fallback_swap
                    && !self.rollback_swaps.contains(&rs)
                {
                    self.rollback_swaps.push(rs);
                }
            }
            TxJournalEvent::OpRefused { op_index } => {
                if let Some(op) = self.ops.get_mut(*op_index) {
                    op.in_progress = false;
                    op.refused = true;
                }
            }
            TxJournalEvent::OpDone { op_index } => {
                if let Some(op) = self.ops.get_mut(*op_index) {
                    op.in_progress = false;
                    op.refused = false;
                    op.completed = true;
                }
            }
            TxJournalEvent::StateBackupAdded(sb) => {
                if !self
                    .state_backups
                    .iter()
                    .any(|x| x.target_path == sb.target_path)
                {
                    self.state_backups.push(sb.clone());
                }
            }
            TxJournalEvent::StateBackupMutated {
                target_path,
                written_sha256,
                staging_dev_ino,
            } => {
                if let Some(sb) = self
                    .state_backups
                    .iter_mut()
                    .find(|x| x.target_path == *target_path)
                {
                    let ver = TxStateVersion {
                        written_sha256: written_sha256.clone(),
                        staging_dev_ino: *staging_dev_ino,
                    };
                    if !sb.published_versions.contains(&ver) {
                        sb.published_versions.push(ver);
                    }
                    sb.written_sha256 = Some(written_sha256.clone());
                    sb.deleted = false;
                    if staging_dev_ino.is_some() {
                        sb.staging_dev_ino = *staging_dev_ino;
                    }
                }
            }
            TxJournalEvent::StateBackupDeleted { target_path } => {
                if let Some(sb) = self
                    .state_backups
                    .iter_mut()
                    .find(|x| x.target_path == *target_path)
                {
                    sb.deleted = true;
                }
            }
            TxJournalEvent::VaultSnapshotIntent {
                path,
                expected_sha256,
                staging_dev_ino,
                staging_path,
            } => {
                if let Some(existing) = self
                    .created_vault_snapshots
                    .iter_mut()
                    .find(|s| s.path == *path && s.expected_sha256 == *expected_sha256)
                {
                    if staging_dev_ino.is_some() {
                        existing.staging_dev_ino = *staging_dev_ino;
                    }
                    if staging_path.is_some() {
                        existing.staging_path = staging_path.clone();
                    }
                } else {
                    self.created_vault_snapshots.push(TxCreatedSnapshot {
                        path: path.clone(),
                        expected_sha256: expected_sha256.clone(),
                        staging_dev_ino: *staging_dev_ino,
                        staging_path: staging_path.clone(),
                        published: false,
                        legacy_unverified: false,
                    });
                }
            }
            TxJournalEvent::VaultSnapshotPublished {
                path,
                expected_sha256,
            } => {
                if let Some(s) = self
                    .created_vault_snapshots
                    .iter_mut()
                    .find(|s| s.path == *path && s.expected_sha256 == *expected_sha256)
                {
                    s.published = true;
                } else {
                    self.created_vault_snapshots.push(TxCreatedSnapshot {
                        path: path.clone(),
                        expected_sha256: expected_sha256.clone(),
                        staging_dev_ino: None,
                        staging_path: None,
                        published: true,
                        legacy_unverified: false,
                    });
                }
            }
            TxJournalEvent::VaultSnapshotCreated { path } => {
                if !self.created_vault_snapshots.iter().any(|s| s.path == *path) {
                    self.created_vault_snapshots.push(TxCreatedSnapshot {
                        path: path.clone(),
                        expected_sha256: String::new(),
                        staging_dev_ino: None,
                        staging_path: None,
                        published: false,
                        legacy_unverified: true,
                    });
                }
            }
            TxJournalEvent::SkillLinkIntent {
                path,
                expected_target,
                staging_dev_ino,
                staging_path,
            } => {
                if let Some(existing) = self
                    .created_skill_links
                    .iter_mut()
                    .find(|s| s.path == *path && s.expected_target == *expected_target)
                {
                    if staging_dev_ino.is_some() {
                        existing.staging_dev_ino = *staging_dev_ino;
                    }
                    if staging_path.is_some() {
                        existing.staging_path = staging_path.clone();
                    }
                } else {
                    self.created_skill_links.push(TxCreatedSkillLink {
                        path: path.clone(),
                        expected_target: expected_target.clone(),
                        staging_dev_ino: *staging_dev_ino,
                        staging_path: staging_path.clone(),
                        published: false,
                        legacy_unverified: false,
                    });
                }
            }
            TxJournalEvent::SkillLinkPublished {
                path,
                expected_target,
            } => {
                if let Some(s) = self
                    .created_skill_links
                    .iter_mut()
                    .find(|s| s.path == *path && s.expected_target == *expected_target)
                {
                    s.published = true;
                } else {
                    self.created_skill_links.push(TxCreatedSkillLink {
                        path: path.clone(),
                        expected_target: expected_target.clone(),
                        staging_dev_ino: None,
                        staging_path: None,
                        published: true,
                        legacy_unverified: false,
                    });
                }
            }
            TxJournalEvent::SkillLinkCreated { path } => {
                if !self.created_skill_links.iter().any(|s| s.path == *path) {
                    self.created_skill_links.push(TxCreatedSkillLink {
                        path: path.clone(),
                        expected_target: String::new(),
                        staging_dev_ino: None,
                        staging_path: None,
                        published: false,
                        legacy_unverified: true,
                    });
                }
            }
            TxJournalEvent::TrailEventsAdded { event_ids } => {
                for id in event_ids {
                    if !self.added_trail_event_ids.contains(id) {
                        self.added_trail_event_ids.push(id.clone());
                    }
                }
            }
            TxJournalEvent::TombstonesAdded { event_ids } => {
                for id in event_ids {
                    if !self.added_tombstone_event_ids.contains(id) {
                        self.added_tombstone_event_ids.push(id.clone());
                    }
                }
            }
            TxJournalEvent::EngramsMutated(rb) => {
                self.engram_rollbacks.push(rb.clone());
            }
            TxJournalEvent::QuarantineUnlinkIntent(qu) => {
                let norm_q = normalize_quarantine_key_path(Path::new(&qu.quarantine_path))?;
                let mut found_idx = None;
                for (i, e) in self.quarantine_unlinks.iter().enumerate() {
                    if normalize_quarantine_key_path(Path::new(&e.quarantine_path))? == norm_q {
                        found_idx = Some(i);
                        break;
                    }
                }
                if let Some(i) = found_idx {
                    let existing = &mut self.quarantine_unlinks[i];
                    // R36 P1-04 / R37 P0-02: Order-independent conservative combination of both
                    // guard generations matching Codex WAL semantics (`false` dominates `true`!).
                    existing.pre_unlink_guarded &= qu.pre_unlink_guarded;
                    existing.strict_pre_unlink_fenced &= qu.strict_pre_unlink_fenced;
                    if let Some(next_state) = qu.detach_state {
                        let (new_s, new_id) = apply_quarantine_state_transition(
                            existing.detach_state,
                            existing.detached_dev_ino,
                            next_state,
                            qu.detached_dev_ino,
                            Some(existing.expected_dev_ino),
                            "journal QuarantineUnlinkIntent",
                        )?;
                        existing.detach_state = Some(new_s);
                        existing.detached_dev_ino = new_id;
                    }
                } else {
                    self.quarantine_unlinks.push(qu.clone());
                }
            }
            TxJournalEvent::QuarantineDetachOutcome {
                quarantine_path,
                state,
                detached_dev_ino,
                ..
            } => {
                let norm_q = normalize_quarantine_key_path(Path::new(quarantine_path))?;
                for existing in &mut self.quarantine_unlinks {
                    if normalize_quarantine_key_path(Path::new(&existing.quarantine_path))?
                        == norm_q
                    {
                        let (new_s, new_id) = apply_quarantine_state_transition(
                            existing.detach_state,
                            existing.detached_dev_ino,
                            *state,
                            *detached_dev_ino,
                            Some(existing.expected_dev_ino),
                            "journal QuarantineDetachOutcome",
                        )?;
                        existing.detach_state = Some(new_s);
                        existing.detached_dev_ino = new_id;
                        break;
                    }
                }
            }
            TxJournalEvent::LegacyQuarantineDetachOutcome {
                quarantine_path,
                detached,
            } => {
                let norm_q = normalize_quarantine_key_path(Path::new(quarantine_path))?;
                let next_state = if *detached {
                    QuarantineDetachState::LegacyDetachedUnpinned
                } else {
                    QuarantineDetachState::LegacyDetachFailed
                };
                for existing in &mut self.quarantine_unlinks {
                    if normalize_quarantine_key_path(Path::new(&existing.quarantine_path))?
                        == norm_q
                    {
                        let (new_s, new_id) = apply_quarantine_state_transition(
                            existing.detach_state,
                            existing.detached_dev_ino,
                            next_state,
                            None,
                            Some(existing.expected_dev_ino),
                            "legacy journal QuarantineDetachOutcome",
                        )?;
                        existing.detach_state = Some(new_s);
                        existing.detached_dev_ino = new_id;
                        break;
                    }
                }
            }
            TxJournalEvent::RollbackSwapRecorded(rs) => {
                if !self.rollback_swaps.contains(rs) {
                    self.rollback_swaps.push(rs.clone());
                }
            }
            TxJournalEvent::PendingDirCleanup { path } => {
                if !self.pending_cleanup_dirs.contains(path) {
                    self.pending_cleanup_dirs.push(path.clone());
                }
            }
        }
        Ok(())
    }
}

/// Snapshot a Brain-exclusive state file into `rollback_dir` BEFORE mutating it (or record
/// `backup_path: None` if it did not exist so rollback deletes any freshly created file — P0-02).
/// Backup publication is strictly IMMUTABLE (`replace = false` — P0-10) so a repeated backup
/// request can NEVER overwrite an already-captured original preimage!
pub(crate) fn snapshot_state_file_for_rollback(
    target: &Path,
    rollback_dir: &Path,
    tag: &str,
) -> Result<TxStateBackup> {
    match fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TxStateBackup {
            target_path: target.display().to_string(),
            backup_path: None,
            backup_sha256: None,
            written_sha256: None,
            staging_dev_ino: None,
            published_versions: Vec::new(),
            deleted: false,
        }),
        Err(e) => Err(e).with_context(|| format!("failed to stat {}", target.display())),
        Ok(_) => {
            let raw =
                read_regular_owned_single_link_bounded_no_follow(target, MAX_JOURNAL_BYTES as u64)?;
            let digest = sha256::hex_bytes(&raw);
            let bak = rollback_dir.join(format!("state-{tag}.bak"));
            write_atomic_file_mode(&bak, &raw, 0o600, false)?;
            Ok(TxStateBackup {
                target_path: target.display().to_string(),
                backup_path: Some(bak.display().to_string()),
                backup_sha256: Some(digest),
                written_sha256: None,
                staging_dev_ino: None,
                published_versions: Vec::new(),
                deleted: false,
            })
        }
    }
}

/// Atomically publish a Brain-exclusive state file while recording its exact SHA-256 and
/// staging `(st_dev, st_ino)` in the transaction WAL BEFORE `renameat` (`P0-02` & `P0-06`).
pub(crate) fn write_state_file_atomic_with_wal(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<()> {
    let written_sha256 = sha256::hex_bytes(bytes);
    let target_str = target.display().to_string();
    write_atomic_file_mode_with_owner_wal(target, bytes, 0o600, |staging_dev_ino| {
        journal.append_event(
            constant_home,
            TxJournalEvent::StateBackupMutated {
                target_path: target_str.clone(),
                written_sha256: written_sha256.clone(),
                staging_dev_ino,
            },
        )
    })?;
    Ok(())
}

/// Write pre-mutation engram preimages into an ephemeral rollback file inside `rollback_dir`
/// (strictly immutable `0o600`, preflighted against `MAX_JOURNAL_BYTES`, verified by SHA-256 on
/// rollback, deleted on cleanup so ZERO cognitive content survives commit or escapes `purge` — P1-21 & P1-34).
pub(crate) fn persist_engram_preimages_rollback(
    rollback_dir: &Path,
    mutation_id: &str,
    inserted_ids: &[String],
    preimages: &[Engram],
) -> Result<TxEngramRollback> {
    let (preimages_path, preimages_sha256) = if preimages.is_empty() {
        (None, None)
    } else {
        let bytes = serde_json::to_vec(preimages)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            bail!(
                "serialized engram rollback preimages ({} bytes) exceed hard recovery limit ({MAX_JOURNAL_BYTES} bytes)",
                bytes.len()
            );
        }
        let sha = sha256::hex_bytes(&bytes);
        let path = rollback_dir.join(format!("engrams-{mutation_id}.json"));
        write_atomic_file_mode(&path, &bytes, 0o600, false)?;
        (Some(path.display().to_string()), Some(sha))
    };
    Ok(TxEngramRollback {
        mutation_id: mutation_id.to_string(),
        inserted_ids: inserted_ids.to_vec(),
        preimages_path,
        preimages_sha256,
        merge_ts: None,
        merged_preimages: Vec::new(),
    })
}

/// Remove a rollback directory strictly, failing loudly on any error other than `NotFound` (P1-34).
pub(crate) fn remove_rollback_dir_strict(rollback_dir: &Path) -> Result<()> {
    match fs::remove_dir_all(rollback_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| {
            format!(
                "failed to remove sensitive transaction rollback directory {}",
                rollback_dir.display()
            )
        }),
    }
}

/// Scrub any retained inline engram preimages (`engram_rollbacks` / `merged_preimages`)
/// from legacy Round-3 terminal transaction journals inside `~/.constant/brain/transactions/`
/// during `constant purge` so historical cognitive content cannot survive purge (P1-34).
pub(crate) fn scrub_legacy_transaction_engram_preimages(constant_home: &Path) -> Result<usize> {
    let tx_root = constant_home.join("brain").join("transactions");
    if !tx_root.is_dir() {
        return Ok(0);
    }
    #[cfg(unix)]
    {
        let _dir_fd = crate::brain::archive::open_dir_fd_contained(&tx_root, None, false)?;
    }
    let mut scrubbed = 0usize;
    for entry in fs::read_dir(&tx_root)? {
        let entry = entry?;
        let tx_dir = entry.path();
        if fs::symlink_metadata(&tx_dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            continue;
        }
        let jpath = tx_dir.join("journal.json");
        if !jpath.is_file() {
            continue;
        }
        let raw = read_regular_bounded_no_follow(&jpath, MAX_JOURNAL_BYTES as u64)?;
        let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            continue;
        };
        let is_terminal = matches!(
            val.get("state").and_then(serde_json::Value::as_str),
            Some("CLEANED" | "ROLLED_BACK")
        );
        if !is_terminal {
            continue;
        }
        let mut changed = false;
        if let Some(arr) = val
            .get_mut("engram_rollbacks")
            .and_then(serde_json::Value::as_array_mut)
            && !arr.is_empty()
        {
            arr.clear();
            changed = true;
        }
        if changed {
            let out = serde_json::to_vec(&val)?;
            write_atomic_file_mode(&jpath, &out, 0o600, true)?;
            scrubbed += 1;
        }
        let ev_path = tx_dir.join("journal.events.jsonl");
        if ev_path.is_file() {
            let ev_raw = read_regular_bounded_no_follow(&ev_path, MAX_JOURNAL_BYTES as u64)?;
            let ev_text = String::from_utf8_lossy(&ev_raw);
            if ev_text.contains("merged_preimages") {
                let mut filtered = Vec::new();
                for line in ev_text.lines() {
                    if line.contains("merged_preimages") {
                        filtered.push(
                            "{\"ev\":\"engrams_mutated\",\"mutation_id\":\"scrubbed\",\"inserted_ids\":[]}"
                                .to_string(),
                        );
                    } else {
                        filtered.push(line.to_string());
                    }
                }
                let rewritten = format!("{}\n", filtered.join("\n"));
                write_atomic_file_mode(&ev_path, rewritten.as_bytes(), 0o600, true)?;
                scrubbed += 1;
            }
        }
    }
    Ok(scrubbed)
}

fn is_shared_ledger_path(target: &Path, constant_home: &Path) -> bool {
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !matches!(name, "trail.jsonl" | "engrams.jsonl" | "tombstones.jsonl") {
        return false;
    }
    target.parent().is_some_and(|p| {
        p == constant_home || fs::canonicalize(p).ok() == fs::canonicalize(constant_home).ok()
    })
}

/// Clean up any orphaned decrypted staging directories left under
/// `~/.constant/brain/staging/` by an interrupted unpack process (`P1-34` & `P2-04`).
/// Must only be invoked while holding `BrainTxLock` (or offline recovery), passing
/// `active_transfer_id` when an unpack is currently using its own staging directory.
fn cleanup_orphaned_staging_dirs(
    constant_home: &Path,
    active_transfer_id: Option<&str>,
) -> Result<usize> {
    let staging_root = constant_home.join("brain").join("staging");
    let meta = match fs::symlink_metadata(&staging_root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to stat brain staging dir {}",
                    staging_root.display()
                )
            });
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked brain staging directory {}",
            staging_root.display()
        );
    }
    if !meta.is_dir() {
        return Ok(0);
    }
    #[cfg(unix)]
    {
        let _dir_fd = crate::brain::archive::open_dir_fd_contained(&staging_root, None, false)?;
    }
    let mut cleaned = 0usize;
    for entry in fs::read_dir(&staging_root).with_context(|| {
        format!(
            "failed to scan brain staging dir {}",
            staging_root.display()
        )
    })? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(active) = active_transfer_id
            && name.to_str() == Some(active)
        {
            continue;
        }
        let path = entry.path();
        let emeta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat staging entry {}", path.display()))?;
        if emeta.file_type().is_symlink() || !emeta.is_dir() {
            unlink_in_dir_fd(&path)?;
        } else {
            // Skip dry-run staging dirs currently held by an active concurrent dry-run process!
            #[cfg(unix)]
            if name.to_str().is_some_and(|n| n.starts_with("dryrun-"))
                && path.join(".active.lock").is_file()
            {
                use std::os::unix::io::AsRawFd;
                if let Ok(lf) =
                    crate::brain::archive::open_lock_file_contained(&path, ".active.lock")
                {
                    let rc = unsafe { libc::flock(lf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                    if rc != 0 {
                        continue;
                    }
                }
            }
            remove_rollback_dir_strict(&path)?;
        }
        cleaned += 1;
    }
    Ok(cleaned)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwapArtifactKind {
    Absent,
    /// Transaction-owned un-exchanged staging object `B`.
    OurStaging {
        dev_ino: (u64, u64),
    },
    /// Expected preimage `A` displaced during exchange.
    ExpectedPreimage {
        dev_ino: (u64, u64),
    },
    /// Unexpected 3rd-party object `C` (must NEVER be unlinked or overwritten by backup `A`!).
    UnexpectedDisplaced {
        dev_ino: (u64, u64),
    },
}

fn is_journaled_swap_or_quarantine_name(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.') && (n.contains(".swap-") || n.contains(".quarantine-")))
}

/// Strictly identify an unsupported-FS fallback quarantine sibling (`.<pfx>.quarantine-<uuid>`)
/// by terminal UUID suffix (`R30` P1-03), mirroring `alembic::is_codex_fallback_quarantine_name`
/// so a destination whose own filename contains `.quarantine-` (e.g. `notes.quarantine-old.md`)
/// NEVER misclassifies its primary `.swap-<uuid>` as a fallback!
fn is_fallback_quarantine_sibling_name(p: &Path) -> bool {
    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.starts_with('.')
            && n.rsplit_once(".quarantine-")
                .is_some_and(|(_, suffix)| Uuid::parse_str(suffix).is_ok())
    })
}

/// Classify a journaled `.swap-*` / `.quarantine-*` sibling by actual on-disk inode + digest
/// (`R7-P0-01` & `R8-P0-02`) so recovery NEVER blindly unlinks an unexpected 3rd-party displaced
/// object `C` — even if `C` is a distinct inode carrying the same bytes as preimage `A`!
fn classify_swap_artifact(
    swap_path: &Path,
    staging_dev_ino: Option<(u64, u64)>,
    replacement_sha256: &str,
    expected_displaced_sha256: Option<&str>,
    expected_displaced_dev_ino: Option<(u64, u64)>,
) -> Result<SwapArtifactKind> {
    let meta = match fs::symlink_metadata(swap_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SwapArtifactKind::Absent),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to stat swap artifact {}", swap_path.display()));
        }
    };
    #[cfg(unix)]
    let meta_dev_ino = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    #[cfg(not(unix))]
    let meta_dev_ino = (0u64, 0u64);

    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(SwapArtifactKind::UnexpectedDisplaced {
            dev_ino: meta_dev_ino,
        });
    }
    // R9-01 & R18 Finding #7: Stream-hash with 2-pass confirmation + post-hash `fstat` stability +
    // fresh parent/leaf `fstatat` up to `MAX_DRY_MASTER_BYTES` so same-tick overwrites of
    // already-read leading blocks NEVER misclassify an edited shared inode as `ExpectedPreimage`!
    let (sha, st) = stat_and_hash_regular_file_stable_no_follow(swap_path, MAX_DRY_MASTER_BYTES)?;
    let actual_dev_ino = st.map(|(d, i, _, _, _)| (d, i)).unwrap_or(meta_dev_ino);
    if staging_dev_ino.is_some_and(|exp| exp == actual_dev_ino)
        && sha.eq_ignore_ascii_case(replacement_sha256)
    {
        return Ok(SwapArtifactKind::OurStaging {
            dev_ino: actual_dev_ino,
        });
    }
    if expected_displaced_sha256.is_some_and(|exp| sha.eq_ignore_ascii_case(exp))
        && expected_displaced_dev_ino.is_none_or(|exp| exp == actual_dev_ino)
    {
        return Ok(SwapArtifactKind::ExpectedPreimage {
            dev_ino: actual_dev_ino,
        });
    }
    Ok(SwapArtifactKind::UnexpectedDisplaced {
        dev_ino: actual_dev_ino,
    })
}

/// Fail-closed completeness check for ownership & direction metadata (`R9-03`, `R10-03`) BEFORE
/// any recovery mutation runs, so historical Round-8 or incomplete `v4` journals can NEVER
/// perform inode-only regular-file deletion or silently default ambiguous swap direction / identity.
fn validate_recovery_record_completeness(
    journal: &TransactionJournal,
    cleanup_qus: &[TxQuarantineUnlink],
    tx_dir: &Path,
) -> Result<()> {
    let is_rollback_journal = !matches!(
        journal.state,
        TxState::Committed | TxState::Cleaned | TxState::RolledBack
    );
    if journal.bindings_backup_path.is_some() {
        bail!(
            "incomplete transaction {} ({}) specifies legacy unverified `bindings_backup_path`; refusing legacy recovery field in v4 and preserving {} for manual inspection (R15 Blocker #4)",
            journal.transfer_id,
            journal.schema,
            tx_dir.display()
        );
    }
    let mut seen_quarantine_paths: BTreeMap<String, (&TxQuarantineUnlink, String)> =
        BTreeMap::new();
    for qu in journal.quarantine_unlinks.iter().chain(cleanup_qus.iter()) {
        validate_quarantine_same_parent(
            Path::new(&qu.target_path),
            Path::new(&qu.quarantine_path),
        )
        .with_context(|| {
            format!(
                "incomplete transaction {} ({}) contains invalid quarantine path relationship; preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                tx_dir.display()
            )
        })?;
        validate_tx_quarantine_kind_and_sha(
            qu,
            &format!(
                "incomplete transaction {} ({}) preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                tx_dir.display()
            ),
        )?;
        validate_quarantine_state_fields(
            qu.detach_state,
            qu.detached_dev_ino,
            Some(qu.expected_dev_ino),
            &format!(
                "incomplete transaction {} ({}) quarantine {}",
                journal.transfer_id, journal.schema, qu.quarantine_path
            ),
        )?;
        let norm_q = normalize_quarantine_key_path(Path::new(&qu.quarantine_path))?;
        let norm_t = normalize_quarantine_key_path(Path::new(&qu.target_path))?;
        if let Some((prev, prev_norm_t)) = seen_quarantine_paths.get(&norm_q) {
            if *prev_norm_t != norm_t
                || prev.expected_dev_ino != qu.expected_dev_ino
                || prev.expected_sha256 != qu.expected_sha256
                || prev.is_symlink != qu.is_symlink
                || prev.expected_symlink_target_sha256 != qu.expected_symlink_target_sha256
                || prev.pre_unlink_guarded != qu.pre_unlink_guarded
                || prev.strict_pre_unlink_fenced != qu.strict_pre_unlink_fenced
                || prev.detach_state != qu.detach_state
                || prev.detached_dev_ino != qu.detached_dev_ino
            {
                bail!(
                    "incomplete transaction {} ({}) contains conflicting duplicate quarantine_path {} (normalized {}); refusing recovery and preserving {} for manual inspection (R32 P1-02 / R36 P1-04)",
                    journal.transfer_id,
                    journal.schema,
                    qu.quarantine_path,
                    norm_q,
                    tx_dir.display()
                );
            }
        } else {
            seen_quarantine_paths.insert(norm_q, (qu, norm_t));
        }
    }
    for rs in &journal.rollback_swaps {
        if !is_hex_sha256(&rs.replacement_sha256) {
            bail!(
                "incomplete transaction {} ({}) contains a swap/quarantine record for {} with invalid replacement SHA-256; refusing ambiguous recovery and preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                rs.target_path,
                tx_dir.display()
            );
        }
        if !rs
            .expected_displaced_sha256
            .as_deref()
            .is_some_and(is_hex_sha256)
        {
            bail!(
                "incomplete transaction {} ({}) contains a swap/quarantine record for {} without valid 64-hex expected displaced SHA-256; refusing ambiguous recovery and preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                rs.target_path,
                tx_dir.display()
            );
        }
        let (Some(dir), Some(is_rb), Some(_is_fb)) =
            (rs.direction, rs.is_rollback_op, rs.is_fallback_quarantine)
        else {
            bail!(
                "incomplete transaction {} ({}) contains a swap/quarantine record for {} missing explicit direction/rollback/fallback metadata; refusing ambiguous recovery and preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                rs.target_path,
                tx_dir.display()
            );
        };
        if is_rb != (dir == SwapDirection::Rollback) {
            bail!(
                "inconsistent transaction {} ({}) swap/quarantine record for {} (`direction`={dir:?} contradicts `is_rollback_op`={is_rb}); refusing recovery and preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                rs.target_path,
                tx_dir.display()
            );
        }
        #[cfg(unix)]
        if rs.staging_dev_ino.is_none() || rs.expected_displaced_dev_ino.is_none() {
            bail!(
                "incomplete transaction {} ({}) contains a swap/quarantine record for {} without explicit staging/displaced `(dev, ino)` identities; refusing ambiguous recovery and preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                rs.target_path,
                tx_dir.display()
            );
        }
    }
    for op in &journal.ops {
        if op.swap_path.is_some() {
            if !is_hex_sha256(&op.proposed_native_sha256)
                || !op
                    .expected_preimage_sha256
                    .as_deref()
                    .is_some_and(is_hex_sha256)
            {
                bail!(
                    "incomplete transaction {} ({}) contains an op swap record for {} without valid 64-hex proposed/preimage digests; refusing ambiguous recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    op.dest_path,
                    tx_dir.display()
                );
            }
            #[cfg(unix)]
            if op.staging_dev_ino.is_none() || op.expected_preimage_dev_ino.is_none() {
                bail!(
                    "incomplete transaction {} ({}) contains an op swap record for {} without explicit staging/preimage `(dev, ino)` identities; refusing ambiguous recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    op.dest_path,
                    tx_dir.display()
                );
            }
            #[cfg(unix)]
            if is_rollback_journal && !op.create_only && op.original_mode.is_none() {
                bail!(
                    "incomplete transaction {} ({}) contains a replacement swap record for {} without recorded Unix `original_mode`; refusing permission-losing recovery and preserving {} for manual inspection (R14 Blocker #2)",
                    journal.transfer_id,
                    journal.schema,
                    op.dest_path,
                    tx_dir.display()
                );
            }
        }
        if (op.completed || op.in_progress) && !op.refused {
            if !is_hex_sha256(&op.proposed_native_sha256) {
                bail!(
                    "incomplete transaction {} ({}) contains a {} op for {} without a valid 64-hex proposed digest; refusing unverified recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    if op.create_only {
                        "create-only"
                    } else {
                        "replacement"
                    },
                    op.dest_path,
                    tx_dir.display()
                );
            }
            #[cfg(unix)]
            if op.staging_dev_ino.is_none()
                && !{
                    #[cfg(test)]
                    {
                        TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO.get()
                    }
                    #[cfg(not(test))]
                    {
                        false
                    }
                }
            {
                bail!(
                    "incomplete transaction {} ({}) contains a {} op for {} without explicit Unix `staging_dev_ino` identity; refusing unverified recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    if op.create_only {
                        "create-only"
                    } else {
                        "replacement"
                    },
                    op.dest_path,
                    tx_dir.display()
                );
            }
            if is_rollback_journal && !op.create_only {
                if op.backup_path.is_none() && op.swap_path.is_none() {
                    bail!(
                        "incomplete transaction {} ({}) contains an active/completed replacement op for {} without `backup_path` or `swap_path`; refusing incomplete rollback and preserving {} for manual inspection (R14 Blocker #6)",
                        journal.transfer_id,
                        journal.schema,
                        op.dest_path,
                        tx_dir.display()
                    );
                }
                if op.backup_path.is_some()
                    && !op
                        .expected_preimage_sha256
                        .as_deref()
                        .is_some_and(is_hex_sha256)
                {
                    bail!(
                        "incomplete transaction {} ({}) contains a backup-backed replacement op for {} without valid 64-hex `expected_preimage_sha256`; refusing unverified backup reinstall and preserving {} for manual inspection (R15 Blocker #4)",
                        journal.transfer_id,
                        journal.schema,
                        op.dest_path,
                        tx_dir.display()
                    );
                }
                #[cfg(unix)]
                if op.original_mode.is_none()
                    && !{
                        #[cfg(test)]
                        {
                            TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO.get()
                        }
                        #[cfg(not(test))]
                        {
                            false
                        }
                    }
                {
                    bail!(
                        "incomplete transaction {} ({}) contains a recoverable replacement op for {} without recorded Unix `original_mode`; refusing permission-guessing rollback and preserving {} for manual inspection (R15 Blocker #4)",
                        journal.transfer_id,
                        journal.schema,
                        op.dest_path,
                        tx_dir.display()
                    );
                }
            }
        }
    }
    for sb in &journal.state_backups {
        if sb.backup_path.is_some() && !sb.backup_sha256.as_deref().is_some_and(is_hex_sha256) {
            bail!(
                "incomplete transaction {} ({}) contains a state backup for {} without valid 64-hex `backup_sha256`; refusing unverified backup record and preserving {} for manual inspection (R16 Blocker #4)",
                journal.transfer_id,
                journal.schema,
                sb.target_path,
                tx_dir.display()
            );
        }
        if let Some(ref wsha) = sb.written_sha256 {
            if !is_hex_sha256(wsha) {
                bail!(
                    "incomplete transaction {} ({}) contains a state-file mutation record for {} without a valid 64-hex digest; refusing unverified recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    sb.target_path,
                    tx_dir.display()
                );
            }
            #[cfg(unix)]
            if sb.staging_dev_ino.is_none() {
                bail!(
                    "incomplete transaction {} ({}) contains a state-file mutation record for {} without explicit Unix `staging_dev_ino` identity; refusing unverified recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    sb.target_path,
                    tx_dir.display()
                );
            }
        }
        for v in &sb.published_versions {
            if !is_hex_sha256(&v.written_sha256) {
                bail!(
                    "incomplete transaction {} ({}) contains a state-file published version for {} without a valid 64-hex digest; refusing unverified recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    sb.target_path,
                    tx_dir.display()
                );
            }
            #[cfg(unix)]
            if v.staging_dev_ino.is_none() {
                bail!(
                    "incomplete transaction {} ({}) contains a state-file published version for {} without explicit Unix `staging_dev_ino` identity; refusing unverified recovery and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    sb.target_path,
                    tx_dir.display()
                );
            }
        }
    }
    for snap in &journal.created_vault_snapshots {
        if snap.published {
            if !is_hex_sha256(&snap.expected_sha256) {
                bail!(
                    "incomplete transaction {} ({}) contains a published vault snapshot record for {} without a valid 64-hex digest; refusing unverified removal and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    snap.path,
                    tx_dir.display()
                );
            }
            #[cfg(unix)]
            if snap.staging_dev_ino.is_none() {
                bail!(
                    "incomplete transaction {} ({}) contains a published vault snapshot record for {} without explicit Unix `staging_dev_ino` identity; refusing unverified removal and preserving {} for manual inspection",
                    journal.transfer_id,
                    journal.schema,
                    snap.path,
                    tx_dir.display()
                );
            }
        }
    }
    #[cfg(unix)]
    for sl in &journal.created_skill_links {
        if sl.published && sl.staging_dev_ino.is_none() {
            bail!(
                "incomplete transaction {} ({}) contains a published skill-link record for {} without explicit Unix `staging_dev_ino` identity; refusing unverified removal and preserving {} for manual inspection",
                journal.transfer_id,
                journal.schema,
                sl.path,
                tx_dir.display()
            );
        }
    }
    Ok(())
}

/// Strict `symlink_metadata` wrapper: returns `Ok(None)` ONLY on `ErrorKind::NotFound` and
/// propagates `EACCES` or other OS errors loudly instead of treating inaccessible destinations
/// as absent (`R10-01` & Blocker #5).
pub(crate) fn symlink_metadata_opt_strict(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("failed to stat {}", path.display())),
    }
}

fn is_staging_swap_or_tmp_name(path: &Path) -> bool {
    !is_fallback_quarantine_sibling_name(path)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.') && (n.contains(".tmp-") || n.contains(".swap-")))
}

#[allow(clippy::too_many_arguments)]
fn record_quarantine_phase_to_journal(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    target_path: &Path,
    quarantine_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    is_symlink: bool,
    expected_symlink_target_sha256: Option<&str>,
    phase: QuarantineDetachPhase,
) -> Result<()> {
    let ev = match phase {
        QuarantineDetachPhase::BeforeDetach => {
            TxJournalEvent::QuarantineUnlinkIntent(TxQuarantineUnlink {
                target_path: target_path.display().to_string(),
                quarantine_path: quarantine_path.display().to_string(),
                expected_dev_ino,
                expected_sha256: expected_sha256.map(str::to_string),
                is_symlink: Some(is_symlink),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: expected_symlink_target_sha256.map(str::to_string),
            })
        }
        QuarantineDetachPhase::DetachSucceeded { detached_dev_ino } => {
            TxJournalEvent::QuarantineDetachOutcome {
                target_path: target_path.display().to_string(),
                quarantine_path: quarantine_path.display().to_string(),
                expected_dev_ino,
                state: QuarantineDetachState::DetachedGuarded,
                detached_dev_ino: Some(detached_dev_ino),
            }
        }
        QuarantineDetachPhase::PreUnlink { detached_dev_ino } => {
            TxJournalEvent::QuarantineDetachOutcome {
                target_path: target_path.display().to_string(),
                quarantine_path: quarantine_path.display().to_string(),
                expected_dev_ino,
                state: QuarantineDetachState::Unlinking,
                detached_dev_ino: Some(detached_dev_ino),
            }
        }
        QuarantineDetachPhase::DetachFailed => TxJournalEvent::QuarantineDetachOutcome {
            target_path: target_path.display().to_string(),
            quarantine_path: quarantine_path.display().to_string(),
            expected_dev_ino,
            state: QuarantineDetachState::Failed,
            detached_dev_ino: None,
        },
        QuarantineDetachPhase::Disposed => TxJournalEvent::QuarantineDetachOutcome {
            target_path: target_path.display().to_string(),
            quarantine_path: quarantine_path.display().to_string(),
            expected_dev_ino,
            state: QuarantineDetachState::Disposed,
            detached_dev_ino: None,
        },
    };
    journal.append_event(constant_home, ev)
}

#[allow(clippy::too_many_arguments)]
fn record_quarantine_phase_to_cleanup_wal(
    tx_dir: &Path,
    target_path: &Path,
    quarantine_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    is_symlink: bool,
    expected_symlink_target_sha256: Option<&str>,
    phase: QuarantineDetachPhase,
) -> Result<()> {
    let (detach_state, detached_dev_ino) = match phase {
        QuarantineDetachPhase::BeforeDetach => (None, None),
        QuarantineDetachPhase::DetachSucceeded { detached_dev_ino } => (
            Some(QuarantineDetachState::DetachedGuarded),
            Some(detached_dev_ino),
        ),
        QuarantineDetachPhase::PreUnlink { detached_dev_ino } => (
            Some(QuarantineDetachState::Unlinking),
            Some(detached_dev_ino),
        ),
        QuarantineDetachPhase::DetachFailed => (Some(QuarantineDetachState::Failed), None),
        QuarantineDetachPhase::Disposed => (Some(QuarantineDetachState::Disposed), None),
    };
    validate_quarantine_same_parent(target_path, quarantine_path)?;
    validate_quarantine_state_fields(
        detach_state,
        detached_dev_ino,
        Some(expected_dev_ino),
        "terminal cleanup WAL append",
    )?;
    append_terminal_cleanup_unlink_wal(
        tx_dir,
        &TxQuarantineUnlink {
            target_path: target_path.display().to_string(),
            quarantine_path: quarantine_path.display().to_string(),
            expected_dev_ino,
            expected_sha256: expected_sha256.map(str::to_string),
            is_symlink: Some(is_symlink),
            detach_state,
            detached_dev_ino,
            pre_unlink_guarded: true,
            strict_pre_unlink_fenced: true,
            expected_symlink_target_sha256: expected_symlink_target_sha256.map(str::to_string),
        },
    )
}

/// Remove a file only if its live `(dev, ino)` AND (when regular) content SHA-256 still match,
/// journaling the quarantine `.rm-*` sibling into `journal.events.jsonl` BEFORE `renameat`
/// (`P0-08`, `R7-P0-01`, `R8-P0-02`).
fn unlink_owned_with_journal_wal(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
) -> Result<bool> {
    unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
        path,
        expected_dev_ino,
        expected_sha256,
        |q_path, phase| {
            record_quarantine_phase_to_journal(
                journal,
                constant_home,
                path,
                q_path,
                expected_dev_ino,
                expected_sha256,
                expected_sha256.is_none(),
                None,
                phase,
            )
        },
    )
}

/// Remove a symlink only if its live `(dev, ino)` AND raw link-target SHA-256 still match,
/// persisting `expected_symlink_target_sha256` on the `BeforeDetach` intent (`R36` P1-02).
fn unlink_symlink_owned_with_journal_wal(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_target_sha256: &str,
) -> Result<bool> {
    unlink_symlink_if_dev_ino_and_target_sha_with_wal_phases(
        path,
        expected_dev_ino,
        expected_target_sha256,
        |q_path, phase| {
            record_quarantine_phase_to_journal(
                journal,
                constant_home,
                path,
                q_path,
                expected_dev_ino,
                None,
                true,
                Some(expected_target_sha256),
                phase,
            )
        },
    )
}

/// Append one post-terminal cleanup `.rm-*` intent line into `tx_dir/journal.cleanup.jsonl`
/// strictly via `open_dir_fd_contained` + `O_NOFOLLOW | O_APPEND`, verifying regular file +
/// UID + `nlink == 1` (`R8-P0-03`). Because terminal recovery intentionally skips historical
/// `journal.events.jsonl`, `journal.cleanup.jsonl` provides an independently replayable WAL
/// for post-terminal cleanup operations!
fn append_terminal_cleanup_unlink_wal(tx_dir: &Path, qu: &TxQuarantineUnlink) -> Result<()> {
    use std::io::Write;
    let mut line = serde_json::to_vec(qu)?;
    line.push(b'\n');

    #[cfg(unix)]
    let (mut file, existed_before) = {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_fd = crate::brain::archive::open_dir_fd_contained(tx_dir, Some(0o700), true)?;
        let log_name = CString::new("journal.cleanup.jsonl").unwrap();
        let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
        let existed = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                log_name.as_ptr(),
                &mut st_before,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                log_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!("refusing symlinked cleanup WAL under {}", tx_dir.display());
            }
            return Err(err)
                .with_context(|| format!("failed to open cleanup WAL under {}", tx_dir.display()));
        }
        let f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to fstat cleanup WAL under {}", tx_dir.display())
            });
        }
        if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing non-regular cleanup WAL under {}",
                tx_dir.display()
            );
        }
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && f_st.st_uid != euid {
            bail!(
                "refusing cleanup WAL under {} owned by uid {} (expected {})",
                tx_dir.display(),
                f_st.st_uid,
                euid
            );
        }
        #[allow(clippy::unnecessary_cast)]
        if (f_st.st_nlink as u64) != 1 {
            bail!(
                "refusing hard-linked cleanup WAL under {} (nlink={})",
                tx_dir.display(),
                f_st.st_nlink
            );
        }
        (f, existed)
    };

    #[cfg(not(unix))]
    let (mut file, existed_before) = {
        create_private_dir_0700(tx_dir)?;
        let log_path = tx_dir.join("journal.cleanup.jsonl");
        let existed = log_path.exists();
        let f = fs::OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("failed to open cleanup WAL {}", log_path.display()))?;
        (f, existed)
    };

    ensure_wal_fd_ends_with_newline_if_nonempty(
        &file,
        &format!("terminal cleanup WAL under {}", tx_dir.display()),
    )?;
    let current_len = file
        .metadata()
        .with_context(|| format!("failed to stat cleanup WAL under {}", tx_dir.display()))?
        .len();
    if current_len.saturating_add(line.len() as u64) > MAX_JOURNAL_BYTES as u64 {
        bail!(
            "terminal cleanup WAL under {} exceeds hard recovery limit ({MAX_JOURNAL_BYTES} bytes)",
            tx_dir.display()
        );
    }
    file.write_all(&line)?;
    file.sync_all()?;
    if !existed_before {
        fsync_dir_strict(tx_dir)?;
    }
    Ok(())
}

/// Parse `tx_dir/journal.cleanup.jsonl` strictly READ-ONLY in memory, returning both the decoded
/// records and any repaired tail bytes to write ONLY AFTER all schema & completeness validations
/// have passed (`R8-P0-03`, `R10-03`, Blocker #6).
fn parse_cleanup_wal_readonly(tx_dir: &Path) -> Result<(Vec<TxQuarantineUnlink>, Option<Vec<u8>>)> {
    let log_path = tx_dir.join("journal.cleanup.jsonl");
    match fs::symlink_metadata(&log_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(e) => {
            return Err(e).with_context(|| format!("failed to stat {}", log_path.display()));
        }
        Ok(_) => {}
    }
    let raw =
        read_regular_owned_single_link_bounded_no_follow(&log_path, MAX_JOURNAL_BYTES as u64)?;
    let ends_with_nl = raw.ends_with(b"\n");
    let chunks: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    let last_idx = chunks.len().saturating_sub(1);
    let mut parsed: Vec<TxQuarantineUnlink> = Vec::new();
    let mut valid_complete_lines: Vec<String> = Vec::new();
    let mut needs_tail_repair = false;
    for (idx, chunk) in chunks.iter().enumerate() {
        if chunk.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let is_partial_tail = !ends_with_nl && idx == last_idx;
        let line_str = match std::str::from_utf8(chunk) {
            Ok(s) => s.trim(),
            Err(e) => {
                if is_partial_tail {
                    needs_tail_repair = true;
                    continue;
                }
                bail!(
                    "non-UTF-8 interior cleanup WAL line {} in {}: {e}",
                    idx + 1,
                    log_path.display()
                );
            }
        };
        match serde_json::from_str::<TxQuarantineUnlink>(line_str) {
            Ok(qu) => {
                validate_quarantine_same_parent(
                    Path::new(&qu.target_path),
                    Path::new(&qu.quarantine_path),
                )
                .with_context(|| {
                    format!(
                        "invalid cleanup WAL line {} in {}",
                        idx + 1,
                        log_path.display()
                    )
                })?;
                validate_tx_quarantine_kind_and_sha(
                    &qu,
                    &format!("cleanup WAL line {} in {}", idx + 1, log_path.display()),
                )?;
                validate_quarantine_state_fields(
                    qu.detach_state,
                    qu.detached_dev_ino,
                    Some(qu.expected_dev_ino),
                    &format!("cleanup WAL line {} in {}", idx + 1, log_path.display()),
                )?;
                let norm_q = normalize_quarantine_key_path(Path::new(&qu.quarantine_path))?;
                let norm_t = normalize_quarantine_key_path(Path::new(&qu.target_path))?;
                let mut found_idx = None;
                for (i, e) in parsed.iter().enumerate() {
                    if normalize_quarantine_key_path(Path::new(&e.quarantine_path))? == norm_q {
                        found_idx = Some(i);
                        break;
                    }
                }
                if let Some(i) = found_idx {
                    let existing = &mut parsed[i];
                    let norm_et = normalize_quarantine_key_path(Path::new(&existing.target_path))?;
                    if norm_et != norm_t
                        || existing.expected_dev_ino != qu.expected_dev_ino
                        || existing.expected_sha256 != qu.expected_sha256
                        || existing.is_symlink != qu.is_symlink
                        || existing.expected_symlink_target_sha256
                            != qu.expected_symlink_target_sha256
                    {
                        bail!(
                            "conflicting duplicate quarantine_path {} at cleanup WAL line {} in {} (R32 P1-02 / R36 P1-02)",
                            qu.quarantine_path,
                            idx + 1,
                            log_path.display()
                        );
                    }
                    // R36 P1-04 / R37 P0-02: Order-independent conservative combination matching Codex WAL!
                    existing.pre_unlink_guarded &= qu.pre_unlink_guarded;
                    existing.strict_pre_unlink_fenced &= qu.strict_pre_unlink_fenced;
                    if let Some(next_state) = qu.detach_state {
                        let (new_s, new_id) = apply_quarantine_state_transition(
                            existing.detach_state,
                            existing.detached_dev_ino,
                            next_state,
                            qu.detached_dev_ino,
                            Some(existing.expected_dev_ino),
                            &format!("cleanup WAL line {} in {}", idx + 1, log_path.display()),
                        )?;
                        existing.detach_state = Some(new_s);
                        existing.detached_dev_ino = new_id;
                    }
                } else {
                    if qu.detach_state.is_some() {
                        bail!(
                            "orphan cleanup WAL outcome for {} without prior BeforeDetach intent at line {} in {} (R32 P1-02)",
                            qu.quarantine_path,
                            idx + 1,
                            log_path.display()
                        );
                    }
                    parsed.push(qu);
                }
                valid_complete_lines.push(line_str.to_string());
                if is_partial_tail {
                    needs_tail_repair = true;
                }
            }
            Err(e) => {
                if is_partial_tail {
                    needs_tail_repair = true;
                } else {
                    bail!(
                        "corrupted cleanup WAL line {} in {}: {e}",
                        idx + 1,
                        log_path.display()
                    );
                }
            }
        }
    }
    let repaired = if needs_tail_repair {
        Some(if valid_complete_lines.is_empty() {
            Vec::new()
        } else {
            format!("{}\n", valid_complete_lines.join("\n")).into_bytes()
        })
    } else {
        None
    };
    Ok((parsed, repaired))
}

fn write_repaired_cleanup_wal_if_needed(tx_dir: &Path, repaired: Option<&[u8]>) -> Result<()> {
    if let Some(bytes) = repaired {
        write_atomic_file_mode(&tx_dir.join("journal.cleanup.jsonl"), bytes, 0o600, true)?;
    }
    Ok(())
}

/// Remove a file during terminal cleanup only if its `(dev, ino)` AND content SHA-256 still match,
/// journaling the `.rm-*` sibling into the replayable `journal.cleanup.jsonl` BEFORE `renameat`
/// (`R8-P0-02` & `R8-P0-03`).
fn unlink_owned_with_cleanup_wal(
    tx_dir: &Path,
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
) -> Result<bool> {
    unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
        path,
        expected_dev_ino,
        expected_sha256,
        |q_path, phase| {
            record_quarantine_phase_to_cleanup_wal(
                tx_dir,
                path,
                q_path,
                expected_dev_ino,
                expected_sha256,
                expected_sha256.is_none(),
                None,
                phase,
            )
        },
    )
}

/// Verify that an owned private recovery artifact (`path`) AND its deterministic `.iso` companion
/// are actually absent after an unlink attempt (`R12` Blocker #4, `R15`–`R17` Blocker #5).
///
/// Always checks BOTH `path` AND `{path}.iso` regardless of `removed`, and fails closed if EITHER
/// remains on disk AND:
/// - still shares `(dev, ino)` with live `dest_path`, OR
/// - still has `(dev, ino) == expected_dev_ino` (EVEN IF content drifted OR `dest_path` was
///   independently replaced, so an edited multi-link owned staging inode can NEVER retire
///   `rollback_swaps` or reach `ROLLED_BACK`!).
fn ensure_owned_alias_removed(
    _removed: bool,
    path: &Path,
    dest_path: Option<&Path>,
    expected_dev_ino: (u64, u64),
    _expected_sha: Option<&str>,
) -> Result<()> {
    let dest_id = if let Some(dp) = dest_path {
        if let Some(dm) = symlink_metadata_opt_strict(dp)?
            && !dm.file_type().is_symlink()
            && dm.is_file()
        {
            stat_dev_ino_no_follow_strict(dp)?
        } else {
            None
        }
    } else {
        None
    };
    let check_candidate = |cand: &Path| -> Result<()> {
        let Some(meta) = symlink_metadata_opt_strict(cand)? else {
            return Ok(());
        };
        if !meta.file_type().is_symlink() && meta.is_file() {
            let cur_id = stat_dev_ino_no_follow_strict(cand)?;
            let aliases_dest = cur_id.is_some() && dest_id == cur_id;
            let matches_expected_inode = cur_id == Some(expected_dev_ino);
            if aliases_dest || matches_expected_inode {
                bail!(
                    "owned recovery artifact {} was not removed (still aliases destination or holds recorded inode with unresolved extra link / conflict); refusing to retire recovery metadata (R17 Blocker #5)",
                    cand.display()
                );
            }
        }
        Ok(())
    };
    check_candidate(path)?;
    if let Some(iso) = iso_sibling_path_for(path)
        && iso != path
    {
        check_candidate(&iso)?;
    }
    Ok(())
}

/// Fail closed if a private recovery alias (`alias_path`) STILL shares the exact same regular
/// inode as `dest_path` after `unlink_same_inode_private_alias_if_nlink2` declined (meaning
/// `st_nlink >= 3`, e.g. an edited 3-link `.swap-*` alias — `R17` Blocker #5 Repro B)!
/// Never rename such an alias into `.recovered-conflict-*` and retire metadata while `dest_path`
/// remains hard-linked!
fn refuse_if_alias_still_shares_dest_inode(alias_path: &Path, dest_path: &Path) -> Result<()> {
    let Some(am) = symlink_metadata_opt_strict(alias_path)? else {
        return Ok(());
    };
    let Some(dm) = symlink_metadata_opt_strict(dest_path)? else {
        return Ok(());
    };
    if !am.file_type().is_symlink() && am.is_file() && !dm.file_type().is_symlink() && dm.is_file()
    {
        let a_id = stat_dev_ino_no_follow_strict(alias_path)?;
        let d_id = stat_dev_ino_no_follow_strict(dest_path)?;
        if a_id.is_some() && a_id == d_id {
            bail!(
                "private recovery alias {} still shares the exact same inode as destination {} (unexpected st_nlink >= 3); refusing to rename into conflict file or retire recovery metadata (R17 Blocker #5)",
                alias_path.display(),
                dest_path.display()
            );
        }
    }
    Ok(())
}

/// Re-probe `dest` after `SwapBackOutcome::PreservedConflict` (`R12` Blocker #3, `R28` P0-04):
/// require affirmative proof that `dest` is a PRESENT regular non-symlink file differing from
/// unchanged transaction-owned `B` (`(expected_dest_dev_ino, expected_dest_sha)`); fail closed if
/// `dest` is absent, non-regular, or still holds owned `B`, refusing to mark `ROLLED_BACK`!
fn verify_dest_drifted_after_swap_conflict(
    dest: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
) -> Result<()> {
    let Some(m) = symlink_metadata_opt_strict(dest)? else {
        bail!(
            "rollback swap-back for {} preserved conflict while destination is absent; preserving backups and refusing to mark ROLLED_BACK (R28 P0-04)",
            dest.display()
        );
    };
    if m.file_type().is_symlink() || !m.is_file() {
        bail!(
            "rollback swap-back for {} preserved conflict while destination is non-regular; preserving backups and refusing to mark ROLLED_BACK (R28 P0-04)",
            dest.display()
        );
    }
    let (after_sha, after_stat) =
        stat_and_hash_regular_file_stable_no_follow(dest, MAX_DRY_MASTER_BYTES)?;
    let after_id = after_stat.map(|(d, i, _, _, _)| (d, i));
    let still_owned = after_sha.eq_ignore_ascii_case(expected_dest_sha)
        && expected_dest_dev_ino.is_none_or(|exp| after_id == Some(exp));
    if still_owned {
        bail!(
            "rollback swap-back for {} preserved conflict while unchanged transaction-owned file remains installed (e.g. extra hard link); refusing to mark ROLLED_BACK (R12 Blocker #3)",
            dest.display()
        );
    }
    Ok(())
}

/// Look up the recorded restoration mode for a transaction target (`op.original_mode` for native
/// files; `Some(0o600)` for Constant-owned state files) so `ExpectedPreimage` swap-back and
/// hard-link alias cleanup strictly restore original permissions after an `fchmod(0o400)` barrier
/// crash (`R14` Blocker #2).
fn restore_mode_for_target(journal: &TransactionJournal, target_path: &str) -> Option<u32> {
    if let Some(m) = journal
        .ops
        .iter()
        .rev()
        .find(|op| op.dest_path == target_path && op.original_mode.is_some())
        .and_then(|op| op.original_mode)
    {
        return Some(m);
    }
    if journal
        .state_backups
        .iter()
        .any(|sb| sb.target_path == target_path)
    {
        return Some(0o600);
    }
    None
}

/// Single-observation check (`R14` Blocker #4, `R27` §3.3): returns `Ok(true)` ONLY when
/// `target` on disk is a PRESENT, verified regular non-symlink file whose stable `(sha, dev_ino)`
/// does NOT match ANY transaction-owned publication recorded in `journal.ops` or
/// `journal.state_backups`. Returns `Ok(false)` when `target` is absent, non-regular, or still
/// holds a transaction-owned publication (eliminating the two-observation presence/ownership race
/// that could falsely add an absent destination to `preserved_unexpected_dests`!).
fn dest_has_verified_independent_live_file(
    journal: &TransactionJournal,
    target: &Path,
) -> Result<bool> {
    let Some(meta) = symlink_metadata_opt_strict(target)? else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    let (cur_sha, cur_stat) =
        match stat_and_hash_regular_file_stable_no_follow(target, MAX_DRY_MASTER_BYTES) {
            Ok(v) => v,
            Err(e) => {
                let is_not_found = e
                    .chain()
                    .filter_map(|c| c.downcast_ref::<std::io::Error>())
                    .any(|ioe| ioe.kind() == std::io::ErrorKind::NotFound);
                if is_not_found {
                    return Ok(false);
                }
                return Err(e);
            }
        };
    let target_str = target.display().to_string();
    let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
    for op in &journal.ops {
        if op.dest_path != target_str || op.refused || (!op.completed && !op.in_progress) {
            continue;
        }
        #[cfg(unix)]
        let matches = cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
            && op
                .staging_dev_ino
                .is_some_and(|exp_id| cur_dev_ino == Some(exp_id));
        #[cfg(not(unix))]
        let matches = cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
            && op
                .staging_dev_ino
                .map_or(op.completed, |exp_id| cur_dev_ino == Some(exp_id));
        if matches {
            return Ok(false);
        }
    }
    for sb in &journal.state_backups {
        if sb.target_path != target_str {
            continue;
        }
        let mut versions = sb.published_versions.clone();
        if let Some(ref wsha) = sb.written_sha256 {
            versions.push(TxStateVersion {
                written_sha256: wsha.clone(),
                staging_dev_ino: sb.staging_dev_ino,
            });
        }
        for v in &versions {
            #[cfg(unix)]
            let matches = cur_sha.eq_ignore_ascii_case(&v.written_sha256)
                && v.staging_dev_ino
                    .is_some_and(|exp_id| cur_dev_ino == Some(exp_id));
            #[cfg(not(unix))]
            let matches = cur_sha.eq_ignore_ascii_case(&v.written_sha256)
                && v.staging_dev_ino
                    .is_none_or(|exp_id| cur_dev_ino == Some(exp_id));
            if matches {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Reconcile ONE journaled forward swap/quarantine sibling for `dest` during rollback (`R7-P0-01`,
/// `R8-P0-01`, `R8-P0-02`, `R9-04`, `R12` Blocker #3/#4, `R14` Blocker #2/#5). Returns `Ok(true)`
/// if `dest` was already restored/reconciled (so backup-`A` overwrite MUST be skipped!), or
/// `Ok(false)` if normal backup-`A` rollback should still inspect `dest`.
#[allow(clippy::too_many_arguments)]
fn reconcile_swap_sibling_during_rollback(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    dest: &Path,
    swap_path: &Path,
    staging_dev_ino: Option<(u64, u64)>,
    replacement_sha256: &str,
    expected_displaced_sha256: Option<&str>,
    expected_displaced_dev_ino: Option<(u64, u64)>,
    restore_mode: Option<u32>,
    dest_is_ours: bool,
    dest_exists: bool,
    allow_restore_expected_into_absent_dest: bool,
    allow_unexpected_swap_back: bool,
    tracked_dispositions: Option<&std::cell::RefCell<VerifiedDisplacedSwaps>>,
) -> Result<bool> {
    if !is_journaled_swap_or_quarantine_name(swap_path) {
        return Ok(false);
    }
    let transfer_id = journal.transfer_id.clone();
    let tx_dir = TransactionJournal::dir(constant_home, &transfer_id);
    // R21 §2.5 & R29 P0-A: Conflict alias recognition MUST precede content-dependent
    // classification AND persist durable disposition inside the primitive strictly before unlinking!
    if let Some(cur_ino) = stat_dev_ino_no_follow_strict(swap_path)?
        && unlink_interrupted_conflict_alias_if_preserved_with_disposition(
            dest,
            swap_path,
            &transfer_id,
            cur_ino,
            || {
                append_and_track_verified_displaced_swap(
                    &tx_dir,
                    tracked_dispositions,
                    VerifiedDisplacedSwapRecord {
                        target_path: dest.display().to_string(),
                        swap_path: swap_path.display().to_string(),
                        staging_dev_ino,
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )
            },
        )?
    {
        return Ok(false);
    }
    match classify_swap_artifact(
        swap_path,
        staging_dev_ino,
        replacement_sha256,
        expected_displaced_sha256,
        expected_displaced_dev_ino,
    )? {
        SwapArtifactKind::Absent => Ok(false),
        SwapArtifactKind::OurStaging { dev_ino } => {
            // R28 P0-02 / R29 P0-A: Persist durable disposition STRICTLY BEFORE unlinking our
            // staging swap sibling AND update the in-memory disposition view!
            append_and_track_verified_displaced_swap(
                &tx_dir,
                tracked_dispositions,
                VerifiedDisplacedSwapRecord {
                    target_path: dest.display().to_string(),
                    swap_path: swap_path.display().to_string(),
                    staging_dev_ino: staging_dev_ino.or(Some(dev_ino)),
                    observed_displaced_dev_ino: None,
                    preimage_verified: false,
                },
            )?;
            let removed = unlink_owned_with_journal_wal(
                journal,
                constant_home,
                swap_path,
                dev_ino,
                Some(replacement_sha256),
            )?;
            ensure_owned_alias_removed(
                removed,
                swap_path,
                Some(dest),
                dev_ino,
                Some(replacement_sha256),
            )?;
            Ok(false)
        }
        SwapArtifactKind::ExpectedPreimage { dev_ino } => {
            // R21/R25 §2.7 & §3.4: Persist destination-bound pending-mode restoration intent
            // strictly BEFORE moving or unlinking ANY frozen (`0400`) preimage sibling (even when
            // `dest` still holds `B` or is vacant!) so a crash or concurrent extra hard link
            // (`SkippedMultiLink`) during swap-back NEVER loses original permission restoration!
            if let (Some(orig_m), Some(exp_sha)) = (restore_mode, expected_displaced_sha256) {
                maybe_record_pending_mode_restore_for_frozen_source(
                    &tx_dir, swap_path, dest, dev_ino, exp_sha, orig_m,
                )?;
            }
            if dest_is_ours || (!dest_exists && allow_restore_expected_into_absent_dest) {
                let outcome = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                    dest,
                    swap_path,
                    staging_dev_ino,
                    replacement_sha256,
                    dev_ino,
                    expected_displaced_sha256,
                    restore_mode.and_then(|m| expected_displaced_sha256.map(|s| (s, m))),
                    &transfer_id,
                    |rm_path, exp_id, phase| {
                        record_quarantine_phase_to_journal(
                            journal,
                            constant_home,
                            dest,
                            rm_path,
                            exp_id,
                            Some(replacement_sha256),
                            false,
                            None,
                            phase,
                        )
                    },
                    || {
                        append_and_track_verified_displaced_swap(
                            &tx_dir,
                            tracked_dispositions,
                            VerifiedDisplacedSwapRecord {
                                target_path: dest.display().to_string(),
                                swap_path: swap_path.display().to_string(),
                                staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )?;
                if outcome == SwapBackOutcome::PreservedConflict {
                    verify_dest_drifted_after_swap_conflict(
                        dest,
                        staging_dev_ino,
                        replacement_sha256,
                    )?;
                }
                Ok(true)
            } else {
                // R27 §3.1 / R29 P0-A: Persist durable exchange disposition STRICTLY BEFORE
                // unlinking the verified displaced preimage at `swap_path` (inside both the
                // restored-alias helper AND before owned unlink) and update in-memory view!
                if let Some(exp_sha) = expected_displaced_sha256 {
                    let _ = unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                        swap_path,
                        dest,
                        dev_ino,
                        exp_sha,
                        restore_mode,
                        || {
                            append_and_track_verified_displaced_swap(
                                &tx_dir,
                                tracked_dispositions,
                                VerifiedDisplacedSwapRecord {
                                    target_path: dest.display().to_string(),
                                    swap_path: swap_path.display().to_string(),
                                    staging_dev_ino,
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?;
                }
                append_and_track_verified_displaced_swap(
                    &tx_dir,
                    tracked_dispositions,
                    VerifiedDisplacedSwapRecord {
                        target_path: dest.display().to_string(),
                        swap_path: swap_path.display().to_string(),
                        staging_dev_ino,
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )?;
                let removed = unlink_owned_with_journal_wal(
                    journal,
                    constant_home,
                    swap_path,
                    dev_ino,
                    expected_displaced_sha256,
                )?;
                ensure_owned_alias_removed(
                    removed,
                    swap_path,
                    Some(dest),
                    dev_ino,
                    expected_displaced_sha256,
                )?;
                Ok(false)
            }
        }
        SwapArtifactKind::UnexpectedDisplaced { dev_ino } => {
            // CRITICAL (`R7-P0-01`, `R14` Blocker #5, `R20` Blocker #5, `R29` P0-A): `swap_path`
            // holds an unexpected 3rd-party object `C`! Every swap-vacating primitive persists
            // durable disposition STRICTLY BEFORE unlinking/retiring `swap_path` and revalidates!
            if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                dest,
                swap_path,
                &transfer_id,
                dev_ino,
                || {
                    append_and_track_verified_displaced_swap(
                        &tx_dir,
                        tracked_dispositions,
                        VerifiedDisplacedSwapRecord {
                            target_path: dest.display().to_string(),
                            swap_path: swap_path.display().to_string(),
                            staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            )? {
                return Ok(false);
            }
            if unlink_same_inode_private_alias_if_nlink2_with_disposition(
                swap_path,
                dest,
                Some(dev_ino),
                || {
                    append_and_track_verified_displaced_swap(
                        &tx_dir,
                        tracked_dispositions,
                        VerifiedDisplacedSwapRecord {
                            target_path: dest.display().to_string(),
                            swap_path: swap_path.display().to_string(),
                            staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            )? {
                return Ok(true);
            }
            refuse_if_alias_still_shares_dest_inode(swap_path, dest)?;
            let unexpected_disp = tracked_dispositions
                .map(|td| {
                    td.borrow().classify_unexpected_occupant(
                        &dest.display().to_string(),
                        &swap_path.display().to_string(),
                        staging_dev_ino,
                        expected_displaced_dev_ino,
                        dev_ino,
                    )
                })
                .unwrap_or(SwapUnexpectedDisposition::Unobserved);
            if allow_unexpected_swap_back && dest_is_ours {
                match unexpected_disp {
                    SwapUnexpectedDisposition::AffirmativelyObserved => {
                        // R25/R27 §3.1–3.2 / R33 P0-01: ONLY swap back an unexpected occupant `C`
                        // when durable post-exchange provenance AFFIRMATIVELY proves `dev_ino` was
                        // displaced from `dest` by this `RENAME_SWAP` AND `dest` is strictly
                        // occupied by our exact `staging_dev_ino`!
                        let outcome =
                            swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
                                dest,
                                swap_path,
                                staging_dev_ino,
                                replacement_sha256,
                                dev_ino,
                                None,
                                &transfer_id,
                                |rm_path, exp_id, phase| {
                                    record_quarantine_phase_to_journal(
                                        journal,
                                        constant_home,
                                        dest,
                                        rm_path,
                                        exp_id,
                                        Some(replacement_sha256),
                                        false,
                                        None,
                                        phase,
                                    )
                                },
                                || {
                                    append_and_track_verified_displaced_swap(
                                        &tx_dir,
                                        tracked_dispositions,
                                        VerifiedDisplacedSwapRecord {
                                            target_path: dest.display().to_string(),
                                            swap_path: swap_path.display().to_string(),
                                            staging_dev_ino,
                                            observed_displaced_dev_ino: None,
        preimage_verified: false,
                                        },
                                    )
                                },
                            )?;
                        if outcome == SwapBackOutcome::PreservedConflict {
                            verify_dest_drifted_after_swap_conflict(
                                dest,
                                staging_dev_ino,
                                replacement_sha256,
                            )?;
                            return Ok(false);
                        }
                        Ok(true)
                    }
                    SwapUnexpectedDisposition::Contradicted => {
                        let _ = preserve_unexpected_displaced_noreplace_with_disposition(
                            dest,
                            swap_path,
                            &transfer_id,
                            Some(dev_ino),
                            || {
                                append_and_track_verified_displaced_swap(
                                    &tx_dir,
                                    tracked_dispositions,
                                    VerifiedDisplacedSwapRecord {
                                        target_path: dest.display().to_string(),
                                        swap_path: swap_path.display().to_string(),
                                        staging_dev_ino,
                                        observed_displaced_dev_ino: None,
                                        preimage_verified: false,
                                    },
                                )
                            },
                        )?;
                        Ok(false)
                    }
                    SwapUnexpectedDisposition::Unobserved => {
                        // R33 P0-01: Native exchange interrupted BEFORE durable observation +
                        // unexpected occupant at `swap_path`: cannot distinguish displaced writer
                        // from an unrelated post-exchange replacement `X`! Fail closed preserving
                        // `dest`, `swap_path`, preimage backup, and `Applying` journal untouched!
                        bail!(
                            "unobserved exchange swap sibling {} holds unexpected occupant {:?} while destination {} holds staged mutation without durable post-exchange observation; refusing unverified promotion and preserving destination, swap sibling, backup, and Applying journal (R33 P0-01)",
                            swap_path.display(),
                            dev_ino,
                            dest.display()
                        );
                    }
                }
            } else {
                // R25 §3.2 & R29 P0-A: Non-exchange fallback staging occupant `C` (or vacant/drifted
                // `dest`): persist durable disposition BEFORE preserving `C` non-replacing!
                let _ = preserve_unexpected_displaced_noreplace_with_disposition(
                    dest,
                    swap_path,
                    &transfer_id,
                    Some(dev_ino),
                    || {
                        append_and_track_verified_displaced_swap(
                            &tx_dir,
                            tracked_dispositions,
                            VerifiedDisplacedSwapRecord {
                                target_path: dest.display().to_string(),
                                swap_path: swap_path.display().to_string(),
                                staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )?;
                Ok(false)
            }
        }
    }
}

/// Reconcile ALL forward AND restoration hard-link aliases (`.tmp-*`, `.swap-*`, `.quarantine-*`,
/// `.rm-*`) whose destination ALREADY holds the exact same `(dev, ino)` (`R10-01`, `R12` Blocker
/// #4, `R14` Blocker #2/#5, `R21` §2.7), persisting explicit durable pending-mode restoration
/// intent BEFORE dropping any frozen preimage alias!
fn reconcile_all_hardlink_aliases(
    constant_home: &Path,
    tx_dir: &Path,
    journal: &mut TransactionJournal,
    extra_qus: &mut [TxQuarantineUnlink],
    journal_is_terminal: bool,
) -> Result<()> {
    for op in &journal.ops {
        let dest = Path::new(&op.dest_path);
        if op.create_only
            && let (Some(sp), Some(exp_id)) = (op.staging_path.as_deref(), op.staging_dev_ino)
        {
            let p = Path::new(sp);
            let created_mode = op.original_mode.unwrap_or(0o600);
            maybe_record_pending_mode_restore_for_iso(
                tx_dir,
                p,
                &[(exp_id, op.proposed_native_sha256.as_str(), created_mode)],
            )?;
            recover_interrupted_iso_sibling_if_owned(
                p,
                exp_id,
                &[(exp_id, op.proposed_native_sha256.as_str(), created_mode)],
            )?;
            maybe_record_pending_mode_restore_for_alias(
                tx_dir,
                p,
                dest,
                exp_id,
                &op.proposed_native_sha256,
                created_mode,
            )?;
            let removed = unlink_staging_hardlink_if_owned_with_mode(
                p,
                Some(dest),
                exp_id,
                &op.proposed_native_sha256,
                Some(created_mode),
            )?;
            ensure_owned_alias_removed(
                removed,
                p,
                Some(dest),
                exp_id,
                Some(&op.proposed_native_sha256),
            )?;
        } else if !op.create_only
            && let Some(sp) = op.swap_path.as_deref()
        {
            let p = Path::new(sp);
            let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
            if let (Some(pre_id), Some(pre_sha), Some(orig_m)) = (
                op.expected_preimage_dev_ino,
                op.expected_preimage_sha256.as_deref(),
                op.original_mode,
            ) {
                iso_modes.push((pre_id, pre_sha, orig_m));
            }
            if let Some(st_id) = op.staging_dev_ino {
                iso_modes.push((
                    st_id,
                    op.proposed_native_sha256.as_str(),
                    op.original_mode.unwrap_or(0o600),
                ));
            }
            maybe_record_pending_mode_restore_for_iso(tx_dir, p, &iso_modes)?;
            recover_interrupted_iso_sibling(p, &iso_modes)?;
            if let Some(exp_id) = op.staging_dev_ino
                && is_staging_swap_or_tmp_name(p)
            {
                let st_mode = op.original_mode.unwrap_or(0o600);
                maybe_record_pending_mode_restore_for_alias(
                    tx_dir,
                    p,
                    dest,
                    exp_id,
                    &op.proposed_native_sha256,
                    st_mode,
                )?;
                // R28 P0-02 / R29 P0-A: Persist durable disposition strictly INSIDE the primitive
                // immediately before unlinking any journaled swap/quarantine staging sibling!
                let removed = if is_journaled_swap_or_quarantine_name(p) {
                    unlink_staging_hardlink_if_owned_with_mode_and_disposition(
                        p,
                        Some(dest),
                        exp_id,
                        &op.proposed_native_sha256,
                        Some(st_mode),
                        || {
                            append_verified_displaced_swap_wal(
                                tx_dir,
                                &VerifiedDisplacedSwapRecord {
                                    target_path: op.dest_path.clone(),
                                    swap_path: p.display().to_string(),
                                    staging_dev_ino: Some(exp_id),
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?
                } else {
                    unlink_staging_hardlink_if_owned_with_mode(
                        p,
                        Some(dest),
                        exp_id,
                        &op.proposed_native_sha256,
                        Some(st_mode),
                    )?
                };
                if !is_journaled_swap_or_quarantine_name(p) {
                    ensure_owned_alias_removed(
                        removed,
                        p,
                        Some(dest),
                        exp_id,
                        Some(&op.proposed_native_sha256),
                    )?;
                }
            }
            if let (Some(pre_id), Some(pre_sha)) = (
                op.expected_preimage_dev_ino,
                op.expected_preimage_sha256.as_deref(),
            ) && is_journaled_swap_or_quarantine_name(p)
            {
                if let Some(orig_m) = op.original_mode {
                    maybe_record_pending_mode_restore_for_alias(
                        tx_dir, p, dest, pre_id, pre_sha, orig_m,
                    )?;
                }
                let _ = unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                    p,
                    dest,
                    pre_id,
                    pre_sha,
                    op.original_mode,
                    || {
                        append_verified_displaced_swap_wal(
                            tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: op.dest_path.clone(),
                                swap_path: p.display().to_string(),
                                staging_dev_ino: op.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )?;
            }
            if is_journaled_swap_or_quarantine_name(p) {
                let _ = unlink_same_inode_private_alias_if_nlink2_with_disposition(
                    p,
                    dest,
                    None,
                    || {
                        append_verified_displaced_swap_wal(
                            tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: op.dest_path.clone(),
                                swap_path: p.display().to_string(),
                                staging_dev_ino: op.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )?;
            }
        }
    }
    for rs in &journal.rollback_swaps {
        let p = Path::new(&rs.swap_path);
        let dest = Path::new(&rs.target_path);
        let target_restore_mode = restore_mode_for_target(journal, &rs.target_path);
        let repl_mode = if rs.direction == Some(SwapDirection::Rollback) {
            target_restore_mode
        } else {
            None
        };
        let disp_mode = if rs.direction == Some(SwapDirection::Forward) {
            target_restore_mode
        } else {
            None
        };
        let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
        if let (Some(id), Some(m)) = (rs.staging_dev_ino, repl_mode.or(Some(0o600))) {
            iso_modes.push((id, rs.replacement_sha256.as_str(), m));
        }
        if let (Some(id), Some(dsha), Some(m)) = (
            rs.expected_displaced_dev_ino,
            rs.expected_displaced_sha256.as_deref(),
            disp_mode.or(Some(0o600)),
        ) {
            iso_modes.push((id, dsha, m));
        }
        maybe_record_pending_mode_restore_for_iso(tx_dir, p, &iso_modes)?;
        recover_interrupted_iso_sibling(p, &iso_modes)?;
        let mut removed_tmp = false;
        if let Some(exp_id) = rs.staging_dev_ino {
            // R22 §2.7: Persist explicit pending-mode intent BEFORE removing ANY frozen
            // rollback-direction staging alias (including `.swap-*` and `.tmp-*`!) and restore
            // `repl_mode` immediately after unlinking!
            if let Some(orig_m) = repl_mode {
                maybe_record_pending_mode_restore_for_alias(
                    tx_dir,
                    p,
                    dest,
                    exp_id,
                    &rs.replacement_sha256,
                    orig_m,
                )?;
            }
            if is_staging_swap_or_tmp_name(p) {
                removed_tmp = if is_journaled_swap_or_quarantine_name(p) {
                    unlink_staging_hardlink_if_owned_with_mode_and_disposition(
                        p,
                        Some(dest),
                        exp_id,
                        &rs.replacement_sha256,
                        repl_mode,
                        || {
                            append_verified_displaced_swap_wal(
                                tx_dir,
                                &VerifiedDisplacedSwapRecord {
                                    target_path: rs.target_path.clone(),
                                    swap_path: rs.swap_path.clone(),
                                    staging_dev_ino: Some(exp_id),
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?
                } else {
                    unlink_staging_hardlink_if_owned_with_mode(
                        p,
                        Some(dest),
                        exp_id,
                        &rs.replacement_sha256,
                        repl_mode,
                    )?
                };
            } else if is_journaled_swap_or_quarantine_name(p) {
                let _ = unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                    p,
                    dest,
                    exp_id,
                    &rs.replacement_sha256,
                    repl_mode,
                    || {
                        append_verified_displaced_swap_wal(
                            tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: Some(exp_id),
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )?;
            }
        }
        if let (Some(disp_id), Some(disp_sha)) = (
            rs.expected_displaced_dev_ino,
            rs.expected_displaced_sha256.as_deref(),
        ) && is_journaled_swap_or_quarantine_name(p)
        {
            if let Some(orig_m) = disp_mode {
                maybe_record_pending_mode_restore_for_alias(
                    tx_dir, p, dest, disp_id, disp_sha, orig_m,
                )?;
            }
            let _ = unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                p,
                dest,
                disp_id,
                disp_sha,
                disp_mode,
                || {
                    append_verified_displaced_swap_wal(
                        tx_dir,
                        &VerifiedDisplacedSwapRecord {
                            target_path: rs.target_path.clone(),
                            swap_path: rs.swap_path.clone(),
                            staging_dev_ino: rs.staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            )?;
        }
        if is_staging_swap_or_tmp_name(p) || is_journaled_swap_or_quarantine_name(p) {
            removed_tmp |=
                unlink_same_inode_private_alias_if_nlink2_with_disposition(p, dest, None, || {
                    if is_journaled_swap_or_quarantine_name(p) {
                        append_verified_displaced_swap_wal(
                            tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )?;
                    }
                    Ok(())
                })?;
        }
        // R15–R17 Blocker #5: Step 0.5 and terminal swap reconciliation skip `.tmp-*` names!
        // Require affirmative removal or verified absence of every recorded `.tmp-*` restoration
        // staging alias (AND its `.iso` companion!), failing closed if it still aliases `dest`
        // OR holds `expected_dev_ino` (even after in-place content drift or `dest` replacement)!
        if is_staging_swap_or_tmp_name(p)
            && !is_journaled_swap_or_quarantine_name(p)
            && let Some(exp_id) = rs.staging_dev_ino
        {
            ensure_owned_alias_removed(
                removed_tmp,
                p,
                Some(dest),
                exp_id,
                Some(&rs.replacement_sha256),
            )?;
        }
    }
    for snap in &journal.created_vault_snapshots {
        if let (Some(sp), Some(exp_id)) = (snap.staging_path.as_deref(), snap.staging_dev_ino) {
            let p = Path::new(sp);
            let dest = Path::new(&snap.path);
            maybe_record_pending_mode_restore_for_iso(
                tx_dir,
                p,
                &[(exp_id, snap.expected_sha256.as_str(), 0o600)],
            )?;
            recover_interrupted_iso_sibling_if_owned(
                p,
                exp_id,
                &[(exp_id, snap.expected_sha256.as_str(), 0o600)],
            )?;
            maybe_record_pending_mode_restore_for_alias(
                tx_dir,
                p,
                dest,
                exp_id,
                &snap.expected_sha256,
                0o600,
            )?;
            let removed = unlink_staging_hardlink_if_owned_with_mode(
                p,
                Some(dest),
                exp_id,
                &snap.expected_sha256,
                Some(0o600),
            )?;
            ensure_owned_alias_removed(
                removed,
                p,
                Some(dest),
                exp_id,
                Some(&snap.expected_sha256),
            )?;
        }
    }
    for sl in &journal.created_skill_links {
        if let (Some(sp), Some(exp_id)) = (sl.staging_path.as_deref(), sl.staging_dev_ino) {
            let exp_target_sha = sha256::hex_bytes(sl.expected_target.as_bytes());
            let _ = crate::brain::archive::unlink_owned_symlink_staging_if_present_with_target_sha(
                Path::new(sp),
                Path::new(&sl.path),
                exp_id,
                Some(&exp_target_sha),
            )?;
        }
    }
    let journal_qus_snap = journal.quarantine_unlinks.clone();
    let extra_qus_snap = extra_qus.to_vec();
    let combined_qus: Vec<(bool, usize, TxQuarantineUnlink)> = journal_qus_snap
        .into_iter()
        .enumerate()
        .map(|(i, q)| (false, i, q))
        .chain(
            extra_qus_snap
                .into_iter()
                .enumerate()
                .map(|(i, q)| (true, i, q)),
        )
        .collect();
    for (is_cleanup, q_idx, qu) in combined_qus {
        if matches!(
            qu.detach_state,
            Some(QuarantineDetachState::Failed | QuarantineDetachState::Disposed)
        ) {
            continue;
        }
        let qp = Path::new(&qu.quarantine_path);
        let qdest = Path::new(&qu.target_path);
        let qmode = restore_mode_for_target(journal, &qu.target_path).unwrap_or(0o600);
        // Single authoritative inode identity (`R32` P0-04 / P1-01 / `R33` P0-04 / P0-06):
        // ONLY touch `.rm-*`/`.rm-*.iso`/`.rm-*.iso2` entries that positively hold `owned_id`!
        let owned_id = match qu.detach_state {
            Some(
                QuarantineDetachState::Detached
                | QuarantineDetachState::DetachedGuarded
                | QuarantineDetachState::Unlinking,
            ) => qu.detached_dev_ino.unwrap_or(qu.expected_dev_ino),
            _ => qu.expected_dev_ino,
        };
        let q_hints: Vec<((u64, u64), &str, u32)> = qu
            .expected_sha256
            .as_deref()
            .map(|sha| vec![(owned_id, sha, qmode)])
            .unwrap_or_default();
        let iso_opt = iso_sibling_path_for(qp);
        let iso2_opt = iso2_sibling_path_for(qp);
        let qp_id = stat_dev_ino_no_follow_strict(qp)?;
        let iso_id = match iso_opt.as_deref() {
            Some(ip) if ip != qp => stat_dev_ino_no_follow_strict(ip)?,
            _ => None,
        };
        let iso2_id = match iso2_opt.as_deref() {
            Some(ip2) if ip2 != qp => stat_dev_ino_no_follow_strict(ip2)?,
            _ => None,
        };
        // R35 P1-02 / R34 P1-04: Validate declared disk kind (`is_symlink`) on EVERY owned
        // quarantine or companion entry STRICTLY BEFORE calling `recover_interrupted_iso_sibling_if_owned`
        // or removing ANY alias so a symlink-declared record on a regular-file alias pair NEVER
        // mutates `.iso` before being rejected!
        let declared_is_symlink = qu.is_symlink.unwrap_or(false);
        for (cand_path, cand_id) in [
            (Some(qp), qp_id),
            (iso_opt.as_deref(), iso_id),
            (iso2_opt.as_deref(), iso2_id),
        ] {
            if let (Some(cp), Some(cid)) = (cand_path, cand_id)
                && cid == owned_id
            {
                let meta = fs::symlink_metadata(cp).with_context(|| {
                    format!(
                        "failed reading metadata for owned quarantine entry {} before alias reconciliation (R35 P1-02)",
                        cp.display()
                    )
                })?;
                let disk_is_symlink = meta.file_type().is_symlink();
                let disk_is_regular = meta.file_type().is_file();
                if declared_is_symlink && !disk_is_symlink {
                    bail!(
                        "quarantine record for {} declared is_symlink=true, but owned disk entry {} is not a symlink; refusing alias/iso mutation (R34 P1-04 / R35 P1-02)",
                        qdest.display(),
                        cp.display()
                    );
                }
                if !declared_is_symlink && !disk_is_regular {
                    bail!(
                        "quarantine record for {} declared is_symlink=false, but owned disk entry {} is not a regular file; refusing alias/iso mutation (R34 P1-04 / R35 P1-02)",
                        qdest.display(),
                        cp.display()
                    );
                }
            }
        }
        if !declared_is_symlink && iso_id == Some(owned_id) && qp_id.is_none_or(|a| a == owned_id) {
            maybe_record_pending_mode_restore_for_iso(tx_dir, qp, &q_hints)?;
            recover_interrupted_iso_sibling_if_owned(qp, owned_id, &q_hints)?;
        }
        if let Some(exp_sha) = qu.expected_sha256.as_deref() {
            let mut alias_candidates: Vec<&Path> = Vec::with_capacity(3);
            // Order `qp` FIRST so a verified 3-link `(qdest, qp, iso2/iso)` arrangement drops the
            // isolation companion (`3 -> 2`) and then `qp` (`2 -> 1`) cleanly (`R33` P1-01)!
            if stat_dev_ino_no_follow_strict(qp)? == Some(owned_id) {
                alias_candidates.push(qp);
            }
            if iso2_id == Some(owned_id)
                && let Some(ip2) = iso2_opt.as_deref()
            {
                alias_candidates.push(ip2);
            }
            if iso_id == Some(owned_id)
                && let Some(ip) = iso_opt.as_deref()
            {
                alias_candidates.push(ip);
            }
            let mut unlinked_any = false;
            let mut cur_detach_state = qu.detach_state;
            for cand in alias_candidates {
                maybe_record_pending_mode_restore_for_alias(
                    tx_dir, cand, qdest, owned_id, exp_sha, qmode,
                )?;
                #[cfg(all(test, unix))]
                if TEST_ABORT_AFTER_PENDING_MODE_INTENT_ONCE.replace(false) {
                    bail!(
                        "simulated crash immediately after persisting pending-mode intent and before alias unlink for {} (R26 §6 #9)",
                        cand.display()
                    );
                }
                if unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                    cand,
                    qdest,
                    owned_id,
                    exp_sha,
                    Some(qmode),
                    || {
                        // R34 P1-01 / R35 P0-04: Durably establish `Unlinking` (`PreUnlink`,
                        // advancing `None -> DetachedGuarded -> Unlinking` or existing detached /
                        // legacy state -> `Unlinking`) STRICTLY BEFORE removing ANY 3-link
                        // companion or final 2-link alias! This guarantees BOTH:
                        // 1. Restart after mid-retirement crash never wedges on foreign `.iso`, AND
                        // 2. If the surviving target is later deleted and the inode is reused at
                        //    `qp`, recovery sees `Unlinking` (`may_have_unlinked_before_crash ==
                        //    true`) and refuses promoting the reused inode (`R35` P0-04)!
                        if cur_detach_state.is_none() {
                            if is_cleanup {
                                record_quarantine_phase_to_cleanup_wal(
                                    tx_dir,
                                    qdest,
                                    qp,
                                    qu.expected_dev_ino,
                                    qu.expected_sha256.as_deref(),
                                    qu.is_symlink.unwrap_or(false),
                                    qu.expected_symlink_target_sha256.as_deref(),
                                    QuarantineDetachPhase::DetachSucceeded {
                                        detached_dev_ino: owned_id,
                                    },
                                )?;
                                if let Some(entry) = extra_qus.get_mut(q_idx) {
                                    entry.detach_state =
                                        Some(QuarantineDetachState::DetachedGuarded);
                                    entry.detached_dev_ino = Some(owned_id);
                                }
                            } else if !journal_is_terminal {
                                record_quarantine_phase_to_journal(
                                    journal,
                                    constant_home,
                                    qdest,
                                    qp,
                                    qu.expected_dev_ino,
                                    qu.expected_sha256.as_deref(),
                                    qu.is_symlink.unwrap_or(false),
                                    qu.expected_symlink_target_sha256.as_deref(),
                                    QuarantineDetachPhase::DetachSucceeded {
                                        detached_dev_ino: owned_id,
                                    },
                                )?;
                            } else if let Some(entry) = journal.quarantine_unlinks.get_mut(q_idx) {
                                let (s1, id1) = apply_quarantine_state_transition(
                                    entry.detach_state,
                                    entry.detached_dev_ino,
                                    QuarantineDetachState::DetachedGuarded,
                                    Some(owned_id),
                                    Some(entry.expected_dev_ino),
                                    "terminal journal alias detach",
                                )?;
                                entry.detach_state = Some(s1);
                                entry.detached_dev_ino = id1;
                                journal.save(constant_home)?;
                            }
                            cur_detach_state = Some(QuarantineDetachState::DetachedGuarded);
                        }
                        if cur_detach_state != Some(QuarantineDetachState::Unlinking) {
                            if is_cleanup {
                                record_quarantine_phase_to_cleanup_wal(
                                    tx_dir,
                                    qdest,
                                    qp,
                                    qu.expected_dev_ino,
                                    qu.expected_sha256.as_deref(),
                                    qu.is_symlink.unwrap_or(false),
                                    qu.expected_symlink_target_sha256.as_deref(),
                                    QuarantineDetachPhase::PreUnlink {
                                        detached_dev_ino: owned_id,
                                    },
                                )?;
                                if let Some(entry) = extra_qus.get_mut(q_idx) {
                                    entry.detach_state = Some(QuarantineDetachState::Unlinking);
                                    entry.detached_dev_ino = Some(owned_id);
                                }
                            } else if !journal_is_terminal {
                                record_quarantine_phase_to_journal(
                                    journal,
                                    constant_home,
                                    qdest,
                                    qp,
                                    qu.expected_dev_ino,
                                    qu.expected_sha256.as_deref(),
                                    qu.is_symlink.unwrap_or(false),
                                    qu.expected_symlink_target_sha256.as_deref(),
                                    QuarantineDetachPhase::PreUnlink {
                                        detached_dev_ino: owned_id,
                                    },
                                )?;
                            } else if let Some(entry) = journal.quarantine_unlinks.get_mut(q_idx) {
                                let (s1, id1) = apply_quarantine_state_transition(
                                    entry.detach_state,
                                    entry.detached_dev_ino,
                                    QuarantineDetachState::Unlinking,
                                    Some(owned_id),
                                    Some(entry.expected_dev_ino),
                                    "terminal journal alias pre-unlink",
                                )?;
                                entry.detach_state = Some(s1);
                                entry.detached_dev_ino = id1;
                                journal.save(constant_home)?;
                            }
                            cur_detach_state = Some(QuarantineDetachState::Unlinking);
                        }
                        if is_journaled_swap_or_quarantine_name(qp) {
                            append_verified_displaced_swap_wal(
                                tx_dir,
                                &VerifiedDisplacedSwapRecord {
                                    target_path: qu.target_path.clone(),
                                    swap_path: qu.quarantine_path.clone(),
                                    staging_dev_ino: Some(owned_id),
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )?;
                        }
                        Ok(())
                    },
                )? {
                    unlinked_any = true;
                    break;
                }
            }
            // R33 P1-01 / P0-06 / R34 P1-01: Durably record `Disposed` strictly AFTER alias unlink
            // + dir sync (with `DetachedGuarded` already durable before unlink!).
            if unlinked_any {
                #[cfg(all(test, unix))]
                if TEST_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.replace(false) {
                    bail!(
                        "simulated crash immediately after unlinking alias for {} and before persisting Disposed (R34 P1-01)",
                        qp.display()
                    );
                }
                if is_cleanup {
                    if cur_detach_state.is_none() {
                        record_quarantine_phase_to_cleanup_wal(
                            tx_dir,
                            qdest,
                            qp,
                            qu.expected_dev_ino,
                            qu.expected_sha256.as_deref(),
                            qu.is_symlink.unwrap_or(false),
                            qu.expected_symlink_target_sha256.as_deref(),
                            QuarantineDetachPhase::DetachSucceeded {
                                detached_dev_ino: owned_id,
                            },
                        )?;
                    }
                    record_quarantine_phase_to_cleanup_wal(
                        tx_dir,
                        qdest,
                        qp,
                        qu.expected_dev_ino,
                        qu.expected_sha256.as_deref(),
                        qu.is_symlink.unwrap_or(false),
                        qu.expected_symlink_target_sha256.as_deref(),
                        QuarantineDetachPhase::Disposed,
                    )?;
                    if let Some(entry) = extra_qus.get_mut(q_idx) {
                        entry.detach_state = Some(QuarantineDetachState::Disposed);
                        entry.detached_dev_ino = Some(owned_id);
                    }
                } else if !journal_is_terminal {
                    if cur_detach_state.is_none() {
                        record_quarantine_phase_to_journal(
                            journal,
                            constant_home,
                            qdest,
                            qp,
                            qu.expected_dev_ino,
                            qu.expected_sha256.as_deref(),
                            qu.is_symlink.unwrap_or(false),
                            qu.expected_symlink_target_sha256.as_deref(),
                            QuarantineDetachPhase::DetachSucceeded {
                                detached_dev_ino: owned_id,
                            },
                        )?;
                    }
                    record_quarantine_phase_to_journal(
                        journal,
                        constant_home,
                        qdest,
                        qp,
                        qu.expected_dev_ino,
                        qu.expected_sha256.as_deref(),
                        qu.is_symlink.unwrap_or(false),
                        qu.expected_symlink_target_sha256.as_deref(),
                        QuarantineDetachPhase::Disposed,
                    )?;
                } else if let Some(entry) = journal.quarantine_unlinks.get_mut(q_idx) {
                    if entry.detach_state.is_none() {
                        let (s1, id1) = apply_quarantine_state_transition(
                            entry.detach_state,
                            entry.detached_dev_ino,
                            QuarantineDetachState::DetachedGuarded,
                            Some(owned_id),
                            Some(entry.expected_dev_ino),
                            "terminal journal alias detach",
                        )?;
                        entry.detach_state = Some(s1);
                        entry.detached_dev_ino = id1;
                    }
                    let (s2, id2) = apply_quarantine_state_transition(
                        entry.detach_state,
                        entry.detached_dev_ino,
                        QuarantineDetachState::Disposed,
                        None,
                        Some(entry.expected_dev_ino),
                        "terminal journal alias disposal",
                    )?;
                    entry.detach_state = Some(s2);
                    entry.detached_dev_ino = id2;
                    journal.save(constant_home)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
std::thread_local! {
    /// Test-only switch (`R26` §6 #9): aborts inside `reconcile_all_hardlink_aliases` immediately
    /// after `maybe_record_pending_mode_restore_for_alias` persists `pending_modes.jsonl` and
    /// strictly before `unlink_restored_hardlink_alias_if_same_as_dest` unlinks the alias!
    static TEST_ABORT_AFTER_PENDING_MODE_INTENT_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only switch (`R34` P1-01): aborts inside `reconcile_all_hardlink_aliases` immediately
    /// after dropping the alias and BEFORE persisting `Disposed` so restart recovery can prove
    /// pre-unlink `DetachedGuarded` prevents wedging on an unrelated foreign `.iso` occupant!
    static TEST_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only switch (`R34` §6C #3): injects a real disposition-persistence failure on
    /// `QuarantineDetachPhase::Disposed` inside `recover_incomplete_transactions` so restart
    /// convergence after a real disposition write failure is verified end-to-end!
    static TEST_UNPACK_QUARANTINE_DISPOSED_FAIL_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only switch (`R27` §3.1): aborts `recover_incomplete_transactions` immediately before
    /// persisting `TxState::RolledBack` so repeated recovery after Step 0.5 / Step 1 vacates an
    /// exchange pathname can be exercised end-to-end!
    static TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only hook (`R27` §3.3): runs inside Step 1 rollback immediately before invoking
    /// `replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal` so tests can exercise a
    /// real late `PreimageDrifted` when `dest` disappears after the initial probe!
    static TEST_STEP1_BEFORE_BACKUP_REPLACE_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R28` P0-05): runs inside Step 5 rollback immediately before invoking
    /// `publish_atomic_no_replace_with_owner_and_staging_wal` on `deleted_and_absent` so tests can
    /// exercise a real concurrent occupation by a non-regular directory/symlink!
    static TEST_STEP5_BEFORE_NO_REPLACE_RESTORE_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R29` P0-D): fires inside Step 6b AFTER all backup-backed destinations have
    /// been hashed and verified, and IMMEDIATELY BEFORE the final O(1) metadata recheck +
    /// `TxState::RolledBack` persistence so tests can simulate destination disappearance right
    /// before terminal retirement!
    static TEST_STEP6B_BEFORE_FINAL_STAT_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Durable exchange-disposition proof persisted under `tx_dir/displaced_verified.jsonl` (`R26`
/// §3.1, `R27` §3.8, `R32` P0-01):
/// - `observed_displaced_dev_ino: Some(obs_id)`: persisted IMMEDIATELY AFTER `RENAME_SWAP` pinned
///   the exact displaced inode `obs_id` at `swap_path`, contradicting ANY subsequent unrelated
///   occupant `cur_id != obs_id` during recovery while still allowing strict swap-back of `obs_id`!
/// - `observed_displaced_dev_ino: None`: full verified-displacement / terminal disposition
///   persisted strictly BEFORE unlinking `swap_path` (or on live exchange refusal!), contradicting
///   ANY unexpected occupant at `swap_path` during recovery!
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct VerifiedDisplacedSwapRecord {
    target_path: String,
    swap_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staging_dev_ino: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_displaced_dev_ino: Option<(u64, u64)>,
    /// True ONLY when emitted by a Round-35+ live writer AFTER proving `displaced_swap_id ==
    /// expected_preimage_dev_ino` (`R34` P0-01)! Historical Round-33 observations omit this field
    /// (defaulting to `false`) and are treated conservatively as ambiguous (fail closed!).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    preimage_verified: bool,
}

/// Three-state provenance classification for an unexpected occupant sitting at a native-exchange
/// swap sibling during recovery (`R33` P0-01 / `R34` P0-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SwapUnexpectedDisposition {
    /// Durable Round-35+ preimage-verified post-exchange observation AFFIRMATIVELY proves
    /// `expected_displaced_dev_ino == Some(obs_id) && obs_id == current_swap_dev_ino` (genuine
    /// in-place edit of the original displaced inode) and no terminal/conflicting record exists.
    AffirmativelyObserved,
    /// A terminal disposition (`observed_displaced_dev_ino == None`) OR a preimage-verified
    /// post-exchange observation of a DIFFERENT inode contradicts `current_swap_dev_ino`.
    Contradicted,
    /// No terminal disposition AND either no observation OR an ambiguous legacy (`preimage_verified
    /// == false`) / contradictory (`obs_id != expected_displaced_dev_ino`) observation exist: MUST
    /// fail closed preserving destination, swap sibling, backup, and journal untouched!
    Unobserved,
}

#[derive(Clone, Debug, Default)]
struct VerifiedDisplacedSwaps {
    records: Vec<VerifiedDisplacedSwapRecord>,
}

impl VerifiedDisplacedSwaps {
    fn record(&mut self, rec: VerifiedDisplacedSwapRecord) {
        if !self.records.contains(&rec) {
            self.records.push(rec);
        }
    }

    fn matches(
        &self,
        target_path: &str,
        swap_path: &str,
        staging_dev_ino: Option<(u64, u64)>,
    ) -> bool {
        // R28 P1-06 / R32 P0-01: Enforce the EXACT `(target_path, swap_path, staging_dev_ino)`
        // identity tuple for terminal dispositions (`observed_displaced_dev_ino.is_none()`).
        self.records.iter().any(|rec| {
            rec.target_path == target_path
                && rec.swap_path == swap_path
                && rec.staging_dev_ino == staging_dev_ino
                && rec.observed_displaced_dev_ino.is_none()
        })
    }

    /// Classify durable exchange provenance for `current_swap_dev_ino` at `swap_path` (`R33` P0-01
    /// / `R34` P0-01):
    /// - any terminal `VerifiedDisplacedSwapRecord` (`observed_displaced_dev_ino == None`) ->
    ///   `Contradicted`;
    /// - any preimage-verified observation (`preimage_verified == true && expected == Some(obs_id)`)
    ///   with `obs_id != current_swap_dev_ino` -> `Contradicted`;
    /// - any legacy unverified (`preimage_verified == false`) OR contradictory (`expected !=
    ///   Some(obs_id)`) observation -> `Unobserved` (fail closed preserving all participants and
    ///   backups — NEVER installing unrelated `X` and NEVER silently retiring backups!);
    /// - ONLY when `preimage_verified == true && expected == Some(obs_id) && obs_id ==
    ///   current_swap_dev_ino` (and no ambiguous/conflicting records exist) -> `AffirmativelyObserved`!
    fn classify_unexpected_occupant(
        &self,
        target_path: &str,
        swap_path: &str,
        staging_dev_ino: Option<(u64, u64)>,
        expected_displaced_dev_ino: Option<(u64, u64)>,
        current_swap_dev_ino: (u64, u64),
    ) -> SwapUnexpectedDisposition {
        let mut saw_verified_match = false;
        let mut saw_verified_other = false;
        let mut saw_ambiguous_or_contradictory = false;
        for rec in &self.records {
            if rec.target_path != target_path
                || rec.swap_path != swap_path
                || rec.staging_dev_ino != staging_dev_ino
            {
                continue;
            }
            match rec.observed_displaced_dev_ino {
                None => return SwapUnexpectedDisposition::Contradicted,
                Some(obs_id) => {
                    if rec.preimage_verified && expected_displaced_dev_ino == Some(obs_id) {
                        if obs_id == current_swap_dev_ino {
                            saw_verified_match = true;
                        } else {
                            saw_verified_other = true;
                        }
                    } else {
                        saw_ambiguous_or_contradictory = true;
                    }
                }
            }
        }
        if saw_ambiguous_or_contradictory {
            SwapUnexpectedDisposition::Unobserved
        } else if saw_verified_other {
            SwapUnexpectedDisposition::Contradicted
        } else if saw_verified_match {
            SwapUnexpectedDisposition::AffirmativelyObserved
        } else {
            SwapUnexpectedDisposition::Unobserved
        }
    }
}

fn append_and_track_verified_displaced_swap(
    tx_dir: &Path,
    tracked: Option<&std::cell::RefCell<VerifiedDisplacedSwaps>>,
    rec: VerifiedDisplacedSwapRecord,
) -> Result<()> {
    append_verified_displaced_swap_wal(tx_dir, &rec)?;
    if let Some(cache) = tracked {
        cache.borrow_mut().record(rec);
    }
    Ok(())
}

pub(crate) const DISPLACED_VERIFIED_WAL_NAME: &str = "displaced_verified.jsonl";

fn append_verified_displaced_swap_wal(
    tx_dir: &Path,
    rec: &VerifiedDisplacedSwapRecord,
) -> Result<()> {
    use std::io::Write as _;
    let (_existing, repaired) = parse_verified_displaced_swaps_readonly(tx_dir)?;
    if let Some(bytes) = repaired.as_deref() {
        let wal_path = tx_dir.join(DISPLACED_VERIFIED_WAL_NAME);
        write_atomic_file_mode(&wal_path, bytes, 0o600, true)?;
        fsync_dir_strict(tx_dir)?;
    }
    let mut line = serde_json::to_vec(rec)?;
    line.push(b'\n');
    #[cfg(unix)]
    let mut f = {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let dir_fd = crate::brain::archive::open_dir_fd_contained(tx_dir, Some(0o700), true)?;
        let fname_c = CString::new(DISPLACED_VERIFIED_WAL_NAME)?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                fname_c.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_APPEND
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "refusing symlinked displaced-verification WAL under {}",
                    tx_dir.display()
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to open displaced-verification WAL under {}",
                    tx_dir.display()
                )
            });
        }
        let f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to fstat displaced-verification WAL under {}",
                    tx_dir.display()
                )
            });
        }
        if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing non-regular displaced-verification WAL under {}",
                tx_dir.display()
            );
        }
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && f_st.st_uid != euid {
            bail!(
                "refusing displaced-verification WAL under {} owned by uid {} (expected {})",
                tx_dir.display(),
                f_st.st_uid,
                euid
            );
        }
        #[allow(clippy::unnecessary_cast)]
        if (f_st.st_nlink as u64) != 1 {
            bail!(
                "refusing hard-linked displaced-verification WAL under {} (nlink={})",
                tx_dir.display(),
                f_st.st_nlink
            );
        }
        f
    };
    #[cfg(not(unix))]
    let mut f = {
        create_private_dir_0700(tx_dir)?;
        let wal_path = tx_dir.join(DISPLACED_VERIFIED_WAL_NAME);
        fs::OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(&wal_path)?
    };
    ensure_wal_fd_ends_with_newline_if_nonempty(
        &f,
        &format!("displaced-verification WAL under {}", tx_dir.display()),
    )?;
    let current_len = f
        .metadata()
        .with_context(|| {
            format!(
                "failed to stat displaced-verification WAL under {}",
                tx_dir.display()
            )
        })?
        .len();
    if current_len.saturating_add(line.len() as u64) > MAX_JOURNAL_BYTES as u64 {
        bail!(
            "displaced-verification WAL under {} exceeds hard recovery limit ({MAX_JOURNAL_BYTES} bytes)",
            tx_dir.display()
        );
    }
    f.write_all(&line)?;
    f.sync_all()?;
    drop(f);
    fsync_dir_strict(tx_dir)?;
    Ok(())
}

fn parse_verified_displaced_swaps_readonly(
    tx_dir: &Path,
) -> Result<(VerifiedDisplacedSwaps, Option<Vec<u8>>)> {
    let wal_path = tx_dir.join(DISPLACED_VERIFIED_WAL_NAME);
    let raw =
        match read_regular_owned_single_link_bounded_no_follow(&wal_path, MAX_JOURNAL_BYTES as u64)
        {
            Ok(b) => b,
            Err(e) => {
                let is_not_found = e
                    .chain()
                    .filter_map(|c| c.downcast_ref::<std::io::Error>())
                    .any(|ioe| ioe.kind() == std::io::ErrorKind::NotFound);
                if is_not_found {
                    return Ok((VerifiedDisplacedSwaps::default(), None));
                }
                return Err(e).with_context(|| {
                    format!(
                        "failed to read displaced-verification WAL {}",
                        wal_path.display()
                    )
                });
            }
        };
    // R27 §3.8: Split raw bytes on `b'\n'` BEFORE UTF-8 decoding so a torn multibyte UTF-8
    // pathname at EOF never breaks recovery of preceding valid lines, AND mark ANY non-newline-
    // terminated final line (even valid JSON!) as `needs_repair = true` so the next append never
    // concatenates two JSON objects onto one line!
    let ends_with_nl = raw.ends_with(b"\n");
    let mut records = Vec::new();
    let mut valid_prefix = Vec::new();
    let mut needs_repair = false;
    let mut chunks_iter = raw.split(|&b| b == b'\n').peekable();
    while let Some(chunk) = chunks_iter.next() {
        let is_last = chunks_iter.peek().is_none();
        let trimmed_bytes = chunk
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .and_then(|start| {
                chunk
                    .iter()
                    .rposition(|b| !b.is_ascii_whitespace())
                    .map(|end| &chunk[start..=end])
            })
            .unwrap_or(&[]);
        if trimmed_bytes.is_empty() {
            if is_last && !ends_with_nl && !chunk.is_empty() {
                needs_repair = true;
            }
            continue;
        }
        let unterminated_tail = is_last && !ends_with_nl;
        match std::str::from_utf8(trimmed_bytes)
            .ok()
            .and_then(|s| serde_json::from_str::<VerifiedDisplacedSwapRecord>(s).ok())
        {
            Some(rec) => {
                if !rec.swap_path.is_empty() && !rec.target_path.is_empty() {
                    records.push(rec);
                }
                valid_prefix.extend_from_slice(trimmed_bytes);
                valid_prefix.push(b'\n');
                if unterminated_tail {
                    needs_repair = true;
                }
            }
            None if unterminated_tail => {
                needs_repair = true;
            }
            None => {
                bail!(
                    "malformed or invalid UTF-8 displaced-verification WAL record in {} (R27 §3.8)",
                    wal_path.display()
                );
            }
        }
    }
    Ok((
        VerifiedDisplacedSwaps { records },
        needs_repair.then_some(valid_prefix),
    ))
}

fn load_verified_displaced_swaps(tx_dir: &Path) -> Result<VerifiedDisplacedSwaps> {
    let (set, _repaired) = parse_verified_displaced_swaps_readonly(tx_dir)?;
    Ok(set)
}

/// Durable explicit pending-mode restoration intent persisted under `tx_dir/pending_modes.jsonl`
/// BEFORE removing any swap hard-link alias or restoring a frozen preimage (`R21` §2.7):
/// cleared ONLY AFTER every listed target completes verified `fchmod` + `sync_all()`!
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingModeRestoreRecord {
    target_path: String,
    expected_dev_ino: (u64, u64),
    expected_sha256: String,
    original_mode: u32,
}

const PENDING_MODES_WAL_NAME: &str = "pending_modes.jsonl";

fn write_repaired_pending_modes_wal_if_needed(
    tx_dir: &Path,
    repaired_bytes: Option<&[u8]>,
) -> Result<()> {
    if let Some(bytes) = repaired_bytes {
        let wal_path = tx_dir.join(PENDING_MODES_WAL_NAME);
        write_atomic_file_mode(&wal_path, bytes, 0o600, true)?;
        fsync_dir_strict(tx_dir)?;
    }
    Ok(())
}

fn append_pending_mode_restore_wal(tx_dir: &Path, rec: &PendingModeRestoreRecord) -> Result<()> {
    use std::io::Write as _;
    // R22 §2.7 Failure A: Validate & repair any torn trailing line BEFORE appending so a power
    // interruption mid-write can NEVER concatenate a new JSON record onto a torn suffix!
    let (_existing, repaired) = parse_pending_modes_wal_readonly(tx_dir)?;
    write_repaired_pending_modes_wal_if_needed(tx_dir, repaired.as_deref())?;
    let mut line = serde_json::to_vec(rec)?;
    line.push(b'\n');
    #[cfg(unix)]
    let mut f = {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let dir_fd = crate::brain::archive::open_dir_fd_contained(tx_dir, Some(0o700), true)?;
        let fname_c = CString::new(PENDING_MODES_WAL_NAME)?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                fname_c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "refusing symlinked pending-mode restoration WAL under {}",
                    tx_dir.display()
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to open pending-mode restoration WAL under {}",
                    tx_dir.display()
                )
            });
        }
        let f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to fstat pending-mode restoration WAL under {}",
                    tx_dir.display()
                )
            });
        }
        if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing non-regular pending-mode restoration WAL under {}",
                tx_dir.display()
            );
        }
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && f_st.st_uid != euid {
            bail!(
                "refusing pending-mode restoration WAL under {} owned by uid {} (expected {})",
                tx_dir.display(),
                f_st.st_uid,
                euid
            );
        }
        #[allow(clippy::unnecessary_cast)]
        if (f_st.st_nlink as u64) != 1 {
            bail!(
                "refusing hard-linked pending-mode restoration WAL under {} (nlink={})",
                tx_dir.display(),
                f_st.st_nlink
            );
        }
        f
    };
    #[cfg(not(unix))]
    let mut f = {
        create_private_dir_0700(tx_dir)?;
        let wal_path = tx_dir.join(PENDING_MODES_WAL_NAME);
        fs::OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(&wal_path)?
    };
    ensure_wal_fd_ends_with_newline_if_nonempty(
        &f,
        &format!("pending-mode restoration WAL under {}", tx_dir.display()),
    )?;
    let current_len = f
        .metadata()
        .with_context(|| {
            format!(
                "failed to stat pending-mode restoration WAL under {}",
                tx_dir.display()
            )
        })?
        .len();
    if current_len.saturating_add(line.len() as u64) > MAX_JOURNAL_BYTES as u64 {
        bail!(
            "pending-mode restoration WAL under {} exceeds hard recovery limit ({MAX_JOURNAL_BYTES} bytes)",
            tx_dir.display()
        );
    }
    f.write_all(&line)?;
    f.sync_all()?;
    drop(f);
    // R22 §2.7: Unconditionally sync `tx_dir` on every append so a previously interrupted
    // initial directory sync is always completed durably!
    fsync_dir_strict(tx_dir)?;
    Ok(())
}

/// Record explicit pending-mode restoration intent in `tx_dir/pending_modes.jsonl` ONLY when
/// `alias_path` holds `expected_dev_ino` AND is ALREADY frozen at `0400` (`R22` §2.7 Failure C):
/// NEVER creates intent for an unfrozen alias so a subsequent independent user `chmod 0400` can
/// never be falsely reversed!
fn maybe_record_pending_mode_restore_for_alias(
    tx_dir: &Path,
    alias_path: &Path,
    dest_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    original_mode: u32,
) -> Result<()> {
    if stat_dev_ino_no_follow_strict(dest_path)? != Some(expected_dev_ino) {
        return Ok(());
    }
    maybe_record_pending_mode_restore_for_frozen_source(
        tx_dir,
        alias_path,
        dest_path,
        expected_dev_ino,
        expected_sha256,
        original_mode,
    )
}

/// Record destination-bound pending-mode restoration intent in `tx_dir/pending_modes.jsonl`
/// whenever `source_path` holds `expected_dev_ino` AND is ALREADY frozen at `0400` (`R25` §3.4),
/// strictly BEFORE moving that frozen preimage back to `dest_path` (even if `dest_path` currently
/// holds `B` or is vacant!).
fn maybe_record_pending_mode_restore_for_frozen_source(
    tx_dir: &Path,
    source_path: &Path,
    dest_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    original_mode: u32,
) -> Result<()> {
    if (original_mode & 0o7777) == 0o400 {
        return Ok(());
    }
    let Some(src_meta) = symlink_metadata_opt_strict(source_path)? else {
        return Ok(());
    };
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        return Ok(());
    }
    if stat_dev_ino_no_follow_strict(source_path)? != Some(expected_dev_ino) {
        return Ok(());
    }
    #[cfg(unix)]
    let is_frozen_0400 = {
        use std::os::unix::fs::PermissionsExt;
        (src_meta.permissions().mode() & 0o7777) == 0o400
    };
    #[cfg(not(unix))]
    let is_frozen_0400 = false;
    if is_frozen_0400 {
        append_pending_mode_restore_wal(
            tx_dir,
            &PendingModeRestoreRecord {
                target_path: dest_path.display().to_string(),
                expected_dev_ino,
                expected_sha256: expected_sha256.to_string(),
                original_mode,
            },
        )?;
    }
    Ok(())
}

/// Record explicit pending-mode restoration intent in `tx_dir/pending_modes.jsonl` BEFORE
/// recovering an existing frozen (`0400`) `.iso` sibling (`R22` §2.7)!
fn maybe_record_pending_mode_restore_for_iso(
    tx_dir: &Path,
    target_path: &Path,
    iso_modes: &[((u64, u64), &str, u32)],
) -> Result<()> {
    let Some(iso_path) = crate::brain::archive::iso_sibling_path_for(target_path) else {
        return Ok(());
    };
    if iso_path == target_path {
        return Ok(());
    }
    let Some(iso_meta) = symlink_metadata_opt_strict(&iso_path)? else {
        return Ok(());
    };
    if iso_meta.file_type().is_symlink() || !iso_meta.is_file() {
        return Ok(());
    }
    #[cfg(unix)]
    let is_frozen_0400 = {
        use std::os::unix::fs::PermissionsExt;
        (iso_meta.permissions().mode() & 0o7777) == 0o400
    };
    #[cfg(not(unix))]
    let is_frozen_0400 = false;
    if !is_frozen_0400 {
        return Ok(());
    }
    let Some(iso_id) = stat_dev_ino_no_follow_strict(&iso_path)? else {
        return Ok(());
    };
    for &(exp_id, exp_sha, orig_m) in iso_modes {
        if exp_id == iso_id && (orig_m & 0o7777) != 0o400 {
            append_pending_mode_restore_wal(
                tx_dir,
                &PendingModeRestoreRecord {
                    target_path: target_path.display().to_string(),
                    expected_dev_ino: exp_id,
                    expected_sha256: exp_sha.to_string(),
                    original_mode: orig_m,
                },
            )?;
        }
    }
    Ok(())
}

fn parse_pending_modes_wal_readonly(
    tx_dir: &Path,
) -> Result<(Vec<PendingModeRestoreRecord>, Option<Vec<u8>>)> {
    let wal_path = tx_dir.join(PENDING_MODES_WAL_NAME);
    match symlink_metadata_opt_strict(&wal_path)? {
        None => return Ok((Vec::new(), None)),
        Some(m) if m.file_type().is_symlink() || !m.is_file() => {
            bail!(
                "refusing non-regular pending-mode restoration WAL {}",
                wal_path.display()
            );
        }
        Some(_) => {}
    }
    let raw =
        read_regular_owned_single_link_bounded_no_follow(&wal_path, MAX_JOURNAL_BYTES as u64)?;
    let ends_with_nl = raw.ends_with(b"\n");
    let chunks: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    let last_idx = chunks.len().saturating_sub(1);
    let mut out = Vec::new();
    let mut valid_lines: Vec<String> = Vec::new();
    let mut needs_tail_repair = false;
    for (idx, chunk) in chunks.iter().enumerate() {
        if chunk.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let is_partial_tail = !ends_with_nl && idx == last_idx;
        let s = match std::str::from_utf8(chunk) {
            Ok(s) => s.trim(),
            Err(e) => {
                if is_partial_tail {
                    needs_tail_repair = true;
                    continue;
                }
                bail!(
                    "pending-mode restoration WAL {} contains non-UTF-8 at line {}: {e}",
                    wal_path.display(),
                    idx + 1
                );
            }
        };
        match serde_json::from_str::<PendingModeRestoreRecord>(s) {
            Ok(rec) => {
                if !out.contains(&rec) {
                    out.push(rec);
                }
                valid_lines.push(s.to_string());
                if is_partial_tail {
                    needs_tail_repair = true;
                }
            }
            Err(e) => {
                if is_partial_tail {
                    needs_tail_repair = true;
                } else {
                    bail!(
                        "pending-mode restoration WAL {} contains malformed JSON at line {}: {e}",
                        wal_path.display(),
                        idx + 1
                    );
                }
            }
        }
    }
    let repaired = if needs_tail_repair {
        Some(if valid_lines.is_empty() {
            Vec::new()
        } else {
            format!("{}\n", valid_lines.join("\n")).into_bytes()
        })
    } else {
        None
    };
    Ok((out, repaired))
}

/// Durably complete ONLY explicitly persisted pending `0400 -> original_mode` permission
/// restorations recorded in `tx_dir/pending_modes.jsonl` (`R21` §2.7):
/// - NEVER blindly scans `journal.ops` or `journal.rollback_swaps` without durable freeze intent,
///   so an independent user `chmod 0400` on an untouched/refused/unfrozen original is NEVER reversed!
/// - Each record verifies single-FD identity + 2-pass SHA-256 + `st_nlink == 1` + `0400` and
///   runs `fchmod` + `f.sync_all()`,
/// - Clears `tx_dir/pending_modes.jsonl` ONLY AFTER all restorations succeed and sync!
fn restore_pending_frozen_preimage_modes(tx_dir: &Path) -> Result<()> {
    let wal_path = tx_dir.join(PENDING_MODES_WAL_NAME);
    let (explicit_records, repaired) = parse_pending_modes_wal_readonly(tx_dir)?;
    if let Some(bytes) = repaired.as_deref() {
        write_atomic_file_mode(&wal_path, bytes, 0o600, true)?;
    }
    if explicit_records.is_empty() && symlink_metadata_opt_strict(&wal_path)?.is_none() {
        return Ok(());
    }
    let mut remaining: Vec<PendingModeRestoreRecord> = Vec::new();
    for rec in &explicit_records {
        if (rec.original_mode & 0o7777) != 0o400 {
            let outcome = restore_frozen_single_link_mode_if_verified(
                Path::new(&rec.target_path),
                &[(
                    rec.expected_dev_ino,
                    rec.expected_sha256.as_str(),
                    rec.original_mode,
                )],
            )?;
            // R23 §2.7 Failure A: Retain unresolved `SkippedMultiLink` records in
            // `pending_modes.jsonl` so a future retry AFTER removing the extra hard link still
            // restores `original_mode` + `sync_all()`!
            if outcome == crate::brain::archive::ModeRestoreOutcome::SkippedMultiLink {
                remaining.push(rec.clone());
            }
        }
    }
    if remaining.is_empty() {
        if unlink_in_dir_fd(&wal_path)? {
            fsync_dir_strict(tx_dir)?;
        }
    } else {
        let mut out = Vec::new();
        for rec in &remaining {
            out.extend_from_slice(&serde_json::to_vec(rec)?);
            out.push(b'\n');
        }
        write_atomic_file_mode(&wal_path, &out, 0o600, true)?;
        fsync_dir_strict(tx_dir)?;
    }
    Ok(())
}

/// Ownership-verified reconciliation of any leftover `.swap-*`, `.quarantine-*`, and `.rm-*`
/// artifacts during terminal (`COMMITTED`, `ROLLED_BACK`, `CLEANED`) cleanup (`R7-P0-01`,
/// `R8-P0-02`, `R8-P0-03`, `R9-03`, `R9-04`, `P1-34`, `R12` Blocker #4). Every new `.rm-*` intent
/// is logged to `journal.cleanup.jsonl` so even a crash mid-terminal-cleanup is fully replayable
/// on restart!
fn reconcile_terminal_journal_artifacts(
    journal: &mut TransactionJournal,
    constant_home: &Path,
) -> Result<()> {
    let tx_dir = TransactionJournal::dir(constant_home, &journal.transfer_id);
    let rm_conflict_tag = format!("{}-rm", journal.transfer_id);
    let (mut cleanup_qus, cleanup_repaired) = parse_cleanup_wal_readonly(&tx_dir)?;
    let (_pending_modes_pre, pending_modes_repaired) = parse_pending_modes_wal_readonly(&tx_dir)?;
    validate_recovery_record_completeness(journal, &cleanup_qus, &tx_dir)?;
    write_repaired_cleanup_wal_if_needed(&tx_dir, cleanup_repaired.as_deref())?;
    write_repaired_pending_modes_wal_if_needed(&tx_dir, pending_modes_repaired.as_deref())?;
    reconcile_all_hardlink_aliases(constant_home, &tx_dir, journal, &mut cleanup_qus, true)?;
    for qu in &cleanup_qus {
        reconcile_quarantine_unlink_full_with_guard_and_symlink_target(
            Path::new(&qu.target_path),
            Path::new(&qu.quarantine_path),
            qu.expected_dev_ino,
            qu.expected_sha256.as_deref(),
            qu.is_symlink.unwrap_or(false),
            qu.expected_symlink_target_sha256.as_deref(),
            &[rm_conflict_tag.as_str()],
            qu.detach_state,
            qu.detached_dev_ino,
            qu.pre_unlink_guarded && qu.strict_pre_unlink_fenced,
            |phase| {
                record_quarantine_phase_to_cleanup_wal(
                    &tx_dir,
                    Path::new(&qu.target_path),
                    Path::new(&qu.quarantine_path),
                    qu.expected_dev_ino,
                    qu.expected_sha256.as_deref(),
                    qu.is_symlink.unwrap_or(false),
                    qu.expected_symlink_target_sha256.as_deref(),
                    phase,
                )
            },
        )?;
    }
    let qus = journal.quarantine_unlinks.clone();
    for (q_idx, qu) in qus.iter().enumerate() {
        reconcile_quarantine_unlink_full_with_guard_and_symlink_target(
            Path::new(&qu.target_path),
            Path::new(&qu.quarantine_path),
            qu.expected_dev_ino,
            qu.expected_sha256.as_deref(),
            qu.is_symlink.unwrap_or(false),
            qu.expected_symlink_target_sha256.as_deref(),
            &[rm_conflict_tag.as_str()],
            qu.detach_state,
            qu.detached_dev_ino,
            qu.pre_unlink_guarded && qu.strict_pre_unlink_fenced,
            |phase| {
                let (next_state, next_id) = match phase {
                    QuarantineDetachPhase::BeforeDetach => return Ok(()),
                    QuarantineDetachPhase::DetachSucceeded { detached_dev_ino } => (
                        QuarantineDetachState::DetachedGuarded,
                        Some(detached_dev_ino),
                    ),
                    QuarantineDetachPhase::PreUnlink { detached_dev_ino } => {
                        (QuarantineDetachState::Unlinking, Some(detached_dev_ino))
                    }
                    QuarantineDetachPhase::DetachFailed => (QuarantineDetachState::Failed, None),
                    QuarantineDetachPhase::Disposed => (QuarantineDetachState::Disposed, None),
                };
                if let Some(entry) = journal.quarantine_unlinks.get_mut(q_idx) {
                    let (new_s, new_id) = apply_quarantine_state_transition(
                        entry.detach_state,
                        entry.detached_dev_ino,
                        next_state,
                        next_id,
                        Some(entry.expected_dev_ino),
                        "terminal journal quarantine disposal",
                    )?;
                    entry.detach_state = Some(new_s);
                    entry.detached_dev_ino = new_id;
                    journal.save(constant_home)?;
                }
                Ok(())
            },
        )?;
    }
    let ops = journal.ops.clone();
    for op in &ops {
        let Some(ref sp) = op.swap_path else {
            continue;
        };
        let p = Path::new(sp);
        if !is_journaled_swap_or_quarantine_name(p) {
            continue;
        }
        let dest = Path::new(&op.dest_path);
        // R21 §2.5 & R29 P0-A: Conflict alias check MUST precede content-dependent classification
        // AND persist durable disposition strictly inside the primitive before unlinking!
        if let Some(cur_ino) = stat_dev_ino_no_follow_strict(p)?
            && unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                dest,
                p,
                &journal.transfer_id,
                cur_ino,
                || {
                    append_verified_displaced_swap_wal(
                        &tx_dir,
                        &VerifiedDisplacedSwapRecord {
                            target_path: op.dest_path.clone(),
                            swap_path: p.display().to_string(),
                            staging_dev_ino: op.staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            )?
        {
            continue;
        }
        match classify_swap_artifact(
            p,
            op.staging_dev_ino,
            &op.proposed_native_sha256,
            op.expected_preimage_sha256.as_deref(),
            op.expected_preimage_dev_ino,
        )? {
            SwapArtifactKind::Absent => {}
            SwapArtifactKind::OurStaging { dev_ino } => {
                // R28 P0-02: Persist durable disposition STRICTLY BEFORE unlinking terminal staging!
                append_verified_displaced_swap_wal(
                    &tx_dir,
                    &VerifiedDisplacedSwapRecord {
                        target_path: op.dest_path.clone(),
                        swap_path: p.display().to_string(),
                        staging_dev_ino: op.staging_dev_ino.or(Some(dev_ino)),
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )?;
                let removed = unlink_owned_with_cleanup_wal(
                    &tx_dir,
                    p,
                    dev_ino,
                    Some(&op.proposed_native_sha256),
                )?;
                ensure_owned_alias_removed(
                    removed,
                    p,
                    Some(Path::new(&op.dest_path)),
                    dev_ino,
                    Some(&op.proposed_native_sha256),
                )?;
            }
            SwapArtifactKind::ExpectedPreimage { dev_ino } => {
                let dest = Path::new(&op.dest_path);
                if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    dest,
                    p,
                    &journal.transfer_id,
                    dev_ino,
                    || {
                        append_verified_displaced_swap_wal(
                            &tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: op.dest_path.clone(),
                                swap_path: p.display().to_string(),
                                staging_dev_ino: op.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    continue;
                }
                // R28 P0-02: Persist durable disposition STRICTLY BEFORE unlinking terminal verified preimage!
                append_verified_displaced_swap_wal(
                    &tx_dir,
                    &VerifiedDisplacedSwapRecord {
                        target_path: op.dest_path.clone(),
                        swap_path: p.display().to_string(),
                        staging_dev_ino: op.staging_dev_ino,
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )?;
                let removed = unlink_owned_with_cleanup_wal(
                    &tx_dir,
                    p,
                    dev_ino,
                    op.expected_preimage_sha256.as_deref(),
                )?;
                ensure_owned_alias_removed(
                    removed,
                    p,
                    Some(dest),
                    dev_ino,
                    op.expected_preimage_sha256.as_deref(),
                )?;
            }
            SwapArtifactKind::UnexpectedDisplaced { dev_ino } => {
                let dest = Path::new(&op.dest_path);
                if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    dest,
                    p,
                    &journal.transfer_id,
                    dev_ino,
                    || {
                        append_verified_displaced_swap_wal(
                            &tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: op.dest_path.clone(),
                                swap_path: p.display().to_string(),
                                staging_dev_ino: op.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    continue;
                }
                if !unlink_same_inode_private_alias_if_nlink2_with_disposition(
                    p,
                    dest,
                    Some(dev_ino),
                    || {
                        append_verified_displaced_swap_wal(
                            &tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: op.dest_path.clone(),
                                swap_path: p.display().to_string(),
                                staging_dev_ino: op.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    refuse_if_alias_still_shares_dest_inode(p, dest)?;
                    let _ = preserve_unexpected_displaced_noreplace_with_disposition(
                        dest,
                        p,
                        &journal.transfer_id,
                        Some(dev_ino),
                        || {
                            append_verified_displaced_swap_wal(
                                &tx_dir,
                                &VerifiedDisplacedSwapRecord {
                                    target_path: op.dest_path.clone(),
                                    swap_path: p.display().to_string(),
                                    staging_dev_ino: op.staging_dev_ino,
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?;
                }
            }
        }
    }
    let rswaps = journal.rollback_swaps.clone();
    for rs in &rswaps {
        let p = Path::new(&rs.swap_path);
        if !is_journaled_swap_or_quarantine_name(p) {
            continue;
        }
        let disp_restore_mode = if rs.direction == Some(SwapDirection::Forward) {
            restore_mode_for_target(journal, &rs.target_path)
        } else {
            None
        };
        let target = Path::new(&rs.target_path);
        // R21 §2.5 & R29 P0-A: Conflict alias check MUST precede content-dependent classification
        // AND persist durable disposition strictly inside the primitive before unlinking!
        if let Some(cur_ino) = stat_dev_ino_no_follow_strict(p)?
            && unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                target,
                p,
                &journal.transfer_id,
                cur_ino,
                || {
                    append_verified_displaced_swap_wal(
                        &tx_dir,
                        &VerifiedDisplacedSwapRecord {
                            target_path: rs.target_path.clone(),
                            swap_path: rs.swap_path.clone(),
                            staging_dev_ino: rs.staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            )?
        {
            continue;
        }
        match classify_swap_artifact(
            p,
            rs.staging_dev_ino,
            &rs.replacement_sha256,
            rs.expected_displaced_sha256.as_deref(),
            rs.expected_displaced_dev_ino,
        )? {
            SwapArtifactKind::Absent => {}
            SwapArtifactKind::OurStaging { dev_ino } => {
                // R28 P0-02: Persist durable disposition STRICTLY BEFORE unlinking terminal staging!
                append_verified_displaced_swap_wal(
                    &tx_dir,
                    &VerifiedDisplacedSwapRecord {
                        target_path: rs.target_path.clone(),
                        swap_path: rs.swap_path.clone(),
                        staging_dev_ino: rs.staging_dev_ino.or(Some(dev_ino)),
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )?;
                let removed = unlink_owned_with_cleanup_wal(
                    &tx_dir,
                    p,
                    dev_ino,
                    Some(&rs.replacement_sha256),
                )?;
                ensure_owned_alias_removed(
                    removed,
                    p,
                    Some(Path::new(&rs.target_path)),
                    dev_ino,
                    Some(&rs.replacement_sha256),
                )?;
            }
            SwapArtifactKind::ExpectedPreimage { dev_ino } => {
                let target = Path::new(&rs.target_path);
                if rs.is_fallback_quarantine == Some(true)
                    && symlink_metadata_opt_strict(target)?.is_none()
                {
                    if let (Some(orig_m), Some(exp_sha)) =
                        (disp_restore_mode, rs.expected_displaced_sha256.as_deref())
                    {
                        maybe_record_pending_mode_restore_for_frozen_source(
                            &tx_dir, p, target, dev_ino, exp_sha, orig_m,
                        )?;
                    }
                    let outcome = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                        target,
                        p,
                        rs.staging_dev_ino,
                        &rs.replacement_sha256,
                        dev_ino,
                        rs.expected_displaced_sha256.as_deref(),
                        disp_restore_mode
                            .and_then(|m| rs.expected_displaced_sha256.as_deref().map(|s| (s, m))),
                        &journal.transfer_id,
                        |rm_path, exp_id, phase| {
                            record_quarantine_phase_to_cleanup_wal(
                                &tx_dir,
                                target,
                                rm_path,
                                exp_id,
                                Some(&rs.replacement_sha256),
                                false,
                                None,
                                phase,
                            )
                        },
                        || {
                            append_verified_displaced_swap_wal(
                                &tx_dir,
                                &VerifiedDisplacedSwapRecord {
                                    target_path: target.display().to_string(),
                                    swap_path: p.display().to_string(),
                                    staging_dev_ino: rs.staging_dev_ino,
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?;
                    if outcome == SwapBackOutcome::PreservedConflict {
                        verify_dest_drifted_after_swap_conflict(
                            target,
                            rs.staging_dev_ino,
                            &rs.replacement_sha256,
                        )?;
                    }
                } else {
                    // R28 P0-02: Persist durable disposition STRICTLY BEFORE unlinking terminal verified preimage!
                    append_verified_displaced_swap_wal(
                        &tx_dir,
                        &VerifiedDisplacedSwapRecord {
                            target_path: rs.target_path.clone(),
                            swap_path: rs.swap_path.clone(),
                            staging_dev_ino: rs.staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )?;
                    let removed = unlink_owned_with_cleanup_wal(
                        &tx_dir,
                        p,
                        dev_ino,
                        rs.expected_displaced_sha256.as_deref(),
                    )?;
                    ensure_owned_alias_removed(
                        removed,
                        p,
                        Some(target),
                        dev_ino,
                        rs.expected_displaced_sha256.as_deref(),
                    )?;
                }
            }
            SwapArtifactKind::UnexpectedDisplaced { dev_ino } => {
                let target = Path::new(&rs.target_path);
                if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    target,
                    p,
                    &journal.transfer_id,
                    dev_ino,
                    || {
                        append_verified_displaced_swap_wal(
                            &tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    continue;
                }
                if unlink_same_inode_private_alias_if_nlink2_with_disposition(
                    p,
                    target,
                    Some(dev_ino),
                    || {
                        append_verified_displaced_swap_wal(
                            &tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    continue;
                }
                refuse_if_alias_still_shares_dest_inode(p, target)?;
                // R26 §3.3 & R29 P0-A: Terminal (`Committed` / `RolledBack`) reconciliation MUST
                // NEVER promote an unexpected occupant `C` from a retained fallback `.quarantine-*`
                // or `.swap-*` into a vacant destination! Always persist durable disposition
                // before preserving `C` separately non-replacing.
                let _ = preserve_unexpected_displaced_noreplace_with_disposition(
                    target,
                    p,
                    &journal.transfer_id,
                    Some(dev_ino),
                    || {
                        append_verified_displaced_swap_wal(
                            &tx_dir,
                            &VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )?;
            }
        }
    }
    restore_pending_frozen_preimage_modes(&tx_dir)?;
    Ok(())
}

/// Strictly remove any pending-scope directories queued for post-commit cleanup (`P2-04`),
/// verifying containment under `constant_home/brain/pending/` and propagating non-`NotFound`
/// errors rather than silently swallowing canonicalization failures!
fn remove_pending_cleanup_dirs_strict(
    journal: &TransactionJournal,
    constant_home: &Path,
) -> Result<()> {
    if journal.pending_cleanup_dirs.is_empty() {
        return Ok(());
    }
    let pending_root = constant_home.join("brain").join("pending");
    let pending_canon = match fs::canonicalize(&pending_root) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to canonicalize pending cleanup root {}",
                    pending_root.display()
                )
            });
        }
    };
    for dir_str in &journal.pending_cleanup_dirs {
        let p = Path::new(dir_str);
        let meta = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to stat pending cleanup dir {}", p.display())
                });
            }
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "refusing non-directory or symlinked pending cleanup path {}",
                p.display()
            );
        }
        let canon = fs::canonicalize(p)?;
        if !canon.starts_with(&pending_canon) || canon == pending_canon {
            bail!(
                "refusing pending cleanup dir outside {}: {}",
                pending_canon.display(),
                p.display()
            );
        }
        remove_rollback_dir_strict(p)?;
    }
    Ok(())
}

fn peek_has_leftover_swap_or_quarantine(peek: &serde_json::Value) -> Result<bool> {
    if let Some(ops) = peek.get("ops").and_then(serde_json::Value::as_array) {
        for op in ops {
            if let Some(sp) = op.get("swap_path").and_then(serde_json::Value::as_str)
                && symlink_metadata_opt_strict(Path::new(sp))?.is_some()
            {
                return Ok(true);
            }
            if let Some(sp) = op.get("staging_path").and_then(serde_json::Value::as_str)
                && symlink_metadata_opt_strict(Path::new(sp))?.is_some()
            {
                return Ok(true);
            }
        }
    }
    if let Some(arr) = peek
        .get("rollback_swaps")
        .and_then(serde_json::Value::as_array)
    {
        for rs in arr {
            if let Some(sp) = rs.get("swap_path").and_then(serde_json::Value::as_str)
                && symlink_metadata_opt_strict(Path::new(sp))?.is_some()
            {
                return Ok(true);
            }
        }
    }
    if let Some(arr) = peek
        .get("quarantine_unlinks")
        .and_then(serde_json::Value::as_array)
    {
        for qu in arr {
            if let Some(qp) = qu
                .get("quarantine_path")
                .and_then(serde_json::Value::as_str)
                && symlink_metadata_opt_strict(Path::new(qp))?.is_some()
            {
                return Ok(true);
            }
        }
    }
    if let Some(arr) = peek
        .get("created_skill_links")
        .and_then(serde_json::Value::as_array)
    {
        for sl in arr {
            if let Some(sp) = sl.get("staging_path").and_then(serde_json::Value::as_str)
                && symlink_metadata_opt_strict(Path::new(sp))?.is_some()
            {
                return Ok(true);
            }
        }
    }
    if peek
        .get("pending_cleanup_dirs")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        return Ok(true);
    }
    Ok(false)
}

#[cfg(all(test, unix))]
std::thread_local! {
    /// Test-only switch (`R25` §6.1): allows a Unix test to bypass ONLY the Unix-only
    /// `staging_dev_ino.is_none()` gate in `validate_recovery_record_completeness` so full
    /// `recover_incomplete_transactions` reaches and proves `check_digest_only_in_progress_rollback_guard`
    /// end-to-end without false positives!
    static TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Cross-platform fail-closed rollback guard for interrupted digest-only operations (`R24`/`R25` §3.3):
/// when a non-Unix (or digest-only) op crashed AFTER `OpStart` and BEFORE `OpDone` without an OS
/// `staging_dev_ino`, rollback MUST fail closed preserving the `rollback/` backup `A` and
/// transaction whenever:
/// - for replacements: `dest` does NOT currently verify as the original preimage `A` (whether `dest`
///   holds `B`, holds uncertain occupant `C`, is non-regular, or is absent!);
/// - for create-only ops: `dest` exists on disk (holding `B` or any uncertain occupant).
fn check_digest_only_in_progress_rollback_guard(
    op: &TxFileOp,
    dest_exists: bool,
    cur_sha: Option<&str>,
    transfer_id: &str,
) -> Result<()> {
    if !op.in_progress || op.completed || op.staging_dev_ino.is_some() {
        return Ok(());
    }
    if op.create_only {
        if dest_exists {
            bail!(
                "rollback cannot prove ownership of interrupted digest-only create-only op at {} (lacking staging_dev_ino and OpDone); refusing to mark ROLLED_BACK and preserving transaction {} (R24 §3.3)",
                op.dest_path,
                transfer_id
            );
        }
        return Ok(());
    }
    let matches_verified_preimage_a = cur_sha.is_some_and(|sha| {
        op.expected_preimage_sha256
            .as_deref()
            .is_some_and(|exp| exp.eq_ignore_ascii_case(sha))
    });
    if !matches_verified_preimage_a {
        bail!(
            "rollback cannot safely discard preimage backup for interrupted digest-only replacement at {} (destination does not verify as original preimage without staging_dev_ino or OpDone); preserving rollback backup and transaction {} (R24 §3.3)",
            op.dest_path,
            transfer_id
        );
    }
    Ok(())
}

/// Recover any unfinished prior transaction under `~/.constant/brain/transactions/`
/// and clean orphaned decrypted staging directories under `~/.constant/brain/staging/`
/// before starting a new unpack/calibrate operation.
pub fn recover_incomplete_transactions(constant_home: &Path) -> Result<usize> {
    recover_incomplete_transactions_excluding(constant_home, None)
}

pub(crate) fn recover_incomplete_transactions_excluding(
    constant_home: &Path,
    active_staging_id: Option<&str>,
) -> Result<usize> {
    let mut recovered = 0usize;
    let tx_root = constant_home.join("brain").join("transactions");
    let tx_root_is_dir = match symlink_metadata_opt_strict(&tx_root)? {
        None => false,
        Some(m) if m.file_type().is_symlink() => {
            bail!("refusing symlinked transactions root {}", tx_root.display());
        }
        Some(m) => m.is_dir(),
    };
    if tx_root_is_dir {
        // Verify `tx_root` via full root-anchored `O_NOFOLLOW` descriptor walk (P0-06)!
        #[cfg(unix)]
        {
            let _dir_fd = crate::brain::archive::open_dir_fd_contained(&tx_root, None, false)?;
        }
        let entries = fs::read_dir(&tx_root)
            .with_context(|| format!("failed to scan transactions dir {}", tx_root.display()))?;
        for entry in entries {
            let entry = entry?;
            let tx_dir = entry.path();
            let meta = fs::symlink_metadata(&tx_dir)
                .with_context(|| format!("failed to stat transaction dir {}", tx_dir.display()))?;
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked transaction directory {}",
                    tx_dir.display()
                );
            }
            if !meta.is_dir() {
                continue;
            }
            let jpath = tx_dir.join("journal.json");
            match fs::symlink_metadata(&jpath) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(e).with_context(|| format!("failed to stat {}", jpath.display()));
                }
                Ok(_) => {}
            }
            let raw =
                read_regular_owned_single_link_bounded_no_follow(&jpath, MAX_JOURNAL_BYTES as u64)?;
            // P1-33 upgrade compatibility + R5-P0-01 & R7-P0-01 & P1-34 restartable terminal cleanup:
            // Only skip terminal `CLEANED`/`ROLLED_BACK` journals via fast path when ZERO leftover
            // rollback dirs, engram rollbacks, swap/quarantine artifacts, pending cleanup dirs,
            // or current-schema WAL artifacts exist!
            let peek: serde_json::Value = serde_json::from_slice(&raw)
                .with_context(|| format!("corrupted transaction journal {}", jpath.display()))?;
            let rollback_dir = tx_dir.join("rollback");
            let cleanup_log_path = tx_dir.join("journal.cleanup.jsonl");
            let pending_modes_path = tx_dir.join(PENDING_MODES_WAL_NAME);
            let has_rollback_dir = symlink_metadata_opt_strict(&rollback_dir)?.is_some();
            let has_cleanup_log = symlink_metadata_opt_strict(&cleanup_log_path)?.is_some();
            let has_pending_modes = symlink_metadata_opt_strict(&pending_modes_path)?.is_some();
            let has_engram_rollbacks = peek
                .get("engram_rollbacks")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            let has_leftover_artifacts = peek_has_leftover_swap_or_quarantine(&peek)?
                || has_cleanup_log
                || has_pending_modes;
            let schema_str = peek
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("<missing>");
            let is_current_schema = schema_str == TRANSACTION_SCHEMA;
            // R10-03: Enforce schema-version compatibility FIRST — BEFORE any WAL tail repair,
            // terminal cleanup, or recovery mutation! Quiet historical terminal journals
            // (`CLEANED` / `ROLLED_BACK` with zero rollback dir, engram rollbacks, or leftover
            // swap/quarantine/cleanup artifacts) are skipped cleanly with zero disk writes; every
            // other non-current-schema journal is inspected strictly READ-ONLY and refused without
            // mutating a single byte of `tx_dir`!
            if !is_current_schema {
                let state_str = peek.get("state").and_then(serde_json::Value::as_str);
                let is_quiet_terminal = matches!(state_str, Some("CLEANED") | Some("ROLLED_BACK"))
                    && !has_rollback_dir
                    && !has_engram_rollbacks
                    && !has_leftover_artifacts;
                if is_quiet_terminal {
                    continue;
                }
                let mut effective_state = state_str.unwrap_or("<unknown>").to_string();
                let ev_path = tx_dir.join("journal.events.jsonl");
                if !matches!(
                    state_str,
                    Some("COMMITTED") | Some("ROLLED_BACK") | Some("CLEANED")
                ) && let Ok(ev_raw) = read_regular_owned_single_link_bounded_no_follow(
                    &ev_path,
                    MAX_JOURNAL_BYTES as u64,
                ) {
                    for chunk in ev_raw.split(|&b| b == b'\n') {
                        if let Ok(line_str) = std::str::from_utf8(chunk)
                            && let Ok(v) =
                                serde_json::from_str::<serde_json::Value>(line_str.trim())
                            && v.get("ev").and_then(serde_json::Value::as_str) == Some("state")
                            && let Some(st) = v.get("state").and_then(serde_json::Value::as_str)
                        {
                            effective_state = st.to_string();
                        }
                    }
                }
                bail!(
                    "incomplete or artifact-bearing legacy transaction {} uses legacy recovery schema `{}` (current `{}`, effective state `{}`); historical mutation/ownership ordering makes completeness unknowable — refusing automatic recovery or WAL/cleanup mutation and preserving {} verbatim for manual reconciliation",
                    peek.get("transfer_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("<unknown>"),
                    schema_str,
                    TRANSACTION_SCHEMA,
                    effective_state,
                    tx_dir.display()
                );
            }
            let mut journal: TransactionJournal =
                serde_json::from_value(peek).with_context(|| {
                    format!(
                        "incompatible incomplete transaction journal {}",
                        jpath.display()
                    )
                })?;

            // Strict WAL replay over raw bytes (P0-02):
            // Replay `journal.events.jsonl` ONLY when `journal.json` itself is NOT yet in a
            // terminal/committed snapshot state (`Committed` / `RolledBack` / `Cleaned`), because
            // saving a terminal `journal.json` already captured all prior WAL state and stripped
            // completed rollback payloads — replaying historical WAL events onto a terminal
            // snapshot would resurrect cleared `engram_rollbacks` and break idempotency!
            let ev_path = tx_dir.join("journal.events.jsonl");
            let ev_exists = !matches!(
                journal.state,
                TxState::Committed | TxState::RolledBack | TxState::Cleaned
            ) && match fs::symlink_metadata(&ev_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    return Err(e).with_context(|| format!("failed to stat {}", ev_path.display()));
                }
                Ok(_) => true,
            };
            let mut ev_repaired_bytes: Option<Vec<u8>> = None;
            if ev_exists {
                let ev_raw = read_regular_owned_single_link_bounded_no_follow(
                    &ev_path,
                    MAX_JOURNAL_BYTES as u64,
                )?;
                let ends_with_nl = ev_raw.ends_with(b"\n");
                let chunks: Vec<&[u8]> = ev_raw.split(|&b| b == b'\n').collect();
                let last_idx = chunks.len().saturating_sub(1);
                let mut valid_complete_lines: Vec<String> = Vec::new();
                let mut needs_tail_repair = false;
                for (idx, chunk) in chunks.iter().enumerate() {
                    if chunk.iter().all(|b| b.is_ascii_whitespace()) {
                        continue;
                    }
                    let is_partial_tail = !ends_with_nl && idx == last_idx;
                    let line_str = match std::str::from_utf8(chunk) {
                        Ok(s) => s.trim(),
                        Err(e) => {
                            if is_partial_tail {
                                needs_tail_repair = true;
                                continue;
                            }
                            bail!(
                                "non-UTF-8 interior WAL line {} in {}: {e}",
                                idx + 1,
                                ev_path.display()
                            );
                        }
                    };
                    match serde_json::from_str::<TxJournalEvent>(line_str) {
                        Ok(ev) => {
                            journal.apply_event(&ev).with_context(|| {
                                format!(
                                    "invalid WAL event at line {} in {}",
                                    idx + 1,
                                    ev_path.display()
                                )
                            })?;
                            valid_complete_lines.push(line_str.to_string());
                            if is_partial_tail {
                                // Establish a newline-terminated WAL boundary AFTER validation
                                // and BEFORE recovery appends any new `O_APPEND` events (`R8-P0-03` & `R10-03`)!
                                needs_tail_repair = true;
                            }
                        }
                        Err(e) => {
                            if is_partial_tail {
                                needs_tail_repair = true;
                            } else {
                                bail!(
                                    "corrupted WAL event at line {} in {}: {e}",
                                    idx + 1,
                                    ev_path.display()
                                );
                            }
                        }
                    }
                }
                if needs_tail_repair {
                    ev_repaired_bytes = Some(if valid_complete_lines.is_empty() {
                        Vec::new()
                    } else {
                        format!("{}\n", valid_complete_lines.join("\n")).into_bytes()
                    });
                }
            }

            let has_displaced_verified_wal =
                symlink_metadata_opt_strict(&tx_dir.join(DISPLACED_VERIFIED_WAL_NAME))?.is_some();
            let mut has_leftover_swap_or_q =
                has_cleanup_log || has_pending_modes || has_displaced_verified_wal;
            if !has_leftover_swap_or_q {
                for op in &journal.ops {
                    if let Some(sp) = op.swap_path.as_deref()
                        && sibling_or_iso_exists_strict(Path::new(sp))?
                    {
                        has_leftover_swap_or_q = true;
                        break;
                    }
                    if op.create_only
                        && let Some(sp) = op.staging_path.as_deref()
                        && sibling_or_iso_exists_strict(Path::new(sp))?
                    {
                        has_leftover_swap_or_q = true;
                        break;
                    }
                }
            }
            if !has_leftover_swap_or_q {
                for rs in &journal.rollback_swaps {
                    if sibling_or_iso_exists_strict(Path::new(&rs.swap_path))? {
                        has_leftover_swap_or_q = true;
                        break;
                    }
                }
            }
            if !has_leftover_swap_or_q {
                for qu in &journal.quarantine_unlinks {
                    if matches!(
                        qu.detach_state,
                        Some(QuarantineDetachState::Failed | QuarantineDetachState::Disposed)
                    ) {
                        continue;
                    }
                    let qp = Path::new(&qu.quarantine_path);
                    if qu.detach_state == Some(QuarantineDetachState::LegacyDetachFailed) {
                        let owned = [qu.expected_dev_ino];
                        let iso_holds_owned = match iso_sibling_path_for(qp) {
                            Some(p) if p != qp => path_holds_any_dev_ino_strict(&p, &owned)?,
                            _ => false,
                        };
                        let iso2_holds_owned = match iso2_sibling_path_for(qp) {
                            Some(p) if p != qp => path_holds_any_dev_ino_strict(&p, &owned)?,
                            _ => false,
                        };
                        if path_holds_any_dev_ino_strict(qp, &owned)?
                            || iso_holds_owned
                            || iso2_holds_owned
                        {
                            has_leftover_swap_or_q = true;
                            break;
                        }
                        continue;
                    }
                    let iso2_exists = match iso2_sibling_path_for(qp) {
                        Some(p2) if p2 != qp => symlink_metadata_opt_strict(&p2)?.is_some(),
                        _ => false,
                    };
                    if sibling_or_iso_exists_strict(qp)? || iso2_exists {
                        has_leftover_swap_or_q = true;
                        break;
                    }
                }
            }
            if !has_leftover_swap_or_q {
                for snap in &journal.created_vault_snapshots {
                    if let Some(sp) = snap.staging_path.as_deref()
                        && sibling_or_iso_exists_strict(Path::new(sp))?
                    {
                        has_leftover_swap_or_q = true;
                        break;
                    }
                }
            }
            if !has_leftover_swap_or_q {
                for sl in &journal.created_skill_links {
                    if let Some(sp) = sl.staging_path.as_deref()
                        && symlink_metadata_opt_strict(Path::new(sp))?.is_some()
                    {
                        has_leftover_swap_or_q = true;
                        break;
                    }
                }
            }

            if matches!(journal.state, TxState::Cleaned | TxState::RolledBack) {
                if symlink_metadata_opt_strict(&rollback_dir)?.is_some()
                    || !journal.engram_rollbacks.is_empty()
                    || has_leftover_swap_or_q
                    || !journal.pending_cleanup_dirs.is_empty()
                {
                    reconcile_terminal_journal_artifacts(&mut journal, constant_home)?;
                    // Blocker #1 (`R10-07`): Pending-directory deletion is EXCLUSIVELY a
                    // `COMMITTED`-transaction operation! A `ROLLED_BACK` (or `CLEANED`) journal
                    // MUST NEVER delete a restored pending scope directory!
                    remove_rollback_dir_strict(&rollback_dir)?;
                    let _ = unlink_in_dir_fd(&cleanup_log_path)?;
                    journal.engram_rollbacks.clear();
                    journal.rollback_swaps.clear();
                    journal.quarantine_unlinks.clear();
                    journal.pending_cleanup_dirs.clear();
                    for sl in &mut journal.created_skill_links {
                        sl.staging_path = None;
                    }
                    journal.save(constant_home)?;
                    let _ = unlink_in_dir_fd(&tx_dir.join(DISPLACED_VERIFIED_WAL_NAME))?;
                    recovered += 1;
                }
                continue;
            }
            if journal.state == TxState::Committed {
                reconcile_terminal_journal_artifacts(&mut journal, constant_home)?;
                remove_pending_cleanup_dirs_strict(&journal, constant_home)?;
                remove_rollback_dir_strict(&rollback_dir)?;
                let _ = unlink_in_dir_fd(&cleanup_log_path)?;
                journal.engram_rollbacks.clear();
                journal.rollback_swaps.clear();
                journal.quarantine_unlinks.clear();
                journal.pending_cleanup_dirs.clear();
                for sl in &mut journal.created_skill_links {
                    sl.staging_path = None;
                }
                journal.state = TxState::Cleaned;
                journal.save(constant_home)?;
                let _ = unlink_in_dir_fd(&tx_dir.join(DISPLACED_VERIFIED_WAL_NAME))?;
                recovered += 1;
                continue;
            }
            if journal.state == TxState::Applying {
                // R4-P0-01 & R6-P0-01: Explicit schema-version dispatch BEFORE performing ANY reversal!
                // Both `constant-brain-transaction/v1` (Round 2/3) and `constant-brain-transaction/v2`
                // (Round 4/5, which did not record `StateBackupMutated` or overwrite `staging_dev_ino`)
                // lack complete ownership proof — refuse automatic rollback, preserve the entire
                // transaction directory intact, and NEVER mark `ROLLED_BACK`!
                if journal.schema != TRANSACTION_SCHEMA {
                    bail!(
                        "incomplete legacy transaction {} uses legacy recovery schema `{}` (current `{}`); historical mutation/ownership ordering makes completeness unknowable — refusing automatic rollback and preserving {} for manual reconciliation",
                        journal.transfer_id,
                        journal.schema,
                        TRANSACTION_SCHEMA,
                        tx_dir.display()
                    );
                }

                // Defense-in-depth guard in case a v3 journal carries unverified legacy records.
                let has_legacy_unverified_creations = journal
                    .created_vault_snapshots
                    .iter()
                    .any(|s| s.legacy_unverified)
                    || journal
                        .created_skill_links
                        .iter()
                        .any(|s| s.legacy_unverified);
                let has_legacy_whole_ledger_backup = journal
                    .state_backups
                    .iter()
                    .any(|sb| is_shared_ledger_path(Path::new(&sb.target_path), constant_home));
                let has_legacy_r3_engram_rollback = journal.engram_rollbacks.iter().any(|rb| {
                    rb.mutation_id.trim().is_empty()
                        || rb.merge_ts.is_some()
                        || !rb.merged_preimages.is_empty()
                });
                if has_legacy_unverified_creations
                    || has_legacy_whole_ledger_backup
                    || has_legacy_r3_engram_rollback
                {
                    bail!(
                        "incomplete transaction {} ({}) contains unverified legacy recovery records (legacy_creations={has_legacy_unverified_creations}, whole_ledger_backup={has_legacy_whole_ledger_backup}, legacy_inline_engrams={has_legacy_r3_engram_rollback}); refusing partial or destructive rollback and preserving {} for manual inspection",
                        journal.transfer_id,
                        journal.schema,
                        tx_dir.display()
                    );
                }

                // 0. Parse `journal.cleanup.jsonl` READ-ONLY and validate COMPLETE ownership/direction
                //    metadata BEFORE writing ANY WAL tail repair or mutating a single byte of `tx_dir`
                //    (`R10-03` & Blocker #6)!
                let (mut prior_cleanup_qus, cleanup_repaired_bytes) =
                    parse_cleanup_wal_readonly(&tx_dir)?;
                let (_pending_modes_pre, pending_modes_repaired_bytes) =
                    parse_pending_modes_wal_readonly(&tx_dir)?;
                validate_recovery_record_completeness(&journal, &prior_cleanup_qus, &tx_dir)?;
                if let Some(repaired) = ev_repaired_bytes.as_deref() {
                    write_atomic_file_mode(&ev_path, repaired, 0o600, true)?;
                }
                write_repaired_cleanup_wal_if_needed(&tx_dir, cleanup_repaired_bytes.as_deref())?;
                write_repaired_pending_modes_wal_if_needed(
                    &tx_dir,
                    pending_modes_repaired_bytes.as_deref(),
                )?;
                // 0.25 (`R10-01`, `R12` Blocker #4, `R24` §3.4): Run mode-aware hard-link alias
                //      reconciliation (including `prior_cleanup_qus`!) BEFORE generic quarantine
                //      reconciliation so any surviving 2-link frozen (`0400`) preimage alias persists
                //      `pending_modes.jsonl` intent and restores `original_mode` BEFORE the alias
                //      is removed!
                reconcile_all_hardlink_aliases(
                    constant_home,
                    &tx_dir,
                    &mut journal,
                    &mut prior_cleanup_qus,
                    false,
                )?;

                let rm_conflict_tag = format!("{}-rm", journal.transfer_id);
                for qu in &prior_cleanup_qus {
                    reconcile_quarantine_unlink_full_with_guard_and_symlink_target(
                        Path::new(&qu.target_path),
                        Path::new(&qu.quarantine_path),
                        qu.expected_dev_ino,
                        qu.expected_sha256.as_deref(),
                        qu.is_symlink.unwrap_or(false),
                        qu.expected_symlink_target_sha256.as_deref(),
                        &[rm_conflict_tag.as_str()],
                        qu.detach_state,
                        qu.detached_dev_ino,
                        qu.pre_unlink_guarded && qu.strict_pre_unlink_fenced,
                        |phase| {
                            record_quarantine_phase_to_cleanup_wal(
                                &tx_dir,
                                Path::new(&qu.target_path),
                                Path::new(&qu.quarantine_path),
                                qu.expected_dev_ino,
                                qu.expected_sha256.as_deref(),
                                qu.is_symlink.unwrap_or(false),
                                qu.expected_symlink_target_sha256.as_deref(),
                                phase,
                            )
                        },
                    )?;
                }
                let prior_qus = journal.quarantine_unlinks.clone();
                for qu in &prior_qus {
                    reconcile_quarantine_unlink_full_with_guard_and_symlink_target(
                        Path::new(&qu.target_path),
                        Path::new(&qu.quarantine_path),
                        qu.expected_dev_ino,
                        qu.expected_sha256.as_deref(),
                        qu.is_symlink.unwrap_or(false),
                        qu.expected_symlink_target_sha256.as_deref(),
                        &[rm_conflict_tag.as_str()],
                        qu.detach_state,
                        qu.detached_dev_ino,
                        qu.pre_unlink_guarded && qu.strict_pre_unlink_fenced,
                        |phase| {
                            #[cfg(all(test, unix))]
                            if matches!(phase, QuarantineDetachPhase::Disposed)
                                && TEST_UNPACK_QUARANTINE_DISPOSED_FAIL_ONCE.replace(false)
                            {
                                bail!(
                                    "injected R35 §6C #3 unpack quarantine Disposed persistence failure"
                                );
                            }
                            record_quarantine_phase_to_journal(
                                &mut journal,
                                constant_home,
                                Path::new(&qu.target_path),
                                Path::new(&qu.quarantine_path),
                                qu.expected_dev_ino,
                                qu.expected_sha256.as_deref(),
                                qu.is_symlink.unwrap_or(false),
                                qu.expected_symlink_target_sha256.as_deref(),
                                phase,
                            )
                        },
                    )?;
                }

                // 0.5. Reconcile rollback-direction swap/quarantine siblings (`direction == Rollback`)
                //      created by a prior interrupted rollback attempt BEFORE step 1 inspects `ops`
                //      (`R8-P0-01`, `R10-03`):
                //      - If rollback quarantined our `B` and crashed leaving `dest` vacant, restore `B`
                //        non-replacing into `dest` and DO NOT block step 1 / step 5 so backup-`A`
                //        restoration immediately finishes!
                //      - If rollback displaced an unexpected 3rd-party `C`, restore or preserve `C`
                //        and record `rs.target_path` in `preserved_unexpected_dests` so step 1 / step 5
                //        NEVER overwrites `C` with backup `A`!
                let mut preserved_unexpected_dests: BTreeSet<String> = BTreeSet::new();
                let transfer_id_str = journal.transfer_id.clone();
                let prior_rollback_direction_swaps: Vec<TxRollbackSwap> = journal
                    .rollback_swaps
                    .iter()
                    .rev()
                    .filter(|rs| {
                        rs.direction == Some(SwapDirection::Rollback)
                            && rs.is_rollback_op == Some(true)
                    })
                    .cloned()
                    .collect();
                let verified_displaced_swaps =
                    std::cell::RefCell::new(load_verified_displaced_swaps(&tx_dir)?);
                // R29 P1-F: Bind fallback quarantine records to their originating `.swap-*`
                // attempt via `(target_path, paired_swap_path, staging_dev_ino)` so an earlier
                // fallback record NEVER misclassifies a later distinct swap attempt after inode
                // reuse! Keep legacy 2-field correlation ONLY for pre-R29 records lacking
                // `paired_swap_path`.
                type PairedFallbackKey = (String, String, Option<(u64, u64)>);
                let mut rb_fallback_paired: std::collections::HashSet<PairedFallbackKey> =
                    std::collections::HashSet::new();
                let mut rb_fallback_legacy_attempts: std::collections::HashSet<(
                    String,
                    Option<(u64, u64)>,
                )> = std::collections::HashSet::new();
                let mut rb_fallback_legacy_targets_no_ino: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                for rs in &prior_rollback_direction_swaps {
                    if rs.is_fallback_quarantine == Some(true) {
                        if let Some(ref psp) = rs.paired_swap_path {
                            rb_fallback_paired.insert((
                                rs.target_path.clone(),
                                psp.clone(),
                                rs.staging_dev_ino,
                            ));
                        } else {
                            rb_fallback_legacy_attempts
                                .insert((rs.target_path.clone(), rs.staging_dev_ino));
                            if rs.staging_dev_ino.is_none() {
                                rb_fallback_legacy_targets_no_ino.insert(rs.target_path.clone());
                            }
                        }
                    }
                }
                for rs in &prior_rollback_direction_swaps {
                    let p = Path::new(&rs.swap_path);
                    if !is_journaled_swap_or_quarantine_name(p) {
                        continue;
                    }
                    let target = Path::new(&rs.target_path);
                    // R21 §2.5 & R29 P0-A: Conflict alias check MUST precede content-dependent
                    // classification AND persist durable disposition inside the primitive!
                    if let Some(cur_ino) = stat_dev_ino_no_follow_strict(p)?
                        && unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                            target,
                            p,
                            &transfer_id_str,
                            cur_ino,
                            || {
                                append_and_track_verified_displaced_swap(
                                    &tx_dir,
                                    Some(&verified_displaced_swaps),
                                    VerifiedDisplacedSwapRecord {
                                        target_path: rs.target_path.clone(),
                                        swap_path: rs.swap_path.clone(),
                                        staging_dev_ino: rs.staging_dev_ino,
                                        observed_displaced_dev_ino: None,
                                        preimage_verified: false,
                                    },
                                )
                            },
                        )?
                    {
                        continue;
                    }
                    match classify_swap_artifact(
                        p,
                        rs.staging_dev_ino,
                        &rs.replacement_sha256,
                        rs.expected_displaced_sha256.as_deref(),
                        rs.expected_displaced_dev_ino,
                    )? {
                        SwapArtifactKind::Absent => {}
                        SwapArtifactKind::OurStaging { dev_ino } => {
                            // R28 P0-02 / R29 P0-A: Persist durable disposition STRICTLY BEFORE
                            // unlinking unused Step 0.5 staging sibling & update in-memory view!
                            append_and_track_verified_displaced_swap(
                                &tx_dir,
                                Some(&verified_displaced_swaps),
                                VerifiedDisplacedSwapRecord {
                                    target_path: rs.target_path.clone(),
                                    swap_path: rs.swap_path.clone(),
                                    staging_dev_ino: rs.staging_dev_ino.or(Some(dev_ino)),
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )?;
                            let removed = unlink_owned_with_journal_wal(
                                &mut journal,
                                constant_home,
                                p,
                                dev_ino,
                                Some(&rs.replacement_sha256),
                            )?;
                            ensure_owned_alias_removed(
                                removed,
                                p,
                                Some(target),
                                dev_ino,
                                Some(&rs.replacement_sha256),
                            )?;
                        }
                        SwapArtifactKind::ExpectedPreimage { dev_ino } => {
                            // R20 Blocker #5 & R29 P0-A: Reconcile interrupted conflict publication
                            // FIRST BEFORE checking whether `target` is vacant!
                            if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                                target,
                                p,
                                &transfer_id_str,
                                dev_ino,
                                || {
                                    append_and_track_verified_displaced_swap(
                                        &tx_dir,
                                        Some(&verified_displaced_swaps),
                                        VerifiedDisplacedSwapRecord {
                                            target_path: rs.target_path.clone(),
                                            swap_path: rs.swap_path.clone(),
                                            staging_dev_ino: rs.staging_dev_ino,
                                            observed_displaced_dev_ino: None,
                                            preimage_verified: false,
                                        },
                                    )
                                },
                            )? {
                                continue;
                            }
                            // `p` holds our transaction-owned `B` displaced by a prior rollback attempt.
                            if symlink_metadata_opt_strict(target)?.is_none() {
                                // Rollback crashed after quarantining `B` leaving `dest` vacant!
                                // Restore `B` into vacant `dest` with explicit known `expected_swap_sha`
                                // (enabling 2-pass confirmation hashing — `R29` P1-A!) and record
                                // durable disposition right before moving `p` -> `target`!
                                let outcome =
                                    swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                                        target,
                                        p,
                                        rs.staging_dev_ino,
                                        &rs.replacement_sha256,
                                        dev_ino,
                                        rs.expected_displaced_sha256.as_deref(),
                                        None,
                                        &transfer_id_str,
                                        |rm_path, exp_id, phase| {
                                            record_quarantine_phase_to_journal(
                                                &mut journal,
                                                constant_home,
                                                target,
                                                rm_path,
                                                exp_id,
                                                Some(&rs.replacement_sha256),
                                                false,
                                                None,
                                                phase,
                                            )
                                        },
                                        || {
                                            append_and_track_verified_displaced_swap(
                                                &tx_dir,
                                                Some(&verified_displaced_swaps),
                                                VerifiedDisplacedSwapRecord {
                                                    target_path: target.display().to_string(),
                                                    swap_path: p.display().to_string(),
                                                    staging_dev_ino: rs.staging_dev_ino,
                                                    observed_displaced_dev_ino: None,
                                                    preimage_verified: false,
                                                },
                                            )
                                        },
                                    )?;
                                if outcome == SwapBackOutcome::PreservedConflict {
                                    verify_dest_drifted_after_swap_conflict(
                                        target,
                                        rs.staging_dev_ino,
                                        &rs.replacement_sha256,
                                    )?;
                                }
                            } else {
                                // R27 §3.1 / R29 P0-A: `dest` is already occupied (backup `A` was
                                // installed or a newer writer replaced it) and `p` holds verified
                                // displaced `B`! Persist durable exchange disposition STRICTLY
                                // BEFORE unlinking `B` & update in-memory view!
                                append_and_track_verified_displaced_swap(
                                    &tx_dir,
                                    Some(&verified_displaced_swaps),
                                    VerifiedDisplacedSwapRecord {
                                        target_path: target.display().to_string(),
                                        swap_path: p.display().to_string(),
                                        staging_dev_ino: rs.staging_dev_ino,
                                        observed_displaced_dev_ino: None,
                                        preimage_verified: false,
                                    },
                                )?;
                                let removed = unlink_owned_with_journal_wal(
                                    &mut journal,
                                    constant_home,
                                    p,
                                    dev_ino,
                                    rs.expected_displaced_sha256.as_deref(),
                                )?;
                                ensure_owned_alias_removed(
                                    removed,
                                    p,
                                    Some(target),
                                    dev_ino,
                                    rs.expected_displaced_sha256.as_deref(),
                                )?;
                            }
                        }
                        SwapArtifactKind::UnexpectedDisplaced { dev_ino } => {
                            if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                                target,
                                p,
                                &transfer_id_str,
                                dev_ino,
                                || {
                                    append_and_track_verified_displaced_swap(
                                        &tx_dir,
                                        Some(&verified_displaced_swaps),
                                        VerifiedDisplacedSwapRecord {
                                            target_path: rs.target_path.clone(),
                                            swap_path: rs.swap_path.clone(),
                                            staging_dev_ino: rs.staging_dev_ino,
                                            observed_displaced_dev_ino: None,
                                            preimage_verified: false,
                                        },
                                    )
                                },
                            )? {
                                continue;
                            }
                            if !unlink_same_inode_private_alias_if_nlink2_with_disposition(
                                p,
                                target,
                                Some(dev_ino),
                                || {
                                    append_and_track_verified_displaced_swap(
                                        &tx_dir,
                                        Some(&verified_displaced_swaps),
                                        VerifiedDisplacedSwapRecord {
                                            target_path: rs.target_path.clone(),
                                            swap_path: rs.swap_path.clone(),
                                            staging_dev_ino: rs.staging_dev_ino,
                                            observed_displaced_dev_ino: None,
                                            preimage_verified: false,
                                        },
                                    )
                                },
                            )? {
                                refuse_if_alias_still_shares_dest_inode(p, target)?;
                                let target_meta = symlink_metadata_opt_strict(target)?;
                                let dest_is_our_backup = if target_meta
                                    .as_ref()
                                    .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
                                {
                                    let (cur_sha, cur_stat) = stat_and_hash_regular_file_no_follow(
                                        target,
                                        MAX_DRY_MASTER_BYTES,
                                    )?;
                                    let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                                    cur_sha.eq_ignore_ascii_case(&rs.replacement_sha256)
                                        && rs.staging_dev_ino.is_none_or(|e| cur_dev_ino == Some(e))
                                } else {
                                    false
                                };
                                let is_rb_non_exchange_structural = rs.is_fallback_quarantine
                                    == Some(true)
                                    || rb_fallback_paired.contains(&(
                                        rs.target_path.clone(),
                                        rs.swap_path.clone(),
                                        rs.staging_dev_ino,
                                    ))
                                    || rb_fallback_legacy_attempts
                                        .contains(&(rs.target_path.clone(), rs.staging_dev_ino))
                                    || (rs.staging_dev_ino.is_none()
                                        && rb_fallback_legacy_targets_no_ino
                                            .contains(&rs.target_path));
                                let rb_unexpected_disp = verified_displaced_swaps
                                    .borrow()
                                    .classify_unexpected_occupant(
                                        &rs.target_path,
                                        &rs.swap_path,
                                        rs.staging_dev_ino,
                                        rs.expected_displaced_dev_ino,
                                        dev_ino,
                                    );
                                if !is_rb_non_exchange_structural && dest_is_our_backup {
                                    match rb_unexpected_disp {
                                        SwapUnexpectedDisposition::AffirmativelyObserved => {
                                            let outcome =
                                                swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
                                                    target,
                                                    p,
                                                    rs.staging_dev_ino,
                                                    &rs.replacement_sha256,
                                                    dev_ino,
                                                    None,
                                                    &transfer_id_str,
                                                    |rm_path, exp_id, phase| {
                                                        record_quarantine_phase_to_journal(
                                                            &mut journal,
                                                            constant_home,
                                                            target,
                                                            rm_path,
                                                            exp_id,
                                                            Some(&rs.replacement_sha256),
                                                            false,
                                                            None,
                                                            phase,
                                                        )
                                                    },
                                                    || {
                                                        append_and_track_verified_displaced_swap(
                                                            &tx_dir,
                                                            Some(&verified_displaced_swaps),
                                                            VerifiedDisplacedSwapRecord {
                                                                target_path: target
                                                                    .display()
                                                                    .to_string(),
                                                                swap_path: p.display().to_string(),
                                                                staging_dev_ino: rs.staging_dev_ino,
                                                                observed_displaced_dev_ino: None,
        preimage_verified: false,
                                                            },
                                                        )
                                                    },
                                                )?;
                                            if outcome == SwapBackOutcome::PreservedConflict {
                                                verify_dest_drifted_after_swap_conflict(
                                                    target,
                                                    rs.staging_dev_ino,
                                                    &rs.replacement_sha256,
                                                )?;
                                            }
                                        }
                                        SwapUnexpectedDisposition::Contradicted => {
                                            let _ =
                                                preserve_unexpected_displaced_noreplace_with_disposition(
                                                    target,
                                                    p,
                                                    &transfer_id_str,
                                                    Some(dev_ino),
                                                    || {
                                                        append_and_track_verified_displaced_swap(
                                                            &tx_dir,
                                                            Some(&verified_displaced_swaps),
                                                            VerifiedDisplacedSwapRecord {
                                                                target_path: rs.target_path.clone(),
                                                                swap_path: rs.swap_path.clone(),
                                                                staging_dev_ino: rs.staging_dev_ino,
                                                                observed_displaced_dev_ino: None,
        preimage_verified: false,
                                                            },
                                                        )
                                                    },
                                                )?;
                                        }
                                        SwapUnexpectedDisposition::Unobserved => {
                                            bail!(
                                                "unobserved rollback exchange swap sibling {} holds unexpected occupant {:?} while destination {} holds restored backup without durable post-exchange observation; refusing unverified promotion and preserving destination, swap sibling, backup, and Applying journal (R33 P0-01)",
                                                p.display(),
                                                dev_ino,
                                                target.display()
                                            );
                                        }
                                    }
                                } else {
                                    let _ =
                                        preserve_unexpected_displaced_noreplace_with_disposition(
                                            target,
                                            p,
                                            &transfer_id_str,
                                            Some(dev_ino),
                                            || {
                                                append_and_track_verified_displaced_swap(
                                                    &tx_dir,
                                                    Some(&verified_displaced_swaps),
                                                    VerifiedDisplacedSwapRecord {
                                                        target_path: rs.target_path.clone(),
                                                        swap_path: rs.swap_path.clone(),
                                                        staging_dev_ino: rs.staging_dev_ino,
                                                        observed_displaced_dev_ino: None,
                                                        preimage_verified: false,
                                                    },
                                                )
                                            },
                                        )?;
                                }
                            }
                            // R14 Blocker #4 & R27 §3.3: Single-observation verified live-file
                            // check — ONLY add `target` to `preserved_unexpected_dests` when
                            // `target` is a PRESENT verified regular file differing from every
                            // transaction-owned publication (never absent, non-regular, or `B`!).
                            if dest_has_verified_independent_live_file(&journal, target)? {
                                preserved_unexpected_dests.insert(rs.target_path.clone());
                            }
                        }
                    }
                }

                // 1. Roll back file ops in reverse order with ownership-aware displaced-object
                //    reconciliation (`R7-P0-01`, `R8-P0-01`, `R8-P0-02`, `P0-03`, `P0-08`):
                //    - Reconcile `op.swap_path` (and any forward fallback `.quarantine-*`) BEFORE
                //      backup-A restore so an unexpected 3rd-party displaced object `C` is restored
                //      back to `dest` (or preserved non-replacing) and NEVER deleted or overwritten!
                let ops_rev: Vec<TxFileOp> = journal.ops.iter().rev().cloned().collect();
                let initial_rswaps: Vec<TxRollbackSwap> = journal.rollback_swaps.clone();
                // R25 §3.2 & R29 P1-F: Correlate forward fallback quarantine attempts by EXACT
                // `(target_path, paired_swap_path, staging_dev_ino)` (falling back to 2-field
                // `(target_path, staging_dev_ino)` ONLY for legacy pre-R29 records lacking
                // `paired_swap_path`)!
                let mut fwd_fallback_paired: std::collections::HashSet<PairedFallbackKey> =
                    std::collections::HashSet::new();
                let mut fwd_fallback_legacy_attempts: std::collections::HashSet<(
                    String,
                    Option<(u64, u64)>,
                )> = std::collections::HashSet::new();
                let mut fwd_fallback_legacy_targets_no_ino: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                for rs in &initial_rswaps {
                    if rs.is_fallback_quarantine == Some(true)
                        && rs.direction == Some(SwapDirection::Forward)
                        && rs.is_rollback_op == Some(false)
                    {
                        if let Some(ref psp) = rs.paired_swap_path {
                            fwd_fallback_paired.insert((
                                rs.target_path.clone(),
                                psp.clone(),
                                rs.staging_dev_ino,
                            ));
                        } else {
                            fwd_fallback_legacy_attempts
                                .insert((rs.target_path.clone(), rs.staging_dev_ino));
                            if rs.staging_dev_ino.is_none() {
                                fwd_fallback_legacy_targets_no_ino.insert(rs.target_path.clone());
                            }
                        }
                    }
                }
                for op in &ops_rev {
                    if preserved_unexpected_dests.contains(&op.dest_path) {
                        continue;
                    }
                    let dest = PathBuf::from(&op.dest_path);
                    let dest_meta = symlink_metadata_opt_strict(&dest)?;
                    let dest_exists = dest_meta.is_some();
                    let dest_probe = if dest_meta
                        .as_ref()
                        .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
                    {
                        // R26 §3.5: Use stable pathname-reverified hashing so a stale open-FD
                        // observation of `A` after `A` disappeared/changed can NEVER satisfy
                        // `check_digest_only_in_progress_rollback_guard` and retire backup `A`!
                        let (cur_sha, cur_stat) = stat_and_hash_regular_file_stable_no_follow(
                            &dest,
                            MAX_DRY_MASTER_BYTES,
                        )?;
                        let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                        #[cfg(unix)]
                        let owns_dest = cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                            && op
                                .staging_dev_ino
                                .is_some_and(|exp_id| cur_dev_ino == Some(exp_id));
                        #[cfg(not(unix))]
                        let owns_dest = cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                            && if let Some(exp_id) = op.staging_dev_ino {
                                cur_dev_ino == Some(exp_id)
                            } else {
                                op.completed
                            };
                        Some((cur_sha, cur_stat, owns_dest))
                    } else {
                        None
                    };
                    let dest_is_ours = dest_probe.as_ref().is_some_and(|(_, _, owns)| *owns);

                    // R31 P0-A: Detect contradictory positive transaction ownership on refused
                    // backup-backed operations STRICTLY BEFORE any destination-changing sibling
                    // swap reconciliation so Step 1 can NEVER install an unrelated swap occupant
                    // over `dest`, unlink transaction-owned `B`, and let Step 6b retire backup `A`!
                    if op.refused && !op.create_only && op.backup_path.is_some() {
                        let matches_preimage =
                            dest_probe.as_ref().is_some_and(|(cur_sha, _, _)| {
                                op.expected_preimage_sha256
                                    .as_deref()
                                    .is_some_and(|exp| cur_sha.eq_ignore_ascii_case(exp))
                            });
                        if dest_is_ours && !matches_preimage {
                            bail!(
                                "refused backup-backed op {} destination {} still holds positive transaction-owned mutation; refusing swap reconciliation and preserving backup, destination, and swap sibling in transaction {} (R30 P0-A)",
                                op.op_index,
                                dest.display(),
                                journal.transfer_id
                            );
                        }
                    }

                    let mut handled_by_swap_reconcile = false;
                    let op_used_forward_fallback = op.swap_path.as_deref().is_some_and(|sp| {
                        fwd_fallback_paired.contains(&(
                            op.dest_path.clone(),
                            sp.to_string(),
                            op.staging_dev_ino,
                        ))
                    }) || fwd_fallback_legacy_attempts
                        .contains(&(op.dest_path.clone(), op.staging_dev_ino))
                        || (op.staging_dev_ino.is_none()
                            && fwd_fallback_legacy_targets_no_ino.contains(&op.dest_path));
                    if let Some(ref sp) = op.swap_path
                        && reconcile_swap_sibling_during_rollback(
                            &mut journal,
                            constant_home,
                            &dest,
                            Path::new(sp),
                            op.staging_dev_ino,
                            &op.proposed_native_sha256,
                            op.expected_preimage_sha256.as_deref(),
                            op.expected_preimage_dev_ino,
                            op.original_mode,
                            dest_is_ours && !op.refused,
                            dest_exists,
                            !op.completed && !op.refused,
                            !op.completed
                                && !op.refused
                                && !op_used_forward_fallback
                                && !verified_displaced_swaps.borrow().matches(
                                    &op.dest_path,
                                    sp,
                                    op.staging_dev_ino,
                                ),
                            Some(&verified_displaced_swaps),
                        )?
                    {
                        handled_by_swap_reconcile = true;
                    }
                    // Also reconcile any forward unsupported-FS fallback `.quarantine-*` for this
                    // `dest` (`direction == Forward`) before considering backup-`A` restore!
                    for rs in initial_rswaps.iter().filter(|rs| {
                        rs.is_fallback_quarantine == Some(true)
                            && rs.direction == Some(SwapDirection::Forward)
                            && rs.is_rollback_op == Some(false)
                            && rs.target_path == op.dest_path
                    }) {
                        let dest_exists_now = symlink_metadata_opt_strict(&dest)?.is_some();
                        if reconcile_swap_sibling_during_rollback(
                            &mut journal,
                            constant_home,
                            &dest,
                            Path::new(&rs.swap_path),
                            rs.staging_dev_ino,
                            &rs.replacement_sha256,
                            rs.expected_displaced_sha256.as_deref(),
                            rs.expected_displaced_dev_ino,
                            op.original_mode,
                            dest_is_ours && !handled_by_swap_reconcile && !op.refused,
                            dest_exists_now,
                            !op.refused,
                            false,
                            Some(&verified_displaced_swaps),
                        )? {
                            handled_by_swap_reconcile = true;
                        }
                    }

                    if handled_by_swap_reconcile || op.refused || (!op.completed && !op.in_progress)
                    {
                        continue;
                    }
                    // R25 §3.3: Enforce the interrupted digest-only rollback guard BEFORE gating
                    // on `cur_sha == proposed_native_sha256` so ANY uncertain destination (B, C,
                    // non-regular, or absent) after an interrupted digest-only replacement preserves
                    // backup `A` and keeps recovery unresolved!
                    check_digest_only_in_progress_rollback_guard(
                        op,
                        dest_exists,
                        dest_probe.as_ref().map(|(sha, _, _)| sha.as_str()),
                        &journal.transfer_id,
                    )?;
                    // R26 §3.2 / R28 P0-04: NEVER discard preimage backup `A` and mark `ROLLED_BACK`
                    // while a replacement destination is ABSENT or NON-REGULAR (directory/symlink/FIFO)!
                    if !op.create_only && op.backup_path.is_some() {
                        match symlink_metadata_opt_strict(&dest)? {
                            None => bail!(
                                "rollback destination {} is absent while replacement op {} retains preimage backup; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R26 §3.2 / R28 P0-04)",
                                dest.display(),
                                op.op_index,
                                journal.transfer_id
                            ),
                            Some(m) if m.file_type().is_symlink() || !m.is_file() => bail!(
                                "rollback destination {} is non-regular while replacement op {} retains preimage backup; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R28 P0-04)",
                                dest.display(),
                                op.op_index,
                                journal.transfer_id
                            ),
                            Some(_) => {}
                        }
                    }
                    if let Some((cur_sha, cur_stat, owns_dest)) = dest_probe
                        && cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                    {
                        if op.create_only {
                            if let Some(exp_id) = op.staging_dev_ino {
                                let removed = unlink_owned_with_journal_wal(
                                    &mut journal,
                                    constant_home,
                                    &dest,
                                    exp_id,
                                    Some(&op.proposed_native_sha256),
                                )
                                .with_context(|| {
                                    format!("rollback failed removing {}", dest.display())
                                })?;
                                // R10-01: Never reach ROLLED_BACK if an unchanged transaction-owned
                                // native file is still sitting on disk!
                                if !removed
                                    && symlink_metadata_opt_strict(&dest)?.is_some()
                                    && stat_dev_ino_no_follow_strict(&dest)? == Some(exp_id)
                                    && stat_and_hash_regular_file_no_follow(
                                        &dest,
                                        MAX_DRY_MASTER_BYTES,
                                    )
                                    .with_context(|| {
                                        format!("rollback failed re-verifying {}", dest.display())
                                    })?
                                    .0
                                    .eq_ignore_ascii_case(&op.proposed_native_sha256)
                                {
                                    bail!(
                                        "rollback could not remove unchanged transaction-owned native file {} (refusing to mark ROLLED_BACK)",
                                        dest.display()
                                    );
                                }
                            } else if op.completed {
                                let removed = unlink_in_dir_fd(&dest).with_context(|| {
                                    format!("rollback failed removing {}", dest.display())
                                })?;
                                if !removed
                                    && symlink_metadata_opt_strict(&dest)?.is_some()
                                    && stat_and_hash_regular_file_no_follow(
                                        &dest,
                                        MAX_DRY_MASTER_BYTES,
                                    )
                                    .with_context(|| {
                                        format!("rollback failed re-verifying {}", dest.display())
                                    })?
                                    .0
                                    .eq_ignore_ascii_case(&op.proposed_native_sha256)
                                {
                                    bail!(
                                        "rollback could not remove unchanged transaction-owned native file {} (refusing to mark ROLLED_BACK)",
                                        dest.display()
                                    );
                                }
                            }
                        } else if owns_dest {
                            let Some(ref bpath) = op.backup_path else {
                                bail!(
                                    "rollback cannot restore owned replacement {} without a recorded backup_path or surviving swap artifact; refusing to mark ROLLED_BACK (R14 Blocker #6)",
                                    dest.display()
                                );
                            };
                            let backup_bytes =
                                read_regular_bounded_no_follow(Path::new(bpath), 64 * 1024 * 1024)?;
                            let bak_sha = sha256::hex_bytes(&backup_bytes);
                            let expected = op
                                .expected_preimage_sha256
                                .as_deref()
                                .filter(|s| is_hex_sha256(s))
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "rollback backup for {} lacks a valid 64-hex expected_preimage_sha256; refusing unverified reinstall (R15 Blocker #4)",
                                        dest.display()
                                    )
                                })?;
                            if !bak_sha.eq_ignore_ascii_case(expected) {
                                bail!(
                                    "rollback backup integrity mismatch for {}: expected {}, got {}",
                                    dest.display(),
                                    expected,
                                    bak_sha
                                );
                            }
                            #[cfg(unix)]
                            let restore_mode = op.original_mode.ok_or_else(|| {
                                anyhow::anyhow!(
                                    "rollback backup for {} lacks recorded Unix original_mode; refusing permission-guessing restore (R15 Blocker #4)",
                                    dest.display()
                                )
                            })? & 0o777;
                            #[cfg(not(unix))]
                            let restore_mode = op.original_mode.unwrap_or(0o600) & 0o777;
                            let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                            #[cfg(all(test, unix))]
                            TEST_STEP1_BEFORE_BACKUP_REPLACE_HOOK.with(|cell| {
                                if let Some(cb) = cell.borrow_mut().as_mut() {
                                    cb();
                                }
                            });
                            // Conditional restore journaling rollback swap artifact BEFORE swap (`R7-P0-01`, `R8-P0-01`, `P0-08`, `R10-03`, Blocker #3, `R26` §3.1, `R29` P1-F)!
                            let mut originating_swap_path: Option<String> = None;
                            let rep_res = replace_atomic_checked_preimage_mode_with_full_wal(
                                &dest,
                                &backup_bytes,
                                restore_mode,
                                cur_stat,
                                Some(&cur_sha),
                                |staging_id, sp| {
                                    if let Some(sp) = sp {
                                        let is_q = is_fallback_quarantine_sibling_name(&sp);
                                        let sp_str = sp.display().to_string();
                                        let paired_swap_path = if is_q {
                                            originating_swap_path.clone()
                                        } else {
                                            originating_swap_path = Some(sp_str.clone());
                                            None
                                        };
                                        journal.append_event(
                                            constant_home,
                                            TxJournalEvent::RollbackSwapRecorded(TxRollbackSwap {
                                                target_path: dest.display().to_string(),
                                                swap_path: sp_str,
                                                staging_dev_ino: staging_id,
                                                replacement_sha256: bak_sha.clone(),
                                                expected_displaced_sha256: Some(cur_sha.clone()),
                                                expected_displaced_dev_ino: cur_dev_ino,
                                                is_fallback_quarantine: Some(is_q),
                                                direction: Some(SwapDirection::Rollback),
                                                is_rollback_op: Some(true),
                                                paired_swap_path,
                                            }),
                                        )?;
                                    }
                                    Ok(())
                                },
                                |staging_id, sp, obs_id| {
                                    append_and_track_verified_displaced_swap(
                                        &tx_dir,
                                        Some(&verified_displaced_swaps),
                                        VerifiedDisplacedSwapRecord {
                                            target_path: dest.display().to_string(),
                                            swap_path: sp.display().to_string(),
                                            staging_dev_ino: staging_id,
                                            observed_displaced_dev_ino: Some(obs_id),
                                            preimage_verified: true,
                                        },
                                    )
                                },
                                |staging_id, sp| {
                                    append_and_track_verified_displaced_swap(
                                        &tx_dir,
                                        Some(&verified_displaced_swaps),
                                        VerifiedDisplacedSwapRecord {
                                            target_path: dest.display().to_string(),
                                            swap_path: sp.display().to_string(),
                                            staging_dev_ino: staging_id,
                                            observed_displaced_dev_ino: None,
                                            preimage_verified: false,
                                        },
                                    )
                                },
                            )
                            .with_context(|| {
                                format!("rollback failed restoring {}", dest.display())
                            })?;
                            if rep_res == CheckedReplaceResult::PreimageDrifted {
                                // R27 §3.3: Late disappearance (or non-regular replacement!) during
                                // backup restoration returns `PreimageDrifted` on `ENOENT`. ONLY
                                // accept `PreimageDrifted` when `dest` is affirmatively verified as
                                // a PRESENT regular file differing from our proposed `B`; otherwise
                                // fail closed preserving backup `A`!
                                match symlink_metadata_opt_strict(&dest)? {
                                    None => bail!(
                                        "rollback replace of {} returned PreimageDrifted and destination is now absent; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                                        dest.display(),
                                        journal.transfer_id
                                    ),
                                    Some(m) if m.file_type().is_symlink() || !m.is_file() => bail!(
                                        "rollback replace of {} returned PreimageDrifted and destination is non-regular; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                                        dest.display(),
                                        journal.transfer_id
                                    ),
                                    Some(_) => {
                                        let (after_sha, after_stat) =
                                            stat_and_hash_regular_file_stable_no_follow(
                                                &dest,
                                                MAX_DRY_MASTER_BYTES,
                                            )
                                            .with_context(|| {
                                                format!(
                                                    "rollback failed re-verifying {}",
                                                    dest.display()
                                                )
                                            })?;
                                        let after_dev_ino =
                                            after_stat.map(|(d, i, _, _, _)| (d, i));
                                        if after_sha
                                            .eq_ignore_ascii_case(&op.proposed_native_sha256)
                                            && op
                                                .staging_dev_ino
                                                .is_none_or(|exp| after_dev_ino == Some(exp))
                                        {
                                            bail!(
                                                "rollback replace of {} returned PreimageDrifted while unchanged transaction-owned content remains installed (refusing to mark ROLLED_BACK)",
                                                dest.display()
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // 2. Remove freshly created skill symlinks ONLY when ownership is proven
                //    (using WAL-journaled quarantine-rename unlink inside the verified parent
                //    `dir_fd` when `staging_dev_ino` is known — closing P0-08 & R7-P0-01!).
                let skill_links_rev: Vec<TxCreatedSkillLink> =
                    journal.created_skill_links.iter().rev().cloned().collect();
                for sl in &skill_links_rev {
                    let p = Path::new(&sl.path);
                    if let Some(meta) = symlink_metadata_opt_strict(p)?
                        && meta.file_type().is_symlink()
                        && fs::read_link(p).with_context(|| {
                            format!("rollback failed reading skill symlink {}", p.display())
                        })? == Path::new(&sl.expected_target)
                    {
                        if let Some(exp_id) = sl.staging_dev_ino {
                            let target_sha = sha256::hex_bytes(sl.expected_target.as_bytes());
                            unlink_symlink_owned_with_journal_wal(
                                &mut journal,
                                constant_home,
                                p,
                                exp_id,
                                &target_sha,
                            )
                            .with_context(|| {
                                format!("rollback failed removing skill symlink {}", p.display())
                            })?;
                        } else if sl.published {
                            unlink_in_dir_fd(p).with_context(|| {
                                format!("rollback failed removing skill symlink {}", p.display())
                            })?;
                        }
                    }
                }

                // 3. Remove freshly created vault snapshots strictly inside `constant_home/snapshots/`
                //    ONLY when ownership is proven AND on-disk SHA-256 matches `expected_sha256`.
                //    Fail loudly (`R9-02`) if verification errors OR an unchanged transaction-owned
                //    volume fails removal so it can NEVER survive a supposedly `ROLLED_BACK` tx!
                let snaps_canon = fs::canonicalize(constant_home.join("snapshots")).ok();
                let mut vault_rolled_back = false;
                let snaps_rev: Vec<TxCreatedSnapshot> = journal
                    .created_vault_snapshots
                    .iter()
                    .rev()
                    .cloned()
                    .collect();
                for snap in &snaps_rev {
                    let p = Path::new(&snap.path);
                    let meta = match fs::symlink_metadata(p) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("rollback failed stating vault snapshot {}", p.display())
                            });
                        }
                        Ok(m) => m,
                    };
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to roll back symlinked vault snapshot {}",
                            p.display()
                        );
                    }
                    if !meta.is_file() {
                        continue;
                    }
                    let Some(ref sc) = snaps_canon else {
                        bail!(
                            "cannot verify vault containment for rollback snapshot {}",
                            p.display()
                        );
                    };
                    let pc = fs::canonicalize(p).with_context(|| {
                        format!(
                            "rollback failed canonicalizing vault snapshot {}",
                            p.display()
                        )
                    })?;
                    if !pc.starts_with(sc) {
                        bail!(
                            "refusing to roll back vault snapshot outside snapshots root: {}",
                            p.display()
                        );
                    }
                    if let Some(exp_id) = snap.staging_dev_ino {
                        let removed = unlink_owned_with_journal_wal(
                            &mut journal,
                            constant_home,
                            p,
                            exp_id,
                            Some(&snap.expected_sha256),
                        )
                        .with_context(|| {
                            format!("rollback failed removing vault snapshot {}", p.display())
                        })?;
                        if removed {
                            vault_rolled_back = true;
                        } else if symlink_metadata_opt_strict(p)?.is_some()
                            && stat_dev_ino_no_follow_strict(p)? == Some(exp_id)
                            && hash_regular_file_no_follow(p)
                                .with_context(|| {
                                    format!(
                                        "rollback failed re-verifying vault snapshot {}",
                                        p.display()
                                    )
                                })?
                                .0
                                .eq_ignore_ascii_case(&snap.expected_sha256)
                        {
                            bail!(
                                "rollback could not remove unchanged transaction-owned vault snapshot {} (refusing to mark ROLLED_BACK)",
                                p.display()
                            );
                        }
                    } else if snap.published {
                        let (actual_sha, _) =
                            hash_regular_file_no_follow(p).with_context(|| {
                                format!("rollback failed hashing vault snapshot {}", p.display())
                            })?;
                        if actual_sha.eq_ignore_ascii_case(&snap.expected_sha256) {
                            let removed = unlink_in_dir_fd(p).with_context(|| {
                                format!("rollback failed removing vault snapshot {}", p.display())
                            })?;
                            if removed {
                                vault_rolled_back = true;
                            } else if symlink_metadata_opt_strict(p)?.is_some()
                                && hash_regular_file_no_follow(p)
                                    .with_context(|| {
                                        format!(
                                            "rollback failed re-verifying vault snapshot {}",
                                            p.display()
                                        )
                                    })?
                                    .0
                                    .eq_ignore_ascii_case(&snap.expected_sha256)
                            {
                                bail!(
                                    "rollback could not remove unchanged transaction-owned vault snapshot {} (refusing to mark ROLLED_BACK)",
                                    p.display()
                                );
                            }
                        }
                    }
                }

                // 4. Surgical shared-ledger rollbacks under their own normal locks so concurrent
                //    commits from `record` / `purge` / `engrams` NEVER disappear (P0-07)!
                if !journal.added_trail_event_ids.is_empty()
                    && trail::rollback_imported_event_ids(
                        constant_home,
                        &journal.added_trail_event_ids,
                    )? > 0
                {
                    vault_rolled_back = true;
                }
                for rb in journal.engram_rollbacks.iter().rev() {
                    let preimages: Vec<Engram> = match (&rb.preimages_path, &rb.preimages_sha256) {
                        (Some(pp), Some(expected_sha)) => {
                            let raw_pre = read_regular_bounded_no_follow(
                                Path::new(pp),
                                MAX_JOURNAL_BYTES as u64,
                            )?;
                            let got = sha256::hex_bytes(&raw_pre);
                            if got != *expected_sha {
                                bail!(
                                    "engram rollback preimage file corrupted ({pp}): expected {expected_sha}, got {got}"
                                );
                            }
                            serde_json::from_slice(&raw_pre)
                                .with_context(|| format!("invalid engram preimage JSON at {pp}"))?
                        }
                        _ => Vec::new(),
                    };
                    if engram::rollback_portable_engrams(
                        constant_home,
                        &rb.inserted_ids,
                        &preimages,
                        &rb.mutation_id,
                    )? > 0
                    {
                        vault_rolled_back = true;
                    }
                }
                if !journal.added_tombstone_event_ids.is_empty()
                    && rollback_tombstone_event_ids(
                        constant_home,
                        &journal.added_tombstone_event_ids,
                    )? > 0
                {
                    vault_rolled_back = true;
                }

                // 5. Restore (or remove if freshly created) Brain-exclusive state files ONLY
                //    after verifying containment under `constant_home`, non-symlink target, and
                //    ownership when recorded (`written_sha256` / `staging_dev_ino` — P0-02/P0-06).
                let const_canon = fs::canonicalize(constant_home).ok();
                let state_backups_rev: Vec<TxStateBackup> =
                    journal.state_backups.iter().rev().cloned().collect();
                for sb in &state_backups_rev {
                    if preserved_unexpected_dests.contains(&sb.target_path) {
                        continue;
                    }
                    let target = Path::new(&sb.target_path);
                    if is_shared_ledger_path(target, constant_home) {
                        continue;
                    }
                    let target_meta_opt = symlink_metadata_opt_strict(target)?;
                    if target_meta_opt
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink())
                    {
                        bail!(
                            "refusing to roll back symlinked state file {}",
                            target.display()
                        );
                    }
                    if let Some(ref cc) = const_canon
                        && let Some(parent) = target.parent()
                        && let Ok(pc) = fs::canonicalize(parent)
                        && !pc.starts_with(cc)
                    {
                        bail!(
                            "refusing to roll back state file outside constant_home: {}",
                            target.display()
                        );
                    }
                    let mut owned_versions: Vec<TxStateVersion> = sb.published_versions.clone();
                    if let Some(ref wsha) = sb.written_sha256 {
                        let v = TxStateVersion {
                            written_sha256: wsha.clone(),
                            staging_dev_ino: sb.staging_dev_ino,
                        };
                        if !owned_versions.contains(&v) {
                            owned_versions.push(v);
                        }
                    }
                    let live_owned_state = if target_meta_opt
                        .as_ref()
                        .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
                        && !owned_versions.is_empty()
                    {
                        let (cur_sha, cur_stat) = stat_and_hash_regular_file_stable_no_follow(
                            target,
                            MAX_DRY_MASTER_BYTES,
                        )?;
                        let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                        let matched_ver = owned_versions.iter().find(|v| {
                            #[cfg(unix)]
                            {
                                v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                                    && v.staging_dev_ino
                                        .is_some_and(|exp| cur_dev_ino == Some(exp))
                            }
                            #[cfg(not(unix))]
                            {
                                v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                                    && (v.staging_dev_ino.is_none()
                                        || v.staging_dev_ino == cur_dev_ino)
                            }
                        });
                        matched_ver.map(|v| (cur_sha, cur_stat, v.staging_dev_ino))
                    } else {
                        None
                    };
                    let deleted_and_absent = sb.deleted && target_meta_opt.is_none();
                    match sb.backup_path {
                        Some(ref bpath) => {
                            let bbytes = read_regular_bounded_no_follow(
                                Path::new(bpath),
                                MAX_JOURNAL_BYTES as u64,
                            )?;
                            let bbytes_sha = sha256::hex_bytes(&bbytes);
                            let exp = sb
                                .backup_sha256
                                .as_deref()
                                .filter(|s| is_hex_sha256(s))
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "rollback state backup for {} lacks valid 64-hex backup_sha256; refusing unverified reinstall (R15 Blocker #4)",
                                        target.display()
                                    )
                                })?;
                            if !bbytes_sha.eq_ignore_ascii_case(exp) {
                                bail!(
                                    "rollback state backup corrupted for {}: expected {}, got {}",
                                    target.display(),
                                    exp,
                                    bbytes_sha
                                );
                            }
                            if deleted_and_absent {
                                #[cfg(all(test, unix))]
                                TEST_STEP5_BEFORE_NO_REPLACE_RESTORE_HOOK.with(|cell| {
                                    if let Some(cb) = cell.borrow_mut().as_mut() {
                                        cb();
                                    }
                                });
                                // R14 Blocker #5 & R28 P0-05: Journal the private staging `.tmp-*`
                                // pathname BEFORE `linkat(tmp -> target)` AND explicitly verify the
                                // `Option` returned by `publish_atomic_no_replace_with_owner_and_staging_wal`!
                                // If `target` became occupied (e.g., symlink/directory/competing file)
                                // between the absence probe and publication, NEVER discard the backup!
                                let published =
                                    publish_atomic_no_replace_with_owner_and_staging_wal(
                                        target,
                                        &bbytes,
                                        0o600,
                                        |staging_id, staging_path| {
                                            if let Some(sp) = staging_path {
                                                journal.append_event(
                                                    constant_home,
                                                    TxJournalEvent::RollbackSwapRecorded(
                                                        TxRollbackSwap {
                                                            target_path: target
                                                                .display()
                                                                .to_string(),
                                                            swap_path: sp.display().to_string(),
                                                            staging_dev_ino: staging_id,
                                                            replacement_sha256: bbytes_sha.clone(),
                                                            expected_displaced_sha256: Some(
                                                                bbytes_sha.clone(),
                                                            ),
                                                            expected_displaced_dev_ino: staging_id,
                                                            is_fallback_quarantine: Some(false),
                                                            direction: Some(
                                                                SwapDirection::Rollback,
                                                            ),
                                                            is_rollback_op: Some(true),
                                                            paired_swap_path: None,
                                                        },
                                                    ),
                                                )?;
                                            }
                                            Ok(())
                                        },
                                    )?;
                                if published.is_some() {
                                    vault_rolled_back = true;
                                } else {
                                    match symlink_metadata_opt_strict(target)? {
                                        Some(m) if !m.file_type().is_symlink() && m.is_file() => {
                                            let (after_sha, after_stat) =
                                                stat_and_hash_regular_file_stable_no_follow(
                                                    target,
                                                    MAX_DRY_MASTER_BYTES,
                                                )?;
                                            let after_dev_ino =
                                                after_stat.map(|(d, i, _, _, _)| (d, i));
                                            let still_owned = owned_versions.iter().any(|v| {
                                                v.written_sha256.eq_ignore_ascii_case(&after_sha)
                                                    && v.staging_dev_ino.is_none_or(|exp| {
                                                        after_dev_ino == Some(exp)
                                                    })
                                            });
                                            if after_sha.eq_ignore_ascii_case(&bbytes_sha) {
                                                vault_rolled_back = true;
                                            } else if still_owned {
                                                bail!(
                                                    "rollback no-replace restore of state file {} raced with transaction-owned publication; preserving backup in transaction {} (R28 P0-05)",
                                                    target.display(),
                                                    journal.transfer_id
                                                );
                                            }
                                        }
                                        _ => bail!(
                                            "rollback no-replace restore of state file {} failed because target became occupied by non-regular entry or disappeared; preserving backup in transaction {} (R28 P0-05)",
                                            target.display(),
                                            journal.transfer_id
                                        ),
                                    }
                                }
                            } else if let Some((cur_sha, cur_stat, _)) = live_owned_state {
                                if sb
                                    .backup_sha256
                                    .as_deref()
                                    .is_some_and(|exp| exp.eq_ignore_ascii_case(&cur_sha))
                                {
                                    continue;
                                }
                                let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                                let mut originating_swap_path: Option<String> = None;
                                let res = replace_atomic_checked_preimage_mode_with_full_wal(
                                    target,
                                    &bbytes,
                                    0o600,
                                    cur_stat,
                                    Some(&cur_sha),
                                    |staging_id, sp| {
                                        if let Some(sp) = sp {
                                            let is_q = is_fallback_quarantine_sibling_name(&sp);
                                            let sp_str = sp.display().to_string();
                                            let paired_swap_path = if is_q {
                                                originating_swap_path.clone()
                                            } else {
                                                originating_swap_path = Some(sp_str.clone());
                                                None
                                            };
                                            journal.append_event(
                                                constant_home,
                                                TxJournalEvent::RollbackSwapRecorded(
                                                    TxRollbackSwap {
                                                        target_path: target.display().to_string(),
                                                        swap_path: sp_str,
                                                        staging_dev_ino: staging_id,
                                                        replacement_sha256: bbytes_sha.clone(),
                                                        expected_displaced_sha256: Some(
                                                            cur_sha.clone(),
                                                        ),
                                                        expected_displaced_dev_ino: cur_dev_ino,
                                                        is_fallback_quarantine: Some(is_q),
                                                        direction: Some(SwapDirection::Rollback),
                                                        is_rollback_op: Some(true),
                                                        paired_swap_path,
                                                    },
                                                ),
                                            )?;
                                        }
                                        Ok(())
                                    },
                                    |staging_id, sp, obs_id| {
                                        append_and_track_verified_displaced_swap(
                                            &tx_dir,
                                            Some(&verified_displaced_swaps),
                                            VerifiedDisplacedSwapRecord {
                                                target_path: target.display().to_string(),
                                                swap_path: sp.display().to_string(),
                                                staging_dev_ino: staging_id,
                                                observed_displaced_dev_ino: Some(obs_id),
                                                preimage_verified: true,
                                            },
                                        )
                                    },
                                    |staging_id, sp| {
                                        append_and_track_verified_displaced_swap(
                                            &tx_dir,
                                            Some(&verified_displaced_swaps),
                                            VerifiedDisplacedSwapRecord {
                                                target_path: target.display().to_string(),
                                                swap_path: sp.display().to_string(),
                                                staging_dev_ino: staging_id,
                                                observed_displaced_dev_ino: None,
                                                preimage_verified: false,
                                            },
                                        )
                                    },
                                )?;
                                if res == CheckedReplaceResult::Replaced {
                                    vault_rolled_back = true;
                                } else if res == CheckedReplaceResult::PreimageDrifted {
                                    // R27 §3.3: Require conclusive live regular-file disposition on
                                    // `PreimageDrifted` (failing closed preserving state backup if
                                    // target disappeared, became non-regular, or still holds an
                                    // owned version)!
                                    match symlink_metadata_opt_strict(target)? {
                                        None => bail!(
                                            "rollback replace of state file {} returned PreimageDrifted and target is now absent; preserving backup and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                                            target.display(),
                                            journal.transfer_id
                                        ),
                                        Some(m) if m.file_type().is_symlink() || !m.is_file() => {
                                            bail!(
                                                "rollback replace of state file {} returned PreimageDrifted and target is non-regular; preserving backup and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                                                target.display(),
                                                journal.transfer_id
                                            )
                                        }
                                        Some(_) => {
                                            let (after_sha, after_stat) =
                                                stat_and_hash_regular_file_stable_no_follow(
                                                    target,
                                                    MAX_DRY_MASTER_BYTES,
                                                )
                                                .with_context(|| {
                                                    format!(
                                                        "rollback failed re-verifying state file {}",
                                                        target.display()
                                                    )
                                                })?;
                                            let after_dev_ino =
                                                after_stat.map(|(d, i, _, _, _)| (d, i));
                                            let still_owned = owned_versions.iter().any(|v| {
                                                v.written_sha256.eq_ignore_ascii_case(&after_sha)
                                                    && v.staging_dev_ino.is_none_or(|exp| {
                                                        after_dev_ino == Some(exp)
                                                    })
                                            });
                                            if still_owned {
                                                bail!(
                                                    "rollback replace of state file {} returned PreimageDrifted while unchanged transaction-owned version remains installed (refusing to mark ROLLED_BACK)",
                                                    target.display()
                                                );
                                            }
                                        }
                                    }
                                }
                            } else if target_meta_opt.as_ref().is_none_or(|m| !m.is_file()) {
                                bail!(
                                    "rollback state target {} is absent or non-regular while backup exists and delete was not recorded; preserving backup and refusing to mark ROLLED_BACK in transaction {} (R26 §3.2)",
                                    target.display(),
                                    journal.transfer_id
                                );
                            }
                        }
                        None => {
                            if let Some((cur_sha, cur_stat, matched_dev_ino)) = live_owned_state {
                                #[cfg(unix)]
                                let exp_id = {
                                    let _ = cur_stat;
                                    Some(matched_dev_ino.ok_or_else(|| {
                                        anyhow::anyhow!(
                                            "cannot remove state file {} without explicit Unix staging (dev, ino) (R12 Blocker #5)",
                                            target.display()
                                        )
                                    })?)
                                };
                                #[cfg(not(unix))]
                                let exp_id = matched_dev_ino
                                    .or_else(|| cur_stat.map(|(d, i, _, _, _)| (d, i)));
                                let removed = if let Some(id) = exp_id {
                                    unlink_owned_with_journal_wal(
                                        &mut journal,
                                        constant_home,
                                        target,
                                        id,
                                        Some(&cur_sha),
                                    )
                                    .with_context(|| {
                                        format!(
                                            "rollback failed removing freshly created state file {}",
                                            target.display()
                                        )
                                    })?
                                } else {
                                    unlink_in_dir_fd(target).with_context(|| {
                                        format!(
                                            "rollback failed removing freshly created state file {}",
                                            target.display()
                                        )
                                    })?
                                };
                                if removed {
                                    vault_rolled_back = true;
                                } else if symlink_metadata_opt_strict(target)?.is_some()
                                    && {
                                        let cur_id = stat_dev_ino_no_follow_strict(target)?;
                                        exp_id.is_none_or(|id| cur_id == Some(id))
                                    }
                                    && stat_and_hash_regular_file_no_follow(
                                        target,
                                        MAX_DRY_MASTER_BYTES,
                                    )
                                    .with_context(|| {
                                        format!(
                                            "rollback failed re-verifying state file {}",
                                            target.display()
                                        )
                                    })?
                                    .0
                                    .eq_ignore_ascii_case(&cur_sha)
                                {
                                    bail!(
                                        "rollback could not remove unchanged transaction-owned state file {} (refusing to mark ROLLED_BACK)",
                                        target.display()
                                    );
                                }
                            }
                        }
                    }
                }

                // 6. Reconcile any remaining journaled rollback swaps / quarantine unlinks
                //    created during this or prior interrupted rollback attempts (`R7-P0-01`).
                reconcile_terminal_journal_artifacts(&mut journal, constant_home)?;

                if vault_rolled_back {
                    let active_home = RuntimePaths::discover().ok().map(|p| p.constant_home);
                    let same_home = active_home.as_deref().is_some_and(|ah| {
                        fs::canonicalize(ah).ok() == fs::canonicalize(constant_home).ok()
                    });
                    if same_home {
                        let _ = crate::index::sync_index(true);
                    } else {
                        for suffix in ["index.sqlite", "index.sqlite-wal", "index.sqlite-shm"] {
                            let _ = fs::remove_file(constant_home.join(suffix));
                        }
                    }
                }
            } else {
                let (prior_cleanup_qus, _) = parse_cleanup_wal_readonly(&tx_dir)?;
                validate_recovery_record_completeness(&journal, &prior_cleanup_qus, &tx_dir)?;
            }
            // R20/R21 §2.7: Durably finish ONLY explicitly persisted pending `0400 -> original_mode`
            // restorations in `tx_dir/pending_modes.jsonl` (`fchmod` + `f.sync_all()`) BEFORE
            // final pre-retirement verification and transitioning to `ROLLED_BACK`!
            restore_pending_frozen_preimage_modes(&tx_dir)?;

            // 6b. R28 P0-04 / R29 P0-C / R29 P0-D: Final pre-retirement destination disposition
            //     gate positioned AFTER index rebuilding AND pending-mode reconciliation,
            //     immediately BEFORE persisting `TxState::RolledBack` and removing `rollback/`!
            //     Validates EVERY non-`create_only` native op with `backup_path.is_some()`
            //     (including `op.refused` and untouched backup-backed ops!) and EVERY backup-backed
            //     non-shared-ledger state file, followed by a fast O(1) final metadata pass over
            //     all hashed destinations right at the terminal persistence boundary!
            type VerifiedDestMetaEntry = (
                PathBuf,
                Option<crate::brain::archive::UnixFileStatTuple>,
                Option<NonUnixFileMeta>,
            );
            let mut verified_dest_stats: Vec<VerifiedDestMetaEntry> = Vec::new();
            for op in &journal.ops {
                if op.create_only || op.backup_path.is_none() {
                    continue;
                }
                let dest = Path::new(&op.dest_path);
                let Some(m) = symlink_metadata_opt_strict(dest)? else {
                    bail!(
                        "pre-retirement verification failed: native destination {} is absent while op {} retains preimage backup; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                        dest.display(),
                        op.op_index,
                        journal.transfer_id
                    );
                };
                if m.file_type().is_symlink() || !m.is_file() {
                    bail!(
                        "pre-retirement verification failed: native destination {} is non-regular while op {} retains preimage backup; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                        dest.display(),
                        op.op_index,
                        journal.transfer_id
                    );
                }
                let (cur_sha, cur_stat, cur_non_unix_meta) =
                    stat_and_hash_regular_file_stable_with_meta_no_follow(
                        dest,
                        MAX_DRY_MASTER_BYTES,
                    )?;
                let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                let matches_preimage = op
                    .expected_preimage_sha256
                    .as_deref()
                    .is_some_and(|exp| cur_sha.eq_ignore_ascii_case(exp));
                // R30 P0-01: Preserve preimage backup whenever positive transaction-ownership
                // evidence contradicts retirement, INCLUDING refused ops (`op.refused == true`),
                // while still permitting independently modified destinations (distinct inode)!
                #[cfg(unix)]
                let still_tx_owned = !matches_preimage
                    && cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                    && op
                        .staging_dev_ino
                        .is_some_and(|exp| cur_dev_ino == Some(exp));
                #[cfg(not(unix))]
                let still_tx_owned = !matches_preimage
                    && cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                    && op
                        .staging_dev_ino
                        .map_or(op.completed, |exp| cur_dev_ino == Some(exp));
                if still_tx_owned {
                    bail!(
                        "pre-retirement verification failed: native destination {} still holds transaction-owned mutation for op {}; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                        dest.display(),
                        op.op_index,
                        journal.transfer_id
                    );
                }
                verified_dest_stats.push((dest.to_path_buf(), cur_stat, cur_non_unix_meta));
            }
            for sb in &journal.state_backups {
                if sb.backup_path.is_none() {
                    continue;
                }
                let target = Path::new(&sb.target_path);
                if is_shared_ledger_path(target, constant_home) {
                    continue;
                }
                let Some(m) = symlink_metadata_opt_strict(target)? else {
                    bail!(
                        "pre-retirement verification failed: state destination {} is absent while backup exists; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                        target.display(),
                        journal.transfer_id
                    );
                };
                if m.file_type().is_symlink() || !m.is_file() {
                    bail!(
                        "pre-retirement verification failed: state destination {} is non-regular while backup exists; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                        target.display(),
                        journal.transfer_id
                    );
                }
                let (cur_sha, cur_stat, cur_non_unix_meta) =
                    stat_and_hash_regular_file_stable_with_meta_no_follow(
                        target,
                        MAX_DRY_MASTER_BYTES,
                    )?;
                let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                let matches_backup = sb
                    .backup_sha256
                    .as_deref()
                    .is_some_and(|exp| cur_sha.eq_ignore_ascii_case(exp));
                let mut owned_versions: Vec<TxStateVersion> = sb.published_versions.clone();
                if let Some(ref wsha) = sb.written_sha256 {
                    owned_versions.push(TxStateVersion {
                        written_sha256: wsha.clone(),
                        staging_dev_ino: sb.staging_dev_ino,
                    });
                }
                let still_tx_owned = !matches_backup
                    && owned_versions.iter().any(|v| {
                        #[cfg(unix)]
                        {
                            v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                                && v.staging_dev_ino
                                    .is_some_and(|exp| cur_dev_ino == Some(exp))
                        }
                        #[cfg(not(unix))]
                        {
                            v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                                && v.staging_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp))
                        }
                    });
                if still_tx_owned {
                    bail!(
                        "pre-retirement verification failed: state destination {} still holds transaction-owned mutation; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                        target.display(),
                        journal.transfer_id
                    );
                }
                verified_dest_stats.push((target.to_path_buf(), cur_stat, cur_non_unix_meta));
            }
            #[cfg(all(test, unix))]
            TEST_STEP6B_BEFORE_FINAL_STAT_HOOK.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb();
                }
            });
            for (p, exp_unix_stat, exp_non_unix_meta) in &verified_dest_stats {
                let Some(m) = symlink_metadata_opt_strict(p)? else {
                    bail!(
                        "pre-retirement final metadata check failed: destination {} disappeared before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                        p.display(),
                        journal.transfer_id
                    );
                };
                if m.file_type().is_symlink() || !m.is_file() {
                    bail!(
                        "pre-retirement final metadata check failed: destination {} became non-regular before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                        p.display(),
                        journal.transfer_id
                    );
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let _ = exp_non_unix_meta;
                    let cur = (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
                    if *exp_unix_stat != Some(cur) {
                        bail!(
                            "pre-retirement final metadata check failed: destination {} metadata changed concurrently before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                            p.display(),
                            journal.transfer_id
                        );
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = exp_unix_stat;
                    let cur: NonUnixFileMeta = (m.len(), m.modified().ok());
                    if *exp_non_unix_meta != Some(cur) {
                        bail!(
                            "pre-retirement final metadata check failed: destination {} metadata changed concurrently before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                            p.display(),
                            journal.transfer_id
                        );
                    }
                }
            }

            // R5-P0-01 & Blocker #1: Clear `pending_cleanup_dirs` BEFORE persisting `ROLLED_BACK`
            // so a repeated crash between `ROLLED_BACK` and cleanup can NEVER authorize deleting
            // any restored pending directory!
            #[cfg(all(test, unix))]
            if TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.replace(false) {
                bail!(
                    "simulated crash before persisting TxState::RolledBack for {} (R27 §3.1)",
                    journal.transfer_id
                );
            }
            journal.pending_cleanup_dirs.clear();
            journal.state = TxState::RolledBack;
            journal.save(constant_home)?;
            remove_rollback_dir_strict(&rollback_dir)?;
            let _ = unlink_in_dir_fd(&cleanup_log_path)?;
            if !journal.engram_rollbacks.is_empty()
                || !journal.rollback_swaps.is_empty()
                || !journal.quarantine_unlinks.is_empty()
                || journal
                    .created_skill_links
                    .iter()
                    .any(|sl| sl.staging_path.is_some())
            {
                journal.engram_rollbacks.clear();
                journal.rollback_swaps.clear();
                journal.quarantine_unlinks.clear();
                for sl in &mut journal.created_skill_links {
                    sl.staging_path = None;
                }
                journal.save(constant_home)?;
            }
            let _ = unlink_in_dir_fd(&tx_dir.join(DISPLACED_VERIFIED_WAL_NAME))?;
            recovered += 1;
        }
    }

    // Also remove any orphaned decrypted staging directories under `~/.constant/brain/staging/`
    // left behind by previously interrupted unpack processes (P1-34 / P2-04).
    let _ = cleanup_orphaned_staging_dirs(constant_home, active_staging_id)?;
    Ok(recovered)
}

// ---------------------------------------------------------------------------
// Two-Step Wiring Plan & Approval Hash
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlannedWiringOp {
    pub artifact_id: String,
    pub kind: MemberKind,
    pub dest_path: String,
    pub decision: SyncDecision,
    pub preimage_sha256: Option<String>,
    pub proposed_native_sha256: String,
    pub requires_executable_authority: bool,
    #[serde(default)]
    pub disabled_servers: Vec<String>,
    #[serde(default)]
    pub unresolved_secrets: Vec<String>,
    #[serde(default)]
    pub unresolved_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_keys: Vec<String>,
    #[serde(skip)]
    pub rendered_bytes: Vec<u8>,
    #[serde(skip)]
    pub portable_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec_fingerprints: Vec<String>,
    /// True when this approved executable asset installs with owner-executable `0700` mode (`P2-01`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable_mode: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlannedSkillLinkOp {
    pub runtime: String,
    pub link_name: String,
    pub link_path: String,
    pub target_relative: Option<String>,
    pub state: SkillLinkState,
    /// `"create" | "already_valid" | "skip_conflict" | "preserve_broken" | "skip_external"`
    pub action: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WiringPlan {
    pub plan_sha256: String,
    pub archive_sha256: String,
    pub sanitizer_version: String,
    pub ops: Vec<PlannedWiringOp>,
    pub skill_links: Vec<PlannedSkillLinkOp>,
    pub reauth_checklist: Vec<SecretRef>,
    /// Effective post-wiring Codex `config.toml` bytes when `--apply-wiring` updates
    /// Codex config, so `select_compatible_codex_memory_store` evaluates against the
    /// exact effective destination configuration (P1-20).
    #[serde(skip)]
    pub effective_codex_config_toml: Option<Vec<u8>>,
    /// Effective post-wiring Claude `settings.json` bytes when `--apply-wiring` updates
    /// Claude settings, so `plan_core_native_ops` routes Claude project memories against
    /// the final approved `autoMemoryDirectory` (`R5-P1-02`).
    #[serde(skip)]
    pub effective_claude_settings_json: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Unpack Options & Report
// ---------------------------------------------------------------------------

pub struct UnpackOptions {
    pub archive_path: PathBuf,
    pub dry_run: bool,
    /// Explicit local sender trust approval (required for Core activation unless `--dry-run`).
    pub trust: bool,
    /// Optional out-of-band expected archive SHA-256 (satisfies sender trust when matched!).
    pub expected_sha256: Option<String>,
    pub apply_wiring: bool,
    pub approve_plan: Option<String>,
    pub receipt_out: Option<(PathBuf, EncryptTarget)>,
    pub force_receipt: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub artifact_id: String,
    pub intended_dest: String,
    pub parked_path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnpackReport {
    pub schema: String,
    pub transfer_id: String,
    pub dry_run: bool,
    pub pack_id: String,
    pub origin_id: String,
    pub mode: PackMode,
    pub archive_sha256: String,
    pub manifest_sha256: String,
    pub recovered_prior_transactions: usize,
    pub tombstones_added: usize,
    pub dry_masters_installed: usize,
    pub dry_masters_already_present: usize,
    pub dry_masters_suppressed: usize,
    pub dry_masters_verified_from_base: usize,
    pub trail_rows_added: usize,
    pub trail_rows_skipped_without_snapshots: usize,
    pub engrams_merged: usize,
    pub engrams_vetoed: usize,
    pub engrams_parked_pending: usize,
    pub engrams_skipped_without_snapshots: usize,
    pub fts_rebuilt: bool,
    pub core_installed: usize,
    pub core_fast_forwarded: usize,
    pub core_noop_converged: usize,
    pub core_kept_local: usize,
    pub core_preserved_deletions: usize,
    pub core_parked_pending_scopes: Vec<String>,
    pub conflicts: Vec<ConflictRecord>,
    pub truncation_warnings: Vec<String>,
    pub codex_active_store: String,
    pub wiring_plan: WiringPlan,
    pub wiring_applied: bool,
    pub wiring_files_written: usize,
    pub skill_links_created: usize,
    pub skill_links_broken_preserved: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_out_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// Main Unpack Entry Point
// ---------------------------------------------------------------------------

pub fn run_unpack(opts: &UnpackOptions, key: &DecryptKey) -> Result<UnpackReport> {
    let paths = RuntimePaths::discover()?;
    let transfer_id = Uuid::new_v4().to_string();

    // Hold exclusive transaction lock across staging + recovery + activation + strict staging
    // cleanup for live unpacks so concurrent unpacks never collide on `brain/staging/` and any
    // orphaned decrypted staging dir from a prior crash is safely reconciled (P0-02 & P1-34)!
    let _tx_lock = if opts.dry_run {
        None
    } else {
        Some(BrainTxLock::acquire(&paths.constant_home)?)
    };

    // 1. Stage & verify the ENTIRE encrypted archive inside a private `0700` dir under
    //    `constant_home/brain/staging/` BEFORE touching any vault or native file!
    //    Dry-runs also stage under `brain/staging/dryrun-<id>` with an advisory `.active.lock`
    //    so even an interrupted dry-run is automatically cleaned on next restart (`P1-34`)!
    let staging_dir = if opts.dry_run {
        paths
            .constant_home
            .join("brain")
            .join("staging")
            .join(format!("dryrun-{transfer_id}"))
    } else {
        paths
            .constant_home
            .join("brain")
            .join("staging")
            .join(&transfer_id)
    };
    #[cfg(unix)]
    let _dryrun_lock = if opts.dry_run {
        use std::os::unix::io::AsRawFd;
        create_private_dir_0700(&staging_dir)?;
        let lf = crate::brain::archive::open_lock_file_contained(&staging_dir, ".active.lock")?;
        let rc = unsafe { libc::flock(lf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!(
                "failed to lock dry-run staging dir {}",
                staging_dir.display()
            );
        }
        Some(lf)
    } else {
        None
    };
    let staged = read_and_stage_archive(&opts.archive_path, key, &staging_dir)?;

    let res = execute_unpack_from_staged(opts, &paths, &transfer_id, &staged);
    #[cfg(unix)]
    drop(_dryrun_lock);
    let cleanup_res = staged.cleanup_strict();
    match (res, cleanup_res) {
        (Ok(report), Ok(())) => Ok(report),
        (Ok(_), Err(ce)) => Err(ce),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(ce)) => Err(e.context(format!(
            "additionally failed to remove decrypted staging dir: {ce}"
        ))),
    }
}

fn execute_unpack_from_staged(
    opts: &UnpackOptions,
    paths: &RuntimePaths,
    transfer_id: &str,
    staged: &StagedArchive,
) -> Result<UnpackReport> {
    let manifest = &staged.manifest;

    // 2. Verify optional expected archive digest & enforce sender trust gate!
    if let Some(ref expected) = opts.expected_sha256
        && !expected.eq_ignore_ascii_case(&staged.archive_sha256)
    {
        bail!(
            "archive SHA-256 mismatch: expected {}, got {}",
            expected,
            staged.archive_sha256
        );
    }
    let trusted = opts.trust || opts.expected_sha256.is_some();
    if !opts.dry_run && !trusted {
        bail!(
            "untrusted .cbrain archive (sha256: {}): encryption does not authenticate the sender. Inspect with `--dry-run`, then re-run with `--trust` or `--expected-sha256 {}`.",
            staged.archive_sha256,
            staged.archive_sha256
        );
    }

    // 2b. Enforce target destination identity: ALWAYS required for Delta / receipt-bearing
    //     packs (rejecting BOTH absent and mismatched `target_destination_id` — P1-07)!
    let local_id = crate::brain::tombstone::read_origin_id_readonly()
        .unwrap_or_else(|| crate::brain::tombstone::fallback_deterministic_origin_id(&paths.home));
    if manifest.mode == PackMode::Delta || manifest.base_receipt_sha256.is_some() {
        match manifest.target_destination_id.as_deref() {
            Some(target_dest) if target_dest == local_id => {}
            Some(target_dest) => {
                bail!(
                    "archive target destination mismatch: delta pack was generated for receiver `{target_dest}`, but this machine is `{local_id}`"
                );
            }
            None => {
                bail!(
                    "delta/receipt-based archive `{}` is missing mandatory `target_destination_id` binding (refusing unbound delta — P1-07)",
                    manifest.pack_id
                );
            }
        }
    } else if let Some(ref target_dest) = manifest.target_destination_id
        && target_dest != &local_id
    {
        bail!(
            "archive target destination mismatch: delta pack was generated for receiver `{target_dest}`, but this machine is `{local_id}`"
        );
    }

    // 3. Reconcile any incomplete prior transactions AND orphaned decrypted staging directories
    //    under the exclusive `BrainTxLock` held by `run_unpack` (skipping our own live staging dir).
    let recovered_prior = if opts.dry_run {
        0
    } else {
        recover_incomplete_transactions_excluding(&paths.constant_home, Some(transfer_id))?
    };

    // 4. For Delta packs: verify EVERY `RequiresBase` Dry Master exists and matches locally!
    let local_snap_index = index_local_snapshots_by_sha256(&paths.constant_home.join("snapshots"))?;
    let mut missing_base_digests = Vec::new();
    let mut verified_from_base = 0usize;
    for m in &manifest.members {
        if m.kind == MemberKind::ConstantDryMaster
            && m.disposition == MemberDisposition::RequiresBase
        {
            if local_snap_index.contains_key(&m.revision_sha256.to_ascii_lowercase()) {
                verified_from_base += 1;
            } else {
                missing_base_digests.push(format!("{} ({})", m.logical_path, m.revision_sha256));
            }
        }
    }
    if !missing_base_digests.is_empty() {
        bail!(
            "delta pack requires {} base Dry Master volume(s) missing or modified on this machine:\n  - {}",
            missing_base_digests.len(),
            missing_base_digests.join("\n  - ")
        );
    }

    // 4b. Preflight-validate staged JSONL ledgers (per-row 8 MiB cap, MAX_LEDGER_ROWS cap,
    //     and strict tombstone semantic schema) BEFORE any durable snapshot or ledger write
    //     so malformed or oversized archive ledgers fail loudly with zero side effects (P1-35, P1-36)!
    preflight_validate_staged_ledgers(manifest, &staged.staged_files)?;

    let bindings = BindingsStore::load()?;
    let mut baselines = ArtifactBaselinesStore::load(&paths.constant_home)?;

    // 5. Build deterministic Tier 2 Wiring plan (exact preimages + proposed hashes; bounded RAM).
    let mut plan_mem_bytes = 0usize;
    let wiring_plan = build_wiring_plan(
        paths,
        staged,
        &bindings,
        &baselines,
        opts.dry_run,
        &mut plan_mem_bytes,
    )?;

    // Enforce two-step `--apply-wiring --approve-plan <sha256>` gate UPFRONT!
    if opts.apply_wiring && !opts.dry_run {
        match opts.approve_plan.as_deref() {
            None => {
                bail!(
                    "--apply-wiring requires `--approve-plan {}` (inspect first with `--dry-run`)",
                    wiring_plan.plan_sha256
                );
            }
            Some(given) if !given.eq_ignore_ascii_case(&wiring_plan.plan_sha256) => {
                bail!(
                    "wiring plan approval mismatch (destination preimage or bindings drifted since preview): approved `{given}`, current `{}` — re-run `--dry-run` to review updated plan",
                    wiring_plan.plan_sha256
                );
            }
            Some(_) => {}
        }
    }

    // 6. Plan Core native memory & instruction operations.
    //    When `--apply-wiring` updates Codex `config.toml` or Claude `settings.json`, evaluate
    //    BOTH Codex memory-store selection AND Claude `autoMemoryDirectory` routing against the
    //    approved post-wiring config bytes (`P1-20` & `R5-P1-02`)!
    let effective_codex_cfg = if opts.apply_wiring {
        wiring_plan.effective_codex_config_toml.as_deref()
    } else {
        None
    };
    let effective_claude_settings = if opts.apply_wiring {
        wiring_plan.effective_claude_settings_json.as_deref()
    } else {
        None
    };
    let codex_active_store_opt = select_compatible_codex_memory_store_with_config_strict(
        &paths.codex_home,
        effective_codex_cfg,
    );
    let codex_active_store = codex_active_store_opt
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    let repo_map: HashMap<&str, &PortableRepoRecord> = manifest
        .repos
        .iter()
        .map(|r| (r.scope_id.as_str(), r))
        .collect();

    let core_plan = plan_core_native_ops(
        paths,
        manifest,
        &staged.staged_files,
        &bindings,
        &baselines,
        codex_active_store_opt.as_deref(),
        effective_claude_settings,
        opts.dry_run,
        plan_mem_bytes,
    )?;

    // In `--dry-run` mode, return full preview report with ZERO writes to disk!
    if opts.dry_run {
        let mut dry_masters_installed = 0usize;
        let mut dry_masters_present = 0usize;
        for m in &manifest.members {
            if m.kind == MemberKind::ConstantDryMaster
                && m.disposition == MemberDisposition::Included
            {
                if local_snap_index.contains_key(&m.revision_sha256.to_ascii_lowercase()) {
                    dry_masters_present += 1;
                } else {
                    dry_masters_installed += 1;
                }
            }
        }
        return Ok(UnpackReport {
            schema: "constant-brain-unpack-report/v1".to_string(),
            transfer_id: transfer_id.to_string(),
            dry_run: true,
            pack_id: manifest.pack_id.clone(),
            origin_id: manifest.origin_id.clone(),
            mode: manifest.mode,
            archive_sha256: staged.archive_sha256.clone(),
            manifest_sha256: staged.manifest_sha256.clone(),
            recovered_prior_transactions: recovered_prior,
            tombstones_added: manifest.capture_receipt.tombstones_count,
            dry_masters_installed,
            dry_masters_already_present: dry_masters_present,
            dry_masters_suppressed: 0,
            dry_masters_verified_from_base: verified_from_base,
            trail_rows_added: 0,
            trail_rows_skipped_without_snapshots: 0,
            engrams_merged: 0,
            engrams_vetoed: 0,
            engrams_parked_pending: 0,
            engrams_skipped_without_snapshots: 0,
            fts_rebuilt: false,
            core_installed: core_plan.count(SyncDecision::FirstInstall),
            core_fast_forwarded: core_plan.count(SyncDecision::FastForward),
            core_noop_converged: core_plan.count(SyncDecision::NoOpConverged),
            core_kept_local: core_plan.count(SyncDecision::KeepLocal),
            core_preserved_deletions: core_plan.count(SyncDecision::PreserveLocalDeletion),
            core_parked_pending_scopes: core_plan.pending_scopes.keys().cloned().collect(),
            conflicts: core_plan
                .conflicts
                .iter()
                .map(|c| ConflictRecord {
                    artifact_id: c.member.artifact_id.clone(),
                    intended_dest: c.dest_path.display().to_string(),
                    parked_path: "(dry-run preview)".to_string(),
                    reason: c.reason.clone(),
                })
                .collect(),
            truncation_warnings: core_plan.truncation_warnings,
            codex_active_store,
            wiring_plan,
            wiring_applied: false,
            wiring_files_written: 0,
            skill_links_created: 0,
            skill_links_broken_preserved: manifest
                .skill_links
                .iter()
                .filter(|l| l.state == SkillLinkState::Broken)
                .count(),
            receipt_out_path: None,
            receipt_sha256: None,
        });
    }

    // -----------------------------------------------------------------------
    // LIVE TRANSACTIONAL APPLY (`VERIFIED -> PLANNED -> APPROVED -> PREPARED -> APPLYING -> COMMITTED -> CLEANED`)
    // All mutations (vault + native files + wiring) happen ONLY after `PREPARED -> APPLYING` (P0-02)!
    // -----------------------------------------------------------------------
    let rollback_dir = TransactionJournal::dir(&paths.constant_home, transfer_id).join("rollback");
    create_private_dir_0700(&rollback_dir)?;
    let conflict_dir = paths
        .constant_home
        .join("brain")
        .join("conflicts")
        .join(transfer_id);

    let mut journal = TransactionJournal {
        schema: TRANSACTION_SCHEMA.to_string(),
        transfer_id: transfer_id.to_string(),
        archive_sha256: staged.archive_sha256.clone(),
        pack_id: manifest.pack_id.clone(),
        state: TxState::Verified,
        updated_at: Utc::now().to_rfc3339(),
        bindings_backup_path: None,
        state_backups: Vec::new(),
        created_vault_snapshots: Vec::new(),
        created_skill_links: Vec::new(),
        added_trail_event_ids: Vec::new(),
        added_tombstone_event_ids: Vec::new(),
        engram_rollbacks: Vec::new(),
        ops: Vec::new(),
        quarantine_unlinks: Vec::new(),
        rollback_swaps: Vec::new(),
        pending_cleanup_dirs: Vec::new(),
    };
    journal.save(&paths.constant_home)?;
    journal.state = TxState::Planned;
    journal.save(&paths.constant_home)?;
    journal.state = TxState::Approved;
    journal.save(&paths.constant_home)?;

    // Build complete planned journal ops list BEFORE transitioning to `Prepared`!
    // (Topic files are ALWAYS ordered before `MEMORY.md`.)
    let mut next_idx = 0usize;
    for op in &core_plan.writes {
        journal.ops.push(TxFileOp {
            op_index: next_idx,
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
        });
        next_idx += 1;
    }

    let wiring_to_apply: Vec<&PlannedWiringOp> = if opts.apply_wiring {
        wiring_plan
            .ops
            .iter()
            .filter(|op| {
                matches!(
                    op.decision,
                    SyncDecision::FirstInstall | SyncDecision::FastForward
                )
            })
            .collect()
    } else {
        Vec::new()
    };

    for wop in &wiring_to_apply {
        journal.ops.push(TxFileOp {
            op_index: next_idx,
            artifact_id: wop.artifact_id.clone(),
            dest_path: wop.dest_path.clone(),
            create_only: wop.decision == SyncDecision::FirstInstall,
            expected_preimage_sha256: wop.preimage_sha256.clone(),
            expected_preimage_dev_ino: None,
            original_mode: if wop.decision == SyncDecision::FirstInstall {
                Some(if wop.executable_mode { 0o700 } else { 0o600 })
            } else {
                None
            },
            proposed_native_sha256: wop.proposed_native_sha256.clone(),
            backup_path: None,
            staging_dev_ino: None,
            staging_path: None,
            swap_path: None,
            in_progress: false,
            refused: false,
            completed: false,
        });
        next_idx += 1;
    }

    // Snapshot ONLY Brain-exclusive state files (`baselines.json`, `reauth_checklist.json`)
    // into `rollback_dir` BEFORE entering `Applying` (P0-02 & P0-07)!
    // Shared ledgers (`trail.jsonl`, `engrams.jsonl`, `tombstones.jsonl`) are NEVER whole-file
    // overwritten by recovery — they use surgical ID-scoped rollback under their own locks!
    for (tag, target_path) in [
        (
            "baselines",
            ArtifactBaselinesStore::path(&paths.constant_home),
        ),
        (
            "reauth",
            paths
                .constant_home
                .join("brain")
                .join("reauth_checklist.json"),
        ),
    ] {
        journal.state_backups.push(snapshot_state_file_for_rollback(
            &target_path,
            &rollback_dir,
            tag,
        )?);
    }

    journal.state = TxState::Prepared;
    journal.save(&paths.constant_home)?;

    journal.state = TxState::Applying;
    journal.append_event(
        &paths.constant_home,
        TxJournalEvent::State {
            state: TxState::Applying,
        },
    )?;

    // 7a. Vault Step 1: Monotonic Tombstones union FIRST so tombstones carried
    //     in this pack immediately enforce suppression!
    let tombstones_added =
        apply_tombstones_member(paths, manifest, &staged.staged_files, &mut journal)?;
    let tombstones = TombstoneIndex::load()?;

    // 7b. Vault Step 2: Dry Masters union by exact `volume_sha256` (suppressing tombstoned volumes).
    let applied_dm = apply_dry_masters(
        paths,
        manifest,
        &staged.staged_files,
        &tombstones,
        &local_snap_index,
        &mut journal,
    )?;
    let dry_masters_installed = applied_dm.installed;
    let dry_masters_already_present = applied_dm.already_present;
    let dry_masters_suppressed = applied_dm.suppressed;
    let all_local_volume_shas = applied_dm.all_shas;

    // 7c. Vault Step 3: Trail rows union by `event_id` (conversation-bound verified volume
    //     ownership across ALL local + newly installed volumes — fixes P0-06, P0-07, P1-22, P1-31,
    //     R7-P1-05!). Keep `complete_local_volumes_by_sha` STRICTLY 64-hex SHA-256 keys (never
    //     mixing logical paths into the digest lookup namespace!).
    let mut complete_local_volumes_by_sha: HashMap<String, PathBuf> = local_snap_index
        .iter()
        .filter(|(k, _)| is_hex_sha256(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, p) in &applied_dm.installed_by_sha {
        if is_hex_sha256(k) {
            complete_local_volumes_by_sha.insert(k.clone(), p.clone());
        }
    }
    let (trail_rows_added, trail_rows_skipped_without_snapshots) = apply_trail_member(
        paths,
        manifest,
        &staged.staged_files,
        &tombstones,
        &complete_local_volumes_by_sha,
        &applied_dm.installed_by_rel,
        &all_local_volume_shas,
        &mut journal,
    )?;

    // 7d. Vault Step 4: Engrams union (permanent vetoes always win; unbound or stale-bound
    //     repo engrams parked; lightweight mode checks actual verified `source_sha256` — P1-10 & P1-24!).
    let local_source_shas = extract_local_source_shas(&complete_local_volumes_by_sha, &tombstones);
    let (
        engrams_merged,
        engrams_vetoed,
        engrams_skipped_without_snapshots,
        parked_engrams_by_scope,
    ) = apply_engrams_member(
        paths,
        manifest,
        &staged.staged_files,
        &bindings,
        &tombstones,
        &local_source_shas,
        &mut journal,
        &rollback_dir,
    )?;

    let mut engrams_parked_pending = 0usize;
    let parked_requires_evidence = manifest.mode == PackMode::WithoutSnapshots;
    for (scope_id, eg_list) in &parked_engrams_by_scope {
        engrams_parked_pending += eg_list.len();
        let rec = repo_map.get(scope_id.as_str()).copied();
        park_scope_members_with_evidence(
            &paths.constant_home,
            &manifest.origin_id,
            &manifest.pack_id,
            &manifest.created_at,
            scope_id,
            rec.map(|r| r.scope_kind).unwrap_or(ScopeKind::Repo),
            rec,
            &[],
            &staged.staged_files,
            eg_list,
            parked_requires_evidence,
            Some((&mut journal, &rollback_dir)),
        )?;
    }

    // 7e. Rebuild local FTS5 index once when vault state changed.
    let fts_rebuilt = if dry_masters_installed > 0
        || trail_rows_added > 0
        || tombstones_added > 0
        || engrams_merged > 0
    {
        let _ = index::sync_index(true)?;
        true
    } else {
        false
    };

    // 7f. Park all unbound/uncloned Core scopes cleanly under `~/.constant/brain/pending/`.
    let mut parked_scopes_list = Vec::new();
    for (scope_id, scope_members) in &core_plan.pending_scopes {
        let rec = repo_map.get(scope_id.as_str()).copied();
        let sk = rec
            .map(|r| r.scope_kind)
            .or_else(|| scope_members.first().map(|m| m.scope))
            .unwrap_or(ScopeKind::Unbound);
        park_scope_members(
            &paths.constant_home,
            &manifest.origin_id,
            &manifest.pack_id,
            &manifest.created_at,
            scope_id,
            sk,
            rec,
            scope_members,
            &staged.staged_files,
            &[],
            Some((&mut journal, &rollback_dir)),
        )?;
        parked_scopes_list.push(scope_id.clone());
    }

    // 7g. Park planned Core conflicts (and any wiring conflicts when `--apply-wiring`)!
    let mut conflicts: Vec<ConflictRecord> = Vec::new();
    for c in &core_plan.conflicts {
        let parked = park_conflict_file(&conflict_dir, &c.member.artifact_id, &c.incoming_bytes)?;
        conflicts.push(ConflictRecord {
            artifact_id: c.member.artifact_id.clone(),
            intended_dest: c.dest_path.display().to_string(),
            parked_path: parked.display().to_string(),
            reason: c.reason.clone(),
        });
    }
    // Helper: strictly read verified sanitized incoming bytes from `staged_files` for any Tier 2
    // conflict — NEVER falling back to destination-merged `rendered_bytes` (P0-04)!
    let load_sanitized_incoming_for_conflict = |artifact_id: &str| -> Result<Vec<u8>> {
        let m = manifest
            .members
            .iter()
            .find(|m| m.artifact_id == artifact_id)
            .ok_or_else(|| {
                anyhow::anyhow!("missing manifest entry for conflict artifact `{artifact_id}`")
            })?;
        let staged_path = staged.staged_files.get(artifact_id).ok_or_else(|| {
            anyhow::anyhow!("missing staged payload for conflict artifact `{artifact_id}`")
        })?;
        read_verified_staged_member(staged_path, &m.revision_sha256, m.kind.max_bytes())
    };

    if opts.apply_wiring {
        for wop in &wiring_plan.ops {
            if wop.decision == SyncDecision::ConflictPark {
                // P0-04: Park ONLY verified sanitized incoming portable bytes (ZERO rendered fallback!).
                let incoming_sanitized = load_sanitized_incoming_for_conflict(&wop.artifact_id)?;
                let parked =
                    park_conflict_file(&conflict_dir, &wop.artifact_id, &incoming_sanitized)?;
                conflicts.push(ConflictRecord {
                    artifact_id: wop.artifact_id.clone(),
                    intended_dest: wop.dest_path.clone(),
                    parked_path: parked.display().to_string(),
                    reason: "divergent Tier 2 wiring conflict parked instead of overwriting local config"
                        .to_string(),
                });
            }
        }
    }

    let mut core_installed = 0usize;
    let mut core_fast_forwarded = 0usize;
    let mut wiring_files_written = 0usize;
    let mut skill_links_created = 0usize;
    let mut accepted_artifacts: BTreeMap<String, String> = BTreeMap::new();
    let base_w_idx = core_plan.writes.len();

    // P1-04, P1-20 & R5-P1-02: When `--apply-wiring` is active, perform final dependency/preimage
    // revalidation AND install approved `CodexConfigToml` AND `ClaudeSettings` BEFORE installing
    // Core memories so BOTH Codex store selection AND Claude `autoMemoryDirectory` routing ALWAYS
    // agree with the ACTUAL installed on-disk configuration!
    let mut early_applied_wiring_positions: BTreeSet<usize> = BTreeSet::new();
    let mut effective_live_codex_store_opt = codex_active_store_opt.clone();
    if opts.apply_wiring {
        let mut reval_mem = 0usize;
        let live_wiring_plan =
            build_wiring_plan(paths, staged, &bindings, &baselines, true, &mut reval_mem)?;
        if live_wiring_plan.plan_sha256 != wiring_plan.plan_sha256 {
            bail!(
                "wiring dependency or preimage drifted immediately before activation (approved {}, live {}); aborting without mutating Tier 2 wiring",
                wiring_plan.plan_sha256,
                live_wiring_plan.plan_sha256
            );
        }
        for (ci, wop) in wiring_to_apply.iter().enumerate() {
            if !matches!(
                wop.kind,
                MemberKind::CodexConfigToml | MemberKind::ClaudeSettings
            ) {
                continue;
            }
            let dest_path = PathBuf::from(&wop.dest_path);
            let sanitized_conflict = load_sanitized_incoming_for_conflict(&wop.artifact_id)?;
            let applied = apply_single_file_op_durable(
                &mut journal,
                base_w_idx + ci,
                &paths.constant_home,
                &dest_path,
                &wop.rendered_bytes,
                &sanitized_conflict,
                &rollback_dir,
                &conflict_dir,
                &mut conflicts,
            )?;
            early_applied_wiring_positions.insert(ci);
            if applied {
                if hash_regular_file_no_follow(&dest_path)
                    .is_ok_and(|(h, _)| h == wop.proposed_native_sha256)
                {
                    wiring_files_written += 1;
                    baselines.upsert(ArtifactBaseline {
                        peer_id: manifest.origin_id.clone(),
                        artifact_id: wop.artifact_id.clone(),
                        accepted_pack_id: manifest.pack_id.clone(),
                        shared_portable_sha256: wop.portable_sha256.clone(),
                        installed_native_sha256: wop.proposed_native_sha256.clone(),
                        transformation_version: SANITIZER_VERSION.to_string(),
                        binding_revision: 0,
                        state: "accepted".to_string(),
                        accepted_pack_created_at: manifest.created_at.clone(),
                        seen_revisions: Vec::new(),
                    });
                    accepted_artifacts.insert(wop.artifact_id.clone(), wop.portable_sha256.clone());
                } else {
                    // Explicit post-install drift diagnostic rather than silent omission (P1-25)!
                    let parked =
                        park_conflict_file(&conflict_dir, &wop.artifact_id, &sanitized_conflict)?;
                    conflicts.push(ConflictRecord {
                        artifact_id: wop.artifact_id.clone(),
                        intended_dest: dest_path.display().to_string(),
                        parked_path: parked.display().to_string(),
                        reason: "destination drifted after wiring installation; baseline and receipt withheld"
                            .to_string(),
                    });
                }
            }
        }
        // Re-evaluate Codex memory store strictly against the ACTUAL on-disk `config.toml`!
        effective_live_codex_store_opt =
            select_compatible_codex_memory_store_with_config_strict(&paths.codex_home, None);
    }
    let effective_live_codex_store = effective_live_codex_store_opt
        .clone()
        .unwrap_or_else(|| "unknown".to_string());

    // R5-P1-02: Re-evaluate ACTUAL on-disk Claude effective memory directories (including
    // live directory collisions) for every bound repo AFTER `ClaudeSettings` installation/attempt!
    let mut live_claude_dir_by_scope: HashMap<String, PathBuf> = HashMap::new();
    let mut live_claude_dir_users: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    let mut live_claude_settings_unreadable = false;
    for b in &bindings.bindings {
        match paths.claude_effective_memory_dir_with_settings(Path::new(&b.checkout), None) {
            Ok((mdir, _)) => {
                live_claude_dir_by_scope.insert(b.repo_key.clone(), mdir.clone());
                let list = live_claude_dir_users.entry(mdir).or_default();
                if !list.contains(&b.repo_key) {
                    list.push(b.repo_key.clone());
                }
            }
            Err(_) => {
                live_claude_settings_unreadable = true;
            }
        }
    }
    let live_claude_project_dir_matches =
        |scope_id: &str, planned_root: Option<&PathBuf>| -> bool {
            if live_claude_settings_unreadable {
                return false;
            }
            let Some(live_dir) = live_claude_dir_by_scope.get(scope_id) else {
                return false;
            };
            if live_claude_dir_users
                .get(live_dir)
                .is_some_and(|users| users.len() > 1)
            {
                return false;
            }
            planned_root.is_some_and(|r| r == live_dir)
        };

    // Runtime Claude consistency group guard (P1-08 & R15 Blocker #6): track the Claude
    // consistency group ROOT directory AND every apply-time failed/drifted non-index topic
    // `(artifact_id, revision_sha256)` so bound scopes persist apply-time conflicts durably!
    let mut failed_claude_mem_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut apply_failed_claude_topics: BTreeMap<PathBuf, Vec<(String, String)>> = BTreeMap::new();
    let mut written_claude_items: Vec<(PathBuf, PathBuf, String, ArtifactBaseline, String)> =
        Vec::new();
    let mut drifted_written_ids: BTreeSet<String> = BTreeSet::new();
    let mut drifted_converged_ids: BTreeSet<String> = BTreeSet::new();

    // Execute Core native file writes with durable write-ahead journal persistence!
    for (idx, op) in core_plan.writes.iter().enumerate() {
        // P0-04: Conflict parking MUST ALWAYS use pure incoming portable bytes (NEVER destination-merged
        // managed blocks from `rendered_bytes`!).
        // P0-04: Explicit `Option<Vec<u8>>` ensures an EMPTY portable instruction payload
        // (`Some(vec![])`) NEVER falls back to `rendered_bytes` containing destination-managed blocks!
        let conflict_payload: &[u8] = op
            .incoming_portable_bytes
            .as_deref()
            .unwrap_or(op.rendered_bytes.as_slice());

        // P1-20: If `CodexConfigToml` conflicted/drifted at apply time or is unreadable/unparsable,
        // and the ACTUAL live Codex store no longer matches this Codex memory op, park safely!
        if (op.member.kind == MemberKind::CodexMemoryV1
            && effective_live_codex_store_opt.as_deref() != Some("memories"))
            || (op.member.kind == MemberKind::CodexMemoryV2
                && effective_live_codex_store_opt.as_deref() != Some("memories_v2"))
        {
            let parked =
                park_conflict_file(&conflict_dir, &op.member.artifact_id, conflict_payload)?;
            conflicts.push(ConflictRecord {
                artifact_id: op.member.artifact_id.clone(),
                intended_dest: op.dest_path.display().to_string(),
                parked_path: parked.display().to_string(),
                reason: format!(
                    "Codex memory parked because live active store is `{effective_live_codex_store}` after Codex config.toml reconciliation"
                ),
            });
            continue;
        }

        let is_claude_mem = matches!(
            op.member.kind,
            MemberKind::ClaudeGlobalMemory | MemberKind::ClaudeProjectMemory
        );
        let group_root = op
            .claude_group_root
            .clone()
            .or_else(|| op.dest_path.parent().map(Path::to_path_buf));

        // R5-P1-02: Revalidate Claude project memory destination against ACTUAL on-disk
        // `~/.claude/settings.json` (`autoMemoryDirectory` + directory-collision check)!
        if op.member.kind == MemberKind::ClaudeProjectMemory
            && !live_claude_project_dir_matches(&op.member.scope_id, group_root.as_ref())
        {
            if let Some(ref root) = group_root {
                failed_claude_mem_dirs.insert(root.clone());
                if op.member.logical_path != "MEMORY.md" {
                    apply_failed_claude_topics
                        .entry(root.clone())
                        .or_default()
                        .push((
                            op.member.artifact_id.clone(),
                            op.member.revision_sha256.clone(),
                        ));
                }
            }
            let parked =
                park_conflict_file(&conflict_dir, &op.member.artifact_id, conflict_payload)?;
            conflicts.push(ConflictRecord {
                artifact_id: op.member.artifact_id.clone(),
                intended_dest: op.dest_path.display().to_string(),
                parked_path: parked.display().to_string(),
                reason: "Claude project memory parked because actual on-disk Claude settings.json memory directory disagreed with planned route or collided"
                    .to_string(),
            });
            continue;
        }

        if is_claude_mem && op.member.logical_path == "MEMORY.md" {
            if let Some(ref root) = group_root {
                // Re-verify ALL converged topic files in this group still match on disk!
                for conv in &core_plan.converged {
                    if conv.claude_group_root.as_ref() == Some(root)
                        && conv.member.logical_path != "MEMORY.md"
                    {
                        let still_valid = conv.dest_path.is_file()
                            && hash_regular_file_no_follow(&conv.dest_path)
                                .is_ok_and(|(h, _)| h == conv.local_native_sha256);
                        if !still_valid {
                            failed_claude_mem_dirs.insert(root.clone());
                            drifted_converged_ids.insert(conv.member.artifact_id.clone());
                            apply_failed_claude_topics
                                .entry(root.clone())
                                .or_default()
                                .push((
                                    conv.member.artifact_id.clone(),
                                    conv.member.revision_sha256.clone(),
                                ));
                        }
                    }
                }
                // Re-verify ALL already-written topic files in this group still match on disk (P1-08)!
                for (w_root, w_path, w_sha, w_base, w_rev) in &written_claude_items {
                    if w_root == root {
                        let still_valid = w_path.is_file()
                            && hash_regular_file_no_follow(w_path).is_ok_and(|(h, _)| h == *w_sha);
                        if !still_valid {
                            failed_claude_mem_dirs.insert(root.clone());
                            drifted_written_ids.insert(w_base.artifact_id.clone());
                            if *w_path != w_root.join("MEMORY.md") {
                                apply_failed_claude_topics
                                    .entry(root.clone())
                                    .or_default()
                                    .push((w_base.artifact_id.clone(), w_rev.clone()));
                            }
                        }
                    }
                }
            }
            if group_root
                .as_ref()
                .is_some_and(|r| failed_claude_mem_dirs.contains(r))
            {
                let parked =
                    park_conflict_file(&conflict_dir, &op.member.artifact_id, conflict_payload)?;
                conflicts.push(ConflictRecord {
                    artifact_id: op.member.artifact_id.clone(),
                    intended_dest: op.dest_path.display().to_string(),
                    parked_path: parked.display().to_string(),
                    reason: "MEMORY.md parked at apply time because a topic file in the same consistency group drifted or failed concurrently"
                        .to_string(),
                });
                continue;
            }
        }

        let applied = apply_single_file_op_durable(
            &mut journal,
            idx,
            &paths.constant_home,
            &op.dest_path,
            &op.rendered_bytes,
            conflict_payload,
            &rollback_dir,
            &conflict_dir,
            &mut conflicts,
        )?;
        if applied {
            match op.decision {
                SyncDecision::FirstInstall => core_installed += 1,
                SyncDecision::FastForward => core_fast_forwarded += 1,
                _ => {}
            }
            let base_entry = ArtifactBaseline {
                peer_id: manifest.origin_id.clone(),
                artifact_id: op.member.artifact_id.clone(),
                accepted_pack_id: manifest.pack_id.clone(),
                shared_portable_sha256: op.member.revision_sha256.clone(),
                installed_native_sha256: op.proposed_native_sha256.clone(),
                transformation_version: SANITIZER_VERSION.to_string(),
                binding_revision: op.binding_revision,
                state: "accepted".to_string(),
                accepted_pack_created_at: manifest.created_at.clone(),
                seen_revisions: Vec::new(),
            };
            if is_claude_mem && let Some(ref root) = group_root {
                // Defer BOTH topics AND `MEMORY.md` index until atomic group verification (P1-08)!
                written_claude_items.push((
                    root.clone(),
                    op.dest_path.clone(),
                    op.proposed_native_sha256.clone(),
                    base_entry,
                    op.member.revision_sha256.clone(),
                ));
            } else {
                baselines.upsert(base_entry);
                accepted_artifacts.insert(
                    op.member.artifact_id.clone(),
                    op.member.revision_sha256.clone(),
                );
            }
        } else if is_claude_mem && let Some(root) = group_root {
            failed_claude_mem_dirs.insert(root.clone());
            if op.member.logical_path != "MEMORY.md" {
                apply_failed_claude_topics.entry(root).or_default().push((
                    op.member.artifact_id.clone(),
                    op.member.revision_sha256.clone(),
                ));
            }
        }
    }

    // P1-08, P1-20 & R5-P1-02: Finalize EVERY Claude memory consistency group AND ALL
    // converged Core items in ONE atomic verification pass BEFORE acknowledging EITHER
    // written OR converged baselines/receipts!
    for (w_root, w_path, w_sha, w_base, w_rev) in &written_claude_items {
        let still_valid = !drifted_written_ids.contains(&w_base.artifact_id)
            && w_path.is_file()
            && hash_regular_file_no_follow(w_path).is_ok_and(|(h, _)| h == *w_sha);
        if !still_valid {
            failed_claude_mem_dirs.insert(w_root.clone());
            drifted_written_ids.insert(w_base.artifact_id.clone());
            if *w_path != w_root.join("MEMORY.md") {
                apply_failed_claude_topics
                    .entry(w_root.clone())
                    .or_default()
                    .push((w_base.artifact_id.clone(), w_rev.clone()));
            }
        }
    }
    let mut verified_converged: Vec<&CoreConvergedOp> = Vec::new();
    for conv in &core_plan.converged {
        // P1-20: Converged Codex memories MUST ALSO pass the actual live active-store check!
        if (conv.member.kind == MemberKind::CodexMemoryV1
            && effective_live_codex_store_opt.as_deref() != Some("memories"))
            || (conv.member.kind == MemberKind::CodexMemoryV2
                && effective_live_codex_store_opt.as_deref() != Some("memories_v2"))
        {
            drifted_converged_ids.insert(conv.member.artifact_id.clone());
            continue;
        }
        // R5-P1-02: Converged Claude project memories MUST ALSO match live on-disk `settings.json`!
        if conv.member.kind == MemberKind::ClaudeProjectMemory
            && !live_claude_project_dir_matches(
                &conv.member.scope_id,
                conv.claude_group_root.as_ref(),
            )
        {
            if let Some(ref root) = conv.claude_group_root {
                failed_claude_mem_dirs.insert(root.clone());
                if conv.member.logical_path != "MEMORY.md" {
                    apply_failed_claude_topics
                        .entry(root.clone())
                        .or_default()
                        .push((
                            conv.member.artifact_id.clone(),
                            conv.member.revision_sha256.clone(),
                        ));
                }
            }
            drifted_converged_ids.insert(conv.member.artifact_id.clone());
            continue;
        }
        let still_valid = !drifted_converged_ids.contains(&conv.member.artifact_id)
            && conv.dest_path.is_file()
            && hash_regular_file_no_follow(&conv.dest_path)
                .is_ok_and(|(h, _)| h == conv.local_native_sha256);
        if !still_valid {
            if let Some(ref root) = conv.claude_group_root {
                failed_claude_mem_dirs.insert(root.clone());
                if conv.member.logical_path != "MEMORY.md" {
                    apply_failed_claude_topics
                        .entry(root.clone())
                        .or_default()
                        .push((
                            conv.member.artifact_id.clone(),
                            conv.member.revision_sha256.clone(),
                        ));
                }
            }
            drifted_converged_ids.insert(conv.member.artifact_id.clone());
            continue;
        }
        verified_converged.push(conv);
    }
    for (w_root, _, _, w_base, w_rev) in written_claude_items {
        if failed_claude_mem_dirs.contains(&w_root)
            || drifted_written_ids.contains(&w_base.artifact_id)
        {
            continue;
        }
        accepted_artifacts.insert(w_base.artifact_id.clone(), w_rev);
        baselines.upsert(w_base);
    }
    let mut core_converged_accepted = 0usize;
    for conv in verified_converged {
        if drifted_converged_ids.contains(&conv.member.artifact_id)
            || conv
                .claude_group_root
                .as_ref()
                .is_some_and(|r| failed_claude_mem_dirs.contains(r))
        {
            continue;
        }
        baselines.upsert(ArtifactBaseline {
            peer_id: manifest.origin_id.clone(),
            artifact_id: conv.member.artifact_id.clone(),
            accepted_pack_id: manifest.pack_id.clone(),
            shared_portable_sha256: conv.member.revision_sha256.clone(),
            installed_native_sha256: conv.local_native_sha256.clone(),
            transformation_version: SANITIZER_VERSION.to_string(),
            binding_revision: conv.binding_revision,
            state: "converged".to_string(),
            accepted_pack_created_at: manifest.created_at.clone(),
            seen_revisions: Vec::new(),
        });
        accepted_artifacts.insert(
            conv.member.artifact_id.clone(),
            conv.member.revision_sha256.clone(),
        );
        core_converged_accepted += 1;
    }

    // R10-07, R12 Blocker #8 & R14 Blocker #8: Synchronize persisted `blocked_claude_index_topics`
    // inside pending manifests for bound Claude project scopes (under WAL rollback protection!) —
    // INCLUDING creating a minimal blocker-only pending manifest when a directly bound scope has
    // NO prior pending manifest yet so subsequent index-only imports NEVER lose a bound conflict!
    // Never retire a NEWER pending revision by artifact ID alone, and defer `pending_cleanup_dirs`
    // strictly until `TxState::Committed` so rollback/double-crash can NEVER delete a restored
    // pending scope!
    let mut deferred_pending_cleanup_dirs: Vec<String> = Vec::new();
    let incoming_pack_ts = parse_rfc3339_utc(&manifest.created_at);
    for (scope_id, (group_dir, planned_blockers, planned_blocker_ts)) in
        &core_plan.bound_claude_scope_blockers
    {
        let sdir = pending_scope_dir(&paths.constant_home, &manifest.origin_id, scope_id);
        let mpath = sdir.join("manifest.json");
        let existing_meta = symlink_metadata_opt_strict(&mpath)?;
        if let Some(ref m) = existing_meta
            && (m.file_type().is_symlink() || !m.is_file())
        {
            bail!(
                "refusing non-regular or symlinked pending manifest {}",
                mpath.display()
            );
        }
        let mut existing_opt: Option<PendingScopeManifest> = if existing_meta.is_some() {
            let raw = read_regular_bounded_no_follow(&mpath, MAX_PENDING_MANIFEST_BYTES as u64)?;
            Some(
                serde_json::from_slice(&raw)
                    .with_context(|| format!("invalid pending manifest {}", mpath.display()))?,
            )
        } else {
            None
        };
        let mut final_blockers = planned_blockers.clone();
        let mut final_blocker_ts = planned_blocker_ts.clone();
        // R15/R16 Blocker #6: Merge ACTUAL apply-time failed/drifted topic identities & revisions
        // against BOTH `final_blockers` AND the ORIGINAL persisted blocker map in `existing_opt`
        // (before planning provisionally cleared matching revisions!) so a failed older retry
        // (`T1 < T3`) or legacy-un-timestamped blocker can NEVER be downgraded!
        if let Some(failed_topics) = apply_failed_claude_topics.get(group_dir) {
            for (aid, rev) in failed_topics {
                let orig_rev = existing_opt
                    .as_ref()
                    .and_then(|ex| ex.blocked_claude_index_topics.get(aid));
                let orig_ts_str = existing_opt
                    .as_ref()
                    .and_then(|ex| ex.blocked_claude_index_topic_updated_at.get(aid));
                let orig_ts = orig_ts_str.and_then(|s| parse_rfc3339_utc(s));
                let cur_ts = final_blocker_ts.get(aid).and_then(|s| parse_rfc3339_utc(s));
                if let Some(orev) = orig_rev {
                    let supersedes_orig = match (incoming_pack_ts, orig_ts) {
                        (Some(inc), Some(ots)) => inc >= ots && cur_ts.is_none_or(|cts| inc >= cts),
                        _ => false,
                    };
                    if supersedes_orig {
                        final_blockers.insert(aid.clone(), rev.clone());
                        if !manifest.created_at.trim().is_empty() {
                            final_blocker_ts.insert(aid.clone(), manifest.created_at.clone());
                        }
                    } else {
                        final_blockers.insert(aid.clone(), orev.clone());
                        match orig_ts_str {
                            Some(ots_s) if !ots_s.trim().is_empty() => {
                                final_blocker_ts.insert(aid.clone(), ots_s.clone());
                            }
                            _ => {
                                final_blocker_ts.remove(aid);
                            }
                        }
                    }
                } else {
                    let can_update =
                        match (final_blockers.contains_key(aid), incoming_pack_ts, cur_ts) {
                            (false, _, _) => true,
                            (true, Some(inc), Some(ext)) => inc >= ext,
                            (true, _, _) => false,
                        };
                    if can_update {
                        final_blockers.insert(aid.clone(), rev.clone());
                        if !manifest.created_at.trim().is_empty() {
                            final_blocker_ts.insert(aid.clone(), manifest.created_at.clone());
                        }
                    }
                }
            }
        }
        let Some(mut existing) = existing_opt.take() else {
            // Directly bound scope with no existing pending manifest: persist a minimal
            // blocker-only pending manifest whenever active blockers remain so a follow-up
            // index-only import still withholds `MEMORY.md` (`R14` Blocker #8)!
            final_blocker_ts.retain(|k, _| final_blockers.contains_key(k));
            if final_blockers.is_empty() {
                continue;
            }
            create_private_dir_0700(&sdir)?;
            let fresh = PendingScopeManifest {
                schema: PENDING_SCOPE_SCHEMA.to_string(),
                peer_id: manifest.origin_id.clone(),
                scope_id: scope_id.clone(),
                scope_kind: manifest
                    .members
                    .iter()
                    .find(|m| m.scope_id == *scope_id)
                    .map(|m| m.scope)
                    .unwrap_or(ScopeKind::Repo),
                repo_record: manifest
                    .repos
                    .iter()
                    .find(|r| r.scope_id == *scope_id)
                    .cloned(),
                pack_id: manifest.pack_id.clone(),
                updated_at: Utc::now().to_rfc3339(),
                members: Vec::new(),
                member_updated_at: BTreeMap::new(),
                member_pack_id: BTreeMap::new(),
                engrams: Vec::new(),
                requires_local_evidence: false,
                engram_requires_local_evidence: BTreeMap::new(),
                engram_pack_id: BTreeMap::new(),
                blocked_claude_index_topics: final_blockers,
                blocked_claude_index_topic_updated_at: final_blocker_ts,
            };
            let mbytes = serde_json::to_vec(&fresh)?;
            if mbytes.len() > MAX_PENDING_MANIFEST_BYTES {
                bail!(
                    "serialized pending manifest ({} bytes) exceeds limit ({MAX_PENDING_MANIFEST_BYTES} bytes)",
                    mbytes.len()
                );
            }
            let mpath_str = mpath.display().to_string();
            if !journal
                .state_backups
                .iter()
                .any(|x| x.target_path == mpath_str)
            {
                journal.append_event(
                    &paths.constant_home,
                    TxJournalEvent::StateBackupAdded(TxStateBackup {
                        target_path: mpath_str,
                        backup_path: None,
                        backup_sha256: None,
                        written_sha256: None,
                        staging_dev_ino: None,
                        published_versions: Vec::new(),
                        deleted: false,
                    }),
                )?;
            }
            write_state_file_atomic_with_wal(&mut journal, &paths.constant_home, &mpath, &mbytes)?;
            continue;
        };
        if failed_claude_mem_dirs.contains(group_dir) {
            for (k, v) in &existing.blocked_claude_index_topics {
                let orig_ts_str = existing.blocked_claude_index_topic_updated_at.get(k);
                let orig_ts = orig_ts_str.and_then(|s| parse_rfc3339_utc(s));
                let cur_ts = final_blocker_ts.get(k).and_then(|s| parse_rfc3339_utc(s));
                let keep_cur = final_blockers.contains_key(k)
                    && match (cur_ts, orig_ts) {
                        (Some(cts), Some(ots)) => cts >= ots,
                        _ => false,
                    };
                if !keep_cur {
                    final_blockers.insert(k.clone(), v.clone());
                    match orig_ts_str {
                        Some(ots_s) if !ots_s.trim().is_empty() => {
                            final_blocker_ts.insert(k.clone(), ots_s.clone());
                        }
                        _ => {
                            final_blocker_ts.remove(k);
                        }
                    }
                }
            }
        }
        final_blocker_ts.retain(|k, _| final_blockers.contains_key(k));
        let prev_blockers = existing.blocked_claude_index_topics.clone();
        let prev_blocker_ts = existing.blocked_claude_index_topic_updated_at.clone();
        let prev_members_len = existing.members.len();
        existing.blocked_claude_index_topics = final_blockers;
        existing.blocked_claude_index_topic_updated_at = final_blocker_ts;
        if existing.blocked_claude_index_topics.is_empty() {
            let mut retired_ids: Vec<String> = Vec::new();
            existing.members.retain(|pm| {
                if pm.kind != MemberKind::ClaudeProjectMemory {
                    return true;
                }
                let Some(acc_rev) = accepted_artifacts.get(&pm.artifact_id) else {
                    return true;
                };
                if acc_rev == &pm.revision_sha256 {
                    retired_ids.push(pm.artifact_id.clone());
                    return false;
                }
                // Different pending revision: only retire when the accepted pack's timestamp
                // provably equals or supersedes the pending member's recorded timestamp!
                let pending_ts = existing
                    .member_updated_at
                    .get(&pm.artifact_id)
                    .and_then(|s| parse_rfc3339_utc(s));
                let supersedes = match (incoming_pack_ts, pending_ts) {
                    (Some(inc), Some(pend)) => inc >= pend,
                    _ => false,
                };
                if supersedes {
                    retired_ids.push(pm.artifact_id.clone());
                    false
                } else {
                    true
                }
            });
            for rid in retired_ids {
                existing.member_updated_at.remove(&rid);
                existing.member_pack_id.remove(&rid);
            }
        }
        if existing.blocked_claude_index_topics != prev_blockers
            || existing.blocked_claude_index_topic_updated_at != prev_blocker_ts
            || existing.members.len() != prev_members_len
        {
            let mpath_str = mpath.display().to_string();
            if !journal
                .state_backups
                .iter()
                .any(|x| x.target_path == mpath_str)
            {
                let tag = format!(
                    "bound-pending-{}",
                    &sha256::hex_bytes(scope_id.as_bytes())[..12]
                );
                let sb = snapshot_state_file_for_rollback(&mpath, &rollback_dir, &tag)?;
                journal.append_event(&paths.constant_home, TxJournalEvent::StateBackupAdded(sb))?;
            }
            if existing.members.is_empty()
                && existing.engrams.is_empty()
                && existing.blocked_claude_index_topics.is_empty()
            {
                journal.append_event(
                    &paths.constant_home,
                    TxJournalEvent::StateBackupDeleted {
                        target_path: mpath_str,
                    },
                )?;
                unlink_in_dir_fd(&mpath)?;
                deferred_pending_cleanup_dirs.push(sdir.display().to_string());
            } else {
                existing.updated_at = Utc::now().to_rfc3339();
                let mbytes = serde_json::to_vec(&existing)?;
                if mbytes.len() > MAX_PENDING_MANIFEST_BYTES {
                    bail!(
                        "serialized pending manifest ({} bytes) exceeds limit ({MAX_PENDING_MANIFEST_BYTES} bytes)",
                        mbytes.len()
                    );
                }
                write_state_file_atomic_with_wal(
                    &mut journal,
                    &paths.constant_home,
                    &mpath,
                    &mbytes,
                )?;
            }
        }
    }

    // Execute remaining approved Tier 2 Wiring writes (passing ONLY verified sanitized incoming
    // portable bytes as `conflict_bytes` so destination secrets NEVER reach conflicts/ — P0-04!).
    if opts.apply_wiring {
        for (i, wop) in wiring_to_apply.iter().enumerate() {
            if early_applied_wiring_positions.contains(&i) {
                continue;
            }
            let dest_path = PathBuf::from(&wop.dest_path);
            let sanitized_conflict = load_sanitized_incoming_for_conflict(&wop.artifact_id)?;
            let applied = apply_single_file_op_durable_mode(
                &mut journal,
                base_w_idx + i,
                &paths.constant_home,
                &dest_path,
                &wop.rendered_bytes,
                &sanitized_conflict,
                if wop.executable_mode { 0o700 } else { 0o600 },
                &rollback_dir,
                &conflict_dir,
                &mut conflicts,
            )?;
            // P1-25 & P2-01: Final post-install on-disk digest + executable-mode verification
            // BEFORE updating baselines & receipts!
            if applied {
                if file_matches_sha_and_exec_mode(
                    &dest_path,
                    &wop.proposed_native_sha256,
                    wop.executable_mode,
                ) {
                    wiring_files_written += 1;
                    baselines.upsert(ArtifactBaseline {
                        peer_id: manifest.origin_id.clone(),
                        artifact_id: wop.artifact_id.clone(),
                        accepted_pack_id: manifest.pack_id.clone(),
                        shared_portable_sha256: wop.portable_sha256.clone(),
                        installed_native_sha256: wop.proposed_native_sha256.clone(),
                        transformation_version: SANITIZER_VERSION.to_string(),
                        binding_revision: 0,
                        state: "accepted".to_string(),
                        accepted_pack_created_at: manifest.created_at.clone(),
                        seen_revisions: Vec::new(),
                    });
                    accepted_artifacts.insert(wop.artifact_id.clone(), wop.portable_sha256.clone());
                } else {
                    let parked =
                        park_conflict_file(&conflict_dir, &wop.artifact_id, &sanitized_conflict)?;
                    conflicts.push(ConflictRecord {
                        artifact_id: wop.artifact_id.clone(),
                        intended_dest: dest_path.display().to_string(),
                        parked_path: parked.display().to_string(),
                        reason: "destination drifted or lost required executable mode after wiring installation; baseline and receipt withheld"
                            .to_string(),
                    });
                }
            }
        }
        // Also establish baselines for converged Tier 2 wiring files ONLY after re-verifying
        // their on-disk preimage digest AND executable mode still match (P0-03, P1-25, P2-01)!
        for wop in &wiring_plan.ops {
            if wop.decision == SyncDecision::NoOpConverged {
                let expected_sha = wop
                    .preimage_sha256
                    .as_deref()
                    .unwrap_or(wop.proposed_native_sha256.as_str());
                let dest_p = Path::new(&wop.dest_path);
                let still_matches = dest_p.is_file()
                    && file_matches_sha_and_exec_mode(dest_p, expected_sha, wop.executable_mode);
                if !still_matches {
                    let sanitized_conflict =
                        load_sanitized_incoming_for_conflict(&wop.artifact_id)?;
                    let parked =
                        park_conflict_file(&conflict_dir, &wop.artifact_id, &sanitized_conflict)?;
                    conflicts.push(ConflictRecord {
                        artifact_id: wop.artifact_id.clone(),
                        intended_dest: dest_p.display().to_string(),
                        parked_path: parked.display().to_string(),
                        reason: "converged Tier 2 wiring destination drifted concurrently; baseline and receipt withheld"
                            .to_string(),
                    });
                    continue;
                }
                baselines.upsert(ArtifactBaseline {
                    peer_id: manifest.origin_id.clone(),
                    artifact_id: wop.artifact_id.clone(),
                    accepted_pack_id: manifest.pack_id.clone(),
                    shared_portable_sha256: wop.portable_sha256.clone(),
                    installed_native_sha256: expected_sha.to_string(),
                    transformation_version: SANITIZER_VERSION.to_string(),
                    binding_revision: 0,
                    state: "converged".to_string(),
                    accepted_pack_created_at: manifest.created_at.clone(),
                    seen_revisions: Vec::new(),
                });
                accepted_artifacts.insert(wop.artifact_id.clone(), wop.portable_sha256.clone());
            }
        }
        // Recreate validated relative skill links ONLY (never overwrite existing files/links,
        // never recreate broken/external links, strictly contained within skills_hub — P0-02/P0-06!).
        skill_links_created =
            apply_validated_skill_links(paths, &wiring_plan.skill_links, &mut journal)?;

        // Write `reauth_checklist.json` if there are secret slots needing manual re-auth.
        if !wiring_plan.reauth_checklist.is_empty() {
            let checklist_path = paths
                .constant_home
                .join("brain")
                .join("reauth_checklist.json");
            let cbytes = serde_json::to_vec_pretty(&wiring_plan.reauth_checklist)?;
            write_state_file_atomic_with_wal(
                &mut journal,
                &paths.constant_home,
                &checklist_path,
                &cbytes,
            )?;
        }
    }

    // Commit baselines & transaction journal! Attach `deferred_pending_cleanup_dirs` ONLY at the
    // durable `COMMITTED` transition (never during `APPLYING`!) so rollback or repeated crashes
    // can NEVER delete a restored pending scope directory (`Blocker #1` & `R10-07`).
    baselines.save_with_wal(&paths.constant_home, &mut journal)?;
    for p in deferred_pending_cleanup_dirs {
        if !journal.pending_cleanup_dirs.contains(&p) {
            journal.pending_cleanup_dirs.push(p);
        }
    }
    journal.state = TxState::Committed;
    journal.save(&paths.constant_home)?;

    // Clean rollback copies & any converged pending dirs STRICTLY (never ignoring removal
    // failures! — P1-34, R10-07) and strip recovery payloads from the terminal receipt journal
    // before advancing to `CLEANED`.
    remove_pending_cleanup_dirs_strict(&journal, &paths.constant_home)?;
    remove_rollback_dir_strict(&rollback_dir)?;
    journal.engram_rollbacks.clear();
    journal.rollback_swaps.clear();
    journal.quarantine_unlinks.clear();
    journal.pending_cleanup_dirs.clear();
    journal.state = TxState::Cleaned;
    journal.save(&paths.constant_home)?;
    let _ = unlink_in_dir_fd(
        &TransactionJournal::dir(&paths.constant_home, &journal.transfer_id)
            .join(DISPLACED_VERIFIED_WAL_NAME),
    )?;

    // 8. Emit encrypted TransferReceiptV1 ONLY after durable `COMMITTED`/`CLEANED`!
    let (receipt_out_path, receipt_sha256) =
        if let Some((ref rpath, ref rtarget)) = opts.receipt_out {
            let dest_origin = ensure_origin_id()?;
            let final_tombstones = TombstoneIndex::load()?;
            let receipt = TransferReceiptV1 {
                schema: TRANSFER_RECEIPT_SCHEMA.to_string(),
                receipt_id: Uuid::new_v4().to_string(),
                parent_pack_id: manifest.pack_id.clone(),
                origin_id: manifest.origin_id.clone(),
                destination_id: dest_origin,
                created_at: Utc::now().to_rfc3339(),
                accepted_artifacts,
                verified_volume_sha256s: all_local_volume_shas.into_iter().collect(),
                tombstone_event_ids: final_tombstones
                    .entries()
                    .iter()
                    .map(|t| t.event_id.clone())
                    .collect(),
            };
            let rsha = write_encrypted_receipt(rpath, &receipt, rtarget, opts.force_receipt)?;
            (Some(rpath.display().to_string()), Some(rsha))
        } else {
            (None, None)
        };

    Ok(UnpackReport {
        schema: "constant-brain-unpack-report/v1".to_string(),
        transfer_id: transfer_id.to_string(),
        dry_run: false,
        pack_id: manifest.pack_id.clone(),
        origin_id: manifest.origin_id.clone(),
        mode: manifest.mode,
        archive_sha256: staged.archive_sha256.clone(),
        manifest_sha256: staged.manifest_sha256.clone(),
        recovered_prior_transactions: recovered_prior,
        tombstones_added,
        dry_masters_installed,
        dry_masters_already_present,
        dry_masters_suppressed,
        dry_masters_verified_from_base: verified_from_base,
        trail_rows_added,
        trail_rows_skipped_without_snapshots,
        engrams_merged,
        engrams_vetoed,
        engrams_parked_pending,
        engrams_skipped_without_snapshots,
        fts_rebuilt,
        core_installed,
        core_fast_forwarded,
        core_noop_converged: core_converged_accepted,
        core_kept_local: core_plan.count(SyncDecision::KeepLocal),
        core_preserved_deletions: core_plan.count(SyncDecision::PreserveLocalDeletion),
        core_parked_pending_scopes: parked_scopes_list,
        conflicts,
        truncation_warnings: core_plan.truncation_warnings,
        codex_active_store: effective_live_codex_store,
        wiring_plan,
        wiring_applied: opts.apply_wiring,
        wiring_files_written,
        skill_links_created,
        skill_links_broken_preserved: manifest
            .skill_links
            .iter()
            .filter(|l| l.state == SkillLinkState::Broken)
            .count(),
        receipt_out_path,
        receipt_sha256,
    })
}

// ---------------------------------------------------------------------------
// Single-File Transactional Write with Preimage Re-Verification & Conflict Parking
// ---------------------------------------------------------------------------

/// Write-ahead durable single-file transactional write (`P0-02`, `P0-03`, `P0-04`, `P0-08`):
/// - Accepts `install_bytes` AND sanitized `conflict_bytes` separately so destination-local
///   credentials in merged wiring can NEVER be parked into `~/.constant/brain/conflicts/` (`P0-04`)!
/// - For create-only ops: stages temp file -> captures `(dev, ino)` -> persists `OpStart` WAL
///   BEFORE `linkat` (`P0-02` & `P0-08`) -> `OpDone`!
/// - For replace ops: reads destination ONCE (`read_regular_with_stat_and_sha_no_follow`),
///   verifies SHA-256 == `expected_preimage_sha256`, writes backup from THOSE EXACT BYTES,
///   persists `OpStart` WAL, then atomically swaps ONLY if `(dev, ino, size, mtime)` STILL match
///   inside the verified parent `dir_fd` right before `renameat` (`P0-03`)!
#[allow(clippy::too_many_arguments)]
pub fn apply_single_file_op_durable(
    journal: &mut TransactionJournal,
    op_idx: usize,
    constant_home: &Path,
    dest_path: &Path,
    install_bytes: &[u8],
    conflict_bytes: &[u8],
    rollback_dir: &Path,
    conflict_dir: &Path,
    conflicts: &mut Vec<ConflictRecord>,
) -> Result<bool> {
    apply_single_file_op_durable_mode(
        journal,
        op_idx,
        constant_home,
        dest_path,
        install_bytes,
        conflict_bytes,
        0o600,
        rollback_dir,
        conflict_dir,
        conflicts,
    )
}

fn file_matches_sha_and_exec_mode(path: &Path, expected_sha: &str, require_exec: bool) -> bool {
    if !hash_regular_file_no_follow(path).is_ok_and(|(h, _)| h == expected_sha) {
        return false;
    }
    if !require_exec {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| m.is_file() && (m.permissions().mode() & 0o100) != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_single_file_op_durable_mode(
    journal: &mut TransactionJournal,
    op_idx: usize,
    constant_home: &Path,
    dest_path: &Path,
    install_bytes: &[u8],
    conflict_bytes: &[u8],
    mode: u32,
    rollback_dir: &Path,
    conflict_dir: &Path,
    conflicts: &mut Vec<ConflictRecord>,
) -> Result<bool> {
    // Reject symlink target or symlinked parent at destination!
    if let Some(parent) = dest_path.parent()
        && crate::brain::archive::ensure_root_not_symlinked(parent).is_err()
    {
        let parked = park_conflict_file(
            conflict_dir,
            &journal.ops[op_idx].artifact_id,
            conflict_bytes,
        )?;
        conflicts.push(ConflictRecord {
            artifact_id: journal.ops[op_idx].artifact_id.clone(),
            intended_dest: dest_path.display().to_string(),
            parked_path: parked.display().to_string(),
            reason: "refusing to write under symlinked destination ancestor".to_string(),
        });
        return Ok(false);
    }
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && meta.file_type().is_symlink()
    {
        let parked = park_conflict_file(
            conflict_dir,
            &journal.ops[op_idx].artifact_id,
            conflict_bytes,
        )?;
        conflicts.push(ConflictRecord {
            artifact_id: journal.ops[op_idx].artifact_id.clone(),
            intended_dest: dest_path.display().to_string(),
            parked_path: parked.display().to_string(),
            reason: "refusing to overwrite symlink at destination".to_string(),
        });
        return Ok(false);
    }

    let create_only = journal.ops[op_idx].create_only;
    if create_only {
        let mut op_started = false;
        let published = publish_atomic_no_replace_with_owner_and_staging_wal(
            dest_path,
            install_bytes,
            mode,
            |staging_dev_ino, staging_path| {
                op_started = true;
                journal.append_event(
                    constant_home,
                    TxJournalEvent::OpStart {
                        op_index: op_idx,
                        backup_path: None,
                        staging_dev_ino,
                        staging_path: staging_path.map(|p| p.display().to_string()),
                        swap_path: None,
                        expected_preimage_dev_ino: None,
                        original_mode: Some(mode),
                    },
                )
            },
        )?;
        if published.is_none() {
            if op_started {
                journal.append_event(
                    constant_home,
                    TxJournalEvent::OpRefused { op_index: op_idx },
                )?;
            }
            let parked = park_conflict_file(
                conflict_dir,
                &journal.ops[op_idx].artifact_id,
                conflict_bytes,
            )?;
            conflicts.push(ConflictRecord {
                artifact_id: journal.ops[op_idx].artifact_id.clone(),
                intended_dest: dest_path.display().to_string(),
                parked_path: parked.display().to_string(),
                reason: "concurrent creation at destination before first install".to_string(),
            });
            return Ok(false);
        }
        journal.append_event(constant_home, TxJournalEvent::OpDone { op_index: op_idx })?;
        return Ok(true);
    }

    // Existing file replacement: read destination ONCE through a single descriptor capturing
    // bytes, SHA-256, Unix stat tuple, AND Unix mode together so preimage verification, rollback
    // backup, permission restoration, and final checked rename share ONE exact snapshot (`P0-03` &
    // `R15` Blocker #2)!
    let (old_bytes_opt, cur_hash, pre_stat, pre_mode) =
        match symlink_metadata_opt_strict(dest_path)? {
            None => (None, None, None, None),
            Some(m) if m.file_type().is_symlink() || !m.is_file() => {
                bail!(
                    "refusing non-regular destination {} during preimage capture",
                    dest_path.display()
                );
            }
            Some(_) => {
                let (b, sha, st, mode_bits) =
                    read_regular_with_stat_sha_and_mode_no_follow(dest_path, 64 * 1024 * 1024)?;
                (Some(b), Some(sha), st, mode_bits)
            }
        };
    let expected_preimage_dev_ino = pre_stat.map(|(d, i, _, _, _)| (d, i));
    if cur_hash != journal.ops[op_idx].expected_preimage_sha256 {
        let parked = park_conflict_file(
            conflict_dir,
            &journal.ops[op_idx].artifact_id,
            conflict_bytes,
        )?;
        conflicts.push(ConflictRecord {
            artifact_id: journal.ops[op_idx].artifact_id.clone(),
            intended_dest: dest_path.display().to_string(),
            parked_path: parked.display().to_string(),
            reason: "destination modified concurrently before commit; parked safely".to_string(),
        });
        return Ok(false);
    }

    // 1. Save private rollback copy FROM THE EXACT VERIFIED BYTES BEFORE swap (P0-02/P0-03)!
    let backup_path = if let Some(ref old_bytes) = old_bytes_opt {
        let backup = rollback_dir.join(format!("op-{:05}.bak", journal.ops[op_idx].op_index));
        write_atomic_file_mode(&backup, old_bytes, 0o600, false)?;
        Some(backup.display().to_string())
    } else {
        None
    };

    // 2. Recoverable kernel-atomic conditional swap (`P0-03`, `P1-34`, `R26` §3.1):
    //    - Persists `OpStart { staging_dev_ino, swap_path }` BEFORE exchange,
    //    - Atomically exchanges `swap <-> target` (`RENAME_SWAP` / `RENAME_EXCHANGE`), verifies
    //      the ACTUAL displaced object's inode + SHA-256 post-exchange, and durably records
    //      `displaced_verified.jsonl` strictly BEFORE unlinking the verified displaced preimage!
    let tx_dir = TransactionJournal::dir(constant_home, &journal.transfer_id);
    let mut op_started = false;
    let swap_res = replace_atomic_checked_preimage_mode_with_full_wal(
        dest_path,
        install_bytes,
        mode,
        pre_stat,
        cur_hash.as_deref(),
        |staging_dev_ino, swap_path| {
            op_started = true;
            journal.append_event(
                constant_home,
                TxJournalEvent::OpStart {
                    op_index: op_idx,
                    backup_path: backup_path.clone(),
                    staging_dev_ino,
                    staging_path: None,
                    swap_path: swap_path.map(|p| p.display().to_string()),
                    expected_preimage_dev_ino,
                    original_mode: pre_mode,
                },
            )
        },
        |staging_dev_ino, swap_path, obs_id| {
            append_verified_displaced_swap_wal(
                &tx_dir,
                &VerifiedDisplacedSwapRecord {
                    target_path: dest_path.display().to_string(),
                    swap_path: swap_path.display().to_string(),
                    staging_dev_ino,
                    observed_displaced_dev_ino: Some(obs_id),
                    preimage_verified: true,
                },
            )
        },
        |staging_dev_ino, swap_path| {
            append_verified_displaced_swap_wal(
                &tx_dir,
                &VerifiedDisplacedSwapRecord {
                    target_path: dest_path.display().to_string(),
                    swap_path: swap_path.display().to_string(),
                    staging_dev_ino,
                    observed_displaced_dev_ino: None,
                    preimage_verified: false,
                },
            )
        },
    )?;
    if swap_res == CheckedReplaceResult::PreimageDrifted {
        if op_started {
            journal.append_event(
                constant_home,
                TxJournalEvent::OpRefused { op_index: op_idx },
            )?;
        }
        let parked = park_conflict_file(
            conflict_dir,
            &journal.ops[op_idx].artifact_id,
            conflict_bytes,
        )?;
        conflicts.push(ConflictRecord {
            artifact_id: journal.ops[op_idx].artifact_id.clone(),
            intended_dest: dest_path.display().to_string(),
            parked_path: parked.display().to_string(),
            reason: "destination modified concurrently right before swap; parked safely"
                .to_string(),
        });
        return Ok(false);
    }

    // 3. Persist completion via O(1) append-only WAL event!
    journal.append_event(constant_home, TxJournalEvent::OpDone { op_index: op_idx })?;
    Ok(true)
}

pub(crate) fn park_conflict_file(
    conflict_dir: &Path,
    artifact_id: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    create_private_dir_0700(conflict_dir)?;
    // Bound conflict filename to `<= 173` ASCII bytes (`12` hex hash + `-` + `<= 160` sanitized
    // chars) so even a 255-byte Claude/Codex memory filename NEVER trips `ENAMETOOLONG` (`R10-09`)!
    let safe_name = format!(
        "{}-{}",
        &sha256::hex_bytes(artifact_id.as_bytes())[..12],
        artifact_id
            .chars()
            .map(
                |c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            )
            .take(160)
            .collect::<String>()
    );
    let dest = conflict_dir.join(safe_name);
    write_atomic_file_mode(&dest, bytes, 0o600, true)?;
    Ok(dest)
}

// ---------------------------------------------------------------------------
// Core Native Memory & Instruction Planning (Consistency Groups + Codex Store)
// ---------------------------------------------------------------------------

pub(crate) struct CoreWriteOp {
    pub member: ArchiveMember,
    pub dest_path: PathBuf,
    pub decision: SyncDecision,
    pub preimage_sha256: Option<String>,
    pub proposed_native_sha256: String,
    pub rendered_bytes: Vec<u8>,
    /// Pure sanitized incoming portable bytes (`Some(...)`, including `Some(vec![])` when
    /// portable content is legitimately empty!) used strictly for conflict parking (`P0-04`).
    pub incoming_portable_bytes: Option<Vec<u8>>,
    pub binding_revision: u32,
    pub claude_group_root: Option<PathBuf>,
}

pub(crate) struct CoreConvergedOp {
    pub member: ArchiveMember,
    pub dest_path: PathBuf,
    pub local_native_sha256: String,
    pub binding_revision: u32,
    pub claude_group_root: Option<PathBuf>,
}

pub(crate) struct CoreConflictOp {
    pub member: ArchiveMember,
    pub dest_path: PathBuf,
    pub incoming_bytes: Vec<u8>,
    pub reason: String,
}

pub(crate) type BoundClaudeScopeBlockerState =
    (PathBuf, BTreeMap<String, String>, BTreeMap<String, String>);

pub(crate) struct CoreNativePlan {
    pub writes: Vec<CoreWriteOp>,
    pub converged: Vec<CoreConvergedOp>,
    pub conflicts: Vec<CoreConflictOp>,
    pub kept_local: usize,
    pub preserved_deletions: usize,
    pub kept_local_artifacts: Vec<String>,
    pub preserved_deletion_artifacts: Vec<String>,
    pub pending_scopes: BTreeMap<String, Vec<ArchiveMember>>,
    /// Persisted Claude consistency-group topic blockers resolved for directly bound project
    /// scopes (`scope_id -> (group_dir, active_blockers)`) so bound unpacks honor & sync the
    /// exact same dependency state as `calibrate.rs` (`R10-07`).
    pub bound_claude_scope_blockers: BTreeMap<String, BoundClaudeScopeBlockerState>,
    pub truncation_warnings: Vec<String>,
    pub dry_run: bool,
    pub retained_bytes: usize,
}

impl CoreNativePlan {
    pub(crate) fn charge_retained(&mut self, len: usize) -> Result<()> {
        if self.dry_run {
            return Ok(());
        }
        self.retained_bytes = self
            .retained_bytes
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("in-memory plan size overflow"))?;
        if self.retained_bytes > MAX_IN_MEMORY_PLAN_BYTES {
            bail!(
                "in-memory unpack plan exceeds safety limit ({} > {MAX_IN_MEMORY_PLAN_BYTES} bytes)",
                self.retained_bytes
            );
        }
        Ok(())
    }
    fn count(&self, d: SyncDecision) -> usize {
        match d {
            SyncDecision::FirstInstall => self
                .writes
                .iter()
                .filter(|w| w.decision == SyncDecision::FirstInstall)
                .count(),
            SyncDecision::FastForward => self
                .writes
                .iter()
                .filter(|w| w.decision == SyncDecision::FastForward)
                .count(),
            SyncDecision::NoOpConverged => self.converged.len(),
            SyncDecision::KeepLocal => self.kept_local,
            SyncDecision::PreserveLocalDeletion => self.preserved_deletions,
            SyncDecision::ConflictPark => self.conflicts.len(),
        }
    }
}

/// Select the compatible Codex memory store matching Codex 0.177.3's exact native
/// configuration & store precedence (`codex-rs/features/src/lib.rs#L1600-L1605` &
/// `codex-rs/core/src/config/mod.rs#L3696-L3710` — P1-20):
/// 1. Explicit `$CODEX_HOME/config.toml` `[memories] version = "v1"|"v2"` (or `memory_version`).
/// 2. Otherwise, return `"memories_v2"` IF AND ONLY IF:
///    - `Feature::MemoryTool` is enabled (`features.memories` canonical key, legacy alias
///      `features.memory_tool`, or `features.memories_v2` == `true`), AND
///    - `memories.dual_write != false`, AND
///    - local v1 store (`memories/`) is confirmed absent (`ErrorKind::NotFound` via `symlink_metadata`,
///      failing closed to `"memories"` on non-`NotFound` errors or symlinks!).
/// 3. In ALL other cases (including existing `memories_v2/` when `MemoryTool` is disabled or
///    `dual_write = false`), return `"memories"` — matching Codex 0.177.3 across all 6/6 rows!
pub fn select_compatible_codex_memory_store(codex_home: &Path, manifest: &BrainManifest) -> String {
    select_compatible_codex_memory_store_with_config(codex_home, manifest, None)
}

/// Strict Codex 0.177.3 memory-store resolver (`P1-20`): returns `None` (failing closed so
/// Codex memories park cleanly!) if `$CODEX_HOME/config.toml` exists and is unreadable,
/// symlinked, or unparsable, rather than guessing `"memories"`!
pub fn select_compatible_codex_memory_store_with_config_strict(
    codex_home: &Path,
    effective_config_toml: Option<&[u8]>,
) -> Option<String> {
    let mut cfg_dual_write_disabled = false;
    let mut memory_tool_enabled = false;

    let raw_cfg: Option<Vec<u8>> = if let Some(override_bytes) = effective_config_toml {
        Some(override_bytes.to_vec())
    } else {
        let cfg_path = codex_home.join("config.toml");
        match fs::symlink_metadata(&cfg_path) {
            Ok(_) => {
                let raw = read_regular_bounded_no_follow(&cfg_path, 4 * 1024 * 1024).ok()?;
                Some(raw)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        }
    };

    if let Some(raw) = raw_cfg
        && !raw.is_empty()
    {
        let text = std::str::from_utf8(&raw).ok()?;
        let doc = text.parse::<toml_edit::DocumentMut>().ok()?;
        // Pinned Codex 0.177.3 schema (`codex-rs/core/src/config/mod.rs#L3696-L3710`):
        // ONLY `[memories] version` (never unsupported top-level `memory_version`!).
        // Any present unsupported version value MUST fail closed (`None`) rather than
        // falling through to heuristic store selection (`P1-20`)!
        if let Some(ver_item) = doc.get("memories").and_then(|m| m.get("version")) {
            if let Some(v) = ver_item.as_str() {
                match v.trim().to_ascii_lowercase().as_str() {
                    "v1" | "1" => return Some("memories".to_string()),
                    "v2" | "2" => return Some("memories_v2".to_string()),
                    _ => return None,
                }
            } else if let Some(n) = ver_item.as_integer() {
                match n {
                    1 => return Some("memories".to_string()),
                    2 => return Some("memories_v2".to_string()),
                    _ => return None,
                }
            } else {
                return None;
            }
        }
        if doc
            .get("memories")
            .and_then(|m| m.get("dual_write"))
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            cfg_dual_write_disabled = true;
        }
        if let Some(feats) = doc.get("features")
            && let Some(enabled) = feats
                .get("memories")
                .or_else(|| feats.get("memory_tool"))
                .and_then(|v| v.as_bool())
        {
            memory_tool_enabled = enabled;
        }
    }

    // Confirm local v1 absence via `symlink_metadata` — fail closed to `None` on non-`NotFound` IO error!
    let v1_confirmed_absent = match fs::symlink_metadata(codex_home.join("memories")) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return None,
    };

    if memory_tool_enabled && !cfg_dual_write_disabled && v1_confirmed_absent {
        Some("memories_v2".to_string())
    } else {
        Some("memories".to_string())
    }
}

/// Evaluate Codex 0.177.3 memory-store selection using ONLY pinned Codex `0.177.3` keys
/// (`[memories] version`, `[memories] dual_write`, `[features] memories`, `[features] memory_tool`)
/// against `effective_config_toml` (when `--apply-wiring` installs/updates `config.toml`)
/// or the existing destination `$CODEX_HOME/config.toml` (P1-20).
pub fn select_compatible_codex_memory_store_with_config(
    codex_home: &Path,
    _manifest: &BrainManifest,
    effective_config_toml: Option<&[u8]>,
) -> String {
    select_compatible_codex_memory_store_with_config_strict(codex_home, effective_config_toml)
        .unwrap_or_else(|| "memories".to_string())
}

/// Live-revalidate an approved `RepoBinding` before routing any files to its checkout:
/// verifies the checkout still exists AND its live Git fingerprint still matches
/// `binding.fingerprint_sha256` (preventing silent misrouting if a repo was swapped — P1-10!).
pub(crate) fn validate_binding_live(
    paths: &RuntimePaths,
    bindings: &BindingsStore,
    binding: &crate::brain::bindings::RepoBinding,
) -> bool {
    let checkout = PathBuf::from(&binding.checkout);
    if !checkout.is_dir() {
        return false;
    }
    if binding.fingerprint_sha256 == "manual" {
        return true;
    }
    match crate::brain::bindings::fingerprint_repo(&checkout, &paths.home, &bindings.remote_aliases)
    {
        Ok(live_fp) => live_fp.fingerprint_sha256 == binding.fingerprint_sha256,
        Err(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_core_native_ops(
    paths: &RuntimePaths,
    manifest: &BrainManifest,
    staged_files: &BTreeMap<String, PathBuf>,
    bindings: &BindingsStore,
    baselines: &ArtifactBaselinesStore,
    codex_active_store: Option<&str>,
    effective_claude_settings: Option<&[u8]>,
    dry_run: bool,
    initial_mem_bytes: usize,
) -> Result<CoreNativePlan> {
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
        dry_run,
        retained_bytes: initial_mem_bytes,
    };

    // Detect Claude effective memory dir collisions across ALL bound repos — evaluating against
    // the FINAL approved `effective_claude_settings` (when `--apply-wiring` updates `settings.json`)
    // and failing closed if `settings.json` is unreadable/unparsable (`P1-11` & `R5-P1-02`)!
    let mut claude_dir_users: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    let mut claude_settings_invalid = false;
    for b in &bindings.bindings {
        match paths.claude_effective_memory_dir_with_settings(
            Path::new(&b.checkout),
            effective_claude_settings,
        ) {
            Ok((mdir, _)) => {
                let list = claude_dir_users.entry(mdir).or_default();
                if !list.contains(&b.repo_key) {
                    list.push(b.repo_key.clone());
                }
            }
            Err(_) => {
                claude_settings_invalid = true;
            }
        }
    }

    // Group Claude memory files by destination directory to enforce consistency groups!
    let mut claude_groups: BTreeMap<PathBuf, Vec<(ArchiveMember, PathBuf, u32)>> = BTreeMap::new();
    let mut other_core: Vec<(ArchiveMember, PathBuf, u32)> = Vec::new();

    for m in &manifest.members {
        if m.tier != ArchiveTier::Core || m.kind.is_vault_ledger_or_snapshot() {
            continue;
        }
        if m.disposition != MemberDisposition::Included {
            continue;
        }
        match m.kind {
            MemberKind::CodexMemoryV1 if codex_active_store != Some("memories") => {
                plan.pending_scopes
                    .entry("codex-memories-v1".to_string())
                    .or_default()
                    .push(m.clone());
                continue;
            }
            MemberKind::CodexMemoryV2 if codex_active_store != Some("memories_v2") => {
                plan.pending_scopes
                    .entry("codex-memories-v2".to_string())
                    .or_default()
                    .push(m.clone());
                continue;
            }
            _ => {}
        }

        match m.kind {
            MemberKind::ClaudeProjectMemory => {
                let Some(binding) = bindings.find_by_repo_key(&m.scope_id) else {
                    plan.pending_scopes
                        .entry(m.scope_id.clone())
                        .or_default()
                        .push(m.clone());
                    continue;
                };
                if claude_settings_invalid || !validate_binding_live(paths, bindings, binding) {
                    // Settings unreadable OR checkout disappeared/replaced -> park safely (P1-10 & R5-P1-02)!
                    plan.pending_scopes
                        .entry(m.scope_id.clone())
                        .or_default()
                        .push(m.clone());
                    continue;
                }
                let checkout = PathBuf::from(&binding.checkout);
                let Ok((mem_dir, _)) = paths.claude_effective_memory_dir_with_settings(
                    &checkout,
                    effective_claude_settings,
                ) else {
                    plan.pending_scopes
                        .entry(m.scope_id.clone())
                        .or_default()
                        .push(m.clone());
                    continue;
                };
                if claude_dir_users.get(&mem_dir).is_some_and(|u| u.len() > 1) {
                    // Multiple repos collide on the same Claude memory directory/slug -> block auto activation (P1-11)!
                    plan.pending_scopes
                        .entry(m.scope_id.clone())
                        .or_default()
                        .push(m.clone());
                    continue;
                }
                let dest =
                    ensure_no_symlink_components_under(&mem_dir, Path::new(&m.logical_path))?;
                claude_groups.entry(mem_dir).or_default().push((
                    m.clone(),
                    dest,
                    binding.binding_revision,
                ));
            }
            MemberKind::ClaudeGlobalMemory => {
                let mem_dir = paths.claude_home.join("memory");
                let dest =
                    ensure_no_symlink_components_under(&mem_dir, Path::new(&m.logical_path))?;
                claude_groups
                    .entry(mem_dir)
                    .or_default()
                    .push((m.clone(), dest, 0));
            }
            _ => {
                if let Some(dest) = resolve_global_core_dest(paths, m)? {
                    other_core.push((m.clone(), dest, 0));
                }
            }
        }
    }

    // Process Claude memory consistency groups (topic files BEFORE `MEMORY.md`;
    // load & honor persisted `blocked_claude_index_topics` from any prior partial calibration
    // for bound project scopes, retain blockers on stale `KeepLocal` when a topic is absent on
    // disk, and park/withhold `MEMORY.md` whenever ANY blocker remains active — `P1-08` & `R10-07`!).
    for (group_dir, mut group) in claude_groups {
        group.sort_by_key(|(m, _, _)| (m.logical_path == "MEMORY.md", m.logical_path.clone()));
        let project_scope_id = group
            .iter()
            .find(|(m, _, _)| m.kind == MemberKind::ClaudeProjectMemory)
            .map(|(m, _, _)| m.scope_id.clone());
        // R15 Blocker #6: Propagate pending-manifest read/parse errors loudly during planning
        // instead of converting failures into `None` and losing active consistency-group blockers!
        let existing_pending: Option<PendingScopeManifest> = if let Some(sid) =
            project_scope_id.as_deref()
        {
            let mpath = pending_scope_dir(&paths.constant_home, &manifest.origin_id, sid)
                .join("manifest.json");
            match symlink_metadata_opt_strict(&mpath)? {
                None => None,
                Some(m) if m.file_type().is_symlink() || !m.is_file() => {
                    bail!(
                        "refusing non-regular or symlinked pending manifest {} during planning",
                        mpath.display()
                    );
                }
                Some(_) => {
                    let raw =
                        read_regular_bounded_no_follow(&mpath, MAX_PENDING_MANIFEST_BYTES as u64)
                            .with_context(|| {
                            format!(
                                "failed to read pending manifest {} during Claude consistency-group planning",
                                mpath.display()
                            )
                        })?;
                    let pm: PendingScopeManifest =
                        serde_json::from_slice(&raw).with_context(|| {
                            format!(
                                "invalid pending manifest {} during Claude consistency-group planning",
                                mpath.display()
                            )
                        })?;
                    Some(pm)
                }
            }
        } else {
            None
        };
        let mut active_group_blockers: BTreeMap<String, String> = existing_pending
            .as_ref()
            .map(|pm| pm.blocked_claude_index_topics.clone())
            .unwrap_or_default();
        let mut active_group_blocker_ts: BTreeMap<String, String> = existing_pending
            .as_ref()
            .map(|pm| pm.blocked_claude_index_topic_updated_at.clone())
            .unwrap_or_default();
        let incoming_ts = parse_rfc3339_utc(&manifest.created_at);

        for (m, dest, brev) in group {
            let Some(staged_path) = staged_files.get(&m.artifact_id) else {
                continue;
            };
            let incoming_bytes =
                read_verified_staged_member(staged_path, &m.revision_sha256, m.kind.max_bytes())?;
            let dest_exists_on_disk = dest.is_file();
            let dest_live_sha = if dest_exists_on_disk {
                read_regular_bounded_no_follow(&dest, m.kind.max_bytes())
                    .ok()
                    .map(|raw| sha256::hex_bytes(&raw))
            } else {
                None
            };
            let m_aid = m.artifact_id.clone();
            let m_rev = m.revision_sha256.clone();
            let is_index = m.logical_path == "MEMORY.md";
            if is_index {
                check_claude_memory_truncation(
                    &m.artifact_id,
                    &incoming_bytes,
                    &mut plan.truncation_warnings,
                );
            }

            let decision = evaluate_core_file_op(
                &manifest.origin_id,
                Some(&manifest.created_at),
                m,
                dest,
                incoming_bytes,
                brev,
                Some(group_dir.clone()),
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
                    let conflict_bytes = blocked
                        .incoming_portable_bytes
                        .unwrap_or(blocked.rendered_bytes);
                    plan.conflicts.push(CoreConflictOp {
                        member: blocked.member,
                        dest_path: blocked.dest_path,
                        incoming_bytes: conflict_bytes,
                        reason: "MEMORY.md parked because a topic file in the same consistency group conflicted, was deleted locally, or remains blocked by an unresolved dependency"
                            .to_string(),
                    });
                } else if decision == SyncDecision::NoOpConverged {
                    // P1-08 & R10-07: Never acknowledge even a converged `MEMORY.md` index when a
                    // sibling topic in the SAME consistency group conflicted, was deleted locally,
                    // or remains persisted in `blocked_claude_index_topics`!
                    let _ = plan.converged.pop();
                }
            }
            if !is_index {
                // R12 Blocker #8 & R14 Blocker #8: Compare incoming revision timestamp against the
                // NEWEST of explicit `blocked_claude_index_topic_updated_at[m_aid]` and
                // `member_updated_at[m_aid]`. When an existing blocker lacks an explicit entry in
                // `blocked_claude_index_topic_updated_at` (legacy pre-R13 manifest whose blocker
                // timestamp is unknown), FAIL CLOSED on timestamp supersession so an older `T2`
                // cannot clear a legacy `T3` blocker using `T1` member metadata (exact `blocked_rev`
                // match or live disk match still clears it cleanly!).
                let explicit_blocker_ts = active_group_blocker_ts
                    .get(&m_aid)
                    .and_then(|s| parse_rfc3339_utc(s));
                let pending_member_ts = existing_pending.as_ref().and_then(|pm| {
                    pm.member_updated_at
                        .get(&m_aid)
                        .and_then(|s| parse_rfc3339_utc(s))
                });
                let incoming_supersedes_blocker = if active_group_blockers.contains_key(&m_aid) {
                    match (incoming_ts, explicit_blocker_ts) {
                        (Some(inc), Some(blk)) => {
                            let effective = pending_member_ts.map_or(blk, |m_ts| blk.max(m_ts));
                            inc >= effective
                        }
                        _ => false,
                    }
                } else {
                    true
                };
                if matches!(
                    decision,
                    SyncDecision::ConflictPark | SyncDecision::PreserveLocalDeletion
                ) {
                    if !active_group_blockers.contains_key(&m_aid) || incoming_supersedes_blocker {
                        active_group_blockers.insert(m_aid.clone(), m_rev);
                        if !manifest.created_at.trim().is_empty() {
                            active_group_blocker_ts.insert(m_aid, manifest.created_at.clone());
                        }
                    }
                } else if decision == SyncDecision::KeepLocal {
                    // Blocker #9 (`R10-07`): A stale `KeepLocal` MUST NEVER clear an unresolved
                    // existing-file conflict blocker merely because a local file exists on disk!
                    // Only clear if local disk actually resolved to the blocked revision!
                    if let Some(blocked_rev) = active_group_blockers.get(&m_aid) {
                        if dest_live_sha.as_deref() == Some(blocked_rev.as_str()) {
                            active_group_blockers.remove(&m_aid);
                            active_group_blocker_ts.remove(&m_aid);
                        }
                    } else if !dest_exists_on_disk {
                        active_group_blockers.insert(m_aid.clone(), m_rev);
                        if !manifest.created_at.trim().is_empty() {
                            active_group_blocker_ts.insert(m_aid, manifest.created_at.clone());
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
                        || incoming_supersedes_blocker)
                {
                    active_group_blockers.remove(&m_aid);
                    active_group_blocker_ts.remove(&m_aid);
                }
            }
        }
        if let Some(sid) = project_scope_id {
            plan.bound_claude_scope_blockers.insert(
                sid,
                (group_dir, active_group_blockers, active_group_blocker_ts),
            );
        }
    }

    // Process remaining global Core files (instructions, Codex memories, Agy knowledge).
    for (m, dest, brev) in other_core {
        let Some(staged_path) = staged_files.get(&m.artifact_id) else {
            continue;
        };
        let incoming_bytes =
            read_verified_staged_member(staged_path, &m.revision_sha256, m.kind.max_bytes())?;
        let _ = evaluate_core_file_op(
            &manifest.origin_id,
            Some(&manifest.created_at),
            m,
            dest,
            incoming_bytes,
            brev,
            None,
            baselines,
            &mut plan,
        )?;
    }

    Ok(plan)
}

pub(crate) fn check_claude_memory_truncation(
    artifact_id: &str,
    bytes: &[u8],
    warnings: &mut Vec<String>,
) {
    let lines = bytes.iter().filter(|&&b| b == b'\n').count()
        + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"));
    if lines > CLAUDE_MEMORY_MAX_LINES || bytes.len() > CLAUDE_MEMORY_MAX_BYTES {
        warnings.push(format!(
            "{artifact_id} preserved in full ({lines} lines, {} bytes) — exceeds Claude Code startup cap ({CLAUDE_MEMORY_MAX_LINES} lines / {CLAUDE_MEMORY_MAX_BYTES} bytes)",
            bytes.len()
        ));
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_core_file_op(
    peer_id: &str,
    incoming_pack_created_at: Option<&str>,
    member: ArchiveMember,
    dest_path: PathBuf,
    incoming_bytes: Vec<u8>,
    binding_revision: u32,
    claude_group_root: Option<PathBuf>,
    baselines: &ArtifactBaselinesStore,
    plan: &mut CoreNativePlan,
) -> Result<SyncDecision> {
    let is_global_instr = matches!(
        member.kind,
        MemberKind::ClaudeGlobalInstructions
            | MemberKind::CodexGlobalInstructions
            | MemberKind::CodexGlobalInstructionsOverride
            | MemberKind::GeminiGlobalInstructions
            | MemberKind::AntigravityGlobalRules
            | MemberKind::OpenCodeGlobalInstructions
    );

    let (local_native_bytes, local_native_sha, local_portable_sha) = if dest_path.is_file() {
        let raw = read_regular_bounded_no_follow(&dest_path, member.kind.max_bytes())?;
        let native_sha = sha256::hex_bytes(&raw);
        let portable_sha = if is_global_instr {
            let text = std::str::from_utf8(&raw).with_context(|| {
                format!("local instruction {} is not UTF-8", dest_path.display())
            })?;
            let stripped = strip_constant_managed_blocks(text)?;
            sha256::hex_bytes(stripped.as_bytes())
        } else {
            native_sha.clone()
        };
        (Some(raw), Some(native_sha), Some(portable_sha))
    } else {
        (None, None, None)
    };

    let baseline = baselines.get(peer_id, &member.artifact_id);
    let decision = decide_three_way(
        baseline,
        member.base_revision_sha256.as_deref(),
        local_portable_sha.as_deref(),
        &member.revision_sha256,
        incoming_pack_created_at,
    );

    match decision {
        SyncDecision::NoOpConverged => {
            plan.converged.push(CoreConvergedOp {
                member,
                dest_path,
                local_native_sha256: local_native_sha.unwrap_or_default(),
                binding_revision,
                claude_group_root,
            });
        }
        SyncDecision::KeepLocal => {
            plan.kept_local += 1;
            plan.kept_local_artifacts.push(member.artifact_id);
        }
        SyncDecision::PreserveLocalDeletion => {
            plan.preserved_deletions += 1;
            plan.preserved_deletion_artifacts.push(member.artifact_id);
        }
        SyncDecision::ConflictPark => {
            plan.charge_retained(incoming_bytes.len())?;
            plan.conflicts.push(CoreConflictOp {
                member,
                dest_path,
                incoming_bytes: if plan.dry_run {
                    Vec::new()
                } else {
                    incoming_bytes
                },
                reason: if baseline.is_none() {
                    "destination already exists with different bytes and no shared baseline"
                        .to_string()
                } else {
                    "both local and incoming diverged from shared baseline (Day-7 conflict)"
                        .to_string()
                },
            });
        }
        SyncDecision::FirstInstall | SyncDecision::FastForward => {
            let (rendered_bytes, incoming_portable_bytes) = if is_global_instr {
                let inc_str = std::str::from_utf8(&incoming_bytes)?;
                let loc_str = local_native_bytes
                    .as_deref()
                    .map(std::str::from_utf8)
                    .transpose()?;
                let merged =
                    apply_instruction_preserving_managed_blocks(inc_str, loc_str)?.into_bytes();
                // P0-04: Retain pure portable bytes as `Some(...)` (even when empty!) so an
                // apply-time conflict NEVER parks destination-owned managed blocks into `conflicts/`!
                (merged, Some(incoming_bytes))
            } else {
                (incoming_bytes, None)
            };
            let proposed_native_sha256 = sha256::hex_bytes(&rendered_bytes);
            plan.charge_retained(
                rendered_bytes
                    .len()
                    .saturating_add(incoming_portable_bytes.as_ref().map_or(0, Vec::len)),
            )?;
            plan.writes.push(CoreWriteOp {
                member,
                dest_path,
                decision,
                preimage_sha256: local_native_sha,
                proposed_native_sha256,
                rendered_bytes: if plan.dry_run {
                    Vec::new()
                } else {
                    rendered_bytes
                },
                incoming_portable_bytes: if plan.dry_run {
                    None
                } else {
                    incoming_portable_bytes
                },
                binding_revision,
                claude_group_root,
            });
        }
    }
    Ok(decision)
}

fn resolve_global_core_dest(paths: &RuntimePaths, m: &ArchiveMember) -> Result<Option<PathBuf>> {
    let dest = match m.kind {
        MemberKind::ClaudeGlobalInstructions => paths.claude_home.join("CLAUDE.md"),
        MemberKind::CodexGlobalInstructions => paths.codex_home.join("AGENTS.md"),
        MemberKind::CodexGlobalInstructionsOverride => paths.codex_home.join("AGENTS.override.md"),
        MemberKind::GeminiGlobalInstructions => paths.gemini_home.join("GEMINI.md"),
        MemberKind::AntigravityGlobalRules => paths
            .gemini_home
            .join("antigravity")
            .join("global_rules.md"),
        MemberKind::OpenCodeGlobalInstructions => paths.opencode_config_home.join("AGENTS.md"),
        MemberKind::CodexMemoryV1 => ensure_no_symlink_components_under(
            &paths.codex_home.join("memories"),
            Path::new(&m.logical_path),
        )?,
        MemberKind::CodexMemoryV2 => ensure_no_symlink_components_under(
            &paths.codex_home.join("memories_v2"),
            Path::new(&m.logical_path),
        )?,
        MemberKind::AntigravityKnowledgeItem => ensure_no_symlink_components_under(
            &paths.gemini_home.join("antigravity").join("knowledge"),
            Path::new(&m.logical_path),
        )?,
        _ => return Ok(None),
    };
    Ok(Some(dest))
}

// ---------------------------------------------------------------------------
// Tier 2 Wiring Plan Construction & Validated SkillLink Application
// ---------------------------------------------------------------------------

fn build_wiring_plan(
    paths: &RuntimePaths,
    staged: &StagedArchive,
    bindings: &BindingsStore,
    baselines: &ArtifactBaselinesStore,
    dry_run: bool,
    plan_mem_bytes: &mut usize,
) -> Result<WiringPlan> {
    let manifest = &staged.manifest;
    let dest_ctx = DestPathContext {
        home: paths.home.clone(),
        claude_home: paths.claude_home.clone(),
        codex_home: paths.codex_home.clone(),
        gemini_home: paths.gemini_home.clone(),
        opencode_config_home: paths.opencode_config_home.clone(),
        skills_hub: paths.skills_hub.clone(),
        bindings,
    };

    let mut ops = Vec::new();
    let mut included_skill_files: BTreeSet<String> = BTreeSet::new();
    let mut effective_codex_config_toml: Option<Vec<u8>> = None;
    let mut effective_claude_settings_json: Option<Vec<u8>> = None;

    for m in &manifest.members {
        if m.tier != ArchiveTier::Wiring || m.disposition != MemberDisposition::Included {
            continue;
        }
        let Some(staged_path) = staged.staged_files.get(&m.artifact_id) else {
            continue;
        };
        let portable_bytes =
            read_verified_staged_member(staged_path, &m.revision_sha256, m.kind.max_bytes())?;

        if m.kind == MemberKind::SkillFile {
            included_skill_files.insert(m.logical_path.clone());
        }

        let Some(dest_path) = resolve_wiring_dest(paths, bindings, m)? else {
            // Unbound repo-local wiring (e.g. `.claude/settings.local.json`) waits for calibration!
            continue;
        };

        let existing_bytes = if dest_path.is_file() {
            Some(read_regular_bounded_no_follow(
                &dest_path,
                m.kind.max_bytes(),
            )?)
        } else {
            None
        };
        let preimage_sha256 = existing_bytes.as_deref().map(sha256::hex_bytes);

        let rendered = match m.kind {
            MemberKind::ClaudeGlobalConfig => {
                render_claude_global_patch(&portable_bytes, existing_bytes.as_deref(), &dest_ctx)?
            }
            MemberKind::ClaudeSettings | MemberKind::ClaudeRepoSettingsLocal => {
                render_runtime_json_for_dest(
                    &portable_bytes,
                    existing_bytes.as_deref(),
                    &dest_ctx,
                    "claude",
                )?
            }
            MemberKind::GeminiSettings => render_runtime_json_for_dest(
                &portable_bytes,
                existing_bytes.as_deref(),
                &dest_ctx,
                "gemini",
            )?,
            MemberKind::OpenCodeConfig => render_runtime_json_for_dest(
                &portable_bytes,
                existing_bytes.as_deref(),
                &dest_ctx,
                "opencode",
            )?,
            MemberKind::ConstantPolicyJson => {
                render_constant_policy_patch(&portable_bytes, existing_bytes.as_deref())?
            }
            MemberKind::CodexConfigToml => {
                render_codex_toml_patch(&portable_bytes, existing_bytes.as_deref(), &dest_ctx)?
            }
            MemberKind::ClaudeHookScript
            | MemberKind::ClaudeCommandOrAgent
            | MemberKind::CodexRuleStarlark
            | MemberKind::SkillFile => crate::brain::wiring::RenderedWiringOutput {
                bytes: portable_bytes.clone(),
                unresolved_secrets: Vec::new(),
                unresolved_paths: Vec::new(),
                disabled_servers: Vec::new(),
                conflicting_keys: Vec::new(),
                resolved_executables: Vec::new(),
            },
            _ => continue,
        };

        let proposed_sha = sha256::hex_bytes(&rendered.bytes);
        let b = baselines.get(&manifest.origin_id, &m.artifact_id);
        let is_schema_merged_config = matches!(
            m.kind,
            MemberKind::ClaudeGlobalConfig
                | MemberKind::CodexConfigToml
                | MemberKind::ConstantPolicyJson
                | MemberKind::ClaudeSettings
                | MemberKind::GeminiSettings
                | MemberKind::OpenCodeConfig
        );

        // Genuine three-way reconciliation for Tier 2 wiring (P0-03, P1-06, P1-25):
        // - If renderer detected ANY conflicting keys/tables (`!conflicting_keys.is_empty()`),
        //   ALWAYS park as `ConflictPark` (even if a prior baseline exists — NEVER falsely
        //   acknowledge an incoming revision whose conflicting fields were retained locally!).
        // - Stale pack replay (`manifest.created_at < base.accepted_pack_created_at`) precedes
        //   convergence so an older pack NEVER returns `NoOpConverged` or re-acknowledges (P1-06)!
        // - Exact convergence (`preimage == proposed` AND zero conflicting keys) -> NoOpConverged.
        // - Previously installed wiring deleted locally -> PreserveLocalDeletion (never resurrect!).
        // - Pre-hardening legacy baseline lacking `accepted_pack_created_at` with no declared base -> ConflictPark.
        // - First-time schema-merged patch on an existing native config: purely additive -> FastForward.
        let executable_mode = m.kind == MemberKind::ClaudeHookScript
            || m.meta.get("executable").map(String::as_str) == Some("true")
            || m.meta.contains_key("script_sha256");
        let existing_mode_satisfies_exec = !executable_mode || {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::symlink_metadata(&dest_path)
                    .ok()
                    .is_some_and(|md| md.is_file() && (md.permissions().mode() & 0o100) != 0)
            }
            #[cfg(not(unix))]
            {
                true
            }
        };
        let incoming_ts_utc = parse_rfc3339_utc(&manifest.created_at);
        let base_ts_utc = b.and_then(|base| parse_rfc3339_utc(&base.accepted_pack_created_at));
        let is_stale_timestamp_replay = matches!(
            (incoming_ts_utc, base_ts_utc),
            (Some(inc_t), Some(base_t)) if inc_t < base_t
        );
        let decision = if !rendered.conflicting_keys.is_empty() {
            SyncDecision::ConflictPark
        } else if is_stale_timestamp_replay {
            SyncDecision::KeepLocal
        } else if preimage_sha256
            .as_deref()
            .is_some_and(|pre| digest_eq(pre, &proposed_sha))
        {
            if existing_mode_satisfies_exec {
                SyncDecision::NoOpConverged
            } else {
                // Content matches identically, but executable bit is missing (`P2-01`) — require
                // explicit approved wiring apply (`FastForward`) to restore `0o700` instead of
                // falsely marking converged!
                SyncDecision::FastForward
            }
        } else if preimage_sha256.is_none() {
            if b.is_some() {
                SyncDecision::PreserveLocalDeletion
            } else {
                SyncDecision::FirstInstall
            }
        } else if let Some(base) = b {
            if base_ts_utc.is_none() && m.base_revision_sha256.is_none() {
                SyncDecision::ConflictPark
            } else {
                let is_deliberate_newer_revert = m
                    .base_revision_sha256
                    .as_deref()
                    .is_some_and(|decl| digest_eq(decl, &base.shared_portable_sha256))
                    && matches!(
                        (incoming_ts_utc, base_ts_utc),
                        (Some(inc_t), Some(base_t)) if inc_t > base_t
                    );
                if !is_deliberate_newer_revert
                    && (base
                        .seen_revisions
                        .iter()
                        .any(|s| digest_eq(s, &m.revision_sha256))
                        || is_stale_timestamp_replay)
                {
                    SyncDecision::KeepLocal
                } else if m
                    .base_revision_sha256
                    .as_deref()
                    .is_some_and(|decl| !digest_eq(decl, &base.shared_portable_sha256))
                {
                    SyncDecision::ConflictPark
                } else if preimage_sha256
                    .as_deref()
                    .is_some_and(|pre| digest_eq(pre, &base.installed_native_sha256))
                    && !digest_eq(&m.revision_sha256, &base.shared_portable_sha256)
                {
                    SyncDecision::FastForward
                } else if digest_eq(&m.revision_sha256, &base.shared_portable_sha256)
                    && !preimage_sha256
                        .as_deref()
                        .is_some_and(|pre| digest_eq(pre, &base.installed_native_sha256))
                {
                    SyncDecision::KeepLocal
                } else {
                    SyncDecision::ConflictPark
                }
            }
        } else if is_schema_merged_config {
            // Purely additive first-time schema-aware patch onto an existing destination config!
            SyncDecision::FastForward
        } else {
            // Colliding raw wiring file with no shared baseline -> park safely (P0-03)!
            SyncDecision::ConflictPark
        };

        // Bind resolved destination executable canonical paths, Unix file modes, & content SHA-256s
        // for P1-04 — NEVER emitting raw unverified command strings into public JSON (P0-09)!
        let mut exec_fingerprints: Vec<String> = Vec::new();
        for cmd in &rendered.resolved_executables {
            let p = Path::new(cmd);
            if p.is_file() {
                let canon = fs::canonicalize(p).with_context(|| {
                    format!("failed to canonicalize executable {}", p.display())
                })?;
                let (dig, _) = crate::brain::archive::hash_executable_file_no_follow(&canon)
                    .with_context(|| format!("failed to hash executable {}", canon.display()))?;
                let mode_bits = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::metadata(&canon)
                            .map(|m| m.permissions().mode() & 0o7777)
                            .unwrap_or(0)
                    }
                    #[cfg(not(unix))]
                    {
                        0o755u32
                    }
                };
                let label = canon.file_name().and_then(|n| n.to_str()).unwrap_or("bin");
                let path_hash = &sha256::hex_bytes(canon.display().to_string().as_bytes())[..12];
                exec_fingerprints.push(format!("exec:{label}@{path_hash}:{mode_bits:04o}={dig}"));
            } else {
                let d = &sha256::hex_bytes(cmd.as_bytes())[..16];
                exec_fingerprints.push(format!("missing:sha256:{d}"));
            }
        }
        exec_fingerprints.sort();
        exec_fingerprints.dedup();

        // Final redaction pass over public diagnostic vectors so zero secrets can escape (P0-09)!
        let redact_vec = |v: Vec<String>| -> Vec<String> {
            v.into_iter()
                .map(|s| crate::alembic::redact_text(&s).0)
                .collect()
        };
        let disabled_servers = redact_vec(rendered.disabled_servers);
        let unresolved_secrets = redact_vec(rendered.unresolved_secrets);
        let unresolved_paths = redact_vec(rendered.unresolved_paths);
        let conflicting_keys = redact_vec(rendered.conflicting_keys);

        // Charge ALL retained metadata/diagnostics (including `exec_fingerprints` & `conflicting_keys`)
        // into the memory budget EVEN on dry-run (P1-03)!
        let diag_bytes: usize = unresolved_secrets
            .iter()
            .chain(unresolved_paths.iter())
            .chain(disabled_servers.iter())
            .chain(conflicting_keys.iter())
            .chain(exec_fingerprints.iter())
            .map(String::len)
            .sum();
        *plan_mem_bytes = plan_mem_bytes
            .checked_add(diag_bytes)
            .ok_or_else(|| anyhow::anyhow!("in-memory wiring plan diagnostic size overflow"))?;
        if *plan_mem_bytes > MAX_IN_MEMORY_PLAN_BYTES {
            bail!(
                "in-memory wiring plan exceeds safety limit ({} > {MAX_IN_MEMORY_PLAN_BYTES} bytes)",
                *plan_mem_bytes
            );
        }

        if m.kind == MemberKind::CodexConfigToml
            && matches!(
                decision,
                SyncDecision::FirstInstall | SyncDecision::FastForward
            )
        {
            effective_codex_config_toml = Some(rendered.bytes.clone());
        }
        if m.kind == MemberKind::ClaudeSettings
            && matches!(
                decision,
                SyncDecision::FirstInstall | SyncDecision::FastForward
            )
        {
            effective_claude_settings_json = Some(rendered.bytes.clone());
        }

        let retained_wiring_bytes = if dry_run
            || !matches!(
                decision,
                SyncDecision::FirstInstall | SyncDecision::FastForward | SyncDecision::ConflictPark
            ) {
            Vec::new()
        } else {
            *plan_mem_bytes = plan_mem_bytes
                .checked_add(rendered.bytes.len())
                .ok_or_else(|| anyhow::anyhow!("in-memory wiring plan size overflow"))?;
            if *plan_mem_bytes > MAX_IN_MEMORY_PLAN_BYTES {
                bail!(
                    "in-memory wiring plan exceeds safety limit ({} > {MAX_IN_MEMORY_PLAN_BYTES} bytes)",
                    *plan_mem_bytes
                );
            }
            rendered.bytes
        };

        ops.push(PlannedWiringOp {
            artifact_id: m.artifact_id.clone(),
            kind: m.kind,
            dest_path: dest_path.display().to_string(),
            decision,
            preimage_sha256,
            proposed_native_sha256: proposed_sha,
            requires_executable_authority: m.kind.requires_executable_authority(),
            disabled_servers,
            unresolved_secrets,
            unresolved_paths,
            conflicting_keys,
            rendered_bytes: retained_wiring_bytes,
            portable_sha256: m.revision_sha256.clone(),
            exec_fingerprints,
            executable_mode,
        });
    }

    // Plan SkillLink actions (preserving broken links as unresolved records, and
    // verifying existing symlinks actually point to the intended skills_hub target — P1-04!).
    let mut planned_links = Vec::new();
    for link in &manifest.skill_links {
        let Some(rt_dir) = runtime_skills_dir(paths, &link.runtime) else {
            continue;
        };
        let link_path = rt_dir.join(&link.link_name);
        let action = match link.state {
            SkillLinkState::Broken => "preserve_broken".to_string(),
            SkillLinkState::External | SkillLinkState::Ambiguous => "skip_external".to_string(),
            SkillLinkState::Valid => {
                let target_rel = link.target_relative_path.as_deref().unwrap_or("");
                let hub_target = paths.skills_hub.join(target_rel);
                let hub_has_skill = !target_rel.is_empty()
                    && (hub_target.exists()
                        || included_skill_files
                            .iter()
                            .any(|f| f == target_rel || f.starts_with(&format!("{target_rel}/"))));
                if !hub_has_skill {
                    "skip_missing_skill".to_string()
                } else if let Ok(meta) = fs::symlink_metadata(&link_path) {
                    if meta.file_type().is_symlink() {
                        let points_to_hub = fs::canonicalize(&link_path).ok().is_some_and(|c| {
                            fs::canonicalize(&hub_target).ok().is_some_and(|h| c == h)
                        });
                        if points_to_hub {
                            "already_valid".to_string()
                        } else {
                            "skip_conflict".to_string()
                        }
                    } else {
                        "skip_conflict".to_string()
                    }
                } else {
                    "create".to_string()
                }
            }
        };
        planned_links.push(PlannedSkillLinkOp {
            runtime: link.runtime.clone(),
            link_name: link.link_name.clone(),
            link_path: link_path.display().to_string(),
            target_relative: link.target_relative_path.clone(),
            state: link.state,
            action,
        });
    }

    // Compute deterministic `plan_sha256` binding archive, sanitizer, bindings revisions,
    // destination runtime versions (probing Codex ONLY when archive contains Codex wiring — P2-02),
    // preimages, proposed outputs, disabled servers, conflicts, unresolved paths/secrets,
    // resolved executable canonical paths + modes + content SHA-256s, and COMPLETE canonical
    // skills_hub directory tree digest (P1-04 & P1-25)!
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"constant-wiring-plan/v4\0");
    hasher.update(staged.archive_sha256.as_bytes());
    hasher.update(b"\0");
    hasher.update(SANITIZER_VERSION.as_bytes());
    hasher.update(b"\0");
    let has_codex_wiring = ops.iter().any(|op| {
        matches!(
            op.kind,
            MemberKind::CodexConfigToml | MemberKind::CodexRuleStarlark
        )
    });
    let has_claude_wiring = ops.iter().any(|op| {
        matches!(
            op.kind,
            MemberKind::ClaudeGlobalConfig
                | MemberKind::ClaudeSettings
                | MemberKind::ClaudeRepoSettingsLocal
                | MemberKind::ClaudeHookScript
                | MemberKind::ClaudeCommandOrAgent
        )
    });
    let has_opencode_wiring = ops.iter().any(|op| op.kind == MemberKind::OpenCodeConfig);
    let has_gemini_wiring = ops.iter().any(|op| op.kind == MemberKind::GeminiSettings);
    // Bind destination runtime executable identity (canonical path hash + mode + inode/mtime
    // + full SHA-256 for binaries <= 2 MiB or bounded head+tail SHA-256 for huge single-file
    // runtimes like 300 MB Claude/OpenCode binaries) strictly via read-only PATH lookup
    // WITHOUT spawning any runtime subprocess (zero `$HOME`/`.cache` side effects, zero hang
    // risk, sub-millisecond even in debug builds — P1-04 & P2-02!).
    let fingerprint_runtime_bin = |bin_name: &str| -> String {
        use std::io::{Read as _, Seek as _, SeekFrom};
        const FULL_HASH_CAP: u64 = 2 * 1024 * 1024;
        const EDGE_SAMPLE: usize = 64 * 1024;

        let Some(found) = crate::brain::wiring::find_on_path(bin_name) else {
            return format!("rt:{bin_name}=ABSENT");
        };
        let Ok(canon) = fs::canonicalize(&found) else {
            return format!("rt:{bin_name}=UNRESOLVED");
        };
        let Ok(meta) = fs::metadata(&canon) else {
            return format!("rt:{bin_name}=UNSTATABLE");
        };
        let size = meta.len();
        let (mode_bits, dev_ino_mtime) = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                (
                    meta.mode() & 0o7777,
                    format!(
                        "{}:{}:{}.{}:{}.{}",
                        meta.dev(),
                        meta.ino(),
                        meta.mtime(),
                        meta.mtime_nsec(),
                        meta.ctime(),
                        meta.ctime_nsec()
                    ),
                )
            }
            #[cfg(not(unix))]
            {
                (0o755u32, format!("len:{size}"))
            }
        };
        let content_dig = if size <= FULL_HASH_CAP {
            crate::brain::archive::hash_executable_file_no_follow(&canon)
                .map(|(h, _)| h)
                .unwrap_or_else(|_| "UNHASHABLE".to_string())
        } else if let Ok(mut f) = crate::brain::archive::open_executable_no_follow(&canon) {
            let mut h = Sha256Hasher::new();
            let mut buf = vec![0u8; EDGE_SAMPLE];
            let n1 = f.read(&mut buf).unwrap_or(0);
            h.update(&buf[..n1]);
            if size > EDGE_SAMPLE as u64 && f.seek(SeekFrom::End(-(EDGE_SAMPLE as i64))).is_ok() {
                let n2 = f.read(&mut buf).unwrap_or(0);
                h.update(&buf[..n2]);
            }
            format!("edge:{}", h.finalize())
        } else {
            "UNHASHABLE".to_string()
        };
        let path_hash = &sha256::hex_bytes(canon.display().to_string().as_bytes())[..12];
        format!("rt:{bin_name}@{path_hash}:{mode_bits:04o}:{size}:{dev_ino_mtime}={content_dig}")
    };
    if has_codex_wiring {
        hasher.update(format!("{}\0", fingerprint_runtime_bin("codex")).as_bytes());
    }
    if has_claude_wiring {
        hasher.update(format!("{}\0", fingerprint_runtime_bin("claude")).as_bytes());
    }
    if has_opencode_wiring {
        hasher.update(format!("{}\0", fingerprint_runtime_bin("opencode")).as_bytes());
    }
    if has_gemini_wiring {
        hasher.update(format!("{}\0", fingerprint_runtime_bin("gemini")).as_bytes());
    }
    if let Ok(bjson) = serde_json::to_vec(bindings) {
        hasher.update(sha256::hex_bytes(&bjson).as_bytes());
    }
    hasher.update(b"\0");
    for op in &ops {
        hasher.update(
            format!(
                "op|{}|{}|{:?}|{}|{}|dis:{}|conf:{}|unsec:{}|unpath:{}|exec:{}\0",
                op.artifact_id,
                op.dest_path,
                op.decision,
                op.preimage_sha256.as_deref().unwrap_or("NONE"),
                op.proposed_native_sha256,
                op.disabled_servers.join(","),
                op.conflicting_keys.join(","),
                op.unresolved_secrets.join(","),
                op.unresolved_paths.join(","),
                op.exec_fingerprints.join(","),
            )
            .as_bytes(),
        );
    }
    for sl in &planned_links {
        let hub_target_id = match sl.target_relative.as_deref() {
            Some(r) if !r.is_empty() => {
                // P1-37: Establish strict containment inside `paths.skills_hub` BEFORE
                // traversing or hashing ANY files (including during untrusted dry-run)!
                let tree_dig = hash_skill_tree_contained(&paths.skills_hub, r)?;
                let rel_hash = &sha256::hex_bytes(r.as_bytes())[..12];
                format!("rel:{rel_hash}={tree_dig}")
            }
            _ => String::new(),
        };
        hasher.update(
            format!(
                "link|{}|{}|{}|{}|{}|hub:{}\0",
                sl.runtime,
                sl.link_name,
                sl.link_path,
                sl.target_relative.as_deref().unwrap_or(""),
                sl.action,
                hub_target_id
            )
            .as_bytes(),
        );
    }
    let plan_sha256 = hasher.finalize();

    Ok(WiringPlan {
        plan_sha256,
        archive_sha256: staged.archive_sha256.clone(),
        sanitizer_version: SANITIZER_VERSION.to_string(),
        ops,
        skill_links: planned_links,
        reauth_checklist: manifest.reauth_checklist.clone(),
        effective_codex_config_toml,
        effective_claude_settings_json,
    })
}

/// Hash EVERY regular file (path + mode + SHA-256) strictly contained inside
/// `skills_hub/<target_rel>` using descriptor-relative `openat(..., O_NOFOLLOW)` and
/// `fdopendir`/`readdir` traversal with hard entry & byte budgets enforced BEFORE
/// collecting entries (P1-03, P1-04, P1-37).
fn hash_skill_tree_contained(skills_hub: &Path, target_rel: &str) -> Result<String> {
    const MAX_SKILL_TREE_ENTRIES: usize = 2048;
    const MAX_SKILL_TREE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_SKILL_TREE_DEPTH: usize = 16;

    let comps = validate_logical_path(target_rel)?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"skill-tree/v2\0");

    if !skills_hub.exists() {
        hasher.update(b"HUB_ABSENT\0");
        return Ok(hasher.finalize());
    }

    #[cfg(unix)]
    {
        use std::ffi::{CStr, CString};
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        fn reset_errno() {
            #[cfg(target_os = "macos")]
            unsafe {
                *libc::__error() = 0;
            }
            #[cfg(target_os = "linux")]
            unsafe {
                *libc::__errno_location() = 0;
            }
        }

        fn hash_file_fd_bounded(
            fd: OwnedFd,
            total_bytes: &mut u64,
            label: &str,
        ) -> Result<(String, u32)> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed to fstat skill file `{label}`"));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                bail!("unexpected non-regular skill entry `{label}`");
            }
            let declared_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            if total_bytes.saturating_add(declared_len) > MAX_SKILL_TREE_BYTES {
                bail!("skill tree exceeds maximum byte cap ({MAX_SKILL_TREE_BYTES}) at `{label}`");
            }
            let mut file = fs::File::from(fd);
            let mut fhasher = Sha256Hasher::new();
            let mut buf = [0u8; 32 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .with_context(|| format!("failed to read skill file `{label}`"))?;
                if n == 0 {
                    break;
                }
                *total_bytes = total_bytes.saturating_add(n as u64);
                if *total_bytes > MAX_SKILL_TREE_BYTES {
                    bail!(
                        "skill tree exceeds maximum byte cap ({MAX_SKILL_TREE_BYTES}) while reading `{label}`"
                    );
                }
                fhasher.update(&buf[..n]);
            }
            #[allow(clippy::unnecessary_cast)]
            let mode_bits = (st.st_mode as u32) & 0o7777;
            Ok((fhasher.finalize(), mode_bits))
        }

        fn walk_dir_fd(
            dir_fd: &OwnedFd,
            rel_prefix: &str,
            depth: usize,
            total_entries: &mut usize,
            total_bytes: &mut u64,
            hasher: &mut Sha256Hasher,
        ) -> Result<()> {
            if depth == 0 {
                bail!(
                    "skill directory `{rel_prefix}` exceeds maximum allowed nesting depth ({MAX_SKILL_TREE_DEPTH})"
                );
            }
            let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to dup skill directory fd");
            }
            let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
            if dir_ptr.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::close(dup_fd);
                }
                return Err(err).context("failed to fdopendir skill directory");
            }

            let mut names: Vec<String> = Vec::new();
            let read_res: Result<()> = (|| {
                loop {
                    reset_errno();
                    let ent = unsafe { libc::readdir(dir_ptr) };
                    if ent.is_null() {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error().unwrap_or(0) != 0 {
                            return Err(err).with_context(|| {
                                format!("failed reading skill directory `{rel_prefix}`")
                            });
                        }
                        break;
                    }
                    let raw_bytes = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
                    if raw_bytes == b"." || raw_bytes == b".." {
                        continue;
                    }
                    // Charge entry budget BEFORE allocating/inserting each entry name (P1-03 & P1-37)!
                    *total_entries += 1;
                    if *total_entries > MAX_SKILL_TREE_ENTRIES {
                        bail!(
                            "skill directory `{rel_prefix}` exceeds maximum entry cap ({MAX_SKILL_TREE_ENTRIES})"
                        );
                    }
                    let name = std::str::from_utf8(raw_bytes)
                        .with_context(|| {
                            format!("non-UTF-8 entry name inside skill directory `{rel_prefix}`")
                        })?
                        .to_string();
                    names.push(name);
                }
                Ok(())
            })();
            unsafe {
                libc::closedir(dir_ptr);
            }
            read_res?;

            names.sort();
            for name in names {
                let rel = if rel_prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{rel_prefix}/{name}")
                };
                let c_name = CString::new(name.as_bytes())
                    .with_context(|| format!("NUL byte in skill entry `{rel}`"))?;
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("failed to fstatat skill entry `{rel}`"));
                }
                match st.st_mode & libc::S_IFMT {
                    libc::S_IFLNK => {
                        bail!("unexpected symlink inside skills_hub target `{rel}`");
                    }
                    libc::S_IFDIR => {
                        let child_raw = unsafe {
                            libc::openat(
                                dir_fd.as_raw_fd(),
                                c_name.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                            )
                        };
                        if child_raw < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::ELOOP) {
                                bail!("unexpected symlink inside skills_hub target `{rel}`");
                            }
                            return Err(err).with_context(|| {
                                format!("failed to open skill subdirectory `{rel}`")
                            });
                        }
                        let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
                        walk_dir_fd(
                            &child_fd,
                            &rel,
                            depth - 1,
                            total_entries,
                            total_bytes,
                            hasher,
                        )?;
                    }
                    libc::S_IFREG => {
                        let file_raw = unsafe {
                            libc::openat(
                                dir_fd.as_raw_fd(),
                                c_name.as_ptr(),
                                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                            )
                        };
                        if file_raw < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::ELOOP) {
                                bail!("unexpected symlink inside skills_hub target `{rel}`");
                            }
                            return Err(err)
                                .with_context(|| format!("failed to open skill file `{rel}`"));
                        }
                        let file_fd = unsafe { OwnedFd::from_raw_fd(file_raw) };
                        let (h, mode_bits) = hash_file_fd_bounded(file_fd, total_bytes, &rel)?;
                        hasher.update(format!("{rel}:{mode_bits:04o}:{h}\0").as_bytes());
                    }
                    _ => {
                        bail!("unexpected special file inside skills_hub target `{rel}`");
                    }
                }
            }
            Ok(())
        }

        let mut cur_fd = crate::brain::archive::open_dir_fd_contained(skills_hub, None, false)?;
        let (parents, leaf) = comps.split_at(comps.len() - 1);
        for seg in parents {
            let c_seg = CString::new(seg.as_bytes())
                .with_context(|| format!("NUL byte in skill path segment `{seg}`"))?;
            let next_raw = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    hasher.update(b"ABSENT\0");
                    return Ok(hasher.finalize());
                }
                if err.raw_os_error() == Some(libc::ELOOP) {
                    bail!("refusing symlinked skill path segment `{seg}` under skills_hub");
                }
                return Err(err).with_context(|| {
                    format!("failed traversing skills_hub segment `{seg}` for `{target_rel}`")
                });
            }
            cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        let leaf_name = &leaf[0];
        let c_leaf = CString::new(leaf_name.as_bytes())
            .with_context(|| format!("NUL byte in skill target `{target_rel}`"))?;
        let mut leaf_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                cur_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &mut leaf_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                hasher.update(b"ABSENT\0");
                return Ok(hasher.finalize());
            }
            return Err(err).with_context(|| format!("failed to stat skill target `{target_rel}`"));
        }

        let mut total_entries = 0usize;
        let mut total_bytes = 0u64;
        match leaf_st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                bail!("unexpected symlink skill target `{target_rel}`");
            }
            libc::S_IFREG => {
                let f_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        c_leaf.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if f_raw < 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("failed to open skill file `{target_rel}`"));
                }
                let f_fd = unsafe { OwnedFd::from_raw_fd(f_raw) };
                let (h, _) = hash_file_fd_bounded(f_fd, &mut total_bytes, target_rel)?;
                hasher.update(format!("file:{h}\0").as_bytes());
                Ok(hasher.finalize())
            }
            libc::S_IFDIR => {
                let d_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        c_leaf.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if d_raw < 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("failed to open skill directory `{target_rel}`"));
                }
                let d_fd = unsafe { OwnedFd::from_raw_fd(d_raw) };
                walk_dir_fd(
                    &d_fd,
                    "",
                    MAX_SKILL_TREE_DEPTH,
                    &mut total_entries,
                    &mut total_bytes,
                    &mut hasher,
                )?;
                Ok(hasher.finalize())
            }
            _ => {
                bail!("unexpected special skill target `{target_rel}`");
            }
        }
    }

    #[cfg(not(unix))]
    {
        let root = ensure_no_symlink_components_under(skills_hub, Path::new(target_rel))?;
        if !root.exists() {
            hasher.update(b"ABSENT\0");
            return Ok(hasher.finalize());
        }
        let root_meta = fs::symlink_metadata(&root)?;
        if root_meta.file_type().is_symlink() {
            bail!("unexpected symlink skill target {}", root.display());
        }
        if root_meta.is_file() {
            if root_meta.len() > MAX_SKILL_TREE_BYTES {
                bail!(
                    "skill file {} exceeds {} byte fingerprinting cap",
                    root.display(),
                    MAX_SKILL_TREE_BYTES
                );
            }
            let (h, _) = hash_regular_file_no_follow(&root)?;
            hasher.update(format!("file:{h}\0").as_bytes());
            return Ok(hasher.finalize());
        }
        let mut total_entries = 0usize;
        let mut total_bytes = 0u64;
        fn walk_non_unix(
            base: &Path,
            cur: &Path,
            depth: usize,
            total_entries: &mut usize,
            total_bytes: &mut u64,
            hasher: &mut Sha256Hasher,
        ) -> Result<()> {
            if depth == 0 {
                bail!("skill directory exceeds maximum allowed nesting depth");
            }
            let mut ents: Vec<PathBuf> = Vec::new();
            for e in fs::read_dir(cur)? {
                *total_entries += 1;
                if *total_entries > MAX_SKILL_TREE_ENTRIES {
                    bail!("skill directory exceeds maximum entry cap");
                }
                ents.push(e?.path());
            }
            ents.sort();
            for p in ents {
                let meta = fs::symlink_metadata(&p)?;
                if meta.file_type().is_symlink() {
                    bail!(
                        "unexpected symlink inside skills_hub target {}",
                        p.display()
                    );
                }
                if meta.is_dir() {
                    walk_non_unix(base, &p, depth - 1, total_entries, total_bytes, hasher)?;
                } else if meta.is_file() {
                    *total_bytes = total_bytes.saturating_add(meta.len());
                    if *total_bytes > MAX_SKILL_TREE_BYTES {
                        bail!("skill directory exceeds maximum byte cap");
                    }
                    let rel = p
                        .strip_prefix(base)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let (h, _) = hash_regular_file_no_follow(&p)?;
                    hasher.update(format!("{rel}:0600:{h}\0").as_bytes());
                }
            }
            Ok(())
        }
        walk_non_unix(
            &root,
            &root,
            MAX_SKILL_TREE_DEPTH,
            &mut total_entries,
            &mut total_bytes,
            &mut hasher,
        )?;
        Ok(hasher.finalize())
    }
}

fn resolve_wiring_dest(
    paths: &RuntimePaths,
    bindings: &BindingsStore,
    m: &ArchiveMember,
) -> Result<Option<PathBuf>> {
    let dest = match m.kind {
        MemberKind::ClaudeGlobalConfig => {
            if let Some(p) = paths.claude_global_json.parent() {
                crate::brain::archive::ensure_root_not_symlinked(p)?;
            }
            paths.claude_global_json.clone()
        }
        MemberKind::ClaudeSettings => {
            ensure_no_symlink_components_under(&paths.claude_home, Path::new("settings.json"))?
        }
        MemberKind::ClaudeRepoSettingsLocal => {
            let Some(b) = bindings.find_by_repo_key(&m.scope_id) else {
                return Ok(None);
            };
            if !validate_binding_live(paths, bindings, b) {
                return Ok(None);
            }
            let checkout = PathBuf::from(&b.checkout);
            ensure_no_symlink_components_under(&checkout, Path::new(".claude/settings.local.json"))?
        }
        MemberKind::ClaudeHookScript => ensure_no_symlink_components_under(
            &paths.claude_home.join("hooks"),
            Path::new(&m.logical_path),
        )?,
        MemberKind::ClaudeCommandOrAgent => {
            ensure_no_symlink_components_under(&paths.claude_home, Path::new(&m.logical_path))?
        }
        MemberKind::CodexConfigToml => {
            ensure_no_symlink_components_under(&paths.codex_home, Path::new("config.toml"))?
        }
        MemberKind::CodexRuleStarlark => ensure_no_symlink_components_under(
            &paths.codex_home.join("rules"),
            Path::new(&m.logical_path),
        )?,
        MemberKind::GeminiSettings => {
            ensure_no_symlink_components_under(&paths.gemini_home, Path::new("settings.json"))?
        }
        MemberKind::OpenCodeConfig => ensure_no_symlink_components_under(
            &paths.opencode_config_home,
            Path::new("opencode.json"),
        )?,
        MemberKind::ConstantPolicyJson => {
            ensure_no_symlink_components_under(&paths.constant_home, Path::new("policy.json"))?
        }
        MemberKind::SkillFile => {
            ensure_no_symlink_components_under(&paths.skills_hub, Path::new(&m.logical_path))?
        }
        _ => return Ok(None),
    };
    Ok(Some(dest))
}

fn runtime_skills_dir(paths: &RuntimePaths, runtime: &str) -> Option<PathBuf> {
    match runtime {
        "claude" => Some(paths.claude_home.join("skills")),
        "codex" => Some(paths.codex_home.join("skills")),
        "gemini" => Some(paths.gemini_home.join("skills")),
        "opencode" => Some(paths.opencode_config_home.join("skills")),
        _ => None,
    }
}

fn apply_validated_skill_links(
    paths: &RuntimePaths,
    planned: &[PlannedSkillLinkOp],
    journal: &mut TransactionJournal,
) -> Result<usize> {
    #[cfg(not(unix))]
    let _ = journal;
    let hub_canon = fs::canonicalize(&paths.skills_hub).ok();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut created = 0usize;
    for sl in planned {
        if sl.action != "create" || sl.state != SkillLinkState::Valid {
            continue;
        }
        validate_single_component(&sl.link_name)?;
        let Some(ref target_rel) = sl.target_relative else {
            continue;
        };
        validate_logical_path(target_rel)?;
        // Enforce containment of hub target strictly inside `skills_hub` (P0-06)!
        let hub_target =
            ensure_no_symlink_components_under(&paths.skills_hub, Path::new(target_rel))?;
        if !hub_target.exists() {
            continue;
        }
        if let (Some(hc), Ok(tc)) = (&hub_canon, fs::canonicalize(&hub_target))
            && !tc.starts_with(hc)
        {
            bail!(
                "refusing to create skill symlink escaping skills_hub: {}",
                hub_target.display()
            );
        }
        // Enforce containment on runtime skills root directory before creating link (P0-06)!
        let Some(rt_skills_root) = runtime_skills_dir(paths, &sl.runtime) else {
            continue;
        };
        let link_path =
            ensure_no_symlink_components_under(&rt_skills_root, Path::new(&sl.link_name))?;
        if fs::symlink_metadata(&link_path).is_ok() {
            // Never overwrite existing file/dir/link!
            continue;
        }
        if let Some(parent) = link_path.parent() {
            // Never alter permissions of an existing runtime skills directory (P1-27)!
            crate::brain::archive::ensure_dir_no_chmod(parent)?;
        }
        #[cfg(unix)]
        {
            let rel_target = relative_path_between(
                link_path.parent().unwrap_or_else(|| Path::new(".")),
                &hub_target,
            )
            .unwrap_or(hub_target);
            let target_s = rel_target.display().to_string();
            let link_s = link_path.display().to_string();
            let made = crate::brain::archive::symlink_in_dir_fd_with_wal(
                &rel_target,
                &link_path,
                |staging_dev_ino, staging_path| {
                    journal.append_event(
                        &paths.constant_home,
                        TxJournalEvent::SkillLinkIntent {
                            path: link_s.clone(),
                            expected_target: target_s.clone(),
                            staging_dev_ino,
                            staging_path: staging_path.map(|p| p.display().to_string()),
                        },
                    )
                },
            )?;
            if made.is_some() {
                journal.append_event(
                    &paths.constant_home,
                    TxJournalEvent::SkillLinkPublished {
                        path: link_s,
                        expected_target: target_s,
                    },
                )?;
                created += 1;
            }
        }
    }
    Ok(created)
}

#[cfg(unix)]
fn relative_path_between(from_dir: &Path, to_target: &Path) -> Option<PathBuf> {
    let from = fs::canonicalize(from_dir).ok()?;
    let to = fs::canonicalize(to_target).ok()?;
    let f_comps: Vec<_> = from.components().collect();
    let t_comps: Vec<_> = to.components().collect();
    let mut common = 0usize;
    while common < f_comps.len() && common < t_comps.len() && f_comps[common] == t_comps[common] {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..f_comps.len() {
        rel.push("..");
    }
    for c in &t_comps[common..] {
        rel.push(c.as_os_str());
    }
    Some(rel)
}

// ---------------------------------------------------------------------------
// Constant Vault Union Helpers (Tombstones, Dry Masters, Trail, Engrams)
// ---------------------------------------------------------------------------

fn index_local_snapshots_by_sha256(snaps_dir: &Path) -> Result<HashMap<String, PathBuf>> {
    let mut map = HashMap::new();
    if !snaps_dir.is_dir() {
        return Ok(map);
    }
    fn walk(dir: &Path, depth: usize, map: &mut HashMap<String, PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(&p, depth - 1, map);
            } else if meta.is_file()
                && p.extension().and_then(|e| e.to_str()) == Some("json")
                && let Ok((sha, _)) = hash_regular_file_no_follow(&p)
            {
                map.entry(sha).or_insert(p);
            }
        }
    }
    walk(snaps_dir, 4, &mut map);
    Ok(map)
}

/// Parsed Dry Master header fields extracted via streaming `DryMasterHeaderOnly` without loading
/// the full event stream into memory (`P1-16`, `P1-22`, `P1-24`, `R9-07`, `R9-08`).
#[derive(Clone, Debug, Default)]
pub(crate) struct DryMasterHeaderInfo {
    pub source_sha256: Option<String>,
    pub logical_source_sha256: Option<String>,
    /// Native runtime session id (`metadata.session_id`).
    pub session_id: Option<String>,
    /// Owning Constant conversation id (`metadata.extra["constant"]["conversation_id"]`),
    /// cryptographically stamped inside the sealed Dry Master (`R9-07`).
    pub conversation_id: Option<String>,
}

impl DryMasterHeaderInfo {
    /// Owning conversation id decoded from the Dry Master: prefers stamped
    /// `extra["constant"]["conversation_id"]`, falling back to native `metadata.session_id`
    /// for legacy Dry Masters.
    pub(crate) fn effective_conversation_id(&self) -> Option<&str> {
        self.conversation_id
            .as_deref()
            .or(self.session_id.as_deref())
    }
}

fn parse_dry_master_header_from_reader<R: Read>(reader: R) -> Result<DryMasterHeaderInfo> {
    let hdr = serde_json::from_reader::<_, DryMasterHeaderOnly>(reader)
        .context("failed to read or parse Dry Master JSON header (R18 Finding #9)")?;
    let session_id = (!hdr.metadata.session_id.is_empty()).then_some(hdr.metadata.session_id);
    if let Some(c) = hdr.metadata.extra.get("constant") {
        let source_sha256 = c
            .get("source_sha256")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let logical_source_sha256 = c
            .get("logical_source_sha256")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let conversation_id = c
            .get("conversation_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(DryMasterHeaderInfo {
            source_sha256,
            logical_source_sha256,
            session_id,
            conversation_id,
        })
    } else {
        Ok(DryMasterHeaderInfo {
            source_sha256: None,
            logical_source_sha256: None,
            session_id,
            conversation_id: None,
        })
    }
}

/// Single-FD observation of a Dry Master snapshot: digest, streaming header identity, and exact
/// file metadata captured from ONE open `O_NOFOLLOW` descriptor with pre/mid/post `fstat`
/// stability verification (`R10-06` & Blocker #8).
#[derive(Clone, Debug)]
pub(crate) struct ObservedDryMaster {
    pub vol_sha: String,
    pub hdr: DryMasterHeaderInfo,
    pub mtime_ns: i64,
    pub size_bytes: i64,
    pub stat: Option<crate::brain::archive::UnixFileStatTuple>,
}

#[cfg(test)]
std::thread_local! {
    /// Test-only thread-local path hook (`R22` §5 #6/#8) that injects an OS `EIO` read failure
    /// inside production `observe_dry_master_single_fd` during header streaming (after opening and
    /// hashing succeed) so production `trail` and `pack` entry points are exercised end-to-end
    /// independent of process UID!
    pub(crate) static TEST_INJECT_HEADER_READ_EIO_PATH: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };

    /// Test-only thread-local path hook (`R23` §5 #8) that deterministically injects an OS
    /// `EACCES` open failure inside production `observe_dry_master_single_fd` BEFORE opening the
    /// snapshot, so even privileged UID 0 CI runs exercise production unreadable-snapshot open
    /// failure through `trail` and `pack`!
    pub(crate) static TEST_INJECT_OPEN_EACCES_PATH: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Observe a Dry Master's exact `volume_sha256`, streaming `DryMasterHeaderInfo`, and `fstat`
/// metadata from ONE single `open_regular_no_follow` descriptor with pre/mid/post `fstat`
/// stability verification (`R10-06` & Blocker #8).
pub(crate) fn observe_dry_master_single_fd(path: &Path) -> Result<ObservedDryMaster> {
    use std::io::{Seek, SeekFrom};
    use std::time::UNIX_EPOCH;

    #[cfg(test)]
    if TEST_INJECT_OPEN_EACCES_PATH.with(|cell| {
        cell.borrow()
            .as_deref()
            .is_some_and(|target| target == path)
    }) {
        #[cfg(unix)]
        let err = std::io::Error::from_raw_os_error(libc::EACCES);
        #[cfg(not(unix))]
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "injected open EACCES");
        return Err(err).with_context(|| {
            format!(
                "failed to open Dry Master {} (injected open EACCES; R23 #8)",
                path.display()
            )
        });
    }

    let mut file = crate::brain::archive::open_regular_no_follow(path)?;
    let meta_before = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if meta_before.len() > MAX_DRY_MASTER_BYTES {
        bail!(
            "Dry Master {} ({} bytes) exceeds hard verification limit ({MAX_DRY_MASTER_BYTES} bytes)",
            path.display(),
            meta_before.len()
        );
    }

    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_DRY_MASTER_BYTES {
            bail!(
                "Dry Master {} grew past hard verification limit while hashing",
                path.display()
            );
        }
        hasher.update(&buf[..n]);
    }
    let vol_sha = hasher.finalize();

    let stat_stable = |a: &fs::Metadata, b: &fs::Metadata| -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            a.dev() == b.dev()
                && a.ino() == b.ino()
                && a.size() == b.size()
                && a.mtime() == b.mtime()
                && a.mtime_nsec() == b.mtime_nsec()
                && a.ctime() == b.ctime()
                && a.ctime_nsec() == b.ctime_nsec()
        }
        #[cfg(not(unix))]
        {
            a.len() == b.len() && a.modified().ok() == b.modified().ok()
        }
    };

    let meta_mid = file.metadata()?;
    if total != meta_before.len() || !stat_stable(&meta_before, &meta_mid) {
        bail!(
            "Dry Master {} changed during single-FD digest/header observation (R10-06)",
            path.display()
        );
    }

    file.seek(SeekFrom::Start(0))?;
    #[cfg(test)]
    let inject_eio = TEST_INJECT_HEADER_READ_EIO_PATH.with(|cell| {
        cell.borrow()
            .as_deref()
            .is_some_and(|target| target == path)
    });
    #[cfg(not(test))]
    let inject_eio = false;
    let (hdr, file) = if inject_eio {
        struct InjectHeaderEioReader<R> {
            inner: R,
            read_so_far: usize,
        }
        impl<R: Read> Read for InjectHeaderEioReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.read_so_far >= 16 {
                    #[cfg(unix)]
                    let err = std::io::Error::from_raw_os_error(libc::EIO);
                    #[cfg(not(unix))]
                    let err = std::io::Error::other("injected header read EIO");
                    return Err(err);
                }
                let cap = (16 - self.read_so_far).min(buf.len());
                let n = self.inner.read(&mut buf[..cap])?;
                self.read_so_far += n;
                Ok(n)
            }
        }
        let mut reader = std::io::BufReader::new(InjectHeaderEioReader {
            inner: file,
            read_so_far: 0,
        });
        let hdr = parse_dry_master_header_from_reader(&mut reader)?;
        (hdr, reader.into_inner().inner)
    } else {
        let mut reader = std::io::BufReader::new(file);
        // R18 Finding #9: Propagate ANY header-read I/O error or parse error loudly (NEVER silently
        // default to an empty header, which would let a `source_sha256`-tombstoned snapshot fail open!).
        let hdr = parse_dry_master_header_from_reader(&mut reader)?;
        (hdr, reader.into_inner())
    };
    let meta_after = file.metadata()?;
    if !stat_stable(&meta_before, &meta_after) {
        bail!(
            "Dry Master {} changed during header decode (R10-06)",
            path.display()
        );
    }

    let mtime_ns = meta_before
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    let size_bytes = meta_before.len().min(i64::MAX as u64) as i64;
    #[cfg(unix)]
    let stat = {
        use std::os::unix::fs::MetadataExt;
        Some((
            meta_before.dev(),
            meta_before.ino(),
            meta_before.size(),
            meta_before.mtime(),
            meta_before.mtime_nsec(),
        ))
    };
    #[cfg(not(unix))]
    let stat = None;

    Ok(ObservedDryMaster {
        vol_sha,
        hdr,
        mtime_ns,
        size_bytes,
        stat,
    })
}

/// Read a Dry Master's exact `volume_sha256` AND streaming `DryMasterHeaderInfo` from ONE single
/// `open_regular_no_follow` descriptor with pre/post `fstat` stability verification (`R10-06`),
/// eliminating split-read TOCTOU between digest inventory and header identity extraction!
pub(crate) fn hash_and_peek_dry_master_header(
    path: &Path,
) -> Result<(String, DryMasterHeaderInfo)> {
    let obs = observe_dry_master_single_fd(path)?;
    Ok((obs.vol_sha, obs.hdr))
}

/// Strict header identity extraction for security/tombstone paths (`R19` Blocker #3): propagates
/// ALL open, EIO, and JSON parse errors loudly instead of defaulting to an empty header!
pub(crate) fn peek_dry_master_header_strict(path: &Path) -> Result<DryMasterHeaderInfo> {
    let file = crate::brain::archive::open_regular_no_follow(path)?;
    let reader = std::io::BufReader::new(file);
    parse_dry_master_header_from_reader(reader)
}

/// Extract streaming header identity & source digests from a Dry Master snapshot (`R9-07`/`R9-08`).
pub(crate) fn peek_dry_master_header(path: &Path) -> DryMasterHeaderInfo {
    peek_dry_master_header_strict(path).unwrap_or_default()
}

/// Extract `(source_sha256, logical_source_sha256, effective_conversation_id)` from a Dry Master
/// snapshot without loading its event stream into memory (`P1-16`, `P1-22`, `P1-24`, `R9-07`).
pub(crate) fn peek_dry_master_source_digests_pub(
    path: &Path,
) -> (Option<String>, Option<String>, Option<String>) {
    peek_dry_master_source_digests(path)
}

/// Single-descriptor Dry Master identity tuple for tombstone enforcement (`R16` Blocker #7, `R27` §3.6).
pub(crate) struct DryMasterIdentities {
    pub volume_sha256: String,
    pub source_sha256: Option<String>,
    pub logical_source_sha256: Option<String>,
    pub effective_conv_id: Option<String>,
    pub session_id: Option<String>,
}

/// Hash and peek live volume digest + header identities from ONE open non-followed descriptor so
/// tombstone enforcement in `trail.rs` catches volume-SHA tombstones even when a trail row omits
/// `volume_sha256` (`R16` Blocker #7) AND checks both explicit `conversation_id` and native
/// `session_id` (`R27` §3.6).
pub(crate) fn hash_and_peek_dry_master_identities_pub(path: &Path) -> Option<DryMasterIdentities> {
    let (live_sha, hdr) = hash_and_peek_dry_master_header(path).ok()?;
    let eff = hdr.effective_conversation_id().map(str::to_string);
    Some(DryMasterIdentities {
        volume_sha256: live_sha,
        source_sha256: hdr.source_sha256,
        logical_source_sha256: hdr.logical_source_sha256,
        effective_conv_id: eff,
        session_id: hdr.session_id,
    })
}

fn peek_dry_master_source_digests(path: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let info = peek_dry_master_header(path);
    let eff = info.effective_conversation_id().map(str::to_string);
    (info.source_sha256, info.logical_source_sha256, eff)
}

/// Verified ownership metadata for one local Dry Master volume resolved from `trail.jsonl`
/// (`P1-31` & `R9-08`), shared identically across FTS5 indexing (`index.rs`), trail
/// reconstruction (`apply_trail_member`), and lightweight evidence eligibility
/// (`extract_local_source_shas`).
#[derive(Clone, Debug)]
pub(crate) struct VerifiedVolumeOwner {
    pub conv_id: String,
    pub handle: String,
    pub conv_name: String,
    pub chapter: u32,
    pub is_head: bool,
    pub recorded_shas: BTreeSet<String>,
}

/// Single shared verified local volume-ownership resolver (`R9-08`) enforcing:
/// - ambiguity quarantine on colliding paths, SHAs, and normalized directories;
/// - actual on-disk `volume_sha256` agreement with recorded trail digests (never letting a
///   replaced file at a surviving head's pathname inherit stale ownership!);
/// - decoded Dry Master header identity verification (`extra["constant"]["conversation_id"]`,
///   native `session_id`, and local carry-projection lineage).
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalVolumeOwnershipResolver {
    owner_by_path: HashMap<PathBuf, VerifiedVolumeOwner>,
    ambiguous_paths: BTreeSet<PathBuf>,
    owner_by_sha: HashMap<String, VerifiedVolumeOwner>,
    ambiguous_shas: BTreeSet<String>,
    pub(crate) carry_targets_by_conv: HashMap<String, BTreeSet<String>>,
    pub(crate) fallback_dir_meta: HashMap<String, (String, String, String)>,
    pub(crate) ambiguous_dirs: BTreeSet<String>,
}

/// Three-state local Dry Master ownership outcome (`R10-06`):
/// strictly separates verified ownership (`Owned`), genuinely untracked legacy files (`Absent`),
/// and **failed/contradictory/ambiguous ownership (`Rejected`)** so callers like FTS5 indexing
/// NEVER undo a rejection by falling back to decoded headers!
#[derive(Clone, Copy, Debug)]
pub(crate) enum VolumeResolution<'a> {
    Owned(&'a VerifiedVolumeOwner),
    Absent,
    Rejected,
}

impl LocalVolumeOwnershipResolver {
    pub(crate) fn from_local_trail() -> Self {
        let mut resolver = Self {
            carry_targets_by_conv: trail::load_local_carry_projection_targets(),
            ..Self::default()
        };
        let mut inventory = trail::snapshot_inventory();
        for conv in trail::conversations(None) {
            let safe = trail::safe_dir_component(&conv.conversation);
            let triple = (
                conv.conversation.clone(),
                conv.handle.clone(),
                conv.name.clone(),
            );
            if let Some(prev) = resolver.fallback_dir_meta.get(&safe) {
                if prev.0 != conv.conversation {
                    resolver.ambiguous_dirs.insert(safe.clone());
                }
            } else {
                resolver.fallback_dir_meta.insert(safe, triple);
            }

            let Some((heads, records)) = inventory.remove(&conv.conversation) else {
                continue;
            };
            let head_paths: BTreeSet<PathBuf> = heads
                .iter()
                .map(|h| fs::canonicalize(&h.path).unwrap_or_else(|_| h.path.clone()))
                .collect();
            let head_shas: BTreeSet<String> = heads
                .iter()
                .filter_map(|h| h.volume_sha256.as_deref().map(str::to_ascii_lowercase))
                .collect();
            let head_lineage_ids: BTreeSet<String> = heads
                .iter()
                .filter_map(|h| h.lineage_node_id.as_deref().map(normalize_digest_or_opaque))
                .collect();

            // R10-06 & R28 P1-02: Keep `volume_sha256` strictly distinct from `lineage_node_id`,
            // normalize 64-hex SHA keys to lowercase, and exclude projection-only `restore` rows!
            for rec in records {
                let canon = fs::canonicalize(&rec.path).unwrap_or_else(|_| rec.path.clone());
                let valid_vol_sha = rec
                    .volume_sha256
                    .as_deref()
                    .filter(|s| is_hex_sha256(s))
                    .map(str::to_ascii_lowercase);
                let is_head = head_paths.contains(&canon)
                    || valid_vol_sha
                        .as_deref()
                        .is_some_and(|s| head_shas.contains(s))
                    || rec
                        .lineage_node_id
                        .as_deref()
                        .is_some_and(|n| head_lineage_ids.contains(&normalize_digest_or_opaque(n)));

                if !resolver.ambiguous_paths.contains(&canon) {
                    if let Some(prev) = resolver.owner_by_path.get_mut(&canon) {
                        if prev.conv_id != conv.conversation {
                            resolver.owner_by_path.remove(&canon);
                            resolver.ambiguous_paths.insert(canon.clone());
                        } else {
                            if let Some(ref s) = valid_vol_sha {
                                prev.recorded_shas.insert(s.clone());
                            }
                            if is_head {
                                prev.is_head = true;
                            }
                        }
                    } else {
                        let mut recorded_shas = BTreeSet::new();
                        if let Some(ref s) = valid_vol_sha {
                            recorded_shas.insert(s.clone());
                        }
                        resolver.owner_by_path.insert(
                            canon.clone(),
                            VerifiedVolumeOwner {
                                conv_id: conv.conversation.clone(),
                                handle: conv.handle.clone(),
                                conv_name: conv.name.clone(),
                                chapter: rec.chapter,
                                is_head,
                                recorded_shas,
                            },
                        );
                    }
                }

                if let Some(ref sha) = valid_vol_sha
                    && !resolver.ambiguous_shas.contains(sha)
                {
                    if let Some(prev) = resolver.owner_by_sha.get_mut(sha) {
                        if prev.conv_id != conv.conversation {
                            resolver.owner_by_sha.remove(sha);
                            resolver.ambiguous_shas.insert(sha.clone());
                        } else if is_head {
                            prev.is_head = true;
                        }
                    } else {
                        let mut recorded_shas = BTreeSet::new();
                        recorded_shas.insert(sha.clone());
                        resolver.owner_by_sha.insert(
                            sha.clone(),
                            VerifiedVolumeOwner {
                                conv_id: conv.conversation.clone(),
                                handle: conv.handle.clone(),
                                conv_name: conv.name.clone(),
                                chapter: rec.chapter,
                                is_head,
                                recorded_shas,
                            },
                        );
                    }
                }
            }
        }
        resolver
    }

    pub(crate) fn carry_targets_for(&self, conv_id: &str) -> Option<&BTreeSet<String>> {
        self.carry_targets_by_conv.get(conv_id)
    }

    /// Resolve a disk snapshot's verified trail owner (`R9-08`, `R10-06`), returning
    /// `VolumeResolution::Rejected` (distinct from `Absent`!) on:
    /// - ambiguous SHA or path ownership across conversations,
    /// - stale path ownership whose recorded `volume_sha256`(s) disagree with `actual_vol_sha`,
    /// - conflicting SHA-vs-path conversation ownership,
    /// - ANY contradicting stamped `extra["constant"]["conversation_id"]` (EVEN on SHA match!),
    /// - legacy path-only ownership (no recorded `volume_sha256`) lacking decoded identity proof!
    pub(crate) fn resolve_disk_volume(
        &self,
        path: &Path,
        actual_vol_sha: Option<&str>,
        hdr: &DryMasterHeaderInfo,
    ) -> VolumeResolution<'_> {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let actual_sha_lc = actual_vol_sha.map(str::to_ascii_lowercase);
        if actual_sha_lc
            .as_deref()
            .is_some_and(|s| self.ambiguous_shas.contains(s))
            || self.ambiguous_paths.contains(&canon)
        {
            return VolumeResolution::Rejected;
        }
        let sha_owner = actual_sha_lc
            .as_deref()
            .filter(|s| is_hex_sha256(s))
            .and_then(|s| self.owner_by_sha.get(s));
        let raw_path_owner = self.owner_by_path.get(&canon);
        if let Some(po) = raw_path_owner
            && !po.recorded_shas.is_empty()
            && !actual_sha_lc
                .as_deref()
                .is_some_and(|s| po.recorded_shas.contains(s))
        {
            // File at tracked path was replaced with different bytes -> REJECT (never Absent!).
            return VolumeResolution::Rejected;
        }
        if let (Some(so), Some(po)) = (sha_owner, raw_path_owner)
            && so.conv_id != po.conv_id
        {
            return VolumeResolution::Rejected;
        }
        let Some(owner) = sha_owner.or(raw_path_owner) else {
            return VolumeResolution::Absent;
        };

        // R10-06: ALWAYS reject a contradictory stamped `extra["constant"]["conversation_id"]`,
        // even when `sha_owner` matched the recorded `volume_sha256`! (Legacy Dry Masters without
        // a stamped `conversation_id` still verify via `sha_owner` cleanly!)
        if let Some(ref stamped_conv) = hdr.conversation_id
            && stamped_conv != &owner.conv_id
        {
            return VolumeResolution::Rejected;
        }

        // When matched ONLY via a legacy path record lacking `volume_sha256` (`sha_owner.is_none()`),
        // require decoded conversation/projection identity agreement so replacing a legacy file's
        // contents can NEVER inherit the old handle/chapter/head status (`R9-08`).
        if sha_owner.is_none() && hdr.conversation_id.is_none() {
            let direct_ok = hdr.session_id.as_deref() == Some(owner.conv_id.as_str());
            let carry_ok = !direct_ok
                && hdr.session_id.as_deref().is_some_and(|sid| {
                    self.carry_targets_by_conv
                        .get(&owner.conv_id)
                        .is_some_and(|targets| targets.contains(sid))
                });
            if !direct_ok && !carry_ok {
                return VolumeResolution::Rejected;
            }
        }
        VolumeResolution::Owned(owner)
    }
}

/// Preflight-validate staged JSONL ledgers BEFORE entering `PREPARED -> APPLYING`:
/// streams directly from disk via `open_regular_no_follow` + shared `stream_validate_jsonl_reader`,
/// verifying exact digest, exact encoded 8 MiB per-row cap (including `\n`), `MAX_LEDGER_ROWS` cap,
/// cumulative file byte cap, and strict tombstone semantic validation without buffering the full
/// ledger in RAM (P1-03, P1-35, P1-36).
fn preflight_validate_staged_ledgers(
    manifest: &BrainManifest,
    staged_files: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    for m in &manifest.members {
        if !matches!(
            m.kind,
            MemberKind::ConstantTombstonesLedger
                | MemberKind::ConstantTrailLedger
                | MemberKind::ConstantEngramsLedger
        ) {
            continue;
        }
        let Some(path) = staged_files.get(&m.artifact_id) else {
            continue;
        };
        let file = crate::brain::archive::open_regular_no_follow(path)?;
        let mut reader = std::io::BufReader::new(file);
        let mut hasher = Sha256Hasher::new();
        let mut parsed_bytes = 0usize;
        crate::brain::archive::stream_validate_jsonl_reader(
            &mut reader,
            &m.artifact_id,
            m.kind.max_bytes(),
            MAX_JSONL_LINE_BYTES,
            MAX_LEDGER_ROWS,
            Some(&mut hasher),
            |row_num, line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return Ok(());
                }
                match m.kind {
                    MemberKind::ConstantTombstonesLedger => {
                        let t: crate::brain::tombstone::TombstoneV1 = serde_json::from_str(trimmed)
                            .with_context(|| {
                                format!(
                                    "malformed tombstone JSON in `{}` at row {}",
                                    m.artifact_id, row_num
                                )
                            })?;
                        crate::brain::tombstone::validate_tombstone(&t).with_context(|| {
                            format!(
                                "invalid tombstone record in `{}` at row {}",
                                m.artifact_id, row_num
                            )
                        })?;
                        parsed_bytes = parsed_bytes
                            .saturating_add(estimated_tombstone_parsed_bytes(trimmed.len(), &t));
                    }
                    MemberKind::ConstantTrailLedger => {
                        let v: serde_json::Value =
                            serde_json::from_str(trimmed).with_context(|| {
                                format!(
                                    "malformed trail JSON in `{}` at row {} (P0-06)",
                                    m.artifact_id, row_num
                                )
                            })?;
                        if !trail::validate_trail_record_value(&v) {
                            bail!(
                                "invalid trail record in `{}` at row {}: missing required structural fields (`conversation`, `ts`, and `mode` or `from`/`to`) (P0-06)",
                                m.artifact_id,
                                row_num
                            );
                        }
                        parsed_bytes = parsed_bytes
                            .saturating_add(estimated_trail_parsed_bytes(trimmed.len(), &v));
                    }
                    MemberKind::ConstantEngramsLedger => {
                        let eg: Engram = serde_json::from_str(trimmed).with_context(|| {
                            format!(
                                "malformed engram JSON in `{}` at row {} (P0-06)",
                                m.artifact_id, row_num
                            )
                        })?;
                        engram::validate_engram_schema(&eg).with_context(|| {
                            format!(
                                "invalid engram schema in `{}` at row {} (R7-P0-02)",
                                m.artifact_id, row_num
                            )
                        })?;
                        parsed_bytes = parsed_bytes
                            .saturating_add(estimated_engram_parsed_bytes(trimmed.len(), &eg));
                    }
                    _ => {}
                }
                if parsed_bytes > MAX_STAGED_LEDGER_PARSED_BYTES {
                    bail!(
                        "staged ledger `{}` exceeds shared parsed memory budget during preflight ({MAX_STAGED_LEDGER_PARSED_BYTES} bytes — R7-P1-02)",
                        m.artifact_id
                    );
                }
                Ok(())
            },
        )?;
        let actual_sha = hasher.finalize();
        if !actual_sha.eq_ignore_ascii_case(&m.revision_sha256) {
            bail!(
                "staged archive ledger `{}` digest mismatch during preflight (expected {}, got {})",
                m.artifact_id,
                m.revision_sha256,
                actual_sha
            );
        }
    }
    Ok(())
}

fn apply_tombstones_member(
    paths: &RuntimePaths,
    manifest: &BrainManifest,
    staged_files: &BTreeMap<String, PathBuf>,
    journal: &mut TransactionJournal,
) -> Result<usize> {
    let Some(m) = manifest
        .members
        .iter()
        .find(|m| m.kind == MemberKind::ConstantTombstonesLedger)
    else {
        return Ok(0);
    };
    let Some(path) = staged_files.get(&m.artifact_id) else {
        return Ok(0);
    };
    let file = crate::brain::archive::open_regular_no_follow(path)?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = Sha256Hasher::new();
    let mut entries = Vec::new();
    let mut parsed_bytes = 0usize;

    crate::brain::archive::stream_validate_jsonl_reader(
        &mut reader,
        &m.artifact_id,
        m.kind.max_bytes(),
        MAX_JSONL_LINE_BYTES,
        MAX_LEDGER_ROWS,
        Some(&mut hasher),
        |row_num, line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Ok(());
            }
            let t: crate::brain::tombstone::TombstoneV1 = serde_json::from_str(trimmed)
                .with_context(|| {
                    format!(
                        "malformed tombstone JSON in `{}` at row {}",
                        m.artifact_id, row_num
                    )
                })?;
            crate::brain::tombstone::validate_tombstone(&t).with_context(|| {
                format!(
                    "invalid tombstone record in `{}` at row {}",
                    m.artifact_id, row_num
                )
            })?;
            parsed_bytes =
                parsed_bytes.saturating_add(estimated_tombstone_parsed_bytes(trimmed.len(), &t));
            if parsed_bytes > MAX_STAGED_LEDGER_PARSED_BYTES {
                bail!(
                    "archive tombstone ledger `{}` exceeds parsed memory budget ({MAX_STAGED_LEDGER_PARSED_BYTES} bytes)",
                    m.artifact_id
                );
            }
            entries.push(t);
            Ok(())
        },
    )?;

    let actual_sha = hasher.finalize();
    if !actual_sha.eq_ignore_ascii_case(&m.revision_sha256) {
        bail!(
            "staged tombstone ledger `{}` digest mismatch (expected {}, got {})",
            m.artifact_id,
            m.revision_sha256,
            actual_sha
        );
    }
    if entries.is_empty() {
        return Ok(0);
    }
    // Write-ahead durability (P0-02): persist `TombstonesAdded` into `journal.events.jsonl`
    // BEFORE atomically committing `tombstones.jsonl`!
    let added_ids = append_tombstones_with_wal(&entries, |new_ids| {
        if !new_ids.is_empty() {
            journal.append_event(
                &paths.constant_home,
                TxJournalEvent::TombstonesAdded {
                    event_ids: new_ids.to_vec(),
                },
            )?;
        }
        Ok(())
    })?;
    Ok(added_ids.len())
}

#[allow(clippy::type_complexity)]
struct AppliedDryMasters {
    installed: usize,
    already_present: usize,
    suppressed: usize,
    /// Strictly 64-hex `volume_sha256 -> installed local path` map (`R7-P1-05`).
    installed_by_sha: HashMap<String, PathBuf>,
    /// Strictly archive logical path (`<conv>/<file>.json`) -> installed local path map (`R7-P1-05`).
    installed_by_rel: HashMap<String, PathBuf>,
    all_shas: BTreeSet<String>,
}

/// Centralized receiver-side Dry Master suppression predicate (`R27` §3.6, `R28` P1-03):
/// checks EVERY conversation/session identifier (`extra_conv_id`, stamped `hdr.conversation_id`,
/// AND native `hdr.session_id`), EVERY digest (`vol_sha`, `hdr.source_sha256`,
/// `hdr.logical_source_sha256`, and any extra manifest digests), and optional `handle` against
/// durable destination tombstones so a clean stamped `conversation_id` can NEVER mask a
/// destination-only native-session tombstone on ANY evidence path!
fn is_dry_master_header_suppressed(
    tombstones: &TombstoneIndex,
    vol_sha: Option<&str>,
    hdr_conv_id: Option<&str>,
    hdr_session_id: Option<&str>,
    extra_conv_id: Option<&str>,
    source_digests: &[Option<&str>],
    handle: Option<&str>,
) -> bool {
    let check_cids: [Option<&str>; 3] = [extra_conv_id, hdr_conv_id, hdr_session_id];
    let any_cid = check_cids.into_iter().flatten().any(|cid| {
        tombstones.is_volume_suppressed(vol_sha, None, Some(cid), handle)
            || source_digests
                .iter()
                .flatten()
                .any(|dig| tombstones.is_volume_suppressed(vol_sha, Some(dig), Some(cid), handle))
    });
    if any_cid {
        return true;
    }
    tombstones.is_volume_suppressed(vol_sha, None, None, handle)
        || source_digests
            .iter()
            .flatten()
            .any(|dig| tombstones.is_volume_suppressed(vol_sha, Some(dig), None, handle))
}

fn apply_dry_masters(
    paths: &RuntimePaths,
    manifest: &BrainManifest,
    staged_files: &BTreeMap<String, PathBuf>,
    tombstones: &TombstoneIndex,
    existing_by_sha: &HashMap<String, PathBuf>,
    journal: &mut TransactionJournal,
) -> Result<AppliedDryMasters> {
    let snaps_dir = paths.constant_home.join("snapshots");
    let mut installed = 0usize;
    let mut already_present = 0usize;
    let mut suppressed = 0usize;
    let mut installed_by_sha: HashMap<String, PathBuf> = HashMap::new();
    let mut installed_by_rel: HashMap<String, PathBuf> = HashMap::new();
    let mut all_shas: BTreeSet<String> = existing_by_sha.keys().cloned().collect();

    for m in &manifest.members {
        if m.kind != MemberKind::ConstantDryMaster {
            continue;
        }
        let conv_id = m
            .meta
            .get("conversation_id")
            .map(String::as_str)
            .or_else(|| m.logical_path.split('/').next())
            .unwrap_or("");
        let handle_opt = m.meta.get("handle").map(String::as_str);

        // ALWAYS peek actual staged/existing Dry Master headers (NEVER trusting manifest
        // metadata alone to skip file inspection!) and check BOTH manifest digests AND actual
        // file digests against durable tombstones (`P1-16`)!
        let rev_sha_lc = m.revision_sha256.to_ascii_lowercase();
        let meta_src_sha = m.meta.get("source_sha256").map(String::as_str);
        let meta_log_sha = m.meta.get("logical_source_sha256").map(String::as_str);
        let inspect_path = staged_files
            .get(&m.artifact_id)
            .or_else(|| existing_by_sha.get(&rev_sha_lc));
        // R19 Blocker #3 & R27 §3.6: Fail closed on ANY open, EIO, or JSON parse error while
        // inspecting the Dry Master header AND check BOTH explicit `conversation_id` AND native
        // `session_id` (not only `effective_conversation_id()`) so an explicit stamp can NEVER
        // hide a destination-only native-session tombstone!
        let (file_src_sha, file_log_sha, file_conv_id, file_sess_id) = if let Some(p) = inspect_path
        {
            let hdr = peek_dry_master_header_strict(p).with_context(|| {
                format!(
                    "failed to verify Dry Master header for {} against tombstones (R19 Blocker #3)",
                    m.artifact_id
                )
            })?;
            (
                hdr.source_sha256,
                hdr.logical_source_sha256,
                hdr.conversation_id,
                hdr.session_id,
            )
        } else {
            (None, None, None, None)
        };

        let check_digests: [Option<&str>; 4] = [
            meta_src_sha,
            meta_log_sha,
            file_src_sha.as_deref(),
            file_log_sha.as_deref(),
        ];
        let is_suppressed = is_dry_master_header_suppressed(
            tombstones,
            Some(&rev_sha_lc),
            file_conv_id.as_deref(),
            file_sess_id.as_deref(),
            Some(conv_id),
            &check_digests,
            handle_opt,
        );
        if is_suppressed {
            suppressed += 1;
            continue;
        }
        if let Some(existing_path) = existing_by_sha.get(&rev_sha_lc) {
            already_present += 1;
            installed_by_rel.insert(m.logical_path.clone(), existing_path.clone());
            if is_hex_sha256(&rev_sha_lc) {
                installed_by_sha.insert(rev_sha_lc, existing_path.clone());
            }
            continue;
        }
        if m.disposition != MemberDisposition::Included {
            continue;
        }
        let Some(staged_path) = staged_files.get(&m.artifact_id) else {
            continue;
        };

        create_private_dir_0700(&snaps_dir)?;
        let base_dest = ensure_no_symlink_components_under(&snaps_dir, Path::new(&m.logical_path))?;
        if let Some(parent) = base_dest.parent() {
            create_private_dir_0700(parent)?;
        }

        // Collision-resistant, strictly immutable no-replace publication (`linkat` + `unlinkat`)
        // with verified staged-content hashing and WAL Intent -> Published records (P0-06 & P0-08)!
        let stem = base_dest
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("chapter")
            .to_string();
        let ext = base_dest
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("json")
            .to_string();
        let mut published_dest: Option<PathBuf> = None;
        let mut was_already = false;
        for attempt in 0u32..32 {
            let cand = if attempt == 0 {
                base_dest.clone()
            } else if attempt == 1 {
                base_dest.with_file_name(format!("{stem}-{}.{ext}", &m.revision_sha256[..8]))
            } else {
                base_dest.with_file_name(format!(
                    "{stem}-{}-{attempt}.{ext}",
                    &m.revision_sha256[..8]
                ))
            };
            if cand.exists() {
                let (exist_sha, _) = hash_regular_file_no_follow(&cand)?;
                if exist_sha.eq_ignore_ascii_case(&m.revision_sha256) {
                    was_already = true;
                    published_dest = Some(cand);
                    break;
                }
                continue;
            }
            let created_now = copy_file_atomic_no_replace_verified_0600_with_staging_wal(
                staged_path,
                &cand,
                &m.revision_sha256,
                |staging_dev_ino, staging_path| {
                    journal.append_event(
                        &paths.constant_home,
                        TxJournalEvent::VaultSnapshotIntent {
                            path: cand.display().to_string(),
                            expected_sha256: m.revision_sha256.clone(),
                            staging_dev_ino,
                            staging_path: staging_path.map(|p| p.display().to_string()),
                        },
                    )
                },
            )?;
            if created_now.is_some() {
                journal.append_event(
                    &paths.constant_home,
                    TxJournalEvent::VaultSnapshotPublished {
                        path: cand.display().to_string(),
                        expected_sha256: m.revision_sha256.clone(),
                    },
                )?;
                published_dest = Some(cand);
                break;
            }
            // Race: another writer created `cand` concurrently — inspect its digest!
            if cand.exists() {
                let (exist_sha, _) = hash_regular_file_no_follow(&cand)?;
                if exist_sha.eq_ignore_ascii_case(&m.revision_sha256) {
                    was_already = true;
                    published_dest = Some(cand);
                    break;
                }
            }
        }
        let dest = published_dest.ok_or_else(|| {
            anyhow::anyhow!(
                "exhausted collision-free filenames publishing vault snapshot {}",
                m.logical_path
            )
        })?;
        if was_already {
            already_present += 1;
        } else {
            installed += 1;
        }
        all_shas.insert(rev_sha_lc.clone());
        installed_by_rel.insert(m.logical_path.clone(), dest.clone());
        if is_hex_sha256(&rev_sha_lc) {
            installed_by_sha.insert(rev_sha_lc, dest);
        }
    }

    Ok(AppliedDryMasters {
        installed,
        already_present,
        suppressed,
        installed_by_sha,
        installed_by_rel,
        all_shas,
    })
}

struct LineageProofContext<'a> {
    local_resolver: &'a LocalVolumeOwnershipResolver,
    tombstones: &'a TombstoneIndex,
    exclude_archive_installed: Option<&'a HashMap<String, PathBuf>>,
    actual_vol_sha: Option<&'a str>,
    archive_delivered_for_conv: bool,
    archive_carry_targets_for_conv: Option<&'a BTreeSet<String>>,
    verified_conv_volumes: Option<&'a BTreeSet<String>>,
}

fn verify_snapshot_file_matches_row_identity_and_digests(
    cand: &Path,
    conv_id: &str,
    row_val: &serde_json::Value,
    require_at_least_one_digest: bool,
    ctx: &LineageProofContext<'_>,
) -> bool {
    let expected_src = row_val
        .get("source_sha256")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty());
    let expected_log = row_val
        .get("logical_source_sha256")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty());
    if require_at_least_one_digest && expected_src.is_none() && expected_log.is_none() {
        return false;
    }

    // R9-07, R9-08, R10-06, Blocker #8 & R16 Blocker #7: Obtain live `volume_sha256` AND streaming
    // header identity from ONE single stable open descriptor (`hash_and_peek_dry_master_header`),
    // enforce live volume/source/logical-source tombstones AND `WithoutSnapshots` receiver-local
    // provenance across EVERY route (`has_local_sha`, `has_local_legacy`, `matched_by_sha`,
    // `matched_legacy`), verify agreement with `ctx.actual_vol_sha`, and delegate to the shared
    // three-state `resolve_disk_volume` verifier!
    let Ok((live_vol_sha, hdr)) = hash_and_peek_dry_master_header(cand) else {
        return false;
    };
    if let Some(exp_vsha) = ctx.actual_vol_sha
        && !live_vol_sha.eq_ignore_ascii_case(exp_vsha)
    {
        return false;
    }
    if let Some(installed) = ctx.exclude_archive_installed
        && (installed.contains_key(&live_vol_sha) || installed.values().any(|ip| ip == cand))
    {
        return false;
    }
    let row_handle = row_val.get("handle").and_then(|x| x.as_str());
    if is_dry_master_header_suppressed(
        ctx.tombstones,
        Some(live_vol_sha.as_str()),
        hdr.conversation_id.as_deref(),
        hdr.session_id.as_deref(),
        Some(conv_id),
        &[
            hdr.source_sha256.as_deref(),
            hdr.logical_source_sha256.as_deref(),
        ],
        row_handle,
    ) {
        return false;
    }
    match ctx
        .local_resolver
        .resolve_disk_volume(cand, Some(live_vol_sha.as_str()), &hdr)
    {
        VolumeResolution::Rejected => return false,
        VolumeResolution::Owned(owner) if owner.conv_id != conv_id => return false,
        VolumeResolution::Owned(_) | VolumeResolution::Absent => {}
    }

    // Every supplied digest MUST match without contradiction (NEVER accept one when the other disagrees!),
    // normalizing validated 64-hex SHA-256 digests case-insensitively (`R29` P1-D)!
    let mut verified_digest_match = false;
    if let Some(es) = expected_src {
        let ok = match hdr.source_sha256.as_deref() {
            Some(ds) => digest_eq(ds, es),
            None => hdr
                .logical_source_sha256
                .as_deref()
                .is_some_and(|dl| digest_eq(dl, es)),
        };
        if !ok {
            return false;
        }
        verified_digest_match = true;
    }
    if let Some(el) = expected_log {
        let ok = match hdr.logical_source_sha256.as_deref() {
            Some(dl) => digest_eq(dl, el),
            None => hdr
                .source_sha256
                .as_deref()
                .is_some_and(|ds| digest_eq(ds, el)),
        };
        if !ok {
            return false;
        }
        verified_digest_match = true;
    }
    if require_at_least_one_digest && !verified_digest_match {
        return false;
    }

    // R9-07: Cryptographic conversation ownership verification:
    // 1. Modern Dry Masters stamp `extra["constant"]["conversation_id"]` inside the sealed
    //    volume itself — require EXACT equality with `conv_id`! This both preserves legitimate
    //    cross-runtime continuations (`session_id = S != conv_id`) AND rejects forged colliding
    //    rows even when they copy the genuine volume's `source_sha256`!
    if let Some(ref stamped_conv) = hdr.conversation_id {
        return stamped_conv == conv_id;
    }

    // 2. Legacy Dry Masters lacking `extra["constant"]["conversation_id"]`:
    //    require exact decoded `metadata.session_id` (NEVER lossy `safe_dir_component`!).
    let Some(ref hs) = hdr.session_id else {
        return false;
    };
    if hs == conv_id {
        return true;
    }

    // 3. Legacy cross-runtime continuation (`hdr.session_id == S != conv_id`):
    //    require BOTH `row.source_id == S` AND independent conversation ancestry proof so a
    //    colliding row supplying a genuine volume's `source_sha256` STILL cannot hijack another
    //    conversation's volume (`R9-07`)!
    let row_source_id = row_val
        .get("source_id")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty() && *s != "?");
    if row_source_id != Some(hs.as_str()) {
        return false;
    }
    let proven_by_local_carry = ctx
        .local_resolver
        .carry_targets_for(conv_id)
        .is_some_and(|targets| targets.contains(hs));
    let proven_by_archive_carry = ctx.archive_delivered_for_conv
        && ctx
            .archive_carry_targets_for_conv
            .is_some_and(|targets| targets.contains(hs));
    let proven_by_verified_parent = ctx.archive_delivered_for_conv
        && ctx.verified_conv_volumes.is_some_and(|verified_vols| {
            row_val
                .get("parent_node_ids")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(|p| p.as_str())
                        .any(|pid| verified_vols.contains(&normalize_digest_or_opaque(pid)))
                })
        });
    proven_by_local_carry || proven_by_archive_carry || proven_by_verified_parent
}

fn verify_legacy_local_snapshot_matches_row(
    snaps_dir: &Path,
    conv_id: &str,
    expected_conv_dir: &str,
    fname: &str,
    row_val: &serde_json::Value,
    ctx: &LineageProofContext<'_>,
) -> Option<PathBuf> {
    // Refuse basename-only association for absent/legacy trail rows unless decoded
    // raw conversation/source identity AND EVERY supplied source digest agree (`P1-22` & `R9-07`)!
    let cand =
        ensure_no_symlink_components_under(snaps_dir, &Path::new(expected_conv_dir).join(fname))
            .ok()?;
    if verify_snapshot_file_matches_row_identity_and_digests(&cand, conv_id, row_val, true, ctx) {
        Some(cand)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_trail_member(
    paths: &RuntimePaths,
    manifest: &BrainManifest,
    staged_files: &BTreeMap<String, PathBuf>,
    tombstones: &TombstoneIndex,
    all_local_volumes: &HashMap<String, PathBuf>,
    installed_from_archive: &HashMap<String, PathBuf>,
    all_local_volume_shas: &BTreeSet<String>,
    journal: &mut TransactionJournal,
) -> Result<(usize, usize)> {
    let Some(m) = manifest
        .members
        .iter()
        .find(|m| m.kind == MemberKind::ConstantTrailLedger)
    else {
        return Ok((0, 0));
    };
    let Some(path) = staged_files.get(&m.artifact_id) else {
        return Ok((0, 0));
    };
    // Shared local verified ownership resolver (`R9-07` & `R9-08`) protects against cross-claim
    // over existing local volumes and supplies trusted local carry-projection ancestry!
    let local_resolver = LocalVolumeOwnershipResolver::from_local_trail();
    // Stream directly from disk with O_NOFOLLOW + on-the-fly SHA-256 verification and
    // bounded line/row/memory caps (eliminates 256 MiB RAM buffering — P0-06, P1-03, P1-36)!
    let file = crate::brain::archive::open_regular_no_follow(path)?;
    let snaps_dir = paths.constant_home.join("snapshots");
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = Sha256Hasher::new();
    let mut by_conv: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut skipped_without_snapshots = 0usize;
    let mut parsed_bytes = 0usize;
    let mut local_verified_conv_cache: HashMap<String, bool> = HashMap::new();

    crate::brain::archive::stream_validate_jsonl_reader(
        &mut reader,
        &m.artifact_id,
        m.kind.max_bytes(),
        MAX_JSONL_LINE_BYTES,
        MAX_LEDGER_ROWS,
        Some(&mut hasher),
        |row_num, line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Ok(());
            }
            let v = serde_json::from_str::<serde_json::Value>(trimmed).with_context(|| {
                format!(
                    "malformed trail JSON in `{}` at row {} (P0-06)",
                    m.artifact_id, row_num
                )
            })?;
            let conv = v
                .get("conversation")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if conv.is_empty() {
                bail!(
                    "invalid trail record in `{}` at row {}: missing `conversation` (P0-06)",
                    m.artifact_id,
                    row_num
                );
            }
            let vol_sha = v.get("volume_sha256").and_then(|x| x.as_str());
            let src_sha = v.get("source_sha256").and_then(|x| x.as_str());
            let handle = v.get("handle").and_then(|x| x.as_str());
            if tombstones.is_volume_suppressed(vol_sha, src_sha, Some(&conv), handle) {
                return Ok(());
            }
            // In `--no-snapshots` mode, require verified 64-hex `volume_sha256` OR verified local
            // source-digest proof (NEVER bare basename match — P1-22, P1-31, R7-P1-05, R9-07)!
            if manifest.mode == PackMode::WithoutSnapshots {
                let expected_dir = trail::safe_dir_component(&conv);
                let has_local_sha = vol_sha.is_some_and(|s| {
                    if !is_hex_sha256(s) {
                        return false;
                    }
                    let s_lc = s.to_ascii_lowercase();
                    all_local_volume_shas.contains(s_lc.as_str())
                        && all_local_volumes.get(s_lc.as_str()).is_some_and(|p| {
                            let ctx = LineageProofContext {
                                local_resolver: &local_resolver,
                                tombstones,
                                exclude_archive_installed: Some(installed_from_archive),
                                actual_vol_sha: Some(s_lc.as_str()),
                                archive_delivered_for_conv: false,
                                archive_carry_targets_for_conv: None,
                                verified_conv_volumes: None,
                            };
                            p.parent()
                                .and_then(|d| d.file_name())
                                .and_then(|n| n.to_str())
                                == Some(expected_dir.as_str())
                                && verify_snapshot_file_matches_row_identity_and_digests(
                                    p, &conv, &v, false, &ctx,
                                )
                        })
                });
                let has_local_legacy = !has_local_sha
                    && vol_sha.is_none_or(str::is_empty)
                    && v.get("vault_relative_path")
                        .or_else(|| v.get("snapshot"))
                        .and_then(|x| x.as_str())
                        .and_then(|raw| Path::new(raw).file_name().and_then(|n| n.to_str()))
                        .filter(|fname| validate_single_component(fname).is_ok())
                        .is_some_and(|fname| {
                            let ctx = LineageProofContext {
                                local_resolver: &local_resolver,
                                tombstones,
                                exclude_archive_installed: Some(installed_from_archive),
                                actual_vol_sha: None,
                                archive_delivered_for_conv: false,
                                archive_carry_targets_for_conv: None,
                                verified_conv_volumes: None,
                            };
                            verify_legacy_local_snapshot_matches_row(
                                &snaps_dir,
                                &conv,
                                &trail::safe_dir_component(&conv),
                                fname,
                                &v,
                                &ctx,
                            )
                            .is_some()
                        });
                let is_verified_local_rename = !has_local_sha
                    && !has_local_legacy
                    && v.get("mode").and_then(|x| x.as_str()) == Some("rename")
                    && *local_verified_conv_cache
                        .entry(conv.clone())
                        .or_insert_with(|| {
                            // R15 Blocker #7 & R28 P1-03: Establish lightweight rename eligibility
                            // strictly from surviving, non-tombstoned (checking BOTH stamped
                            // `conversation_id` AND native `session_id`!), PRE-EXISTING receiver-
                            // local volumes (excluding anything installed by the current archive)!
                            all_local_volumes.iter().any(|(vol_sha_key, p)| {
                                if installed_from_archive.contains_key(vol_sha_key)
                                    || installed_from_archive.values().any(|ip| ip == p)
                                {
                                    return false;
                                }
                                if p.parent()
                                    .and_then(|d| d.file_name())
                                    .and_then(|n| n.to_str())
                                    != Some(expected_dir.as_str())
                                {
                                    return false;
                                }
                                let Ok((live_sha, hdr)) = hash_and_peek_dry_master_header(p) else {
                                    return false;
                                };
                                if installed_from_archive.contains_key(&live_sha) {
                                    return false;
                                }
                                if is_dry_master_header_suppressed(
                                    tombstones,
                                    Some(live_sha.as_str()),
                                    hdr.conversation_id.as_deref(),
                                    hdr.session_id.as_deref(),
                                    Some(conv.as_str()),
                                    &[
                                        hdr.source_sha256.as_deref(),
                                        hdr.logical_source_sha256.as_deref(),
                                    ],
                                    None,
                                ) {
                                    return false;
                                }
                                match local_resolver.resolve_disk_volume(
                                    p,
                                    Some(live_sha.as_str()),
                                    &hdr,
                                ) {
                                    VolumeResolution::Owned(owner) => owner.conv_id == conv,
                                    VolumeResolution::Absent => {
                                        hdr.conversation_id.as_deref() == Some(conv.as_str())
                                            || (hdr.conversation_id.is_none()
                                                && hdr.session_id.as_deref() == Some(conv.as_str()))
                                    }
                                    VolumeResolution::Rejected => false,
                                }
                            })
                        });
                if !has_local_sha && !has_local_legacy && !is_verified_local_rename {
                    skipped_without_snapshots += 1;
                    return Ok(());
                }
            }
            // Charge serialized payload PLUS shared nested structural overhead (`R7-P1-02`).
            parsed_bytes =
                parsed_bytes.saturating_add(estimated_trail_parsed_bytes(trimmed.len(), &v));
            if parsed_bytes > MAX_STAGED_LEDGER_PARSED_BYTES {
                bail!(
                    "staged trail ledger `{}` exceeds parsed memory budget ({MAX_STAGED_LEDGER_PARSED_BYTES} bytes)",
                    m.artifact_id
                );
            }
            by_conv.entry(conv).or_default().push(trimmed.to_string());
            Ok(())
        },
    )?;

    let actual_sha = hasher.finalize();
    if !actual_sha.eq_ignore_ascii_case(&m.revision_sha256) {
        bail!(
            "staged trail ledger `{}` digest mismatch (expected {}, got {})",
            m.artifact_id,
            m.revision_sha256,
            actual_sha
        );
    }

    // Build explicit lowercase `volume_sha256 -> manifest conversation_id` ownership map
    // (quarantining any SHA claimed by two distinct raw conversations inside the same archive
    // manifest — P1-31, R9-07, R28 P1-02)!
    let mut manifest_vol_convs: HashMap<String, &str> = HashMap::new();
    let mut manifest_ambiguous_shas: BTreeSet<String> = BTreeSet::new();
    for mm in manifest
        .members
        .iter()
        .filter(|mm| mm.kind == MemberKind::ConstantDryMaster)
    {
        if let Some(c) = mm.meta.get("conversation_id") {
            let vsha = mm.revision_sha256.to_ascii_lowercase();
            if manifest_ambiguous_shas.contains(vsha.as_str()) {
                continue;
            }
            if let Some(&prev_c) = manifest_vol_convs.get(vsha.as_str()) {
                if prev_c != c.as_str() {
                    manifest_vol_convs.remove(vsha.as_str());
                    manifest_ambiguous_shas.insert(vsha);
                }
            } else {
                manifest_vol_convs.insert(vsha, c.as_str());
            }
        }
    }

    let mut total_added = 0usize;
    for (conv_id, rows) in by_conv {
        let expected_conv_dir = trail::safe_dir_component(&conv_id);
        let mut vol_map: HashMap<String, PathBuf> = HashMap::new();
        for p in all_local_volumes.values() {
            if let Some(fname) = p.file_name().and_then(|n| n.to_str())
                && p.parent()
                    .and_then(|d| d.file_name())
                    .and_then(|n| n.to_str())
                    == Some(expected_conv_dir.as_str())
            {
                vol_map
                    .entry(fname.to_string())
                    .or_insert_with(|| p.clone());
            }
        }
        let parsed_rows: Vec<serde_json::Value> = rows
            .iter()
            .filter_map(|r| serde_json::from_str::<serde_json::Value>(r).ok())
            .collect();
        // R10-05: Fixed-point verification loop!
        // - Start with EMPTY `verified_archive_carry_targets` and EMPTY `verified_conv_volumes`:
        //   an unverified row (or row that fails its own snapshot reconstruction) can NEVER
        //   self-certify another row!
        // - Require EXACT raw `declared_conv == conv_id` in `manifest_vol_convs` (NEVER accept
        //   lossy `expected_conv_dir` normalization!).
        // - Whenever a row passes full verification, expand `verified_conv_volumes` (with its
        //   verified volume SHA + lineage node ID) AND, if it is a verified carry/projection row,
        //   expand `verified_archive_carry_targets`, iterating until fixed point so legitimate
        //   multi-generation legacy chains resolve cleanly in any row order!
        let mut verified_archive_carry_targets: BTreeSet<String> = BTreeSet::new();
        let mut verified_conv_volumes: BTreeSet<String> = BTreeSet::new();
        let mut resolved: Vec<Option<Option<PathBuf>>> = vec![None; parsed_rows.len()];

        let row_has_snapshot_ref = |v: &serde_json::Value| -> bool {
            v.get("snapshot")
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.trim().is_empty())
                || v.get("vault_relative_path")
                    .and_then(|x| x.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
                || v.get("volume_sha256")
                    .and_then(|x| x.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
        };

        let record_verified_ancestry =
            |v: &serde_json::Value,
             matched_path: Option<&Path>,
             verified_vols: &mut BTreeSet<String>,
             verified_targets: &mut BTreeSet<String>| {
                let mode = v.get("mode").and_then(|x| x.as_str());
                // R29 P1-E: Projection-only `restore` rows are retained as metadata without
                // granting chapter or carry-parent ancestry authority!
                if mode == Some("restore") {
                    return;
                }
                if let Some(p) = matched_path {
                    if let Some(vsha) = v
                        .get("volume_sha256")
                        .and_then(|x| x.as_str())
                        .filter(|s| is_hex_sha256(s))
                    {
                        verified_vols.insert(vsha.to_ascii_lowercase());
                    } else if let Ok((live_sha, _)) = hash_regular_file_no_follow(p) {
                        verified_vols.insert(live_sha.to_ascii_lowercase());
                    }
                    if let Some(nid) = v
                        .get("lineage_node_id")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.trim().is_empty())
                    {
                        verified_vols.insert(normalize_digest_or_opaque(nid));
                    }
                }
                if trail::is_carry_projection_mode(mode)
                    && matched_path.is_some()
                    && let Some(tid) = trail::extract_canonical_trail_target_fields(v)
                        .0
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "?")
                {
                    verified_targets.insert(tid.to_string());
                }
            };

        loop {
            let mut progress = false;
            for (idx, v) in parsed_rows.iter().enumerate() {
                if resolved[idx].is_some() {
                    continue;
                }
                if !row_has_snapshot_ref(v) {
                    let mode = v.get("mode").and_then(|x| x.as_str());
                    if !trail::is_carry_projection_mode(mode) {
                        // Legitimate non-projection metadata rows (e.g. `rename`, `record`,
                        // `ask`, `restore`, `replay`, `consult`, `consult-worktree`) resolve
                        // directly without requiring carry-target ancestry (`R12` Blocker #6).
                        resolved[idx] = Some(None);
                        progress = true;
                        continue;
                    }
                    // R12 Blocker #6 (`R10-05`): Snapshot-less carry/projection rows MUST be
                    // grounded ONLY by an independently verified parent volume or already-grounded
                    // carry target — NEVER by self-declaring `source_id == conv_id`! Leave
                    // ungrounded rows unresolved across fixed-point passes and SKIP any that
                    // remain ungrounded so forged carries never enter `trail.jsonl` or acquire
                    // authority on unpack 1 or unpack 2!
                    let grounded_parent = v
                        .get("parent_node_ids")
                        .and_then(|p| p.as_array())
                        .is_some_and(|arr| {
                            arr.iter().filter_map(|x| x.as_str()).any(|pid| {
                                if is_hex_sha256(pid) {
                                    verified_conv_volumes.contains(&pid.to_ascii_lowercase())
                                } else {
                                    verified_conv_volumes.contains(pid)
                                }
                            })
                        });
                    let grounded_source = v
                        .get("source_id")
                        .and_then(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "?")
                        .is_some_and(|sid| {
                            verified_archive_carry_targets.contains(sid)
                                || local_resolver
                                    .carry_targets_for(&conv_id)
                                    .is_some_and(|targets| targets.contains(sid))
                        });
                    if grounded_parent || grounded_source {
                        if let Some(tid) = trail::extract_canonical_trail_target_fields(v)
                            .0
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && *s != "?")
                        {
                            verified_archive_carry_targets.insert(tid.to_string());
                        }
                        resolved[idx] = Some(None);
                        progress = true;
                    }
                    continue;
                }

                let matched_by_sha = v
                    .get("volume_sha256")
                    .and_then(|x| x.as_str())
                    .filter(|vsha| is_hex_sha256(vsha))
                    .map(|vsha| vsha.to_ascii_lowercase())
                    .and_then(|vsha| {
                        if manifest_ambiguous_shas.contains(vsha.as_str()) {
                            return None;
                        }
                        // R10-05 & R27 §3.6: Normalize uppercase hex digests to lowercase before
                        // SHA lookup AND require EXACT raw `declared_conv == conv_id`!
                        if let Some(&declared_conv) = manifest_vol_convs.get(vsha.as_str())
                            && declared_conv != conv_id
                        {
                            return None;
                        }
                        let archive_delivered = manifest.mode != PackMode::WithoutSnapshots
                            && manifest_vol_convs
                                .get(vsha.as_str())
                                .is_some_and(|&dc| dc == conv_id);
                        all_local_volumes
                            .get(vsha.as_str())
                            .map(|p| (vsha, archive_delivered, p))
                    })
                    .filter(|(vsha, archive_delivered, p)| {
                        let ctx = LineageProofContext {
                            local_resolver: &local_resolver,
                            tombstones,
                            exclude_archive_installed: (manifest.mode
                                == PackMode::WithoutSnapshots)
                                .then_some(installed_from_archive),
                            actual_vol_sha: Some(vsha.as_str()),
                            archive_delivered_for_conv: *archive_delivered,
                            archive_carry_targets_for_conv: Some(&verified_archive_carry_targets),
                            verified_conv_volumes: Some(&verified_conv_volumes),
                        };
                        p.parent()
                            .and_then(|d| d.file_name())
                            .and_then(|n| n.to_str())
                            == Some(expected_conv_dir.as_str())
                            && verify_snapshot_file_matches_row_identity_and_digests(
                                p, &conv_id, v, false, &ctx,
                            )
                    })
                    .map(|(_, _, p)| p.clone());

                let matched_legacy = if matched_by_sha.is_none()
                    && v.get("volume_sha256")
                        .and_then(|x| x.as_str())
                        .is_none_or(str::is_empty)
                {
                    v.get("vault_relative_path")
                        .or_else(|| v.get("snapshot"))
                        .and_then(|x| x.as_str())
                        .and_then(|raw| Path::new(raw).file_name().and_then(|n| n.to_str()))
                        .filter(|fname| validate_single_component(fname).is_ok())
                        .and_then(|fname| {
                            let orig_rel = format!("{expected_conv_dir}/{fname}");
                            if let Some(actual) = installed_from_archive.get(&orig_rel) {
                                let live_sha =
                                    hash_regular_file_no_follow(actual).ok().map(|(s, _)| s);
                                let archive_delivered = manifest.mode != PackMode::WithoutSnapshots
                                    && live_sha.as_deref().is_some_and(|s| {
                                        !manifest_ambiguous_shas.contains(s)
                                            && manifest_vol_convs
                                                .get(s)
                                                .is_some_and(|&dc| dc == conv_id)
                                    });
                                let ctx = LineageProofContext {
                                    local_resolver: &local_resolver,
                                    tombstones,
                                    exclude_archive_installed: (manifest.mode
                                        == PackMode::WithoutSnapshots)
                                        .then_some(installed_from_archive),
                                    actual_vol_sha: live_sha.as_deref(),
                                    archive_delivered_for_conv: archive_delivered,
                                    archive_carry_targets_for_conv: Some(
                                        &verified_archive_carry_targets,
                                    ),
                                    verified_conv_volumes: Some(&verified_conv_volumes),
                                };
                                return verify_snapshot_file_matches_row_identity_and_digests(
                                    actual, &conv_id, v, false, &ctx,
                                )
                                .then(|| actual.clone());
                            }
                            let ctx = LineageProofContext {
                                local_resolver: &local_resolver,
                                tombstones,
                                exclude_archive_installed: (manifest.mode
                                    == PackMode::WithoutSnapshots)
                                    .then_some(installed_from_archive),
                                actual_vol_sha: None,
                                archive_delivered_for_conv: false,
                                archive_carry_targets_for_conv: None,
                                verified_conv_volumes: None,
                            };
                            verify_legacy_local_snapshot_matches_row(
                                &snaps_dir,
                                &conv_id,
                                &expected_conv_dir,
                                fname,
                                v,
                                &ctx,
                            )
                        })
                } else {
                    None
                };

                if let Some(actual_path) = matched_by_sha.or(matched_legacy) {
                    record_verified_ancestry(
                        v,
                        Some(&actual_path),
                        &mut verified_conv_volumes,
                        &mut verified_archive_carry_targets,
                    );
                    resolved[idx] = Some(Some(actual_path));
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }

        // Emit verified rows in their original order; skip any row whose snapshot verification
        // never converged (never poisoning `event_id` dedupe with an orphaned row — P1-31!).
        let mut adjusted_rows = Vec::with_capacity(parsed_rows.len());
        for (mut v, outcome) in parsed_rows.into_iter().zip(resolved) {
            let Some(matched_path) = outcome else {
                skipped_without_snapshots += 1;
                continue;
            };

            if let Some(obj) = v.as_object_mut() {
                obj.insert("path".to_string(), serde_json::Value::String(String::new()));
                if let Some(actual_path) = matched_path {
                    if let Some(fname) = actual_path.file_name().and_then(|n| n.to_str()) {
                        vol_map.insert(fname.to_string(), actual_path.clone());
                    }
                    obj.insert(
                        "snapshot".to_string(),
                        serde_json::Value::String(actual_path.display().to_string()),
                    );
                    if let Some(rel) = actual_path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|c| c.to_str())
                        .zip(actual_path.file_name().and_then(|f| f.to_str()))
                        .map(|(c, f)| format!("snapshots/{c}/{f}"))
                    {
                        obj.insert(
                            "vault_relative_path".to_string(),
                            serde_json::Value::String(rel),
                        );
                    }
                } else {
                    obj.remove("snapshot");
                    obj.remove("vault_relative_path");
                }
            }
            if let Ok(s) = serde_json::to_string(&v) {
                adjusted_rows.push(s);
            }
        }
        if adjusted_rows.is_empty() {
            continue;
        }
        // Write-ahead durability (P0-02): persist `TrailEventsAdded` for this conversation
        // into `journal.events.jsonl` BEFORE appending to `trail.jsonl`!
        let summary = trail::import_rows_with_wal(&conv_id, &adjusted_rows, &vol_map, |new_ids| {
            if !new_ids.is_empty() {
                journal.append_event(
                    &paths.constant_home,
                    TxJournalEvent::TrailEventsAdded {
                        event_ids: new_ids.to_vec(),
                    },
                )?;
            }
            Ok(())
        })?;
        total_added += summary.rows_added;
    }

    Ok((total_added, skipped_without_snapshots))
}

/// Minimal streaming header struct to extract `source_sha256` & `logical_source_sha256`
/// from arbitrarily large Dry Master snapshots (up to `MAX_DRY_MASTER_BYTES`, 2 GiB)
/// without silently ignoring snapshots >64 MiB or loading events into RAM (P1-24)!
#[derive(Deserialize)]
struct DryMasterHeaderOnly {
    #[serde(default)]
    metadata: DryMasterMetaOnly,
}

#[derive(Default, Deserialize)]
struct DryMasterMetaOnly {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    extra: BTreeMap<String, serde_json::Value>,
}

/// Multi-dimensional local Dry Master evidence record (`P1-24`): binds each verified,
/// non-tombstoned volume's `source_sha256` / `logical_source_sha256` to its exact
/// owning conversation handle, chapter, repository key, volume digest, and surviving
/// lineage head status.
#[derive(Clone, Debug)]
struct LocalEvidenceRecord {
    handle: String,
    chapter: u32,
    volume_sha256: String,
    repo_key: Option<String>,
    is_surviving_head: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LocalEvidenceIndex {
    /// `source_or_logical_sha -> verified local non-tombstoned volume ownership records`
    records_by_source_sha: HashMap<String, Vec<LocalEvidenceRecord>>,
}

impl LocalEvidenceIndex {
    /// Verify lightweight (`--no-snapshots`) engram evidence against local vault (`P1-24`):
    /// - Rejects empty/unowned records (NEVER allows empty owner set!).
    /// - Rejects ambiguous multi-handle ownership of the same `source_sha256`.
    /// - Requires surviving lineage head, exact `handle`, exact `chapter`,
    ///   matching `repo_key` (with no conflicting repository claim), AND a
    ///   **unique qualifying `volume_sha256`** (rejecting ambiguous multi-volume matches!).
    pub(crate) fn has_evidence_for(
        &self,
        handle: &str,
        chapter: u32,
        source_sha: &str,
        engram_repo_key: Option<&str>,
    ) -> bool {
        let norm_sha = normalize_digest_or_opaque(source_sha);
        let Some(records) = self.records_by_source_sha.get(&norm_sha) else {
            return false;
        };
        let surviving: Vec<&LocalEvidenceRecord> =
            records.iter().filter(|r| r.is_surviving_head).collect();
        if surviving.is_empty() {
            return false;
        }
        // Reject ambiguous multi-handle ownership across surviving local heads (P1-24)!
        let distinct_handles: BTreeSet<&str> =
            surviving.iter().map(|r| r.handle.as_str()).collect();
        if distinct_handles.len() != 1 {
            return false;
        }
        let matching_hc: Vec<&LocalEvidenceRecord> = surviving
            .into_iter()
            .filter(|r| r.handle == handle && r.chapter == chapter)
            .collect();
        if matching_hc.is_empty() {
            return false;
        }
        // Enforce unique qualifying `volume_sha256` across surviving heads for `(handle, chapter, source_sha)`!
        let distinct_volumes: BTreeSet<&str> = matching_hc
            .iter()
            .map(|r| r.volume_sha256.as_str())
            .collect();
        if distinct_volumes.len() != 1 {
            return false;
        }
        if let Some(expected_rk) = engram_repo_key {
            // Reject conflicting repo_key claims on the same `(handle, chapter, source_sha)`
            // AND require at least one exact `repo_key` match (never letting an unbound or
            // wrong-repo snapshot activate a repo-scoped engram — P1-24)!
            if matching_hc
                .iter()
                .any(|r| r.repo_key.as_deref().is_some_and(|rk| rk != expected_rk))
            {
                return false;
            }
            matching_hc
                .iter()
                .any(|r| r.repo_key.as_deref() == Some(expected_rk))
        } else {
            true
        }
    }
}

/// Build a fresh `LocalEvidenceIndex` directly from `constant_home/snapshots/` and `trail.jsonl`
/// (used by `calibrate.rs` to re-verify parked lightweight engrams at activation time — `P1-24`).
pub(crate) fn build_local_evidence_index(
    constant_home: &Path,
    tombstones: &TombstoneIndex,
) -> Result<LocalEvidenceIndex> {
    let local_volumes = index_local_snapshots_by_sha256(&constant_home.join("snapshots"))?;
    Ok(extract_local_source_shas(&local_volumes, tombstones))
}

/// Extract verified `source_sha256` & `logical_source_sha256` digests from local
/// non-tombstoned Dry Master snapshots using the SINGLE shared `LocalVolumeOwnershipResolver`
/// (`P1-24`, `P1-31`, `R9-08`) so replacing a surviving head's pathname with different Dry Master
/// bytes can NEVER inherit stale handle/chapter/head ownership!
fn extract_local_source_shas(
    local_volumes: &HashMap<String, PathBuf>,
    tombstones: &TombstoneIndex,
) -> LocalEvidenceIndex {
    let resolver = LocalVolumeOwnershipResolver::from_local_trail();
    let mut idx = LocalEvidenceIndex::default();
    let mut seen_canon = BTreeSet::new();
    for path in local_volumes.values() {
        if !path.is_file() {
            continue;
        }
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        if !seen_canon.insert(canon) {
            continue;
        }
        // R10-06: Obtain live `vol_sha` AND `DryMasterHeaderInfo` from ONE single stable open
        // descriptor (never pairing a stale inventory SHA with a later header read!).
        let Ok((vol_sha, hdr)) = hash_and_peek_dry_master_header(path) else {
            continue;
        };
        if hdr.source_sha256.is_none() && hdr.logical_source_sha256.is_none() {
            continue;
        }
        // R9-08 & R10-06: Resolve strictly through the 3-state shared ownership verifier —
        // rejects ambiguous SHAs/paths, stale path records whose recorded `volume_sha256`
        // disagrees with `vol_sha`, and ANY contradicting stamped `conversation_id`!
        let VolumeResolution::Owned(owner) =
            resolver.resolve_disk_volume(path, Some(vol_sha.as_str()), &hdr)
        else {
            continue;
        };
        if is_dry_master_header_suppressed(
            tombstones,
            Some(vol_sha.as_str()),
            hdr.conversation_id.as_deref(),
            hdr.session_id.as_deref(),
            Some(owner.conv_id.as_str()),
            &[
                hdr.source_sha256.as_deref(),
                hdr.logical_source_sha256.as_deref(),
            ],
            Some(owner.handle.as_str()),
        ) {
            continue;
        }
        let repo_key =
            trail::repo_binding_hint_for_snapshot(&owner.conv_id, path).map(|(rk, _)| rk);
        let rec = LocalEvidenceRecord {
            handle: owner.handle.clone(),
            chapter: owner.chapter,
            volume_sha256: vol_sha,
            repo_key,
            is_surviving_head: owner.is_head,
        };
        for dig in hdr
            .source_sha256
            .iter()
            .chain(hdr.logical_source_sha256.iter())
        {
            idx.records_by_source_sha
                .entry(normalize_digest_or_opaque(dig))
                .or_default()
                .push(rec.clone());
        }
    }
    idx
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn apply_engrams_member(
    paths: &RuntimePaths,
    manifest: &BrainManifest,
    staged_files: &BTreeMap<String, PathBuf>,
    bindings: &BindingsStore,
    tombstones: &TombstoneIndex,
    local_evidence: &LocalEvidenceIndex,
    journal: &mut TransactionJournal,
    rollback_dir: &Path,
) -> Result<(usize, usize, usize, BTreeMap<String, Vec<Engram>>)> {
    let Some(m) = manifest
        .members
        .iter()
        .find(|m| m.kind == MemberKind::ConstantEngramsLedger)
    else {
        return Ok((0, 0, 0, BTreeMap::new()));
    };
    let Some(path) = staged_files.get(&m.artifact_id) else {
        return Ok((0, 0, 0, BTreeMap::new()));
    };
    // Stream directly from disk with O_NOFOLLOW + on-the-fly SHA-256 verification and
    // bounded line/row/memory caps (P0-06, P1-03, P1-36)!
    let file = crate::brain::archive::open_regular_no_follow(path)?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = Sha256Hasher::new();

    let mut immediate = Vec::new();
    let mut parked: BTreeMap<String, Vec<Engram>> = BTreeMap::new();
    let mut skipped_without_snapshots = 0usize;
    let mut parsed_bytes = 0usize;

    crate::brain::archive::stream_validate_jsonl_reader(
        &mut reader,
        &m.artifact_id,
        m.kind.max_bytes(),
        MAX_JSONL_LINE_BYTES,
        MAX_LEDGER_ROWS,
        Some(&mut hasher),
        |row_num, line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Ok(());
            }
            let eg = serde_json::from_str::<Engram>(trimmed).with_context(|| {
                format!(
                    "malformed engram JSON in `{}` at row {} (P0-06)",
                    m.artifact_id, row_num
                )
            })?;
            engram::validate_engram_schema(&eg).with_context(|| {
                format!(
                    "invalid engram schema in `{}` at row {} (R7-P0-02)",
                    m.artifact_id, row_num
                )
            })?;
            if let Some(ref prov) = eg.provenance
                && tombstones.is_volume_suppressed(
                    None,
                    prov.source_sha256.as_deref(),
                    None,
                    Some(&prov.handle),
                )
            {
                return Ok(());
            }
            let is_vetoed = eg.status == LawStatus::Overruled
                || eg.overruled_by.is_some()
                || !eg.veto_events.is_empty();

            // In `--no-snapshots` mode, verify `handle`, `chapter`, `source_sha256`,
            // `repo_key`, surviving lineage head, and unambiguous ownership against
            // verified unsuppressed local Dry Masters (P1-24)!
            if manifest.mode == PackMode::WithoutSnapshots && !is_vetoed && eg.provenance.is_some()
            {
                let has_evidence = eg.provenance.as_ref().is_some_and(|p| {
                    p.source_sha256.as_deref().is_some_and(|s| {
                        local_evidence.has_evidence_for(
                            &p.handle,
                            p.chapter,
                            s,
                            eg.repo_key.as_deref(),
                        )
                    })
                });
                if !has_evidence {
                    skipped_without_snapshots += 1;
                    return Ok(());
                }
            }

            // Charge serialized payload PLUS shared nested `Engram` heap overhead (`R7-P1-02`).
            parsed_bytes =
                parsed_bytes.saturating_add(estimated_engram_parsed_bytes(trimmed.len(), &eg));
            if parsed_bytes > MAX_STAGED_LEDGER_PARSED_BYTES {
                bail!(
                    "staged engrams ledger `{}` exceeds parsed memory budget ({MAX_STAGED_LEDGER_PARSED_BYTES} bytes)",
                    m.artifact_id
                );
            }

            if is_vetoed {
                // Permanent vetoes ALWAYS merge immediately so suppression is never lost!
                immediate.push(eg);
            } else if let Some(ref rk) = eg.repo_key {
                // Live-revalidate binding fingerprint before activating engram onto checkout (P1-10)!
                if let Some(binding) = bindings.find_by_repo_key(rk)
                    && validate_binding_live(paths, bindings, binding)
                {
                    immediate.push(eg);
                } else {
                    parked.entry(rk.clone()).or_default().push(eg);
                }
            } else {
                immediate.push(eg);
            }
            Ok(())
        },
    )?;

    let actual_sha = hasher.finalize();
    if !actual_sha.eq_ignore_ascii_case(&m.revision_sha256) {
        bail!(
            "staged engrams ledger `{}` digest mismatch (expected {}, got {})",
            m.artifact_id,
            m.revision_sha256,
            actual_sha
        );
    }

    if immediate.is_empty() {
        return Ok((0, 0, skipped_without_snapshots, parked));
    }
    // Write-ahead durability (P0-02, P0-07, P1-34): stamp unique 128-bit `mutation_id`,
    // write immutable preimages into `rollback_dir/engrams-<id>.json`, and persist
    // `TxJournalEvent::EngramsMutated` BEFORE committing `engrams.jsonl`!
    let mutation_id = Uuid::new_v4().to_string();
    let report = engram::merge_portable_engrams_with_wal(
        &immediate,
        bindings,
        &mutation_id,
        |inserted_ids, merged_preimages| {
            let rb = persist_engram_preimages_rollback(
                rollback_dir,
                &mutation_id,
                inserted_ids,
                merged_preimages,
            )?;
            journal.append_event(&paths.constant_home, TxJournalEvent::EngramsMutated(rb))
        },
    )?;
    Ok((
        report.inserted + report.merged,
        report.vetoes_preserved,
        skipped_without_snapshots,
        parked,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_way_hash_decisions_cover_all_day7_cases() {
        let b = ArtifactBaseline {
            peer_id: "mac".to_string(),
            artifact_id: "core/claude/MEMORY.md".to_string(),
            accepted_pack_id: "p1".to_string(),
            shared_portable_sha256: "HASH_B".to_string(),
            installed_native_sha256: "HASH_B".to_string(),
            transformation_version: SANITIZER_VERSION.to_string(),
            binding_revision: 1,
            state: "accepted".to_string(),
            accepted_pack_created_at: "2026-12-16T07:00:00Z".to_string(),
            seen_revisions: vec!["HASH_OLD_DAY0".to_string(), "HASH_B".to_string()],
        };

        // Convergence (L == I)
        assert_eq!(
            decide_three_way(Some(&b), None, Some("HASH_X"), "HASH_X", None),
            SyncDecision::NoOpConverged
        );
        // Fast-forward (L == B && I != B)
        assert_eq!(
            decide_three_way(
                Some(&b),
                None,
                Some("HASH_B"),
                "HASH_NEW",
                Some("2026-12-17T00:00:00Z")
            ),
            SyncDecision::FastForward
        );
        // Stale Day-0 full-pack replay MUST NOT reverse an accepted Day-7 update (P1-06)!
        assert_eq!(
            decide_three_way(
                Some(&b),
                None,
                Some("HASH_B"),
                "HASH_OLD_DAY0",
                Some("2026-12-10T00:00:00Z")
            ),
            SyncDecision::KeepLocal
        );
        // Keep local (I == B && L != B)
        assert_eq!(
            decide_three_way(Some(&b), None, Some("HASH_LOCAL"), "HASH_B", None),
            SyncDecision::KeepLocal
        );
        // Divergent conflict (L != B && I != B && L != I)
        assert_eq!(
            decide_three_way(Some(&b), None, Some("HASH_LOCAL"), "HASH_INCOMING", None),
            SyncDecision::ConflictPark
        );
        // Preserve local deletion (baseline exists, destination absent)
        assert_eq!(
            decide_three_way(Some(&b), None, None, "HASH_NEW", None),
            SyncDecision::PreserveLocalDeletion
        );
        // Stale base receipt refuses fast-forward!
        assert_eq!(
            decide_three_way(
                Some(&b),
                Some("STALE_BASE"),
                Some("HASH_B"),
                "HASH_NEW",
                None
            ),
            SyncDecision::ConflictPark
        );
        // Missing or unparseable incoming causal timestamp MUST park instead of bypassing freshness (P1-06)!
        assert_eq!(
            decide_three_way(Some(&b), None, Some("HASH_B"), "HASH_NEW", None),
            SyncDecision::ConflictPark
        );
        assert_eq!(
            decide_three_way(
                Some(&b),
                None,
                Some("HASH_B"),
                "HASH_NEW",
                Some("not-a-timestamp")
            ),
            SyncDecision::ConflictPark
        );
        // First install (no baseline, destination absent)
        assert_eq!(
            decide_three_way(None, None, None, "HASH_NEW", None),
            SyncDecision::FirstInstall
        );
        // No baseline, destination already differs -> park safely
        assert_eq!(
            decide_three_way(None, None, Some("HASH_OTHER"), "HASH_NEW", None),
            SyncDecision::ConflictPark
        );
    }

    #[test]
    fn r18_header_read_eio_and_corrupt_json_fail_closed() {
        struct EioReader;
        impl Read for EioReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other(
                    "simulated EIO on header-reading pass",
                ))
            }
        }
        // R18 Finding #9: I/O error during header decode MUST return `Err` (never silently default
        // to an empty header that drops `source_sha256`!).
        let eio_err = parse_dry_master_header_from_reader(EioReader)
            .expect_err("R18 #9: EIO during header read MUST fail closed with Err!");
        assert!(
            format!("{eio_err:#}").contains("Dry Master JSON header"),
            "unexpected EIO error: {eio_err:#}"
        );

        // Corrupt/truncated JSON snapshot on disk MUST ALSO fail closed (`observe_dry_master_single_fd`
        // returns `Err`, so `hash_and_peek_dry_master_identities_pub` returns `None`, causing
        // `trail::is_entry_suppressed` to fail closed regardless of UID!).
        let dir = std::env::temp_dir().join(format!("cbrain-r18-eio-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let corrupt = dir.join("0001.json");
        fs::write(
            &corrupt,
            b"{\"metadata\":{\"extra\":{\"constant\":{\"source_sha256\":",
        )
        .unwrap();
        assert!(
            observe_dry_master_single_fd(&corrupt).is_err(),
            "R18 #9: truncated/corrupt Dry Master JSON MUST fail closed in observe_dry_master_single_fd!"
        );
        assert!(
            hash_and_peek_dry_master_identities_pub(&corrupt).is_none(),
            "R18 #9: truncated/corrupt Dry Master MUST return None so tombstone enforcement fails closed!"
        );
        // R19 Blocker #3: `peek_dry_master_header_strict` (used by `apply_vault_snapshots` on
        // unpack) MUST ALSO fail closed (`Err`) on corrupt/truncated or missing Dry Masters!
        assert!(
            peek_dry_master_header_strict(&corrupt).is_err(),
            "R19 #3: peek_dry_master_header_strict MUST return Err on corrupt Dry Master JSON!"
        );
        assert!(
            peek_dry_master_header_strict(&dir.join("missing.json")).is_err(),
            "R19 #3: peek_dry_master_header_strict MUST return Err when file cannot be opened!"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn r24_mode_restore_sync_retry_mid_hash_drift_applying_and_digest_only_guard() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("cbrain-r24-unpack-{}", Uuid::new_v4()));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        // 1. R24 §8.2 #7: Actual inode `sync_all` EIO after `fchmod` -> `pending_modes.jsonl` is
        //    RETAINED, and restart executes `AlreadyTargetModeSynced` (`sync_all` succeeds) and
        //    clears `pending_modes.jsonl`!
        {
            let tx_id = "r24-sync-fail-retry";
            let tx_dir = const_home.join("brain").join("transactions").join(tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let fpath = work.join("sync-retry.sh");
            let bytes = b"#!/bin/sh\necho r24-sync\n";
            fs::write(&fpath, bytes).unwrap();
            fs::set_permissions(&fpath, fs::Permissions::from_mode(0o400)).unwrap();
            let st = fs::symlink_metadata(&fpath).unwrap();
            let sha = sha256::hex_bytes(bytes);
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "a".repeat(64),
                pack_id: "p-r24-sync".to_string(),
                state: TxState::RolledBack,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            append_pending_mode_restore_wal(
                &tx_dir,
                &PendingModeRestoreRecord {
                    target_path: fpath.display().to_string(),
                    expected_dev_ino: (st.dev(), st.ino()),
                    expected_sha256: sha,
                    original_mode: 0o700,
                },
            )
            .unwrap();
            let pm_path = tx_dir.join("pending_modes.jsonl");
            assert!(pm_path.exists());

            crate::brain::archive::TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT.set(0);
            crate::brain::archive::TEST_MODE_RESTORE_FAIL_SYNC_ONCE.set(true);
            let err = recover_incomplete_transactions(&const_home)
                .expect_err("R24 §8.2 #7: post-fchmod sync_all EIO MUST fail recovery!");
            crate::brain::archive::TEST_MODE_RESTORE_FAIL_SYNC_ONCE.set(false);
            assert!(format!("{err:#}").contains("sync_all"));
            assert_eq!(
                fs::symlink_metadata(&fpath).unwrap().mode() & 0o7777,
                0o700,
                "fchmod succeeded before sync_all failed"
            );
            assert_eq!(
                crate::brain::archive::TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT.get(),
                0
            );
            assert!(
                pm_path.exists(),
                "R24 §8.2 #7: pending_modes.jsonl MUST be retained after sync_all failure!"
            );

            // R25 §6 #7: Adding an extra hard link BEFORE retry on the already-0o700 inode MUST
            // return SkippedMultiLink, retain pending_modes.jsonl, and NOT execute AlreadyTargetModeSynced yet!
            let extra_sync_link = work.join("sync-retry-extra.sh");
            fs::hard_link(&fpath, &extra_sync_link).unwrap();
            let _ = recover_incomplete_transactions(&const_home).unwrap();
            assert!(
                pm_path.exists(),
                "R25 §6 #7: already-restored multi-link inode MUST retain pending_modes.jsonl!"
            );
            assert_eq!(
                crate::brain::archive::TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT.get(),
                0
            );
            fs::remove_file(&extra_sync_link).unwrap();

            // Restart retries AlreadyTargetModeSynced (`f.sync_all()` verified via counter) and clears pending_modes.jsonl:
            let rec = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec, 1);
            assert_eq!(
                crate::brain::archive::TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT.get(),
                1,
                "R25 §6 #7: restart MUST actually execute AlreadyTargetModeSynced f.sync_all()!"
            );
            assert_eq!(fs::symlink_metadata(&fpath).unwrap().mode() & 0o7777, 0o700);
            assert!(
                !pm_path.exists(),
                "R24 §8.2 #7: pending_modes.jsonl MUST clear once restart sync_all succeeds!"
            );
        }

        // 2. R24 §3.5 / §8.2 #10: Additional hard-link creation MID-HASH during frozen-mode
        //    verification returns `SkippedMultiLink` (retaining `pending_modes.jsonl`), and
        //    removing the extra link lets restart restore `0o700` cleanly!
        {
            let tx_id = "r24-mid-hash-link-drift";
            let tx_dir = const_home.join("brain").join("transactions").join(tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let fpath = work.join("mid-hash.sh");
            let extra = work.join("mid-hash-extra-link.sh");
            let bytes = b"#!/bin/sh\necho r24-mid-hash\n";
            fs::write(&fpath, bytes).unwrap();
            fs::set_permissions(&fpath, fs::Permissions::from_mode(0o400)).unwrap();
            let st = fs::symlink_metadata(&fpath).unwrap();
            let sha = sha256::hex_bytes(bytes);
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "b".repeat(64),
                pack_id: "p-r24-mh".to_string(),
                state: TxState::RolledBack,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            append_pending_mode_restore_wal(
                &tx_dir,
                &PendingModeRestoreRecord {
                    target_path: fpath.display().to_string(),
                    expected_dev_ino: (st.dev(), st.ino()),
                    expected_sha256: sha,
                    original_mode: 0o700,
                },
            )
            .unwrap();
            let pm_path = tx_dir.join("pending_modes.jsonl");

            let fpath_c = fpath.clone();
            let extra_c = extra.clone();
            crate::brain::archive::TEST_MODE_RESTORE_MID_HASH_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    if !extra_c.exists() {
                        fs::hard_link(&fpath_c, &extra_c).unwrap();
                    }
                }));
            });
            let _ = recover_incomplete_transactions(&const_home).unwrap();
            crate::brain::archive::TEST_MODE_RESTORE_MID_HASH_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            assert!(extra.exists());
            assert_eq!(
                fs::symlink_metadata(&fpath).unwrap().mode() & 0o7777,
                0o400,
                "R24 §3.5: mid-hash link addition MUST prevent chmodding a shared inode!"
            );
            assert!(
                pm_path.exists(),
                "R24 §3.5: mid-hash link drift MUST retain pending_modes.jsonl!"
            );

            // Also test §8.2 #8: directory fsync failure while persisting retained pending modes
            // (`extra` still linked, `remaining` non-empty -> `write_atomic_file_mode` fsyncs dir)
            // MUST fail loudly preserving `pending_modes.jsonl`, then clean retry succeeds!
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let dir_err = recover_incomplete_transactions(&const_home);
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(
                dir_err.is_err(),
                "R24 §8.2 #8: injected dir-fsync failure MUST fail loudly!"
            );
            assert!(
                pm_path.exists(),
                "R24 §8.2 #8: pending_modes.jsonl MUST survive injected dir-fsync failure!"
            );

            // Remove extra link; final clean retry restores 0o700 and clears pending_modes.jsonl:
            fs::remove_file(&extra).unwrap();
            let rec2 = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec2, 1);
            assert_eq!(fs::symlink_metadata(&fpath).unwrap().mode() & 0o7777, 0o700);
            assert!(!pm_path.exists());
        }

        // 3. R24 §3.4 & §8.2 #9/#11 + §5.1: `TxState::Applying` quarantine recovery with a
        //    surviving frozen `0o400` preimage hard-linked to BOTH a `quarantine_unlinks` `.rm-*`
        //    alias AND a `cleanup_quarantine.jsonl` `.rm-*` alias (plus interruption after
        //    production `record_pending_mode_intent` before alias unlink, AND an independently
        //    replaced skill-link staging path cleared in terminal recovery)!
        {
            let tx_id = "r24-applying-frozen-quarantine";
            let tx_dir = const_home.join("brain").join("transactions").join(tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let d1 = work.join("applying-q1.sh");
            let rm1 = work.join(".applying-q1.sh.rm-r24-q1");
            let b1 = b"#!/bin/sh\necho applying-q1\n";
            fs::write(&d1, b1).unwrap();
            fs::hard_link(&d1, &rm1).unwrap();
            fs::set_permissions(&d1, fs::Permissions::from_mode(0o400)).unwrap();
            let s1 = fs::symlink_metadata(&d1).unwrap();
            let sha1 = sha256::hex_bytes(b1);

            let d2 = work.join("applying-q2.sh");
            let rm2 = work.join(".applying-q2.sh.rm-r24-q2");
            let b2 = b"#!/bin/sh\necho applying-q2\n";
            fs::write(&d2, b2).unwrap();
            fs::hard_link(&d2, &rm2).unwrap();
            fs::set_permissions(&d2, fs::Permissions::from_mode(0o400)).unwrap();
            let s2 = fs::symlink_metadata(&d2).unwrap();
            let sha2 = sha256::hex_bytes(b2);

            // Write `rm2` into `journal.cleanup.jsonl` (prior_cleanup_qus in `Applying` — #11):
            let cq = TxQuarantineUnlink {
                target_path: d2.display().to_string(),
                quarantine_path: rm2.display().to_string(),
                expected_dev_ino: (s2.dev(), s2.ino()),
                expected_sha256: Some(sha2.clone()),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            };
            fs::write(
                tx_dir.join("journal.cleanup.jsonl"),
                format!("{}\n", serde_json::to_string(&cq).unwrap()),
            )
            .unwrap();
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let bak1 = rb_dir.join("op-00000.bak");
            let bak2 = rb_dir.join("op-00001.bak");
            fs::write(&bak1, b1).unwrap();
            fs::write(&bak2, b2).unwrap();

            // Independently replaced skill-link staging path (`R24` §5.1):
            let indep_sl_stage = work.join(".link.tmp-indep-r24");
            let indep_sl_bytes = b"INDEPENDENT_OCCUPANT_AT_SKILL_STAGING";
            fs::write(&indep_sl_stage, indep_sl_bytes).unwrap();

            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "c".repeat(64),
                pack_id: "p-r24-app".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: vec![TxCreatedSkillLink {
                    path: work.join("missing-skill-link").display().to_string(),
                    expected_target: work.join("missing-skill-target").display().to_string(),
                    staging_dev_ino: Some((999_111, 999_222)),
                    staging_path: Some(indep_sl_stage.display().to_string()),
                    published: false,
                    legacy_unverified: false,
                }],
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: vec![TxQuarantineUnlink {
                    target_path: d1.display().to_string(),
                    quarantine_path: rm1.display().to_string(),
                    expected_dev_ino: (s1.dev(), s1.ino()),
                    expected_sha256: Some(sha1.clone()),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                }],
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![
                    TxFileOp {
                        op_index: 0,
                        artifact_id: "claude:scripts/applying-q1.sh".to_string(),
                        dest_path: d1.display().to_string(),
                        create_only: false,
                        expected_preimage_sha256: Some(sha1),
                        expected_preimage_dev_ino: Some((s1.dev(), s1.ino())),
                        original_mode: Some(0o700),
                        proposed_native_sha256: sha256::hex_bytes(b"PROPOSED_Q1"),
                        backup_path: Some(bak1.display().to_string()),
                        staging_dev_ino: Some((777_010, 777_011)),
                        staging_path: None,
                        swap_path: None,
                        in_progress: true,
                        completed: false,
                        refused: false,
                    },
                    TxFileOp {
                        op_index: 1,
                        artifact_id: "claude:scripts/applying-q2.sh".to_string(),
                        dest_path: d2.display().to_string(),
                        create_only: false,
                        expected_preimage_sha256: Some(sha2),
                        expected_preimage_dev_ino: Some((s2.dev(), s2.ino())),
                        original_mode: Some(0o700),
                        proposed_native_sha256: sha256::hex_bytes(b"PROPOSED_Q2"),
                        backup_path: Some(bak2.display().to_string()),
                        staging_dev_ino: Some((777_012, 777_013)),
                        staging_path: None,
                        swap_path: None,
                        in_progress: true,
                        completed: false,
                        refused: false,
                    },
                ],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            // R26 §6 #9: Real production interruption inside `recover_incomplete_transactions` ->
            // `reconcile_all_hardlink_aliases` IMMEDIATELY AFTER `maybe_record_pending_mode_restore_for_alias`
            // persists `pending_modes.jsonl` and strictly BEFORE `rm1` is unlinked!
            TEST_ABORT_AFTER_PENDING_MODE_INTENT_ONCE.set(true);
            let abort_err = recover_incomplete_transactions(&const_home).expect_err(
                "R26 §6 #9: injected crash right after pending-mode intent persistence MUST abort before alias unlink!",
            );
            TEST_ABORT_AFTER_PENDING_MODE_INTENT_ONCE.set(false);
            assert!(
                format!("{abort_err:#}").contains("R26 §6 #9"),
                "unexpected Control #9 abort error: {abort_err:#}"
            );
            assert!(
                rm1.exists(),
                "R26 §6 #9: alias rm1 MUST still exist when crash occurs before unlink!"
            );
            assert_eq!(
                fs::symlink_metadata(&d1).unwrap().mode() & 0o7777,
                0o400,
                "R26 §6 #9: d1 MUST still be frozen 0o400 before restart!"
            );
            let persisted_pm = fs::read_to_string(tx_dir.join("pending_modes.jsonl"))
                .expect("R26 §6 #9: production journal recovery MUST persist pending_modes.jsonl BEFORE alias unlink!");
            assert!(
                persisted_pm.contains("applying-q1.sh") && persisted_pm.contains("448"),
                "R26 §6 #9: persisted pending_modes.jsonl MUST record d1 and mode 0o700 (448): {persisted_pm}"
            );

            // Second recovery pass completes alias unlinks AND restores 0o700 on BOTH d1 & d2!
            let rec = recover_incomplete_transactions(&const_home).expect(
                "R24/R26 §3.4: Applying-state frozen quarantine recovery MUST restore 0o700 on BOTH aliases!",
            );
            assert_eq!(rec, 1);
            assert!(!rm1.exists());
            assert!(!rm2.exists());
            assert_eq!(
                fs::symlink_metadata(&d1).unwrap().mode() & 0o7777,
                0o700,
                "R24 §3.4: Applying quarantine alias MUST restore 0o700 on d1!"
            );
            assert_eq!(
                fs::symlink_metadata(&d2).unwrap().mode() & 0o7777,
                0o700,
                "R24 §3.4: Applying prior_cleanup_qus alias MUST restore 0o700 on d2!"
            );
            assert!(!tx_dir.join("pending_modes.jsonl").exists());
            // §5.1: independent occupant at skill staging preserved, and repeated sweep reports 0!
            assert_eq!(fs::read(&indep_sl_stage).unwrap(), indep_sl_bytes);
            assert_eq!(
                recover_incomplete_transactions(&const_home).unwrap(),
                0,
                "R24 §5.1: independently replaced skill-link staging path MUST NOT re-trigger terminal recovery loops!"
            );
        }

        // 4. R24/R25 §3.3 & §6 #16: Non-Unix / digest-only interrupted replacement before `OpDone`:
        //    (a) direct guard assertions covering B, uncertain C, absent dest, A, create-only, and completed;
        //    (b) REAL production `replace_atomic_checked_preimage_mode_with_swap_wal(..., expected_stat: None)`
        //        replacement followed by full `recover_incomplete_transactions` reaching the actual
        //        `check_digest_only_in_progress_rollback_guard` (NOT short-circuited by Unix validation!)
        //        proving backup `A` survives for BOTH `dest == B` AND uncertain `dest == C`!
        {
            let sha_a = sha256::hex_bytes(b"PREIMAGE_A_NONUNIX");
            let sha_b = sha256::hex_bytes(b"PROPOSED_B_NONUNIX");
            let sha_c = sha256::hex_bytes(b"UNCERTAIN_C_NONUNIX");
            let op_rep = TxFileOp {
                op_index: 0,
                artifact_id: "claude:memory/nonunix.md".to_string(),
                dest_path: work.join("nonunix-rep.md").display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(sha_a.clone()),
                expected_preimage_dev_ino: None,
                original_mode: None,
                proposed_native_sha256: sha_b.clone(),
                backup_path: Some(work.join("op-00000.bak").display().to_string()),
                staging_dev_ino: None,
                staging_path: None,
                swap_path: None,
                in_progress: true,
                completed: false,
                refused: false,
            };
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_rep, true, Some(&sha_b), "tx-nu")
                    .is_err(),
                "R24/R25 §3.3: interrupted digest-only replacement holding B != A MUST fail closed!"
            );
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_rep, true, Some(&sha_c), "tx-nu")
                    .is_err(),
                "R25 §3.3: interrupted digest-only replacement holding uncertain C != A MUST ALSO fail closed!"
            );
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_rep, false, None, "tx-nu")
                    .is_err(),
                "R25 §3.3: interrupted digest-only replacement with absent dest MUST fail closed!"
            );
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_rep, true, Some(&sha_a), "tx-nu")
                    .is_ok(),
                "R24 §3.3: destination still holding verified preimage A is already safe!"
            );
            let mut op_co = op_rep.clone();
            op_co.create_only = true;
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_co, true, Some(&sha_b), "tx-nu")
                    .is_err(),
                "R24 §3.3: interrupted digest-only create-only holding B MUST fail closed!"
            );
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_co, false, None, "tx-nu").is_ok(),
                "create-only with absent dest created nothing"
            );
            let mut op_done = op_rep.clone();
            op_done.completed = true;
            assert!(
                check_digest_only_in_progress_rollback_guard(&op_done, true, Some(&sha_b), "tx-nu")
                    .is_ok()
            );

            // Real production digest-only replacement + full `recover_incomplete_transactions`
            // reaching `check_digest_only_in_progress_rollback_guard` (proven by exact `"R24 §3.3"`
            // error string — CANNOT pass via earlier Unix completeness validation!):
            let tx_id = "r25-nonunix-interrupted-rep";
            let tx_dir = const_home.join("brain").join("transactions").join(tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let nu_dest = work.join("nu-interrupted.md");
            let nu_bak = rb_dir.join("op-00000.bak");
            fs::write(&nu_dest, b"PREIMAGE_A_NONUNIX").unwrap();
            fs::write(&nu_bak, b"PREIMAGE_A_NONUNIX").unwrap();
            let rep_res = replace_atomic_checked_preimage_mode_with_swap_wal(
                &nu_dest,
                b"PROPOSED_B_NONUNIX",
                0o600,
                None,
                Some(&sha_a),
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(rep_res, CheckedReplaceResult::Replaced);
            assert_eq!(fs::read(&nu_dest).unwrap(), b"PROPOSED_B_NONUNIX");
            let mut op_full = op_rep;
            op_full.dest_path = nu_dest.display().to_string();
            op_full.backup_path = Some(nu_bak.display().to_string());
            let j_nu = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "d".repeat(64),
                pack_id: "p-r25-nu".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![op_full],
            };
            fs::write(
                tx_dir.join("journal.json"),
                serde_json::to_vec(&j_nu).unwrap(),
            )
            .unwrap();
            TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO.set(true);
            let err_b = recover_incomplete_transactions(&const_home).expect_err(
                "R25 §6.1: recovery MUST fail inside check_digest_only_in_progress_rollback_guard!",
            );
            assert!(
                format!("{err_b:#}").contains("R24 §3.3"),
                "R25 §6.1: failure MUST come from check_digest_only_in_progress_rollback_guard, not earlier validation! got: {err_b:#}"
            );
            assert_eq!(fs::read(&nu_bak).unwrap(), b"PREIMAGE_A_NONUNIX");

            // Also verify uncertain occupant `C != A` STILL hits the guard and preserves backup `A`!
            fs::write(&nu_dest, b"UNCERTAIN_C_NONUNIX").unwrap();
            let err_c = recover_incomplete_transactions(&const_home).expect_err(
                "R25 §3.3: uncertain occupant C != A MUST ALSO fail inside rollback guard!",
            );
            TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO.set(false);
            assert!(
                format!("{err_c:#}").contains("R24 §3.3"),
                "unexpected uncertain-C rollback guard error: {err_c:#}"
            );
            assert_eq!(fs::read(&nu_bak).unwrap(), b"PREIMAGE_A_NONUNIX");
            // Remove this intentionally-unresolved tx dir so subsequent cases in this test run cleanly:
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 5. R25 §3.2: Unpack `Applying` rollback with forward fallback `.quarantine-Y` holding
        //    genuine preimage `A`, `dest` holding transaction-owned `B`, AND independent `C`
        //    occupying the paired `.swap-X` -> MUST preserve `C` at `.recovered-conflict-*` and
        //    restore genuine `A` over `B` (NEVER promoting `C` over `B` or deleting `A`!)!
        {
            let tx_id = "r25-unpack-fallback-reused-swap";
            let tx_dir = const_home.join("brain").join("transactions").join(tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let f_dest = work.join("fb-unpack-target.md");
            let f_swap = work.join(".fb-unpack-target.md.swap-r25-fb");
            let f_q = work.join(".fb-unpack-target.md.quarantine-r25-fb");
            let f_keep = work.join(format!(".fb-unpack-target.md.recovered-conflict-{tx_id}"));
            let f_bak = rb_dir.join("op-00000.bak");
            let bytes_a = b"GENUINE_PREIMAGE_A_UNPACK_FB";
            let bytes_b = b"TX_OWNED_PROPOSED_B_UNPACK_FB";
            let bytes_c = b"REUSED_SWAP_OCCUPANT_C_MUST_NOT_GO_LIVE";
            fs::write(&f_dest, bytes_b).unwrap();
            fs::write(&f_swap, bytes_c).unwrap();
            fs::write(&f_q, bytes_a).unwrap();
            fs::write(&f_bak, bytes_a).unwrap();
            let b_st = fs::symlink_metadata(&f_dest).unwrap();
            let a_st = fs::symlink_metadata(&f_q).unwrap();
            let sha_a = sha256::hex_bytes(bytes_a);
            let sha_b = sha256::hex_bytes(bytes_b);
            let j_fb = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "e".repeat(64),
                pack_id: "p-r25-fb".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![TxRollbackSwap {
                    target_path: f_dest.display().to_string(),
                    swap_path: f_q.display().to_string(),
                    staging_dev_ino: Some((b_st.dev(), b_st.ino())),
                    replacement_sha256: sha_b.clone(),
                    expected_displaced_sha256: Some(sha_a.clone()),
                    expected_displaced_dev_ino: Some((a_st.dev(), a_st.ino())),
                    is_fallback_quarantine: Some(true),
                    direction: Some(SwapDirection::Forward),
                    is_rollback_op: Some(false),
                    paired_swap_path: None,
                }],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "claude:memory/fb-unpack-target.md".to_string(),
                    dest_path: f_dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha_a),
                    expected_preimage_dev_ino: Some((a_st.dev(), a_st.ino())),
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha_b,
                    backup_path: Some(f_bak.display().to_string()),
                    staging_dev_ino: Some((b_st.dev(), b_st.ino())),
                    staging_path: None,
                    swap_path: Some(f_swap.display().to_string()),
                    in_progress: true,
                    completed: false,
                    refused: false,
                }],
            };
            fs::write(
                tx_dir.join("journal.json"),
                serde_json::to_vec(&j_fb).unwrap(),
            )
            .unwrap();
            let rec_fb = recover_incomplete_transactions(&const_home).expect(
                "R25 §3.2: unpack fallback rollback MUST preserve C and restore genuine A over B!",
            );
            assert_eq!(rec_fb, 1);
            assert_eq!(
                fs::read(&f_dest).unwrap(),
                bytes_a,
                "R25 §3.2: destination MUST be restored to genuine preimage A, NEVER C!"
            );
            assert_eq!(fs::read(&f_keep).unwrap(), bytes_c);
            assert!(!f_swap.exists());
            assert!(!f_q.exists());
        }

        // 6. R25 §3.4: Frozen `0o400` preimage `A` sitting at `.swap-X` while `dest` STILL holds
        //    `B`, with an extra hard link added to `A` BEFORE/DURING rollback swap-back -> MUST
        //    persist destination-bound `0o700` intent in `pending_modes.jsonl` BEFORE moving `A`,
        //    move `A` into `dest`, RETAIN `pending_modes.jsonl`, and restore `0o700` on retry
        //    after the extra hard link is removed!
        {
            let tx_id = "r25-frozen-swapback-dest-intent";
            let tx_dir = const_home.join("brain").join("transactions").join(tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let s_dest = work.join("frozen-sb-exec.sh");
            let s_swap = work.join(".frozen-sb-exec.sh.swap-r25-sb");
            let s_extra = work.join("frozen-sb-extra-link.sh");
            let s_bak = rb_dir.join("op-00000.bak");
            let bytes_a = b"#!/bin/sh\necho frozen-swapback-a\n";
            let bytes_b = b"#!/bin/sh\necho proposed-b\n";
            fs::write(&s_dest, bytes_b).unwrap();
            fs::write(&s_swap, bytes_a).unwrap();
            fs::write(&s_bak, bytes_a).unwrap();
            // Freeze `A` at `.swap-X` to `0400` AND attach an external hard link so swap-back
            // gets `SkippedMultiLink` while moving `A` back to `s_dest`!
            fs::set_permissions(&s_swap, fs::Permissions::from_mode(0o400)).unwrap();
            fs::hard_link(&s_swap, &s_extra).unwrap();
            let b_st = fs::symlink_metadata(&s_dest).unwrap();
            let a_st = fs::symlink_metadata(&s_swap).unwrap();
            let sha_a = sha256::hex_bytes(bytes_a);
            let sha_b = sha256::hex_bytes(bytes_b);
            let j_sb = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "f".repeat(64),
                pack_id: "p-r25-sb".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "claude:scripts/frozen-sb-exec.sh".to_string(),
                    dest_path: s_dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha_a),
                    expected_preimage_dev_ino: Some((a_st.dev(), a_st.ino())),
                    original_mode: Some(0o700),
                    proposed_native_sha256: sha_b,
                    backup_path: Some(s_bak.display().to_string()),
                    staging_dev_ino: Some((b_st.dev(), b_st.ino())),
                    staging_path: None,
                    swap_path: Some(s_swap.display().to_string()),
                    in_progress: true,
                    completed: false,
                    refused: false,
                }],
            };
            fs::write(
                tx_dir.join("journal.json"),
                serde_json::to_vec(&j_sb).unwrap(),
            )
            .unwrap();
            let rec1 = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec1, 1);
            assert_eq!(fs::read(&s_dest).unwrap(), bytes_a);
            assert_eq!(
                fs::symlink_metadata(&s_dest).unwrap().mode() & 0o7777,
                0o400,
                "shared multi-link inode stays 0o400 until extra link is removed"
            );
            let pm_path = tx_dir.join("pending_modes.jsonl");
            assert!(
                pm_path.exists(),
                "R25 §3.4: destination-bound pending_modes.jsonl MUST be persisted & retained when frozen preimage moves back while multi-linked!"
            );
            // Remove extra hard link -> second sweep restores 0o700 and clears pending_modes.jsonl!
            fs::remove_file(&s_extra).unwrap();
            let rec2 = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec2, 1);
            assert_eq!(
                fs::symlink_metadata(&s_dest).unwrap().mode() & 0o7777,
                0o700,
                "R25 §3.4: retry after removing extra link MUST restore 0o700 on dest!"
            );
            assert!(!pm_path.exists());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r26_cross_platform_tx_lock_and_digest_only_interruption_controls() {
        let root = std::env::temp_dir().join(format!("cbrain-r26-xplat-{}", Uuid::new_v4()));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        // 1. R26 §3.8: Cross-platform exclusive OS lock in `BrainTxLock::acquire` prevents a
        //    second open handle from acquiring a nonblocking exclusive lock while held!
        {
            let lock = BrainTxLock::acquire(&const_home).unwrap();
            let second = crate::brain::archive::open_lock_file_contained(
                &const_home.join("brain"),
                ".tx.lock",
            )
            .unwrap();
            assert!(
                matches!(second.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
                "R26 §3.8 / R27 §5: BrainTxLock MUST return TryLockError::WouldBlock while held!"
            );
            drop(lock);
            second
                .try_lock()
                .expect("lock must be acquirable once BrainTxLock drops");
        }

        // 2. R26 §6 #16: Cross-platform production callback-journaled digest-only replacement
        //    interrupted BEFORE `OpDone`: `before_replace_wal` persists REAL `OpStart` into
        //    `journal.events.jsonl`, replacement installs B, process crashes before `OpDone`, and
        //    `recover_incomplete_transactions` MUST hit `check_digest_only_in_progress_rollback_guard`
        //    (`"R24 §3.3"`) and preserve backup `A` for installed B, uncertain C, AND absent dest!
        {
            let tx_id = "r26-xplat-digest-interrupt";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("xplat-digest.md");
            let bak = rb_dir.join("op-00000.bak");
            let bytes_a = b"PREIMAGE_A_XPLAT_R26";
            let bytes_b = b"PROPOSED_B_XPLAT_R26";
            let sha_a = sha256::hex_bytes(bytes_a);
            let sha_b = sha256::hex_bytes(bytes_b);
            fs::write(&dest, bytes_a).unwrap();
            fs::write(&bak, bytes_a).unwrap();

            let mut j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "e".repeat(64),
                pack_id: "p-r26-xplat".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "claude:memory/xplat-digest.md".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha_a.clone()),
                    expected_preimage_dev_ino: None,
                    original_mode: None,
                    proposed_native_sha256: sha_b,
                    backup_path: None,
                    staging_dev_ino: None,
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: false,
                    refused: false,
                }],
            };
            j.save(&const_home).unwrap();

            let rep_res = replace_atomic_checked_preimage_mode_with_swap_wal(
                &dest,
                bytes_b,
                0o600,
                None,
                Some(&sha_a),
                |staging_dev_ino, swap_path| {
                    j.append_event(
                        &const_home,
                        TxJournalEvent::OpStart {
                            op_index: 0,
                            backup_path: Some(bak.display().to_string()),
                            staging_dev_ino,
                            staging_path: None,
                            swap_path: swap_path.map(|p| p.display().to_string()),
                            expected_preimage_dev_ino: None,
                            original_mode: None,
                        },
                    )
                },
            )
            .unwrap();
            assert_eq!(rep_res, CheckedReplaceResult::Replaced);
            assert_eq!(fs::read(&dest).unwrap(), bytes_b);
            assert!(tx_dir.join("journal.events.jsonl").exists());

            // On non-Unix this exercises the REAL production validation path with ZERO bypass!
            // On Unix, digest-only `OpStart` (missing staging_dev_ino/original_mode) uses the
            // test switch solely to reach the same cross-platform rollback guard.
            #[cfg(unix)]
            TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO.set(true);
            let err_b = recover_incomplete_transactions(&const_home)
                .expect_err("R26 §6 #16: interrupted digest-only op MUST fail in rollback guard!");
            assert!(format!("{err_b:#}").contains("R24 §3.3"), "got: {err_b:#}");
            assert_eq!(fs::read(&bak).unwrap(), bytes_a);

            fs::write(&dest, b"UNCERTAIN_C_XPLAT_R26").unwrap();
            let err_c = recover_incomplete_transactions(&const_home)
                .expect_err("R26 §6 #16: uncertain C MUST also preserve backup A!");
            assert!(format!("{err_c:#}").contains("R24 §3.3"), "got: {err_c:#}");
            assert_eq!(fs::read(&bak).unwrap(), bytes_a);

            fs::remove_file(&dest).unwrap();
            let err_abs = recover_incomplete_transactions(&const_home)
                .expect_err("R26 §6 #16: absent dest MUST also preserve backup A!");
            #[cfg(unix)]
            TEST_ALLOW_DIGEST_ONLY_OP_WITHOUT_INO.set(false);
            assert!(
                format!("{err_abs:#}").contains("R24 §3.3"),
                "got: {err_abs:#}"
            );
            assert_eq!(fs::read(&bak).unwrap(), bytes_a);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[cfg(unix)]
    fn r26_unpack_completed_exchange_absent_dest_terminal_fallback_and_frozen_terminal() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("cbrain-r26-unpack-{}", Uuid::new_v4()));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        // 1. R26 §3.1 (A & B): Completed exchange (`OpDone` AND/OR `displaced_verified.jsonl`
        //    before `OpDone`) where independent `C` later occupies vacated `op.swap_path` while
        //    `dest` holds `B` -> recovery MUST preserve `C` at `.recovered-conflict-*` and restore
        //    genuine `A` from `rollback/op-00000.bak` over `B` (NEVER promoting `C` over `B`!)!
        for (case_tag, mark_op_done, write_displaced_wal) in [
            ("r26-opdone-reused-swap", true, false),
            ("r26-pre-opdone-displaced-wal-reused-swap", false, true),
        ] {
            let tx_dir = TransactionJournal::dir(&const_home, case_tag);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join(format!("{case_tag}.md"));
            let swap = work.join(format!(".{case_tag}.md.swap-r26"));
            let conflict = work.join(format!(".{case_tag}.md.recovered-conflict-{case_tag}"));
            let bak = rb_dir.join("op-00000.bak");
            let bytes_a = b"GENUINE_PREIMAGE_A_R26_EX";
            let bytes_b = b"INSTALLED_B_R26_EX";
            let bytes_c = b"INDEPENDENT_C_REUSED_VACATED_SWAP_R26";
            fs::write(&dest, bytes_b).unwrap();
            fs::write(&swap, bytes_c).unwrap();
            fs::write(&bak, bytes_a).unwrap();
            let b_st = fs::symlink_metadata(&dest).unwrap();
            if write_displaced_wal {
                append_verified_displaced_swap_wal(
                    &tx_dir,
                    &VerifiedDisplacedSwapRecord {
                        target_path: dest.display().to_string(),
                        swap_path: swap.display().to_string(),
                        staging_dev_ino: Some((b_st.dev(), b_st.ino())),
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )
                .unwrap();
            }
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: case_tag.to_string(),
                archive_sha256: "1".repeat(64),
                pack_id: format!("p-{case_tag}"),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: format!("claude:memory/{case_tag}.md"),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(bytes_a)),
                    expected_preimage_dev_ino: Some((999_001, 999_002)),
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(bytes_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some((b_st.dev(), b_st.ino())),
                    staging_path: None,
                    swap_path: Some(swap.display().to_string()),
                    in_progress: !mark_op_done,
                    completed: mark_op_done,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            let rec = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec, 1);
            assert_eq!(
                fs::read(&dest).unwrap(),
                bytes_a,
                "R26 §3.1 ({case_tag}): destination MUST restore genuine preimage A, NEVER promote C!"
            );
            assert_eq!(
                fs::read(&conflict).unwrap(),
                bytes_c,
                "R26 §3.1 ({case_tag}): independent occupant C MUST be preserved at conflict path!"
            );
            assert!(!swap.exists());
            assert!(!tx_dir.join(DISPLACED_VERIFIED_WAL_NAME).exists());
        }

        // 2. R26 §3.2: Interrupted rollback fallback where `dest` is VACANT, `.quarantine-Y`
        //    became independent `C`, and `A` sits in `rollback/op-00000.bak` -> Step 0.5 MUST
        //    preserve `C` without adding absent `dest` to `preserved_unexpected_dests`, and Step 1
        //    MUST fail closed (`"R26 §3.2"`) preserving `rollback/op-00000.bak` (`A`) and keeping
        //    transaction `Applying` (NEVER marking `RolledBack` or deleting backup `A`!)!
        {
            let tx_id = "r26-rb-fallback-vacant-dest";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("rb-vacant.md");
            let rb_swap = work.join(".rb-vacant.md.swap-r26-rb");
            let rb_q = work.join(".rb-vacant.md.quarantine-r26-rb");
            let conflict = work.join(format!(".rb-vacant.md.recovered-conflict-{tx_id}"));
            let bak = rb_dir.join("op-00000.bak");
            let bytes_a = b"ORIGINAL_A_MUST_SURVIVE_VACANT_RB";
            let bytes_b = b"PROPOSED_B_DETACHED";
            let bytes_c = b"INDEPENDENT_C_IN_RB_QUARANTINE";
            // `dest` is ABSENT (detached by rollback fallback before publishing staged A)!
            fs::write(&rb_swap, bytes_a).unwrap();
            fs::write(&rb_q, bytes_c).unwrap();
            fs::write(&bak, bytes_a).unwrap();
            let stg_a_st = fs::symlink_metadata(&rb_swap).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "2".repeat(64),
                pack_id: "p-r26-vac".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![
                    TxRollbackSwap {
                        target_path: dest.display().to_string(),
                        swap_path: rb_swap.display().to_string(),
                        staging_dev_ino: Some((stg_a_st.dev(), stg_a_st.ino())),
                        replacement_sha256: sha256::hex_bytes(bytes_a),
                        expected_displaced_sha256: Some(sha256::hex_bytes(bytes_b)),
                        expected_displaced_dev_ino: Some((888_001, 888_002)),
                        is_fallback_quarantine: Some(false),
                        direction: Some(SwapDirection::Rollback),
                        is_rollback_op: Some(true),
                        paired_swap_path: None,
                    },
                    TxRollbackSwap {
                        target_path: dest.display().to_string(),
                        swap_path: rb_q.display().to_string(),
                        staging_dev_ino: Some((stg_a_st.dev(), stg_a_st.ino())),
                        replacement_sha256: sha256::hex_bytes(bytes_a),
                        expected_displaced_sha256: Some(sha256::hex_bytes(bytes_b)),
                        expected_displaced_dev_ino: Some((888_001, 888_002)),
                        is_fallback_quarantine: Some(true),
                        direction: Some(SwapDirection::Rollback),
                        is_rollback_op: Some(true),
                        paired_swap_path: None,
                    },
                ],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "claude:memory/rb-vacant.md".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(bytes_a)),
                    expected_preimage_dev_ino: Some((777_001, 777_002)),
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(bytes_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some((888_001, 888_002)),
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: true,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            let err = recover_incomplete_transactions(&const_home).expect_err(
                "R26 §3.2: absent dest with rollback backup MUST fail closed preserving A!",
            );
            assert!(
                format!("{err:#}").contains("R26 §3.2"),
                "expected R26 §3.2 absent-destination guard error, got: {err:#}"
            );
            assert!(
                !dest.exists(),
                "R26 §3.2: independent C MUST NOT be installed into vacant dest!"
            );
            assert_eq!(
                fs::read(&conflict).unwrap(),
                bytes_c,
                "R26 §3.2: independent C from quarantine MUST be preserved safely as conflict!"
            );
            assert_eq!(
                fs::read(&bak).unwrap(),
                bytes_a,
                "R26 §3.2: preimage backup A MUST survive intact (never deleted!)"
            );
            let persisted: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(persisted.state, TxState::Applying);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 3. R26 §3.3: Terminal `Committed` journal with retained forward fallback `.quarantine-*`
        //    where `dest` later disappeared and independent `C` occupies `.quarantine-*` ->
        //    recovery MUST preserve `C` at `.recovered-conflict-*` and leave `dest` VACANT!
        {
            let tx_id = "r26-terminal-fallback-vacant";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let dest = work.join("term-fb-vacant.md");
            let q = work.join(".term-fb-vacant.md.quarantine-r26-term");
            let conflict = work.join(format!(".term-fb-vacant.md.recovered-conflict-{tx_id}"));
            let bytes_c = b"INDEPENDENT_C_IN_TERMINAL_FALLBACK_Q";
            fs::write(&q, bytes_c).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "3".repeat(64),
                pack_id: "p-r26-term".to_string(),
                state: TxState::Committed,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![TxRollbackSwap {
                    target_path: dest.display().to_string(),
                    swap_path: q.display().to_string(),
                    staging_dev_ino: Some((666_001, 666_002)),
                    replacement_sha256: sha256::hex_bytes(b"COMMITTED_B"),
                    expected_displaced_sha256: Some(sha256::hex_bytes(b"OLD_A")),
                    expected_displaced_dev_ino: Some((666_003, 666_004)),
                    is_fallback_quarantine: Some(true),
                    direction: Some(SwapDirection::Forward),
                    is_rollback_op: Some(false),
                    paired_swap_path: None,
                }],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            let rec = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec, 1);
            assert!(
                !dest.exists(),
                "R26 §3.3: terminal recovery MUST NEVER promote unexpected C into vacant dest!"
            );
            assert!(!q.exists());
            assert_eq!(
                fs::read(&conflict).unwrap(),
                bytes_c,
                "R26 §3.3: unexpected C MUST be preserved safely at conflict path!"
            );
        }

        // 4. R26 §6 (Frozen terminal fallback): Terminal `RolledBack` journal with retained
        //    forward fallback `.quarantine-*` holding FROZEN `0o400` verified `ExpectedPreimage`
        //    `A` with an extra hard link while `dest` is vacant -> persists destination-bound
        //    `0o700` intent in `pending_modes.jsonl` BEFORE moving `A`, moves `A` to `dest`,
        //    retains `pending_modes.jsonl` while multi-linked, and restores `0o700` on retry!
        {
            let tx_id = "r26-terminal-frozen-fallback";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let dest = work.join("term-frozen-fb.sh");
            let q = work.join(".term-frozen-fb.sh.quarantine-r26-f");
            let extra = work.join("term-frozen-fb-extra.sh");
            let bytes_a = b"#!/bin/sh\necho term-frozen-fb-a\n";
            let sha_a = sha256::hex_bytes(bytes_a);
            fs::write(&q, bytes_a).unwrap();
            fs::set_permissions(&q, fs::Permissions::from_mode(0o400)).unwrap();
            fs::hard_link(&q, &extra).unwrap();
            let a_st = fs::symlink_metadata(&q).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "4".repeat(64),
                pack_id: "p-r26-tf".to_string(),
                state: TxState::RolledBack,
                updated_at: "2026-12-16T12:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![TxRollbackSwap {
                    target_path: dest.display().to_string(),
                    swap_path: q.display().to_string(),
                    staging_dev_ino: Some((555_001, 555_002)),
                    replacement_sha256: sha256::hex_bytes(b"FAILED_B"),
                    expected_displaced_sha256: Some(sha_a.clone()),
                    expected_displaced_dev_ino: Some((a_st.dev(), a_st.ino())),
                    is_fallback_quarantine: Some(true),
                    direction: Some(SwapDirection::Forward),
                    is_rollback_op: Some(false),
                    paired_swap_path: None,
                }],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "claude:scripts/term-frozen-fb.sh".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha_a),
                    expected_preimage_dev_ino: Some((a_st.dev(), a_st.ino())),
                    original_mode: Some(0o700),
                    proposed_native_sha256: sha256::hex_bytes(b"FAILED_B"),
                    backup_path: None,
                    staging_dev_ino: Some((555_001, 555_002)),
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: false,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            let rec1 = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec1, 1);
            assert_eq!(fs::read(&dest).unwrap(), bytes_a);
            assert!(!q.exists());
            assert_eq!(fs::symlink_metadata(&dest).unwrap().mode() & 0o7777, 0o400);
            let pm_path = tx_dir.join("pending_modes.jsonl");
            assert!(
                pm_path.exists(),
                "R26 §6: terminal fallback restoration of frozen preimage MUST persist & retain pending_modes.jsonl!"
            );

            fs::remove_file(&extra).unwrap();
            let rec2 = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec2, 1);
            assert_eq!(
                fs::symlink_metadata(&dest).unwrap().mode() & 0o7777,
                0o700,
                "R26 §6: retry after removing extra hard link MUST restore 0o700 on terminal-restored dest!"
            );
            assert!(!pm_path.exists());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r27_disposition_wal_torn_tails_exact_binding_step5_absent_and_receiver_tombstone() {
        use crate::brain::archive::CaptureReceiptSummary;
        use crate::brain::tombstone::{TombstoneScope, TombstoneV1};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r27-wal-step5-rx-{}-{nanos}",
            std::process::id(),
        ));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        // 1. R27 §3.8: `displaced_verified.jsonl` torn-tail repair for BOTH:
        //    (a) a final complete valid JSON object missing its trailing `\n`, and
        //    (b) truncated multibyte UTF-8 bytes at EOF!
        //    Plus strict `(target_path, swap_path, staging_dev_ino)` binding checks!
        {
            let tx_dir = TransactionJournal::dir(&const_home, "r27-wal-torn");
            fs::create_dir_all(&tx_dir).unwrap();
            let wal = tx_dir.join(DISPLACED_VERIFIED_WAL_NAME);
            let rec1 = VerifiedDisplacedSwapRecord {
                target_path: work.join("t1.md").display().to_string(),
                swap_path: work.join(".t1.md.swap-1").display().to_string(),
                staging_dev_ino: Some((11, 22)),
                observed_displaced_dev_ino: None,
                preimage_verified: false,
            };
            let rec2 = VerifiedDisplacedSwapRecord {
                target_path: work.join("t2.md").display().to_string(),
                swap_path: work.join(".t2.md.swap-2").display().to_string(),
                staging_dev_ino: Some((33, 44)),
                observed_displaced_dev_ino: None,
                preimage_verified: false,
            };
            // (a) Valid complete JSON WITHOUT trailing `\n` -> must flag repair needed (`Some`)
            //     so subsequent append repairs the tail instead of concatenating two JSON objects!
            let no_nl = serde_json::to_vec(&rec1).unwrap();
            fs::write(&wal, &no_nl).unwrap();
            let (swaps_a, repair_a) = parse_verified_displaced_swaps_readonly(&tx_dir).unwrap();
            assert!(
                repair_a.is_some(),
                "R27 §3.8: unterminated final valid JSON line MUST request repair!"
            );
            assert!(swaps_a.matches(&rec1.target_path, &rec1.swap_path, Some((11, 22))));
            append_verified_displaced_swap_wal(&tx_dir, &rec2).unwrap();
            let loaded_a = load_verified_displaced_swaps(&tx_dir).unwrap();
            assert!(loaded_a.matches(&rec1.target_path, &rec1.swap_path, Some((11, 22))));
            assert!(loaded_a.matches(&rec2.target_path, &rec2.swap_path, Some((33, 44))));
            assert!(
                !loaded_a.matches(&rec2.target_path, &rec1.swap_path, Some((11, 22))),
                "R27 §3.8: mismatched target_path MUST NOT match verified displacement!"
            );
            assert!(
                !loaded_a.matches(&rec1.target_path, &rec1.swap_path, Some((99, 99))),
                "R27 §3.8: mismatched staging_dev_ino MUST NOT match verified displacement!"
            );
            assert!(
                !loaded_a.matches(&rec1.target_path, &rec1.swap_path, None),
                "R28 P1-06: None query MUST NOT wildcard-match concrete staging_dev_ino!"
            );

            // (b) Truncated multibyte UTF-8 at EOF -> preceding valid records MUST recover cleanly
            //     and subsequent append MUST truncate the torn tail!
            let mut raw = fs::read(&wal).unwrap();
            raw.extend_from_slice(b"{\"target_path\":\"/tmp/\xE2\x9C");
            fs::write(&wal, &raw).unwrap();
            let loaded_b = load_verified_displaced_swaps(&tx_dir).unwrap();
            assert!(loaded_b.matches(&rec1.target_path, &rec1.swap_path, Some((11, 22))));
            assert!(loaded_b.matches(&rec2.target_path, &rec2.swap_path, Some((33, 44))));
            let rec3 = VerifiedDisplacedSwapRecord {
                target_path: work.join("t3.md").display().to_string(),
                swap_path: work.join(".t3.md.swap-3").display().to_string(),
                staging_dev_ino: None,
                observed_displaced_dev_ino: None,
                preimage_verified: false,
            };
            append_verified_displaced_swap_wal(&tx_dir, &rec3).unwrap();
            let (swaps_after, repair_after) =
                parse_verified_displaced_swaps_readonly(&tx_dir).unwrap();
            assert!(repair_after.is_none());
            assert!(swaps_after.matches(&rec1.target_path, &rec1.swap_path, Some((11, 22))));
            assert!(swaps_after.matches(&rec2.target_path, &rec2.swap_path, Some((33, 44))));
            assert!(swaps_after.matches(&rec3.target_path, &rec3.swap_path, None));
            assert!(
                !swaps_after.matches(&rec3.target_path, &rec3.swap_path, Some((55, 66))),
                "R28 P1-06: recorded None staging_dev_ino MUST NOT wildcard-match concrete attempt!"
            );
        }

        // 2. R27 §3.8: Lone `displaced_verified.jsonl` in a `Cleaned` tx dir triggers terminal
        //    cleanup and is unlinked!
        {
            let tx_id = "r27-lone-sidecar-cleaned";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "7".repeat(64),
                pack_id: "p-r27-sidecar".to_string(),
                state: TxState::Cleaned,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            let wal = tx_dir.join(DISPLACED_VERIFIED_WAL_NAME);
            append_verified_displaced_swap_wal(
                &tx_dir,
                &VerifiedDisplacedSwapRecord {
                    target_path: work.join("old.md").display().to_string(),
                    swap_path: work.join(".old.md.swap-0").display().to_string(),
                    staging_dev_ino: Some((1, 2)),
                    observed_displaced_dev_ino: None,
                    preimage_verified: false,
                },
            )
            .unwrap();
            assert!(wal.exists());
            let rec = recover_incomplete_transactions(&const_home).unwrap();
            assert_eq!(rec, 1);
            assert!(
                !wal.exists(),
                "R27 §3.8: terminal cleanup MUST unlink lone displaced_verified.jsonl!"
            );
        }

        // 3. R27 §3.3 / R28 P0-04: Step 5 absent state target while backup exists (EVEN when
        //    `written_sha256` & `published_versions` are EMPTY because crash occurred before
        //    publication was recorded!) MUST fail closed preserving the state backup!
        {
            let tx_id = "r27-step5-absent-state";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let state_target = const_home.join("brain").join("state-absent-r27.json");
            let state_bak = rb_dir.join("state-0.bak");
            let orig_state = b"{\"orig\":true}\n";
            let orig_sha = sha256::hex_bytes(orig_state);
            fs::write(&state_bak, orig_state).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "8".repeat(64),
                pack_id: "p-r27-step5".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: vec![TxStateBackup {
                    target_path: state_target.display().to_string(),
                    backup_path: Some(state_bak.display().to_string()),
                    backup_sha256: Some(orig_sha),
                    written_sha256: None,
                    staging_dev_ino: None,
                    published_versions: Vec::new(),
                    deleted: false,
                }],
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            let err = recover_incomplete_transactions(&const_home)
                .expect_err("R27 §3.3: Step 5 absent state target MUST preserve backup and bail!");
            assert!(
                format!("{err:#}").contains("R26 §3.2"),
                "expected R26 §3.2 diagnostic on Step 5 absent state target, got: {err:#}"
            );
            assert!(
                state_bak.exists(),
                "state backup MUST remain intact on disk!"
            );
            let reloaded: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(reloaded.state, TxState::Applying);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 4. R27 §3.6: Receiver-side Dry Master suppression MUST check BOTH explicit stamped
        //    `conversation_id` AND native `session_id`, AND normalize uppercase `revision_sha256`!
        {
            let rx_home = root.join("rx_home");
            let rx_const = rx_home.join(".constant");
            let staged_dir = root.join("rx_staged");
            fs::create_dir_all(rx_const.join("snapshots")).unwrap();
            fs::create_dir_all(&staged_dir).unwrap();

            let dm_tomb_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": "dest-only-tomb-sess-r27",
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "conversation_id": "clean-stamped-conv-r27",
                            "source_sha256": "1".repeat(64)
                        }
                    }
                }
            }))
            .unwrap();
            let dm_tomb_sha = sha256::hex_bytes(&dm_tomb_bytes);
            let dm_tomb_path = staged_dir.join("dm-tomb.json");
            fs::write(&dm_tomb_path, &dm_tomb_bytes).unwrap();

            let dm_exist_bytes = serde_json::to_vec(&serde_json::json!({
                "session_id": "existing-clean-sess-r27",
                "metadata": { "extra": { "constant": { "schema": "constant/v2" } } }
            }))
            .unwrap();
            let dm_exist_sha_lc = sha256::hex_bytes(&dm_exist_bytes);
            let dm_exist_local = rx_const
                .join("snapshots")
                .join("existing-clean-sess-r27")
                .join("ch1.json");
            fs::create_dir_all(dm_exist_local.parent().unwrap()).unwrap();
            fs::write(&dm_exist_local, &dm_exist_bytes).unwrap();

            let paths = RuntimePaths {
                home: rx_home.clone(),
                claude_home: rx_home.join(".claude"),
                claude_global_json: rx_home.join(".claude.json"),
                codex_home: rx_home.join(".codex"),
                gemini_home: rx_home.join(".gemini"),
                antigravity_home: rx_home.join(".gemini").join("antigravity"),
                opencode_config_home: rx_home.join(".config").join("opencode"),
                agents_home: rx_home.join(".agents"),
                skills_hub: rx_home.join(".agents").join("skills"),
                constant_home: rx_const.clone(),
            };
            let manifest = BrainManifest {
                schema: crate::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
                pack_id: "p-r27-rx".to_string(),
                origin_id: "orig-r27".to_string(),
                created_at: "2026-12-17T00:00:00Z".to_string(),
                mode: PackMode::Full,
                base_receipt_sha256: None,
                target_destination_id: None,
                vault_generation: "gen-1".to_string(),
                sanitizer_version: "v1".to_string(),
                capture_receipt: CaptureReceiptSummary::default(),
                repos: Vec::new(),
                members: vec![
                    ArchiveMember {
                        artifact_id: "dm:tomb".to_string(),
                        kind: MemberKind::ConstantDryMaster,
                        tier: ArchiveTier::Core,
                        scope: ScopeKind::Global,
                        scope_id: "global".to_string(),
                        logical_path: "clean-stamped-conv-r27/ch1.json".to_string(),
                        revision_sha256: dm_tomb_sha,
                        base_revision_sha256: None,
                        plaintext_bytes: dm_tomb_bytes.len() as u64,
                        disposition: MemberDisposition::Included,
                        meta: BTreeMap::from([(
                            "conversation_id".to_string(),
                            "clean-stamped-conv-r27".to_string(),
                        )]),
                    },
                    ArchiveMember {
                        artifact_id: "dm:exist-upper".to_string(),
                        kind: MemberKind::ConstantDryMaster,
                        tier: ArchiveTier::Core,
                        scope: ScopeKind::Global,
                        scope_id: "global".to_string(),
                        logical_path: "existing-clean-sess-r27/ch1.json".to_string(),
                        revision_sha256: dm_exist_sha_lc.to_ascii_uppercase(),
                        base_revision_sha256: None,
                        plaintext_bytes: dm_exist_bytes.len() as u64,
                        disposition: MemberDisposition::Included,
                        meta: BTreeMap::new(),
                    },
                ],
                skill_links: Vec::new(),
                omissions: Vec::new(),
                reauth_checklist: Vec::new(),
            };
            crate::brain::archive::validate_manifest(&manifest).expect(
                "R28 §4: receiver fixture manifest MUST pass production validate_manifest!",
            );
            let mut staged = BTreeMap::new();
            staged.insert("dm:tomb".to_string(), dm_tomb_path);
            let mut existing = HashMap::new();
            existing.insert(dm_exist_sha_lc.clone(), dm_exist_local.clone());
            let tombstones = TombstoneIndex::from_entries(vec![TombstoneV1::new(
                TombstoneScope::Conversation,
                "dest-only-tomb-sess-r27".to_string(),
                Vec::new(),
                vec!["dest-only-tomb-sess-r27".to_string()],
                Vec::new(),
                Vec::new(),
                "dest-machine-r27".to_string(),
                1,
            )]);
            let mut journal = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: "r27-rx-tomb".to_string(),
                archive_sha256: "9".repeat(64),
                pack_id: "p-r27-rx".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            let applied = apply_dry_masters(
                &paths,
                &manifest,
                &staged,
                &tombstones,
                &existing,
                &mut journal,
            )
            .unwrap();
            assert_eq!(
                applied.suppressed, 1,
                "R27 §3.6: stamped conversation_id MUST NOT mask receiver-side session_id tombstone!"
            );
            assert_eq!(applied.installed, 0);
            assert_eq!(
                applied.already_present, 1,
                "R27 §3.6: uppercase revision_sha256 MUST match lowercase existing_by_sha!"
            );
            assert_eq!(
                applied.installed_by_sha.get(&dm_exist_sha_lc),
                Some(&dm_exist_local)
            );
            // R28 P1-03: Centralized receiver-side suppression (used by snapshot-free rename
            // fallback too!) MUST suppress a local Dry Master whose stamped `conversation_id` is
            // clean while its native `session_id` is tombstoned!
            assert!(
                is_dry_master_header_suppressed(
                    &tombstones,
                    Some(&sha256::hex_bytes(&dm_tomb_bytes)),
                    Some("clean-stamped-conv-r27"),
                    Some("dest-only-tomb-sess-r27"),
                    Some("clean-stamped-conv-r27"),
                    &[Some(&"1".repeat(64))],
                    None,
                ),
                "R28 P1-03: snapshot-free rename suppression MUST check native session_id!"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn r27_repeated_unpack_recovery_reused_rollback_swap_and_step1_late_preimage_drifted() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r27-rep-rec-step1-{}-{nanos}",
            std::process::id(),
        ));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        // 1. R27 §3.1 & §5 (Repeated unpack recovery + reused rollback swap):
        //    Rollback exchange already swapped `A` into `dest` (`staging_dev_ino`) and displaced
        //    `B` into `.swap-rb`, then crashed BEFORE unlinking `B`.
        //    Recovery #1 runs Step 0.5, persists `displaced_verified.jsonl` and unlinks `B`, then
        //    aborts BEFORE saving `TxState::RolledBack`! Independent `C` now occupies `.swap-rb`.
        //    Recovery #2 MUST preserve `C` at `.recovered-conflict-*`, keep `A` intact at `dest`
        //    (NEVER swapping `C` over `A`!), finish `RolledBack`, and remove `displaced_verified.jsonl`!
        {
            let tx_id = "r27-repeated-unpack-reused-rb-swap";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let dest = work.join("rep-unpack-rb.md");
            let swap_rb = work.join(".rep-unpack-rb.md.swap-r27-rb");
            let orig_a = b"RESTORED_A_UNPACK_R27_REPEATED";
            let failed_b = b"FAILED_B_UNPACK_R27_REPEATED";
            let indep_c = b"INDEPENDENT_C_REUSED_RB_SWAP_R27";
            fs::write(&dest, orig_a).unwrap();
            fs::write(&swap_rb, failed_b).unwrap();
            let a_st = fs::symlink_metadata(&dest).unwrap();
            let b_st = fs::symlink_metadata(&swap_rb).unwrap();
            let a_ino = (a_st.dev(), a_st.ino());
            let b_ino = (b_st.dev(), b_st.ino());
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "a".repeat(64),
                pack_id: "p-r27-rep".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![TxRollbackSwap {
                    target_path: dest.display().to_string(),
                    swap_path: swap_rb.display().to_string(),
                    staging_dev_ino: Some(a_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: Some(sha256::hex_bytes(failed_b)),
                    expected_displaced_dev_ino: Some(b_ino),
                    is_fallback_quarantine: Some(false),
                    direction: Some(SwapDirection::Rollback),
                    is_rollback_op: Some(true),
                    paired_swap_path: None,
                }],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.set(true);
            let err1 = recover_incomplete_transactions(&const_home)
                .expect_err("R27 §3.1: Recovery #1 must abort before saving RolledBack!");
            TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.set(false);
            assert!(
                format!("{err1:#}").contains("R27 §3.1"),
                "expected R27 §3.1 abort diagnostic, got: {err1:#}"
            );
            assert_eq!(fs::read(&dest).unwrap(), orig_a);
            assert!(
                !swap_rb.exists(),
                "Step 0.5 MUST have unlinked verified displaced B!"
            );
            let disp_wal = tx_dir.join(DISPLACED_VERIFIED_WAL_NAME);
            assert!(
                disp_wal.exists(),
                "R27 §3.1: Step 0.5 MUST persist displaced_verified.jsonl before unlinking B!"
            );

            // Independent C now occupies the vacated `.swap-r27-rb` pathname!
            fs::write(&swap_rb, indep_c).unwrap();
            let rec2 = recover_incomplete_transactions(&const_home)
                .expect("R27 §3.1: Recovery #2 MUST converge preserving C and keeping A!");
            assert_eq!(rec2, 1);
            assert_eq!(
                fs::read(&dest).unwrap(),
                orig_a,
                "R27 §3.1: Recovery #2 MUST NOT swap independent C over restored A!"
            );
            assert!(!swap_rb.exists());
            let conflict_p = work
                .join(".rep-unpack-rb.md.recovered-conflict-r27-repeated-unpack-reused-rb-swap");
            assert_eq!(
                fs::read(&conflict_p).unwrap(),
                indep_c,
                "R27 §3.1: independent C MUST be preserved at conflict path!"
            );
            assert!(
                !disp_wal.exists(),
                "R27 §3.8: converged recovery MUST unlink displaced_verified.jsonl!"
            );
            let reloaded: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(reloaded.state, TxState::RolledBack);
        }

        // 2. R27 §3.3: Step 1 late `PreimageDrifted` when `dest` disappears AFTER initial probe ->
        //    MUST fail closed with `"R27 §3.3"`, preserving backup `A` and `TxState::Applying`!
        {
            let tx_id = "r27-step1-late-preimage-drifted";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("step1-late-drift.md");
            let bak = rb_dir.join("op-00000.bak");
            let orig_a = b"ORIGINAL_A_LATE_DRIFT_R27";
            let prop_b = b"PROPOSED_B_LATE_DRIFT_R27";
            fs::write(&bak, orig_a).unwrap();
            fs::write(&dest, prop_b).unwrap();
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();
            let b_st = fs::symlink_metadata(&dest).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "b".repeat(64),
                pack_id: "p-r27-drift".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:late-drift".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: None,
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some((b_st.dev(), b_st.ino())),
                    staging_path: None,
                    swap_path: None,
                    in_progress: true,
                    completed: true,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            let dest_for_hook = dest.clone();
            TEST_STEP1_BEFORE_BACKUP_REPLACE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let _ = fs::remove_file(&dest_for_hook);
                }));
            });
            let err = recover_incomplete_transactions(&const_home)
                .expect_err("R27 §3.3: late disappearance during Step 1 replace MUST bail!");
            TEST_STEP1_BEFORE_BACKUP_REPLACE_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                format!("{err:#}").contains("R27 §3.3"),
                "expected R27 §3.3 diagnostic on late PreimageDrifted disappearance, got: {err:#}"
            );
            assert!(
                bak.exists(),
                "R27 §3.3: preimage backup A MUST survive late PreimageDrifted disappearance!"
            );
            let reloaded: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(reloaded.state, TxState::Applying);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 3. R27 §3.3: Single-observation `dest_has_verified_independent_live_file` classifies
        //    absent, symlink, transaction-owned, and genuine independent regular files accurately!
        {
            let p = work.join("single-obs-probe.md");
            let empty_j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: "r27-single-obs".to_string(),
                archive_sha256: "c".repeat(64),
                pack_id: "p-r27-so".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            assert!(!dest_has_verified_independent_live_file(&empty_j, &p).unwrap());
            let sym_tgt = work.join("single-obs-sym-target.md");
            fs::write(&sym_tgt, b"SYM_TARGET").unwrap();
            std::os::unix::fs::symlink(&sym_tgt, &p).unwrap();
            assert!(!dest_has_verified_independent_live_file(&empty_j, &p).unwrap());
            fs::remove_file(&p).unwrap();

            fs::write(&p, b"INDEP_LIVE_FILE_R27").unwrap();
            assert!(dest_has_verified_independent_live_file(&empty_j, &p).unwrap());

            let st = fs::symlink_metadata(&p).unwrap();
            let mut owned_j = empty_j;
            owned_j.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:so".to_string(),
                dest_path: p.display().to_string(),
                create_only: false,
                expected_preimage_sha256: None,
                expected_preimage_dev_ino: None,
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(b"INDEP_LIVE_FILE_R27"),
                backup_path: None,
                staging_dev_ino: Some((st.dev(), st.ino())),
                staging_path: None,
                swap_path: None,
                in_progress: true,
                completed: true,
                refused: false,
            });
            assert!(
                !dest_has_verified_independent_live_file(&owned_j, &p).unwrap(),
                "R27 §3.3: transaction-owned file MUST NOT be treated as independent live file!"
            );
        }

        // 4. R28 P0-04: Step 1 persistent non-regular destinations (BOTH directory AND symlink)
        //    with backup_path MUST fail closed preserving backup A AND
        //    `verify_dest_drifted_after_swap_conflict` MUST fail closed on absent/symlink dest!
        {
            let absent_p = work.join("vdd-absent.md");
            let vdd_abs_err =
                verify_dest_drifted_after_swap_conflict(&absent_p, None, &sha256::hex_bytes(b"B"))
                    .expect_err(
                        "R28 P0-04: absent dest must fail verify_dest_drifted_after_swap_conflict!",
                    );
            assert!(format!("{vdd_abs_err:#}").contains("R28 P0-04"));

            let sym_p = work.join("vdd-sym.md");
            let sym_tgt = work.join("vdd-sym-tgt.md");
            fs::write(&sym_tgt, b"SYM").unwrap();
            std::os::unix::fs::symlink(&sym_tgt, &sym_p).unwrap();
            let vdd_sym_err = verify_dest_drifted_after_swap_conflict(
                &sym_p,
                None,
                &sha256::hex_bytes(b"B"),
            )
            .expect_err(
                "R28 P0-04: symlink dest must fail verify_dest_drifted_after_swap_conflict!",
            );
            assert!(format!("{vdd_sym_err:#}").contains("R28 P0-04"));

            for (label, make_dir) in [("dir", true), ("symlink", false)] {
                let tx_id = format!("r28-step1-nonreg-{label}");
                let tx_dir = TransactionJournal::dir(&const_home, &tx_id);
                let rb_dir = tx_dir.join("rollback");
                fs::create_dir_all(&rb_dir).unwrap();
                let dest = work.join(format!("step1-nonreg-{label}"));
                if make_dir {
                    fs::create_dir_all(&dest).unwrap();
                } else {
                    std::os::unix::fs::symlink(&sym_tgt, &dest).unwrap();
                }
                let bak = rb_dir.join("op-00000.bak");
                let orig_a = b"ORIG_A_NONREG_STEP1_R28";
                fs::write(&bak, orig_a).unwrap();
                let j = TransactionJournal {
                    schema: TRANSACTION_SCHEMA.to_string(),
                    transfer_id: tx_id.clone(),
                    archive_sha256: "d".repeat(64),
                    pack_id: "p-r28-nonreg".to_string(),
                    state: TxState::Applying,
                    updated_at: "2026-12-17T00:00:00Z".to_string(),
                    bindings_backup_path: None,
                    state_backups: Vec::new(),
                    created_vault_snapshots: Vec::new(),
                    created_skill_links: Vec::new(),
                    added_trail_event_ids: Vec::new(),
                    added_tombstone_event_ids: Vec::new(),
                    quarantine_unlinks: Vec::new(),
                    rollback_swaps: Vec::new(),
                    pending_cleanup_dirs: Vec::new(),
                    engram_rollbacks: Vec::new(),
                    ops: vec![TxFileOp {
                        op_index: 0,
                        artifact_id: format!("core:nonreg-{label}"),
                        dest_path: dest.display().to_string(),
                        create_only: false,
                        expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                        expected_preimage_dev_ino: None,
                        original_mode: Some(0o600),
                        proposed_native_sha256: sha256::hex_bytes(b"PROP_B"),
                        backup_path: Some(bak.display().to_string()),
                        staging_dev_ino: Some((123, 456)),
                        staging_path: None,
                        swap_path: None,
                        in_progress: true,
                        completed: true,
                        refused: false,
                    }],
                };
                fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
                let err = recover_incomplete_transactions(&const_home).expect_err(
                    "R28 P0-04: persistent non-regular dest MUST preserve backup A and bail!",
                );
                assert!(
                    format!("{err:#}").contains("R28 P0-04"),
                    "expected R28 P0-04 diagnostic for {label}, got: {err:#}"
                );
                assert!(
                    bak.exists(),
                    "backup A MUST survive non-regular dest ({label})!"
                );
                let reloaded: TransactionJournal =
                    serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap())
                        .unwrap();
                assert_eq!(reloaded.state, TxState::Applying);
                fs::remove_dir_all(&tx_dir).unwrap();
            }
        }

        // 5. R28 P0-05: Step 5 `deleted_and_absent` where a directory occupies `target` before
        //    `publish_atomic_no_replace_with_owner_and_staging_wal` MUST fail closed with
        //    `"R28 P0-05"` preserving the state backup!
        {
            let tx_id = "r28-step5-deleted-occupied-dir";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            fs::create_dir_all(const_home.join("brain")).unwrap();
            let state_target = const_home.join("brain").join("state-del-occ-r28.json");
            let state_bak = rb_dir.join("state-0.bak");
            let orig_state = b"{\"orig_del\":true}\n";
            let orig_sha = sha256::hex_bytes(orig_state);
            fs::write(&state_bak, orig_state).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "e".repeat(64),
                pack_id: "p-r28-del-occ".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: vec![TxStateBackup {
                    target_path: state_target.display().to_string(),
                    backup_path: Some(state_bak.display().to_string()),
                    backup_sha256: Some(orig_sha),
                    written_sha256: None,
                    staging_dev_ino: None,
                    published_versions: Vec::new(),
                    deleted: true,
                }],
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            let st_for_hook = state_target.clone();
            TEST_STEP5_BEFORE_NO_REPLACE_RESTORE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let _ = fs::create_dir_all(&st_for_hook);
                }));
            });
            let err = recover_incomplete_transactions(&const_home).expect_err(
                "R28 P0-05: occupied directory during Step 5 no-replace restore MUST bail!",
            );
            TEST_STEP5_BEFORE_NO_REPLACE_RESTORE_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                format!("{err:#}").contains("R28 P0-05"),
                "expected R28 P0-05 diagnostic, got: {err:#}"
            );
            assert!(
                state_bak.exists(),
                "R28 P0-05: state backup MUST survive failed no-replace restore!"
            );
            let reloaded: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(reloaded.state, TxState::Applying);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn r29_unpack_audit_closure_controls() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r29-unpack-closure-{}-{nanos}",
            std::process::id(),
        ));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        // 1. R29 Control #2b (P0-A): `UnexpectedDisplaced` same-inode alias AND conflict
        //    preservation in unpack recovery MUST persist `displaced_verified.jsonl` BEFORE
        //    vacating `swap_path`!
        {
            let tx_id = "r29-p0a-unexpected-alias-disp";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("r29-alias-dest.md");
            let swap_p = work.join(".r29-alias-dest.md.swap-r29-alias");
            let bak = rb_dir.join("op-0.bak");
            let orig_a = b"ORIG_A_R29_ALIAS";
            let prop_b = b"PROP_B_R29_ALIAS";
            let indep_c = b"UNEXPECTED_C_SHARED_INODE_R29";
            fs::write(&bak, orig_a).unwrap();
            fs::write(&dest, indep_c).unwrap();
            fs::hard_link(&dest, &swap_p).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "a".repeat(64),
                pack_id: "p-r29-alias".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r29-alias".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: Some((555, 666)),
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some((777, 888)),
                    staging_path: None,
                    swap_path: Some(swap_p.display().to_string()),
                    in_progress: true,
                    completed: false,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.set(true);
            let sim_err = recover_incomplete_transactions(&const_home)
                .expect_err("simulated crash before RolledBack save");
            TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.set(false);
            assert!(
                format!("{sim_err:#}").contains("R27 §3.1"),
                "expected simulated crash before RolledBack save, got: {sim_err:#}"
            );
            assert!(!swap_p.exists(), "shared-inode alias must be unlinked");
            assert_eq!(fs::read(&dest).unwrap(), indep_c);
            let loaded = load_verified_displaced_swaps(&tx_dir).unwrap();
            assert!(
                loaded.matches(
                    &dest.display().to_string(),
                    &swap_p.display().to_string(),
                    Some((777, 888)),
                ),
                "R29 P0-A: same-inode UnexpectedDisplaced alias unlink MUST persist displaced_verified.jsonl!"
            );

            // (1b) Late alias creation directly into `reconcile_swap_sibling_during_rollback`
            //      (bypassing preliminary `reconcile_all_hardlink_aliases`) AND non-exchange
            //      conflict preservation MUST BOTH persist `displaced_verified.jsonl` AND update
            //      the live in-memory `VerifiedDisplacedSwaps` cache!
            let dest_late = work.join("r29-late-alias.md");
            let swap_late = work.join(".r29-late-alias.md.swap-r29-late");
            let late_c = b"LATE_ALIAS_SHARED_C_R29_P0A";
            fs::write(&dest_late, late_c).unwrap();
            fs::hard_link(&dest_late, &swap_late).unwrap();
            let mut live_j = j.clone();
            let tracked = std::cell::RefCell::new(VerifiedDisplacedSwaps::default());
            let reconciled_late = reconcile_swap_sibling_during_rollback(
                &mut live_j,
                &const_home,
                &dest_late,
                &swap_late,
                Some((701, 702)),
                &sha256::hex_bytes(prop_b),
                Some(&sha256::hex_bytes(orig_a)),
                Some((555, 666)),
                Some(0o600),
                false,
                true,
                false,
                false,
                Some(&tracked),
            )
            .unwrap();
            assert!(reconciled_late);
            assert!(!swap_late.exists());
            assert_eq!(fs::read(&dest_late).unwrap(), late_c);
            assert!(
                tracked.borrow().matches(
                    &dest_late.display().to_string(),
                    &swap_late.display().to_string(),
                    Some((701, 702)),
                ),
                "R29 P0-A: late alias cleanup must update live in-memory disposition view!"
            );
            assert!(
                load_verified_displaced_swaps(&tx_dir).unwrap().matches(
                    &dest_late.display().to_string(),
                    &swap_late.display().to_string(),
                    Some((701, 702)),
                ),
                "R29 P0-A: late alias cleanup must persist displaced_verified.jsonl!"
            );

            let dest_conf = work.join("r29-late-conf.md");
            let swap_conf = work.join(".r29-late-conf.md.swap-r29-conf");
            let conf_c = b"UNEXPECTED_CONFLICT_C_R29_P0A";
            fs::write(&dest_conf, orig_a).unwrap();
            fs::write(&swap_conf, conf_c).unwrap();
            let reconciled_conf = reconcile_swap_sibling_during_rollback(
                &mut live_j,
                &const_home,
                &dest_conf,
                &swap_conf,
                Some((801, 802)),
                &sha256::hex_bytes(prop_b),
                Some(&sha256::hex_bytes(orig_a)),
                Some((555, 666)),
                Some(0o600),
                false,
                true,
                false,
                false,
                Some(&tracked),
            )
            .unwrap();
            assert!(!reconciled_conf);
            assert!(!swap_conf.exists());
            assert!(
                tracked.borrow().matches(
                    &dest_conf.display().to_string(),
                    &swap_conf.display().to_string(),
                    Some((801, 802)),
                ),
                "R29 P0-A: conflict preservation must update live in-memory disposition view!"
            );
            assert!(
                load_verified_displaced_swaps(&tx_dir).unwrap().matches(
                    &dest_conf.display().to_string(),
                    &swap_conf.display().to_string(),
                    Some((801, 802)),
                ),
                "R29 P0-A: conflict preservation must persist displaced_verified.jsonl!"
            );
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 2. R29 Control #3 (P0-C): Backup-backed `OpRefused` (`in_progress = false, completed =
        //    false, refused = true, backup_path = Some(bak)`) with ABSENT or DIRECTORY destination
        //    MUST fail closed preserving backup `A` and `TxState::Applying`!
        {
            for (label, create_dir) in [("absent", false), ("dir", true)] {
                let tx_id = format!("r29-p0c-refused-{label}");
                let tx_dir = TransactionJournal::dir(&const_home, &tx_id);
                let rb_dir = tx_dir.join("rollback");
                fs::create_dir_all(&rb_dir).unwrap();
                let dest = work.join(format!("r29-refused-{label}.md"));
                let bak = rb_dir.join("op-0.bak");
                let orig_a = b"ORIG_A_REFUSED_BACKUP_R29_P0C";
                fs::write(&bak, orig_a).unwrap();
                if create_dir {
                    fs::create_dir_all(&dest).unwrap();
                }
                let j = TransactionJournal {
                    schema: TRANSACTION_SCHEMA.to_string(),
                    transfer_id: tx_id.clone(),
                    archive_sha256: "b".repeat(64),
                    pack_id: format!("p-r29-refused-{label}"),
                    state: TxState::Applying,
                    updated_at: "2026-12-17T00:00:00Z".to_string(),
                    bindings_backup_path: None,
                    state_backups: Vec::new(),
                    created_vault_snapshots: Vec::new(),
                    created_skill_links: Vec::new(),
                    added_trail_event_ids: Vec::new(),
                    added_tombstone_event_ids: Vec::new(),
                    quarantine_unlinks: Vec::new(),
                    rollback_swaps: Vec::new(),
                    pending_cleanup_dirs: Vec::new(),
                    engram_rollbacks: Vec::new(),
                    ops: vec![TxFileOp {
                        op_index: 0,
                        artifact_id: format!("core:r29-refused-{label}"),
                        dest_path: dest.display().to_string(),
                        create_only: false,
                        expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                        expected_preimage_dev_ino: None,
                        original_mode: Some(0o600),
                        proposed_native_sha256: sha256::hex_bytes(b"PROP_B_REFUSED"),
                        backup_path: Some(bak.display().to_string()),
                        staging_dev_ino: Some((111, 222)),
                        staging_path: None,
                        swap_path: None,
                        in_progress: false,
                        completed: false,
                        refused: true,
                    }],
                };
                fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
                let err = recover_incomplete_transactions(&const_home).expect_err(
                    "R29 P0-C: backup-backed OpRefused with absent/non-regular dest MUST bail!",
                );
                assert!(
                    format!("{err:#}").contains("R29 P0-C"),
                    "expected R29 P0-C diagnostic for {label}, got: {err:#}"
                );
                assert!(
                    bak.exists(),
                    "R29 P0-C: backup A MUST survive for refused op ({label})!"
                );
                let reloaded: TransactionJournal =
                    serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap())
                        .unwrap();
                assert_eq!(reloaded.state, TxState::Applying);
                fs::remove_dir_all(&tx_dir).unwrap();
            }

            // (2b) R30 P0-01: Backup-backed `OpRefused` whose destination STILL holds positive
            //      transaction-ownership evidence (`staging_dev_ino` + `proposed_native_sha256`)
            //      MUST preserve BOTH destination untouched AND backup `A` intact!
            {
                let tx_id = "r30-p001-refused-positively-owned";
                let tx_dir = TransactionJournal::dir(&const_home, tx_id);
                let rb_dir = tx_dir.join("rollback");
                fs::create_dir_all(&rb_dir).unwrap();
                let dest = work.join("r30-refused-owned.md");
                let bak = rb_dir.join("op-0.bak");
                let orig_a = b"ORIG_A_REFUSED_OWNED_R30";
                let prop_b = b"PROP_B_REFUSED_OWNED_R30";
                fs::write(&bak, orig_a).unwrap();
                fs::write(&dest, prop_b).unwrap();
                let owned_id = stat_dev_ino_no_follow_strict(&dest).unwrap().unwrap();
                let j = TransactionJournal {
                    schema: TRANSACTION_SCHEMA.to_string(),
                    transfer_id: tx_id.to_string(),
                    archive_sha256: "b".repeat(64),
                    pack_id: "p-r30-refused-owned".to_string(),
                    state: TxState::Applying,
                    updated_at: "2026-12-17T00:00:00Z".to_string(),
                    bindings_backup_path: None,
                    state_backups: Vec::new(),
                    created_vault_snapshots: Vec::new(),
                    created_skill_links: Vec::new(),
                    added_trail_event_ids: Vec::new(),
                    added_tombstone_event_ids: Vec::new(),
                    quarantine_unlinks: Vec::new(),
                    rollback_swaps: Vec::new(),
                    pending_cleanup_dirs: Vec::new(),
                    engram_rollbacks: Vec::new(),
                    ops: vec![TxFileOp {
                        op_index: 0,
                        artifact_id: "core:r30-refused-owned".to_string(),
                        dest_path: dest.display().to_string(),
                        create_only: false,
                        expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                        expected_preimage_dev_ino: None,
                        original_mode: Some(0o600),
                        proposed_native_sha256: sha256::hex_bytes(prop_b),
                        backup_path: Some(bak.display().to_string()),
                        staging_dev_ino: Some(owned_id),
                        staging_path: None,
                        swap_path: None,
                        in_progress: false,
                        completed: false,
                        refused: true,
                    }],
                };
                fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
                let err = recover_incomplete_transactions(&const_home).expect_err(
                    "R30 P0-01: refused op with positively owned destination MUST fail closed preserving backup!",
                );
                assert!(
                    format!("{err:#}").contains("R30 P0-A")
                        || format!("{err:#}").contains("R29 P0-C"),
                    "expected R30 P0-A / R29 P0-C diagnostic, got: {err:#}"
                );
                assert!(bak.exists(), "R30 P0-01: backup A must survive!");
                assert_eq!(
                    fs::read(&dest).unwrap(),
                    prop_b,
                    "R30 P0-01: refused op must not clobber destination either!"
                );
                let reloaded: TransactionJournal =
                    serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap())
                        .unwrap();
                assert_eq!(reloaded.state, TxState::Applying);
                fs::remove_dir_all(&tx_dir).unwrap();
            }
        }

        // 3. R29 Control #4 (P0-D): Destination disappearing AFTER Step 6b hashing and BEFORE
        //    terminal `TxState::RolledBack` persistence MUST be caught by the final O(1) metadata
        //    pass, preserving backup `A` and `TxState::Applying`!
        {
            let tx_id = "r29-p0d-disappear-after-step6b-hash";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("r29-step6b-vanish.md");
            let bak = rb_dir.join("op-0.bak");
            let orig_a = b"ORIG_A_STEP6B_VANISH_R29_P0D";
            fs::write(&bak, orig_a).unwrap();
            fs::write(&dest, orig_a).unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "c".repeat(64),
                pack_id: "p-r29-step6b".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r29-step6b".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: None,
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(b"PROP_B_STEP6B"),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some((333, 444)),
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: true,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            let dest_for_hook = dest.clone();
            TEST_STEP6B_BEFORE_FINAL_STAT_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let _ = fs::remove_file(&dest_for_hook);
                }));
            });
            let err = recover_incomplete_transactions(&const_home).expect_err(
                "R29 P0-D: destination disappearing right before RolledBack save MUST bail!",
            );
            TEST_STEP6B_BEFORE_FINAL_STAT_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                format!("{err:#}").contains("R29 P0-D"),
                "expected R29 P0-D diagnostic, got: {err:#}"
            );
            assert!(
                bak.exists(),
                "R29 P0-D: backup A MUST remain intact on disk!"
            );
            let reloaded: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(reloaded.state, TxState::Applying);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 4. R29 Control #9a (P1-F): Reused staging identity `(target_path, staging_dev_ino)` with
        //    an earlier paired fallback quarantine record (`paired_swap_path = Some(old_swap)`)
        //    MUST NOT misclassify a later distinct swap attempt (`new_swap`) as non-exchange, so
        //    genuine displaced 3rd-party writer `C` at `new_swap` IS restored over staged `A`!
        {
            let tx_id = "r29-p1f-paired-fallback-reuse";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("r29-p1f-dest.md");
            let old_swap = work.join(".r29-p1f-dest.md.swap-old-fb");
            let old_quar = work.join(".r29-p1f-dest.md.quarantine-old-fb");
            let new_swap = work.join(".r29-p1f-dest.md.swap-new-exch");
            let bak = rb_dir.join("op-0.bak");
            let orig_a = b"ORIG_A_R29_P1F";
            let prop_b = b"PROP_B_R29_P1F";
            let disp_c = b"GENUINE_DISPLACED_C_R29_P1F";
            fs::write(&bak, orig_a).unwrap();
            fs::write(&dest, orig_a).unwrap();
            fs::write(&new_swap, disp_c).unwrap();
            let reused_stg_id = stat_dev_ino_no_follow_strict(&dest).unwrap().unwrap();
            let disp_c_id = stat_dev_ino_no_follow_strict(&new_swap).unwrap().unwrap();
            // R33/R34 P0-01: Record durable preimage-verified post-exchange observation matching
            // `expected_displaced_dev_ino == Some(disp_c_id)` (genuine in-place edit of displaced
            // preimage!) so strict swap-back of `disp_c` is authorized!
            append_verified_displaced_swap_wal(
                &tx_dir,
                &VerifiedDisplacedSwapRecord {
                    target_path: dest.display().to_string(),
                    swap_path: new_swap.display().to_string(),
                    staging_dev_ino: Some(reused_stg_id),
                    observed_displaced_dev_ino: Some(disp_c_id),
                    preimage_verified: true,
                },
            )
            .unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "d".repeat(64),
                pack_id: "p-r29-p1f".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![
                    TxRollbackSwap {
                        target_path: dest.display().to_string(),
                        swap_path: old_quar.display().to_string(),
                        staging_dev_ino: Some(reused_stg_id),
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: Some(sha256::hex_bytes(prop_b)),
                        expected_displaced_dev_ino: Some((101, 102)),
                        is_fallback_quarantine: Some(true),
                        direction: Some(SwapDirection::Rollback),
                        is_rollback_op: Some(true),
                        paired_swap_path: Some(old_swap.display().to_string()),
                    },
                    TxRollbackSwap {
                        target_path: dest.display().to_string(),
                        swap_path: new_swap.display().to_string(),
                        staging_dev_ino: Some(reused_stg_id),
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: Some(sha256::hex_bytes(prop_b)),
                        expected_displaced_dev_ino: Some(disp_c_id),
                        is_fallback_quarantine: Some(false),
                        direction: Some(SwapDirection::Rollback),
                        is_rollback_op: Some(true),
                        paired_swap_path: None,
                    },
                ],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r29-p1f".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: None,
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some((999, 1000)),
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: true,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            recover_incomplete_transactions(&const_home)
                .expect("R29 P1-F: genuine displaced C on new_swap must be restored cleanly!");
            assert_eq!(
                fs::read(&dest).unwrap(),
                disp_c,
                "R29 P1-F: earlier paired fallback quarantine on old_swap MUST NOT poison new_swap!"
            );
            assert!(!new_swap.exists());
            fs::remove_dir_all(&tx_dir).unwrap();

            // Negative control: occupant C at the PAIRED `old_swap` IS classified non-exchange and
            // preserved as `.recovered-conflict-*` while restored `A` stays untouched at `dest`!
            let tx_id_neg = "r29-p1f-paired-fallback-neg";
            let tx_dir_neg = TransactionJournal::dir(&const_home, tx_id_neg);
            let rb_dir_neg = tx_dir_neg.join("rollback");
            fs::create_dir_all(&rb_dir_neg).unwrap();
            let dest_neg = work.join("r29-p1f-neg-dest.md");
            let old_swap_neg = work.join(".r29-p1f-neg-dest.md.swap-old-fb");
            let old_quar_neg = work.join(".r29-p1f-neg-dest.md.quarantine-old-fb");
            let bak_neg = rb_dir_neg.join("op-0.bak");
            fs::write(&bak_neg, orig_a).unwrap();
            fs::write(&dest_neg, orig_a).unwrap();
            fs::write(&old_swap_neg, disp_c).unwrap();
            let stg_neg_id = stat_dev_ino_no_follow_strict(&dest_neg).unwrap().unwrap();
            let j_neg = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id_neg.to_string(),
                archive_sha256: "f".repeat(64),
                pack_id: "p-r29-p1f-neg".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: vec![
                    TxRollbackSwap {
                        target_path: dest_neg.display().to_string(),
                        swap_path: old_swap_neg.display().to_string(),
                        staging_dev_ino: Some(stg_neg_id),
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: Some(sha256::hex_bytes(prop_b)),
                        expected_displaced_dev_ino: Some((103, 104)),
                        is_fallback_quarantine: Some(false),
                        direction: Some(SwapDirection::Rollback),
                        is_rollback_op: Some(true),
                        paired_swap_path: None,
                    },
                    TxRollbackSwap {
                        target_path: dest_neg.display().to_string(),
                        swap_path: old_quar_neg.display().to_string(),
                        staging_dev_ino: Some(stg_neg_id),
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: Some(sha256::hex_bytes(prop_b)),
                        expected_displaced_dev_ino: Some((103, 104)),
                        is_fallback_quarantine: Some(true),
                        direction: Some(SwapDirection::Rollback),
                        is_rollback_op: Some(true),
                        paired_swap_path: Some(old_swap_neg.display().to_string()),
                    },
                ],
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r29-p1f-neg".to_string(),
                    dest_path: dest_neg.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: None,
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop_b),
                    backup_path: Some(bak_neg.display().to_string()),
                    staging_dev_ino: Some((999, 1001)),
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: true,
                    refused: false,
                }],
            };
            fs::write(
                tx_dir_neg.join("journal.json"),
                serde_json::to_vec(&j_neg).unwrap(),
            )
            .unwrap();
            recover_incomplete_transactions(&const_home)
                .expect("R29 P1-F neg: paired old_swap must be preserved as conflict!");
            assert_eq!(
                fs::read(&dest_neg).unwrap(),
                orig_a,
                "R29 P1-F neg: occupant at paired old_swap MUST NOT overwrite restored A!"
            );
            assert!(!old_swap_neg.exists());
            let conf_neg = work.join(format!(
                ".r29-p1f-neg-dest.md.recovered-conflict-{tx_id_neg}"
            ));
            assert_eq!(fs::read(&conf_neg).unwrap(), disp_c);
            fs::remove_dir_all(&tx_dir_neg).unwrap();
        }

        // 5. R30 Control #9 (P1-03): Destination whose OWN filename contains `.quarantine-`
        //    (`notes.quarantine-old.md`) MUST NOT misclassify its primary `.swap-<uuid>` as a
        //    fallback quarantine during production Step 1 rollback or fallback pairing!
        {
            let prim = work.join(format!(".notes.quarantine-old.md.swap-{}", Uuid::new_v4()));
            let fb_q = work.join(format!(
                ".notes.quarantine-old.md.quarantine-{}",
                Uuid::new_v4()
            ));
            assert!(
                !is_fallback_quarantine_sibling_name(&prim),
                "R30 P1-03: primary swap of notes.quarantine-old.md MUST NOT classify as fallback quarantine!"
            );
            assert!(
                is_fallback_quarantine_sibling_name(&fb_q),
                "R30 P1-03: terminal .quarantine-<uuid> sibling MUST classify as fallback quarantine!"
            );
            assert!(
                is_staging_swap_or_tmp_name(&prim) && !is_staging_swap_or_tmp_name(&fb_q),
                "R30 P1-03: staging vs fallback quarantine classification must agree!"
            );

            // Exercise REAL Step 1 rollback on a live file literally named `notes.quarantine-old.md`
            // (capturing emitted `TxJournalEvent::RollbackSwapRecorded` before RolledBack clears it):
            let tx_id = "r30-p103-quarantine-in-dest-name";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let qdest = work.join("notes.quarantine-old.md");
            let bak = rb_dir.join("op-0.bak");
            let orig_a = b"ORIG_A_NOTES_QUARANTINE_NAME_R30";
            let prop_b = b"PROP_B_NOTES_QUARANTINE_NAME_R30";
            fs::write(&bak, orig_a).unwrap();
            fs::write(&qdest, prop_b).unwrap();
            let b_id = stat_dev_ino_no_follow_strict(&qdest).unwrap().unwrap();
            let j = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "1".repeat(64),
                pack_id: "p-r30-qname".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r30-qname".to_string(),
                    dest_path: qdest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: None,
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some(b_id),
                    staging_path: None,
                    swap_path: None,
                    in_progress: false,
                    completed: true,
                    refused: false,
                }],
            };
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.set(true);
            let _ = recover_incomplete_transactions(&const_home)
                .expect_err("simulated crash right before RolledBack save");
            TEST_ABORT_UNPACK_BEFORE_ROLLED_BACK_SAVE_ONCE.set(false);
            assert_eq!(fs::read(&qdest).unwrap(), orig_a);
            let mut loaded_j: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            let ev_raw = fs::read_to_string(tx_dir.join("journal.events.jsonl")).unwrap();
            for line in ev_raw.lines().filter(|l| !l.trim().is_empty()) {
                let ev: TxJournalEvent = serde_json::from_str(line).unwrap();
                loaded_j.apply_event(&ev).unwrap();
            }
            assert!(
                !loaded_j.rollback_swaps.is_empty(),
                "Step 1 rollback must have recorded at least one TxRollbackSwap"
            );
            let primary_rec = loaded_j
                .rollback_swaps
                .iter()
                .find(|rs| !is_fallback_quarantine_sibling_name(Path::new(&rs.swap_path)))
                .expect("primary swap record must exist for notes.quarantine-old.md");
            assert_eq!(
                primary_rec.is_fallback_quarantine,
                Some(false),
                "R30 P1-03: primary swap for notes.quarantine-old.md MUST have is_fallback_quarantine == Some(false)!"
            );
            assert_eq!(primary_rec.paired_swap_path, None);
            for fb in loaded_j
                .rollback_swaps
                .iter()
                .filter(|rs| is_fallback_quarantine_sibling_name(Path::new(&rs.swap_path)))
            {
                assert_eq!(fb.is_fallback_quarantine, Some(true));
                assert_eq!(
                    fb.paired_swap_path.as_deref(),
                    Some(primary_rec.swap_path.as_str()),
                    "R30 P1-03: any fallback quarantine must pair explicitly with primary_rec.swap_path!"
                );
            }
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r29_receiver_normalization_restore_ancestry_and_rename_suppression_controls() {
        use crate::brain::archive::CaptureReceiptSummary;
        use crate::brain::tombstone::{TombstoneScope, TombstoneV1};
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r29-receiver-controls-{}-{nanos}",
            std::process::id(),
        ));
        let home = root.join("home");
        let const_home = home.join(".constant");
        let snaps_dir = const_home.join("snapshots");
        let staged_dir = root.join("staged");
        fs::create_dir_all(&snaps_dir).unwrap();
        fs::create_dir_all(&staged_dir).unwrap();

        let old_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }

        // 1. R29 Control #7a (P1-D): `decide_three_way` normalizes validated 64-hex SHA-256
        //    digests while preserving exact case for opaque non-digest identifiers!
        {
            let sha_a_lc = "a".repeat(64);
            let sha_a_uc = "A".repeat(64);
            let sha_b_lc = "b".repeat(64);
            let sha_b_uc = "B".repeat(64);
            let base = ArtifactBaseline {
                peer_id: "peer-r29".to_string(),
                artifact_id: "core:r29-case".to_string(),
                accepted_pack_id: "p0".to_string(),
                shared_portable_sha256: sha_a_lc.clone(),
                installed_native_sha256: sha_a_lc.clone(),
                transformation_version: "v1".to_string(),
                binding_revision: 1,
                state: "converged".to_string(),
                accepted_pack_created_at: "2026-12-16T00:00:00Z".to_string(),
                seen_revisions: vec![sha_a_lc.clone()],
            };
            assert_eq!(
                decide_three_way(
                    Some(&base),
                    Some(&sha_a_uc),
                    Some(&sha_a_lc),
                    &sha_a_uc,
                    Some("2026-12-17T00:00:00Z"),
                ),
                SyncDecision::NoOpConverged,
                "R29 P1-D: uppercase incoming SHA matching lowercase local SHA must converge!"
            );
            assert_eq!(
                decide_three_way(
                    Some(&base),
                    Some(&sha_a_uc),
                    Some(&sha_a_lc),
                    &sha_b_uc,
                    Some("2026-12-17T00:00:00Z"),
                ),
                SyncDecision::FastForward,
                "R29 P1-D: uppercase declared_base_sha matching lowercase baseline must fast-forward!"
            );
            assert_eq!(
                decide_three_way(
                    Some(&base),
                    Some(&sha_a_lc),
                    Some(&sha_b_lc),
                    &sha_a_uc,
                    Some("2026-12-17T00:00:00Z"),
                ),
                SyncDecision::KeepLocal,
                "R29 P1-D: uppercase incoming matching baseline/seen_revisions must keep local!"
            );
            // Opaque non-SHA identifiers keep exact case sensitivity:
            assert_eq!(
                decide_three_way(
                    None,
                    None,
                    Some("OpaqueIdA"),
                    "opaqueida",
                    Some("2026-12-17T00:00:00Z"),
                ),
                SyncDecision::ConflictPark,
                "R29 P1-D: opaque non-SHA identifiers MUST preserve exact case!"
            );
        }

        let paths = RuntimePaths {
            home: home.clone(),
            claude_home: home.join(".claude"),
            claude_global_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_home: home.join(".gemini"),
            antigravity_home: home.join(".gemini").join("antigravity"),
            opencode_config_home: home.join(".config").join("opencode"),
            agents_home: home.join(".agents"),
            skills_hub: home.join(".agents").join("skills"),
            constant_home: const_home.clone(),
        };

        // 2. R29 Control #7b (P1-D) + Control #8a (P1-E) + Control #8b (P1-03) through REAL
        //    `apply_trail_member` AND `build_local_evidence_index`:
        {
            // (a) Uppercase parent_node_ids & source_sha256 in legacy cross-runtime chapter:
            let c_upper = "conv-r29-upper";
            let src_ch1_lc = "a1b2c3d4".repeat(8);
            let src_ch2_lc = "e5f6a7b8".repeat(8);
            let ch1_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": c_upper,
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "conversation_id": c_upper,
                            "source_sha256": src_ch1_lc.to_ascii_uppercase()
                        }
                    }
                }
            }))
            .unwrap();
            let ch2_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": "legacy-hop-r29-upper",
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "source_sha256": src_ch2_lc.to_ascii_uppercase()
                        }
                    }
                }
            }))
            .unwrap();
            let ch1_sha = sha256::hex_bytes(&ch1_bytes);
            let ch2_sha = sha256::hex_bytes(&ch2_bytes);
            let ch1_path = snaps_dir.join(c_upper).join("ch1.json");
            let ch2_path = snaps_dir.join(c_upper).join("ch2.json");
            fs::create_dir_all(ch1_path.parent().unwrap()).unwrap();
            fs::write(&ch1_path, &ch1_bytes).unwrap();
            fs::write(&ch2_path, &ch2_bytes).unwrap();

            // (b) Restoration-only ancestry negative control (`conv-r29-rest-anc`):
            let c_rest = "conv-r29-rest-anc";
            let r1_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": c_rest,
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "conversation_id": c_rest,
                            "source_sha256": "3".repeat(64)
                        }
                    }
                }
            }))
            .unwrap();
            let r2_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": "legacy-from-restore-r29",
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "source_sha256": "4".repeat(64)
                        }
                    }
                }
            }))
            .unwrap();
            let r1_sha = sha256::hex_bytes(&r1_bytes);
            let r2_sha = sha256::hex_bytes(&r2_bytes);
            let r1_path = snaps_dir.join(c_rest).join("r1.json");
            let r2_path = snaps_dir.join(c_rest).join("r2.json");
            fs::create_dir_all(r1_path.parent().unwrap()).unwrap();
            fs::write(&r1_path, &r1_bytes).unwrap();
            fs::write(&r2_path, &r2_bytes).unwrap();

            let trail_rows = [
                // Uppercase-parent/source positive control:
                serde_json::json!({
                    "ts": 1700004001i64,
                    "conversation": c_upper,
                    "n": 1,
                    "handle": "h-upper",
                    "from": "claude",
                    "to": "claude",
                    "id": c_upper,
                    "source_id": c_upper,
                    "cwd": "/tmp/r29",
                    "mode": "record",
                    "volume_sha256": ch1_sha.to_ascii_uppercase(),
                    "snapshot": format!("snapshots/{c_upper}/ch1.json"),
                    "event_id": "ev-r29-upper-ch1"
                }),
                serde_json::json!({
                    "ts": 1700004002i64,
                    "conversation": c_upper,
                    "n": 2,
                    "handle": "h-upper",
                    "from": "codex",
                    "to": "codex",
                    "id": "legacy-hop-r29-upper",
                    "source_id": "legacy-hop-r29-upper",
                    "cwd": "/tmp/r29",
                    "mode": "record",
                    "volume_sha256": ch2_sha.to_ascii_uppercase(),
                    "source_sha256": src_ch2_lc.to_ascii_uppercase(),
                    "parent_node_ids": [ch1_sha.to_ascii_uppercase()],
                    "snapshot": format!("snapshots/{c_upper}/ch2.json"),
                    "event_id": "ev-r29-upper-ch2"
                }),
                // Restoration-only ancestry negative control:
                serde_json::json!({
                    "ts": 1700004010i64,
                    "conversation": c_rest,
                    "n": 1,
                    "handle": "h-rest",
                    "from": "claude",
                    "to": "codex",
                    "id": c_rest,
                    "source_id": c_rest,
                    "cwd": "/tmp/r29",
                    "mode": "restore",
                    "lineage_node_id": "node-rest-only-r29",
                    "volume_sha256": r1_sha,
                    "snapshot": format!("snapshots/{c_rest}/r1.json"),
                    "event_id": "ev-r29-rest-only"
                }),
                serde_json::json!({
                    "ts": 1700004011i64,
                    "conversation": c_rest,
                    "n": 2,
                    "handle": "h-rest",
                    "from": "claude",
                    "to": "codex",
                    "target_id": "legacy-from-restore-r29",
                    "source_id": c_rest,
                    "cwd": "/tmp/r29",
                    "mode": "carry",
                    "parent_node_ids": [r1_sha, "node-rest-only-r29"],
                    "event_id": "ev-r29-rest-carry"
                }),
                serde_json::json!({
                    "ts": 1700004012i64,
                    "conversation": c_rest,
                    "n": 3,
                    "handle": "h-rest",
                    "from": "codex",
                    "to": "codex",
                    "id": "legacy-from-restore-r29",
                    "source_id": "legacy-from-restore-r29",
                    "cwd": "/tmp/r29",
                    "mode": "record",
                    "volume_sha256": r2_sha,
                    "snapshot": format!("snapshots/{c_rest}/r2.json"),
                    "event_id": "ev-r29-rest-ch2"
                }),
            ];
            let trail_bytes = (trail_rows
                .iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n")
                .into_bytes();
            let trail_sha = sha256::hex_bytes(&trail_bytes);
            let trail_staged = staged_dir.join("trail.jsonl");
            fs::write(&trail_staged, &trail_bytes).unwrap();

            let mk_dm_member =
                |id: &str, conv: &str, lp: &str, sha: &str, len: usize| ArchiveMember {
                    artifact_id: id.to_string(),
                    kind: MemberKind::ConstantDryMaster,
                    tier: ArchiveTier::Core,
                    scope: ScopeKind::Global,
                    scope_id: "global".to_string(),
                    logical_path: lp.to_string(),
                    revision_sha256: sha.to_string(),
                    base_revision_sha256: None,
                    plaintext_bytes: len as u64,
                    disposition: MemberDisposition::Included,
                    meta: BTreeMap::from([("conversation_id".to_string(), conv.to_string())]),
                };
            let manifest = BrainManifest {
                schema: crate::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
                pack_id: "p-r29-trail".to_string(),
                origin_id: "orig-r29".to_string(),
                created_at: "2026-12-17T00:00:00Z".to_string(),
                mode: PackMode::Full,
                base_receipt_sha256: None,
                target_destination_id: None,
                vault_generation: "gen-1".to_string(),
                sanitizer_version: "v1".to_string(),
                capture_receipt: CaptureReceiptSummary::default(),
                repos: Vec::new(),
                members: vec![
                    mk_dm_member(
                        "dm:u1",
                        c_upper,
                        "conv-r29-upper/ch1.json",
                        &ch1_sha,
                        ch1_bytes.len(),
                    ),
                    mk_dm_member(
                        "dm:u2",
                        c_upper,
                        "conv-r29-upper/ch2.json",
                        &ch2_sha,
                        ch2_bytes.len(),
                    ),
                    mk_dm_member(
                        "dm:r1",
                        c_rest,
                        "conv-r29-rest-anc/r1.json",
                        &r1_sha,
                        r1_bytes.len(),
                    ),
                    mk_dm_member(
                        "dm:r2",
                        c_rest,
                        "conv-r29-rest-anc/r2.json",
                        &r2_sha,
                        r2_bytes.len(),
                    ),
                    ArchiveMember {
                        artifact_id: "vault/trail.jsonl".to_string(),
                        kind: MemberKind::ConstantTrailLedger,
                        tier: ArchiveTier::Core,
                        scope: ScopeKind::Global,
                        scope_id: "global".to_string(),
                        logical_path: "trail.jsonl".to_string(),
                        revision_sha256: trail_sha,
                        base_revision_sha256: None,
                        plaintext_bytes: trail_bytes.len() as u64,
                        disposition: MemberDisposition::Included,
                        meta: BTreeMap::new(),
                    },
                ],
                skill_links: Vec::new(),
                omissions: Vec::new(),
                reauth_checklist: Vec::new(),
            };
            crate::brain::archive::validate_manifest(&manifest).unwrap();
            let mut staged_files = BTreeMap::new();
            staged_files.insert("vault/trail.jsonl".to_string(), trail_staged);
            let mut all_local_volumes = HashMap::new();
            all_local_volumes.insert(ch1_sha.clone(), ch1_path);
            all_local_volumes.insert(ch2_sha.clone(), ch2_path);
            all_local_volumes.insert(r1_sha.clone(), r1_path);
            all_local_volumes.insert(r2_sha.clone(), r2_path);
            let all_local_shas: BTreeSet<String> = all_local_volumes.keys().cloned().collect();
            let installed_from_archive = all_local_volumes.clone();
            let mut journal = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: "r29-trail-apply".to_string(),
                archive_sha256: "e".repeat(64),
                pack_id: "p-r29-trail".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            let (added, skipped) = apply_trail_member(
                &paths,
                &manifest,
                &staged_files,
                &TombstoneIndex::default(),
                &all_local_volumes,
                &installed_from_archive,
                &all_local_shas,
                &mut journal,
            )
            .unwrap();
            let live_trail = fs::read_to_string(const_home.join("trail.jsonl")).unwrap();
            assert!(
                live_trail.contains("ev-r29-upper-ch1") && live_trail.contains("ev-r29-upper-ch2"),
                "R29 P1-D: uppercase parent_node_ids & source_sha256 MUST admit legacy cross-runtime chapter! added={added}, skipped={skipped}, trail={live_trail}"
            );
            assert!(
                live_trail.contains("ev-r29-rest-only"),
                "R29 P1-E: matched restore row stays retained as metadata"
            );
            assert!(
                !live_trail.contains("ev-r29-rest-carry"),
                "R29 P1-E: projection-only restore row MUST NOT seed verified_conv_volumes to ground carry!"
            );
            assert!(
                !live_trail.contains("ev-r29-rest-ch2"),
                "R29 P1-E: ungrounded restore->carry chain MUST NOT authorize legacy ch2!"
            );
            assert_eq!(
                skipped, 2,
                "expected carry + legacy ch2 from restore-only chain to be skipped"
            );

            // Check `build_local_evidence_index` normalizes uppercase header `source_sha256` AND
            // accepts uppercase/lowercase query digests on the surviving head chapter (`ch2`, n=2)!
            let ev_idx =
                build_local_evidence_index(&const_home, &TombstoneIndex::default()).unwrap();
            assert!(
                ev_idx.has_evidence_for("h-upper", 2, &src_ch2_lc, None),
                "R29 P1-D: LocalEvidenceIndex must normalize uppercase header source_sha256 for lowercase lookup!"
            );
            assert!(
                ev_idx.has_evidence_for("h-upper", 2, &src_ch2_lc.to_ascii_uppercase(), None),
                "R29 P1-D: LocalEvidenceIndex must normalize uppercase lookup query!"
            );

            // (c) Full snapshot-free `rename` native-session suppression through REAL `apply_trail_member`!
            let c_ren = "conv-r29-ren-clean";
            let ren_dm_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": "tombstoned-native-sess-r29",
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "conversation_id": c_ren,
                            "source_sha256": "5".repeat(64)
                        }
                    }
                }
            }))
            .unwrap();
            let ren_dm_sha = sha256::hex_bytes(&ren_dm_bytes);
            let ren_dm_path = snaps_dir.join(c_ren).join("ch1.json");
            fs::create_dir_all(ren_dm_path.parent().unwrap()).unwrap();
            fs::write(&ren_dm_path, &ren_dm_bytes).unwrap();
            let ren_trail_bytes = format!(
                "{}\n",
                serde_json::json!({
                    "ts": 1700004099i64,
                    "conversation": c_ren,
                    "n": 1,
                    "handle": "h-ren",
                    "from": "claude",
                    "to": "claude",
                    "id": c_ren,
                    "cwd": "/tmp/r29",
                    "mode": "rename",
                    "name": "Renamed Title R29",
                    "event_id": "ev-r29-ren-sup"
                })
            )
            .into_bytes();
            let ren_trail_sha = sha256::hex_bytes(&ren_trail_bytes);
            let ren_trail_staged = staged_dir.join("ren-trail.jsonl");
            fs::write(&ren_trail_staged, &ren_trail_bytes).unwrap();
            let ren_manifest = BrainManifest {
                schema: crate::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
                pack_id: "p-r29-ren".to_string(),
                origin_id: "orig-r29".to_string(),
                created_at: "2026-12-17T00:00:00Z".to_string(),
                mode: PackMode::WithoutSnapshots,
                base_receipt_sha256: None,
                target_destination_id: None,
                vault_generation: "gen-1".to_string(),
                sanitizer_version: "v1".to_string(),
                capture_receipt: CaptureReceiptSummary::default(),
                repos: Vec::new(),
                members: vec![ArchiveMember {
                    artifact_id: "vault/trail.jsonl".to_string(),
                    kind: MemberKind::ConstantTrailLedger,
                    tier: ArchiveTier::Core,
                    scope: ScopeKind::Global,
                    scope_id: "global".to_string(),
                    logical_path: "trail.jsonl".to_string(),
                    revision_sha256: ren_trail_sha,
                    base_revision_sha256: None,
                    plaintext_bytes: ren_trail_bytes.len() as u64,
                    disposition: MemberDisposition::Included,
                    meta: BTreeMap::new(),
                }],
                skill_links: Vec::new(),
                omissions: Vec::new(),
                reauth_checklist: Vec::new(),
            };
            let mut ren_staged = BTreeMap::new();
            ren_staged.insert("vault/trail.jsonl".to_string(), ren_trail_staged);
            let mut ren_local_vols = HashMap::new();
            ren_local_vols.insert(ren_dm_sha.clone(), ren_dm_path);
            let ren_local_shas: BTreeSet<String> = ren_local_vols.keys().cloned().collect();
            let ren_tombstones = TombstoneIndex::from_entries(vec![TombstoneV1::new(
                TombstoneScope::Conversation,
                "tombstoned-native-sess-r29".to_string(),
                Vec::new(),
                vec!["tombstoned-native-sess-r29".to_string()],
                Vec::new(),
                Vec::new(),
                "dest-r29".to_string(),
                1,
            )]);
            let (ren_added, ren_skipped) = apply_trail_member(
                &paths,
                &ren_manifest,
                &ren_staged,
                &ren_tombstones,
                &ren_local_vols,
                &HashMap::new(),
                &ren_local_shas,
                &mut journal,
            )
            .unwrap();
            assert_eq!(
                (ren_added, ren_skipped),
                (0, 1),
                "R29 Control #8b (P1-03): snapshot-free rename row MUST be suppressed when its only local Dry Master's native session_id is tombstoned!"
            );

            // (d) R30 Control #7 (P1-04): Mixed-case lineage-head selection, uppercase
            //     `volume_sha256` repository attribution (`trail::repo_binding_hint_for_snapshot`),
            //     repo-scoped `LocalEvidenceIndex`, AND regressing baseline canonicalization!
            let mut bl_store = ArtifactBaselinesStore::default();
            let old_uc = "abcdef01".repeat(8).to_ascii_uppercase();
            let old_lc = old_uc.to_ascii_lowercase();
            bl_store.entries.insert(
                ArtifactBaselinesStore::key("peer-r30", "art-r30"),
                ArtifactBaseline {
                    peer_id: "peer-r30".to_string(),
                    artifact_id: "art-r30".to_string(),
                    accepted_pack_id: "p-new".to_string(),
                    shared_portable_sha256: old_uc.clone(),
                    installed_native_sha256: old_uc.clone(),
                    transformation_version: "v1".to_string(),
                    binding_revision: 1,
                    state: "converged".to_string(),
                    accepted_pack_created_at: "2026-12-17T00:00:00Z".to_string(),
                    seen_revisions: vec![old_uc.clone()],
                },
            );
            // Regressing update (older timestamp) MUST still canonicalize preserved accepted SHAs!
            bl_store.upsert(ArtifactBaseline {
                peer_id: "peer-r30".to_string(),
                artifact_id: "art-r30".to_string(),
                accepted_pack_id: "p-older".to_string(),
                shared_portable_sha256: "fedcba98".repeat(8).to_ascii_uppercase(),
                installed_native_sha256: "fedcba98".repeat(8).to_ascii_uppercase(),
                transformation_version: "v1".to_string(),
                binding_revision: 1,
                state: "converged".to_string(),
                accepted_pack_created_at: "2026-12-15T00:00:00Z".to_string(),
                seen_revisions: Vec::new(),
            });
            let preserved_bl = bl_store.get("peer-r30", "art-r30").unwrap();
            assert_eq!(
                preserved_bl.shared_portable_sha256, old_lc,
                "R30 P1-04: regressing baseline update must canonicalize preserved shared_portable_sha256!"
            );
            assert_eq!(
                preserved_bl.installed_native_sha256, old_lc,
                "R30 P1-04: regressing baseline update must canonicalize preserved installed_native_sha256!"
            );

            // Mixed-case lineage-head selection & uppercase volume_sha256 repo attribution:
            let c_repo = "conv-r30-mixed-repo";
            let repo_src1 = "1122aabb".repeat(8);
            let repo_src2 = "3344ccdd".repeat(8);
            let rm1_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": c_repo,
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "conversation_id": c_repo,
                            "source_sha256": repo_src1
                        }
                    }
                }
            }))
            .unwrap();
            let rm2_bytes = serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": c_repo,
                    "extra": {
                        "constant": {
                            "schema": "constant/v2",
                            "conversation_id": c_repo,
                            "source_sha256": repo_src2.to_ascii_uppercase()
                        }
                    }
                }
            }))
            .unwrap();
            let rm1_sha = sha256::hex_bytes(&rm1_bytes);
            let rm2_sha = sha256::hex_bytes(&rm2_bytes);
            let rm1_path = snaps_dir.join(c_repo).join("ch1.json");
            let rm2_path = snaps_dir.join(c_repo).join("ch2.json");
            fs::create_dir_all(rm1_path.parent().unwrap()).unwrap();
            fs::write(&rm1_path, &rm1_bytes).unwrap();
            fs::write(&rm2_path, &rm2_bytes).unwrap();
            let mut existing_trail =
                fs::read_to_string(const_home.join("trail.jsonl")).unwrap_or_default();
            // Chapter 1 uses lowercase 64-hex `lineage_node_id`; Chapter 2 supersedes it via
            // UPPERCASE `parent_node_ids` AND records UPPERCASE `volume_sha256` with `repo_key`!
            existing_trail.push_str(&format!(
                "{}\n{}\n",
                serde_json::json!({
                    "ts": 1700005001i64,
                    "conversation": c_repo,
                    "n": 1,
                    "handle": "h-r30-repo",
                    "from": "claude",
                    "to": "claude",
                    "id": c_repo,
                    "cwd": "/tmp/r30-repo",
                    "mode": "record",
                    "origin_id": "orig-a",
                    "lineage_node_id": rm1_sha,
                    "volume_sha256": rm1_sha,
                    "repo_key": "git:r30-repo",
                    "snapshot": rm1_path.display().to_string(),
                    "event_id": "ev-r30-repo-ch1"
                }),
                serde_json::json!({
                    "ts": 1700005002i64,
                    "conversation": c_repo,
                    "n": 2,
                    "handle": "h-r30-repo",
                    "from": "claude",
                    "to": "claude",
                    "id": c_repo,
                    "cwd": "/tmp/r30-repo",
                    "mode": "record",
                    "origin_id": "orig-b",
                    "lineage_node_id": rm2_sha.to_ascii_uppercase(),
                    "parent_node_ids": [rm1_sha.to_ascii_uppercase()],
                    "volume_sha256": rm2_sha.to_ascii_uppercase(),
                    "repo_key": "git:r30-repo",
                    "snapshot": rm2_path.display().to_string(),
                    "event_id": "ev-r30-repo-ch2"
                })
            ));
            fs::write(const_home.join("trail.jsonl"), existing_trail).unwrap();

            let heads = trail::snapshot_heads_for_conversation(c_repo);
            assert_eq!(
                heads.len(),
                1,
                "R30 P1-04: uppercase parent_node_id MUST supersede lowercase lineage_node_id across origins! heads={heads:?}"
            );
            assert_eq!(heads[0].chapter, 2);

            let binding_hint = trail::repo_binding_hint_for_snapshot(c_repo, &rm2_path);
            assert_eq!(
                binding_hint.as_ref().map(|(rk, _)| rk.as_str()),
                Some("git:r30-repo"),
                "R30 P1-04: uppercase recorded volume_sha256 MUST still resolve repo_binding_hint!"
            );

            let ev_repo =
                build_local_evidence_index(&const_home, &TombstoneIndex::default()).unwrap();
            assert!(
                ev_repo.has_evidence_for("h-r30-repo", 2, &repo_src2, Some("git:r30-repo")),
                "R30 P1-04: repo-scoped LocalEvidenceIndex must succeed for surviving head with uppercase volume_sha256!"
            );
            assert!(
                !ev_repo.has_evidence_for("h-r30-repo", 1, &repo_src1, Some("git:r30-repo")),
                "R30 P1-04: superseded ch1 MUST NOT qualify as surviving head evidence!"
            );
            assert!(
                !ev_repo.has_evidence_for("h-r30-repo", 2, &repo_src2, Some("git:other-repo")),
                "R30 P1-04: wrong repo_key MUST be rejected!"
            );
        }

        let _ = fs::remove_dir_all(&root);
        unsafe {
            match old_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
    }

    #[test]
    fn r31_unpack_refused_swap_quarantine_fallback_and_mixed_case_controls() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r31-unpack-controls-{}-{nanos}",
            std::process::id(),
        ));
        let home = root.join("home");
        let const_home = home.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let old_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }

        // 1. R31 P0-A: Refused backup-backed op WITH a real recorded `swap_path` occupied by an
        //    unrelated file `C` while `dest` holds transaction-owned `B` (`staging_dev_ino`):
        //    Step 1 MUST fail closed BEFORE reconciling `op.swap_path`, preserving `dest` (`B`),
        //    `swap_path` (`C`), AND `backup_path` (`A`), and keeping the journal `Applying`!
        #[cfg(unix)]
        {
            let tx_id = "r31-p0a-refused-with-swap";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("r31-p0a-dest.md");
            let swap_p = work.join(".r31-p0a-dest.md.swap-r31-p0a");
            let bak_p = rb_dir.join("op-0.bak");
            let orig_a = b"ORIG_BACKUP_A_R31_P0A";
            let prop_b = b"TX_OWNED_STAGED_B_R31_P0A";
            let unrel_c = b"UNRELATED_SWAP_OCCUPANT_C_R31_P0A";
            fs::write(&bak_p, orig_a).unwrap();
            fs::write(&dest, prop_b).unwrap();
            fs::write(&swap_p, unrel_c).unwrap();
            let b_id = stat_dev_ino_no_follow_strict(&dest).unwrap().unwrap();
            let c_id = stat_dev_ino_no_follow_strict(&swap_p).unwrap().unwrap();
            let journal = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "a".repeat(64),
                pack_id: "p-r31-p0a".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r31-p0a".to_string(),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: Some((11, 22)),
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop_b),
                    backup_path: Some(bak_p.display().to_string()),
                    staging_dev_ino: Some(b_id),
                    staging_path: None,
                    swap_path: Some(swap_p.display().to_string()),
                    in_progress: true,
                    refused: true,
                    completed: false,
                }],
            };
            fs::write(
                tx_dir.join("journal.json"),
                serde_json::to_vec(&journal).unwrap(),
            )
            .unwrap();

            let err = recover_incomplete_transactions(&const_home)
                .expect_err("R31 P0-A: refused op with tx-owned dest and swap occupant MUST bail!");
            assert!(
                format!("{err:#}").contains("R30 P0-A"),
                "expected R30 P0-A early refusal, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                prop_b,
                "R31 P0-A: dest MUST still hold B (Step 1 must NOT swap unrelated C into dest!)"
            );
            assert_eq!(stat_dev_ino_no_follow_strict(&dest).unwrap(), Some(b_id));
            assert_eq!(
                fs::read(&swap_p).unwrap(),
                unrel_c,
                "R31 P0-A: unrelated C at swap_path MUST stay preserved untouched!"
            );
            assert_eq!(stat_dev_ino_no_follow_strict(&swap_p).unwrap(), Some(c_id));
            assert_eq!(
                fs::read(&bak_p).unwrap(),
                orig_a,
                "R31 P0-A: backup A MUST survive intact!"
            );
            let persisted: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(persisted.state, TxState::Applying);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 2. R31 P0-B / R32 P0-01: Persisted `.rm-*` quarantine intents on restart:
        //    (a) Confirmed failed detach (`QuarantineDetachState::Failed`) with unrelated occupant
        //        `OCC` at `q_path` on BOTH vacant and occupied targets MUST recover cleanly without
        //        wedging AND without promoting `OCC` into vacant target;
        //    (b) Ambiguous crash (`detach_state: None`, no outcome event) with unmatched-inode `OCC`
        //        at `q_path` on BOTH vacant and occupied targets MUST preserve `OCC` untouched
        //        without promoting it into vacant target;
        //    (c) Confirmed completed detach (`QuarantineDetachState::Detached` with pinned
        //        `detached_dev_ino`) with displaced mismatched-inode `D` and vacant target DOES
        //        restore `D` cleanly!
        #[cfg(unix)]
        {
            // (a) Confirmed failed detach (`state: Failed`) via real `journal.events.jsonl`:
            let tx_a = "r31-p0b-detach-failed";
            let tx_dir_a = TransactionJournal::dir(&const_home, tx_a);
            fs::create_dir_all(&tx_dir_a).unwrap();
            let t_vac = work.join("r31-p0b-vacant.md");
            let q_vac = work.join(".r31-p0b-vacant.md.rm-failed-vac");
            let occ_vac = b"INDEPENDENT_OCC_VACANT_R31_P0B";
            fs::write(&q_vac, occ_vac).unwrap();
            let t_occ = work.join("r31-p0b-occupied.md");
            let q_occ = work.join(".r31-p0b-occupied.md.rm-failed-occ");
            let live_occ = b"LIVE_TARGET_OCCUPIED_R31_P0B";
            let occ_occ = b"INDEPENDENT_OCC_OCCUPIED_R31_P0B";
            fs::write(&t_occ, live_occ).unwrap();
            fs::write(&q_occ, occ_occ).unwrap();

            let mut j_a = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_a.to_string(),
                archive_sha256: "b".repeat(64),
                pack_id: "p-r31-p0b-a".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(
                tx_dir_a.join("journal.json"),
                serde_json::to_vec(&j_a).unwrap(),
            )
            .unwrap();
            for (tp, qp) in [(&t_vac, &q_vac), (&t_occ, &q_occ)] {
                j_a.append_event(
                    &const_home,
                    TxJournalEvent::QuarantineUnlinkIntent(TxQuarantineUnlink {
                        target_path: tp.display().to_string(),
                        quarantine_path: qp.display().to_string(),
                        expected_dev_ino: (777_001, 777_002),
                        expected_sha256: Some(sha256::hex_bytes(b"EXPECTED_OWNED_FILE")),
                        is_symlink: Some(false),
                        detach_state: None,
                        detached_dev_ino: None,
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                        expected_symlink_target_sha256: None,
                    }),
                )
                .unwrap();
                j_a.append_event(
                    &const_home,
                    TxJournalEvent::QuarantineDetachOutcome {
                        target_path: tp.display().to_string(),
                        quarantine_path: qp.display().to_string(),
                        expected_dev_ino: (777_001, 777_002),
                        state: QuarantineDetachState::Failed,
                        detached_dev_ino: None,
                    },
                )
                .unwrap();
            }
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(
                !t_vac.exists(),
                "R31 P0-B: confirmed-failed detach MUST NOT promote unrelated occupant into vacant target!"
            );
            assert_eq!(fs::read(&q_vac).unwrap(), occ_vac);
            assert_eq!(fs::read(&t_occ).unwrap(), live_occ);
            assert_eq!(fs::read(&q_occ).unwrap(), occ_occ);
            fs::remove_dir_all(&tx_dir_a).unwrap();

            // (b) Ambiguous crash (`detach_state: None`) with unmatched-inode occupant:
            let tx_b = "r31-p0b-detach-ambiguous";
            let tx_dir_b = TransactionJournal::dir(&const_home, tx_b);
            fs::create_dir_all(&tx_dir_b).unwrap();
            let t_amb_vac = work.join("r31-p0b-amb-vacant.md");
            let q_amb_vac = work.join(".r31-p0b-amb-vacant.md.rm-amb-vac");
            fs::write(&q_amb_vac, occ_vac).unwrap();
            let t_amb_occ = work.join("r31-p0b-amb-occupied.md");
            let q_amb_occ = work.join(".r31-p0b-amb-occupied.md.rm-amb-occ");
            fs::write(&t_amb_occ, live_occ).unwrap();
            fs::write(&q_amb_occ, occ_occ).unwrap();
            let j_b = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_b.to_string(),
                archive_sha256: "c".repeat(64),
                pack_id: "p-r31-p0b-b".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: vec![
                    TxQuarantineUnlink {
                        target_path: t_amb_vac.display().to_string(),
                        quarantine_path: q_amb_vac.display().to_string(),
                        expected_dev_ino: (777_003, 777_004),
                        expected_sha256: Some(sha256::hex_bytes(b"EXPECTED_OWNED_AMB")),
                        is_symlink: Some(false),
                        detach_state: None,
                        detached_dev_ino: None,
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                        expected_symlink_target_sha256: None,
                    },
                    TxQuarantineUnlink {
                        target_path: t_amb_occ.display().to_string(),
                        quarantine_path: q_amb_occ.display().to_string(),
                        expected_dev_ino: (777_005, 777_006),
                        expected_sha256: Some(sha256::hex_bytes(b"EXPECTED_OWNED_AMB")),
                        is_symlink: Some(false),
                        detach_state: None,
                        detached_dev_ino: None,
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                        expected_symlink_target_sha256: None,
                    },
                ],
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(
                tx_dir_b.join("journal.json"),
                serde_json::to_vec(&j_b).unwrap(),
            )
            .unwrap();
            let err_b = recover_incomplete_transactions(&const_home).expect_err(
                "R32 P0-04: ambiguous crash with unknown quarantine occupant MUST fail closed preserving WAL!",
            );
            assert!(
                format!("{err_b:#}").contains("R32 P0-04"),
                "expected R32 P0-04 fail-closed error, got: {err_b:#}"
            );
            assert!(
                !t_amb_vac.exists(),
                "R31 P0-B / R32 P0-04: ambiguous unmatched occupant MUST NOT be promoted into vacant target!"
            );
            assert_eq!(fs::read(&q_amb_vac).unwrap(), occ_vac);
            assert_eq!(fs::read(&t_amb_occ).unwrap(), live_occ);
            assert_eq!(fs::read(&q_amb_occ).unwrap(), occ_occ);
            let persisted_b: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir_b.join("journal.json")).unwrap()).unwrap();
            assert_eq!(
                persisted_b.state,
                TxState::Applying,
                "R32 P0-04: ambiguous unknown occupant MUST retain Applying journal instead of silently retiring!"
            );
            fs::remove_dir_all(&tx_dir_b).unwrap();

            // (c) Confirmed completed detach (`Detached` with pinned `detached_dev_ino`) for displaced D:
            let tx_c = "r31-p0b-detach-confirmed";
            let tx_dir_c = TransactionJournal::dir(&const_home, tx_c);
            fs::create_dir_all(&tx_dir_c).unwrap();
            let t_conf = work.join("r31-p0b-confirmed.md");
            let q_conf = work.join(".r31-p0b-confirmed.md.rm-conf");
            let disp_d = b"CONFIRMED_DISPLACED_WRITER_D_R31";
            fs::write(&q_conf, disp_d).unwrap();
            let d_id = stat_dev_ino_no_follow_strict(&q_conf).unwrap().unwrap();
            let mut j_c = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_c.to_string(),
                archive_sha256: "d".repeat(64),
                pack_id: "p-r31-p0b-c".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: Vec::new(),
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: Vec::new(),
            };
            fs::write(
                tx_dir_c.join("journal.json"),
                serde_json::to_vec(&j_c).unwrap(),
            )
            .unwrap();
            j_c.append_event(
                &const_home,
                TxJournalEvent::QuarantineUnlinkIntent(TxQuarantineUnlink {
                    target_path: t_conf.display().to_string(),
                    quarantine_path: q_conf.display().to_string(),
                    expected_dev_ino: d_id,
                    expected_sha256: Some(sha256::hex_bytes(b"EXPECTED_OWNED_CONF")),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                }),
            )
            .unwrap();
            j_c.append_event(
                &const_home,
                TxJournalEvent::QuarantineDetachOutcome {
                    target_path: t_conf.display().to_string(),
                    quarantine_path: q_conf.display().to_string(),
                    expected_dev_ino: d_id,
                    state: QuarantineDetachState::DetachedGuarded,
                    detached_dev_ino: Some(d_id),
                },
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(
                fs::read(&t_conf).unwrap(),
                disp_d,
                "R31 P0-B / R32 P0-01: confirmed pinned detach MUST restore displaced writer D into vacant target!"
            );
            assert!(!q_conf.exists());
            fs::remove_dir_all(&tx_dir_c).unwrap();
        }

        // 3. R31 §5 (Forced unsupported-FS fallback pairing for BOTH Step 1 AND Step 5 on
        //    `.quarantine-old` filenames!):
        //    Force `ENOSYS` from `atomic_exchange_in_dir_fd` via `TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT`
        //    so BOTH Step 1 (`notes.quarantine-old.md`) AND Step 5 (`state.quarantine-old.json`)
        //    genuinely enter the `.quarantine-<uuid>` fallback branch and emit non-empty paired
        //    `RollbackSwapRecorded` entries!
        #[cfg(unix)]
        {
            let tx_id = "r31-forced-fallback-step1-step5";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();

            let dest1 = work.join("notes.quarantine-old.md");
            let bak1 = rb_dir.join("op-0.bak");
            let orig1 = b"STEP1_ORIG_A_QUARANTINE_OLD_R31";
            let prop1 = b"STEP1_PROP_B_QUARANTINE_OLD_R31";
            fs::write(&bak1, orig1).unwrap();
            fs::write(&dest1, prop1).unwrap();
            let b1_id = stat_dev_ino_no_follow_strict(&dest1).unwrap().unwrap();

            let state_dest = const_home.join("brain").join("state.quarantine-old.json");
            fs::create_dir_all(state_dest.parent().unwrap()).unwrap();
            let state_bak = rb_dir.join("state-0.bak");
            let state_orig = b"{\"state\":\"ORIG_A_R31\"}";
            let state_mut = b"{\"state\":\"MUTATED_B_R31\"}";
            fs::write(&state_bak, state_orig).unwrap();
            fs::write(&state_dest, state_mut).unwrap();
            let sb_id = stat_dev_ino_no_follow_strict(&state_dest).unwrap().unwrap();

            let journal = TransactionJournal {
                schema: TRANSACTION_SCHEMA.to_string(),
                transfer_id: tx_id.to_string(),
                archive_sha256: "e".repeat(64),
                pack_id: "p-r31-fb".to_string(),
                state: TxState::Applying,
                updated_at: "2026-12-17T00:00:00Z".to_string(),
                bindings_backup_path: None,
                state_backups: vec![TxStateBackup {
                    target_path: state_dest.display().to_string(),
                    backup_path: Some(state_bak.display().to_string()),
                    backup_sha256: Some(sha256::hex_bytes(state_orig)),
                    written_sha256: Some(sha256::hex_bytes(state_mut)),
                    staging_dev_ino: Some(sb_id),
                    published_versions: Vec::new(),
                    deleted: false,
                }],
                created_vault_snapshots: Vec::new(),
                created_skill_links: Vec::new(),
                added_trail_event_ids: Vec::new(),
                added_tombstone_event_ids: Vec::new(),
                quarantine_unlinks: Vec::new(),
                rollback_swaps: Vec::new(),
                pending_cleanup_dirs: Vec::new(),
                engram_rollbacks: Vec::new(),
                ops: vec![TxFileOp {
                    op_index: 0,
                    artifact_id: "core:r31-step1-fb".to_string(),
                    dest_path: dest1.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig1)),
                    expected_preimage_dev_ino: Some((201, 202)),
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(prop1),
                    backup_path: Some(bak1.display().to_string()),
                    staging_dev_ino: Some(b1_id),
                    staging_path: None,
                    swap_path: None,
                    in_progress: true,
                    refused: false,
                    completed: true,
                }],
            };
            fs::write(
                tx_dir.join("journal.json"),
                serde_json::to_vec(&journal).unwrap(),
            )
            .unwrap();

            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(2);
            let rec_res = recover_incomplete_transactions(&const_home);
            let remaining_forced =
                crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.replace(0);
            assert_eq!(rec_res.unwrap(), 1);
            assert_eq!(
                remaining_forced, 0,
                "R31 §5: BOTH Step 1 AND Step 5 MUST have consumed forced ENOSYS fallback!"
            );
            assert_eq!(fs::read(&dest1).unwrap(), orig1);
            assert_eq!(fs::read(&state_dest).unwrap(), state_orig);

            let events_raw = fs::read_to_string(tx_dir.join("journal.events.jsonl")).unwrap();
            let swaps: Vec<TxRollbackSwap> = events_raw
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<TxJournalEvent>(l).ok())
                .filter_map(|ev| match ev {
                    TxJournalEvent::RollbackSwapRecorded(rs) => Some(rs),
                    _ => None,
                })
                .collect();

            for (label, target) in [
                ("Step 1", dest1.display().to_string()),
                ("Step 5", state_dest.display().to_string()),
            ] {
                let primary: Vec<&TxRollbackSwap> = swaps
                    .iter()
                    .filter(|rs| {
                        rs.target_path == target && rs.is_fallback_quarantine == Some(false)
                    })
                    .collect();
                let fallback: Vec<&TxRollbackSwap> = swaps
                    .iter()
                    .filter(|rs| {
                        rs.target_path == target && rs.is_fallback_quarantine == Some(true)
                    })
                    .collect();
                assert_eq!(
                    primary.len(),
                    1,
                    "R31 §5 ({label}): expected exactly 1 primary .swap-<uuid> record, got {primary:?}"
                );
                assert!(
                    primary[0].paired_swap_path.is_none(),
                    "R31 §5 ({label}): primary .swap-<uuid> must have paired_swap_path = None"
                );
                assert!(
                    !fallback.is_empty(),
                    "R31 §5 ({label}): forced ENOSYS MUST emit at least 1 fallback .quarantine-<uuid> record!"
                );
                for fb in &fallback {
                    assert_eq!(
                        fb.paired_swap_path.as_deref(),
                        Some(primary[0].swap_path.as_str()),
                        "R31 §5 ({label}): fallback .quarantine-<uuid> MUST pair with primary .swap-<uuid>!"
                    );
                }
            }
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 4. R31 P1-C + §5 (Mixed-case digest & opaque identifier controls in `src/trail.rs`):
        //    (a) Case-only duplicate heads deduplicated to 1;
        //    (b) Distinct opaque non-digest `lineage_node_id`s differing ONLY by case BOTH kept;
        //    (c) `snapshot_origin_is_local` / `snapshot_origin_is_remote` do NOT exclude a foreign
        //        UPPERCASE SHA-256 row when a local lowercase row also exists;
        //    (d) `proven_carry_parent_lineage_node` (via `trail::record`) excludes a case-only
        //        equivalent UPPERCASE self-parent!
        {
            let snaps_dir = const_home.join("snapshots");
            fs::create_dir_all(&snaps_dir).unwrap();
            let local_origin = crate::brain::tombstone::ensure_origin_id().unwrap();

            // (a) Case-only duplicate heads deduplicated to 1:
            let c_dup = "conv-r31-case-dup-heads";
            let d1 = snaps_dir.join(c_dup).join("v1.json");
            let d2 = snaps_dir.join(c_dup).join("v2.json");
            fs::create_dir_all(d1.parent().unwrap()).unwrap();
            let dup_bytes = b"{\"metadata\":{\"session_id\":\"dup\"},\"messages\":[]}";
            fs::write(&d1, dup_bytes).unwrap();
            fs::write(&d2, dup_bytes).unwrap();
            let dup_sha = sha256::hex_bytes(dup_bytes);

            // (b) Distinct opaque non-digest `lineage_node_id`s differing ONLY by case:
            let c_op = "conv-r31-opaque-case";
            let op_a = snaps_dir.join(c_op).join("a.json");
            let op_b = snaps_dir.join(c_op).join("b.json");
            let op_c = snaps_dir.join(c_op).join("c.json");
            fs::create_dir_all(op_a.parent().unwrap()).unwrap();
            let op_a_bytes = b"{\"metadata\":{\"session_id\":\"op-a\"},\"messages\":[]}";
            let op_b_bytes = b"{\"metadata\":{\"session_id\":\"op-b\"},\"messages\":[]}";
            let op_c_bytes = b"{\"metadata\":{\"session_id\":\"op-c\"},\"messages\":[]}";
            fs::write(&op_a, op_a_bytes).unwrap();
            fs::write(&op_b, op_b_bytes).unwrap();
            fs::write(&op_c, op_c_bytes).unwrap();

            // (c) Origin attribution with local lowercase row + foreign UPPERCASE row:
            let c_orig = "conv-r31-origin-case";
            let orig_snap = snaps_dir.join(c_orig).join("s.json");
            fs::create_dir_all(orig_snap.parent().unwrap()).unwrap();
            let orig_bytes = b"{\"metadata\":{\"session_id\":\"orig\"},\"messages\":[]}";
            fs::write(&orig_snap, orig_bytes).unwrap();
            let orig_sha = sha256::hex_bytes(orig_bytes);

            // (d) Carry self-parent exclusion with UPPERCASE existing lineage_node_id AND
            //     distinct-parent positive control using REAL valid `UniversalSession` JSON
            //     so `snapshot_is_prefix_or_equal` genuinely parses and matches (`R32` §5)!
            let c_self = "conv-r31-self-parent-case";
            let self_snap = snaps_dir.join(c_self).join("same.json");
            let child_snap = snaps_dir.join(c_self).join("child.json");
            let self_proj = work.join("r31-self-proj.jsonl");
            fs::create_dir_all(self_snap.parent().unwrap()).unwrap();
            let mut self_sess = crate::alembic::ir::UniversalSession::new("self".to_string());
            self_sess
                .events
                .push(crate::alembic::ir::SessionEvent::Message(
                    crate::alembic::ir::MessageEvent {
                        id: Some("m1".to_string()),
                        parent_id: None,
                        role: "user".to_string(),
                        timestamp: None,
                        blocks: vec![crate::alembic::ir::ContentBlock::text("text", "hi")],
                        metadata: BTreeMap::new(),
                    },
                ));
            let self_bytes = serde_json::to_vec(&self_sess).unwrap();
            let mut child_sess = self_sess.clone();
            child_sess
                .events
                .push(crate::alembic::ir::SessionEvent::Message(
                    crate::alembic::ir::MessageEvent {
                        id: Some("m2".to_string()),
                        parent_id: Some("m1".to_string()),
                        role: "assistant".to_string(),
                        timestamp: None,
                        blocks: vec![crate::alembic::ir::ContentBlock::text("text", "hello")],
                        metadata: BTreeMap::new(),
                    },
                ));
            let child_bytes = serde_json::to_vec(&child_sess).unwrap();
            fs::write(&self_snap, &self_bytes).unwrap();
            fs::write(&child_snap, &child_bytes).unwrap();
            assert!(
                crate::brain::capture::snapshot_is_prefix_or_equal(&self_snap, &self_snap),
                "R32 §5: self_snap MUST be a valid non-empty UniversalSession!"
            );
            assert!(
                crate::brain::capture::snapshot_is_prefix_or_equal(&self_snap, &child_snap),
                "R32 §5: self_snap MUST be a strict prefix of child_snap!"
            );
            fs::write(&self_proj, b"{\"role\":\"user\"}\n").unwrap();
            let self_sha = sha256::hex_bytes(&self_bytes);

            let trail_lines = [
                // (a) case-only duplicate heads:
                serde_json::json!({
                    "ts": 1700006001i64, "conversation": c_dup, "n": 1, "handle": "h-dup",
                    "from": "claude", "to": "claude", "id": c_dup, "cwd": "/tmp", "mode": "record",
                    "origin_id": "orig-1",
                    "lineage_node_id": dup_sha,
                    "volume_sha256": dup_sha,
                    "snapshot": d1.display().to_string(),
                    "event_id": "ev-r31-dup-1"
                }),
                serde_json::json!({
                    "ts": 1700006002i64, "conversation": c_dup, "n": 1, "handle": "h-dup",
                    "from": "claude", "to": "claude", "id": c_dup, "cwd": "/tmp", "mode": "record",
                    "origin_id": "orig-2",
                    "lineage_node_id": dup_sha.to_ascii_uppercase(),
                    "volume_sha256": dup_sha.to_ascii_uppercase(),
                    "snapshot": d2.display().to_string(),
                    "event_id": "ev-r31-dup-2"
                }),
                // (b) opaque case-distinct lineage_node_ids (`OpaqueHeadA` superseded, `opaqueheada` NOT):
                serde_json::json!({
                    "ts": 1700006101i64, "conversation": c_op, "n": 1, "handle": "h-op",
                    "from": "claude", "to": "claude", "id": c_op, "cwd": "/tmp", "mode": "record",
                    "origin_id": "orig-1",
                    "lineage_node_id": "OpaqueHeadA",
                    "volume_sha256": sha256::hex_bytes(op_a_bytes),
                    "snapshot": op_a.display().to_string(),
                    "event_id": "ev-r31-op-1"
                }),
                serde_json::json!({
                    "ts": 1700006102i64, "conversation": c_op, "n": 1, "handle": "h-op",
                    "from": "claude", "to": "claude", "id": c_op, "cwd": "/tmp", "mode": "record",
                    "origin_id": "orig-2",
                    "lineage_node_id": "opaqueheada",
                    "volume_sha256": sha256::hex_bytes(op_b_bytes),
                    "snapshot": op_b.display().to_string(),
                    "event_id": "ev-r31-op-2"
                }),
                serde_json::json!({
                    "ts": 1700006103i64, "conversation": c_op, "n": 2, "handle": "h-op",
                    "from": "claude", "to": "claude", "id": c_op, "cwd": "/tmp", "mode": "record",
                    "origin_id": "orig-1",
                    "lineage_node_id": "OpaqueHeadChild",
                    "parent_node_ids": ["OpaqueHeadA"],
                    "volume_sha256": sha256::hex_bytes(op_c_bytes),
                    "snapshot": op_c.display().to_string(),
                    "event_id": "ev-r31-op-3"
                }),
                // (c) local lowercase + foreign UPPERCASE volume_sha256 for same snapshot:
                serde_json::json!({
                    "ts": 1700006201i64, "conversation": c_orig, "n": 1, "handle": "h-orig",
                    "from": "claude", "to": "claude", "id": c_orig, "cwd": "/tmp", "mode": "record",
                    "origin_id": local_origin,
                    "volume_sha256": orig_sha,
                    "snapshot": orig_snap.display().to_string(),
                    "event_id": "ev-r31-orig-local"
                }),
                serde_json::json!({
                    "ts": 1700006202i64, "conversation": c_orig, "n": 1, "handle": "h-orig",
                    "from": "claude", "to": "claude", "id": c_orig, "cwd": "/tmp", "mode": "record",
                    "origin_id": "foreign-origin-r31",
                    "volume_sha256": orig_sha.to_ascii_uppercase(),
                    "snapshot": orig_snap.display().to_string(),
                    "event_id": "ev-r31-orig-foreign"
                }),
                // (d) prior local carry projection recording UPPERCASE lineage_node_id == self_sha:
                serde_json::json!({
                    "ts": 1700006301i64, "conversation": c_self, "n": 1, "handle": "h-self",
                    "from": "codex", "to": "claude", "id": "sess-r31-self",
                    "path": self_proj.display().to_string(),
                    "cwd": "/tmp", "mode": "carry",
                    "origin_id": local_origin,
                    "lineage_node_id": self_sha.to_ascii_uppercase(),
                    "volume_sha256": self_sha.to_ascii_uppercase(),
                    "snapshot": self_snap.display().to_string(),
                    "event_id": "ev-r31-self-prev"
                }),
            ];
            let trail_text = trail_lines
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            fs::write(const_home.join("trail.jsonl"), trail_text).unwrap();

            // Verify (a):
            let dup_heads = trail::snapshot_heads_for_conversation(c_dup);
            assert_eq!(
                dup_heads.len(),
                1,
                "R31 §5: case-only duplicate SHA-256 heads MUST deduplicate to 1! heads={dup_heads:?}"
            );

            // Verify (b):
            let op_heads = trail::snapshot_heads_for_conversation(c_op);
            let op_nids: BTreeSet<&str> = op_heads
                .iter()
                .filter_map(|h| h.lineage_node_id.as_deref())
                .collect();
            assert_eq!(
                op_nids,
                BTreeSet::from(["OpaqueHeadChild", "opaqueheada"]),
                "R31 §5: opaque IDs differing only by case MUST NOT fold together!"
            );

            // Verify (c):
            assert!(
                !trail::snapshot_origin_verified_local(c_orig, &orig_snap),
                "R31 P1-C: foreign UPPERCASE volume_sha256 row MUST prevent false local-origin attribution!"
            );
            assert!(
                trail::snapshot_origin_is_remote(c_orig, &orig_snap),
                "R31 P1-C: latest foreign UPPERCASE volume_sha256 row MUST report remote origin!"
            );

            // Verify (d) negative control (case-equivalent self-parent excluded) AND positive
            // control (strict child extension DOES link to the UPPERCASE prior parent!):
            trail::record(&trail::CarryRow {
                n: 2,
                conv_id: c_self,
                slug: "r31-self",
                cwd: Some(Path::new("/tmp")),
                source_id: "sess-r31-self",
                source_path: &self_proj,
                from: crate::Runtime::Claude,
                to: "codex",
                id: "sess-r31-self-out",
                path: &work.join("r31-self-out.jsonl"),
                title: "self-parent check",
                mode: "carry",
                snapshot: Some(&self_snap),
                handle: "h-self",
                name: "",
                named: false,
            })
            .unwrap();
            let after_trail = fs::read_to_string(const_home.join("trail.jsonl")).unwrap();
            let last_row: serde_json::Value =
                serde_json::from_str(after_trail.lines().last().unwrap()).unwrap();
            assert!(
                last_row.get("parent_node_ids").is_none(),
                "R31 P1-C: carry row MUST NOT emit a case-equivalent self-parent! row={last_row}"
            );

            // Positive control: extending `self_snap` -> `child_snap` MUST resolve the prior
            // UPPERCASE `lineage_node_id` as its parent, proving the self-parent exclusion above
            // was non-vacuous!
            trail::record(&trail::CarryRow {
                n: 3,
                conv_id: c_self,
                slug: "r31-self",
                cwd: Some(Path::new("/tmp")),
                source_id: "sess-r31-self",
                source_path: &self_proj,
                from: crate::Runtime::Claude,
                to: "codex",
                id: "sess-r31-child-out",
                path: &work.join("r31-child-out.jsonl"),
                title: "distinct-parent positive control",
                mode: "carry",
                snapshot: Some(&child_snap),
                handle: "h-self",
                name: "",
                named: false,
            })
            .unwrap();
            let after_child_trail = fs::read_to_string(const_home.join("trail.jsonl")).unwrap();
            let child_row: serde_json::Value =
                serde_json::from_str(after_child_trail.lines().last().unwrap()).unwrap();
            assert_eq!(
                child_row.get("parent_node_ids"),
                Some(&serde_json::json!([self_sha.to_ascii_uppercase()])),
                "R32 §5: distinct child extension MUST resolve prior UPPERCASE parent! row={child_row}"
            );
        }

        let _ = fs::remove_dir_all(&root);
        unsafe {
            match old_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn r32_unpack_detached_reoccupation_dual_iso_and_wal_validation_controls() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("constant-r32-unpack-{}", Uuid::new_v4()));
        let const_home = root.join("const-home");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "a".repeat(64),
            pack_id: format!("p-{tx_id}"),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // 1. R32 P0-01: `Detached { detached_dev_ino: stale_b_id }` with unrelated re-occupant `X`
        //    at `.rm-*` and vacant target MUST NOT promote `X` into target (AND `Disposed` skips)!
        {
            let tx_id = "r32-p001-reocc";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let t1 = work.join("p001-reocc.md");
            let q1 = work.join(".p001-reocc.md.rm-0001");
            let x1 = b"UNRELATED_X_AFTER_DETACHED_UNLINK_R32";
            fs::write(&q1, x1).unwrap();
            let t2 = work.join("p001-disposed.md");
            let q2 = work.join(".p001-disposed.md.rm-0002");
            let x2 = b"UNRELATED_X_AFTER_DISPOSED_R32";
            fs::write(&q2, x2).unwrap();
            let q2_id = stat_dev_ino_no_follow_strict(&q2).unwrap().unwrap();

            let mut j = empty_journal(tx_id);
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            // Case 1a: Detached(stale_id) -> reoccupied by X (id != stale_id):
            j.append_event(
                &const_home,
                TxJournalEvent::QuarantineUnlinkIntent(TxQuarantineUnlink {
                    target_path: t1.display().to_string(),
                    quarantine_path: q1.display().to_string(),
                    expected_dev_ino: (555_001, 555_002),
                    expected_sha256: Some(sha256::hex_bytes(b"OLD_B_1")),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                }),
            )
            .unwrap();
            j.append_event(
                &const_home,
                TxJournalEvent::QuarantineDetachOutcome {
                    target_path: t1.display().to_string(),
                    quarantine_path: q1.display().to_string(),
                    expected_dev_ino: (555_001, 555_002),
                    state: QuarantineDetachState::Detached,
                    detached_dev_ino: Some((555_001, 555_002)),
                },
            )
            .unwrap();
            // Case 1b: Detached -> Disposed (even if inode ID happened to be reused later!):
            j.append_event(
                &const_home,
                TxJournalEvent::QuarantineUnlinkIntent(TxQuarantineUnlink {
                    target_path: t2.display().to_string(),
                    quarantine_path: q2.display().to_string(),
                    expected_dev_ino: q2_id,
                    expected_sha256: Some(sha256::hex_bytes(b"OLD_B_2")),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                }),
            )
            .unwrap();
            j.append_event(
                &const_home,
                TxJournalEvent::QuarantineDetachOutcome {
                    target_path: t2.display().to_string(),
                    quarantine_path: q2.display().to_string(),
                    expected_dev_ino: q2_id,
                    state: QuarantineDetachState::Detached,
                    detached_dev_ino: Some(q2_id),
                },
            )
            .unwrap();
            j.append_event(
                &const_home,
                TxJournalEvent::QuarantineDetachOutcome {
                    target_path: t2.display().to_string(),
                    quarantine_path: q2.display().to_string(),
                    expected_dev_ino: q2_id,
                    state: QuarantineDetachState::Disposed,
                    detached_dev_ino: None,
                },
            )
            .unwrap();

            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!t1.exists(), "R32 P0-01: X MUST NOT be promoted into t1!");
            assert_eq!(fs::read(&q1).unwrap(), x1);
            assert!(
                !t2.exists(),
                "R32 P0-01: Disposed record MUST NOT promote q2 into t2!"
            );
            assert_eq!(fs::read(&q2).unwrap(), x2);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 2. R32 P1-01: Full `recover_incomplete_transactions` when BOTH `.rm-*` (unrelated `X`)
        //    AND `.rm-*.iso` (frozen `0o400` verified `B`, PLUS second entry with pinned `D`)
        //    exist simultaneously MUST recover cleanly with ZERO `EEXIST` wedge!
        {
            let tx_id = "r32-p101-dual-iso";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();

            let t_b = work.join("dual-b.md");
            let q_b = work.join(".dual-b.md.rm-0001");
            let iso_b = iso_sibling_path_for(&q_b).unwrap();
            let bytes_b = b"VERIFIED_FROZEN_B_DUAL_UNPACK";
            let x_b = b"UNRELATED_X_AT_RM_B_DUAL_UNPACK";
            fs::write(&iso_b, bytes_b).unwrap();
            let b_id = stat_dev_ino_no_follow_strict(&iso_b).unwrap().unwrap();
            fs::set_permissions(&iso_b, fs::Permissions::from_mode(0o400)).unwrap();
            fs::write(&q_b, x_b).unwrap();

            let t_d = work.join("dual-d.md");
            let q_d = work.join(".dual-d.md.rm-0002");
            let iso_d = iso_sibling_path_for(&q_d).unwrap();
            let bytes_d = b"PINNED_DETACHED_D_DUAL_UNPACK";
            let x_d = b"UNRELATED_X_AT_RM_D_DUAL_UNPACK";
            fs::write(&iso_d, bytes_d).unwrap();
            let d_id = stat_dev_ino_no_follow_strict(&iso_d).unwrap().unwrap();
            fs::write(&q_d, x_d).unwrap();

            let mut j = empty_journal(tx_id);
            j.quarantine_unlinks = vec![
                TxQuarantineUnlink {
                    target_path: t_b.display().to_string(),
                    quarantine_path: q_b.display().to_string(),
                    expected_dev_ino: b_id,
                    expected_sha256: Some(sha256::hex_bytes(bytes_b)),
                    is_symlink: Some(false),
                    detach_state: Some(QuarantineDetachState::Detached),
                    detached_dev_ino: Some(b_id),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                },
                TxQuarantineUnlink {
                    target_path: t_d.display().to_string(),
                    quarantine_path: q_d.display().to_string(),
                    expected_dev_ino: d_id,
                    expected_sha256: Some(sha256::hex_bytes(b"ORIG_BEFORE_D")),
                    is_symlink: Some(false),
                    detach_state: Some(QuarantineDetachState::DetachedGuarded),
                    detached_dev_ino: Some(d_id),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                },
            ];
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(
                !iso_b.exists(),
                "R32 P1-01: verified B at .iso must be unlinked"
            );
            assert!(!t_b.exists());
            assert_eq!(fs::read(&q_b).unwrap(), x_b);
            assert!(
                !iso_d.exists(),
                "R32 P1-01: pinned D at .iso must be restored to t_d"
            );
            assert_eq!(fs::read(&t_d).unwrap(), bytes_d);
            assert_eq!(fs::read(&q_d).unwrap(), x_d);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 3. R32 P1-02: Orphan outcomes, contradictory state transitions, conflicting detached
        //    identities, and cross-parent quarantine paths MUST ALL fail closed BEFORE mutation!
        {
            // (a) Orphan QuarantineDetachOutcome in journal.events.jsonl:
            let tx_a = "r32-p102-orphan";
            let tx_dir_a = TransactionJournal::dir(&const_home, tx_a);
            fs::create_dir_all(&tx_dir_a).unwrap();
            let j_a = empty_journal(tx_a);
            fs::write(
                tx_dir_a.join("journal.json"),
                serde_json::to_vec(&j_a).unwrap(),
            )
            .unwrap();
            let orphan_ev = TxJournalEvent::QuarantineDetachOutcome {
                target_path: work.join("o.md").display().to_string(),
                quarantine_path: work.join(".o.md.rm-orphan").display().to_string(),
                expected_dev_ino: (1, 2),
                state: QuarantineDetachState::Failed,
                detached_dev_ino: None,
            };
            fs::write(
                tx_dir_a.join("journal.events.jsonl"),
                format!("{}\n", serde_json::to_string(&orphan_ev).unwrap()),
            )
            .unwrap();
            let err_a = recover_incomplete_transactions(&const_home)
                .expect_err("R32 P1-02: orphan QuarantineDetachOutcome must fail closed!");
            assert!(
                format!("{err_a:#}").contains("R32 P1-02"),
                "expected R32 P1-02 orphan error, got: {err_a:#}"
            );
            fs::remove_dir_all(&tx_dir_a).unwrap();

            // (b) Contradictory Failed -> Detached in journal.events.jsonl:
            let tx_b = "r32-p102-contra";
            let tx_dir_b = TransactionJournal::dir(&const_home, tx_b);
            fs::create_dir_all(&tx_dir_b).unwrap();
            let j_b = empty_journal(tx_b);
            fs::write(
                tx_dir_b.join("journal.json"),
                serde_json::to_vec(&j_b).unwrap(),
            )
            .unwrap();
            let ev1 = TxJournalEvent::QuarantineUnlinkIntent(TxQuarantineUnlink {
                target_path: work.join("c.md").display().to_string(),
                quarantine_path: work.join(".c.md.rm-contra").display().to_string(),
                expected_dev_ino: (1, 2),
                expected_sha256: Some(sha256::hex_bytes(b"C")),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            let ev2 = TxJournalEvent::QuarantineDetachOutcome {
                target_path: work.join("c.md").display().to_string(),
                quarantine_path: work.join(".c.md.rm-contra").display().to_string(),
                expected_dev_ino: (1, 2),
                state: QuarantineDetachState::Failed,
                detached_dev_ino: None,
            };
            let ev3 = TxJournalEvent::QuarantineDetachOutcome {
                target_path: work.join("c.md").display().to_string(),
                quarantine_path: work.join(".c.md.rm-contra").display().to_string(),
                expected_dev_ino: (1, 2),
                state: QuarantineDetachState::Detached,
                detached_dev_ino: Some((1, 2)),
            };
            fs::write(
                tx_dir_b.join("journal.events.jsonl"),
                format!(
                    "{}\n{}\n{}\n",
                    serde_json::to_string(&ev1).unwrap(),
                    serde_json::to_string(&ev2).unwrap(),
                    serde_json::to_string(&ev3).unwrap()
                ),
            )
            .unwrap();
            let err_b = recover_incomplete_transactions(&const_home)
                .expect_err("R32 P1-02: Failed -> Detached transition must fail closed!");
            assert!(
                format!("{err_b:#}").contains("R32 P1-02"),
                "expected R32 P1-02 transition error, got: {err_b:#}"
            );
            fs::remove_dir_all(&tx_dir_b).unwrap();

            // (c) Conflicting Detached(id1) -> Detached(id2) in journal.cleanup.jsonl:
            let tx_c = "r32-p102-cleanup-conflict";
            let tx_dir_c = TransactionJournal::dir(&const_home, tx_c);
            fs::create_dir_all(&tx_dir_c).unwrap();
            let j_c = empty_journal(tx_c);
            fs::write(
                tx_dir_c.join("journal.json"),
                serde_json::to_vec(&j_c).unwrap(),
            )
            .unwrap();
            let c1 = TxQuarantineUnlink {
                target_path: work.join("cl.md").display().to_string(),
                quarantine_path: work.join(".cl.md.rm-cl").display().to_string(),
                expected_dev_ino: (10, 20),
                expected_sha256: Some(sha256::hex_bytes(b"CL")),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            };
            let c2 = TxQuarantineUnlink {
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some((10, 20)),
                ..c1.clone()
            };
            let c3 = TxQuarantineUnlink {
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some((10, 99)),
                ..c1.clone()
            };
            fs::write(
                tx_dir_c.join("journal.cleanup.jsonl"),
                format!(
                    "{}\n{}\n{}\n",
                    serde_json::to_string(&c1).unwrap(),
                    serde_json::to_string(&c2).unwrap(),
                    serde_json::to_string(&c3).unwrap()
                ),
            )
            .unwrap();
            let err_c = recover_incomplete_transactions(&const_home)
                .expect_err("R32 P1-02: conflicting Detached ids in cleanup WAL must fail closed!");
            assert!(
                format!("{err_c:#}").contains("R32 P1-02")
                    || format!("{err_c:#}").contains("R34 P0-04"),
                "expected R32 P1-02 / R34 P0-04 cleanup conflict error, got: {err_c:#}"
            );
            fs::remove_dir_all(&tx_dir_c).unwrap();

            // (d) Cross-parent quarantine_path in journal.json:
            let tx_d = "r32-p102-cross-parent";
            let tx_dir_d = TransactionJournal::dir(&const_home, tx_d);
            fs::create_dir_all(&tx_dir_d).unwrap();
            let other_dir = work.join("other-dir");
            fs::create_dir_all(&other_dir).unwrap();
            let mut j_d = empty_journal(tx_d);
            j_d.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: work.join("xp.md").display().to_string(),
                quarantine_path: other_dir.join(".xp.md.rm-xp").display().to_string(),
                expected_dev_ino: (30, 40),
                expected_sha256: Some(sha256::hex_bytes(b"XP")),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(
                tx_dir_d.join("journal.json"),
                serde_json::to_vec(&j_d).unwrap(),
            )
            .unwrap();
            let err_d = recover_incomplete_transactions(&const_home)
                .expect_err("R32 P1-02: cross-parent quarantine_path must fail closed!");
            assert!(
                format!("{err_d:#}").contains("R32 P1-02"),
                "expected R32 P1-02 cross-parent error, got: {err_d:#}"
            );
            fs::remove_dir_all(&tx_dir_d).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn r33_unpack_exchange_replay_disposed_idempotency_legacy_r31_and_wal_controls() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("constant-r33-unpack-{}", Uuid::new_v4()));
        let const_home = root.join("const-home");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "a".repeat(64),
            pack_id: format!("p-{tx_id}"),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // R35 §5 / R37 §5: Recursive directory tree snapshot capturing nested contents,
        // `(dev, ino)` identity, `st_nlink`, symlink targets, directory identities/link counts,
        // AND any other filesystem node kinds (`mode`, `dev_ino`, `nlink`) so failed validation
        // MUST NOT mutate ANY node anywhere under `tx_dir` or `work`!
        #[derive(Debug, PartialEq, Eq)]
        enum SnapNode {
            Dir {
                dev_ino: (u64, u64),
                nlink: u64,
            },
            File {
                bytes: Vec<u8>,
                dev_ino: (u64, u64),
                nlink: u64,
            },
            Symlink {
                target: PathBuf,
                dev_ino: (u64, u64),
                nlink: u64,
            },
            Other {
                mode: u32,
                dev_ino: (u64, u64),
                nlink: u64,
            },
        }
        fn snapshot_tree_recursive(
            root_dir: &Path,
            cur_dir: &Path,
            out: &mut BTreeMap<PathBuf, SnapNode>,
        ) {
            for entry in fs::read_dir(cur_dir).unwrap() {
                let p = entry.unwrap().path();
                let rel = p.strip_prefix(root_dir).unwrap().to_path_buf();
                let meta = fs::symlink_metadata(&p).unwrap();
                let dev_ino = (meta.dev(), meta.ino());
                let nlink = meta.nlink();
                if meta.file_type().is_symlink() {
                    out.insert(
                        rel,
                        SnapNode::Symlink {
                            target: fs::read_link(&p).unwrap(),
                            dev_ino,
                            nlink,
                        },
                    );
                } else if meta.is_dir() {
                    out.insert(rel, SnapNode::Dir { dev_ino, nlink });
                    snapshot_tree_recursive(root_dir, &p, out);
                } else if meta.is_file() {
                    out.insert(
                        rel,
                        SnapNode::File {
                            bytes: fs::read(&p).unwrap(),
                            dev_ino,
                            nlink,
                        },
                    );
                } else {
                    out.insert(
                        rel,
                        SnapNode::Other {
                            mode: meta.mode(),
                            dev_ino,
                            nlink,
                        },
                    );
                }
            }
        }
        let snapshot_dir_bytes = |dir: &Path| -> BTreeMap<PathBuf, SnapNode> {
            let mut out = BTreeMap::new();
            snapshot_tree_recursive(dir, dir, &mut out);
            out
        };

        // 1. R32 P0-01 END-TO-END: Live native exchange rejection (`X` replaces `.swap-*` right
        //    after `RENAME_SWAP`) followed by FULL `recover_incomplete_transactions`:
        //    (a) Full live refusal (both `observed_displaced_dev_ino: Some(id(A))` AND terminal
        //        `None` written) -> `X` is NEVER installed into `dest`, backup `A` IS restored to
        //        `dest`, `X` is preserved at `.recovered-conflict-*`, and backup `A` retires ONLY
        //        after `dest == A`!
        //    (b) Crash strictly after `on_displaced_observed` ONLY (no terminal `None` record yet!)
        //        with `X` at `.swap-*` -> STILL refuses swapping `X` over `B`, restores backup `A`!
        //    (c) Positive control: `on_displaced_observed` pinned `Some(id(C))` and genuine `C`
        //        still occupies `.swap-*` -> recovery DOES swap genuine `C` back into `dest`!
        {
            // (a) Full live native exchange + hook + recovery:
            let tx_a = "r33-p001-live-ex-rec";
            let tx_dir_a = TransactionJournal::dir(&const_home, tx_a);
            let rb_dir_a = tx_dir_a.join("rollback");
            fs::create_dir_all(&rb_dir_a).unwrap();
            let dest_a = work.join("p001-live.md");
            let bak_a = rb_dir_a.join("op-00000.bak");
            let orig_a = b"ORIG_BACKUP_A_UNPACK_R33_P001";
            let staged_b = b"STAGED_PROPOSED_B_UNPACK_R33_P001";
            let indep_x = b"INDEP_X_REPLACING_SWAP_UNPACK_R33_P001";
            fs::write(&dest_a, orig_a).unwrap();
            fs::write(&bak_a, orig_a).unwrap();
            let (orig_a_sha, orig_a_stat) =
                stat_and_hash_regular_file_no_follow(&dest_a, MAX_DRY_MASTER_BYTES).unwrap();
            let orig_a_id = orig_a_stat.map(|(d, i, _, _, _)| (d, i));

            let mut j_a = empty_journal(tx_a);
            j_a.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:r33-p001-a".to_string(),
                dest_path: dest_a.display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(orig_a_sha.clone()),
                expected_preimage_dev_ino: orig_a_id,
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(staged_b),
                backup_path: Some(bak_a.display().to_string()),
                staging_dev_ino: None,
                staging_path: None,
                swap_path: None,
                in_progress: true,
                refused: false,
                completed: false,
            });
            fs::write(
                tx_dir_a.join("journal.json"),
                serde_json::to_vec(&j_a).unwrap(),
            )
            .unwrap();

            let hook_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired_cb = hook_fired.clone();
            let work_cb = work.clone();
            crate::brain::archive::TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    hook_fired_cb.set(true);
                    let tmp_x = work_cb.join(".r33-unpack-p001-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let live_res = replace_atomic_checked_preimage_mode_with_full_wal(
                &dest_a,
                staged_b,
                0o600,
                orig_a_stat,
                Some(orig_a_sha.as_str()),
                |st_id, sp| {
                    j_a.append_event(
                        &const_home,
                        TxJournalEvent::OpStart {
                            op_index: 0,
                            backup_path: Some(bak_a.display().to_string()),
                            staging_dev_ino: st_id,
                            staging_path: None,
                            swap_path: sp.map(|p| p.display().to_string()),
                            expected_preimage_dev_ino: orig_a_id,
                            original_mode: Some(0o600),
                        },
                    )
                },
                |st_id, sp, obs_id| {
                    append_verified_displaced_swap_wal(
                        &tx_dir_a,
                        &VerifiedDisplacedSwapRecord {
                            target_path: dest_a.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino: st_id,
                            observed_displaced_dev_ino: Some(obs_id),
                            preimage_verified: true,
                        },
                    )
                },
                |st_id, sp| {
                    append_verified_displaced_swap_wal(
                        &tx_dir_a,
                        &VerifiedDisplacedSwapRecord {
                            target_path: dest_a.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino: st_id,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            );
            crate::brain::archive::TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            if hook_fired.get() {
                live_res.expect_err("R32 P0-01: live exchange must reject replaced swap!");
                assert_eq!(fs::read(&dest_a).unwrap(), staged_b);
                assert_eq!(
                    recover_incomplete_transactions(&const_home).unwrap(),
                    1,
                    "R32 P0-01: recovery after live native exchange refusal must succeed cleanly!"
                );
                assert_eq!(
                    fs::read(&dest_a).unwrap(),
                    orig_a,
                    "R32 P0-01: recovery MUST restore original backup A (NEVER install X into dest!)"
                );
                let preserved_x = work.join(format!(".p001-live.md.recovered-conflict-{tx_a}"));
                assert_eq!(
                    fs::read(&preserved_x).unwrap(),
                    indep_x,
                    "R32 P0-01: independent X MUST be preserved non-replacing at conflict path!"
                );
                assert!(
                    !bak_a.exists(),
                    "R32 P0-01: backup A retires ONLY after dest == A is verified!"
                );
                let final_j: TransactionJournal =
                    serde_json::from_slice(&fs::read(tx_dir_a.join("journal.json")).unwrap())
                        .unwrap();
                assert_eq!(final_j.state, TxState::RolledBack);
            }
            fs::remove_dir_all(&tx_dir_a).unwrap();

            // (b) Crash-after-observed ONLY (no terminal `None` record!) with `X` at `.swap-*`:
            let tx_b = "r33-p001-obs-only";
            let tx_dir_b = TransactionJournal::dir(&const_home, tx_b);
            let rb_dir_b = tx_dir_b.join("rollback");
            fs::create_dir_all(&rb_dir_b).unwrap();
            let dest_b = work.join("p001-obs-only.md");
            let swap_b = work.join(".p001-obs-only.md.swap-obs1");
            let bak_b = rb_dir_b.join("op-00000.bak");
            fs::write(&dest_b, staged_b).unwrap();
            let b_id = stat_dev_ino_no_follow_strict(&dest_b).unwrap().unwrap();
            fs::write(&swap_b, indep_x).unwrap();
            fs::write(&bak_b, orig_a).unwrap();
            let mut j_b = empty_journal(tx_b);
            j_b.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:r33-p001-b".to_string(),
                dest_path: dest_b.display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                expected_preimage_dev_ino: Some((701_001, 701_002)),
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(staged_b),
                backup_path: Some(bak_b.display().to_string()),
                staging_dev_ino: Some(b_id),
                staging_path: None,
                swap_path: Some(swap_b.display().to_string()),
                in_progress: true,
                refused: false,
                completed: false,
            });
            fs::write(
                tx_dir_b.join("journal.json"),
                serde_json::to_vec(&j_b).unwrap(),
            )
            .unwrap();
            append_verified_displaced_swap_wal(
                &tx_dir_b,
                &VerifiedDisplacedSwapRecord {
                    target_path: dest_b.display().to_string(),
                    swap_path: swap_b.display().to_string(),
                    staging_dev_ino: Some(b_id),
                    observed_displaced_dev_ino: Some((701_001, 701_002)),
                    preimage_verified: true,
                },
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(
                fs::read(&dest_b).unwrap(),
                orig_a,
                "R32 P0-01(b): observed-only mismatch MUST restore backup A and NEVER install X!"
            );
            assert_eq!(
                fs::read(work.join(format!(".p001-obs-only.md.recovered-conflict-{tx_b}")))
                    .unwrap(),
                indep_x
            );
            fs::remove_dir_all(&tx_dir_b).unwrap();

            // (c) Positive control: preimage-verified observation agrees with BOTH
            //     `expected_preimage_dev_ino` AND current swap occupant (in-place edit of the
            //     original displaced inode!) -> swaps genuine edited original back!
            let tx_c = "r33-p001-obs-pos";
            let tx_dir_c = TransactionJournal::dir(&const_home, tx_c);
            let rb_dir_c = tx_dir_c.join("rollback");
            fs::create_dir_all(&rb_dir_c).unwrap();
            let dest_c = work.join("p001-obs-pos.md");
            let swap_c = work.join(".p001-obs-pos.md.swap-obs2");
            let bak_c = rb_dir_c.join("op-00000.bak");
            let writer_c = b"GENUINE_IN_PLACE_EDITED_ORIGINAL_R35_P001";
            fs::write(&dest_c, staged_b).unwrap();
            let b_id_c = stat_dev_ino_no_follow_strict(&dest_c).unwrap().unwrap();
            fs::write(&swap_c, writer_c).unwrap();
            let c_id = stat_dev_ino_no_follow_strict(&swap_c).unwrap().unwrap();
            fs::write(&bak_c, orig_a).unwrap();
            let mut j_c = empty_journal(tx_c);
            j_c.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:r33-p001-c".to_string(),
                dest_path: dest_c.display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                expected_preimage_dev_ino: Some(c_id),
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(staged_b),
                backup_path: Some(bak_c.display().to_string()),
                staging_dev_ino: Some(b_id_c),
                staging_path: None,
                swap_path: Some(swap_c.display().to_string()),
                in_progress: true,
                refused: false,
                completed: false,
            });
            fs::write(
                tx_dir_c.join("journal.json"),
                serde_json::to_vec(&j_c).unwrap(),
            )
            .unwrap();
            append_verified_displaced_swap_wal(
                &tx_dir_c,
                &VerifiedDisplacedSwapRecord {
                    target_path: dest_c.display().to_string(),
                    swap_path: swap_c.display().to_string(),
                    staging_dev_ino: Some(b_id_c),
                    observed_displaced_dev_ino: Some(c_id),
                    preimage_verified: true,
                },
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(
                fs::read(&dest_c).unwrap(),
                writer_c,
                "R32 P0-01(c): positive control — matching observed displaced C MUST swap back!"
            );
            assert!(!swap_c.exists());
            fs::remove_dir_all(&tx_dir_c).unwrap();
        }

        // 2. R32 P0-03: Terminal reconciliation durably persists `Disposed`, making repeated
        //    terminal reconciliation strictly idempotent!
        {
            let tx_t = "r33-p003-term-disp";
            let tx_dir_t = TransactionJournal::dir(&const_home, tx_t);
            fs::create_dir_all(&tx_dir_t).unwrap();
            let t_p = work.join("p003-term.md");
            let q_p = work.join(".p003-term.md.rm-0001");
            let b_bytes = b"TERMINAL_DETACHED_B_R33";
            fs::write(&q_p, b_bytes).unwrap();
            let b_id = stat_dev_ino_no_follow_strict(&q_p).unwrap().unwrap();
            let mut j_t = empty_journal(tx_t);
            j_t.state = TxState::Committed;
            j_t.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_p.display().to_string(),
                quarantine_path: q_p.display().to_string(),
                expected_dev_ino: b_id,
                expected_sha256: Some(sha256::hex_bytes(b_bytes)),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some(b_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(
                tx_dir_t.join("journal.json"),
                serde_json::to_vec(&j_t).unwrap(),
            )
            .unwrap();
            reconcile_terminal_journal_artifacts(&mut j_t, &const_home).unwrap();
            assert!(!q_p.exists());
            let persisted_t: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir_t.join("journal.json")).unwrap()).unwrap();
            assert_eq!(
                persisted_t.quarantine_unlinks[0].detach_state,
                Some(QuarantineDetachState::Disposed),
                "R32 P0-03: terminal reconciliation MUST durably persist Disposed in journal.json!"
            );
            // Second pass with a brand-new unrelated file at `q_p` MUST be an exact no-op:
            let new_x = b"NEW_UNRELATED_FILE_ON_REPEATED_PASS";
            fs::write(&q_p, new_x).unwrap();
            reconcile_terminal_journal_artifacts(&mut j_t, &const_home).unwrap();
            assert!(!t_p.exists());
            assert_eq!(fs::read(&q_p).unwrap(), new_x);
            fs::remove_dir_all(&tx_dir_t).unwrap();
        }

        // 3. R32 P1-01: ALL FOUR dual-occupancy rows through FULL `recover_incomplete_transactions`:
        {
            let tx_d = "r33-p101-all4";
            let tx_dir_d = TransactionJournal::dir(&const_home, tx_d);
            fs::create_dir_all(&tx_dir_d).unwrap();
            let mut j_d = empty_journal(tx_d);

            // Row 1: `.rm-*` = X1, `.iso` = frozen B1
            let t1 = work.join("u-row1.md");
            let q1 = work.join(".u-row1.md.rm-0001");
            let iso1 = iso_sibling_path_for(&q1).unwrap();
            fs::write(&iso1, b"U_ROW1_B").unwrap();
            let b1_id = stat_dev_ino_no_follow_strict(&iso1).unwrap().unwrap();
            fs::set_permissions(&iso1, fs::Permissions::from_mode(0o400)).unwrap();
            fs::write(&q1, b"U_ROW1_X").unwrap();
            j_d.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t1.display().to_string(),
                quarantine_path: q1.display().to_string(),
                expected_dev_ino: b1_id,
                expected_sha256: Some(sha256::hex_bytes(b"U_ROW1_B")),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some(b1_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });

            // Row 2: `.rm-*` = owned B2, `.iso` = foreign X2
            let t2 = work.join("u-row2.md");
            let q2 = work.join(".u-row2.md.rm-0002");
            let iso2 = iso_sibling_path_for(&q2).unwrap();
            fs::write(&q2, b"U_ROW2_B").unwrap();
            let b2_id = stat_dev_ino_no_follow_strict(&q2).unwrap().unwrap();
            fs::write(&iso2, b"U_ROW2_X").unwrap();
            j_d.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t2.display().to_string(),
                quarantine_path: q2.display().to_string(),
                expected_dev_ino: b2_id,
                expected_sha256: Some(sha256::hex_bytes(b"U_ROW2_B")),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some(b2_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });

            // Row 3: `.rm-*` = absent, `.iso` = foreign X3
            let t3 = work.join("u-row3.md");
            let q3 = work.join(".u-row3.md.rm-0003");
            let iso3 = iso_sibling_path_for(&q3).unwrap();
            fs::write(&iso3, b"U_ROW3_X").unwrap();
            j_d.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t3.display().to_string(),
                quarantine_path: q3.display().to_string(),
                expected_dev_ino: (702_001, 702_002),
                expected_sha256: Some(sha256::hex_bytes(b"U_ROW3_OLD_B")),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some((702_001, 702_002)),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });

            // Row 4: `.rm-*` & `.iso` = shared unrelated inode X4 (`nlink == 2`)
            let t4 = work.join("u-row4.md");
            let q4 = work.join(".u-row4.md.rm-0004");
            let iso4 = iso_sibling_path_for(&q4).unwrap();
            fs::write(&q4, b"U_ROW4_SHARED_X").unwrap();
            fs::hard_link(&q4, &iso4).unwrap();
            j_d.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t4.display().to_string(),
                quarantine_path: q4.display().to_string(),
                expected_dev_ino: (702_003, 702_004),
                expected_sha256: Some(sha256::hex_bytes(b"U_ROW4_OLD_B")),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some((702_003, 702_004)),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });

            fs::write(
                tx_dir_d.join("journal.json"),
                serde_json::to_vec(&j_d).unwrap(),
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!iso1.exists() && fs::read(&q1).unwrap() == b"U_ROW1_X");
            assert!(!q2.exists() && fs::read(&iso2).unwrap() == b"U_ROW2_X");
            assert!(!q3.exists() && fs::read(&iso3).unwrap() == b"U_ROW3_X");
            assert_eq!(fs::symlink_metadata(&q4).unwrap().nlink(), 2);
            assert_eq!(fs::read(&q4).unwrap(), b"U_ROW4_SHARED_X");
            fs::remove_dir_all(&tx_dir_d).unwrap();
        }

        // 4. R32 P1-02: Equivalent normalized paths, `.iso` primary suffix, `is_symlink=true` +
        //    SHA, and non-initial first `QuarantineUnlinkIntent` MUST ALL fail closed with ZERO
        //    mutation to `tx_dir` (even when an unterminated trailing line is present)!
        {
            let run_expect_no_mutation =
                |tx_id: &str,
                 journal: &TransactionJournal,
                 events_raw: Option<&str>,
                 cleanup_raw: Option<&str>,
                 expect_substr: &str| {
                    let td = TransactionJournal::dir(&const_home, tx_id);
                    fs::create_dir_all(&td).unwrap();
                    fs::write(
                        td.join("journal.json"),
                        serde_json::to_vec(journal).unwrap(),
                    )
                    .unwrap();
                    if let Some(ev) = events_raw {
                        fs::write(td.join("journal.events.jsonl"), ev).unwrap();
                    }
                    if let Some(cl) = cleanup_raw {
                        fs::write(td.join("journal.cleanup.jsonl"), cl).unwrap();
                    }
                    let before = snapshot_dir_bytes(&td);
                    let work_before = snapshot_dir_bytes(&work);
                    let err = recover_incomplete_transactions(&const_home)
                        .expect_err("R32 P1-02: invalid WAL MUST fail closed!");
                    assert!(
                        format!("{err:#}").contains(expect_substr),
                        "expected `{expect_substr}` in error, got: {err:#}"
                    );
                    let after = snapshot_dir_bytes(&td);
                    let work_after = snapshot_dir_bytes(&work);
                    assert_eq!(
                        before, after,
                        "R32 P1-02: failed validation for {tx_id} MUST NOT mutate a single byte of tx_dir!"
                    );
                    assert_eq!(
                        work_before, work_after,
                        "R34 §6: failed validation for {tx_id} MUST NOT mutate external destinations or private siblings in work!"
                    );
                    fs::remove_dir_all(&td).unwrap();
                };

            // (a) Equivalent path spellings (`/work/.f.rm-1` vs `/work/./.f.rm-1`) conflicting:
            let ev_a1 = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(
                TxQuarantineUnlink {
                    target_path: work.join("norm.md").display().to_string(),
                    quarantine_path: work.join(".norm.md.rm-1").display().to_string(),
                    expected_dev_ino: (1, 10),
                    expected_sha256: Some(sha256::hex_bytes(b"N1")),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                },
            ))
            .unwrap();
            let ev_a2 = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(
                TxQuarantineUnlink {
                    target_path: work.join("norm.md").display().to_string(),
                    quarantine_path: format!("{}/./.norm.md.rm-1", work.display()),
                    expected_dev_ino: (1, 99),
                    expected_sha256: Some(sha256::hex_bytes(b"N2")),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                },
            ))
            .unwrap();
            // Intentionally omit trailing `\n` to prove tail repair does NOT mutate tx_dir!
            run_expect_no_mutation(
                "r33-p102-norm",
                &empty_journal("r33-p102-norm"),
                Some(&format!("{ev_a1}\n{ev_a2}")),
                None,
                "R32 P1-02",
            );

            // (b) Primary `quarantine_path` ending with `.iso` companion suffix:
            let mut j_iso = empty_journal("r33-p102-iso-suffix");
            j_iso.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: work.join("iso.md").display().to_string(),
                quarantine_path: work.join(".iso.md.rm-1.iso").display().to_string(),
                expected_dev_ino: (2, 10),
                expected_sha256: Some(sha256::hex_bytes(b"ISO")),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            run_expect_no_mutation("r33-p102-iso-suffix", &j_iso, None, None, "R32 P1-02");

            // (c) `is_symlink: Some(true)` carrying regular-file `expected_sha256`:
            let mut j_sym = empty_journal("r33-p102-sym-sha");
            j_sym.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: work.join("sym.md").display().to_string(),
                quarantine_path: work.join(".sym.md.rm-1").display().to_string(),
                expected_dev_ino: (3, 10),
                expected_sha256: Some(sha256::hex_bytes(b"BAD_SYM_SHA")),
                is_symlink: Some(true),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            run_expect_no_mutation("r33-p102-sym-sha", &j_sym, None, None, "R32 P1-02");

            // (d) First `QuarantineUnlinkIntent` in `journal.events.jsonl` starting non-initial:
            let ev_non_init = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(
                TxQuarantineUnlink {
                    target_path: work.join("init.md").display().to_string(),
                    quarantine_path: work.join(".init.md.rm-1").display().to_string(),
                    expected_dev_ino: (4, 10),
                    expected_sha256: Some(sha256::hex_bytes(b"INIT")),
                    is_symlink: Some(false),
                    detach_state: Some(QuarantineDetachState::Detached),
                    detached_dev_ino: Some((4, 10)),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                },
            ))
            .unwrap();
            run_expect_no_mutation(
                "r33-p102-non-init",
                &empty_journal("r33-p102-non-init"),
                Some(&ev_non_init),
                None,
                "R32 P1-02",
            );
        }

        // 5. R32 P1-04: Exact Round 31 `v4` upgrade fixtures across `journal.json`,
        //    `journal.cleanup.jsonl`, and `journal.events.jsonl` (including unterminated tails!):
        {
            // (a) Round 31 `journal.json` with `"detach_confirmed": false` + unrelated `X`:
            let tx_r31_j = "r33-p104-r31-json";
            let td_j = TransactionJournal::dir(&const_home, tx_r31_j);
            fs::create_dir_all(&td_j).unwrap();
            let t_j = work.join("r31-j.md");
            let q_j = work.join(".r31-j.md.rm-1");
            fs::write(&q_j, b"R31_JSON_FOREIGN_X").unwrap();
            let r31_json = serde_json::json!({
                "schema": TRANSACTION_SCHEMA,
                "transfer_id": tx_r31_j,
                "archive_sha256": "a".repeat(64),
                "pack_id": "p-r31-j",
                "state": "APPLYING",
                "updated_at": "2026-12-16T00:00:00Z",
                "quarantine_unlinks": [{
                    "target_path": t_j.display().to_string(),
                    "quarantine_path": q_j.display().to_string(),
                    "expected_dev_ino": [801, 802],
                    "expected_sha256": sha256::hex_bytes(b"R31_J_B"),
                    "is_symlink": false,
                    "detach_confirmed": false
                }]
            });
            fs::write(td_j.join("journal.json"), r31_json.to_string()).unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!t_j.exists() && fs::read(&q_j).unwrap() == b"R31_JSON_FOREIGN_X");
            fs::remove_dir_all(&td_j).unwrap();

            // (b) Round 31 `journal.events.jsonl` with UNTERMINATED `{"ev":"quarantine_detach_outcome","quarantine_path":...,"detached":false}`:
            let tx_r31_evf = "r33-p104-r31-ev-false";
            let td_evf = TransactionJournal::dir(&const_home, tx_r31_evf);
            fs::create_dir_all(&td_evf).unwrap();
            let t_evf = work.join("r31-evf.md");
            let q_evf = work.join(".r31-evf.md.rm-1");
            fs::write(&q_evf, b"R31_EVF_FOREIGN_X").unwrap();
            fs::write(
                td_evf.join("journal.json"),
                serde_json::to_vec(&empty_journal(tx_r31_evf)).unwrap(),
            )
            .unwrap();
            let r31_ev_intent = serde_json::json!({
                "ev": "quarantine_unlink_intent",
                "target_path": t_evf.display().to_string(),
                "quarantine_path": q_evf.display().to_string(),
                "expected_dev_ino": [803, 804],
                "expected_sha256": sha256::hex_bytes(b"R31_EVF_B"),
                "is_symlink": false
            });
            let r31_ev_outcome_false = serde_json::json!({
                "ev": "quarantine_detach_outcome",
                "quarantine_path": q_evf.display().to_string(),
                "detached": false
            });
            // NO trailing `\n` — MUST decode cleanly and NOT be stripped as torn tail!
            fs::write(
                td_evf.join("journal.events.jsonl"),
                format!("{r31_ev_intent}\n{r31_ev_outcome_false}"),
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!t_evf.exists() && fs::read(&q_evf).unwrap() == b"R31_EVF_FOREIGN_X");
            fs::remove_dir_all(&td_evf).unwrap();

            // (c) Round 31 `journal.events.jsonl` with UNTERMINATED `"detached": true` + unknown
            //     occupant `X` -> decodes to `LegacyDetachedUnpinned`, FAILS CLOSED preserving `X`
            //     AND preserving the journal (NEVER promotes `X` and NEVER strips the legacy line)!
            let tx_r31_evt = "r33-p104-r31-ev-true";
            let td_evt = TransactionJournal::dir(&const_home, tx_r31_evt);
            fs::create_dir_all(&td_evt).unwrap();
            let t_evt = work.join("r31-evt.md");
            let q_evt = work.join(".r31-evt.md.rm-1");
            fs::write(&q_evt, b"R31_EVT_UNKNOWN_X").unwrap();
            fs::write(
                td_evt.join("journal.json"),
                serde_json::to_vec(&empty_journal(tx_r31_evt)).unwrap(),
            )
            .unwrap();
            let r31_evt_intent = serde_json::json!({
                "ev": "quarantine_unlink_intent",
                "target_path": t_evt.display().to_string(),
                "quarantine_path": q_evt.display().to_string(),
                "expected_dev_ino": [805, 806],
                "expected_sha256": sha256::hex_bytes(b"R31_EVT_B"),
                "is_symlink": false
            });
            let r31_evt_outcome_true = serde_json::json!({
                "ev": "quarantine_detach_outcome",
                "quarantine_path": q_evt.display().to_string(),
                "detached": true
            });
            fs::write(
                td_evt.join("journal.events.jsonl"),
                format!("{r31_evt_intent}\n{r31_evt_outcome_true}"),
            )
            .unwrap();
            let err_evt = recover_incomplete_transactions(&const_home).expect_err(
                "R32 P1-04: Round 31 detached:true with unknown occupant MUST fail closed!",
            );
            assert!(
                format!("{err_evt:#}").contains("R32 P0-04"),
                "expected R32 P0-04 fail-closed error, got: {err_evt:#}"
            );
            assert!(!t_evt.exists() && fs::read(&q_evt).unwrap() == b"R31_EVT_UNKNOWN_X");
            // Verify the legacy outcome line was NOT stripped during tail repair:
            let ev_text_after = fs::read_to_string(td_evt.join("journal.events.jsonl")).unwrap();
            assert!(
                ev_text_after.contains("\"detached\":true"),
                "R32 P1-04: valid unterminated Round 31 outcome line MUST NOT be stripped!"
            );
            fs::remove_dir_all(&td_evt).unwrap();

            // (d) Round 31 `journal.cleanup.jsonl` with `"detach_confirmed": false` (unterminated):
            let tx_r31_cl = "r33-p104-r31-cleanup";
            let td_cl = TransactionJournal::dir(&const_home, tx_r31_cl);
            fs::create_dir_all(&td_cl).unwrap();
            let t_cl = work.join("r31-cl.md");
            let q_cl = work.join(".r31-cl.md.rm-1");
            fs::write(&q_cl, b"R31_CLEANUP_FOREIGN_X").unwrap();
            fs::write(
                td_cl.join("journal.json"),
                serde_json::to_vec(&empty_journal(tx_r31_cl)).unwrap(),
            )
            .unwrap();
            let cl_l1 = serde_json::json!({
                "target_path": t_cl.display().to_string(),
                "quarantine_path": q_cl.display().to_string(),
                "expected_dev_ino": [807, 808],
                "expected_sha256": sha256::hex_bytes(b"R31_CL_B"),
                "is_symlink": false
            });
            let cl_l2 = serde_json::json!({
                "target_path": t_cl.display().to_string(),
                "quarantine_path": q_cl.display().to_string(),
                "expected_dev_ino": [807, 808],
                "expected_sha256": sha256::hex_bytes(b"R31_CL_B"),
                "is_symlink": false,
                "detach_confirmed": false
            });
            fs::write(
                td_cl.join("journal.cleanup.jsonl"),
                format!("{cl_l1}\n{cl_l2}"),
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!t_cl.exists() && fs::read(&q_cl).unwrap() == b"R31_CLEANUP_FOREIGN_X");
            fs::remove_dir_all(&td_cl).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    /// Round-34 closure suite (`R33-P0-01`, `R33-P0-03`, `R33-P0-06`, `R33-P1-01`, §6B, §6C) in `unpack.rs`.
    #[test]
    #[cfg(unix)]
    fn r34_unpack_unobserved_exchange_sync_legacy_and_three_link_controls() {
        use std::os::unix::fs::MetadataExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r34-unpack-{}-{nanos}",
            std::process::id(),
        ));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "b".repeat(64),
            pack_id: format!("pack-{tx_id}"),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // 1. R33-P0-01 (§6C #1): Native exchange interrupted BEFORE durable observation +
        //    independent `X` replaces `.swap-*` -> unpack recovery FAILS CLOSED preserving `dest`,
        //    `swap`, backup `A`, and `Applying` journal, AND a second recovery pass repeats fail-closed!
        {
            let tx_id = "r34-p001-unobs-fwd";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            let rb_dir = tx_dir.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest = work.join("r34-p001-unobs.md");
            let bak = rb_dir.join("op-00000.bak");
            let orig_a = b"ORIG_A_UNOBS_UNPACK_R34";
            let staged_b = b"STAGED_B_UNOBS_UNPACK_R34";
            let indep_x = b"INDEP_X_REPLACING_UNOBS_SWAP_R34";
            fs::write(&dest, orig_a).unwrap();
            fs::write(&bak, orig_a).unwrap();
            let (a_sha, a_stat) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let a_id = stat_dev_ino_no_follow_strict(&dest).unwrap();
            let mut j = empty_journal(tx_id);
            j.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:r34-p001-unobs".to_string(),
                dest_path: dest.display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(a_sha.clone()),
                expected_preimage_dev_ino: a_id,
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(staged_b),
                backup_path: Some(bak.display().to_string()),
                staging_dev_ino: None,
                staging_path: None,
                swap_path: None,
                in_progress: true,
                refused: false,
                completed: false,
            });
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            // Simulate crash IMMEDIATELY after `RENAME_SWAP` and BEFORE `on_displaced_observed`
            // (R34 §6C #1: gated ONLY by strict capability probe, NEVER by an error-string `if`!):
            if crate::brain::archive::probe_fs_supports_atomic_exchange(&work) {
                let mut recorded_swap: Option<PathBuf> = None;
                crate::brain::archive::TEST_AFTER_EXCHANGE_ABORT_ONCE.set(true);
                let sim_err = replace_atomic_checked_preimage_mode_with_full_wal(
                    &dest,
                    staged_b,
                    0o600,
                    a_stat,
                    Some(a_sha.as_str()),
                    |st_id, sp| {
                        recorded_swap = sp.clone();
                        j.append_event(
                            &const_home,
                            TxJournalEvent::OpStart {
                                op_index: 0,
                                backup_path: Some(bak.display().to_string()),
                                staging_dev_ino: st_id,
                                staging_path: None,
                                swap_path: sp.map(|p| p.display().to_string()),
                                expected_preimage_dev_ino: a_id,
                                original_mode: Some(0o600),
                            },
                        )
                    },
                    |_, _, _| {
                        panic!("R33 P0-01: observation must not fire when aborted before stat!")
                    },
                    |_, _| panic!("R33 P0-01: verified disposition must not fire when aborted!"),
                )
                .expect_err(
                    "R34 §6C #1: exchange-capable FS MUST hit injected post-exchange abort!",
                );
                crate::brain::archive::TEST_AFTER_EXCHANGE_ABORT_ONCE.set(false);
                assert!(
                    format!("{sim_err:#}").contains("R26 §6 #3"),
                    "R34 §6C #1: expected injected post-exchange abort error, got: {sim_err:#}"
                );
                let sp = recorded_swap.expect("OpStart recorded swap_path");
                assert!(
                    !tx_dir.join(DISPLACED_VERIFIED_WAL_NAME).exists(),
                    "R33 P0-01: no durable observation exists after pre-observation crash"
                );
                // Independent X replaces the unobserved swap sibling:
                let tmp_x = work.join(".r34-unobs-x.tmp");
                fs::write(&tmp_x, indep_x).unwrap();
                fs::rename(&tmp_x, &sp).unwrap();

                for pass in 1..=2 {
                    let err = recover_incomplete_transactions(&const_home).expect_err(
                        "R33 P0-01: unobserved exchange with X MUST fail closed on every pass!",
                    );
                    assert!(
                        format!("{err:#}").contains("R33 P0-01"),
                        "pass {pass}: expected R33 P0-01 error, got: {err:#}"
                    );
                    assert_eq!(
                        fs::read(&dest).unwrap(),
                        staged_b,
                        "pass {pass}: dest MUST NOT promote unrelated X!"
                    );
                    assert_eq!(
                        fs::read(&sp).unwrap(),
                        indep_x,
                        "pass {pass}: swap sibling X MUST remain untouched!"
                    );
                    assert_eq!(
                        fs::read(&bak).unwrap(),
                        orig_a,
                        "pass {pass}: backup A MUST NEVER retire on unobserved exchange!"
                    );
                    let reloaded: TransactionJournal =
                        serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap())
                            .unwrap();
                    assert_eq!(reloaded.state, TxState::Applying);
                }
            }
            fs::remove_dir_all(&tx_dir).unwrap();

            // (b) Step 0.5 unobserved rollback exchange (`TxRollbackSwap` with NO durable
            //     observation, `target` holding restored backup `A`, `swap_p` holding `X`):
            let tx_rb = "r34-p001-unobs-rb";
            let tx_dir_rb = TransactionJournal::dir(&const_home, tx_rb);
            let rb_dir_rb = tx_dir_rb.join("rollback");
            fs::create_dir_all(&rb_dir_rb).unwrap();
            let dest_rb = work.join("r34-p001-unobs-rb.md");
            let swap_rb = work.join(".r34-p001-unobs-rb.md.swap-rb1");
            let bak_rb = rb_dir_rb.join("op-00000.bak");
            fs::write(&dest_rb, orig_a).unwrap();
            let rb_stg_id = stat_dev_ino_no_follow_strict(&dest_rb).unwrap().unwrap();
            fs::write(&swap_rb, indep_x).unwrap();
            fs::write(&bak_rb, orig_a).unwrap();
            let mut j_rb = empty_journal(tx_rb);
            j_rb.rollback_swaps.push(TxRollbackSwap {
                target_path: dest_rb.display().to_string(),
                swap_path: swap_rb.display().to_string(),
                staging_dev_ino: Some(rb_stg_id),
                replacement_sha256: sha256::hex_bytes(orig_a),
                expected_displaced_sha256: Some(sha256::hex_bytes(staged_b)),
                expected_displaced_dev_ino: Some((720_001, 720_002)),
                is_fallback_quarantine: Some(false),
                direction: Some(SwapDirection::Rollback),
                is_rollback_op: Some(true),
                paired_swap_path: None,
            });
            j_rb.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:r34-p001-unobs-rb".to_string(),
                dest_path: dest_rb.display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                expected_preimage_dev_ino: Some((720_003, 720_004)),
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(staged_b),
                backup_path: Some(bak_rb.display().to_string()),
                staging_dev_ino: Some((720_001, 720_002)),
                staging_path: None,
                swap_path: None,
                in_progress: false,
                refused: false,
                completed: true,
            });
            fs::write(
                tx_dir_rb.join("journal.json"),
                serde_json::to_vec(&j_rb).unwrap(),
            )
            .unwrap();
            for pass in 1..=2 {
                let err_rb = recover_incomplete_transactions(&const_home).expect_err(
                    "R33 P0-01: Step 0.5 unobserved rollback exchange MUST fail closed!",
                );
                assert!(
                    format!("{err_rb:#}").contains("R33 P0-01"),
                    "pass {pass}: expected R33 P0-01 error in Step 0.5, got: {err_rb:#}"
                );
                assert_eq!(fs::read(&dest_rb).unwrap(), orig_a);
                assert_eq!(fs::read(&swap_rb).unwrap(), indep_x);
                assert_eq!(fs::read(&bak_rb).unwrap(), orig_a);
            }
            fs::remove_dir_all(&tx_dir_rb).unwrap();
        }

        // 2. R33-P0-03 (§6C #3): Full unpack recovery after failed restore dir-fsync -> restart
        //    with absent quarantine + second injected dir-fsync failure MUST STILL refuse `Disposed`
        //    and keep journal `Applying` -> third pass syncs, persists `Disposed`, and retires!
        {
            let tx_id = "r34-p003-unpack-sync";
            let tx_dir = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&tx_dir).unwrap();
            let t_p = work.join("r34-p003-u.md");
            let q_p = work.join(".r34-p003-u.md.rm-0001");
            let orig_b = b"ORIG_B_R34_P003_U";
            let edited_b = b"EDITED_DETACHED_R34_P003_U";
            fs::write(&q_p, edited_b).unwrap();
            let q_id = stat_dev_ino_no_follow_strict(&q_p).unwrap().unwrap();
            let mut j = empty_journal(tx_id);
            j.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_p.display().to_string(),
                quarantine_path: q_p.display().to_string(),
                expected_dev_ino: q_id,
                expected_sha256: Some(sha256::hex_bytes(orig_b)),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::DetachedGuarded),
                detached_dev_ino: Some(q_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(tx_dir.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();

            // Pre-create empty `journal.events.jsonl` so Pass 1b's `PreUnlink` append does not
            // consume `TEST_FSYNC_DIR_FAIL_ONCE` on first WAL-file creation!
            fs::write(tx_dir.join("journal.events.jsonl"), b"").unwrap();
            // Pass 1a (`R36` P0-02): `linkat(q_p -> t_p)` succeeds then fails post-linkat
            // `fsync_dir_fd_strict` strictly BEFORE `PreUnlink`/`unlinkat(q_p)`!
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let e1a = recover_incomplete_transactions(&const_home).expect_err(
                "R33 P0-03 / R36 P0-02: Pass 1a unpack post-linkat dir-fsync failure MUST fail!",
            );
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(format!("{e1a:#}").contains("fsync directory"));
            assert!(q_p.exists() && fs::read(&t_p).unwrap() == edited_b);
            assert_eq!(fs::symlink_metadata(&t_p).unwrap().nlink(), 2);

            // Pass 1b: restart removes 2-link alias `q_p` (`PreUnlink` -> `unlinkat(q_p)`) and
            // fails post-unlink `fsync_dir_fd_strict` strictly BEFORE `Disposed`!
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let e1 = recover_incomplete_transactions(&const_home)
                .expect_err("R33 P0-03: Pass 1b unpack restore dir-fsync failure MUST fail!");
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(format!("{e1:#}").contains("fsync directory"));
            assert!(!q_p.exists() && fs::read(&t_p).unwrap() == edited_b);
            assert!(
                !tx_dir.join("journal.events.jsonl").exists()
                    || !fs::read_to_string(tx_dir.join("journal.events.jsonl"))
                        .unwrap()
                        .contains("disposed"),
                "R33 P0-03: Disposed MUST NOT be persisted when Pass 1 dir-fsync fails!"
            );

            // Pass 2: quarantine is NOW ABSENT, arm `TEST_FSYNC_DIR_FAIL_ONCE` AGAIN!
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let e2 = recover_incomplete_transactions(&const_home)
                .expect_err("R33 P0-03: Pass 2 absent-path dir-fsync failure MUST still fail!");
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(format!("{e2:#}").contains("fsync directory"));
            let j2: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(j2.state, TxState::Applying);

            // Pass 3 (§6C #3): dir-fsync succeeds, inject ACTUAL disposition-persistence failure!
            TEST_UNPACK_QUARANTINE_DISPOSED_FAIL_ONCE.set(true);
            let e3 = recover_incomplete_transactions(&const_home)
                .expect_err("R34 §6C #3: Pass 3 disposition persistence failure MUST fail!");
            TEST_UNPACK_QUARANTINE_DISPOSED_FAIL_ONCE.set(false);
            assert!(
                format!("{e3:#}").contains("injected R35 §6C #3 unpack quarantine Disposed"),
                "expected injected disposition failure, got: {e3:#}"
            );
            let j3_mid: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(j3_mid.state, TxState::Applying);
            assert_eq!(fs::read(&t_p).unwrap(), edited_b);

            // Pass 4: restart after real disposition failure -> persists `Disposed` & retires!
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(fs::read(&t_p).unwrap(), edited_b);
            let j4: TransactionJournal =
                serde_json::from_slice(&fs::read(tx_dir.join("journal.json")).unwrap()).unwrap();
            assert_eq!(j4.state, TxState::RolledBack);
            fs::remove_dir_all(&tx_dir).unwrap();
        }

        // 3. R33-P0-06 & §6B:
        //    (a) Round 31 `journal.json` `"detach_confirmed": false` + surviving 2-link alias pair
        //        -> drops `q` (`2 -> 1`) and converges cleanly!
        //    (b) Round 31 `journal.events.jsonl` `"detached": false` + surviving 2-link alias pair
        //        -> drops `q` (`2 -> 1`) and converges cleanly!
        //    (c) Positive control: Round 31 `"detach_confirmed": true` (`LegacyDetachedUnpinned`)
        //        with matching owned inode -> unlinks owned file and retires cleanly!
        {
            // (a) Round 31 journal.json `detach_confirmed: false` + surviving 2-link alias:
            let tx_a = "r34-p006-r31-json-alias";
            let td_a = TransactionJournal::dir(&const_home, tx_a);
            fs::create_dir_all(&td_a).unwrap();
            let t_a = work.join("r34-r31-ja.md");
            let q_a = work.join(".r34-r31-ja.md.rm-1");
            let bytes_a = b"R31_DETACH_FALSE_2LINK_BYTES";
            fs::write(&t_a, bytes_a).unwrap();
            fs::hard_link(&t_a, &q_a).unwrap();
            let a_id = stat_dev_ino_no_follow_strict(&t_a).unwrap().unwrap();
            assert_eq!(fs::symlink_metadata(&t_a).unwrap().nlink(), 2);
            let r31_ja = serde_json::json!({
                "schema": TRANSACTION_SCHEMA,
                "transfer_id": tx_a,
                "archive_sha256": "a".repeat(64),
                "pack_id": "p-r34-ja",
                "state": "APPLYING",
                "updated_at": "2026-12-17T00:00:00Z",
                "quarantine_unlinks": [{
                    "target_path": t_a.display().to_string(),
                    "quarantine_path": q_a.display().to_string(),
                    "expected_dev_ino": [a_id.0, a_id.1],
                    "expected_sha256": sha256::hex_bytes(bytes_a),
                    "is_symlink": false,
                    "detach_confirmed": false
                }],
                "ops": []
            });
            fs::write(
                td_a.join("journal.json"),
                serde_json::to_vec(&r31_ja).unwrap(),
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(
                !q_a.exists(),
                "R33 P0-06: surviving 2-link alias q MUST be dropped!"
            );
            assert_eq!(fs::symlink_metadata(&t_a).unwrap().nlink(), 1);
            assert_eq!(fs::read(&t_a).unwrap(), bytes_a);
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 0);
            fs::remove_dir_all(&td_a).unwrap();

            // (b) Round 31 journal.events.jsonl `detached: false` + surviving 2-link alias:
            let tx_b = "r34-p006-r31-evt-alias";
            let td_b = TransactionJournal::dir(&const_home, tx_b);
            fs::create_dir_all(&td_b).unwrap();
            let t_b = work.join("r34-r31-eb.md");
            let q_b = work.join(".r34-r31-eb.md.rm-1");
            let bytes_b = b"R31_EVT_DETACH_FALSE_2LINK_BYTES";
            fs::write(&t_b, bytes_b).unwrap();
            fs::hard_link(&t_b, &q_b).unwrap();
            let b_id = stat_dev_ino_no_follow_strict(&t_b).unwrap().unwrap();
            fs::write(
                td_b.join("journal.json"),
                serde_json::to_vec(&empty_journal(tx_b)).unwrap(),
            )
            .unwrap();
            let ev1 = serde_json::json!({
                "ev": "quarantine_unlink_intent",
                "target_path": t_b.display().to_string(),
                "quarantine_path": q_b.display().to_string(),
                "expected_dev_ino": [b_id.0, b_id.1],
                "expected_sha256": sha256::hex_bytes(bytes_b),
                "is_symlink": false
            });
            let ev2 = serde_json::json!({
                "ev": "quarantine_detach_outcome",
                "quarantine_path": q_b.display().to_string(),
                "detached": false
            });
            fs::write(td_b.join("journal.events.jsonl"), format!("{ev1}\n{ev2}")).unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!q_b.exists() && fs::symlink_metadata(&t_b).unwrap().nlink() == 1);
            assert_eq!(fs::read(&t_b).unwrap(), bytes_b);
            fs::remove_dir_all(&td_b).unwrap();

            // (c) Positive control: Round 31 `detach_confirmed: true` with matching owned inode:
            let tx_c = "r34-p104-r31-true-pos";
            let td_c = TransactionJournal::dir(&const_home, tx_c);
            fs::create_dir_all(&td_c).unwrap();
            let t_c = work.join("r34-r31-tc.md");
            let q_c = work.join(".r34-r31-tc.md.rm-1");
            let bytes_c = b"R31_DETACH_TRUE_MATCHING_OWNED_BYTES";
            fs::write(&q_c, bytes_c).unwrap();
            let c_id = stat_dev_ino_no_follow_strict(&q_c).unwrap().unwrap();
            let r31_tc = serde_json::json!({
                "schema": TRANSACTION_SCHEMA,
                "transfer_id": tx_c,
                "archive_sha256": "c".repeat(64),
                "pack_id": "p-r34-tc",
                "state": "APPLYING",
                "updated_at": "2026-12-17T00:00:00Z",
                "quarantine_unlinks": [{
                    "target_path": t_c.display().to_string(),
                    "quarantine_path": q_c.display().to_string(),
                    "expected_dev_ino": [c_id.0, c_id.1],
                    "expected_sha256": sha256::hex_bytes(bytes_c),
                    "is_symlink": false,
                    "detach_confirmed": true
                }],
                "ops": []
            });
            fs::write(
                td_c.join("journal.json"),
                serde_json::to_vec(&r31_tc).unwrap(),
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!q_c.exists() && !t_c.exists());
            let jc: TransactionJournal =
                serde_json::from_slice(&fs::read(td_c.join("journal.json")).unwrap()).unwrap();
            assert_eq!(jc.state, TxState::RolledBack);
            fs::remove_dir_all(&td_c).unwrap();
        }

        // 4. R33-P1-01 (§6C #6): Interrupted `.iso2` fallback leaving 3 owned hard links
        //    `(T, Q, Q.iso2)` with `Q.iso = foreign X` -> unpack recovery converges cleanly!
        {
            let tx_3 = "r34-p101-unpack-3link";
            let td_3 = TransactionJournal::dir(&const_home, tx_3);
            fs::create_dir_all(&td_3).unwrap();
            let t_3 = work.join("r34-3link.md");
            let q_3 = work.join(".r34-3link.md.rm-1");
            let iso_3 = iso_sibling_path_for(&q_3).unwrap();
            let iso2_3 = iso2_sibling_path_for(&q_3).unwrap();
            let owned_3 = b"UNPACK_THREE_LINK_OWNED_B_R34";
            let foreign_3 = b"UNPACK_FOREIGN_X_IN_ISO_R34";
            fs::write(&t_3, owned_3).unwrap();
            fs::hard_link(&t_3, &q_3).unwrap();
            fs::hard_link(&q_3, &iso2_3).unwrap();
            fs::write(&iso_3, foreign_3).unwrap();
            let id_3 = stat_dev_ino_no_follow_strict(&t_3).unwrap().unwrap();
            assert_eq!(fs::symlink_metadata(&t_3).unwrap().nlink(), 3);
            let mut j_3 = empty_journal(tx_3);
            j_3.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_3.display().to_string(),
                quarantine_path: q_3.display().to_string(),
                expected_dev_ino: id_3,
                expected_sha256: Some(sha256::hex_bytes(owned_3)),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_3.join("journal.json"), serde_json::to_vec(&j_3).unwrap()).unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(fs::symlink_metadata(&t_3).unwrap().nlink(), 1);
            assert_eq!(fs::read(&t_3).unwrap(), owned_3);
            assert!(!q_3.exists() && !iso2_3.exists());
            assert_eq!(fs::read(&iso_3).unwrap(), foreign_3);
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 0);
            fs::remove_dir_all(&td_3).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    /// Round-35 closure suite (`R34-P0-01`, `R34-P0-04`, `R34-P1-01`, `R34-P1-03`, `R34-P2-01`,
    /// and §6C #6) in `unpack.rs`.
    #[test]
    #[cfg(unix)]
    fn r35_unpack_closure_all_blocking_and_high_controls() {
        use std::os::unix::fs::MetadataExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "constant-r35-unpack-{}-{nanos}",
            std::process::id(),
        ));
        let const_home = root.join(".constant");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "f".repeat(64),
            pack_id: format!("pack-{tx_id}"),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // 1. R34-P0-01: Historical Round-33 `displaced_verified.jsonl` observation (omitting
        //    `preimage_verified` -> `false`), contradictory `expected != observed`, and missing
        //    `expected_preimage_dev_ino: None` MUST ALL fail closed on Step 1 AND Step 0.5,
        //    preserving `dest`, `swap`, durable backup `A`, and `Applying` journal!
        {
            let orig_a = b"ORIG_A_R35_P001_UNPACK";
            let staged_b = b"STAGED_B_R35_P001_UNPACK";
            let rogue_x = b"ROGUE_X_MUST_NEVER_BE_INSTALLED_R35";

            for (case_idx, case_name) in [
                (0, "legacy-r33-unverified"),
                (1, "contradictory-expected"),
                (2, "missing-expected"),
            ] {
                let tx_id = format!("r35-p001-step1-{case_name}");
                let td = TransactionJournal::dir(&const_home, &tx_id);
                let rb = td.join("rollback");
                fs::create_dir_all(&rb).unwrap();
                let dest = work.join(format!("p001-s1-{case_idx}.md"));
                let swap_p = work.join(format!(".p001-s1-{case_idx}.md.swap-0001"));
                let bak = rb.join("op-00000.bak");
                fs::write(&dest, staged_b).unwrap();
                let b_id = stat_dev_ino_no_follow_strict(&dest).unwrap().unwrap();
                fs::write(&swap_p, rogue_x).unwrap();
                let x_id = stat_dev_ino_no_follow_strict(&swap_p).unwrap().unwrap();
                fs::write(&bak, orig_a).unwrap();

                let exp_pre_id = match case_idx {
                    0 => Some(x_id), // Even if IDs match, `preimage_verified` omitted/false -> fail closed!
                    1 => Some((888_001, 888_002)), // Contradicts observed `x_id`!
                    _ => None,       // Missing expected preimage ID!
                };
                let mut j = empty_journal(&tx_id);
                j.ops.push(TxFileOp {
                    op_index: 0,
                    artifact_id: format!("core:{tx_id}"),
                    dest_path: dest.display().to_string(),
                    create_only: false,
                    expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                    expected_preimage_dev_ino: exp_pre_id,
                    original_mode: Some(0o600),
                    proposed_native_sha256: sha256::hex_bytes(staged_b),
                    backup_path: Some(bak.display().to_string()),
                    staging_dev_ino: Some(b_id),
                    staging_path: None,
                    swap_path: Some(swap_p.display().to_string()),
                    in_progress: true,
                    refused: false,
                    completed: false,
                });
                fs::write(td.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
                let wal_json = if case_idx == 0 {
                    // Exact Round-33 wire format omitting `preimage_verified`!
                    serde_json::json!({
                        "target_path": dest.display().to_string(),
                        "swap_path": swap_p.display().to_string(),
                        "staging_dev_ino": [b_id.0, b_id.1],
                        "observed_displaced_dev_ino": [x_id.0, x_id.1]
                    })
                } else {
                    serde_json::json!({
                        "target_path": dest.display().to_string(),
                        "swap_path": swap_p.display().to_string(),
                        "staging_dev_ino": [b_id.0, b_id.1],
                        "observed_displaced_dev_ino": [x_id.0, x_id.1],
                        "preimage_verified": true
                    })
                };
                fs::write(
                    td.join(DISPLACED_VERIFIED_WAL_NAME),
                    format!("{wal_json}\n"),
                )
                .unwrap();

                for pass in 1..=2 {
                    let err = recover_incomplete_transactions(&const_home).expect_err(
                        "R34 P0-01: unverified/contradictory swap observation MUST fail closed!",
                    );
                    assert!(
                        format!("{err:#}").contains("R33 P0-01")
                            || (case_idx == 2
                                && format!("{err:#}")
                                    .contains("without explicit staging/preimage")),
                        "case {case_name} pass {pass}: expected R33 P0-01 / missing-preimage fail-closed error, got: {err:#}"
                    );
                    assert_eq!(fs::read(&dest).unwrap(), staged_b);
                    assert_eq!(fs::read(&swap_p).unwrap(), rogue_x);
                    assert_eq!(fs::read(&bak).unwrap(), orig_a);
                    let reloaded: TransactionJournal =
                        serde_json::from_slice(&fs::read(td.join("journal.json")).unwrap())
                            .unwrap();
                    assert_eq!(reloaded.state, TxState::Applying);
                }
                fs::remove_dir_all(&td).unwrap();
            }

            // Step 0.5 legacy Round-33 unverified observation MUST ALSO fail closed:
            let tx_rb = "r35-p001-step05-legacy";
            let td_rb = TransactionJournal::dir(&const_home, tx_rb);
            let rb_dir = td_rb.join("rollback");
            fs::create_dir_all(&rb_dir).unwrap();
            let dest_rb = work.join("p001-s05.md");
            let swap_rb = work.join(".p001-s05.md.swap-rb");
            let bak_rb = rb_dir.join("op-00000.bak");
            fs::write(&dest_rb, orig_a).unwrap();
            let a_id_rb = stat_dev_ino_no_follow_strict(&dest_rb).unwrap().unwrap();
            fs::write(&swap_rb, rogue_x).unwrap();
            let x_id_rb = stat_dev_ino_no_follow_strict(&swap_rb).unwrap().unwrap();
            fs::write(&bak_rb, orig_a).unwrap();
            let mut j_rb = empty_journal(tx_rb);
            j_rb.rollback_swaps.push(TxRollbackSwap {
                target_path: dest_rb.display().to_string(),
                swap_path: swap_rb.display().to_string(),
                staging_dev_ino: Some(a_id_rb),
                replacement_sha256: sha256::hex_bytes(orig_a),
                expected_displaced_sha256: Some(sha256::hex_bytes(staged_b)),
                expected_displaced_dev_ino: Some(x_id_rb),
                is_fallback_quarantine: Some(false),
                direction: Some(SwapDirection::Rollback),
                is_rollback_op: Some(true),
                paired_swap_path: None,
            });
            j_rb.ops.push(TxFileOp {
                op_index: 0,
                artifact_id: "core:r35-p001-s05".to_string(),
                dest_path: dest_rb.display().to_string(),
                create_only: false,
                expected_preimage_sha256: Some(sha256::hex_bytes(orig_a)),
                expected_preimage_dev_ino: Some((740_001, 740_002)),
                original_mode: Some(0o600),
                proposed_native_sha256: sha256::hex_bytes(staged_b),
                backup_path: Some(bak_rb.display().to_string()),
                staging_dev_ino: Some(x_id_rb),
                staging_path: None,
                swap_path: None,
                in_progress: false,
                refused: false,
                completed: true,
            });
            fs::write(
                td_rb.join("journal.json"),
                serde_json::to_vec(&j_rb).unwrap(),
            )
            .unwrap();
            fs::write(
                td_rb.join(DISPLACED_VERIFIED_WAL_NAME),
                format!(
                    "{}\n",
                    serde_json::json!({
                        "target_path": dest_rb.display().to_string(),
                        "swap_path": swap_rb.display().to_string(),
                        "staging_dev_ino": [a_id_rb.0, a_id_rb.1],
                        "observed_displaced_dev_ino": [x_id_rb.0, x_id_rb.1]
                    })
                ),
            )
            .unwrap();
            let err_s05 = recover_incomplete_transactions(&const_home)
                .expect_err("R34 P0-01: Step 0.5 legacy unverified observation MUST fail closed!");
            assert!(format!("{err_s05:#}").contains("R33 P0-01"));
            assert_eq!(fs::read(&dest_rb).unwrap(), orig_a);
            assert_eq!(fs::read(&swap_rb).unwrap(), rogue_x);
            assert_eq!(fs::read(&bak_rb).unwrap(), orig_a);
            // Direct unit check on `VerifiedDisplacedSwaps::classify_unexpected_occupant`: missing
            // `expected_displaced_dev_ino` OR `preimage_verified == false` MUST ALWAYS return `Unobserved`!
            let mut unit_obs = VerifiedDisplacedSwaps::default();
            unit_obs.record(VerifiedDisplacedSwapRecord {
                target_path: dest_rb.display().to_string(),
                swap_path: swap_rb.display().to_string(),
                staging_dev_ino: Some(a_id_rb),
                observed_displaced_dev_ino: Some(x_id_rb),
                preimage_verified: true,
            });
            assert_eq!(
                unit_obs.classify_unexpected_occupant(
                    &dest_rb.display().to_string(),
                    &swap_rb.display().to_string(),
                    Some(a_id_rb),
                    None,
                    x_id_rb,
                ),
                SwapUnexpectedDisposition::Unobserved
            );
            fs::remove_dir_all(&td_rb).unwrap();
        }

        // 2. R34-P0-04: Historical `Detached` with mismatched digest refuses restoration into
        //    vacant target; Round-32 contradictory `detached_dev_ino != expected_dev_ino` rejects
        //    BEFORE mutating a surviving 2-link alias!
        {
            let tx_h = "r35-p004-hist-detached";
            let td_h = TransactionJournal::dir(&const_home, tx_h);
            fs::create_dir_all(&td_h).unwrap();
            let th = work.join("r35-p004-hist.md");
            let qh = work.join(".r35-p004-hist.md.rm-1");
            let reused = b"REUSED_INODE_HIST_DETACHED_UNPACK";
            fs::write(&qh, reused).unwrap();
            let qh_id = stat_dev_ino_no_follow_strict(&qh).unwrap().unwrap();
            let mut jh = empty_journal(tx_h);
            jh.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: th.display().to_string(),
                quarantine_path: qh.display().to_string(),
                expected_dev_ino: qh_id,
                expected_sha256: Some(sha256::hex_bytes(b"ORIG_BEFORE_UNLINK_R33")),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some(qh_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_h.join("journal.json"), serde_json::to_vec(&jh).unwrap()).unwrap();
            let err_h = recover_incomplete_transactions(&const_home)
                .expect_err("R34 P0-04: historical Detached digest mismatch MUST fail closed!");
            assert!(format!("{err_h:#}").contains("R34 P0-04"));
            assert!(!th.exists() && fs::read(&qh).unwrap() == reused);
            fs::remove_dir_all(&td_h).unwrap();

            // Round-32 contradictory `detached_dev_ino != expected_dev_ino` rejected BEFORE alias drop:
            let tx_c = "r35-p004-contra-alias";
            let td_c = TransactionJournal::dir(&const_home, tx_c);
            fs::create_dir_all(&td_c).unwrap();
            let tc = work.join("r35-p004-contra.md");
            let qc = work.join(".r35-p004-contra.md.rm-1");
            fs::write(&tc, b"TWO_LINK_ALIAS_UNTOUCHED").unwrap();
            fs::hard_link(&tc, &qc).unwrap();
            let c_id = stat_dev_ino_no_follow_strict(&tc).unwrap().unwrap();
            let mut jc = empty_journal(tx_c);
            jc.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: tc.display().to_string(),
                quarantine_path: qc.display().to_string(),
                expected_dev_ino: c_id,
                expected_sha256: Some(sha256::hex_bytes(b"TWO_LINK_ALIAS_UNTOUCHED")),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::Detached),
                detached_dev_ino: Some((c_id.0, c_id.1.wrapping_add(77))),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_c.join("journal.json"), serde_json::to_vec(&jc).unwrap()).unwrap();
            let err_c = recover_incomplete_transactions(&const_home).expect_err(
                "R34 P0-04: contradictory detached_dev_ino MUST fail before alias mutation!",
            );
            assert!(format!("{err_c:#}").contains("R34 P0-04"));
            assert_eq!(fs::symlink_metadata(&tc).unwrap().nlink(), 2);
            assert!(qc.exists());
            fs::remove_dir_all(&td_c).unwrap();
        }

        // 3. R34-P1-01 (§6C #6): Crash strictly AFTER alias unlink and BEFORE `Disposed` on the
        //    3-link `(T, Q, Q.iso2)` + foreign `Q.iso` geometry -> `DetachedGuarded` was durably
        //    persisted strictly BEFORE dropping the alias, so restart recovery converges cleanly
        //    without wedging on foreign `Q.iso`!
        {
            let tx_a = "r35-p101-alias-crash-between";
            let td_a = TransactionJournal::dir(&const_home, tx_a);
            fs::create_dir_all(&td_a).unwrap();
            let ta = work.join("r35-p101-3link.md");
            let qa = work.join(".r35-p101-3link.md.rm-1");
            let iso_a = iso_sibling_path_for(&qa).unwrap();
            let iso2_a = iso2_sibling_path_for(&qa).unwrap();
            let owned_a = b"OWNED_3LINK_ALIAS_CRASH_R35";
            let foreign_a = b"FOREIGN_X_AT_Q_ISO_R35";
            fs::write(&ta, owned_a).unwrap();
            fs::hard_link(&ta, &qa).unwrap();
            fs::hard_link(&qa, &iso2_a).unwrap();
            fs::write(&iso_a, foreign_a).unwrap();
            let id_a = stat_dev_ino_no_follow_strict(&ta).unwrap().unwrap();
            assert_eq!(fs::symlink_metadata(&ta).unwrap().nlink(), 3);
            let mut ja = empty_journal(tx_a);
            ja.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: ta.display().to_string(),
                quarantine_path: qa.display().to_string(),
                expected_dev_ino: id_a,
                expected_sha256: Some(sha256::hex_bytes(owned_a)),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_a.join("journal.json"), serde_json::to_vec(&ja).unwrap()).unwrap();

            // Pass 1: aborts strictly AFTER alias removal and BEFORE `Disposed`!
            TEST_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(true);
            let err_ab = recover_incomplete_transactions(&const_home).expect_err(
                "R34 P1-01: Pass 1 must abort strictly after alias unlink before Disposed!",
            );
            TEST_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(false);
            assert!(
                format!("{err_ab:#}").contains("R34 P1-01"),
                "expected R34 P1-01 injected abort, got: {err_ab:#}"
            );
            assert_eq!(fs::symlink_metadata(&ta).unwrap().nlink(), 1);
            assert!(!qa.exists() && !iso2_a.exists());
            assert_eq!(fs::read(&iso_a).unwrap(), foreign_a);
            // Verify `Unlinking` (`PreUnlink`, advancing from `DetachedGuarded`) WAS durably
            // persisted before alias removal (`R34` P1-01 / `R35` P0-04)!
            let ev_text = fs::read_to_string(td_a.join("journal.events.jsonl")).unwrap();
            assert!(
                ev_text.contains("detached_guarded")
                    && ev_text.contains("unlinking")
                    && !ev_text.contains("disposed"),
                "R34 P1-01 / R35 P0-04: DetachedGuarded + Unlinking must be durable before alias removal (and Disposed absent), got: {ev_text}"
            );

            // Pass 2: restart converges cleanly with foreign `Q.iso` untouched!
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(fs::read(&ta).unwrap(), owned_a);
            assert_eq!(fs::read(&iso_a).unwrap(), foreign_a);
            let ja_done: TransactionJournal =
                serde_json::from_slice(&fs::read(td_a.join("journal.json")).unwrap()).unwrap();
            assert_eq!(ja_done.state, TxState::RolledBack);
            // Pass 3: clean idempotent no-op:
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 0);
            fs::remove_dir_all(&td_a).unwrap();
        }

        // 4. R34-P1-03: Direct `append_event` onto an unterminated partial-tail `journal.events.jsonl`
        //    MUST fail closed (`R34 P1-03`) without gluing a second JSON object onto the partial line!
        {
            let tx_p = "r35-p103-partial-ev";
            let td_p = TransactionJournal::dir(&const_home, tx_p);
            fs::create_dir_all(&td_p).unwrap();
            let mut j_p = empty_journal(tx_p);
            fs::write(td_p.join("journal.json"), serde_json::to_vec(&j_p).unwrap()).unwrap();
            let partial = "{\"ev\":\"partial_torn_tail";
            fs::write(td_p.join("journal.events.jsonl"), partial).unwrap();
            let err_app = j_p
                .append_event(&const_home, TxJournalEvent::OpDone { op_index: 0 })
                .expect_err(
                    "R34 P1-03: appending onto unterminated partial tail MUST fail closed!",
                );
            assert!(format!("{err_app:#}").contains("R34 P1-03"));
            assert_eq!(
                fs::read_to_string(td_p.join("journal.events.jsonl")).unwrap(),
                partial,
                "R34 P1-03: refused append must NOT mutate or glue onto the partial tail!"
            );
            fs::remove_dir_all(&td_p).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    /// Round 36 closure controls for unpack recovery (`R35-P0-03`, `R35-P0-04`, `R35-P1-02`, and
    /// §5 #6C #3 torn-tail disposition recovery).
    #[cfg(unix)]
    #[test]
    fn r36_unpack_closure_all_blocking_and_high_controls() {
        use std::os::unix::fs::MetadataExt;

        let root = std::env::temp_dir().join(format!("constant-r36-unpack-{}", Uuid::new_v4()));
        let const_home = root.join("const-home");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "a".repeat(64),
            pack_id: format!("p-{tx_id}"),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // 1. R35-P0-03: Historical Round-33 intent-only journal record (omitting
        //    `pre_unlink_guarded`, `detach_state: null`) holding a digest-mismatched occupant at
        //    `owned_id` MUST FAIL CLOSED (`R35 P0-03`) refusing restoration into vacant target;
        //    Round-36 (`pre_unlink_guarded: true`) restores cleanly!
        {
            let tx_h = "r36-p003-hist-intent";
            let td_h = TransactionJournal::dir(&const_home, tx_h);
            fs::create_dir_all(&td_h).unwrap();
            let th = work.join("r36-p003-hist.md");
            let qh = work.join(".r36-p003-hist.md.rm-1");
            let reused = b"REUSED_INODE_R33_INTENT_UNPACK";
            fs::write(&qh, reused).unwrap();
            let qh_id = stat_dev_ino_no_follow_strict(&qh).unwrap().unwrap();
            let mut jh = empty_journal(tx_h);
            jh.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: th.display().to_string(),
                quarantine_path: qh.display().to_string(),
                expected_dev_ino: qh_id,
                expected_sha256: Some(sha256::hex_bytes(b"ORIG_R33_UNLINKED_BEFORE_REUSE")),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: false, // Historical Round 33 intent (omitted on wire)!
                strict_pre_unlink_fenced: false,
                expected_symlink_target_sha256: None,
            });
            let raw_json = serde_json::to_string(&jh).unwrap();
            assert!(
                !raw_json.contains("pre_unlink_guarded"),
                "R35 P0-03: false pre_unlink_guarded must match historical wire format omitting the field!"
            );
            fs::write(td_h.join("journal.json"), raw_json).unwrap();
            let err_h = recover_incomplete_transactions(&const_home).expect_err(
                "R35 P0-03: historical Round-33 intent-only mismatch MUST fail closed!",
            );
            assert!(
                format!("{err_h:#}").contains("R35 P0-03"),
                "expected R35 P0-03 error, got: {err_h:#}"
            );
            assert!(!th.exists() && fs::read(&qh).unwrap() == reused);
            fs::remove_dir_all(&td_h).unwrap();

            // Modern Round-36 intent (`pre_unlink_guarded: true`) restores genuinely edited file:
            let tx_m = "r36-p003-modern-intent";
            let td_m = TransactionJournal::dir(&const_home, tx_m);
            fs::create_dir_all(&td_m).unwrap();
            let mut jm = empty_journal(tx_m);
            jm.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: th.display().to_string(),
                quarantine_path: qh.display().to_string(),
                expected_dev_ino: qh_id,
                expected_sha256: Some(sha256::hex_bytes(b"ORIG_R36_EDITED_IN_PLACE")),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_m.join("journal.json"), serde_json::to_vec(&jm).unwrap()).unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert_eq!(fs::read(&th).unwrap(), reused);
            assert!(!qh.exists());
            fs::remove_dir_all(&td_m).unwrap();
        }

        // 2. R35-P0-04: Alias-retirement crash persists `Unlinking` (NOT merely `DetachedGuarded`)
        //    BEFORE removing the final alias; if target is subsequently deleted and the inode is
        //    reused at `Q` with mismatched bytes, recovery sees `Unlinking` and FAILS CLOSED
        //    refusing to restore the reused inode into vacant target!
        {
            let tx_u = "r36-p004-alias-reuse";
            let td_u = TransactionJournal::dir(&const_home, tx_u);
            fs::create_dir_all(&td_u).unwrap();
            let tu = work.join("r36-p004-reuse.md");
            let qu = work.join(".r36-p004-reuse.md.rm-1");
            let orig = b"ORIG_ALIAS_BEFORE_DELETE_R36";
            let unrelated_u = b"UNRELATED_REUSED_INODE_U_AT_Q_R36";
            fs::write(&tu, orig).unwrap();
            fs::hard_link(&tu, &qu).unwrap();
            let id_orig = stat_dev_ino_no_follow_strict(&tu).unwrap().unwrap();
            let mut ju = empty_journal(tx_u);
            ju.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: tu.display().to_string(),
                quarantine_path: qu.display().to_string(),
                expected_dev_ino: id_orig,
                expected_sha256: Some(sha256::hex_bytes(orig)),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_u.join("journal.json"), serde_json::to_vec(&ju).unwrap()).unwrap();

            // Pass 1: crash strictly after unlinking `qu` and before `Disposed`!
            TEST_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(true);
            let _ = recover_incomplete_transactions(&const_home)
                .expect_err("R35 P0-04: injected crash after alias unlink must abort!");
            TEST_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(false);
            assert!(!qu.exists());
            let ev_text = fs::read_to_string(td_u.join("journal.events.jsonl")).unwrap();
            assert!(
                ev_text.contains("\"unlinking\"") && !ev_text.contains("\"disposed\""),
                "R35 P0-04: alias unlink MUST persist Unlinking before unlink, got: {ev_text}"
            );

            // Simulate external deletion of `tu` + inode reuse at `qu` holding `unrelated_u`:
            fs::remove_file(&tu).unwrap();
            fs::write(&qu, unrelated_u).unwrap();
            let id_reused = stat_dev_ino_no_follow_strict(&qu).unwrap().unwrap();
            // Rewrite persisted IDs to the exact reused `(dev, ino)` while preserving the EXACT
            // `Unlinking` state written by Pass 1!
            let rewrite_id = |s: String| {
                s.replace(
                    &format!("[{},{}]", id_orig.0, id_orig.1),
                    &format!("[{},{}]", id_reused.0, id_reused.1),
                )
            };
            fs::write(
                td_u.join("journal.json"),
                rewrite_id(fs::read_to_string(td_u.join("journal.json")).unwrap()),
            )
            .unwrap();
            fs::write(td_u.join("journal.events.jsonl"), rewrite_id(ev_text)).unwrap();

            // Pass 2: recovery MUST see `Unlinking` and refuse restoring `unrelated_u` into vacant `tu`!
            let err_reuse = recover_incomplete_transactions(&const_home)
                .expect_err("R35 P0-04: post-alias-unlink inode reuse MUST fail closed!");
            assert!(
                format!("{err_reuse:#}").contains("R33 P0-04")
                    || format!("{err_reuse:#}").contains("R35 P0-03"),
                "expected post-unlink reuse rejection, got: {err_reuse:#}"
            );
            assert!(
                !tu.exists() && fs::read(&qu).unwrap() == unrelated_u,
                "R35 P0-04: reused inode MUST NOT be restored into vacant target!"
            );
            fs::remove_dir_all(&td_u).unwrap();
        }

        // 3. R35-P1-02: Symlink-declared record whose `q` and `q.iso` share a REGULAR-file inode
        //    (`nlink == 2`) MUST be rejected STRICTLY BEFORE `recover_interrupted_iso_sibling_if_owned`
        //    mutates or removes `q.iso`!
        {
            let tx_k = "r36-p102-sym-reg-iso";
            let td_k = TransactionJournal::dir(&const_home, tx_k);
            fs::create_dir_all(&td_k).unwrap();
            let tk = work.join("r36-p102-sym.md");
            let qk = work.join(".r36-p102-sym.md.rm-1");
            let qk_iso = iso_sibling_path_for(&qk).unwrap();
            let reg_bytes = b"REGULAR_INODE_SHARED_WITH_ISO_R36_P102";
            fs::write(&qk, reg_bytes).unwrap();
            fs::hard_link(&qk, &qk_iso).unwrap();
            let reg_id = stat_dev_ino_no_follow_strict(&qk).unwrap().unwrap();
            assert_eq!(fs::symlink_metadata(&qk).unwrap().nlink(), 2);

            let mut jk = empty_journal(tx_k);
            jk.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: tk.display().to_string(),
                quarantine_path: qk.display().to_string(),
                expected_dev_ino: reg_id,
                expected_sha256: None,
                is_symlink: Some(true), // Contradicts regular-file disk kind!
                detach_state: Some(QuarantineDetachState::DetachedGuarded),
                detached_dev_ino: Some(reg_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_k.join("journal.json"), serde_json::to_vec(&jk).unwrap()).unwrap();
            let err_k = recover_incomplete_transactions(&const_home).expect_err(
                "R35 P1-02: symlink-declared record on regular (q, q.iso) pair MUST fail closed!",
            );
            assert!(
                format!("{err_k:#}").contains("R35 P1-02")
                    || format!("{err_k:#}").contains("R34 P1-04"),
                "expected R35 P1-02 kind rejection, got: {err_k:#}"
            );
            assert!(
                qk.exists() && qk_iso.exists(),
                "R35 P1-02: q.iso MUST NOT be removed before kind validation rejects the record!"
            );
            assert_eq!(fs::symlink_metadata(&qk).unwrap().nlink(), 2);
            assert_eq!(fs::read(&qk).unwrap(), reg_bytes);
            assert_eq!(fs::read(&qk_iso).unwrap(), reg_bytes);
            assert!(!tk.exists());
            fs::remove_dir_all(&td_k).unwrap();
        }

        // 4. §5 #6C #3: Partial-write torn tail in `journal.events.jsonl` refuses subsequent
        //    `append_event`, then restart recovery repairs the torn tail in-place safely, finishes
        //    reconciliation, and retires cleanly!
        {
            let tx_pt = "r36-sec6c3-torn-tail-restart";
            let td_pt = TransactionJournal::dir(&const_home, tx_pt);
            fs::create_dir_all(&td_pt).unwrap();
            let tp = work.join("r36-sec6c3-torn.md");
            let qp = work.join(".r36-sec6c3-torn.md.rm-1");
            let owned = b"OWNED_DISPOSE_AFTER_TORN_TAIL_R36";
            fs::write(&qp, owned).unwrap();
            let q_id = stat_dev_ino_no_follow_strict(&qp).unwrap().unwrap();
            let mut jp = empty_journal(tx_pt);
            jp.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: tp.display().to_string(),
                quarantine_path: qp.display().to_string(),
                expected_dev_ino: q_id,
                expected_sha256: Some(sha256::hex_bytes(owned)),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::DetachedGuarded),
                detached_dev_ino: Some(q_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_pt.join("journal.json"), serde_json::to_vec(&jp).unwrap()).unwrap();
            let valid_ev = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(
                jp.quarantine_unlinks[0].clone(),
            ))
            .unwrap();
            // Simulate a crashed partial disposition write at the tail of `journal.events.jsonl`!
            fs::write(
                td_pt.join("journal.events.jsonl"),
                format!("{valid_ev}\n{{\"ev\":\"quarantine_unlink_intent\",\"partial_torn"),
            )
            .unwrap();
            // Live append refuses gluing onto the partial tail:
            jp.append_event(&const_home, TxJournalEvent::OpDone { op_index: 0 })
                .expect_err("§6C #3: append onto torn tail must fail closed!");
            // Restart recovery repairs the torn tail in-place, disposes `qp`, and rolls back cleanly!
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(!qp.exists() && !tp.exists());
            let done_j: TransactionJournal =
                serde_json::from_slice(&fs::read(td_pt.join("journal.json")).unwrap()).unwrap();
            assert_eq!(done_j.state, TxState::RolledBack);
            fs::remove_dir_all(&td_pt).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn r37_unpack_closure_all_blocking_and_high_controls() {
        let root = std::env::temp_dir().join(format!("constant-r37-unpack-{}", Uuid::new_v4()));
        let const_home = root.join("constant-home");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "a".repeat(64),
            pack_id: "pack-r37".to_string(),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // 1. R36-P0-01: Raw Round-35 JSON fixture (`detach_state: "detached_guarded"`, omitting
        //    `pre_unlink_guarded`) with reused-inode occupant at `Q` and vacant `T` MUST FAIL
        //    CLOSED (`R36 P0-01`) without restoring `Q` into `T`!
        {
            let tx_id = "r37-p001-raw-r35-dg";
            let td = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&td).unwrap();
            let t_p = work.join("r37-p001-dg.md");
            let q_p = work.join(".r37-p001-dg.md.rm-0001");
            let reused = b"REUSED_INODE_UNDER_RAW_R35_DETACHED_GUARDED";
            fs::write(&q_p, reused).unwrap();
            let q_id = stat_dev_ino_no_follow_strict(&q_p).unwrap().unwrap();
            let orig_sha = sha256::hex_bytes(b"ORIG_BEFORE_R35_ALIAS_DROP");
            let raw_r35_journal = serde_json::json!({
                "schema": TRANSACTION_SCHEMA,
                "transfer_id": tx_id,
                "archive_sha256": "a".repeat(64),
                "pack_id": "pack-r35",
                "state": "APPLYING",
                "updated_at": "2026-12-16T00:00:00Z",
                "quarantine_unlinks": [{
                    "target_path": t_p.display().to_string(),
                    "quarantine_path": q_p.display().to_string(),
                    "expected_dev_ino": [q_id.0, q_id.1],
                    "expected_sha256": orig_sha,
                    "is_symlink": false,
                    "detach_state": "detached_guarded",
                    "detached_dev_ino": [q_id.0, q_id.1]
                }]
            });
            fs::write(
                td.join("journal.json"),
                serde_json::to_vec(&raw_r35_journal).unwrap(),
            )
            .unwrap();
            let err = recover_incomplete_transactions(&const_home)
                .expect_err("R36 P0-01: raw Round-35 DetachedGuarded fixture MUST fail closed on digest mismatch!");
            assert!(
                format!("{err:#}").contains("R36 P0-01"),
                "expected R36 P0-01 error, got: {err:#}"
            );
            assert!(
                !t_p.exists() && fs::read(&q_p).unwrap() == reused,
                "R36 P0-01: reused inode MUST NOT be restored into vacant target!"
            );
            fs::remove_dir_all(&td).unwrap();
        }

        // 2. R36-P1-02: Skill-link rollback persists `expected_symlink_target_sha256`, rejects
        //    reused-inode symlink pointing to a DIFFERENT target, and rejects invalid kind/digest
        //    combinations during validation!
        {
            // (a) Real skill-link rollback writes `expected_symlink_target_sha256` into WAL:
            let tx_sl = "r37-p102-skill-link-rb";
            let td_sl = TransactionJournal::dir(&const_home, tx_sl);
            fs::create_dir_all(&td_sl).unwrap();
            let sl_path = work.join("r37-skill-link");
            let sl_target = work.join("skill-target-real");
            fs::write(&sl_target, b"SKILL_TARGET").unwrap();
            std::os::unix::fs::symlink(&sl_target, &sl_path).unwrap();
            let sl_id = stat_dev_ino_no_follow_strict(&sl_path).unwrap().unwrap();
            let exp_target_sha = sha256::hex_bytes(sl_target.display().to_string().as_bytes());
            let mut j_sl = empty_journal(tx_sl);
            j_sl.created_skill_links.push(TxCreatedSkillLink {
                path: sl_path.display().to_string(),
                expected_target: sl_target.display().to_string(),
                staging_dev_ino: Some(sl_id),
                staging_path: None,
                published: true,
                legacy_unverified: false,
            });
            fs::write(
                td_sl.join("journal.json"),
                serde_json::to_vec(&j_sl).unwrap(),
            )
            .unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(fs::symlink_metadata(&sl_path).is_err());
            let ev_text = fs::read_to_string(td_sl.join("journal.events.jsonl")).unwrap();
            assert!(
                ev_text.contains(&exp_target_sha),
                "R36 P1-02: skill-link rollback MUST persist expected_symlink_target_sha256 `{exp_target_sha}` in journal WAL, got: {ev_text}"
            );
            fs::remove_dir_all(&td_sl).unwrap();

            // (b) Reused-inode symlink pointing to DIFFERENT target in `Unlinking` -> FAIL CLOSED!
            let tx_sr = "r37-p102-sym-reuse";
            let td_sr = TransactionJournal::dir(&const_home, tx_sr);
            fs::create_dir_all(&td_sr).unwrap();
            let t_sr = work.join("r37-p102-sym-reuse");
            let q_sr = work.join(".r37-p102-sym-reuse.rm-0001");
            std::os::unix::fs::symlink("/reused/different/skill", &q_sr).unwrap();
            let q_sr_id = stat_dev_ino_no_follow_strict(&q_sr).unwrap().unwrap();
            let mut j_sr = empty_journal(tx_sr);
            j_sr.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_sr.display().to_string(),
                quarantine_path: q_sr.display().to_string(),
                expected_dev_ino: q_sr_id,
                expected_sha256: None,
                is_symlink: Some(true),
                detach_state: Some(QuarantineDetachState::Unlinking),
                detached_dev_ino: Some(q_sr_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: Some(sha256::hex_bytes(b"/original/skill/path")),
            });
            fs::write(
                td_sr.join("journal.json"),
                serde_json::to_vec(&j_sr).unwrap(),
            )
            .unwrap();
            let err_sr = recover_incomplete_transactions(&const_home)
                .expect_err("R36 P1-02: mismatched symlink target in Unlinking MUST fail closed!");
            assert!(
                format!("{err_sr:#}").contains("R36 P1-02")
                    || format!("{err_sr:#}").contains("R36 P0-01"),
                "expected R36 P1-02 rejection, got: {err_sr:#}"
            );
            assert!(fs::symlink_metadata(&q_sr).is_ok() && fs::symlink_metadata(&t_sr).is_err());
            fs::remove_dir_all(&td_sr).unwrap();

            // (c) Validation rejects regular file carrying `expected_symlink_target_sha256` AND
            //     symlink carrying malformed non-hex `expected_symlink_target_sha256`:
            let bad_reg = TxQuarantineUnlink {
                target_path: work.join("bad-reg.md").display().to_string(),
                quarantine_path: work.join(".bad-reg.md.rm-1").display().to_string(),
                expected_dev_ino: (1, 1),
                expected_sha256: Some("b".repeat(64)),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: Some("c".repeat(64)),
            };
            validate_tx_quarantine_kind_and_sha(&bad_reg, "test")
                .expect_err("regular file with expected_symlink_target_sha256 must fail!");
            let bad_sym = TxQuarantineUnlink {
                target_path: work.join("bad-sym").display().to_string(),
                quarantine_path: work.join(".bad-sym.rm-1").display().to_string(),
                expected_dev_ino: (1, 2),
                expected_sha256: None,
                is_symlink: Some(true),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: Some("not-hex!".to_string()),
            };
            validate_tx_quarantine_kind_and_sha(&bad_sym, "test")
                .expect_err("symlink with malformed expected_symlink_target_sha256 must fail!");
        }

        // 3. R36-P1-04: Mixed-generation duplicate intents in BOTH orders (`[true, false]` AND
        //    `[false, true]`) in BOTH `journal.events.jsonl` AND `journal.cleanup.jsonl` produce
        //    identical conservative unguarded classification (`pre_unlink_guarded == false`)!
        {
            for (label, first_guarded, second_guarded) in
                [("guarded-first", true, false), ("hist-first", false, true)]
            {
                let t_m = work.join(format!("r37-p104-{label}.md"));
                let q_m = work.join(format!(".r37-p104-{label}.md.rm-1"));
                let reused_m = b"REUSED_MIXED_ORDER_R37_P104";
                fs::write(&q_m, reused_m).unwrap();
                let q_id = stat_dev_ino_no_follow_strict(&q_m).unwrap().unwrap();
                let orig_sha = sha256::hex_bytes(b"ORIG_BEFORE_MIXED_DUP_R37");

                let mk_qu = |g: bool| TxQuarantineUnlink {
                    target_path: t_m.display().to_string(),
                    quarantine_path: q_m.display().to_string(),
                    expected_dev_ino: q_id,
                    expected_sha256: Some(orig_sha.clone()),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: g,
                    strict_pre_unlink_fenced: g,
                    expected_symlink_target_sha256: None,
                };

                // (a) `journal.events.jsonl` order-independence:
                let tx_ev = format!("r37-p104-ev-{label}");
                let td_ev = TransactionJournal::dir(&const_home, &tx_ev);
                fs::create_dir_all(&td_ev).unwrap();
                let j_ev = empty_journal(&tx_ev);
                fs::write(
                    td_ev.join("journal.json"),
                    serde_json::to_vec(&j_ev).unwrap(),
                )
                .unwrap();
                let l1 = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(mk_qu(
                    first_guarded,
                )))
                .unwrap();
                let l2 = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(mk_qu(
                    second_guarded,
                )))
                .unwrap();
                fs::write(td_ev.join("journal.events.jsonl"), format!("{l1}\n{l2}\n")).unwrap();
                let err_ev = recover_incomplete_transactions(&const_home)
                    .expect_err("R36 P1-04: mixed-generation duplicate in events WAL MUST classify unguarded regardless of order!");
                assert!(
                    format!("{err_ev:#}").contains("R35 P0-03")
                        || format!("{err_ev:#}").contains("R36 P0-01"),
                    "({label}) expected unguarded rejection, got: {err_ev:#}"
                );
                assert!(!t_m.exists() && fs::read(&q_m).unwrap() == reused_m);
                fs::remove_dir_all(&td_ev).unwrap();

                // (b) `journal.cleanup.jsonl` order-independence:
                let tx_cl = format!("r37-p104-cl-{label}");
                let td_cl = TransactionJournal::dir(&const_home, &tx_cl);
                fs::create_dir_all(&td_cl).unwrap();
                let mut j_cl = empty_journal(&tx_cl);
                j_cl.state = TxState::Committed;
                fs::write(
                    td_cl.join("journal.json"),
                    serde_json::to_vec(&j_cl).unwrap(),
                )
                .unwrap();
                let c1 = serde_json::to_string(&mk_qu(first_guarded)).unwrap();
                let c2 = serde_json::to_string(&mk_qu(second_guarded)).unwrap();
                fs::write(td_cl.join("journal.cleanup.jsonl"), format!("{c1}\n{c2}\n")).unwrap();
                let (parsed_cl, _) = parse_cleanup_wal_readonly(&td_cl).unwrap();
                assert_eq!(parsed_cl.len(), 1);
                assert!(
                    !parsed_cl[0].pre_unlink_guarded,
                    "R36 P1-04 ({label}): cleanup WAL duplicate merge MUST yield pre_unlink_guarded==false in BOTH orders!"
                );
                let err_cl = recover_incomplete_transactions(&const_home)
                    .expect_err("R36 P1-04: mixed-generation duplicate in cleanup WAL MUST fail closed regardless of order!");
                assert!(
                    format!("{err_cl:#}").contains("R35 P0-03")
                        || format!("{err_cl:#}").contains("R36 P0-01"),
                    "({label}) expected unguarded cleanup rejection, got: {err_cl:#}"
                );
                assert!(!t_m.exists() && fs::read(&q_m).unwrap() == reused_m);
                fs::remove_dir_all(&td_cl).unwrap();
            }
        }

        // 4. §5 #6C #3: Real post-unlink torn `Disposed` disposition sequence:
        //    `Unlinking` durable -> physical `q` ALREADY unlinked -> partial torn `Disposed`
        //    tail in `journal.events.jsonl` -> live `append_event` fails closed (`R34 P1-03`) ->
        //    restart repairs torn tail, persists `Disposed` + `RolledBack`, and second recovery
        //    is an idempotent no-op (`Ok(0)`)!
        {
            let tx_td = "r37-sec6c3-post-unlink-torn-disposed";
            let td_td = TransactionJournal::dir(&const_home, tx_td);
            fs::create_dir_all(&td_td).unwrap();
            let t_td = work.join("r37-sec6c3-torn-disp.md");
            let q_td = work.join(".r37-sec6c3-torn-disp.md.rm-1");
            // `q_td` is ALREADY physically unlinked (`!q_td.exists()`)!
            assert!(!q_td.exists() && !t_td.exists());
            let q_id = (42, 4242);
            let orig_sha = sha256::hex_bytes(b"UNLINKED_BEFORE_TORN_DISPOSED_R37");
            let mut j_td = empty_journal(tx_td);
            fs::write(
                td_td.join("journal.json"),
                serde_json::to_vec(&j_td).unwrap(),
            )
            .unwrap();
            let ev1 = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(
                TxQuarantineUnlink {
                    target_path: t_td.display().to_string(),
                    quarantine_path: q_td.display().to_string(),
                    expected_dev_ino: q_id,
                    expected_sha256: Some(orig_sha),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                    expected_symlink_target_sha256: None,
                },
            ))
            .unwrap();
            let ev2 = serde_json::to_string(&TxJournalEvent::QuarantineDetachOutcome {
                target_path: t_td.display().to_string(),
                quarantine_path: q_td.display().to_string(),
                expected_dev_ino: q_id,
                state: QuarantineDetachState::DetachedGuarded,
                detached_dev_ino: Some(q_id),
            })
            .unwrap();
            let ev3 = serde_json::to_string(&TxJournalEvent::QuarantineDetachOutcome {
                target_path: t_td.display().to_string(),
                quarantine_path: q_td.display().to_string(),
                expected_dev_ino: q_id,
                state: QuarantineDetachState::Unlinking,
                detached_dev_ino: Some(q_id),
            })
            .unwrap();
            let full_disposed = serde_json::to_string(&TxJournalEvent::QuarantineDetachOutcome {
                target_path: t_td.display().to_string(),
                quarantine_path: q_td.display().to_string(),
                expected_dev_ino: q_id,
                state: QuarantineDetachState::Disposed,
                detached_dev_ino: None,
            })
            .unwrap();
            let partial_disposed = &full_disposed[..full_disposed.len() / 2];
            fs::write(
                td_td.join("journal.events.jsonl"),
                format!("{ev1}\n{ev2}\n{ev3}\n{partial_disposed}"),
            )
            .unwrap();

            // Subsequent append MUST fail closed citing torn tail (`R34 P1-03`):
            let err_app = j_td
                .append_event(
                    &const_home,
                    TxJournalEvent::State {
                        state: TxState::RolledBack,
                    },
                )
                .expect_err("§6C #3: append onto partial Disposed tail MUST fail closed!");
            assert!(
                format!("{err_app:#}").contains("R34 P1-03")
                    || format!("{err_app:#}").contains("newline"),
                "expected R34 P1-03 torn-tail rejection, got: {err_app:#}"
            );

            // Restart repairs torn tail, persists `Disposed` + `RolledBack` cleanly:
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            let final_j: TransactionJournal =
                serde_json::from_slice(&fs::read(td_td.join("journal.json")).unwrap()).unwrap();
            assert_eq!(final_j.state, TxState::RolledBack);
            assert!(
                final_j.quarantine_unlinks.is_empty(),
                "§6C #3: completed RolledBack journal clears reconciled quarantine_unlinks!"
            );
            let final_ev = fs::read_to_string(td_td.join("journal.events.jsonl")).unwrap();
            assert!(
                final_ev.ends_with('\n'),
                "§6C #3: repaired WAL must end with newline!"
            );
            let parsed_evs: Vec<TxJournalEvent> = final_ev
                .lines()
                .map(|l| serde_json::from_str::<TxJournalEvent>(l).unwrap())
                .collect();
            assert!(
                parsed_evs.iter().any(|ev| matches!(
                    ev,
                    TxJournalEvent::QuarantineDetachOutcome {
                        state: QuarantineDetachState::Disposed,
                        ..
                    }
                )),
                "§6C #3: repaired WAL MUST contain durable parsed Disposed outcome, got: {parsed_evs:?}"
            );
            // Second recovery is a clean idempotent no-op:
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 0);
            fs::remove_dir_all(&td_td).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn r38_unpack_closure_all_blocking_and_high_controls() {
        let root = std::env::temp_dir().join(format!("constant-r38-unpack-{}", Uuid::new_v4()));
        let const_home = root.join("constant-home");
        let work = root.join("work");
        fs::create_dir_all(&const_home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let empty_journal = |tx_id: &str| TransactionJournal {
            schema: TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "a".repeat(64),
            pack_id: "pack-r38".to_string(),
            state: TxState::Applying,
            updated_at: "2026-12-17T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            quarantine_unlinks: Vec::new(),
            rollback_swaps: Vec::new(),
            pending_cleanup_dirs: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };

        // 1. R37-P0-02: Raw Round-36 JSON fixture carrying `"detach_state": "detached_guarded"`
        //    AND `"pre_unlink_guarded": true` (omitting `"strict_pre_unlink_fenced"`) with
        //    digest-mismatched reused inode at `Q` and vacant `T` MUST FAIL CLOSED (`R36 P0-01`)!
        {
            let tx_id = "r38-p002-raw-r36-dg";
            let td = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&td).unwrap();
            let t_p = work.join("r38-p002-dg.md");
            let q_p = work.join(".r38-p002-dg.md.rm-0001");
            let reused = b"REUSED_INODE_UNDER_RAW_R36_DETACHED_GUARDED";
            fs::write(&q_p, reused).unwrap();
            let q_id = stat_dev_ino_no_follow_strict(&q_p).unwrap().unwrap();
            let orig_sha = sha256::hex_bytes(b"ORIG_BEFORE_R36_ALIAS_DROP");
            let raw_r36_journal = serde_json::json!({
                "schema": TRANSACTION_SCHEMA,
                "transfer_id": tx_id,
                "archive_sha256": "a".repeat(64),
                "pack_id": "pack-r36",
                "state": "APPLYING",
                "updated_at": "2026-12-17T00:00:00Z",
                "quarantine_unlinks": [{
                    "target_path": t_p.display().to_string(),
                    "quarantine_path": q_p.display().to_string(),
                    "expected_dev_ino": [q_id.0, q_id.1],
                    "expected_sha256": orig_sha,
                    "is_symlink": false,
                    "detach_state": "detached_guarded",
                    "detached_dev_ino": [q_id.0, q_id.1],
                    "pre_unlink_guarded": true
                }]
            });
            fs::write(
                td.join("journal.json"),
                serde_json::to_vec(&raw_r36_journal).unwrap(),
            )
            .unwrap();
            let err = recover_incomplete_transactions(&const_home)
                .expect_err("R37 P0-02: raw Round-36 DetachedGuarded fixture (pre_unlink_guarded: true, omitting strict_pre_unlink_fenced) MUST fail closed on digest mismatch!");
            assert!(
                format!("{err:#}").contains("R36 P0-01"),
                "expected R36 P0-01 fail-closed error, got: {err:#}"
            );
            assert!(!t_p.exists() && fs::read(&q_p).unwrap() == reused);
            fs::remove_dir_all(&td).unwrap();
        }

        // 2. R37-P0-02: (a) Mixed `strict_pre_unlink_fenced` across journal (`true`) & events
        //    (`false`) conservatively combines via `&=` to `false` and fails closed on reused inode;
        //    (b) Contradictory duplicate `strict_pre_unlink_fenced` entries in journal fail closed!
        {
            // (a) Conservative `&=` downgrade across journal + event stream:
            let tx_id = "r38-p002-merge-strict";
            let td = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&td).unwrap();
            let t_p = work.join("r38-p002-m.md");
            let q_p = work.join(".r38-p002-m.md.rm-0001");
            let reused = b"REUSED_INODE_MIXED_STRICT_GUARD_R38";
            fs::write(&q_p, reused).unwrap();
            let q_id = stat_dev_ino_no_follow_strict(&q_p).unwrap().unwrap();
            let orig_sha = sha256::hex_bytes(b"ORIG_R38_MIXED");
            let mut j = empty_journal(tx_id);
            j.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_p.display().to_string(),
                quarantine_path: q_p.display().to_string(),
                expected_dev_ino: q_id,
                expected_sha256: Some(orig_sha.clone()),
                is_symlink: Some(false),
                detach_state: Some(QuarantineDetachState::DetachedGuarded),
                detached_dev_ino: Some(q_id),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            fs::write(td.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            let ev_downgrade = serde_json::to_string(&TxJournalEvent::QuarantineUnlinkIntent(
                TxQuarantineUnlink {
                    target_path: t_p.display().to_string(),
                    quarantine_path: q_p.display().to_string(),
                    expected_dev_ino: q_id,
                    expected_sha256: Some(orig_sha.clone()),
                    is_symlink: Some(false),
                    detach_state: None,
                    detached_dev_ino: None,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: false,
                    expected_symlink_target_sha256: None,
                },
            ))
            .unwrap();
            fs::write(td.join("journal.events.jsonl"), format!("{ev_downgrade}\n")).unwrap();
            let err_m = recover_incomplete_transactions(&const_home).expect_err(
                "R37 P0-02: mixed strict_pre_unlink_fenced MUST downgrade conservatively and fail closed!",
            );
            assert!(
                format!("{err_m:#}").contains("R36 P0-01"),
                "expected R36 P0-01 fail-closed after downgrade, got: {err_m:#}"
            );
            assert!(!t_p.exists() && fs::read(&q_p).unwrap() == reused);
            fs::remove_dir_all(&td).unwrap();

            // (b) Contradictory duplicate `strict_pre_unlink_fenced` inside `journal.json`:
            let tx_id_c = "r38-p002-contradict-strict";
            let td_c = TransactionJournal::dir(&const_home, tx_id_c);
            fs::create_dir_all(&td_c).unwrap();
            let mut jc = empty_journal(tx_id_c);
            jc.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_p.display().to_string(),
                quarantine_path: q_p.display().to_string(),
                expected_dev_ino: q_id,
                expected_sha256: Some(orig_sha.clone()),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
                expected_symlink_target_sha256: None,
            });
            jc.quarantine_unlinks.push(TxQuarantineUnlink {
                target_path: t_p.display().to_string(),
                quarantine_path: q_p.display().to_string(),
                expected_dev_ino: q_id,
                expected_sha256: Some(orig_sha),
                is_symlink: Some(false),
                detach_state: None,
                detached_dev_ino: None,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: false,
                expected_symlink_target_sha256: None,
            });
            fs::write(td_c.join("journal.json"), serde_json::to_vec(&jc).unwrap()).unwrap();
            let err_c = recover_incomplete_transactions(&const_home).expect_err(
                "R37 P0-02: contradictory duplicate strict_pre_unlink_fenced MUST fail closed!",
            );
            assert!(
                format!("{err_c:#}").contains("R36 P1-04"),
                "expected R36 P1-04 conflicting duplicate rejection, got: {err_c:#}"
            );
            fs::remove_dir_all(&td_c).unwrap();
        }

        // 3. R37-P1-03: Skill-link staging cleanup MUST verify `sl.expected_target` before
        //    unlinking a matching `(dev, ino)` `.link.tmp-*` symlink (preserving an unrelated
        //    symlink that reused the staging inode with a different target)!
        {
            let tx_id = "r38-p103-skill-staging";
            let td = TransactionJournal::dir(&const_home, tx_id);
            fs::create_dir_all(&td).unwrap();
            let dst_sym = work.join("r38-skill-link");
            let stg_sym = work.join(".link.tmp-r38-skill");
            std::os::unix::fs::symlink("/reused/foreign/skill/target", &stg_sym).unwrap();
            let stg_id = stat_dev_ino_no_follow_strict(&stg_sym).unwrap().unwrap();
            let mut j = empty_journal(tx_id);
            j.created_skill_links.push(TxCreatedSkillLink {
                path: dst_sym.display().to_string(),
                expected_target: "/expected/original/skill/target".to_string(),
                staging_dev_ino: Some(stg_id),
                staging_path: Some(stg_sym.display().to_string()),
                published: false,
                legacy_unverified: false,
            });
            fs::write(td.join("journal.json"), serde_json::to_vec(&j).unwrap()).unwrap();
            assert_eq!(recover_incomplete_transactions(&const_home).unwrap(), 1);
            assert!(
                fs::symlink_metadata(&stg_sym).is_ok(),
                "R37 P1-03: unrelated symlink at `.link.tmp-*` staging path MUST be preserved untouched when target disagrees!"
            );
            assert_eq!(
                fs::read_link(&stg_sym).unwrap(),
                PathBuf::from("/reused/foreign/skill/target")
            );
            fs::remove_dir_all(&td).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }
}
