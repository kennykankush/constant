//! Strictly read-only `.cbrain` packer (`constant brain pack`).
//!
//! Guarantees:
//! - ZERO source-side writes: never creates `~/.constant`, never acquires or
//!   creates `.trail.lock`, never triggers `record --sync`, never harvests
//!   engrams, never touches SQLite or update caches.
//! - Consistent read-only vault generation `G`: computed at start and rechecked
//!   immediately before publishing; if any input changed mid-pack, the temp
//!   archive is discarded and `unstable_source` is returned.
//! - Default `PackMode::Full` streams all surviving non-tombstoned Dry Masters.
//!   `--base <receipt>` produces `PackMode::Delta` carrying only Dry Masters
//!   absent from the receiver's encrypted receipt. `--no-snapshots` produces
//!   `PackMode::WithoutSnapshots` with explicit omission accounting.
//! - Every Tier 2 Wiring artifact flows through `wiring.rs` typed parsers,
//!   allowlists, `SecretRef`, `PathRef`, and independent `residual_secret_scan`.
//! - Every Core artifact and Dry Master ALSO passes independent
//!   `residual_secret_scan` (Dry Masters failing the check are quarantined,
//!   never silently rewritten under their original `volume_sha256`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alembic::formats;
use crate::alembic::formats::claude::path_to_claude_slug;
use crate::alembic::sha256::{self, Sha256Hasher};
use crate::brain::RepoAnchorKind;
use crate::brain::archive::{
    ArchiveMember, ArchiveTier, ArtifactOmission, ArtifactOutcome, BRAIN_MANIFEST_SCHEMA,
    BrainManifest, CaptureReceiptSummary, DecryptKey, EncryptTarget, MAX_CONFIG_MEMBER_BYTES,
    MAX_DRY_MASTER_BYTES, MAX_MEMBERS, MemberDisposition, MemberKind, MemberPayloadSource,
    PackMode, PortableRepoRecord, SANITIZER_VERSION, ScopeKind, SecretRef, TransferReceiptV1,
    WrittenArchiveSummary, ensure_root_not_symlinked, hash_regular_file_no_follow,
    open_regular_no_follow, open_regular_owned_single_link_no_follow, read_encrypted_receipt,
    read_regular_bounded_no_follow, stream_validate_jsonl_reader, validate_logical_path,
    write_encrypted_archive_checked,
};
use crate::brain::bindings::{BindingsStore, fingerprint_repo};
use crate::brain::tombstone::{TombstoneIndex, read_origin_id_readonly};
use crate::brain::wiring::{
    SourcePathContext, discover_skill_links, residual_secret_scan, sanitize_claude_global_json,
    sanitize_codex_config_toml, sanitize_constant_policy_json, sanitize_runtime_json,
    sanitize_starlark_rules, strip_constant_managed_blocks,
};

/// Shared runtime directory layout derived strictly from environment variables
/// without creating any directory on disk.
#[derive(Clone, Debug)]
pub struct RuntimePaths {
    pub home: PathBuf,
    pub claude_home: PathBuf,
    pub claude_global_json: PathBuf,
    pub codex_home: PathBuf,
    pub gemini_home: PathBuf,
    pub antigravity_home: PathBuf,
    pub opencode_config_home: PathBuf,
    pub agents_home: PathBuf,
    pub skills_hub: PathBuf,
    pub constant_home: PathBuf,
}

impl RuntimePaths {
    pub fn discover() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .context("HOME is not set")?;
        let claude_home = formats::claude_root().unwrap_or_else(|_| home.join(".claude"));
        let claude_global_json = std::env::var_os("CLAUDE_CONFIG_DIR")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join(".claude.json"))
            .unwrap_or_else(|| home.join(".claude.json"));
        let codex_home = formats::codex_root().unwrap_or_else(|_| home.join(".codex"));
        let gemini_home = formats::gemini_root().unwrap_or_else(|_| home.join(".gemini"));
        let antigravity_home =
            formats::antigravity_root().unwrap_or_else(|_| gemini_home.join("antigravity"));
        let opencode_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(|p| PathBuf::from(p).join("opencode"))
            .unwrap_or_else(|| home.join(".config").join("opencode"));
        let agents_home = home.join(".agents");
        let skills_hub = agents_home.join("skills");
        let constant_home = home.join(".constant");

        Ok(Self {
            home,
            claude_home,
            claude_global_json,
            codex_home,
            gemini_home,
            antigravity_home,
            opencode_config_home,
            agents_home,
            skills_hub,
            constant_home,
        })
    }

    /// Parse and strictly validate an optional `autoMemoryDirectory` override from Claude
    /// `settings.json` (`effective_settings_json` or live `~/.claude/settings.json`).
    /// Fails CLOSED on unreadable/corrupt `settings.json`, non-string values, unresolved
    /// path/secret placeholders, relative paths, or `..` traversal (`R5-P1-02`).
    pub fn claude_custom_auto_memory_dir_with_settings(
        &self,
        effective_settings_json: Option<&[u8]>,
    ) -> Result<Option<PathBuf>> {
        let raw_opt: Option<Vec<u8>> = if let Some(override_bytes) = effective_settings_json {
            Some(override_bytes.to_vec())
        } else {
            let settings_path = self.claude_home.join("settings.json");
            match fs::symlink_metadata(&settings_path) {
                Ok(_) => Some(
                    read_regular_bounded_no_follow(&settings_path, 4 * 1024 * 1024).with_context(
                        || format!("failed to read Claude settings {}", settings_path.display()),
                    )?,
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed to stat Claude settings {}", settings_path.display())
                    });
                }
            }
        };
        let Some(raw) = raw_opt else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Ok(None);
        }
        let val: serde_json::Value = serde_json::from_slice(&raw)
            .context("failed to parse Claude settings.json while resolving memory directory")?;
        let Some(entry) = val.get("autoMemoryDirectory") else {
            return Ok(None);
        };
        if entry.is_null() {
            bail!(
                "invalid null `autoMemoryDirectory` in Claude settings.json (refusing ambiguous/malformed value — R7-P1-04)"
            );
        }
        let Some(custom) = entry.as_str() else {
            bail!(
                "invalid non-string `autoMemoryDirectory` in Claude settings.json (refusing unresolved/malformed value)"
            );
        };
        let trimmed = custom.trim();
        if trimmed.is_empty() {
            bail!("invalid empty `autoMemoryDirectory` in Claude settings.json");
        }
        if trimmed.contains('\0')
            || trimmed.contains("UNRESOLVED_PATH:")
            || trimmed.contains("$constant_path")
            || trimmed.contains("${CONSTANT_SECRET_")
        {
            bail!(
                "refusing unresolved or invalid `autoMemoryDirectory` placeholder in Claude settings.json"
            );
        }
        let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
            let rel = Path::new(rest);
            if rest.is_empty()
                || rel.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::RootDir
                    )
                })
            {
                bail!(
                    "refusing invalid `autoMemoryDirectory` path `{trimmed}` in Claude settings.json"
                );
            }
            self.home.join(rel)
        } else {
            let p = PathBuf::from(trimmed);
            if !p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                bail!(
                    "refusing relative or traversal `autoMemoryDirectory` `{trimmed}` in Claude settings.json"
                );
            }
            p
        };
        Ok(Some(expanded))
    }

    /// Resolve Claude's effective project memory directory for a local checkout
    /// respecting `autoMemoryDirectory` (from `effective_settings_json` or live
    /// `~/.claude/settings.json`), `CLAUDE_CODE_PROJECT_DIR_NAME`, and Claude's
    /// exact UTF-16 slug rule. Fails CLOSED if settings exist but are unreadable,
    /// unparsable, or contain an invalid/unresolved `autoMemoryDirectory` (`R5-P1-02`).
    pub fn claude_effective_memory_dir_with_settings(
        &self,
        checkout: &Path,
        effective_settings_json: Option<&[u8]>,
    ) -> Result<(PathBuf, bool)> {
        if let Some(custom_dir) =
            self.claude_custom_auto_memory_dir_with_settings(effective_settings_json)?
        {
            return Ok((custom_dir, true));
        }
        let slug = std::env::var_os("CLAUDE_CODE_PROJECT_DIR_NAME")
            .filter(|v| !v.is_empty())
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_else(|| path_to_claude_slug(checkout));
        Ok((
            self.claude_home.join("projects").join(slug).join("memory"),
            false,
        ))
    }

    /// Best-effort read-only wrapper for display/scan callers; strict unpack/routing
    /// MUST call [`Self::claude_effective_memory_dir_with_settings`].
    pub fn claude_effective_memory_dir(&self, checkout: &Path) -> (PathBuf, bool) {
        self.claude_effective_memory_dir_with_settings(checkout, None)
            .unwrap_or_else(|_| {
                let slug = std::env::var_os("CLAUDE_CODE_PROJECT_DIR_NAME")
                    .filter(|v| !v.is_empty())
                    .map(|v| v.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path_to_claude_slug(checkout));
                (
                    self.claude_home.join("projects").join(slug).join("memory"),
                    false,
                )
            })
    }
}

pub struct PackOptions {
    pub out_path: PathBuf,
    pub workspace_roots: Vec<PathBuf>,
    pub no_snapshots: bool,
    pub base_receipt: Option<(PathBuf, DecryptKey)>,
    pub allow_partial: bool,
    /// Exact lowercase SHA-256 digests of individually reviewed executable/opaque scripts
    /// approved for export (replaces blanket script export — P0-04!).
    pub approved_script_sha256s: BTreeSet<String>,
    pub force: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackReport {
    pub schema: String,
    pub pack_id: String,
    pub origin_id: String,
    pub mode: PackMode,
    pub archive_path: String,
    pub archive_sha256: String,
    pub manifest_sha256: String,
    pub ciphertext_bytes: u64,
    pub vault_generation: String,
    pub summary: CaptureReceiptSummary,
    pub repos_indexed: usize,
    pub omissions: Vec<ArtifactOmission>,
    pub reauth_checklist_count: usize,
}

/// Strictly read-only pack entry point. Never creates or mutates any file in
/// `$HOME`, `~/.constant`, or any native runtime directory.
pub fn run_pack(opts: &PackOptions, target: &EncryptTarget) -> Result<PackReport> {
    let paths = RuntimePaths::discover()?;
    let bindings = BindingsStore::load()?;

    // Validate explicit --workspace-root paths upfront.
    for wr in &opts.workspace_roots {
        if !wr.is_dir() {
            bail!(
                "explicit --workspace-root does not exist or is not a directory: {}",
                wr.display()
            );
        }
    }

    // Reject output paths targeting inside any source vault or native substrate root (P1-01).
    reject_out_path_inside_sources(&opts.out_path, &paths, &[])?;

    // Read-only deterministic origin_id (never writes `~/.constant/origin-id`, unified with
    // `ensure_origin_id()` so read-only Day-0 pack & post-record Day-7 pack share one peer ID — P1-07).
    let origin_id = read_origin_id_readonly()
        .unwrap_or_else(|| crate::brain::tombstone::fallback_deterministic_origin_id(&paths.home));

    // Optional Day-7 delta base receipt (with peer origin + destination compatibility check — P1-07!).
    let (base_receipt, base_receipt_sha256): (Option<TransferReceiptV1>, Option<String>) =
        if let Some((ref rpath, ref rkey)) = opts.base_receipt {
            let (rec, sha) = read_encrypted_receipt(rpath, rkey)
                .with_context(|| format!("failed to read --base receipt {}", rpath.display()))?;
            if rec.origin_id != origin_id {
                bail!(
                    "base receipt peer mismatch: receipt is for origin `{}`, current machine origin is `{}`",
                    rec.origin_id,
                    origin_id
                );
            }
            if rec.destination_id.trim().is_empty() || rec.destination_id == origin_id {
                bail!(
                    "base receipt destination invalid or self-referential (`{}`)",
                    rec.destination_id
                );
            }
            (Some(rec), Some(sha))
        } else {
            (None, None)
        };

    let mode = if opts.no_snapshots {
        PackMode::WithoutSnapshots
    } else if base_receipt.is_some() {
        PackMode::Delta
    } else {
        PackMode::Full
    };

    // 1. Capture consistent read-only vault generation & discover local repos BEFORE scanning (P1-02)!
    let gen_before = compute_vault_generation_readonly(&paths.constant_home)?;
    let pack_id = Uuid::new_v4().to_string();

    // Track every source file's pre-pack raw SHA-256 so we re-verify ALL buffered
    // native & vault inputs BEFORE publishing the archive (P1-02).
    let mut source_digests: Vec<(PathBuf, String)> = Vec::new();

    // 2. Discover local repos (strictly read-only offline Git fingerprinting)
    //    to build `SourcePathContext` + `manifest.repos`.
    let (repo_records, path_ctx, slug_to_scope, checkout_identities_before) =
        build_repo_index_readonly(&paths, &opts.workspace_roots, &bindings)?;
    let discovered_repo_roots: Vec<PathBuf> =
        path_ctx.repo_paths.iter().map(|(p, _)| p.clone()).collect();
    // Re-check output path against every discovered repository's canonical `.claude` path (P1-01).
    reject_out_path_inside_sources(&opts.out_path, &paths, &discovered_repo_roots)?;
    let substrate_inv_before = compute_substrate_inventory_readonly(
        &paths,
        &discovered_repo_roots,
        &repo_records,
        &checkout_identities_before,
    )?;

    let mut members: Vec<ArchiveMember> = Vec::new();
    let mut payloads: BTreeMap<String, MemberPayloadSource> = BTreeMap::new();
    let mut omissions: Vec<ArtifactOmission> = Vec::new();
    let mut reauth_checklist: Vec<SecretRef> = Vec::new();
    let mut summary = CaptureReceiptSummary::default();
    let mut unexpected_failures: Vec<String> = Vec::new();

    let base_volumes: HashSet<String> = base_receipt
        .as_ref()
        .map(|r| {
            r.verified_volume_sha256s
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let base_artifacts: &BTreeMap<String, String> = base_receipt
        .as_ref()
        .map(|r| &r.accepted_artifacts)
        .unwrap_or_else(|| empty_bmap());

    // 3. Collect Constant Vault (Core: Tombstones, Trail, Engrams, Dry Masters).
    //    `TombstoneIndex` is derived INSIDE `pack_constant_vault` strictly AFTER `gen_before`
    //    from the exact single-FD `tombstones.jsonl` bytes packaged into the archive (`R23` §6.3 C)!
    pack_constant_vault(
        &paths,
        mode,
        &base_volumes,
        base_artifacts,
        &mut members,
        &mut payloads,
        &mut omissions,
        &mut summary,
        &mut unexpected_failures,
        &mut source_digests,
    )?;

    // 4. Collect Tier 1 Core Native Memories & Global Instructions.
    pack_core_native_memories(
        &paths,
        &slug_to_scope,
        &repo_records,
        base_artifacts,
        &mut members,
        &mut payloads,
        &mut omissions,
        &mut summary,
        &mut unexpected_failures,
        &mut source_digests,
    )?;

    // 5. Collect Tier 2 Wiring (Sanitized via wiring.rs + Skills Hub + SkillLinks).
    let skill_links = pack_tier2_wiring(
        &paths,
        &path_ctx,
        &repo_records,
        base_artifacts,
        &opts.approved_script_sha256s,
        &mut members,
        &mut payloads,
        &mut omissions,
        &mut reauth_checklist,
        &mut summary,
        &mut unexpected_failures,
        &mut source_digests,
    )?;

    summary.omissions_count = omissions.len();
    summary.secret_slots_replaced = reauth_checklist.len();
    summary.skill_links_recorded = skill_links.len();

    if !opts.allow_partial && !unexpected_failures.is_empty() {
        bail!(
            "strict pack aborted due to {} safety/format omission(s) (pass --allow-partial to omit these and pack remaining safe artifacts):\n  - {}",
            unexpected_failures.len(),
            unexpected_failures.join("\n  - ")
        );
    }

    // Sort members deterministically by artifact_id for reproducible manifests.
    members.sort_by(|a, b| a.artifact_id.cmp(&b.artifact_id));

    let manifest = BrainManifest {
        schema: BRAIN_MANIFEST_SCHEMA.to_string(),
        pack_id: pack_id.clone(),
        origin_id: origin_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        mode,
        base_receipt_sha256,
        target_destination_id: base_receipt.as_ref().map(|r| r.destination_id.clone()),
        vault_generation: gen_before.clone(),
        sanitizer_version: SANITIZER_VERSION.to_string(),
        capture_receipt: summary.clone(),
        repos: repo_records.clone(),
        members,
        skill_links,
        omissions: omissions.clone(),
        reauth_checklist: reauth_checklist.clone(),
    };

    // 6. Stream into encrypted `.cbrain` temp file, then re-verify vault generation `G`,
    //    complete native+vault+repo+skill-link substrate inventory (re-discovering workspace
    //    repos so newly created repos mid-pack are caught too — P1-02!), AND every buffered
    //    source file's raw SHA-256 BEFORE publishing/replacing `out_path` (P1-01 + P1-02!).
    let constant_home_ref = paths.constant_home.clone();
    let paths_ref = paths.clone();
    let ws_roots_ref = opts.workspace_roots.clone();
    let out_path_ref = opts.out_path.clone();
    let gen_expected = gen_before.clone();
    let inv_expected = substrate_inv_before.clone();
    let written: WrittenArchiveSummary = write_encrypted_archive_checked(
        &opts.out_path,
        &manifest,
        &payloads,
        target,
        opts.force,
        || {
            let resolved_out = resolve_canonical_with_suffix(&out_path_ref)?;
            let gen_post = compute_vault_generation_readonly(&constant_home_ref)?;
            if gen_expected != gen_post {
                bail!(
                    "unstable_source: Constant vault changed during pack ({gen_expected} -> {gen_post}); temp archive discarded cleanly"
                );
            }
            // Reload `bindings.json` freshly before publication so mid-pack binding changes
            // cannot go undetected (`P1-02`)!
            let live_bindings = BindingsStore::load()?;
            let (post_records, post_ctx, _, post_checkouts) =
                build_repo_index_readonly(&paths_ref, &ws_roots_ref, &live_bindings)?;
            let post_repos: Vec<PathBuf> =
                post_ctx.repo_paths.iter().map(|(p, _)| p.clone()).collect();
            let inv_post = compute_substrate_inventory_readonly(
                &paths_ref,
                &post_repos,
                &post_records,
                &post_checkouts,
            )?;
            if inv_expected != inv_post {
                bail!(
                    "unstable_source: native substrate inventory changed during pack; temp archive discarded cleanly"
                );
            }
            for (src_path, expected_sha) in &source_digests {
                // Verify output archive does not collide with ANY actual canonical source file (P1-01)!
                if let Ok(src_canon) = fs::canonicalize(src_path)
                    && resolved_out == src_canon
                {
                    bail!(
                        "refusing `--out {}`: output archive collides with canonical packed source {}",
                        out_path_ref.display(),
                        src_path.display()
                    );
                }
                let (actual_sha, _) = hash_regular_file_no_follow(src_path).with_context(|| {
                    format!(
                        "unstable_source: source file {} vanished or became unreadable during pack",
                        src_path.display()
                    )
                })?;
                if actual_sha != *expected_sha {
                    bail!(
                        "unstable_source: source file {} changed during pack; temp archive discarded cleanly",
                        src_path.display()
                    );
                }
            }
            Ok(())
        },
    )?;

    Ok(PackReport {
        schema: "constant-brain-pack-report/v1".to_string(),
        pack_id,
        origin_id,
        mode,
        archive_path: written.archive_path.display().to_string(),
        archive_sha256: written.archive_sha256,
        manifest_sha256: written.manifest_sha256,
        ciphertext_bytes: written.ciphertext_bytes,
        vault_generation: gen_before,
        summary,
        repos_indexed: repo_records.len(),
        omissions,
        reauth_checklist_count: reauth_checklist.len(),
    })
}

fn empty_bmap() -> &'static BTreeMap<String, String> {
    static EMPTY: std::sync::OnceLock<BTreeMap<String, String>> = std::sync::OnceLock::new();
    EMPTY.get_or_init(BTreeMap::new)
}

/// Lexically normalize `.` and `..` path components before canonicalization so
/// unresolved parent traversals can never be dropped by suffix reconstruction (P1-01).
fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Resolve `path` by lexically normalizing `.`/`..`, canonicalizing its deepest existing
/// ancestor (failing closed on canonicalization errors!), and re-appending not-yet-created
/// normal suffix segments (P1-01).
fn resolve_canonical_with_suffix(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("failed to determine current working directory")?
            .join(path)
    };
    let norm = normalize_lexical_path(&abs);
    let mut cur = norm.as_path();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(p) = cur.parent() else {
            break;
        };
        cur = p;
    }
    let mut base = fs::canonicalize(cur)
        .with_context(|| format!("failed to canonicalize existing ancestor {}", cur.display()))?;
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    Ok(base)
}

/// Refuse `--out` paths pointing inside the Constant vault, any native agent substrate
/// directory, standalone `~/.claude.json`, or any discovered repository's canonical
/// `.claude/` config directory so packing can never overwrite or pollute its own source inputs (P1-01).
fn reject_out_path_inside_sources(
    out_path: &Path,
    paths: &RuntimePaths,
    repo_roots: &[PathBuf],
) -> Result<()> {
    let resolved_out = resolve_canonical_with_suffix(out_path)?;
    let home_claude_json = paths.home.join(".claude.json");
    for forbidden in [
        &paths.constant_home,
        &paths.claude_home,
        &paths.claude_global_json,
        &home_claude_json,
        &paths.codex_home,
        &paths.gemini_home,
        &paths.opencode_config_home,
        &paths.agents_home,
    ] {
        let fcanon = resolve_canonical_with_suffix(forbidden)?;
        if resolved_out == fcanon || resolved_out.starts_with(&fcanon) {
            bail!(
                "refusing `--out {}`: output archive cannot overlap source substrate path {}",
                out_path.display(),
                forbidden.display()
            );
        }
    }
    for repo in repo_roots {
        let repo_claude = repo.join(".claude");
        if let Ok(rcanon) = resolve_canonical_with_suffix(&repo_claude)
            && (resolved_out == rcanon || resolved_out.starts_with(&rcanon))
        {
            bail!(
                "refusing `--out {}`: output archive cannot overlap repository `.claude` path {}",
                out_path.display(),
                repo_claude.display()
            );
        }
    }
    if resolved_out
        .components()
        .any(|c| matches!(c, std::path::Component::Normal(s) if s == ".claude"))
    {
        bail!(
            "refusing `--out {}`: output archive cannot be placed inside a repo-local `.claude` directory",
            out_path.display()
        );
    }
    Ok(())
}

/// Complete read-only inventory fingerprint across all scanned native substrate directories,
/// skill symlinks, and discovered repository `.claude/settings.local.json` files
/// (catching newly added, deeply nested, removed, or modified inputs mid-pack — P1-02).
fn compute_substrate_inventory_readonly(
    paths: &RuntimePaths,
    repo_roots: &[PathBuf],
    repo_records: &[PortableRepoRecord],
    checkout_identities: &[(PathBuf, String, String)],
) -> Result<String> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"constant-substrate-inv/v3\0");
    let dirs: [(&str, &Path, usize); 6] = [
        ("claude", &paths.claude_home, 10),
        ("codex", &paths.codex_home, 6),
        ("gemini", &paths.gemini_home, 8),
        ("opencode", &paths.opencode_config_home, 6),
        ("skills", &paths.skills_hub, 8),
        ("constant", &paths.constant_home, 6),
    ];
    for (tag, root, depth) in dirs {
        match fs::symlink_metadata(root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to stat substrate directory {}", root.display())
                });
            }
            Ok(m) if !m.is_dir() => continue,
            Ok(_) => {}
        }
        let mut entries = Vec::new();
        collect_regular_files_readonly(root, root, depth, &mut entries)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, full) in entries {
            // Skip ephemeral volatile files (locks, logs, sqlite wal) inside native dirs.
            if rel.ends_with(".lock")
                || rel.ends_with("-wal")
                || rel.ends_with("-shm")
                || rel.ends_with(".sqlite")
                || rel.ends_with(".db")
            {
                continue;
            }
            let meta = fs::symlink_metadata(&full)
                .with_context(|| format!("failed to stat {}", full.display()))?;
            if meta.is_file() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                hasher.update(format!("{tag}:{rel}:{}:{mtime}\0", meta.len()).as_bytes());
            }
        }
    }
    // Also include external Claude `autoMemoryDirectory` (if configured outside `claude_home`)
    // in the substrate inventory so mid-pack additions/changes there are detected (`P1-02`)!
    if let Some(custom_mem_dir) = paths.claude_custom_auto_memory_dir_with_settings(None)?
        && !custom_mem_dir.starts_with(&paths.claude_home)
    {
        match fs::symlink_metadata(&custom_mem_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to stat custom Claude autoMemoryDirectory {}",
                        custom_mem_dir.display()
                    )
                });
            }
            Ok(m) if m.is_dir() => {
                let mut entries = Vec::new();
                collect_regular_files_readonly(&custom_mem_dir, &custom_mem_dir, 6, &mut entries)?;
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (rel, full) in entries {
                    let meta = fs::symlink_metadata(&full)
                        .with_context(|| format!("failed to stat {}", full.display()))?;
                    if meta.is_file() {
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_nanos())
                            .unwrap_or(0);
                        hasher.update(
                            format!("claude_custom_mem:{rel}:{}:{mtime}\0", meta.len()).as_bytes(),
                        );
                    }
                }
            }
            Ok(_) => {}
        }
    }
    match fs::symlink_metadata(&paths.claude_global_json) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to stat {}", paths.claude_global_json.display()));
        }
        Ok(meta) if meta.is_file() => {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            hasher.update(format!("claude_global:{}:{mtime}\0", meta.len()).as_bytes());
        }
        Ok(_) => {}
    }
    // Include skill-link symlink targets so mid-pack symlink additions/rewires are caught (P1-02)!
    for (rt, sdir) in [
        ("claude", paths.claude_home.join("skills")),
        ("codex", paths.codex_home.join("skills")),
        ("gemini", paths.gemini_home.join("skills")),
        ("opencode", paths.opencode_config_home.join("skills")),
        ("antigravity", paths.antigravity_home.join("skills")),
    ] {
        match fs::symlink_metadata(&sdir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to stat skill dir {}", sdir.display()));
            }
            Ok(m) if !m.is_dir() => continue,
            Ok(_) => {}
        }
        let mut items: Vec<PathBuf> = Vec::new();
        for ent in fs::read_dir(&sdir)
            .with_context(|| format!("failed to read skill dir {}", sdir.display()))?
        {
            if items.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "skill directory {} exceeds hard entry bound ({} entries)",
                    sdir.display(),
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            items.push(ent?.path());
        }
        items.sort();
        for p in items {
            let meta = fs::symlink_metadata(&p)
                .with_context(|| format!("failed to stat skill link {}", p.display()))?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&p)
                    .with_context(|| format!("failed to read symlink {}", p.display()))?;
                hasher.update(
                    format!(
                        "slink:{rt}:{}:{}\0",
                        p.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                        target.display()
                    )
                    .as_bytes(),
                );
            }
        }
    }
    // Include discovered repository `.claude/settings.local.json` files (P1-02)!
    let mut sorted_repos = repo_roots.to_vec();
    sorted_repos.sort();
    sorted_repos.dedup();
    for repo in sorted_repos {
        let settings = repo.join(".claude").join("settings.local.json");
        match fs::symlink_metadata(&settings) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", settings.display()));
            }
            Ok(meta) if meta.is_file() => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                hasher.update(
                    format!(
                        "repo_settings:{}:{}:{mtime}\0",
                        settings.display(),
                        meta.len()
                    )
                    .as_bytes(),
                );
            }
            Ok(_) => {}
        }
    }
    // Include complete discovered repository fingerprints (`scope_id`, `scope_kind`,
    // `fingerprint_sha256`, `source_claude_slug`) so swapping a repo at an unchanged path
    // trips `unstable_source` (P1-02)!
    let mut sorted_records: Vec<String> = repo_records
        .iter()
        .map(|r| {
            format!(
                "repo_rec:{}:{:?}:{}:{}",
                r.scope_id,
                r.scope_kind,
                r.fingerprint
                    .as_ref()
                    .map(|f| f.fingerprint_sha256.as_str())
                    .unwrap_or(""),
                r.source_claude_slug.as_deref().unwrap_or("")
            )
        })
        .collect();
    sorted_records.sort();
    for line in sorted_records {
        hasher.update(line.as_bytes());
        hasher.update(b"\0");
    }
    // Also hash EVERY discovered checkout `(canonical_path, scope_id, fingerprint_sha256)`
    // without deduplicating by `scope_id` so multi-checkout drift trips `unstable_source` (P1-02)!
    let mut sorted_checkouts: Vec<String> = checkout_identities
        .iter()
        .map(|(p, sid, fp)| format!("checkout:{}:{sid}:{fp}", p.display()))
        .collect();
    sorted_checkouts.sort();
    for line in sorted_checkouts {
        hasher.update(line.as_bytes());
        hasher.update(b"\0");
    }
    Ok(hasher.finalize())
}

fn read_and_track_source(
    path: &Path,
    max_bytes: u64,
    source_digests: &mut Vec<(PathBuf, String)>,
) -> Result<Vec<u8>> {
    let bytes = read_regular_bounded_no_follow(path, max_bytes)?;
    let raw_sha = sha256::hex_bytes(&bytes);
    source_digests.push((path.to_path_buf(), raw_sha));
    Ok(bytes)
}

fn is_executable_or_opaque_asset(path: &Path, rel: &str, bytes: &[u8]) -> bool {
    // Non-UTF-8 / NUL bytes -> opaque binary!
    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return true;
    }
    // Unix executable permission bit -> executable!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.permissions().mode() & 0o111) != 0
        {
            return true;
        }
    }
    let _ = path;
    // Script extensions or shebang!
    if bytes.starts_with(b"#!") {
        return true;
    }
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".zsh")
        || lower.ends_with(".py")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".rb")
        || lower.ends_with(".pl")
        || lower.ends_with(".ps1")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
}

// ---------------------------------------------------------------------------
// Consistent Read-Only Vault Generation `G`
// ---------------------------------------------------------------------------

pub fn compute_vault_generation_readonly(constant_home: &Path) -> Result<String> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"constant-vault-gen/v1\0");
    if !strict_optional_dir_exists(constant_home, "constant vault root")? {
        return Ok(hasher.finalize());
    }

    for name in [
        "trail.jsonl",
        "engrams.jsonl",
        "tombstones.jsonl",
        "policy.json",
    ] {
        let p = constant_home.join(name);
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to stat {} during vault generation check",
                        p.display()
                    )
                });
            }
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                hasher.update(format!("f:{name}:{}:{mtime}\0", meta.len()).as_bytes());
            }
            Ok(_) => {
                bail!(
                    "refusing symlink or non-regular vault ledger {} during generation check (R23 §6.4)",
                    p.display()
                );
            }
        }
    }

    let snaps_dir = constant_home.join("snapshots");
    if strict_optional_dir_exists(&snaps_dir, "snapshots")? {
        let mut snap_entries = Vec::new();
        collect_regular_files_readonly(&snaps_dir, &snaps_dir, 4, &mut snap_entries)?;
        snap_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, full) in snap_entries {
            let meta = fs::symlink_metadata(&full).with_context(|| {
                format!(
                    "failed to stat snapshot {} during generation check",
                    full.display()
                )
            })?;
            if meta.is_file() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                hasher.update(format!("s:{rel}:{}:{mtime}\0", meta.len()).as_bytes());
            }
        }
    }

    Ok(hasher.finalize())
}

/// Strictly check whether an optional vault subdirectory exists (`R21` §6.4): distinguishes
/// genuine `NotFound` (`Ok(false)`) from real I/O or stat failures (`Err`) and refuses symlinks or
/// non-directories, so transient stat failures can NEVER silently skip the entire snapshot tree!
fn strict_optional_dir_exists(dir: &Path, label: &str) -> Result<bool> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| {
            format!(
                "failed to stat {label} directory {}; refusing to skip silently (R21 §6.4)",
                dir.display()
            )
        }),
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing symlink {label} directory {}", dir.display())
        }
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => bail!("refusing non-directory {label} path {}", dir.display()),
    }
}

/// Strictly check whether an optional vault ledger file exists (`R23` §6.4): distinguishes
/// genuine `NotFound` (`Ok(false)`) from stat errors (`Err`) and refuses symlinks or non-regular
/// files so transient metadata failures can NEVER silently omit `tombstones.jsonl`, `trail.jsonl`,
/// or `engrams.jsonl`!
fn strict_optional_file_exists(path: &Path, label: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| {
            format!(
                "failed to stat {label} file {}; refusing to omit silently (R23 §6.4)",
                path.display()
            )
        }),
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing symlink {label} file {}", path.display())
        }
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => bail!("refusing non-regular {label} path {}", path.display()),
    }
}

fn collect_regular_files_readonly(
    root: &Path,
    dir: &Path,
    max_depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if max_depth == 0 {
        return Ok(());
    }
    // Reject symlinked enumeration roots before entering `read_dir` (P1-01)!
    if root == dir {
        if let Ok(m) = fs::symlink_metadata(root)
            && m.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked source enumeration root {}",
                root.display()
            );
        }
        ensure_root_not_symlinked(root)?;
    } else if let Ok(m) = fs::symlink_metadata(dir)
        && m.file_type().is_symlink()
    {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("failed to read directory {}", dir.display()));
        }
    };
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        // Bound collected directory entries BEFORE growing `children` in RAM (P1-03)!
        if out.len().saturating_add(children.len()) >= crate::brain::archive::MAX_MEMBERS {
            bail!(
                "source tree under {} exceeds maximum scanned entry bound ({} entries)",
                root.display(),
                crate::brain::archive::MAX_MEMBERS
            );
        }
        let entry = entry.with_context(|| {
            format!(
                "failed to enumerate directory entry under {}",
                dir.display()
            )
        })?;
        children.push(entry.path());
    }
    children.sort();
    for path in children {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", path.display()));
            }
        };
        // Never follow symlinks during bounded vault/memory collection!
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_regular_files_readonly(root, &path, max_depth - 1, out)?;
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_posix = rel
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if !rel_posix.is_empty() && validate_logical_path(&rel_posix).is_ok() {
                out.push((rel_posix, path));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Read-Only Repo Indexing & Claude Slug Resolution
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ResolvedSlugScope {
    scope_kind: ScopeKind,
    scope_id: String,
    repo_key: Option<String>,
}

#[allow(clippy::type_complexity)]
fn build_repo_index_readonly(
    paths: &RuntimePaths,
    explicit_roots: &[PathBuf],
    bindings: &BindingsStore,
) -> Result<(
    Vec<PortableRepoRecord>,
    SourcePathContext,
    HashMap<String, ResolvedSlugScope>,
    Vec<(PathBuf, String, String)>,
)> {
    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    // 1. Scan workspace roots (explicit `--workspace-root`, else default `$HOME/dev`, `code`, `projects`).
    let mut roots_to_scan = explicit_roots.to_vec();
    if roots_to_scan.is_empty() {
        for name in ["dev", "code", "projects", "work"] {
            let d = paths.home.join(name);
            if d.is_dir() {
                roots_to_scan.push(d);
            }
        }
    }
    for root in &roots_to_scan {
        if root.join(".git").exists() {
            if candidate_dirs.len() >= MAX_MEMBERS && !candidate_dirs.contains(root) {
                bail!(
                    "workspace discovery exceeded safety bound ({MAX_MEMBERS} candidate directories)"
                );
            }
            candidate_dirs.insert(root.clone());
        }
        let entries = fs::read_dir(root)
            .with_context(|| format!("failed to enumerate workspace root {}", root.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| {
                format!("failed to read workspace entry under {}", root.display())
            })?;
            let p = entry.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("failed to stat {}", p.display())),
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                if candidate_dirs.len() >= MAX_MEMBERS && !candidate_dirs.contains(&p) {
                    bail!(
                        "workspace discovery exceeded safety bound ({MAX_MEMBERS} candidate directories)"
                    );
                }
                candidate_dirs.insert(p);
            }
        }
    }

    // 2. Include already-bound local checkouts from `bindings.json`.
    for b in &bindings.bindings {
        let p = PathBuf::from(&b.checkout);
        if p.is_dir() {
            if candidate_dirs.len() >= MAX_MEMBERS && !candidate_dirs.contains(&p) {
                bail!(
                    "workspace discovery exceeded safety bound ({MAX_MEMBERS} candidate directories)"
                );
            }
            candidate_dirs.insert(p);
        }
    }

    // 3. Also discover candidate checkouts referenced by Claude project transcripts
    //    (read-only header peek of `cwd`!) so projects outside `~/dev` anchor accurately.
    let claude_projects_dir = paths.claude_home.join("projects");
    let mut slug_to_cwd_hint: HashMap<String, PathBuf> = HashMap::new();
    match fs::symlink_metadata(&claude_projects_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to stat Claude projects root {}",
                    claude_projects_dir.display()
                )
            });
        }
        Ok(cp_meta) => {
            if cp_meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked Claude projects root {}",
                    claude_projects_dir.display()
                );
            }
            if cp_meta.is_dir() {
                ensure_root_not_symlinked(&claude_projects_dir)?;
                let entries = fs::read_dir(&claude_projects_dir).with_context(|| {
                    format!("failed to enumerate {}", claude_projects_dir.display())
                })?;
                let mut seen_entries = 0usize;
                for entry_res in entries {
                    seen_entries += 1;
                    if seen_entries > MAX_MEMBERS {
                        bail!(
                            "Claude projects directory exceeded safety bound ({MAX_MEMBERS} entries)"
                        );
                    }
                    let entry = entry_res.with_context(|| {
                        format!(
                            "failed to read directory entry under {}",
                            claude_projects_dir.display()
                        )
                    })?;
                    let p = entry.path();
                    let p_meta = match fs::symlink_metadata(&p) {
                        Ok(m) => m,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("failed to stat Claude project dir {}", p.display())
                            });
                        }
                    };
                    if p_meta.file_type().is_symlink() || !p_meta.is_dir() {
                        continue;
                    }
                    let Some(slug) = p.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if let Some(cwd) = peek_claude_project_cwd_readonly(&p)? {
                        if cwd.is_dir() {
                            if candidate_dirs.len() >= MAX_MEMBERS && !candidate_dirs.contains(&cwd)
                            {
                                bail!(
                                    "workspace discovery exceeded safety bound ({MAX_MEMBERS} candidate directories)"
                                );
                            }
                            candidate_dirs.insert(cwd.clone());
                        }
                        slug_to_cwd_hint.insert(slug.to_string(), cwd);
                    }
                }
            }
        }
    }

    // 4. Fingerprint every candidate directory (read-only offline Git) and build maps.
    //    Detect Claude slug collisions (P1-11): if two distinct scopes share the exact
    //    same UTF-16 slug, remove the colliding slug so we never mis-attribute memories!
    let mut repo_records_map: BTreeMap<String, PortableRepoRecord> = BTreeMap::new();
    let mut repo_paths: Vec<(PathBuf, String)> = Vec::new();
    let mut checkout_identities: Vec<(PathBuf, String, String)> = Vec::new();
    let mut slug_to_scope: HashMap<String, ResolvedSlugScope> = HashMap::new();
    let mut colliding_slugs: HashSet<String> = HashSet::new();

    let mut register_slug = |slug_key: String, scope: ResolvedSlugScope| {
        if colliding_slugs.contains(&slug_key) {
            return;
        }
        if let Some(existing) = slug_to_scope.get(&slug_key) {
            if existing.scope_id != scope.scope_id {
                slug_to_scope.remove(&slug_key);
                colliding_slugs.insert(slug_key);
            }
            return;
        }
        slug_to_scope.insert(slug_key, scope);
    };

    for dir in &candidate_dirs {
        let slug = path_to_claude_slug(dir);
        let fp = match fingerprint_repo(dir, &paths.home, &bindings.remote_aliases) {
            Ok(fp) => fp,
            Err(err) => {
                // If an existing git repository fails offline fingerprinting, fail loudly
                // rather than silently dropping its scope & local settings (P1-02)!
                if dir.join(".git").exists() {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to fingerprint git repository {} during pack",
                            dir.display()
                        )
                    });
                }
                continue;
            }
        };
        let display_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace")
            .to_string();

        match fp.anchor_kind {
            RepoAnchorKind::GitRemote | RepoAnchorKind::GitRemoteAlias => {
                let scope_id = fp.repo_key.clone();
                let canon_checkout = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
                checkout_identities.push((
                    canon_checkout.clone(),
                    scope_id.clone(),
                    fp.fingerprint_sha256.clone(),
                ));
                repo_paths.push((dir.clone(), scope_id.clone()));
                if canon_checkout != *dir {
                    repo_paths.push((canon_checkout.clone(), scope_id.clone()));
                    let canon_slug = path_to_claude_slug(&canon_checkout);
                    register_slug(
                        canon_slug,
                        ResolvedSlugScope {
                            scope_kind: ScopeKind::Repo,
                            scope_id: scope_id.clone(),
                            repo_key: Some(scope_id.clone()),
                        },
                    );
                }
                register_slug(
                    slug.clone(),
                    ResolvedSlugScope {
                        scope_kind: ScopeKind::Repo,
                        scope_id: scope_id.clone(),
                        repo_key: Some(scope_id.clone()),
                    },
                );
                repo_records_map
                    .entry(scope_id.clone())
                    .or_insert_with(|| PortableRepoRecord {
                        scope_id,
                        scope_kind: ScopeKind::Repo,
                        display_name,
                        fingerprint: Some(fp),
                        home_relative_hint: None,
                        source_claude_slug: Some(slug),
                    });
            }
            RepoAnchorKind::HomeRelative => {
                let rel = dir
                    .strip_prefix(&paths.home)
                    .ok()
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|| display_name.clone());
                let scope_id = format!("home:{rel}");
                let canon_checkout = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
                checkout_identities.push((
                    canon_checkout,
                    scope_id.clone(),
                    fp.fingerprint_sha256.clone(),
                ));
                register_slug(
                    slug.clone(),
                    ResolvedSlugScope {
                        scope_kind: ScopeKind::HomeRelative,
                        scope_id: scope_id.clone(),
                        repo_key: None,
                    },
                );
                repo_records_map
                    .entry(scope_id.clone())
                    .or_insert_with(|| PortableRepoRecord {
                        scope_id,
                        scope_kind: ScopeKind::HomeRelative,
                        display_name,
                        fingerprint: Some(fp),
                        home_relative_hint: Some(rel),
                        source_claude_slug: Some(slug),
                    });
            }
            _ => {}
        }
    }

    // 5. Ensure every Claude project dir with a `memory/` folder has a scope record
    //    (even if orphaned/unmapped -> `ScopeKind::Unbound`!).
    if claude_projects_dir.is_dir() {
        let entries = fs::read_dir(&claude_projects_dir)
            .with_context(|| format!("failed to enumerate {}", claude_projects_dir.display()))?;
        let mut proj_dirs: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            if proj_dirs.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "Claude projects directory {} exceeds hard entry bound ({} entries)",
                    claude_projects_dir.display(),
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            proj_dirs.push(entry_res?.path());
        }
        proj_dirs.sort();
        for p in proj_dirs {
            if !p.join("memory").is_dir() {
                continue;
            }
            let Some(slug) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if slug_to_scope.contains_key(slug) {
                continue;
            }
            // Never attribute a colliding UTF-16 slug via transcript cwd fallback (P1-11)!
            if !colliding_slugs.contains(slug)
                && let Some(hint) = slug_to_cwd_hint.get(slug)
                && let Ok(rel) = hint.strip_prefix(&paths.home)
                && !rel.as_os_str().is_empty()
            {
                let rel_str = rel.display().to_string();
                let scope_id = format!("home:{rel_str}");
                slug_to_scope.insert(
                    slug.to_string(),
                    ResolvedSlugScope {
                        scope_kind: ScopeKind::HomeRelative,
                        scope_id: scope_id.clone(),
                        repo_key: None,
                    },
                );
                repo_records_map
                    .entry(scope_id.clone())
                    .or_insert_with(|| PortableRepoRecord {
                        scope_id,
                        scope_kind: ScopeKind::HomeRelative,
                        display_name: rel_str.clone(),
                        fingerprint: None,
                        home_relative_hint: Some(rel_str),
                        source_claude_slug: Some(slug.to_string()),
                    });
                continue;
            }
            let scope_id = format!("unbound:{slug}");
            slug_to_scope.insert(
                slug.to_string(),
                ResolvedSlugScope {
                    scope_kind: ScopeKind::Unbound,
                    scope_id: scope_id.clone(),
                    repo_key: None,
                },
            );
            repo_records_map
                .entry(scope_id.clone())
                .or_insert_with(|| PortableRepoRecord {
                    scope_id,
                    scope_kind: ScopeKind::Unbound,
                    display_name: slug.to_string(),
                    fingerprint: None,
                    home_relative_hint: None,
                    source_claude_slug: Some(slug.to_string()),
                });
        }
    }

    let path_ctx = SourcePathContext {
        home: paths.home.clone(),
        claude_home: paths.claude_home.clone(),
        codex_home: paths.codex_home.clone(),
        gemini_home: paths.gemini_home.clone(),
        opencode_config_home: paths.opencode_config_home.clone(),
        skills_hub: paths.skills_hub.clone(),
        repo_paths,
    };

    Ok((
        repo_records_map.into_values().collect(),
        path_ctx,
        slug_to_scope,
        checkout_identities,
    ))
}

fn peek_claude_project_cwd_readonly(project_dir: &Path) -> Result<Option<PathBuf>> {
    let entries = match fs::read_dir(project_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to read Claude project directory {}",
                    project_dir.display()
                )
            });
        }
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        if paths.len() >= crate::brain::archive::MAX_MEMBERS {
            bail!(
                "Claude project directory {} exceeds maximum entry bound ({})",
                project_dir.display(),
                crate::brain::archive::MAX_MEMBERS
            );
        }
        let entry = entry_res.with_context(|| {
            format!(
                "failed to enumerate Claude project directory {}",
                project_dir.display()
            )
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    for p in paths {
        if p.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to stat Claude transcript {}", p.display()));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let f = open_regular_no_follow(&p)
            .with_context(|| format!("failed to open Claude transcript {}", p.display()))?;
        // P1-03: Bound transcript sniffing to 4 MiB total across at most 25 lines so an
        // adversarial single huge JSONL line can never exhaust memory during project discovery!
        let mut reader = BufReader::new(f.take(4 * 1024 * 1024));
        let mut line = String::new();
        for _ in 0..25 {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .with_context(|| format!("failed to read Claude transcript {}", p.display()))?;
            if n == 0 {
                break;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
                && let Some(cwd) = v.get("cwd").and_then(|c| c.as_str())
                && !cwd.trim().is_empty()
            {
                return Ok(Some(PathBuf::from(cwd)));
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// 3. Constant Vault Packing (Dry Masters, Trail, Engrams, Tombstones)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn pack_constant_vault(
    paths: &RuntimePaths,
    mode: PackMode,
    base_volumes: &HashSet<String>,
    base_artifacts: &BTreeMap<String, String>,
    members: &mut Vec<ArchiveMember>,
    payloads: &mut BTreeMap<String, MemberPayloadSource>,
    omissions: &mut Vec<ArtifactOmission>,
    summary: &mut CaptureReceiptSummary,
    unexpected_failures: &mut Vec<String>,
    source_digests: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    // Shared exact encoded-row limits matching receiver (`unpack.rs`) to the byte (P1-36)!
    const PACK_MAX_JSONL_LINE_BYTES: usize = crate::brain::unpack::MAX_JSONL_LINE_BYTES;
    const PACK_MAX_LEDGER_ROWS: usize = crate::brain::unpack::MAX_LEDGER_ROWS;

    // 3a. Cumulative tombstones (ALWAYS packed verbatim so suppressions propagate, validated
    //     through the exact shared streaming row/byte/schema validator — P1-35, P1-36!).
    //     R23 §6.3 Failure C: Derive the filtering `TombstoneIndex` DIRECTLY from the EXACT
    //     single-FD `tombstones.jsonl` bytes packaged here (after `gen_before` and hashed into
    //     `source_digests`) so the packaged ledger and filtering index can NEVER split-brain!
    let mut tombstones = TombstoneIndex::default();
    let tomb_path = paths.constant_home.join("tombstones.jsonl");
    if strict_optional_file_exists(&tomb_path, "tombstones.jsonl")? {
        let file = open_regular_owned_single_link_no_follow(&tomb_path)?;
        let mut reader = BufReader::new(file);
        let mut raw_hasher = Sha256Hasher::new();
        let mut normalized = Vec::new();
        let mut parsed_bytes = 0usize;
        stream_validate_jsonl_reader(
            &mut reader,
            "vault/tombstones.jsonl",
            MemberKind::ConstantTombstonesLedger.max_bytes(),
            PACK_MAX_JSONL_LINE_BYTES,
            PACK_MAX_LEDGER_ROWS,
            Some(&mut raw_hasher),
            |row_num, line| {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let t: crate::brain::tombstone::TombstoneV1 = serde_json::from_str(trimmed)
                        .with_context(|| {
                            format!(
                                "malformed local tombstone JSON in {} at row {row_num}",
                                tomb_path.display()
                            )
                        })?;
                    crate::brain::tombstone::validate_tombstone(&t).with_context(|| {
                        format!(
                            "invalid local tombstone record in {} at row {row_num}",
                            tomb_path.display()
                        )
                    })?;
                    parsed_bytes = parsed_bytes.saturating_add(
                        crate::brain::archive::estimated_tombstone_parsed_bytes(trimmed.len(), &t),
                    );
                    if parsed_bytes > crate::brain::archive::MAX_STAGED_LEDGER_PARSED_BYTES {
                        bail!(
                            "vault/tombstones.jsonl exceeds shared parsed memory budget ({} bytes — R7-P1-02)",
                            crate::brain::archive::MAX_STAGED_LEDGER_PARSED_BYTES
                        );
                    }
                    tombstones.insert_verified(t);
                }
                normalized.extend_from_slice(line.as_bytes());
                Ok(())
            },
        )?;
        let raw_sha = raw_hasher.finalize();
        source_digests.push((tomb_path.clone(), raw_sha.clone()));
        summary.tombstones_count = tombstones.len();
        let aid = "vault/tombstones.jsonl".to_string();
        members.push(ArchiveMember {
            artifact_id: aid.clone(),
            kind: MemberKind::ConstantTombstonesLedger,
            tier: ArchiveTier::Core,
            scope: ScopeKind::Global,
            scope_id: "global".to_string(),
            logical_path: "tombstones.jsonl".to_string(),
            revision_sha256: raw_sha,
            base_revision_sha256: base_artifacts.get(&aid).cloned(),
            plaintext_bytes: normalized.len() as u64,
            disposition: MemberDisposition::Included,
            meta: BTreeMap::new(),
        });
        payloads.insert(aid, MemberPayloadSource::Bytes(normalized));
    }

    // 3b. Trail ledger (shared exact encoded-row streaming validator — P1-36;
    //     omits raw lines for tombstoned conversations/volumes/sources).
    //     R24/R25 §3.5–3.6:
    //     - Positive attribution maps (`vol_sha_to_raw_conv`, `dir_to_raw_conv`) are built STRICTLY
    //       from surviving non-suppressed trail rows.
    //     - Negative suppression evidence (`suppressed_vol_shas`, `disk_suppressed_vol_shas`) is
    //       maintained SEPARATELY in BOTH directions:
    //       (a) pre-scan on-disk Dry Masters under active tombstones so even pathless trail rows
    //           referencing a tombstoned volume's digest are suppressed before `trail.jsonl` export;
    //       (b) record every suppressed/failed trail row's volume digest so handle-only or
    //           source-only tombstones suppressing a trail row ALSO suppress the Dry Master in 3d!
    #[derive(Clone, Debug)]
    struct PackPathOwner {
        conv_id: String,
        handle: Option<String>,
        recorded_shas: HashSet<String>,
    }
    struct TrailCandidateRow {
        trimmed: String,
        encoded_len: usize,
        parsed_bytes_est: usize,
        conv: Option<String>,
        vol_sha: Option<String>,
        handle: Option<String>,
        mode: Option<String>,
        id: Option<String>,
        source_id: Option<String>,
        lineage_node_id: Option<String>,
        parent_node_ids: Vec<String>,
        path: Option<String>,
        projection_file_sha256: Option<String>,
        observed_vol_shas: Vec<String>,
        rel_paths: Vec<String>,
        resolved_candidates: Vec<PathBuf>,
    }
    let mut vol_sha_to_raw_conv: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut ambiguous_vol_shas: HashSet<String> = HashSet::new();
    let mut rel_path_to_raw_conv: HashMap<String, PackPathOwner> = HashMap::new();
    let mut ambiguous_rel_paths: HashSet<String> = HashSet::new();
    let mut carry_targets_by_conv: HashMap<String, HashSet<String>> = HashMap::new();
    let mut dir_to_raw_conv: HashMap<String, String> = HashMap::new();
    let mut ambiguous_dirs: HashSet<String> = HashSet::new();
    let mut suppressed_vol_shas: HashSet<String> = HashSet::new();
    let mut suppressed_rel_paths: HashSet<String> = HashSet::new();
    let mut disk_suppressed_vol_shas: HashSet<String> = HashSet::new();
    let mut disk_suppressed_rel_paths: HashSet<String> = HashSet::new();
    let mut trail_snap_obs_cache: std::collections::HashMap<
        PathBuf,
        std::result::Result<crate::brain::unpack::ObservedDryMaster, String>,
    > = std::collections::HashMap::new();
    let snaps_dir = paths.constant_home.join("snapshots");
    let snaps_dir_canon = fs::canonicalize(&snaps_dir).ok();
    let snap_rel_key_for = |cand: &Path| -> Option<String> {
        let to_key = |rel: &Path| -> Option<String> {
            let s = rel.to_string_lossy().replace('\\', "/");
            let trimmed = s.trim_start_matches('/');
            (!trimmed.is_empty()).then(|| format!("snapshots/{trimmed}"))
        };
        if let Ok(rel) = cand.strip_prefix(&snaps_dir) {
            return to_key(rel);
        }
        if let Some(ref sc) = snaps_dir_canon {
            if let Ok(rel) = cand.strip_prefix(sc) {
                return to_key(rel);
            }
            if let (Some(parent), Some(fname)) = (cand.parent(), cand.file_name())
                && let Ok(p_canon) = fs::canonicalize(parent)
                && let Ok(p_rel) = p_canon.strip_prefix(sc)
            {
                return to_key(&p_rel.join(fname));
            }
        }
        None
    };
    if !tombstones.is_empty() && strict_optional_dir_exists(&snaps_dir, "snapshots")? {
        let mut pre_files = Vec::new();
        collect_regular_files_readonly(&snaps_dir, &snaps_dir, 4, &mut pre_files)?;
        for (rel, full_path) in pre_files {
            if !rel.ends_with(".json") {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&full_path)
                && meta.len() > MAX_DRY_MASTER_BYTES
            {
                continue;
            }
            let conv_dir = rel.split('/').next().unwrap_or("");
            let obs_res = trail_snap_obs_cache
                .entry(full_path.clone())
                .or_insert_with(|| {
                    crate::brain::unpack::observe_dry_master_single_fd(&full_path)
                        .map_err(|e| format!("{e:#}"))
                });
            if let Ok(obs) = obs_res {
                let obs_vol_lower = obs.vol_sha.to_ascii_lowercase();
                let hdr_src = obs.hdr.source_sha256.as_deref();
                let hdr_log = obs.hdr.logical_source_sha256.as_deref();
                let hdr_convs: [Option<&str>; 3] = [
                    obs.hdr.conversation_id.as_deref(),
                    obs.hdr.session_id.as_deref(),
                    Some(conv_dir),
                ];
                let is_disk_sup = hdr_convs.into_iter().any(|c_opt| {
                    tombstones.is_volume_suppressed(
                        Some(obs_vol_lower.as_str()),
                        hdr_src,
                        c_opt,
                        None,
                    ) || hdr_log.is_some_and(|l| {
                        tombstones.is_volume_suppressed(
                            Some(obs_vol_lower.as_str()),
                            Some(l),
                            c_opt,
                            None,
                        )
                    })
                });
                if is_disk_sup {
                    disk_suppressed_vol_shas.insert(obs_vol_lower);
                    disk_suppressed_rel_paths.insert(format!("snapshots/{rel}"));
                }
            }
        }
    }
    let mut trail_recorded_failures: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let trail_path = paths.constant_home.join("trail.jsonl");
    if strict_optional_file_exists(&trail_path, "trail.jsonl")? {
        let file = open_regular_owned_single_link_no_follow(&trail_path)?;
        let mut reader = BufReader::new(file);
        let mut raw_hasher = Sha256Hasher::new();
        let mut candidate_rows: Vec<TrailCandidateRow> = Vec::new();
        // R26 §3.6: Pass 1 validates every trail row, inspects ALL referenced snapshots under
        // active tombstones (checking BOTH explicit `conversation_id` AND native `session_id`!),
        // normalizes all SHA-256 hex digests to lowercase, and records negative suppression
        // evidence BEFORE Pass 2 serializes `vault/trail.jsonl` or builds positive attribution!
        stream_validate_jsonl_reader(
            &mut reader,
            "vault/trail.jsonl",
            MemberKind::ConstantTrailLedger.max_bytes(),
            PACK_MAX_JSONL_LINE_BYTES,
            PACK_MAX_LEDGER_ROWS,
            Some(&mut raw_hasher),
            |row_num, line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return Ok(());
                }
                let encoded_len = trimmed.len().saturating_add(1);
                if encoded_len > PACK_MAX_JSONL_LINE_BYTES {
                    bail!(
                        "vault/trail.jsonl row {row_num} ({encoded_len} encoded bytes) exceeds {PACK_MAX_JSONL_LINE_BYTES} byte receiver limit (P1-36)"
                    );
                }
                let v = serde_json::from_str::<serde_json::Value>(trimmed).with_context(|| {
                    format!(
                        "malformed local trail JSON in {} at row {row_num}",
                        trail_path.display()
                    )
                })?;
                let conv = v.get("conversation").and_then(|x| x.as_str());
                let vol_sha_raw = v.get("volume_sha256").and_then(|x| x.as_str());
                let vol_sha_lower = vol_sha_raw
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase());
                let src_sha = v.get("source_sha256").and_then(|x| x.as_str());
                let logical_sha = v.get("logical_source_sha256").and_then(|x| x.as_str());
                let handle = v.get("handle").and_then(|x| x.as_str());
                let mut row_suppressed = tombstones.is_volume_suppressed(
                    vol_sha_lower.as_deref(),
                    src_sha,
                    conv,
                    handle,
                ) || logical_sha
                    .is_some_and(|l| tombstones.is_volume_suppressed(None, Some(l), conv, handle))
                    || vol_sha_lower
                        .as_deref()
                        .is_some_and(|vs| disk_suppressed_vol_shas.contains(vs));
                let mut row_had_failure = false;
                let mut row_observed_vol_shas: Vec<String> = Vec::new();
                let mut row_rel_paths: Vec<String> = Vec::new();
                let resolved_candidates: Vec<PathBuf>;

                if !tombstones.is_empty() {
                    let mut record_trail_snap_failure =
                        |key: String, source_hint: String, reason: String| {
                            if trail_recorded_failures.insert(key) {
                                omissions.push(ArtifactOmission {
                                    artifact_id: format!("vault/trail.jsonl#row-{row_num}"),
                                    source_hint,
                                    outcome: ArtifactOutcome::UnstableSource,
                                    reason: reason.clone(),
                                });
                                unexpected_failures.push(reason);
                            }
                        };
                    // R27 §3.6: Resolve `snapshot` and `vault_relative_path` INDEPENDENTLY so a
                    // failure on one reference NEVER discards a valid reference on the same row
                    // (both its path AND observed digest STILL flow into suppression sets!).
                    let (candidates, resolve_errs) =
                        crate::trail::resolve_trail_row_snapshot_candidates_per_ref(
                            &v,
                            &paths.constant_home,
                        );
                    for (err_idx, e) in resolve_errs.into_iter().enumerate() {
                        let reason = format!(
                            "vault/trail.jsonl row {row_num} failed snapshot path resolution under active tombstones: {e:#}"
                        );
                        record_trail_snap_failure(
                            format!("resolve:row-{row_num}:{err_idx}"),
                            "~/.constant/trail.jsonl".to_string(),
                            reason,
                        );
                        row_had_failure = true;
                    }
                    let mut first_vol_sha: Option<String> = None;
                    for candidate in &candidates {
                        if let Some(rk) = snap_rel_key_for(candidate) {
                            if disk_suppressed_rel_paths.contains(&rk) {
                                row_suppressed = true;
                            }
                            if !row_rel_paths.contains(&rk) {
                                row_rel_paths.push(rk);
                            }
                        }
                        match fs::symlink_metadata(candidate) {
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                let reason = format!(
                                    "vault/trail.jsonl row {row_num} failed to stat snapshot {} under active tombstones: {e}",
                                    candidate.display()
                                );
                                record_trail_snap_failure(
                                    format!("stat:{}", candidate.display()),
                                    candidate.display().to_string(),
                                    reason,
                                );
                                row_had_failure = true;
                            }
                            Ok(meta) => {
                                if meta.file_type().is_symlink() || !meta.is_file() {
                                    let reason = format!(
                                        "vault/trail.jsonl row {row_num} references non-regular or symlink snapshot {} under active tombstones",
                                        candidate.display()
                                    );
                                    record_trail_snap_failure(
                                        format!("nonreg:{}", candidate.display()),
                                        candidate.display().to_string(),
                                        reason,
                                    );
                                    row_had_failure = true;
                                    continue;
                                }
                                let obs_res = trail_snap_obs_cache
                                    .entry(candidate.clone())
                                    .or_insert_with(|| {
                                        crate::brain::unpack::observe_dry_master_single_fd(
                                            candidate,
                                        )
                                        .map_err(|e| format!("{e:#}"))
                                    });
                                let obs = match obs_res {
                                    Ok(obs) => obs,
                                    Err(err_str) => {
                                        let reason = format!(
                                            "vault/trail.jsonl row {row_num} failed strict snapshot verification for {} under active tombstones: {err_str}",
                                            candidate.display()
                                        );
                                        record_trail_snap_failure(
                                            format!("obs:{}", candidate.display()),
                                            candidate.display().to_string(),
                                            reason,
                                        );
                                        row_had_failure = true;
                                        continue;
                                    }
                                };
                                let obs_vol_lower = obs.vol_sha.to_ascii_lowercase();
                                if let Some(ref prev_sha) = first_vol_sha {
                                    if prev_sha != &obs_vol_lower {
                                        let reason = format!(
                                            "vault/trail.jsonl row {row_num} has contradictory snapshot and vault_relative_path digests ({prev_sha} != {obs_vol_lower}) under active tombstones"
                                        );
                                        record_trail_snap_failure(
                                            format!("contradict:row-{row_num}"),
                                            candidate.display().to_string(),
                                            reason,
                                        );
                                        row_had_failure = true;
                                    }
                                } else {
                                    first_vol_sha = Some(obs_vol_lower.clone());
                                }
                                if !row_observed_vol_shas.contains(&obs_vol_lower) {
                                    row_observed_vol_shas.push(obs_vol_lower.clone());
                                }
                                if disk_suppressed_vol_shas.contains(&obs_vol_lower) {
                                    row_suppressed = true;
                                }
                                // R26 §3.6 Failure C: Check BOTH explicit `conversation_id` AND
                                // native `session_id` (not only `effective_conversation_id()`) so a
                                // clean stamped conversation can NEVER hide a tombstoned native session!
                                let hdr_src = obs.hdr.source_sha256.as_deref();
                                let hdr_log = obs.hdr.logical_source_sha256.as_deref();
                                let candidate_convs: [Option<&str>; 3] = [
                                    conv,
                                    obs.hdr.conversation_id.as_deref(),
                                    obs.hdr.session_id.as_deref(),
                                ];
                                if candidate_convs.into_iter().any(|c_opt| {
                                    tombstones.is_volume_suppressed(
                                        Some(obs_vol_lower.as_str()),
                                        hdr_src,
                                        c_opt,
                                        handle,
                                    ) || hdr_log.is_some_and(|l| {
                                        tombstones.is_volume_suppressed(
                                            Some(obs_vol_lower.as_str()),
                                            Some(l),
                                            c_opt,
                                            handle,
                                        )
                                    })
                                }) {
                                    row_suppressed = true;
                                }
                            }
                        }
                    }
                    resolved_candidates = candidates;
                } else {
                    // R26/R27 §3.7: Even when no tombstones are active, resolve snapshot candidates
                    // independently per ref so verified legacy path-only cross-runtime chapters
                    // retain their trail ownership mapping during `3d` snapshot export!
                    let (cands, _errs) =
                        crate::trail::resolve_trail_row_snapshot_candidates_per_ref(
                            &v,
                            &paths.constant_home,
                        );
                    resolved_candidates = cands;
                    for candidate in &resolved_candidates {
                        if let Some(rk) = snap_rel_key_for(candidate)
                            && !row_rel_paths.contains(&rk)
                        {
                            row_rel_paths.push(rk);
                        }
                    }
                }

                if row_had_failure || row_suppressed {
                    // R25/R26 §3.6: Retain normalized negative suppression evidence across BOTH
                    // volume digests AND resolved snapshot paths before returning!
                    if let Some(vs) = vol_sha_lower {
                        suppressed_vol_shas.insert(vs);
                    }
                    for vs in row_observed_vol_shas {
                        suppressed_vol_shas.insert(vs);
                    }
                    for rp in row_rel_paths {
                        suppressed_rel_paths.insert(rp);
                    }
                    return Ok(());
                }

                let parsed_bytes_est =
                    crate::brain::archive::estimated_trail_parsed_bytes(trimmed.len(), &v);
                let parent_node_ids = v
                    .get("parent_node_ids")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|p| p.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let (canonical_id, canonical_path) =
                    crate::trail::extract_canonical_trail_target_fields(&v);
                candidate_rows.push(TrailCandidateRow {
                    trimmed: trimmed.to_string(),
                    encoded_len,
                    parsed_bytes_est,
                    conv: conv.filter(|s| !s.is_empty()).map(str::to_string),
                    vol_sha: vol_sha_lower,
                    handle: handle.map(str::to_string),
                    mode: v.get("mode").and_then(|x| x.as_str()).map(str::to_string),
                    // R27 §3.7 / R28 P1-04: Share canonical `trail.rs` field precedence
                    // (`target_id` over `id`, `target_path` over `path` strictly by key presence)!
                    id: canonical_id.map(str::to_string),
                    source_id: v
                        .get("source_id")
                        .and_then(|x| x.as_str())
                        .map(str::to_string),
                    lineage_node_id: v
                        .get("lineage_node_id")
                        .and_then(|x| x.as_str())
                        .map(str::to_string),
                    parent_node_ids,
                    path: canonical_path.map(str::to_string),
                    projection_file_sha256: v
                        .get("projection_file_sha256")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_ascii_lowercase()),
                    observed_vol_shas: row_observed_vol_shas,
                    rel_paths: row_rel_paths,
                    resolved_candidates,
                });
                Ok(())
            },
        )?;
        source_digests.push((trail_path.clone(), raw_hasher.finalize()));

        // R26 §3.6 Failure A: Propagate ALL collected negative suppression evidence to a fixed
        // point across EVERY candidate trail row (regardless of row order, pathless aliases, or
        // digest/path cross-references) BEFORE serializing `vault/trail.jsonl` or building
        // positive attribution maps!
        suppressed_vol_shas.extend(disk_suppressed_vol_shas.iter().cloned());
        suppressed_rel_paths.extend(disk_suppressed_rel_paths.iter().cloned());
        let mut row_dropped = vec![false; candidate_rows.len()];
        loop {
            let mut changed = false;
            for (idx, row) in candidate_rows.iter().enumerate() {
                if row_dropped[idx] {
                    continue;
                }
                let hits_sup = row
                    .vol_sha
                    .as_ref()
                    .is_some_and(|vs| suppressed_vol_shas.contains(vs))
                    || row
                        .observed_vol_shas
                        .iter()
                        .any(|vs| suppressed_vol_shas.contains(vs))
                    || row
                        .rel_paths
                        .iter()
                        .any(|rp| suppressed_rel_paths.contains(rp));
                if hits_sup {
                    row_dropped[idx] = true;
                    changed = true;
                    if let Some(ref vs) = row.vol_sha {
                        suppressed_vol_shas.insert(vs.clone());
                    }
                    for vs in &row.observed_vol_shas {
                        suppressed_vol_shas.insert(vs.clone());
                    }
                    for rp in &row.rel_paths {
                        suppressed_rel_paths.insert(rp.clone());
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Pass 2: Serialize ONLY provably surviving trail rows and construct positive attribution
        // maps (`vol_sha_to_raw_conv`, `dir_to_raw_conv`, `rel_path_to_raw_conv`, and grounded
        // `carry_targets_by_conv` for §3.7 legacy path-only cross-runtime ownership)!
        let mut filtered = String::new();
        let mut kept_rows = 0usize;
        let mut parsed_bytes = 0usize;
        let mut surviving_indices: Vec<usize> = Vec::new();
        for (idx, row) in candidate_rows.iter().enumerate() {
            if row_dropped[idx] {
                continue;
            }
            kept_rows += 1;
            if kept_rows > PACK_MAX_LEDGER_ROWS {
                bail!("vault/trail.jsonl exceeds hard row limit ({PACK_MAX_LEDGER_ROWS} rows)");
            }
            if filtered.len().saturating_add(row.encoded_len)
                > crate::brain::archive::MAX_LEDGER_MEMBER_BYTES as usize
            {
                bail!(
                    "vault/trail.jsonl retained content exceeds {} byte ledger budget (R5-P1-01)",
                    crate::brain::archive::MAX_LEDGER_MEMBER_BYTES
                );
            }
            parsed_bytes = parsed_bytes.saturating_add(row.parsed_bytes_est);
            if parsed_bytes > crate::brain::archive::MAX_STAGED_LEDGER_PARSED_BYTES {
                bail!(
                    "vault/trail.jsonl exceeds shared parsed memory budget ({} bytes — R7-P1-02)",
                    crate::brain::archive::MAX_STAGED_LEDGER_PARSED_BYTES
                );
            }
            filtered.push_str(&row.trimmed);
            filtered.push('\n');
            surviving_indices.push(idx);

            // R29 P1-E: Exclude projection-only `restore` rows consistently from ALL positive
            // attribution maps (SHA ownership, directory attribution, AND path ownership),
            // mirroring `trail::all_snapshot_volume_records` / `LocalVolumeOwnershipResolver`!
            if row.mode.as_deref() != Some("restore")
                && let Some(ref c) = row.conv
            {
                if let Some(ref vs) = row.vol_sha
                    && !ambiguous_vol_shas.contains(vs)
                {
                    if let Some((prev_c, _)) = vol_sha_to_raw_conv.get(vs) {
                        if prev_c != c {
                            vol_sha_to_raw_conv.remove(vs);
                            ambiguous_vol_shas.insert(vs.clone());
                        }
                    } else {
                        vol_sha_to_raw_conv.insert(vs.clone(), (c.clone(), row.handle.clone()));
                    }
                }
                let dir_key = crate::trail::safe_dir_component(c);
                if !ambiguous_dirs.contains(&dir_key) {
                    if let Some(prev_c) = dir_to_raw_conv.get(&dir_key) {
                        if prev_c != c {
                            dir_to_raw_conv.remove(&dir_key);
                            ambiguous_dirs.insert(dir_key);
                        }
                    } else {
                        dir_to_raw_conv.insert(dir_key, c.clone());
                    }
                }
                let valid_vs = row
                    .vol_sha
                    .as_deref()
                    .filter(|s| crate::brain::archive::is_hex_sha256(s));
                for rp in &row.rel_paths {
                    if ambiguous_rel_paths.contains(rp) {
                        continue;
                    }
                    if let Some(prev) = rel_path_to_raw_conv.get_mut(rp) {
                        if prev.conv_id != *c {
                            rel_path_to_raw_conv.remove(rp);
                            ambiguous_rel_paths.insert(rp.clone());
                        } else {
                            if let Some(vs) = valid_vs {
                                prev.recorded_shas.insert(vs.to_string());
                            }
                            if prev.handle.is_none() {
                                prev.handle = row.handle.clone();
                            }
                        }
                    } else {
                        let mut recorded_shas = HashSet::new();
                        if let Some(vs) = valid_vs {
                            recorded_shas.insert(vs.to_string());
                        }
                        rel_path_to_raw_conv.insert(
                            rp.clone(),
                            PackPathOwner {
                                conv_id: c.clone(),
                                handle: row.handle.clone(),
                                recorded_shas,
                            },
                        );
                    }
                }
            }
        }

        // R26/R27 §3.7: Build grounded cross-runtime carry-projection targets strictly from
        // surviving trail rows & independently validated live anchors (rejecting ambiguous
        // digests/paths, suppressed volumes, and explicit `conversation_id` header conflicts so a
        // rejected anchor can NEVER authorize another chapter!), preserving exact case for
        // `lineage_node_id` identifiers (matching `src/trail.rs:1885-1889`)!
        let mut verify_valid_snapshot_anchor =
            |cand: &Path, expected_sha: Option<&str>, conv: &str, handle: Option<&str>| -> bool {
                let Some(exp) = expected_sha.filter(|s| crate::brain::archive::is_hex_sha256(s))
                else {
                    return false;
                };
                let exp_lower = exp.to_ascii_lowercase();
                if ambiguous_vol_shas.contains(&exp_lower)
                    || suppressed_vol_shas.contains(&exp_lower)
                    || disk_suppressed_vol_shas.contains(&exp_lower)
                {
                    return false;
                }
                if let Some(owner_conv) = vol_sha_to_raw_conv.get(&exp_lower)
                    && owner_conv.0 != conv
                {
                    return false;
                }
                if let Some(rk) = snap_rel_key_for(cand) {
                    if ambiguous_rel_paths.contains(&rk)
                        || suppressed_rel_paths.contains(&rk)
                        || disk_suppressed_rel_paths.contains(&rk)
                    {
                        return false;
                    }
                    // R28 P1-05: Enforce BOTH conversation ownership AND recorded-path digest
                    // membership (mirroring final snapshot admission!) so a stale recorded chapter
                    // path can NEVER authorize carry ancestry!
                    if let Some(po) = rel_path_to_raw_conv.get(&rk) {
                        if po.conv_id != conv {
                            return false;
                        }
                        if !po.recorded_shas.is_empty() && !po.recorded_shas.contains(&exp_lower) {
                            return false;
                        }
                    }
                }
                let obs_res = trail_snap_obs_cache
                    .entry(cand.to_path_buf())
                    .or_insert_with(|| {
                        crate::brain::unpack::observe_dry_master_single_fd(cand)
                            .map_err(|e| format!("{e:#}"))
                    });
                let Ok(obs) = obs_res else {
                    return false;
                };
                if !obs.vol_sha.eq_ignore_ascii_case(&exp_lower) {
                    return false;
                }
                if let Some(ref ehc) = obs.hdr.conversation_id
                    && !ehc.is_empty()
                    && ehc != conv
                {
                    return false;
                }
                let check_cids: [Option<&str>; 3] = [
                    Some(conv),
                    obs.hdr.conversation_id.as_deref(),
                    obs.hdr.session_id.as_deref(),
                ];
                let check_digs: [Option<&str>; 2] = [
                    obs.hdr.source_sha256.as_deref(),
                    obs.hdr.logical_source_sha256.as_deref(),
                ];
                if check_cids.into_iter().flatten().any(|cid| {
                    tombstones.is_volume_suppressed(Some(&obs.vol_sha), None, Some(cid), handle)
                        || check_digs.iter().flatten().any(|dig| {
                            tombstones.is_volume_suppressed(
                                Some(&obs.vol_sha),
                                Some(dig),
                                Some(cid),
                                handle,
                            )
                        })
                }) {
                    return false;
                }
                true
            };
        let verify_live_proj_digest = |p: &Path, expected_sha: Option<&str>| -> bool {
            let Some(exp) = expected_sha.filter(|s| crate::brain::archive::is_hex_sha256(s)) else {
                return false;
            };
            crate::brain::archive::hash_regular_file_no_follow(p)
                .is_ok_and(|(live_sha, _)| live_sha.eq_ignore_ascii_case(exp))
        };
        let mut known_conv_vols: HashMap<String, HashSet<String>> = HashMap::new();
        for &idx in &surviving_indices {
            let row = &candidate_rows[idx];
            // R28 P1-05: Exclude projection-only `restore` rows from anchor construction
            // (mirroring `rel_path_to_raw_conv` and final snapshot admission)!
            if row.mode.as_deref() == Some("restore") {
                continue;
            }
            let Some(ref conv) = row.conv else {
                continue;
            };
            let has_live_snap = row.resolved_candidates.iter().any(|cand| {
                verify_valid_snapshot_anchor(
                    cand,
                    row.vol_sha.as_deref(),
                    conv,
                    row.handle.as_deref(),
                )
            });
            if has_live_snap {
                let set = known_conv_vols.entry(conv.clone()).or_default();
                if let Some(ref vs) = row.vol_sha {
                    set.insert(vs.clone());
                }
                if let Some(ref nid) = row.lineage_node_id
                    && !nid.trim().is_empty()
                {
                    let trimmed = nid.trim();
                    if crate::brain::archive::is_hex_sha256(trimmed) {
                        set.insert(trimmed.to_ascii_lowercase());
                    } else {
                        set.insert(trimmed.to_string());
                    }
                }
            }
        }
        let proj_indices: Vec<usize> = surviving_indices
            .iter()
            .copied()
            .filter(|&idx| {
                let row = &candidate_rows[idx];
                row.conv.is_some() && crate::trail::is_carry_projection_mode(row.mode.as_deref())
            })
            .collect();
        let mut grounded_proj = vec![false; proj_indices.len()];
        loop {
            let mut progress = false;
            for (pi, &idx) in proj_indices.iter().enumerate() {
                if grounded_proj[pi] {
                    continue;
                }
                let row = &candidate_rows[idx];
                let Some(ref conv) = row.conv else {
                    continue;
                };
                let has_live_snap = row.resolved_candidates.iter().any(|cand| {
                    verify_valid_snapshot_anchor(
                        cand,
                        row.vol_sha.as_deref(),
                        conv,
                        row.handle.as_deref(),
                    )
                });
                let has_live_proj = row
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|p| {
                        verify_live_proj_digest(Path::new(p), row.projection_file_sha256.as_deref())
                    });
                let has_grounded_parent = row.parent_node_ids.iter().any(|pid| {
                    known_conv_vols.get(conv).is_some_and(|vs| {
                        vs.contains(pid)
                            || (crate::brain::archive::is_hex_sha256(pid)
                                && vs.contains(&pid.to_ascii_lowercase()))
                    })
                });
                let has_grounded_source = row
                    .source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "?")
                    .is_some_and(|sid| {
                        carry_targets_by_conv
                            .get(conv)
                            .is_some_and(|targets| targets.contains(sid))
                    });
                if has_live_snap || has_live_proj || has_grounded_parent || has_grounded_source {
                    grounded_proj[pi] = true;
                    progress = true;
                    if let Some(tid) = row
                        .id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "?")
                    {
                        carry_targets_by_conv
                            .entry(conv.clone())
                            .or_default()
                            .insert(tid.to_string());
                    }
                }
            }
            if !progress {
                break;
            }
        }

        let bytes = filtered.into_bytes();
        if let Some(rule) = residual_secret_scan(&bytes) {
            let reason = format!("trail.jsonl failed residual secret check ({rule})");
            omissions.push(ArtifactOmission {
                artifact_id: "vault/trail.jsonl".to_string(),
                source_hint: "~/.constant/trail.jsonl".to_string(),
                outcome: ArtifactOutcome::RejectedSecret,
                reason: reason.clone(),
            });
            unexpected_failures.push(reason);
        } else {
            let aid = "vault/trail.jsonl".to_string();
            if members.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "archive member count exceeds hard limit ({} members) at `{aid}` (P1-03)",
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            let rev = sha256::hex_bytes(&bytes);
            members.push(ArchiveMember {
                artifact_id: aid.clone(),
                kind: MemberKind::ConstantTrailLedger,
                tier: ArchiveTier::Core,
                scope: ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: "trail.jsonl".to_string(),
                revision_sha256: rev,
                base_revision_sha256: base_artifacts.get(&aid).cloned(),
                plaintext_bytes: bytes.len() as u64,
                disposition: MemberDisposition::Included,
                meta: BTreeMap::new(),
            });
            payloads.insert(aid, MemberPayloadSource::Bytes(bytes));
        }
    }

    // 3c. Engrams ledger (preserving ALL vetoed/overruled engrams so permanent vetoes propagate,
    //     filtering out tombstoned engrams (P1-16), and enforcing exact encoded-row limits via
    //     shared `stream_validate_jsonl_reader` (P1-36)!).
    let engrams_path = paths.constant_home.join("engrams.jsonl");
    if strict_optional_file_exists(&engrams_path, "engrams.jsonl")? {
        let file = open_regular_owned_single_link_no_follow(&engrams_path)?;
        let mut reader = BufReader::new(file);
        let mut raw_hasher = Sha256Hasher::new();
        let mut filtered = String::new();
        let mut kept_rows = 0usize;
        let mut parsed_bytes = 0usize;
        stream_validate_jsonl_reader(
            &mut reader,
            "vault/engrams.jsonl",
            MemberKind::ConstantEngramsLedger.max_bytes(),
            PACK_MAX_JSONL_LINE_BYTES,
            PACK_MAX_LEDGER_ROWS,
            Some(&mut raw_hasher),
            |row_num, line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return Ok(());
                }
                let encoded_len = trimmed.len().saturating_add(1);
                if encoded_len > PACK_MAX_JSONL_LINE_BYTES {
                    bail!(
                        "vault/engrams.jsonl row {row_num} ({encoded_len} encoded bytes) exceeds {PACK_MAX_JSONL_LINE_BYTES} byte receiver limit (P1-36)"
                    );
                }
                let eg: crate::engram::Engram = serde_json::from_str(trimmed).with_context(|| {
                    format!(
                        "refusing to pack malformed engram JSON at vault/engrams.jsonl row {row_num} (R7-P0-02)"
                    )
                })?;
                crate::engram::validate_engram_schema(&eg).with_context(|| {
                    format!(
                        "refusing to pack engram `{}` with invalid schema at vault/engrams.jsonl row {row_num} (R7-P0-02)",
                        eg.id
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
                kept_rows += 1;
                if kept_rows > PACK_MAX_LEDGER_ROWS {
                    bail!(
                        "vault/engrams.jsonl exceeds hard row limit ({PACK_MAX_LEDGER_ROWS} rows)"
                    );
                }
                if filtered.len().saturating_add(encoded_len)
                    > crate::brain::archive::MAX_LEDGER_MEMBER_BYTES as usize
                {
                    bail!(
                        "vault/engrams.jsonl retained content exceeds {} byte ledger budget (R5-P1-01)",
                        crate::brain::archive::MAX_LEDGER_MEMBER_BYTES
                    );
                }
                parsed_bytes = parsed_bytes.saturating_add(
                    crate::brain::archive::estimated_engram_parsed_bytes(trimmed.len(), &eg),
                );
                if parsed_bytes > crate::brain::archive::MAX_STAGED_LEDGER_PARSED_BYTES {
                    bail!(
                        "vault/engrams.jsonl exceeds shared parsed memory budget ({} bytes — R7-P1-02)",
                        crate::brain::archive::MAX_STAGED_LEDGER_PARSED_BYTES
                    );
                }
                filtered.push_str(trimmed);
                filtered.push('\n');
                Ok(())
            },
        )?;
        source_digests.push((engrams_path.clone(), raw_hasher.finalize()));
        let bytes = filtered.into_bytes();
        if let Some(rule) = residual_secret_scan(&bytes) {
            let reason = format!("engrams.jsonl failed residual secret check ({rule})");
            omissions.push(ArtifactOmission {
                artifact_id: "vault/engrams.jsonl".to_string(),
                source_hint: "~/.constant/engrams.jsonl".to_string(),
                outcome: ArtifactOutcome::RejectedSecret,
                reason: reason.clone(),
            });
            unexpected_failures.push(reason);
        } else {
            let aid = "vault/engrams.jsonl".to_string();
            if members.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "archive member count exceeds hard limit ({} members) at `{aid}` (P1-03)",
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            let rev = sha256::hex_bytes(&bytes);
            members.push(ArchiveMember {
                artifact_id: aid.clone(),
                kind: MemberKind::ConstantEngramsLedger,
                tier: ArchiveTier::Core,
                scope: ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: "engrams.jsonl".to_string(),
                revision_sha256: rev,
                base_revision_sha256: base_artifacts.get(&aid).cloned(),
                plaintext_bytes: bytes.len() as u64,
                disposition: MemberDisposition::Included,
                meta: BTreeMap::new(),
            });
            payloads.insert(aid, MemberPayloadSource::Bytes(bytes));
        }
    }

    // 3d. Dry Master snapshots under `~/.constant/snapshots/**` (using ONLY the filtered
    //     non-suppressed trail attribution built in `3b` above plus independent negative
    //     suppression sets `suppressed_vol_shas` / `disk_suppressed_vol_shas` — `R24`/`R25` §3.5–3.6!).
    if strict_optional_dir_exists(&snaps_dir, "snapshots")? {
        let mut files = Vec::new();
        collect_regular_files_readonly(&snaps_dir, &snaps_dir, 4, &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (rel, full_path) in files {
            if !rel.ends_with(".json") {
                continue;
            }
            let conv_dir = rel.split('/').next().unwrap_or("");
            if mode == PackMode::WithoutSnapshots {
                summary.snapshots_omitted_without_snapshots += 1;
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "omitted by --no-snapshots lightweight pack mode".to_string(),
                });
                continue;
            }

            let meta = fs::symlink_metadata(&full_path)?;
            if meta.len() > MAX_DRY_MASTER_BYTES {
                let reason = format!(
                    "Dry Master {rel} exceeds per-volume limit ({} > {MAX_DRY_MASTER_BYTES})",
                    meta.len()
                );
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason,
                });
                continue;
            }

            // R19/R20 Blocker #3: Observe volume digest + header identities atomically from ONE
            // open descriptor with strict EIO/parse error propagation (`observe_dry_master_single_fd`).
            // Keep tombstone suppression fail-closed (never pack an unverifiable volume!) AND
            // record the failure in `unexpected_failures` so strict `pack` (without `--allow-partial`)
            // ABORTS rather than silently succeeding with an omitted Dry Master!
            let obs = match crate::brain::unpack::observe_dry_master_single_fd(&full_path) {
                Ok(o) => o,
                Err(e) => {
                    let reason = format!(
                        "failed to strictly verify Dry Master volume {rel} digest/header ({e:#}; R19/R20)"
                    );
                    omissions.push(ArtifactOmission {
                        artifact_id: format!("vault/snapshots/{rel}"),
                        source_hint: format!("~/.constant/snapshots/{rel}"),
                        outcome: ArtifactOutcome::UnstableSource,
                        reason: reason.clone(),
                    });
                    unexpected_failures.push(reason);
                    continue;
                }
            };
            let vol_sha = obs.vol_sha.to_ascii_lowercase();
            let rel_key = format!("snapshots/{rel}");
            let len = obs.size_bytes.max(0) as u64;
            // P1-31 & R26 §3.7: NEVER fall back to decoded header when multiple distinct
            // conversations claim the exact same `volume_sha256` OR tracked snapshot path!
            if ambiguous_vol_shas.contains(&vol_sha) || ambiguous_rel_paths.contains(&rel_key) {
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "quarantined Dry Master volume whose volume_sha256 or path is claimed by multiple distinct conversations in trail.jsonl (P1-31)".to_string(),
                });
                continue;
            }
            let explicit_hdr_conv = obs.hdr.conversation_id.clone();
            let session_hdr_id = obs.hdr.session_id.clone();
            let hdr_conv = obs.hdr.effective_conversation_id().map(str::to_string);
            let src_sha = obs.hdr.source_sha256;
            let log_sha = obs.hdr.logical_source_sha256;
            // R24–R26 §3.6: Check BOTH normalized negative suppression evidence (volume digests &
            // snapshot paths) AND decoded Dry Master header identities UNCONDITIONALLY FIRST!
            let hdr_suppressed = suppressed_vol_shas.contains(&vol_sha)
                || disk_suppressed_vol_shas.contains(&vol_sha)
                || suppressed_rel_paths.contains(&rel_key)
                || disk_suppressed_rel_paths.contains(&rel_key)
                || [explicit_hdr_conv.as_deref(), session_hdr_id.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|hc| {
                        tombstones.is_volume_suppressed(
                            Some(&vol_sha),
                            src_sha.as_deref(),
                            Some(hc),
                            None,
                        ) || tombstones.is_volume_suppressed(
                            None,
                            log_sha.as_deref(),
                            Some(hc),
                            None,
                        )
                    });
            if hdr_suppressed {
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "suppressed by durable purge tombstone (decoded header / filtered trail suppression)"
                        .to_string(),
                });
                continue;
            }
            let sha_owner = vol_sha_to_raw_conv.get(&vol_sha);
            let path_owner = rel_path_to_raw_conv.get(&rel_key);
            if let Some(po) = path_owner
                && !po.recorded_shas.is_empty()
                && !po.recorded_shas.contains(&vol_sha)
            {
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "quarantined Dry Master volume whose bytes disagree with recorded trail volume_sha256 for its path (R26 §3.7)".to_string(),
                });
                continue;
            }
            if let (Some((sc, _)), Some(po)) = (sha_owner, path_owner)
                && *sc != po.conv_id
            {
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "quarantined Dry Master volume with conflicting SHA vs path conversation ownership in trail.jsonl (R26 §3.7)".to_string(),
                });
                continue;
            }
            let (raw_conv_owned, handle_opt): (String, Option<&str>) = match sha_owner {
                Some((c, h)) => {
                    // R24/R25 §3.6: Quarantine ONLY when an EXPLICITLY stamped `conversation_id`
                    // in the Dry Master header disagrees with trail attribution! Preserve
                    // legitimate legacy cross-runtime chapters whose `conversation_id` is absent
                    // and whose native `session_id` legitimately differs per runtime hop!
                    if let Some(ref explicit_hc) = explicit_hdr_conv
                        && !explicit_hc.is_empty()
                        && explicit_hc != c
                    {
                        omissions.push(ArtifactOmission {
                            artifact_id: format!("vault/snapshots/{rel}"),
                            source_hint: format!("~/.constant/snapshots/{rel}"),
                            outcome: ArtifactOutcome::ExcludedByPolicy,
                            reason: "quarantined Dry Master volume whose explicit header conversation ID disagrees with trail attribution (R24/R25 §3.6)".to_string(),
                        });
                        continue;
                    }
                    (c.clone(), h.as_deref())
                }
                None => {
                    // R26 §3.7: Mirror `LocalVolumeOwnershipResolver::resolve_disk_volume`
                    // (`src/brain/unpack.rs:9686-9742`) for legacy path-only trail records lacking
                    // `volume_sha256`: accept ONLY when storage dir matches AND decoded identity
                    // is proven (either explicit `conversation_id == owner`, direct `session_id ==
                    // owner`, OR grounded cross-runtime carry target `carry_targets_by_conv[owner]`
                    // containing `session_id`)!
                    if let Some(po) = path_owner {
                        if let Some(ref explicit_hc) = explicit_hdr_conv
                            && !explicit_hc.is_empty()
                            && explicit_hc != &po.conv_id
                        {
                            omissions.push(ArtifactOmission {
                                artifact_id: format!("vault/snapshots/{rel}"),
                                source_hint: format!("~/.constant/snapshots/{rel}"),
                                outcome: ArtifactOutcome::ExcludedByPolicy,
                                reason: "quarantined legacy path-only Dry Master volume whose explicit header conversation ID disagrees with trail path owner (R26 §3.7)".to_string(),
                            });
                            continue;
                        }
                        let dir_matches = crate::trail::safe_dir_component(&po.conv_id) == conv_dir
                            && !ambiguous_dirs.contains(conv_dir)
                            && dir_to_raw_conv
                                .get(conv_dir)
                                .is_none_or(|dc| dc == &po.conv_id);
                        let identity_proven = if explicit_hdr_conv
                            .as_deref()
                            .is_some_and(|ehc| !ehc.is_empty())
                        {
                            explicit_hdr_conv.as_deref() == Some(po.conv_id.as_str())
                        } else {
                            let direct_ok = session_hdr_id.as_deref() == Some(po.conv_id.as_str());
                            let carry_ok = !direct_ok
                                && session_hdr_id.as_deref().is_some_and(|sid| {
                                    carry_targets_by_conv
                                        .get(&po.conv_id)
                                        .is_some_and(|targets| targets.contains(sid))
                                });
                            direct_ok || carry_ok
                        };
                        if !dir_matches || !identity_proven {
                            omissions.push(ArtifactOmission {
                                artifact_id: format!("vault/snapshots/{rel}"),
                                source_hint: format!("~/.constant/snapshots/{rel}"),
                                outcome: ArtifactOutcome::ExcludedByPolicy,
                                reason: "quarantined legacy path-only Dry Master volume lacking verified directory or carry-ancestry ownership proof (R26 §3.7)".to_string(),
                            });
                            continue;
                        }
                        (po.conv_id.clone(), po.handle.as_deref())
                    } else {
                        // Require verified decoded header ownership (NEVER attribute ambiguous
                        // or unowned directories via bare directory fallback — P1-31)!
                        let proven_conv = hdr_conv.as_deref().filter(|hc| {
                            !hc.is_empty() && crate::trail::safe_dir_component(hc) == conv_dir
                        });
                        match proven_conv {
                            Some(hc) => {
                                if !ambiguous_dirs.contains(conv_dir)
                                    && let Some(dir_conv) = dir_to_raw_conv.get(conv_dir)
                                    && dir_conv != hc
                                {
                                    omissions.push(ArtifactOmission {
                                        artifact_id: format!("vault/snapshots/{rel}"),
                                        source_hint: format!("~/.constant/snapshots/{rel}"),
                                        outcome: ArtifactOutcome::ExcludedByPolicy,
                                        reason: "quarantined Dry Master volume whose decoded conversation ID disagrees with trail directory owner (P1-31)".to_string(),
                                    });
                                    continue;
                                }
                                (hc.to_string(), None)
                            }
                            None => {
                                omissions.push(ArtifactOmission {
                                    artifact_id: format!("vault/snapshots/{rel}"),
                                    source_hint: format!("~/.constant/snapshots/{rel}"),
                                    outcome: ArtifactOutcome::ExcludedByPolicy,
                                    reason: "quarantined unowned or ambiguous Dry Master volume lacking trail/header ownership proof (P1-31)".to_string(),
                                });
                                continue;
                            }
                        }
                    }
                }
            };
            let raw_conv_id = raw_conv_owned.as_str();
            // Check volume_sha256, source_sha256, AND logical_source_sha256 against
            // durable purge tombstones uniformly across pack & unpack (P1-16, R24 §3.6)!
            if tombstones.is_volume_suppressed(
                Some(&vol_sha),
                src_sha.as_deref(),
                Some(raw_conv_id),
                handle_opt,
            ) || tombstones.is_volume_suppressed(
                None,
                log_sha.as_deref(),
                Some(raw_conv_id),
                handle_opt,
            ) || tombstones.is_volume_suppressed(
                Some(&vol_sha),
                src_sha.as_deref(),
                Some(conv_dir),
                handle_opt,
            ) || [
                hdr_conv.as_deref(),
                explicit_hdr_conv.as_deref(),
                session_hdr_id.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|hc| {
                tombstones.is_volume_suppressed(
                    Some(&vol_sha),
                    src_sha.as_deref(),
                    Some(hc),
                    handle_opt,
                ) || tombstones.is_volume_suppressed(None, log_sha.as_deref(), Some(hc), handle_opt)
            }) {
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "suppressed by durable purge tombstone".to_string(),
                });
                continue;
            }

            // Independent streaming residual secret check on Dry Master!
            // If a sealed Dry Master fails the current safety policy, quarantine it
            // (NEVER silently mutate its bytes under its original volume_sha256!).
            if let Some(rule) = residual_secret_scan_file_streaming(&full_path)? {
                let reason = format!(
                    "Dry Master {rel} quarantined: failed export residual secret policy ({rule})"
                );
                omissions.push(ArtifactOmission {
                    artifact_id: format!("vault/snapshots/{rel}"),
                    source_hint: format!("~/.constant/snapshots/{rel}"),
                    outcome: ArtifactOutcome::RejectedSecret,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
                continue;
            }

            let aid = format!("vault/snapshots/{rel}");
            let mut mmeta = BTreeMap::new();
            mmeta.insert("volume_sha256".to_string(), vol_sha.clone());
            mmeta.insert("conversation_id".to_string(), raw_conv_id.to_string());
            if let Some(h) = handle_opt {
                mmeta.insert("handle".to_string(), h.to_string());
            }
            if let Some(s) = src_sha {
                mmeta.insert("source_sha256".to_string(), s);
            }
            if let Some(l) = log_sha {
                mmeta.insert("logical_source_sha256".to_string(), l);
            }

            if mode == PackMode::Delta && base_volumes.contains(vol_sha.as_str()) {
                summary.snapshots_referenced_by_base += 1;
                members.push(ArchiveMember {
                    artifact_id: aid,
                    kind: MemberKind::ConstantDryMaster,
                    tier: ArchiveTier::Core,
                    scope: ScopeKind::Global,
                    scope_id: "global".to_string(),
                    logical_path: rel,
                    revision_sha256: vol_sha,
                    base_revision_sha256: None,
                    plaintext_bytes: len,
                    disposition: MemberDisposition::RequiresBase,
                    meta: mmeta,
                });
            } else {
                summary.snapshots_included += 1;
                members.push(ArchiveMember {
                    artifact_id: aid.clone(),
                    kind: MemberKind::ConstantDryMaster,
                    tier: ArchiveTier::Core,
                    scope: ScopeKind::Global,
                    scope_id: "global".to_string(),
                    logical_path: rel,
                    revision_sha256: vol_sha,
                    base_revision_sha256: None,
                    plaintext_bytes: len,
                    disposition: MemberDisposition::Included,
                    meta: mmeta,
                });
                payloads.insert(aid, MemberPayloadSource::FilePath(full_path));
            }
        }
    }

    Ok(())
}

/// Chunked residual secret scanner for streaming large Dry Masters with bounded
/// RAM (512 KiB chunks + 4 KiB overlap so secrets spanning chunk boundaries are
/// never missed!).
pub fn residual_secret_scan_file_streaming(path: &Path) -> Result<Option<String>> {
    const CHUNK: usize = 512 * 1024;
    const OVERLAP: usize = 4096;
    let mut f = open_regular_no_follow(path)?;
    let mut window = Vec::with_capacity(CHUNK + OVERLAP);
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        window.extend_from_slice(&buf[..n]);
        if let Some(rule) = residual_secret_scan(&window) {
            return Ok(Some(rule));
        }
        if window.len() > OVERLAP {
            let keep_from = window.len() - OVERLAP;
            window.drain(..keep_from);
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// 4. Tier 1 Core Native Memories & Global Instructions
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn pack_core_native_memories(
    paths: &RuntimePaths,
    slug_to_scope: &HashMap<String, ResolvedSlugScope>,
    repo_records: &[PortableRepoRecord],
    base_artifacts: &BTreeMap<String, String>,
    members: &mut Vec<ArchiveMember>,
    payloads: &mut BTreeMap<String, MemberPayloadSource>,
    omissions: &mut Vec<ArtifactOmission>,
    summary: &mut CaptureReceiptSummary,
    unexpected_failures: &mut Vec<String>,
    source_digests: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    // 4a. Global Instructions (with valid Constant-managed blocks stripped for portable hashing).
    let global_instructions: [(&str, MemberKind, PathBuf, &str); 6] = [
        (
            "core/claude/CLAUDE.md",
            MemberKind::ClaudeGlobalInstructions,
            paths.claude_home.join("CLAUDE.md"),
            "CLAUDE.md",
        ),
        (
            "core/codex/AGENTS.md",
            MemberKind::CodexGlobalInstructions,
            paths.codex_home.join("AGENTS.md"),
            "AGENTS.md",
        ),
        (
            "core/codex/AGENTS.override.md",
            MemberKind::CodexGlobalInstructionsOverride,
            paths.codex_home.join("AGENTS.override.md"),
            "AGENTS.override.md",
        ),
        (
            "core/gemini/GEMINI.md",
            MemberKind::GeminiGlobalInstructions,
            paths.gemini_home.join("GEMINI.md"),
            "GEMINI.md",
        ),
        (
            "core/antigravity/global_rules.md",
            MemberKind::AntigravityGlobalRules,
            paths
                .gemini_home
                .join("antigravity")
                .join("global_rules.md"),
            "global_rules.md",
        ),
        (
            "core/opencode/AGENTS.md",
            MemberKind::OpenCodeGlobalInstructions,
            paths.opencode_config_home.join("AGENTS.md"),
            "AGENTS.md",
        ),
    ];

    for (aid, kind, file_path, logical_name) in global_instructions {
        match fs::symlink_metadata(&file_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to stat global instruction {}", file_path.display())
                });
            }
            Ok(m) if m.is_dir() => continue,
            Ok(_) => {}
        }
        let raw = read_and_track_source(&file_path, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let Ok(text) = std::str::from_utf8(&raw) else {
            let reason = format!("{aid} is not valid UTF-8");
            omissions.push(ArtifactOmission {
                artifact_id: aid.to_string(),
                source_hint: file_path.display().to_string(),
                outcome: ArtifactOutcome::UnsupportedFormat,
                reason: reason.clone(),
            });
            unexpected_failures.push(reason);
            continue;
        };
        let portable_text = match strip_constant_managed_blocks(text) {
            Ok(s) => s,
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid.to_string(),
                    source_hint: file_path.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
                continue;
            }
        };
        let bytes = portable_text.into_bytes();
        push_checked_core_member(
            aid.to_string(),
            kind,
            ScopeKind::Global,
            "global".to_string(),
            logical_name.to_string(),
            bytes,
            &file_path,
            BTreeMap::new(),
            base_artifacts,
            members,
            payloads,
            omissions,
            summary,
            unexpected_failures,
        );
    }

    // 4b. Claude Global Memory (`~/.claude/memory/**`).
    let claude_global_mem = paths.claude_home.join("memory");
    match fs::symlink_metadata(&claude_global_mem) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to stat Claude global memory dir {}",
                    claude_global_mem.display()
                )
            });
        }
        Ok(m) if m.file_type().is_symlink() => {
            bail!(
                "refusing symlinked Claude global memory dir {}",
                claude_global_mem.display()
            );
        }
        Ok(m) if m.is_dir() => {
            let mut files = Vec::new();
            collect_regular_files_readonly(&claude_global_mem, &claude_global_mem, 4, &mut files)?;
            for (rel, full) in files {
                if !rel.ends_with(".md") {
                    continue;
                }
                let bytes = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
                push_checked_core_member(
                    format!("core/claude/global-memory/{rel}"),
                    MemberKind::ClaudeGlobalMemory,
                    ScopeKind::Global,
                    "global".to_string(),
                    rel,
                    bytes,
                    &full,
                    BTreeMap::new(),
                    base_artifacts,
                    members,
                    payloads,
                    omissions,
                    summary,
                    unexpected_failures,
                );
            }
        }
        Ok(_) => {}
    }

    // 4c. Claude Project Memories (`~/.claude/projects/<slug>/memory/**`) AND active custom
    //     `autoMemoryDirectory` from `~/.claude/settings.json` (`R5-P1-02`, `P1-02`, `P1-03`).
    let mut packed_claude_proj_aids: HashSet<String> = HashSet::new();
    let claude_projects = paths.claude_home.join("projects");
    match fs::symlink_metadata(&claude_projects) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to stat Claude projects directory {}",
                    claude_projects.display()
                )
            });
        }
        Ok(cp_meta) => {
            if cp_meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked Claude projects root {}",
                    claude_projects.display()
                );
            }
            if cp_meta.is_dir() {
                ensure_root_not_symlinked(&claude_projects)?;
                let mut proj_dirs: Vec<PathBuf> = Vec::new();
                for entry in fs::read_dir(&claude_projects).with_context(|| {
                    format!(
                        "failed to enumerate Claude projects directory {}",
                        claude_projects.display()
                    )
                })? {
                    let entry = entry.with_context(|| {
                        format!(
                            "failed to read entry in Claude projects directory {}",
                            claude_projects.display()
                        )
                    })?;
                    if proj_dirs.len() >= MAX_MEMBERS {
                        bail!(
                            "Claude projects directory exceeded safety bound ({MAX_MEMBERS} project directories)"
                        );
                    }
                    proj_dirs.push(entry.path());
                }
                proj_dirs.sort();
                for pdir in proj_dirs {
                    let pm = match fs::symlink_metadata(&pdir) {
                        Ok(m) => m,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("failed to stat Claude project dir {}", pdir.display())
                            });
                        }
                    };
                    if pm.file_type().is_symlink() || !pm.is_dir() {
                        continue;
                    }
                    let mem_dir = pdir.join("memory");
                    let mm = match fs::symlink_metadata(&mem_dir) {
                        Ok(m) => m,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("failed to stat Claude memory dir {}", mem_dir.display())
                            });
                        }
                    };
                    if mm.file_type().is_symlink() || !mm.is_dir() {
                        continue;
                    }
                    let Some(slug) = pdir.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let scope = slug_to_scope
                        .get(slug)
                        .cloned()
                        .unwrap_or(ResolvedSlugScope {
                            scope_kind: ScopeKind::Unbound,
                            scope_id: format!("unbound:{slug}"),
                            repo_key: None,
                        });
                    let mut files = Vec::new();
                    collect_regular_files_readonly(&mem_dir, &mem_dir, 4, &mut files)?;
                    for (rel, full) in files {
                        if !rel.ends_with(".md") {
                            continue;
                        }
                        let bytes =
                            read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
                        let aid = format!("core/claude/project-memory/{}/{rel}", scope.scope_id);
                        packed_claude_proj_aids.insert(aid.clone());
                        let mut meta = BTreeMap::new();
                        if let Some(ref rk) = scope.repo_key {
                            meta.insert("repo_key".to_string(), rk.clone());
                        }
                        meta.insert("source_claude_slug".to_string(), slug.to_string());
                        push_checked_core_member(
                            aid,
                            MemberKind::ClaudeProjectMemory,
                            scope.scope_kind,
                            scope.scope_id.clone(),
                            rel,
                            bytes,
                            &full,
                            meta,
                            base_artifacts,
                            members,
                            payloads,
                            omissions,
                            summary,
                            unexpected_failures,
                        );
                    }
                }
            }
        }
    }

    // 4c-custom. Active custom `autoMemoryDirectory` source discovery (`R5-P1-02`).
    //            Fails closed if `settings.json` is corrupt/invalid or if multiple distinct
    //            repositories collide onto the same custom `autoMemoryDirectory`!
    if let Some(custom_dir) = paths.claude_custom_auto_memory_dir_with_settings(None)? {
        match fs::symlink_metadata(&custom_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to stat Claude custom autoMemoryDirectory {}",
                        custom_dir.display()
                    )
                });
            }
            Ok(cm) if cm.file_type().is_symlink() => {
                bail!(
                    "refusing symlinked Claude custom autoMemoryDirectory {}",
                    custom_dir.display()
                );
            }
            Ok(cm) if cm.is_dir() => {
                ensure_root_not_symlinked(&custom_dir)?;
                let mut files = Vec::new();
                collect_regular_files_readonly(&custom_dir, &custom_dir, 4, &mut files)?;
                let md_files: Vec<(String, PathBuf)> = files
                    .into_iter()
                    .filter(|(rel, _)| rel.ends_with(".md"))
                    .collect();
                if !md_files.is_empty() {
                    // R7-P1-04: Count distinct repositories across the COMPLETE discovered
                    // `repo_records` inventory (NOT just `slug_to_scope`, which removes colliding
                    // normalized slugs like `a-b` vs `a_b`) so colliding repos can NEVER drop out
                    // and misattribute a custom `autoMemoryDirectory` to a remaining third repo!
                    let mut distinct_repos: BTreeMap<String, ResolvedSlugScope> = BTreeMap::new();
                    for rec in repo_records {
                        if rec.scope_kind == ScopeKind::Repo {
                            distinct_repos
                                .entry(rec.scope_id.clone())
                                .or_insert_with(|| ResolvedSlugScope {
                                    scope_kind: ScopeKind::Repo,
                                    scope_id: rec.scope_id.clone(),
                                    repo_key: Some(rec.scope_id.clone()),
                                });
                        }
                    }
                    for sc in slug_to_scope.values() {
                        if sc.scope_kind == ScopeKind::Repo {
                            distinct_repos
                                .entry(sc.scope_id.clone())
                                .or_insert_with(|| sc.clone());
                        }
                    }
                    if distinct_repos.len() > 1 {
                        let reason = format!(
                            "Claude custom autoMemoryDirectory {} is ambiguous across {} repositories ({}); refusing silent misattribution",
                            custom_dir.display(),
                            distinct_repos.len(),
                            distinct_repos
                                .keys()
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        omissions.push(ArtifactOmission {
                            artifact_id: "core/claude/custom-auto-memory".to_string(),
                            source_hint: custom_dir.display().to_string(),
                            outcome: ArtifactOutcome::ExcludedByPolicy,
                            reason: reason.clone(),
                        });
                        unexpected_failures.push(reason);
                    } else {
                        let target_scope =
                            distinct_repos
                                .into_values()
                                .next()
                                .unwrap_or(ResolvedSlugScope {
                                    scope_kind: ScopeKind::Unbound,
                                    scope_id: "unbound:custom-auto-memory".to_string(),
                                    repo_key: None,
                                });
                        for (rel, full) in md_files {
                            let aid = format!(
                                "core/claude/project-memory/{}/{rel}",
                                target_scope.scope_id
                            );
                            if packed_claude_proj_aids.contains(&aid) {
                                let reason = format!(
                                    "Claude memory collision for `{aid}`: exists in BOTH default projects/<slug>/memory and custom autoMemoryDirectory {}",
                                    custom_dir.display()
                                );
                                omissions.push(ArtifactOmission {
                                    artifact_id: aid,
                                    source_hint: full.display().to_string(),
                                    outcome: ArtifactOutcome::ExcludedByPolicy,
                                    reason: reason.clone(),
                                });
                                unexpected_failures.push(reason);
                                continue;
                            }
                            let bytes = read_and_track_source(
                                &full,
                                MAX_CONFIG_MEMBER_BYTES,
                                source_digests,
                            )?;
                            packed_claude_proj_aids.insert(aid.clone());
                            let mut meta = BTreeMap::new();
                            if let Some(ref rk) = target_scope.repo_key {
                                meta.insert("repo_key".to_string(), rk.clone());
                            }
                            meta.insert("source_auto_memory_dir".to_string(), "custom".to_string());
                            push_checked_core_member(
                                aid,
                                MemberKind::ClaudeProjectMemory,
                                target_scope.scope_kind,
                                target_scope.scope_id.clone(),
                                rel,
                                bytes,
                                &full,
                                meta,
                                base_artifacts,
                                members,
                                payloads,
                                omissions,
                                summary,
                                unexpected_failures,
                            );
                        }
                    }
                }
            }
            Ok(_) => {}
        }
    }

    // 4d. Codex Memories — explicit filename allowlist for v1 (`memories/`) and v2 (`memories_v2/`).
    //     Excludes `raw_memories.md`, SQLite worker leases, and arbitrary intermediate files!
    for (dir_name, kind, prefix) in [
        ("memories", MemberKind::CodexMemoryV1, "core/codex/memories"),
        (
            "memories_v2",
            MemberKind::CodexMemoryV2,
            "core/codex/memories_v2",
        ),
    ] {
        let mdir = paths.codex_home.join(dir_name);
        match fs::symlink_metadata(&mdir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to stat Codex memory dir {}", mdir.display())
                });
            }
            Ok(m) if m.file_type().is_symlink() => {
                bail!("refusing symlinked Codex memory dir {}", mdir.display());
            }
            Ok(m) if !m.is_dir() => continue,
            Ok(_) => {}
        }
        let mut files = Vec::new();
        collect_regular_files_readonly(&mdir, &mdir, 3, &mut files)?;
        for (rel, full) in files {
            if !is_allowlisted_codex_memory_path(&rel) {
                omissions.push(ArtifactOmission {
                    artifact_id: format!("{prefix}/{rel}"),
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::ExcludedByPolicy,
                    reason: "Codex intermediate/non-allowlisted memory file excluded".to_string(),
                });
                continue;
            }
            let bytes = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
            push_checked_core_member(
                format!("{prefix}/{rel}"),
                kind,
                ScopeKind::Global,
                "global".to_string(),
                rel,
                bytes,
                &full,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                summary,
                unexpected_failures,
            );
        }
    }

    // 4e. Antigravity Knowledge Items (`~/.gemini/antigravity/knowledge/**`).
    let ki_dir = paths.gemini_home.join("antigravity").join("knowledge");
    if ki_dir.is_dir() {
        let mut files = Vec::new();
        collect_regular_files_readonly(&ki_dir, &ki_dir, 5, &mut files)?;
        for (rel, full) in files {
            if !(rel.ends_with(".md") || rel.ends_with(".json")) {
                continue;
            }
            let bytes = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
            push_checked_core_member(
                format!("core/antigravity/knowledge/{rel}"),
                MemberKind::AntigravityKnowledgeItem,
                ScopeKind::Global,
                "global".to_string(),
                rel,
                bytes,
                &full,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                summary,
                unexpected_failures,
            );
        }
    }

    Ok(())
}

/// Explicit Codex memory allowlist per Astra Section 4 (excludes `raw_memories.md`,
/// lockfiles, SQLite DBs, and arbitrary temp artifacts).
pub fn is_allowlisted_codex_memory_path(rel: &str) -> bool {
    if matches!(rel, "MEMORY.md" | "memory_summary.md") {
        return true;
    }
    if let Some(rest) = rel.strip_prefix("rollout_summaries/") {
        return !rest.contains('/') && rest.ends_with(".md");
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn push_checked_core_member(
    artifact_id: String,
    kind: MemberKind,
    scope: ScopeKind,
    scope_id: String,
    logical_path: String,
    bytes: Vec<u8>,
    source_path: &Path,
    meta: BTreeMap<String, String>,
    base_artifacts: &BTreeMap<String, String>,
    members: &mut Vec<ArchiveMember>,
    payloads: &mut BTreeMap<String, MemberPayloadSource>,
    omissions: &mut Vec<ArtifactOmission>,
    summary: &mut CaptureReceiptSummary,
    unexpected_failures: &mut Vec<String>,
) {
    if let Some(rule) = residual_secret_scan(&bytes) {
        let reason = format!("{artifact_id} rejected by residual secret check ({rule})");
        omissions.push(ArtifactOmission {
            artifact_id,
            source_hint: source_path.display().to_string(),
            outcome: ArtifactOutcome::RejectedSecret,
            reason: reason.clone(),
        });
        unexpected_failures.push(reason);
        return;
    }
    if members.len() >= crate::brain::archive::MAX_MEMBERS {
        unexpected_failures.push(format!(
            "core archive member count exceeds hard limit ({} members) at `{artifact_id}` (P1-03)",
            crate::brain::archive::MAX_MEMBERS
        ));
        return;
    }
    let rev = sha256::hex_bytes(&bytes);
    let len = bytes.len() as u64;
    let base_rev = base_artifacts.get(&artifact_id).cloned();
    members.push(ArchiveMember {
        artifact_id: artifact_id.clone(),
        kind,
        tier: ArchiveTier::Core,
        scope,
        scope_id,
        logical_path,
        revision_sha256: rev,
        base_revision_sha256: base_rev,
        plaintext_bytes: len,
        disposition: MemberDisposition::Included,
        meta,
    });
    payloads.insert(artifact_id, MemberPayloadSource::Bytes(bytes));
    summary.core_files_included += 1;
}

// ---------------------------------------------------------------------------
// 5. Tier 2 Wiring Packing (Sanitized Configs, Hooks, Rules, Skills & Links)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn pack_tier2_wiring(
    paths: &RuntimePaths,
    path_ctx: &SourcePathContext,
    repo_records: &[PortableRepoRecord],
    base_artifacts: &BTreeMap<String, String>,
    approved_script_sha256s: &BTreeSet<String>,
    members: &mut Vec<ArchiveMember>,
    payloads: &mut BTreeMap<String, MemberPayloadSource>,
    omissions: &mut Vec<ArtifactOmission>,
    reauth_checklist: &mut Vec<SecretRef>,
    summary: &mut CaptureReceiptSummary,
    unexpected_failures: &mut Vec<String>,
    source_digests: &mut Vec<(PathBuf, String)>,
) -> Result<Vec<crate::brain::archive::SkillLink>> {
    // 5a. `~/.claude.json` (allowlist reconstruction).
    if paths.claude_global_json.is_file() {
        let raw = read_and_track_source(
            &paths.claude_global_json,
            MAX_CONFIG_MEMBER_BYTES,
            source_digests,
        )?;
        let aid = "wiring/claude/claude.json".to_string();
        match sanitize_claude_global_json(&aid, &raw, path_ctx) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::ClaudeGlobalConfig,
                ScopeKind::Global,
                "global".to_string(),
                ".claude.json".to_string(),
                &paths.claude_global_json,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: paths.claude_global_json.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }

    // 5b. `~/.claude/settings.json` (strict versioned portable allowlist — P0-05!)
    let claude_settings = paths.claude_home.join("settings.json");
    if claude_settings.is_file() {
        let raw = read_and_track_source(&claude_settings, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let aid = "wiring/claude/settings.json".to_string();
        match crate::brain::wiring::sanitize_claude_settings_json(&aid, &raw, path_ctx) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::ClaudeSettings,
                ScopeKind::Global,
                "global".to_string(),
                "settings.json".to_string(),
                &claude_settings,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: claude_settings.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }

    // 5c. Repo-local `.claude/settings.local.json` (bound strictly to RepoFingerprintV1).
    for (checkout, repo_key) in &path_ctx.repo_paths {
        // Deduplicate by repo_key (repo_paths may include raw + canonical path).
        let aid = format!("wiring/claude/repo-settings-local/{repo_key}");
        if members.iter().any(|m| m.artifact_id == aid)
            || omissions.iter().any(|o| o.artifact_id == aid)
        {
            continue;
        }
        // Reject symlinked `.claude` parent directory or symlinked `settings.local.json` (P1-01)!
        let claude_dir = checkout.join(".claude");
        match fs::symlink_metadata(&claude_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", claude_dir.display()));
            }
            Ok(dm) if dm.file_type().is_symlink() || !dm.is_dir() => continue,
            Ok(_) => {}
        }
        let local_cfg = claude_dir.join("settings.local.json");
        match fs::symlink_metadata(&local_cfg) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", local_cfg.display()));
            }
            Ok(fm) if fm.file_type().is_symlink() || !fm.is_file() => continue,
            Ok(_) => {}
        }
        let ignored = git_check_ignored_readonly(checkout, ".claude/settings.local.json");
        let raw = read_and_track_source(&local_cfg, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let mut meta = BTreeMap::new();
        meta.insert("repo_key".to_string(), repo_key.clone());
        meta.insert("git_ignored".to_string(), ignored.to_string());
        match crate::brain::wiring::sanitize_claude_settings_json(&aid, &raw, path_ctx) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::ClaudeRepoSettingsLocal,
                ScopeKind::Repo,
                repo_key.clone(),
                "settings.local.json".to_string(),
                &local_cfg,
                san,
                meta,
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: local_cfg.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }
    let _ = repo_records;

    // 5d. Claude hooks (`~/.claude/hooks/**`) — NEVER regex-scrubbed!
    //     Requires explicit digest-pinned `--approve-script-sha256 <SHA256>` opt-in
    //     so arbitrary executable scripts are never exported without prior review (P0-04).
    let claude_hooks = paths.claude_home.join("hooks");
    if claude_hooks.is_dir() {
        let mut files = Vec::new();
        collect_regular_files_readonly(&claude_hooks, &claude_hooks, 3, &mut files)?;
        for (rel, full) in files {
            let bytes = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
            let aid = format!("wiring/claude/hooks/{rel}");
            if let Some(rule) = residual_secret_scan(&bytes) {
                let reason = format!(
                    "{aid} rejected: hook script contains secret ({rule}); scripts are never regex-scrubbed"
                );
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::RejectedSecret,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
                continue;
            }
            if members.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "archive member count exceeds hard limit ({} members) at `{aid}` (P1-03)",
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            let rev = sha256::hex_bytes(&bytes);
            if !approved_script_sha256s.contains(&rev) {
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::RequiresReview,
                    reason: format!(
                        "executable hook script omitted by default (sha256: {rev}); pass `--approve-script-sha256 {rev}` after reviewing this exact digest"
                    ),
                });
                continue;
            }
            let mut meta = BTreeMap::new();
            meta.insert("requires_review".to_string(), "true".to_string());
            meta.insert("script_sha256".to_string(), rev.clone());
            members.push(ArchiveMember {
                artifact_id: aid.clone(),
                kind: MemberKind::ClaudeHookScript,
                tier: ArchiveTier::Wiring,
                scope: ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: rel,
                revision_sha256: rev,
                base_revision_sha256: base_artifacts.get(&aid).cloned(),
                plaintext_bytes: bytes.len() as u64,
                disposition: MemberDisposition::Included,
                meta,
            });
            payloads.insert(aid, MemberPayloadSource::Bytes(bytes));
            summary.wiring_files_included += 1;
        }
    }

    // 5e. Claude commands & agents (`~/.claude/commands/**`, `~/.claude/agents/**`).
    for subdir in ["commands", "agents"] {
        let dir = paths.claude_home.join(subdir);
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_regular_files_readonly(&dir, &dir, 4, &mut files)?;
        for (rel, full) in files {
            let bytes = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
            let aid = format!("wiring/claude/{subdir}/{rel}");
            if let Some(rule) = residual_secret_scan(&bytes) {
                let reason = format!("{aid} rejected by residual secret check ({rule})");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::RejectedSecret,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
                continue;
            }
            if members.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "archive member count exceeds hard limit ({} members) at `{aid}` (P1-03)",
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            let rev = sha256::hex_bytes(&bytes);
            let is_exec = is_executable_or_opaque_asset(&full, &rel, &bytes);
            if is_exec && !approved_script_sha256s.contains(&rev) {
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::RequiresReview,
                    reason: format!(
                        "executable/binary command or agent asset omitted by default (sha256: {rev}); pass `--approve-script-sha256 {rev}` after reviewing this exact digest"
                    ),
                });
                continue;
            }
            let mut meta = BTreeMap::new();
            if is_exec {
                meta.insert("requires_review".to_string(), "true".to_string());
                meta.insert("script_sha256".to_string(), rev.clone());
                meta.insert("executable".to_string(), "true".to_string());
            }
            members.push(ArchiveMember {
                artifact_id: aid.clone(),
                kind: MemberKind::ClaudeCommandOrAgent,
                tier: ArchiveTier::Wiring,
                scope: ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: format!("{subdir}/{rel}"),
                revision_sha256: rev,
                base_revision_sha256: base_artifacts.get(&aid).cloned(),
                plaintext_bytes: bytes.len() as u64,
                disposition: MemberDisposition::Included,
                meta,
            });
            payloads.insert(aid, MemberPayloadSource::Bytes(bytes));
            summary.wiring_files_included += 1;
        }
    }

    // 5f. Codex `config.toml` (structural `toml_edit` sanitizer).
    let codex_toml = paths.codex_home.join("config.toml");
    if codex_toml.is_file() {
        let raw = read_and_track_source(&codex_toml, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let aid = "wiring/codex/config.toml".to_string();
        match sanitize_codex_config_toml(&aid, &raw, path_ctx) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::CodexConfigToml,
                ScopeKind::Global,
                "global".to_string(),
                "config.toml".to_string(),
                &codex_toml,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: codex_toml.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }

    // 5g. Codex Starlark `.rules` (`~/.codex/rules/**`).
    let codex_rules = paths.codex_home.join("rules");
    if codex_rules.is_dir() {
        let mut files = Vec::new();
        collect_regular_files_readonly(&codex_rules, &codex_rules, 3, &mut files)?;
        for (rel, full) in files {
            if !rel.ends_with(".rules") {
                continue;
            }
            let raw = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
            let aid = format!("wiring/codex/rules/{rel}");
            let san = sanitize_starlark_rules(&raw);
            record_wiring_result(
                aid,
                MemberKind::CodexRuleStarlark,
                ScopeKind::Global,
                "global".to_string(),
                rel,
                &full,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            );
        }
    }

    // 5h. Gemini `~/.gemini/settings.json`
    let gemini_settings = paths.gemini_home.join("settings.json");
    if gemini_settings.is_file() {
        let raw = read_and_track_source(&gemini_settings, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let aid = "wiring/gemini/settings.json".to_string();
        match sanitize_runtime_json(&aid, &raw, path_ctx, &["selectedAuthType"]) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::GeminiSettings,
                ScopeKind::Global,
                "global".to_string(),
                "settings.json".to_string(),
                &gemini_settings,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: gemini_settings.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }

    // 5i. OpenCode `~/.config/opencode/opencode.json` (strip machine-local `permission`/`permissions` authority — P0-05!)
    let opencode_json = paths.opencode_config_home.join("opencode.json");
    if opencode_json.is_file() {
        let raw = read_and_track_source(&opencode_json, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let aid = "wiring/opencode/opencode.json".to_string();
        match sanitize_runtime_json(&aid, &raw, path_ctx, &["permission", "permissions"]) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::OpenCodeConfig,
                ScopeKind::Global,
                "global".to_string(),
                "opencode.json".to_string(),
                &opencode_json,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: opencode_json.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }

    // 5j. Constant `~/.constant/policy.json`
    let policy_json = paths.constant_home.join("policy.json");
    if policy_json.is_file() {
        let raw = read_and_track_source(&policy_json, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
        let aid = "wiring/constant/policy.json".to_string();
        match sanitize_constant_policy_json(&aid, &raw, path_ctx) {
            Ok(san) => record_wiring_result(
                aid,
                MemberKind::ConstantPolicyJson,
                ScopeKind::Global,
                "global".to_string(),
                "policy.json".to_string(),
                &policy_json,
                san,
                BTreeMap::new(),
                base_artifacts,
                members,
                payloads,
                omissions,
                reauth_checklist,
                summary,
                unexpected_failures,
            ),
            Err(e) => {
                let reason = format!("{aid}: {e}");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: policy_json.display().to_string(),
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
            }
        }
    }

    // 5k. Universal Skills Hub (`~/.agents/skills/**`) — packed ONCE, no escaping symlinks!
    if paths.skills_hub.is_dir() {
        let mut files = Vec::new();
        collect_regular_files_readonly(&paths.skills_hub, &paths.skills_hub, 6, &mut files)?;
        for (rel, full) in files {
            // Skip dotfiles and noisy caches inside skills.
            if rel
                .split('/')
                .any(|seg| seg.starts_with('.') || seg == "node_modules")
            {
                continue;
            }
            let bytes = read_and_track_source(&full, MAX_CONFIG_MEMBER_BYTES, source_digests)?;
            let aid = format!("wiring/skills/{rel}");
            if let Some(rule) = residual_secret_scan(&bytes) {
                let reason = format!("{aid} rejected: skill asset contains secret ({rule})");
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::RejectedSecret,
                    reason: reason.clone(),
                });
                unexpected_failures.push(reason);
                continue;
            }
            if members.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "archive member count exceeds hard limit ({} members) at `{aid}` (P1-03)",
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            let rev = sha256::hex_bytes(&bytes);
            let is_exec = is_executable_or_opaque_asset(&full, &rel, &bytes);
            if is_exec && !approved_script_sha256s.contains(&rev) {
                omissions.push(ArtifactOmission {
                    artifact_id: aid,
                    source_hint: full.display().to_string(),
                    outcome: ArtifactOutcome::RequiresReview,
                    reason: format!(
                        "executable/binary skill asset omitted by default (sha256: {rev}); pass `--approve-script-sha256 {rev}` after reviewing this exact digest"
                    ),
                });
                continue;
            }
            let mut meta = BTreeMap::new();
            if is_exec {
                meta.insert("requires_review".to_string(), "true".to_string());
                meta.insert("script_sha256".to_string(), rev.clone());
                meta.insert("executable".to_string(), "true".to_string());
            }
            members.push(ArchiveMember {
                artifact_id: aid.clone(),
                kind: MemberKind::SkillFile,
                tier: ArchiveTier::Wiring,
                scope: ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: rel,
                revision_sha256: rev,
                base_revision_sha256: base_artifacts.get(&aid).cloned(),
                plaintext_bytes: bytes.len() as u64,
                disposition: MemberDisposition::Included,
                meta,
            });
            payloads.insert(aid, MemberPayloadSource::Bytes(bytes));
            summary.skill_files_included += 1;
        }
    }

    // 5l. Discover runtime skill symlink intents (preserving broken links as unresolved!).
    let runtime_skill_dirs = [
        ("claude", paths.claude_home.join("skills")),
        ("codex", paths.codex_home.join("skills")),
        ("gemini", paths.gemini_home.join("skills")),
        ("opencode", paths.opencode_config_home.join("skills")),
    ];
    let skill_links = discover_skill_links(&paths.skills_hub, &runtime_skill_dirs)?;

    Ok(skill_links)
}

#[allow(clippy::too_many_arguments)]
fn record_wiring_result(
    artifact_id: String,
    kind: MemberKind,
    scope: ScopeKind,
    scope_id: String,
    logical_path: String,
    source_path: &Path,
    san: crate::brain::wiring::SanitizedArtifact,
    mut meta: BTreeMap<String, String>,
    base_artifacts: &BTreeMap<String, String>,
    members: &mut Vec<ArchiveMember>,
    payloads: &mut BTreeMap<String, MemberPayloadSource>,
    omissions: &mut Vec<ArtifactOmission>,
    reauth_checklist: &mut Vec<SecretRef>,
    summary: &mut CaptureReceiptSummary,
    unexpected_failures: &mut Vec<String>,
) {
    reauth_checklist.extend(san.secret_refs);
    match san.bytes {
        Some(bytes) => {
            if members.len() >= crate::brain::archive::MAX_MEMBERS {
                unexpected_failures.push(format!(
            "core archive member count exceeds hard limit ({} members) at `{artifact_id}` (P1-03)",
            crate::brain::archive::MAX_MEMBERS
        ));
                return;
            }
            let rev = sha256::hex_bytes(&bytes);
            meta.insert("outcome".to_string(), format!("{:?}", san.outcome));
            members.push(ArchiveMember {
                artifact_id: artifact_id.clone(),
                kind,
                tier: ArchiveTier::Wiring,
                scope,
                scope_id,
                logical_path,
                revision_sha256: rev,
                base_revision_sha256: base_artifacts.get(&artifact_id).cloned(),
                plaintext_bytes: bytes.len() as u64,
                disposition: MemberDisposition::Included,
                meta,
            });
            payloads.insert(artifact_id, MemberPayloadSource::Bytes(bytes));
            summary.wiring_files_included += 1;
        }
        None => {
            let reason = if san.notes.is_empty() {
                format!("{artifact_id} omitted ({:?})", san.outcome)
            } else {
                san.notes.join("; ")
            };
            if matches!(
                san.outcome,
                ArtifactOutcome::RejectedSecret
                    | ArtifactOutcome::UnstableSource
                    | ArtifactOutcome::UnsupportedFormat
            ) {
                unexpected_failures.push(format!("{artifact_id}: {reason}"));
            }
            omissions.push(ArtifactOmission {
                artifact_id,
                source_hint: source_path.display().to_string(),
                outcome: san.outcome,
                reason,
            });
        }
    }
}

fn git_check_ignored_readonly(repo_dir: &Path, rel_path: &str) -> bool {
    Command::new("git")
        .args(["check-ignore", "-q", "--", rel_path])
        .current_dir(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R22 §5 #6/#8 & §6.3:
    /// 1. Injects a real OS header-read `EIO` inside production `observe_dry_master_single_fd` on
    ///    a valid, readable `0o600` Dry Master (100% UID-independent — works identically under
    ///    `euid == 0`!) and exercises PRODUCTION `crate::trail::conversations(None)`, strict
    ///    `run_pack(WithSnapshots)`, strict `run_pack(WithoutSnapshots)` (`--no-snapshots`), AND
    ///    `run_pack(allow_partial: true)`!
    /// 2. Proves portable `snapshot = "snapshots/<conv>/0001.json"`, `vault_relative_path`-only
    ///    rows, AND stale cross-machine absolute paths under volume-only tombstones are ALL
    ///    suppressed in decrypted `vault/trail.jsonl` during `--allow-partial`!
    #[test]
    fn r22_production_header_eio_and_portable_trail_suppression() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("constant-r22-pack-{}", Uuid::new_v4()));
        let home = root.join("home");
        let const_home = home.join(".constant");
        let snaps = const_home.join("snapshots");
        let conv_eio = "conv-r22-eio";
        let conv_eacces = "conv-r23-eacces";
        let conv_port = "conv-r22-port";
        let conv_vrel = "conv-r22-vrel";
        let conv_abs = "conv-r22-stale-abs";
        let conv_dotted = "team.alpha";
        let conv_contra = "conv-r23-contra";
        fs::create_dir_all(snaps.join(conv_eio)).unwrap();
        fs::create_dir_all(snaps.join(conv_eacces)).unwrap();
        fs::create_dir_all(snaps.join(conv_port)).unwrap();
        fs::create_dir_all(snaps.join(conv_vrel)).unwrap();
        fs::create_dir_all(snaps.join(conv_abs)).unwrap();
        fs::create_dir_all(snaps.join(crate::trail::safe_dir_component(conv_dotted))).unwrap();
        fs::create_dir_all(snaps.join(conv_contra)).unwrap();

        let make_vol = |cid: &str, text: &str| {
            serde_json::to_vec_pretty(&serde_json::json!({
                "metadata": {
                    "session_id": cid,
                    "cwd": "/tmp/r22",
                    "extra": { "constant": { "schema": "constant/v2", "conversation_id": cid } }
                },
                "messages": [{"role": "user", "text": text}]
            }))
            .unwrap()
        };

        // R23 §7.1 & §7.2: `vol_eio` and `vol_eacces` are deliberately UN-TOMBSTONED so their
        // suppression in `trail::conversations` and `--allow-partial` PROVES the injected header
        // `EIO` (#6) and open `EACCES` (#8) branches actually ran (100% UID-independent)!
        let vol_eio_bytes = make_vol(conv_eio, "untombstoned eio volume");
        let vol_eio_path = snaps.join(conv_eio).join("0001.json");
        fs::write(&vol_eio_path, &vol_eio_bytes).unwrap();

        let vol_eacces_bytes = make_vol(conv_eacces, "untombstoned open-eacces volume");
        let vol_eacces_path = snaps.join(conv_eacces).join("0001.json");
        fs::write(&vol_eacces_path, &vol_eacces_bytes).unwrap();

        let vol_port_bytes = make_vol(conv_port, "secret portable rel volume");
        let vol_port_path = snaps.join(conv_port).join("0001.json");
        fs::write(&vol_port_path, &vol_port_bytes).unwrap();
        let vol_port_sha = sha256::hex_bytes(&vol_port_bytes);

        let vol_vrel_bytes = make_vol(conv_vrel, "secret vault_relative_path volume");
        let vol_vrel_path = snaps.join(conv_vrel).join("0001.json");
        fs::write(&vol_vrel_path, &vol_vrel_bytes).unwrap();
        let vol_vrel_sha = sha256::hex_bytes(&vol_vrel_bytes);

        let vol_abs_bytes = make_vol(conv_abs, "secret stale abs rebase volume");
        let vol_abs_path = snaps.join(conv_abs).join("0001.json");
        fs::write(&vol_abs_path, &vol_abs_bytes).unwrap();
        let vol_abs_sha = sha256::hex_bytes(&vol_abs_bytes);

        // R23 §6.3 Failure A: bare filename `"0001.json"` under dotted conversation `"team.alpha"`
        // stored at sanitized `snapshots/team-alpha/0001.json`!
        let vol_dotted_bytes = make_vol(conv_dotted, "secret dotted bare-filename volume");
        let vol_dotted_path = snaps
            .join(crate::trail::safe_dir_component(conv_dotted))
            .join("0001.json");
        fs::write(&vol_dotted_path, &vol_dotted_bytes).unwrap();
        let vol_dotted_sha = sha256::hex_bytes(&vol_dotted_bytes);

        // R23 §6.3 Failure B: contradictory `snapshot` (clean un-tombstoned file) +
        // `vault_relative_path` (tombstoned local volume)!
        let vol_contra_clean_path = root.join("old-clean-decoy.json");
        fs::write(
            &vol_contra_clean_path,
            make_vol(conv_contra, "harmless decoy at old abs path"),
        )
        .unwrap();
        let vol_contra_sup_bytes = make_vol(conv_contra, "secret local tombstoned volume");
        let vol_contra_sup_path = snaps.join(conv_contra).join("0001.json");
        fs::write(&vol_contra_sup_path, &vol_contra_sup_bytes).unwrap();
        let vol_contra_sup_sha = sha256::hex_bytes(&vol_contra_sup_bytes);

        // Volume-only tombstones (note: `vol_eio` and `vol_eacces` are NOT tombstoned!):
        let make_tomb = |vsha: String| {
            crate::brain::tombstone::TombstoneV1::new(
                crate::brain::tombstone::TombstoneScope::Volume,
                vsha.clone(),
                Vec::new(),
                Vec::new(),
                vec![vsha],
                Vec::new(),
                "local".to_string(),
                1,
            )
        };
        let tombs = [
            make_tomb(vol_port_sha),
            make_tomb(vol_vrel_sha),
            make_tomb(vol_abs_sha),
            make_tomb(vol_dotted_sha),
            make_tomb(vol_contra_sup_sha),
        ];
        let tomb_jsonl: String = tombs
            .iter()
            .map(|t| format!("{}\n", serde_json::to_string(t).unwrap()))
            .collect();
        fs::write(const_home.join("tombstones.jsonl"), tomb_jsonl).unwrap();

        let trail_rows = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            serde_json::json!({
                "ts": 1700001001i64,
                "conversation": conv_eio,
                "n": 1,
                "handle": "h-r22-eio",
                "from": "claude",
                "to": "claude",
                "id": conv_eio,
                "path": "/tmp/eio.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed EIO Title",
                "mode": "record",
                "snapshot": vol_eio_path.display().to_string(),
                "event_id": "ev-r22-eio"
            }),
            serde_json::json!({
                "ts": 1700001002i64,
                "conversation": conv_port,
                "n": 1,
                "handle": "h-r22-port",
                "from": "claude",
                "to": "claude",
                "id": conv_port,
                "path": "/tmp/port.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed Portable Rel Title",
                "mode": "record",
                "snapshot": format!("snapshots/{conv_port}/0001.json"),
                "event_id": "ev-r22-port"
            }),
            serde_json::json!({
                "ts": 1700001003i64,
                "conversation": conv_vrel,
                "n": 1,
                "handle": "h-r22-vrel",
                "from": "claude",
                "to": "claude",
                "id": conv_vrel,
                "path": "/tmp/vrel.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed VaultRel Title",
                "mode": "record",
                "vault_relative_path": format!("snapshots/{conv_vrel}/0001.json"),
                "event_id": "ev-r22-vrel"
            }),
            serde_json::json!({
                "ts": 1700001004i64,
                "conversation": conv_abs,
                "n": 1,
                "handle": "h-r22-abs",
                "from": "claude",
                "to": "claude",
                "id": conv_abs,
                "path": "/tmp/abs.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed Stale Abs Title",
                "mode": "record",
                "snapshot": format!("/Users/old-mac/.constant/snapshots/{conv_abs}/0001.json"),
                "event_id": "ev-r22-abs"
            }),
            serde_json::json!({
                "ts": 1700001005i64,
                "conversation": "conv-r22-clean",
                "n": 1,
                "handle": "h-r22-clean",
                "from": "claude",
                "to": "claude",
                "id": "conv-r22-clean",
                "path": "/tmp/clean.jsonl",
                "cwd": "/tmp/r22",
                "name": "Visible Clean Row R22",
                "mode": "record",
                "event_id": "ev-r22-clean"
            }),
            serde_json::json!({
                "ts": 1700001006i64,
                "conversation": conv_eacces,
                "n": 1,
                "handle": "h-r23-eacces",
                "from": "claude",
                "to": "claude",
                "id": conv_eacces,
                "path": "/tmp/eacces.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed Open EACCES Title",
                "mode": "record",
                "snapshot": vol_eacces_path.display().to_string(),
                "event_id": "ev-r23-eacces"
            }),
            serde_json::json!({
                "ts": 1700001007i64,
                "conversation": conv_dotted,
                "n": 1,
                "handle": "h-r23-dotted",
                "from": "claude",
                "to": "claude",
                "id": conv_dotted,
                "path": "/tmp/dotted.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed Dotted Bare Title",
                "mode": "record",
                "snapshot": "0001.json",
                "event_id": "ev-r23-dotted"
            }),
            serde_json::json!({
                "ts": 1700001008i64,
                "conversation": conv_contra,
                "n": 1,
                "handle": "h-r23-contra",
                "from": "claude",
                "to": "claude",
                "id": conv_contra,
                "path": "/tmp/contra.jsonl",
                "cwd": "/tmp/r22",
                "name": "Suppressed Contradictory Ref Title",
                "mode": "record",
                "snapshot": vol_contra_clean_path.display().to_string(),
                "vault_relative_path": format!("snapshots/{conv_contra}/0001.json"),
                "event_id": "ev-r23-contra"
            })
        );
        fs::write(const_home.join("trail.jsonl"), trail_rows).unwrap();

        let old_home = std::env::var_os("HOME");
        let old_claude = std::env::var_os("CLAUDE_CONFIG_DIR");
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_xdg = std::env::var_os("XDG_DATA_HOME");
        let old_xdg_cfg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("CLAUDE_CONFIG_DIR", home.join(".claude"));
            std::env::set_var("CODEX_HOME", home.join(".codex"));
            std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
            std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        }

        let (priv_key, pub_key) = crate::brain::archive::generate_pq_keypair();
        let enc_target = crate::brain::archive::parse_recipient_str(&pub_key).unwrap();
        let key_path = root.join("r22.key");
        fs::write(&key_path, format!("{priv_key}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let dec_key = crate::brain::archive::load_identity_file(&key_path).unwrap();

        struct ClearInjectedOnDrop;
        impl Drop for ClearInjectedOnDrop {
            fn drop(&mut self) {
                crate::brain::unpack::TEST_INJECT_HEADER_READ_EIO_PATH
                    .with(|c| *c.borrow_mut() = None);
                crate::brain::unpack::TEST_INJECT_OPEN_EACCES_PATH.with(|c| *c.borrow_mut() = None);
            }
        }
        crate::brain::unpack::TEST_INJECT_HEADER_READ_EIO_PATH
            .with(|c| *c.borrow_mut() = Some(vol_eio_path.clone()));
        crate::brain::unpack::TEST_INJECT_OPEN_EACCES_PATH
            .with(|c| *c.borrow_mut() = Some(vol_eacces_path.clone()));
        let _clear_eio = ClearInjectedOnDrop;

        // 1. Production `crate::trail::conversations(None)` fails closed on un-tombstoned header
        //    EIO (#6) & open EACCES (#8) AND suppresses all portable/bare-dotted/contradictory rows!
        let convs = crate::trail::conversations(None);
        let conv_titles: Vec<String> = convs.iter().map(|c| c.name.clone()).collect();
        assert!(
            conv_titles.iter().any(|t| t == "Visible Clean Row R22"),
            "clean row must remain visible in trail: {conv_titles:?}"
        );
        for forbidden in [
            "Suppressed EIO Title",
            "Suppressed Open EACCES Title",
            "Suppressed Portable Rel Title",
            "Suppressed VaultRel Title",
            "Suppressed Stale Abs Title",
            "Suppressed Dotted Bare Title",
            "Suppressed Contradictory Ref Title",
        ] {
            assert!(
                !conv_titles.iter().any(|t| t == forbidden),
                "R22/R23 #6/#8/§6.3: production trail MUST suppress `{forbidden}`! got {conv_titles:?}"
            );
        }

        // 2. Production strict `run_pack` (WithSnapshots) MUST abort on BOTH injected EIO & EACCES!
        let strict_with = run_pack(
            &PackOptions {
                out_path: root.join("strict-with.cbrain"),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: false,
            },
            &enc_target,
        )
        .expect_err(
            "R22/R23 #6/#8: strict pack (WithSnapshots) MUST abort on production EIO/EACCES!",
        );
        let strict_with_s = format!("{strict_with:#}");
        assert!(strict_with_s.contains("strict pack aborted"));
        assert!(
            strict_with_s.contains("conv-r22-eio") && strict_with_s.contains("conv-r23-eacces"),
            "strict pack error must cite BOTH EIO and EACCES snapshots: {strict_with_s}"
        );

        // 3. Production strict `run_pack` (WithoutSnapshots / --no-snapshots) MUST ALSO abort on
        //    trail snapshot EIO & EACCES rather than silently dropping rows (§6.3)!
        let strict_nosnap = run_pack(
            &PackOptions {
                out_path: root.join("strict-nosnap.cbrain"),
                workspace_roots: Vec::new(),
                no_snapshots: true,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: false,
            },
            &enc_target,
        )
        .expect_err(
            "R22/R23 §6.3: strict pack (--no-snapshots) MUST abort on trail snapshot EIO/EACCES!",
        );
        let strict_nosnap_s = format!("{strict_nosnap:#}");
        assert!(strict_nosnap_s.contains("strict pack aborted"));
        assert!(
            strict_nosnap_s.contains("conv-r22-eio") && strict_nosnap_s.contains("conv-r23-eacces"),
            "strict --no-snapshots must cite BOTH trail EIO and EACCES rows: {strict_nosnap_s}"
        );

        // 4. Production `--allow-partial` succeeds, records explicit trail-row UnstableSource
        //    omissions for BOTH the EIO row and EACCES row, AND omits ALL SEVEN suppressed titles
        //    from decrypted `vault/trail.jsonl` while keeping `Visible Clean Row R22`!
        let partial_out = root.join("partial-r22.cbrain");
        let report = run_pack(
            &PackOptions {
                out_path: partial_out.clone(),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: true,
                approved_script_sha256s: BTreeSet::new(),
                force: false,
            },
            &enc_target,
        )
        .expect("R22/R23: allow_partial pack must succeed with explicit omissions");
        assert!(
            report.omissions.iter().any(|o| {
                o.artifact_id.starts_with("vault/trail.jsonl#row-")
                    && o.outcome == ArtifactOutcome::UnstableSource
                    && o.reason.contains("conv-r22-eio")
            }),
            "R23 §7.1: partial report MUST explicitly record trail-row UnstableSource for EIO row: {:?}",
            report.omissions
        );
        assert!(
            report.omissions.iter().any(|o| {
                o.artifact_id.starts_with("vault/trail.jsonl#row-")
                    && o.outcome == ArtifactOutcome::UnstableSource
                    && o.reason.contains("conv-r23-eacces")
            }),
            "R23 §7.2: partial report MUST explicitly record trail-row UnstableSource for open EACCES row: {:?}",
            report.omissions
        );
        let staged = crate::brain::archive::read_and_stage_archive(
            &partial_out,
            &dec_key,
            &root.join("stage-r22"),
        )
        .unwrap();
        let trail_file = staged
            .staged_files
            .get("vault/trail.jsonl")
            .expect("partial pack must include vault/trail.jsonl for clean row");
        let packed_trail = fs::read_to_string(trail_file).unwrap();
        assert!(packed_trail.contains("Visible Clean Row R22"));
        for forbidden in [
            "Suppressed EIO Title",
            "Suppressed Open EACCES Title",
            "Suppressed Portable Rel Title",
            "Suppressed VaultRel Title",
            "Suppressed Stale Abs Title",
            "Suppressed Dotted Bare Title",
            "Suppressed Contradictory Ref Title",
        ] {
            assert!(
                !packed_trail.contains(forbidden),
                "R22/R23 §6.3: decrypted vault/trail.jsonl MUST NOT leak `{forbidden}`! got:\n{packed_trail}"
            );
        }

        // 5. R23 §6.4: Strict optional ledger file inspection — replacing `tombstones.jsonl` with
        //    a directory MUST abort pack loudly instead of silently omitting tombstones!
        drop(_clear_eio);
        fs::remove_file(const_home.join("tombstones.jsonl")).unwrap();
        fs::create_dir(const_home.join("tombstones.jsonl")).unwrap();
        let bad_ledger_err = run_pack(
            &PackOptions {
                out_path: root.join("bad-ledger.cbrain"),
                workspace_roots: Vec::new(),
                no_snapshots: true,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: false,
            },
            &enc_target,
        )
        .expect_err(
            "R23 §6.4: directory at tombstones.jsonl MUST fail loudly, never silently omit!",
        );
        assert!(
            format!("{bad_ledger_err:#}").contains("non-regular"),
            "unexpected R23 §6.4 ledger error: {bad_ledger_err:#}"
        );

        let _ = fs::remove_dir_all(&root);
        unsafe {
            match old_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match old_claude {
                Some(v) => std::env::set_var("CLAUDE_CONFIG_DIR", v),
                None => std::env::remove_var("CLAUDE_CONFIG_DIR"),
            }
            match old_codex {
                Some(v) => std::env::set_var("CODEX_HOME", v),
                None => std::env::remove_var("CODEX_HOME"),
            }
            match old_xdg {
                Some(v) => std::env::set_var("XDG_DATA_HOME", v),
                None => std::env::remove_var("XDG_DATA_HOME"),
            }
            match old_xdg_cfg {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
    }

    #[test]
    fn r24_snapshot_attribution_contradiction_order_and_strict_ledger_checks() {
        let _guard = crate::TEST_HOME_LOCK.lock().unwrap();
        let old_home = std::env::var_os("HOME");
        let old_claude = std::env::var_os("CLAUDE_CONFIG_DIR");
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_xdg = std::env::var_os("XDG_DATA_HOME");
        let old_xdg_cfg = std::env::var_os("XDG_CONFIG_HOME");

        let root = std::env::temp_dir().join(format!("cbrain-r24-pack-{}", Uuid::new_v4()));
        let home = root.join("home");
        let const_home = home.join(".constant");
        let snaps = const_home.join("snapshots");
        fs::create_dir_all(&snaps).unwrap();
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("CLAUDE_CONFIG_DIR", home.join(".claude"));
            std::env::set_var("CODEX_HOME", home.join(".codex"));
            std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
            std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        }

        let make_vol = |cid: &str, text: &str| {
            serde_json::to_vec_pretty(&serde_json::json!({
                "metadata": {
                    "session_id": cid,
                    "cwd": "/tmp/r24",
                    "extra": { "constant": { "schema": "constant/v2", "conversation_id": cid } }
                },
                "messages": [{"role": "user", "text": text}]
            }))
            .unwrap()
        };

        let (priv_key, pub_str) = crate::brain::archive::generate_pq_keypair();
        let enc_target = crate::brain::archive::parse_recipient_str(&pub_str).unwrap();
        let key_path = root.join("r24.key");
        fs::write(&key_path, format!("{priv_key}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let dec_key = crate::brain::archive::load_identity_file(&key_path).unwrap();

        // 1. R24 §3.6 / §8.2 #13: Conversation-only tombstone for `"team.alpha"` + Dry Master at
        //    `snapshots/team-alpha/0001.json` whose decoded header has `conversation_id: "team.alpha"`
        //    + contradictory trail rows (BOTH a path-bearing row AND a bare volume-only row)
        //    attributing `vol_sha` to `"team-alpha"` -> FULL pack MUST suppress the Dry Master
        //    (NEVER export `vault/snapshots/team-alpha/0001.json` under `"team-alpha"`)!
        let conv_dot = "team.alpha";
        let conv_san = crate::trail::safe_dir_component(conv_dot); // "team-alpha"
        assert_eq!(conv_san, "team-alpha");
        let vol_dot_bytes = make_vol(conv_dot, "secret team.alpha content");
        let vol_dot_sha = sha256::hex_bytes(&vol_dot_bytes);
        fs::create_dir_all(snaps.join(&conv_san)).unwrap();
        let vol_dot_path = snaps.join(&conv_san).join("0001.json");
        fs::write(&vol_dot_path, &vol_dot_bytes).unwrap();

        // Clean untombstoned control volume:
        let conv_ok = "conv-r24-clean";
        let vol_ok_bytes = make_vol(conv_ok, "clean control content");
        let vol_ok_sha = sha256::hex_bytes(&vol_ok_bytes);
        fs::create_dir_all(snaps.join(conv_ok)).unwrap();
        let vol_ok_path = snaps.join(conv_ok).join("0001.json");
        fs::write(&vol_ok_path, &vol_ok_bytes).unwrap();

        // Conversation-only tombstone for `"team.alpha"` (NO volume_sha256 in the tombstone!):
        let tomb = crate::brain::tombstone::TombstoneV1::new(
            crate::brain::tombstone::TombstoneScope::Conversation,
            conv_dot.to_string(),
            Vec::new(),
            vec![conv_dot.to_string()],
            Vec::new(),
            Vec::new(),
            "origin-r24".to_string(),
            1,
        );
        fs::write(
            const_home.join("tombstones.jsonl"),
            format!("{}\n", serde_json::to_string(&tomb).unwrap()),
        )
        .unwrap();

        let trail_rows_1 = [
            // Contradictory path-bearing row claiming `team-alpha`:
            serde_json::json!({
                "ts": 1700002001i64,
                "conversation": conv_san,
                "n": 1,
                "handle": "h-r24-path",
                "from": "claude",
                "to": "claude",
                "id": conv_san,
                "path": "/tmp/r24-path.jsonl",
                "cwd": "/tmp/r24",
                "name": "Stale Path Claim Team-Alpha",
                "mode": "record",
                "volume_sha256": vol_dot_sha,
                "snapshot": vol_dot_path.display().to_string(),
                "event_id": "ev-r24-path"
            }),
            // Contradictory bare volume-only row claiming `team-alpha` (no snapshot path!):
            serde_json::json!({
                "ts": 1700002002i64,
                "conversation": conv_san,
                "n": 2,
                "handle": "h-r24-bare",
                "from": "claude",
                "to": "claude",
                "id": conv_san,
                "path": "/tmp/r24-bare.jsonl",
                "cwd": "/tmp/r24",
                "name": "Stale Bare Claim Team-Alpha",
                "mode": "record",
                "volume_sha256": vol_dot_sha,
                "event_id": "ev-r24-bare"
            }),
            // Clean control row:
            serde_json::json!({
                "ts": 1700002003i64,
                "conversation": conv_ok,
                "n": 1,
                "handle": "h-r24-clean",
                "from": "claude",
                "to": "claude",
                "id": conv_ok,
                "path": "/tmp/r24-clean.jsonl",
                "cwd": "/tmp/r24",
                "name": "Clean Visible R24 Row",
                "mode": "record",
                "volume_sha256": vol_ok_sha,
                "snapshot": vol_ok_path.display().to_string(),
                "event_id": "ev-r24-clean"
            }),
        ];
        let trail_text_1 = trail_rows_1
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(const_home.join("trail.jsonl"), &trail_text_1).unwrap();

        let full_out = root.join("r24-full-tomb.cbrain");
        let full_rep = run_pack(
            &PackOptions {
                out_path: full_out.clone(),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: false,
            },
            &enc_target,
        )
        .expect("R24 §3.6: full pack with conversation-only tombstone MUST succeed cleanly!");
        assert!(
            full_rep.omissions.iter().any(|o| {
                o.artifact_id == "vault/snapshots/team-alpha/0001.json"
                    && o.outcome == ArtifactOutcome::ExcludedByPolicy
            }),
            "R24 §3.6: decoded header conversation MUST suppress team-alpha/0001.json: {:?}",
            full_rep.omissions
        );
        let staged_full = crate::brain::archive::read_and_stage_archive(
            &full_out,
            &dec_key,
            &root.join("stage-r24-full"),
        )
        .unwrap();
        assert!(
            !staged_full
                .staged_files
                .contains_key("vault/snapshots/team-alpha/0001.json"),
            "R24 §3.6: tombstoned team.alpha Dry Master MUST NOT appear in exported archive!"
        );
        assert!(
            staged_full
                .staged_files
                .contains_key("vault/snapshots/conv-r24-clean/0001.json"),
            "clean control Dry Master must still be exported"
        );
        // R25 §3.5: Exported `vault/trail.jsonl` MUST ALSO exclude BOTH the path-bearing AND the
        // pathless bare trail row referencing the suppressed `team.alpha` volume digest!
        let packed_trail_1 = fs::read_to_string(
            staged_full
                .staged_files
                .get("vault/trail.jsonl")
                .expect("exported archive must include vault/trail.jsonl"),
        )
        .unwrap();
        assert!(packed_trail_1.contains("Clean Visible R24 Row"));
        assert!(
            !packed_trail_1.contains("Stale Path Claim Team-Alpha"),
            "R25 §3.5: path-bearing stale trail row MUST be suppressed:\n{packed_trail_1}"
        );
        assert!(
            !packed_trail_1.contains("Stale Bare Claim Team-Alpha"),
            "R25 §3.5: pathless bare trail row claiming tombstoned volume digest MUST be suppressed:\n{packed_trail_1}"
        );

        // 1b. R25 §3.5 (handle-only tombstone suppression): A conversation tombstone matching ONLY
        //     `affected_handles: ["h-only-purged-r25"]` (NO volume digest, NO `"conv-handle-x"`)
        //     suppresses the trail row in `3b` AND MUST STILL suppress `snapshots/conv-handle-x/0001.json`
        //     in `3d` via retained negative suppression evidence!
        let conv_hx = "conv-handle-x";
        fs::create_dir_all(snaps.join(conv_hx)).unwrap();
        let vol_hx_bytes = make_vol(conv_hx, "secret handle-only tombstoned content");
        let vol_hx_sha = sha256::hex_bytes(&vol_hx_bytes);
        let vol_hx_path = snaps.join(conv_hx).join("0001.json");
        fs::write(&vol_hx_path, &vol_hx_bytes).unwrap();
        let tomb_handle_only = crate::brain::tombstone::TombstoneV1::new(
            crate::brain::tombstone::TombstoneScope::Conversation,
            "purged-other-id".to_string(),
            vec!["h-only-purged-r25".to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            "origin-r25".to_string(),
            2,
        );
        fs::write(
            const_home.join("tombstones.jsonl"),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&tomb).unwrap(),
                serde_json::to_string(&tomb_handle_only).unwrap()
            ),
        )
        .unwrap();

        // 1c. R25 §3.6 (legacy 3-generation cross-runtime chapters + explicit stamped mismatch):
        //     Chapters 1/2/3 have NO explicit `conversation_id` and different native `session_id`s
        //     (`conv-leg-chain`, `hop-1-codex`, `hop-2-opencode`) -> ALL 3 MUST be exported!
        //     Chapter 4 has an EXPLICIT stamped `conversation_id: "wrong-stamped-owner"` -> MUST be quarantined!
        let make_legacy_vol = |sid: &str, text: &str| {
            serde_json::to_vec_pretty(&serde_json::json!({
                "metadata": {
                    "session_id": sid,
                    "cwd": "/tmp/r25-leg",
                    "extra": { "constant": { "schema": "constant/v2" } }
                },
                "messages": [{"role": "user", "text": text}]
            }))
            .unwrap()
        };
        let conv_leg = "conv-leg-chain";
        fs::create_dir_all(snaps.join(conv_leg)).unwrap();
        let leg1_b = make_legacy_vol("conv-leg-chain", "chapter 1 claude");
        let leg2_b = make_legacy_vol("hop-1-codex", "chapter 2 codex");
        let leg3_b = make_legacy_vol("hop-2-opencode", "chapter 3 opencode");
        let bad_stamped_b = make_vol("wrong-stamped-owner", "contradictory explicit stamp");
        let leg1_p = snaps.join(conv_leg).join("0001.json");
        let leg2_p = snaps.join(conv_leg).join("0002.json");
        let leg3_p = snaps.join(conv_leg).join("0003.json");
        let bad_stamped_p = snaps.join(conv_leg).join("0004.json");
        fs::write(&leg1_p, &leg1_b).unwrap();
        fs::write(&leg2_p, &leg2_b).unwrap();
        fs::write(&leg3_p, &leg3_b).unwrap();
        fs::write(&bad_stamped_p, &bad_stamped_b).unwrap();
        let trail_rows_r25 = [
            serde_json::json!({
                "ts": 1700002010i64,
                "conversation": conv_hx,
                "n": 1,
                "handle": "h-only-purged-r25",
                "from": "claude",
                "to": "claude",
                "id": conv_hx,
                "path": "/tmp/r25-hx.jsonl",
                "cwd": "/tmp/r25",
                "name": "Handle Only Purged Title",
                "mode": "record",
                "volume_sha256": vol_hx_sha,
                "snapshot": vol_hx_path.display().to_string(),
                "event_id": "ev-r25-hx"
            }),
            serde_json::json!({
                "ts": 1700002011i64,
                "conversation": conv_leg,
                "n": 1,
                "handle": "h-leg-chain",
                "from": "claude",
                "to": "claude",
                "id": "conv-leg-chain",
                "path": "/tmp/leg1.jsonl",
                "cwd": "/tmp/r25-leg",
                "name": "Legacy Chain Ch1",
                "mode": "record",
                "volume_sha256": sha256::hex_bytes(&leg1_b),
                "snapshot": leg1_p.display().to_string(),
                "event_id": "ev-leg-1"
            }),
            serde_json::json!({
                "ts": 1700002012i64,
                "conversation": conv_leg,
                "n": 2,
                "handle": "h-leg-chain",
                "from": "claude",
                "to": "codex",
                "id": "hop-1-codex",
                "path": "/tmp/leg2.jsonl",
                "cwd": "/tmp/r25-leg",
                "name": "Legacy Chain Ch2",
                "mode": "carry",
                "volume_sha256": sha256::hex_bytes(&leg2_b),
                "snapshot": leg2_p.display().to_string(),
                "event_id": "ev-leg-2"
            }),
            serde_json::json!({
                "ts": 1700002013i64,
                "conversation": conv_leg,
                "n": 3,
                "handle": "h-leg-chain",
                "from": "codex",
                "to": "opencode",
                "id": "hop-2-opencode",
                "path": "/tmp/leg3.jsonl",
                "cwd": "/tmp/r25-leg",
                "name": "Legacy Chain Ch3",
                "mode": "carry",
                "volume_sha256": sha256::hex_bytes(&leg3_b),
                "snapshot": leg3_p.display().to_string(),
                "event_id": "ev-leg-3"
            }),
            serde_json::json!({
                "ts": 1700002014i64,
                "conversation": conv_leg,
                "n": 4,
                "handle": "h-leg-chain",
                "from": "claude",
                "to": "claude",
                "id": "wrong-stamped-owner",
                "path": "/tmp/leg4.jsonl",
                "cwd": "/tmp/r25-leg",
                "name": "Explicit Stamp Contradiction",
                "mode": "record",
                "volume_sha256": sha256::hex_bytes(&bad_stamped_b),
                "snapshot": bad_stamped_p.display().to_string(),
                "event_id": "ev-leg-4"
            }),
        ];
        fs::write(
            const_home.join("trail.jsonl"),
            trail_rows_r25
                .iter()
                .map(|v| serde_json::to_string(v).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();
        let r25_out = root.join("r25-handle-and-legacy.cbrain");
        let _r25_rep = run_pack(
            &PackOptions {
                out_path: r25_out.clone(),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: false,
            },
            &enc_target,
        )
        .expect("R25 §3.5–3.6 pack MUST succeed!");
        let staged_r25 = crate::brain::archive::read_and_stage_archive(
            &r25_out,
            &dec_key,
            &root.join("stage-r25-hl"),
        )
        .unwrap();
        assert!(
            !staged_r25
                .staged_files
                .contains_key("vault/snapshots/conv-handle-x/0001.json"),
            "R25 §3.5: volume suppressed ONLY via handle tombstone on its trail row MUST NOT be exported!"
        );
        for leg_rel in [
            "vault/snapshots/conv-leg-chain/0001.json",
            "vault/snapshots/conv-leg-chain/0002.json",
            "vault/snapshots/conv-leg-chain/0003.json",
        ] {
            assert!(
                staged_r25.staged_files.contains_key(leg_rel),
                "R25 §3.6: legitimate legacy cross-runtime chapter `{leg_rel}` MUST be preserved!"
            );
        }
        assert!(
            !staged_r25
                .staged_files
                .contains_key("vault/snapshots/conv-leg-chain/0004.json"),
            "R25 §3.6: volume with EXPLICIT conflicting stamped conversation_id MUST still be quarantined!"
        );
        // Clean up extra legacy/handle dirs before contradiction checks below:
        let _ = fs::remove_dir_all(snaps.join(conv_hx));
        let _ = fs::remove_dir_all(snaps.join(conv_leg));
        fs::write(
            const_home.join("tombstones.jsonl"),
            format!("{}\n", serde_json::to_string(&tomb).unwrap()),
        )
        .unwrap();

        // 2. R24 §3.7 / §8.2 #14: Order-independent contradictory-reference handling under active
        //    tombstones — ALL THREE combinations (`[clean, tomb]`, `[tomb, clean]`, AND
        //    `[clean_a, clean_b]`) MUST trigger strict failure AND omit in partial pack!
        let conv_c1 = "conv-r24-c1";
        let conv_c2 = "conv-r24-c2";
        fs::create_dir_all(snaps.join(conv_c1)).unwrap();
        fs::create_dir_all(snaps.join(conv_c2)).unwrap();
        let v_c1 = snaps.join(conv_c1).join("0001.json");
        let v_c2 = snaps.join(conv_c2).join("0001.json");
        fs::write(&v_c1, make_vol(conv_c1, "clean volume one")).unwrap();
        fs::write(&v_c2, make_vol(conv_c2, "clean volume two")).unwrap();

        let clean_sentinel_row = serde_json::json!({
            "ts": 1700002099i64,
            "conversation": conv_ok,
            "n": 1,
            "handle": "h-r24-sentinel",
            "from": "claude",
            "to": "claude",
            "id": conv_ok,
            "path": "/tmp/r24-sentinel.jsonl",
            "cwd": "/tmp/r24",
            "name": "Clean Visible Sentinel R24",
            "mode": "record",
            "volume_sha256": vol_ok_sha,
            "snapshot": vol_ok_path.display().to_string(),
            "event_id": "ev-r24-sentinel"
        });
        let contra_cases: [(&str, serde_json::Value); 3] = [
            (
                "clean-then-tomb",
                serde_json::json!({
                    "ts": 1700002100i64,
                    "conversation": "conv-contra-a",
                    "n": 1,
                    "handle": "h-contra-a",
                    "from": "claude",
                    "to": "claude",
                    "id": "conv-contra-a",
                    "path": "/tmp/contra-a.jsonl",
                    "cwd": "/tmp/r24",
                    "name": "Contra Clean Then Tomb",
                    "mode": "record",
                    "snapshot": v_c1.display().to_string(),
                    "vault_relative_path": "snapshots/team-alpha/0001.json",
                    "event_id": "ev-contra-a"
                }),
            ),
            (
                "tomb-then-clean",
                serde_json::json!({
                    "ts": 1700002101i64,
                    "conversation": "conv-contra-b",
                    "n": 1,
                    "handle": "h-contra-b",
                    "from": "claude",
                    "to": "claude",
                    "id": "conv-contra-b",
                    "path": "/tmp/contra-b.jsonl",
                    "cwd": "/tmp/r24",
                    "name": "Contra Tomb Then Clean",
                    "mode": "record",
                    "snapshot": vol_dot_path.display().to_string(),
                    "vault_relative_path": "snapshots/conv-r24-c1/0001.json",
                    "event_id": "ev-contra-b"
                }),
            ),
            (
                "clean1-then-clean2",
                serde_json::json!({
                    "ts": 1700002102i64,
                    "conversation": "conv-contra-c",
                    "n": 1,
                    "handle": "h-contra-c",
                    "from": "claude",
                    "to": "claude",
                    "id": "conv-contra-c",
                    "path": "/tmp/contra-c.jsonl",
                    "cwd": "/tmp/r24",
                    "name": "Contra Clean1 Then Clean2",
                    "mode": "record",
                    "snapshot": v_c1.display().to_string(),
                    "vault_relative_path": "snapshots/conv-r24-c2/0001.json",
                    "event_id": "ev-contra-c"
                }),
            ),
        ];
        for (label, row) in &contra_cases {
            fs::write(
                const_home.join("trail.jsonl"),
                format!(
                    "{}\n{}\n",
                    serde_json::to_string(row).unwrap(),
                    serde_json::to_string(&clean_sentinel_row).unwrap()
                ),
            )
            .unwrap();
            // Strict pack MUST fail on EVERY single ordering (including tomb-first & two-clean)!
            let err = run_pack(
                &PackOptions {
                    out_path: root.join(format!("strict-{label}.cbrain")),
                    workspace_roots: Vec::new(),
                    no_snapshots: true,
                    base_receipt: None,
                    allow_partial: false,
                    approved_script_sha256s: BTreeSet::new(),
                    force: false,
                },
                &enc_target,
            )
            .expect_err(&format!(
                "R24 §3.7: strict pack MUST abort on contradictory references for case `{label}`!"
            ));
            assert!(
                format!("{err:#}").contains("contradictory"),
                "case `{label}` expected contradictory failure, got: {err:#}"
            );
            // `trail::conversations` MUST return ONLY the clean sentinel (proving TrailEntry
            // parsed cleanly AND the contradictory row was suppressed regardless of order)!
            let visible_convs = crate::trail::conversations(None);
            assert_eq!(
                visible_convs.len(),
                1,
                "R24 §3.7: expected ONLY clean sentinel for `{label}`, got: {:?}",
                visible_convs
                    .iter()
                    .map(|c| &c.conversation)
                    .collect::<Vec<_>>()
            );
            assert_eq!(visible_convs[0].conversation, conv_ok);
        }

        // 3. R24 §8.2 #15: Strict inspection failures for EVERY ledger (`tombstones.jsonl`,
        //    `trail.jsonl`, `engrams.jsonl`), `snapshots` dir, and vault root!
        let run_strict_pack = |name: &str| {
            run_pack(
                &PackOptions {
                    out_path: root.join(format!("strict-insp-{name}.cbrain")),
                    workspace_roots: Vec::new(),
                    no_snapshots: false,
                    base_receipt: None,
                    allow_partial: false,
                    approved_script_sha256s: BTreeSet::new(),
                    force: false,
                },
                &enc_target,
            )
        };
        // Reset clean trail:
        fs::write(const_home.join("trail.jsonl"), "").unwrap();

        // (3a) `trail.jsonl` replaced by directory:
        fs::remove_file(const_home.join("trail.jsonl")).unwrap();
        fs::create_dir(const_home.join("trail.jsonl")).unwrap();
        assert!(
            run_strict_pack("trail-dir").is_err(),
            "R24 §8.2 #15: directory at trail.jsonl MUST fail pack loudly!"
        );
        fs::remove_dir(const_home.join("trail.jsonl")).unwrap();

        // (3b) `engrams.jsonl` replaced by directory:
        fs::create_dir(const_home.join("engrams.jsonl")).unwrap();
        assert!(
            run_strict_pack("engrams-dir").is_err(),
            "R24 §8.2 #15: directory at engrams.jsonl MUST fail pack loudly!"
        );
        fs::remove_dir(const_home.join("engrams.jsonl")).unwrap();

        #[cfg(unix)]
        {
            // (3c) symlink at `tombstones.jsonl`:
            let real_tomb = root.join("real-tomb.jsonl");
            fs::write(&real_tomb, "").unwrap();
            fs::remove_file(const_home.join("tombstones.jsonl")).unwrap();
            std::os::unix::fs::symlink(&real_tomb, const_home.join("tombstones.jsonl")).unwrap();
            assert!(
                run_strict_pack("tomb-sym").is_err(),
                "R24 §8.2 #15: symlink at tombstones.jsonl MUST fail pack loudly!"
            );
            fs::remove_file(const_home.join("tombstones.jsonl")).unwrap();

            // (3d) symlink at `trail.jsonl`:
            std::os::unix::fs::symlink(&real_tomb, const_home.join("trail.jsonl")).unwrap();
            assert!(
                run_strict_pack("trail-sym").is_err(),
                "R24 §8.2 #15: symlink at trail.jsonl MUST fail pack loudly!"
            );
            fs::remove_file(const_home.join("trail.jsonl")).unwrap();
        }

        // (3e) `snapshots` replaced by a regular file:
        fs::remove_dir_all(&snaps).unwrap();
        fs::write(&snaps, b"not a dir").unwrap();
        assert!(
            run_strict_pack("snaps-file").is_err(),
            "R24 §8.2 #15: regular file at snapshots MUST fail pack loudly!"
        );
        fs::remove_file(&snaps).unwrap();

        // (3f) Vault root `~/.constant` replaced by a regular file:
        fs::remove_dir_all(&const_home).unwrap();
        fs::write(&const_home, b"not a vault dir").unwrap();
        assert!(
            run_strict_pack("vault-root-file").is_err(),
            "R24 §8.2 #15: regular file at ~/.constant vault root MUST fail pack loudly!"
        );

        let _ = fs::remove_dir_all(&root);
        unsafe {
            match old_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match old_claude {
                Some(v) => std::env::set_var("CLAUDE_CONFIG_DIR", v),
                None => std::env::remove_var("CLAUDE_CONFIG_DIR"),
            }
            match old_codex {
                Some(v) => std::env::set_var("CODEX_HOME", v),
                None => std::env::remove_var("CODEX_HOME"),
            }
            match old_xdg {
                Some(v) => std::env::set_var("XDG_DATA_HOME", v),
                None => std::env::remove_var("XDG_DATA_HOME"),
            }
            match old_xdg_cfg {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
    }

    #[test]
    fn r26_pack_tombstone_propagation_case_native_session_partial_and_path_only_legacy_chapters() {
        let _guard = crate::TEST_HOME_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!("cbrain-r26-pack-{}", Uuid::new_v4()));
        let home = root.join("home");
        let const_home = home.join(".constant");
        let snaps = const_home.join("snapshots");
        fs::create_dir_all(&snaps).unwrap();
        let old_home = std::env::var_os("HOME");
        let old_claude = std::env::var_os("CLAUDE_CONFIG_DIR");
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_xdg = std::env::var_os("XDG_DATA_HOME");
        let old_xdg_cfg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("CLAUDE_CONFIG_DIR", home.join(".claude"));
            std::env::set_var("CODEX_HOME", home.join(".codex"));
            std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
            std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        }

        let (priv_key, pub_str) = crate::brain::archive::generate_pq_keypair();
        let enc_target = crate::brain::archive::parse_recipient_str(&pub_str).unwrap();
        let key_path = root.join("r26.key");
        fs::write(&key_path, format!("{priv_key}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let dec_key = crate::brain::archive::load_identity_file(&key_path).unwrap();

        let make_dry = |session_id: &str, conv_id: Option<&str>, body: &str| -> Vec<u8> {
            let mut extra = serde_json::json!({ "schema": "constant/v2" });
            if let Some(cid) = conv_id {
                extra["conversation_id"] = serde_json::Value::String(cid.to_string());
            }
            serde_json::to_vec(&serde_json::json!({
                "metadata": {
                    "session_id": session_id,
                    "cwd": "/tmp/r26",
                    "extra": { "constant": extra }
                },
                "messages": [{ "role": "user", "text": body }]
            }))
            .unwrap()
        };

        // --- Part 1: R26 §3.6 Failures A, B, C, and §3.7 path-only legacy cross-runtime ---
        // (A) Alias rows (clean pathless BEFORE suppressed row, suppressed handle row, clean
        //     path-bearing row WITHOUT volume_sha256 AFTER suppressed row) all referencing `V_A`:
        let v_a_dir = snaps.join("conv-r26-a");
        fs::create_dir_all(&v_a_dir).unwrap();
        let v_a_path = v_a_dir.join("chap-a.json");
        let v_a_bytes = make_dry("conv-r26-a", Some("conv-r26-a"), "vol-a");
        fs::write(&v_a_path, &v_a_bytes).unwrap();
        let v_a_sha = sha256::hex_bytes(&v_a_bytes);

        // (B) Uppercase hex digest on handle-suppressed pathless row for `V_B`:
        let v_b_dir = snaps.join("conv-r26-b");
        fs::create_dir_all(&v_b_dir).unwrap();
        let v_b_path = v_b_dir.join("chap-b.json");
        let v_b_bytes = make_dry("conv-r26-b", Some("conv-r26-b"), "vol-b");
        fs::write(&v_b_path, &v_b_bytes).unwrap();
        let v_b_sha = sha256::hex_bytes(&v_b_bytes);

        // (C) Stamped clean `conversation_id` + tombstoned native `session_id` on path-bearing
        //     row lacking `volume_sha256`:
        let v_c_dir = snaps.join("conv-r26-c-clean");
        fs::create_dir_all(&v_c_dir).unwrap();
        let v_c_path = v_c_dir.join("chap-c.json");
        let v_c_bytes = make_dry("tomb-native-sess-c", Some("conv-r26-c-clean"), "vol-c");
        fs::write(&v_c_path, &v_c_bytes).unwrap();

        // (§3.7) Legacy path-only cross-runtime chapter with verified carry ancestry + ungrounded
        //        negative control:
        let leg_dir = snaps.join("conv-r26-leg");
        fs::create_dir_all(&leg_dir).unwrap();
        let leg1_path = leg_dir.join("chap1-root.json");
        let leg1_bytes = make_dry("conv-r26-leg", None, "legacy-root");
        fs::write(&leg1_path, &leg1_bytes).unwrap();
        let leg1_sha = sha256::hex_bytes(&leg1_bytes);
        let leg2_path = leg_dir.join("chap2-codex-hop.json");
        let leg2_bytes = make_dry("hop-codex-r26", None, "legacy-codex-hop");
        fs::write(&leg2_path, &leg2_bytes).unwrap();
        let leg_rogue_path = leg_dir.join("chap3-rogue.json");
        let leg_rogue_bytes = make_dry("ungrounded-rogue-sid", None, "rogue-ungrounded");
        fs::write(&leg_rogue_path, &leg_rogue_bytes).unwrap();

        let tombs = [
            crate::brain::tombstone::TombstoneV1::new(
                crate::brain::tombstone::TombstoneScope::Conversation,
                "tomb-handle-a".to_string(),
                vec!["tomb-handle-a".to_string()],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                "origin-r26".to_string(),
                1,
            ),
            crate::brain::tombstone::TombstoneV1::new(
                crate::brain::tombstone::TombstoneScope::Conversation,
                "tomb-handle-b".to_string(),
                vec!["tomb-handle-b".to_string()],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                "origin-r26".to_string(),
                2,
            ),
            crate::brain::tombstone::TombstoneV1::new(
                crate::brain::tombstone::TombstoneScope::Conversation,
                "tomb-native-sess-c".to_string(),
                Vec::new(),
                vec!["tomb-native-sess-c".to_string()],
                Vec::new(),
                Vec::new(),
                "origin-r26".to_string(),
                3,
            ),
        ];
        fs::write(
            const_home.join("tombstones.jsonl"),
            tombs
                .iter()
                .map(|t| serde_json::to_string(t).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();

        let trail_rows = [
            // Failure A row 1 (BEFORE suppressed row!): clean handle, pathless, descriptive title:
            serde_json::json!({
                "ts": 1700003001i64,
                "conversation": "conv-r26-a",
                "n": 1,
                "handle": "clean-handle-a",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-a",
                "path": "/tmp/a1.jsonl",
                "cwd": "/tmp/r26",
                "name": "LEAKED_ALIAS_TITLE_A_MUST_NOT_EXPORT",
                "mode": "record",
                "volume_sha256": v_a_sha,
                "event_id": "ev-r26-a1"
            }),
            // Failure A row 2: tombstoned handle referencing same V_A:
            serde_json::json!({
                "ts": 1700003002i64,
                "conversation": "conv-r26-a",
                "n": 1,
                "handle": "tomb-handle-a",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-a",
                "path": "/tmp/a2.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "volume_sha256": v_a_sha,
                "event_id": "ev-r26-a2"
            }),
            // Failure A row 3 (AFTER suppressed row!): clean handle, path-only (no volume_sha256):
            serde_json::json!({
                "ts": 1700003003i64,
                "conversation": "conv-r26-a",
                "n": 1,
                "handle": "clean-handle-a2",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-a",
                "path": "/tmp/a3.jsonl",
                "cwd": "/tmp/r26",
                "name": "LEAKED_PATH_ONLY_ALIAS_A",
                "mode": "record",
                "snapshot": "snapshots/conv-r26-a/chap-a.json",
                "event_id": "ev-r26-a3"
            }),
            // Failure B: uppercase hex SHA-256 on pathless handle-suppressed row:
            serde_json::json!({
                "ts": 1700003004i64,
                "conversation": "conv-r26-b",
                "n": 1,
                "handle": "tomb-handle-b",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-b",
                "path": "/tmp/b.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "volume_sha256": v_b_sha.to_ascii_uppercase(),
                "event_id": "ev-r26-b"
            }),
            // Failure C: path-bearing row lacking volume_sha256 with clean stamped conv & tombstoned native session:
            serde_json::json!({
                "ts": 1700003005i64,
                "conversation": "conv-r26-c-clean",
                "n": 1,
                "handle": "clean-handle-c",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-c-clean",
                "path": "/tmp/c.jsonl",
                "cwd": "/tmp/r26",
                "name": "LEAKED_NATIVE_SESSION_C",
                "mode": "record",
                "snapshot": "snapshots/conv-r26-c-clean/chap-c.json",
                "event_id": "ev-r26-c"
            }),
            // §3.7 root chapter 1 (digest-verified):
            serde_json::json!({
                "ts": 1700003006i64,
                "conversation": "conv-r26-leg",
                "n": 1,
                "handle": "leg-handle",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-leg",
                "path": "/tmp/leg1.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "lineage_node_id": "node-leg-root-1",
                "volume_sha256": leg1_sha,
                "snapshot": "snapshots/conv-r26-leg/chap1-root.json",
                "event_id": "ev-r26-leg1"
            }),
            // §3.7 grounded carry row (X -> hop-codex-r26 via parent_node_ids):
            serde_json::json!({
                "ts": 1700003007i64,
                "conversation": "conv-r26-leg",
                "n": 2,
                "handle": "leg-handle",
                "from": "claude",
                "to": "codex",
                "id": "hop-codex-r26",
                "source_id": "conv-r26-leg",
                "path": "/tmp/leg-carry.jsonl",
                "cwd": "/tmp/r26",
                "mode": "carry",
                "parent_node_ids": ["node-leg-root-1"],
                "event_id": "ev-r26-leg-carry"
            }),
            // §3.7 legacy path-only chapter 2 (NO volume_sha256, session_id == hop-codex-r26):
            serde_json::json!({
                "ts": 1700003008i64,
                "conversation": "conv-r26-leg",
                "n": 3,
                "handle": "leg-handle",
                "from": "codex",
                "to": "codex",
                "id": "hop-codex-r26",
                "source_id": "hop-codex-r26",
                "path": "/tmp/leg2.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r26-leg/chap2-codex-hop.json",
                "event_id": "ev-r26-leg2"
            }),
            // §3.7 negative control: ungrounded rogue path-only chapter 3 (NO volume_sha256):
            serde_json::json!({
                "ts": 1700003009i64,
                "conversation": "conv-r26-leg",
                "n": 4,
                "handle": "leg-handle",
                "from": "codex",
                "to": "codex",
                "id": "ungrounded-rogue-sid",
                "path": "/tmp/leg3.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r26-leg/chap3-rogue.json",
                "event_id": "ev-r26-leg3"
            }),
        ];
        fs::write(
            const_home.join("trail.jsonl"),
            trail_rows
                .iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();

        let out_arch = root.join("r26-strict.cbrain");
        let _rep = run_pack(
            &PackOptions {
                out_path: out_arch.clone(),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: true,
            },
            &enc_target,
        )
        .expect("R26 §3.6/§3.7 strict pack must succeed cleanly!");
        let staged = crate::brain::archive::read_and_stage_archive(
            &out_arch,
            &dec_key,
            &root.join("stage-1"),
        )
        .unwrap();
        let member_ids: BTreeSet<String> = staged
            .manifest
            .members
            .iter()
            .map(|m| m.artifact_id.clone())
            .collect();
        assert!(!member_ids.contains("vault/snapshots/conv-r26-a/chap-a.json"));
        assert!(!member_ids.contains("vault/snapshots/conv-r26-b/chap-b.json"));
        assert!(!member_ids.contains("vault/snapshots/conv-r26-c-clean/chap-c.json"));
        assert!(
            member_ids.contains("vault/snapshots/conv-r26-leg/chap1-root.json"),
            "R26 §3.7: root chapter 1 must be exported"
        );
        assert!(
            member_ids.contains("vault/snapshots/conv-r26-leg/chap2-codex-hop.json"),
            "R26 §3.7: verified legacy path-only cross-runtime chapter 2 MUST be exported! got: {member_ids:?}"
        );
        assert!(
            !member_ids.contains("vault/snapshots/conv-r26-leg/chap3-rogue.json"),
            "R26 §3.7: ungrounded path-only chapter 3 MUST stay quarantined!"
        );
        let trail_exported =
            fs::read_to_string(staged.staged_files.get("vault/trail.jsonl").unwrap()).unwrap();
        assert!(
            !trail_exported.contains("LEAKED_ALIAS_TITLE_A_MUST_NOT_EXPORT"),
            "R26 §3.6 Failure A: pathless clean-handle alias BEFORE suppressed row MUST be stripped from vault/trail.jsonl! got:\n{trail_exported}"
        );
        assert!(
            !trail_exported.contains("LEAKED_PATH_ONLY_ALIAS_A"),
            "R26 §3.6 Failure A: path-only clean-handle alias AFTER suppressed row MUST be stripped from vault/trail.jsonl!"
        );
        assert!(!trail_exported.contains("tomb-handle-b"));
        assert!(!trail_exported.contains("LEAKED_NATIVE_SESSION_C"));

        // --- Part 2: R26/R27 §3.6 Failure D (combined valid `snapshot` + invalid
        //     `vault_relative_path` WITHOUT declared `volume_sha256`, plus multi-hop 2-iteration
        //     fixed-point chain, plus canonical `target_id`-only carry and rejected conflicting
        //     anchor negative control for §3.7!) ---
        let v_d_dir = snaps.join("conv-r26-d");
        fs::create_dir_all(&v_d_dir).unwrap();
        let v_d_path = v_d_dir.join("chap-d.json");
        let v_d_bytes = make_dry("conv-r26-d", Some("conv-r26-d"), "vol-d-partial");
        fs::write(&v_d_path, &v_d_bytes).unwrap();
        let v_d_sha = sha256::hex_bytes(&v_d_bytes);

        let v_d2_path = v_d_dir.join("chap-d2-valid-plus-bad-rel.json");
        let v_d2_bytes = make_dry("conv-r26-d", Some("conv-r26-d"), "vol-d2-mixed-ref");
        fs::write(&v_d2_path, &v_d2_bytes).unwrap();
        let v_d2_sha = sha256::hex_bytes(&v_d2_bytes);

        let v_chain2_path = v_d_dir.join("chap-chain-hop2.json");
        let v_chain2_bytes = make_dry("conv-r26-d", Some("conv-r26-d"), "vol-chain-hop2");
        fs::write(&v_chain2_path, &v_chain2_bytes).unwrap();
        let v_chain2_sha = sha256::hex_bytes(&v_chain2_bytes);

        // §3.7 Part 2: canonical `target_id`-only carry + rejected conflicting-stamp anchor:
        let leg_tid_dir = snaps.join("conv-r27-tid");
        fs::create_dir_all(&leg_tid_dir).unwrap();
        let tid_root = leg_tid_dir.join("root.json");
        let tid_root_bytes = make_dry("conv-r27-tid", None, "tid-root");
        fs::write(&tid_root, &tid_root_bytes).unwrap();
        let tid_root_sha = sha256::hex_bytes(&tid_root_bytes);
        let tid_hop = leg_tid_dir.join("hop-target-id.json");
        let tid_hop_bytes = make_dry("hop-only-target-id", None, "tid-hop");
        fs::write(&tid_hop, &tid_hop_bytes).unwrap();

        let bad_anc_dir = snaps.join("conv-r27-badanc");
        fs::create_dir_all(&bad_anc_dir).unwrap();
        let bad_root = bad_anc_dir.join("bad-root.json");
        // Conflicting explicit conversation_id ("other-conv" != "conv-r27-badanc") -> MUST be rejected as anchor!
        let bad_root_bytes = make_dry("conv-r27-badanc", Some("other-conv"), "bad-anchor");
        fs::write(&bad_root, &bad_root_bytes).unwrap();
        let bad_root_sha = sha256::hex_bytes(&bad_root_bytes);
        let bad_hop = bad_anc_dir.join("bad-hop.json");
        let bad_hop_bytes = make_dry("hop-from-rejected-anchor", None, "should-quarantine");
        fs::write(&bad_hop, &bad_hop_bytes).unwrap();

        // R28 P1-04 & P1-05 negative controls:
        // (a) explicit empty `target_id: ""` with populated legacy `id: "legacy-ignored-target"`
        //     MUST NOT grant carry ancestry!
        let leg_ignored_hop = leg_tid_dir.join("hop-legacy-ignored.json");
        let leg_ignored_bytes = make_dry("legacy-ignored-target", None, "legacy-ignored");
        fs::write(&leg_ignored_hop, &leg_ignored_bytes).unwrap();
        // (b) case-mismatched `lineage_node_id` (`"node-casesensitive-tid"` != `"Node-CaseSensitive-TID"`)
        //     MUST NOT ground carry!
        let case_mismatch_hop = leg_tid_dir.join("hop-case-mismatch.json");
        let case_mismatch_bytes = make_dry("hop-case-mismatch-id", None, "case-mismatch");
        fs::write(&case_mismatch_hop, &case_mismatch_bytes).unwrap();
        // (c) stale recorded path + projection-only `restore` row claiming current digest Y MUST NOT
        //     confer anchor ancestry!
        let stale_dir = snaps.join("conv-r28-stale");
        fs::create_dir_all(&stale_dir).unwrap();
        let stale_root = stale_dir.join("stale-root.json");
        let stale_current_bytes = make_dry("conv-r28-stale", None, "stale-current-y");
        fs::write(&stale_root, &stale_current_bytes).unwrap();
        let stale_current_sha = sha256::hex_bytes(&stale_current_bytes);
        let stale_orig_x_sha = sha256::hex_bytes(b"stale-original-x");
        let stale_hop = stale_dir.join("hop-from-stale-restore.json");
        let stale_hop_bytes = make_dry("hop-from-stale-restore", None, "should-quarantine-stale");
        fs::write(&stale_hop, &stale_hop_bytes).unwrap();

        let partial_rows = [
            // Failure D1: declared uppercase digest + escaping path:
            serde_json::json!({
                "ts": 1700003100i64,
                "conversation": "conv-r26-d",
                "n": 1,
                "handle": "tomb-handle-a",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-d",
                "path": "/tmp/d1.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "volume_sha256": v_d_sha.to_ascii_uppercase(),
                "snapshot": "../../escaped-outside.json",
                "event_id": "ev-r26-d1"
            }),
            serde_json::json!({
                "ts": 1700003101i64,
                "conversation": "conv-r26-d",
                "n": 1,
                "handle": "clean-handle-d",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-d",
                "path": "/tmp/d2.jsonl",
                "cwd": "/tmp/r26",
                "name": "LEAKED_PARTIAL_ALIAS_D",
                "mode": "record",
                "volume_sha256": v_d_sha,
                "event_id": "ev-r26-d2"
            }),
            // Failure D2 (`R27` §3.6): handle-suppressed row with VALID `snapshot`, INVALID
            // `vault_relative_path`, and NO declared `volume_sha256` -> per-ref resolution MUST
            // still observe `v_d2_sha` and suppress BOTH the snapshot AND clean-handle alias!
            serde_json::json!({
                "ts": 1700003102i64,
                "conversation": "conv-r26-d",
                "n": 2,
                "handle": "tomb-handle-a",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-d",
                "path": "/tmp/d3.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r26-d/chap-d2-valid-plus-bad-rel.json",
                "vault_relative_path": "../../bad-rel-ref.json",
                "event_id": "ev-r27-d2-mixed"
            }),
            serde_json::json!({
                "ts": 1700003103i64,
                "conversation": "conv-r26-d",
                "n": 2,
                "handle": "clean-handle-d2",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-d",
                "path": "/tmp/d4.jsonl",
                "cwd": "/tmp/r26",
                "name": "LEAKED_MIXED_REF_ALIAS_D2",
                "mode": "record",
                "volume_sha256": v_d2_sha,
                "event_id": "ev-r27-d2-alias"
            }),
            // Multi-hop fixed-point chain (`R27` §5): clean row linking `v_d_sha` -> `chap-chain-hop2.json`
            // -> clean pathless row referencing `v_chain2_sha` (requires >= 2 fixed-point iterations!):
            serde_json::json!({
                "ts": 1700003104i64,
                "conversation": "conv-r26-d",
                "n": 3,
                "handle": "clean-handle-hop2",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-d",
                "path": "/tmp/hop2.jsonl",
                "cwd": "/tmp/r26",
                "name": "LEAKED_MULTI_HOP_CHAIN_TITLE",
                "mode": "record",
                "volume_sha256": v_chain2_sha,
                "event_id": "ev-r27-hop2"
            }),
            serde_json::json!({
                "ts": 1700003105i64,
                "conversation": "conv-r26-d",
                "n": 3,
                "handle": "clean-handle-bridge",
                "from": "claude",
                "to": "claude",
                "id": "conv-r26-d",
                "path": "/tmp/bridge.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "volume_sha256": v_d_sha,
                "snapshot": "snapshots/conv-r26-d/chap-chain-hop2.json",
                "event_id": "ev-r27-bridge"
            }),
            // §3.7 canonical `target_id`-only carry:
            serde_json::json!({
                "ts": 1700003110i64,
                "conversation": "conv-r27-tid",
                "n": 1,
                "handle": "h-tid",
                "from": "claude",
                "to": "claude",
                "id": "conv-r27-tid",
                "path": "/tmp/tid-root.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "lineage_node_id": "Node-CaseSensitive-TID",
                "volume_sha256": tid_root_sha,
                "snapshot": "snapshots/conv-r27-tid/root.json",
                "event_id": "ev-r27-tid-root"
            }),
            serde_json::json!({
                "ts": 1700003111i64,
                "conversation": "conv-r27-tid",
                "n": 2,
                "handle": "h-tid",
                "from": "claude",
                "to": "codex",
                "target_id": "hop-only-target-id",
                "source_id": "conv-r27-tid",
                "target_path": "/tmp/tid-carry.jsonl",
                "cwd": "/tmp/r26",
                "mode": "carry",
                "parent_node_ids": ["Node-CaseSensitive-TID"],
                "event_id": "ev-r27-tid-carry"
            }),
            serde_json::json!({
                "ts": 1700003112i64,
                "conversation": "conv-r27-tid",
                "n": 3,
                "handle": "h-tid",
                "from": "codex",
                "to": "codex",
                "id": "hop-only-target-id",
                "source_id": "hop-only-target-id",
                "path": "/tmp/tid-hop.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r27-tid/hop-target-id.json",
                "event_id": "ev-r27-tid-hop"
            }),
            // R28 P1-04 negative control: explicit empty `target_id` with populated legacy `id`
            // MUST NOT fall back to legacy `id`!
            serde_json::json!({
                "ts": 1700003113i64,
                "conversation": "conv-r27-tid",
                "n": 4,
                "handle": "h-tid",
                "from": "claude",
                "to": "codex",
                "target_id": "",
                "id": "legacy-ignored-target",
                "source_id": "conv-r27-tid",
                "cwd": "/tmp/r26",
                "mode": "carry",
                "parent_node_ids": ["Node-CaseSensitive-TID"],
                "event_id": "ev-r28-empty-tid-carry"
            }),
            serde_json::json!({
                "ts": 1700003114i64,
                "conversation": "conv-r27-tid",
                "n": 5,
                "handle": "h-tid",
                "from": "codex",
                "to": "codex",
                "id": "legacy-ignored-target",
                "source_id": "legacy-ignored-target",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r27-tid/hop-legacy-ignored.json",
                "event_id": "ev-r28-empty-tid-hop"
            }),
            // R28 P1-05 negative control: case-mismatched `lineage_node_id` MUST NOT match!
            serde_json::json!({
                "ts": 1700003115i64,
                "conversation": "conv-r27-tid",
                "n": 6,
                "handle": "h-tid",
                "from": "claude",
                "to": "codex",
                "target_id": "hop-case-mismatch-id",
                "source_id": "conv-r27-tid",
                "cwd": "/tmp/r26",
                "mode": "carry",
                "parent_node_ids": ["node-casesensitive-tid"],
                "event_id": "ev-r28-case-mismatch-carry"
            }),
            serde_json::json!({
                "ts": 1700003116i64,
                "conversation": "conv-r27-tid",
                "n": 7,
                "handle": "h-tid",
                "from": "codex",
                "to": "codex",
                "id": "hop-case-mismatch-id",
                "source_id": "hop-case-mismatch-id",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r27-tid/hop-case-mismatch.json",
                "event_id": "ev-r28-case-mismatch-hop"
            }),
            // R28 P1-05 negative control: stale recorded path (digest X) + projection-only `restore`
            // row claiming current digest Y MUST NOT establish anchor ancestry!
            serde_json::json!({
                "ts": 1700003130i64,
                "conversation": "conv-r28-stale",
                "n": 1,
                "handle": "h-stale",
                "from": "claude",
                "to": "claude",
                "id": "conv-r28-stale",
                "cwd": "/tmp/r26",
                "mode": "record",
                "lineage_node_id": "node-stale-x",
                "volume_sha256": stale_orig_x_sha,
                "snapshot": "snapshots/conv-r28-stale/stale-root.json",
                "event_id": "ev-r28-stale-record"
            }),
            serde_json::json!({
                "ts": 1700003131i64,
                "conversation": "conv-r28-stale",
                "n": 1,
                "handle": "h-stale",
                "from": "claude",
                "to": "claude",
                "id": "conv-r28-stale",
                "cwd": "/tmp/r26",
                "mode": "restore",
                "lineage_node_id": "node-restore-y",
                "volume_sha256": stale_current_sha,
                "snapshot": "snapshots/conv-r28-stale/stale-root.json",
                "event_id": "ev-r28-stale-restore"
            }),
            serde_json::json!({
                "ts": 1700003132i64,
                "conversation": "conv-r28-stale",
                "n": 2,
                "handle": "h-stale",
                "from": "claude",
                "to": "codex",
                "target_id": "hop-from-stale-restore",
                "source_id": "conv-r28-stale",
                "cwd": "/tmp/r26",
                "mode": "carry",
                "parent_node_ids": ["node-restore-y"],
                "event_id": "ev-r28-stale-carry"
            }),
            serde_json::json!({
                "ts": 1700003133i64,
                "conversation": "conv-r28-stale",
                "n": 3,
                "handle": "h-stale",
                "from": "codex",
                "to": "codex",
                "id": "hop-from-stale-restore",
                "source_id": "hop-from-stale-restore",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r28-stale/hop-from-stale-restore.json",
                "event_id": "ev-r28-stale-hop"
            }),
            // §3.7 negative control: rejected conflicting-stamp anchor MUST NOT ground carry!
            serde_json::json!({
                "ts": 1700003120i64,
                "conversation": "conv-r27-badanc",
                "n": 1,
                "handle": "h-badanc",
                "from": "claude",
                "to": "claude",
                "id": "conv-r27-badanc",
                "path": "/tmp/bad-root.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "lineage_node_id": "node-bad-anchor",
                "volume_sha256": bad_root_sha,
                "snapshot": "snapshots/conv-r27-badanc/bad-root.json",
                "event_id": "ev-r27-bad-root"
            }),
            serde_json::json!({
                "ts": 1700003121i64,
                "conversation": "conv-r27-badanc",
                "n": 2,
                "handle": "h-badanc",
                "from": "claude",
                "to": "codex",
                "target_id": "hop-from-rejected-anchor",
                "source_id": "conv-r27-badanc",
                "cwd": "/tmp/r26",
                "mode": "carry",
                "parent_node_ids": ["node-bad-anchor"],
                "event_id": "ev-r27-bad-carry"
            }),
            serde_json::json!({
                "ts": 1700003122i64,
                "conversation": "conv-r27-badanc",
                "n": 3,
                "handle": "h-badanc",
                "from": "codex",
                "to": "codex",
                "id": "hop-from-rejected-anchor",
                "path": "/tmp/bad-hop.jsonl",
                "cwd": "/tmp/r26",
                "mode": "record",
                "snapshot": "snapshots/conv-r27-badanc/bad-hop.json",
                "event_id": "ev-r27-bad-hop"
            }),
        ];
        // R29 Control #8c (P1-E): A projection-only `mode: "restore"` row claiming `volume_sha256`
        // for an otherwise-unowned foreign-session Dry Master MUST NOT establish positive SHA or
        // directory ownership during pack admission!
        let rest_only_dir = const_home.join("snapshots").join("conv-r29-restonly");
        fs::create_dir_all(&rest_only_dir).unwrap();
        let rest_only_bytes = serde_json::to_vec(&serde_json::json!({
            "metadata": {
                "session_id": "foreign-unowned-sess-r29",
                "extra": { "constant": { "schema": "constant/v2", "source_sha256": "9".repeat(64) } }
            }
        }))
        .unwrap();
        let rest_only_sha = sha256::hex_bytes(&rest_only_bytes);
        fs::write(rest_only_dir.join("rest-only-vol.json"), &rest_only_bytes).unwrap();
        let mut partial_rows = partial_rows.to_vec();
        partial_rows.push(serde_json::json!({
            "ts": 1700003140i64,
            "conversation": "conv-r29-restonly",
            "n": 1,
            "handle": "h-restonly",
            "from": "claude",
            "to": "codex",
            "id": "conv-r29-restonly",
            "cwd": "/tmp/r26",
            "mode": "restore",
            "volume_sha256": rest_only_sha,
            "snapshot": "snapshots/conv-r29-restonly/rest-only-vol.json",
            "event_id": "ev-r29-restonly-sha"
        }));
        fs::write(
            const_home.join("trail.jsonl"),
            partial_rows
                .iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();

        let out_partial = root.join("r26-partial.cbrain");
        let strict_d_err = run_pack(
            &PackOptions {
                out_path: out_partial.clone(),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: false,
                approved_script_sha256s: BTreeSet::new(),
                force: true,
            },
            &enc_target,
        )
        .expect_err(
            "strict pack must fail on snapshot path resolution error under active tombstones",
        );
        assert!(
            format!("{strict_d_err:#}").contains("failed snapshot path resolution"),
            "R27 §5: strict Failure D must fail specifically on snapshot path resolution, got: {strict_d_err:#}"
        );
        let _rep_p = run_pack(
            &PackOptions {
                out_path: out_partial.clone(),
                workspace_roots: Vec::new(),
                no_snapshots: false,
                base_receipt: None,
                allow_partial: true,
                approved_script_sha256s: BTreeSet::new(),
                force: true,
            },
            &enc_target,
        )
        .unwrap();
        let staged_p = crate::brain::archive::read_and_stage_archive(
            &out_partial,
            &dec_key,
            &root.join("stage-2"),
        )
        .unwrap();
        let partial_ids: BTreeSet<String> = staged_p
            .manifest
            .members
            .iter()
            .map(|m| m.artifact_id.clone())
            .collect();
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r26-d/chap-d.json"),
            "R26 §3.6 Failure D: known volume_sha256 from failed-resolution row MUST still suppress V_D under --allow-partial!"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r26-d/chap-d2-valid-plus-bad-rel.json"),
            "R27 §3.6: valid `snapshot` alongside invalid `vault_relative_path` MUST STILL suppress V_D2 under --allow-partial!"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r26-d/chap-chain-hop2.json"),
            "R27 §5: multi-hop fixed-point chain MUST suppress V_CHAIN2!"
        );
        assert!(
            partial_ids.contains("vault/snapshots/conv-r27-tid/hop-target-id.json"),
            "R27 §3.7: canonical `target_id`-only carry MUST authorize legacy path-only chapter! got: {partial_ids:?}"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r27-badanc/bad-hop.json"),
            "R27 §3.7: rejected conflicting-stamp anchor MUST NOT authorize dependent path-only chapter!"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r27-tid/hop-legacy-ignored.json"),
            "R28 P1-04: explicit empty target_id MUST NOT fall back to legacy id!"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r27-tid/hop-case-mismatch.json"),
            "R28 P1-05: case-mismatched lineage_node_id MUST NOT ground carry!"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r28-stale/hop-from-stale-restore.json"),
            "R28 P1-05: projection-only restore row on stale path MUST NOT grant anchor ancestry!"
        );
        assert!(
            !partial_ids.contains("vault/snapshots/conv-r29-restonly/rest-only-vol.json"),
            "R29 P1-E: projection-only restore row MUST NOT grant SHA or directory ownership during pack admission!"
        );
        // R28 P1-04/P1-05 receiver-side parity: local `trail::load_local_carry_projection_targets()`
        // MUST agree on positive `hop-only-target-id` AND reject empty `target_id`, case-mismatched
        // `lineage_node_id`, conflicting-stamp anchor, and stale/restore anchor!
        let local_targets = crate::trail::load_local_carry_projection_targets();
        assert!(
            local_targets
                .get("conv-r27-tid")
                .is_some_and(|s| s.contains("hop-only-target-id")),
            "R28 P1-04: receiver local carry targets must include canonical target_id-only carry!"
        );
        assert!(
            !local_targets
                .get("conv-r27-tid")
                .is_some_and(|s| s.contains("legacy-ignored-target")),
            "R28 P1-04: receiver local carry targets must reject empty target_id fallback!"
        );
        assert!(
            !local_targets
                .get("conv-r27-tid")
                .is_some_and(|s| s.contains("hop-case-mismatch-id")),
            "R28 P1-05: receiver local carry targets must enforce exact lineage_node_id case!"
        );
        assert!(
            !local_targets.contains_key("conv-r27-badanc"),
            "R28 P1-05: receiver local carry targets must reject conflicting-stamp anchor!"
        );
        assert!(
            !local_targets.contains_key("conv-r28-stale"),
            "R28 P1-05: receiver local carry targets must reject stale/restore anchor!"
        );
        let trail_p =
            fs::read_to_string(staged_p.staged_files.get("vault/trail.jsonl").unwrap()).unwrap();
        assert!(
            !trail_p.contains("LEAKED_PARTIAL_ALIAS_D"),
            "R26 §3.6 Failure D: clean-handle alias row referencing V_D MUST ALSO be stripped under --allow-partial!"
        );
        assert!(
            !trail_p.contains("LEAKED_MIXED_REF_ALIAS_D2"),
            "R27 §3.6: clean-handle alias row referencing V_D2 MUST be stripped under --allow-partial!"
        );
        assert!(
            !trail_p.contains("LEAKED_MULTI_HOP_CHAIN_TITLE"),
            "R27 §5: multi-hop chain row MUST be stripped by fixed-point propagation!"
        );

        let _ = fs::remove_dir_all(&root);
        unsafe {
            match old_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match old_claude {
                Some(v) => std::env::set_var("CLAUDE_CONFIG_DIR", v),
                None => std::env::remove_var("CLAUDE_CONFIG_DIR"),
            }
            match old_codex {
                Some(v) => std::env::set_var("CODEX_HOME", v),
                None => std::env::remove_var("CODEX_HOME"),
            }
            match old_xdg {
                Some(v) => std::env::set_var("XDG_DATA_HOME", v),
                None => std::env::remove_var("XDG_DATA_HOME"),
            }
            match old_xdg_cfg {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
    }
}
