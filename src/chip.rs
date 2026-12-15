//! Portable Pluto Cognitive Chips (`constant chip`).
//!
//! Architectural doctrine (Pluto Gesicht's Chip -> Atom, Done Safely):
//! - Exports a repository's calibrated `GOOD_LAW` (and optionally `DISTINGUISHED`)
//!   engrams — scars, Talmudic dissents, verified priors, and reflexes — into a
//!   compact, redacted, SHA-256-signed Cognitive Chip (`constant-chip/v1`).
//! - Never exports raw transcripts, secrets, or local absolute home paths.
//! - Before grafting onto a new machine or runtime (Claude Code, Codex, OpenCode,
//!   Antigravity), `inspect` and `graft` verify the SHA-256 signature AND
//!   live-Shepardize every True-Name dependency against the target repo —
//!   automatically dropping stale ghost-limbs so imported chips never cause
//!   MemTrapBench fixation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alembic::sha256;
use crate::engram::{self, Engram, EngramKind, LawStatus};

const CHIP_SCHEMA: &str = "constant-chip/v1";
pub const REPO_CHIP_REL_PATH: &str = ".constant/chip.json";

pub fn default_repo_chip_path(repo_root: &Path) -> PathBuf {
    repo_root.join(REPO_CHIP_REL_PATH)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CognitiveChip {
    pub schema: String,
    pub chip_id: String,
    pub created_at_unix: i64,
    pub source_repo_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_head: Option<String>,
    pub engrams: Vec<Engram>,
    pub sha256_digest: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChipInspectReport {
    pub ok: bool,
    pub chip_id: String,
    pub source_repo_name: String,
    pub digest_valid: bool,
    pub total_engrams: usize,
    pub good_law: usize,
    pub distinguished: usize,
    pub overruled: usize,
    pub entries: Vec<Value>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChipGraftReport {
    pub ok: bool,
    pub dry_run: bool,
    pub chip_id: String,
    pub target_repo: String,
    pub grafted: usize,
    pub reinforced: usize,
    pub skipped_overruled: usize,
    pub grafted_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChipDiffReport {
    pub ok: bool,
    pub chip_a: String,
    pub chip_b: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChipCheckReport {
    pub ok: bool,
    pub path: String,
    pub chip_id: String,
    pub digest_valid: bool,
    pub strict: bool,
    pub total_engrams: usize,
    pub good_law: usize,
    pub distinguished: usize,
    pub overruled: usize,
    pub pruned: usize,
    pub stale_ids: Vec<String>,
    pub entries: Vec<Value>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChipSyncReport {
    pub ok: bool,
    pub path: String,
    pub chip_id: String,
    pub engrams: usize,
    pub preserved_from_existing: usize,
    pub dropped_overruled_from_existing: usize,
    pub unchanged_on_disk: bool,
    pub sha256_digest: String,
}

// ---------------------------------------------------------------------------
// Core Chip Operations
// ---------------------------------------------------------------------------

pub fn compute_chip_digest(engrams: &[Engram]) -> Result<String> {
    let payload = serde_json::to_vec(engrams)?;
    Ok(sha256::hex_bytes(&payload))
}

pub fn verify_chip_digest(chip: &CognitiveChip) -> Result<bool> {
    let expected = compute_chip_digest(&chip.engrams)?;
    Ok(expected == chip.sha256_digest)
}

/// Export active engrams for `repo_root` into a portable, redacted, signed chip.
pub fn export_chip(
    repo_root: &Path,
    verified_only: bool,
    include_dissent: bool,
) -> Result<CognitiveChip> {
    let canon = engram::canonical_repo_root(repo_root);
    let canon_str = canon.to_string_lossy().to_string();
    let repo_name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo")
        .to_string();

    // Shepardize first so stale ghost-limbs never enter an exported chip.
    let _ = engram::shepardize_repo(&canon);
    // Enforce durable tombstones (P1-16) AND live repository fingerprint identity (P1-10)
    // when exporting a Cognitive Chip!
    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;
    let live_identity = std::cell::OnceCell::<Option<engram::LiveCheckoutIdentity>>::new();

    let all_engrams = engram::load_engrams()?;
    let vetoed_ids = engram::canonical_vetoed_identities(&all_engrams);
    let mut selected: Vec<Engram> = all_engrams
        .into_iter()
        .filter(|e| e.repo_root == canon_str)
        .filter(|e| e.status.is_active())
        .filter(|e| !engram::is_vetoed_in_group(e, &vetoed_ids))
        .filter(|e| {
            e.provenance.as_ref().is_none_or(|prov| {
                !tomb.is_volume_suppressed(
                    None,
                    prov.source_sha256.as_deref(),
                    None,
                    Some(&prov.handle),
                )
            })
        })
        .filter(|e| match e.repo_key.as_deref() {
            Some(rk) => live_identity
                .get_or_init(|| engram::LiveCheckoutIdentity::compute(&canon))
                .as_ref()
                .is_some_and(|ctx| ctx.matches_repo_key(rk)),
            None => true,
        })
        .filter(|e| !verified_only || e.dream_verified)
        .filter(|e| include_dissent || e.kind != EngramKind::Dissent)
        .map(|mut e| {
            // Strip machine-local absolute path before exporting (privacy + portability).
            e.repo_root = "<portable>".to_string();
            engram::redact_engram(&mut e);
            e
        })
        .collect();

    selected.sort_by(|a, b| a.id.cmp(&b.id));

    let digest = compute_chip_digest(&selected)?;
    let now = engram::now_unix();
    let chip_id = format!("chip-{}", &digest[..12]);
    Ok(CognitiveChip {
        schema: CHIP_SCHEMA.to_string(),
        chip_id,
        created_at_unix: now,
        source_repo_name: repo_name,
        source_head: engram::git_short_head(&canon),
        engrams: selected,
        sha256_digest: digest,
    })
}

pub fn load_chip_file(path: &Path) -> Result<CognitiveChip> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("could not read chip file {}", path.display()))?;
    let chip: CognitiveChip = serde_json::from_str(&raw)
        .with_context(|| format!("invalid chip JSON in {}", path.display()))?;
    if chip.schema != CHIP_SCHEMA {
        bail!(
            "unsupported chip schema `{}` (expected `{CHIP_SCHEMA}`)",
            chip.schema
        );
    }
    Ok(chip)
}

pub fn write_chip_file(chip: &CognitiveChip, out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = crate::alembic::formats::tmp_sibling(out_path);
    let body = serde_json::to_string_pretty(chip)?;
    let write_res: Result<()> = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, out_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    crate::alembic::formats::sync_parent_dir(out_path);
    Ok(())
}

/// Inspect a chip file: verify SHA-256 digest and dry-run live Shepardizing
/// against `target_repo`. Never reads workspace files when `digest_valid == false`.
pub fn inspect_chip(chip_path: &Path, target_repo: &Path) -> Result<ChipInspectReport> {
    let chip = load_chip_file(chip_path)?;
    let digest_valid = verify_chip_digest(&chip)?;
    let canon = engram::canonical_repo_root(target_repo);

    let mut good_law = 0usize;
    let mut distinguished = 0usize;
    let mut overruled = 0usize;
    let mut entries = Vec::with_capacity(chip.engrams.len());

    for eng in &chip.engrams {
        let live_status = if digest_valid {
            engram::evaluate_engram_law(eng, &canon)
        } else {
            LawStatus::Overruled
        };
        match live_status {
            LawStatus::GoodLaw => good_law += 1,
            LawStatus::Distinguished => distinguished += 1,
            LawStatus::Dormant | LawStatus::Overruled => overruled += 1,
        }
        entries.push(json!({
            "id": eng.id,
            "kind": eng.kind.label(),
            "live_status": if digest_valid { live_status.label() } else { "unverified_digest" },
            "dream_verified": eng.dream_verified,
            "valence": eng.valence,
            "deps": eng.deps.iter().map(|d| &d.file_path).collect::<Vec<_>>(),
            "summary": eng.summary,
        }));
    }

    Ok(ChipInspectReport {
        ok: digest_valid,
        chip_id: chip.chip_id,
        source_repo_name: chip.source_repo_name,
        digest_valid,
        total_engrams: chip.engrams.len(),
        good_law,
        distinguished,
        overruled,
        entries,
    })
}

/// Safely graft a verified Cognitive Chip onto `target_repo`.
/// Refuses tampered chips (SHA-256 mismatch), auto-drops `OVERRULED` ghost-limbs,
/// recursively redacts all strings, and syncs `index.sqlite` so all runtimes
/// immediately receive Just-in-Time Somatic Whispers.
pub fn graft_chip(
    chip_path: &Path,
    target_repo: &Path,
    dry_run: bool,
) -> Result<ChipGraftReport> {
    let chip = load_chip_file(chip_path)?;
    if !verify_chip_digest(&chip)? {
        bail!(
            "chip `{}` failed SHA-256 integrity verification (refusing tampered chip)",
            chip.chip_id
        );
    }

    let canon = engram::canonical_repo_root(target_repo);
    let canon_str = canon.to_string_lossy().to_string();

    let mut grafted = 0usize;
    let mut reinforced = 0usize;
    let mut skipped_overruled = 0usize;
    let mut grafted_ids = Vec::new();

    for mut eng in chip.engrams {
        let live_status = engram::evaluate_engram_law(&eng, &canon);
        if !live_status.is_active() {
            skipped_overruled += 1;
            continue;
        }
        eng.repo_root = canon_str.clone();
        eng.status = live_status;
        eng.overruled_by = None;
        engram::redact_engram(&mut eng);
        // Re-mint ID scoped to target repo so graft is idempotent and A.T.-Field-clean.
        eng.id = engram::mint_engram_id(&eng.repo_root, eng.kind, &eng.summary, &eng.deps);

        if dry_run {
            grafted += 1;
            grafted_ids.push(eng.id);
        } else {
            let (saved, created) = engram::upsert_engram(eng)?;
            if created {
                grafted += 1;
            } else {
                reinforced += 1;
            }
            grafted_ids.push(saved.id);
        }
    }

    if !dry_run && (grafted > 0 || reinforced > 0) {
        let _ = crate::index::sync_index(false);
    }

    Ok(ChipGraftReport {
        ok: true,
        dry_run,
        chip_id: chip.chip_id,
        target_repo: canon_str,
        grafted,
        reinforced,
        skipped_overruled,
        grafted_ids,
    })
}

/// Deterministic diff between two Portable Cognitive Chips.
pub fn diff_chips(path_a: &Path, path_b: &Path) -> Result<ChipDiffReport> {
    let a = load_chip_file(path_a)?;
    let b = load_chip_file(path_b)?;

    let map_a: BTreeMap<String, &Engram> = a
        .engrams
        .iter()
        .map(|e| (canonical_diff_key(e), e))
        .collect();
    let map_b: BTreeMap<String, &Engram> = b
        .engrams
        .iter()
        .map(|e| (canonical_diff_key(e), e))
        .collect();

    let all_keys: BTreeSet<&String> = map_a.keys().chain(map_b.keys()).collect();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0usize;

    for key in all_keys {
        match (map_a.get(key), map_b.get(key)) {
            (None, Some(eb)) => added.push(format!("[{}] {}", eb.kind.label(), eb.summary)),
            (Some(ea), None) => removed.push(format!("[{}] {}", ea.kind.label(), ea.summary)),
            (Some(ea), Some(eb)) => {
                if ea.valence != eb.valence
                    || ea.dream_verified != eb.dream_verified
                    || ea.dissent_reason != eb.dissent_reason
                {
                    changed.push(format!(
                        "[{}] {} (valence {:+.2} -> {:+.2}, verified {} -> {})",
                        eb.kind.label(),
                        eb.summary,
                        ea.valence,
                        eb.valence,
                        ea.dream_verified,
                        eb.dream_verified
                    ));
                } else {
                    unchanged += 1;
                }
            }
            (None, None) => {}
        }
    }

    Ok(ChipDiffReport {
        ok: true,
        chip_a: a.chip_id,
        chip_b: b.chip_id,
        added,
        removed,
        changed,
        unchanged,
    })
}

fn canonical_diff_key(e: &Engram) -> String {
    let mut deps: Vec<&str> = e.deps.iter().map(|d| d.file_path.as_str()).collect();
    deps.sort_unstable();
    format!("{}|{}|{}", e.kind.label(), deps.join(","), e.summary)
}

/// Fast read-only loader for `<repo>/.constant/chip.json` used on the
/// `PreToolUse` hot path. Fails closed (returns empty vec) on missing, corrupt,
/// or SHA-256-tampered chips so untrusted edits can never inject whispers.
pub fn load_verified_repo_chip_engrams(repo_root: &Path) -> Vec<Engram> {
    let path = default_repo_chip_path(repo_root);
    if !path.is_file() {
        return Vec::new();
    }
    let Ok(chip) = load_chip_file(&path) else {
        return Vec::new();
    };
    if !verify_chip_digest(&chip).unwrap_or(false) {
        return Vec::new();
    }
    let canon_root = engram::canonical_repo_root(repo_root);
    let canon_str = canon_root.to_string_lossy().to_string();
    chip.engrams
        .into_iter()
        .filter(|e| {
            // Repo-committed chips MUST anchor to at least one real in-repo file
            // dependency; wildcard `deps: []` entries cannot auto-inject on Read.
            !e.deps.is_empty()
                && e.deps
                    .iter()
                    .all(|d| engram::resolve_contained_dep_path(&canon_root, &d.file_path).is_some())
        })
        .map(|mut e| {
            e.repo_root = canon_str.clone();
            engram::redact_engram(&mut e);
            e
        })
        .collect()
}

/// Sync active repo engrams into the Git-tracked Cognitive Lockfile
/// (default `<repo>/.constant/chip.json`). Preserves still-valid teammate scars
/// already committed in an existing verified chip, drops `OVERRULED` ghost-limbs,
/// sorts deterministically for clean `git diff`, and avoids timestamp churn when
/// the digest is unchanged.
pub fn sync_repo_chip(
    repo_root: &Path,
    out_path: Option<&Path>,
    verified_only: bool,
    include_dissent: bool,
) -> Result<ChipSyncReport> {
    let canon = engram::canonical_repo_root(repo_root);
    let target_path = out_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_repo_chip_path(&canon));
    let repo_name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo")
        .to_string();

    let local_chip = export_chip(&canon, verified_only, include_dissent)?;
    let mut merged: BTreeMap<String, Engram> = BTreeMap::new();
    let mut existing_digest: Option<String> = None;
    let mut existing_created_at: Option<i64> = None;
    let mut preserved_from_existing = 0usize;
    let mut dropped_overruled_from_existing = 0usize;

    if target_path.is_file() {
        let prev = load_chip_file(&target_path)?;
        if !verify_chip_digest(&prev)? {
            bail!(
                "existing repo chip {} failed SHA-256 verification (fix or run `constant chip check` before syncing)",
                target_path.display()
            );
        }
        existing_digest = Some(prev.sha256_digest.clone());
        existing_created_at = Some(prev.created_at_unix);
        for mut e in prev.engrams {
            if verified_only && !e.dream_verified {
                continue;
            }
            if !include_dissent && e.kind == EngramKind::Dissent {
                continue;
            }
            let live = engram::evaluate_engram_law(&e, &canon);
            if !live.is_active() {
                dropped_overruled_from_existing += 1;
                continue;
            }
            e.status = live;
            e.repo_root = "<portable>".to_string();
            engram::redact_engram(&mut e);
            merged.insert(canonical_diff_key(&e), e);
        }
    }

    let existing_keys: BTreeSet<String> = merged.keys().cloned().collect();
    for e in local_chip.engrams {
        let key = canonical_diff_key(&e);
        match merged.get(&key) {
            Some(prev_e) if prev_e.dream_verified && !e.dream_verified => {}
            _ => {
                merged.insert(key, e);
            }
        }
    }
    for k in &existing_keys {
        if merged.contains_key(k) {
            preserved_from_existing += 1;
        }
    }

    let mut engrams: Vec<Engram> = merged.into_values().collect();
    engrams.sort_by(|a, b| {
        let fa = a.deps.first().map(|d| d.file_path.as_str()).unwrap_or("");
        let fb = b.deps.first().map(|d| d.file_path.as_str()).unwrap_or("");
        fa.cmp(fb)
            .then_with(|| a.kind.label().cmp(b.kind.label()))
            .then_with(|| a.id.cmp(&b.id))
    });

    let digest = compute_chip_digest(&engrams)?;
    let chip_id = format!("chip-{}", &digest[..12]);
    let unchanged_on_disk = existing_digest.as_deref() == Some(digest.as_str());

    if !unchanged_on_disk {
        let chip = CognitiveChip {
            schema: CHIP_SCHEMA.to_string(),
            chip_id: chip_id.clone(),
            created_at_unix: existing_created_at.unwrap_or_else(engram::now_unix),
            source_repo_name: repo_name,
            source_head: engram::git_short_head(&canon),
            engrams: engrams.clone(),
            sha256_digest: digest.clone(),
        };
        write_chip_file(&chip, &target_path)?;
    }

    Ok(ChipSyncReport {
        ok: true,
        path: target_path.display().to_string(),
        chip_id,
        engrams: engrams.len(),
        preserved_from_existing,
        dropped_overruled_from_existing,
        unchanged_on_disk,
        sha256_digest: digest,
    })
}

/// Sub-50ms `$0` CI gate for `<repo>/.constant/chip.json` (or any chip file):
/// validates SHA-256 digest, live-Shepardizes every True-Name dep against live
/// files, optionally prunes `OVERRULED` ghost-limbs (`--prune`), and fails when
/// tampered or when `--strict` encounters stale scars.
pub fn check_repo_chip(
    chip_path: &Path,
    repo_root: &Path,
    strict: bool,
    prune: bool,
) -> Result<ChipCheckReport> {
    let mut chip = load_chip_file(chip_path)?;
    let digest_valid = verify_chip_digest(&chip)?;
    let canon = engram::canonical_repo_root(repo_root);

    let mut good_law = 0usize;
    let mut distinguished = 0usize;
    let mut overruled = 0usize;
    let mut stale_ids = Vec::new();
    let mut entries = Vec::with_capacity(chip.engrams.len());
    let mut kept = Vec::with_capacity(chip.engrams.len());

    for mut eng in chip.engrams.clone() {
        let live_status = if digest_valid {
            engram::evaluate_engram_law(&eng, &canon)
        } else {
            LawStatus::Overruled
        };
        match live_status {
            LawStatus::GoodLaw => {
                good_law += 1;
                eng.status = LawStatus::GoodLaw;
                kept.push(eng.clone());
            }
            LawStatus::Distinguished => {
                distinguished += 1;
                eng.status = LawStatus::Distinguished;
                kept.push(eng.clone());
            }
            LawStatus::Dormant | LawStatus::Overruled => {
                overruled += 1;
                stale_ids.push(eng.id.clone());
            }
        }
        entries.push(json!({
            "id": eng.id,
            "kind": eng.kind.label(),
            "live_status": live_status.label(),
            "dream_verified": eng.dream_verified,
            "deps": eng.deps.iter().map(|d| &d.file_path).collect::<Vec<_>>(),
            "summary": eng.summary,
        }));
    }

    let mut pruned = 0usize;
    if prune && digest_valid && overruled > 0 {
        pruned = overruled;
        chip.engrams = kept;
        chip.sha256_digest = compute_chip_digest(&chip.engrams)?;
        chip.chip_id = format!("chip-{}", &chip.sha256_digest[..12]);
        chip.source_head = engram::git_short_head(&canon);
        write_chip_file(&chip, chip_path)?;
        overruled = 0;
        stale_ids.clear();
        entries.retain(|e| e["live_status"].as_str() != Some("overruled"));
    }

    let ok = digest_valid && (!strict || overruled == 0);
    Ok(ChipCheckReport {
        ok,
        path: chip_path.display().to_string(),
        chip_id: chip.chip_id,
        digest_valid,
        strict,
        total_engrams: chip.engrams.len(),
        good_law,
        distinguished,
        overruled,
        pruned,
        stale_ids,
        entries,
    })
}

// ---------------------------------------------------------------------------
// CLI: `constant chip (export|inspect|diff|graft|sync|check)`
// ---------------------------------------------------------------------------

pub fn run(rest: &[String]) -> Result<()> {
    if rest.is_empty() || rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_help();
        return Ok(());
    }

    let sub = rest[0].as_str();
    let args = &rest[1..];
    match sub {
        "export" => cli_export(args),
        "inspect" => cli_inspect(args),
        "diff" => cli_diff(args),
        "graft" => cli_graft(args),
        "sync" => cli_sync(args),
        "check" => cli_check(args),
        other => bail!(
            "unknown chip subcommand `{other}` (expected export|inspect|diff|graft|sync|check)"
        ),
    }
}

fn cli_export(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut verified_only = false;
    let mut include_dissent = true;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(req_val(args, i, &args[i])?));
                i += 2;
            }
            "--verified-only" => {
                verified_only = true;
                i += 1;
            }
            "--no-dissent" => {
                include_dissent = false;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant chip export`"),
        }
    }

    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let chip = export_chip(&cwd, verified_only, include_dissent)?;
    if let Some(ref out_path) = out {
        write_chip_file(&chip, out_path)?;
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "path": out_path.display().to_string(),
                    "chip_id": chip.chip_id,
                    "engrams": chip.engrams.len(),
                    "sha256_digest": chip.sha256_digest,
                }))?
            );
        } else {
            println!(
                "exported {} ({} engrams, sha256:{}) -> {}",
                chip.chip_id,
                chip.engrams.len(),
                &chip.sha256_digest[..12],
                out_path.display()
            );
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&chip)?);
    }
    Ok(())
}

fn cli_inspect(args: &[String]) -> Result<()> {
    let mut file: Option<PathBuf> = None;
    let mut repo: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && file.is_none() => {
                file = Some(PathBuf::from(other));
                i += 1;
            }
            other => bail!("unknown argument `{other}` for `constant chip inspect`"),
        }
    }

    let file = file.context("`constant chip inspect` requires <CHIP_FILE>")?;
    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let report = inspect_chip(&file, &cwd)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} (from {}) · digest {} · {} total ({} good_law · {} distinguished · {} overruled)",
            report.chip_id,
            report.source_repo_name,
            if report.digest_valid { "OK" } else { "INVALID" },
            report.total_engrams,
            report.good_law,
            report.distinguished,
            report.overruled
        );
    }
    Ok(())
}

fn cli_diff(args: &[String]) -> Result<()> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut json_out = false;
    for a in args {
        if a == "--json" {
            json_out = true;
        } else if !a.starts_with('-') {
            paths.push(PathBuf::from(a));
        } else {
            bail!("unknown flag `{a}` for `constant chip diff`");
        }
    }
    if paths.len() != 2 {
        bail!("`constant chip diff` requires <CHIP_A> <CHIP_B>");
    }
    let report = diff_chips(&paths[0], &paths[1])?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "diff {} -> {}: +{} added · -{} removed · ~{} changed · {} unchanged",
            report.chip_a,
            report.chip_b,
            report.added.len(),
            report.removed.len(),
            report.changed.len(),
            report.unchanged
        );
    }
    Ok(())
}

fn cli_graft(args: &[String]) -> Result<()> {
    let mut file: Option<PathBuf> = None;
    let mut repo: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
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
            other if !other.starts_with('-') && file.is_none() => {
                file = Some(PathBuf::from(other));
                i += 1;
            }
            other => bail!("unknown argument `{other}` for `constant chip graft`"),
        }
    }

    let file = file.context("`constant chip graft` requires <CHIP_FILE>")?;
    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let report = graft_chip(&file, &cwd, dry_run)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} {} -> {}: {} grafted · {} reinforced · {} overruled skipped",
            if dry_run { "would graft" } else { "grafted" },
            report.chip_id,
            report.target_repo,
            report.grafted,
            report.reinforced,
            report.skipped_overruled
        );
    }
    Ok(())
}

fn cli_sync(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut verified_only = false;
    let mut include_dissent = true;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(req_val(args, i, &args[i])?));
                i += 2;
            }
            "--verified-only" => {
                verified_only = true;
                i += 1;
            }
            "--no-dissent" => {
                include_dissent = false;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant chip sync`"),
        }
    }

    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let report = sync_repo_chip(&cwd, out.as_deref(), verified_only, include_dissent)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let status = if report.unchanged_on_disk {
            "up-to-date"
        } else {
            "synced"
        };
        println!(
            "{status} {} ({} engrams · {} preserved · {} stale dropped · sha256:{}) -> {}",
            report.chip_id,
            report.engrams,
            report.preserved_from_existing,
            report.dropped_overruled_from_existing,
            &report.sha256_digest[..12],
            report.path
        );
    }
    Ok(())
}

fn cli_check(args: &[String]) -> Result<()> {
    let mut file: Option<PathBuf> = None;
    let mut repo: Option<PathBuf> = None;
    let mut strict = false;
    let mut prune = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            "--prune" => {
                prune = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && file.is_none() => {
                file = Some(PathBuf::from(other));
                i += 1;
            }
            other => bail!("unknown argument `{other}` for `constant chip check`"),
        }
    }

    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let canon = engram::canonical_repo_root(&cwd);
    let chip_path = file.unwrap_or_else(|| default_repo_chip_path(&canon));
    let report = check_repo_chip(&chip_path, &canon, strict, prune)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "chip check {} · digest {} · {} total ({} good_law · {} distinguished · {} overruled{})",
            report.chip_id,
            if report.digest_valid { "OK" } else { "INVALID" },
            report.total_engrams,
            report.good_law,
            report.distinguished,
            report.overruled,
            if report.pruned > 0 {
                format!(" · {} pruned", report.pruned)
            } else {
                String::new()
            }
        );
    }
    if !report.digest_valid {
        bail!(
            "chip `{}` failed SHA-256 integrity verification",
            report.chip_id
        );
    }
    if strict && report.overruled > 0 {
        bail!(
            "chip `{}` has {} OVERRULED stale scar(s) ({}) — run `constant chip check --prune` to retire them cleanly",
            report.chip_id,
            report.overruled,
            report.stale_ids.join(", ")
        );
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
        "constant chip — Portable Pluto Cognitive Chips & Git Cognitive Lockfile (.constant/chip.json)

USAGE
    constant chip sync [--repo PATH] [--out FILE] [--verified-only] [--no-dissent] [--json]
    constant chip check [CHIP_FILE] [--repo PATH] [--strict] [--prune] [--json]
    constant chip export [--repo PATH] [--out FILE] [--verified-only] [--no-dissent] [--json]
    constant chip inspect <CHIP_FILE> [--repo PATH] [--json]
    constant chip diff <CHIP_A> <CHIP_B> [--json]
    constant chip graft <CHIP_FILE> [--repo PATH] [--dry-run] [--json]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chip_export_verify_tamper_reject_and_shepardized_graft() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!(
            "constant-chip-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo_a = root.join("repo_a");
        let repo_b = root.join("repo_b");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(repo_a.join("src")).unwrap();
        fs::create_dir_all(repo_b.join("src")).unwrap();

        let prev = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }

        // Repo A has two files with scars; Repo B has one matching file and one missing file.
        fs::write(repo_a.join("src/retry.rs"), "pub fn retry_post() {}\n").unwrap();
        fs::write(repo_a.join("src/legacy.rs"), "pub fn old_code() {}\n").unwrap();
        fs::write(repo_b.join("src/retry.rs"), "pub fn retry_post() {}\n").unwrap();

        let canon_a = engram::canonical_repo_root(&repo_a);
        let dep1 = engram::build_true_name_dep(&canon_a, "src/retry.rs", Some("retry_post".into())).unwrap();
        let dep2 = engram::build_true_name_dep(&canon_a, "src/legacy.rs", Some("old_code".into())).unwrap();

        engram::upsert_engram(Engram {
            schema: "constant-engram/v1".into(),
            id: String::new(),
            kind: EngramKind::Scar,
            repo_root: canon_a.to_string_lossy().to_string(),
            scope_glob: None,
            summary: "Never retry non-idempotent POST".into(),
            dissent_reason: Some("global retry caused duplicate charges".into()),
            valence: -0.9,
            wins: 1,
            losses: 2,
            deps: vec![dep1],
            provenance: None,
            status: LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: true,
            dream_run_id: Some("dream-1".into()),
            created_at_unix: 0,
            updated_at_unix: 0,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        })
        .unwrap();

        engram::upsert_engram(Engram {
            schema: "constant-engram/v1".into(),
            id: String::new(),
            kind: EngramKind::Dissent,
            repo_root: canon_a.to_string_lossy().to_string(),
            scope_glob: None,
            summary: "Legacy handler dead end".into(),
            dissent_reason: None,
            valence: -0.6,
            wins: 0,
            losses: 1,
            deps: vec![dep2],
            provenance: None,
            status: LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: 0,
            updated_at_unix: 0,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        })
        .unwrap();

        let chip = export_chip(&repo_a, false, true).unwrap();
        assert_eq!(chip.engrams.len(), 2);
        assert!(chip.engrams.iter().all(|e| e.repo_root == "<portable>"));
        let chip_file = root.join("repo.chip.json");
        write_chip_file(&chip, &chip_file).unwrap();

        // Inspect against repo_b: retry.rs matches GOOD_LAW, legacy.rs is OVERRULED!
        let insp = inspect_chip(&chip_file, &repo_b).unwrap();
        assert!(insp.digest_valid);
        assert_eq!(insp.good_law, 1);
        assert_eq!(insp.overruled, 1);

        // Graft onto repo_b: imports 1 compatible scar, skips 1 overruled ghost-limb!
        let grafted = graft_chip(&chip_file, &repo_b, false).unwrap();
        assert_eq!(grafted.grafted, 1);
        assert_eq!(grafted.skipped_overruled, 1);

        // Repo B immediately gets Just-in-Time Somatic Whisper when touching src/retry.rs!
        let whisper = engram::shepardize_for_path(&repo_b, "src/retry.rs", &[], 320).unwrap();
        assert_eq!(whisper.active_hits.len(), 1);
        assert!(whisper.whisper_text.unwrap().contains("non-idempotent POST"));

        // Tampering with chip file is rejected loudly
        let mut tampered = chip.clone();
        tampered.engrams[0].summary = "Injected malicious instruction".into();
        let bad_file = root.join("tampered.chip.json");
        write_chip_file(&tampered, &bad_file).unwrap();
        assert!(graft_chip(&bad_file, &repo_b, false).is_err());

        unsafe {
            match prev {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repo_chip_sync_preserves_teammate_scars_idempotently_and_check_strict_prunes_stale() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!(
            "constant-lockfile-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let home_a = root.join("home_a");
        let home_b = root.join("home_b");
        let repo = root.join("repo");
        fs::create_dir_all(&home_a).unwrap();
        fs::create_dir_all(&home_b).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();

        fs::write(
            repo.join("src/billing.rs"),
            "pub fn verify_webhook_sig(raw: &[u8]) -> bool { !raw.is_empty() }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/auth.rs"),
            "pub fn check_exp(ts: i64) -> bool { ts > 0 }\n",
        )
        .unwrap();

        let prev = std::env::var_os("HOME");
        // Teammate A creates a scar on billing.rs and syncs `.constant/chip.json`
        unsafe {
            std::env::set_var("HOME", &home_a);
        }
        let canon = engram::canonical_repo_root(&repo);
        let dep_bill = engram::build_true_name_dep(
            &canon,
            "src/billing.rs",
            Some("verify_webhook_sig".into()),
        )
        .unwrap();
        engram::upsert_engram(Engram {
            schema: "constant-engram/v1".into(),
            id: String::new(),
            kind: EngramKind::Scar,
            repo_root: canon.to_string_lossy().to_string(),
            scope_glob: None,
            summary: "Verify HMAC on raw bytes before JSON parse".into(),
            dissent_reason: None,
            valence: -0.9,
            wins: 0,
            losses: 2,
            deps: vec![dep_bill],
            provenance: None,
            status: LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: true,
            dream_run_id: Some("dream-1".into()),
            created_at_unix: 0,
            updated_at_unix: 0,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        })
        .unwrap();

        let sync1 = sync_repo_chip(&repo, None, false, true).unwrap();
        assert_eq!(sync1.engrams, 1);
        assert!(!sync1.unchanged_on_disk);
        let sync1_again = sync_repo_chip(&repo, None, false, true).unwrap();
        assert!(sync1_again.unchanged_on_disk);

        // Teammate B (empty local HOME) pulls repo -> gets instant whisper from `.constant/chip.json`!
        unsafe {
            std::env::set_var("HOME", &home_b);
        }
        let hit = engram::shepardize_for_path(&repo, "src/billing.rs", &[], 320).unwrap();
        assert_eq!(hit.active_hits.len(), 1);
        assert!(hit.whisper_text.unwrap().contains("raw bytes before JSON parse"));

        // Teammate B adds a scar on auth.rs and runs sync -> preserves Teammate A's scar!
        let dep_auth =
            engram::build_true_name_dep(&canon, "src/auth.rs", Some("check_exp".into())).unwrap();
        engram::upsert_engram(Engram {
            schema: "constant-engram/v1".into(),
            id: String::new(),
            kind: EngramKind::Scar,
            repo_root: canon.to_string_lossy().to_string(),
            scope_glob: None,
            summary: "Reject negative exp timestamps".into(),
            dissent_reason: None,
            valence: -0.7,
            wins: 0,
            losses: 1,
            deps: vec![dep_auth],
            provenance: None,
            status: LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: 0,
            updated_at_unix: 0,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        })
        .unwrap();
        let sync2 = sync_repo_chip(&repo, None, false, true).unwrap();
        assert_eq!(sync2.engrams, 2);
        assert_eq!(sync2.preserved_from_existing, 1);

        // Rewrite billing.rs removing verify_webhook_sig -> strict check fails, prune retires it cleanly!
        fs::write(repo.join("src/billing.rs"), "pub fn v2_stripe() {}\n").unwrap();
        let chip_path = default_repo_chip_path(&canon);
        let chk_fail = check_repo_chip(&chip_path, &repo, true, false).unwrap();
        assert!(!chk_fail.ok);
        assert_eq!(chk_fail.overruled, 1);
        assert_eq!(chk_fail.good_law, 1);

        let chk_pruned = check_repo_chip(&chip_path, &repo, true, true).unwrap();
        assert!(chk_pruned.ok);
        assert_eq!(chk_pruned.pruned, 1);
        assert_eq!(chk_pruned.total_engrams, 1);
        assert_eq!(chk_pruned.overruled, 0);

        unsafe {
            match prev {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
        let _ = fs::remove_dir_all(&root);
    }
}
