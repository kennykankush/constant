//! True-Name Shepardized Engrams & Zero-LLM Mechanical Scar Harvester.
//!
//! Architectural doctrine (Pluto × Earthsea × Chainsaw Man × Talmud):
//! - Canonical durable truth lives in `~/.constant/engrams.jsonl`, protected by
//!   an exclusive `flock` (`~/.constant/.engrams.lock`) and atomic tmp+fsync+rename.
//!   `~/.constant/index.sqlite` mirrors engrams as a strictly derived view.
//! - Every Engram is strictly fenced by canonical `repo_root` (A.T. Field —
//!   zero cross-repo contamination) and bound to Earthsea True Names
//!   (`file_path`, `blob_sha256`, optional `symbol_hint`, `commit_sha`).
//! - Before entering waking context, every Engram is Shepardized in `<5ms` with
//!   zero LLM calls against live files on disk:
//!     * `good_law` — `blob_sha256` still matches verbatim.
//!     * `distinguished` — file shifted nearby, but `symbol_hint` survives.
//!     * `overruled` — underlying reality mutated/deleted; silenced forever
//!       (zero Chainsaw Man ghost-limbs) while kept auditable.
//! - Every persisted string is recursively redacted via `alembic::redact_text`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alembic::ir::{SessionEvent, UniversalSession};
use crate::alembic::{self, render, sha256};

const ENGRAM_SCHEMA: &str = "constant-engram/v1";
pub const DEFAULT_WHISPER_BUDGET_CHARS: usize = 320;
const MAX_WHISPERS_PER_TURN: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngramKind {
    /// Negative scar earned from a verified failure or repeated trap.
    Scar,
    /// Talmudic minority dissent: rejected approach + why it failed.
    Dissent,
    /// Calibrated positive heuristic prior backed by winning outcomes.
    Prior,
    /// Compiled deterministic check/command pulled out of LLM tokens.
    Reflex,
}

impl EngramKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "scar" => Ok(Self::Scar),
            "dissent" => Ok(Self::Dissent),
            "prior" => Ok(Self::Prior),
            "reflex" => Ok(Self::Reflex),
            other => bail!("unknown engram kind `{other}` (expected scar|dissent|prior|reflex)"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Scar => "scar",
            Self::Dissent => "dissent",
            Self::Prior => "prior",
            Self::Reflex => "reflex",
        }
    }

    fn whisper_priority(self) -> u8 {
        match self {
            Self::Scar => 4,
            Self::Dissent => 3,
            Self::Prior => 2,
            Self::Reflex => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawStatus {
    /// True-Name dependencies match live disk state verbatim.
    GoodLaw,
    /// Underlying file shifted, but the bound symbol still survives.
    Distinguished,
    /// Underlying code mutated incompatibly, was deleted, or failed Dream Gate.
    Overruled,
}

impl LawStatus {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "good_law" | "good" | "active" => Ok(Self::GoodLaw),
            "distinguished" => Ok(Self::Distinguished),
            "overruled" | "stale" => Ok(Self::Overruled),
            other => bail!(
                "unknown engram status `{other}` (expected good_law|distinguished|overruled)"
            ),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GoodLaw => "good_law",
            Self::Distinguished => "distinguished",
            Self::Overruled => "overruled",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::GoodLaw | Self::Distinguished)
    }
}

/// Earthsea True-Name anchor tying an Engram to verifiable disk/git ontology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrueNameDep {
    pub file_path: String,
    pub blob_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Immutable provenance address back to the sealed Dry Master tape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngramProvenance {
    pub handle: String,
    pub chapter: u32,
    pub turn: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
}

/// One typed, redacted, scope-fenced, True-Name-anchored cognitive engram.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Engram {
    #[serde(default = "default_engram_schema")]
    pub schema: String,
    pub id: String,
    pub kind: EngramKind,
    /// Canonical repository root — hard A.T. Field preventing cross-repo leaks.
    pub repo_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_glob: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dissent_reason: Option<String>,
    /// Calibrated decision weight (negative for scars/dissents, positive for priors).
    pub valence: f32,
    #[serde(default)]
    pub wins: u32,
    #[serde(default)]
    pub losses: u32,
    #[serde(default)]
    pub deps: Vec<TrueNameDep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<EngramProvenance>,
    #[serde(default = "default_good_law")]
    pub status: LawStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overruled_by: Option<String>,
    #[serde(default)]
    pub dream_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dream_run_id: Option<String>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

fn default_engram_schema() -> String {
    ENGRAM_SCHEMA.to_string()
}

fn default_good_law() -> LawStatus {
    LawStatus::GoodLaw
}

#[derive(Clone, Debug, Serialize)]
pub struct ShepardizeHitBatch {
    pub repo_root: String,
    pub path: String,
    pub active_hits: Vec<Engram>,
    pub newly_overruled: usize,
    pub newly_distinguished: usize,
    pub whisper_text: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ShepardizeSummary {
    pub repo_root: String,
    pub checked: usize,
    pub good_law: usize,
    pub distinguished: usize,
    pub overruled: usize,
    pub changed: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HarvestReport {
    pub sessions_scanned: usize,
    pub engrams_minted: usize,
    pub engrams_reinforced: usize,
    pub minted_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Paths, flock & atomic persistence
// ---------------------------------------------------------------------------

fn constant_home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant"))
}

pub fn engrams_path() -> Result<PathBuf> {
    Ok(constant_home()?.join("engrams.jsonl"))
}

struct EngramLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl EngramLock {
    fn acquire() -> Result<Self> {
        let dir = constant_home()?;
        fs::create_dir_all(&dir)?;
        restrict_dir(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let lock_path = dir.join(".engrams.lock");
            let file = fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }
}

fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        restrict_dir(parent);
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        now_unix_nanos()
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    crate::alembic::formats::sync_parent_dir(path);
    Ok(())
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Load all canonical engrams from `~/.constant/engrams.jsonl`.
pub fn load_engrams() -> Result<Vec<Engram>> {
    let path = engrams_path()?;
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(eng) = serde_json::from_str::<Engram>(trimmed) {
            out.push(eng);
        }
    }
    Ok(out)
}

fn save_engrams_locked(engrams: &[Engram]) -> Result<()> {
    let path = engrams_path()?;
    let mut buf = String::new();
    for eng in engrams {
        buf.push_str(&serde_json::to_string(eng)?);
        buf.push('\n');
    }
    atomic_write_bytes(&path, buf.as_bytes())
}

/// Redact all prose fields of an engram before persisting or exporting
/// (AGENTS.md Invariant #4).
pub fn redact_engram(engram: &mut Engram) {
    let (sum, _) = alembic::redact_text(&engram.summary);
    engram.summary = clip_clean(&sum, 240);
    if let Some(ref dissent) = engram.dissent_reason {
        let (d, _) = alembic::redact_text(dissent);
        let clipped = clip_clean(&d, 220);
        engram.dissent_reason = if clipped.is_empty() {
            None
        } else {
            Some(clipped)
        };
    }
}

/// Mint a deterministic content-addressed engram ID (`eng-<12hex>`).
pub fn mint_engram_id(
    repo_root: &str,
    kind: EngramKind,
    summary: &str,
    deps: &[TrueNameDep],
) -> String {
    let mut dep_paths: Vec<&str> = deps.iter().map(|d| d.file_path.as_str()).collect();
    dep_paths.sort_unstable();
    dep_paths.dedup();
    let norm_sum = summary
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let key = format!(
        "{}|{}|{}|{}",
        repo_root,
        kind.label(),
        dep_paths.join(","),
        norm_sum
    );
    let hex = sha256::hex_bytes(key.as_bytes());
    format!("eng-{}", &hex[..12])
}

/// Atomically insert or reinforce an engram under `flock`.
/// Returns `(saved_engram, was_created)`.
pub fn upsert_engram(mut incoming: Engram) -> Result<(Engram, bool)> {
    redact_engram(&mut incoming);
    if incoming.id.trim().is_empty() {
        incoming.id = mint_engram_id(
            &incoming.repo_root,
            incoming.kind,
            &incoming.summary,
            &incoming.deps,
        );
    }
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams()?;
    let ts = now_unix();
    if let Some(existing) = all.iter_mut().find(|e| e.id == incoming.id) {
        // NEVER resurrect a manually overruled or Thymic-Dream-apoptosed engram
        // on subsequent `harvest` / `Stop` hook passes (F-015c).
        if existing.status == LawStatus::Overruled {
            let snapshot = existing.clone();
            return Ok((snapshot, false));
        }
        // Avoid endlessly double-counting the exact same `(handle, chapter, turn)`
        // provenance on repeated harvest passes.
        let same_provenance = existing.provenance.is_some()
            && existing.provenance == incoming.provenance;
        if !same_provenance {
            existing.wins = existing.wins.saturating_add(incoming.wins);
            existing.losses = existing.losses.saturating_add(incoming.losses);
            existing.valence = calibrated_valence(existing.kind, existing.wins, existing.losses);
        }
        if !incoming.deps.is_empty() {
            existing.deps = incoming.deps;
        }
        if incoming.dissent_reason.is_some() && existing.dissent_reason.is_none() {
            existing.dissent_reason = incoming.dissent_reason;
        }
        if incoming.dream_verified {
            existing.dream_verified = true;
            existing.dream_run_id = incoming.dream_run_id.or(existing.dream_run_id.clone());
        }
        existing.updated_at_unix = ts;
        let snapshot = existing.clone();
        save_engrams_locked(&all)?;
        return Ok((snapshot, false));
    }

    if incoming.created_at_unix == 0 {
        incoming.created_at_unix = ts;
    }
    incoming.updated_at_unix = ts;
    all.push(incoming.clone());
    save_engrams_locked(&all)?;
    Ok((incoming, true))
}

/// Mark an engram `overruled` atomically (used by manual CLI, live Shepardizing,
/// or Thymic Dream Gate apoptosis).
pub fn overrule_engram(id_prefix: &str, reason: &str) -> Result<Engram> {
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams()?;
    let needle = id_prefix.trim();
    let matches: Vec<usize> = all
        .iter()
        .enumerate()
        .filter(|(_, e)| e.id == needle || e.id.starts_with(needle))
        .map(|(i, _)| i)
        .collect();
    if matches.is_empty() {
        bail!("no engram matches `{needle}`");
    }
    if matches.len() > 1 {
        bail!(
            "ambiguous engram prefix `{needle}` matches {} entries",
            matches.len()
        );
    }
    let idx = matches[0];
    let (clean_reason, _) = alembic::redact_text(reason);
    all[idx].status = LawStatus::Overruled;
    all[idx].overruled_by = Some(clip_clean(&clean_reason, 120));
    all[idx].updated_at_unix = now_unix();
    let updated = all[idx].clone();
    save_engrams_locked(&all)?;
    Ok(updated)
}

/// Mark an engram as dream-verified after surviving counterfactual Thymic replay.
pub fn mark_dream_verified(id: &str, run_id: &str) -> Result<Option<Engram>> {
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams()?;
    let mut found = None;
    for eng in &mut all {
        if eng.id == id {
            eng.dream_verified = true;
            eng.dream_run_id = Some(run_id.to_string());
            eng.wins = eng.wins.saturating_add(1);
            eng.valence = calibrated_valence(eng.kind, eng.wins, eng.losses);
            eng.updated_at_unix = now_unix();
            found = Some(eng.clone());
            break;
        }
    }
    if found.is_some() {
        save_engrams_locked(&all)?;
    }
    Ok(found)
}

/// Remove all engrams whose provenance handle was expunged by `constant purge`
/// (AGENTS.md Invariant #9 — zero ghost memories after purge).
pub fn prune_engrams_for_handles(handles: &BTreeSet<String>) -> Result<usize> {
    if handles.is_empty() {
        return Ok(0);
    }
    let path = engrams_path()?;
    if !path.is_file() {
        return Ok(0);
    }
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams()?;
    let before = all.len();
    all.retain(|e| {
        e.provenance
            .as_ref()
            .is_none_or(|p| !handles.contains(&p.handle))
    });
    let removed = before.saturating_sub(all.len());
    if removed > 0 {
        save_engrams_locked(&all)?;
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// True-Name resolution & Live Shepardizing (<5ms, zero LLM)
// ---------------------------------------------------------------------------

/// Canonical repository root for hard A.T. Field scope isolation.
pub fn canonical_repo_root(start: &Path) -> PathBuf {
    let candidate = std::process::Command::new("git")
        .arg("-C")
        .arg(start)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .unwrap_or_else(|| start.to_path_buf());
    fs::canonicalize(&candidate).unwrap_or(candidate)
}

pub fn git_short_head(repo_root: &Path) -> Option<String> {
    let (_, commit) = render::git_head(Some(repo_root));
    commit
}

/// Normalize a raw path to a clean repo-relative slash path, returning `None`
/// if it escapes `repo_root` (including via symlinks pointing outside `repo_root`).
pub fn normalize_rel_path(raw: &str, cwd: &Path, repo_root: &Path) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';' | ')'));
    if trimmed.is_empty() || trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return None;
    }
    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let candidate = Path::new(trimmed);
    let abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        let from_repo = canon_root.join(candidate);
        if fs::symlink_metadata(&from_repo).is_ok() {
            from_repo
        } else {
            cwd.join(candidate)
        }
    };

    // If the path (or symlink) exists on disk, canonicalize MUST succeed and
    // stay strictly inside `canon_root` — NEVER fall back to accepting an
    // escaping or dangling symlink!
    let resolved = if fs::symlink_metadata(&abs).is_ok() {
        fs::canonicalize(&abs).ok()?
    } else {
        // Non-existent path: walk components forward, canonicalizing every
        // existing prefix before applying `..`, so symlinks cannot be bypassed.
        use std::path::Component;
        let mut cur = PathBuf::new();
        let mut has_root = false;
        for comp in abs.components() {
            match comp {
                Component::Prefix(p) => cur.push(p.as_os_str()),
                Component::RootDir => {
                    has_root = true;
                    cur.push(comp.as_os_str());
                }
                Component::CurDir => {}
                Component::ParentDir => match cur.components().next_back() {
                    Some(Component::Normal(_)) => {
                        cur.pop();
                    }
                    Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                    _ => {
                        if !has_root {
                            return None;
                        }
                    }
                },
                Component::Normal(seg) => {
                    cur.push(seg);
                    if let Ok(c) = fs::canonicalize(&cur) {
                        cur = c;
                    }
                }
            }
        }
        cur
    };

    let rel = resolved.strip_prefix(&canon_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

pub fn file_sha256(abs_path: &Path) -> Option<String> {
    let bytes = fs::read(abs_path).ok()?;
    Some(sha256::hex_bytes(&bytes))
}

/// Build a True-Name dependency snapshot for `rel_path` inside `repo_root`.
pub fn build_true_name_dep(
    repo_root: &Path,
    rel_path: &str,
    symbol_hint: Option<String>,
) -> Option<TrueNameDep> {
    let abs = repo_root.join(rel_path);
    let blob_sha256 = file_sha256(&abs)?;
    Some(TrueNameDep {
        file_path: rel_path.to_string(),
        blob_sha256,
        symbol_hint: symbol_hint.filter(|s| !s.trim().is_empty()),
        commit_sha: git_short_head(repo_root),
    })
}

/// Validate that a True-Name dependency path is strictly repo-relative and
/// resolves to a regular file inside `canon_root` (blocking `/etc/*`, `..`,
/// symlinks escaping the repo, and device files like `/dev/zero`).
pub(crate) fn resolve_contained_dep_path(canon_root: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('~') {
        return None;
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return None;
    }
    for comp in rel.components() {
        match comp {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
            _ => {}
        }
    }
    let candidate = canon_root.join(rel);
    let canon_target = fs::canonicalize(&candidate).ok()?;
    if !canon_target.starts_with(canon_root) {
        return None;
    }
    let meta = fs::metadata(&canon_target).ok()?;
    // Regular files only, capped at 16 MiB to prevent device/OOM DoS.
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return None;
    }
    Some(canon_target)
}

/// Live-evaluate an engram's True-Name dependencies against `repo_root`.
pub fn evaluate_engram_law(engram: &Engram, repo_root: &Path) -> LawStatus {
    if engram.status == LawStatus::Overruled {
        return LawStatus::Overruled;
    }
    if engram.deps.is_empty() {
        return LawStatus::GoodLaw;
    }

    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut any_distinguished = false;
    for dep in &engram.deps {
        let Some(abs) = resolve_contained_dep_path(&canon_root, &dep.file_path) else {
            return LawStatus::Overruled;
        };
        let Some(live_bytes) = fs::read(&abs).ok() else {
            return LawStatus::Overruled;
        };
        let live_sha = sha256::hex_bytes(&live_bytes);
        if live_sha == dep.blob_sha256 {
            continue;
        }
        // File changed — check whether the True-Name symbol still survives verbatim.
        if let Some(sym) = dep.symbol_hint.as_deref()
            && !sym.trim().is_empty()
        {
            let text = String::from_utf8_lossy(&live_bytes);
            if text.contains(sym) {
                any_distinguished = true;
                continue;
            }
        }
        return LawStatus::Overruled;
    }

    if any_distinguished {
        LawStatus::Distinguished
    } else {
        LawStatus::GoodLaw
    }
}

/// Shepardize every engram belonging to `repo_root`, persisting any status
/// transitions atomically.
pub fn shepardize_repo(repo_root: &Path) -> Result<ShepardizeSummary> {
    let canon = canonical_repo_root(repo_root);
    let canon_str = canon.to_string_lossy().to_string();
    let head = git_short_head(&canon).unwrap_or_else(|| "live-fs".to_string());

    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams()?;
    let mut summary = ShepardizeSummary {
        repo_root: canon_str.clone(),
        ..Default::default()
    };
    let ts = now_unix();
    let mut dirty = false;

    for eng in &mut all {
        if eng.repo_root != canon_str {
            continue;
        }
        summary.checked += 1;
        let next = evaluate_engram_law(eng, &canon);
        if next != eng.status {
            eng.status = next;
            if next == LawStatus::Overruled {
                eng.overruled_by = Some(format!("git:{head}"));
            }
            eng.updated_at_unix = ts;
            summary.changed += 1;
            dirty = true;
        }
        match eng.status {
            LawStatus::GoodLaw => summary.good_law += 1,
            LawStatus::Distinguished => summary.distinguished += 1,
            LawStatus::Overruled => summary.overruled += 1,
        }
    }

    if dirty {
        save_engrams_locked(&all)?;
    }
    Ok(summary)
}

/// Sub-5ms Just-in-Time Somatic Whisper lookup for a single touched path inside
/// `repo_root`. Enforces strict A.T. Field repo scoping, live Shepardizing,
/// session deduplication, and hard Frenzy/character budget caps.
pub fn shepardize_for_path(
    repo_root: &Path,
    rel_path: &str,
    already_whispered: &[String],
    budget_chars: usize,
) -> Result<ShepardizeHitBatch> {
    let canon = canonical_repo_root(repo_root);
    let canon_str = canon.to_string_lossy().to_string();
    let clean_rel = rel_path.trim().trim_start_matches("./");
    let head = git_short_head(&canon).unwrap_or_else(|| "live-fs".to_string());

    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams()?;
    let mut newly_overruled = 0usize;
    let mut newly_distinguished = 0usize;
    let mut dirty = false;
    let ts = now_unix();

    let mut candidates: Vec<Engram> = Vec::new();
    for eng in &mut all {
        if eng.repo_root != canon_str {
            continue;
        }
        let dep_match = eng.deps.iter().any(|d| d.file_path == clean_rel);
        let glob_match = eng
            .scope_glob
            .as_deref()
            .is_some_and(|g| simple_glob_match(g, clean_rel));
        if !dep_match && !glob_match {
            continue;
        }

        let next = evaluate_engram_law(eng, &canon);
        if next != eng.status {
            eng.status = next;
            if next == LawStatus::Overruled {
                eng.overruled_by = Some(format!("git:{head}"));
                newly_overruled += 1;
            } else if next == LawStatus::Distinguished {
                newly_distinguished += 1;
            }
            eng.updated_at_unix = ts;
            dirty = true;
        }

        if eng.status.is_active() && !already_whispered.iter().any(|id| id == &eng.id) {
            candidates.push(eng.clone());
        }
    }

    if dirty {
        save_engrams_locked(&all)?;
    }
    drop(_lock);

    // Auto-discover verified Git-tracked Cognitive Lockfile (`<repo>/.constant/chip.json`)
    // so teammates get ~13ms $0 PreToolUse whispers straight after `git pull` with zero
    // manual graft commands. Security boundary: repo-chip engrams MUST carry a real
    // in-repo True-Name file dependency matching the exact touched file (`dep_match`)
    // AND pass strict exact-hash `LawStatus::GoodLaw` verification (no wildcard
    // `deps: []` and no dummy-hash `Distinguished` symbol-hint spoofing).
    for mut chip_eng in crate::chip::load_verified_repo_chip_engrams(&canon) {
        if chip_eng.deps.is_empty() {
            continue;
        }
        let dep_match = chip_eng.deps.iter().any(|d| d.file_path == clean_rel);
        if !dep_match {
            continue;
        }
        let live = evaluate_engram_law(&chip_eng, &canon);
        if live != LawStatus::GoodLaw {
            continue;
        }
        chip_eng.status = live;
        if already_whispered.iter().any(|id| id == &chip_eng.id) {
            continue;
        }
        let already_in_local = candidates
            .iter()
            .any(|c| c.id == chip_eng.id || (c.kind == chip_eng.kind && c.summary == chip_eng.summary));
        if !already_in_local {
            candidates.push(chip_eng);
        }
    }

    // Rank highest-signal hits first: dream-verified > GoodLaw > Scar/Dissent > |valence|
    candidates.sort_by(|a, b| {
        b.dream_verified
            .cmp(&a.dream_verified)
            .then_with(|| (b.status == LawStatus::GoodLaw).cmp(&(a.status == LawStatus::GoodLaw)))
            .then_with(|| b.kind.whisper_priority().cmp(&a.kind.whisper_priority()))
            .then_with(|| {
                b.valence
                    .abs()
                    .partial_cmp(&a.valence.abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
    });
    candidates.truncate(MAX_WHISPERS_PER_TURN);

    let whisper_text = format_somatic_whispers(&candidates, clean_rel, budget_chars);
    Ok(ShepardizeHitBatch {
        repo_root: canon_str,
        path: clean_rel.to_string(),
        active_hits: candidates,
        newly_overruled,
        newly_distinguished,
        whisper_text,
    })
}

/// Format up to 2 somatic whispers strictly within `budget_chars`.
pub fn format_somatic_whispers(
    hits: &[Engram],
    rel_path: &str,
    budget_chars: usize,
) -> Option<String> {
    if hits.is_empty() {
        return None;
    }
    let cap = budget_chars.clamp(120, 600);
    let mut lines = Vec::new();
    for hit in hits.iter().take(MAX_WHISPERS_PER_TURN) {
        let tag = match hit.status {
            LawStatus::GoodLaw => hit.kind.label().to_string(),
            LawStatus::Distinguished => format!("{}:shifted", hit.kind.label()),
            LawStatus::Overruled => continue,
        };
        let verified = if hit.dream_verified { " verified" } else { "" };
        let ptr = hit
            .provenance
            .as_ref()
            .map(|p| format!(" ({}:ch{:02}:T{})", p.handle, p.chapter, p.turn))
            .unwrap_or_default();
        let dissent = hit
            .dissent_reason
            .as_deref()
            .map(|d| format!(" | avoided: {}", clip_clean(d, 70)))
            .unwrap_or_default();
        let line = format!(
            "[constant:{tag}{verified} {rel_path}] {}{dissent}{ptr}",
            clip_clean(&hit.summary, 150)
        );
        lines.push(line);
    }
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join("\n");
    if joined.chars().count() <= cap {
        Some(joined)
    } else {
        let mut clipped: String = joined.chars().take(cap.saturating_sub(1)).collect();
        clipped.push('\u{2026}');
        Some(clipped)
    }
}

/// Return top `GOOD_LAW` / `DISTINGUISHED` engrams for a repository (used by
/// compaction shield & chip export).
pub fn active_engrams_for_repo(repo_root: &Path, limit: usize) -> Vec<Engram> {
    let canon = canonical_repo_root(repo_root);
    let canon_str = canon.to_string_lossy().to_string();
    let Ok(all) = load_engrams() else {
        return Vec::new();
    };
    let mut hits: Vec<Engram> = all
        .into_iter()
        .filter(|e| e.repo_root == canon_str && evaluate_engram_law(e, &canon).is_active())
        .collect();
    hits.sort_by(|a, b| {
        b.dream_verified
            .cmp(&a.dream_verified)
            .then_with(|| b.kind.whisper_priority().cmp(&a.kind.whisper_priority()))
            .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
    });
    hits.truncate(limit);
    hits
}

// ---------------------------------------------------------------------------
// Zero-LLM Mechanical Scar Harvester (Gate-0 validated 3-pattern extractor)
// ---------------------------------------------------------------------------

/// Deterministically extract True-Name `Scar` and `Dissent` engrams from a
/// sealed Dry Master with **zero LLM calls** (`<15ms`).
///
/// Captures three high-precision patterns while emitting **0 engrams** on clean
/// zero-error happy-path sessions (negative control invariant):
/// 1. **Resolved failure arc:** tool failure referencing or following edited
///    file `F` -> subsequent edit to `F` -> passing verifier run (`Scar` + `Dissent`).
/// 2. **Repeated failure trap:** >= 2 failures referencing/following file `F` in
///    the same session (`Scar`).
/// 3. **User-corrected rejection:** explicit negative constraint turn (`don't`,
///    `never`, `revert`, `stop touching`, `wrong`) right after an edit to `F` (`Dissent`).
pub fn harvest_engrams_from_session(
    session: &UniversalSession,
    handle: &str,
    chapter: u32,
    source_sha256: Option<&str>,
    cwd_override: Option<&Path>,
) -> Result<HarvestReport> {
    let cwd = cwd_override
        .map(Path::to_path_buf)
        .or_else(|| session.metadata.cwd.clone())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let repo_root = canonical_repo_root(&cwd);
    let repo_str = repo_root.to_string_lossy().to_string();

    let mut report = HarvestReport {
        sessions_scanned: 1,
        ..Default::default()
    };

    #[derive(Clone)]
    struct PendingError {
        turn: usize,
        cmd_family: String,
        summary: String,
        files: Vec<String>,
        symbol: Option<String>,
        edited_after: bool,
    }

    let mut turn_num = 0usize;
    let mut call_map: HashMap<String, (String, Value)> = HashMap::new();
    let mut recent_edited_files: Vec<String> = Vec::new();
    let mut active_errors: BTreeMap<String, PendingError> = BTreeMap::new();
    let mut file_error_counts: HashMap<String, (usize, usize, String, Option<String>)> =
        HashMap::new();
    let mut harvested: Vec<Engram> = Vec::new();
    let ts = now_unix();

    for ev in &session.events {
        match ev {
            SessionEvent::Message(msg) => {
                turn_num += 1;
                let text = msg
                    .blocks
                    .iter()
                    .filter_map(|b| b.text.as_deref())
                    .collect::<Vec<_>>()
                    .join("\n");
                // Pattern 3: Explicit user rejection right after editing files
                if msg.role == "user"
                    && turn_num > 1
                    && !recent_edited_files.is_empty()
                    && is_user_rejection(&text)
                {
                    let deps: Vec<TrueNameDep> = recent_edited_files
                        .iter()
                        .take(3)
                        .filter_map(|f| build_true_name_dep(&repo_root, f, None))
                        .collect();
                    if !deps.is_empty() {
                        let summary = format!("User rejected edit: {}", clip_clean(&text, 170));
                        let id = mint_engram_id(&repo_str, EngramKind::Dissent, &summary, &deps);
                        harvested.push(Engram {
                            schema: ENGRAM_SCHEMA.to_string(),
                            id,
                            kind: EngramKind::Dissent,
                            repo_root: repo_str.clone(),
                            scope_glob: None,
                            summary,
                            dissent_reason: Some(format!(
                                "reverted/rejected after touching {}",
                                deps.iter()
                                    .map(|d| d.file_path.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )),
                            valence: -0.65,
                            wins: 0,
                            losses: 1,
                            deps,
                            provenance: Some(EngramProvenance {
                                handle: handle.to_string(),
                                chapter,
                                turn: turn_num,
                                source_sha256: source_sha256.map(str::to_string),
                            }),
                            status: LawStatus::GoodLaw,
                            overruled_by: None,
                            dream_verified: false,
                            dream_run_id: None,
                            created_at_unix: ts,
                            updated_at_unix: ts,
                        });
                    }
                    recent_edited_files.clear();
                } else if msg.role == "user" && turn_num > 1 {
                    // Clear stale edited-file attribution across user turn boundaries
                    // so an unrelated earlier edit never gets blamed for later commands (F-015).
                    recent_edited_files.clear();
                }
            }
            SessionEvent::ToolCall(tc) => {
                call_map.insert(tc.call_id.clone(), (tc.name.clone(), tc.arguments.clone()));
                if is_mutating_tool_name(&tc.name) {
                    let paths = extract_paths_from_tool(&tc.name, &tc.arguments, &cwd, &repo_root);
                    for p in paths {
                        if !recent_edited_files.contains(&p) {
                            recent_edited_files.push(p.clone());
                            if recent_edited_files.len() > 4 {
                                recent_edited_files.remove(0);
                            }
                        }
                        for pending in active_errors.values_mut() {
                            if !pending.files.contains(&p) {
                                pending.files.push(p.clone());
                            }
                            pending.edited_after = true;
                        }
                    }
                }
            }
            SessionEvent::ToolResult(tr) => {
                let out_text = match &tr.output {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let (name, args) = call_map
                    .get(&tr.call_id)
                    .cloned()
                    .unwrap_or_else(|| ("tool".to_string(), Value::Null));
                // Filter out editor/read/MCP tool typos (`edit_file target content
                // not found`, `read_file file does not exist`, `call_mcp_tool`) —
                // ONLY harvest real shell/build/test/verifier failures as Scars (F-015a).
                if !is_scar_eligible_tool(&name) {
                    continue;
                }
                let fam = command_family(&name, &args);
                let is_err = tr.is_error || looks_like_failure_output(&out_text);

                if is_err {
                    let mut cited = extract_paths_from_error(&out_text, &cwd, &repo_root);
                    for f in &recent_edited_files {
                        if !cited.contains(f) {
                            cited.push(f.clone());
                        }
                    }
                    let err_summary = first_meaningful_error_line(&out_text, &repo_root);
                    let sym = extract_symbol_hint(&out_text);
                    for f in &cited {
                        let entry = file_error_counts.entry(f.clone()).or_insert_with(|| {
                            (0, turn_num.max(1), err_summary.clone(), sym.clone())
                        });
                        entry.0 += 1;
                        entry.1 = turn_num.max(1);
                        if entry.3.is_none() {
                            entry.3 = sym.clone();
                        }
                    }
                    active_errors.insert(
                        fam.clone(),
                        PendingError {
                            turn: turn_num.max(1),
                            cmd_family: fam,
                            summary: err_summary,
                            files: cited,
                            symbol: sym,
                            edited_after: false,
                        },
                    );
                } else if let Some(pending) = active_errors.get(&fam).cloned()
                    && pending.edited_after
                    && !pending.files.is_empty()
                {
                    // Pattern 1: Resolved failure arc (error -> edit -> passing verifier)
                    active_errors.remove(&fam);
                    recent_edited_files.clear();
                    let deps: Vec<TrueNameDep> = pending
                        .files
                        .iter()
                        .take(3)
                        .filter_map(|f| build_true_name_dep(&repo_root, f, pending.symbol.clone()))
                        .collect();
                    if !deps.is_empty() {
                        let summary = format!(
                            "{} failed ({}) before fix landed",
                            pending.cmd_family,
                            clip_clean(&pending.summary, 140)
                        );
                        let id = mint_engram_id(&repo_str, EngramKind::Scar, &summary, &deps);
                        harvested.push(Engram {
                            schema: ENGRAM_SCHEMA.to_string(),
                            id,
                            kind: EngramKind::Scar,
                            repo_root: repo_str.clone(),
                            scope_glob: None,
                            summary,
                            dissent_reason: Some(format!(
                                "initial edit broke {}; verified clean after revision",
                                pending.cmd_family
                            )),
                            valence: calibrated_valence(EngramKind::Scar, 1, 1),
                            wins: 1,
                            losses: 1,
                            deps,
                            provenance: Some(EngramProvenance {
                                handle: handle.to_string(),
                                chapter,
                                turn: pending.turn,
                                source_sha256: source_sha256.map(str::to_string),
                            }),
                            status: LawStatus::GoodLaw,
                            overruled_by: None,
                            dream_verified: false,
                            dream_run_id: None,
                            created_at_unix: ts,
                            updated_at_unix: ts,
                        });
                    }
                }
            }
            SessionEvent::Reasoning(_) => {}
        }
    }

    // Pattern 2: Repeated failure trap (>= 2 errors touching same file in one session)
    for (file, (count, err_turn, err_summary, sym)) in file_error_counts {
        if count < 2 {
            continue;
        }
        let already_captured = harvested
            .iter()
            .any(|e| e.deps.iter().any(|d| d.file_path == file));
        if already_captured {
            continue;
        }
        if let Some(dep) = build_true_name_dep(&repo_root, &file, sym) {
            let summary = format!(
                "Repeated failure ({count}x) touching {file}: {}",
                clip_clean(&err_summary, 140)
            );
            let deps = vec![dep];
            let id = mint_engram_id(&repo_str, EngramKind::Scar, &summary, &deps);
            harvested.push(Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id,
                kind: EngramKind::Scar,
                repo_root: repo_str.clone(),
                scope_glob: None,
                summary,
                dissent_reason: Some(format!(
                    "failed {count}x consecutively in {handle}; verify before repeating"
                )),
                valence: calibrated_valence(EngramKind::Scar, 0, count as u32),
                wins: 0,
                losses: count as u32,
                deps,
                provenance: Some(EngramProvenance {
                    handle: handle.to_string(),
                    chapter,
                    turn: err_turn,
                    source_sha256: source_sha256.map(str::to_string),
                }),
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: ts,
                updated_at_unix: ts,
            });
        }
    }

    for eng in harvested {
        let (saved, created) = upsert_engram(eng)?;
        if created {
            report.engrams_minted += 1;
            report.minted_ids.push(saved.id);
        } else {
            report.engrams_reinforced += 1;
        }
    }

    Ok(report)
}

/// Harvest mechanical scars across archived Dry Master snapshots in
/// `~/.constant/snapshots/` (up to `limit` newest volumes).
pub fn harvest_archived_snapshots(
    repo_filter: Option<&Path>,
    limit: usize,
) -> Result<HarvestReport> {
    let snapshots_dir = constant_home()?.join("snapshots");
    if !snapshots_dir.is_dir() {
        return Ok(HarvestReport::default());
    }
    let filter_canon = repo_filter.map(canonical_repo_root);
    let mut files = Vec::new();
    collect_json_files(&snapshots_dir, &mut files);
    files.sort_by_key(|p| {
        std::cmp::Reverse(
            fs::metadata(p)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH),
        )
    });
    if limit > 0 {
        files.truncate(limit);
    }

    let mut total = HarvestReport::default();
    for path in files {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(session) = serde_json::from_str::<UniversalSession>(&raw) else {
            continue;
        };
        if let Some(ref want) = filter_canon {
            let Some(scwd) = session.metadata.cwd.as_deref() else {
                continue;
            };
            if canonical_repo_root(scwd) != *want {
                continue;
            }
        }
        let meta = alembic::dry_record_meta(&session);
        let sha = meta.as_ref().and_then(|m| m.source_sha256.clone());
        let handle = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot")
            .to_string();
        let chapter = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|f| f.strip_prefix("ch"))
            .and_then(|rest| rest.split('-').next())
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(1);

        let r = harvest_engrams_from_session(&session, &handle, chapter, sha.as_deref(), None)?;
        total.sessions_scanned += r.sessions_scanned;
        total.engrams_minted += r.engrams_minted;
        total.engrams_reinforced += r.engrams_reinforced;
        total.minted_ids.extend(r.minted_ids);
    }
    Ok(total)
}

fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_json_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(p);
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers (parsing, valence calibration, glob matching)
// ---------------------------------------------------------------------------

pub fn calibrated_valence(kind: EngramKind, wins: u32, losses: u32) -> f32 {
    let total = (wins + losses).max(1) as f32;
    let raw = match kind {
        EngramKind::Scar => -((0.5 + (losses as f32) / (total + 1.0)).min(1.0)),
        EngramKind::Dissent => -((0.45 + (losses as f32) / (total + 2.0)).min(0.95)),
        EngramKind::Prior | EngramKind::Reflex => (0.5 + (wins as f32) / (total + 1.0)).min(1.0),
    };
    (raw * 100.0).round() / 100.0
}

pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let pat = pattern.trim().replace('\\', "/");
    let pat = pat.trim_start_matches("./");
    let target = text.trim().replace('\\', "/");
    let target = target.trim_start_matches("./");
    if pat.is_empty() {
        return false;
    }
    if pat == "**" {
        return true;
    }
    if pat == "*" {
        return !target.contains('/');
    }
    let pat_lower;
    let target_lower;
    let (p_str, t_str) = if cfg!(target_os = "macos") {
        pat_lower = pat.to_ascii_lowercase();
        target_lower = target.to_ascii_lowercase();
        (pat_lower.as_str(), target_lower.as_str())
    } else {
        (pat, target)
    };
    if let Some(prefix) = p_str.strip_suffix("/**") {
        return t_str == prefix || t_str.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = p_str.strip_suffix("/*") {
        return t_str
            .strip_prefix(&format!("{prefix}/"))
            .is_some_and(|rest| !rest.contains('/'));
    }
    if !p_str.contains('*') {
        return t_str == p_str || t_str.starts_with(&format!("{p_str}/"));
    }
    let p_segs: Vec<&str> = p_str.split('/').collect();
    let t_segs: Vec<&str> = t_str.split('/').collect();
    glob_match_segments(&p_segs, &t_segs)
}

fn glob_match_segments(pat: &[&str], target: &[&str]) -> bool {
    match (pat.first(), target.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            glob_match_segments(&pat[1..], target)
                || (!target.is_empty() && glob_match_segments(pat, &target[1..]))
        }
        (Some(p), Some(t)) => {
            glob_match_single_segment(p, t) && glob_match_segments(&pat[1..], &target[1..])
        }
        _ => false,
    }
}

fn glob_match_single_segment(pat: &str, text: &str) -> bool {
    if pat == "*" {
        return true;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == text;
    }
    let mut cursor = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(rest) = cursor.strip_prefix(part) else {
                return false;
            };
            cursor = rest;
        } else if idx == parts.len() - 1 {
            return cursor.ends_with(part);
        } else if let Some(pos) = cursor.find(part) {
            cursor = &cursor[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

fn is_mutating_tool_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "edit"
            | "write"
            | "multiedit"
            | "notebookedit"
            | "apply_patch"
            | "patch"
            | "edit_file"
            | "write_file"
            | "replace_file_content"
            | "multi_replace_file_content"
    )
}

fn extract_paths_from_tool(
    name: &str,
    args: &Value,
    cwd: &Path,
    repo_root: &Path,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if let Some(rel) = normalize_rel_path(raw, cwd, repo_root)
            && !out.contains(&rel)
        {
            out.push(rel);
        }
    };
    if let Some(obj) = args.as_object() {
        for key in [
            "file_path",
            "path",
            "Path",
            "target_file",
            "TargetFile",
            "filePath",
        ] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                push(s);
            }
        }
        if name.eq_ignore_ascii_case("apply_patch") || name.eq_ignore_ascii_case("patch") {
            for key in ["input", "patch", "raw", "diff"] {
                if let Some(s) = obj.get(key).and_then(Value::as_str) {
                    for line in s.lines() {
                        let t = line.trim();
                        for prefix in [
                            "*** Update File:",
                            "*** Add File:",
                            "*** Delete File:",
                            "+++ b/",
                        ] {
                            if let Some(rest) = t.strip_prefix(prefix) {
                                push(rest.trim());
                            }
                        }
                    }
                }
            }
        }
    } else if let Some(raw) = args.as_str() {
        for line in raw.lines() {
            let t = line.trim();
            for prefix in ["*** Update File:", "*** Add File:", "*** Delete File:"] {
                if let Some(rest) = t.strip_prefix(prefix) {
                    push(rest.trim());
                }
            }
        }
    }
    out
}

fn extract_paths_from_error(text: &str, cwd: &Path, repo_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | ';' | ':'
            )
        });
        let candidate = cleaned.split(':').next().unwrap_or(cleaned);
        if candidate.contains('/')
            && candidate.contains('.')
            && !candidate.starts_with("http")
            && let Some(rel) = normalize_rel_path(candidate, cwd, repo_root)
            && repo_root.join(&rel).is_file()
            && !out.contains(&rel)
        {
            out.push(rel);
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

fn extract_symbol_hint(text: &str) -> Option<String> {
    for line in text.lines().take(30) {
        let trimmed = line.trim();
        for marker in ["fn ", "def ", "function ", "struct ", "class "] {
            if let Some(pos) = trimmed.find(marker) {
                let rest = &trimmed[pos + marker.len()..];
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ident.len() >= 3 {
                    return Some(ident);
                }
            }
        }
    }
    None
}

/// Only shell / verifier execution tools should produce permanent Scars —
/// transient editor/read/MCP typos (`edit_file` target-not-found, `read_file`
/// ENOENT, `call_mcp_tool`) are mechanical friction, never codebase invariants (F-015a).
fn is_scar_eligible_tool(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "bash" | "shell" | "exec_command" | "run_command" | "shell_command" | "terminal"
    )
}

fn command_family(name: &str, args: &Value) -> String {
    let low = name.to_ascii_lowercase();
    if low.contains("bash")
        || low.contains("shell")
        || low.contains("exec")
        || low.contains("command")
    {
        let cmd = args
            .as_object()
            .and_then(|m| {
                m.get("command")
                    .or_else(|| m.get("cmd"))
                    .or_else(|| m.get("CommandLine"))
            })
            .and_then(Value::as_str)
            .or_else(|| args.as_str())
            .unwrap_or("");
        // Strip leading `cd <dir> &&` / `cd <dir>;` chains and env assignments so
        // local absolute paths (`/Users/...`, `/var/folders/...`) NEVER leak into
        // scar summaries or git-committed `.constant/chip.json` (F-015b).
        let mut active = cmd.trim();
        for seg in cmd.split("&&").flat_map(|s| s.split(';')) {
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                continue;
            }
            let first = trimmed.split_whitespace().next().unwrap_or("");
            if first == "cd" || first == "export" || first == "set" {
                continue;
            }
            active = trimmed;
            break;
        }
        let mut clean_tokens: Vec<String> = Vec::new();
        for raw_tok in active.split_whitespace() {
            // Skip `VAR=val` env prefixes before the executable name.
            if clean_tokens.is_empty()
                && raw_tok.contains('=')
                && !raw_tok.starts_with('-')
                && !raw_tok.starts_with('/')
            {
                continue;
            }
            // Strip directory prefix from executables (`/usr/bin/cargo` -> `cargo`),
            // and never emit raw absolute/local filesystem paths in sub-arguments!
            if clean_tokens.is_empty() {
                let exe = Path::new(raw_tok)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(raw_tok);
                if !exe.is_empty() {
                    clean_tokens.push(exe.to_string());
                }
            } else {
                if raw_tok.contains('/') || raw_tok.contains('\\') || raw_tok.starts_with('~') {
                    break;
                }
                clean_tokens.push(raw_tok.to_string());
                if clean_tokens.len() >= 2 {
                    break;
                }
            }
        }
        if !clean_tokens.is_empty() {
            return clean_tokens.join(" ");
        }
    }
    low
}

fn looks_like_failure_output(text: &str) -> bool {
    let head: String = text.chars().take(600).collect();
    let low = head.to_ascii_lowercase();
    if low.contains("exit code: 0")
        || low.contains("exit code 0")
        || low.contains("test result: ok")
    {
        return false;
    }
    head.contains("error[E")
        || head.contains("FAILED")
        || head.contains("panicked at")
        || head.contains("Traceback (most recent call last)")
        || low.contains("exit code: 1")
        || low.contains("exit code 1")
        || low.contains("assertion failed")
}

fn scrub_local_paths(text: &str, repo_root: &Path) -> String {
    let mut out = text.to_string();
    let repo_s = repo_root.to_string_lossy();
    if !repo_s.is_empty() && repo_s != "/" {
        out = out.replace(&format!("{repo_s}/"), "");
        out = out.replace(repo_s.as_ref(), "<repo>");
    }
    if let Ok(canon) = fs::canonicalize(repo_root) {
        let cs = canon.to_string_lossy();
        if !cs.is_empty() && cs != "/" && cs != repo_s {
            out = out.replace(&format!("{cs}/"), "");
            out = out.replace(cs.as_ref(), "<repo>");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let hs = home.to_string_lossy();
        if !hs.is_empty() && hs != "/" {
            out = out.replace(&format!("{hs}/"), "~/");
            out = out.replace(hs.as_ref(), "~");
        }
        if let Ok(ch) = fs::canonicalize(&home) {
            let chs = ch.to_string_lossy();
            if !chs.is_empty() && chs != "/" && chs != hs {
                out = out.replace(&format!("{chs}/"), "~/");
                out = out.replace(chs.as_ref(), "~");
            }
        }
    }
    out
}

fn first_meaningful_error_line(text: &str, repo_root: &Path) -> String {
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if low.contains("error")
            || low.contains("fail")
            || low.contains("panic")
            || low.contains("assert")
            || low.contains("exception")
        {
            return clip_clean(&scrub_local_paths(t, repo_root), 160);
        }
    }
    let first = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("tool error");
    clip_clean(&scrub_local_paths(first, repo_root), 160)
}

fn is_user_rejection(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if !render::is_constraint_turn(2, "user", text) {
        return false;
    }
    [
        "don't ",
        "do not ",
        "never ",
        "revert",
        "stop touching",
        "undo that",
        "wrong approach",
        "don't touch",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn clip_clean(s: &str, max: usize) -> String {
    let stripped: String = s
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let single = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max {
        single
    } else {
        let mut out: String = single.chars().take(max.saturating_sub(1)).collect();
        out.push('\u{2026}');
        out
    }
}

// ---------------------------------------------------------------------------
// CLI: `constant engrams [list|add|overrule|shepardize|harvest]`
// ---------------------------------------------------------------------------

pub fn run_engrams(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_engrams_help();
        return Ok(());
    }

    let (sub, args) = match rest.first().map(String::as_str) {
        Some("list" | "add" | "overrule" | "shepardize" | "harvest") => {
            (rest[0].as_str(), &rest[1..])
        }
        _ => ("list", rest),
    };

    match sub {
        "list" => cli_list(args),
        "add" => cli_add(args),
        "overrule" => cli_overrule(args),
        "shepardize" => cli_shepardize(args),
        "harvest" => cli_harvest(args),
        other => bail!("unknown engrams subcommand `{other}`"),
    }
}

fn cli_list(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut status_filter: Option<LawStatus> = None;
    let mut all_repos = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--status" => {
                let raw = req_val(args, i, "--status")?;
                if !raw.eq_ignore_ascii_case("all") {
                    status_filter = Some(LawStatus::parse(&raw)?);
                }
                i += 2;
            }
            "--all-repos" => {
                all_repos = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams list`"),
        }
    }

    let target_repo = if all_repos {
        None
    } else {
        let base = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        Some(canonical_repo_root(&base).to_string_lossy().to_string())
    };

    let engrams: Vec<Engram> = load_engrams()?
        .into_iter()
        .filter(|e| target_repo.as_ref().is_none_or(|r| &e.repo_root == r))
        .filter(|e| status_filter.is_none_or(|st| e.status == st))
        .collect();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "count": engrams.len(),
                "engrams": engrams,
            }))?
        );
    } else if engrams.is_empty() {
        println!("no engrams recorded for this scope.");
    } else {
        for e in &engrams {
            let deps = e
                .deps
                .iter()
                .map(|d| d.file_path.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let verified = if e.dream_verified { " [verified]" } else { "" };
            println!(
                "{}  {:<8}  {:<13}{}  {:+.2}  {}  {}",
                e.id,
                e.kind.label(),
                e.status.label(),
                verified,
                e.valence,
                if deps.is_empty() { "-" } else { &deps },
                e.summary
            );
        }
    }
    Ok(())
}

fn cli_add(args: &[String]) -> Result<()> {
    let mut kind = EngramKind::Scar;
    let mut summary: Option<String> = None;
    let mut dissent: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut symbol: Option<String> = None;
    let mut scope_glob: Option<String> = None;
    let mut repo: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--kind" => {
                kind = EngramKind::parse(&req_val(args, i, "--kind")?)?;
                i += 2;
            }
            "--summary" => {
                summary = Some(req_val(args, i, "--summary")?);
                i += 2;
            }
            "--dissent" => {
                dissent = Some(req_val(args, i, "--dissent")?);
                i += 2;
            }
            "--file" => {
                for p in req_val(args, i, "--file")?.split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        files.push(t.to_string());
                    }
                }
                i += 2;
            }
            "--symbol" => {
                symbol = Some(req_val(args, i, "--symbol")?);
                i += 2;
            }
            "--scope" => {
                scope_glob = Some(req_val(args, i, "--scope")?);
                i += 2;
            }
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams add`"),
        }
    }

    let summary = summary
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("`constant engrams add` requires --summary TEXT")?;
    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = canonical_repo_root(&cwd);
    let repo_str = repo_root.to_string_lossy().to_string();

    let mut deps = Vec::new();
    for raw_f in &files {
        let rel = normalize_rel_path(raw_f, &cwd, &repo_root)
            .with_context(|| format!("file `{raw_f}` escapes repository root"))?;
        let dep = build_true_name_dep(&repo_root, &rel, symbol.clone())
            .with_context(|| format!("could not hash True-Name dependency `{rel}` on disk"))?;
        deps.push(dep);
    }

    let ts = now_unix();
    let (wins, losses) = match kind {
        EngramKind::Scar | EngramKind::Dissent => (0, 1),
        EngramKind::Prior | EngramKind::Reflex => (1, 0),
    };
    let id = mint_engram_id(&repo_str, kind, &summary, &deps);
    let (saved, created) = upsert_engram(Engram {
        schema: ENGRAM_SCHEMA.to_string(),
        id,
        kind,
        repo_root: repo_str,
        scope_glob,
        summary,
        dissent_reason: dissent,
        valence: calibrated_valence(kind, wins, losses),
        wins,
        losses,
        deps,
        provenance: None,
        status: LawStatus::GoodLaw,
        overruled_by: None,
        dream_verified: false,
        dream_run_id: None,
        created_at_unix: ts,
        updated_at_unix: ts,
    })?;
    let _ = crate::index::sync_index(false);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "created": created,
                "engram": saved,
            }))?
        );
    } else {
        println!(
            "{} {} ({}) [{}]",
            if created { "recorded" } else { "reinforced" },
            saved.id,
            saved.kind.label(),
            saved.status.label()
        );
    }
    Ok(())
}

fn cli_overrule(args: &[String]) -> Result<()> {
    let mut id: Option<String> = None;
    let mut reason = "manual".to_string();
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => {
                reason = req_val(args, i, "--reason")?;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && id.is_none() => {
                id = Some(other.to_string());
                i += 1;
            }
            other => bail!("unknown argument `{other}` for `constant engrams overrule`"),
        }
    }
    let id = id.context("`constant engrams overrule` requires <ENGRAM_ID>")?;
    let updated = overrule_engram(&id, &reason)?;
    let _ = crate::index::sync_index(false);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "engram": updated,
            }))?
        );
    } else {
        println!(
            "overruled {} ({})",
            updated.id,
            updated.overruled_by.as_deref().unwrap_or("manual")
        );
    }
    Ok(())
}

fn cli_shepardize(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut path_arg: Option<String> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--path" => {
                path_arg = Some(req_val(args, i, "--path")?);
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams shepardize`"),
        }
    }
    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = canonical_repo_root(&cwd);

    if let Some(raw_p) = path_arg {
        let rel = normalize_rel_path(&raw_p, &cwd, &repo_root).unwrap_or(raw_p);
        let batch = shepardize_for_path(&repo_root, &rel, &[], DEFAULT_WHISPER_BUDGET_CHARS)?;
        let _ = crate::index::sync_index(false);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&batch)?);
        } else if let Some(w) = &batch.whisper_text {
            println!("{w}");
        } else {
            println!(
                "no active engrams for {} (newly overruled: {})",
                batch.path, batch.newly_overruled
            );
        }
    } else {
        let summary = shepardize_repo(&repo_root)?;
        let _ = crate::index::sync_index(false);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            println!(
                "shepardized {} engrams: {} good_law · {} distinguished · {} overruled ({} changed)",
                summary.checked,
                summary.good_law,
                summary.distinguished,
                summary.overruled,
                summary.changed
            );
        }
    }
    Ok(())
}

fn cli_harvest(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut limit = 50usize;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--limit" => {
                limit = req_val(args, i, "--limit")?.parse()?;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams harvest`"),
        }
    }
    let report = harvest_archived_snapshots(repo.as_deref(), limit)?;
    let _ = crate::index::sync_index(false);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "scanned {} snapshots -> minted {} engrams ({} reinforced)",
            report.sessions_scanned, report.engrams_minted, report.engrams_reinforced
        );
    }
    Ok(())
}

fn req_val(args: &[String], i: usize, flag: &str) -> Result<String> {
    args.get(i + 1)
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}

fn print_engrams_help() {
    println!(
        "constant engrams — True-Name Shepardized scars, dissents, priors, and reflexes

USAGE
    constant engrams [list] [--repo PATH] [--status good_law|distinguished|overruled|all] [--all-repos] [--json]
    constant engrams add --kind scar|dissent|prior|reflex --summary TEXT [--dissent TEXT] [--file PATH[,...]] [--symbol NAME] [--scope GLOB] [--json]
    constant engrams overrule <ENGRAM_ID> [--reason TEXT] [--json]
    constant engrams shepardize [--repo PATH] [--path REL_PATH] [--json]
    constant engrams harvest [--repo PATH] [--limit N] [--json]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alembic::ir::{ContentBlock, MessageEvent, ToolCallEvent, ToolResultEvent};

    fn with_isolated_home<F: FnOnce(&Path, &Path)>(f: F) {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!(
            "constant-engram-test-{}-{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let home = root.join("home");
        let repo = root.join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        let prev = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }
        f(&home, &repo);
        unsafe {
            match prev {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    fn msg(role: &str, text: &str) -> SessionEvent {
        SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: role.to_string(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", text)],
            metadata: BTreeMap::new(),
        })
    }

    #[test]
    fn negative_control_clean_session_emits_zero_engrams() {
        with_isolated_home(|_, repo| {
            fs::write(repo.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
            let mut s = UniversalSession::new("clean".into());
            s.metadata.cwd = Some(repo.to_path_buf());
            s.events = vec![
                msg("user", "Add helper function ok()"),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    name: "Edit".into(),
                    timestamp: None,
                    arguments: json!({"file_path": "src/lib.rs"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    output: json!("ok"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    name: "Bash".into(),
                    timestamp: None,
                    arguments: json!({"command": "cargo test"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    output: json!("test result: ok. 5 passed"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
            ];
            let report = harvest_engrams_from_session(&s, "clean-01", 1, None, Some(repo)).unwrap();
            assert_eq!(report.engrams_minted, 0);
            assert!(load_engrams().unwrap().is_empty());
        });
    }

    #[test]
    fn resolved_arc_shepardizing_and_overruling_cascade() {
        with_isolated_home(|_, repo| {
            let file = repo.join("src/retry.rs");
            fs::write(
                &file,
                "pub fn retry_post() {\n    // original implementation\n}\n",
            )
            .unwrap();

            let mut s = UniversalSession::new("scar-arc".into());
            s.metadata.cwd = Some(repo.to_path_buf());
            s.events = vec![
                msg("user", "Fix POST retry idempotency"),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    name: "Edit".into(),
                    timestamp: None,
                    arguments: json!({"file_path": "src/retry.rs"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    output: json!("updated"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    name: "Bash".into(),
                    timestamp: None,
                    arguments: json!({"command": "cargo test"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    output: json!("error: fn retry_post panicked at src/retry.rs:2 with token sk-ant-api03-SECRET123456789012345678901234"),
                    is_error: true,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c3".into(),
                    name: "Edit".into(),
                    timestamp: None,
                    arguments: json!({"file_path": "src/retry.rs"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c3".into(),
                    output: json!("fixed"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c4".into(),
                    name: "Bash".into(),
                    timestamp: None,
                    arguments: json!({"command": "cargo test"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c4".into(),
                    output: json!("test result: ok. 12 passed"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
            ];

            let report = harvest_engrams_from_session(&s, "cobalt-37", 2, None, Some(repo)).unwrap();
            assert_eq!(report.engrams_minted, 1);

            // Secret redaction check (Invariant #4)
            let loaded = load_engrams().unwrap();
            assert!(!loaded[0].summary.contains("SECRET1234567890"));
            assert_eq!(loaded[0].deps[0].symbol_hint.as_deref(), Some("retry_post"));

            // 1. Exact hash -> GOOD_LAW whisper fires
            let hit1 = shepardize_for_path(repo, "src/retry.rs", &[], 320).unwrap();
            assert_eq!(hit1.active_hits.len(), 1);
            assert_eq!(hit1.active_hits[0].status, LawStatus::GoodLaw);
            assert!(hit1.whisper_text.as_deref().unwrap().contains("cobalt-37:ch02"));

            // 2. Session deduplication -> already whispered ID stays silent
            let dedup = shepardize_for_path(
                repo,
                "src/retry.rs",
                &[hit1.active_hits[0].id.clone()],
                320,
            )
            .unwrap();
            assert!(dedup.whisper_text.is_none());

            // 3. Minor edit preserving symbol -> DISTINGUISHED (still active)
            fs::write(
                &file,
                "pub fn retry_post() {\n    // updated comment\n}\n",
            )
            .unwrap();
            let hit2 = shepardize_for_path(repo, "src/retry.rs", &[], 320).unwrap();
            assert_eq!(hit2.active_hits.len(), 1);
            assert_eq!(hit2.active_hits[0].status, LawStatus::Distinguished);

            // 4. Complete rewrite removing symbol -> OVERRULED (silenced, zero ghost-limbs!)
            fs::write(&file, "pub fn completely_new_handler() {}\n").unwrap();
            let hit3 = shepardize_for_path(repo, "src/retry.rs", &[], 320).unwrap();
            assert!(hit3.active_hits.is_empty());
            assert!(hit3.whisper_text.is_none());
            assert_eq!(hit3.newly_overruled, 1);

            // 5. Purge handle removes engram cleanly (Invariant #9)
            let mut handles = BTreeSet::new();
            handles.insert("cobalt-37".to_string());
            assert_eq!(prune_engrams_for_handles(&handles).unwrap(), 1);
            assert!(load_engrams().unwrap().is_empty());
        });
    }

    #[test]
    fn at_field_prevents_cross_repo_leakage() {
        with_isolated_home(|home, repo_a| {
            let repo_b = home.parent().unwrap().join("repo_b");
            fs::create_dir_all(repo_b.join("src")).unwrap();
            fs::write(repo_a.join("src/auth.rs"), "pub fn check() {}\n").unwrap();
            fs::write(repo_b.join("src/auth.rs"), "pub fn check() {}\n").unwrap();

            let canon_a = canonical_repo_root(repo_a);
            let dep = build_true_name_dep(&canon_a, "src/auth.rs", Some("check".into())).unwrap();
            upsert_engram(Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id: String::new(),
                kind: EngramKind::Scar,
                repo_root: canon_a.to_string_lossy().to_string(),
                scope_glob: None,
                summary: "Repo A secret auth trap".into(),
                dissent_reason: None,
                valence: -0.9,
                wins: 0,
                losses: 2,
                deps: vec![dep],
                provenance: None,
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 0,
                updated_at_unix: 0,
            })
            .unwrap();

            // Repo B touching identically named `src/auth.rs` sees ZERO whispers!
            let hit_b = shepardize_for_path(&repo_b, "src/auth.rs", &[], 320).unwrap();
            assert!(hit_b.active_hits.is_empty());
            assert!(hit_b.whisper_text.is_none());
        });
    }

    #[cfg(unix)]
    #[test]
    fn normalize_rel_path_blocks_escaping_symlinks() {
        with_isolated_home(|home, repo| {
            let outside = home.parent().unwrap().join("outside_secret.txt");
            fs::write(&outside, "secret\n").unwrap();
            let link = repo.join("escape_link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(
                normalize_rel_path("escape_link", repo, repo).is_none(),
                "escaping symlink must be rejected"
            );
        });
    }
}
