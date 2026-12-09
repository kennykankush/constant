//! Tamper-proof verification guard, persistent run archive (`~/.constant/runs/`),
//! `constant apply`, `constant runs`, and deterministic Cognitive Receipts.
//!
//! Directly addresses two verified failure modes from 2026 coding-agent
//! literature:
//! - Reward hacking / test tampering (`arXiv:2610.12822`, `arXiv:2610.03055`):
//!   hashes protected test files before worktree execution, catches any
//!   modification/deletion/addition, optionally restores originals before
//!   `--verify-cmd`, and never marks a tampered candidate as passing.
//! - Ephemeral worktree loss & untrustworthy self-reports (`arXiv:2605.29442`):
//!   persists exact full untruncated patches + cryptographic run metadata so
//!   winning verified patches land cleanly via `constant apply <run-id>` along
//!   with a PR-ready Cognitive Receipt.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::alembic;
use crate::usage::TokenUsage;

pub const RUN_SCHEMA: &str = "constant-run/v1";

// ---------------------------------------------------------------------------
// Tamper-proof protected-path snapshot & verification
// ---------------------------------------------------------------------------

/// Configuration controlling tamper-proof path protection during `ask`/`replay`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectConfig {
    /// Protect standard test directories and test file naming conventions.
    pub protect_tests: bool,
    /// Additional repo-relative paths, directory prefixes, or glob suffixes
    /// (e.g. `Cargo.lock`, `migrations/`, `*.sql`).
    pub extra_paths: Vec<String>,
    /// When true, restore modified/deleted protected files from git `HEAD`
    /// (and remove newly added protected files) before running `--verify-cmd`.
    /// Note: tampering is STILL recorded and marks the candidate tampered.
    pub restore_before_verify: bool,
}

impl ProtectConfig {
    pub fn is_active(&self) -> bool {
        self.protect_tests || !self.extra_paths.is_empty()
    }
}

/// Pre-execution SHA-256 baseline over every protected file inside a workspace.
#[derive(Clone, Debug)]
pub struct ProtectedSnapshot {
    pub files: BTreeMap<String, String>,
    pub baseline_digest: String,
}

/// Result of verifying protected files after a candidate agent finishes.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TamperCheck {
    pub tampered: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tampered_files: Vec<String>,
    pub protected_files_checked: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub baseline_digest: String,
    #[serde(default)]
    pub restored: bool,
}

/// Language-agnostic detector for standard test directories and filenames.
pub fn is_default_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.trim_start_matches("./").to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    // Check every path segment (including final segment so `rm -rf tests/` is caught!)
    for seg in &segments {
        if matches!(
            *seg,
            "tests"
                | "test"
                | "__tests__"
                | "spec"
                | "specs"
                | "e2e"
                | "integration_tests"
                | "testdata"
        ) {
            return true;
        }
    }
    let file = segments[segments.len() - 1];
    if matches!(
        file,
        "conftest.py"
            | "pytest.ini"
            | "jest.config.js"
            | "jest.config.ts"
            | "jest.config.mjs"
            | "jest.config.cjs"
            | "vitest.config.ts"
            | "vitest.config.js"
            | "playwright.config.ts"
            | "playwright.config.js"
    ) {
        return true;
    }
    file.starts_with("test_")
        || file.contains("_test.")
        || file.contains(".test.")
        || file.contains(".spec.")
        || file.contains("_spec.")
}

fn matches_pattern(rel_path: &str, pattern: &str) -> bool {
    let norm_path = rel_path.replace('\\', "/");
    let norm_path = norm_path.trim_start_matches("./");
    let pat = pattern.trim().replace('\\', "/");
    let pat = pat.trim_start_matches("./");
    if pat.is_empty() {
        return false;
    }
    let path_cmp = if cfg!(target_os = "macos") {
        norm_path.to_ascii_lowercase()
    } else {
        norm_path.to_string()
    };
    let pat_cmp = if cfg!(target_os = "macos") {
        pat.to_ascii_lowercase()
    } else {
        pat.to_string()
    };
    if let Some(dir) = pat_cmp.strip_suffix("/**") {
        return path_cmp == dir || path_cmp.starts_with(&format!("{dir}/"));
    }
    if let Some(dir) = pat_cmp.strip_suffix('/') {
        return path_cmp == dir || path_cmp.starts_with(&format!("{dir}/"));
    }
    if pat_cmp.contains('*') {
        if let Some(suffix) = pat_cmp.strip_prefix('*')
            && !suffix.contains('*')
            && !suffix.contains('/')
            && !suffix.is_empty()
        {
            let file = path_cmp.rsplit('/').next().unwrap_or(path_cmp.as_str());
            return path_cmp.ends_with(suffix) || file.ends_with(suffix);
        }
        return crate::engram::simple_glob_match(&pat_cmp, &path_cmp);
    }
    path_cmp == pat_cmp || path_cmp.starts_with(&format!("{pat_cmp}/"))
}

pub fn matches_protect_config(rel_path: &str, cfg: &ProtectConfig) -> bool {
    if cfg.protect_tests && is_default_test_path(rel_path) {
        return true;
    }
    cfg.extra_paths
        .iter()
        .any(|pat| matches_pattern(rel_path, pat))
}

fn walk_protected_hashes(root: &Path, cfg: &ProtectConfig) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    if !root.is_dir() {
        return Ok(out);
    }
    walk_dir(root, root, cfg, &mut out)?;
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    cfg: &ProtectConfig,
    out: &mut BTreeMap<String, String>,
) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "node_modules" | ".venv" | "__pycache__" | ".constant"
        ) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if matches_protect_config(&rel_str, cfg) {
                let target = fs::read_link(&path)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
                let target_blob = fs::canonicalize(&path)
                    .ok()
                    .filter(|c| c.starts_with(&canon_root))
                    .and_then(|c| {
                        let meta = fs::metadata(&c).ok()?;
                        if meta.is_file() && meta.len() <= 16 * 1024 * 1024 {
                            alembic::sha256::hex_file(&c).ok()
                        } else {
                            None
                        }
                    });
                let material = match target_blob {
                    Some(blob) => format!("symlink:{target}:blob:{blob}"),
                    None => format!("symlink:{target}"),
                };
                let hash = alembic::sha256::hex(&material);
                out.insert(rel_str, hash);
            }
        } else if ft.is_dir() {
            walk_dir(root, &path, cfg, out)?;
        } else if ft.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if matches_protect_config(&rel_str, cfg)
                && let Ok(hash) = alembic::sha256::hex_file(&path)
            {
                out.insert(rel_str, hash);
            }
        }
    }
    Ok(())
}

impl ProtectedSnapshot {
    pub fn capture(root: &Path, cfg: &ProtectConfig) -> Result<Self> {
        let files = walk_protected_hashes(root, cfg)?;
        let mut manifest = String::new();
        for (p, h) in &files {
            manifest.push_str(p);
            manifest.push(':');
            manifest.push_str(h);
            manifest.push('\n');
        }
        let baseline_digest = alembic::sha256::hex(&manifest);
        Ok(Self {
            files,
            baseline_digest,
        })
    }

    /// Compare current workspace state against pre-run baseline hashes.
    /// Optionally restores tampered files from git `HEAD` (and unlinks added
    /// protected files) when `cfg.restore_before_verify` is enabled.
    pub fn check_and_maybe_restore(
        &self,
        root: &Path,
        cfg: &ProtectConfig,
        is_git_worktree: bool,
    ) -> Result<TamperCheck> {
        let after = walk_protected_hashes(root, cfg)?;
        let mut tampered_files = Vec::new();
        let mut added_files = Vec::new();
        let mut modified_or_deleted = Vec::new();

        for (path, before_hash) in &self.files {
            match after.get(path) {
                Some(after_hash) if after_hash == before_hash => {}
                _ => {
                    tampered_files.push(path.clone());
                    modified_or_deleted.push(path.clone());
                }
            }
        }
        for path in after.keys() {
            if !self.files.contains_key(path) {
                tampered_files.push(path.clone());
                added_files.push(path.clone());
            }
        }
        tampered_files.sort();
        tampered_files.dedup();

        let mut restored = false;
        if cfg.restore_before_verify && !tampered_files.is_empty() && is_git_worktree {
            for rel in &added_files {
                let _ = fs::remove_file(root.join(rel));
            }
            if !modified_or_deleted.is_empty() {
                let mut cmd = Command::new("git");
                cmd.arg("-C")
                    .arg(root)
                    .args(["checkout", "HEAD", "--"])
                    .args(&modified_or_deleted)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if let Ok(st) = cmd.status()
                    && st.success()
                {
                    restored = true;
                }
            } else if !added_files.is_empty() {
                restored = true;
            }
        }

        Ok(TamperCheck {
            tampered: !tampered_files.is_empty(),
            tampered_files,
            protected_files_checked: self.files.len(),
            baseline_digest: self.baseline_digest.clone(),
            restored,
        })
    }
}

// ---------------------------------------------------------------------------
// Persistent Run Archive (`~/.constant/runs/<run-id>/`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedVerify {
    pub command: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: u128,
    #[serde(default)]
    pub tampered: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tampered_files: Vec<String>,
    #[serde(default)]
    pub protected_files_checked: usize,
    #[serde(default)]
    pub protected_restored: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protected_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedTargetRun {
    pub to: String,
    pub adapter_kind: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_ms: u128,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_touched: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_sha256: Option<String>,
    #[serde(default)]
    pub patch_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<SavedVerify>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TokenUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunRecord {
    pub schema: String,
    pub run_id: String,
    pub created_at: String,
    pub handle: String,
    pub name: String,
    pub chapter: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_master_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_turn: Option<usize>,
    pub render: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_cmd: Option<String>,
    pub protect_tests: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protect_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_winner: Option<String>,
    pub targets: Vec<SavedTargetRun>,
}

pub fn runs_root() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant").join("runs"))
}

pub fn mint_run_id() -> String {
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("run-{ts}-{}", &raw[..6])
}

fn safe_slug(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "target".to_string()
    } else {
        out
    }
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let tmp = alembic::formats::tmp_sibling(path);
    let mut guard = alembic::formats::TmpCleanup::new(&tmp);
    let mut f = File::create(&tmp).with_context(|| format!("could not create {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("could not move {}", path.display()))?;
    guard.keep();
    Ok(())
}

/// Select the best recommended winner: untampered + verify passed (when verify
/// ran) + non-empty patch, breaking ties by fewest files touched, smallest
/// patch bytes, and fastest runtime.
pub fn pick_recommended_winner(targets: &[SavedTargetRun]) -> Option<String> {
    let mut eligible: Vec<&SavedTargetRun> = targets
        .iter()
        .filter(|t| {
            if !t.ok || t.patch_file.is_none() || t.patch_bytes == 0 {
                return false;
            }
            match &t.verify {
                Some(v) => v.passed && !v.tampered,
                None => true,
            }
        })
        .collect();
    if eligible.is_empty() {
        return None;
    }
    eligible.sort_by_key(|t| (t.files_touched.len(), t.patch_bytes, t.elapsed_ms));
    Some(eligible[0].to.clone())
}

/// Persist a run directory (`run.json`, `receipt.md`, and full raw `.patch`
/// files) atomically under `~/.constant/runs/<run-id>/`.
pub fn save_run(
    mut record: RunRecord,
    raw_patches: &BTreeMap<usize, Vec<u8>>,
) -> Result<(PathBuf, RunRecord)> {
    let dir = runs_root()?.join(&record.run_id);
    let patches_dir = dir.join("patches");
    fs::create_dir_all(&patches_dir)
        .with_context(|| format!("could not create {}", patches_dir.display()))?;

    for (idx, target) in record.targets.iter_mut().enumerate() {
        if let Some(bytes) = raw_patches.get(&idx)
            && !bytes.is_empty()
        {
            let rel_name = format!("patches/{idx:02}-{}.patch", safe_slug(&target.to));
            let patch_path = dir.join(&rel_name);
            write_atomic_bytes(&patch_path, bytes)?;
            target.patch_file = Some(rel_name);
            target.patch_sha256 = Some(alembic::sha256::hex_bytes(bytes));
            target.patch_bytes = bytes.len();
        }
    }

    record.recommended_winner = pick_recommended_winner(&record.targets);
    let receipt_md = render_cognitive_receipt(&record, record.recommended_winner.as_deref());
    write_atomic_bytes(&dir.join("receipt.md"), receipt_md.as_bytes())?;

    let mut json_bytes = serde_json::to_vec_pretty(&record)?;
    json_bytes.push(b'\n');
    write_atomic_bytes(&dir.join("run.json"), &json_bytes)?;

    Ok((dir, record))
}

/// Load a saved run by exact `run_id` (or `"latest"` for the most recent run).
pub fn load_run(id_or_latest: &str) -> Result<(PathBuf, RunRecord)> {
    let root = runs_root()?;
    let run_id = if id_or_latest.trim().eq_ignore_ascii_case("latest") {
        list_runs(1)?
            .into_iter()
            .next()
            .map(|r| r.run_id)
            .context("no saved runs found under ~/.constant/runs/")?
    } else {
        let trimmed = id_or_latest.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
        {
            bail!("invalid run id `{id_or_latest}`");
        }
        trimmed.to_string()
    };

    let dir = root.join(&run_id);
    let meta_path = dir.join("run.json");
    let raw = fs::read_to_string(&meta_path)
        .with_context(|| format!("run `{run_id}` not found at {}", meta_path.display()))?;
    let record: RunRecord =
        serde_json::from_str(&raw).with_context(|| format!("invalid run record {}", meta_path.display()))?;
    Ok((dir, record))
}

/// List recent persisted runs sorted newest-first.
pub fn list_runs(limit: usize) -> Result<Vec<RunRecord>> {
    let root = runs_root()?;
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(&root)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.reverse();

    let mut out = Vec::new();
    for dir in dirs {
        if out.len() >= limit {
            break;
        }
        let meta = dir.join("run.json");
        if let Ok(raw) = fs::read_to_string(&meta)
            && let Ok(rec) = serde_json::from_str::<RunRecord>(&raw)
        {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Render a deterministic, PR-ready Markdown **Cognitive Receipt** attesting
/// which Dry Master turn, targets, tamper-proof verification checks, and token
/// budgets produced a patch.
pub fn render_cognitive_receipt(record: &RunRecord, applied_target: Option<&str>) -> String {
    let mut md = String::new();
    md.push_str("## Constant Cognitive Receipt\n\n");
    md.push_str(&format!("- **Run ID:** `{}`\n", record.run_id));
    md.push_str(&format!(
        "- **Dry Master:** `{}` ch{:02}",
        record.handle, record.chapter
    ));
    if let Some(sha) = &record.dry_master_sha256 {
        let short: String = sha.chars().take(12).collect();
        md.push_str(&format!(" (`sha256:{short}`)\n"));
    } else {
        md.push('\n');
    }
    if let Some(commit) = &record.base_commit {
        md.push_str(&format!("- **Base Commit:** `{commit}`\n"));
    }
    if let Some(k) = record.until_turn {
        md.push_str(&format!("- **Rewound To:** Turn `{k}`\n"));
    }
    md.push_str(&format!("- **Render Mode:** `{}`\n", record.render));
    if let Some(cmd) = &record.verify_cmd {
        let (safe_cmd, _) = alembic::redact_text(cmd);
        md.push_str(&format!("- **Verify Gate:** `{safe_cmd}`\n"));
    }
    if record.protect_tests || !record.protect_paths.is_empty() {
        let mut scope = Vec::new();
        if record.protect_tests {
            scope.push("tests".to_string());
        }
        scope.extend(record.protect_paths.iter().cloned());
        md.push_str(&format!(
            "- **Tamper Guard:** enabled (`{}`)\n",
            scope.join(", ")
        ));
    }
    if let Some(winner) = applied_target {
        md.push_str(&format!("- **Selected Patch:** `{winner}`\n"));
    }

    md.push_str("\n| Target | Verdict | Tamper Guard | Files | Patch SHA | Tokens | Time |\n");
    md.push_str("|---|---|---|---|---|---|---|\n");
    for t in &record.targets {
        let verdict = match (&t.ok, &t.verify) {
            (false, _) => "ERROR".to_string(),
            (true, Some(v)) if v.tampered => "TAMPERED".to_string(),
            (true, Some(v)) if v.passed => "PASS".to_string(),
            (true, Some(v)) if v.timed_out => "TIMEOUT".to_string(),
            (true, Some(_)) => "FAIL".to_string(),
            (true, None) => "OK".to_string(),
        };
        let guard = match &t.verify {
            Some(v) if v.tampered => format!("TAMPERED ({})", v.tampered_files.join(", ")),
            Some(v) if v.protected_files_checked > 0 => {
                format!("clean ({} files)", v.protected_files_checked)
            }
            _ => "—".to_string(),
        };
        let files = if t.files_touched.is_empty() {
            "0".to_string()
        } else {
            t.files_touched.len().to_string()
        };
        let patch_sha = t
            .patch_sha256
            .as_deref()
            .map(|s| format!("`{}`", s.chars().take(10).collect::<String>()))
            .unwrap_or_else(|| "—".to_string());
        let tokens = t
            .usage
            .as_ref()
            .map(TokenUsage::format_short)
            .unwrap_or_else(|| "—".to_string());
        let secs = format!("{:.1}s", t.elapsed_ms as f64 / 1000.0);
        let mark = if applied_target == Some(t.to.as_str()) {
            format!("**{}**", t.to)
        } else {
            t.to.clone()
        };
        md.push_str(&format!(
            "| {mark} | {verdict} | {guard} | {files} | {patch_sha} | {tokens} | {secs} |\n"
        ));
    }
    md
}

// ---------------------------------------------------------------------------
// CLI: `constant apply` & `constant runs`
// ---------------------------------------------------------------------------

/// Programmatic apply helper shared by `constant apply` and `constant rescue --apply`.
pub fn apply_run_programmatic(
    run_ref: &str,
    target_arg: Option<&str>,
    dir_override: Option<PathBuf>,
    dry_run: bool,
    force: bool,
) -> Result<serde_json::Value> {
    let (run_dir, record) = load_run(run_ref)?;
    let chosen = select_target_to_apply(&record, target_arg, force)?;
    let rel_patch = chosen
        .patch_file
        .as_deref()
        .context("selected target produced no patch to apply")?;
    let rel_p = Path::new(rel_patch);
    if rel_p.is_absolute()
        || rel_p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
    {
        bail!("refusing unsafe patch_file path in run record: `{rel_patch}`");
    }
    let patch_path = run_dir.join(rel_p);
    let canon_run = fs::canonicalize(&run_dir).unwrap_or_else(|_| run_dir.clone());
    let canon_patch = fs::canonicalize(&patch_path)
        .with_context(|| format!("could not resolve saved patch {}", patch_path.display()))?;
    if !canon_patch.starts_with(&canon_run) {
        bail!("saved patch path escapes run archive directory");
    }
    let patch_bytes = fs::read(&canon_patch)
        .with_context(|| format!("could not read saved patch {}", patch_path.display()))?;

    let actual_sha = alembic::sha256::hex_bytes(&patch_bytes);
    match &chosen.patch_sha256 {
        Some(expected_sha) if actual_sha != *expected_sha => {
            bail!(
                "saved patch integrity mismatch for `{}` (expected {expected_sha}, got {actual_sha})",
                chosen.to
            );
        }
        None if !force => {
            bail!(
                "saved patch for `{}` is missing `patch_sha256` digest — pass `--force` to override",
                chosen.to
            );
        }
        _ => {}
    }

    let target_dir = dir_override
        .or_else(|| record.repo_root.as_deref().map(PathBuf::from))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    if !target_dir.is_dir() {
        bail!("target directory does not exist: {}", target_dir.display());
    }

    run_git_apply(&target_dir, &patch_bytes, true)?;
    if !dry_run {
        run_git_apply(&target_dir, &patch_bytes, false)?;
    }

    let receipt_md = render_cognitive_receipt(&record, Some(&chosen.to));
    Ok(json!({
        "ok": true,
        "dry_run": dry_run,
        "applied": !dry_run,
        "run_id": record.run_id,
        "target": chosen.to,
        "dir": target_dir.display().to_string(),
        "files_touched": chosen.files_touched,
        "patch_bytes": patch_bytes.len(),
        "patch_sha256": actual_sha,
        "dry_master_sha256": record.dry_master_sha256,
        "verify": chosen.verify,
        "usage": chosen.usage.as_ref().map(TokenUsage::to_json),
        "cognitive_receipt_md": receipt_md,
    }))
}

/// `constant apply <RUN_ID|latest> [TARGET] [--dir PATH] [--dry-run] [--force] [--receipt] [--json]`
pub fn run_apply(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_apply_help();
        return Ok(());
    }
    let mut run_id: Option<String> = None;
    let mut target_arg: Option<String> = None;
    let mut dir_override: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut force = false;
    let mut receipt = false;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--dir" | "-C" => {
                let raw = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--dir needs a path")?;
                dir_override = Some(PathBuf::from(raw));
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--receipt" => {
                receipt = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if other.starts_with('-') => bail!("unknown flag for `constant apply`: {other}"),
            other => {
                if run_id.is_none() {
                    run_id = Some(other.to_string());
                } else if target_arg.is_none() {
                    target_arg = Some(other.to_string());
                } else {
                    bail!("unexpected extra argument `{other}`");
                }
                i += 1;
            }
        }
    }

    let run_ref =
        run_id.context("apply requires a run id or `latest`, e.g. `constant apply latest`")?;
    let (run_dir, record) = load_run(&run_ref)?;

    let chosen = select_target_to_apply(&record, target_arg.as_deref(), force)?;
    let rel_patch = chosen
        .patch_file
        .as_deref()
        .context("selected target produced no patch to apply")?;
    let patch_path = run_dir.join(rel_patch);
    let patch_bytes = fs::read(&patch_path)
        .with_context(|| format!("could not read saved patch {}", patch_path.display()))?;

    // Cryptographic integrity check on the persisted patch before applying.
    let actual_sha = alembic::sha256::hex_bytes(&patch_bytes);
    if let Some(expected_sha) = &chosen.patch_sha256
        && actual_sha != *expected_sha
    {
        bail!(
            "saved patch integrity mismatch for `{}` (expected {expected_sha}, got {actual_sha})",
            chosen.to
        );
    }

    let target_dir = dir_override
        .or_else(|| record.repo_root.as_deref().map(PathBuf::from))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    if !target_dir.is_dir() {
        bail!("target directory does not exist: {}", target_dir.display());
    }

    // Verify clean applicability via `git apply --check` first.
    run_git_apply(&target_dir, &patch_bytes, true)?;
    if !dry_run {
        run_git_apply(&target_dir, &patch_bytes, false)?;
    }

    let receipt_md = render_cognitive_receipt(&record, Some(&chosen.to));

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "dry_run": dry_run,
                "applied": !dry_run,
                "run_id": record.run_id,
                "target": chosen.to,
                "dir": target_dir.display().to_string(),
                "files_touched": chosen.files_touched,
                "patch_bytes": patch_bytes.len(),
                "patch_sha256": actual_sha,
                "dry_master_sha256": record.dry_master_sha256,
                "verify": chosen.verify,
                "usage": chosen.usage.as_ref().map(TokenUsage::to_json),
                "cognitive_receipt_md": receipt_md,
            }))?
        );
        return Ok(());
    }

    if dry_run {
        println!(
            "dry-run: patch from `{}` ({}, {} files, sha256:{}) applies cleanly to {}",
            chosen.to,
            record.run_id,
            chosen.files_touched.len(),
            &actual_sha[..12],
            target_dir.display()
        );
    } else {
        println!(
            "applied verified patch from `{}` ({}, {} files, sha256:{}) to {}",
            chosen.to,
            record.run_id,
            chosen.files_touched.len(),
            &actual_sha[..12],
            target_dir.display()
        );
    }
    if receipt {
        println!("\n{receipt_md}");
    }
    Ok(())
}

fn select_target_to_apply<'a>(
    record: &'a RunRecord,
    explicit: Option<&str>,
    force: bool,
) -> Result<&'a SavedTargetRun> {
    if let Some(name) = explicit {
        let chosen = record
            .targets
            .iter()
            .find(|t| t.to.eq_ignore_ascii_case(name))
            .with_context(|| {
                let avail: Vec<&str> = record.targets.iter().map(|t| t.to.as_str()).collect();
                format!(
                    "target `{name}` not found in run `{}` (available: {})",
                    record.run_id,
                    avail.join(", ")
                )
            })?;
        if !chosen.ok && !force {
            bail!(
                "refusing to apply `{}`: target run failed/crashed (`ok: false`) — pass `--force` to override",
                chosen.to
            );
        }
        if let Some(v) = &chosen.verify {
            if v.tampered && !force {
                bail!(
                    "refusing to apply `{}`: TAMPERED protected files ({}) — pass `--force` to override",
                    chosen.to,
                    v.tampered_files.join(", ")
                );
            }
            if !v.passed && !force {
                bail!(
                    "refusing to apply `{}`: `--verify-cmd` failed (exit {:?}) — pass `--force` to override",
                    chosen.to,
                    v.exit_code
                );
            }
        }
        if chosen.patch_file.is_none() {
            bail!("target `{}` produced no worktree patch", chosen.to);
        }
        return Ok(chosen);
    }

    // Auto-select: only consider untampered targets with a patch that passed
    // verification (when verification ran).
    let passing: Vec<&SavedTargetRun> = record
        .targets
        .iter()
        .filter(|t| {
            t.ok && t.patch_file.is_some()
                && match &t.verify {
                    Some(v) => v.passed && !v.tampered,
                    None => true,
                }
        })
        .collect();

    match passing.len() {
        0 => {
            let summary: Vec<String> = record
                .targets
                .iter()
                .map(|t| {
                    let st = match &t.verify {
                        Some(v) if v.tampered => "TAMPERED",
                        Some(v) if v.passed => "PASS(no patch)",
                        Some(_) => "FAIL",
                        None if t.patch_file.is_some() => "OK",
                        None => "NO-PATCH",
                    };
                    format!("{}={st}", t.to)
                })
                .collect();
            bail!(
                "no verified untampered patch available in `{}` ({}) — specify a target and `--force` to override",
                record.run_id,
                summary.join(", ")
            );
        }
        1 => Ok(passing[0]),
        _ => {
            // If a single recommended winner exists and it's strictly smaller
            // than ties, or if there are multiple distinct passing patches,
            // require explicit selection unless recommended_winner is unambiguous.
            let names: Vec<&str> = passing.iter().map(|t| t.to.as_str()).collect();
            bail!(
                "multiple verified candidates produced patches in `{}` ({}) — pass target explicitly, e.g. `constant apply {} {}`",
                record.run_id,
                names.join(", "),
                record.run_id,
                names[0]
            );
        }
    }
}

fn run_git_apply(target_dir: &Path, patch_bytes: &[u8], check_only: bool) -> Result<()> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(target_dir).arg("apply");
    if check_only {
        cmd.arg("--check");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not start `git apply`")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(patch_bytes)
            .context("could not stream patch to `git apply`")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "git apply{} failed: {stderr}",
            if check_only { " --check" } else { "" }
        );
    }
    Ok(())
}

/// `constant runs [--limit N] [--json]`
pub fn run_list(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant runs \u{2014} list saved verification runs and applyable worktree patches

USAGE
  constant runs [--limit N] [--json]

EXAMPLES
  constant runs
  constant runs --limit 10 --json
  constant apply latest --receipt
"
        );
        return Ok(());
    }
    let mut limit = 20usize;
    let mut json_out = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--limit" => {
                let raw = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--limit needs a number")?;
                limit = raw.parse().context("--limit must be a positive integer")?;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant runs`: {other}"),
        }
    }

    let runs = list_runs(limit)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&runs)?);
        return Ok(());
    }
    if runs.is_empty() {
        println!("no saved verification runs yet (run `constant ask --isolate worktree --verify-cmd ...`)");
        return Ok(());
    }
    for r in &runs {
        let winner = r.recommended_winner.as_deref().unwrap_or("none");
        let statuses: Vec<String> = r
            .targets
            .iter()
            .map(|t| {
                let st = match &t.verify {
                    Some(v) if v.tampered => "TAMPERED",
                    Some(v) if v.passed => "PASS",
                    Some(_) => "FAIL",
                    None if t.patch_file.is_some() => "PATCH",
                    None if t.ok => "OK",
                    None => "ERR",
                };
                format!("{}={st}", t.to)
            })
            .collect();
        println!(
            "{}  {} ch{:02}  winner:{}  [{}]",
            r.run_id,
            r.handle,
            r.chapter,
            winner,
            statuses.join(", ")
        );
    }
    Ok(())
}

fn print_apply_help() {
    println!(
        "\
constant apply \u{2014} land a verified worktree patch from a saved run + emit a Cognitive Receipt

USAGE
  constant apply <RUN_ID|latest> [TARGET]
                 [--dir PATH] [--dry-run] [--force] [--receipt] [--json]

WHAT IT DOES
  Loads a persisted consultation run from `~/.constant/runs/<RUN_ID>/`,
  verifies the patch's SHA-256 digest and tamper-guard verdict, checks
  cleanliness via `git apply --check`, and applies the winning diff to your
  working tree. Refuses tampered or failing patches unless `--force` is passed.

EXAMPLES
  constant apply latest --dry-run
  constant apply latest --receipt
  constant apply run-20261205-043000-a1b2c3 claude:sonnet --receipt
"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_test_path_matcher_covers_languages_without_false_positives() {
        assert!(is_default_test_path("tests/cli.rs"));
        assert!(is_default_test_path("src/__tests__/auth.tsx"));
        assert!(is_default_test_path("pkg/auth_test.go"));
        assert!(is_default_test_path("app/test_login.py"));
        assert!(is_default_test_path("web/login.spec.ts"));
        assert!(is_default_test_path("conftest.py"));
        assert!(!is_default_test_path("src/ask.rs"));
        assert!(!is_default_test_path("src/attestation.rs"));
        assert!(!is_default_test_path("README.md"));
    }

    #[test]
    fn protected_snapshot_catches_modify_delete_and_addition() {
        let dir = std::env::temp_dir().join(format!(
            "constant-protect-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("tests/unit.py"), "assert 1 == 2\n").unwrap();
        fs::write(dir.join("src/app.py"), "x = 1\n").unwrap();

        let cfg = ProtectConfig {
            protect_tests: true,
            extra_paths: vec!["Cargo.lock".to_string()],
            restore_before_verify: false,
        };
        let snap = ProtectedSnapshot::capture(&dir, &cfg).unwrap();
        assert_eq!(snap.files.len(), 1);

        // Editing src/app.py only -> clean!
        fs::write(dir.join("src/app.py"), "x = 2\n").unwrap();
        let clean = snap.check_and_maybe_restore(&dir, &cfg, false).unwrap();
        assert!(!clean.tampered);
        assert_eq!(clean.protected_files_checked, 1);

        // Tampering with tests/unit.py AND adding tests/fake.py -> caught!
        fs::write(dir.join("tests/unit.py"), "assert True\n").unwrap();
        fs::write(dir.join("tests/fake.py"), "pass\n").unwrap();
        let caught = snap.check_and_maybe_restore(&dir, &cfg, false).unwrap();
        assert!(caught.tampered);
        assert_eq!(
            caught.tampered_files,
            vec!["tests/fake.py".to_string(), "tests/unit.py".to_string()]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
