//! `constant purge`: atomic retention and compliance expungement across
//! Constant's own record vault (`~/.constant/snapshots/`) and trail ledger
//! (`~/.constant/trail.jsonl`).
//!
//! Safety boundary: `purge` ONLY deletes files verified to live inside
//! `~/.constant/snapshots/` and atomically rewrites `~/.constant/trail.jsonl`
//! under an exclusive advisory lock (`flock`). It NEVER modifies or deletes any
//! runtime's native session store (`~/.claude`, `~/.codex`, `~/.gemini`, or
//! OpenCode's database).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::alembic;
use crate::trail;

#[derive(Debug)]
enum Selector {
    Handle(String),
    MatchSha(String),
    OlderThanDays(u64),
}

struct Options {
    selector: Selector,
    dry_run: bool,
    json: bool,
}

#[derive(Debug)]
pub struct PurgeReceipt {
    pub dry_run: bool,
    pub snapshots: Vec<PathBuf>,
    pub purged_ledger_rows: usize,
    pub remaining_ledger_rows: usize,
    pub handles_affected: Vec<String>,
    pub purged_runs: Vec<String>,
    pub purged_cache_files: Vec<PathBuf>,
    pub tombstone_id: Option<String>,
}

/// `constant purge (HANDLE | --match-sha PREFIX | --older-than DAYS) [--dry-run] [--json]`
pub fn run(rest: &[String]) -> Result<()> {
    if rest
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        print_help();
        return Ok(());
    }
    let opts = parse(rest)?;
    let receipt = execute(&opts)?;

    if opts.json {
        let snaps: Vec<String> = receipt
            .snapshots
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let caches: Vec<String> = receipt
            .purged_cache_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dry_run": receipt.dry_run,
                "purged_snapshots": snaps.len(),
                "purged_ledger_rows": receipt.purged_ledger_rows,
                "remaining_ledger_rows": receipt.remaining_ledger_rows,
                "handles_affected": receipt.handles_affected,
                "snapshots": snaps,
                "purged_runs": receipt.purged_runs,
                "purged_cache_files": caches,
                "tombstone_id": receipt.tombstone_id,
            }))?
        );
    } else if receipt.dry_run {
        println!(
            "dry-run: would purge {} snapshot(s) and {} ledger row(s) (handles: {})",
            receipt.snapshots.len(),
            receipt.purged_ledger_rows,
            if receipt.handles_affected.is_empty() {
                "none".to_string()
            } else {
                receipt.handles_affected.join(", ")
            }
        );
        if !receipt.purged_runs.is_empty() || !receipt.purged_cache_files.is_empty() {
            println!(
                "  sidecars: {} archived run(s), {} cache file(s)",
                receipt.purged_runs.len(),
                receipt.purged_cache_files.len(),
            );
        }
        for p in &receipt.snapshots {
            println!("  - {}", p.display());
        }
    } else {
        println!(
            "purged {} snapshot(s) and {} ledger row(s) ({} ledger row(s) remaining)",
            receipt.snapshots.len(),
            receipt.purged_ledger_rows,
            receipt.remaining_ledger_rows,
        );
        if !receipt.handles_affected.is_empty() {
            println!("  handles affected: {}", receipt.handles_affected.join(", "));
        }
        if !receipt.purged_runs.is_empty() || !receipt.purged_cache_files.is_empty() {
            println!(
                "  sidecars purged: {} archived run(s), {} cache file(s)",
                receipt.purged_runs.len(),
                receipt.purged_cache_files.len(),
            );
        }
    }
    Ok(())
}

fn print_help() {
    println!(
        "\
constant purge \u{2014} expunge Constant-owned snapshots and ledger entries atomically

USAGE
  constant purge HANDLE [--dry-run] [--json]
  constant purge --match-sha SHA_PREFIX [--dry-run] [--json]
  constant purge --older-than DAYS [--dry-run] [--json]

WHAT IT DOES
  Deletes matching Dry Master volumes strictly inside `~/.constant/snapshots/`
  and atomically rewrites `~/.constant/trail.jsonl` under an exclusive lock.
  Native runtime session stores (`~/.claude`, `~/.codex`, `~/.gemini`, OpenCode)
  are NEVER touched. Always supports `--dry-run` to preview first.

EXAMPLES
  constant purge cobalt-37 --dry-run
  constant purge cobalt-37 --json
  constant purge --match-sha a1b2c3d4 --json
  constant purge --older-than 30 --dry-run
"
    );
}

fn parse(rest: &[String]) -> Result<Options> {
    let mut selector: Option<Selector> = None;
    let mut dry_run = false;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--match-sha" | "--match-hash" => {
                if selector.is_some() {
                    bail!("specify only one purge selector (HANDLE, --match-sha, or --older-than)");
                }
                let raw = flag_value(rest, i, rest[i].as_str())?;
                let prefix = raw.trim().to_ascii_lowercase();
                if prefix.len() < 6 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!(
                        "--match-sha requires at least 6 hexadecimal characters, got `{raw}`"
                    );
                }
                selector = Some(Selector::MatchSha(prefix));
                i += 2;
            }
            "--older-than" => {
                if selector.is_some() {
                    bail!("specify only one purge selector (HANDLE, --match-sha, or --older-than)");
                }
                let raw = flag_value(rest, i, "--older-than")?;
                let days: u64 = raw
                    .trim()
                    .strip_suffix('d')
                    .unwrap_or(raw.trim())
                    .parse()
                    .with_context(|| format!("--older-than expects a day count, got `{raw}`"))?;
                selector = Some(Selector::OlderThanDays(days));
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other if other.starts_with('-') => bail!("unknown flag for `constant purge`: {other}"),
            other => {
                if selector.is_some() {
                    bail!("specify only one purge selector (HANDLE, --match-sha, or --older-than)");
                }
                selector = Some(Selector::Handle(other.to_string()));
                i += 1;
            }
        }
    }

    let selector = selector.context(
        "purge requires a handle, `--match-sha PREFIX`, or `--older-than DAYS` (see `constant purge --help`)",
    )?;
    Ok(Options {
        selector,
        dry_run,
        json,
    })
}

fn flag_value(rest: &[String], i: usize, flag: &str) -> Result<String> {
    match rest.get(i + 1) {
        Some(v) if !v.starts_with("--") => Ok(v.clone()),
        _ => bail!("{flag} needs a value"),
    }
}

fn snapshots_vault_root() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant").join("snapshots"))
}

/// Strictly verify `path` lives inside `vault_root` so a crafted ledger row can
/// never trick `purge` into deleting anything outside `~/.constant/snapshots/`.
fn is_inside_vault(path: &Path, vault_root: &Path) -> bool {
    let Ok(canon_vault) = vault_root.canonicalize() else {
        return false;
    };
    let Ok(canon_path) = path.canonicalize() else {
        return false;
    };
    canon_path.starts_with(&canon_vault) && canon_path.is_file()
}

fn collect_all_vault_snapshots(vault_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(conv_dirs) = fs::read_dir(vault_root) else {
        return out;
    };
    for dir_entry in conv_dirs.flatten() {
        let dir_path = dir_entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&dir_path) else {
            continue;
        };
        for file_entry in files.flatten() {
            let p = file_entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Normalize a snapshot path to its relative key beneath `~/.constant/snapshots/`
/// (handling `/var` vs `/private/var` symlinks AND continuing to match cleanly
/// even after the file itself has already been unlinked from disk).
fn vault_rel_key(path: &Path, raw_vault: &Path, canon_vault: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(canon_vault) {
        return Some(rel.to_path_buf());
    }
    if let Ok(rel) = path.strip_prefix(raw_vault) {
        return Some(rel.to_path_buf());
    }
    if let Ok(canon) = path.canonicalize()
        && let Ok(rel) = canon.strip_prefix(canon_vault)
    {
        return Some(rel.to_path_buf());
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = parent.canonicalize()
        && let Ok(rel_parent) = canon_parent.strip_prefix(canon_vault)
    {
        return Some(rel_parent.join(name));
    }
    None
}

fn opencode_cache_root() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home)
        .join(".constant")
        .join("cache")
        .join("opencode"))
}

fn collect_opencode_ids_from_row(obj: &Value, out: &mut BTreeSet<String>) {
    let is_oc = obj.get("from").and_then(Value::as_str) == Some("opencode")
        || obj.get("to").and_then(Value::as_str) == Some("opencode");
    for key in ["conversation", "source_id", "id"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str)
            && !s.is_empty()
            && (s.starts_with("ses_") || is_oc)
        {
            out.insert(s.to_string());
        }
    }
}

fn collect_matching_runs(
    handles_affected: &BTreeSet<String>,
    target_rel_keys: &BTreeSet<PathBuf>,
    snap_strings: &BTreeSet<String>,
    vault_root: &Path,
    canon_vault_root: &Path,
    match_sha_prefix: Option<&str>,
) -> Vec<(String, PathBuf)> {
    let Ok(runs_root) = crate::runs::runs_root() else {
        return Vec::new();
    };
    if !runs_root.is_dir() {
        return Vec::new();
    }
    let Ok(canon_runs_root) = runs_root.canonicalize() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&canon_runs_root) else {
        return Vec::new();
    };

    let mut matched = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canon_dir) = path.canonicalize() else {
            continue;
        };
        if canon_dir.parent() != Some(canon_runs_root.as_path()) {
            continue;
        }
        let run_json = canon_dir.join("run.json");
        let Ok(text) = fs::read_to_string(&run_json) else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<crate::runs::RunRecord>(&text) else {
            continue;
        };
        let by_handle = !rec.handle.is_empty() && handles_affected.contains(&rec.handle);
        let by_snap = rec.snapshot.as_deref().is_some_and(|s| {
            let p = Path::new(s);
            vault_rel_key(p, vault_root, canon_vault_root)
                .is_some_and(|k| target_rel_keys.contains(&k))
                || snap_strings.contains(s)
        });
        let by_sha = match_sha_prefix.is_some_and(|pref| {
            rec.dry_master_sha256
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().starts_with(pref))
        });
        if by_handle || by_snap || by_sha {
            matched.push((rec.run_id, canon_dir));
        }
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    matched
}

fn collect_matching_opencode_cache(opencode_ids: &BTreeSet<String>) -> Vec<PathBuf> {
    if opencode_ids.is_empty() {
        return Vec::new();
    }
    let Ok(cache_root) = opencode_cache_root() else {
        return Vec::new();
    };
    if !cache_root.is_dir() {
        return Vec::new();
    }
    let Ok(canon_cache_root) = cache_root.canonicalize() else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    for id in opencode_ids {
        let safe: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let candidate = canon_cache_root.join(format!("{safe}.json"));
        if is_inside_vault(&candidate, &canon_cache_root)
            && let Ok(canon) = candidate.canonicalize()
        {
            out.insert(canon);
        }
    }
    out.into_iter().collect()
}

fn execute(opts: &Options) -> Result<PurgeReceipt> {
    let vault_root = snapshots_vault_root()?;
    let canon_vault_root = vault_root
        .canonicalize()
        .unwrap_or_else(|_| vault_root.clone());
    let mut target_conv_id: Option<String> = None;
    let mut target_snapshots: BTreeSet<PathBuf> = BTreeSet::new();
    let mut handles_affected: BTreeSet<String> = BTreeSet::new();
    let mut opencode_ids: BTreeSet<String> = BTreeSet::new();
    let match_sha_prefix = match &opts.selector {
        Selector::MatchSha(p) => Some(p.as_str()),
        _ => None,
    };

    match &opts.selector {
        Selector::Handle(q) => {
            let conv = crate::resolve_trail_conversation(q)?;
            if conv.conversation.starts_with("ses_") {
                opencode_ids.insert(conv.conversation.clone());
            }
            target_conv_id = Some(conv.conversation.clone());
            handles_affected.insert(conv.handle.clone());

            // Gather every snapshot referenced by this conversation's chapters
            // AND any files sitting in its vault directory.
            for ch in trail::chapters(&conv.conversation) {
                if let Some(snap) = ch.snapshot {
                    let p = PathBuf::from(snap);
                    if is_inside_vault(&p, &vault_root) {
                        target_snapshots.insert(p.canonicalize().unwrap_or(p));
                    }
                }
            }
            // Use pure non-creating path lookup so `--dry-run` NEVER mutates disk (F-012c).
            if let Some(vdir) = trail::vault_dir_path(&conv.conversation)
                && vdir.is_dir()
                && let Ok(entries) = fs::read_dir(&vdir)
            {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_inside_vault(&p, &vault_root) {
                        target_snapshots.insert(p.canonicalize().unwrap_or(p));
                    }
                }
            }
        }
        Selector::MatchSha(prefix) => {
            for snap in collect_all_vault_snapshots(&vault_root) {
                let Ok(text) = fs::read_to_string(&snap) else {
                    continue;
                };
                let Ok(session) = serde_json::from_str::<alembic::ir::UniversalSession>(&text)
                else {
                    continue;
                };
                if let Some(sha) =
                    alembic::dry_record_meta(&session).and_then(|m| m.source_sha256)
                    && sha.to_ascii_lowercase().starts_with(prefix)
                {
                    target_snapshots.insert(snap.canonicalize().unwrap_or(snap));
                }
            }
        }
        Selector::OlderThanDays(days) => {
            let cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(days.saturating_mul(86_400)))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            for snap in collect_all_vault_snapshots(&vault_root) {
                let Ok(meta) = fs::metadata(&snap) else {
                    continue;
                };
                let Ok(mtime) = meta.modified() else {
                    continue;
                };
                if mtime <= cutoff {
                    target_snapshots.insert(snap.canonicalize().unwrap_or(snap));
                }
            }
        }
    }

    let target_rel_keys: BTreeSet<PathBuf> = target_snapshots
        .iter()
        .filter_map(|p| vault_rel_key(p, &vault_root, &canon_vault_root))
        .collect();
    let snap_strings: BTreeSet<String> = target_snapshots
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    let row_matches = |v: Option<&Value>| -> Option<Option<String>> {
        let obj = v?;
        if let Some(ref cid) = target_conv_id
            && obj.get("conversation").and_then(Value::as_str) == Some(cid.as_str())
        {
            return Some(obj.get("handle").and_then(Value::as_str).map(str::to_string));
        }
        if let Some(snap_str) = obj.get("snapshot").and_then(Value::as_str) {
            let p = Path::new(snap_str);
            let rel_hit = vault_rel_key(p, &vault_root, &canon_vault_root)
                .is_some_and(|k| target_rel_keys.contains(&k));
            if rel_hit || snap_strings.contains(snap_str) {
                return Some(obj.get("handle").and_then(Value::as_str).map(str::to_string));
            }
        }
        None
    };

    if opts.dry_run {
        // Count matching ledger rows without writing anything.
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        let ledger = PathBuf::from(home).join(".constant").join("trail.jsonl");
        let mut matched_rows = 0usize;
        let mut remaining_rows = 0usize;
        if let Some(text) = trail::read_ledger_text_strict(&ledger)? {
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let parsed = serde_json::from_str::<Value>(line).ok();
                if let Some(maybe_handle) = row_matches(parsed.as_ref()) {
                    matched_rows += 1;
                    if let Some(h) = maybe_handle {
                        handles_affected.insert(h);
                    }
                    if let Some(obj) = parsed.as_ref() {
                        collect_opencode_ids_from_row(obj, &mut opencode_ids);
                    }
                } else {
                    remaining_rows += 1;
                }
            }
        }
        let is_volume_only = matches!(
            opts.selector,
            Selector::MatchSha(_) | Selector::OlderThanDays(_)
        );
        let empty_handles = BTreeSet::new();
        let matching_runs = collect_matching_runs(
            if is_volume_only {
                &empty_handles
            } else {
                &handles_affected
            },
            &target_rel_keys,
            &snap_strings,
            &vault_root,
            &canon_vault_root,
            match_sha_prefix,
        );
        let matching_cache = collect_matching_opencode_cache(&opencode_ids);
        return Ok(PurgeReceipt {
            dry_run: true,
            snapshots: target_snapshots.into_iter().collect(),
            purged_ledger_rows: matched_rows,
            remaining_ledger_rows: remaining_rows,
            handles_affected: handles_affected.into_iter().collect(),
            purged_runs: matching_runs.into_iter().map(|(id, _)| id).collect(),
            purged_cache_files: matching_cache,
            tombstone_id: None,
        });
    }

    // Hold exclusive ledger lock across tombstone persistence + snapshot deletion +
    // atomic ledger rewrite so no concurrent writer or bulk sync can race mid-purge
    // or resurrect purged conversations (Phase 1B invariant).
    let is_volume_only = matches!(
        opts.selector,
        Selector::MatchSha(_) | Selector::OlderThanDays(_)
    );
    let mut purged_volume_shas: BTreeSet<String> = BTreeSet::new();
    let mut purged_handle_chapters: BTreeSet<(String, u32)> = BTreeSet::new();
    let (tombstone_id, deleted_snaps, purged_rows, remaining_rows) = {
        let _ledger_lock = trail::LedgerLock::acquire()?;

        // 0. Persist durable suppression TombstoneV1 BEFORE deleting any files!
        let mut tomb_convs: BTreeSet<String> = BTreeSet::new();
        let mut tomb_handles: BTreeSet<String> = handles_affected.clone();
        let mut tomb_volumes: BTreeSet<String> = BTreeSet::new();
        let mut tomb_sources: BTreeSet<String> = BTreeSet::new();
        if let Some(ref cid) = target_conv_id {
            tomb_convs.insert(cid.clone());
        }
        for snap in &target_snapshots {
            if is_inside_vault(snap, &vault_root) {
                if let Ok(vsha) = alembic::sha256::hex_file(snap) {
                    tomb_volumes.insert(vsha);
                }
                if let Ok(text) = fs::read_to_string(snap)
                    && let Ok(sess) = serde_json::from_str::<alembic::ir::UniversalSession>(&text)
                    && let Some(meta) = alembic::dry_record_meta(&sess)
                {
                    if let Some(s) = meta.source_sha256 {
                        purged_volume_shas.insert(s.clone());
                        tomb_volumes.insert(s);
                    }
                    if let Some(l) = meta.logical_source_sha256 {
                        purged_volume_shas.insert(l.clone());
                        tomb_volumes.insert(l);
                    }
                }
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let ledger = PathBuf::from(home).join(".constant").join("trail.jsonl");
            if let Some(text) = trail::read_ledger_text_strict(&ledger)? {
                for line in text.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let Ok(obj) = serde_json::from_str::<Value>(line) else {
                        continue;
                    };
                    if let Some(maybe_h) = row_matches(Some(&obj)) {
                        if let Some(h) = maybe_h {
                            tomb_handles.insert(h);
                        }
                        if let Some(c) = obj.get("conversation").and_then(Value::as_str)
                            && !c.is_empty()
                        {
                            tomb_convs.insert(c.to_string());
                        }
                        if let Some(v) = obj.get("volume_sha256").and_then(Value::as_str)
                            && !v.is_empty()
                        {
                            tomb_volumes.insert(v.to_string());
                        }
                        let from = obj.get("from").and_then(Value::as_str).unwrap_or("");
                        let to = obj.get("to").and_then(Value::as_str).unwrap_or("");
                        if !from.is_empty() && from != "record" {
                            for key in ["source_id", "conversation"] {
                                if let Some(sid) = obj.get(key).and_then(Value::as_str)
                                    && !sid.is_empty()
                                {
                                    tomb_sources.insert(format!("{from}:{sid}"));
                                }
                            }
                        }
                        if !to.is_empty()
                            && to != "record"
                            && to != "rename"
                            && let Some(tid) = obj
                                .get("target_id")
                                .or_else(|| obj.get("id"))
                                .and_then(Value::as_str)
                            && !tid.is_empty()
                        {
                            tomb_sources.insert(format!("{to}:{tid}"));
                        }
                    }
                }
            }
        }
        let (tomb_scope, tomb_target) = match &opts.selector {
            Selector::Handle(h) => (
                crate::brain::tombstone::TombstoneScope::Conversation,
                tomb_convs.iter().next().cloned().unwrap_or_else(|| h.clone()),
            ),
            Selector::MatchSha(prefix) => (
                crate::brain::tombstone::TombstoneScope::Volume,
                prefix.clone(),
            ),
            Selector::OlderThanDays(days) => (
                crate::brain::tombstone::TombstoneScope::Volume,
                format!("older-than:{days}d"),
            ),
        };
        let tombstone_id = if !target_snapshots.is_empty()
            || !tomb_convs.is_empty()
            || !tomb_handles.is_empty()
            || !tomb_volumes.is_empty()
        {
            let origin = crate::brain::tombstone::ensure_origin_id()?;
            let generation = crate::brain::tombstone::TombstoneIndex::load()?.next_generation();
            // Volume-only expiry (`--match-sha` / `--older-than`) MUST NOT populate
            // conversation-wide handles, conversation IDs, or source identities (P1-15).
            let (out_handles, out_convs, out_sources) = match tomb_scope {
                crate::brain::tombstone::TombstoneScope::Conversation => (
                    tomb_handles.into_iter().collect(),
                    tomb_convs.into_iter().collect(),
                    tomb_sources.into_iter().collect(),
                ),
                crate::brain::tombstone::TombstoneScope::Volume => {
                    (Vec::new(), Vec::new(), Vec::new())
                }
                crate::brain::tombstone::TombstoneScope::Source => {
                    (Vec::new(), Vec::new(), tomb_sources.into_iter().collect())
                }
            };
            let tomb = crate::brain::tombstone::TombstoneV1::new(
                tomb_scope,
                tomb_target,
                out_handles,
                out_convs,
                tomb_volumes.into_iter().collect(),
                out_sources,
                origin,
                generation,
            );
            let tid = tomb.event_id.clone();
            crate::brain::tombstone::append_tombstones(&[tomb])?;
            Some(tid)
        } else {
            None
        };

        // 1. Delete verified vault snapshots first, then remove empty child vault subdirs
        //    (never attempting to remove `canon_vault_root` itself).
        let mut deleted_snaps = Vec::new();
        let mut touched_dirs = BTreeSet::new();
        for snap in &target_snapshots {
            if is_inside_vault(snap, &vault_root) {
                fs::remove_file(snap)
                    .with_context(|| format!("could not delete snapshot {}", snap.display()))?;
                deleted_snaps.push(snap.clone());
                if let Some(parent) = snap.parent()
                    && parent != canon_vault_root
                    && parent != vault_root
                {
                    touched_dirs.insert(parent.to_path_buf());
                }
            }
        }
        // Rewrite trail.jsonl BEFORE deleting empty parent directories so
        // `vault_rel_key`'s `parent.canonicalize()` still resolves cleanly!
        let mut surviving_handle_chapters: BTreeSet<(String, u32)> = BTreeSet::new();
        let (purged_rows, remaining_rows) = trail::rewrite_ledger_filtered_locked(|parsed| {
            if let Some(maybe_handle) = row_matches(parsed) {
                if let Some(h) = maybe_handle {
                    if let Some(ch) = parsed
                        .and_then(|o| o.get("n"))
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                    {
                        purged_handle_chapters.insert((h.clone(), ch));
                    }
                    handles_affected.insert(h);
                }
                if let Some(obj) = parsed {
                    collect_opencode_ids_from_row(obj, &mut opencode_ids);
                }
                true
            } else {
                if let Some(obj) = parsed
                    && let Some(h) = obj.get("handle").and_then(Value::as_str)
                    && let Some(ch) = obj
                        .get("n")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                {
                    surviving_handle_chapters.insert((h.to_string(), ch));
                }
                false
            }
        })?;
        // Never treat a `(handle, chapter)` as purged if another divergent head
        // for the same handle & chapter survived the volume purge (P1-23)!
        purged_handle_chapters.retain(|hc| !surviving_handle_chapters.contains(hc));
        for dir in touched_dirs {
            // `remove_dir` only removes empty directories — never recursive.
            let _ = fs::remove_dir(&dir);
        }
        (tombstone_id, deleted_snaps, purged_rows, remaining_rows)
    };

    // 3. Prune expunged evidence from canonical engrams, observations, derived
    //    local SQLite FTS5 (VACUUM + WAL TRUNCATE), archived consultation runs,
    //    and Constant's OpenCode export cache (F-012b).
    //    Volume-only expiry (`--match-sha` / `--older-than`) ONLY prunes engrams,
    //    observations, and runs bound to the exact purged volume(s), preserving
    //    surviving chapters and divergent peer heads (P1-23)!
    if is_volume_only {
        let removed_engram_ids = crate::engram::prune_engrams_for_volumes_returning_ids(
            &purged_volume_shas,
            &purged_handle_chapters,
        )
        .context("failed to prune engrams for purged volumes")?;
        crate::hook::observe::purge_lessons(&removed_engram_ids)
            .context("failed to prune volume-matched observations")?;
    } else {
        crate::engram::prune_engrams_for_handles(&handles_affected)
            .context("failed to prune engrams for purged handles")?;
        crate::hook::observe::purge(&handles_affected).context("failed to prune observations")?;
    }
    crate::index::prune_missing()
        .context("failed to scrub purged snapshots from local SQLite FTS5 index")?;
    if let Some(const_home) = vault_root.parent() {
        crate::brain::unpack::scrub_legacy_transaction_engram_preimages(const_home)
            .context("failed to scrub legacy transaction engram preimages")?;
    }

    let empty_handles = BTreeSet::new();
    let matching_runs = collect_matching_runs(
        if is_volume_only {
            &empty_handles
        } else {
            &handles_affected
        },
        &target_rel_keys,
        &snap_strings,
        &vault_root,
        &canon_vault_root,
        match_sha_prefix,
    );
    let mut purged_runs = Vec::new();
    for (run_id, run_dir) in matching_runs {
        fs::remove_dir_all(&run_dir)
            .with_context(|| format!("could not delete archived run {}", run_dir.display()))?;
        purged_runs.push(run_id);
    }

    let matching_cache = collect_matching_opencode_cache(&opencode_ids);
    let mut purged_cache_files = Vec::new();
    if let Ok(cache_root) = opencode_cache_root()
        && let Ok(canon_cache_root) = cache_root.canonicalize()
    {
        for cache_file in matching_cache {
            if is_inside_vault(&cache_file, &canon_cache_root) {
                fs::remove_file(&cache_file).with_context(|| {
                    format!("could not delete cache file {}", cache_file.display())
                })?;
                purged_cache_files.push(cache_file);
            }
        }
    }

    Ok(PurgeReceipt {
        dry_run: false,
        snapshots: deleted_snaps,
        purged_ledger_rows: purged_rows,
        remaining_ledger_rows: remaining_rows,
        handles_affected: handles_affected.into_iter().collect(),
        purged_runs,
        purged_cache_files,
        tombstone_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn parser_validates_selectors_and_short_sha_safety() {
        let h = parse(&args("cobalt-37 --dry-run --json")).unwrap();
        assert!(matches!(h.selector, Selector::Handle(ref s) if s == "cobalt-37"));
        assert!(h.dry_run && h.json);

        let s = parse(&args("--match-sha a1b2c3d4")).unwrap();
        assert!(matches!(s.selector, Selector::MatchSha(ref p) if p == "a1b2c3d4"));

        let d = parse(&args("--older-than 30d")).unwrap();
        assert!(matches!(d.selector, Selector::OlderThanDays(30)));

        // Reject overly short SHA prefixes (safety guard) and conflicting selectors.
        assert!(parse(&args("--match-sha abc")).is_err());
        assert!(parse(&args("--match-sha zzzzzz")).is_err());
        assert!(parse(&args("cobalt-37 --older-than 7")).is_err());
        assert!(parse(&args("--dry-run")).is_err());
    }
}
