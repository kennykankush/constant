//! Derived local SQLite FTS5 index (`~/.constant/index.sqlite`) over Constant's
//! canonical Dry Master snapshots (`~/.constant/snapshots/`).
//!
//! Architecture (Kreps 2013 *The Log* / Mohan 1992 *ARIES*):
//! - `~/.constant/snapshots/*.json` + `~/.constant/trail.jsonl` remain the sole
//!   canonical source of truth.
//! - `~/.constant/index.sqlite` is a strictly derived, incrementally synced,
//!   freely rebuildable materialized view. Deleting or corrupting it never
//!   loses data; the next `constant search` or `constant index` rebuilds it
//!   automatically.
//! - `constant purge` prunes deleted snapshots from `index.sqlite` so expunged
//!   conversations can never ghost-return in search results.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::alembic::ir::UniversalSession;
use crate::alembic::render::{
    RecordItemKind, SearchMatchMode, can_relax_query, parse_search_query, record_items,
};

const SCHEMA_VERSION: &str = "constant-fts5/v4";

/// Margin (50 ms) above worst-case Unix coarse kernel `ctime` tick (`HZ=100` = 10 ms)
/// so a same-jiffy in-place rewrite ("racy-git" window) is NEVER trusted via stat-only cache.
#[cfg(unix)]
const RACY_STAT_MARGIN_NS: i128 = 50_000_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexStats {
    pub db_path: String,
    pub volumes_indexed: usize,
    pub volumes_added: usize,
    pub volumes_removed: usize,
    pub total_entries: usize,
    pub db_bytes: u64,
    pub elapsed_ms: u128,
}

#[derive(Clone, Debug)]
pub struct IndexedHit {
    pub handle: String,
    pub conv_name: String,
    pub chapter: u32,
    pub snapshot_path: String,
    pub kind: RecordItemKind,
    pub turn: usize,
    pub tool_seq: usize,
    pub label: String,
    pub snippet: String,
    pub rank: f64,
}

pub fn index_db_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant").join("index.sqlite"))
}

fn snapshots_vault_root() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant").join("snapshots"))
}

/// Exclusive advisory `flock` lock (`~/.constant/.index.lock`) serializing
/// SQLite write / rebuild / purge-vacuum operations across concurrent `constant`
/// and `constant mcp` processes without ever unlinking a live DB on `SQLITE_BUSY` (F-010).
struct IndexLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl IndexLock {
    fn acquire() -> Result<Self> {
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        let dir = PathBuf::from(home).join(".constant");
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = crate::brain::archive::open_lock_file_contained(&dir, ".index.lock")
                .with_context(|| format!("could not open index lock in {}", dir.display()))?;
            // SAFETY: `file` remains open for the lifetime of `IndexLock`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&dir)
                .with_context(|| format!("could not create {}", dir.display()))?;
            Ok(Self {})
        }
    }
}

fn is_corrupt_or_schema_mismatch(err: &anyhow::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("schema version mismatch")
        || msg.contains("database disk image is malformed")
        || msg.contains("file is not a database")
    {
        return true;
    }
    for cause in err.chain() {
        if let Some(rusqlite::Error::SqliteFailure(sqlite_err, _)) =
            cause.downcast_ref::<rusqlite::Error>()
        {
            return matches!(
                sqlite_err.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            );
        }
    }
    false
}

fn open_or_init_db(db_path: &Path, force_rebuild: bool) -> Result<Connection> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    if force_rebuild {
        remove_db_files(db_path);
    }

    let conn = match Connection::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            let err = anyhow::Error::from(e);
            if is_corrupt_or_schema_mismatch(&err) {
                remove_db_files(db_path);
                Connection::open(db_path)
                    .with_context(|| format!("could not recreate {}", db_path.display()))?
            } else {
                return Err(err).with_context(|| format!("could not open {}", db_path.display()));
            }
        }
    };

    if let Err(err) = configure_and_check_schema(&conn) {
        // NEVER unlink a live database on transient SQLITE_BUSY / lock errors (F-010)!
        // Only recreate on genuine corruption or explicit schema-version upgrade.
        if !is_corrupt_or_schema_mismatch(&err) {
            return Err(err);
        }
        drop(conn);
        remove_db_files(db_path);
        let fresh = Connection::open(db_path)
            .with_context(|| format!("could not recreate {}", db_path.display()))?;
        configure_and_check_schema(&fresh)?;
        return Ok(fresh);
    }
    Ok(conn)
}

fn remove_db_files(db_path: &Path) {
    let _ = fs::remove_file(db_path);
    let wal = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm = PathBuf::from(format!("{}-shm", db_path.display()));
    let _ = fs::remove_file(wal);
    let _ = fs::remove_file(shm);
}

fn configure_and_check_schema(conn: &Connection) -> Result<()> {
    // CRITICAL (F-010): `busy_timeout` MUST be configured BEFORE `journal_mode = WAL`
    // because changing/entering WAL mode can encounter a transient lock from another
    // process. Also cap WAL growth at 64 MiB.
    conn.execute_batch(
        "PRAGMA busy_timeout = 10000;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA journal_size_limit = 67108864;",
    )?;

    let existing_version: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .ok();

    if existing_version.as_deref() == Some(SCHEMA_VERSION) {
        // Quick integrity check on FTS table existence.
        let _: i64 = conn.query_row("SELECT count(*) FROM indexed_volumes", [], |r| r.get(0))?;
        return Ok(());
    }

    if existing_version.is_some() {
        bail!("schema version mismatch — rebuild required");
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS indexed_volumes (
             snapshot_path TEXT PRIMARY KEY,
             conv_id TEXT NOT NULL,
             handle TEXT NOT NULL,
             conv_name TEXT NOT NULL,
             chapter INTEGER NOT NULL,
             mtime_ns INTEGER NOT NULL,
             size_bytes INTEGER NOT NULL,
             volume_sha256 TEXT NOT NULL DEFAULT ''
         );
         CREATE TABLE IF NOT EXISTS volume_obs_cache (
             snapshot_path TEXT PRIMARY KEY,
             stat_stamp TEXT NOT NULL,
             racy INTEGER NOT NULL,
             vol_sha TEXT NOT NULL,
             source_sha256 TEXT,
             logical_source_sha256 TEXT,
             session_id TEXT,
             conversation_id TEXT,
             mtime_ns INTEGER NOT NULL,
             size_bytes INTEGER NOT NULL,
             stat_dev INTEGER NOT NULL,
             stat_ino INTEGER NOT NULL,
             stat_sz INTEGER NOT NULL,
             stat_mt INTEGER NOT NULL,
             stat_mtn INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS entries (
             id INTEGER PRIMARY KEY,
             snapshot_path TEXT NOT NULL,
             conv_id TEXT NOT NULL,
             handle TEXT NOT NULL,
             conv_name TEXT NOT NULL,
             chapter INTEGER NOT NULL,
             kind TEXT NOT NULL,
             turn INTEGER NOT NULL,
             tool_seq INTEGER NOT NULL,
             label TEXT NOT NULL,
             is_error INTEGER NOT NULL,
             text TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_entries_snap ON entries(snapshot_path);
         CREATE INDEX IF NOT EXISTS idx_entries_handle ON entries(handle, chapter);
         CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
             text,
             label,
             handle,
             conv_name,
             content='entries',
             content_rowid='id',
             tokenize='porter unicode61 remove_diacritics 2'
         );
         CREATE TRIGGER IF NOT EXISTS entries_ai AFTER INSERT ON entries BEGIN
             INSERT INTO entries_fts(rowid, text, label, handle, conv_name)
             VALUES (new.id, new.text, new.label, new.handle, new.conv_name);
         END;
         CREATE TRIGGER IF NOT EXISTS entries_ad AFTER DELETE ON entries BEGIN
             INSERT INTO entries_fts(entries_fts, rowid, text, label, handle, conv_name)
             VALUES ('delete', old.id, old.text, old.label, old.handle, old.conv_name);
         END;
         CREATE TRIGGER IF NOT EXISTS entries_au AFTER UPDATE ON entries BEGIN
             INSERT INTO entries_fts(entries_fts, rowid, text, label, handle, conv_name)
             VALUES ('delete', old.id, old.text, old.label, old.handle, old.conv_name);
             INSERT INTO entries_fts(rowid, text, label, handle, conv_name)
             VALUES (new.id, new.text, new.label, new.handle, new.conv_name);
         END;
         CREATE TABLE IF NOT EXISTS engrams (
             id TEXT PRIMARY KEY,
             kind TEXT NOT NULL,
             repo_root TEXT NOT NULL,
             scope_glob TEXT,
             summary TEXT NOT NULL,
             dissent_reason TEXT,
             valence REAL NOT NULL,
             wins INTEGER NOT NULL,
             losses INTEGER NOT NULL,
             provenance_handle TEXT,
             status TEXT NOT NULL,
             overruled_by TEXT,
             dream_verified INTEGER NOT NULL,
             updated_at_unix INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS engram_deps (
             engram_id TEXT NOT NULL,
             file_path TEXT NOT NULL,
             blob_sha256 TEXT NOT NULL,
             symbol_hint TEXT,
             commit_sha TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_engrams_repo ON engrams(repo_root, status);
         CREATE INDEX IF NOT EXISTS idx_engram_deps_path ON engram_deps(file_path, engram_id);",
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
        params![SCHEMA_VERSION],
    )?;
    Ok(())
}

struct DiskVolume {
    path: PathBuf,
    path_key: String,
    conv_id: String,
    handle: String,
    conv_name: String,
    chapter: u32,
    mtime_ns: i64,
    size_bytes: i64,
    vol_sha: String,
    stat: Option<crate::brain::archive::UnixFileStatTuple>,
}

fn parse_chapter_from_filename(path: &Path) -> u32 {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return 1;
    };
    let Some(rest) = stem.strip_prefix("ch") else {
        return 1;
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().unwrap_or(1)
}

#[cfg(unix)]
fn now_unix_ns() -> i128 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

#[cfg(unix)]
struct UnixPathStat {
    stamp: String,
    ctime_ns: i128,
}

#[cfg(unix)]
fn unix_regular_file_stat(path: &Path) -> std::io::Result<Option<UnixPathStat>> {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        Ok(m) => {
            if !m.file_type().is_file() {
                return Ok(None);
            }
            let ctime_ns = i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
            let stamp = format!(
                "{}:{}:{}:{}:{}:{}:{}",
                m.dev(),
                m.ino(),
                m.size(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec()
            );
            Ok(Some(UnixPathStat { stamp, ctime_ns }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn test_injection_hooks_active() -> bool {
    #[cfg(test)]
    {
        crate::brain::unpack::TEST_INJECT_OPEN_EACCES_PATH.with(|c| c.borrow().is_some())
            || crate::brain::unpack::TEST_INJECT_HEADER_READ_EIO_PATH.with(|c| c.borrow().is_some())
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Compute a zero-read stat-only fingerprint of the entire Constant vault
/// (`trail.jsonl` + `tombstones.jsonl` + all `snapshots/*/*.json`).
/// Returns `None` if any file is non-regular, unreadable, or within the 50ms
/// racy-ctime window so callers fall back to verified observation.
#[cfg(unix)]
fn compute_vault_stat_fingerprint(now_ns: i128) -> Option<String> {
    if test_injection_hooks_active() {
        return None;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let const_dir = home.join(".constant");
    let trail_path = const_dir.join("trail.jsonl");
    let tomb_path = const_dir.join("tombstones.jsonl");

    let stat_ledger = |p: &Path| -> Option<String> {
        match fs::symlink_metadata(p) {
            Ok(m) => {
                if !m.file_type().is_file() {
                    return None;
                }
                use std::os::unix::fs::MetadataExt;
                let ctime_ns = i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
                if ctime_ns + RACY_STAT_MARGIN_NS > now_ns {
                    return None;
                }
                Some(format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    m.dev(),
                    m.ino(),
                    m.size(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("missing".to_string()),
            Err(_) => None,
        }
    };

    let trail_stamp = stat_ledger(&trail_path)?;
    let tomb_stamp = stat_ledger(&tomb_path)?;

    let mut snap_entries: Vec<(String, String)> = Vec::new();
    let vault = const_dir.join("snapshots");
    match fs::symlink_metadata(&vault) {
        Ok(m) if m.file_type().is_dir() => {
            let conv_dirs = fs::read_dir(&vault).ok()?;
            for dir_entry in conv_dirs {
                let dir_entry = dir_entry.ok()?;
                let dir_path = dir_entry.path();
                let dir_meta = fs::symlink_metadata(&dir_path).ok()?;
                if !dir_meta.file_type().is_dir() {
                    continue;
                }
                let files = fs::read_dir(&dir_path).ok()?;
                for file_entry in files {
                    let file_entry = file_entry.ok()?;
                    let p = file_entry.path();
                    if p.extension().and_then(|e| e.to_str()) != Some("json") {
                        continue;
                    }
                    let st = match fs::symlink_metadata(&p) {
                        Ok(m) if m.file_type().is_file() => {
                            use std::os::unix::fs::MetadataExt;
                            let ctime_ns =
                                i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
                            if ctime_ns + RACY_STAT_MARGIN_NS > now_ns {
                                return None;
                            }
                            format!(
                                "{}:{}:{}:{}:{}:{}:{}",
                                m.dev(),
                                m.ino(),
                                m.size(),
                                m.mtime(),
                                m.mtime_nsec(),
                                m.ctime(),
                                m.ctime_nsec()
                            )
                        }
                        // Non-regular entry (e.g. symlink) or transient error: let full path handle it.
                        _ => return None,
                    };
                    snap_entries.push((p.display().to_string(), st));
                }
            }
        }
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }

    snap_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = crate::alembic::sha256::Sha256Hasher::new();
    hasher.update(b"constant-fts5/v4|trail=");
    hasher.update(trail_stamp.as_bytes());
    hasher.update(b"|tomb=");
    hasher.update(tomb_stamp.as_bytes());
    hasher.update(b"\n");
    for (k, st) in &snap_entries {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(st.as_bytes());
        hasher.update(b"\n");
    }
    Some(hasher.finalize())
}

#[derive(Clone)]
struct CachedVolumeObs {
    stat_stamp: String,
    racy: bool,
    obs: crate::brain::unpack::ObservedDryMaster,
}

fn load_volume_obs_cache(conn: &Connection) -> HashMap<String, CachedVolumeObs> {
    let mut out = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT snapshot_path, stat_stamp, racy, vol_sha, source_sha256, logical_source_sha256,
                session_id, conversation_id, mtime_ns, size_bytes,
                stat_dev, stat_ino, stat_sz, stat_mt, stat_mtn
         FROM volume_obs_cache",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        let path_key: String = r.get(0)?;
        let stat_stamp: String = r.get(1)?;
        let racy: i64 = r.get(2)?;
        let vol_sha: String = r.get(3)?;
        let source_sha256: Option<String> = r.get(4)?;
        let logical_source_sha256: Option<String> = r.get(5)?;
        let session_id: Option<String> = r.get(6)?;
        let conversation_id: Option<String> = r.get(7)?;
        let mtime_ns: i64 = r.get(8)?;
        let size_bytes: i64 = r.get(9)?;
        let stat_dev: i64 = r.get(10)?;
        let stat_ino: i64 = r.get(11)?;
        let stat_sz: i64 = r.get(12)?;
        let stat_mt: i64 = r.get(13)?;
        let stat_mtn: i64 = r.get(14)?;
        #[cfg(unix)]
        let stat = Some((
            stat_dev as u64,
            stat_ino as u64,
            stat_sz as u64,
            stat_mt,
            stat_mtn,
        ));
        #[cfg(not(unix))]
        let stat = {
            let _ = (stat_dev, stat_ino, stat_sz, stat_mt, stat_mtn);
            None
        };
        Ok((
            path_key,
            CachedVolumeObs {
                stat_stamp,
                racy: racy != 0,
                obs: crate::brain::unpack::ObservedDryMaster {
                    vol_sha,
                    hdr: crate::brain::unpack::DryMasterHeaderInfo {
                        source_sha256,
                        logical_source_sha256,
                        session_id,
                        conversation_id,
                    },
                    mtime_ns,
                    size_bytes,
                    stat,
                },
            },
        ))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        out.insert(row.0, row.1);
    }
    out
}

struct ObsCacheDelta {
    upserts: Vec<(String, CachedVolumeObs)>,
    live_paths: HashSet<String>,
}

fn collect_disk_volumes(
    conn: &Connection,
    bypass_cache: bool,
) -> Result<(Vec<DiskVolume>, ObsCacheDelta)> {
    let vault = snapshots_vault_root()?;
    if !vault.is_dir() {
        return Ok((
            Vec::new(),
            ObsCacheDelta {
                upserts: Vec::new(),
                live_paths: HashSet::new(),
            },
        ));
    }

    // Resolve ownership PER VERIFIED VOLUME (by canonical snapshot path OR exact `volume_sha256`)
    // rather than assigning one conversation ID to an entire normalized directory so colliding
    // raw conversation IDs (e.g., `a/b` vs `a:b` under `safe_dir_component`) NEVER steal each
    // other's handle, lineage heads, or FTS5 index ownership (P1-31)!
    // R9-08: Use the single shared verified local volume-ownership resolver (identical to
    // trail reconstruction and lightweight evidence eligibility) so stale path associations,
    // ambiguous SHAs/paths, and conflicting decoded identities are rejected uniformly!
    let ownership = crate::brain::unpack::LocalVolumeOwnershipResolver::from_local_trail();

    // Fail CLOSED if the tombstone ledger is corrupt/unreadable (P1-16).
    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;

    #[cfg(unix)]
    let use_cache = !bypass_cache && !test_injection_hooks_active();
    #[cfg(not(unix))]
    let use_cache = {
        let _ = bypass_cache;
        false
    };
    let obs_cache = if use_cache {
        load_volume_obs_cache(conn)
    } else {
        HashMap::new()
    };
    let mut cache_upserts: Vec<(String, CachedVolumeObs)> = Vec::new();
    let mut live_paths: HashSet<String> = HashSet::new();

    // Group candidate disk volumes by their RESOLVED `conv_id` (not by `dir_name`!) so
    // two conversations sharing a normalized directory keep completely independent head sets.
    let mut by_resolved_conv: HashMap<String, Vec<(DiskVolume, bool)>> = HashMap::new();
    let Ok(conv_dirs) = fs::read_dir(&vault) else {
        return Ok((
            Vec::new(),
            ObsCacheDelta {
                upserts: Vec::new(),
                live_paths: HashSet::new(),
            },
        ));
    };
    for dir_entry in conv_dirs.flatten() {
        let dir_path = dir_entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let Some(dir_name) = dir_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };

        let Ok(files) = fs::read_dir(&dir_path) else {
            continue;
        };
        for file_entry in files.flatten() {
            let p = file_entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let path_key = p.display().to_string();

            // P1-31, R9-08, R10-06 & Blocker #8: Reuse cached single-FD observation ONLY when
            // Unix `(dev, ino, size, mtime, mtime_nsec, ctime, ctime_nsec)` matches AND the cached
            // row was observed strictly outside the 50ms racy-ctime window. Any new, replaced,
            // racy, or ctime-bumped file runs full `observe_dry_master_single_fd`.
            #[cfg(unix)]
            let obs = {
                let pre_stat = match unix_regular_file_stat(&p) {
                    Ok(Some(st)) => st,
                    _ => continue,
                };
                if use_cache
                    && let Some(cached) = obs_cache.get(&path_key)
                    && !cached.racy
                    && cached.stat_stamp == pre_stat.stamp
                {
                    live_paths.insert(path_key.clone());
                    cached.obs.clone()
                } else {
                    let obs_started_ns = now_unix_ns();
                    let Ok(fresh) = crate::brain::unpack::observe_dry_master_single_fd(&p) else {
                        continue;
                    };
                    if let Ok(Some(post_stat)) = unix_regular_file_stat(&p) {
                        let racy = post_stat.ctime_ns + RACY_STAT_MARGIN_NS > obs_started_ns;
                        live_paths.insert(path_key.clone());
                        cache_upserts.push((
                            path_key.clone(),
                            CachedVolumeObs {
                                stat_stamp: post_stat.stamp,
                                racy,
                                obs: fresh.clone(),
                            },
                        ));
                    }
                    fresh
                }
            };
            #[cfg(not(unix))]
            let obs = {
                if !p.is_file() {
                    continue;
                }
                let Ok(fresh) = crate::brain::unpack::observe_dry_master_single_fd(&p) else {
                    continue;
                };
                fresh
            };
            let vol_sha = obs.vol_sha;
            let hdr = obs.hdr;
            let (conv_id, handle, conv_name, chapter, is_head) = match ownership
                .resolve_disk_volume(&p, Some(vol_sha.as_str()), &hdr)
            {
                crate::brain::unpack::VolumeResolution::Owned(o) => (
                    o.conv_id.clone(),
                    o.handle.clone(),
                    o.conv_name.clone(),
                    o.chapter,
                    o.is_head,
                ),
                crate::brain::unpack::VolumeResolution::Rejected => {
                    continue;
                }
                crate::brain::unpack::VolumeResolution::Absent => {
                    // Quarantine ambiguous directories AND unowned volumes lacking decoded header
                    // proof — NEVER attribute via bare directory fallback (`P1-31` & `R9-07`)!
                    if ownership.ambiguous_dirs.contains(&dir_name) {
                        continue;
                    }
                    let Some(decoded_conv) = hdr
                        .effective_conversation_id()
                        .filter(|c| !c.is_empty() && crate::trail::safe_dir_component(c) == dir_name)
                        .map(str::to_string)
                    else {
                        continue;
                    };
                    if let Some((c, h, n)) = ownership.fallback_dir_meta.get(&dir_name) {
                        if c != &decoded_conv {
                            continue;
                        }
                        (
                            c.clone(),
                            h.clone(),
                            n.clone(),
                            parse_chapter_from_filename(&p),
                            false,
                        )
                    } else {
                        (
                            decoded_conv.clone(),
                            decoded_conv.clone(),
                            decoded_conv,
                            parse_chapter_from_filename(&p),
                            false,
                        )
                    }
                }
            };

            // Filter tombstoned conversations/volumes BEFORE head selection using the EXACT same
            // single-FD `vol_sha`, `source_sha256`, and `logical_source_sha256` (`P1-16`, `R10-06`)!
            if !tomb.is_empty()
                && (tomb.is_volume_suppressed(
                    Some(vol_sha.as_str()),
                    hdr.source_sha256.as_deref(),
                    Some(&conv_id),
                    Some(&handle),
                ) || tomb.is_volume_suppressed(
                    None,
                    hdr.logical_source_sha256.as_deref(),
                    Some(&conv_id),
                    Some(&handle),
                ))
            {
                continue;
            }

            by_resolved_conv
                .entry(conv_id.clone())
                .or_default()
                .push((
                    DiskVolume {
                        path: p,
                        path_key,
                        conv_id,
                        handle,
                        conv_name,
                        chapter,
                        mtime_ns: obs.mtime_ns,
                        size_bytes: obs.size_bytes,
                        vol_sha,
                        stat: obs.stat,
                    },
                    is_head,
                ));
        }
    }

    let mut out = Vec::new();
    for (_cid, vols) in by_resolved_conv {
        let has_any_head = vols.iter().any(|(_, is_head)| *is_head);
        let max_chapter = vols.iter().map(|(v, _)| v.chapter).max().unwrap_or(0);
        for (vol, is_head) in vols {
            // R10-06: When established trail head(s) exist for this conversation, keep ONLY
            // verified trail heads — never let an unowned fallback volume with a higher
            // filename-derived chapter bypass established head ownership!
            let keep = if has_any_head {
                is_head
            } else {
                vol.chapter == max_chapter
            };
            if keep {
                out.push(vol);
            }
        }
    }
    Ok((
        out,
        ObsCacheDelta {
            upserts: cache_upserts,
            live_paths,
        },
    ))
}

fn file_mtime_size_stamp(path: Option<PathBuf>) -> String {
    let Some(path) = path else {
        return "missing".to_string();
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                let now_ns = now_unix_ns();
                let ctime_ns =
                    i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
                let racy_tag = if ctime_ns + RACY_STAT_MARGIN_NS > now_ns {
                    format!("|racy:{now_ns}")
                } else {
                    String::new()
                };
                format!(
                    "{}:{}:{}:{}:{}:{}:{}{}",
                    meta.dev(),
                    meta.ino(),
                    meta.size(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                    racy_tag
                )
            }
            Ok(_) => format!("nonregular:{}", now_unix_ns()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing".to_string(),
            Err(_) => format!("err:{}", now_unix_ns()),
        }
    }
    #[cfg(not(unix))]
    {
        let Ok(meta) = fs::metadata(&path) else {
            return "missing".to_string();
        };
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{}:{}", meta.len(), mtime_ns)
    }
}

fn engrams_file_stamp() -> String {
    // Combine BOTH `engrams.jsonl` AND `tombstones.jsonl` stamps so newly added
    // tombstones ALWAYS invalidate and re-filter the derived `engrams` SQLite table (P1-16)!
    let eng = file_mtime_size_stamp(crate::engram::engrams_path().ok());
    let tomb = file_mtime_size_stamp(crate::brain::tombstone::tombstones_path_readonly());
    format!("{eng}|tomb:{tomb}")
}

/// Incrementally synchronize `~/.constant/index.sqlite` with the latest Dry
/// Master volume per conversation on disk (or rebuild completely when
/// `force_rebuild` is true). Performs ZERO SQLite writes when snapshots and
/// `engrams.jsonl` are unchanged so `search --all` stays read-only under load.
pub fn sync_index(force_rebuild: bool) -> Result<IndexStats> {
    let _lock = IndexLock::acquire()?;
    sync_index_locked(force_rebuild, false)
}

fn sync_index_locked(force_rebuild: bool, secure_purge: bool) -> Result<IndexStats> {
    let started = Instant::now();
    let db_path = index_db_path()?;
    let mut conn = open_or_init_db(&db_path, force_rebuild)?;
    if secure_purge {
        let _ = conn.execute_batch("PRAGMA secure_delete = ON;");
    }

    let mut volumes_removed = 0usize;
    let mut volumes_added = 0usize;
    let mut wrote_anything = false;

    // Tier A fast path: when every snapshot, `trail.jsonl`, and `tombstones.jsonl` matches
    // the previously verified Unix `(dev, ino, size, mtime, ctime)` fingerprint strictly outside
    // the 50ms racy window, skip all snapshot reads/hashing and all SQLite writes.
    #[cfg(unix)]
    let vault_fast_hit = if !force_rebuild && !secure_purge {
        let cur_vault_fp = compute_vault_stat_fingerprint(now_unix_ns());
        let stored_vault_fp: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'vault_stat_stamp'",
                [],
                |r| r.get(0),
            )
            .ok();
        cur_vault_fp.is_some() && cur_vault_fp == stored_vault_fp
    } else {
        false
    };
    #[cfg(not(unix))]
    let vault_fast_hit = false;

    if !vault_fast_hit {
        let (disk_volumes, obs_delta) =
            collect_disk_volumes(&conn, force_rebuild || secure_purge)?;
        let disk_keys: HashSet<String> = disk_volumes.iter().map(|v| v.path_key.clone()).collect();

        // Read existing indexed volume stamps INCLUDING verified `volume_sha256` (`R12` Blocker #7)
        // so same-length / same-mtime volume replacements ALWAYS re-index rather than reusing or
        // relabeling stale text under new conversation metadata!
        struct ExistingIndexedVolume {
            conv_id: String,
            handle: String,
            conv_name: String,
            chapter: u32,
            mtime_ns: i64,
            size_bytes: i64,
            volume_sha256: String,
        }
        let mut existing: HashMap<String, ExistingIndexedVolume> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT snapshot_path, conv_id, handle, conv_name, chapter, mtime_ns, size_bytes, volume_sha256 FROM indexed_volumes",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    ExistingIndexedVolume {
                        conv_id: r.get(1)?,
                        handle: r.get(2)?,
                        conv_name: r.get(3)?,
                        chapter: r.get(4)?,
                        mtime_ns: r.get(5)?,
                        size_bytes: r.get(6)?,
                        volume_sha256: r.get(7)?,
                    },
                ))
            })?;
            for row in rows.flatten() {
                existing.insert(row.0, row.1);
            }
        }

        let to_remove: Vec<String> = existing
            .keys()
            .filter(|k| !disk_keys.contains(*k))
            .cloned()
            .collect();
        let mut to_upsert: Vec<&DiskVolume> = Vec::new();
        let mut to_relabel: Vec<&DiskVolume> = Vec::new();
        for v in &disk_volumes {
            match existing.get(&v.path_key) {
                Some(ex)
                    if ex.mtime_ns == v.mtime_ns
                        && ex.size_bytes == v.size_bytes
                        && !ex.volume_sha256.is_empty()
                        && ex.volume_sha256.eq_ignore_ascii_case(&v.vol_sha) =>
                {
                    if ex.conv_id != v.conv_id
                        || ex.handle != v.handle
                        || ex.conv_name != v.conv_name
                        || ex.chapter != v.chapter
                    {
                        to_relabel.push(v);
                    }
                }
                _ => to_upsert.push(v),
            }
        }

        volumes_removed = to_remove.len();

        let existing_cache_keys: Vec<String> = {
            let mut stmt = conn.prepare("SELECT snapshot_path FROM volume_obs_cache")?;
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .flatten()
                .collect()
        };
        let stale_cache_keys: Vec<String> = existing_cache_keys
            .into_iter()
            .filter(|k| !obs_delta.live_paths.contains(k))
            .collect();

        #[cfg(unix)]
        let next_vault_fp = compute_vault_stat_fingerprint(now_unix_ns());
        #[cfg(not(unix))]
        let next_vault_fp: Option<String> = None;
        let stored_vault_fp: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'vault_stat_stamp'",
                [],
                |r| r.get(0),
            )
            .ok();
        let vault_fp_changed = next_vault_fp != stored_vault_fp;

        if !to_remove.is_empty()
            || !to_upsert.is_empty()
            || !to_relabel.is_empty()
            || !obs_delta.upserts.is_empty()
            || !stale_cache_keys.is_empty()
            || vault_fp_changed
        {
            let tx = conn.transaction()?;
            {
                let mut del_entries = tx.prepare("DELETE FROM entries WHERE snapshot_path = ?1")?;
                let mut del_vol =
                    tx.prepare("DELETE FROM indexed_volumes WHERE snapshot_path = ?1")?;
                for key in &to_remove {
                    del_entries.execute(params![key])?;
                    del_vol.execute(params![key])?;
                }

                let mut del_cache =
                    tx.prepare("DELETE FROM volume_obs_cache WHERE snapshot_path = ?1")?;
                for key in &stale_cache_keys {
                    del_cache.execute(params![key])?;
                }
                let mut ins_cache = tx.prepare(
                    "INSERT OR REPLACE INTO volume_obs_cache
                     (snapshot_path, stat_stamp, racy, vol_sha, source_sha256, logical_source_sha256,
                      session_id, conversation_id, mtime_ns, size_bytes,
                      stat_dev, stat_ino, stat_sz, stat_mt, stat_mtn)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                )?;
                for (path_key, c) in &obs_delta.upserts {
                    let (dev, ino, sz, mt, mtn) = c.obs.stat.unwrap_or((0, 0, 0, 0, 0));
                    ins_cache.execute(params![
                        path_key,
                        c.stat_stamp,
                        if c.racy { 1i64 } else { 0i64 },
                        c.obs.vol_sha,
                        c.obs.hdr.source_sha256,
                        c.obs.hdr.logical_source_sha256,
                        c.obs.hdr.session_id,
                        c.obs.hdr.conversation_id,
                        c.obs.mtime_ns,
                        c.obs.size_bytes,
                        dev as i64,
                        ino as i64,
                        sz as i64,
                        mt,
                        mtn,
                    ])?;
                }

                let mut upd_vol = tx.prepare(
                    "UPDATE indexed_volumes SET conv_id = ?1, handle = ?2, conv_name = ?3, chapter = ?4 WHERE snapshot_path = ?5",
                )?;
                let mut upd_ent = tx.prepare(
                    "UPDATE entries SET conv_id = ?1, handle = ?2, conv_name = ?3, chapter = ?4 WHERE snapshot_path = ?5",
                )?;
                for v in &to_relabel {
                    upd_vol.execute(params![v.conv_id, v.handle, v.conv_name, v.chapter, v.path_key])?;
                    upd_ent.execute(params![v.conv_id, v.handle, v.conv_name, v.chapter, v.path_key])?;
                }

                let mut ins_vol = tx.prepare(
                    "INSERT OR REPLACE INTO indexed_volumes
                     (snapshot_path, conv_id, handle, conv_name, chapter, mtime_ns, size_bytes, volume_sha256)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                let mut ins_ent = tx.prepare(
                    "INSERT INTO entries
                     (snapshot_path, conv_id, handle, conv_name, chapter, kind, turn, tool_seq, label, is_error, text)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?;

                for v in &to_upsert {
                    // Always invalidate any stale derived rows for `v.path_key` if the current disk
                    // observation cannot be verified and consumed consistently (`R12` Blocker #7)!
                    let mut invalidate_stale = |path_key: &str| -> Result<()> {
                        del_entries.execute(params![path_key])?;
                        del_vol.execute(params![path_key])?;
                        del_cache.execute(params![path_key])?;
                        Ok(())
                    };
                    // Bounded streaming parse via `open_regular_no_follow` + live `fstat` & streamed
                    // SHA-256 verification against `v.vol_sha` & `v.stat` (`Blocker #8` & Phase 1C)
                    // so a pathname swap (`A -> B`) between ownership resolution and indexing read
                    // can NEVER insert `B`'s messages under `A`'s handle/chapter!
                    const MAX_INDEX_SNAPSHOT_BYTES: i64 = 512 * 1024 * 1024;
                    if v.size_bytes > MAX_INDEX_SNAPSHOT_BYTES {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    }
                    let Ok(file) = crate::brain::archive::open_regular_no_follow(&v.path) else {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    };
                    let matches_expected_stat = |m: &fs::Metadata| -> bool {
                        #[cfg(unix)]
                        if let Some((dev, ino, sz, mt, mtn)) = v.stat {
                            use std::os::unix::fs::MetadataExt;
                            return m.dev() == dev
                                && m.ino() == ino
                                && m.size() == sz
                                && m.mtime() == mt
                                && m.mtime_nsec() == mtn;
                        }
                        m.len().min(i64::MAX as u64) as i64 == v.size_bytes
                    };
                    let Ok(meta_pre) = file.metadata() else {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    };
                    if !matches_expected_stat(&meta_pre) {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    }
                    struct HashingReader<R> {
                        inner: R,
                        hasher: crate::alembic::sha256::Sha256Hasher,
                        bytes_read: u64,
                        max_bytes: u64,
                    }
                    impl<R: std::io::Read> std::io::Read for HashingReader<R> {
                        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                            let n = self.inner.read(buf)?;
                            self.bytes_read = self.bytes_read.saturating_add(n as u64);
                            if self.bytes_read > self.max_bytes {
                                return Err(std::io::Error::other(
                                    "snapshot grew past index limit",
                                ));
                            }
                            if n > 0 {
                                self.hasher.update(&buf[..n]);
                            }
                            Ok(n)
                        }
                    }
                    let mut hr = HashingReader {
                        inner: std::io::BufReader::new(file),
                        hasher: crate::alembic::sha256::Sha256Hasher::new(),
                        bytes_read: 0,
                        max_bytes: MAX_INDEX_SNAPSHOT_BYTES as u64,
                    };
                    let Ok(session) = serde_json::from_reader::<_, UniversalSession>(&mut hr) else {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    };
                    // Drain any trailing whitespace/bytes to EOF so SHA-256 covers the entire file.
                    let mut drain_buf = [0u8; 4096];
                    let mut drain_ok = true;
                    loop {
                        match std::io::Read::read(&mut hr, &mut drain_buf) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(_) => {
                                drain_ok = false;
                                break;
                            }
                        }
                    }
                    if !drain_ok {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    }
                    let actual_sha = hr.hasher.finalize();
                    let post_ok = hr
                        .inner
                        .get_ref()
                        .metadata()
                        .is_ok_and(|m| matches_expected_stat(&m));
                    if !post_ok || !actual_sha.eq_ignore_ascii_case(&v.vol_sha) {
                        invalidate_stale(&v.path_key)?;
                        continue;
                    }
                    del_entries.execute(params![v.path_key])?;
                    let items = record_items(&session, true);
                    for item in items {
                        let (kind_str, is_err) = match item.kind {
                            RecordItemKind::Turn => ("turn", 0i64),
                            RecordItemKind::ToolCall => ("tool_call", 0i64),
                            RecordItemKind::ToolResult { is_error } => {
                                ("tool_result", i64::from(is_error))
                            }
                        };
                        ins_ent.execute(params![
                            v.path_key,
                            v.conv_id,
                            v.handle,
                            v.conv_name,
                            v.chapter as i64,
                            kind_str,
                            item.turn as i64,
                            item.tool_seq as i64,
                            item.label,
                            is_err,
                            item.text,
                        ])?;
                    }
                    ins_vol.execute(params![
                        v.path_key,
                        v.conv_id,
                        v.handle,
                        v.conv_name,
                        v.chapter as i64,
                        v.mtime_ns,
                        v.size_bytes,
                        v.vol_sha,
                    ])?;
                    volumes_added += 1;
                }

                if let Some(ref fp) = next_vault_fp {
                    tx.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('vault_stat_stamp', ?1)",
                        params![fp],
                    )?;
                } else {
                    tx.execute("DELETE FROM meta WHERE key = 'vault_stat_stamp'", [])?;
                }
            }
            tx.commit()?;
            wrote_anything = true;
        }
    }

    // Mirror canonical `~/.constant/engrams.jsonl` ONLY when its `(size, mtime)`
    // stamp changed so read-heavy `search --all` does zero SQLite writes (F-010).
    let cur_engram_stamp = engrams_file_stamp();
    let stored_engram_stamp: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'engrams_stamp'",
            [],
            |r| r.get(0),
        )
        .ok();
    if force_rebuild || stored_engram_stamp.as_deref() != Some(cur_engram_stamp.as_str()) {
        match crate::engram::load_engrams() {
            Ok(engrams) => {
                let tomb = crate::brain::tombstone::TombstoneIndex::load()?;
                let tx = conn.transaction()?;
                tx.execute("DELETE FROM engram_deps", [])?;
                tx.execute("DELETE FROM engrams", [])?;
                {
                    let mut ins_e = tx.prepare(
                        "INSERT INTO engrams (id, kind, repo_root, scope_glob, summary, dissent_reason, valence, wins, losses, provenance_handle, status, overruled_by, dream_verified, updated_at_unix)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    )?;
                    let mut ins_d = tx.prepare(
                        "INSERT INTO engram_deps (engram_id, file_path, blob_sha256, symbol_hint, commit_sha)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    for e in &engrams {
                        // Exclude tombstoned engrams from derived SQLite index (P1-16)!
                        if let Some(ref prov) = e.provenance
                            && tomb.is_volume_suppressed(
                                None,
                                prov.source_sha256.as_deref(),
                                None,
                                Some(&prov.handle),
                            )
                        {
                            continue;
                        }
                        ins_e.execute(params![
                            e.id,
                            e.kind.label(),
                            e.repo_root,
                            e.scope_glob,
                            e.summary,
                            e.dissent_reason,
                            e.valence as f64,
                            e.wins as i64,
                            e.losses as i64,
                            e.provenance.as_ref().map(|p| p.handle.as_str()),
                            e.status.label(),
                            e.overruled_by,
                            if e.dream_verified { 1i64 } else { 0i64 },
                            e.updated_at_unix,
                        ])?;
                        for d in &e.deps {
                            ins_d.execute(params![
                                e.id,
                                d.file_path,
                                d.blob_sha256,
                                d.symbol_hint,
                                d.commit_sha,
                            ])?;
                        }
                    }
                }
                tx.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('engrams_stamp', ?1)",
                    params![cur_engram_stamp],
                )?;
                tx.commit()?;
                wrote_anything = true;
            }
            Err(err) => {
                // R10-08: Fail CLOSED when `engrams.jsonl` contains an oversized historical
                // row/veto or unreadable ledger — purge cached derived engram tables so stale
                // un-vetoed rows cannot remain queryable, do NOT advance `engrams_stamp`, and
                // surface the error explicitly!
                let tx = conn.transaction()?;
                tx.execute("DELETE FROM engram_deps", [])?;
                tx.execute("DELETE FROM engrams", [])?;
                tx.execute("DELETE FROM meta WHERE key = 'engrams_stamp'", [])?;
                tx.commit()?;
                return Err(err).context(
                    "failed to index engrams.jsonl (cleared derived engram cache fail-closed — R10-08)",
                );
            }
        }
    }

    if secure_purge {
        // Compliance expungement (F-012b): reclaim freed pages and verify WAL
        // truncation completed (`busy == 0`) so zero purged plaintext bytes
        // survive in `index.sqlite` or `-wal`.
        conn.execute_batch("VACUUM;")?;
        let mut checkpoint_clean = false;
        for _ in 0..8 {
            let (busy, _log, _ckpt): (i64, i64, i64) =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            if busy == 0 {
                checkpoint_clean = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !checkpoint_clean {
            anyhow::bail!(
                "FTS5 WAL checkpoint stayed busy during secure purge; close active readers and re-run `constant index --rebuild`"
            );
        }
    } else if force_rebuild {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    } else if wrote_anything {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }

    let volumes_indexed: usize = conn
        .query_row("SELECT count(*) FROM indexed_volumes", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as usize;
    let total_entries: usize = conn
        .query_row("SELECT count(*) FROM entries", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0) as usize;
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let db_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0)
        + fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    Ok(IndexStats {
        db_path: db_path.display().to_string(),
        volumes_indexed,
        volumes_added,
        volumes_removed,
        total_entries,
        db_bytes,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

/// Remove any indexed volumes that were deleted from disk (called by `constant purge`),
/// scrubbing freed SQLite pages via `VACUUM` + `wal_checkpoint(TRUNCATE)` so zero
/// expunged plaintext remains on disk (F-012b).
pub fn prune_missing() -> Result<usize> {
    let db_path = index_db_path()?;
    if !db_path.is_file() {
        return Ok(0);
    }
    let _lock = IndexLock::acquire()?;
    let stats = sync_index_locked(false, true)?;
    Ok(stats.volumes_removed)
}

/// Build a safe FTS5 `MATCH` expression from parsed DNF query branches
/// (OR of AND-branches). Returns `None` if any branch contains zero
/// alphanumeric tokens (so caller falls back cleanly to SQL `LIKE`).
fn build_fts_query(branches: &[Vec<String>]) -> Option<String> {
    if branches.is_empty() {
        return None;
    }
    let mut branch_exprs = Vec::with_capacity(branches.len());
    for branch in branches {
        let mut parts = Vec::new();
        for raw in branch {
            // Extract contiguous alphanumeric/underscore runs so punctuation
            // like `src/auth.rs:42` or quoted phrases like `"black screen"`
            // become safe exact FTS5 tokens `"src" AND "auth" AND "rs" AND "42"`.
            let mut cur = String::new();
            for ch in raw.chars() {
                if ch.is_alphanumeric() || ch == '_' {
                    cur.push(ch);
                } else if !cur.is_empty() {
                    parts.push(format!("\"{}\"", cur.replace('"', "")));
                    cur.clear();
                }
            }
            if !cur.is_empty() {
                parts.push(format!("\"{}\"", cur.replace('"', "")));
            }
        }
        if parts.is_empty() {
            // A punctuation-only branch can't be represented in FTS5; let LIKE handle all branches.
            return None;
        }
        if branches.len() > 1 {
            branch_exprs.push(format!("({})", parts.join(" AND ")));
        } else {
            branch_exprs.push(parts.join(" AND "));
        }
    }
    Some(branch_exprs.join(" OR "))
}

fn make_snippet(text: &str, branches: &[Vec<String>], max_chars: usize) -> String {
    let display = crate::alembic::render::unwrap_antigravity_request(text)
        .filter(|inner| {
            let low = inner.to_lowercase();
            branches.is_empty()
                || branches
                    .iter()
                    .flat_map(|b| b.iter())
                    .any(|t| !t.is_empty() && low.contains(t.as_str()))
        })
        .unwrap_or(text);
    let single_line: String = display
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .collect();
    let total = single_line.chars().count();
    if total <= max_chars {
        return single_line.trim().to_string();
    }

    let lower = single_line.to_ascii_lowercase();
    // Pick the first term across branches that actually appears in `text` so
    // `zoom OR caption` centers on `"caption"` when `"caption"` was the match.
    let match_char_ix = branches
        .iter()
        .flat_map(|b| b.iter())
        .find_map(|term| {
            if term.is_empty() {
                None
            } else {
                lower
                    .find(term.as_str())
                    .map(|byte_ix| lower[..byte_ix].chars().count())
            }
        })
        .unwrap_or(0);

    let start = match_char_ix.saturating_sub(max_chars / 3);
    let end = (start + max_chars).min(total);
    let slice: String = single_line
        .chars()
        .skip(start)
        .take(end - start)
        .collect();
    let mut out = String::new();
    if start > 0 {
        out.push('\u{2026}');
    }
    out.push_str(slice.trim());
    if end < total {
        out.push('\u{2026}');
    }
    out
}

fn execute_fts_branches(
    conn: &Connection,
    branches: &[Vec<String>],
    base_conds: &[String],
    base_params: &[rusqlite::types::Value],
    limit: usize,
    rank_by_coverage: bool,
) -> Result<(Vec<IndexedHit>, usize)> {
    const COVERAGE_SCAN_CAP: usize = 5_000;
    let unique_terms: Vec<&str> = if rank_by_coverage {
        let mut seen = Vec::new();
        for b in branches {
            for t in b {
                if !seen.contains(&t.as_str()) {
                    seen.push(t.as_str());
                }
            }
        }
        seen
    } else {
        Vec::new()
    };

    let mut rows_out: Vec<IndexedHit> = Vec::new();
    let mut scored_out: Vec<(usize, IndexedHit)> = Vec::new();
    let mut total_hits = 0usize;

    if let Some(fts_expr) = build_fts_query(branches) {
        let mut all_params = vec![rusqlite::types::Value::Text(fts_expr)];
        all_params.extend(base_params.iter().cloned());
        let extra_where = if base_conds.is_empty() {
            String::new()
        } else {
            format!(" AND {}", base_conds.join(" AND "))
        };
        let sql = format!(
            "SELECT e.handle, e.conv_name, e.chapter, e.snapshot_path, e.kind, e.turn,
                    e.tool_seq, e.label, e.is_error, e.text, bm25(entries_fts) AS rank
             FROM entries_fts
             JOIN entries e ON e.id = entries_fts.rowid
             WHERE entries_fts MATCH ?{extra_where}
             ORDER BY rank ASC, e.chapter DESC, e.turn DESC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let iter = stmt.query_map(rusqlite::params_from_iter(all_params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u32,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? as usize,
                r.get::<_, i64>(6)? as usize,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)? != 0,
                r.get::<_, String>(9)?,
                r.get::<_, f64>(10)?,
            ))
        })?;

        for row in iter.flatten() {
            let text_lower = row.9.to_ascii_lowercase();
            let label_lower = row.7.to_ascii_lowercase();
            let exact_ok = branches.iter().any(|branch| {
                branch.iter().all(|t| {
                    if t.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        if branches.len() == 1 {
                            true
                        } else {
                            text_lower.contains(t.as_str()) || label_lower.contains(t.as_str())
                        }
                    } else {
                        text_lower.contains(t.as_str()) || label_lower.contains(t.as_str())
                    }
                })
            });
            if !exact_ok {
                continue;
            }
            total_hits += 1;
            let kind = match row.4.as_str() {
                "tool_call" => RecordItemKind::ToolCall,
                "tool_result" => RecordItemKind::ToolResult { is_error: row.8 },
                _ => RecordItemKind::Turn,
            };
            if rank_by_coverage {
                if scored_out.len() < COVERAGE_SCAN_CAP {
                    let coverage = unique_terms
                        .iter()
                        .filter(|&&t| text_lower.contains(t) || label_lower.contains(t))
                        .count();
                    scored_out.push((
                        coverage,
                        IndexedHit {
                            handle: row.0,
                            conv_name: row.1,
                            chapter: row.2,
                            snapshot_path: row.3,
                            kind,
                            turn: row.5,
                            tool_seq: row.6,
                            label: row.7,
                            snippet: make_snippet(&row.9, branches, 160),
                            rank: row.10,
                        },
                    ));
                }
            } else if rows_out.len() < limit {
                rows_out.push(IndexedHit {
                    handle: row.0,
                    conv_name: row.1,
                    chapter: row.2,
                    snapshot_path: row.3,
                    kind,
                    turn: row.5,
                    tool_seq: row.6,
                    label: row.7,
                    snippet: make_snippet(&row.9, branches, 160),
                    rank: row.10,
                });
            }
        }
    }

    // Zero-false-negative fallback: if FTS5 yielded 0 hits (e.g., searching an
    // internal substring like `session` inside `parseSession`, or pure symbols),
    // fall back to case-insensitive SQL LIKE containment over the DNF branches.
    if total_hits == 0 {
        let mut conds = base_conds.to_vec();
        let mut all_params = base_params.to_vec();
        let mut or_clauses = Vec::with_capacity(branches.len());
        for branch in branches {
            let mut and_clauses = Vec::with_capacity(branch.len());
            for t in branch {
                and_clauses.push(
                    "(lower(e.text) LIKE ? ESCAPE '\\' OR lower(e.label) LIKE ? ESCAPE '\\')"
                        .to_string(),
                );
                let escaped = t
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_");
                let pat = format!("%{escaped}%");
                all_params.push(rusqlite::types::Value::Text(pat.clone()));
                all_params.push(rusqlite::types::Value::Text(pat));
            }
            if !and_clauses.is_empty() {
                or_clauses.push(format!("({})", and_clauses.join(" AND ")));
            }
        }
        if !or_clauses.is_empty() {
            conds.push(format!("({})", or_clauses.join(" OR ")));
        }
        let where_clause = if conds.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conds.join(" AND "))
        };
        let sql = format!(
            "SELECT e.handle, e.conv_name, e.chapter, e.snapshot_path, e.kind, e.turn,
                    e.tool_seq, e.label, e.is_error, e.text
             FROM entries e
             {where_clause}
             ORDER BY e.chapter DESC, e.turn DESC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let iter = stmt.query_map(rusqlite::params_from_iter(all_params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u32,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? as usize,
                r.get::<_, i64>(6)? as usize,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)? != 0,
                r.get::<_, String>(9)?,
            ))
        })?;
        for row in iter.flatten() {
            total_hits += 1;
            let kind = match row.4.as_str() {
                "tool_call" => RecordItemKind::ToolCall,
                "tool_result" => RecordItemKind::ToolResult { is_error: row.8 },
                _ => RecordItemKind::Turn,
            };
            if rank_by_coverage {
                if scored_out.len() < COVERAGE_SCAN_CAP {
                    let text_lower = row.9.to_ascii_lowercase();
                    let label_lower = row.7.to_ascii_lowercase();
                    let coverage = unique_terms
                        .iter()
                        .filter(|&&t| text_lower.contains(t) || label_lower.contains(t))
                        .count();
                    scored_out.push((
                        coverage,
                        IndexedHit {
                            handle: row.0,
                            conv_name: row.1,
                            chapter: row.2,
                            snapshot_path: row.3,
                            kind,
                            turn: row.5,
                            tool_seq: row.6,
                            label: row.7,
                            snippet: make_snippet(&row.9, branches, 160),
                            rank: 0.0,
                        },
                    ));
                }
            } else if rows_out.len() < limit {
                rows_out.push(IndexedHit {
                    handle: row.0,
                    conv_name: row.1,
                    chapter: row.2,
                    snapshot_path: row.3,
                    kind,
                    turn: row.5,
                    tool_seq: row.6,
                    label: row.7,
                    snippet: make_snippet(&row.9, branches, 160),
                    rank: 0.0,
                });
            }
        }
    }

    if rank_by_coverage {
        scored_out.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.rank.total_cmp(&b.1.rank))
                .then_with(|| b.1.chapter.cmp(&a.1.chapter))
                .then_with(|| b.1.turn.cmp(&a.1.turn))
        });
        rows_out = scored_out
            .into_iter()
            .take(limit)
            .map(|(_, hit)| hit)
            .collect();
    }

    Ok((rows_out, total_hits))
}

/// Fast BM25-ranked search over `~/.constant/index.sqlite` across either ONE
/// handle or ALL recorded Dry Masters (`handle_filter = None`), returning the
/// explicit [`SearchMatchMode`].
///
/// Supports space-separated AND terms, uppercase `OR` / `|` disjunctions, and
/// double-quoted phrases. Multi-word plain queries with 0 strict hits
/// automatically fall back to ranked partial matches (`SearchMatchMode::RelaxedAny`).
pub fn search_fts_with_mode(
    query: &str,
    handle_filter: Option<&str>,
    chapter_filter: Option<u32>,
    include_tools: bool,
    role_filter: Option<&str>,
    limit: usize,
) -> Result<(Vec<IndexedHit>, usize, u128, SearchMatchMode)> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), 0, 0, SearchMatchMode::AllTerms));
    }
    // Hold `IndexLock` across incremental sync + open + query so a concurrent
    // `constant index --rebuild` cannot unlink the DB file in the window
    // between `sync_index` and `open_or_init_db`.
    let _lock = IndexLock::acquire()?;
    let _ = sync_index_locked(false, false)?;
    let db_path = index_db_path()?;
    let conn = open_or_init_db(&db_path, false)?;

    let q_started = Instant::now();
    let branches = parse_search_query(trimmed);
    if branches.is_empty() {
        return Ok((Vec::new(), 0, 0, SearchMatchMode::AllTerms));
    }

    let mut base_conds: Vec<String> = Vec::new();
    let mut base_params: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(h) = handle_filter {
        base_conds.push("e.handle = ?".to_string());
        base_params.push(rusqlite::types::Value::Text(h.to_string()));
    }
    if let Some(ch) = chapter_filter {
        base_conds.push("e.chapter = ?".to_string());
        base_params.push(rusqlite::types::Value::Integer(ch as i64));
    }
    if !include_tools {
        base_conds.push("e.kind = 'turn'".to_string());
    }
    if let Some(role) = role_filter {
        base_conds.push("lower(e.label) = lower(?)".to_string());
        base_params.push(rusqlite::types::Value::Text(role.to_string()));
    }

    let (hits, total_hits) =
        execute_fts_branches(&conn, &branches, &base_conds, &base_params, limit, false)?;
    if total_hits > 0 || !can_relax_query(trimmed, &branches) {
        return Ok((
            hits,
            total_hits,
            q_started.elapsed().as_micros(),
            SearchMatchMode::AllTerms,
        ));
    }

    // Relaxed multi-term best-match fallback: turns matching the most distinct
    // query keywords rank first, with ties broken by BM25 relevance.
    let mut relaxed_branches: Vec<Vec<String>> = Vec::new();
    for term in &branches[0] {
        if !relaxed_branches.iter().any(|b| b[0] == *term) {
            relaxed_branches.push(vec![term.clone()]);
        }
    }
    let (relaxed_hits, relaxed_total) = execute_fts_branches(
        &conn,
        &relaxed_branches,
        &base_conds,
        &base_params,
        limit,
        true,
    )?;
    let mode = if relaxed_total > 0 {
        SearchMatchMode::RelaxedAny
    } else {
        SearchMatchMode::AllTerms
    };
    Ok((
        relaxed_hits,
        relaxed_total,
        q_started.elapsed().as_micros(),
        mode,
    ))
}

/// Fast BM25-ranked search over `~/.constant/index.sqlite` across either ONE
/// handle or ALL recorded Dry Masters (`handle_filter = None`).
pub fn search_fts(
    query: &str,
    handle_filter: Option<&str>,
    chapter_filter: Option<u32>,
    include_tools: bool,
    role_filter: Option<&str>,
    limit: usize,
) -> Result<(Vec<IndexedHit>, usize, u128)> {
    let (hits, total, us, _) = search_fts_with_mode(
        query,
        handle_filter,
        chapter_filter,
        include_tools,
        role_filter,
        limit,
    )?;
    Ok((hits, total, us))
}

/// CLI entrypoint: `constant index [--rebuild] [--json]`
pub fn run_index(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant index \u{2014} build or sync the derived local SQLite FTS5 search index

USAGE
  constant index [--rebuild] [--json]

WHAT IT DOES
  Incrementally indexes all canonical Dry Master snapshots under
  `~/.constant/snapshots/` into `~/.constant/index.sqlite` (SQLite FTS5,
  BM25-ranked) for sub-5ms cross-session search via `constant search --all`.
  The index is strictly derived and can be deleted or rebuilt at any time.

EXAMPLES
  constant index
  constant index --rebuild --json
"
        );
        return Ok(());
    }
    let mut rebuild = false;
    let mut json_out = false;
    for arg in rest {
        match arg.as_str() {
            "--rebuild" => rebuild = true,
            "--json" => json_out = true,
            other => bail!("unknown flag for `constant index`: {other}"),
        }
    }

    let stats = sync_index(rebuild)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "rebuild": rebuild,
                "db_path": stats.db_path,
                "volumes_indexed": stats.volumes_indexed,
                "volumes_added": stats.volumes_added,
                "volumes_removed": stats.volumes_removed,
                "total_entries": stats.total_entries,
                "db_bytes": stats.db_bytes,
                "elapsed_ms": stats.elapsed_ms,
            }))?
        );
    } else {
        println!(
            "indexed {} volume(s), {} entries ({} added, {} pruned) in {}ms ({})",
            stats.volumes_indexed,
            stats.total_entries,
            stats.volumes_added,
            stats.volumes_removed,
            stats.elapsed_ms,
            stats.db_path
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts_query_builder_handles_paths_punctuation_plain_and_or_terms() {
        assert_eq!(
            build_fts_query(&parse_search_query("auth timeout")),
            Some("\"auth\" AND \"timeout\"".to_string())
        );
        assert_eq!(
            build_fts_query(&parse_search_query("src/ask.rs:42")),
            Some("\"src\" AND \"ask\" AND \"rs\" AND \"42\"".to_string())
        );
        assert_eq!(
            build_fts_query(&parse_search_query("zoom OR caption OR music")),
            Some("(\"zoom\") OR (\"caption\") OR (\"music\")".to_string())
        );
        assert_eq!(
            build_fts_query(&parse_search_query("foundry vm | \"black screen\"")),
            Some("(\"foundry\" AND \"vm\") OR (\"black\" AND \"screen\")".to_string())
        );
        assert_eq!(build_fts_query(&parse_search_query(":::")), None);
    }

    #[test]
    fn snippet_centers_around_match_including_or_branches() {
        let long = format!("{} NEEDLE_TOKEN {}", "a".repeat(200), "b".repeat(200));
        let s = make_snippet(&long, &parse_search_query("needle_token"), 80);
        assert!(s.contains("NEEDLE_TOKEN"), "snippet missed term: {s}");
        assert!(s.starts_with('\u{2026}'));
        assert!(s.ends_with('\u{2026}'));

        // When first OR branch is absent, snippet must center on the matching branch!
        let s_or = make_snippet(&long, &parse_search_query("absent OR needle_token"), 80);
        assert!(s_or.contains("NEEDLE_TOKEN"), "OR snippet missed matched branch: {s_or}");
    }

    #[test]
    fn vault_stat_cache_fast_path_and_same_length_rewrite_detection() {
        let _guard = crate::TEST_HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "constant-index-cache-{}",
            uuid::Uuid::new_v4()
        ));
        let snap_dir = tmp.join(".constant").join("snapshots").join("conv-alpha");
        fs::create_dir_all(&snap_dir).unwrap();
        let snap_path = snap_dir.join("ch01-from-claude.json");

        let make_snap = |token: &str| {
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {
                    "session_id": "conv-alpha",
                    "source_format": "claude",
                    "extra": { "constant": { "conversation_id": "conv-alpha" } }
                },
                "events": [{
                    "kind": "message",
                    "role": "user",
                    "blocks": [{"kind": "text", "text": format!("needle {token}")}]
                }]
            })
            .to_string()
        };

        let body_a = make_snap("ALPHA_1111");
        let body_b = make_snap("BRAVO_2222");
        assert_eq!(body_a.len(), body_b.len(), "test requires exact same-length payloads");
        fs::write(&snap_path, &body_a).unwrap();

        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", &tmp) };

        // Sleep past 50ms racy window so the initial sync marks the observation clean.
        std::thread::sleep(std::time::Duration::from_millis(75));
        let s1 = sync_index(false).unwrap();
        assert_eq!(s1.volumes_indexed, 1);
        assert_eq!(s1.volumes_added, 1);

        // Second sync on unchanged vault hits Tier A fast path (0 added, 0 removed).
        let s2 = sync_index(false).unwrap();
        assert_eq!(s2.volumes_indexed, 1);
        assert_eq!(s2.volumes_added, 0);
        assert_eq!(s2.volumes_removed, 0);

        // Verify `vault_stat_stamp` and clean `volume_obs_cache` row exist.
        let conn = Connection::open(index_db_path().unwrap()).unwrap();
        let stamp: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'vault_stat_stamp'",
                [],
                |r| r.get(0),
            )
            .expect("expected populated vault_stat_stamp");
        assert!(!stamp.is_empty());
        let racy_flag: i64 = conn
            .query_row("SELECT racy FROM volume_obs_cache LIMIT 1", [], |r| r.get(0))
            .expect("expected cached volume obs row");
        assert_eq!(racy_flag, 0);
        drop(conn);

        // Overwrite snapshot in-place with EXACT same byte length AND immediately sync:
        // kernel `ctime` advances (and falls inside racy window), so FTS5 MUST re-index!
        std::thread::sleep(std::time::Duration::from_millis(75));
        fs::write(&snap_path, &body_b).unwrap();
        let (hits_b, _, _, _) =
            search_fts_with_mode("BRAVO_2222", None, None, true, None, 5).unwrap();
        assert_eq!(hits_b.len(), 1, "same-length overwrite must be detected and re-indexed");
        let (hits_a, _, _, _) =
            search_fts_with_mode("ALPHA_1111", None, None, true, None, 5).unwrap();
        assert!(hits_a.is_empty(), "stale token must be evicted after same-length overwrite");

        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
