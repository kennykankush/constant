//! Durable purge suppression tombstones (`~/.constant/tombstones.jsonl`).
//!
//! Invariant: `constant purge` leaves native runtime session stores untouched
//! (Originals are seeds, never targets). Without durable tombstones, bulk
//! `constant record --sync` or cross-machine `brain unpack` would immediately
//! resurrect purged conversations.
//!
//! Guarantees:
//! - Non-creating reads (`load_tombstones()` never creates dirs or lock files).
//! - Exclusive `flock` (`~/.constant/.tombstones.lock`) + atomic temp sibling +
//!   fsync + rename + parent-dir fsync on every write.
//! - Monotonic union deduplicated by `event_id` for cross-machine replay safety.
//! - Stable per-machine `origin_id` stored under `~/.constant/origin-id`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const TOMBSTONE_SCHEMA: &str = "constant-tombstone/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneScope {
    /// Suppresses an entire conversation lineage (handle, conversation_id, and all known sources/volumes).
    Conversation,
    /// Suppresses specific immutable Dry Master volume digest(s) (e.g. `--match-sha` / `--older-than`).
    Volume,
    /// Suppresses a specific native source identity (`<runtime>:<native_id>`).
    Source,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneV1 {
    pub schema: String,
    pub event_id: String,
    pub origin_id: String,
    pub ts: u64,
    pub scope: TombstoneScope,
    pub target_identity: String,
    #[serde(default)]
    pub affected_handles: Vec<String>,
    #[serde(default)]
    pub affected_conversation_ids: Vec<String>,
    #[serde(default)]
    pub affected_volume_ids: Vec<String>,
    #[serde(default)]
    pub affected_source_identities: Vec<String>,
    pub causal_generation: u64,
}

impl TombstoneV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scope: TombstoneScope,
        target_identity: String,
        affected_handles: Vec<String>,
        affected_conversation_ids: Vec<String>,
        affected_volume_ids: Vec<String>,
        affected_source_identities: Vec<String>,
        origin_id: String,
        causal_generation: u64,
    ) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            schema: TOMBSTONE_SCHEMA.to_string(),
            event_id: uuid::Uuid::new_v4().to_string(),
            origin_id,
            ts,
            scope,
            target_identity,
            affected_handles,
            affected_conversation_ids,
            affected_volume_ids,
            affected_source_identities,
            causal_generation,
        }
    }
}

/// Fast lookup index over `~/.constant/tombstones.jsonl`.
#[derive(Clone, Debug, Default)]
pub struct TombstoneIndex {
    entries: Vec<TombstoneV1>,
    handles: BTreeSet<String>,
    conversations: BTreeSet<String>,
    volumes: BTreeSet<String>,
    sources: BTreeSet<String>,
    event_ids: BTreeSet<String>,
    max_generation: u64,
}

/// Hard local-store byte bound for `~/.constant/tombstones.jsonl` (strictly >= archive transport
/// limit `MAX_LEDGER_MEMBER_BYTES` = 64 MiB and enforced BEFORE publication so merged local stores
/// NEVER become unreadable by normal or rollback readers — `R6-P0-03`).
pub const MAX_LOCAL_TOMBSTONES_BYTES: u64 = 256 * 1024 * 1024;

impl TombstoneIndex {
    /// Non-creating read of `~/.constant/tombstones.jsonl`.
    pub fn load() -> Result<Self> {
        let Some(path) = tombstones_path_readonly() else {
            return Ok(Self::default());
        };
        Self::load_from(&path)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", path.display()));
            }
        }
        let raw = crate::brain::archive::read_regular_owned_single_link_bounded_no_follow(
            path,
            MAX_LOCAL_TOMBSTONES_BYTES,
        )
        .with_context(|| format!("failed to read {}", path.display()))?;
        let text = String::from_utf8(raw)
            .with_context(|| format!("invalid UTF-8 in {}", path.display()))?;
        let entries = parse_tombstones_jsonl_strict(&text, &path.display().to_string())?;
        Ok(Self::from_entries(entries))
    }

    pub fn from_entries(entries: Vec<TombstoneV1>) -> Self {
        let mut idx = Self::default();
        for t in entries {
            idx.insert_in_memory(t);
        }
        idx
    }

    /// Insert an already schema-validated tombstone record into an in-memory index (`R23` §6.3),
    /// used by `pack_constant_vault` so the filtering index is built directly from the exact
    /// verified `tombstones.jsonl` bytes packaged into the archive!
    pub(crate) fn insert_verified(&mut self, t: TombstoneV1) {
        self.insert_in_memory(t);
    }

    fn insert_in_memory(&mut self, t: TombstoneV1) {
        if !self.event_ids.insert(t.event_id.clone()) {
            return;
        }
        self.max_generation = self.max_generation.max(t.causal_generation);
        // Strictly scope suppression sets by `t.scope` (P1-15):
        // - `Volume` tombstones (`--match-sha`, `--older-than`) ONLY suppress their exact
        //   volume digests and NEVER suppress the whole conversation or native source!
        // - `Source` tombstones ONLY suppress exact source identities and affected volumes.
        // - `Conversation` tombstones suppress the entire conversation, handle, volumes, and sources.
        match t.scope {
            TombstoneScope::Conversation => {
                for h in &t.affected_handles {
                    if !h.is_empty() {
                        self.handles.insert(h.clone());
                    }
                }
                for c in &t.affected_conversation_ids {
                    if !c.is_empty() {
                        self.conversations.insert(c.clone());
                    }
                }
                for v in &t.affected_volume_ids {
                    if !v.is_empty() {
                        self.volumes.insert(v.to_ascii_lowercase());
                    }
                }
                for s in &t.affected_source_identities {
                    if !s.is_empty() {
                        self.sources.insert(s.clone());
                    }
                }
                if !t.target_identity.is_empty() {
                    self.conversations.insert(t.target_identity.clone());
                    self.handles.insert(t.target_identity.clone());
                }
            }
            TombstoneScope::Volume => {
                for v in &t.affected_volume_ids {
                    if !v.is_empty() {
                        self.volumes.insert(v.to_ascii_lowercase());
                    }
                }
                if t.target_identity.len() == 64
                    && t.target_identity.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    self.volumes.insert(t.target_identity.to_ascii_lowercase());
                }
            }
            TombstoneScope::Source => {
                for v in &t.affected_volume_ids {
                    if !v.is_empty() {
                        self.volumes.insert(v.to_ascii_lowercase());
                    }
                }
                for s in &t.affected_source_identities {
                    if !s.is_empty() {
                        self.sources.insert(s.clone());
                    }
                }
                if !t.target_identity.is_empty() {
                    self.sources.insert(t.target_identity.clone());
                }
            }
        }
        self.entries.push(t);
    }

    pub fn entries(&self) -> &[TombstoneV1] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn next_generation(&self) -> u64 {
        self.max_generation.saturating_add(1)
    }

    /// True if a native source `(runtime, native_id)` or conversation is suppressed.
    pub fn is_source_suppressed(
        &self,
        runtime: &str,
        native_id: &str,
        conv_id: Option<&str>,
        handle: Option<&str>,
    ) -> bool {
        if !native_id.is_empty() {
            let scoped = format!("{runtime}:{native_id}");
            if self.sources.contains(&scoped) || self.conversations.contains(native_id) {
                return true;
            }
        }
        if let Some(c) = conv_id
            && !c.is_empty()
            && self.conversations.contains(c)
        {
            return true;
        }
        if let Some(h) = handle
            && !h.is_empty()
            && self.handles.contains(h)
        {
            return true;
        }
        false
    }

    /// True if a specific immutable volume digest (or conversation/handle) is suppressed.
    pub fn is_volume_suppressed(
        &self,
        volume_sha256: Option<&str>,
        source_sha256: Option<&str>,
        conv_id: Option<&str>,
        handle: Option<&str>,
    ) -> bool {
        if let Some(v) = volume_sha256
            && !v.is_empty()
            && self.volumes.contains(&v.to_ascii_lowercase())
        {
            return true;
        }
        if let Some(s) = source_sha256
            && !s.is_empty()
            && self.volumes.contains(&s.to_ascii_lowercase())
        {
            return true;
        }
        if let Some(c) = conv_id
            && !c.is_empty()
            && self.conversations.contains(c)
        {
            return true;
        }
        if let Some(h) = handle
            && !h.is_empty()
            && self.handles.contains(h)
        {
            return true;
        }
        false
    }
}

struct TombstoneLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl TombstoneLock {
    fn acquire(dir: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = crate::brain::archive::open_lock_file_contained(dir, ".tombstones.lock")?;
            // SAFETY: `file` remains open for the lifetime of `TombstoneLock`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)?;
            restrict_dir(dir);
            Ok(Self {})
        }
    }
}

pub fn constant_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant"))
}

pub fn tombstones_path_readonly() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".constant")
            .join("tombstones.jsonl"),
    )
}

/// Deterministic machine-scoped origin ID derived from host identity (`hostname` +
/// OS + arch + canonical `$HOME`) so two machines sharing an identical home path
/// (e.g. `/home/dev`) do NOT collide, AND transitioning from a read-only `pack` to a
/// later `record` (`ensure_origin_id`) preserves the EXACT same peer identity (P1-07).
pub fn fallback_deterministic_origin_id(home: &Path) -> String {
    let host = current_hostname().unwrap_or_default();
    let canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let digest = crate::alembic::sha256::hex_bytes(
        format!(
            "constant-machine-origin/v2\0{host}\0{}\0{}\0{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            canon.display()
        )
        .as_bytes(),
    );
    format!(
        "{}-{}-{}-{}-{}",
        &digest[0..8],
        &digest[8..12],
        &digest[12..16],
        &digest[16..20],
        &digest[20..32]
    )
}

fn current_hostname() -> Option<String> {
    if let Ok(h) = std::env::var("CONSTANT_MACHINE_HOST")
        && !h.trim().is_empty()
    {
        return Some(h.trim().to_string());
    }
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..end])
                && !s.trim().is_empty()
            {
                return Some(s.trim().to_string());
            }
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Non-creating, descriptor-verified read of `~/.constant/origin-id` (`P0-06`).
pub fn read_origin_id_readonly() -> Option<String> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    let path = PathBuf::from(home).join(".constant").join("origin-id");
    let raw = crate::brain::archive::read_regular_owned_single_link_bounded_no_follow(&path, 4096)
        .ok()?;
    String::from_utf8(raw)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read or atomically mint this machine's stable `origin_id` (`~/.constant/origin-id`).
/// Seeds from `fallback_deterministic_origin_id($HOME)` when absent so a prior read-only
/// `constant brain pack` and subsequent `record`/`unpack` share one continuous peer ID (P1-07).
pub fn ensure_origin_id() -> Result<String> {
    let dir = constant_dir()?;
    let path = dir.join("origin-id");
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let raw = crate::brain::archive::read_regular_owned_single_link_bounded_no_follow(
                &path, 4096,
            )?;
            let text = String::from_utf8(raw)
                .with_context(|| format!("non-UTF-8 origin-id at {}", path.display()))?;
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", path.display())),
    }
    fs::create_dir_all(&dir)?;
    restrict_dir(&dir);
    let _lock = TombstoneLock::acquire(&dir)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let raw = crate::brain::archive::read_regular_owned_single_link_bounded_no_follow(
                &path, 4096,
            )?;
            let text = String::from_utf8(raw)
                .with_context(|| format!("non-UTF-8 origin-id at {}", path.display()))?;
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("failed to stat {}", path.display())),
    }
    let id = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| fallback_deterministic_origin_id(Path::new(&h)))
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    write_atomic_owner_only(&path, format!("{id}\n").as_bytes())?;
    Ok(id)
}

/// Strict semantic validation for every tombstone record (`P1-35`): shared by
/// archive ingestion, local loading, and atomic persistence so an invalid record
/// can NEVER enter `tombstones.jsonl` and disable subsequent recovery!
pub fn validate_tombstone(t: &TombstoneV1) -> Result<()> {
    if t.event_id.trim().is_empty() {
        bail!("tombstone record has empty event_id");
    }
    if t.schema != TOMBSTONE_SCHEMA {
        bail!(
            "tombstone record `{}` has unsupported schema `{}` (expected `{TOMBSTONE_SCHEMA}`)",
            t.event_id,
            t.schema
        );
    }
    Ok(())
}

/// Strictly parse tombstone JSONL bytes (used on archive ingestion — P1-16 & P1-35).
/// Fails closed on ANY malformed line or semantically invalid record!
pub fn parse_tombstones_jsonl_strict(text: &str, label: &str) -> Result<Vec<TombstoneV1>> {
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let t: TombstoneV1 = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "corrupt tombstone record at {label}:{} — refusing to ignore suppression state",
                idx + 1
            )
        })?;
        validate_tombstone(&t)
            .with_context(|| format!("invalid tombstone at {label}:{}", idx + 1))?;
        entries.push(t);
    }
    Ok(entries)
}

/// Atomically persist one or more tombstones (monotonic union by `event_id`).
/// Returns the number of newly added tombstones.
pub fn append_tombstones(new_entries: &[TombstoneV1]) -> Result<usize> {
    Ok(append_tombstones_returning_ids(new_entries)?.len())
}

/// Atomically persist one or more tombstones and return the exact newly inserted
/// `event_id`s so transactional recovery can remove ONLY this transaction's rows
/// without erasing concurrent local `constant purge` tombstones (P0-07).
pub fn append_tombstones_returning_ids(new_entries: &[TombstoneV1]) -> Result<Vec<String>> {
    append_tombstones_with_wal(new_entries, |_| Ok(()))
}

/// Write-ahead transactional tombstone persistence (`P0-02` & `P1-35`):
/// validates EVERY incoming entry via `validate_tombstone` under `TombstoneLock`,
/// computes exact `newly_added` event IDs, invokes `before_commit(&newly_added)?`
/// BEFORE writing `tombstones.jsonl`, and publishes atomically ONLY after WAL durability!
pub fn append_tombstones_with_wal<F>(
    new_entries: &[TombstoneV1],
    before_commit: F,
) -> Result<Vec<String>>
where
    F: FnOnce(&[String]) -> Result<()>,
{
    if new_entries.is_empty() {
        return Ok(Vec::new());
    }
    for entry in new_entries {
        validate_tombstone(entry)?;
    }
    let dir = constant_dir()?;
    let path = dir.join("tombstones.jsonl");
    let _lock = TombstoneLock::acquire(&dir)?;
    let mut existing = TombstoneIndex::load_from(&path)?;
    let existing_ids: std::collections::HashSet<String> = existing
        .entries()
        .iter()
        .map(|e| e.event_id.clone())
        .collect();
    let mut newly_added = Vec::new();
    for entry in new_entries {
        if !existing_ids.contains(&entry.event_id) && !newly_added.contains(&entry.event_id) {
            newly_added.push(entry.event_id.clone());
        }
        existing.insert_in_memory(entry.clone());
    }
    if newly_added.is_empty() && path.is_file() {
        return Ok(Vec::new());
    }

    let mut payload = String::new();
    for entry in existing.entries() {
        payload.push_str(&serde_json::to_string(entry)?);
        payload.push('\n');
    }
    if payload.len() as u64 > MAX_LOCAL_TOMBSTONES_BYTES {
        bail!(
            "merged tombstones.jsonl ({} bytes) would exceed local readable bound ({MAX_LOCAL_TOMBSTONES_BYTES} bytes); refusing write (R6-P0-03)",
            payload.len()
        );
    }
    before_commit(&newly_added)?;
    write_atomic_owner_only(&path, payload.as_bytes())?;
    Ok(newly_added)
}

/// Surgically remove ONLY tombstones inserted by an interrupted transaction,
/// acquiring `TombstoneLock` so concurrent local purge tombstones survive (P0-07).
pub fn rollback_tombstone_event_ids(constant_home: &Path, event_ids: &[String]) -> Result<usize> {
    if event_ids.is_empty() {
        return Ok(0);
    }
    let path = constant_home.join("tombstones.jsonl");
    if !path.is_file() {
        return Ok(0);
    }
    let _lock = TombstoneLock::acquire(constant_home)?;
    let existing = TombstoneIndex::load_from(&path)?;
    let drop_set: std::collections::HashSet<&str> = event_ids.iter().map(String::as_str).collect();
    let mut kept = String::new();
    let mut removed = 0usize;
    for entry in existing.entries() {
        if drop_set.contains(entry.event_id.as_str()) {
            removed += 1;
        } else {
            kept.push_str(&serde_json::to_string(entry)?);
            kept.push('\n');
        }
    }
    if removed > 0 {
        write_atomic_owner_only(&path, kept.as_bytes())?;
    }
    Ok(removed)
}

pub(crate) fn write_atomic_owner_only(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::brain::archive::write_atomic_file_mode(path, bytes, 0o600, true)
}

fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tombstones_persist_atomically_dedupe_by_event_id_and_match_scopes() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_home = std::env::var_os("HOME");
        let tmp = std::env::temp_dir().join(format!(
            "constant-tombstone-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        unsafe { std::env::set_var("HOME", &tmp) };

        // Non-creating read on clean home must create ZERO files!
        let empty = TombstoneIndex::load().unwrap();
        assert!(empty.is_empty());
        assert!(!tmp.join(".constant").exists());

        let origin = ensure_origin_id().unwrap();
        assert_eq!(origin, ensure_origin_id().unwrap());

        let t1 = TombstoneV1::new(
            TombstoneScope::Conversation,
            "cobalt-37".to_string(),
            vec!["cobalt-37".to_string()],
            vec!["conv-uuid-1".to_string()],
            vec!["deadbeef1234".to_string()],
            vec!["claude:conv-uuid-1".to_string()],
            origin.clone(),
            1,
        );
        assert_eq!(append_tombstones(std::slice::from_ref(&t1)).unwrap(), 1);
        // Re-appending the same event_id is a monotonic no-op!
        assert_eq!(append_tombstones(std::slice::from_ref(&t1)).unwrap(), 0);

        let loaded = TombstoneIndex::load().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded.is_source_suppressed("claude", "conv-uuid-1", None, None));
        assert!(loaded.is_source_suppressed("codex", "other", Some("conv-uuid-1"), None));
        assert!(loaded.is_source_suppressed("codex", "other", None, Some("cobalt-37")));
        assert!(!loaded.is_source_suppressed(
            "claude",
            "unrelated",
            Some("other"),
            Some("amber-01")
        ));
        assert!(loaded.is_volume_suppressed(Some("DEADBEEF1234"), None, None, None));

        match old_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
