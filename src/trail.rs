//! Trail — human-readable lineage for Constant's session projections.
//!
//! Opaque session ids make it impossible to track which file is which after a
//! few switches. The trail gives each Constant-owned projection a readable name
//! (`constant·tNN·from-<src>·<root-slug>`), which we stamp into the runtime's
//! native resume picker, and logs every switch to `~/.constant/trail.jsonl` so
//! `constant trail` can reconstruct the lineage.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;

use crate::runtime::Runtime;

#[derive(Clone, Debug)]
struct TrailEntry {
    ts: u64,
    n: u32,
    conversation: String,
    slug: String,
    cwd: Option<String>,
    from: String,
    to: String,
    source_id: Option<String>,
    source_path: Option<String>,
    id: String,
    path: String,
    title: String,
    mode: Option<String>,
    snapshot: Option<String>,
    handle: Option<String>,
    name: Option<String>,
    named: Option<bool>,
    // Additive PortableTrailEventV2 fields (Phase 1B/1C)
    event_id: Option<String>,
    origin_id: Option<String>,
    volume_sha256: Option<String>,
    source_sha256: Option<String>,
    logical_source_sha256: Option<String>,
    lineage_node_id: Option<String>,
    parent_node_ids: Vec<String>,
    #[allow(dead_code)]
    vault_relative_path: Option<String>,
    #[allow(dead_code)]
    repo_key: Option<String>,
    #[allow(dead_code)]
    cwd_relative: Option<String>,
    #[allow(dead_code)]
    repo_subdir: Option<String>,
    /// Authenticated SHA-256 of the materialized projection file at carry time (`P1-13`).
    projection_file_sha256: Option<String>,
    /// Authenticated SHA-256 of the materialized projection's canonical event fingerprints (`P1-13`).
    projection_events_sha256: Option<String>,
    /// All resolved snapshot candidates (`vault_relative_path` + `snapshot`) for fail-closed
    /// multi-reference tombstone suppression (`R23` §6.3).
    snapshot_candidates: Vec<PathBuf>,
    /// True when snapshot resolution failed (hostile traversal or stat error) so active tombstones
    /// fail closed (`R23` §6.3).
    snapshot_resolution_failed: bool,
}

#[derive(Clone, Debug)]
pub struct ProjectionView {
    pub runtime: String,
    pub id: String,
    pub title: String,
    pub last_from: String,
    pub last_n: u32,
    pub refreshes: usize,
    pub older_projection_count: usize,
}

#[derive(Clone, Debug)]
pub struct ConversationView {
    pub conversation: String,
    pub slug: String,
    /// The stable address (`cobalt-37`).
    pub handle: String,
    /// The glance title (rename > harvested > birth slug).
    pub name: String,
    pub cwd: Option<String>,
    pub entries: usize,
    pub last_ts: u64,
    pub projections: Vec<ProjectionView>,
}

#[derive(Clone, Debug)]
pub struct RouteNodeView {
    pub alias: String,
    pub runtime: String,
    pub id: String,
    pub path: String,
    pub title: String,
    pub parent_alias: String,
    pub mode: String,
    pub last_from: String,
    pub last_n: u32,
    pub refreshes: usize,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct RouteConversationView {
    pub conversation: String,
    pub slug: String,
    pub cwd: Option<String>,
    pub root_alias: String,
    pub root_runtime: String,
    pub entries: usize,
    pub last_ts: u64,
    pub nodes: Vec<RouteNodeView>,
}

/// Slugify a conversation's first message into a short, readable handle:
/// lowercase alphanumerics, first ~6 words, joined by `-`.
pub fn slug(name: &str) -> String {
    // Humans open conversations with throat-clearing; names shouldn't.
    const FILLER: [&str; 22] = [
        "ok", "okay", "hey", "hi", "hello", "so", "wait", "can", "could", "you",
        "u", "please", "pls", "um", "uh", "like", "just", "now", "right", "lets",
        "also", "and",
    ];
    let mut words: Vec<String> = Vec::new();
    let mut content_started = false;
    for raw in name.split_whitespace() {
        let w: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if w.is_empty() {
            continue;
        }
        if !content_started && FILLER.contains(&w.as_str()) {
            continue; // leading filler only — once content starts, keep everything
        }
        content_started = true;
        words.push(w);
        if words.len() >= 6 {
            break;
        }
    }
    if words.is_empty() {
        "conversation".to_string()
    } else {
        words.join("-")
    }
}

/// The native title we stamp on a projection — leads with the human name,
/// then the chapter, provenance, and the stable handle:
/// `auth redirect bug · ch04 ← codex · cobalt-37`.
pub fn title(n: u32, from: Runtime, name: &str, handle: &str) -> String {
    format!("{name} \u{b7} ch{n:02} \u{2190} {} \u{b7} {handle}", from.label())
}

fn ledger_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".constant").join("trail.jsonl"))
}

fn ledger_path_for_write() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let dir = PathBuf::from(home).join(".constant");
    let _ = crate::brain::archive::create_private_dir_0700(&dir);
    Some(dir.join("trail.jsonl"))
}

/// Read an existing `trail.jsonl` safely via `open_regular_no_follow` with Unix UID and
/// single-link (`st_nlink == 1`) validation so symlinks, special files, and hard-link traps
/// are rejected (`P0-06`). Returns `Ok(None)` when the ledger does not yet exist.
fn read_ledger_bytes_no_follow(ledger: &Path, require_single_link: bool) -> anyhow::Result<Option<Vec<u8>>> {
    use std::io::Read;

    match fs::symlink_metadata(ledger) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let file = crate::brain::archive::open_regular_no_follow(ledger)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            anyhow::bail!(
                "refusing trail ledger {} owned by uid {} (expected {})",
                ledger.display(),
                meta.uid(),
                euid
            );
        }
        if require_single_link && meta.nlink() != 1 {
            anyhow::bail!(
                "refusing hard-linked trail ledger {} (nlink={})",
                ledger.display(),
                meta.nlink()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = require_single_link;

    if meta.len() > MAX_LOCAL_TRAIL_BYTES {
        anyhow::bail!(
            "trail ledger {} exceeds local read cap ({} > {} bytes)",
            ledger.display(),
            meta.len(),
            MAX_LOCAL_TRAIL_BYTES
        );
    }
    let mut out = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    let mut limited = file.take(MAX_LOCAL_TRAIL_BYTES.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > MAX_LOCAL_TRAIL_BYTES {
        anyhow::bail!(
            "trail ledger {} grew past local read cap ({} bytes)",
            ledger.display(),
            MAX_LOCAL_TRAIL_BYTES
        );
    }
    Ok(Some(out))
}

pub const MAX_LOCAL_TRAIL_BYTES: u64 = 256 * 1024 * 1024;

fn read_ledger_text_no_follow(ledger: &Path, require_single_link: bool) -> anyhow::Result<Option<String>> {
    let Some(bytes) = read_ledger_bytes_no_follow(ledger, require_single_link)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|e| anyhow::anyhow!("invalid UTF-8 in trail ledger {}: {e}", ledger.display()))?;
    Ok(Some(text))
}

/// Exclusive advisory lock (`flock`) around `~/.constant/.trail.lock` so
/// concurrent `ask`, `record`, `mcp`, and `purge` processes never interleave
/// ledger writes or race on atomic rewrites.
pub(crate) struct LedgerLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl LedgerLock {
    pub(crate) fn acquire() -> anyhow::Result<Self> {
        let home = std::env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
        let dir = PathBuf::from(home).join(".constant");
        Self::acquire_in(&dir)
    }

    pub(crate) fn acquire_in(dir: &Path) -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = crate::brain::archive::open_lock_file_contained(dir, ".trail.lock")?;
            // SAFETY: `file` stays open for the lifetime of `LedgerLock`; `flock`
            // acquires an advisory exclusive lock on its valid file descriptor
            // and the kernel releases it when `_file` closes on drop.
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

/// Atomically rewrite `~/.constant/trail.jsonl` under an exclusive advisory
/// lock, dropping every line where `should_drop(parsed_json)` returns `true`.
/// Returns `(dropped_rows, remaining_rows)`.
pub fn rewrite_ledger_filtered<F>(should_drop: F) -> anyhow::Result<(usize, usize)>
where
    F: FnMut(Option<&serde_json::Value>) -> bool,
{
    let _lock = LedgerLock::acquire()?;
    rewrite_ledger_filtered_locked(should_drop)
}

/// Same as [`rewrite_ledger_filtered`] when the caller already holds [`LedgerLock`].
pub(crate) fn rewrite_ledger_filtered_locked<F>(mut should_drop: F) -> anyhow::Result<(usize, usize)>
where
    F: FnMut(Option<&serde_json::Value>) -> bool,
{
    let Some(ledger) = ledger_path() else {
        return Ok((0, 0));
    };
    let Some(text) = read_ledger_text_no_follow(&ledger, true)? else {
        return Ok((0, 0));
    };
    let mut kept: Vec<&str> = Vec::new();
    let mut dropped = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<serde_json::Value>(line).ok();
        if should_drop(parsed.as_ref()) {
            dropped += 1;
        } else {
            kept.push(line);
        }
    }
    if dropped == 0 {
        return Ok((0, kept.len()));
    }

    let mut payload = kept.join("\n");
    if !payload.is_empty() {
        payload.push('\n');
    }
    crate::brain::archive::write_atomic_file_mode(&ledger, payload.as_bytes(), 0o600, true)?;
    Ok((dropped, kept.len()))
}

/// Crash-safe atomic append of one or more JSONL lines to `~/.constant/trail.jsonl` (`P0-02`,
/// `P0-06`, `R7-P1-03`). Caller MUST hold [`LedgerLock`]. If a post-rename failure (such as
/// parent-directory `fsync` error) occurs after the new row landed on disk, callers passing
/// `compensate_event_ids` surgically remove those already-published rows under the held lock so
/// downstream compensation never leaves an orphaned trail pointer!
fn append_ledger_lines(ledger: &Path, lines: &[String]) -> anyhow::Result<()> {
    append_ledger_lines_with_compensation(ledger, lines, &[], || Ok(()))
}

fn append_ledger_lines_with_compensation<F>(
    ledger: &Path,
    lines: &[String],
    compensate_event_ids: &[&str],
    after_write: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> anyhow::Result<()>,
{
    if lines.is_empty() {
        return Ok(());
    }
    let mut buf = read_ledger_bytes_no_follow(ledger, true)?.unwrap_or_default();
    if !buf.is_empty() && !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
    for line in lines {
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    if buf.len() as u64 > MAX_LOCAL_TRAIL_BYTES {
        anyhow::bail!(
            "merged trail.jsonl ({} bytes) would exceed local readable bound ({MAX_LOCAL_TRAIL_BYTES} bytes); refusing write (R6-P0-03)",
            buf.len()
        );
    }
    let res = crate::brain::archive::write_atomic_file_mode(ledger, &buf, 0o600, true)
        .and_then(|()| after_write());
    if let Err(err) = res {
        if !compensate_event_ids.is_empty() {
            let drop_set: std::collections::HashSet<&str> =
                compensate_event_ids.iter().copied().collect();
            if let Err(comp_err) = remove_event_ids_under_lock(ledger, &drop_set) {
                return Err(err.context(format!(
                    "trail append failed AND post-publication trail compensation failed: {comp_err}"
                )));
            }
        }
        return Err(err);
    }
    Ok(())
}

/// Surgically drop specific `event_id` rows from `ledger` while the caller ALREADY holds
/// [`LedgerLock`] (`R7-P1-03`). Preserves all unrelated rows verbatim.
fn remove_event_ids_under_lock(
    ledger: &Path,
    drop_ids: &std::collections::HashSet<&str>,
) -> anyhow::Result<usize> {
    if drop_ids.is_empty() {
        return Ok(0);
    }
    let Some(raw) = read_ledger_bytes_no_follow(ledger, true)? else {
        return Ok(0);
    };
    let mut out = Vec::with_capacity(raw.len());
    let mut removed = 0usize;
    for chunk in raw.split_inclusive(|&b| b == b'\n') {
        let is_match = std::str::from_utf8(chunk)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| {
                v.get("event_id")
                    .and_then(|x| x.as_str())
                    .map(|id| drop_ids.contains(id))
            })
            .unwrap_or(false);
        if is_match {
            removed += 1;
        } else {
            out.extend_from_slice(chunk);
        }
    }
    if removed > 0 {
        crate::brain::archive::write_atomic_file_mode(ledger, &out, 0o600, true)?;
    }
    Ok(removed)
}

/// The record vault aggregates every conversation in one place — keep it
/// owner-only on unix.
fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
}

/// A conversation id used as a directory name: anything outside
/// [A-Za-z0-9_-] becomes `-` — no separators, no dots, so a hostile id can
/// never traverse paths or even *resemble* a traversal.
pub(crate) fn safe_dir_component(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.chars().all(|c| c == '-') {
        "conversation".to_string()
    } else {
        cleaned
    }
}

/// Strictly validate a user/pack-supplied handle string: lowercase/alnum/dash/dot/underscore,
/// starting with alphanumeric, max 64 chars, never containing `..`, `/`, or `\`.
pub(crate) fn is_valid_handle(h: &str) -> bool {
    let trimmed = h.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed != h {
        return false;
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return false;
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The handle lexicon: ~100 clean single-token color words. Shape is ONE
/// color + a 2-digit tail (`cobalt-37`) — deliberately unlike opencode's
/// adjective-noun pairs, so the two conventions can never be confused.
const COLORS: [&str; 96] = [
    "amber", "ash", "azure", "basalt", "beige", "bronze", "brass", "burgundy",
    "carmine", "celadon", "cerise", "cerulean", "charcoal", "cinnabar", "citrine", "claret",
    "cobalt", "copper", "coral", "cream", "crimson", "cyan", "denim", "ebony",
    "ecru", "emerald", "fawn", "flax", "fuchsia", "garnet", "ginger", "gold",
    "graphite", "gunmetal", "hazel", "heather", "henna", "indigo", "iris", "ivory",
    "jade", "jasper", "jet", "lavender", "lilac", "lime", "linen", "madder",
    "magenta", "mahogany", "maroon", "mauve", "mint", "moss", "mulberry", "mustard",
    "ochre", "olive", "onyx", "opal", "orchid", "pearl", "periwinkle", "pewter",
    "pine", "plum", "porcelain", "puce", "pumpkin", "quartz", "raspberry", "rose",
    "ruby", "russet", "rust", "saffron", "sage", "salmon", "sand", "sapphire",
    "scarlet", "sepia", "sienna", "silver", "slate", "smoke", "steel", "tan",
    "taupe", "teal", "terracotta", "topaz", "turquoise", "umber", "vermilion", "viridian",
];

/// Mint the handle for a conversation: the hash SUGGESTS (`sha256(conv_id)`
/// picks a color and a 2-digit tail, deterministically), the LEDGER decides —
/// if another conversation already pinned that handle, the tail extends with
/// further hash digits until free. Once written into a ledger row the handle
/// is a registry fact: collisions are impossible by construction, not by
/// probability.
fn mint_handle(conv_id: &str, entries: &[TrailEntry]) -> String {
    let hash = crate::alembic::sha256::hex(conv_id);
    let bytes = hash.as_bytes();
    let color = COLORS[(bytes[0] as usize * 256 + bytes[1] as usize) % COLORS.len()];
    // Digits derived from successive hash chars, so lengthening is deterministic.
    let hex_digits: String = hash
        .chars()
        .map(|c| {
            if c.is_ascii_digit() {
                c
            } else {
                (((c as u8 - b'a') % 10) + b'0') as char
            }
        })
        .collect();
    let taken_by_other = |candidate: &str| {
        entries
            .iter()
            .any(|e| e.handle.as_deref() == Some(candidate) && e.conversation != conv_id)
    };
    let max_len = hex_digits.len().saturating_sub(2);
    for len in 2..=max_len {
        let tail: String = hex_digits.chars().skip(2).take(len).collect();
        let candidate = format!("{color}-{tail}");
        if !taken_by_other(&candidate) {
            return candidate;
        }
    }
    // Exhausted all 62 hash-prefix lengths: fall back to deterministic numeric suffix
    // so `mint_handle` can never spin forever (F-019).
    let base: String = hex_digits.chars().skip(2).take(8).collect();
    let mut suffix = 1u64;
    loop {
        let candidate = format!("{color}-{base}-{suffix}");
        if !taken_by_other(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

/// A conversation's naming state, resolved from the ledger.
#[derive(Clone, Debug)]
pub struct Naming {
    /// The stable address (`cobalt-37`) — pinned at first carry, never changes.
    pub handle: String,
    /// The semantic title — the glance layer.
    pub name: String,
    /// True once a human explicitly renamed it (auto-naming then stops forever).
    pub named: bool,
}

/// Resolve (or mint) the naming for a conversation. `birth` is the smart
/// birth-slug fallback; `harvested` is a runtime-generated title when one
/// exists (opencode's titles, a claude /rename) — used only while the
/// conversation hasn't been explicitly named (auto until touched).
pub fn naming_for(conv_id: &str, birth: &str, harvested: Option<&str>) -> Naming {
    let entries: Vec<TrailEntry> = ledger_path()
        .and_then(|p| read_ledger_text_no_follow(&p, false).ok().flatten())
        .map(|t| t.lines().filter_map(parse_entry).collect())
        .unwrap_or_default();
    naming_from_entries(&entries, conv_id, birth, harvested)
}

/// The pure core of [`naming_for`], unit-testable against synthetic ledgers.
fn naming_from_entries(
    entries: &[TrailEntry],
    conv_id: &str,
    birth: &str,
    harvested: Option<&str>,
) -> Naming {
    let handle = entries
        .iter()
        .find(|e| e.conversation == conv_id && e.handle.is_some())
        .and_then(|e| e.handle.clone())
        .unwrap_or_else(|| mint_handle(conv_id, entries));

    // Latest recorded name wins; an explicit rename locks it forever.
    let mut name: Option<String> = None;
    let mut named = false;
    for e in entries.iter().filter(|e| e.conversation == conv_id) {
        if let Some(n) = &e.name {
            let entry_named = e.named.unwrap_or(false) || e.mode.as_deref() == Some("rename");
            if !named || entry_named {
                name = Some(n.clone());
                if entry_named {
                    named = true;
                }
            }
        }
    }
    let name = if named {
        name.unwrap_or_else(|| birth.to_string())
    } else {
        harvested
            .map(str::to_string)
            .or(name)
            .unwrap_or_else(|| birth.to_string())
    };

    Naming {
        handle,
        name,
        named,
    }
}

/// Where this hop's record volume lives:
/// `~/.constant/snapshots/<conversation>/chNN-from-<runtime>.json`.
/// Creates the directories (owner-only).
pub fn snapshot_path(conv_id: &str, n: u32, from: Runtime) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let constant = PathBuf::from(home).join(".constant");
    let _ = fs::create_dir_all(&constant);
    restrict_dir(&constant);
    let snapshots = constant.join("snapshots");
    let dir = snapshots.join(safe_dir_component(conv_id));
    let _ = fs::create_dir_all(&dir);
    restrict_dir(&snapshots);
    restrict_dir(&dir);
    Some(dir.join(format!("ch{n:02}-from-{}.json", from.label())))
}

/// Collision-resistant immutable snapshot path: uses the standard
/// `chNN-from-<rt>.json` name when unoccupied, and appends a short unique suffix
/// if that file already exists so an existing immutable volume is NEVER overwritten.
pub fn snapshot_path_unique(conv_id: &str, n: u32, from: Runtime) -> Option<PathBuf> {
    let base = snapshot_path(conv_id, n, from)?;
    if !base.exists() {
        return Some(base);
    }
    let dir = base.parent()?;
    let suffix: String = uuid::Uuid::new_v4().simple().to_string().chars().take(8).collect();
    Some(dir.join(format!("ch{n:02}-from-{}-{suffix}.json", from.label())))
}

/// Convert a snapshot path inside `~/.constant/snapshots/` to a portable
/// vault-relative path (`snapshots/<conv>/<file>`).
pub fn vault_relative_snapshot(path: &Path) -> Option<String> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    let croot = PathBuf::from(home).join(".constant");
    if let Ok(rel) = path.strip_prefix(&croot) {
        return Some(rel.to_string_lossy().replace('\\', "/"));
    }
    let croot_canon = fs::canonicalize(&croot).ok()?;
    let path_canon = fs::canonicalize(path).ok()?;
    path_canon
        .strip_prefix(&croot_canon)
        .ok()
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
}

/// Authoritative vault snapshot path resolver parameterized by explicit `constant_home` (`R22`/`R23` §6.3):
/// supports portable `snapshots/<conv>/<file>`, `<conv>/<file>`, bare `<file>` under `conv`
/// (probing sanitized `safe_dir_component(conv)` FIRST to match snapshot storage, then raw `conv`),
/// and legacy absolute paths (automatically rebasing `*/.constant/snapshots/<rel>` onto `constant_home`).
/// Propagates non-`NotFound` stat errors and hostile path traversals (`Err`) instead of falling open!
pub(crate) fn resolve_snapshot_path_under(
    raw: &str,
    conv: Option<&str>,
    constant_home: &Path,
) -> anyhow::Result<Option<PathBuf>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let p = Path::new(trimmed);
    let snaps_dir = constant_home.join("snapshots");
    if !p.is_absolute() {
        crate::brain::archive::validate_logical_path(trimmed)?;
        if let Some(rest) = trimmed.strip_prefix("snapshots/") {
            return Ok(Some(snaps_dir.join(rest)));
        }
        if !trimmed.contains('/')
            && let Some(c) = conv.filter(|s| !s.is_empty())
        {
            // R23 §6.3 Failure A: Match snapshot writer storage (`safe_dir_component(conv)`) FIRST,
            // then fall back to raw `conv` if distinct and path-safe!
            let safe_c = safe_dir_component(c);
            let under_safe = snaps_dir.join(&safe_c).join(trimmed);
            match fs::symlink_metadata(&under_safe) {
                Ok(_) => return Ok(Some(under_safe)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to stat sanitized snapshot candidate {}",
                            under_safe.display()
                        )
                    });
                }
            }
            if safe_c != c && crate::brain::archive::validate_logical_path(c).is_ok() {
                let under_raw = snaps_dir.join(c).join(trimmed);
                match fs::symlink_metadata(&under_raw) {
                    Ok(_) => return Ok(Some(under_raw)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "failed to stat raw snapshot candidate {}",
                                under_raw.display()
                            )
                        });
                    }
                }
            }
        }
        return Ok(Some(snaps_dir.join(trimmed)));
    }
    match fs::symlink_metadata(p) {
        Ok(_) => return Ok(Some(p.to_path_buf())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to stat snapshot path {}", p.display()));
        }
    }
    let norm = trimmed.replace('\\', "/");
    if let Some((_, rel)) = norm.split_once("/.constant/snapshots/")
        && crate::brain::archive::validate_logical_path(rel).is_ok()
    {
        let rebased = snaps_dir.join(rel);
        match fs::symlink_metadata(&rebased) {
            Ok(_) => return Ok(Some(rebased)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to stat rebased snapshot {}", rebased.display())
                });
            }
        }
    }
    Ok(Some(p.to_path_buf()))
}

/// Resolve ALL snapshot path candidates referenced by a trail JSON row (`snapshot` first for
/// display/recall compatibility, followed by `vault_relative_path` — `R23` §6.3 Failure B)
/// INDEPENDENTLY per reference (`R27` §3.6), returning BOTH every successfully resolved candidate
/// AND every per-reference resolution error so a hostile/failing reference on one field NEVER
/// discards a valid reference on the other field under `--allow-partial`!
pub(crate) fn resolve_trail_row_snapshot_candidates_per_ref(
    v: &serde_json::Value,
    constant_home: &Path,
) -> (Vec<PathBuf>, Vec<anyhow::Error>) {
    let conv = v
        .get("conversation")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty());
    let raw_snap = v
        .get("snapshot")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty());
    let raw_rel = v
        .get("vault_relative_path")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty());
    let mut out: Vec<PathBuf> = Vec::new();
    let mut errs: Vec<anyhow::Error> = Vec::new();
    for raw in [raw_snap, raw_rel].into_iter().flatten() {
        match resolve_snapshot_path_under(raw, conv, constant_home) {
            Ok(Some(p)) => {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
            Ok(None) => {}
            Err(e) => errs.push(e),
        }
    }
    (out, errs)
}

/// Resolve ALL snapshot path candidates referenced by a trail JSON row (`snapshot` first for
/// display/recall compatibility, followed by `vault_relative_path` — `R23` §6.3 Failure B),
/// propagating hostile traversals and stat errors loudly so BOTH `trail` and `brain pack` inspect
/// EVERY referenced snapshot under active tombstones and fail closed on contradictory references!
pub(crate) fn resolve_trail_row_snapshot_candidates(
    v: &serde_json::Value,
    constant_home: &Path,
) -> anyhow::Result<Vec<PathBuf>> {
    let (out, errs) = resolve_trail_row_snapshot_candidates_per_ref(v, constant_home);
    if let Some(first_err) = errs.into_iter().next() {
        return Err(first_err);
    }
    Ok(out)
}

/// Centralized vault snapshot path resolver supporting BOTH portable
/// vault-relative paths (`snapshots/<conv>/...`) AND legacy absolute paths
/// (automatically rebasing `/Users/<old>/.constant/snapshots/<rel>` onto the
/// current machine's `~/.constant/snapshots/<rel>` when moved across hosts).
pub fn resolve_snapshot_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(h) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        return match resolve_snapshot_path_under(trimmed, None, &h.join(".constant")) {
            Ok(Some(p)) => p,
            Ok(None) | Err(_) => PathBuf::new(),
        };
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() && crate::brain::archive::validate_logical_path(trimmed).is_err() {
        return PathBuf::new();
    }
    p.to_path_buf()
}

/// Strict structural validator for every `trail.jsonl` row (`P0-06`):
/// requires a JSON object with non-empty `conversation`, numeric `ts`, valid optional `n`, and
/// either non-empty `mode` (e.g. `"rename"`, `"record"`) or non-empty `from` + `to` labels.
/// Rejects empty `{}` or arbitrary placeholder JSON objects instead of fabricating `"?"` rows!
pub(crate) fn validate_trail_record_value(v: &serde_json::Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    let conv_ok = obj
        .get("conversation")
        .and_then(|x| x.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let ts_ok = obj.get("ts").and_then(|x| x.as_u64()).is_some();
    let n_ok = obj
        .get("n")
        .is_none_or(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()).is_some());
    let mode_ok = obj
        .get("mode")
        .and_then(|x| x.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let from_to_ok = obj
        .get("from")
        .and_then(|x| x.as_str())
        .is_some_and(|s| !s.trim().is_empty())
        && obj
            .get("to")
            .and_then(|x| x.as_str())
            .is_some_and(|s| !s.trim().is_empty());
    conv_ok && ts_ok && n_ok && (mode_ok || from_to_ok)
}

/// Shared canonical trail target field extractor (`R28` P1-04): prefers `"target_id"` over legacy
/// `"id"` (and `"target_path"` over legacy `"path"`) strictly by key presence — NEVER falling back
/// when the canonical key is explicitly present as empty or non-string!
pub(crate) fn extract_canonical_trail_target_fields(
    v: &serde_json::Value,
) -> (Option<&str>, Option<&str>) {
    let target_id = v
        .get("target_id")
        .or_else(|| v.get("id"))
        .and_then(|x| x.as_str());
    let target_path = v
        .get("target_path")
        .or_else(|| v.get("path"))
        .and_then(|x| x.as_str());
    (target_id, target_path)
}

fn parse_entry(line: &str) -> Option<TrailEntry> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if !validate_trail_record_value(&v) {
        return None;
    }
    let (resolved_snapshot, snapshot_candidates, snapshot_resolution_failed) = {
        if let Some(h) = std::env::var_os("HOME")
            .filter(|x| !x.is_empty())
            .map(PathBuf::from)
        {
            match resolve_trail_row_snapshot_candidates(&v, &h.join(".constant")) {
                Ok(cands) => {
                    let chosen = cands
                        .iter()
                        .find(|p| fs::symlink_metadata(p).is_ok())
                        .or_else(|| cands.first())
                        .map(|p| p.display().to_string());
                    (chosen, cands, false)
                }
                Err(_) => (Some(String::new()), Vec::new(), true),
            }
        } else {
            let raw_rel = v
                .get("vault_relative_path")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty());
            let raw_snap = v
                .get("snapshot")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty());
            let mut cands = Vec::new();
            let mut failed = false;
            for raw in [raw_snap, raw_rel].into_iter().flatten() {
                let p = resolve_snapshot_path(raw);
                if p.as_os_str().is_empty() {
                    failed = true;
                } else if !cands.contains(&p) {
                    cands.push(p);
                }
            }
            let chosen = if failed {
                Some(String::new())
            } else {
                cands.first().map(|p| p.display().to_string())
            };
            (chosen, cands, failed)
        }
    };
    Some(TrailEntry {
        ts: v.get("ts").and_then(|x| x.as_u64()).unwrap_or(0),
        n: v.get("n").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
        conversation: v
            .get("conversation")
            .and_then(|x| x.as_str())
            .unwrap_or("?")
            .to_string(),
        slug: v
            .get("slug")
            .and_then(|x| x.as_str())
            .unwrap_or("?")
            .to_string(),
        cwd: v.get("cwd").and_then(|x| x.as_str()).map(str::to_string),
        from: v
            .get("from")
            .and_then(|x| x.as_str())
            .unwrap_or("?")
            .to_string(),
        to: v
            .get("to")
            .and_then(|x| x.as_str())
            .unwrap_or("?")
            .to_string(),
        source_id: v
            .get("source_id")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        source_path: v
            .get("source_path")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        id: extract_canonical_trail_target_fields(&v)
            .0
            .unwrap_or("?")
            .to_string(),
        path: extract_canonical_trail_target_fields(&v)
            .1
            .unwrap_or("")
            .to_string(),
        title: v
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        mode: v.get("mode").and_then(|x| x.as_str()).map(str::to_string),
        snapshot: resolved_snapshot,
        handle: v
            .get("handle")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        name: v.get("name").and_then(|x| x.as_str()).map(str::to_string),
        named: v.get("named").and_then(|x| x.as_bool()),
        event_id: v
            .get("event_id")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        origin_id: v
            .get("origin_id")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        volume_sha256: v
            .get("volume_sha256")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        source_sha256: v
            .get("source_sha256")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        logical_source_sha256: v
            .get("logical_source_sha256")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        lineage_node_id: v
            .get("lineage_node_id")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        parent_node_ids: v
            .get("parent_node_ids")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        vault_relative_path: v
            .get("vault_relative_path")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        repo_key: v
            .get("repo_key")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        cwd_relative: v
            .get("cwd_relative")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        repo_subdir: v
            .get("repo_subdir")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        projection_file_sha256: v
            .get("projection_file_sha256")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        projection_events_sha256: v
            .get("projection_events_sha256")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        snapshot_candidates,
        snapshot_resolution_failed,
    })
}

/// Compare a recorded cwd string against a filter path, tolerant of symlinked
/// spellings of the same directory (the rest of the codebase canonicalizes —
/// the ledger views must not split one project into two over a symlink).
fn same_cwd(recorded: &str, want: &Path) -> bool {
    if recorded == want.display().to_string() {
        return true;
    }
    match (Path::new(recorded).canonicalize(), want.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn load_entries(cwd_filter: Option<&Path>) -> Vec<TrailEntry> {
    let Some(ledger) = ledger_path() else {
        return Vec::new();
    };
    let Ok(Some(text)) = read_ledger_text_no_follow(&ledger, true) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(parse_entry)
        .filter(|e| match cwd_filter {
            Some(want) => e.cwd.as_deref().map(|c| same_cwd(c, want)).unwrap_or(false),
            None => true,
        })
        .collect()
}

fn runtime_rank(runtime: &str) -> u8 {
    match runtime {
        "codex" => 0,
        "claude" => 1,
        "opencode" => 2,
        "antigravity" => 3,
        "gemini" => 4,
        _ => 9,
    }
}

fn resume_cmd(runtime: &str, id: &str) -> String {
    match Runtime::parse(runtime) {
        Ok(rt) => rt.resume_hint(id),
        Err(_) => format!("{runtime} resume {id}"),
    }
}

/// Ledger modes that never represent a resumable native target projection
/// (renames, standalone Dry Master records, direct non-store consultations,
/// and ephemeral detached git-worktree consultations per Invariant #8).
fn is_non_projection_mode(mode: Option<&str>) -> bool {
    matches!(
        mode,
        Some("rename" | "record" | "consult" | "consult-worktree")
    )
}

/// Shared predicate identifying ledger modes that represent a native carry/projection capable of
/// conferring carry-target ancestry (used consistently by BOTH `load_local_carry_projection_targets`
/// and `brain/unpack.rs::apply_trail_member` — R12 Blocker #6). Explicitly excludes `rename`,
/// `record`, `ask`, `restore`, `replay`, `consult`, and `consult-worktree`.
pub(crate) fn is_carry_projection_mode(mode: Option<&str>) -> bool {
    !matches!(
        mode,
        Some(
            "rename"
                | "record"
                | "ask"
                | "restore"
                | "replay"
                | "consult"
                | "consult-worktree"
        )
    )
}

/// Uniform durable tombstone check for a trail entry (`P1-16`): checks `volume_sha256`,
/// `source_sha256`, `logical_source_sha256`, `conversation`, and `handle` — AND when the
/// ledger row lacks source/logical digests while a local snapshot exists and tombstones are
/// non-empty, peeks the snapshot header so source/logical suppressions apply consistently!
fn is_entry_suppressed(
    tomb: &crate::brain::tombstone::TombstoneIndex,
    entry: &TrailEntry,
) -> bool {
    if tomb.is_empty() {
        return false;
    }
    if tomb.is_volume_suppressed(
        entry.volume_sha256.as_deref(),
        entry.source_sha256.as_deref(),
        Some(&entry.conversation),
        entry.handle.as_deref(),
    ) {
        return true;
    }
    if let Some(ref lsha) = entry.logical_source_sha256
        && tomb.is_volume_suppressed(
            None,
            Some(lsha.as_str()),
            Some(&entry.conversation),
            entry.handle.as_deref(),
        )
    {
        return true;
    }
    // ALWAYS hash + peek EVERY referenced Dry Master header on disk from one open descriptor when
    // any candidate snapshot exists so omitted, forged, unreadable, or contradictory `snapshot` vs
    // `vault_relative_path` references can NEVER bypass durable tombstones (`P1-16`, `R16`–`R23` §6.3)!
    if entry.snapshot_resolution_failed {
        return true;
    }
    let fallback_cand: Vec<PathBuf> = if entry.snapshot_candidates.is_empty() {
        entry
            .snapshot
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };
    if entry.snapshot.as_deref() == Some("") {
        return true;
    }
    let cands: &[PathBuf] = if entry.snapshot_candidates.is_empty() {
        &fallback_cand
    } else {
        &entry.snapshot_candidates
    };
    let mut seen_vol_sha: Option<String> = None;
    let mut suppressed = false;
    for p in cands {
        match fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                // Non-NotFound stat error while tombstones are non-empty: fail closed!
                suppressed = true;
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    suppressed = true;
                    continue;
                }
                let Some(ids) = crate::brain::unpack::hash_and_peek_dry_master_identities_pub(p)
                else {
                    // Existing regular snapshot could not be read/hashed while tombstones are
                    // active — fail closed so an unreadable suppressed snapshot never leaks!
                    suppressed = true;
                    continue;
                };
                if let Some(ref prev_sha) = seen_vol_sha {
                    if !prev_sha.eq_ignore_ascii_case(&ids.volume_sha256) {
                        // Contradictory existing `snapshot` vs `vault_relative_path` under active
                        // tombstones: fail closed (`R23`/`R24` §6.3)!
                        suppressed = true;
                    }
                } else {
                    seen_vol_sha = Some(ids.volume_sha256.clone());
                }
                if tomb.is_volume_suppressed(
                    Some(ids.volume_sha256.as_str()),
                    ids.source_sha256.as_deref(),
                    Some(&entry.conversation),
                    entry.handle.as_deref(),
                ) || ids.effective_conv_id.as_deref().is_some_and(|fc| {
                    tomb.is_volume_suppressed(
                        Some(ids.volume_sha256.as_str()),
                        ids.source_sha256.as_deref(),
                        Some(fc),
                        entry.handle.as_deref(),
                    )
                }) || ids.session_id.as_deref().is_some_and(|sid| {
                    tomb.is_volume_suppressed(
                        Some(ids.volume_sha256.as_str()),
                        ids.source_sha256.as_deref(),
                        Some(sid),
                        entry.handle.as_deref(),
                    )
                }) || ids.logical_source_sha256.as_deref().is_some_and(|l| {
                    tomb.is_volume_suppressed(
                        Some(ids.volume_sha256.as_str()),
                        Some(l),
                        Some(&entry.conversation),
                        entry.handle.as_deref(),
                    )
                }) {
                    suppressed = true;
                }
            }
        }
    }
    suppressed
}

fn conversation_name(entries: &mut [TrailEntry], conversation: &str) -> (String, Naming) {
    entries.sort_by_key(|e| (e.ts, e.mode.as_deref() == Some("rename"), e.n));
    let slug = entries
        .iter()
        .find(|e| e.slug != "?")
        .map(|e| e.slug.clone())
        .unwrap_or_else(|| conversation.to_string());
    let naming = naming_from_entries(entries, conversation, &slug, None);
    (slug, naming)
}

pub fn conversations(cwd_filter: Option<&Path>) -> Vec<ConversationView> {
    use std::collections::{HashMap, HashSet};
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return Vec::new();
    };

    let mut grouped: HashMap<String, Vec<TrailEntry>> = HashMap::new();
    for entry in load_entries(cwd_filter) {
        if is_entry_suppressed(&tomb, &entry) {
            continue;
        }
        grouped
            .entry(entry.conversation.clone())
            .or_default()
            .push(entry);
    }

    let mut out = Vec::new();
    for (conversation, mut entries) in grouped {
        let (slug, naming) = conversation_name(&mut entries, &conversation);
        let cwd = entries.iter().find_map(|e| e.cwd.clone());
        let last_ts = entries.iter().map(|e| e.ts).max().unwrap_or(0);

        let mut latest_by_runtime: HashMap<String, TrailEntry> = HashMap::new();
        let mut distinct_by_runtime: HashMap<String, HashSet<String>> = HashMap::new();
        for e in &entries {
            // The current projection view should only advertise resumable files.
            // The append-only evidence remains available in `trail --events`.
            if is_non_projection_mode(e.mode.as_deref())
                || e.path.is_empty()
                || !PathBuf::from(&e.path).exists()
            {
                continue;
            }
            distinct_by_runtime
                .entry(e.to.clone())
                .or_default()
                .insert(format!("{}\n{}", e.id, e.path));
            if latest_by_runtime
                .get(&e.to)
                .map(|old| (e.ts, e.n) >= (old.ts, old.n))
                .unwrap_or(true)
            {
                latest_by_runtime.insert(e.to.clone(), e.clone());
            }
        }

        let mut projections: Vec<ProjectionView> = latest_by_runtime
            .into_iter()
            .map(|(runtime, latest)| {
                let refreshes = entries
                    .iter()
                    .filter(|e| e.to == runtime && e.id == latest.id && e.path == latest.path)
                    .count();
                let distinct = distinct_by_runtime
                    .get(&runtime)
                    .map(|s| s.len())
                    .unwrap_or(1);
                ProjectionView {
                    runtime,
                    id: latest.id,
                    title: latest.title,
                    last_from: latest.from,
                    last_n: latest.n,
                    refreshes,
                    older_projection_count: distinct.saturating_sub(1),
                }
            })
            .collect();
        projections.sort_by_key(|p| runtime_rank(&p.runtime));

        out.push(ConversationView {
            conversation,
            slug,
            handle: naming.handle,
            name: naming.name,
            cwd,
            entries: entries.len(),
            last_ts,
            projections,
        });
    }

    out.sort_by_key(|c| std::cmp::Reverse(c.last_ts));
    out
}

fn node_key(runtime: &str, id: &str, path: &str) -> String {
    format!("{runtime}\n{id}\n{path}")
}

fn node_id_key(runtime: &str, id: &str) -> String {
    format!("{runtime}\n{id}")
}

fn alias_path(alias: &str) -> String {
    alias
        .split_once('[')
        .and_then(|(_, rest)| rest.strip_suffix(']'))
        .unwrap_or("1")
        .to_string()
}

pub fn route_views(cwd_filter: Option<&Path>) -> Vec<RouteConversationView> {
    use std::collections::HashMap;

    let mut grouped: HashMap<String, Vec<TrailEntry>> = HashMap::new();
    for entry in load_entries(cwd_filter) {
        grouped
            .entry(entry.conversation.clone())
            .or_default()
            .push(entry);
    }

    let mut out = Vec::new();
    for (conversation, mut entries) in grouped {
        entries.sort_by_key(|e| (e.ts, e.mode.as_deref() == Some("rename"), e.n));
        // Root the DAG at the first real CARRY, never a rename: a rename has no
        // runtime/session (`from` parses as `?`) and `n` defaults to 0, so on a
        // same-second tie it would otherwise sort first and poison the root. A
        // conversation with only rename rows has no DAG.
        let Some(first) = entries
            .iter()
            .find(|e| !is_non_projection_mode(e.mode.as_deref()))
            .cloned()
        else {
            continue;
        };
        let slug = entries
            .iter()
            .find(|e| e.slug != "?")
            .map(|e| e.slug.clone())
            .unwrap_or_else(|| conversation.clone());
        let cwd = entries.iter().find_map(|e| e.cwd.clone());
        let last_ts = entries.iter().map(|e| e.ts).max().unwrap_or(0);
        let root_runtime = first.from.clone();
        let root_alias = format!("{root_runtime}[1]");
        let root_key = node_key(&root_runtime, &conversation, "");

        let mut aliases: HashMap<String, String> = HashMap::new();
        let mut aliases_by_id: HashMap<String, String> = HashMap::new();
        aliases.insert(root_key.clone(), root_alias.clone());
        aliases_by_id.insert(
            node_id_key(&root_runtime, &conversation),
            root_alias.clone(),
        );
        let mut child_counts: HashMap<String, usize> = HashMap::new();
        let mut nodes: Vec<RouteNodeView> = Vec::new();
        let mut node_index: HashMap<String, usize> = HashMap::new();

        for e in &entries {
            // Renames, standalone dry-master records, direct (non-store)
            // consultations, and ephemeral worktree consultations carry no
            // live native projection, so they never become DAG nodes.
            if is_non_projection_mode(e.mode.as_deref()) {
                continue;
            }
            let source_exact_key = e
                .source_id
                .as_deref()
                .map(|source_id| {
                    node_key(&e.from, source_id, e.source_path.as_deref().unwrap_or(""))
                })
                .unwrap_or_else(|| root_key.clone());
            let source_id_key = e
                .source_id
                .as_deref()
                .map(|source_id| node_id_key(&e.from, source_id));

            let parent_alias = if let Some(alias) = aliases.get(&source_exact_key) {
                alias.clone()
            } else if let Some(id_key) = source_id_key
                .as_ref()
                .filter(|id_key| aliases_by_id.contains_key(*id_key))
            {
                aliases_by_id
                    .get(id_key)
                    .cloned()
                    .unwrap_or_else(|| root_alias.clone())
            } else {
                // Older ledger rows did not record the exact source node. Treat
                // them as carries from the root so historical trails still render.
                root_alias.clone()
            };

            let target_key = node_key(&e.to, &e.id, &e.path);
            if let Some(idx) = node_index.get(&target_key).copied() {
                let node = &mut nodes[idx];
                node.refreshes += 1;
                node.last_from = e.from.clone();
                node.last_n = e.n;
                node.title = e.title.clone();
                node.active = !e.path.is_empty() && PathBuf::from(&e.path).exists();
                node.mode = e
                    .mode
                    .clone()
                    .unwrap_or_else(|| "refresh-existing".to_string());
                continue;
            }

            let child_n = child_counts.entry(parent_alias.clone()).or_insert(0);
            *child_n += 1;
            let path = format!("{}.{}", alias_path(&parent_alias), child_n);
            let alias = format!("{}[{path}]", e.to);
            aliases.insert(target_key.clone(), alias.clone());
            aliases_by_id.insert(node_id_key(&e.to, &e.id), alias.clone());
            node_index.insert(target_key, nodes.len());
            nodes.push(RouteNodeView {
                alias,
                runtime: e.to.clone(),
                id: e.id.clone(),
                path: e.path.clone(),
                title: e.title.clone(),
                parent_alias,
                mode: e.mode.clone().unwrap_or_else(|| "new-fork".to_string()),
                last_from: e.from.clone(),
                last_n: e.n,
                refreshes: 1,
                active: !e.path.is_empty() && PathBuf::from(&e.path).exists(),
            });
        }

        out.push(RouteConversationView {
            conversation,
            slug,
            cwd,
            root_alias,
            root_runtime,
            entries: entries.len(),
            last_ts,
            nodes,
        });
    }

    out.sort_by_key(|c| std::cmp::Reverse(c.last_ts));
    out
}

/// Append one switch to the trail ledger.
///
/// `conv_id` is the stable grouping key (the conversation's root source session
/// id) — durable and unique, so unrelated threads never merge. `slug` is only
/// the human display handle (which can collide and is not used for grouping).
///
/// The ledger is what pair-reuse and lineage recovery are rebuilt from: a
/// failed append means the next re-host can silently fork the conversation, so
/// the error is RETURNED for the caller to surface (the switch itself still
/// proceeds — divergence is recoverable, a dead harness is not).
pub struct CarryRow<'a> {
    pub n: u32,
    pub conv_id: &'a str,
    pub slug: &'a str,
    pub cwd: Option<&'a Path>,
    pub source_id: &'a str,
    pub source_path: &'a Path,
    pub from: Runtime,
    pub to: &'a str,
    pub id: &'a str,
    pub path: &'a Path,
    pub title: &'a str,
    pub mode: &'a str,
    pub snapshot: Option<&'a Path>,
    /// The conversation's pinned naming at this hop.
    pub handle: &'a str,
    pub name: &'a str,
    pub named: bool,
}

/// Record an explicit rename — an append-only naming event. An explicit
/// rename locks the title forever (auto-naming stops: "auto until touched").
pub fn record_rename(
    conv_id: &str,
    handle: &str,
    new_name: &str,
    cwd: Option<&Path>,
) -> anyhow::Result<()> {
    let _lock = LedgerLock::acquire()?;
    let ledger = ledger_path_for_write().ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cwd = cwd.map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let event_id = uuid::Uuid::new_v4().to_string();
    let entry = serde_json::json!({
        "ts": ts,
        "conversation": conv_id,
        "handle": handle,
        "name": new_name,
        "named": true,
        "mode": "rename",
        "slug": slug(new_name),
        "cwd": cwd.map(|p| p.display().to_string()),
        "event_id": event_id,
    });
    append_ledger_lines_with_compensation(
        &ledger,
        &[entry.to_string()],
        &[event_id.as_str()],
        || Ok(()),
    )?;
    Ok(())
}

/// One standalone dry-master record event (`constant record`): captures a
/// snapshot of `source_path` without materializing any target projection.
pub struct RecordRow<'a> {
    pub n: u32,
    pub conv_id: &'a str,
    pub slug: &'a str,
    pub cwd: Option<&'a Path>,
    pub source_id: &'a str,
    pub source_path: &'a Path,
    pub from: Runtime,
    pub snapshot: &'a Path,
    pub handle: &'a str,
    pub name: &'a str,
    pub named: bool,
}

/// Additive `PortableTrailEventV2` metadata attached to newly recorded Dry Master rows.
#[derive(Clone, Debug, Default)]
pub(crate) struct PortableRecordMeta {
    pub event_id: String,
    pub origin_id: String,
    pub volume_sha256: String,
    pub lineage_node_id: String,
    pub parent_node_ids: Vec<String>,
    pub vault_relative_path: Option<String>,
    pub repo_key: Option<String>,
    pub cwd_relative: Option<String>,
    pub repo_subdir: Option<String>,
}

/// Append a standalone dry-master capture row (`mode = "record"`) to the trail
/// ledger. Leaves target `id`/`path` empty so projection views never mistake
/// a record capture for a resumable native target.
pub fn record_snapshot(row: &RecordRow) -> anyhow::Result<()> {
    let _lock = LedgerLock::acquire()?;
    record_snapshot_locked(row, None)
}

/// Same as [`record_snapshot`] when the caller already holds [`LedgerLock`]
/// (used by the serialized capture coordinator to eliminate chapter-allocation races).
pub(crate) fn record_snapshot_locked(
    row: &RecordRow,
    portable: Option<&PortableRecordMeta>,
) -> anyhow::Result<()> {
    let RecordRow {
        n,
        conv_id,
        slug,
        cwd,
        source_id,
        source_path,
        from,
        snapshot,
        handle,
        name,
        named,
    } = *row;
    let ledger =
        ledger_path_for_write().ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cwd = cwd.map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let title = format!("{name} \u{b7} ch{n:02} \u{b7} record \u{b7} {handle}");
    let rel_snap = portable
        .and_then(|p| p.vault_relative_path.clone())
        .or_else(|| vault_relative_snapshot(snapshot));
    let mut entry = serde_json::json!({
        "ts": ts,
        "n": n,
        "conversation": conv_id,
        "slug": slug,
        "cwd": cwd.map(|p| p.display().to_string()),
        "from": from.label(),
        "to": "record",
        "source_id": source_id,
        "source_path": std::path::absolute(source_path).unwrap_or_else(|_| source_path.to_owned()).display().to_string(),
        "id": "",
        "path": "",
        "target_id": "",
        "target_path": "",
        "title": title,
        "mode": "record",
        "snapshot": snapshot.display().to_string(),
        "handle": handle,
        "name": name,
        "named": named,
    });
    if let Some(rel) = rel_snap {
        entry["vault_relative_path"] = serde_json::json!(rel);
    }
    // R9-07: Persist verified Dry Master source digests directly onto the trail row so
    // cross-runtime continuations and migration verification always have cryptographic proof!
    let (snap_src_sha, snap_log_sha, _) =
        crate::brain::unpack::peek_dry_master_source_digests_pub(snapshot);
    if let Some(s) = snap_src_sha {
        entry["source_sha256"] = serde_json::json!(s);
    }
    if let Some(l) = snap_log_sha {
        entry["logical_source_sha256"] = serde_json::json!(l);
    }
    if let Some(p) = portable {
        if !p.event_id.is_empty() {
            entry["event_id"] = serde_json::json!(p.event_id);
        }
        if !p.origin_id.is_empty() {
            entry["origin_id"] = serde_json::json!(p.origin_id);
        }
        if !p.volume_sha256.is_empty() {
            entry["volume_sha256"] = serde_json::json!(p.volume_sha256);
        }
        if !p.lineage_node_id.is_empty() {
            entry["lineage_node_id"] = serde_json::json!(p.lineage_node_id);
        }
        if !p.parent_node_ids.is_empty() {
            entry["parent_node_ids"] = serde_json::json!(p.parent_node_ids);
        }
        if let Some(ref rk) = p.repo_key {
            entry["repo_key"] = serde_json::json!(rk);
        }
        if let Some(ref cr) = p.cwd_relative {
            entry["cwd_relative"] = serde_json::json!(cr);
        }
        if let Some(ref rs) = p.repo_subdir {
            entry["repo_subdir"] = serde_json::json!(rs);
        }
    }
    let rec_event_id = entry
        .get("event_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let comp_ids: Vec<&str> = rec_event_id.as_deref().into_iter().collect();
    append_ledger_lines_with_compensation(&ledger, &[entry.to_string()], &comp_ids, || Ok(()))?;
    Ok(())
}

pub fn record(row: &CarryRow) -> anyhow::Result<()> {
    let CarryRow {
        n,
        conv_id,
        slug,
        cwd,
        source_id,
        source_path,
        from,
        to,
        id,
        path,
        title,
        mode,
        snapshot,
        handle,
        name,
        named,
    } = *row;
    let _lock = LedgerLock::acquire()?;
    let ledger =
        ledger_path_for_write().ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Store the canonical spelling so symlinked invocations of the same
    // project group as one conversation in the scoped views.
    let cwd = cwd.map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let origin_id = crate::brain::tombstone::ensure_origin_id().ok();
    let vol_sha = snapshot.and_then(|p| crate::alembic::sha256::hex_file(p).ok());
    let rel_snap = snapshot.and_then(vault_relative_snapshot);
    // Assign `parent_node_ids` ONLY when direct projection/source ancestry is proved — NEVER
    // blindly grab an unrelated latest lineage node for the conversation (`P1-12`)!
    let parent_node = if mode == "restore" {
        None
    } else {
        proven_carry_parent_lineage_node(
            conv_id,
            from,
            source_path,
            source_id,
            snapshot,
            vol_sha.as_deref(),
        )
    };
    let event_id = uuid::Uuid::new_v4().to_string();
    let mut entry = serde_json::json!({
        "ts": ts,
        "n": n,
        "conversation": conv_id,
        "slug": slug,
        "cwd": cwd.map(|p| p.display().to_string()),
        "from": from.label(),
        "to": to,
        "source_id": source_id,
        "source_path": std::path::absolute(source_path).unwrap_or_else(|_| source_path.to_owned()).display().to_string(),
        "id": id,
        "path": path.display().to_string(),
        "target_id": id,
        "target_path": path.display().to_string(),
        "title": title,
        "mode": mode,
        "snapshot": snapshot.map(|p| p.display().to_string()),
        "handle": handle,
        "name": name,
        "named": named,
        "event_id": event_id,
    });
    if let Some(oid) = origin_id {
        entry["origin_id"] = serde_json::json!(oid);
    }
    if let Some(rel) = rel_snap {
        entry["vault_relative_path"] = serde_json::json!(rel);
    }
    if let Some(sha) = vol_sha {
        entry["volume_sha256"] = serde_json::json!(sha.clone());
        entry["lineage_node_id"] = serde_json::json!(sha);
    }
    // R9-07: Persist verified Dry Master source digests onto carry/restore trail rows too!
    if let Some(snap_path) = snapshot {
        let (snap_src_sha, snap_log_sha, _) =
            crate::brain::unpack::peek_dry_master_source_digests_pub(snap_path);
        if let Some(s) = snap_src_sha {
            entry["source_sha256"] = serde_json::json!(s);
        }
        if let Some(l) = snap_log_sha {
            entry["logical_source_sha256"] = serde_json::json!(l);
        }
    }
    if let Some(parent) = parent_node {
        entry["parent_node_ids"] = serde_json::json!([parent]);
    }
    // Persist authenticated projection fingerprints (`P1-13`) for materialized target projections
    // so `record --sync` verifies untouched projections cryptographically instead of relying
    // on lossy parent-subsequence matching!
    if !is_non_projection_mode(Some(mode)) && path.is_file() {
        if let Ok(pfile_sha) = crate::alembic::sha256::hex_file(path) {
            entry["projection_file_sha256"] = serde_json::json!(pfile_sha);
        }
        if let Some(pevents_sha) =
            crate::brain::capture::compute_projection_events_sha256(path, to)
        {
            entry["projection_events_sha256"] = serde_json::json!(pevents_sha);
        }
    }
    append_ledger_lines_with_compensation(
        &ledger,
        &[entry.to_string()],
        &[event_id.as_str()],
        || Ok(()),
    )?;
    Ok(())
}

/// On (re)host, recover the conversation a source belongs to and the trail
/// number to continue from, by consulting the ledger. If the source we're about
/// to carry was itself a projection we wrote before, reuse that conversation key
/// so the lineage stays together (and native `tNN` titles keep counting up)
/// across re-hosts; otherwise the source id starts a fresh conversation. Returns
/// (conversation_id, last_trail_number, prior_projections). The projections are
/// scoped to the current source node: direct children from this source plus its
/// owned parent projection when switching back. This keeps sibling `--new`
/// branches separate instead of collapsing them by target runtime for the whole
/// conversation.
#[allow(clippy::type_complexity)]
pub fn resume(src_path: &Path, src_id: &str) -> (String, u32, Vec<(Runtime, String, PathBuf)>) {
    let fallback = (src_id.to_string(), 0u32, Vec::new());
    let Some(ledger) = ledger_path() else {
        return fallback;
    };
    let Ok(Some(text)) = read_ledger_text_no_follow(&ledger, true) else {
        return fallback;
    };
    let entries: Vec<TrailEntry> = text.lines().filter_map(parse_entry).collect();
    let (conv_id, max_n, projections) = resume_from_entries(&entries, src_path, src_id);
    // Only advertise projections that still exist on disk (IO stays out of the
    // pure core so it can be unit-tested against synthetic ledgers).
    let projections = projections
        .into_iter()
        .filter(|(_, _, p)| p.exists())
        .collect();
    (conv_id, max_n, projections)
}

/// Normalize validated 64-hex SHA-256 digests to lowercase while preserving exact case for opaque
/// non-digest identifiers (`R30` P1-04 / `R31` P1-C).
fn norm_digest_or_opaque(raw: &str) -> String {
    if crate::brain::archive::is_hex_sha256(raw) {
        raw.to_ascii_lowercase()
    } else {
        raw.to_string()
    }
}

/// Compare two digest-or-opaque identifiers using validated 64-hex case-folding for SHA-256
/// digests and exact equality for non-digest opaque identifiers (`R31` P1-C).
fn digest_or_opaque_eq(a: &str, b: &str) -> bool {
    if crate::brain::archive::is_hex_sha256(a) && crate::brain::archive::is_hex_sha256(b) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Strictly volume-specific `(repo_key, cwd_relative)` lookup matching ONLY the exact
/// selected snapshot path or `volume_sha256` — NEVER falling back to another volume's
/// binding when the selected snapshot itself lacks repository attribution (`P1-10`).
/// Projection-only restoration rows (`mode == "restore"`) are strictly excluded (`R9-09`)
/// so repeated restores of an imported, approved, repository-bound volume NEVER hide its
/// approved checkout binding!
pub fn repo_binding_hint_for_snapshot(
    conv_id: &str,
    snapshot_path: &Path,
) -> Option<(String, Option<String>)> {
    let hint = snapshot_location(conv_id, snapshot_path)?;
    Some((hint.key, hint.cwd_relative))
}

/// Use only repository-relative locations for restore. Older records carry a home-relative path.
pub fn repo_binding_and_subdir_for_snapshot(
    conv_id: &str,
    snapshot_path: &Path,
) -> Option<(String, Option<String>)> {
    let hint = snapshot_location(conv_id, snapshot_path)?;
    Some((hint.key, hint.repo_subdir))
}

struct SnapshotLocation {
    key: String,
    cwd_relative: Option<String>,
    repo_subdir: Option<String>,
}

fn snapshot_location(conv_id: &str, snapshot_path: &Path) -> Option<SnapshotLocation> {
    let entries = load_entries_readonly();
    let canon_target = fs::canonicalize(snapshot_path).ok();
    let snap_sha = crate::alembic::sha256::hex_file(snapshot_path).ok();
    let matching_rows = entries
        .iter()
        .rev()
        .filter(|e| {
            if e.conversation != conv_id || e.mode.as_deref() == Some("restore") {
                return false;
            }
            // When BOTH actual snapshot digest and recorded `volume_sha256` are available,
            // a mismatching digest MUST reject the row — path match NEVER overrides it (`P1-10`,
            // `R30` P1-04 / `R31` P1-C: validated-digest case normalization)!
            let sha_hit = match (snap_sha.as_deref(), e.volume_sha256.as_deref()) {
                (Some(actual), Some(recorded)) => {
                    if !digest_or_opaque_eq(actual, recorded) {
                        return false;
                    }
                    true
                }
                _ => false,
            };
            let path_hit = e.snapshot.as_deref().is_some_and(|sp| {
                let p = Path::new(sp);
                p == snapshot_path
                    || (canon_target.is_some() && fs::canonicalize(p).ok() == canon_target)
            });
            sha_hit || path_hit
        });
    let mut hint: Option<SnapshotLocation> = None;
    let mut conflicting_subdirs = false;
    for row in matching_rows {
        let Some(key) = &row.repo_key else { continue };
        let location = hint.get_or_insert_with(|| SnapshotLocation {
            key: key.clone(),
            cwd_relative: row.cwd_relative.clone(),
            repo_subdir: None,
        });
        if key != &location.key {
            return None;
        }
        if let Some(sub) = row.repo_subdir.as_ref().filter(|s| !s.is_empty()) {
            if let Some(prev) = &location.repo_subdir {
                conflicting_subdirs |= prev != sub;
            } else {
                location.repo_subdir = Some(sub.clone());
            }
        }
    }
    let mut hint = hint?;
    if conflicting_subdirs {
        hint.repo_subdir = None;
    }
    Some(hint)
}

/// Collect all native projection session IDs (`target_id` / `id`) proved by GROUNDED local
/// `trail.jsonl` carry/projection rows for each conversation (`R9-07`, `R9-08`, `R10-05`,
/// `R12` Blocker #6).
///
/// A local carry/projection row is grounded to a fixed point ONLY if:
/// - it references a surviving regular snapshot file on disk whose live SHA-256 matches the
///   recorded `volume_sha256` (when present), OR
/// - it references a surviving regular local projection file (`e.path`) whose live SHA-256
///   matches `projection_file_sha256` (when present), OR
/// - its `parent_node_ids` hit a digest-verified surviving snapshot volume for `e.conversation`, OR
/// - its `source_id` hits an already-grounded carry target for `e.conversation`.
///
/// Ungrounded snapshot-less rows (even if `source_id == e.conversation`) can NEVER self-ground or
/// manufacture carry-target authority across imports!
#[cfg(test)]
pub(crate) fn load_local_carry_projection_targets() -> CarryTargets {
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return CarryTargets::new();
    };
    carry_targets_from_rows(&surviving_entries(&tomb), &tomb)
}

type CarryTargets = std::collections::HashMap<String, std::collections::BTreeSet<String>>;

fn surviving_entries(tomb: &crate::brain::tombstone::TombstoneIndex) -> Vec<TrailEntry> {
    load_entries_readonly()
        .into_iter()
        .filter(|row| !is_entry_suppressed(tomb, row))
        .collect()
}

fn carry_targets_from_rows(
    entries: &[TrailEntry],
    tomb: &crate::brain::tombstone::TombstoneIndex,
) -> CarryTargets {
    use std::collections::{BTreeSet, HashMap, HashSet};

    // R14 Blocker #7: Require a valid 64-hex recorded digest (`projection_file_sha256`) matching
    // the live regular projection file on disk; NEVER confer carry-target ancestry from a missing
    // or malformed digest on a reused file path!
    let verify_live_proj_file = |raw_path: &str, expected_sha: Option<&str>| -> bool {
        let Some(exp) = expected_sha.filter(|s| crate::brain::archive::is_hex_sha256(s)) else {
            return false;
        };
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return false;
        }
        crate::brain::archive::hash_regular_file_no_follow(Path::new(trimmed))
            .is_ok_and(|(live_sha, _)| live_sha.eq_ignore_ascii_case(exp))
    };

    // R28 P1-05: Mirror pack-side & `LocalVolumeOwnershipResolver` ownership constraints across
    // non-`restore` surviving entries: track per-SHA and per-path conversation ambiguity and
    // recorded path digests so a stale, ambiguous, or conflicting-stamp snapshot anchor can NEVER
    // confer carry ancestry!
    let mut sha_owner: HashMap<String, String> = HashMap::new();
    let mut ambiguous_shas: HashSet<String> = HashSet::new();
    let mut path_owner: HashMap<PathBuf, (String, HashSet<String>)> = HashMap::new();
    let mut ambiguous_paths: HashSet<PathBuf> = HashSet::new();
    for e in entries {
        if e.conversation.is_empty() || e.mode.as_deref() == Some("restore") {
            continue;
        }
        let valid_vsha = e
            .volume_sha256
            .as_deref()
            .filter(|s| crate::brain::archive::is_hex_sha256(s))
            .map(str::to_ascii_lowercase);
        if let Some(ref vs) = valid_vsha
            && !ambiguous_shas.contains(vs)
        {
            if let Some(prev) = sha_owner.get(vs) {
                if *prev != e.conversation {
                    sha_owner.remove(vs);
                    ambiguous_shas.insert(vs.clone());
                }
            } else {
                sha_owner.insert(vs.clone(), e.conversation.clone());
            }
        }
        if let Some(raw_snap) = e.snapshot.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let p = Path::new(raw_snap);
            let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            if !ambiguous_paths.contains(&canon) {
                if let Some((prev_conv, rec_shas)) = path_owner.get_mut(&canon) {
                    if *prev_conv != e.conversation {
                        path_owner.remove(&canon);
                        ambiguous_paths.insert(canon);
                    } else if let Some(ref vs) = valid_vsha {
                        rec_shas.insert(vs.clone());
                    }
                } else {
                    let mut rec_shas = HashSet::new();
                    if let Some(ref vs) = valid_vsha {
                        rec_shas.insert(vs.clone());
                    }
                    path_owner.insert(canon, (e.conversation.clone(), rec_shas));
                }
            }
        }
    }

    let verify_live_snapshot_anchor =
        |raw_path: &str, expected_sha: Option<&str>, conv: &str, handle: Option<&str>| -> bool {
            let Some(exp) = expected_sha.filter(|s| crate::brain::archive::is_hex_sha256(s)) else {
                return false;
            };
            let exp_lc = exp.to_ascii_lowercase();
            let trimmed = raw_path.trim();
            if trimmed.is_empty() || ambiguous_shas.contains(&exp_lc) {
                return false;
            }
            if let Some(owner_conv) = sha_owner.get(&exp_lc)
                && owner_conv != conv
            {
                return false;
            }
            let p = Path::new(trimmed);
            let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            if ambiguous_paths.contains(&canon) {
                return false;
            }
            if let Some((owner_conv, rec_shas)) = path_owner.get(&canon) {
                if owner_conv != conv {
                    return false;
                }
                if !rec_shas.is_empty() && !rec_shas.contains(&exp_lc) {
                    return false;
                }
            }
            let Ok(obs) = crate::brain::unpack::observe_dry_master_single_fd(p) else {
                return false;
            };
            if !obs.vol_sha.eq_ignore_ascii_case(&exp_lc) {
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
            let suppressed = check_cids.into_iter().flatten().any(|cid| {
                tomb.is_volume_suppressed(Some(&obs.vol_sha), None, Some(cid), handle)
                    || check_digs.iter().flatten().any(|dig| {
                        tomb.is_volume_suppressed(Some(&obs.vol_sha), Some(dig), Some(cid), handle)
                    })
            });
            !suppressed
        };

    let mut known_conv_vols: HashMap<String, BTreeSet<String>> = HashMap::new();
    for e in entries {
        if e.conversation.is_empty() || e.mode.as_deref() == Some("restore") {
            continue;
        }
        let has_live_snap = e.snapshot.as_deref().is_some_and(|p| {
            verify_live_snapshot_anchor(
                p,
                e.volume_sha256.as_deref(),
                &e.conversation,
                e.handle.as_deref(),
            )
        });
        if has_live_snap {
            let set = known_conv_vols.entry(e.conversation.clone()).or_default();
            if let Some(ref vsha) = e.volume_sha256
                && crate::brain::archive::is_hex_sha256(vsha)
            {
                set.insert(vsha.to_ascii_lowercase());
            }
            if let Some(ref nid) = e.lineage_node_id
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

    let proj_rows: Vec<&TrailEntry> = entries
        .iter()
        .filter(|e| !e.conversation.is_empty() && is_carry_projection_mode(e.mode.as_deref()))
        .collect();
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut grounded = vec![false; proj_rows.len()];
    loop {
        let mut progress = false;
        for (idx, e) in proj_rows.iter().enumerate() {
            if grounded[idx] {
                continue;
            }
            let has_live_snap = e.snapshot.as_deref().is_some_and(|p| {
                verify_live_snapshot_anchor(
                    p,
                    e.volume_sha256.as_deref(),
                    &e.conversation,
                    e.handle.as_deref(),
                )
            });
            let has_live_proj = verify_live_proj_file(&e.path, e.projection_file_sha256.as_deref());
            let has_grounded_parent = e.parent_node_ids.iter().any(|pid| {
                known_conv_vols.get(&e.conversation).is_some_and(|vs| {
                    if crate::brain::archive::is_hex_sha256(pid) {
                        vs.contains(&pid.to_ascii_lowercase())
                    } else {
                        vs.contains(pid)
                    }
                })
            });
            let has_grounded_source = e
                .source_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "?")
                .is_some_and(|sid| {
                    out.get(&e.conversation)
                        .is_some_and(|targets| targets.contains(sid))
                });
            if has_live_snap || has_live_proj || has_grounded_parent || has_grounded_source {
                grounded[idx] = true;
                progress = true;
                let tid = e.id.trim();
                if !tid.is_empty() && tid != "?" {
                    out.entry(e.conversation.clone())
                        .or_default()
                        .insert(tid.to_string());
                }
            }
        }
        if !progress {
            break;
        }
    }
    out
}

/// Returns `true` ONLY when this machine's local `origin_id` is readable AND matches the
/// selected snapshot's verified provenance trail row `origin_id` (fail-closed — `P1-10`).
/// Restoration events (`mode == "restore"`) are strictly excluded so a prior restore of an
/// originally foreign Dry Master can NEVER manufacture local-origin proof for a subsequent restore!
pub fn snapshot_origin_verified_local(conv_id: &str, snapshot_path: &Path) -> bool {
    let Some(local_origin) = crate::brain::tombstone::read_origin_id_readonly() else {
        return false;
    };
    let entries = load_entries_readonly();
    let canon_target = fs::canonicalize(snapshot_path).ok();
    let snap_sha = crate::alembic::sha256::hex_file(snapshot_path).ok();
    let matching_origins: Vec<&str> = entries
        .iter()
        .filter(|e| {
            // P1-10: A `restore` row records a local projection event, NOT the Dry Master's
            // original provenance!
            if e.mode.as_deref() == Some("restore") {
                return false;
            }
            if e.conversation != conv_id {
                return false;
            }
            if let (Some(actual), Some(recorded)) =
                (snap_sha.as_deref(), e.volume_sha256.as_deref())
                && !digest_or_opaque_eq(actual, recorded)
            {
                return false;
            }
            let sha_hit = snap_sha.as_deref().is_some_and(|s| {
                e.volume_sha256
                    .as_deref()
                    .is_some_and(|r| digest_or_opaque_eq(s, r))
            });
            let path_hit = e.snapshot.as_deref().is_some_and(|sp| {
                let p = Path::new(sp);
                p == snapshot_path
                    || (canon_target.is_some() && fs::canonicalize(p).ok() == canon_target)
            });
            sha_hit || path_hit
        })
        .filter_map(|e| e.origin_id.as_deref().filter(|oid| !oid.is_empty()))
        .collect();
    !matching_origins.is_empty() && matching_origins.iter().all(|&oid| oid == local_origin)
}

/// Returns `true` if the selected snapshot's provenance trail row came from a remote `origin_id`
/// OR if local `origin_id` is unavailable while the row carries an `origin_id` (fail-closed —
/// `P1-10`). Excludes `mode == "restore"` rows so a local restore never hides foreign provenance.
pub fn snapshot_origin_is_remote(conv_id: &str, snapshot_path: &Path) -> bool {
    let local_origin = crate::brain::tombstone::read_origin_id_readonly();
    let entries = load_entries_readonly();
    let canon_target = fs::canonicalize(snapshot_path).ok();
    let snap_sha = crate::alembic::sha256::hex_file(snapshot_path).ok();
    entries
        .iter()
        .rev()
        .find(|e| {
            if e.mode.as_deref() == Some("restore") {
                return false;
            }
            if e.conversation != conv_id {
                return false;
            }
            if let (Some(actual), Some(recorded)) =
                (snap_sha.as_deref(), e.volume_sha256.as_deref())
                && !digest_or_opaque_eq(actual, recorded)
            {
                return false;
            }
            let sha_hit = snap_sha.as_deref().is_some_and(|s| {
                e.volume_sha256
                    .as_deref()
                    .is_some_and(|r| digest_or_opaque_eq(s, r))
            });
            let path_hit = e.snapshot.as_deref().is_some_and(|sp| {
                let p = Path::new(sp);
                p == snapshot_path
                    || (canon_target.is_some() && fs::canonicalize(p).ok() == canon_target)
            });
            sha_hit || path_hit
        })
        .and_then(|e| e.origin_id.as_deref())
        .is_some_and(|oid| !oid.is_empty() && local_origin.as_deref() != Some(oid))
}

/// Prove direct carry ancestry for `trail::record` (`P1-12`):
/// 1. If `source_path` / `source_id` matches a materialized projection previously recorded for
///    `conv_id`, ALSO require matching target runtime (`e.to == from.label()`), matching local
///    `origin_id` (preventing foreign path/ID conflation), and content prefix continuity when
///    both snapshots are present on disk!
/// 2. Otherwise, if `snapshot` is present, accept ONLY a unique strict-prefix head proven by
///    `infer_strict_prefix_parent` (distinct from `new_vol_sha`) — NEVER blindly inherit the
///    latest unrelated snapshot in `conv_id`!
fn proven_carry_parent_lineage_node(
    conv_id: &str,
    from: Runtime,
    source_path: &Path,
    source_id: &str,
    snapshot: Option<&Path>,
    new_vol_sha: Option<&str>,
) -> Option<String> {
    let entries = load_entries_readonly();
    let canon_src = fs::canonicalize(source_path).ok();
    let local_origin = crate::brain::tombstone::read_origin_id_readonly();
    for e in entries.iter().rev() {
        if e.conversation != conv_id {
            continue;
        }
        // Require runtime agreement (target of prior projection MUST be source of this carry!).
        if e.to != from.label() {
            continue;
        }
        // Require local origin agreement when recorded so foreign paths/IDs never forge ancestry.
        if let Some(ref e_oid) = e.origin_id
            && !e_oid.is_empty()
            && local_origin.as_deref() != Some(e_oid.as_str())
        {
            continue;
        }
        let target_matches = (!source_id.is_empty() && e.id == source_id)
            || (!e.path.is_empty() && {
                let p = Path::new(&e.path);
                p == source_path || (canon_src.is_some() && fs::canonicalize(p).ok() == canon_src)
            });
        if target_matches {
            // When both snapshots exist on disk, verify content continuity (prefix-or-equal)!
            if let (Some(child_snap), Some(parent_snap)) = (snapshot, e.snapshot.as_deref()) {
                let p_snap = Path::new(parent_snap);
                if p_snap.is_file()
                    && child_snap.is_file()
                    && !crate::brain::capture::snapshot_is_prefix_or_equal(p_snap, child_snap)
                {
                    continue;
                }
            }
            let nid = e.lineage_node_id.as_deref().or(e.volume_sha256.as_deref());
            if let Some(n) = nid
                && !new_vol_sha.is_some_and(|nv| digest_or_opaque_eq(nv, n))
            {
                return Some(n.to_string());
            }
        }
    }
    if let Some(snap_path) = snapshot
        && let Ok(text) = fs::read_to_string(snap_path)
        && let Ok(session) = serde_json::from_str::<crate::alembic::ir::UniversalSession>(&text)
        && let Some(parent) = crate::brain::capture::infer_strict_prefix_parent(conv_id, &session)
        && !new_vol_sha.is_some_and(|nv| digest_or_opaque_eq(nv, &parent))
    {
        return Some(parent);
    }
    None
}

/// Latest `(repo_key, cwd_relative)` recorded on a conversation's ledger rows,
/// used by cross-machine `restore` to calibrate CWD via local `bindings.json`.
pub fn repo_binding_hint(conv_id: &str) -> Option<(String, Option<String>)> {
    let entries = load_entries_readonly();
    entries
        .into_iter()
        .rev()
        .find(|e| e.conversation == conv_id && e.repo_key.is_some())
        .and_then(|e| e.repo_key.map(|rk| (rk, e.cwd_relative)))
}

/// All ledger rows in file order, non-creating (strict single-link + UID verified — `P0-06`).
fn load_entries_readonly() -> Vec<TrailEntry> {
    let Some(ledger) = ledger_path() else {
        return Vec::new();
    };
    let Ok(Some(text)) = read_ledger_text_no_follow(&ledger, true) else {
        return Vec::new();
    };
    text.lines().filter_map(parse_entry).collect()
}

/// The pure ledger-reconciliation core of [`resume`] — the most intricate
/// logic in the codebase, kept IO-free so the unit tests can drive it with
/// synthetic ledgers.
#[allow(clippy::type_complexity)]
fn resume_from_entries(
    entries: &[TrailEntry],
    src_path: &Path,
    src_id: &str,
) -> (String, u32, Vec<(Runtime, String, PathBuf)>) {
    let src_path_str = src_path.display().to_string();

    // Which conversation does this source belong to? If it matches a prior
    // projection's id or path, reuse that conversation key; else if a prior
    // record/carry row captured this exact source, keep its conversation key.
    let mut conv_id = src_id.to_string();
    let mut matched = false;
    for e in entries {
        if (!e.id.is_empty() && e.id == src_id) || (!e.path.is_empty() && e.path == src_path_str) {
            conv_id = e.conversation.clone();
            matched = true;
            break;
        }
    }
    if !matched {
        for e in entries {
            if e.source_id.as_deref() == Some(src_id)
                || e.source_path.as_deref() == Some(src_path_str.as_str())
            {
                conv_id = e.conversation.clone();
                break;
            }
        }
    }

    // Continue the trail number after the highest recorded for this conversation,
    // and recover reusable projections tied to this source node.
    let mut max_n = 0u32;
    let mut latest: std::collections::HashMap<String, (u64, String, String)> =
        std::collections::HashMap::new();

    let conv_entries: Vec<&TrailEntry> = entries
        .iter()
        .filter(|e| e.conversation == conv_id)
        .collect();

    for e in &conv_entries {
        max_n = max_n.max(e.n);
        if e.path.is_empty() || is_non_projection_mode(e.mode.as_deref()) {
            continue;
        }
        let direct_child = e.source_id.as_deref() == Some(src_id)
            || e.source_path.as_deref() == Some(src_path_str.as_str());
        if !direct_child {
            continue;
        }
        if latest
            .get(&e.to)
            .map(|(t, _, _)| e.ts >= *t)
            .unwrap_or(true)
        {
            latest.insert(e.to.clone(), (e.ts, e.id.clone(), e.path.clone()));
        }
    }

    // If this source is itself a Constant-owned projection, remember its owned
    // parent projection so a normal ping-pong switch returns to that same parent
    // instead of minting a parallel branch.
    for child in &conv_entries {
        if child.id != src_id && child.path != src_path_str {
            continue;
        }
        let (Some(parent_id), Some(parent_path)) = (&child.source_id, &child.source_path) else {
            continue;
        };
        for parent in &conv_entries {
            let parent_matches =
                parent.to == child.from && (parent.id == *parent_id || parent.path == *parent_path);
            if parent_matches
                && latest
                    .get(&parent.to)
                    .map(|(t, _, _)| parent.ts >= *t)
                    .unwrap_or(true)
            {
                latest.insert(
                    parent.to.clone(),
                    (parent.ts, parent.id.clone(), parent.path.clone()),
                );
            }
        }
    }

    // Backward compatibility: older trail rows did not record source_id/source_path,
    // so they cannot be scoped to a source node. Preserve the old stable-pair
    // behavior for runtimes that do not have scoped evidence yet.
    let scoped_runtimes: std::collections::HashSet<String> = latest.keys().cloned().collect();
    for e in &conv_entries {
        if e.source_id.is_some() || e.source_path.is_some() || scoped_runtimes.contains(&e.to) {
            continue;
        }
        if latest
            .get(&e.to)
            .map(|(t, _, _)| e.ts >= *t)
            .unwrap_or(true)
        {
            latest.insert(e.to.clone(), (e.ts, e.id.clone(), e.path.clone()));
        }
    }

    let mut projections = Vec::new();
    for (to, (_, id, path)) in latest {
        if let Ok(rt) = Runtime::parse(&to) {
            projections.push((rt, id, PathBuf::from(&path)));
        }
    }

    (conv_id, max_n, projections)
}

/// `constant trail --events` — print the append-only switch ledger grouped by
/// conversation. Filters to `cwd_filter` when given (default: current dir).
pub fn print_events(cwd_filter: Option<&Path>) -> anyhow::Result<()> {
    use std::collections::HashMap;

    let entries = load_entries(cwd_filter);
    let want_cwd = cwd_filter.map(|p| p.display().to_string());
    if entries.is_empty() {
        match want_cwd {
            Some(c) => println!(
                "no trail events for {}\n(try `constant trail --all --events`)",
                crate::term_safe(&c)
            ),
            None => println!("no trail events yet"),
        }
        return Ok(());
    }

    let mut order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, Vec<TrailEntry>> = HashMap::new();
    for entry in entries {
        if !groups.contains_key(&entry.conversation) {
            order.push(entry.conversation.clone());
        }
        groups
            .entry(entry.conversation.clone())
            .or_default()
            .push(entry);
    }

    for entries in groups.values_mut() {
        entries.sort_by_key(|e| (e.ts, e.mode.as_deref() == Some("rename"), e.n));
    }

    for conv in order {
        let entries = &groups[&conv];
        let cwd = crate::term_safe(entries.first().and_then(|e| e.cwd.as_deref()).unwrap_or(""));
        let display = crate::term_safe(
            entries
                .iter()
                .find(|e| e.slug != "?")
                .map(|e| e.slug.as_str())
                .unwrap_or(conv.as_str()),
        );
        println!("\nconversation: {display}   ({cwd})");
        for (i, e) in entries.iter().enumerate() {
            let n = i + 1; // display order, not necessarily ledger n
            let from = crate::term_safe(&e.from);
            let to = crate::term_safe(&e.to);
            let id = crate::term_safe(&e.id);
            let title = crate::term_safe(&e.title);
            println!("  ch{n:02}  {from:>6} \u{2192} {to:<6}  {id}  {title}");
        }
    }
    Ok(())
}

/// One hop of a conversation, shaped for the control-room graph.
#[derive(Clone, Debug)]
pub struct ChapterRow {
    pub n: u32,
    pub from: String,
    pub to: String,
    pub ts: u64,
    pub mode: String,
    /// The hop's record volume still exists on disk.
    pub recorded: bool,
    /// The record volume's path exactly as the ledger wrote it — so readers
    /// open the real path instead of reconstructing the conventional one (which
    /// would miss restored/imported/legacy volumes). `None` when no record.
    pub snapshot: Option<String>,
    /// The hop's target projection — the graph cursor's landing pad.
    pub id: String,
    /// Target projection path; may no longer exist (checked before landing).
    pub path: String,
}

/// The chapters of a conversation, oldest first (rename events and tombstoned
/// volumes/conversations excluded — P1-16).
pub fn chapters(conv_id: &str) -> Vec<ChapterRow> {
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return Vec::new();
    };
    let mut rows: Vec<ChapterRow> = load_entries(None)
        .into_iter()
        .filter(|e| {
            e.conversation == conv_id
                && e.mode.as_deref() != Some("rename")
                && !is_entry_suppressed(&tomb, e)
        })
        .map(|e| ChapterRow {
            n: e.n,
            from: e.from.clone(),
            to: e.to.clone(),
            ts: e.ts,
            mode: e.mode.clone().unwrap_or_else(|| "carry".to_string()),
            recorded: e
                .snapshot
                .as_deref()
                .map(|p| Path::new(p).exists())
                .unwrap_or(false),
            snapshot: e.snapshot.clone(),
            id: e.id.clone(),
            path: e.path.clone(),
        })
        .collect();
    rows.sort_by_key(|r| (r.ts, r.n));
    rows
}

/// Raw ledger lines (verbatim) for one conversation — the pack's row payload.
/// Verbatim strings, not re-serialized values: the pack carries exactly what
/// the ledger said.
pub fn raw_rows(conv_id: &str) -> Vec<String> {
    ledger_path()
        .and_then(|p| read_ledger_text_no_follow(&p, false).ok().flatten())
        .map(|t| {
            t.lines()
                .filter(|l| {
                    parse_entry(l)
                        .map(|e| e.conversation == conv_id)
                        .unwrap_or(false)
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Authoritative descriptor-based strict read of `~/.constant/trail.jsonl` (`P0-06`).
pub(crate) fn read_ledger_text_strict(ledger: &Path) -> anyhow::Result<Option<String>> {
    read_ledger_text_no_follow(ledger, true)
}

/// The local vault directory for a conversation's record volumes (created,
/// owner-only) — where `unpack` lands imported volumes.
/// Compute the vault directory path WITHOUT creating any directory on disk
/// (used by read-only `--dry-run` paths like `constant purge --dry-run`, F-012c).
pub fn vault_dir_path(conv_id: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join(".constant")
            .join("snapshots")
            .join(safe_dir_component(conv_id)),
    )
}

pub fn vault_dir(conv_id: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let constant = PathBuf::from(home).join(".constant");
    let _ = fs::create_dir_all(&constant);
    restrict_dir(&constant);
    let snapshots = constant.join("snapshots");
    let dir = snapshots.join(safe_dir_component(conv_id));
    let _ = fs::create_dir_all(&dir);
    restrict_dir(&snapshots);
    restrict_dir(&dir);
    Some(dir)
}

pub struct UnpackSummary {
    pub handle: String,
    /// True when the packed handle was already pinned to a DIFFERENT
    /// conversation locally — the registry re-minted one (never two owners).
    pub rehandled: bool,
    pub rows_added: usize,
    pub rows_skipped: usize,
    /// Exact `event_id`s inserted by this import for surgical transaction rollback (P0-07).
    pub added_event_ids: Vec<String>,
}

/// Import packed ledger rows for a conversation onto THIS machine:
/// - acquires `LedgerLock` BEFORE reading `trail.jsonl` (prevents duplicate-row race, F-011a)
/// - validates pack handle syntax and rejects rows referencing missing volumes (F-007)
/// - rewrites every snapshot path strictly to the local vault (`volume_paths`)
/// - re-mints the handle if the local registry already gave it to another conversation
/// - skips rows already present locally (idempotent unpack)
pub fn import_rows(
    conv_id: &str,
    packed: &[String],
    volume_paths: &std::collections::HashMap<String, PathBuf>,
) -> anyhow::Result<UnpackSummary> {
    import_rows_with_wal(conv_id, packed, volume_paths, |_| Ok(()))
}

/// Write-ahead transactional trail row import (`P0-02` & `P0-07`):
/// acquires `LedgerLock`, computes exact `added_event_ids`, invokes
/// `before_commit(&added_event_ids)?` BEFORE appending to `trail.jsonl` so recovery
/// WAL always precedes durable ledger mutation!
pub fn import_rows_with_wal<F>(
    conv_id: &str,
    packed: &[String],
    volume_paths: &std::collections::HashMap<String, PathBuf>,
    before_commit: F,
) -> anyhow::Result<UnpackSummary>
where
    F: FnOnce(&[String]) -> anyhow::Result<()>,
{
    // Acquire exclusive ledger lock BEFORE reading local state so parallel
    // `constant unpack` runs serialize cleanly instead of duplicating rows (F-011a).
    let _lock = LedgerLock::acquire()?;
    let local: Vec<TrailEntry> = match ledger_path() {
        Some(p) => match read_ledger_text_no_follow(&p, true)? {
            Some(t) => {
                let mut parsed = Vec::new();
                for (idx, line) in t.lines().enumerate() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let entry = parse_entry(line).ok_or_else(|| {
                        anyhow::anyhow!(
                            "malformed existing trail row at {}:{} — refusing lossy import (P0-06)",
                            p.display(),
                            idx + 1
                        )
                    })?;
                    parsed.push(entry);
                }
                parsed
            }
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    let existing_events: std::collections::HashSet<String> = local
        .iter()
        .filter_map(|e| e.event_id.clone())
        .collect();
    let existing_legacy: std::collections::HashSet<(String, u64, u32, String, Option<String>)> =
        local
            .iter()
            .map(|e| {
                (
                    e.conversation.clone(),
                    e.ts,
                    e.n,
                    e.id.clone(),
                    e.volume_sha256.clone(),
                )
            })
            .collect();

    let pack_handle = packed
        .iter()
        .filter_map(|l| parse_entry(l))
        .find_map(|e| e.handle);
    if let Some(h) = pack_handle.as_deref()
        && !is_valid_handle(h)
    {
        anyhow::bail!("pack contains invalid handle `{h}`");
    }
    let conflict = pack_handle
        .as_ref()
        .map(|h| {
            local
                .iter()
                .any(|e| e.handle.as_deref() == Some(h) && e.conversation != conv_id)
        })
        .unwrap_or(false);
    let handle = if conflict || pack_handle.is_none() {
        mint_handle(conv_id, &local)
    } else {
        pack_handle.clone().unwrap()
    };

    let ledger = ledger_path_for_write().ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    let mut rows_added = 0usize;
    let mut rows_skipped = 0usize;
    let mut out_lines: Vec<String> = Vec::new();
    let mut added_event_ids: Vec<String> = Vec::new();
    let expected_conv_dir = safe_dir_component(conv_id);
    for line in packed {
        let Some(e) = parse_entry(line) else {
            rows_skipped += 1;
            continue;
        };
        let is_dup = if let Some(ref eid) = e.event_id {
            existing_events.contains(eid)
        } else {
            existing_legacy.contains(&(
                e.conversation.clone(),
                e.ts,
                e.n,
                e.id.clone(),
                e.volume_sha256.clone(),
            ))
        };
        if e.conversation != conv_id || is_dup {
            rows_skipped += 1;
            continue;
        }
        let Ok(mut v) = serde_json::from_str::<serde_json::Value>(line) else {
            rows_skipped += 1;
            continue;
        };
        // Uniform handle on imported rows (registry law: one owner).
        v["handle"] = serde_json::Value::String(handle.clone());
        // Ensure every imported row carries an immutable `event_id` so crash recovery
        // can remove ONLY rows inserted by this transaction (P0-07).
        let row_event_id = v
            .get("event_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                let synth = format!(
                    "imp-{}",
                    &crate::alembic::sha256::hex_bytes(line.as_bytes())[..24]
                );
                v["event_id"] = serde_json::Value::String(synth.clone());
                synth
            });
        // A pack carries the RECORD, not projections: the source machine's
        // projection paths mean nothing here (and could even collide with
        // local files). Blank them — the conversation wakes via restore.
        for key in ["path", "target_path", "source_path"] {
            if v.get(key).is_some() {
                v[key] = serde_json::Value::String(String::new());
            }
        }
        // Snapshot AND `vault_relative_path` MUST be reconstructed strictly from
        // `volume_paths` (F-007 / P0-06 / P1-31). Never preserve any unrewritten attacker-
        // supplied `snapshot` or `vault_relative_path`! Compare directory basename against
        // `safe_dir_component(conv_id)` so normalized IDs match consistently!
        let old_snap = v
            .get("snapshot")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let old_rel = v
            .get("vault_relative_path")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(obj) = v.as_object_mut() {
            obj.remove("vault_relative_path");
        }
        let lookup_ref = old_snap.as_deref().or(old_rel.as_deref());
        if let Some(old) = lookup_ref {
            if let Some(fname) = Path::new(old).file_name().and_then(|n| n.to_str())
                && let Some(local_path) = volume_paths.get(fname)
                && local_path
                    .parent()
                    .and_then(|d| d.file_name())
                    .and_then(|n| n.to_str())
                    == Some(expected_conv_dir.as_str())
            {
                v["snapshot"] = serde_json::Value::String(local_path.display().to_string());
                if let Some(rel) = vault_relative_snapshot(local_path) {
                    v["vault_relative_path"] = serde_json::Value::String(rel);
                }
            } else {
                anyhow::bail!(
                    "pack row references snapshot `{old}` that is missing from conversation `{conv_id}` volumes"
                );
            }
        } else if v.get("snapshot").is_some() {
            v["snapshot"] = serde_json::Value::Null;
        }
        out_lines.push(v.to_string());
        added_event_ids.push(row_event_id);
        rows_added += 1;
    }

    if !out_lines.is_empty() {
        before_commit(&added_event_ids)?;
        append_ledger_lines(&ledger, &out_lines)?;
    }

    Ok(UnpackSummary {
        handle,
        rehandled: conflict,
        rows_added,
        rows_skipped,
        added_event_ids,
    })
}

/// Surgically roll back ONLY trail rows whose `event_id` was inserted by an
/// interrupted transaction, acquiring the normal `LedgerLock` so concurrent
/// independent `record`/`purge` commits survive intact (P0-07).
pub fn rollback_imported_event_ids(
    constant_home: &Path,
    event_ids: &[String],
) -> anyhow::Result<usize> {
    if event_ids.is_empty() {
        return Ok(0);
    }
    let ledger = constant_home.join("trail.jsonl");
    if !ledger.is_file() {
        return Ok(0);
    }
    let _lock = LedgerLock::acquire_in(constant_home)?;
    let drop_set: std::collections::HashSet<&str> =
        event_ids.iter().map(String::as_str).collect();
    let Some(raw) = read_ledger_text_no_follow(&ledger, true)? else {
        return Ok(0);
    };
    let mut kept = Vec::new();
    let mut removed = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Fail CLOSED on any undecodable or torn trail row during rollback so
        // corruption can never survive a purportedly successful rollback (P0-02/P0-06)!
        let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            anyhow::anyhow!(
                "corrupted trail row at {}:{} during transaction rollback: {e}",
                ledger.display(),
                idx + 1
            )
        })?;
        let is_target = parsed
            .get("event_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|eid| drop_set.contains(eid));
        if is_target {
            removed += 1;
        } else {
            kept.push(trimmed);
        }
    }
    if removed > 0 {
        let mut payload = kept.join("\n");
        if !payload.is_empty() {
            payload.push('\n');
        }
        crate::brain::archive::write_atomic_file_mode(&ledger, payload.as_bytes(), 0o600, true)?;
    }
    Ok(removed)
}

/// The conversation slug a session id belongs to, if the ledger knows it
/// (as a projection or as a recorded source) — used by `constant ps` to name
/// live processes.
pub fn label_for_session(id: &str) -> Option<String> {
    naming_parts_for_session(id).map(|(name, handle, _)| format!("{name} \u{b7} {handle}"))
}

/// (name, handle, named) for a session the trail knows — the name is the
/// thing a person reads; the handle is Constant metadata that decorates it;
/// `named` is true only when a user explicitly locked the name (so callers
/// can let a runtime-side rename outrank an auto-derived trail name).
pub fn naming_parts_for_session(id: &str) -> Option<(String, String, bool)> {
    let entries = load_entries(None);
    naming_parts_from_entries(&entries, id)
}

fn naming_parts_from_entries(
    entries: &[TrailEntry],
    id: &str,
) -> Option<(String, String, bool)> {
    let conv = entries.iter().find_map(|e| {
        (e.id == id || e.source_id.as_deref() == Some(id)).then(|| e.conversation.clone())
    })?;
    let slug = entries
        .iter()
        .find(|e| e.conversation == conv && e.slug != "?")
        .map(|e| e.slug.clone())
        .unwrap_or_else(|| conv.clone());
    let naming = naming_from_entries(entries, &conv, &slug, None);
    Some((naming.name, naming.handle, naming.named))
}

/// Every session id the trail knows → (name, handle, named), from ONE ledger
/// read. Per-row [`naming_parts_for_session`] re-reads the ledger each call —
/// fine for a handful of lookups, quadratic for a picker listing thousands of
/// sessions. Build this once per listing instead.
pub fn naming_index() -> std::collections::HashMap<String, (String, String, bool)> {
    let entries = load_entries(None);
    let mut out = std::collections::HashMap::new();
    for e in &entries {
        for id in [Some(e.id.as_str()), e.source_id.as_deref()].into_iter().flatten() {
            if id != "?" && !out.contains_key(id)
                && let Some(parts) = naming_parts_from_entries(&entries, id)
            {
                out.insert(id.to_string(), parts);
            }
        }
    }
    out
}

/// session_id -> a one-glance lineage tag: "ch07" for a chapter's target
/// projection, "origin" for the source a conversation was first carried from.
/// Lets `constant resume` tell the root from its chapters when their names match
/// — without it, three projections of one conversation read identically.
pub fn lineage_index() -> std::collections::HashMap<String, String> {
    let entries = load_entries(None);
    let chapters: Vec<&TrailEntry> = entries
        .iter()
        .filter(|e| e.mode.as_deref() != Some("rename"))
        .collect();
    let mut out = std::collections::HashMap::new();
    // Chapter targets: id -> its chapter number; the smallest n wins so a reused
    // file reads as the chapter it was born as. Standalone `record` rows have no
    // target projection id and are skipped here (their source still gets `origin`).
    for e in &chapters {
        if is_non_projection_mode(e.mode.as_deref()) || e.id.is_empty() {
            continue;
        }
        let tag = format!("ch{:02}", e.n);
        out.entry(e.id.clone())
            .and_modify(|cur: &mut String| {
                if tag.as_str() < cur.as_str() {
                    *cur = tag.clone();
                }
            })
            .or_insert(tag);
    }
    // Origins: each conversation's first chapter's source — unless that id is
    // itself a chapter target somewhere (never shadow a real chapter label).
    let mut first_by_conv: std::collections::HashMap<&str, &TrailEntry> =
        std::collections::HashMap::new();
    for e in &chapters {
        first_by_conv
            .entry(e.conversation.as_str())
            .and_modify(|cur| {
                if e.n < cur.n {
                    *cur = e;
                }
            })
            .or_insert(e);
    }
    for e in first_by_conv.values() {
        if let Some(src) = e.source_id.as_deref()
            && src != "?"
            && !src.is_empty()
            && !out.contains_key(src)
        {
            out.insert(src.to_string(), "origin".to_string());
        }
    }
    out
}

/// The newest `(chapter_n, snapshot_path)` for a conversation that still exists
/// on disk — used by `constant record` (idempotency check) and `latest_snapshot`.
/// Excludes projection-only `mode == "restore"` rows so default chapter selection agrees with
/// `snapshot_heads_for_conversation`, `all_snapshot_volume_records`, and FTS5 indexing (`R10-06` & Blocker #8).
pub fn latest_snapshot_entry(conv_id: &str) -> Option<(u32, PathBuf)> {
    let tomb = crate::brain::tombstone::TombstoneIndex::load().ok()?;
    let mut rows: Vec<TrailEntry> = load_entries(None)
        .into_iter()
        .filter(|e| {
            e.conversation == conv_id
                && e.mode.as_deref() != Some("restore")
                && e.snapshot.is_some()
                && !is_entry_suppressed(&tomb, e)
        })
        .collect();
    rows.sort_by_key(|e| std::cmp::Reverse((e.ts, e.n)));
    rows.into_iter()
        .filter_map(|e| e.snapshot.map(|s| (e.n, PathBuf::from(s))))
        .find(|(_, p)| p.exists())
}

/// One surviving snapshot head for a conversation (supports multi-machine divergent
/// heads where two hosts independently minted the same chapter number `n`).
#[derive(Clone, Debug)]
pub struct SnapshotHead {
    pub chapter: u32,
    pub path: PathBuf,
    pub volume_sha256: Option<String>,
    pub lineage_node_id: Option<String>,
    pub origin_id: Option<String>,
    pub ts: u64,
}

/// Return all surviving leaf/head snapshot volumes for a conversation (deduplicated
/// by resolved path / `volume_sha256`), newest first. When two machines independently
/// minted `ch08` with different digests, BOTH heads are returned!
pub fn snapshot_heads_for_conversation(conv_id: &str) -> Vec<SnapshotHead> {
    let rows = surviving_snapshot_rows(Some(conv_id));
    let origin = crate::brain::tombstone::read_origin_id_readonly();
    heads_from_rows(&rows.iter().collect::<Vec<_>>(), &origin)
}

fn heads_from_rows(rows: &[&TrailEntry], local_origin: &Option<String>) -> Vec<SnapshotHead> {
    use std::collections::BTreeSet;
    let norm_origin = |o: &Option<String>| -> String {
        o.clone()
            .or_else(|| local_origin.clone())
            .unwrap_or_default()
    };
    // R30 P1-04 / R31 P1-C: Normalize validated 64-hex SHA-256 parent/node/volume identifiers to
    // lowercase via shared `norm_digest_or_opaque` while preserving exact case for opaque
    // non-digest identifiers!
    let mut referenced_parents: BTreeSet<String> = BTreeSet::new();
    let mut max_n_by_origin: std::collections::HashMap<String, u32> =
        std::collections::HashMap::new();
    for r in rows {
        for p in &r.parent_node_ids {
            referenced_parents.insert(norm_digest_or_opaque(p));
        }
        max_n_by_origin
            .entry(norm_origin(&r.origin_id))
            .and_modify(|m| *m = (*m).max(r.n))
            .or_insert(r.n);
    }
    let max_n = rows.iter().map(|r| r.n).max().unwrap_or(0);
    let mut heads = Vec::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    for r in rows.iter().rev() {
        let Some(ref snap) = r.snapshot else {
            continue;
        };
        let path = PathBuf::from(snap);
        if !path.is_file() {
            continue;
        }
        let superseded_on_same_origin = max_n_by_origin
            .get(&norm_origin(&r.origin_id))
            .is_some_and(|&m| r.n < m);
        // Preserve EVERY distinct lineage leaf whose `lineage_node_id` has NO descendant
        // in `referenced_parents` (even if another branch on the same origin reached a
        // higher chapter number — P1-12)! Only suppress unlinked legacy rows lacking
        // `lineage_node_id` when a higher chapter exists on the same origin.
        let is_lineage_leaf = match r.lineage_node_id.as_ref() {
            Some(nid) => !referenced_parents.contains(&norm_digest_or_opaque(nid)),
            None => !superseded_on_same_origin,
        };
        let is_top_chapter = r.n == max_n;
        if !(is_lineage_leaf || is_top_chapter) {
            continue;
        }
        let dedup_key = r
            .volume_sha256
            .as_deref()
            .map(norm_digest_or_opaque)
            .unwrap_or_else(|| path.display().to_string());
        if seen_keys.insert(dedup_key) {
            heads.push(SnapshotHead {
                chapter: r.n,
                path,
                volume_sha256: r.volume_sha256.clone(),
                lineage_node_id: r.lineage_node_id.clone(),
                origin_id: r.origin_id.clone(),
                ts: r.ts,
            });
        }
    }
    heads.sort_by_key(|h| std::cmp::Reverse((h.chapter, h.ts)));
    heads
}

/// Structured surviving snapshot ownership record keeping `volume_sha256` and `lineage_node_id`
/// strictly separate and excluding projection-only `restore` rows (`R10-06`).
#[derive(Clone, Debug)]
pub(crate) struct SnapshotVolumeRecord {
    pub chapter: u32,
    pub path: PathBuf,
    pub volume_sha256: Option<String>,
    pub lineage_node_id: Option<String>,
    pub source_path: Option<String>,
}

/// Return ALL surviving snapshot ownership records for a conversation (newest first), excluding
/// projection-only `restore` rows and respecting durable purge tombstones (`P1-14`, `P1-16`, `R10-06`).
pub(crate) fn all_snapshot_volume_records(conv_id: &str) -> Vec<SnapshotVolumeRecord> {
    let rows = surviving_snapshot_rows(Some(conv_id));
    volume_records_from_rows(rows.iter().collect())
}

fn is_snapshot_row(row: &TrailEntry) -> bool {
    row.snapshot.is_some() && row.mode.as_deref() != Some("restore")
}

fn surviving_snapshot_rows(conv_id: Option<&str>) -> Vec<TrailEntry> {
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return Vec::new();
    };
    load_entries(None)
        .into_iter()
        .filter(|e| {
            conv_id.is_none_or(|id| e.conversation == id)
                && is_snapshot_row(e)
                && !is_entry_suppressed(&tomb, e)
        })
        .collect()
}

/// A conversation can be the only portable artifact for a repository. Only offer
/// matching imported volumes with surviving, digest-verified trail evidence.
pub(crate) fn imported_snapshot_keys(
    candidates: &std::collections::HashSet<String>,
) -> std::collections::HashMap<String, String> {
    let mut keys = std::collections::HashMap::new();
    let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) else {
        return keys;
    };
    let vault = PathBuf::from(home).join(".constant/snapshots");
    let local = crate::brain::tombstone::read_origin_id_readonly();
    for row in surviving_snapshot_rows(None) {
        let (Some(key), Some(peer), Some(path), Some(digest)) =
            (row.repo_key, row.origin_id, row.snapshot, row.volume_sha256)
        else {
            continue;
        };
        if peer.is_empty() || local.as_ref() == Some(&peer) || !candidates.contains(&key)
            || keys.contains_key(&key) || row.snapshot_resolution_failed
        {
            continue;
        }
        let path = Path::new(&path);
        let Ok(rel) = path.strip_prefix(&vault) else { continue };
        if rel.parent() == Some(Path::new(&safe_dir_component(&row.conversation)))
            && crate::brain::archive::ensure_no_symlink_components_under(&vault, rel).is_ok()
            && crate::brain::archive::hash_regular_file_no_follow(path)
                .is_ok_and(|(sha, _)| sha.eq_ignore_ascii_case(&digest))
        {
            keys.insert(key, peer);
        }
    }
    keys
}

#[derive(Default)]
pub(crate) struct SnapshotInventory {
    pub carry_targets: CarryTargets,
    pub conversations: Vec<SnapshotConversation>,
}

pub(crate) struct SnapshotConversation {
    pub conversation: String,
    pub handle: String,
    pub name: String,
    pub heads: Vec<SnapshotHead>,
    pub records: Vec<SnapshotVolumeRecord>,
}

/// The index, archive importer and evidence resolver must agree on a single
/// view of the ledger. Never retain this inventory across operations. The
/// resolver still reopens each volume and verifies its bytes independently.
pub(crate) fn snapshot_inventory() -> SnapshotInventory {
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return SnapshotInventory::default();
    };
    let entries = surviving_entries(&tomb);
    let carry_targets = carry_targets_from_rows(&entries, &tomb);
    let mut groups = std::collections::HashMap::<String, Vec<TrailEntry>>::new();
    for row in entries {
        groups
            .entry(row.conversation.clone())
            .or_default()
            .push(row);
    }
    let origin = crate::brain::tombstone::read_origin_id_readonly();
    let mut conversations: Vec<_> = groups
        .into_iter()
        .map(|(conversation, mut group)| {
            // Head selection uses ledger order. Naming uses chronological
            // order, including renames and rows with no snapshot.
            let rows: Vec<_> = group.iter().filter(|e| is_snapshot_row(e)).collect();
            let heads = heads_from_rows(&rows, &origin);
            let records = volume_records_from_rows(rows);
            let (_, naming) = conversation_name(&mut group, &conversation);
            let last_ts = group.last().map_or(0, |row| row.ts);
            (
                last_ts,
                SnapshotConversation {
                    conversation,
                    handle: naming.handle,
                    name: naming.name,
                    heads,
                    records,
                },
            )
        })
        .collect();
    conversations.sort_by_key(|(ts, _)| std::cmp::Reverse(*ts));
    SnapshotInventory {
        carry_targets,
        conversations: conversations.into_iter().map(|(_, c)| c).collect(),
    }
}

fn volume_records_from_rows(mut rows: Vec<&TrailEntry>) -> Vec<SnapshotVolumeRecord> {
    rows.sort_by_key(|e| std::cmp::Reverse((e.ts, e.n)));
    let mut out = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();
    for e in rows {
        if let Some(s) = &e.snapshot {
            let p = PathBuf::from(s);
            if p.exists() && seen_paths.insert(p.clone()) {
                out.push(SnapshotVolumeRecord {
                    chapter: e.n,
                    path: p,
                    volume_sha256: e.volume_sha256.clone(),
                    lineage_node_id: e.lineage_node_id.clone(),
                    source_path: e.source_path.clone(),
                });
            }
        }
    }
    out
}

/// Return ALL surviving `(chapter_n, path, lineage_node_id_or_volume_sha, source_path)` entries
/// for a conversation (newest first), excluding projection-only `restore` rows and respecting
/// durable purge tombstones (P1-14 / P1-16 / R10-06).
pub(crate) fn all_snapshot_entries(
    conv_id: &str,
) -> Vec<(u32, PathBuf, Option<String>, Option<String>)> {
    all_snapshot_volume_records(conv_id)
        .into_iter()
        .map(|r| {
            (
                r.chapter,
                r.path,
                r.lineage_node_id.or(r.volume_sha256),
                r.source_path,
            )
        })
        .collect()
}

#[derive(Clone, Debug)]
pub(crate) struct ProjectionParentInfo {
    pub conv_id: String,
    pub snapshot: Option<PathBuf>,
    pub lineage_node_id: Option<String>,
    pub projection_file_sha256: Option<String>,
    pub projection_events_sha256: Option<String>,
}

/// Returns `Some(ProjectionParentInfo)` when `(runtime, native_id, path)` matches
/// an existing Constant-owned projection recorded in `trail.jsonl` (including its
/// authenticated projection fingerprints so `record --sync` verifies untouched
/// projections cryptographically — `P1-13`!).
pub(crate) fn projection_parent_for_source(
    runtime: Runtime,
    native_id: &str,
    path: &Path,
) -> Option<ProjectionParentInfo> {
    let label = runtime.label();
    let canon_path = fs::canonicalize(path).ok();
    for e in load_entries(None).into_iter().rev() {
        if e.to != label || is_non_projection_mode(e.mode.as_deref()) {
            continue;
        }
        let id_hit = !native_id.is_empty() && e.id == native_id;
        let path_hit = !e.path.is_empty()
            && (Path::new(&e.path) == path
                || canon_path
                    .as_ref()
                    .is_some_and(|c| fs::canonicalize(&e.path).ok().as_ref() == Some(c)));
        if id_hit || path_hit {
            return Some(ProjectionParentInfo {
                conv_id: e.conversation,
                snapshot: e.snapshot.map(PathBuf::from),
                lineage_node_id: e.lineage_node_id.or(e.volume_sha256),
                projection_file_sha256: e.projection_file_sha256,
                projection_events_sha256: e.projection_events_sha256,
            });
        }
    }
    None
}

/// Only local rows have a source path. Unpack deliberately blanks it.
/// Match the exact chapter and volume, never a later target projection.
pub(crate) fn source_for_volume(conv: &str, chapter: u32, volume: &Path) -> Option<PathBuf> {
    let row = load_entries(None).into_iter().rev().find(|e| {
        e.conversation == conv
            && e.n == chapter
            && e.snapshot.as_deref().map(Path::new) == Some(volume)
    })?;
    // An OpenCode export is a cache, not an authoritative live source.
    if row.from == "opencode" {
        return None;
    }
    let path = PathBuf::from(row.source_path?);
    if !path.is_absolute() || path == volume {
        return None;
    }
    if row.from == "codex" {
        return crate::alembic::formats::rollout::existing(&path);
    }
    Some(path)
}

/// The newest record volume for a conversation that still exists on disk —
/// the lost-record fallback for `constant resume`: when every live projection
/// is gone, the conversation is reprinted from its latest record.
pub fn latest_snapshot(conv_id: &str) -> Option<PathBuf> {
    latest_snapshot_entry(conv_id).map(|(_, p)| p)
}

/// `constant snapshots` — list the record volumes (per-hop IR snapshots) the
/// ledger knows about, grouped by conversation. A volume the ledger doesn't
/// reference is effectively lost in the archive, so this lists from the
/// ledger and marks files that have since gone missing.
pub fn print_snapshots(cwd_filter: Option<&Path>, full: bool) -> anyhow::Result<()> {
    use std::collections::HashMap;

    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;
    let entries: Vec<TrailEntry> = load_entries(cwd_filter)
        .into_iter()
        .filter(|e| e.snapshot.is_some() && !is_entry_suppressed(&tomb, e))
        .collect();
    if entries.is_empty() {
        match cwd_filter {
            Some(c) => println!(
                "no records for {}\n(records are written at every carry; try `constant snapshots --all`)",
                crate::term_safe(&c.display().to_string())
            ),
            None => println!("no records yet (records are written at every carry)"),
        }
        return Ok(());
    }

    let mut order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, Vec<TrailEntry>> = HashMap::new();
    for entry in entries {
        if !groups.contains_key(&entry.conversation) {
            order.push(entry.conversation.clone());
        }
        groups
            .entry(entry.conversation.clone())
            .or_default()
            .push(entry);
    }

    let a = ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    let all_entries: Vec<TrailEntry> = load_entries(None)
        .into_iter()
        .filter(|e| !is_entry_suppressed(&tomb, e))
        .collect();

    for conv in order {
        let rows = groups.get_mut(&conv).unwrap();
        rows.sort_by_key(|e| (e.ts, e.n));
        let slug = rows
            .iter()
            .find(|e| e.slug != "?")
            .map(|e| e.slug.clone())
            .unwrap_or_else(|| conv.clone());
        let naming = naming_from_entries(&all_entries, &conv, &slug, None);
        let cwd = crate::term_safe(rows.first().and_then(|e| e.cwd.as_deref()).unwrap_or(""));

        println!();
        println!(
            "  {bold}{}{reset}  {dim}{} \u{b7} {cwd}{reset}",
            clip(&crate::term_safe(&naming.name), 56),
            crate::term_safe(&naming.handle)
        );
        for e in rows.iter() {
            let snap = e.snapshot.as_deref().unwrap_or("");
            let exists = Path::new(snap).exists();
            let status = if exists { "ok" } else { "missing" };
            let color = if a.tty { runtime_paint(&e.from) } else { "" };
            print!(
                "    ch{:02} \u{2190} {color}{}{reset}   {status:<7} {dim}{}{reset}",
                e.n,
                crate::term_safe(&e.from),
                ago(e.ts)
            );
            if full {
                print!("  {dim}{}{reset}", crate::term_safe(snap));
            }
            println!();
        }
        if let Some(last) = rows.iter().rev().find(|e| {
            e.snapshot
                .as_deref()
                .map(|s| Path::new(s).exists())
                .unwrap_or(false)
        }) {
            println!(
                "    {dim}\u{21b3} constant restore {}{reset}",
                crate::term_safe(last.snapshot.as_deref().unwrap_or(""))
            );
        }
    }
    if !full {
        println!("\n{dim}volume paths: constant snapshots --full{reset}");
    }
    Ok(())
}

/// `constant route` — print the fork graph Constant can reconstruct from the
/// trail ledger. This is the debugging view for "which projection did I make?".
pub fn print_routes(
    cwd_filter: Option<&Path>,
    conversation_filter: Option<&str>,
) -> anyhow::Result<()> {
    let mut views = route_views(cwd_filter);
    if let Some(want) = conversation_filter {
        views.retain(|v| v.conversation == want);
    }

    let want_cwd = cwd_filter.map(|p| p.display().to_string());
    if views.is_empty() {
        match (want_cwd, conversation_filter) {
            (_, Some(want)) => println!("no route for {}", crate::term_safe(want)),
            (Some(c), None) => println!(
                "no routes for {}\n(try `constant route --all`)",
                crate::term_safe(&c)
            ),
            (None, None) => println!("no routes yet"),
        }
        return Ok(());
    }

    let a = ansi();
    let (dim, reset) = (a.dim, a.reset);
    for conv in views {
        let cwd = crate::term_safe(conv.cwd.as_deref().unwrap_or(""));
        let display = crate::term_safe(&conv.slug);
        let root = crate::term_safe(&conv.conversation);
        println!("\nconversation: {display}   {dim}({cwd}){reset}");
        println!(
            "  root: {}  {} {}",
            crate::term_safe(&conv.root_alias),
            crate::term_safe(&conv.root_runtime),
            root
        );
        if conv.nodes.is_empty() {
            println!("  routes: none");
            continue;
        }
        for node in &conv.nodes {
            let active = if node.active { "active" } else { "missing" };
            let refresh = if node.refreshes > 1 {
                format!("synced {}x", node.refreshes)
            } else {
                "synced 1x".to_string()
            };
            println!(
                "  {} -> {}  {}  {}",
                crate::term_safe(&node.parent_alias),
                crate::term_safe(&node.alias),
                crate::term_safe(&node.id),
                active
            );
            println!(
                "       last: ch{:02} from {} ({refresh}, {})",
                node.last_n,
                crate::term_safe(&node.last_from),
                crate::term_safe(&node.mode)
            );
            if !node.title.is_empty() {
                println!("       {dim}title: {}{reset}", clip(&crate::term_safe(&node.title), 64));
            }
            if !node.path.is_empty() {
                println!("       {dim}path: {}{reset}", crate::term_safe(&node.path));
            }
            println!(
                "       resume: {}",
                crate::term_safe(&resume_cmd(&node.runtime, &node.id))
            );
        }
        if conv.entries > conv.nodes.len() {
            println!("  events: {} (`constant trail --events`)", conv.entries);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn print_carry_debug(
    src_path: &Path,
    src_id: &str,
    conv_id: &str,
    slug: &str,
    from: Runtime,
    to: Runtime,
    n: u32,
    reuse: Option<(&str, &Path)>,
) {
    println!("route debug");
    println!("  source: {} {}", from.label(), crate::term_safe(src_id));
    println!(
        "          {}",
        crate::term_safe(&src_path.display().to_string())
    );
    println!(
        "  conversation: {}  {}",
        crate::term_safe(slug),
        crate::term_safe(conv_id)
    );
    println!("  target runtime: {}", to.label());
    match reuse {
        Some((id, path)) => {
            println!("  action: refresh-existing");
            println!(
                "  intended projection: {} {}",
                to.label(),
                crate::term_safe(id)
            );
            println!(
                "                       {}",
                crate::term_safe(&path.display().to_string())
            );
        }
        None => {
            println!("  action: new-fork");
            println!("  intended projection: pending new {} fork", to.label());
        }
    }
    println!("  next event: t{n:02}");
    println!();
}

/// `constant trail` — print current conversation projections, not the raw event
/// ledger. This is the user-facing view: one target runtime projection per
/// conversation, with a refresh count when the same projection was updated more
/// than once.
/// ANSI styling for views, gated on stdout being a terminal (piped output
/// stays plain for scripts and tests).
pub(crate) struct Ansi {
    pub dim: &'static str,
    pub bold: &'static str,
    pub reset: &'static str,
    pub tty: bool,
}

pub(crate) fn ansi() -> Ansi {
    use std::io::IsTerminal;
    let tty = std::io::stdout().is_terminal();
    Ansi {
        dim: if tty { "\x1b[2m" } else { "" },
        bold: if tty { "\x1b[1m" } else { "" },
        reset: if tty { "\x1b[0m" } else { "" },
        tty,
    }
}

/// Relative age for the compact trail view ("3d ago", "2h ago", "just now").
pub(crate) fn ago(ts: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dt = now.saturating_sub(ts);
    match dt {
        0..=59 => "just now".to_string(),
        60..=3599 => format!("{}m ago", dt / 60),
        3600..=86_399 => format!("{}h ago", dt / 3600),
        86_400..=2_591_999 => format!("{}d ago", dt / 86_400),
        _ => format!("{}mo ago", dt / 2_592_000),
    }
}

/// Clip a name to `max` display chars with an ellipsis.
pub(crate) fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{cut}\u{2026}")
}

pub(crate) fn runtime_paint(runtime: &str) -> &'static str {
    match runtime {
        "claude" => "\x1b[38;5;208m",
        "codex" => "\x1b[38;5;39m",
        "opencode" => "\x1b[38;5;77m",
        "antigravity" => "\x1b[38;5;81m",
        "gemini" => "\x1b[38;5;177m",
        _ => "",
    }
}

/// `constant trail` — the compact, eye-first view. One card per conversation:
/// handle + name + where it stands, the chapter chain colored by narrator,
/// and the one command that matters. Ids, native resume commands, and stamped
/// titles live under `--full`; the raw ledger under `--events`.
pub fn print(cwd_filter: Option<&Path>) -> anyhow::Result<()> {
    let mut views = conversations(cwd_filter);
    let want_cwd = cwd_filter.map(|p| p.display().to_string());
    if views.is_empty() {
        match want_cwd {
            Some(c) => println!(
                "no trail yet for {}\n(try `constant trail --all`)",
                crate::term_safe(&c)
            ),
            None => println!("no trail yet"),
        }
        return Ok(());
    }
    views.sort_by_key(|v| std::cmp::Reverse(v.last_ts));

    let a = ansi();
    let (tty, dim, bold, reset) = (a.tty, a.dim, a.bold, a.reset);

    match &want_cwd {
        Some(c) => println!(
            "{dim}{} conversation{} \u{b7} {}{reset}",
            views.len(),
            if views.len() == 1 { "" } else { "s" },
            crate::term_safe(c)
        ),
        None => println!(
            "{dim}{} conversation{} \u{b7} everywhere{reset}",
            views.len(),
            if views.len() == 1 { "" } else { "s" }
        ),
    }

    for conv in &views {
        let handle = crate::term_safe(&conv.handle);
        let name = clip(&crate::term_safe(&conv.name), 56);
        let latest_n = conv.projections.iter().map(|p| p.last_n).max().unwrap_or(0);
        let when = ago(conv.last_ts);

        println!();
        print!("  {bold}{name}{reset}");
        if latest_n > 0 {
            print!("  {dim}\u{b7} ch{latest_n:02} \u{b7} {when} \u{b7} {handle}{reset}");
        } else {
            print!("  {dim}\u{b7} {when} \u{b7} {handle}{reset}");
        }
        if want_cwd.is_none()
            && let Some(c) = &conv.cwd
        {
            print!("  {dim}({}){reset}", crate::term_safe(c));
        }
        println!();

        let pad = "    ".to_string();
        if conv.projections.is_empty() {
            println!("{pad}{dim}no live projections \u{2014} resume reprints from the record{reset}");
        } else {
            let chain = conv
                .projections
                .iter()
                .map(|p| {
                    let color = if tty { runtime_paint(&p.runtime) } else { "" };
                    let times = if p.refreshes > 1 {
                        format!(" \u{d7}{}", p.refreshes)
                    } else {
                        String::new()
                    };
                    let older = if p.older_projection_count > 0 {
                        format!(" (+{} older)", p.older_projection_count)
                    } else {
                        String::new()
                    };
                    format!(
                        "{color}{}{reset} {dim}ch{:02}{times}{older}{reset}",
                        crate::term_safe(&p.runtime),
                        p.last_n
                    )
                })
                .collect::<Vec<_>>()
                .join(&format!(" {dim}\u{2192}{reset} "));
            println!("{pad}{chain}");
        }
        println!("{pad}{dim}\u{21b3} constant resume {handle}{reset}");
    }
    println!("\n{dim}ids \u{b7} native commands \u{b7} stamps: constant trail --full{reset}");
    Ok(())
}

/// `constant trail --full` — the verbose view: ids, stamped titles, native
/// resume commands, root id, event counts.
pub fn print_full(cwd_filter: Option<&Path>) -> anyhow::Result<()> {
    let views = conversations(cwd_filter);
    let want_cwd = cwd_filter.map(|p| p.display().to_string());
    if views.is_empty() {
        match want_cwd {
            Some(c) => println!(
                "no trail yet for {}\n(try `constant trail --all`)",
                crate::term_safe(&c)
            ),
            None => println!("no trail yet"),
        }
        return Ok(());
    }

    for conv in views {
        let cwd = crate::term_safe(conv.cwd.as_deref().unwrap_or(""));
        let handle = crate::term_safe(&conv.handle);
        let name = crate::term_safe(&conv.name);
        let root = crate::term_safe(&conv.conversation);
        println!("\n{handle} \u{b7} {name}   ({cwd})");
        println!("  root: {root}");
        if conv.projections.is_empty() {
            println!("  projections: none");
        } else {
            for p in &conv.projections {
                let runtime = crate::term_safe(&p.runtime);
                let id = crate::term_safe(&p.id);
                let title = crate::term_safe(&p.title);
                let resume = crate::term_safe(&resume_cmd(&p.runtime, &p.id));
                let refresh = if p.refreshes > 1 {
                    format!("synced {}x", p.refreshes)
                } else {
                    "synced 1x".to_string()
                };
                let older = if p.older_projection_count > 0 {
                    format!(", {} older", p.older_projection_count)
                } else {
                    String::new()
                };
                println!("  {runtime:<6} {id}  {title}");
                println!(
                    "         last: ch{:02} from {} ({refresh}{older})",
                    p.last_n,
                    crate::term_safe(&p.last_from)
                );
                println!("         resume: {resume}");
            }
        }
        if conv.entries > conv.projections.len() {
            println!("  events: {} (`constant trail --events`)", conv.entries);
        }
    }
    Ok(())
}

pub fn print_status(cwd_filter: Option<&Path>) -> anyhow::Result<()> {
    let mut views = conversations(cwd_filter);
    if views.is_empty() {
        println!("trail: none");
        return Ok(());
    }
    views.sort_by_key(|v| std::cmp::Reverse(v.last_ts));
    let a = ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);

    println!("trail:");
    for conv in views.iter().take(3) {
        let chain = conv
            .projections
            .iter()
            .map(|p| {
                let color = if a.tty { runtime_paint(&p.runtime) } else { "" };
                let times = if p.refreshes > 1 {
                    format!(" \u{d7}{}", p.refreshes)
                } else {
                    String::new()
                };
                format!(
                    "{color}{}{reset} {dim}ch{:02}{times}{reset}",
                    crate::term_safe(&p.runtime),
                    p.last_n
                )
            })
            .collect::<Vec<_>>()
            .join(&format!(" {dim}\u{2192}{reset} "));
        println!(
            "  {bold}{:<42}{reset} {dim}{:<12}{reset} {}",
            clip(&crate::term_safe(&conv.name), 40),
            crate::term_safe(&conv.handle),
            if chain.is_empty() {
                format!("{dim}no live projections{reset}")
            } else {
                chain
            }
        );
    }
    if views.len() > 3 {
        println!(
            "  {dim}\u{2026} {} more (`constant trail`){reset}",
            views.len() - 3
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_strips_leading_filler_then_takes_six_words() {
        // Throat-clearing is dropped until content starts; after that,
        // everything counts (fillers mid-sentence are kept).
        assert_eq!(
            slug("ok can you help me do me a favour"),
            "help-me-do-me-a-favour"
        );
        assert_eq!(slug("Fix THE Bug!!"), "fix-the-bug");
        assert_eq!(slug("hey so wait lets fix auth"), "fix-auth");
        // All filler: falls back rather than emptying.
        assert_eq!(slug("ok hey so"), "conversation");
    }

    #[test]
    fn slug_falls_back_when_empty() {
        assert_eq!(slug(""), "conversation");
        assert_eq!(slug("!!! ??? ***"), "conversation");
    }

    #[test]
    fn title_format_is_stable() {
        assert_eq!(
            title(1, Runtime::Codex, "auth redirect bug", "cobalt-37"),
            "auth redirect bug \u{b7} ch01 \u{2190} codex \u{b7} cobalt-37"
        );
    }

    // --- handles: hash suggests, the ledger registry decides ---

    #[test]
    fn handle_minting_is_deterministic_and_collision_proof() {
        // Same conversation always proposes the same handle.
        let a = mint_handle("conv-aaaa", &[]);
        let b = mint_handle("conv-aaaa", &[]);
        assert_eq!(a, b);
        assert!(a.contains('-'), "{a}");
        let (color, tail) = a.split_once('-').unwrap();
        assert!(COLORS.contains(&color), "{a}");
        assert_eq!(tail.len(), 2, "{a}");

        // If ANOTHER conversation pinned that exact handle, the tail extends
        // deterministically instead of colliding.
        let taken = entry(serde_json::json!({
            "ts": 1, "conversation": "other-conv", "mode": "record", "handle": a,
        }));
        let extended = mint_handle("conv-aaaa", &[taken]);
        assert_ne!(extended, a);
        assert!(extended.starts_with(&format!("{color}-")), "{extended}");
        assert!(extended.len() > a.len(), "{extended}");

        // The conversation that OWNS the handle keeps it.
        let own = entry(serde_json::json!({
            "ts": 1, "conversation": "conv-aaaa", "mode": "record", "handle": a,
        }));
        assert_eq!(mint_handle("conv-aaaa", &[own]), a);
    }

    #[test]
    fn r8_strict_parse_entry_rejects_placeholders_and_post_rename_compensation_cleans_row() {
        // P0-06: `{}` and partial JSON objects lacking required trail structure MUST return None.
        assert!(parse_entry("{}").is_none());
        assert!(parse_entry(r#"{"conversation":"only"}"#).is_none());
        assert!(parse_entry(r#"{"ts":1,"conversation":""}"#).is_none());
        assert!(parse_entry("[]").is_none());

        // R7-P1-03: If a post-rename error (e.g. dir fsync EIO) occurs AFTER `trail.jsonl` rename,
        // `append_ledger_lines_with_compensation` surgically removes the newly-published `event_id`
        // under the held lock while preserving all pre-existing rows verbatim!
        let tmp = std::env::temp_dir().join(format!(
            "constant-trail-r8comp-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let ledger = tmp.join("trail.jsonl");
        let existing_row = serde_json::json!({
            "ts": 100,
            "n": 1,
            "conversation": "conv-keep",
            "from": "claude",
            "to": "vault",
            "mode": "record",
            "event_id": "evt-keep-1"
        })
        .to_string();
        fs::write(&ledger, format!("{existing_row}\n")).unwrap();
        let failing_row = serde_json::json!({
            "ts": 200,
            "n": 2,
            "conversation": "conv-orphan",
            "from": "claude",
            "to": "codex",
            "mode": "new-fork",
            "event_id": "evt-fail-after-rename"
        })
        .to_string();
        let res = append_ledger_lines_with_compensation(
            &ledger,
            &[failing_row],
            &["evt-fail-after-rename"],
            || Err(anyhow::anyhow!("simulated post-rename dir fsync EIO")),
        );
        assert!(res.is_err());
        let final_content = fs::read_to_string(&ledger).unwrap();
        assert!(
            final_content.contains("evt-keep-1"),
            "existing row must survive compensation: {final_content}"
        );
        assert!(
            !final_content.contains("evt-fail-after-rename"),
            "post-rename failed row must be surgically removed: {final_content}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn naming_precedence_rename_locks_over_harvest() {
        // Fresh conversation: birth slug, unless a harvested title exists.
        let nm = naming_from_entries(&[], "c1", "birth-slug", None);
        assert_eq!(nm.name, "birth-slug");
        assert!(!nm.named);
        let nm = naming_from_entries(&[], "c1", "birth-slug", Some("Fix auth bug"));
        assert_eq!(nm.name, "Fix auth bug");

        // An explicit rename row locks the name: harvest can't override it.
        let renamed = entry(serde_json::json!({
            "ts": 2, "conversation": "c1", "handle": "cobalt-37",
            "name": "my chosen name", "named": true, "mode": "rename",
        }));
        let nm = naming_from_entries(
            &[renamed],
            "c1",
            "birth-slug",
            Some("Harvested title"),
        );
        assert_eq!(nm.name, "my chosen name");
        assert!(nm.named);
        assert_eq!(nm.handle, "cobalt-37");
    }

    #[test]
    fn hostile_conversation_ids_cannot_traverse_paths() {
        // conv ids become directory names in the record vault — a crafted
        // session id must never escape ~/.constant/snapshots.
        assert_eq!(safe_dir_component("../../etc/passwd"), "------etc-passwd");
        assert_eq!(safe_dir_component("a/b\\c"), "a-b-c");
        assert_eq!(safe_dir_component("..."), "conversation");
        assert_eq!(safe_dir_component(""), "conversation");
        assert_eq!(safe_dir_component("normal-id_1.2"), "normal-id_1-2");
        assert!(!safe_dir_component("../../x").contains('.'));
        assert!(!safe_dir_component("a/b").contains('/'));
    }

    // --- resume_from_entries: the ledger-reconciliation core ---

    fn entry(json: serde_json::Value) -> TrailEntry {
        parse_entry(&json.to_string()).expect("test entry parses")
    }

    /// One switch row: conversation `conv`, hop `n` at time `ts`,
    /// from (`from`, `sid`@`spath`) into (`to`, `tid`@`tpath`).
    #[allow(clippy::too_many_arguments)]
    fn row(
        conv: &str,
        n: u32,
        ts: u64,
        from: &str,
        sid: &str,
        spath: &str,
        to: &str,
        tid: &str,
        tpath: &str,
    ) -> TrailEntry {
        entry(serde_json::json!({
            "ts": ts, "n": n, "conversation": conv, "slug": "s", "cwd": "/p",
            "from": from, "to": to,
            "source_id": sid, "source_path": spath,
            "target_id": tid, "target_path": tpath,
            "title": "t", "mode": "new-fork",
        }))
    }

    #[test]
    fn resume_unknown_source_starts_fresh_conversation() {
        let (conv, n, projs) = resume_from_entries(&[], Path::new("/x/s.jsonl"), "S");
        assert_eq!(conv, "S");
        assert_eq!(n, 0);
        assert!(projs.is_empty());
    }

    #[test]
    fn resume_ping_pong_keeps_a_stable_pair() {
        // The live switch sequence: codex S → claude C (t1), claude C → codex A2
        // (t2: a NEW codex projection — never the user's original S).
        let ledger = vec![
            row("S", 1, 100, "codex", "S", "/s", "claude", "C", "/c"),
            row("S", 2, 200, "claude", "C", "/c", "codex", "A2", "/a2"),
        ];

        // Switching OUT of codex A2 must come back to claude C (the owned
        // parent), not mint a parallel claude branch.
        let (conv, n, projs) = resume_from_entries(&ledger, Path::new("/a2"), "A2");
        assert_eq!(conv, "S");
        assert_eq!(n, 2);
        assert_eq!(projs.len(), 1, "{projs:?}");
        assert!(matches!(&projs[0], (Runtime::Claude, id, _) if id == "C"));

        // And switching OUT of claude C must reuse codex A2 (its direct child),
        // never the original seed S.
        let (conv, _, projs) = resume_from_entries(&ledger, Path::new("/c"), "C");
        assert_eq!(conv, "S");
        let codex: Vec<_> = projs
            .iter()
            .filter(|(rt, _, _)| *rt == Runtime::Codex)
            .collect();
        assert_eq!(codex.len(), 1, "{projs:?}");
        assert!(matches!(codex[0], (_, id, _) if id == "A2"));
    }

    #[test]
    fn resume_sibling_branches_stay_separate() {
        // Two --new claude siblings from the same codex source: a continue from
        // the SOURCE refreshes the newest sibling; a continue from sibling C1
        // must not see C2's codex child.
        let ledger = vec![
            row("S", 1, 100, "codex", "S", "/s", "claude", "C1", "/c1"),
            row("S", 2, 200, "codex", "S", "/s", "claude", "C2", "/c2"),
            row("S", 3, 300, "claude", "C2", "/c2", "codex", "X2", "/x2"),
        ];

        let (_, n, projs) = resume_from_entries(&ledger, Path::new("/s"), "S");
        assert_eq!(n, 3);
        let claude: Vec<_> = projs
            .iter()
            .filter(|(rt, _, _)| *rt == Runtime::Claude)
            .collect();
        assert!(matches!(claude[0], (_, id, _) if id == "C2"), "{projs:?}");

        let (_, _, projs) = resume_from_entries(&ledger, Path::new("/c1"), "C1");
        assert!(
            !projs.iter().any(|(_, id, _)| id == "X2"),
            "sibling C1 must not adopt C2's codex child: {projs:?}"
        );
    }

    #[test]
    fn resume_matches_projection_by_id_when_path_moved() {
        let ledger = vec![row(
            "S", 1, 100, "codex", "S", "/s", "claude", "C", "/c-original",
        )];
        // Same projection id surfacing from a different path still joins its
        // conversation instead of starting a new one.
        let (conv, n, _) = resume_from_entries(&ledger, Path::new("/c-moved"), "C");
        assert_eq!(conv, "S");
        assert_eq!(n, 1);
    }

    #[test]
    fn consult_worktree_rows_excluded_from_conversations_routes_and_lineage() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_home = std::env::var_os("HOME");
        let tmp = std::env::temp_dir().join(format!(
            "constant-trail-wt-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let constant_dir = tmp.join(".constant");
        fs::create_dir_all(&constant_dir).unwrap();
        let real_proj = tmp.join("real-claude.jsonl");
        let wt_proj = tmp.join("worktree-codex.jsonl");
        fs::write(&real_proj, "{}\n").unwrap();
        fs::write(&wt_proj, "{}\n").unwrap();

        let ledger = format!(
            "{}\n{}\n",
            serde_json::json!({
                "ts": 100,
                "n": 1,
                "conversation": "conv-wt-1",
                "slug": "demo",
                "cwd": tmp.display().to_string(),
                "from": "codex",
                "to": "claude",
                "source_id": "conv-wt-1",
                "source_path": "/src/orig.jsonl",
                "id": "real-claude-id",
                "path": real_proj.display().to_string(),
                "title": "demo",
                "mode": "new-fork",
                "handle": "cobalt-11",
                "name": "demo"
            }),
            serde_json::json!({
                "ts": 200,
                "n": 2,
                "conversation": "conv-wt-1",
                "slug": "demo",
                "cwd": tmp.display().to_string(),
                "from": "claude",
                "to": "codex",
                "source_id": "real-claude-id",
                "source_path": real_proj.display().to_string(),
                "id": "ephemeral-wt-id",
                "path": wt_proj.display().to_string(),
                "title": "wt consult",
                "mode": "consult-worktree",
                "handle": "cobalt-11",
                "name": "demo"
            }),
        );
        fs::write(constant_dir.join("trail.jsonl"), ledger).unwrap();

        unsafe { std::env::set_var("HOME", &tmp) };
        let convs = conversations(None);
        let routes = route_views(None);
        let lineage = lineage_index();
        match old_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = fs::remove_dir_all(&tmp);

        assert_eq!(convs.len(), 1);
        assert!(
            convs[0]
                .projections
                .iter()
                .all(|p| p.id != "ephemeral-wt-id"),
            "consult-worktree leaked into conversations: {:?}",
            convs[0].projections
        );
        assert_eq!(convs[0].projections.len(), 1);
        assert_eq!(convs[0].projections[0].id, "real-claude-id");

        assert_eq!(routes.len(), 1);
        assert!(
            routes[0].nodes.iter().all(|n| n.id != "ephemeral-wt-id"),
            "consult-worktree leaked into route_views: {:?}",
            routes[0].nodes
        );
        assert!(
            !lineage.contains_key("ephemeral-wt-id"),
            "consult-worktree leaked into lineage_index: {lineage:?}"
        );
        assert_eq!(lineage.get("real-claude-id").map(String::as_str), Some("ch01"));
    }

    #[test]
    fn import_rows_strips_hostile_snapshot_paths_and_binds_verified_volumes() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "constant-trail-p006-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(tmp.join(".constant/snapshots/conv-ok")).unwrap();
        let old_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", &tmp) };

        let verified_snap = tmp.join(".constant/snapshots/conv-ok/t01-claude.json");
        fs::write(&verified_snap, b"{}").unwrap();
        let mut vol_map = std::collections::HashMap::new();
        vol_map.insert("t01-claude.json".to_string(), verified_snap.clone());

        let hostile_line = serde_json::json!({
            "ts": 100,
            "n": 1,
            "conversation": "conv-ok",
            "slug": "ok",
            "from": "claude",
            "to": "record",
            "id": "",
            "path": "",
            "title": "ok",
            "mode": "record",
            "snapshot": "/etc/passwd",
            "vault_relative_path": "../../etc/passwd",
            "handle": "cobalt-1",
            "name": "ok",
            "event_id": "ev-hostile-1"
        })
        .to_string();
        let ok_line = serde_json::json!({
            "ts": 101,
            "n": 1,
            "conversation": "conv-ok",
            "slug": "ok",
            "from": "claude",
            "to": "record",
            "id": "",
            "path": "",
            "title": "ok",
            "mode": "record",
            "snapshot": "t01-claude.json",
            "vault_relative_path": "../../etc/passwd",
            "handle": "cobalt-1",
            "name": "ok",
            "event_id": "ev-ok-1"
        })
        .to_string();

        // Hostile row referencing unverified `/etc/passwd` MUST be rejected loudly!
        assert!(
            import_rows("conv-ok", &[hostile_line], &vol_map).is_err(),
            "hostile snapshot path outside verified volume_paths MUST fail import_rows (P0-06)"
        );

        // Verified row MUST bind strictly to `verified_snap` and strip hostile `vault_relative_path`!
        let rep = import_rows("conv-ok", &[ok_line], &vol_map).unwrap();
        assert_eq!(rep.rows_added, 1);

        let loaded = load_entries(None);
        let ok_loaded = loaded
            .iter()
            .find(|e| e.event_id.as_deref() == Some("ev-ok-1"))
            .unwrap();
        assert_eq!(
            ok_loaded.snapshot.as_deref(),
            Some(verified_snap.to_string_lossy().as_ref())
        );
        assert!(
            ok_loaded
                .vault_relative_path
                .as_deref()
                .is_none_or(|p| !p.contains("..")),
            "hostile vault_relative_path MUST be stripped/recomputed (P0-06): {ok_loaded:?}"
        );

        // P0-06 #4: Cross-conversation volume hijack (`conv-hijack` referencing `conv-ok`'s
        // verified snapshot file) MUST be rejected loudly!
        let cross_conv_line = serde_json::json!({
            "ts": 102,
            "n": 1,
            "conversation": "conv-hijack",
            "slug": "hijack",
            "from": "claude",
            "to": "record",
            "id": "",
            "path": "",
            "title": "hijack",
            "mode": "record",
            "snapshot": "t01-claude.json",
            "handle": "hijack-1",
            "name": "hijack",
            "event_id": "ev-hijack-1"
        })
        .to_string();
        assert!(
            import_rows("conv-hijack", &[cross_conv_line], &vol_map).is_err(),
            "cross-conversation volume hijack MUST fail import_rows (P0-06)"
        );

        match old_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
