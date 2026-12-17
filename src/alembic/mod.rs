//! Alembic — Constant's conversation still.
//!
//! It takes the most recent session from one runtime, distills it down to the
//! pure conversation (runtime scaffold stripped, secrets burned off, tool/
//! reasoning noise removed), transmutes it into the target runtime's native
//! session format, and registers it so the target can resume it natively.
//!
//! The low-level format codecs in `formats/` and the neutral IR in `ir.rs` are
//! vendored from transession (MIT, https://github.com/inmzhang/transession — see
//! LICENSE.transession). Alembic's contribution is the `distill` sanitize pass:
//! transession faithfully shovels everything across; Alembic carries only the
//! essence.

pub mod formats;
pub use formats::codex::{
    Codex0177RolloutSummary, validate_codex_0_177_rollout, validate_codex_0_177_rollout_str,
};
pub(crate) mod discovery;
pub mod render;
pub mod ir;
pub(crate) mod sha256;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use uuid::Uuid;

use crate::runtime::Runtime;
use ir::{SessionEvent, SessionFormat, SourceFormat, ToolResultEvent, UniversalSession};

/// Identify a session file: which runtime it belongs to and its native id.
/// Used by the headless `carry` to label the trail correctly for any source.
/// A neutral IR file is accepted when it records its origin runtime in
/// `source_format` (so an exported master can be re-hydrated into a runtime).
pub fn identify(path: &Path) -> Option<(Runtime, String)> {
    let fmt = formats::detect_format(path).ok()?;
    match fmt {
        SessionFormat::Codex => Some((Runtime::Codex, session_id_of(path, fmt)?)),
        SessionFormat::Claude => Some((Runtime::Claude, session_id_of(path, fmt)?)),
        SessionFormat::Gemini => Some((Runtime::Gemini, session_id_of(path, fmt)?)),
        SessionFormat::OpenCode => Some((Runtime::OpenCode, session_id_of(path, fmt)?)),
        SessionFormat::Antigravity => Some((Runtime::Antigravity, session_id_of(path, fmt)?)),
        SessionFormat::Ir => {
            let session = formats::load_ir(path).ok()?;
            let runtime = match session.metadata.source_format? {
                SessionFormat::Codex => Runtime::Codex,
                SessionFormat::Claude => Runtime::Claude,
                SessionFormat::Gemini => Runtime::Gemini,
                SessionFormat::OpenCode => Runtime::OpenCode,
                SessionFormat::Antigravity => Runtime::Antigravity,
                SessionFormat::Ir => return None,
            };
            Some((runtime, session.metadata.session_id))
        }
    }
}

/// Resolve a `--session` argument (a file path OR a native session id) to the
/// actual file on disk — the same resolution the loader uses — so callers read
/// from and guard against the *real* path, not the raw argument.
pub fn resolve_session(arg: &Path) -> Result<PathBuf> {
    Ok(formats::resolve_input(arg, SourceFormat::Auto)?.path)
}

/// The session a runtime is currently in (the newest matching rollout it's
/// writing), as (file, session id). `since` fences detection to files touched
/// at/after the hosted child was spawned, so an older unrelated session in the
/// same directory is never adopted as the seed.
pub fn active_session(
    from: Runtime,
    host_cwd: Option<&Path>,
    since: Option<SystemTime>,
) -> Option<(PathBuf, String)> {
    if from == Runtime::OpenCode {
        // OpenCode sessions live in its sqlite store, not files: find the
        // newest cwd-matching session there, then read it through a cache
        // copy so the path-centric carry machinery applies unchanged.
        let id = opencode_newest_session(host_cwd, since)?;
        let path = formats::export_opencode_to_cache(&id).ok()?;
        return Some((path, id));
    }
    if from == Runtime::Antigravity {
        return antigravity_newest_session(host_cwd, since);
    }
    if from == Runtime::Codex {
        // First: codex's LOGS (logs_2.sqlite) — the only place a silent
        // /resume-away exists. Codex 0.139 logs thread/start, thread/resume,
        // and every session_loop event with the thread id, even when it has
        // written nothing to the session store yet. This answers "which
        // conversation is the child LOOKING at right now".
        if let Some(found) = codex_thread_from_logs(host_cwd, since) {
            return Some(found);
        }
        // Second: the registry (state_5.sqlite) sees what file mtimes can't:
        // since 0.139, `/resume` inside codex reads the db WITHOUT touching the
        // resumed rollout file. Its updated_at moves the moment the user talks.
        if let Some(path) = codex_newest_thread(host_cwd, since)
            && let Some(id) = session_id_of(&path, SessionFormat::Codex)
        {
            return Some((path, id));
        }
        // Registry missing or silent: fall through to the file scan.
    }
    let from_fmt = session_format(from);
    let path = find_child_session(from_fmt, host_cwd, since)?;
    let id = session_id_of(&path, from_fmt)?;
    Some((path, id))
}

/// Which thread is the hosted codex LOOKING AT right now, from codex's own
/// event log (read-only). The log is shared by every codex process on the
/// machine, so each candidate is validated against the rollout store: the
/// file must exist, hold a conversation, and match the host cwd.
fn codex_thread_from_logs(
    host_cwd: Option<&Path>,
    since: Option<SystemTime>,
) -> Option<(PathBuf, String)> {
    let db = formats::default_output_root(SessionFormat::Codex)
        .ok()?
        .join("logs_2.sqlite");
    codex_thread_from_logs_in(&db, host_cwd, since, |id| {
        formats::active_codex_session_id(id).ok()
    })
}

/// Testable core of [`codex_thread_from_logs`]: explicit db path + resolver.
fn codex_thread_from_logs_in(
    db: &Path,
    host_cwd: Option<&Path>,
    since: Option<SystemTime>,
    resolve: impl Fn(&str) -> Option<PathBuf>,
) -> Option<(PathBuf, String)> {
    use rusqlite::{Connection, OpenFlags};
    if !db.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    // logs.ts is unix SECONDS; same 2s slack as every other fence.
    let fence_s = since
        .map(|s| s.checked_sub(Duration::from_secs(2)).unwrap_or(s))
        .and_then(|s| s.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut stmt = conn
        .prepare(
            "SELECT thread_id, MAX(id) AS newest FROM logs
             WHERE thread_id IS NOT NULL AND thread_id != '' AND ts >= ?1
             GROUP BY thread_id ORDER BY newest DESC LIMIT 8",
        )
        .ok()?;
    let ids = stmt
        .query_map(rusqlite::params![fence_s], |r| r.get::<_, String>(0))
        .ok()?;
    for id in ids.flatten() {
        let Some(path) = resolve(&id) else {
            continue;
        };
        if !path.exists() || !has_conversation(&path, SessionFormat::Codex) {
            continue;
        }
        if let Some(here) = host_cwd {
            match codex_session_cwd(&path) {
                Some(recorded) if same_dir(&recorded, here) => {}
                _ => continue,
            }
        }
        return Some((path, id));
    }
    None
}

/// Bounded metadata extracted from a Claude Code `.jsonl` session without
/// parsing the full transcript (reads at most ~96 KB: tail 64 KB + head 32 KB).
pub(crate) struct ClaudeFastMeta {
    pub(crate) cwd: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) has_conversation: bool,
}

/// Extract the last JSON string value for `key` (e.g. `"customTitle"`, `"aiTitle"`,
/// `"cwd"`) inside a raw UTF-8 chunk, tolerating optional whitespace after `:`.
fn extract_json_string_field_last(hay: &str, key: &str, max_chars: usize) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_end = hay.len();
    while let Some(ix) = hay[..search_end].rfind(&needle) {
        let mut rest = &hay[ix + needle.len()..];
        rest = rest.trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let after_colon = after_colon.trim_start();
            if let Some(after_quote) = after_colon.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = after_quote.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => {
                            if let Some(n) = chars.next() {
                                match n {
                                    '"' | '\\' | '/' => out.push(n),
                                    'n' | 'r' | 't' => out.push(' '),
                                    _ => {}
                                }
                            }
                        }
                        _ => out.push(c),
                    }
                    if out.chars().count() >= max_chars {
                        break;
                    }
                }
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        search_end = ix;
    }
    None
}

fn clean_claude_custom_title(mut title: String) -> Option<String> {
    // Constant's own stamps carry trail metadata — show just the name part.
    if let Some((name, _)) = title.split_once(" \u{b7} ch") {
        title = name.to_string();
    }
    let trimmed = title.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Extract `cwd`, display title (`/rename` `customTitle` > `aiTitle` > first real
/// user message), and `has_conversation` from a Claude `.jsonl` in ONE bounded
/// open (~96 KB max regardless of whether the transcript is 1 KB or 500 MB).
pub(crate) fn claude_fast_meta(path: &Path) -> ClaudeFastMeta {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL: u64 = 64 * 1024;
    const HEAD: usize = 32 * 1024;

    let Ok(mut f) = fs::File::open(path) else {
        return ClaudeFastMeta {
            cwd: None,
            title: None,
            has_conversation: false,
        };
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return ClaudeFastMeta {
            cwd: None,
            title: None,
            has_conversation: false,
        };
    };

    // 1. Tail chunk (safe against UTF-8 mid-scalar boundary via lossy conversion).
    let tail_start = len.saturating_sub(TAIL);
    let mut tail_buf = Vec::new();
    if f.seek(SeekFrom::Start(tail_start)).is_ok() {
        let _ = f.by_ref().take(TAIL).read_to_end(&mut tail_buf);
    }
    let tail = String::from_utf8_lossy(&tail_buf);

    let tail_custom = extract_json_string_field_last(&tail, "customTitle", 80)
        .and_then(clean_claude_custom_title);
    let tail_ai = extract_json_string_field_last(&tail, "aiTitle", 80);
    let tail_cwd = extract_json_string_field_last(&tail, "cwd", 512);
    let tail_has_conv = tail.contains("\"type\":\"user\"")
        || tail.contains("\"type\":\"assistant\"")
        || tail.contains("\"type\": \"user\"")
        || tail.contains("\"type\": \"assistant\"");

    // 2. Head chunk (reuse `tail_buf` when the whole file fit inside `TAIL`).
    let head_owned;
    let head_str: &str = if tail_start == 0 {
        &tail
    } else {
        let mut head_buf = Vec::new();
        if f.seek(SeekFrom::Start(0)).is_ok() {
            let _ = f.by_ref().take(HEAD as u64).read_to_end(&mut head_buf);
        }
        head_owned = String::from_utf8_lossy(&head_buf).into_owned();
        &head_owned
    };

    let mut head_cwd: Option<String> = None;
    let mut head_custom: Option<String> = None;
    let mut head_ai: Option<String> = None;
    let mut head_has_conv = false;
    let mut first_user_title: Option<String> = None;

    for line in head_str.lines() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed_line) else {
            continue;
        };
        if head_cwd.is_none()
            && let Some(c) = v.get("cwd").and_then(serde_json::Value::as_str)
            && !c.is_empty()
        {
            head_cwd = Some(c.to_string());
        }
        let rec_type = v.get("type").and_then(serde_json::Value::as_str);
        match rec_type {
            Some("custom-title") => {
                if let Some(t) = v.get("customTitle").and_then(serde_json::Value::as_str)
                    && let Some(clean) = clean_claude_custom_title(t.to_string())
                {
                    head_custom = Some(clean);
                }
            }
            Some("ai-title") => {
                if let Some(t) = v.get("aiTitle").and_then(serde_json::Value::as_str)
                    && !t.trim().is_empty()
                {
                    head_ai = Some(t.trim().chars().take(80).collect());
                }
            }
            Some("user") | Some("assistant") if v.get("message").is_some() => {
                head_has_conv = true;
                if rec_type == Some("user") && first_user_title.is_none() {
                    let injected = ["isMeta", "isCompactSummary", "isVisibleInTranscriptOnly"]
                        .iter()
                        .any(|k| v.get(*k).and_then(serde_json::Value::as_bool) == Some(true))
                        || v.get("origin")
                            .and_then(|o| o.get("kind"))
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|kind| kind != "human");
                    if !injected {
                        let raw_text = v.get("message").and_then(|m| m.get("content")).and_then(
                            |c| {
                                if let Some(s) = c.as_str() {
                                    Some(s.to_string())
                                } else if let Some(arr) = c.as_array() {
                                    let joined: String = arr
                                        .iter()
                                        .filter_map(|b| {
                                            if b.get("type").and_then(serde_json::Value::as_str)
                                                == Some("text")
                                            {
                                                b.get("text").and_then(serde_json::Value::as_str)
                                            } else {
                                                None
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    (!joined.trim().is_empty()).then_some(joined)
                                } else {
                                    None
                                }
                            },
                        );
                        if let Some(text) = raw_text {
                            let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
                            if !flat.is_empty() && !is_scaffold(&flat) {
                                first_user_title = Some(flat.chars().take(72).collect());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let title = tail_custom
        .or(head_custom)
        .or(tail_ai)
        .or(head_ai)
        .or(first_user_title);

    ClaudeFastMeta {
        cwd: head_cwd.or(tail_cwd),
        title,
        has_conversation: head_has_conv || tail_has_conv,
    }
}

/// A claude session's display name from bounded reads: the LAST customTitle
/// record wins (a /rename, or Constant's own re-stamp — search tail + head),
/// else aiTitle, else the first real user message, clipped. Reads at most
/// ~96KB per file regardless of transcript size.
pub(crate) fn claude_quick_title(path: &Path) -> Option<String> {
    claude_fast_meta(path).title
}

/// Every codex thread's display title from its registry (read-only, one
/// query) — the names the user actually knows, including in-codex renames.
fn codex_registry_titles() -> std::collections::HashMap<String, String> {
    match formats::default_output_root(SessionFormat::Codex) {
        Ok(root) => codex_registry_titles_in(&root),
        Err(_) => std::collections::HashMap::new(),
    }
}

fn codex_registry_titles_in(root: &Path) -> std::collections::HashMap<String, String> {
    use rusqlite::{Connection, OpenFlags};
    let mut map = std::collections::HashMap::new();
    let db = formats::codex::codex_sqlite_home(root).join("state_5.sqlite");
    if !db.exists() {
        return map;
    }
    let Ok(conn) = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return map;
    };
    // Newer codex keeps its display name (in-codex renames) in `name`.
    let Ok(mut stmt) = conn
        .prepare("SELECT id, COALESCE(NULLIF(name, ''), title, '') FROM threads")
        .or_else(|_| conn.prepare("SELECT id, COALESCE(title, '') FROM threads"))
    else {
        return map;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
        for (id, title) in rows.flatten() {
            // Codex's own backfill can adopt a paged projection's first
            // message — our desk furniture — as the thread title. Scaffold
            // NEVER displays, no matter which store it leaked into.
            if !title.is_empty() && !is_scaffold(&title) {
                map.insert(id, title);
            }
        }
    }
    map
}

/// Newest codex thread for a directory straight from codex's own registry
/// (read-only), respecting the spawn-time fence and requiring at least one
/// real user turn. Returns the thread's rollout file.
fn codex_newest_thread(host_cwd: Option<&Path>, since: Option<SystemTime>) -> Option<PathBuf> {
    let root = formats::default_output_root(SessionFormat::Codex).ok()?;
    let db = formats::codex::codex_sqlite_home(&root).join("state_5.sqlite");
    codex_newest_thread_in(&db, host_cwd, since)
}

/// Testable core of [`codex_newest_thread`]: query an explicit db path.
fn codex_newest_thread_in(
    db: &Path,
    host_cwd: Option<&Path>,
    since: Option<SystemTime>,
) -> Option<PathBuf> {
    use rusqlite::{Connection, OpenFlags};
    if !db.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    // threads.updated_at is unix SECONDS (not ms); same 2s slack as the file fence.
    let fence_s = since
        .map(|s| s.checked_sub(Duration::from_secs(2)).unwrap_or(s))
        .and_then(|s| s.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cwd = host_cwd.map(|p| p.display().to_string());
    let cwd_canon = host_cwd
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.display().to_string());
    // NOTE codex 0.139 stopped maintaining has_user_event (always 0) — gate
    // on first_user_message instead, then validate the rollout file itself.
    let mut stmt = conn
        .prepare(
            "SELECT rollout_path FROM threads
             WHERE (?1 IS NULL OR cwd = ?1 OR cwd = ?2)
               AND updated_at >= ?3
               AND first_user_message != ''
               AND archived = 0
             ORDER BY updated_at DESC LIMIT 8",
        )
        .ok()?;
    let rows = stmt
        .query_map(rusqlite::params![cwd, cwd_canon, fence_s], |r| {
            r.get::<_, String>(0)
        })
        .ok()?;
    rows.flatten()
        .filter_map(|s| formats::rollout::existing(Path::new(&s)))
        .find(|p| has_conversation(p, SessionFormat::Codex))
}

/// opencode's session + message tables: 2.x moved them to `session_v2` /
/// `session_message` (same columns Constant reads) and keeps the 1.x tables
/// as a frozen pre-migration copy — so the 2.x tables win when present.
fn opencode_tables(conn: &rusqlite::Connection) -> (&'static str, &'static str) {
    let v2 = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_v2'",
            [],
            |_| Ok(()),
        )
        .is_ok();
    if v2 {
        ("session_v2", "session_message")
    } else {
        ("session", "message")
    }
}

/// Whether the installed opencode takes the 2.x commands and session shape.
pub(crate) fn opencode_v2() -> bool {
    formats::opencode::is_v2(detect_opencode_version().as_deref())
}

/// Newest opencode session for a directory (read-only sqlite), respecting the
/// spawn-time fence and requiring at least one real message.
fn opencode_newest_session(host_cwd: Option<&Path>, since: Option<SystemTime>) -> Option<String> {
    use rusqlite::{Connection, OpenFlags};
    let db = formats::opencode_data_root().ok()?.join("opencode.db");
    if !db.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let fence_ms = since
        .map(|s| s.checked_sub(Duration::from_secs(2)).unwrap_or(s))
        .and_then(|s| s.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let cwd = host_cwd.map(|p| p.display().to_string());
    let cwd_canon = host_cwd
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.display().to_string());
    let (sessions, messages) = opencode_tables(&conn);
    let query = |extra: &str| {
        conn.query_row(
            &format!(
                "SELECT s.id FROM {sessions} s
                 WHERE (?1 IS NULL OR s.directory = ?1 OR s.directory = ?2)
                   AND s.time_updated >= ?3 {extra}
                   AND EXISTS (SELECT 1 FROM {messages} m WHERE m.session_id = s.id)
                 ORDER BY s.time_updated DESC LIMIT 1"
            ),
            rusqlite::params![cwd, cwd_canon, fence_ms],
            |r| r.get(0),
        )
    };
    // A subagent's session shares its parent's directory and is newer than it;
    // an archived one is put away. Neither is the conversation in front of the
    // user. (Older opencode schemas lack both columns — then plain newest.)
    match query("AND s.parent_id IS NULL AND s.time_archived IS NULL") {
        Ok(id) => Some(id),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(_) => query("").ok(),
    }
}

/// Resolve a session the harness POSITIVELY knows the child owns — by its
/// declared id (the id we resumed, or the `--session-id` we minted at spawn).
/// Newest file wins when duplicates exist for one id (an old fork bug left
/// some), so we never carry a stale twin. Returns None until the session
/// exists on disk with an actual conversation in it.
pub fn session_by_id(rt: Runtime, id: &str) -> Option<(PathBuf, String)> {
    let fmt = session_format(rt);
    let path = match fmt {
        SessionFormat::Codex => formats::resolve_codex_session_id(id).ok()?,
        SessionFormat::Claude => formats::resolve_claude_session_id(id).ok()?,
        SessionFormat::Gemini => formats::resolve_gemini_session_id(id).ok()?,
        SessionFormat::OpenCode => formats::export_opencode_to_cache(id).ok()?,
        SessionFormat::Antigravity => formats::antigravity::resolve_session_id(id).ok()?,
        SessionFormat::Ir => return None,
    };
    has_conversation(&path, fmt).then(|| (path, id.to_string()))
}

/// Whether the installed claude CLI accepts `--session-id` on a fresh launch
/// (declared identity — lets the harness KNOW the child's session instead of
/// inferring it from the filesystem). Cached per process.
pub fn claude_supports_session_id() -> bool {
    static CACHE: OnceLock<bool> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::process::Command::new("claude")
            .arg("--help")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("--session-id"))
            .unwrap_or(false)
    })
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

/// What a carry did to the conversation — surfaced to the user so the
/// distillation's lossiness is declared, never silent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CarryReceipt {
    /// User/assistant turns carried.
    #[serde(default)]
    pub turns: usize,
    /// Tool calls/results carried (only in `--with-tools` mode).
    #[serde(default)]
    pub tools: usize,
    /// Tool calls/results dropped (the default, conversation-only mode).
    #[serde(default)]
    pub dropped_tools: usize,
    /// Reasoning events dropped (always — model-internal, never carried).
    #[serde(default)]
    pub dropped_reasoning: usize,
    /// Runtime-scaffold user turns dropped.
    #[serde(default)]
    pub dropped_scaffold: usize,
    /// Secrets burned off by redaction.
    #[serde(default)]
    pub redactions: usize,
    /// Turns filed into the paged/triage view's index — recallable from the
    /// record, NOT dropped.
    #[serde(default)]
    pub indexed: usize,
    /// Load-bearing earlier constraint turns pinned verbatim under `--render triage`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pinned: usize,
    /// Bulky passing tool outputs collapsed into recall pointers under `--render triage`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub triaged_tools: usize,
    /// Earlier duplicate file reads eliminated (Kildall dead-store pass) under `--render triage`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub superseded_reads: usize,
    /// Earlier tool errors folded after a later passing run of the same tool/action under `--render triage`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resolved_errors: usize,
}

/// Metadata identifying the "subconscious" (runtime, model, CLI version, repo
/// state) that produced a dry master volume. Stored inside
/// `UniversalSession.metadata.extra["constant"]` for reproducibility and
/// cross-runtime comparison.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubconsciousStamp {
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
}

/// Structured Constant v2 record envelope sealed inside every dry-master
/// snapshot under `UniversalSession.metadata.extra["constant"]`. Forward-
/// compatible with `transession/v1` readers.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DryRecordMeta {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_source_sha256: Option<String>,
    pub receipt: CarryReceipt,
    pub subconscious: SubconsciousStamp,
}

pub const DRY_RECORD_SCHEMA: &str = "constant/v2";

/// Read Constant's structured dry-record envelope from a loaded snapshot, if
/// present (returns `None` on legacy v0.1–v0.9 snapshots).
pub fn dry_record_meta(session: &UniversalSession) -> Option<DryRecordMeta> {
    let raw = session.metadata.extra.get("constant")?;
    serde_json::from_value(raw.clone()).ok()
}

impl CarryReceipt {
    /// One human line, e.g. `carried 14 turns · kept 6 tool events · 2 redactions`.
    pub fn summary(&self) -> String {
        let mut parts = vec![format!(
            "carried {} turn{}",
            self.turns,
            if self.turns == 1 { "" } else { "s" }
        )];
        if self.tools > 0 {
            parts.push(format!("kept {} tool events", self.tools));
        }
        if self.dropped_tools > 0 {
            parts.push(format!("dropped {} tool events", self.dropped_tools));
        }
        if self.dropped_reasoning > 0 {
            parts.push(format!("dropped {} reasoning", self.dropped_reasoning));
        }
        if self.dropped_scaffold > 0 {
            parts.push(format!("dropped {} scaffold", self.dropped_scaffold));
        }
        if self.redactions > 0 {
            parts.push(format!(
                "{} redaction{}",
                self.redactions,
                if self.redactions == 1 { "" } else { "s" }
            ));
        }
        if self.pinned > 0 {
            parts.push(format!("{} pinned", self.pinned));
        }
        if self.superseded_reads > 0 {
            parts.push(format!(
                "{} dead-store read(s) pruned",
                self.superseded_reads
            ));
        }
        if self.resolved_errors > 0 {
            parts.push(format!("{} resolved error(s) folded", self.resolved_errors));
        }
        if self.triaged_tools > 0 {
            parts.push(format!("{} passing tool(s) triaged", self.triaged_tools));
        }
        if self.indexed > 0 {
            parts.push(format!("{} filed (recallable)", self.indexed));
        }
        parts.join(" · ")
    }
}

/// Truncate a session cleanly at 1-based conversational turn `max_turn`,
/// keeping every event up through the `max_turn`-th non-empty message (and all
/// paired tool calls/results preceding it) and dropping turns `max_turn + 1..`.
///
/// Returns `(truncated_session, original_total_turns)`.
pub fn truncate_to_turn(
    session: &UniversalSession,
    max_turn: usize,
) -> Result<(UniversalSession, usize)> {
    let turns = render::message_turns(session);
    let total_turns = turns.len();
    if max_turn == 0 {
        bail!("--until-turn / --turn must be >= 1");
    }
    if total_turns == 0 {
        bail!("session has no conversational turns to rewind");
    }
    if max_turn > total_turns {
        bail!("requested turn {max_turn} exceeds conversation length ({total_turns} turns)");
    }

    // Find the event index just BEFORE the `(max_turn + 1)`-th non-empty
    // message so Turn `max_turn`'s own trailing ToolCall / ToolResult events
    // are preserved intact (F-017a).
    let mut seen = 0usize;
    let mut cut_exclusive = session.events.len();
    for (i, ev) in session.events.iter().enumerate() {
        if let SessionEvent::Message(m) = ev {
            let has_text = m
                .blocks
                .iter()
                .filter_map(|b| b.text.as_deref())
                .any(|t| !t.trim().is_empty());
            if has_text {
                seen += 1;
                if seen > max_turn {
                    cut_exclusive = i;
                    break;
                }
            }
        }
    }

    let mut out = session.clone();
    out.events.truncate(cut_exclusive);
    Ok((out, total_turns))
}

/// Truncate a [`Distilled`] session in place at 1-based turn `until_turn`,
/// updating `receipt.turns`, `receipt.tools`, and `receipt.dropped_tools` to
/// match the kept prefix.
pub fn truncate_distilled(distilled: &mut Distilled, until_turn: usize) -> Result<usize> {
    let prev_tools = distilled.receipt.tools;
    let (truncated, total_turns) = truncate_to_turn(&distilled.session, until_turn)?;
    let kept_tools = truncated
        .events
        .iter()
        .filter(|e| matches!(e, SessionEvent::ToolCall(_) | SessionEvent::ToolResult(_)))
        .count();
    distilled.session = truncated;
    distilled.receipt.turns = until_turn;
    distilled.receipt.tools = kept_tools;
    distilled.receipt.dropped_tools += prev_tools.saturating_sub(kept_tools);
    Ok(total_turns)
}

/// A source conversation loaded and distilled once, ready to be named and
/// materialized — so a switch reads the transcript a single time instead of
/// re-parsing it for the name and again for the carry.
pub struct Distilled {
    pub session: UniversalSession,
    pub receipt: CarryReceipt,
}

impl Distilled {
    /// The conversation's root handle (first real user message), for naming.
    pub fn root_name(&self) -> Option<String> {
        first_user_text(&self.session)
    }
}

/// Write a distilled conversation as an immutable record volume (neutral IR snapshot).
/// Always uses atomic no-replace publication (`linkat`) so concurrent writers can NEVER
/// overwrite an existing Dry Master volume (P1-12).
pub fn write_snapshot(session: &UniversalSession, path: &Path) -> Result<()> {
    formats::write_ir_no_replace(session, path)
}

/// Ensure the Dry Master's `metadata.extra["constant"]["conversation_id"]` cryptographically
/// binds the volume to its owning Constant conversation ID (`R9-07`), even when the continued
/// chapter originated from a cross-runtime projection with a different native `session_id`.
fn stamp_conversation_id<'a>(
    session: &'a UniversalSession,
    conv_id: &str,
) -> std::borrow::Cow<'a, UniversalSession> {
    if conv_id.is_empty() {
        return std::borrow::Cow::Borrowed(session);
    }
    let already_stamped = session
        .metadata
        .extra
        .get("constant")
        .and_then(|c| c.get("conversation_id"))
        .and_then(|v| v.as_str())
        == Some(conv_id);
    if already_stamped {
        return std::borrow::Cow::Borrowed(session);
    }
    let mut cloned = session.clone();
    let entry = cloned
        .metadata
        .extra
        .entry("constant".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(obj) = entry.as_object_mut() {
        obj.insert(
            "conversation_id".to_string(),
            serde_json::Value::String(conv_id.to_string()),
        );
    }
    std::borrow::Cow::Owned(cloned)
}

/// Allocate and atomically publish a unique immutable Dry Master volume without ever
/// overwriting an existing file (closing check-then-write races across `carry`/`ask`/
/// `host`/`mcp` — P1-12).
pub(crate) fn write_snapshot_unique(
    session: &UniversalSession,
    conv_id: &str,
    chapter: u32,
    from_rt: Runtime,
) -> Result<PathBuf> {
    let stamped = stamp_conversation_id(session, conv_id);
    let base = crate::trail::snapshot_path_unique(conv_id, chapter, from_rt)
        .context("record vault unavailable")?;
    for attempt in 0u32..32 {
        let cand = if attempt == 0 {
            base.clone()
        } else {
            let stem = base
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("chapter");
            let ext = base.extension().and_then(|e| e.to_str()).unwrap_or("json");
            let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
            base.with_file_name(format!("{stem}-{suffix}.{ext}"))
        };
        match formats::write_ir_no_replace(stamped.as_ref(), &cand) {
            Ok(()) => return Ok(cand),
            Err(e) => {
                let already_exists = e
                    .chain()
                    .any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::AlreadyExists)
                    });
                if !already_exists {
                    return Err(e);
                }
            }
        }
    }
    bail!(
        "exhausted collision-free filenames publishing Dry Master for `{conv_id}` ch{chapter:02}"
    )
}

/// Write an immutable Dry Master snapshot atomically without replacing existing files,
/// stamping `extra["constant"]["conversation_id"]`, and return its exact on-disk SHA-256
/// (`volume_sha256` — P1-12 & R9-07).
pub(crate) fn write_snapshot_with_digest_for_conv(
    session: &UniversalSession,
    conv_id: &str,
    path: &Path,
) -> Result<String> {
    let stamped = stamp_conversation_id(session, conv_id);
    formats::write_ir_no_replace(stamped.as_ref(), path)?;
    sha256::hex_file(path).with_context(|| format!("failed to digest snapshot {}", path.display()))
}

fn logical_source_digest(src: &Path, raw_sha: Option<&str>) -> Option<String> {
    if !formats::rollout::compressed(src) {
        return raw_sha.map(str::to_string);
    }
    let mut reader = formats::rollout::open(src).ok()?;
    let mut hasher = sha256::Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match std::io::Read::read(&mut reader, &mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hasher.finalize())
}

/// Phase 1: load a source session and distill it (sanitize + redact).
/// `keep_tools` carries (redacted, size-capped) tool calls/results instead of
/// dropping the agentic layer — the conversation-only default.
pub fn distill_source(src: &Path, keep_tools: bool) -> Result<Distilled> {
    let mut session = formats::load_session(src, SourceFormat::Auto)
        .with_context(|| format!("failed to read {}", src.display()))?;
    let receipt = sanitize_with_cap(&mut session, keep_tools, TOOL_OUTPUT_CAP);
    Ok(Distilled { session, receipt })
}

/// Preserve only the provenance present in the input. Never invent a missing
/// historical commit from today's checkout when preparing an experiment.
pub(crate) fn experiment_source(src: &Path) -> Result<UniversalSession> {
    let mut session = formats::load_session(src, SourceFormat::Auto)?;
    sanitize_with_cap(&mut session, true, RECORD_TOOL_OUTPUT_CAP);
    Ok(session)
}

/// Distill a source session into Constant's **Dry Master** — the sovereign
/// archival record written to `~/.constant/snapshots/` before any native
/// projection is derived.
///
/// Invariant 7: the dry master is strictly richer than any projection. It
/// ALWAYS retains redacted tool calls and tool outputs (up to
/// [`RECORD_TOOL_OUTPUT_CAP`]), drops reasoning and runtime scaffold, records
/// the source transcript's SHA-256 fingerprint, persists its own
/// [`CarryReceipt`], and stamps the source runtime's subconscious profile
/// (runtime, model, CLI version, git branch/commit) under
/// `metadata.extra["constant"]`.
pub fn distill_dry(src: &Path, source_runtime: Option<Runtime>) -> Result<Distilled> {
    distill_dry_with_mode(src, source_runtime, false)
}

/// Distill a source session into a Dry Master, verifying source byte stability
/// across the read boundary. When `historical == true` (bulk `record --sync`),
/// skips live Git queries and runtime `--version` probes so historical captures
/// never manufacture present-day repository metadata or spawn subprocesses.
pub fn distill_dry_with_mode(
    src: &Path,
    source_runtime: Option<Runtime>,
    historical: bool,
) -> Result<Distilled> {
    let pre_sha = sha256::hex_file(src).ok();
    let mut session = formats::load_session(src, SourceFormat::Auto)
        .with_context(|| format!("failed to read {}", src.display()))?;
    let post_sha = sha256::hex_file(src).ok();
    if let (Some(a), Some(b)) = (&pre_sha, &post_sha)
        && a != b
    {
        bail!(
            "unstable_source: {} changed during capture (pre={} post={})",
            src.display(),
            &a[..8.min(a.len())],
            &b[..8.min(b.len())]
        );
    }
    // Preserve historical provenance (`source_sha256` and subconscious metadata)
    // when loading an already-sealed Dry Master volume (e.g., `constant replay
    // --pin-commit`, `ask --session <handle>`, or re-recording an archived
    // handle) so idempotent SHA-256 deduplication never mints duplicate chapters
    // (F-009).
    let prior_meta = dry_record_meta(&session);
    let original_order = prior_meta
        .is_none()
        .then(|| crate::experience::episode::timing(&session));
    let previous_order = session
        .metadata
        .extra
        .get("constant")
        .and_then(|v| v.get("call_sequence"))
        .and_then(|v| serde_json::from_value::<Vec<[usize; 2]>>(v.clone()).ok());
    let source_sha256 = prior_meta
        .as_ref()
        .and_then(|m| m.source_sha256.clone())
        .filter(|s| !s.is_empty())
        .or(pre_sha);
    let logical_source_sha256 = prior_meta
        .as_ref()
        .and_then(|m| m.logical_source_sha256.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| logical_source_digest(src, source_sha256.as_deref()));
    let prior_sc = prior_meta.map(|m| m.subconscious);
    let receipt = sanitize_with_cap(&mut session, true, RECORD_TOOL_OUTPUT_CAP);

    let runtime_label = prior_sc
        .as_ref()
        .map(|s| s.runtime.clone())
        .filter(|s| !s.is_empty() && s != "unknown")
        .or_else(|| source_runtime.map(|rt| rt.label().to_string()))
        .or_else(|| session.metadata.source_format.map(format_label))
        .unwrap_or_else(|| "unknown".to_string());
    let model = prior_sc
        .as_ref()
        .and_then(|s| s.model.clone())
        .or_else(|| session.metadata.model.clone())
        .or_else(|| {
            session
                .metadata
                .extra
                .get("claude_model")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });
    let platform_version = prior_sc
        .as_ref()
        .and_then(|s| s.platform_version.clone())
        .or_else(|| session.metadata.platform_version.clone())
        .or_else(|| {
            if historical {
                None
            } else {
                source_runtime.and_then(|rt| match rt {
                    Runtime::Claude => detect_claude_version(),
                    Runtime::Codex => detect_codex_version(),
                    Runtime::OpenCode => detect_opencode_version(),
                    Runtime::Gemini => detect_gemini_version(),
                    Runtime::Antigravity => detect_antigravity_version(),
                })
            }
        });
    let (live_branch, live_commit) = if historical {
        (None, None)
    } else {
        render::git_head(session.metadata.cwd.as_deref())
    };
    let git_branch = prior_sc
        .as_ref()
        .and_then(|s| s.git_branch.clone())
        .or(live_branch);
    let git_commit = prior_sc
        .as_ref()
        .and_then(|s| s.git_commit.clone())
        .or(live_commit);

    let meta = DryRecordMeta {
        schema: DRY_RECORD_SCHEMA.to_string(),
        source_sha256,
        logical_source_sha256,
        receipt,
        subconscious: SubconsciousStamp {
            runtime: runtime_label,
            model,
            platform_version,
            git_branch,
            git_commit,
        },
    };
    if let Ok(mut val) = serde_json::to_value(&meta) {
        // Keep original completion order locally. The neutral IR pairs tool
        // results for projection and can otherwise hide parallel execution.
        if let Some(seq) = original_order
            .as_ref()
            .map(|raw| crate::experience::episode::sequence(&session, raw))
            .or(previous_order)
            .filter(|s| !s.is_empty())
        {
            val["call_sequence"] = serde_json::json!(seq);
        }
        session.metadata.extra.insert("constant".to_string(), val);
    }

    Ok(Distilled { session, receipt })
}

/// Derive a carry/ask projection from an already-sealed Dry Master without
/// mutating the dry master.
///
/// - When `with_tools` is `false`, tool calls and results are stripped from the
///   projection and counted under `receipt.dropped_tools` (preserving the exact
///   conversation-only carry contract while the snapshot on disk keeps all
///   redacted tool traffic intact).
/// - When `with_tools` is `true`, any tool output exceeding [`TOOL_OUTPUT_CAP`]
///   is capped for the receiving runtime's context window.
pub fn project_from_dry(dry: &Distilled, with_tools: bool) -> Distilled {
    let mut session = dry.session.clone();
    let mut receipt = dry.receipt;
    if let Some(serde_json::Value::Object(meta)) = session.metadata.extra.get_mut("constant") {
        meta.remove("call_sequence");
    }

    if with_tools {
        for event in &mut session.events {
            if let SessionEvent::ToolResult(result) = event {
                truncate_tool_output_to(&mut result.output, TOOL_OUTPUT_CAP);
            }
        }
    } else {
        let mut stripped = 0usize;
        session.events.retain(|e| match e {
            SessionEvent::ToolCall(_) | SessionEvent::ToolResult(_) => {
                stripped += 1;
                false
            }
            _ => true,
        });
        receipt.tools = receipt.tools.saturating_sub(stripped);
        receipt.dropped_tools += stripped;
    }

    Distilled { session, receipt }
}

fn format_label(fmt: SessionFormat) -> String {
    match fmt {
        SessionFormat::Codex => "codex".to_string(),
        SessionFormat::Claude => "claude".to_string(),
        SessionFormat::OpenCode => "opencode".to_string(),
        SessionFormat::Antigravity => "antigravity".to_string(),
        SessionFormat::Gemini => "gemini".to_string(),
        SessionFormat::Ir => "ir".to_string(),
    }
}

/// Phase 2: materialize a distilled conversation into `to`'s native store. If
/// `reuse` is given, that session is OVERWRITTEN (so a switch syncs back into
/// this thread's existing counterpart rather than minting a new session every
/// time); otherwise a fresh id is minted. `src` is the file the distillation
/// came from, re-checked here so no caller can direct the write at its own
/// source. Returns (id, written_file, cwd).
/// Unified Codex materialization rollback receipt (`R4-P1-02`, `R9-10`, `R10-04`): captures the
/// exact mutated SQLite `db_path`, pre-upsert AND post-publication full-row snapshots, prior
/// rollout bytes (for reused/appended sessions), staging-FD rollout `(stat, sha256)` captured
/// BEFORE `rename`, the exact appended `session_index.jsonl` line receipt, and the held
/// `thread-writer-locks/<id>.lock` handle so ANY downstream failure (e.g. `trail::record`)
/// conditionally restores the exact prior native state WITHOUT ever racing or overwriting a
/// concurrent independent writer!
pub(crate) struct CodexRollbackReceipt {
    pub id: String,
    pub rollout_path: PathBuf,
    pub codex_home: PathBuf,
    pub upsert_receipt: CodexUpsertReceipt,
    pub prior_rollout_bytes: Option<Vec<u8>>,
    pub published_rollout_sha256: String,
    pub published_rollout_stat: Option<crate::brain::archive::UnixFileStatTuple>,
    pub index_receipt: Option<formats::codex::CodexIndexAppendReceipt>,
    /// Held advisory exclusive lock on `$CODEX_HOME/thread-writer-locks/<id>.lock` across
    /// publication + SQLite + index + trail commit/rollback (`R10-04`).
    pub writer_lock: Option<fs::File>,
}

/// Durable write-ahead record persisted under `$CODEX_HOME/.constant-codex-compensation.jsonl`
/// BEFORE detaching a native Codex rollout during compensation (`R10-04`), so even a crash
/// mid-compensation reconciles leftover `.rm-*` / `.swap-*` / `.quarantine-*` siblings safely!
/// Durable thread-bound WAL line wrapper (`R18` Finding #6): stamps `thread_id` (matching the
/// locked `thread-writer-locks/<stem>.lock`) and `backup_dev_ino` (for ownership-verified `.bak`
/// cleanup) onto every JSONL record written to `.constant-comp-<stem>.jsonl`!
#[derive(Clone, Debug, serde::Serialize)]
struct CodexCompWalLine {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_dev_ino: Option<(u64, u64)>,
    #[serde(flatten)]
    record: CodexCompWalRecord,
}

/// Wire companion of [`CodexCompWalLine`] for standard JSON decoding while permitting explicit
/// Round 31 `quarantine_detach_outcome` (`detached: bool`) decoding without silently dropping or
/// stripping valid legacy records (`R32` P1-04).
#[derive(serde::Deserialize)]
struct CodexCompWalLineWire {
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    backup_dev_ino: Option<(u64, u64)>,
    #[serde(flatten)]
    record: CodexCompWalRecord,
}

impl<'de> serde::Deserialize<'de> for CodexCompWalLine {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let val = serde_json::Value::deserialize(deserializer)?;
        if let Some(obj) = val.as_object()
            && obj.get("kind").and_then(serde_json::Value::as_str)
                == Some("quarantine_detach_outcome")
            && obj.contains_key("detached")
        {
            if obj.contains_key("state")
                || obj.contains_key("detached_dev_ino")
                || obj.contains_key("expected_dev_ino")
            {
                return Err(D::Error::custom(
                    "contradictory legacy `detached` mixed with modern Codex QuarantineDetachOutcome fields (R32 P1-04)",
                ));
            }
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct LegacyCodexOutcomeWire {
                #[serde(default)]
                thread_id: Option<String>,
                #[serde(default)]
                backup_dev_ino: Option<(u64, u64)>,
                #[allow(dead_code)]
                kind: String,
                target_path: String,
                quarantine_path: String,
                detached: bool,
            }
            let leg: LegacyCodexOutcomeWire =
                serde_json::from_value(val).map_err(D::Error::custom)?;
            return Ok(Self {
                thread_id: leg.thread_id,
                backup_dev_ino: leg.backup_dev_ino,
                record: CodexCompWalRecord::LegacyQuarantineDetachOutcome {
                    target_path: leg.target_path,
                    quarantine_path: leg.quarantine_path,
                    detached: leg.detached,
                },
            });
        }
        let wire: CodexCompWalLineWire = serde_json::from_value(val).map_err(D::Error::custom)?;
        Ok(Self {
            thread_id: wire.thread_id,
            backup_dev_ino: wire.backup_dev_ino,
            record: wire.record,
        })
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CodexCompWalRecord {
    Swap {
        target_path: String,
        swap_path: String,
        staging_dev_ino: Option<(u64, u64)>,
        replacement_sha256: String,
        expected_displaced_sha256: String,
        expected_displaced_dev_ino: Option<(u64, u64)>,
        /// Durable copy of the original preimage `A` stored under `thread-writer-locks/` BEFORE
        /// attempting conditional replacement so even if contention/crash leaves `swap_path` absent
        /// and the CLI exits, restart recovery can still restore `A` over failed `B` (`R12` Blocker #1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backup_path: Option<String>,
        /// Originating `.swap-*` pathname paired with an unsupported-FS fallback `.quarantine-*`
        /// record (`R29` P1-F) so fallback correlation binds to ONE specific attempt and NEVER
        /// aliases a later distinct attempt after inode reuse!
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paired_swap_path: Option<String>,
    },
    /// Fresh-publication removal intent (when a brand-new rollout `B` failed SQLite/index
    /// publication and must be removed unless independently replaced by a regular file).
    QuarantineUnlink {
        target_path: String,
        quarantine_path: String,
        expected_dev_ino: (u64, u64),
        expected_sha256: String,
        /// True ONLY when emitted by a Round-36+ writer whose unlinks persist `PreUnlink`
        /// (`Unlinking`) strictly before `unlinkat` (`R35` P0-03). Historical Round 17–35
        /// intent-only records omit this field (deserializing as `false`) and fail closed on
        /// digest mismatch!
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pre_unlink_guarded: bool,
        /// True ONLY when emitted by a Round-38+ writer that ALSO never relinquishes any private
        /// quarantine/secondary alias after failed mandatory WAL persistence or unguarded fallback
        /// callbacks (`R37` P0-02). Round 36/37 records omit this field (deserializing as `false`)
        /// so interrupted Round 36 `DetachedGuarded` records fail closed on digest mismatch!
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        strict_pre_unlink_fenced: bool,
    },
    /// Secondary detachment intent logged ONLY while `swap_back_displaced_if_dest_owned_with_wal`
    /// detaches restored `A` on a non-exchange filesystem in order to move displaced 3rd-party
    /// writer `C` back to `target_path` (`R16` Blocker #1). Unlike `QuarantineUnlink`, replay
    /// MUST ONLY reconcile `quarantine_path` if present — NEVER treat a missing `quarantine_path`
    /// as authorization to delete `target_path` (which holds valid restored `A`)!
    SecondaryDetach {
        target_path: String,
        quarantine_path: String,
        expected_dev_ino: (u64, u64),
        expected_sha256: String,
        /// True ONLY when emitted by a Round-36+ writer whose unlinks persist `PreUnlink`
        /// (`Unlinking`) strictly before `unlinkat` (`R35` P0-03).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pre_unlink_guarded: bool,
        /// True ONLY when emitted by a Round-38+ writer (`R37` P0-02).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        strict_pre_unlink_fenced: bool,
    },
    /// Create-only restoration staging record (`R22` §6.2): logged ONLY when restoring `A` into a
    /// vacant `target_path` via `publish_atomic_no_replace_with_owner_and_staging_wal` (`.tmp-*`).
    /// Because create-only `.tmp-*` is NEVER exchanged with `target_path`, retry MUST NEVER treat
    /// an independent file `C` at `staging_path` as an unexpected displaced object or rename `C`
    /// into a vacant `target_path`!
    CreateOnlyStaging {
        target_path: String,
        staging_path: String,
        staging_dev_ino: Option<(u64, u64)>,
        replacement_sha256: String,
        expected_displaced_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_displaced_dev_ino: Option<(u64, u64)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backup_path: Option<String>,
    },
    /// Durable quarantine detach outcome (`R31` P0-B / `R32` P0-01 & P1-02): distinguishes
    /// `Failed` (failed strictly before mutation), `Detached` (with pinned `detached_dev_ino`),
    /// and `Disposed` (terminal disposition) bound to exact `(target_path, quarantine_path,
    /// expected_dev_ino)` so restart recovery never promotes or wedges on unrelated occupants.
    QuarantineDetachOutcome {
        target_path: String,
        quarantine_path: String,
        expected_dev_ino: (u64, u64),
        state: crate::brain::archive::QuarantineDetachState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detached_dev_ino: Option<(u64, u64)>,
    },
    /// Legacy Round 31 `QuarantineDetachOutcome` decoded from
    /// `{"thread_id":"...","kind":"quarantine_detach_outcome","target_path":"...","quarantine_path":"...","detached":bool}`
    /// (`R32` P1-04). Mapped conservatively to `Failed` (`false`) or `LegacyDetachedUnpinned` (`true`).
    LegacyQuarantineDetachOutcome {
        target_path: String,
        quarantine_path: String,
        detached: bool,
    },
    /// Durable post-exchange displaced identity observation (`R32` P0-01): appended IMMEDIATELY
    /// AFTER `RENAME_SWAP` pins the exact `(dev, ino)` of the actually displaced object at
    /// `swap_path`, contradicting any subsequent replacement `X` (`id(X) != displaced_dev_ino`)
    /// during recovery while still permitting strict swap-back of the genuinely displaced object!
    ExchangeDisplacedObserved {
        target_path: String,
        swap_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_dev_ino: Option<(u64, u64)>,
        displaced_dev_ino: (u64, u64),
        /// True ONLY when emitted by a Round-35+ live writer AFTER proving `displaced_dev_ino ==
        /// expected_displaced_dev_ino` (`R34` P0-01)! Legacy Round-33 observations omit this field
        /// (defaulting to `false`) and fail closed during recovery when content disagrees.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        preimage_verified: bool,
    },
    /// Durable exchange-disposition proof (`R26` §3.1): appended strictly AFTER `RENAME_SWAP`
    /// displaced the verified expected `B` into `swap_path` and strictly BEFORE `swap_path` is
    /// unlinked (or on live exchange refusal)! Once persisted, any subsequent independent `C`
    /// occupying `swap_path` is provably NOT displaced by our exchange and MUST be preserved as a
    /// conflict without touching `target`.
    ExchangeDisplacedVerified {
        target_path: String,
        swap_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staging_dev_ino: Option<(u64, u64)>,
    },
    /// Durable retirement commit record (`R21`/`R22`/`R23` §2.1): cryptographically bound via
    /// `wal_sha256: Some(...)` to the EXACT pre-commit WAL byte digest, valid ONLY as the final
    /// newline-terminated record, appended through a pinned open FD (`O_RDWR | O_NOFOLLOW`, NO
    /// `O_CREAT`) after unconditional Pass A->B->C live postcondition re-verification, and
    /// `fsync`ed strictly BEFORE any `.bak` deletion!
    /// Round-21 legacy `{"rec":"committed"}` records deserialize with `wal_sha256: None` and are
    /// stripped in-place via pinned truncation so live postconditions are re-verified before
    /// upgrading to a generation-pinned Round-22+ commit marker (`R23` §2.1 Failure D).
    Committed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wal_sha256: Option<String>,
    },
    /// Leading positive-provenance staging header (`R38` P0-05): emitted as LINE 1 of every
    /// `.compact` staging file BEFORE compacted records, cryptographically binding the staging
    /// sibling to the exact canonical WAL `(target_wal_sha256, target_wal_dev_ino)` even if a
    /// crash interrupts writing before the trailing `Compacted` seal!
    CompactionStaging {
        target_wal_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_wal_dev_ino: Option<(u64, u64)>,
    },
    /// Cryptographic compaction completeness seal (`R36` P0-04 / `R37` P0-05): emitted ONLY as
    /// the final newline-terminated record of a compacted `.compact` staging file, binding
    /// `wal_sha256` to the exact SHA-256 of ALL preceding bytes AND recording the authenticated
    /// predecessor WAL identity/digest (`replaced_wal_sha256`, `replaced_wal_dev_ino`) so restart
    /// recovery never discards a concurrent replacement WAL displaced during an interrupted swap!
    Compacted {
        wal_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_wal_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_wal_dev_ino: Option<(u64, u64)>,
    },
}

fn is_codex_create_only_tmp_name(sp: &Path) -> bool {
    // R24 §5.4: Check ONLY the trailing `.tmp-<uuid>` suffix so custom rollout prefixes that
    // legitimately contain `.swap-` or `.quarantine-` are still classified accurately!
    sp.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.starts_with('.')
            && n.rsplit_once(".tmp-")
                .is_some_and(|(_, suffix)| uuid::Uuid::parse_str(suffix).is_ok())
    })
}

fn is_codex_fallback_quarantine_name(sp: &Path) -> bool {
    // R24 §3.2: Fallback `.quarantine-<uuid>` siblings are ONLY ever created by non-exchange
    // `rename_noreplace(target -> q)` BEFORE `verify_displaced_in_dir(q)` authorizes moving
    // staged `A` into `target`. Consequently a fallback `.quarantine-<uuid>` can NEVER hold a
    // legitimate displaced 3rd-party `C` while `target` holds our staged `A` — any unexpected `C`
    // at `.quarantine-<uuid>` MUST ALWAYS be preserved as a conflict and NEVER swapped over `A`!
    sp.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.starts_with('.')
            && n.rsplit_once(".quarantine-")
                .is_some_and(|(_, suffix)| uuid::Uuid::parse_str(suffix).is_ok())
    })
}

/// Shared destination probe used by BOTH live Codex compensation AND WAL restart reconciliation
/// (`R16` Blocker #1): distinguishes absent, verified regular file, and non-regular (symlink/dir)
/// so non-regular destinations NEVER silently authorize retiring a durable backup or WAL!
enum CodexTargetProbe {
    Absent,
    Regular {
        sha: String,
        stat: Option<crate::brain::archive::UnixFileStatTuple>,
        #[cfg_attr(unix, allow(dead_code))]
        non_unix_meta: Option<(u64, Option<std::time::SystemTime>)>,
    },
    NonRegular,
}

fn probe_codex_target(target: &Path) -> Result<CodexTargetProbe> {
    match fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CodexTargetProbe::Absent),
        Err(e) => Err(e.into()),
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
            // R17 Blocker #1, R27 §4, R28 §2.5: Obtain digest, Unix stat tuple, AND non-Unix
            // verified final `(len, modified)` from ONE single stable observation (never sampling
            // a separate post-hash `symlink_metadata(target)` that could belong to a replacement)!
            let (t_sha, t_stat, non_unix_meta) =
                crate::brain::archive::stat_and_hash_regular_file_stable_with_meta_no_follow(
                    target,
                    crate::brain::archive::MAX_DRY_MASTER_BYTES,
                )?;
            Ok(CodexTargetProbe::Regular {
                sha: t_sha,
                stat: t_stat,
                non_unix_meta,
            })
        }
        Ok(_) => Ok(CodexTargetProbe::NonRegular),
    }
}

fn codex_target_matches_failed_b(
    probe: &CodexTargetProbe,
    exp_b_sha: &str,
    exp_b_dev_ino: Option<(u64, u64)>,
) -> bool {
    matches!(
        probe,
        CodexTargetProbe::Regular { sha, stat, .. }
            if sha.eq_ignore_ascii_case(exp_b_sha)
                && exp_b_dev_ino
                    .is_none_or(|exp| stat.map(|(d, i, _, _, _)| (d, i)) == Some(exp))
    )
}

fn codex_target_proven_replaced(
    probe: &CodexTargetProbe,
    exp_b_sha: &str,
    exp_b_dev_ino: Option<(u64, u64)>,
) -> bool {
    matches!(probe, CodexTargetProbe::Regular { .. })
        && !codex_target_matches_failed_b(probe, exp_b_sha, exp_b_dev_ino)
}

fn codex_thread_safe_stem(id: &str) -> String {
    let safe = !id.is_empty()
        && id.len() <= 80
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if safe {
        id.to_string()
    } else {
        sha256::hex_bytes(id.as_bytes())[..24].to_string()
    }
}

fn codex_thread_comp_wal_name(id: &str) -> String {
    format!(".constant-comp-{}.jsonl", codex_thread_safe_stem(id))
}

fn codex_thread_comp_wal_path(codex_home: &Path, id: &str) -> PathBuf {
    codex_home
        .join("thread-writer-locks")
        .join(codex_thread_comp_wal_name(id))
}

fn codex_thread_comp_wal_compact_name(id: &str) -> String {
    format!(".constant-comp-{}.jsonl.compact", codex_thread_safe_stem(id))
}

fn codex_thread_comp_wal_compact_path(codex_home: &Path, id: &str) -> PathBuf {
    codex_home
        .join("thread-writer-locks")
        .join(codex_thread_comp_wal_compact_name(id))
}

fn codex_thread_comp_backup_path(codex_home: &Path, id: &str) -> PathBuf {
    codex_home
        .join("thread-writer-locks")
        .join(format!(".constant-comp-preimage-{}.bak", codex_thread_safe_stem(id)))
}

/// Per-attempt unique backup path (`R21` §6.1): ensures a surviving unrelated occupant `D` at an
/// earlier backup path can NEVER collide with or defeat subsequent compensation on thread reuse!
fn codex_thread_comp_backup_path_unique(codex_home: &Path, id: &str) -> PathBuf {
    codex_home.join("thread-writer-locks").join(format!(
        ".constant-comp-preimage-{}-{}.bak",
        codex_thread_safe_stem(id),
        Uuid::new_v4()
    ))
}

#[cfg(unix)]
fn codex_wal_uid_matches(st_uid: u32, euid: u32) -> bool {
    euid == 0 || st_uid == euid
}

/// Append a thread-bound Codex compensation WAL line using ONLY an explicitly supplied
/// creation-time `backup_dev_ino` (`R20` Blocker #2): NEVER re-stats `backup_path` on subsequent
/// appends, so an independent replacement `D` (even with identical bytes) can NEVER be adopted
/// into backup ownership!
fn append_codex_comp_wal_for_thread_with_backup_id(
    codex_home: &Path,
    id: &str,
    backup_dev_ino: Option<(u64, u64)>,
    rec: &CodexCompWalRecord,
) -> Result<()> {
    append_codex_comp_wal_for_thread_with_class(
        codex_home,
        id,
        backup_dev_ino,
        rec,
        CodexWalWriteClass::Ordinary,
    )
}

fn append_codex_comp_wal_for_thread_with_class(
    codex_home: &Path,
    id: &str,
    backup_dev_ino: Option<(u64, u64)>,
    rec: &CodexCompWalRecord,
    write_class: CodexWalWriteClass,
) -> Result<()> {
    // R37 P0-06: Guarantee capacity for downstream mandatory exchange disposition records strictly
    // BEFORE emitting `Swap` or `ExchangeDisplacedObserved`!
    let extra_reserve = match rec {
        CodexCompWalRecord::Swap {
            target_path,
            swap_path,
            staging_dev_ino,
            ..
        } if !swap_path.is_empty() => {
            let obs_len = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(id.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::ExchangeDisplacedObserved {
                    target_path: target_path.clone(),
                    swap_path: swap_path.clone(),
                    staging_dev_ino: *staging_dev_ino,
                    displaced_dev_ino: (u64::MAX, u64::MAX),
                    preimage_verified: true,
                },
            })?
            .len() as u64
                + 1;
            let ver_len = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(id.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::ExchangeDisplacedVerified {
                    target_path: target_path.clone(),
                    swap_path: swap_path.clone(),
                    staging_dev_ino: *staging_dev_ino,
                },
            })?
            .len() as u64
                + 1;
            obs_len.saturating_add(ver_len)
        }
        CodexCompWalRecord::ExchangeDisplacedObserved {
            target_path,
            swap_path,
            staging_dev_ino,
            ..
        } => {
            serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(id.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::ExchangeDisplacedVerified {
                    target_path: target_path.clone(),
                    swap_path: swap_path.clone(),
                    staging_dev_ino: *staging_dev_ino,
                },
            })?
            .len() as u64
                + 1
        }
        _ => 0,
    };
    append_codex_comp_wal_for_thread_with_class_and_reserve(
        codex_home,
        id,
        backup_dev_ino,
        rec,
        write_class,
        extra_reserve,
    )
}

fn append_codex_comp_wal_for_thread_with_class_and_reserve(
    codex_home: &Path,
    id: &str,
    backup_dev_ino: Option<(u64, u64)>,
    rec: &CodexCompWalRecord,
    write_class: CodexWalWriteClass,
    extra_lifecycle_reserve: u64,
) -> Result<()> {
    use std::io::Write as _;
    let locks_dir = codex_home.join("thread-writer-locks");
    let wal_name = codex_thread_comp_wal_name(id);
    let wrapped = CodexCompWalLine {
        thread_id: Some(id.to_string()),
        backup_dev_ino,
        record: rec.clone(),
    };
    let mut line = serde_json::to_vec(&wrapped)?;
    line.push(b'\n');
    let required_bytes = (line.len() as u64).saturating_add(extra_lifecycle_reserve);
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let dir_fd = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
        let fname_c = CString::new(wal_name.as_bytes())?;
        // R26 §3.8: Open nonblocking (`O_NONBLOCK`) and validate regular file + effective UID via
        // `fstat` before writing so a FIFO or foreign-owned file can never block or be written!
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
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to open Codex per-thread compensation WAL under {}",
                    locks_dir.display()
                )
            });
        }
        let mut f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to fstat Codex compensation WAL before append");
        }
        let euid = unsafe { libc::geteuid() };
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (st.st_nlink as u64) != 1
            || !codex_wal_uid_matches(st.st_uid, euid)
        {
            bail!(
                "refusing to append to non-regular, hard-linked, or foreign-owned Codex compensation WAL under {} (R26/R27 §4)",
                locks_dir.display()
            );
        }
        let cur_len = u64::try_from(st.st_size)
            .context("invalid negative file size on Codex compensation WAL before append")?;
        check_codex_wal_growth_within_limit(
            cur_len,
            required_bytes,
            write_class,
            &format!("Codex compensation WAL append under {}", locks_dir.display()),
        )?;
        crate::brain::archive::ensure_wal_fd_ends_with_newline_if_nonempty(
            &f,
            &format!("Codex compensation WAL under {}", locks_dir.display()),
        )?;
        f.write_all(&line)?;
        f.sync_all()?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&locks_dir)?;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(locks_dir.join(wal_name))?;
        let cur_len = f
            .metadata()
            .context("failed to stat Codex compensation WAL before append")?
            .len();
        check_codex_wal_growth_within_limit(
            cur_len,
            required_bytes,
            write_class,
            &format!("Codex compensation WAL append under {}", locks_dir.display()),
        )?;
        crate::brain::archive::ensure_wal_fd_ends_with_newline_if_nonempty(
            &f,
            &format!("Codex compensation WAL under {}", locks_dir.display()),
        )?;
        f.write_all(&line)?;
        f.sync_all()?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
        Ok(())
    }
}

/// Hard size cap shared by all Codex compensation WAL reads, repairs, and appends (16 MiB).
const MAX_CODEX_COMP_WAL_BYTES: usize = 16 * 1024 * 1024;
/// Reserved headroom inside `MAX_CODEX_COMP_WAL_BYTES` held back from live ordinary appends so
/// recovery ALWAYS has bounded capacity for mandatory terminal transitions (`PreUnlink`,
/// `Disposed`, `ExchangeDisplacedVerified`, `ExchangeDisplacedObserved`) PLUS trailing-newline
/// repair (+1 byte) and the final `Committed` marker without exceeding 16 MiB (`R33` P1-04).
const CODEX_COMP_WAL_ORDINARY_HEADROOM_BYTES: usize = 8192;
/// Reserved headroom inside `MAX_CODEX_COMP_WAL_BYTES` held back from recovery-disposition
/// appends so trailing-newline repair (+1 byte) and the final `Committed` marker always fit
/// cleanly within 16 MiB (`R32` P1-05 / `R33` P1-04).
const CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES: usize = 512;

/// Three-tier growth budget class for Codex compensation WAL writes (`R33` P1-04).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodexWalWriteClass {
    /// Live ordinary WAL intents/outcomes: bounded to `MAX - CODEX_COMP_WAL_ORDINARY_HEADROOM_BYTES`.
    Ordinary,
    /// Mandatory recovery transitions (`PreUnlink`, `Disposed`, `ExchangeDisplacedVerified`,
    /// `ExchangeDisplacedObserved`): bounded to `MAX - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES`.
    RecoveryDisposition,
    /// Pinned trailing-newline repair (+1 byte) and pinned `Committed` marker: bounded to `MAX`.
    CommitOrRepair,
}

/// Single checked resulting-length guard shared by ordinary appends, mandatory recovery
/// transitions, pinned newline repairs, and pinned `Committed` marker appends (`R32` P1-05 / `R33` P1-04).
fn check_codex_wal_growth_within_limit(
    cur_len: u64,
    add_len: u64,
    write_class: CodexWalWriteClass,
    context_label: &str,
) -> Result<()> {
    let (limit, reserved) = match write_class {
        CodexWalWriteClass::Ordinary => (
            (MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_ORDINARY_HEADROOM_BYTES) as u64,
            CODEX_COMP_WAL_ORDINARY_HEADROOM_BYTES,
        ),
        CodexWalWriteClass::RecoveryDisposition => (
            (MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES) as u64,
            CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES,
        ),
        CodexWalWriteClass::CommitOrRepair => (MAX_CODEX_COMP_WAL_BYTES as u64, 0),
    };
    let resulting = cur_len.checked_add(add_len).ok_or_else(|| {
        anyhow::anyhow!("{context_label}: Codex compensation WAL size calculation overflow")
    })?;
    if resulting > limit {
        bail!(
            "{context_label}: resulting size ({resulting} bytes) would exceed hard recovery limit ({limit} bytes; cap={MAX_CODEX_COMP_WAL_BYTES}, reserved_headroom={reserved}; R32 P1-05 / R33 P1-04)"
        );
    }
    Ok(())
}

/// Append one lifecycle phase (`BeforeDetach` / `DetachSucceeded` / `PreUnlink` / `DetachFailed` /
/// `Disposed`) for a Codex `.rm-*` quarantine operation (`R32` P0-01 & P1-02 / `R33` P0-04 & P1-04).
#[allow(clippy::too_many_arguments)]
fn append_codex_quarantine_phase_wal(
    codex_home: &Path,
    id: &str,
    target: &Path,
    q_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    is_secondary: bool,
    phase: crate::brain::archive::QuarantineDetachPhase,
) -> Result<()> {
    let class = match phase {
        crate::brain::archive::QuarantineDetachPhase::Disposed
        | crate::brain::archive::QuarantineDetachPhase::PreUnlink { .. } => {
            CodexWalWriteClass::RecoveryDisposition
        }
        _ => CodexWalWriteClass::Ordinary,
    };
    append_codex_quarantine_phase_wal_with_class(
        codex_home,
        id,
        target,
        q_path,
        expected_dev_ino,
        expected_sha256,
        is_secondary,
        phase,
        class,
    )
}

/// Read-only capacity preflight on the current Codex compensation WAL (`R37` P0-06 / `R38` P0-06):
/// verifies `cur_len + required_bytes <= limit(write_class)` strictly BEFORE any physical
/// namespace mutation when resuming already-persisted states (e.g. `Unlinking`)!
fn preflight_codex_wal_capacity(
    codex_home: &Path,
    id: &str,
    required_bytes: u64,
    write_class: CodexWalWriteClass,
    context_label: &str,
) -> Result<()> {
    let wal_path = codex_thread_comp_wal_path(codex_home, id);
    let cur_len = match fs::symlink_metadata(&wal_path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "{context_label}: failed inspecting Codex compensation WAL {}",
                    wal_path.display()
                )
            });
        }
    };
    check_codex_wal_growth_within_limit(cur_len, required_bytes, write_class, context_label)
}

#[allow(clippy::too_many_arguments)]
fn append_codex_quarantine_phase_wal_with_class(
    codex_home: &Path,
    id: &str,
    target: &Path,
    q_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    is_secondary: bool,
    phase: crate::brain::archive::QuarantineDetachPhase,
    write_class: CodexWalWriteClass,
) -> Result<()> {
    append_codex_quarantine_phase_wal_with_class_and_extra(
        codex_home,
        id,
        target,
        q_path,
        expected_dev_ino,
        expected_sha256,
        is_secondary,
        phase,
        write_class,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn append_codex_quarantine_phase_wal_with_class_and_extra(
    codex_home: &Path,
    id: &str,
    target: &Path,
    q_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    is_secondary: bool,
    phase: crate::brain::archive::QuarantineDetachPhase,
    write_class: CodexWalWriteClass,
    extra_intervening_reserve: u64,
) -> Result<()> {
    let target_s = target.display().to_string();
    let q_s = q_path.display().to_string();
    let outcome_line_len = |state: crate::brain::archive::QuarantineDetachState,
                            det_id: Option<(u64, u64)>|
     -> Result<u64> {
        let len = serde_json::to_vec(&CodexCompWalLine {
            thread_id: Some(id.to_string()),
            backup_dev_ino: None,
            record: CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_s.clone(),
                quarantine_path: q_s.clone(),
                expected_dev_ino,
                state,
                detached_dev_ino: det_id,
            },
        })?
        .len() as u64
            + 1;
        Ok(len)
    };
    // R37 P0-06: Preflight exact byte headroom for the ENTIRE remaining mandatory quarantine
    // transition (through terminal `Disposed`!) strictly BEFORE mutating the filesystem or
    // persisting an irreversible `Unlinking` transition on an irreducible near-cap WAL!
    let (rec, extra_reserve) = match phase {
        crate::brain::archive::QuarantineDetachPhase::BeforeDetach => {
            let det_len = outcome_line_len(
                crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                Some((u64::MAX, u64::MAX)),
            )?;
            let pre_len = outcome_line_len(
                crate::brain::archive::QuarantineDetachState::Unlinking,
                Some((u64::MAX, u64::MAX)),
            )?;
            let disp_len =
                outcome_line_len(crate::brain::archive::QuarantineDetachState::Disposed, None)?;
            let r = if is_secondary {
                CodexCompWalRecord::SecondaryDetach {
                    target_path: target_s,
                    quarantine_path: q_s,
                    expected_dev_ino,
                    expected_sha256: expected_sha256.to_string(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                }
            } else {
                CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_s,
                    quarantine_path: q_s,
                    expected_dev_ino,
                    expected_sha256: expected_sha256.to_string(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                }
            };
            (
                r,
                det_len
                    .saturating_add(pre_len)
                    .saturating_add(disp_len)
                    .saturating_add(extra_intervening_reserve),
            )
        }
        crate::brain::archive::QuarantineDetachPhase::DetachSucceeded { detached_dev_ino } => {
            let pre_len = outcome_line_len(
                crate::brain::archive::QuarantineDetachState::Unlinking,
                Some(detached_dev_ino),
            )?;
            let disp_len =
                outcome_line_len(crate::brain::archive::QuarantineDetachState::Disposed, None)?;
            let r = CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_s,
                quarantine_path: q_s,
                expected_dev_ino,
                state: crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                detached_dev_ino: Some(detached_dev_ino),
            };
            (
                r,
                pre_len
                    .saturating_add(disp_len)
                    .saturating_add(extra_intervening_reserve),
            )
        }
        crate::brain::archive::QuarantineDetachPhase::PreUnlink { detached_dev_ino } => {
            let disp_len =
                outcome_line_len(crate::brain::archive::QuarantineDetachState::Disposed, None)?;
            let r = CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_s,
                quarantine_path: q_s,
                expected_dev_ino,
                state: crate::brain::archive::QuarantineDetachState::Unlinking,
                detached_dev_ino: Some(detached_dev_ino),
            };
            (r, disp_len)
        }
        crate::brain::archive::QuarantineDetachPhase::DetachFailed => (
            CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_s,
                quarantine_path: q_s,
                expected_dev_ino,
                state: crate::brain::archive::QuarantineDetachState::Failed,
                detached_dev_ino: None,
            },
            0,
        ),
        crate::brain::archive::QuarantineDetachPhase::Disposed => (
            CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_s,
                quarantine_path: q_s,
                expected_dev_ino,
                state: crate::brain::archive::QuarantineDetachState::Disposed,
                detached_dev_ino: None,
            },
            0,
        ),
    };
    append_codex_comp_wal_for_thread_with_class_and_reserve(
        codex_home,
        id,
        None,
        &rec,
        write_class,
        extra_reserve,
    )
}

#[cfg(all(test, unix))]
fn append_codex_comp_wal_for_thread(
    codex_home: &Path,
    id: &str,
    rec: &CodexCompWalRecord,
) -> Result<()> {
    let backup_dev_ino = match rec {
        CodexCompWalRecord::Swap {
            backup_path: Some(bp),
            ..
        } => crate::brain::archive::stat_dev_ino_no_follow(Path::new(bp)),
        _ => None,
    };
    append_codex_comp_wal_for_thread_with_backup_id(codex_home, id, backup_dev_ino, rec)
}

/// Check whether `bp_path` refers to a valid per-thread preimage backup inside
/// `codex_home/thread-writer-locks/` (`R19` #6, `R21` §6.1, `R22` §3.2):
/// - Legacy Round-17 records (`allow_unique_suffix == false`) ONLY accept the exact deterministic
///   `.constant-comp-preimage-<stem>.bak` filename so thread `x` can NEVER claim ownership proof
///   from a Round-17 backup belonging to thread `x-<uuid>`!
/// - Thread-bound v2 records (`allow_unique_suffix == true`) accept both `.bak` and per-attempt
///   unique `.constant-comp-preimage-<stem>-<uuid>.bak`.
fn is_valid_codex_comp_backup_path_for_thread(
    bp_path: &Path,
    codex_home: &Path,
    id: &str,
    allow_unique_suffix: bool,
) -> bool {
    if bp_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let Some(fname) = bp_path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let stem = codex_thread_safe_stem(id);
    let legacy_name = format!(".constant-comp-preimage-{stem}.bak");
    let unique_prefix = format!(".constant-comp-preimage-{stem}-");
    let name_ok = fname == legacy_name
        || (allow_unique_suffix
            && fname
                .strip_prefix(&unique_prefix)
                .and_then(|rest| rest.strip_suffix(".bak"))
                .is_some_and(|u| Uuid::parse_str(u).is_ok()));
    if !name_ok {
        return false;
    }
    let locks_dir = codex_home.join("thread-writer-locks");
    bp_path.parent() == Some(locks_dir.as_path())
        || bp_path
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .is_some_and(|cp| fs::canonicalize(&locks_dir).ok().is_some_and(|cl| cp == cl))
}

/// Extract a trailing valid UUID from a native Codex rollout filename `rollout-*-<uuid>.jsonl`
/// OR its private swap/quarantine sibling (`.rollout-*-<uuid>.jsonl.swap-*` / `.quarantine-*` /
/// `.rm-*`) safely without slicing across non-ASCII UTF-8 character boundaries (`R19`–`R21`).
fn extract_codex_rollout_filename_uuid(target_path: &str) -> Option<&str> {
    let fname = Path::new(target_path).file_name().and_then(|n| n.to_str())?;
    let base = if let Some(stripped) = fname.strip_prefix('.') {
        // Handle private sibling targets logged by legacy Round-17 `QuarantineUnlink` records!
        if let Some(pos) = stripped.find(".jsonl.") {
            &stripped[..pos + ".jsonl".len()]
        } else {
            stripped
        }
    } else {
        fname
    };
    let stem_no_ext = base.strip_suffix(".jsonl")?;
    if !stem_no_ext.starts_with("rollout-") || stem_no_ext.len() <= 37 {
        return None;
    }
    let tail_start = stem_no_ext.len() - 36;
    if !stem_no_ext.is_char_boundary(tail_start) || stem_no_ext.as_bytes()[tail_start - 1] != b'-'
    {
        return None;
    }
    let tail = &stem_no_ext[tail_start..];
    Uuid::parse_str(tail).ok().map(|_| tail)
}

/// Verify that a parsed Codex compensation WAL line is strictly bound to the locked thread `id`
/// and confined to `codex_home` (`R18`–`R21` Finding #6 & §3.2):
/// - For v2 records (`thread_id: Some(rec_tid)`): `rec_tid` MUST match `id`.
/// - For legacy Round-17 bare records (`thread_id: None`, `allow_legacy_self_bound == true`):
///   EVERY line MUST affirmatively prove ownership by `id` via at least one independent proof:
///   (a) native rollout UUID in `target_path` (or private `.rollout-*-<uuid>.jsonl.swap-*`),
///   (b) `Swap.backup_path` matching `id`'s `.constant-comp-preimage-<stem>.bak` (with no
///   conflicting UUID), OR
///   (c) `QuarantineUnlink.target_path` matching an already-thread-proven `Swap.swap_path` in the
///   same WAL (covering truncated `short_sibling_prefix` private swap cleanup records!).
fn validate_codex_comp_wal_line_binding(
    codex_home: &Path,
    id: &str,
    line: &CodexCompWalLine,
    wal_path: &Path,
    allow_legacy_self_bound: bool,
    proven_swap_paths: &std::collections::BTreeSet<String>,
) -> Result<()> {
    let expected_stem = codex_thread_safe_stem(id);
    let legacy_line = match line.thread_id.as_deref() {
        Some(rec_tid) => {
            if codex_thread_safe_stem(rec_tid) != expected_stem {
                bail!(
                    "Codex compensation WAL {} record is bound to thread `{rec_tid}`, not locked thread `{id}`; refusing cross-thread replay (R18 Finding #6)",
                    wal_path.display()
                );
            }
            false
        }
        None => {
            if !allow_legacy_self_bound {
                bail!(
                    "Codex compensation WAL {} contains record missing `thread_id` binding for `{id}`; refusing to replay under wrong lock (R18/R21 Finding #6)",
                    wal_path.display()
                );
            }
            true
        }
    };
    let canon_home = fs::canonicalize(codex_home).unwrap_or_else(|_| codex_home.to_path_buf());
    let check_contained_under_codex_home = |raw_path: &str, label: &str| -> Result<()> {
        if raw_path.is_empty() {
            return Ok(());
        }
        let p = Path::new(raw_path);
        // R19 Blocker #6: Reject ANY `..` parent traversal component BEFORE walking ancestors!
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!(
                "Codex compensation WAL {} {label} `{raw_path}` contains `..` traversal component (R19 Blocker #6)",
                wal_path.display()
            );
        }
        let mut anc = p.parent();
        let mut resolved_anc = None;
        while let Some(dir) = anc {
            if let Ok(c) = fs::canonicalize(dir) {
                resolved_anc = Some(c);
                break;
            }
            anc = dir.parent();
        }
        let Some(c_anc) = resolved_anc else {
            bail!(
                "Codex compensation WAL {} {label} `{raw_path}` has no resolvable ancestor under {} (R18 Finding #6)",
                wal_path.display(),
                codex_home.display()
            );
        };
        if !c_anc.starts_with(&canon_home) {
            bail!(
                "Codex compensation WAL {} {label} `{raw_path}` escapes Codex home {} (R18 Finding #6)",
                wal_path.display(),
                codex_home.display()
            );
        }
        Ok(())
    };
    let check_rollout_uuid = |target_path: &str, has_other_proof: bool| -> Result<()> {
        match extract_codex_rollout_filename_uuid(target_path) {
            Some(tail) if codex_thread_safe_stem(tail) != expected_stem => {
                bail!(
                    "Codex compensation WAL {} targets rollout UUID `{tail}` which does not match locked thread `{id}` (R18 Finding #6)",
                    wal_path.display()
                );
            }
            Some(_) => Ok(()),
            None if legacy_line && !has_other_proof => {
                bail!(
                    "legacy Round-17 Codex compensation WAL {} lacks `thread_id` and target `{target_path}` has no independent ownership proof for thread `{id}`; refusing unverified replay (R21 §3.2)",
                    wal_path.display()
                );
            }
            None => Ok(()),
        }
    };
    match &line.record {
        CodexCompWalRecord::Swap {
            target_path,
            swap_path,
            backup_path,
            replacement_sha256,
            expected_displaced_sha256,
            ..
        } => {
            if !crate::brain::archive::is_hex_sha256(replacement_sha256)
                || !crate::brain::archive::is_hex_sha256(expected_displaced_sha256)
            {
                bail!(
                    "Codex compensation WAL {} contains malformed SHA-256 digest on Swap record for `{id}` (R34 P1-04)",
                    wal_path.display()
                );
            }
            check_contained_under_codex_home(target_path, "target_path")?;
            check_contained_under_codex_home(swap_path, "swap_path")?;
            let backup_proves_thread = if let Some(bp) = backup_path {
                if !is_valid_codex_comp_backup_path_for_thread(
                    Path::new(bp),
                    codex_home,
                    id,
                    !legacy_line,
                ) {
                    bail!(
                        "Codex compensation WAL {} references unexpected backup_path `{bp}` for thread `{id}`; refusing unverified cleanup (R18/R22 Finding #6)",
                        wal_path.display()
                    );
                }
                true
            } else {
                false
            };
            check_rollout_uuid(target_path, backup_proves_thread)?;
        }
        CodexCompWalRecord::CreateOnlyStaging {
            target_path,
            staging_path: swap_path,
            backup_path,
            replacement_sha256,
            expected_displaced_sha256,
            ..
        } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains CreateOnlyStaging record missing `thread_id` binding for `{id}`",
                    wal_path.display()
                );
            }
            if !crate::brain::archive::is_hex_sha256(replacement_sha256)
                || !crate::brain::archive::is_hex_sha256(expected_displaced_sha256)
            {
                bail!(
                    "Codex compensation WAL {} contains malformed SHA-256 digest on CreateOnlyStaging record for `{id}` (R34 P1-04 / R35 P1-02)",
                    wal_path.display()
                );
            }
            check_contained_under_codex_home(target_path, "target_path")?;
            check_contained_under_codex_home(swap_path, "swap_path")?;
            let backup_proves_thread = if let Some(bp) = backup_path {
                if !is_valid_codex_comp_backup_path_for_thread(
                    Path::new(bp),
                    codex_home,
                    id,
                    !legacy_line,
                ) {
                    bail!(
                        "Codex compensation WAL {} references unexpected backup_path `{bp}` for thread `{id}`; refusing unverified cleanup (R18/R22 Finding #6)",
                        wal_path.display()
                    );
                }
                true
            } else {
                false
            };
            check_rollout_uuid(target_path, backup_proves_thread)?;
        }
        CodexCompWalRecord::QuarantineUnlink {
            target_path,
            quarantine_path,
            expected_sha256,
            ..
        }
        | CodexCompWalRecord::SecondaryDetach {
            target_path,
            quarantine_path,
            expected_sha256,
            ..
        } => {
            if !crate::brain::archive::is_hex_sha256(expected_sha256) {
                bail!(
                    "Codex compensation WAL {} contains malformed expected_sha256 `{expected_sha256}` on quarantine intent for `{id}` (R33 P1-02)",
                    wal_path.display()
                );
            }
            check_contained_under_codex_home(target_path, "target_path")?;
            check_contained_under_codex_home(quarantine_path, "quarantine_path")?;
            if !quarantine_path.is_empty() {
                crate::brain::archive::validate_quarantine_same_parent(
                    Path::new(target_path),
                    Path::new(quarantine_path),
                )
                .with_context(|| {
                    format!(
                        "Codex compensation WAL {} has invalid quarantine path relationship for `{id}`",
                        wal_path.display()
                    )
                })?;
            }
            let swap_or_target_proves_thread = proven_swap_paths.contains(target_path);
            check_rollout_uuid(target_path, swap_or_target_proves_thread)?;
        }
        CodexCompWalRecord::QuarantineDetachOutcome {
            target_path,
            quarantine_path,
            expected_dev_ino,
            state,
            detached_dev_ino,
        } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains QuarantineDetachOutcome record missing `thread_id` binding for `{id}`",
                    wal_path.display()
                );
            }
            if quarantine_path.is_empty() {
                bail!(
                    "Codex compensation WAL {} contains QuarantineDetachOutcome with empty `quarantine_path` for `{id}` (R32 P1-02)",
                    wal_path.display()
                );
            }
            check_contained_under_codex_home(target_path, "target_path")?;
            check_contained_under_codex_home(quarantine_path, "quarantine_path")?;
            crate::brain::archive::validate_quarantine_same_parent(
                Path::new(target_path),
                Path::new(quarantine_path),
            )
            .with_context(|| {
                format!(
                    "Codex compensation WAL {} QuarantineDetachOutcome has invalid quarantine path relationship for `{id}`",
                    wal_path.display()
                )
            })?;
            crate::brain::archive::validate_quarantine_state_fields(
                Some(*state),
                *detached_dev_ino,
                Some(*expected_dev_ino),
                &format!(
                    "Codex compensation WAL {} QuarantineDetachOutcome for `{id}`",
                    wal_path.display()
                ),
            )?;
            let swap_or_target_proves_thread = proven_swap_paths.contains(target_path);
            check_rollout_uuid(target_path, swap_or_target_proves_thread)?;
        }
        CodexCompWalRecord::LegacyQuarantineDetachOutcome {
            target_path,
            quarantine_path,
            ..
        } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains legacy QuarantineDetachOutcome record missing `thread_id` binding for `{id}` (R32 P1-04)",
                    wal_path.display()
                );
            }
            if quarantine_path.is_empty() {
                bail!(
                    "Codex compensation WAL {} contains legacy QuarantineDetachOutcome with empty `quarantine_path` for `{id}` (R32 P1-02 / P1-04)",
                    wal_path.display()
                );
            }
            check_contained_under_codex_home(target_path, "target_path")?;
            check_contained_under_codex_home(quarantine_path, "quarantine_path")?;
            crate::brain::archive::validate_quarantine_same_parent(
                Path::new(target_path),
                Path::new(quarantine_path),
            )
            .with_context(|| {
                format!(
                    "Codex compensation WAL {} legacy QuarantineDetachOutcome has invalid quarantine path relationship for `{id}`",
                    wal_path.display()
                )
            })?;
            let swap_or_target_proves_thread = proven_swap_paths.contains(target_path);
            check_rollout_uuid(target_path, swap_or_target_proves_thread)?;
        }
        CodexCompWalRecord::ExchangeDisplacedObserved {
            target_path,
            swap_path,
            ..
        }
        | CodexCompWalRecord::ExchangeDisplacedVerified {
            target_path,
            swap_path,
            ..
        } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains exchange disposition record missing `thread_id` binding for `{id}`",
                    wal_path.display()
                );
            }
            check_contained_under_codex_home(target_path, "target_path")?;
            check_contained_under_codex_home(swap_path, "swap_path")?;
            let swap_or_target_proves_thread = proven_swap_paths.contains(target_path);
            check_rollout_uuid(target_path, swap_or_target_proves_thread)?;
        }
        CodexCompWalRecord::Committed { .. } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains Committed record missing `thread_id` binding for `{id}`",
                    wal_path.display()
                );
            }
        }
        CodexCompWalRecord::CompactionStaging {
            target_wal_sha256, ..
        } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains CompactionStaging header missing `thread_id` binding for `{id}` (R38 P0-05)",
                    wal_path.display()
                );
            }
            if !crate::brain::archive::is_hex_sha256(target_wal_sha256) {
                bail!(
                    "Codex compensation WAL {} contains CompactionStaging header with invalid `target_wal_sha256` for `{id}` (R38 P0-05)",
                    wal_path.display()
                );
            }
        }
        CodexCompWalRecord::Compacted {
            wal_sha256,
            replaced_wal_sha256,
            ..
        } => {
            if legacy_line {
                bail!(
                    "Codex compensation WAL {} contains Compacted seal missing `thread_id` binding for `{id}` (R36 P0-04)",
                    wal_path.display()
                );
            }
            if !crate::brain::archive::is_hex_sha256(wal_sha256) {
                bail!(
                    "Codex compensation WAL {} contains Compacted seal with invalid `wal_sha256` for `{id}` (R36 P0-04)",
                    wal_path.display()
                );
            }
            if let Some(prev_sha) = replaced_wal_sha256
                && !crate::brain::archive::is_hex_sha256(prev_sha)
            {
                bail!(
                    "Codex compensation WAL {} contains Compacted seal with invalid `replaced_wal_sha256` for `{id}` (R37 P0-05)",
                    wal_path.display()
                );
            }
        }
    }
    Ok(())
}

type CodexQuarantineStateMap = std::collections::HashMap<
    String,
    (
        Option<crate::brain::archive::QuarantineDetachState>,
        Option<(u64, u64)>,
    ),
>;

type CodexCompactionReplacedWal = (Option<String>, Option<(u64, u64)>);

#[derive(Debug)]
struct ParsedCodexCompWal {
    lines: Vec<CodexCompWalLine>,
    sha256: String,
    dev_ino: Option<(u64, u64)>,
    /// True ONLY when the FINAL record in the WAL is a valid `CodexCompWalRecord::Committed { wal_sha256 }`
    /// whose `wal_sha256` matches the exact SHA-256 of all preceding bytes (`R22` §2.1)!
    is_committed: bool,
    /// True ONLY when the FINAL newline-terminated record in the file is a valid
    /// `CodexCompWalRecord::Compacted { wal_sha256, .. }` matching the exact SHA-256 of all
    /// preceding bytes with zero torn-tail repair (`R36` P0-04)!
    is_compaction_sealed: bool,
    /// Authenticated predecessor `(replaced_wal_sha256, replaced_wal_dev_ino)` from the latest
    /// valid `Compacted` seal in this WAL (`R37` P0-05), used to authenticate a displaced
    /// predecessor at `.compact` without ever discarding an independent replacement WAL!
    #[cfg_attr(not(unix), allow(dead_code))]
    compaction_replaced_wal: Option<CodexCompactionReplacedWal>,
    /// Present ONLY when a non-newline-terminated trailing fragment followed `>= 1` valid
    /// newline-terminated preceding records (e.g., power loss mid-`Committed` append — `R22` §2.1):
    /// holds the exact valid prefix bytes to rewrite before re-running verification!
    torn_tail_repaired: Option<Vec<u8>>,
    /// Validated per-`quarantine_path` detach lifecycle state + pinned `detached_dev_ino`
    /// (`R32` P0-01 & P1-02), computed strictly after rejecting orphan outcomes, cross-parent
    /// paths, conflicting duplicate intents, and illegal state transitions!
    quarantine_states: CodexQuarantineStateMap,
    /// Per-`quarantine_path` conservative `pre_unlink_guarded` bit (`R35` P0-03): `true` ONLY when
    /// EVERY matching intent record for that normalized quarantine path declared
    /// `pre_unlink_guarded: true`!
    quarantine_pre_unlink_guarded: std::collections::HashMap<String, bool>,
}

/// Validate and resolve the complete quarantine detach state machine across all parsed Codex WAL
/// lines (`R32` P0-01 & P1-02 / `R35` P0-03):
/// - Rejects conflicting duplicate `quarantine_path` intents,
/// - Rejects orphan `QuarantineDetachOutcome` records lacking a matching prior intent,
/// - Rejects mismatched `(target_path, expected_dev_ino)` bindings on outcomes,
/// - Enforces strict forward transitions via `apply_quarantine_state_transition`.
fn resolve_codex_quarantine_states(
    lines: &[CodexCompWalLine],
    wal_path: &Path,
) -> Result<(CodexQuarantineStateMap, std::collections::HashMap<String, bool>)> {
    type CodexQuarantineIntentMeta<'a> = (bool, String, (u64, u64), &'a str);
    let mut intents: std::collections::HashMap<String, CodexQuarantineIntentMeta<'_>> =
        std::collections::HashMap::new();
    let mut states: CodexQuarantineStateMap = std::collections::HashMap::new();
    let mut guarded_map: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    for line in lines {
        match &line.record {
            CodexCompWalRecord::QuarantineUnlink {
                target_path,
                quarantine_path,
                expected_dev_ino,
                expected_sha256,
                pre_unlink_guarded,
                strict_pre_unlink_fenced,
            } => {
                if quarantine_path.is_empty() {
                    continue;
                }
                let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    quarantine_path,
                ))?;
                let norm_t = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    target_path,
                ))?;
                let meta = (false, norm_t, *expected_dev_ino, expected_sha256.as_str());
                let eff_guarded = *pre_unlink_guarded && *strict_pre_unlink_fenced;
                if let Some(prev) = intents.get(&norm_q) {
                    if *prev != meta {
                        bail!(
                            "Codex compensation WAL {} contains conflicting duplicate quarantine_path {} (normalized {}; R32 P1-02)",
                            wal_path.display(),
                            quarantine_path,
                            norm_q
                        );
                    }
                    if let Some(g) = guarded_map.get_mut(&norm_q) {
                        *g &= eff_guarded;
                    }
                } else {
                    intents.insert(norm_q.clone(), meta);
                    states.entry(norm_q.clone()).or_insert((None, None));
                    guarded_map.insert(norm_q, eff_guarded);
                }
            }
            CodexCompWalRecord::SecondaryDetach {
                target_path,
                quarantine_path,
                expected_dev_ino,
                expected_sha256,
                pre_unlink_guarded,
                strict_pre_unlink_fenced,
            } => {
                if quarantine_path.is_empty() {
                    continue;
                }
                let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    quarantine_path,
                ))?;
                let norm_t = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    target_path,
                ))?;
                let meta = (true, norm_t, *expected_dev_ino, expected_sha256.as_str());
                let eff_guarded = *pre_unlink_guarded && *strict_pre_unlink_fenced;
                if let Some(prev) = intents.get(&norm_q) {
                    if *prev != meta {
                        bail!(
                            "Codex compensation WAL {} contains conflicting duplicate quarantine_path {} (normalized {}; R32 P1-02)",
                            wal_path.display(),
                            quarantine_path,
                            norm_q
                        );
                    }
                    if let Some(g) = guarded_map.get_mut(&norm_q) {
                        *g &= eff_guarded;
                    }
                } else {
                    intents.insert(norm_q.clone(), meta);
                    states.entry(norm_q.clone()).or_insert((None, None));
                    guarded_map.insert(norm_q, eff_guarded);
                }
            }
            CodexCompWalRecord::QuarantineDetachOutcome {
                target_path,
                quarantine_path,
                expected_dev_ino,
                state,
                detached_dev_ino,
            } => {
                let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    quarantine_path,
                ))?;
                let norm_t = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    target_path,
                ))?;
                let Some((_, exp_target, exp_id, _)) = intents.get(&norm_q) else {
                    bail!(
                        "Codex compensation WAL {} contains orphan QuarantineDetachOutcome for {} without prior QuarantineUnlink/SecondaryDetach intent (R32 P1-02)",
                        wal_path.display(),
                        quarantine_path
                    );
                };
                if *exp_target != norm_t || *exp_id != *expected_dev_ino {
                    bail!(
                        "Codex compensation WAL {} QuarantineDetachOutcome for {} contradicts prior intent binding (expected target={} id={:?}, got target={} id={:?}; R32 P1-02)",
                        wal_path.display(),
                        quarantine_path,
                        exp_target,
                        exp_id,
                        target_path,
                        expected_dev_ino
                    );
                }
                let entry = states.entry(norm_q).or_insert((None, None));
                let (new_s, new_id) = crate::brain::archive::apply_quarantine_state_transition(
                    entry.0,
                    entry.1,
                    *state,
                    *detached_dev_ino,
                    Some(*exp_id),
                    &format!(
                        "Codex compensation WAL {} quarantine {}",
                        wal_path.display(),
                        quarantine_path
                    ),
                )?;
                *entry = (Some(new_s), new_id);
            }
            CodexCompWalRecord::LegacyQuarantineDetachOutcome {
                target_path,
                quarantine_path,
                detached,
            } => {
                let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    quarantine_path,
                ))?;
                let norm_t = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    target_path,
                ))?;
                let Some((_, exp_target, exp_id, _)) = intents.get(&norm_q) else {
                    bail!(
                        "Codex compensation WAL {} contains orphan legacy QuarantineDetachOutcome for {} without prior intent (R32 P1-02 / P1-04)",
                        wal_path.display(),
                        quarantine_path
                    );
                };
                if *exp_target != norm_t {
                    bail!(
                        "Codex compensation WAL {} legacy QuarantineDetachOutcome for {} contradicts prior target binding (expected {}, got {}; R32 P1-02 / P1-04)",
                        wal_path.display(),
                        quarantine_path,
                        exp_target,
                        target_path
                    );
                }
                let next_state = if *detached {
                    crate::brain::archive::QuarantineDetachState::LegacyDetachedUnpinned
                } else {
                    crate::brain::archive::QuarantineDetachState::LegacyDetachFailed
                };
                let entry = states.entry(norm_q).or_insert((None, None));
                let (new_s, new_id) = crate::brain::archive::apply_quarantine_state_transition(
                    entry.0,
                    entry.1,
                    next_state,
                    None,
                    Some(*exp_id),
                    &format!(
                        "Codex compensation WAL {} legacy quarantine {}",
                        wal_path.display(),
                        quarantine_path
                    ),
                )?;
                *entry = (Some(new_s), new_id);
            }
            _ => {}
        }
    }
    Ok((states, guarded_map))
}

struct CodexBackupCleanup {
    path: PathBuf,
    dev_ino: Option<(u64, u64)>,
    sha256: String,
    /// ONLY backups with an explicit creation-time `backup_dev_ino: Some(orig_id)` are authorized
    /// for automatic deletion (`R21`/`R22` §2.2 & §4) — un-pinned backups (legacy Unix OR non-Unix
    /// without OS file-index pins) are preserved untouched and never block future reuse because
    /// new compensations use unique per-attempt backup names!
    authorized_for_unlink: bool,
}

/// Read, hash, parse, and thread-bind-validate the COMPLETE current Codex compensation WAL on disk
/// (`R14` Blocker #1, `R18` Finding #4 & #6, `R22`/`R23` §2.1 & §3.2) from ONE open descriptor on
/// Unix so `(st_dev, st_ino)` and raw bytes come from the exact same inode without TOCTOU!
fn read_and_validate_codex_comp_wal(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
) -> Result<ParsedCodexCompWal> {
    const MAX_WAL_BYTES: usize = MAX_CODEX_COMP_WAL_BYTES;
    #[cfg(unix)]
    let (wal_dev_ino, raw) = {
        use std::ffi::CString;
        use std::io::Read as _;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let parent = wal_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = wal_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid WAL filename {}", wal_path.display()))?;
        let dir_fd = crate::brain::archive::open_dir_fd_contained(parent, None, false)?;
        let wal_c = CString::new(fname.as_bytes())?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to open Codex compensation WAL {}", wal_path.display())
            });
        }
        let f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to fstat Codex compensation WAL {}", wal_path.display())
            });
        }
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing non-regular Codex compensation WAL {}",
                wal_path.display()
            );
        }
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && st.st_uid != euid {
            bail!(
                "refusing foreign-owned Codex compensation WAL {} (owner uid {} != euid {}; R24 §4.3)",
                wal_path.display(),
                st.st_uid,
                euid
            );
        }
        #[allow(clippy::unnecessary_cast)]
        if (st.st_size as u64) > MAX_WAL_BYTES as u64 {
            bail!(
                "Codex compensation WAL {} exceeds {} bytes",
                wal_path.display(),
                MAX_WAL_BYTES
            );
        }
        let mut buf = Vec::new();
        f.take((MAX_WAL_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .with_context(|| {
                format!("failed to read Codex compensation WAL {}", wal_path.display())
            })?;
        if buf.len() > MAX_WAL_BYTES {
            bail!(
                "Codex compensation WAL {} exceeds {} bytes while reading",
                wal_path.display(),
                MAX_WAL_BYTES
            );
        }
        #[allow(clippy::unnecessary_cast)]
        (Some((st.st_dev as u64, st.st_ino as u64)), buf)
    };
    #[cfg(not(unix))]
    let (wal_dev_ino, raw) = (
        None,
        crate::brain::archive::read_regular_bounded_no_follow(wal_path, MAX_WAL_BYTES as u64)?,
    );
    parse_and_validate_codex_comp_wal_bytes(codex_home, id, wal_path, wal_dev_ino, &raw)
}

/// Pure in-memory Codex compensation WAL parser & validator (`R38` P0-05): validates already-read
/// bytes without performing secondary filesystem opens, so restart authentication never conflates
/// transient I/O errors with corrupt staging!
fn parse_and_validate_codex_comp_wal_bytes(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
    wal_dev_ino: Option<(u64, u64)>,
    raw: &[u8],
) -> Result<ParsedCodexCompWal> {
    let wal_sha = sha256::hex_bytes(raw);
    let ends_with_nl = raw.ends_with(b"\n");
    let raw_chunks: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    let last_idx = raw_chunks.len().saturating_sub(1);
    let mut parsed_raw: Vec<(CodexCompWalLine, usize, usize)> = Vec::new();
    let mut offset = 0usize;
    let mut torn_tail_prefix_end: Option<usize> = None;
    let mut needs_trailing_newline = false;
    for (line_no, chunk) in raw_chunks.iter().enumerate() {
        let chunk_start = offset;
        offset = offset.saturating_add(chunk.len());
        if line_no < last_idx {
            offset = offset.saturating_add(1); // '\n'
        }
        let chunk_end = offset;
        let prev_is_committed = parsed_raw
            .last()
            .is_some_and(|(l, _, _)| matches!(l.record, CodexCompWalRecord::Committed { .. }));
        if chunk.iter().all(|b| b.is_ascii_whitespace()) {
            // R24 §4.2: ONLY allow the empty split tail immediately after a final `\n`; ANY
            // extra blank line or trailing whitespace bytes after a `Committed` marker MUST fail!
            if prev_is_committed && !(ends_with_nl && line_no == last_idx && chunk.is_empty()) {
                bail!(
                    "Codex compensation WAL {} contains trailing whitespace/bytes after Committed marker at line {}; refusing unverified WAL (R24 §4.2)",
                    wal_path.display(),
                    line_no + 1
                );
            }
            continue;
        }
        let is_unterminated_tail = !ends_with_nl && line_no == last_idx;
        let line_str = match std::str::from_utf8(chunk) {
            Ok(s) => s.trim(),
            Err(e) => {
                if is_unterminated_tail && !parsed_raw.is_empty() && !prev_is_committed {
                    torn_tail_prefix_end = Some(chunk_start);
                    break;
                }
                bail!(
                    "Codex compensation WAL {} contains non-UTF-8 record at line {}: {e}; refusing to retire WAL (R14 Blocker #1)",
                    wal_path.display(),
                    line_no + 1
                );
            }
        };
        match serde_json::from_str::<CodexCompWalLine>(line_str) {
            Ok(parsed) => {
                if matches!(
                    parsed.record,
                    CodexCompWalRecord::Committed { .. } | CodexCompWalRecord::Compacted { .. }
                ) && *chunk != line_str.as_bytes()
                {
                    // R25 §4.2 / R36 P0-04: Reject any leading or same-line trailing whitespace
                    // before `\n` on a `Committed` or `Compacted` marker!
                    bail!(
                        "Codex compensation WAL {} Committed/Compacted marker at line {} contains unverified leading/trailing whitespace (R25 §4.2 / R36 P0-04)",
                        wal_path.display(),
                        line_no + 1
                    );
                }
                if is_unterminated_tail {
                    if matches!(
                        parsed.record,
                        CodexCompWalRecord::Committed { .. } | CodexCompWalRecord::Compacted { .. }
                    ) {
                        // R23 §2.1 Failure B / R36 P0-04: An unterminated `Committed` or
                        // `Compacted` line — EVEN if syntactically complete JSON missing `\n` —
                        // MUST NEVER be retained or promoted into an authoritative marker!
                        if !parsed_raw.is_empty() && !prev_is_committed {
                            torn_tail_prefix_end = Some(chunk_start);
                            break;
                        }
                        bail!(
                            "Codex compensation WAL {} contains unterminated bare/duplicate Committed/Compacted marker at line {}; refusing unverified marker (R23 §2.1 / R36 P0-04)",
                            wal_path.display(),
                            line_no + 1
                        );
                    }
                    // R23 §2.1 Failure B: A valid non-`Committed` record (including a valid 1st
                    // `Swap` line!) missing its trailing `\n` is retained and cleanly terminated
                    // in-place on the pinned FD after thread-binding validation passes!
                    needs_trailing_newline = true;
                }
                parsed_raw.push((parsed, chunk_start, chunk_end));
            }
            Err(e) => {
                if is_unterminated_tail && !parsed_raw.is_empty() && !prev_is_committed {
                    torn_tail_prefix_end = Some(chunk_start);
                    break;
                }
                bail!(
                    "Codex compensation WAL {} contains malformed/torn record at line {}: {e}; refusing to retire WAL (R14 Blocker #1)",
                    wal_path.display(),
                    line_no + 1
                );
            }
        }
    }
    if parsed_raw.is_empty() {
        bail!(
            "Codex compensation WAL {} contains zero parseable records; refusing to delete unverified WAL (R14 Blocker #1)",
            wal_path.display()
        );
    }

    let has_any_legacy = parsed_raw.iter().any(|(l, _, _)| l.thread_id.is_none());
    let expected_stem = codex_thread_safe_stem(id);
    // R21/R22 §3.2: First pass collects BOTH `swap_path` AND `target_path` from every `Swap`
    // record in this WAL that affirmatively proves ownership of thread `id` (via v2 `thread_id`,
    // matching rollout UUID, or legacy-exact `backup_path`), so BOTH private-swap AND custom-rollout
    // fallback `QuarantineUnlink`/`SecondaryDetach` records from Round 17 recover automatically!
    let mut proven_paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (parsed, _, _) in &parsed_raw {
        if let CodexCompWalRecord::Swap {
            target_path,
            swap_path,
            backup_path,
            ..
        }
        | CodexCompWalRecord::CreateOnlyStaging {
            target_path,
            staging_path: swap_path,
            backup_path,
            ..
        } = &parsed.record
        {
            let is_legacy_rec = parsed.thread_id.is_none();
            let tid_ok = parsed
                .thread_id
                .as_deref()
                .is_some_and(|t| codex_thread_safe_stem(t) == expected_stem);
            let uuid_ok = extract_codex_rollout_filename_uuid(target_path)
                .is_some_and(|u| codex_thread_safe_stem(u) == expected_stem);
            let bak_ok = backup_path.as_deref().is_some_and(|bp| {
                is_valid_codex_comp_backup_path_for_thread(
                    Path::new(bp),
                    codex_home,
                    id,
                    !is_legacy_rec,
                )
            });
            let no_uuid_conflict = extract_codex_rollout_filename_uuid(target_path)
                .is_none_or(|u| codex_thread_safe_stem(u) == expected_stem);
            if no_uuid_conflict && (tid_ok || uuid_ok || bak_ok) {
                if !swap_path.is_empty() {
                    proven_paths.insert(swap_path.clone());
                }
                if !target_path.is_empty() {
                    proven_paths.insert(target_path.clone());
                }
            }
        }
    }
    for (parsed, _, _) in &parsed_raw {
        validate_codex_comp_wal_line_binding(
            codex_home,
            id,
            parsed,
            wal_path,
            has_any_legacy,
            &proven_paths,
        )?;
    }

    // R22/R23/R24 §2.1 & §4.2: `Committed` is ONLY valid as the FINAL physical record in the WAL!
    // - Requires `idx > 0` (at least one preceding substantive record — leading whitespace alone
    //   NEVER qualifies!) AND `*line_end == raw.len()` (ZERO trailing whitespace/bytes!).
    // - Round 22+ `Committed { wal_sha256: Some(digest) }` requires `digest == sha256(prefix)`.
    // - Round 21 legacy `Committed { wal_sha256: None }` is NEVER blindly trusted to skip live
    //   postcondition verification; instead, strip the unpinned final marker in-place so recovery
    //   re-verifies live postconditions and upgrades cleanly to a pinned Round 22+ commit marker!
    let mut is_committed = false;
    let mut is_compaction_sealed = false;
    let mut compaction_replaced_wal: Option<CodexCompactionReplacedWal> = None;
    let mut legacy_r21_commit_strip_end: Option<usize> = None;
    let total_lines = parsed_raw.len();
    for (idx, (parsed, line_start, line_end)) in parsed_raw.iter().enumerate() {
        match &parsed.record {
            CodexCompWalRecord::Committed { wal_sha256 } => {
                if idx + 1 != total_lines {
                    bail!(
                        "Codex compensation WAL {} contains record(s) AFTER Committed marker at line {}; refusing unverified retirement (R22 §2.1)",
                        wal_path.display(),
                        idx + 1
                    );
                }
                if idx == 0 || *line_start == 0 {
                    bail!(
                        "Codex compensation WAL {} contains bare Committed marker with no preceding substantive records (R22/R24 §4.2)",
                        wal_path.display()
                    );
                }
                if *line_end != raw.len() || !ends_with_nl {
                    bail!(
                        "Codex compensation WAL {} Committed marker is not at exact physical EOF (R24 §4.2)",
                        wal_path.display()
                    );
                }
                match wal_sha256.as_deref() {
                    Some(digest) => {
                        let prefix_sha = sha256::hex_bytes(&raw[..*line_start]);
                        if !digest.eq_ignore_ascii_case(&prefix_sha) {
                            bail!(
                                "Codex compensation WAL {} Committed marker digest ({digest}) does not match preceding WAL bytes ({prefix_sha}); refusing mismatched commit (R22 §2.1)",
                                wal_path.display()
                            );
                        }
                        if torn_tail_prefix_end.is_none() && !needs_trailing_newline {
                            is_committed = true;
                        }
                    }
                    None => {
                        legacy_r21_commit_strip_end = Some(*line_start);
                    }
                }
            }
            CodexCompWalRecord::Compacted {
                wal_sha256,
                replaced_wal_sha256,
                replaced_wal_dev_ino,
            } => {
                if idx == 0 || *line_start == 0 {
                    bail!(
                        "Codex compensation WAL {} contains bare Compacted seal with no preceding substantive records (R36 P0-04)",
                        wal_path.display()
                    );
                }
                let prefix_sha = sha256::hex_bytes(&raw[..*line_start]);
                if !wal_sha256.eq_ignore_ascii_case(&prefix_sha) {
                    bail!(
                        "Codex compensation WAL {} Compacted seal digest ({wal_sha256}) does not match preceding WAL bytes ({prefix_sha}); refusing tampered/incomplete compaction (R36 P0-04)",
                        wal_path.display()
                    );
                }
                compaction_replaced_wal =
                    Some((replaced_wal_sha256.clone(), *replaced_wal_dev_ino));
                if idx + 1 == total_lines
                    && *line_end == raw.len()
                    && ends_with_nl
                    && torn_tail_prefix_end.is_none()
                    && !needs_trailing_newline
                    && legacy_r21_commit_strip_end.is_none()
                {
                    is_compaction_sealed = true;
                }
            }
            _ => {}
        }
    }

    let torn_tail_repaired = if let Some(strip_end) = legacy_r21_commit_strip_end {
        Some(raw[..strip_end].to_vec())
    } else if let Some(prefix_end) = torn_tail_prefix_end {
        Some(raw[..prefix_end].to_vec())
    } else if needs_trailing_newline {
        check_codex_wal_growth_within_limit(
            raw.len() as u64,
            1,
            CodexWalWriteClass::CommitOrRepair,
            &format!("Codex compensation WAL {} newline repair", wal_path.display()),
        )?;
        let mut repaired_full = raw.to_vec();
        repaired_full.push(b'\n');
        Some(repaired_full)
    } else {
        None
    };

    let lines: Vec<CodexCompWalLine> = parsed_raw.into_iter().map(|(l, _, _)| l).collect();
    let (quarantine_states, quarantine_pre_unlink_guarded) =
        resolve_codex_quarantine_states(&lines, wal_path)?;

    Ok(ParsedCodexCompWal {
        lines,
        sha256: wal_sha,
        dev_ino: wal_dev_ino,
        is_committed,
        is_compaction_sealed,
        compaction_replaced_wal,
        torn_tail_repaired,
        quarantine_states,
        quarantine_pre_unlink_guarded,
    })
}

/// Repair a torn/unterminated tail OR strip an unpinned Round-21 legacy `Committed` marker
/// strictly IN-PLACE through ONE open descriptor (`O_RDWR | O_NOFOLLOW`, NO `O_CREAT`) pinned
/// to `(expected_dev_ino, expected_raw_sha256)` (`R23` §2.1 Failure A):
/// - NEVER replaces the pathname with `renameat`, so a newer concurrent WAL `W2` can NEVER be
///   clobbered and a multiply-linked (`st_nlink >= 2`) WAL is NEVER converted into a 1-link file!
fn repair_pinned_codex_wal_in_place(
    codex_home: &Path,
    wal_path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_raw_sha256: &str,
    repaired_bytes: &[u8],
) -> Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    let locks_dir = codex_home.join("thread-writer-locks");
    let apply_in_place = |f: &mut fs::File, cur_bytes: &[u8]| -> Result<()> {
        if !sha256::hex_bytes(cur_bytes).eq_ignore_ascii_case(expected_raw_sha256) {
            bail!(
                "Codex compensation WAL {} changed content before pinned tail repair (R23 §2.1)",
                wal_path.display()
            );
        }
        if cur_bytes.starts_with(repaired_bytes) {
            f.set_len(repaired_bytes.len() as u64)
                .context("failed to truncate torn Codex WAL tail in-place")?;
        } else if repaired_bytes.len() == cur_bytes.len().saturating_add(1)
            && repaired_bytes.starts_with(cur_bytes)
            && repaired_bytes.ends_with(b"\n")
        {
            check_codex_wal_growth_within_limit(
                cur_bytes.len() as u64,
                1,
                CodexWalWriteClass::CommitOrRepair,
                &format!(
                    "pinned in-place newline repair on Codex WAL {}",
                    wal_path.display()
                ),
            )?;
            f.seek(SeekFrom::End(0))?;
            f.write_all(b"\n")
                .context("failed to append missing newline to pinned Codex WAL")?;
        } else {
            bail!(
                "refusing non-prefix/non-newline in-place repair on Codex WAL {} (R23 §2.1)",
                wal_path.display()
            );
        }
        f.sync_all()
            .context("failed to fsync pinned Codex WAL after in-place repair")?;
        f.seek(SeekFrom::Start(0))?;
        let mut after_bytes = Vec::new();
        f.read_to_end(&mut after_bytes)?;
        if after_bytes != repaired_bytes {
            bail!(
                "Codex compensation WAL {} drifted after pinned in-place repair (R23 §2.1)",
                wal_path.display()
            );
        }
        Ok(())
    };
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let exp_id = expected_dev_ino.ok_or_else(|| {
            anyhow::anyhow!(
                "missing Unix inode pin for Codex compensation WAL tail repair {} (R23 §2.1)",
                wal_path.display()
            )
        })?;
        let wal_fname = wal_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid WAL filename {}", wal_path.display()))?;
        let dir_fd = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
        let wal_c = CString::new(wal_fname.as_bytes())?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to open pinned Codex WAL {} for in-place tail repair",
                    wal_path.display()
                )
            });
        }
        let mut f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to fstat Codex WAL before pinned tail repair");
        }
        let euid = unsafe { libc::geteuid() };
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (st.st_nlink as u64) != 1
            || (st.st_dev as u64, st.st_ino as u64) != exp_id
            || !codex_wal_uid_matches(st.st_uid, euid)
        {
            bail!(
                "Codex compensation WAL {} was replaced, multiply-linked, or changed ownership before pinned tail repair; refusing to overwrite newer WAL (R23/R26 §3.8)",
                wal_path.display()
            );
        }
        let mut cur_bytes = Vec::new();
        f.read_to_end(&mut cur_bytes)?;
        apply_in_place(&mut f, &cur_bytes)?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev_ino;
        let mut f = fs::OpenOptions::new().read(true).write(true).open(wal_path)?;
        let mut cur_bytes = Vec::new();
        f.read_to_end(&mut cur_bytes)?;
        apply_in_place(&mut f, &cur_bytes)?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
    }
    Ok(())
}

/// Recover any deterministic `.constant-comp-<stem>.jsonl.compact` compaction staging sibling left
/// behind by an interrupted WAL compaction (`R35` P0-02):
/// - If BOTH canonical `wal_path` and `.compact` exist: canonical `wal_path` was never replaced,
///   so validate `wal_path` first and unlink the verified stale single-link UID-owned `.compact`
///   sibling + `fsync` directory.
/// - If canonical `wal_path` is ABSENT while `.compact` exists: NEVER treat missing canonical WAL
///   as completed! Fully validate `.compact` via `read_and_validate_codex_comp_wal` (failing closed
///   if corrupt/untrusted) and atomically promote `.compact -> wal_path` via non-replacing rename
///   + `fsync` directory!
fn recover_codex_comp_wal_compact_sibling(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
) -> Result<()> {
    let locks_dir = codex_home.join("thread-writer-locks");
    let compact_path = codex_thread_comp_wal_compact_path(codex_home, id);
    match fs::symlink_metadata(&compact_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed inspecting Codex WAL compaction sibling {} (R35 P0-02)",
                    compact_path.display()
                )
            });
        }
        Ok(m) if !m.is_file() || m.file_type().is_symlink() => {
            bail!(
                "refusing non-regular Codex WAL compaction sibling {} (R35 P0-02)",
                compact_path.display()
            );
        }
        Ok(_) => {}
    }
    match fs::symlink_metadata(wal_path) {
        Ok(wm) => {
            if !wm.is_file() || wm.file_type().is_symlink() {
                bail!(
                    "refusing non-regular Codex compensation WAL {} alongside compaction sibling (R35 P0-02)",
                    wal_path.display()
                );
            }
            // Validate canonical WAL BEFORE cleaning up stale `.compact` (or recovering an
            // interrupted 2-link fallback promotion pair)!
            let parsed_wal = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
            #[cfg(unix)]
            {
                use std::ffi::CString;
                use std::os::unix::io::{AsRawFd, FromRawFd};
                let dir_fd =
                    crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
                let compact_name = codex_thread_comp_wal_compact_name(id);
                let compact_c = CString::new(compact_name.as_bytes())?;
                let wal_c = CString::new(codex_thread_comp_wal_name(id).as_bytes())?;
                let raw_fd = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    )
                };
                if raw_fd < 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ENOENT) {
                        return Ok(());
                    }
                    return Err(e).with_context(|| {
                        format!(
                            "failed opening stale Codex WAL compaction sibling {} for verification (R35 P0-02)",
                            compact_path.display()
                        )
                    });
                }
                let f = unsafe { fs::File::from_raw_fd(raw_fd) };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
                    return Err(std::io::Error::last_os_error()).context(
                        "failed fstat on stale Codex WAL compaction sibling (R35 P0-02)",
                    );
                }
                let euid = unsafe { libc::geteuid() };
                #[allow(clippy::unnecessary_cast)]
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || !codex_wal_uid_matches(st.st_uid, euid)
                {
                    bail!(
                        "refusing to unlink non-regular or foreign-owned Codex WAL compaction sibling {} (R35 P0-02)",
                        compact_path.display()
                    );
                }
                #[allow(clippy::unnecessary_cast)]
                let pinned_id = (st.st_dev as u64, st.st_ino as u64);
                #[allow(clippy::unnecessary_cast)]
                let link_count = st.st_nlink as u64;
                if link_count == 2 {
                    // R36 P0-04: Recover an exact 2-link `(compact_c, wal_c)` pair left when
                    // unsupported-FS fallback orphan promotion crashed between `linkat(compact ->
                    // wal)` and `unlinkat(compact)`! Require BOTH exact 2-link UID-owned identity
                    // AND a cryptographically sealed, non-torn canonical WAL!
                    let exact_pair = parsed_wal.dev_ino == Some(pinned_id)
                        && parsed_wal.is_compaction_sealed
                        && parsed_wal.torn_tail_repaired.is_none()
                        && crate::brain::archive::bracketed_same_inode_nlink_check_strict(
                            dir_fd.as_raw_fd(),
                            &compact_c,
                            &wal_c,
                            false,
                            Some(pinned_id),
                            Some(2),
                            2,
                        )?
                        .is_some();
                    if !exact_pair {
                        bail!(
                            "refusing to unlink hard-linked Codex WAL compaction sibling {} that is not an exact sealed 2-link promotion pair with {} (R35 P0-02 / R36 P0-04)",
                            compact_path.display(),
                            wal_path.display()
                        );
                    }
                    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), compact_c.as_ptr(), 0) } != 0 {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() != Some(libc::ENOENT) {
                            return Err(e).with_context(|| {
                                format!(
                                    "failed unlinking interrupted 2-link Codex WAL promotion alias {} (R36 P0-04)",
                                    compact_path.display()
                                )
                            });
                        }
                    }
                    drop(f);
                    crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    return Ok(());
                }
                if link_count != 1 {
                    bail!(
                        "refusing to unlink hard-linked Codex WAL compaction sibling {} (nlink={link_count}; R35 P0-02)",
                        compact_path.display()
                    );
                }
                // R37 P0-05 / R38 P0-05: Authenticate single-link `.compact` strictly from the
                // already-read pinned FD bytes (ZERO secondary I/O error swallowing!):
                // (A) Authenticated displaced predecessor of installed compacted WAL (`replaced_wal_*`),
                // (B) Positive Round-38+ staging provenance: Line 1 `CompactionStaging` header
                //     binding `.compact` to `parsed_wal`'s exact `(sha256, dev_ino)` (even if crash
                //     truncated mid-write after Line 1!),
                // (C) Empty or torn incomplete Line 1 (zero newlines, zero complete JSON records)
                //     ONLY when `parsed_wal` has ZERO compaction history, OR
                // (D) Genuine Round-37 upgrade sealed staging lacking `CompactionStaging` /
                //     `replaced_wal_*` ONLY when `parsed_wal` has ZERO compaction history AND every
                //     substantive record in `.compact` is already present in `parsed_wal`!
                // ANY other file (including any valid unsealed replacement WAL `X`, any foreign WAL
                // after appending records to a compacted WAL, or any corrupt multi-line file) MUST
                // FAIL CLOSED preserving BOTH `wal_path` AND `compact_path` untouched!
                use std::io::Read as _;
                let mut compact_bytes = Vec::new();
                (&f).take((MAX_CODEX_COMP_WAL_BYTES as u64).saturating_add(1))
                    .read_to_end(&mut compact_bytes)
                    .with_context(|| {
                        format!(
                            "failed reading Codex WAL compaction sibling {} for authentication (R37 P0-05)",
                            compact_path.display()
                        )
                    })?;
                if compact_bytes.len() > MAX_CODEX_COMP_WAL_BYTES {
                    bail!(
                        "refusing to unlink oversized Codex WAL compaction sibling {} ({} bytes; R37 P0-05)",
                        compact_path.display(),
                        compact_bytes.len()
                    );
                }
                let compact_sha = sha256::hex_bytes(&compact_bytes);
                let is_authenticated_displaced_predecessor = matches!(
                    &parsed_wal.compaction_replaced_wal,
                    Some((Some(r_sha), r_id_opt))
                        if compact_sha.eq_ignore_ascii_case(r_sha)
                            && r_id_opt.is_none_or(|rid| rid == pinned_id)
                );
                let expected_stem = codex_thread_safe_stem(id);
                let is_positive_r38_staging = compact_bytes
                    .iter()
                    .position(|&b| b == b'\n')
                    .and_then(|nl| std::str::from_utf8(&compact_bytes[..nl]).ok())
                    .and_then(|first_line| serde_json::from_str::<CodexCompWalLine>(first_line).ok())
                    .is_some_and(|line| {
                        line.thread_id
                            .as_deref()
                            .is_some_and(|t| codex_thread_safe_stem(t) == expected_stem)
                            && matches!(
                                line.record,
                                CodexCompWalRecord::CompactionStaging {
                                    ref target_wal_sha256,
                                    target_wal_dev_ino,
                                } if target_wal_sha256.eq_ignore_ascii_case(&parsed_wal.sha256)
                                    && target_wal_dev_ino.is_none_or(|tid| Some(tid) == parsed_wal.dev_ino)
                            )
                    });
                let parsed_wal_has_no_compaction_history =
                    parsed_wal.compaction_replaced_wal.is_none() && !parsed_wal.is_compaction_sealed;
                let is_empty_or_torn_line1_staging = parsed_wal_has_no_compaction_history
                    && (compact_bytes.is_empty()
                        || (!compact_bytes.contains(&b'\n')
                            && serde_json::from_slice::<CodexCompWalLine>(&compact_bytes).is_err()));
                let is_r37_upgrade_sealed_staging = if !is_authenticated_displaced_predecessor
                    && !is_positive_r38_staging
                    && !is_empty_or_torn_line1_staging
                    && parsed_wal_has_no_compaction_history
                {
                    match parse_and_validate_codex_comp_wal_bytes(
                        codex_home,
                        id,
                        &compact_path,
                        Some(pinned_id),
                        &compact_bytes,
                    ) {
                        Ok(pc)
                            if pc.is_compaction_sealed
                                && !pc.is_committed
                                && pc.torn_tail_repaired.is_none()
                                && pc.compaction_replaced_wal == Some((None, None)) =>
                        {
                            fn substantive_key(
                                rec: &CodexCompWalRecord,
                            ) -> Option<(u8, &str, &str)> {
                                match rec {
                                    CodexCompWalRecord::Swap {
                                        target_path,
                                        replacement_sha256,
                                        ..
                                    } => Some((1, target_path.as_str(), replacement_sha256.as_str())),
                                    CodexCompWalRecord::CreateOnlyStaging {
                                        target_path,
                                        replacement_sha256,
                                        ..
                                    } => Some((2, target_path.as_str(), replacement_sha256.as_str())),
                                    CodexCompWalRecord::QuarantineUnlink {
                                        target_path,
                                        expected_sha256,
                                        ..
                                    } => Some((3, target_path.as_str(), expected_sha256.as_str())),
                                    CodexCompWalRecord::SecondaryDetach {
                                        target_path,
                                        expected_sha256,
                                        ..
                                    } => Some((4, target_path.as_str(), expected_sha256.as_str())),
                                    _ => None,
                                }
                            }
                            let wal_keys: std::collections::HashSet<(u8, &str, &str)> = parsed_wal
                                .lines
                                .iter()
                                .filter_map(|l| substantive_key(&l.record))
                                .collect();
                            let compact_keys: Vec<(u8, &str, &str)> = pc
                                .lines
                                .iter()
                                .filter_map(|l| substantive_key(&l.record))
                                .collect();
                            !compact_keys.is_empty()
                                && compact_keys.iter().all(|k| wal_keys.contains(k))
                        }
                        _ => false,
                    }
                } else {
                    false
                };
                if !is_authenticated_displaced_predecessor
                    && !is_positive_r38_staging
                    && !is_empty_or_torn_line1_staging
                    && !is_r37_upgrade_sealed_staging
                {
                    bail!(
                        "refusing to unlink unauthenticated Codex WAL compaction sibling {} alongside {} (neither displaced predecessor nor verified pre-install staging; possible concurrently displaced replacement WAL; R37 P0-05 / R38 P0-05)",
                        compact_path.display(),
                        wal_path.display()
                    );
                }
                // Confirm canonical `wal_c` STILL holds `parsed_wal.dev_ino` AND `compact_c`/`f`
                // did not drift in identity, size, mtime, or ctime before unlinking (`R38` P0-05)!
                let mut cur_w_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        wal_c.as_ptr(),
                        &mut cur_w_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error()).context(
                        "failed re-stating canonical Codex WAL before unlinking compaction sibling (R38 P0-05)",
                    );
                }
                #[allow(clippy::unnecessary_cast)]
                if (cur_w_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || Some((cur_w_st.st_dev as u64, cur_w_st.st_ino as u64)) != parsed_wal.dev_ino
                {
                    bail!(
                        "canonical Codex WAL {} drifted before retiring compaction sibling {}; preserving both (R38 P0-05)",
                        wal_path.display(),
                        compact_path.display()
                    );
                }
                let mut post_f_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(f.as_raw_fd(), &mut post_f_st) } != 0 {
                    return Err(std::io::Error::last_os_error()).context(
                        "failed post-read fstat on Codex WAL compaction sibling before unlink (R37 P0-05)",
                    );
                }
                let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        &mut dir_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ENOENT) {
                        return Ok(());
                    }
                    return Err(e).context(
                        "failed fstatat on stale Codex WAL compaction sibling before unlink (R35 P0-02)",
                    );
                }
                #[allow(clippy::unnecessary_cast)]
                if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (dir_st.st_dev as u64, dir_st.st_ino as u64) != pinned_id
                    || (dir_st.st_nlink as u64) != 1
                    || (dir_st.st_size as usize) != compact_bytes.len()
                    || (post_f_st.st_size as usize) != compact_bytes.len()
                    || post_f_st.st_mtime != st.st_mtime
                    || post_f_st.st_mtime_nsec != st.st_mtime_nsec
                    || post_f_st.st_ctime != st.st_ctime
                    || post_f_st.st_ctime_nsec != st.st_ctime_nsec
                    || dir_st.st_mtime != st.st_mtime
                    || dir_st.st_mtime_nsec != st.st_mtime_nsec
                    || dir_st.st_ctime != st.st_ctime
                    || dir_st.st_ctime_nsec != st.st_ctime_nsec
                {
                    bail!(
                        "stale Codex WAL compaction sibling {} drifted before unlink (R35 P0-02 / R37 P0-05 / R38 P0-05)",
                        compact_path.display()
                    );
                }
                if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), compact_c.as_ptr(), 0) } != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::ENOENT) {
                        return Err(e).with_context(|| {
                            format!(
                                "failed unlinking stale Codex WAL compaction sibling {} (R35 P0-02)",
                                compact_path.display()
                            )
                        });
                    }
                }
                drop(f);
                crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            }
            #[cfg(not(unix))]
            {
                let _ = parsed_wal;
                fs::remove_file(&compact_path).with_context(|| {
                    format!(
                        "failed removing stale Codex WAL compaction sibling {} (R35 P0-02)",
                        compact_path.display()
                    )
                })?;
                crate::brain::archive::fsync_dir_strict(&locks_dir)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Canonical WAL is missing while deterministic `.compact` exists -> require a
            // cryptographically sealed, zero-torn-tail `.compact` before promoting (`R36` P0-04)!
            let parsed_compact = read_and_validate_codex_comp_wal(codex_home, id, &compact_path)?;
            if !parsed_compact.is_compaction_sealed
                || parsed_compact.is_committed
                || parsed_compact.torn_tail_repaired.is_some()
            {
                bail!(
                    "refusing to promote unsealed, committed, or torn Codex WAL compaction sibling {} (sealed={}, committed={}, torn={}; R36 P0-04)",
                    compact_path.display(),
                    parsed_compact.is_compaction_sealed,
                    parsed_compact.is_committed,
                    parsed_compact.torn_tail_repaired.is_some()
                );
            }
            #[cfg(unix)]
            {
                use std::ffi::CString;
                use std::os::unix::io::AsRawFd;
                let exp_id = parsed_compact.dev_ino.ok_or_else(|| {
                    anyhow::anyhow!(
                        "missing Unix inode pin on Codex WAL compaction sibling {} (R35 P0-02)",
                        compact_path.display()
                    )
                })?;
                let dir_fd =
                    crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
                let compact_c = CString::new(codex_thread_comp_wal_compact_name(id).as_bytes())?;
                let wal_c = CString::new(codex_thread_comp_wal_name(id).as_bytes())?;
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed fstatat on Codex WAL compaction sibling {} before promotion (R35 P0-02)",
                            compact_path.display()
                        )
                    });
                }
                let euid = unsafe { libc::geteuid() };
                #[allow(clippy::unnecessary_cast)]
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (st.st_dev as u64, st.st_ino as u64) != exp_id
                    || (st.st_nlink as u64) != 1
                    || !codex_wal_uid_matches(st.st_uid, euid)
                {
                    bail!(
                        "Codex WAL compaction sibling {} drifted before promotion (R35 P0-02)",
                        compact_path.display()
                    );
                }
                crate::brain::archive::atomic_rename_noreplace_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    &compact_c,
                    &wal_c,
                )
                .with_context(|| {
                    format!(
                        "failed promoting Codex WAL compaction sibling {} to {} (R35 P0-02)",
                        compact_path.display(),
                        wal_path.display()
                    )
                })?;
                crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            }
            #[cfg(not(unix))]
            {
                let _ = parsed_compact;
                fs::rename(&compact_path, wal_path).with_context(|| {
                    format!(
                        "failed promoting Codex WAL compaction sibling {} to {} (R35 P0-02)",
                        compact_path.display(),
                        wal_path.display()
                    )
                })?;
                crate::brain::archive::fsync_dir_strict(&locks_dir)?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Crash-safe, pinned, bounded Codex compensation WAL compaction (`R34` P1-02 / `R35` P0-02 & P1-01):
/// - Triggers when the WAL is within 64 KiB of the 16 MiB cap (or forced by a unit test hook),
/// - Prunes blank lines, exact duplicates, completed quarantine records whose siblings/targets are
///   strictly absent (NEVER conflating inspection errors with absence!), AND superseded
///   `CreateOnlyStaging` / `Swap` attempts whose siblings are strictly absent on disk while ALWAYS
///   preserving: (a) creation-time `orig_backup_identities` (first record per `backup_path`),
///   (b) every live sibling on disk, (c) latest attempt per restoration contract, and (d) all
///   provenance/fallback/observation/disposition records referencing any kept swap path!
/// - Self-validates the written deterministic `.compact` sibling through the full WAL parser
///   STRICTLY BEFORE installing it via a single-syscall POSIX `renameat(dir_fd, compact_c, dir_fd,
///   wal_c)` pinned to BOTH `initial_wal.dev_ino` AND `initial_wal.sha256` (zero window where
///   `wal_path` disappears, zero reliance on `RENAME_SWAP`!).
fn compact_codex_comp_wal_if_near_cap(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
    initial_wal: &mut ParsedCodexCompWal,
) -> Result<()> {
    let cur_wal_len = fs::symlink_metadata(wal_path)?.len();
    #[cfg(all(test, unix))]
    let force_compact = TEST_FORCE_CODEX_COMPACT_ONCE.replace(false);
    #[cfg(not(all(test, unix)))]
    let force_compact = false;
    if !force_compact && cur_wal_len <= (MAX_CODEX_COMP_WAL_BYTES - 64 * 1024) as u64 {
        return Ok(());
    }
    let path_exists_strict = |p: &Path| -> Result<bool> {
        match fs::symlink_metadata(p) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| {
                format!(
                    "failed inspecting {} during Codex WAL compaction (R35 P1-01)",
                    p.display()
                )
            }),
        }
    };
    let sibling_or_iso_exists_strict = |p: &Path| -> Result<bool> {
        if path_exists_strict(p)? {
            return Ok(true);
        }
        if let Some(ip) = crate::brain::archive::iso_sibling_path_for(p)
            && ip != p
            && path_exists_strict(&ip)?
        {
            return Ok(true);
        }
        if let Some(ip2) = crate::brain::archive::iso2_sibling_path_for(p)
            && ip2 != p
            && path_exists_strict(&ip2)?
        {
            return Ok(true);
        }
        Ok(false)
    };

    // Phase 1 (`R35` P1-01 / `R36` P0-05): Determine kept quarantine records (strict disk probes
    // — NEVER conflate inspection errors with absence!). Sync every parent directory of absent
    // non-empty quarantine siblings BEFORE collapsing superseded absent-sibling intent-only /
    // failed / disposed attempts per `(is_secondary, norm_target, expected_dev_ino, expected_sha256)`,
    // so repeated interrupted `BeforeDetach` retries stay O(1) while preserving target authorization!
    let is_codex_private_target_name = |p: &Path| -> bool {
        p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with('.')
                && (n.contains(".swap-")
                    || n.contains(".quarantine-")
                    || n.contains(".tmp-"))
        })
    };
    let mut dirs_to_sync: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    for line in &initial_wal.lines {
        if let CodexCompWalRecord::QuarantineUnlink {
            quarantine_path, ..
        }
        | CodexCompWalRecord::SecondaryDetach {
            quarantine_path, ..
        } = &line.record
            && !quarantine_path.is_empty()
        {
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let state_opt = initial_wal
                .quarantine_states
                .get(&norm_q)
                .map(|(s, _)| *s)
                .unwrap_or(None);
            if matches!(
                state_opt,
                None | Some(
                    crate::brain::archive::QuarantineDetachState::Disposed
                        | crate::brain::archive::QuarantineDetachState::Failed
                )
            ) && !sibling_or_iso_exists_strict(Path::new(quarantine_path))?
                && let Some(parent) = Path::new(quarantine_path).parent()
                && !parent.as_os_str().is_empty()
                && path_exists_strict(parent)?
            {
                dirs_to_sync.insert(parent.to_path_buf());
            }
        }
    }
    for dir in &dirs_to_sync {
        crate::brain::archive::fsync_dir_strict(dir)?;
    }

    type QuarantineAuthKey = (bool, String, (u64, u64), String);
    struct QuarantineAuthGroup {
        empty_path_idx: Option<usize>,
        latest_idx: usize,
        conservative_guarded: bool,
    }
    let mut absent_q_groups: std::collections::HashMap<QuarantineAuthKey, QuarantineAuthGroup> =
        std::collections::HashMap::new();
    let mut kept_quarantine_indices: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut kept_quarantine_targets: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut collapsed_pre_unlink_guarded: std::collections::HashMap<usize, bool> =
        std::collections::HashMap::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        let (is_secondary, target_path, quarantine_path, expected_dev_ino, expected_sha256, guarded) =
            match &line.record {
                CodexCompWalRecord::QuarantineUnlink {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    pre_unlink_guarded,
                    strict_pre_unlink_fenced,
                } => (
                    false,
                    target_path,
                    quarantine_path,
                    *expected_dev_ino,
                    expected_sha256,
                    *pre_unlink_guarded && *strict_pre_unlink_fenced,
                ),
                CodexCompWalRecord::SecondaryDetach {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    pre_unlink_guarded,
                    strict_pre_unlink_fenced,
                } => (
                    true,
                    target_path,
                    quarantine_path,
                    *expected_dev_ino,
                    expected_sha256,
                    *pre_unlink_guarded && *strict_pre_unlink_fenced,
                ),
                _ => continue,
            };
        let (state_opt, norm_q_opt) = if quarantine_path.is_empty() {
            (None, None)
        } else {
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let st = initial_wal
                .quarantine_states
                .get(&norm_q)
                .map(|(s, _)| *s)
                .unwrap_or(None);
            (st, Some(norm_q))
        };
        let any_q_exists =
            !quarantine_path.is_empty() && sibling_or_iso_exists_strict(Path::new(quarantine_path))?;
        let active_detached = matches!(
            state_opt,
            Some(
                crate::brain::archive::QuarantineDetachState::Detached
                    | crate::brain::archive::QuarantineDetachState::DetachedGuarded
                    | crate::brain::archive::QuarantineDetachState::Unlinking
                    | crate::brain::archive::QuarantineDetachState::LegacyDetachedUnpinned
                    | crate::brain::archive::QuarantineDetachState::LegacyDetachFailed
            )
        );
        if any_q_exists || active_detached {
            kept_quarantine_indices.insert(idx);
            if !target_path.is_empty() {
                kept_quarantine_targets.insert(target_path.clone());
            }
            continue;
        }
        // Sibling is strictly absent on disk (post-dir-fsync) AND state is `None | Failed | Disposed`:
        let target_holds_exp = crate::brain::archive::path_holds_any_dev_ino_strict(
            Path::new(target_path),
            &[expected_dev_ino],
        )?;
        if matches!(
            state_opt,
            Some(
                crate::brain::archive::QuarantineDetachState::Disposed
                    | crate::brain::archive::QuarantineDetachState::Failed
            )
        ) && !target_holds_exp
        {
            continue;
        }
        if is_secondary {
            if matches!(
                state_opt,
                Some(
                    crate::brain::archive::QuarantineDetachState::Disposed
                        | crate::brain::archive::QuarantineDetachState::Failed
                )
            ) {
                continue;
            }
            let norm_t =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(target_path))?;
            let eff_guard = norm_q_opt
                .as_deref()
                .and_then(|nq| initial_wal.quarantine_pre_unlink_guarded.get(nq).copied())
                .unwrap_or(guarded);
            let key = (true, norm_t, expected_dev_ino, expected_sha256.clone());
            absent_q_groups
                .entry(key)
                .and_modify(|g| {
                    g.latest_idx = idx;
                    g.conservative_guarded &= eff_guard;
                })
                .or_insert(QuarantineAuthGroup {
                    empty_path_idx: None,
                    latest_idx: idx,
                    conservative_guarded: eff_guard,
                });
            continue;
        }
        if is_codex_private_target_name(Path::new(target_path))
            && !target_holds_exp
            && !sibling_or_iso_exists_strict(Path::new(target_path))?
        {
            continue;
        }
        let norm_t =
            crate::brain::archive::normalize_quarantine_key_path(Path::new(target_path))?;
        let eff_guard = norm_q_opt
            .as_deref()
            .and_then(|nq| initial_wal.quarantine_pre_unlink_guarded.get(nq).copied())
            .unwrap_or(guarded);
        let key = (false, norm_t, expected_dev_ino, expected_sha256.clone());
        absent_q_groups
            .entry(key)
            .and_modify(|g| {
                if quarantine_path.is_empty() && g.empty_path_idx.is_none() {
                    g.empty_path_idx = Some(idx);
                }
                g.latest_idx = idx;
                g.conservative_guarded &= eff_guard;
            })
            .or_insert(QuarantineAuthGroup {
                empty_path_idx: if quarantine_path.is_empty() {
                    Some(idx)
                } else {
                    None
                },
                latest_idx: idx,
                conservative_guarded: eff_guard,
            });
    }
    for group in absent_q_groups.values() {
        let rep_idx = group.empty_path_idx.unwrap_or(group.latest_idx);
        kept_quarantine_indices.insert(rep_idx);
        collapsed_pre_unlink_guarded.insert(rep_idx, group.conservative_guarded);
        if let CodexCompWalRecord::QuarantineUnlink { target_path, .. }
        | CodexCompWalRecord::SecondaryDetach { target_path, .. } = &initial_wal.lines[rep_idx].record
            && !target_path.is_empty()
        {
            kept_quarantine_targets.insert(target_path.clone());
        }
    }

    // Phase 2: Determine kept `Swap` and `CreateOnlyStaging` records (`R35` P1-01): bound
    // superseded distinct-UUID attempts while strictly preserving backup ownership, live siblings,
    // latest attempt per restoration contract, and cross-record references!
    type RestorationContractKey = (
        bool, // is_create_only
        String,
        String,
        String,
        Option<(u64, u64)>,
        Option<String>,
    );
    let mut first_backup_owner_idx: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut latest_restoration_idx: std::collections::HashMap<RestorationContractKey, usize> =
        std::collections::HashMap::new();
    let mut live_sibling_indices: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut referenced_by_live_fallback: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut live_swap_targets: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        match &line.record {
            CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                paired_swap_path,
                ..
            } => {
                if let Some(bp) = backup_path {
                    first_backup_owner_idx.entry(bp.clone()).or_insert(idx);
                }
                latest_restoration_idx.insert(
                    (
                        false,
                        target_path.clone(),
                        replacement_sha256.clone(),
                        expected_displaced_sha256.clone(),
                        *expected_displaced_dev_ino,
                        backup_path.clone(),
                    ),
                    idx,
                );
                if !swap_path.is_empty() && sibling_or_iso_exists_strict(Path::new(swap_path))? {
                    live_sibling_indices.insert(idx);
                    live_swap_targets.insert(target_path.clone());
                    if let Some(psp) = paired_swap_path {
                        referenced_by_live_fallback.insert(psp.clone());
                    }
                }
            }
            CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                staging_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } => {
                if let Some(bp) = backup_path {
                    first_backup_owner_idx.entry(bp.clone()).or_insert(idx);
                }
                latest_restoration_idx.insert(
                    (
                        true,
                        target_path.clone(),
                        replacement_sha256.clone(),
                        expected_displaced_sha256.clone(),
                        *expected_displaced_dev_ino,
                        backup_path.clone(),
                    ),
                    idx,
                );
                if !staging_path.is_empty()
                    && sibling_or_iso_exists_strict(Path::new(staging_path))?
                {
                    live_sibling_indices.insert(idx);
                }
            }
            _ => {}
        }
    }

    let mut kept_swap_or_staging_indices: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut kept_swap_paths: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut kept_swap_targets_and_ids: std::collections::HashSet<(String, Option<(u64, u64)>)> =
        std::collections::HashSet::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        match &line.record {
            CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                staging_dev_ino,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } => {
                let key = (
                    false,
                    target_path.clone(),
                    replacement_sha256.clone(),
                    expected_displaced_sha256.clone(),
                    *expected_displaced_dev_ino,
                    backup_path.clone(),
                );
                let is_first_bak = backup_path
                    .as_ref()
                    .is_some_and(|bp| first_backup_owner_idx.get(bp) == Some(&idx));
                let is_latest = latest_restoration_idx.get(&key) == Some(&idx);
                let is_referenced = !swap_path.is_empty()
                    && (kept_quarantine_targets.contains(swap_path)
                        || referenced_by_live_fallback.contains(swap_path));
                if live_sibling_indices.contains(&idx) || is_first_bak || is_latest || is_referenced
                {
                    kept_swap_or_staging_indices.insert(idx);
                    if !swap_path.is_empty() {
                        kept_swap_paths.insert(swap_path.clone());
                    }
                    kept_swap_targets_and_ids.insert((target_path.clone(), *staging_dev_ino));
                }
            }
            CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                staging_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } => {
                let key = (
                    true,
                    target_path.clone(),
                    replacement_sha256.clone(),
                    expected_displaced_sha256.clone(),
                    *expected_displaced_dev_ino,
                    backup_path.clone(),
                );
                let is_first_bak = backup_path
                    .as_ref()
                    .is_some_and(|bp| first_backup_owner_idx.get(bp) == Some(&idx));
                let is_latest = latest_restoration_idx.get(&key) == Some(&idx);
                let is_referenced =
                    !staging_path.is_empty() && kept_quarantine_targets.contains(staging_path);
                if live_sibling_indices.contains(&idx) || is_first_bak || is_latest || is_referenced
                {
                    kept_swap_or_staging_indices.insert(idx);
                }
            }
            _ => {}
        }
    }
    // Second pass: keep fallback `Swap` correlation records whose paired or legacy target/attempt is kept!
    for (idx, line) in initial_wal.lines.iter().enumerate() {
        if let CodexCompWalRecord::Swap {
            target_path,
            swap_path,
            staging_dev_ino,
            paired_swap_path,
            ..
        } = &line.record
            && !swap_path.is_empty()
            && is_codex_fallback_quarantine_name(Path::new(swap_path))
        {
            let needed = if let Some(psp) = paired_swap_path {
                kept_swap_paths.contains(psp)
            } else {
                live_swap_targets.contains(target_path)
                    || kept_swap_targets_and_ids.contains(&(target_path.clone(), *staging_dev_ino))
                    || staging_dev_ino.is_none()
            };
            if needed {
                kept_swap_or_staging_indices.insert(idx);
                kept_swap_paths.insert(swap_path.clone());
            }
        }
    }

    // Phase 3 (`R36` P0-04): Assemble compacted lines emitting each kept quarantine intent's
    // outcome transitions IMMEDIATELY after that intent, strip prior `Compacted` seals, validate,
    // and append a single cryptographic `CodexCompWalRecord::Compacted { wal_sha256 }` seal!
    let push_quarantine_state_lines = |out: &mut Vec<CodexCompWalLine>,
                                       t_path: String,
                                       q_path: String,
                                       exp_id: (u64, u64),
                                       st_opt: Option<crate::brain::archive::QuarantineDetachState>,
                                       det_id: Option<(u64, u64)>| {
        match st_opt {
            None => {}
            Some(crate::brain::archive::QuarantineDetachState::LegacyDetachedUnpinned) => {
                out.push(CodexCompWalLine {
                    thread_id: Some(id.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::LegacyQuarantineDetachOutcome {
                        target_path: t_path,
                        quarantine_path: q_path,
                        detached: true,
                    },
                });
            }
            Some(crate::brain::archive::QuarantineDetachState::LegacyDetachFailed) => {
                out.push(CodexCompWalLine {
                    thread_id: Some(id.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::LegacyQuarantineDetachOutcome {
                        target_path: t_path,
                        quarantine_path: q_path,
                        detached: false,
                    },
                });
            }
            Some(
                st @ (crate::brain::archive::QuarantineDetachState::Failed
                | crate::brain::archive::QuarantineDetachState::Detached
                | crate::brain::archive::QuarantineDetachState::DetachedGuarded),
            ) => {
                out.push(CodexCompWalLine {
                    thread_id: Some(id.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: t_path,
                        quarantine_path: q_path,
                        expected_dev_ino: exp_id,
                        state: st,
                        detached_dev_ino: det_id,
                    },
                });
            }
            Some(crate::brain::archive::QuarantineDetachState::Unlinking) => {
                out.push(CodexCompWalLine {
                    thread_id: Some(id.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: t_path.clone(),
                        quarantine_path: q_path.clone(),
                        expected_dev_ino: exp_id,
                        state: crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                        detached_dev_ino: det_id,
                    },
                });
                out.push(CodexCompWalLine {
                    thread_id: Some(id.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: t_path,
                        quarantine_path: q_path,
                        expected_dev_ino: exp_id,
                        state: crate::brain::archive::QuarantineDetachState::Unlinking,
                        detached_dev_ino: det_id,
                    },
                });
            }
            Some(crate::brain::archive::QuarantineDetachState::Disposed) => {
                if let Some(pid) = det_id {
                    out.push(CodexCompWalLine {
                        thread_id: Some(id.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::QuarantineDetachOutcome {
                            target_path: t_path.clone(),
                            quarantine_path: q_path.clone(),
                            expected_dev_ino: exp_id,
                            state: crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                            detached_dev_ino: Some(pid),
                        },
                    });
                } else {
                    out.push(CodexCompWalLine {
                        thread_id: Some(id.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::LegacyQuarantineDetachOutcome {
                            target_path: t_path.clone(),
                            quarantine_path: q_path.clone(),
                            detached: false,
                        },
                    });
                }
                out.push(CodexCompWalLine {
                    thread_id: Some(id.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: t_path,
                        quarantine_path: q_path,
                        expected_dev_ino: exp_id,
                        state: crate::brain::archive::QuarantineDetachState::Disposed,
                        detached_dev_ino: None,
                    },
                });
            }
        }
    };

    let mut compacted_lines: Vec<CodexCompWalLine> = Vec::new();
    let mut seen_serialized: std::collections::HashSet<Vec<u8>> =
        std::collections::HashSet::new();
    let mut emitted_q_keys: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        match &line.record {
            CodexCompWalRecord::QuarantineDetachOutcome { .. }
            | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. }
            | CodexCompWalRecord::CompactionStaging { .. }
            | CodexCompWalRecord::Compacted { .. } => continue,
            CodexCompWalRecord::QuarantineUnlink {
                target_path,
                quarantine_path,
                expected_dev_ino,
                ..
            }
            | CodexCompWalRecord::SecondaryDetach {
                target_path,
                quarantine_path,
                expected_dev_ino,
                ..
            } => {
                if !kept_quarantine_indices.contains(&idx) {
                    continue;
                }
                let mut adjusted = line.clone();
                if let Some(&cons_guard) = collapsed_pre_unlink_guarded.get(&idx) {
                    match &mut adjusted.record {
                        CodexCompWalRecord::QuarantineUnlink {
                            pre_unlink_guarded,
                            strict_pre_unlink_fenced,
                            ..
                        }
                        | CodexCompWalRecord::SecondaryDetach {
                            pre_unlink_guarded,
                            strict_pre_unlink_fenced,
                            ..
                        } => {
                            *pre_unlink_guarded &= cons_guard;
                            *strict_pre_unlink_fenced &= cons_guard;
                        }
                        _ => {}
                    }
                }
                let ser = serde_json::to_vec(&adjusted)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(adjusted);
                    if !quarantine_path.is_empty() {
                        let norm_q = crate::brain::archive::normalize_quarantine_key_path(
                            Path::new(quarantine_path),
                        )?;
                        if emitted_q_keys.insert(norm_q.clone()) {
                            let (st_opt, det_id) = initial_wal
                                .quarantine_states
                                .get(&norm_q)
                                .copied()
                                .unwrap_or((None, None));
                            push_quarantine_state_lines(
                                &mut compacted_lines,
                                target_path.clone(),
                                quarantine_path.clone(),
                                *expected_dev_ino,
                                st_opt,
                                det_id,
                            );
                        }
                    }
                }
            }
            CodexCompWalRecord::Swap { .. } | CodexCompWalRecord::CreateOnlyStaging { .. } => {
                if !kept_swap_or_staging_indices.contains(&idx) {
                    continue;
                }
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
            CodexCompWalRecord::ExchangeDisplacedObserved { swap_path, .. }
            | CodexCompWalRecord::ExchangeDisplacedVerified { swap_path, .. } => {
                let needed = kept_swap_paths.contains(swap_path)
                    || (!swap_path.is_empty()
                        && sibling_or_iso_exists_strict(Path::new(swap_path))?);
                if !needed {
                    continue;
                }
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
            CodexCompWalRecord::Committed { .. } => {
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
        }
    }

    if compacted_lines.is_empty()
        && let Some(first_non_outcome) = initial_wal.lines.iter().find(|l| {
            !matches!(
                l.record,
                CodexCompWalRecord::QuarantineDetachOutcome { .. }
                    | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. }
                    | CodexCompWalRecord::CompactionStaging { .. }
                    | CodexCompWalRecord::Compacted { .. }
            )
        })
    {
        compacted_lines.push(first_non_outcome.clone());
        if let CodexCompWalRecord::QuarantineUnlink {
            target_path,
            quarantine_path,
            expected_dev_ino,
            ..
        }
        | CodexCompWalRecord::SecondaryDetach {
            target_path,
            quarantine_path,
            expected_dev_ino,
            ..
        } = &first_non_outcome.record
            && !quarantine_path.is_empty()
            && let Ok(norm_q) =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))
            && let Some((st_opt, det_id)) = initial_wal.quarantine_states.get(&norm_q).copied()
        {
            push_quarantine_state_lines(
                &mut compacted_lines,
                target_path.clone(),
                quarantine_path.clone(),
                *expected_dev_ino,
                st_opt,
                det_id,
            );
        }
    }

    // Self-validate compacted quarantine state machine before serializing!
    let _ = resolve_codex_quarantine_states(&compacted_lines, wal_path)?;
    if compacted_lines.is_empty() {
        return Ok(());
    }
    let mut compacted_bytes = Vec::new();
    // R38 P0-05: Emit leading `CompactionStaging` header as LINE 1 binding `.compact` to the exact
    // canonical WAL `(sha256, dev_ino)` so even a mid-write crash after Line 1 carries positive
    // cryptographic staging provenance on restart!
    let staging_header = CodexCompWalLine {
        thread_id: Some(id.to_string()),
        backup_dev_ino: None,
        record: CodexCompWalRecord::CompactionStaging {
            target_wal_sha256: initial_wal.sha256.clone(),
            target_wal_dev_ino: initial_wal.dev_ino,
        },
    };
    compacted_bytes.extend_from_slice(&serde_json::to_vec(&staging_header)?);
    compacted_bytes.push(b'\n');
    for l in &compacted_lines {
        compacted_bytes.extend_from_slice(&serde_json::to_vec(l)?);
        compacted_bytes.push(b'\n');
    }
    // R36 P0-04 / R37 P0-05: Cryptographically seal `.compact` covering ALL preceding bytes AND
    // embedding the authenticated predecessor WAL identity/digest so restart recovery distinguishes
    // our displaced predecessor from any concurrently displaced replacement WAL!
    let seal_line = CodexCompWalLine {
        thread_id: Some(id.to_string()),
        backup_dev_ino: None,
        record: CodexCompWalRecord::Compacted {
            wal_sha256: sha256::hex_bytes(&compacted_bytes),
            replaced_wal_sha256: Some(initial_wal.sha256.clone()),
            replaced_wal_dev_ino: initial_wal.dev_ino,
        },
    };
    compacted_bytes.extend_from_slice(&serde_json::to_vec(&seal_line)?);
    compacted_bytes.push(b'\n');
    if !force_compact && (compacted_bytes.len() as u64) >= cur_wal_len {
        return Ok(());
    }
    if compacted_bytes.len() > MAX_CODEX_COMP_WAL_BYTES {
        return Ok(());
    }
    let compacted_sha = sha256::hex_bytes(&compacted_bytes);
    let locks_dir = codex_home.join("thread-writer-locks");
    let compact_path = codex_thread_comp_wal_compact_path(codex_home, id);

    // Phase 4 (`R35` P0-02 / `R36` P0-04): Write sealed deterministic `.compact` sibling, validate
    // it through the full WAL parser (requiring `is_compaction_sealed && torn_tail_repaired.is_none()`),
    // bracket canonical WAL verification AFTER hashing, and install via atomic `RENAME_EXCHANGE`
    // while holding `wal_fd` (proving exact displaced inode == `orig_wal_id`, with reverse-exchange
    // protection on concurrent replacement) or bracketed single-syscall POSIX `renameat` fallback!
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let orig_wal_id = initial_wal.dev_ino.ok_or_else(|| {
            anyhow::anyhow!(
                "missing Unix inode pin for Codex WAL compaction on {} (R35 P0-02)",
                wal_path.display()
            )
        })?;
        let dir_fd = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
        let wal_c = CString::new(codex_thread_comp_wal_name(id).as_bytes())?;
        let compact_c = CString::new(codex_thread_comp_wal_compact_name(id).as_bytes())?;
        let euid = unsafe { libc::geteuid() };

        // Pin open canonical WAL descriptor and verify BOTH `(dev, ino)` AND exact SHA-256,
        // re-checking BOTH `fstat(f)` AND `fstatat(wal_c)` STRICTLY AFTER hashing (`R36` P0-04)!
        let wal_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if wal_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed opening canonical Codex WAL {} for pinned compaction (R35 P0-02)",
                    wal_path.display()
                )
            });
        }
        let mut wal_fd = unsafe { fs::File::from_raw_fd(wal_raw) };
        let mut orig_wal_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(wal_fd.as_raw_fd(), &mut orig_wal_st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed initial fstat on canonical Codex WAL during compaction (R38 P0-05)");
        }
        let check_wal_identity_at = |f: &fs::File,
                                     name_c: &CString,
                                     expected_st: &libc::stat,
                                     check_ctime: bool|
         -> Result<libc::stat> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstat on canonical Codex WAL during compaction (R35 P0-02)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (st.st_nlink as u64) != 1
                || (st.st_dev as u64, st.st_ino as u64) != orig_wal_id
                || !codex_wal_uid_matches(st.st_uid, euid)
                || (st.st_size as u64) != cur_wal_len
                || st.st_mtime != expected_st.st_mtime
                || st.st_mtime_nsec != expected_st.st_mtime_nsec
                || (check_ctime
                    && (st.st_ctime != expected_st.st_ctime
                        || st.st_ctime_nsec != expected_st.st_ctime_nsec))
            {
                bail!(
                    "Codex compensation WAL {} changed inode, links, size, timestamps, or owner during compaction (R35 P0-02 / R36 P0-04 / R38 P0-05)",
                    wal_path.display()
                );
            }
            let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut dir_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstatat on canonical Codex WAL during compaction (R35 P0-02)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (dir_st.st_dev as u64, dir_st.st_ino as u64) != orig_wal_id
                || (dir_st.st_nlink as u64) != 1
                || (dir_st.st_size as u64) != cur_wal_len
                || dir_st.st_mtime != st.st_mtime
                || dir_st.st_mtime_nsec != st.st_mtime_nsec
                || dir_st.st_ctime != st.st_ctime
                || dir_st.st_ctime_nsec != st.st_ctime_nsec
            {
                bail!(
                    "Codex compensation WAL {} was concurrently replaced or modified during compaction (R35 P0-02 / R36 P0-04 / R38 P0-05)",
                    wal_path.display()
                );
            }
            Ok(st)
        };
        let verify_wal_pinned_at = |f: &mut fs::File,
                                    name_c: &CString,
                                    expected_st: &libc::stat,
                                    check_ctime: bool|
         -> Result<libc::stat> {
            let st_pre = check_wal_identity_at(f, name_c, expected_st, check_ctime)?;
            f.seek(SeekFrom::Start(0))?;
            let mut buf = Vec::new();
            f.take((MAX_CODEX_COMP_WAL_BYTES as u64).saturating_add(1))
                .read_to_end(&mut buf)?;
            if buf.len() > MAX_CODEX_COMP_WAL_BYTES
                || (buf.len() as u64) != cur_wal_len
                || !sha256::hex_bytes(&buf).eq_ignore_ascii_case(&initial_wal.sha256)
            {
                bail!(
                    "Codex compensation WAL {} drifted in content during compaction (R35 P0-02 / R38 P0-05)",
                    wal_path.display()
                );
            }
            // R36 P0-04 / R38 P0-05: Re-verify BOTH pinned FD and directory entry strictly AFTER
            // hashing (including `st_ctime` stability across the hash)!
            check_wal_identity_at(f, name_c, &st_pre, true)
        };
        orig_wal_st = verify_wal_pinned_at(&mut wal_fd, &wal_c, &orig_wal_st, true)?;

        let c_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                compact_c.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if c_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed creating deterministic Codex WAL compaction sibling {} (R35 P0-02)",
                    compact_path.display()
                )
            });
        }
        let mut compact_fd = unsafe { fs::File::from_raw_fd(c_raw) };
        compact_fd.write_all(&compacted_bytes)?;
        compact_fd.sync_all()?;
        crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        let mut compact_sealed_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(compact_fd.as_raw_fd(), &mut compact_sealed_st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed fstat on synced Codex WAL compaction sibling (R35 P0-02)");
        }
        #[allow(clippy::unnecessary_cast)]
        let compact_id = (compact_sealed_st.st_dev as u64, compact_sealed_st.st_ino as u64);

        // Full round-trip validation of sealed `.compact` through `read_and_validate_codex_comp_wal`
        // BEFORE atomically installing it onto `wal_path`!
        let parsed_compact = read_and_validate_codex_comp_wal(codex_home, id, &compact_path)?;
        if parsed_compact.dev_ino != Some(compact_id)
            || !parsed_compact.sha256.eq_ignore_ascii_case(&compacted_sha)
            || !parsed_compact.is_compaction_sealed
            || parsed_compact.is_committed
            || parsed_compact.torn_tail_repaired.is_some()
        {
            bail!(
                "Codex WAL compaction sibling {} failed pre-install self-validation (R35 P0-02 / R36 P0-04)",
                compact_path.display()
            );
        }

        #[cfg(test)]
        if TEST_CODEX_COMPACT_ABORT_BEFORE_RENAME_ONCE.replace(false) {
            bail!(
                "simulated crash after syncing deterministic Codex WAL compaction sibling {} and before atomic renameat (R35 P0-02)",
                compact_path.display()
            );
        }

        // R36 P0-04 / R37 P0-05 / R38 P0-05: Full descriptor-pinned verification of `.compact`
        // checking `fstat` + `fstatat` (`size + mtime + ctime`) before AND after SHA-256!
        let check_compact_identity_at = |f: &fs::File,
                                         name_c: &CString,
                                         expected_st: &libc::stat,
                                         check_ctime: bool|
         -> Result<libc::stat> {
            let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstat on Codex WAL compaction sibling (R37 P0-05)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (f_st.st_dev as u64, f_st.st_ino as u64) != compact_id
                || (f_st.st_nlink as u64) != 1
                || !codex_wal_uid_matches(f_st.st_uid, euid)
                || (f_st.st_size as usize) != compacted_bytes.len()
                || f_st.st_mtime != expected_st.st_mtime
                || f_st.st_mtime_nsec != expected_st.st_mtime_nsec
                || (check_ctime
                    && (f_st.st_ctime != expected_st.st_ctime
                        || f_st.st_ctime_nsec != expected_st.st_ctime_nsec))
            {
                bail!(
                    "Codex WAL compaction sibling {} changed inode, links, owner, size, or timestamps (R37 P0-05 / R38 P0-05)",
                    compact_path.display()
                );
            }
            let mut c_dir_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut c_dir_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstatat on Codex WAL compaction sibling (R37 P0-05)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (c_dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (c_dir_st.st_dev as u64, c_dir_st.st_ino as u64) != compact_id
                || (c_dir_st.st_nlink as u64) != 1
                || (c_dir_st.st_size as usize) != compacted_bytes.len()
                || c_dir_st.st_mtime != f_st.st_mtime
                || c_dir_st.st_mtime_nsec != f_st.st_mtime_nsec
                || c_dir_st.st_ctime != f_st.st_ctime
                || c_dir_st.st_ctime_nsec != f_st.st_ctime_nsec
            {
                bail!(
                    "Codex WAL compaction sibling {} drifted before/after install (R35 P0-02 / R36 P0-04 / R37 P0-05 / R38 P0-05)",
                    compact_path.display()
                );
            }
            Ok(f_st)
        };
        let verify_compact_pinned_at = |f: &mut fs::File,
                                        name_c: &CString,
                                        expected_st: &libc::stat,
                                        check_ctime: bool|
         -> Result<libc::stat> {
            let st_pre = check_compact_identity_at(f, name_c, expected_st, check_ctime)?;
            f.seek(SeekFrom::Start(0))?;
            let mut buf = Vec::new();
            f.take((MAX_CODEX_COMP_WAL_BYTES as u64).saturating_add(1))
                .read_to_end(&mut buf)?;
            if buf.len() != compacted_bytes.len()
                || !sha256::hex_bytes(&buf).eq_ignore_ascii_case(&compacted_sha)
            {
                bail!(
                    "Codex WAL compaction sibling {} drifted in content (same-size edit caught; R37 P0-05)",
                    compact_path.display()
                );
            }
            check_compact_identity_at(f, name_c, &st_pre, true)
        };
        verify_wal_pinned_at(&mut wal_fd, &wal_c, &orig_wal_st, true)?;
        verify_compact_pinned_at(&mut compact_fd, &compact_c, &compact_sealed_st, true)?;
        check_wal_identity_at(&wal_fd, &wal_c, &orig_wal_st, true)?;
        check_compact_identity_at(&compact_fd, &compact_c, &compact_sealed_st, true)?;

        // Prefer atomic `RENAME_EXCHANGE` while STILL holding BOTH `wal_fd` and `compact_fd` so
        // BOTH installed (`wal_c == compact_id`) AND displaced (`compact_c == orig_wal_id`) objects
        // are identity+content verified before AND after `fsync_dir` strictly before retiring
        // displaced `compact_c` (`R37` P0-05 / `R38` P0-05)!
        #[cfg(test)]
        let forced_exchange_unsupported =
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.with(|c| {
                let n = c.get();
                if n > 0 {
                    c.set(n - 1);
                    true
                } else {
                    false
                }
            });
        #[cfg(not(test))]
        let forced_exchange_unsupported = false;
        let exchange_res = if forced_exchange_unsupported {
            Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
        } else {
            crate::brain::archive::atomic_exchange_in_dir_fd(
                dir_fd.as_raw_fd(),
                &compact_c,
                &wal_c,
            )
        };
        match exchange_res {
            Ok(()) => {
                #[cfg(test)]
                if TEST_CODEX_COMPACT_ABORT_IMMEDIATELY_AFTER_EXCHANGE_ONCE.replace(false) {
                    drop(compact_fd);
                    drop(wal_fd);
                    bail!(
                        "simulated crash immediately after compaction exchange before displaced verification or dir sync (R38 P0-05)"
                    );
                }
                let mut disp_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        &mut disp_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    let st_err = std::io::Error::last_os_error();
                    drop(compact_fd);
                    drop(wal_fd);
                    return Err(st_err).with_context(|| {
                        format!(
                            "failed verifying displaced Codex WAL at {} after compaction exchange (R36 P0-04 / R37 P0-05)",
                            compact_path.display()
                        )
                    });
                }
                #[allow(clippy::unnecessary_cast)]
                let displaced_id = (disp_st.st_dev as u64, disp_st.st_ino as u64);
                if displaced_id != orig_wal_id {
                    // Concurrent independent writer replaced `wal_c`! Restore it via reverse
                    // exchange ONLY if both paths still hold our exact swapped inodes, propagating
                    // EVERY reverse-exchange and dir-fsync failure loudly (`R37` P0-05)!
                    let mut cur_w_st: libc::stat = unsafe { std::mem::zeroed() };
                    #[allow(clippy::unnecessary_cast)]
                    let can_reverse = unsafe {
                        libc::fstatat(
                            dir_fd.as_raw_fd(),
                            wal_c.as_ptr(),
                            &mut cur_w_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } == 0
                        && (cur_w_st.st_dev as u64, cur_w_st.st_ino as u64) == compact_id;
                    let reverse_note = if can_reverse {
                        match crate::brain::archive::atomic_exchange_in_dir_fd(
                            dir_fd.as_raw_fd(),
                            &compact_c,
                            &wal_c,
                        ) {
                            Ok(()) => String::new(),
                            Err(re) => format!("; AND reverse exchange failed ({re})"),
                        }
                    } else {
                        "; reverse exchange skipped because canonical WAL already moved".to_string()
                    };
                    drop(compact_fd);
                    drop(wal_fd);
                    let sync_note = match crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "concurrent replacement of Codex WAL {} detected during compaction exchange (displaced {displaced_id:?} != pinned {orig_wal_id:?}; R36 P0-04 / R37 P0-05){reverse_note}{sync_note}",
                        wal_path.display()
                    );
                }
                // R37 P0-05 / R38 P0-05: Validate BOTH installed `wal_c` (`compact_fd` ==
                // `compacted_sha`) AND displaced `compact_c` (`wal_fd` == `initial_wal.sha256`),
                // sync the parent directory, AND re-verify BOTH pinned participants (including
                // post-exchange `mtime + ctime` AND full SHA-256!) STRICTLY BEFORE unlinking
                // displaced predecessor `compact_c`!
                let installed_post_ex_st =
                    verify_compact_pinned_at(&mut compact_fd, &wal_c, &compact_sealed_st, false)?;
                let displaced_post_ex_st =
                    verify_wal_pinned_at(&mut wal_fd, &compact_c, &orig_wal_st, false)?;
                crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                #[cfg(test)]
                if TEST_CODEX_COMPACT_ABORT_AFTER_EXCHANGE_BEFORE_DISPLACED_UNLINK_ONCE
                    .replace(false)
                {
                    drop(compact_fd);
                    drop(wal_fd);
                    bail!(
                        "simulated crash after compaction exchange and before unlinking displaced predecessor {} (R37 P0-05)",
                        compact_path.display()
                    );
                }
                // Post-sync full + O(1) revalidation of BOTH installed `wal_c` AND displaced
                // `compact_c` strictly before retiring displaced `compact_c` (`R38` P0-05)!
                verify_compact_pinned_at(&mut compact_fd, &wal_c, &installed_post_ex_st, true)?;
                verify_wal_pinned_at(&mut wal_fd, &compact_c, &displaced_post_ex_st, true)?;
                check_compact_identity_at(&compact_fd, &wal_c, &installed_post_ex_st, true)?;
                check_wal_identity_at(&wal_fd, &compact_c, &displaced_post_ex_st, true)?;
                if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), compact_c.as_ptr(), 0) } != 0 {
                    let u_err = std::io::Error::last_os_error();
                    if u_err.raw_os_error() != Some(libc::ENOENT) {
                        drop(compact_fd);
                        drop(wal_fd);
                        return Err(u_err).with_context(|| {
                            format!(
                                "failed unlinking displaced predecessor Codex WAL {} after compaction exchange (R37 P0-05)",
                                compact_path.display()
                            )
                        });
                    }
                }
            }
            Err(ex_err) if crate::brain::archive::is_unsupported_rename_err(&ex_err) => {
                #[cfg(test)]
                TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT.set(
                    TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT
                        .get()
                        .saturating_add(1),
                );
                // R38 P0-05: Run FULL pinned verification on canonical `wal_fd` (catching any
                // same-size edit during staging hash!) AND O(1) timestamp-checked verification on
                // BOTH entries immediately before `renameat`!
                verify_wal_pinned_at(&mut wal_fd, &wal_c, &orig_wal_st, true)?;
                check_compact_identity_at(&compact_fd, &compact_c, &compact_sealed_st, true)?;
                check_wal_identity_at(&wal_fd, &wal_c, &orig_wal_st, true)?;
                if unsafe {
                    libc::renameat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        dir_fd.as_raw_fd(),
                        wal_c.as_ptr(),
                    )
                } != 0
                {
                    let rename_err = std::io::Error::last_os_error();
                    drop(compact_fd);
                    drop(wal_fd);
                    return Err(rename_err).with_context(|| {
                        format!(
                            "atomic renameat failed installing Codex WAL compaction sibling {} onto {} (canonical WAL intact; R35 P0-02)",
                            compact_path.display(),
                            wal_path.display()
                        )
                    });
                }
                verify_compact_pinned_at(&mut compact_fd, &wal_c, &compact_sealed_st, false)?;
            }
            Err(ex_err) => {
                drop(compact_fd);
                drop(wal_fd);
                return Err(ex_err).with_context(|| {
                    format!(
                        "atomic exchange failed installing Codex WAL compaction sibling {} onto {} (canonical WAL intact; R36 P0-04)",
                        compact_path.display(),
                        wal_path.display()
                    )
                });
            }
        }
        drop(compact_fd);
        drop(wal_fd);
        #[cfg(test)]
        if TEST_CODEX_COMPACT_ABORT_AFTER_INSTALL_BEFORE_SYNC_ONCE.replace(false) {
            bail!(
                "simulated crash after installing compacted Codex WAL {} and before directory fsync (R36 P0-04)",
                wal_path.display()
            );
        }
        crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        let reloaded = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
        if !reloaded.sha256.eq_ignore_ascii_case(&compacted_sha) {
            bail!(
                "reloaded compacted Codex WAL {} digest mismatch after atomic install (R35 P0-02)",
                wal_path.display()
            );
        }
        *initial_wal = reloaded;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write as _;
        let (live_wal_sha, _) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            wal_path,
            MAX_CODEX_COMP_WAL_BYTES as u64,
        )?;
        if !live_wal_sha.eq_ignore_ascii_case(&initial_wal.sha256) {
            bail!(
                "Codex compensation WAL {} drifted before compaction (R35 P0-02)",
                wal_path.display()
            );
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&compact_path)?;
        f.write_all(&compacted_bytes)?;
        f.sync_all()?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
        let parsed_compact = read_and_validate_codex_comp_wal(codex_home, id, &compact_path)?;
        if !parsed_compact.sha256.eq_ignore_ascii_case(&compacted_sha)
            || !parsed_compact.is_compaction_sealed
            || parsed_compact.is_committed
            || parsed_compact.torn_tail_repaired.is_some()
        {
            bail!(
                "Codex WAL compaction sibling {} failed pre-install self-validation (R35 P0-02 / R36 P0-04)",
                compact_path.display()
            );
        }
        let (recheck_sha, _) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            wal_path,
            MAX_CODEX_COMP_WAL_BYTES as u64,
        )?;
        if !recheck_sha.eq_ignore_ascii_case(&initial_wal.sha256) {
            bail!(
                "Codex compensation WAL {} drifted before compaction install (R35 P0-02)",
                wal_path.display()
            );
        }
        fs::rename(&compact_path, wal_path)?;
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
        *initial_wal = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
    }
    Ok(())
}

/// Reconcile any leftover `.rm-*` / `.swap-*` / `.quarantine-*` Codex rollout compensation
/// artifacts for ONE specific thread `id` ONLY while holding its exclusive
/// `thread-writer-locks/<id>.lock` (`R10-04` & Blocker #4).
///
/// Direction-aware semantics for `CodexCompWalRecord::Swap` (always rollback `B -> A`):
/// - `replacement_sha256` is the original preimage `A` to restore;
/// - `expected_displaced_sha256` / `expected_displaced_dev_ino` is the failed publication `B`.
///
/// If a durable `CodexCompWalRecord::Committed` record is already present in the WAL (`R21` §2.1),
/// restoration already committed — jump straight to finishing ownership-verified `.bak`/WAL cleanup!
pub(crate) fn reconcile_codex_compensation_wal_for_thread(
    codex_home: &Path,
    id: &str,
    _held_lock: &fs::File,
) -> Result<()> {
    let wal_path = codex_thread_comp_wal_path(codex_home, id);
    let expected_bak_pre = codex_thread_comp_backup_path(codex_home, id);
    // R19/R20 Blocker #6: If `wal_path.iso` was left frozen at `0400` during interrupted WAL
    // retirement AND parses as OUR valid thread-bound WAL, restore its `0600` mode cleanly so
    // future `O_WRONLY | O_APPEND` writes never hit `EACCES`!
    let mut wal_iso_restore: Option<((u64, u64), String, u32)> = None;
    if let Some(wal_iso) = crate::brain::archive::iso_sibling_path_for(&wal_path)
        && wal_iso != wal_path
        && fs::symlink_metadata(&wal_iso).is_ok()
        && let Ok(parsed_iso) = read_and_validate_codex_comp_wal(codex_home, id, &wal_iso)
        && let Some(ino) = parsed_iso.dev_ino
    {
        wal_iso_restore = Some((ino, parsed_iso.sha256, 0o600));
    }
    let wal_iso_hints: Vec<((u64, u64), &str, u32)> = wal_iso_restore
        .as_ref()
        .map(|(ino, sha, m)| vec![(*ino, sha.as_str(), *m)])
        .unwrap_or_default();
    crate::brain::archive::recover_interrupted_iso_sibling(&wal_path, &wal_iso_hints)?;
    // R35 P0-02: Recover any deterministic `.compact` staging sibling BEFORE checking if canonical
    // `wal_path` is absent (NEVER treat missing canonical WAL as complete when `.compact` exists!).
    recover_codex_comp_wal_compact_sibling(codex_home, id, &wal_path)?;
    match fs::symlink_metadata(&wal_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::brain::archive::recover_interrupted_iso_sibling(&expected_bak_pre, &[])?;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
        Ok(m) if !m.is_file() || m.file_type().is_symlink() => {
            bail!(
                "refusing non-regular Codex compensation WAL {}",
                wal_path.display()
            );
        }
        Ok(_) => {}
    }
    let mut initial_wal = read_and_validate_codex_comp_wal(codex_home, id, &wal_path)?;
    // If `wal_path` itself was left frozen at `0400` (crash before `renameat` during retirement),
    // restore `0600` on our verified single-link WAL so subsequent repairs/appends never hit `EACCES`!
    if let Some(w_ino) = initial_wal.dev_ino {
        crate::brain::archive::restore_frozen_single_link_mode_if_verified(
            &wal_path,
            &[(w_ino, initial_wal.sha256.as_str(), 0o600)],
        )?;
    }
    // R22/R23 §2.1: If a prior crash left a torn/unterminated trailing line (or an unpinned
    // Round-21 legacy `Committed` marker), repair it strictly IN-PLACE through a pinned open FD
    // (`O_RDWR | O_NOFOLLOW`, NO `O_CREAT`, NO `renameat`!) so a newer WAL `W2` or 2-link WAL
    // can NEVER be overwritten!
    if let Some(repaired_bytes) = initial_wal.torn_tail_repaired.as_deref() {
        repair_pinned_codex_wal_in_place(
            codex_home,
            &wal_path,
            initial_wal.dev_ino,
            &initial_wal.sha256,
            repaired_bytes,
        )?;
        initial_wal = read_and_validate_codex_comp_wal(codex_home, id, &wal_path)?;
    }
    // R20/R21 Blocker #2: Capture the IMMUTABLE creation-time `backup_dev_ino` from ONLY the FIRST
    // WAL line referencing each `backup_path` (never re-statting or widening ownership on retry!),
    // and recover any interrupted `.bak.iso` / frozen `0400` on EVERY journaled backup path!
    let mut orig_backup_identities: std::collections::BTreeMap<String, Option<(u64, u64)>> =
        std::collections::BTreeMap::new();
    type OwnedModeHint = ((u64, u64), String, u32);
    let mut bak_paths_and_hints: Vec<(PathBuf, Vec<OwnedModeHint>)> = Vec::new();
    for line in &initial_wal.lines {
        if let CodexCompWalRecord::Swap {
            backup_path: Some(bp),
            replacement_sha256,
            ..
        }
        | CodexCompWalRecord::CreateOnlyStaging {
            backup_path: Some(bp),
            replacement_sha256,
            ..
        } = &line.record
            && !orig_backup_identities.contains_key(bp)
        {
            orig_backup_identities.insert(bp.clone(), line.backup_dev_ino);
            let hints = line
                .backup_dev_ino
                .map(|b_ino| vec![(b_ino, replacement_sha256.clone(), 0o600)])
                .unwrap_or_default();
            bak_paths_and_hints.push((PathBuf::from(bp), hints));
        }
    }
    crate::brain::archive::recover_interrupted_iso_sibling(&expected_bak_pre, &[])?;
    for (bp, owned_hints) in &bak_paths_and_hints {
        let hints: Vec<((u64, u64), &str, u32)> = owned_hints
            .iter()
            .map(|(ino, sha, m)| (*ino, sha.as_str(), *m))
            .collect();
        crate::brain::archive::recover_interrupted_iso_sibling(bp, &hints)?;
        crate::brain::archive::restore_frozen_single_link_mode_if_verified(bp, &hints)?;
    }
    // R21 §2.1: If compensation already reached the durable `Committed` point on disk, skip
    // restoration (never requiring an already-cleaned `.bak`!) and finish verified cleanup!
    if initial_wal.is_committed {
        return retire_verified_codex_wal_and_backups(codex_home, id, &wal_path);
    }
    // R34 P1-02 / R35 P0-02 / R35 P1-01: Crash-safely compact near-cap WALs (including
    // distinct-UUID superseded attempts) via deterministic `.compact` + pinned single-syscall
    // POSIX `renameat` BEFORE running recovery appends!
    compact_codex_comp_wal_if_near_cap(codex_home, id, &wal_path, &mut initial_wal)?;
    let mut quarantine_states = initial_wal.quarantine_states;
    let quarantine_pre_unlink_guarded = initial_wal.quarantine_pre_unlink_guarded;
    let records: Vec<CodexCompWalRecord> =
        initial_wal.lines.into_iter().map(|l| l.record).collect();
    // R25 §3.1 & R29 P1-F: Correlate fallback attempts across ALL `Swap` records in this WAL
    // BEFORE classifying siblings! Bind modern fallback `.quarantine-<uuid>` records strictly by
    // `(target_path, paired_swap_path, staging_dev_ino)` so an earlier fallback record NEVER
    // aliases a later distinct `.swap-*` attempt after inode reuse; keep legacy 2-field
    // correlation ONLY for pre-R29 records lacking `paired_swap_path`.
    type VerifiedDisplacedKey = (String, String, Option<(u64, u64)>);
    let mut fallback_paired: std::collections::HashSet<VerifiedDisplacedKey> =
        std::collections::HashSet::new();
    let mut fallback_legacy_attempts: std::collections::HashSet<(String, Option<(u64, u64)>)> =
        std::collections::HashSet::new();
    let mut fallback_legacy_targets_no_ino: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // R26 §3.1 / R28 P1-06 / R29 P0-A / R32 P0-01: Track EVERY exact `(target_path, swap_path,
    // staging_dev_ino)` tuple whose terminal disposition (`ExchangeDisplacedVerified`) OR
    // immediate post-exchange displaced inode (`ExchangeDisplacedObserved`) was durably persisted!
    let verified_displaced_tuples: std::cell::RefCell<
        std::collections::HashSet<VerifiedDisplacedKey>,
    > = std::cell::RefCell::new(std::collections::HashSet::new());
    type ObservedDisplacedEntry = ((u64, u64), bool);
    let observed_displaced_map: std::cell::RefCell<
        std::collections::HashMap<VerifiedDisplacedKey, ObservedDisplacedEntry>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());
    for rec in &records {
        match rec {
            CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                staging_dev_ino,
                paired_swap_path,
                ..
            } if !swap_path.is_empty()
                && is_codex_fallback_quarantine_name(Path::new(swap_path)) =>
            {
                if let Some(psp) = paired_swap_path {
                    fallback_paired.insert((target_path.clone(), psp.clone(), *staging_dev_ino));
                } else {
                    fallback_legacy_attempts.insert((target_path.clone(), *staging_dev_ino));
                    if staging_dev_ino.is_none() {
                        fallback_legacy_targets_no_ino.insert(target_path.clone());
                    }
                }
            }
            CodexCompWalRecord::ExchangeDisplacedObserved {
                target_path,
                swap_path,
                staging_dev_ino,
                displaced_dev_ino,
                preimage_verified,
            } => {
                if !target_path.is_empty() && !swap_path.is_empty() {
                    let key = (target_path.clone(), swap_path.clone(), *staging_dev_ino);
                    let mut obs_map = observed_displaced_map.borrow_mut();
                    if let Some(&(prev_id, prev_v)) = obs_map.get(&key) {
                        if prev_id != *displaced_dev_ino {
                            bail!(
                                "Codex compensation WAL {} contains conflicting ExchangeDisplacedObserved records for {} ({prev_id:?} vs {:?}) (R33 P0-01)",
                                wal_path.display(),
                                swap_path,
                                displaced_dev_ino
                            );
                        }
                        // Conservative join: if ANY observation for this key lacked
                        // `preimage_verified` (historical Round-33 record!), preserve `false`!
                        obs_map.insert(key, (prev_id, prev_v && *preimage_verified));
                    } else {
                        obs_map.insert(key, (*displaced_dev_ino, *preimage_verified));
                    }
                }
            }
            CodexCompWalRecord::ExchangeDisplacedVerified {
                target_path,
                swap_path,
                staging_dev_ino,
            } => {
                if !target_path.is_empty() && !swap_path.is_empty() {
                    verified_displaced_tuples.borrow_mut().insert((
                        target_path.clone(),
                        swap_path.clone(),
                        *staging_dev_ino,
                    ));
                }
            }
            _ => {}
        }
    }
    let record_exchange_observed =
        |t_path: &Path,
         s_path: &Path,
         st_dev_ino: Option<(u64, u64)>,
         disp_dev_ino: (u64, u64)|
         -> Result<()> {
            let t_str = t_path.display().to_string();
            let s_str = s_path.display().to_string();
            let key = (t_str.clone(), s_str.clone(), st_dev_ino);
            if observed_displaced_map.borrow().get(&key).copied() == Some((disp_dev_ino, true)) {
                return Ok(());
            }
            append_codex_comp_wal_for_thread_with_class(
                codex_home,
                id,
                None,
                &CodexCompWalRecord::ExchangeDisplacedObserved {
                    target_path: t_str,
                    swap_path: s_str,
                    staging_dev_ino: st_dev_ino,
                    displaced_dev_ino: disp_dev_ino,
                    preimage_verified: true,
                },
                CodexWalWriteClass::RecoveryDisposition,
            )?;
            observed_displaced_map
                .borrow_mut()
                .insert(key, (disp_dev_ino, true));
            Ok(())
        };
    let record_exchange_disposition =
        |t_path: &Path, s_path: &Path, st_dev_ino: Option<(u64, u64)>| -> Result<()> {
            let t_str = t_path.display().to_string();
            let s_str = s_path.display().to_string();
            let key = (t_str.clone(), s_str.clone(), st_dev_ino);
            if verified_displaced_tuples.borrow().contains(&key) {
                return Ok(());
            }
            append_codex_comp_wal_for_thread_with_class(
                codex_home,
                id,
                None,
                &CodexCompWalRecord::ExchangeDisplacedVerified {
                    target_path: t_str,
                    swap_path: s_str,
                    staging_dev_ino: st_dev_ino,
                },
                CodexWalWriteClass::RecoveryDisposition,
            )?;
            verified_displaced_tuples.borrow_mut().insert(key);
            Ok(())
        };
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CodexSwapUnexpectedDisposition {
        AffirmativelyObserved,
        Contradicted,
        Unobserved,
    }
    let classify_codex_unexpected_swap = |target_path: &str,
                                          sp: &Path,
                                          staging_dev_ino: Option<(u64, u64)>,
                                          expected_displaced_dev_ino: Option<(u64, u64)>,
                                          cur_swap_dev_ino: Option<(u64, u64)>|
     -> CodexSwapUnexpectedDisposition {
        let sp_str = sp.display().to_string();
        let key = (target_path.to_string(), sp_str, staging_dev_ino);
        let is_structural_non_exchange = is_codex_fallback_quarantine_name(sp)
            || fallback_paired.contains(&key)
            || fallback_legacy_attempts.contains(&(target_path.to_string(), staging_dev_ino))
            || (staging_dev_ino.is_none() && fallback_legacy_targets_no_ino.contains(target_path));
        if is_structural_non_exchange || verified_displaced_tuples.borrow().contains(&key) {
            return CodexSwapUnexpectedDisposition::Contradicted;
        }
        // R33 P0-01 / R34 P0-01: Require agreement among `expected_displaced_dev_ino`, a
        // preimage-verified observation (`preimage_verified == true`), AND `cur_swap_dev_ino`!
        // Legacy unverified (`preimage_verified == false`) or contradictory observations fail
        // closed (`Unobserved`) preserving target, swap sibling, backup, and WAL!
        match observed_displaced_map.borrow().get(&key).copied() {
            Some((obs_id, true)) if expected_displaced_dev_ino == Some(obs_id) => {
                if cur_swap_dev_ino == Some(obs_id) {
                    CodexSwapUnexpectedDisposition::AffirmativelyObserved
                } else {
                    CodexSwapUnexpectedDisposition::Contradicted
                }
            }
            Some(_) | None => CodexSwapUnexpectedDisposition::Unobserved,
        }
    };

    // Pass 0a (`R32` P0-06 / `R33` P0-06 / `R34` P1-01 / `R35` P0-04 & P1-02): Reconcile verified
    // surviving 2-link / 3-link quarantine alias pairs STRICTLY BEFORE Pass 0 / Pass 1 processes
    // enclosing `Swap` records that require `st_nlink == 1`!
    // 1. Validate actual disk kind (`is_file() && !is_symlink()`) on EVERY owned entry (`qp`, `.iso`,
    //    `.iso2`) STRICTLY BEFORE mutating any alias (`R35` P1-02).
    // 2. Inside `before_unlink`, durably establish `Unlinking` (`None -> DetachedGuarded ->
    //    Unlinking`, or existing detached/legacy state -> `Unlinking`) under `RecoveryDisposition`
    //    STRICTLY BEFORE removing ANY 3-link companion or final 2-link alias (`R35` P0-04)!
    for rec in &records {
        let (is_secondary, target_path, quarantine_path, expected_dev_ino, expected_sha256) =
            match rec {
                CodexCompWalRecord::QuarantineUnlink {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    ..
                } => (
                    false,
                    target_path.as_str(),
                    quarantine_path.as_str(),
                    *expected_dev_ino,
                    expected_sha256.as_str(),
                ),
                CodexCompWalRecord::SecondaryDetach {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    ..
                } => (
                    true,
                    target_path.as_str(),
                    quarantine_path.as_str(),
                    *expected_dev_ino,
                    expected_sha256.as_str(),
                ),
                _ => continue,
            };
        if quarantine_path.is_empty() {
            continue;
        }
        let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
            quarantine_path,
        ))?;
        let (d_state, d_id) = quarantine_states
            .get(&norm_q)
            .copied()
            .unwrap_or((None, None));
        if matches!(
            d_state,
            Some(
                crate::brain::archive::QuarantineDetachState::Failed
                    | crate::brain::archive::QuarantineDetachState::Disposed
            )
        ) {
            continue;
        }
        let owned_id = match d_state {
            Some(
                crate::brain::archive::QuarantineDetachState::Detached
                | crate::brain::archive::QuarantineDetachState::DetachedGuarded
                | crate::brain::archive::QuarantineDetachState::Unlinking,
            ) => d_id.unwrap_or(expected_dev_ino),
            _ => expected_dev_ino,
        };
        let qp = Path::new(quarantine_path);
        let qdest = Path::new(target_path);
        // R35 P1-02: Validate actual disk kind (must be regular non-symlink) on EVERY owned entry
        // (`qp`, `.iso`, `.iso2`) strictly before any alias/iso unlink!
        let iso_opt = crate::brain::archive::iso_sibling_path_for(qp);
        let iso2_opt = crate::brain::archive::iso2_sibling_path_for(qp);
        for cand_opt in [Some(qp), iso_opt.as_deref(), iso2_opt.as_deref()] {
            if let Some(cp) = cand_opt
                && crate::brain::archive::stat_dev_ino_no_follow_strict(cp)? == Some(owned_id)
            {
                let meta = fs::symlink_metadata(cp).with_context(|| {
                    format!(
                        "failed inspecting owned Codex quarantine entry {} before Pass 0a alias cleanup (R35 P1-02)",
                        cp.display()
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    bail!(
                        "Codex quarantine entry {} holding owned inode {owned_id:?} is non-regular (symlink/dir); refusing alias mutation (R35 P1-02)",
                        cp.display()
                    );
                }
            }
        }
        let mut cur_d_state = d_state;
        if crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
            qp,
            qdest,
            owned_id,
            expected_sha256,
            None,
            || {
                if cur_d_state.is_none() {
                    append_codex_quarantine_phase_wal_with_class(
                        codex_home,
                        id,
                        qdest,
                        qp,
                        expected_dev_ino,
                        expected_sha256,
                        is_secondary,
                        crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                            detached_dev_ino: owned_id,
                        },
                        CodexWalWriteClass::RecoveryDisposition,
                    )?;
                    cur_d_state =
                        Some(crate::brain::archive::QuarantineDetachState::DetachedGuarded);
                    quarantine_states.insert(norm_q.clone(), (cur_d_state, Some(owned_id)));
                }
                if cur_d_state != Some(crate::brain::archive::QuarantineDetachState::Unlinking) {
                    append_codex_quarantine_phase_wal_with_class(
                        codex_home,
                        id,
                        qdest,
                        qp,
                        expected_dev_ino,
                        expected_sha256,
                        is_secondary,
                        crate::brain::archive::QuarantineDetachPhase::PreUnlink {
                            detached_dev_ino: owned_id,
                        },
                        CodexWalWriteClass::RecoveryDisposition,
                    )?;
                    cur_d_state = Some(crate::brain::archive::QuarantineDetachState::Unlinking);
                    quarantine_states.insert(norm_q.clone(), (cur_d_state, Some(owned_id)));
                }
                Ok(())
            },
        )? {
            #[cfg(all(test, unix))]
            if TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.replace(false) {
                bail!(
                    "simulated crash immediately after Pass 0a alias unlink for {} and before Disposed WAL (R34 P1-01)",
                    qp.display()
                );
            }
            if cur_d_state.is_none() {
                append_codex_quarantine_phase_wal_with_class(
                    codex_home,
                    id,
                    qdest,
                    qp,
                    expected_dev_ino,
                    expected_sha256,
                    is_secondary,
                    crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                        detached_dev_ino: owned_id,
                    },
                    CodexWalWriteClass::RecoveryDisposition,
                )?;
            }
            append_codex_quarantine_phase_wal_with_class(
                codex_home,
                id,
                qdest,
                qp,
                expected_dev_ino,
                expected_sha256,
                is_secondary,
                crate::brain::archive::QuarantineDetachPhase::Disposed,
                CodexWalWriteClass::RecoveryDisposition,
            )?;
            quarantine_states.insert(
                norm_q,
                (
                    Some(crate::brain::archive::QuarantineDetachState::Disposed),
                    Some(owned_id),
                ),
            );
        }
    }
    // Pass 0 (`R24`/`R25` §3.1 & §3.2): Pre-mutation sibling classification & dependency ordering
    // over ALL `Swap` records BEFORE Pass 1 installs any staged `A` into `target`!
    // 1. Drop redundant conflict aliases (`codex-comp-finish` / `codex-comp`).
    // 2. Drop interrupted 2-link quarantine fallback aliases sharing failed `B`'s inode with
    //    `target` (`st_nlink == 2 -> 1`) FIRST, so an earlier staged-`A` `.swap-*` record in the
    //    same WAL immediately succeeds replacing single-link `B` in Pass 1!
    // 3. Classify any unexpected 3rd-party `C` (at `.swap-*` or `.quarantine-*`, excluding
    //    create-only `.tmp-*`) against the INITIAL `target` state BEFORE Pass 1 mutates `target`:
    //    if `target` does NOT already hold our staged `A` (`staging_dev_ino`), `C` CANNOT be
    //    proven displaced from `target` (e.g., rejected pre-exchange or quarantine `EEXIST`
    //    occupant) — immediately preserve `C` safely as `.recovered-conflict-codex-comp` so Pass 1
    //    never mistakes newly installed `A` for a prior exchange that displaced `C`!
    for rec in &records {
        let CodexCompWalRecord::Swap {
            target_path,
            swap_path,
            staging_dev_ino,
            replacement_sha256,
            expected_displaced_sha256,
            expected_displaced_dev_ino,
            ..
        } = rec
        else {
            continue;
        };
        if swap_path.is_empty() {
            continue;
        }
        let sp = Path::new(swap_path);
        let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
        if let Some(st_id) = staging_dev_ino {
            iso_modes.push((*st_id, replacement_sha256.as_str(), 0o600));
        }
        if let Some(d_id) = expected_displaced_dev_ino {
            iso_modes.push((*d_id, expected_displaced_sha256.as_str(), 0o600));
        }
        crate::brain::archive::recover_interrupted_iso_sibling(sp, &iso_modes)?;
        match fs::symlink_metadata(sp) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let (cur_sha, cur_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            sp,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )?;
        let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
        let target = Path::new(target_path);
        if let Some(c_id) = cur_dev_ino
            && (crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                target,
                sp,
                "codex-comp-finish",
                c_id,
                || record_exchange_disposition(target, sp, *staging_dev_ino),
            )? || crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                target,
                sp,
                "codex-comp",
                c_id,
                || record_exchange_disposition(target, sp, *staging_dev_ino),
            )?)
        {
            continue;
        }
        let target_probe = probe_codex_target(target)?;
        let target_dev_ino = match &target_probe {
            CodexTargetProbe::Regular { stat, .. } => stat.map(|(d, i, _, _, _)| (d, i)),
            _ => None,
        };
        let is_staged_a = cur_sha.eq_ignore_ascii_case(replacement_sha256)
            && staging_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp));
        let is_failed_b = cur_sha.eq_ignore_ascii_case(expected_displaced_sha256)
            && expected_displaced_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp));
        if is_failed_b {
            if let Some(b_dev_ino) = cur_dev_ino
                && target_dev_ino == Some(b_dev_ino)
            {
                // R28 P0-02 / R29 P0-A: Persist durable disposition strictly INSIDE the primitive
                // immediately before unlinking the failed-B hard-link alias & update in-memory view!
                let unlinked_pair =
                    crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                        sp,
                        target,
                        b_dev_ino,
                        expected_displaced_sha256,
                        None,
                        || record_exchange_disposition(target, sp, *staging_dev_ino),
                    )?;
                if !unlinked_pair {
                    match fs::symlink_metadata(sp) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                        Ok(_) => {
                            bail!(
                                "failed to drop interrupted 2-link quarantine alias {} sharing inode with failed Codex publication {} (preserving WAL; R23/R24 §3.1)",
                                sp.display(),
                                target.display()
                            );
                        }
                    }
                }
            }
        } else if !is_staged_a && cur_dev_ino.is_some() && !is_codex_create_only_tmp_name(sp) {
            let target_already_holds_our_staged_a = matches!(
                &target_probe,
                CodexTargetProbe::Regular { sha, stat, .. }
                    if sha.eq_ignore_ascii_case(replacement_sha256)
                        && staging_dev_ino
                            .is_some_and(|exp| stat.map(|(d, i, _, _, _)| (d, i)) == Some(exp))
            );
            let unexpected_disp = classify_codex_unexpected_swap(
                target_path,
                sp,
                *staging_dev_ino,
                *expected_displaced_dev_ino,
                cur_dev_ino,
            );
            if target_already_holds_our_staged_a
                && unexpected_disp == CodexSwapUnexpectedDisposition::Unobserved
                && cur_dev_ino != target_dev_ino
            {
                // R33 P0-01: Native exchange interrupted BEFORE durable observation + unexpected
                // occupant at `sp` while `target` holds our staged `A` — cannot distinguish
                // displaced writer from an independent post-exchange replacement `X`! Fail closed
                // preserving `target`, `sp`, durable backup, and Codex WAL untouched!
                bail!(
                    "unobserved Codex exchange swap sibling {} holds unexpected occupant {:?} while target {} holds staged backup without durable ExchangeDisplacedObserved record; refusing unverified promotion and preserving target, swap sibling, backup, and WAL (R33 P0-01)",
                    sp.display(),
                    cur_dev_ino,
                    target.display()
                );
            }
            if !target_already_holds_our_staged_a
                || unexpected_disp == CodexSwapUnexpectedDisposition::Contradicted
            {
                if cur_dev_ino == target_dev_ino {
                    if !crate::brain::archive::unlink_same_inode_private_alias_if_nlink2_with_disposition(
                        sp,
                        target,
                        cur_dev_ino,
                        || record_exchange_disposition(target, sp, *staging_dev_ino),
                    )? {
                        bail!(
                            "refusing to preserve or unlink Codex sibling {} sharing inode with target {} while st_nlink != 2 (R18 #8)",
                            sp.display(),
                            target.display()
                        );
                    }
                } else {
                    let _ = crate::brain::archive::preserve_unexpected_displaced_noreplace_with_disposition(
                        target,
                        sp,
                        "codex-comp",
                        cur_dev_ino,
                        || record_exchange_disposition(target, sp, *staging_dev_ino),
                    )?;
                }
            }
        }
    }

    // Pass 1a (`R32` P0-03 & P0-06 / `R33` P0-03, P0-04, P0-06, P1-04): Reconcile ALL
    // `QuarantineUnlink` and `SecondaryDetach` records FIRST (strictly before any `Swap` record
    // requires single-link ownership!) and durably record `PreUnlink` / `Disposed` within
    // `RecoveryDisposition` headroom!
    for rec in &records {
        let (is_secondary, target_path, quarantine_path, expected_dev_ino, expected_sha256) =
            match rec {
                CodexCompWalRecord::QuarantineUnlink {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    ..
                } => (
                    false,
                    target_path.as_str(),
                    quarantine_path.as_str(),
                    *expected_dev_ino,
                    expected_sha256.as_str(),
                ),
                CodexCompWalRecord::SecondaryDetach {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    ..
                } => (
                    true,
                    target_path.as_str(),
                    quarantine_path.as_str(),
                    *expected_dev_ino,
                    expected_sha256.as_str(),
                ),
                _ => continue,
            };
        if quarantine_path.is_empty() {
            continue;
        }
        let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
            quarantine_path,
        ))?;
        let (d_state, d_id) = quarantine_states
            .get(&norm_q)
            .copied()
            .unwrap_or((None, None));
        let intent_pre_unlink_guarded = quarantine_pre_unlink_guarded
            .get(&norm_q)
            .copied()
            .unwrap_or(false);
        let mut cur_s = d_state;
        let mut cur_id = d_id;
        // R37 P0-06 / R38 P0-06: Preflight exact terminal `Disposed` WAL capacity strictly BEFORE
        // resuming reconciliation (including already-persisted `Unlinking` records where `PreUnlink`
        // is already recorded!) so physical deletion can NEVER proceed without room for `Disposed`!
        let disp_line_len = serde_json::to_vec(&CodexCompWalLine {
            thread_id: Some(id.to_string()),
            backup_dev_ino: None,
            record: CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_path.to_string(),
                quarantine_path: quarantine_path.to_string(),
                expected_dev_ino,
                state: crate::brain::archive::QuarantineDetachState::Disposed,
                detached_dev_ino: None,
            },
        })?
        .len() as u64
            + 1;
        if !matches!(
            d_state,
            Some(
                crate::brain::archive::QuarantineDetachState::Disposed
                    | crate::brain::archive::QuarantineDetachState::Failed
            )
        ) {
            preflight_codex_wal_capacity(
                codex_home,
                id,
                disp_line_len,
                CodexWalWriteClass::RecoveryDisposition,
                "resumed Codex quarantine Disposed capacity preflight (R37 P0-06 / R38 P0-06)",
            )?;
        }
        crate::brain::archive::reconcile_quarantine_unlink_full_with_guard(
            Path::new(target_path),
            Path::new(quarantine_path),
            expected_dev_ino,
            Some(expected_sha256),
            false,
            &["codex-comp-rm", "codex-comp-finish-rm"],
            d_state,
            d_id,
            intent_pre_unlink_guarded,
            |phase| {
                // R34 P1-02: Deduplicate repeated recovery phase appends in memory so retries never
                // waste recovery WAL budget!
                let already_recorded = match phase {
                    crate::brain::archive::QuarantineDetachPhase::BeforeDetach => false,
                    crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                        detached_dev_ino,
                    } => {
                        cur_s
                            == Some(crate::brain::archive::QuarantineDetachState::DetachedGuarded)
                            && cur_id == Some(detached_dev_ino)
                    }
                    crate::brain::archive::QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino,
                    } => {
                        cur_s == Some(crate::brain::archive::QuarantineDetachState::Unlinking)
                            && cur_id == Some(detached_dev_ino)
                    }
                    crate::brain::archive::QuarantineDetachPhase::DetachFailed => {
                        cur_s == Some(crate::brain::archive::QuarantineDetachState::Failed)
                    }
                    crate::brain::archive::QuarantineDetachPhase::Disposed => {
                        cur_s == Some(crate::brain::archive::QuarantineDetachState::Disposed)
                    }
                };
                if already_recorded {
                    if matches!(
                        phase,
                        crate::brain::archive::QuarantineDetachPhase::PreUnlink { .. }
                    ) {
                        preflight_codex_wal_capacity(
                            codex_home,
                            id,
                            disp_line_len,
                            CodexWalWriteClass::RecoveryDisposition,
                            "already-persisted Unlinking Disposed capacity preflight (R37 P0-06 / R38 P0-06)",
                        )?;
                    }
                    return Ok(());
                }
                append_codex_quarantine_phase_wal_with_class(
                    codex_home,
                    id,
                    Path::new(target_path),
                    Path::new(quarantine_path),
                    expected_dev_ino,
                    expected_sha256,
                    is_secondary,
                    phase,
                    CodexWalWriteClass::RecoveryDisposition,
                )?;
                match phase {
                    crate::brain::archive::QuarantineDetachPhase::BeforeDetach => {}
                    crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                        detached_dev_ino,
                    } => {
                        cur_s =
                            Some(crate::brain::archive::QuarantineDetachState::DetachedGuarded);
                        cur_id = Some(detached_dev_ino);
                    }
                    crate::brain::archive::QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino,
                    } => {
                        cur_s = Some(crate::brain::archive::QuarantineDetachState::Unlinking);
                        cur_id = Some(detached_dev_ino);
                    }
                    crate::brain::archive::QuarantineDetachPhase::DetachFailed => {
                        cur_s = Some(crate::brain::archive::QuarantineDetachState::Failed);
                        cur_id = None;
                    }
                    crate::brain::archive::QuarantineDetachPhase::Disposed => {
                        cur_s = Some(crate::brain::archive::QuarantineDetachState::Disposed);
                    }
                }
                Ok(())
            },
        )?;
        quarantine_states.insert(norm_q, (cur_s, cur_id));
    }

    // Pass 1b: reconcile `Swap` and `CreateOnlyStaging` records whose `swap_path` still exists on
    // disk FIRST (so any displaced 3rd-party writer `C` in `swap_path` is restored before Pass 2
    // evaluates absent-`swap_path` fallback records).
    let mut deferred_absent_swaps: Vec<usize> = Vec::new();
    for (idx, rec) in records.iter().enumerate() {
        match rec {
            CodexCompWalRecord::QuarantineUnlink { .. }
            | CodexCompWalRecord::SecondaryDetach { .. } => {}
            CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                staging_dev_ino,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                ..
            } => {
                if swap_path.is_empty() {
                    deferred_absent_swaps.push(idx);
                    continue;
                }
                let sp = Path::new(swap_path);
                let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
                if let Some(id) = staging_dev_ino {
                    iso_modes.push((*id, replacement_sha256.as_str(), 0o600));
                }
                if let Some(id) = expected_displaced_dev_ino {
                    iso_modes.push((*id, expected_displaced_sha256.as_str(), 0o600));
                }
                crate::brain::archive::recover_interrupted_iso_sibling(sp, &iso_modes)?;
                match fs::symlink_metadata(sp) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        deferred_absent_swaps.push(idx);
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                    Ok(_) => {}
                }
                let (cur_sha, cur_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                    sp,
                    crate::brain::archive::MAX_DRY_MASTER_BYTES,
                )?;
                let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));

                let target = Path::new(target_path);
                // R21 §2.5 & R29 P0-A: Conflict alias recognition MUST precede content-dependent
                // branch selection AND persist durable disposition strictly before unlinking!
                if let Some(c_id) = cur_dev_ino
                    && (crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                        target,
                        sp,
                        "codex-comp-finish",
                        c_id,
                        || record_exchange_disposition(target, sp, *staging_dev_ino),
                    )? || crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                        target,
                        sp,
                        "codex-comp",
                        c_id,
                        || record_exchange_disposition(target, sp, *staging_dev_ino),
                    )?)
                {
                    deferred_absent_swaps.push(idx);
                    continue;
                }
                let target_probe = probe_codex_target(target)?;
                let target_is_absent = matches!(target_probe, CodexTargetProbe::Absent);
                let target_dev_ino = match &target_probe {
                    CodexTargetProbe::Regular { stat, .. } => {
                        stat.map(|(d, i, _, _, _)| (d, i))
                    }
                    _ => None,
                };
                let target_is_failed_b = codex_target_matches_failed_b(
                    &target_probe,
                    expected_displaced_sha256,
                    *expected_displaced_dev_ino,
                );
                let target_is_already_a_same_inode = matches!(
                    &target_probe,
                    CodexTargetProbe::Regular { sha, stat, .. }
                        if sha.eq_ignore_ascii_case(replacement_sha256)
                            && cur_dev_ino.is_some()
                            && stat.map(|(d, i, _, _, _)| (d, i)) == cur_dev_ino
                );

                if cur_sha.eq_ignore_ascii_case(replacement_sha256)
                    && staging_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp))
                {
                    // `swap_path` holds our staged original preimage `A`!
                    if let Some(a_dev_ino) = cur_dev_ino {
                        if target_is_failed_b || target_is_absent {
                            // Blocker #4 & R27 §3.1 / R29 P1-A: Crashed BEFORE exchange (or after
                            // fallback quarantine of `B` leaving `target` absent) — COMPLETE
                            // restoring `A` over `B` with 2-pass confirmation hashing and durable
                            // `ExchangeDisplacedVerified` strictly BEFORE vacating `sp`!
                            // R37 P0-06 / R38 P0-06: Include intervening `ExchangeDisplacedVerified`
                            // record length inside the secondary-quarantine capacity budget so
                            // `BeforeDetach -> DetachSucceeded -> ExchangeDisplacedVerified ->
                            // PreUnlink -> Disposed` ALL fit strictly before mutating `target`!
                            let ex_ver_key = (
                                target.display().to_string(),
                                sp.display().to_string(),
                                *staging_dev_ino,
                            );
                            let ex_ver_len = if verified_displaced_tuples.borrow().contains(&ex_ver_key) {
                                0u64
                            } else {
                                serde_json::to_vec(&CodexCompWalLine {
                                    thread_id: Some(id.to_string()),
                                    backup_dev_ino: None,
                                    record: CodexCompWalRecord::ExchangeDisplacedVerified {
                                        target_path: ex_ver_key.0.clone(),
                                        swap_path: ex_ver_key.1.clone(),
                                        staging_dev_ino: *staging_dev_ino,
                                    },
                                })?
                                .len() as u64
                                    + 1
                            };
                            let outcome = crate::brain::archive::swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                                target,
                                sp,
                                *expected_displaced_dev_ino,
                                expected_displaced_sha256,
                                a_dev_ino,
                                Some(replacement_sha256.as_str()),
                                Some((replacement_sha256.as_str(), 0o600)),
                                "codex-comp-finish",
                                |rm_p, exp_id, phase| {
                                    let extra_ex = if verified_displaced_tuples
                                        .borrow()
                                        .contains(&ex_ver_key)
                                    {
                                        0
                                    } else {
                                        ex_ver_len
                                    };
                                    append_codex_quarantine_phase_wal_with_class_and_extra(
                                        codex_home,
                                        id,
                                        target,
                                        rm_p,
                                        exp_id,
                                        expected_displaced_sha256,
                                        false,
                                        phase,
                                        CodexWalWriteClass::RecoveryDisposition,
                                        extra_ex,
                                    )
                                },
                                || record_exchange_disposition(target, sp, *staging_dev_ino),
                            )?;
                            if outcome == crate::brain::archive::SwapBackOutcome::PreservedConflict {
                                let after = probe_codex_target(target)?;
                                if !codex_target_proven_replaced(
                                    &after,
                                    expected_displaced_sha256,
                                    *expected_displaced_dev_ino,
                                ) {
                                    bail!(
                                        "Codex compensation swap-back preserved conflict while target {} is absent, non-regular, or still holds failed publication (preserving WAL; R15 Blocker #1)",
                                        target.display()
                                    );
                                }
                            }
                        } else if target_is_already_a_same_inode {
                            // R28 P0-02 / R29 P0-A: Fallback `linkat(sp -> target)` completed
                            // before crash prior to `unlinkat(sp)` (`st_nlink == 2`): persist
                            // durable `ExchangeDisplacedVerified` strictly INSIDE the primitive!
                            let unlinked = crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                                sp,
                                target,
                                a_dev_ino,
                                replacement_sha256,
                                Some(0o600),
                                || record_exchange_disposition(target, sp, *staging_dev_ino),
                            )?;
                            if !unlinked {
                                match fs::symlink_metadata(sp) {
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => return Err(e.into()),
                                    Ok(_) => {
                                        bail!(
                                            "failed to unlink restored Codex swap hard-link alias {} (preserving WAL)",
                                            sp.display()
                                        );
                                    }
                                }
                            }
                        } else if matches!(target_probe, CodexTargetProbe::NonRegular) {
                            bail!(
                                "Codex compensation target {} is non-regular (symlink/dir); preserving staged preimage {} and WAL (R15 Blocker #1)",
                                target.display(),
                                sp.display()
                            );
                        } else {
                            // `target` already holds `A` (different inode) or an independent
                            // newer regular writer `C`: record durable disposition strictly BEFORE
                            // unlinking unused staging `A` (`R27` §3.1 / `R29` P0-A)!
                            record_exchange_disposition(target, sp, *staging_dev_ino)?;
                            let removed = crate::brain::archive::unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                                sp,
                                a_dev_ino,
                                Some(replacement_sha256.as_str()),
                                |q, phase| {
                                    append_codex_quarantine_phase_wal_with_class(
                                        codex_home,
                                        id,
                                        sp,
                                        q,
                                        a_dev_ino,
                                        replacement_sha256,
                                        false,
                                        phase,
                                        CodexWalWriteClass::RecoveryDisposition,
                                    )
                                },
                            )?;
                            if !removed {
                                match fs::symlink_metadata(sp) {
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => return Err(e.into()),
                                    Ok(_) => {
                                        bail!(
                                            "failed to unlink unused Codex staging file {} (preserving WAL)",
                                            sp.display()
                                        );
                                    }
                                }
                            }
                        }
                    }
                } else if cur_sha.eq_ignore_ascii_case(expected_displaced_sha256)
                    && expected_displaced_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp))
                {
                    // R14 Blocker #1 & R23 §5.3: `swap_path` holds displaced FAILED publication `B`!
                    if let Some(b_dev_ino) = cur_dev_ino {
                        if target_dev_ino == Some(b_dev_ino) {
                            // R28 P0-02 / R29 P0-A: Persist durable `ExchangeDisplacedVerified`
                            // strictly INSIDE the primitive before unlinking the 2-link alias `sp`!
                            let unlinked_pair = crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                                sp,
                                target,
                                b_dev_ino,
                                expected_displaced_sha256,
                                None,
                                || record_exchange_disposition(target, sp, *staging_dev_ino),
                            )?;
                            if !unlinked_pair {
                                match fs::symlink_metadata(sp) {
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => return Err(e.into()),
                                    Ok(_) => {
                                        bail!(
                                            "failed to drop interrupted 2-link quarantine alias {} sharing inode with failed Codex publication {} (preserving WAL; R23 §5.3)",
                                            sp.display(),
                                            target.display()
                                        );
                                    }
                                }
                            }
                            deferred_absent_swaps.push(idx);
                            continue;
                        }
                        // R27 §3.1 / R29 P0-A: `sp` holds verified displaced failed `B` — durably
                        // record `ExchangeDisplacedVerified` STRICTLY BEFORE unlinking `B`!
                        record_exchange_disposition(target, sp, *staging_dev_ino)?;
                        let removed = crate::brain::archive::unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                            sp,
                            b_dev_ino,
                            Some(expected_displaced_sha256.as_str()),
                            |q, phase| {
                                append_codex_quarantine_phase_wal_with_class(
                                    codex_home,
                                    id,
                                    sp,
                                    q,
                                    b_dev_ino,
                                    expected_displaced_sha256,
                                    false,
                                    phase,
                                    CodexWalWriteClass::RecoveryDisposition,
                                )
                            },
                        )?;
                        if !removed {
                            match fs::symlink_metadata(sp) {
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                Err(e) => return Err(e.into()),
                                Ok(_) => {
                                    bail!(
                                        "failed to unlink displaced failed Codex publication {} (preserving WAL; R14 Blocker #1)",
                                        sp.display()
                                    );
                                }
                            }
                        }
                    }
                    if target_is_absent || target_is_failed_b {
                        deferred_absent_swaps.push(idx);
                    }
                } else if let Some(c_dev_ino) = cur_dev_ino {
                    // R22/R23 §6.2: A create-only `.tmp-*` staging filename was NEVER exchanged with
                    // `target` and can NEVER hold a displaced object from `target` — preserve any
                    // independent replacement `C` untouched without renaming `C` into `target`!
                    if is_codex_create_only_tmp_name(sp) {
                        deferred_absent_swaps.push(idx);
                        continue;
                    }
                    // R23/R24 §3.2 & §5.4 / R29 P0-A / R33 P0-01:
                    // - If `target` is VACANT OR exchange provenance is `Contradicted`, persist
                    //   durable disposition strictly BEFORE unlinking/preserving `sp`!
                    // - If `target` is occupied AND provenance is `Unobserved` (and not a same-inode
                    //   2-link alias), fail closed preserving `target`, `sp`, backup, and WAL!
                    let unexpected_disp = classify_codex_unexpected_swap(
                        target_path,
                        sp,
                        *staging_dev_ino,
                        *expected_displaced_dev_ino,
                        cur_dev_ino,
                    );
                    if target_is_absent
                        || unexpected_disp == CodexSwapUnexpectedDisposition::Contradicted
                    {
                        if cur_dev_ino == target_dev_ino {
                            if !crate::brain::archive::unlink_same_inode_private_alias_if_nlink2_with_disposition(
                                sp,
                                target,
                                cur_dev_ino,
                                || record_exchange_disposition(target, sp, *staging_dev_ino),
                            )? {
                                bail!(
                                    "refusing to preserve or unlink Codex fallback sibling {} sharing inode with target {} while st_nlink != 2 (R18 #8)",
                                    sp.display(),
                                    target.display()
                                );
                            }
                        } else {
                            let _ = crate::brain::archive::preserve_unexpected_displaced_noreplace_with_disposition(
                                target,
                                sp,
                                "codex-comp",
                                cur_dev_ino,
                                || record_exchange_disposition(target, sp, *staging_dev_ino),
                            )?;
                        }
                        deferred_absent_swaps.push(idx);
                        continue;
                    }
                    // `swap_path` holds an unexpected 3rd-party writer `C` while `target` is
                    // occupied: drop any already-restored 2-link alias (persisting disposition
                    // strictly before unlink — `R29` P0-A!) before swapping `C` back or failing closed!
                    if !crate::brain::archive::unlink_same_inode_private_alias_if_nlink2_with_disposition(
                        sp,
                        target,
                        cur_dev_ino,
                        || record_exchange_disposition(target, sp, *staging_dev_ino),
                    )? {
                        if unexpected_disp == CodexSwapUnexpectedDisposition::Unobserved {
                            bail!(
                                "unobserved Codex exchange swap sibling {} holds unexpected occupant {:?} while target {} is occupied without durable ExchangeDisplacedObserved record; refusing unverified promotion and preserving target, swap sibling, backup, and WAL (R33 P0-01)",
                                sp.display(),
                                c_dev_ino,
                                target.display()
                            );
                        }
                        let ex_ver_key = (
                            target.display().to_string(),
                            sp.display().to_string(),
                            *staging_dev_ino,
                        );
                        let ex_ver_len = if verified_displaced_tuples.borrow().contains(&ex_ver_key) {
                            0u64
                        } else {
                            serde_json::to_vec(&CodexCompWalLine {
                                thread_id: Some(id.to_string()),
                                backup_dev_ino: None,
                                record: CodexCompWalRecord::ExchangeDisplacedVerified {
                                    target_path: ex_ver_key.0.clone(),
                                    swap_path: ex_ver_key.1.clone(),
                                    staging_dev_ino: *staging_dev_ino,
                                },
                            })?
                            .len() as u64
                                + 1
                        };
                        let outcome =
                            crate::brain::archive::swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
                                target,
                                sp,
                                *staging_dev_ino,
                                replacement_sha256,
                                c_dev_ino,
                                None,
                                "codex-comp",
                                |rm_p, exp_id, phase| {
                                    let extra_ex = if verified_displaced_tuples
                                        .borrow()
                                        .contains(&ex_ver_key)
                                    {
                                        0
                                    } else {
                                        ex_ver_len
                                    };
                                    append_codex_quarantine_phase_wal_with_class_and_extra(
                                        codex_home,
                                        id,
                                        target,
                                        rm_p,
                                        exp_id,
                                        replacement_sha256,
                                        true,
                                        phase,
                                        CodexWalWriteClass::RecoveryDisposition,
                                        extra_ex,
                                    )
                                },
                                || record_exchange_disposition(target, sp, *staging_dev_ino),
                            )?;
                        if outcome == crate::brain::archive::SwapBackOutcome::PreservedConflict {
                            let after = probe_codex_target(target)?;
                            if !codex_target_proven_replaced(
                                &after,
                                expected_displaced_sha256,
                                *expected_displaced_dev_ino,
                            ) {
                                deferred_absent_swaps.push(idx);
                            }
                        }
                    }
                }
            }
            CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                staging_path,
                staging_dev_ino,
                replacement_sha256,
                ..
            } => {
                // R22 §6.2: Create-only `.tmp-*` staging has distinct recovery semantics from
                // exchanged `.swap-*`: it NEVER displaced anything from `target_path`!
                // - If `staging_path` holds our exact staged `A`, drop the redundant alias (or
                //   unused temp) cleanly;
                // - If `staging_path` holds an independent replacement `C` (e.g., rejected during
                //   `before_publish`), LEAVE `C` COMPLETELY UNTOUCHED (NEVER rename `C` into a
                //   vacant `target_path` and NEVER delete `C`!) and defer to Pass 2 to restore `A`
                //   from durable `.bak`!
                if !staging_path.is_empty() {
                    let sp = Path::new(staging_path);
                    let target = Path::new(target_path);
                    let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
                    if let Some(st_id) = staging_dev_ino {
                        iso_modes.push((*st_id, replacement_sha256.as_str(), 0o600));
                        crate::brain::archive::recover_interrupted_iso_sibling_if_owned(
                            sp,
                            *st_id,
                            &iso_modes,
                        )?;
                    } else {
                        crate::brain::archive::recover_interrupted_iso_sibling(sp, &iso_modes)?;
                    }
                    if let Some(st_id) = staging_dev_ino
                        && fs::symlink_metadata(sp).is_ok()
                    {
                        let unlinked_alias =
                            crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                                sp,
                                target,
                                *st_id,
                                replacement_sha256,
                                Some(0o600),
                                || Ok(()),
                            )?;
                        if !unlinked_alias && fs::symlink_metadata(sp).is_ok() {
                            // Unlink ONLY if `sp` still holds our exact `(st_id, replacement_sha256)`;
                            // if an independent file `C` replaced `sp`, `DifferentInode` preserves `C`!
                            let _ = crate::brain::archive::unlink_regular_if_owned_held_fd_gated(
                                sp,
                                Some(*st_id),
                                replacement_sha256,
                                None,
                            )?;
                        }
                    }
                }
                deferred_absent_swaps.push(idx);
            }
            CodexCompWalRecord::QuarantineDetachOutcome { .. }
            | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. }
            | CodexCompWalRecord::ExchangeDisplacedObserved { .. }
            | CodexCompWalRecord::ExchangeDisplacedVerified { .. }
            | CodexCompWalRecord::Committed { .. }
            | CodexCompWalRecord::CompactionStaging { .. }
            | CodexCompWalRecord::Compacted { .. } => {}
        }
    }

    // R35 P1-01: If Pass 0a–Pass 1b cleaned up live siblings from a near-cap WAL, compact the
    // on-disk WAL now so Pass 2's mandatory backup restoration / Commit appends ALWAYS have ample
    // capacity!
    if !deferred_absent_swaps.is_empty()
        && fs::symlink_metadata(&wal_path)?.len() > (MAX_CODEX_COMP_WAL_BYTES - 64 * 1024) as u64
    {
        let mut live_wal = read_and_validate_codex_comp_wal(codex_home, id, &wal_path)?;
        if !live_wal.is_committed {
            compact_codex_comp_wal_if_near_cap(codex_home, id, &wal_path, &mut live_wal)?;
        }
    }

    // Pass 2 (`R12` Blocker #1 & `R15` Blocker #1): for any `Swap` / `CreateOnlyStaging` record
    // whose restoration is still pending, require AFFIRMATIVE proof of a regular-file replacement
    // differing from failed `B` before skipping!
    for idx in deferred_absent_swaps {
        if let CodexCompWalRecord::Swap {
            target_path,
            replacement_sha256,
            expected_displaced_sha256,
            expected_displaced_dev_ino,
            backup_path,
            ..
        }
        | CodexCompWalRecord::CreateOnlyStaging {
            target_path,
            replacement_sha256,
            expected_displaced_sha256,
            expected_displaced_dev_ino,
            backup_path,
            ..
        } = &records[idx]
        {
            let target = Path::new(target_path);
            let target_probe = probe_codex_target(target)?;
            if codex_target_proven_replaced(
                &target_probe,
                expected_displaced_sha256,
                *expected_displaced_dev_ino,
            ) {
                continue;
            }
            if matches!(target_probe, CodexTargetProbe::NonRegular) {
                bail!(
                    "Codex compensation target {} is non-regular (symlink/dir); refusing to retire durable backup or WAL (R15 Blocker #1)",
                    target.display()
                );
            }
            let target_is_absent = matches!(target_probe, CodexTargetProbe::Absent);
            let Some(bak_str) = backup_path.as_deref() else {
                bail!(
                    "Codex compensation for {} is incomplete (target still holds failed publication or is absent) and no durable preimage backup exists; refusing to retire compensation WAL (R12 Blocker #1)",
                    target.display()
                );
            };
            let bak = Path::new(bak_str);
            let backup_bytes = crate::brain::archive::read_regular_bounded_no_follow(
                bak,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .with_context(|| {
                format!(
                    "failed to read durable Codex preimage backup {} while failed publication remains at {} (preserving WAL; R12 Blocker #1)",
                    bak.display(),
                    target.display()
                )
            })?;
            let bak_sha = sha256::hex_bytes(&backup_bytes);
            if !bak_sha.eq_ignore_ascii_case(replacement_sha256) {
                bail!(
                    "durable Codex preimage backup {} digest mismatch ({bak_sha} != {replacement_sha256}); refusing to overwrite {} or retire WAL",
                    bak.display(),
                    target.display()
                );
            }
            let orig_bak_id = orig_backup_identities.get(bak_str).copied().flatten();
            if target_is_absent {
                if crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    target,
                    &backup_bytes,
                    0o600,
                    |stg_id, stg_path| {
                        if let Some(sp) = stg_path {
                            // R20 Blocker #2 / R35 P1-01: Propagate ONLY creation-time
                            // `orig_bak_id` AND classify this mandatory recovery restoration write
                            // under `RecoveryDisposition`!
                            append_codex_comp_wal_for_thread_with_class(
                                codex_home,
                                id,
                                orig_bak_id,
                                &CodexCompWalRecord::CreateOnlyStaging {
                                    target_path: target.display().to_string(),
                                    staging_path: sp.display().to_string(),
                                    staging_dev_ino: stg_id,
                                    replacement_sha256: replacement_sha256.clone(),
                                    expected_displaced_sha256: expected_displaced_sha256.clone(),
                                    expected_displaced_dev_ino: *expected_displaced_dev_ino,
                                    backup_path: Some(bak_str.to_string()),
                                },
                                CodexWalWriteClass::RecoveryDisposition,
                            )?;
                        }
                        Ok(())
                    },
                )?
                .is_none()
                {
                    bail!(
                        "Codex rollout {} reappeared concurrently during durable-backup compensation; retry reconciliation",
                        target.display()
                    );
                }
            } else {
                let live_stat = match target_probe {
                    CodexTargetProbe::Regular { stat, .. } => stat,
                    _ => None,
                };
                // R35 P1-04: Pin the replay `Swap` record's `expected_displaced_dev_ino` to the
                // freshly verified `live_stat` identity (falling back to `*expected_displaced_dev_ino`
                // on non-Unix) so `ExchangeDisplacedObserved { preimage_verified: true }` agrees on
                // restart even when the historical record had `expected_displaced_dev_ino: None`!
                let replay_expected_displaced_dev_ino =
                    live_stat.map(|(d, i, _, _, _)| (d, i)).or(*expected_displaced_dev_ino);
                let mut originating_swap_path: Option<String> = None;
                let res = crate::brain::archive::replace_atomic_checked_preimage_mode_with_full_wal(
                    target,
                    &backup_bytes,
                    0o600,
                    live_stat,
                    Some(expected_displaced_sha256.as_str()),
                    |stg_id, sp| {
                        if let Some(sp) = sp {
                            let sp_str = sp.display().to_string();
                            let paired_swap_path = if is_codex_fallback_quarantine_name(&sp) {
                                originating_swap_path.clone()
                            } else {
                                originating_swap_path = Some(sp_str.clone());
                                None
                            };
                            append_codex_comp_wal_for_thread_with_class(
                                codex_home,
                                id,
                                orig_bak_id,
                                &CodexCompWalRecord::Swap {
                                    target_path: target.display().to_string(),
                                    swap_path: sp_str,
                                    staging_dev_ino: stg_id,
                                    replacement_sha256: replacement_sha256.clone(),
                                    expected_displaced_sha256: expected_displaced_sha256.clone(),
                                    expected_displaced_dev_ino: replay_expected_displaced_dev_ino,
                                    backup_path: Some(bak_str.to_string()),
                                    paired_swap_path,
                                },
                                CodexWalWriteClass::RecoveryDisposition,
                            )?;
                        }
                        Ok(())
                    },
                    |stg_id, sp, obs_id| record_exchange_observed(target, sp, stg_id, obs_id),
                    |stg_id, sp| record_exchange_disposition(target, sp, stg_id),
                )?;
                if res != crate::brain::archive::CheckedReplaceResult::Replaced {
                    let after = probe_codex_target(target)?;
                    if !codex_target_proven_replaced(
                        &after,
                        expected_displaced_sha256,
                        *expected_displaced_dev_ino,
                    ) {
                        bail!(
                            "Codex durable-backup compensation did not establish a valid regular-file replacement at {} (preserving WAL; R15 Blocker #1)",
                            target.display()
                        );
                    }
                }
            }
        }
    }

    // Pass 2b (`R16` Blocker #1 / `R36` P0-05): Compact near-cap WAL if Pass 1–2 pushed it over
    // the threshold, then complete any pre-rename fresh-publication `QuarantineUnlink` removals
    // BEFORE evaluating the strictly read-only final postcondition! `SecondaryDetach` records are
    // intentionally excluded here so replay can NEVER delete a restored original `A`.
    if fs::symlink_metadata(&wal_path)?.len() > (MAX_CODEX_COMP_WAL_BYTES - 64 * 1024) as u64 {
        let mut live_wal = read_and_validate_codex_comp_wal(codex_home, id, &wal_path)?;
        if !live_wal.is_committed {
            compact_codex_comp_wal_if_near_cap(codex_home, id, &wal_path, &mut live_wal)?;
        }
    }
    for rec in &records {
        if let CodexCompWalRecord::QuarantineUnlink {
            target_path,
            expected_dev_ino,
            expected_sha256,
            ..
        } = rec
        {
            let target = Path::new(target_path);
            let before = probe_codex_target(target)?;
            if codex_target_matches_failed_b(&before, expected_sha256, Some(*expected_dev_ino)) {
                let _ = crate::brain::archive::unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                    target,
                    *expected_dev_ino,
                    Some(expected_sha256.as_str()),
                    |q, phase| {
                        append_codex_quarantine_phase_wal_with_class(
                            codex_home,
                            id,
                            target,
                            q,
                            *expected_dev_ino,
                            expected_sha256,
                            false,
                            phase,
                            CodexWalWriteClass::RecoveryDisposition,
                        )
                    },
                )?;
            }
        }
    }

    // R20 Blocker #7: If a prior crash happened AFTER unlinking a restored Codex swap hard-link
    // alias and BEFORE `fchmod(0o600)`, finish restoring `0o600` on our verified single-link
    // restored target BEFORE retiring the WAL!
    for rec in &records {
        if let CodexCompWalRecord::Swap {
            target_path,
            staging_dev_ino: Some(a_id),
            replacement_sha256,
            ..
        }
        | CodexCompWalRecord::CreateOnlyStaging {
            target_path,
            staging_dev_ino: Some(a_id),
            replacement_sha256,
            ..
        } = rec
        {
            crate::brain::archive::restore_frozen_single_link_mode_if_verified(
                Path::new(target_path),
                &[(*a_id, replacement_sha256.as_str(), 0o600)],
            )?;
        }
    }

    #[cfg(all(test, unix))]
    if TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.replace(false) {
        bail!("simulated crash after recovery exchange and before Codex WAL retirement (R27 §3.1)");
    }

    // Final read-only postcondition + WAL-generation-pinned durable `Committed` + ownership-verified
    // `.bak`/WAL retirement (`R16`–`R22`).
    retire_verified_codex_wal_and_backups(codex_home, id, &wal_path)
}

#[cfg(all(test, unix))]
std::thread_local! {
    static TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_CODEX_COMPACT_ABORT_BEFORE_RENAME_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_CODEX_COMPACT_ABORT_IMMEDIATELY_AFTER_EXCHANGE_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_CODEX_COMPACT_ABORT_AFTER_EXCHANGE_BEFORE_DISPLACED_UNLINK_ONCE:
        std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_CODEX_COMPACT_ABORT_AFTER_INSTALL_BEFORE_SYNC_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    static TEST_FORCE_CODEX_COMPACT_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Re-synchronize an already-committed WAL on restart strictly through a verified open descriptor
/// (`O_RDONLY | O_NOFOLLOW`) before deleting any `.bak`, closing interrupted `sync_all()` (`R22` §2.1)!
fn resync_pinned_committed_codex_wal(
    codex_home: &Path,
    wal_path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_wal_sha256: &str,
) -> Result<()> {
    use std::io::Read as _;
    let locks_dir = codex_home.join("thread-writer-locks");
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let exp_id = expected_dev_ino.ok_or_else(|| {
            anyhow::anyhow!(
                "missing Unix inode pin for committed Codex WAL durability re-sync {} (R23 §2.1)",
                wal_path.display()
            )
        })?;
        let wal_fname = wal_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid WAL filename {}", wal_path.display()))?;
        let dir_fd = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
        let wal_c = CString::new(wal_fname.as_bytes())?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to open committed Codex WAL {} for durability re-sync",
                    wal_path.display()
                )
            });
        }
        let mut f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).context("failed to fstat committed WAL");
        }
        let euid = unsafe { libc::geteuid() };
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (euid != 0 && st.st_uid != euid)
            || (st.st_nlink as u64) != 1
            || (st.st_dev as u64, st.st_ino as u64) != exp_id
        {
            bail!(
                "committed Codex WAL {} changed identity before durability re-sync (R22/R23 §2.1)",
                wal_path.display()
            );
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        if !sha256::hex_bytes(&buf).eq_ignore_ascii_case(expected_wal_sha256) {
            bail!(
                "committed Codex WAL {} content changed before durability re-sync (R22 §2.1)",
                wal_path.display()
            );
        }
        f.sync_all()
            .context("failed to fsync committed Codex WAL on restart")?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev_ino;
        let mut f = fs::File::open(wal_path)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        if !sha256::hex_bytes(&buf).eq_ignore_ascii_case(expected_wal_sha256) {
            bail!(
                "committed Codex WAL {} content changed before durability re-sync (R22 §2.1)",
                wal_path.display()
            );
        }
        f.sync_all()?;
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
    }
    Ok(())
}

/// Append `CodexCompWalRecord::Committed { wal_sha256 }` strictly through ONE open descriptor
/// pinned to `(expected_dev_ino, expected_wal_sha256)` (NO `O_CREAT`!), running an UNCONDITIONAL
/// production live postcondition re-check immediately before writing, calling `sync_all()` +
/// `fsync_dir_strict()`, and returning the exact post-append SHA-256 of THAT pinned descriptor
/// (`R22` §2.1)!
fn append_committed_marker_to_pinned_wal<F>(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_wal_sha256: &str,
    verify_postconditions_again: F,
) -> Result<String>
where
    F: FnOnce() -> Result<bool>,
{
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    let locks_dir = codex_home.join("thread-writer-locks");
    let rec = CodexCompWalLine {
        thread_id: Some(id.to_string()),
        backup_dev_ino: None,
        record: CodexCompWalRecord::Committed {
            wal_sha256: Some(expected_wal_sha256.to_string()),
        },
    };
    let mut line = serde_json::to_vec(&rec)?;
    line.push(b'\n');

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let exp_id = expected_dev_ino.ok_or_else(|| {
            anyhow::anyhow!(
                "missing Unix inode pin for Codex compensation WAL {} (R22 §2.1)",
                wal_path.display()
            )
        })?;
        let wal_fname = wal_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid WAL filename {}", wal_path.display()))?;
        let dir_fd = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
        let wal_c = CString::new(wal_fname.as_bytes())?;
        // STRICTLY NO `O_CREAT`: never create or adopt a replacement WAL!
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to open pinned Codex WAL {} for durable retirement commit (R22 §2.1)",
                    wal_path.display()
                )
            });
        }
        let mut f = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).context("failed to fstat pinned WAL");
        }
        let euid = unsafe { libc::geteuid() };
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (euid != 0 && st.st_uid != euid)
            || (st.st_nlink as u64) != 1
            || (st.st_dev as u64, st.st_ino as u64) != exp_id
        {
            bail!(
                "Codex compensation WAL {} was replaced or modified before durable retirement commit; refusing to commit unverified WAL (R22 §2.1)",
                wal_path.display()
            );
        }
        let mut cur_bytes = Vec::new();
        f.read_to_end(&mut cur_bytes)?;
        if !sha256::hex_bytes(&cur_bytes).eq_ignore_ascii_case(expected_wal_sha256) {
            bail!(
                "Codex compensation WAL {} bytes changed before durable retirement commit; refusing to commit unverified WAL (R22 §2.1)",
                wal_path.display()
            );
        }
        if !cur_bytes.ends_with(b"\n") {
            bail!(
                "Codex compensation WAL {} lacks trailing newline before durable retirement commit (R22 §2.1)",
                wal_path.display()
            );
        }
        // Confirm the live directory entry STILL points to `exp_id` before re-checking targets!
        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                &mut dir_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (dir_st.st_dev as u64, dir_st.st_ino as u64) != exp_id
        {
            bail!(
                "Codex compensation WAL {} pathname changed concurrently before durable retirement commit (R22 §2.1)",
                wal_path.display()
            );
        }
        // UNCONDITIONAL production second verification immediately before writing `Committed`!
        if !verify_postconditions_again()? {
            bail!(
                "Codex compensation live postcondition changed before durable retirement commit for thread `{id}`; retained durable backup and WAL (R22 §2.1)"
            );
        }
        // Final zero-sleep identity check on `wal_c` + `fstat` immediately before appending!
        let mut st_pre_w: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st_pre_w) } != 0
            || st_pre_w.st_size != st.st_size
            || (st_pre_w.st_nlink as u64) != 1
            || unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    wal_c.as_ptr(),
                    &mut dir_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            || (dir_st.st_dev as u64, dir_st.st_ino as u64) != exp_id
        {
            bail!(
                "Codex compensation WAL {} drifted immediately before writing Committed marker (R22 §2.1)",
                wal_path.display()
            );
        }
        check_codex_wal_growth_within_limit(
            cur_bytes.len() as u64,
            line.len() as u64,
            CodexWalWriteClass::CommitOrRepair,
            &format!(
                "pinned Committed marker append on Codex WAL {}",
                wal_path.display()
            ),
        )?;
        f.seek(SeekFrom::End(0))?;
        f.write_all(&line)?;
        f.sync_all()
            .context("failed to fsync Committed marker on pinned Codex WAL")?;
        // Compute exact post-commit SHA-256 through THIS SAME pinned descriptor!
        f.seek(SeekFrom::Start(0))?;
        let mut after_bytes = Vec::new();
        f.read_to_end(&mut after_bytes)?;
        let mut expected_after = cur_bytes;
        expected_after.extend_from_slice(&line);
        if after_bytes != expected_after {
            bail!(
                "Codex compensation WAL {} bytes diverged after writing Committed marker (R22 §2.1)",
                wal_path.display()
            );
        }
        let committed_sha = sha256::hex_bytes(&after_bytes);
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
        // Confirm `wal_c` STILL identifies `exp_id` after dir sync!
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                &mut dir_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (dir_st.st_dev as u64, dir_st.st_ino as u64) != exp_id
        {
            bail!(
                "Codex compensation WAL {} pathname was replaced immediately after writing Committed marker (R22 §2.1)",
                wal_path.display()
            );
        }
        Ok(committed_sha)
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev_ino;
        let mut f = fs::OpenOptions::new().read(true).write(true).open(wal_path)?;
        let mut cur_bytes = Vec::new();
        f.read_to_end(&mut cur_bytes)?;
        if !sha256::hex_bytes(&cur_bytes).eq_ignore_ascii_case(expected_wal_sha256)
            || !cur_bytes.ends_with(b"\n")
        {
            bail!(
                "Codex compensation WAL {} changed before durable retirement commit (R22 §2.1)",
                wal_path.display()
            );
        }
        if !verify_postconditions_again()? {
            bail!(
                "Codex compensation live postcondition changed before durable retirement commit for thread `{id}`; retained durable backup and WAL (R22 §2.1)"
            );
        }
        check_codex_wal_growth_within_limit(
            cur_bytes.len() as u64,
            line.len() as u64,
            CodexWalWriteClass::CommitOrRepair,
            &format!(
                "pinned Committed marker append on Codex WAL {}",
                wal_path.display()
            ),
        )?;
        f.seek(SeekFrom::End(0))?;
        f.write_all(&line)?;
        f.sync_all()?;
        f.seek(SeekFrom::Start(0))?;
        let mut after_bytes = Vec::new();
        f.read_to_end(&mut after_bytes)?;
        if after_bytes.len() != cur_bytes.len().saturating_add(line.len())
            || !after_bytes.starts_with(&cur_bytes)
            || !after_bytes.ends_with(&line)
        {
            bail!(
                "Codex compensation WAL {} diverged immediately after Committed append (R23 §4)",
                wal_path.display()
            );
        }
        let committed_sha = sha256::hex_bytes(&after_bytes);
        drop(f);
        crate::brain::archive::fsync_dir_strict(&locks_dir)?;
        Ok(committed_sha)
    }
}

/// Shared two-pass read-only postcondition + WAL-generation-pinned durable `Committed` +
/// ownership-verified `.bak`/WAL retirement used by BOTH `reconcile_codex_compensation_wal_for_thread`
/// AND live `compensate_codex_rollout` (`R16`–`R22`).
fn retire_verified_codex_wal_and_backups(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
) -> Result<()> {
    retire_verified_codex_wal_and_backups_with_hooks(codex_home, id, wal_path, None, None)
}

fn retire_verified_codex_wal_and_backups_with_hooks(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
    pre_commit_backup_hook: Option<&dyn Fn()>,
    post_commit_wal_hook: Option<&dyn Fn()>,
) -> Result<()> {
    retire_verified_codex_wal_and_backups_with_all_hooks(
        codex_home,
        id,
        wal_path,
        None,
        pre_commit_backup_hook,
        post_commit_wal_hook,
    )
}

fn retire_verified_codex_wal_and_backups_with_all_hooks(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
    after_pass_b_hook: Option<&dyn Fn()>,
    pre_commit_backup_hook: Option<&dyn Fn()>,
    post_commit_wal_hook: Option<&dyn Fn()>,
) -> Result<()> {
    let mut initial_wal = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
    if let Some(repaired_bytes) = initial_wal.torn_tail_repaired.as_deref() {
        repair_pinned_codex_wal_in_place(
            codex_home,
            wal_path,
            initial_wal.dev_ino,
            &initial_wal.sha256,
            repaired_bytes,
        )?;
        initial_wal = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
    }

    // Concurrency boundary (`R23`/`R24` §2.1 & §4.4):
    // - All Constant writers for thread `id` are serialized cooperatively by `CodexThreadWriterLock`
    //   (`flock` on `thread-writer-locks/<id>.lock`); the pinned-FD guarantees apply specifically
    //   to `repair_pinned_codex_wal_in_place` and `append_committed_marker_to_pinned_wal`.
    // - Arbitrary unsynchronized external processes bypassing `flock` remain outside POSIX
    //   multi-file atomicity. `verify_live_postconditions` narrows the out-of-lock race window
    //   by running Pass A (full streamed target verification + stat capture), Pass B (strict
    //   sibling/iso absence), and Pass C (sequential O(1) stat re-verification of all captured
    //   targets right before the final WAL check and `Committed` append).
    let verify_live_postconditions = |wal: &ParsedCodexCompWal| -> Result<bool> {
        let mut siblings_to_verify_absent: Vec<&Path> = Vec::new();
        let mut staging_owned_to_verify_absent: Vec<(&Path, Option<(u64, u64)>)> = Vec::new();
        // (target_path, expected_unix_stat, expected_non_unix_meta, expected_absent)
        #[allow(clippy::type_complexity)]
        let mut targets_to_restat: Vec<(
            &Path,
            Option<crate::brain::archive::UnixFileStatTuple>,
            Option<(u64, Option<std::time::SystemTime>)>,
            bool,
        )> = Vec::new();
        // (quarantine_path, pinned_single_owned_id):
        // - `Some(did)` for `Detached`: verify ONLY `did` is absent across `.rm-*`/`.iso`/`.iso2`.
        // `quarantine_owned_to_verify_absent`: `(quarantine_path, target_path, mode)` where:
        // - `Some((did, false))` for `Detached` / `Unlinking`: verify `did` absent at `.rm-*`/`.iso`/`.iso2`,
        // - `Some((exp_id, true))` for `LegacyDetachFailed` (`R33` P0-06): fail closed ONLY if
        //   `exp_id` STILL shares a surviving hard-link pair at BOTH `target` and `.rm-*`/`.iso`/`.iso2`
        //   (preserving unrelated occupants untouched without wedging!),
        // - `None` for ambiguous `None` / `LegacyDetachedUnpinned`: fail closed if ANY occupant
        //   exists at `.rm-*`/`.iso`/`.iso2` (`R32` P0-04 / P1-04).
        type QuarantineAbsentCheck<'a> = (&'a Path, &'a Path, Option<((u64, u64), bool)>);
        let mut quarantine_owned_to_verify_absent: Vec<QuarantineAbsentCheck<'_>> =
            Vec::new();
        // Pass A: probe ALL targets first (potentially long streamed hashes) BEFORE checking siblings!
        for line in &wal.lines {
            match &line.record {
                CodexCompWalRecord::Swap {
                    target_path,
                    swap_path,
                    staging_dev_ino,
                    expected_displaced_sha256,
                    expected_displaced_dev_ino,
                    ..
                } => {
                    let target = Path::new(target_path);
                    let after = probe_codex_target(target)?;
                    if !codex_target_proven_replaced(
                        &after,
                        expected_displaced_sha256,
                        *expected_displaced_dev_ino,
                    ) {
                        return Ok(false);
                    }
                    if let CodexTargetProbe::Regular {
                        stat,
                        non_unix_meta,
                        ..
                    } = after
                    {
                        targets_to_restat.push((target, stat, non_unix_meta, false));
                    }
                    if !swap_path.is_empty() {
                        let sp = Path::new(swap_path);
                        // R23 §5.5: Legacy Round-21 create-only `.tmp-*` `Swap` records follow the
                        // same independent-replacement exclusion as `CreateOnlyStaging` so a
                        // preserved unrelated `C` never permanently blocks WAL retirement!
                        if is_codex_create_only_tmp_name(sp) {
                            staging_owned_to_verify_absent.push((sp, *staging_dev_ino));
                        } else {
                            siblings_to_verify_absent.push(sp);
                        }
                    }
                }
                CodexCompWalRecord::CreateOnlyStaging {
                    target_path,
                    staging_path,
                    staging_dev_ino,
                    expected_displaced_sha256,
                    expected_displaced_dev_ino,
                    ..
                } => {
                    let target = Path::new(target_path);
                    let after = probe_codex_target(target)?;
                    if !codex_target_proven_replaced(
                        &after,
                        expected_displaced_sha256,
                        *expected_displaced_dev_ino,
                    ) {
                        return Ok(false);
                    }
                    if let CodexTargetProbe::Regular {
                        stat,
                        non_unix_meta,
                        ..
                    } = after
                    {
                        targets_to_restat.push((target, stat, non_unix_meta, false));
                    }
                    if !staging_path.is_empty() {
                        staging_owned_to_verify_absent
                            .push((Path::new(staging_path), *staging_dev_ino));
                    }
                }
                CodexCompWalRecord::QuarantineUnlink {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    expected_sha256,
                    ..
                } => {
                    let target = Path::new(target_path);
                    let after = probe_codex_target(target)?;
                    if matches!(after, CodexTargetProbe::NonRegular)
                        || codex_target_matches_failed_b(
                            &after,
                            expected_sha256,
                            Some(*expected_dev_ino),
                        )
                    {
                        return Ok(false);
                    }
                    match after {
                        CodexTargetProbe::Absent => {
                            targets_to_restat.push((target, None, None, true))
                        }
                        CodexTargetProbe::Regular {
                            stat,
                            non_unix_meta,
                            ..
                        } => targets_to_restat.push((target, stat, non_unix_meta, false)),
                        CodexTargetProbe::NonRegular => return Ok(false),
                    }
                    if !quarantine_path.is_empty() {
                        let norm_q = crate::brain::archive::normalize_quarantine_key_path(
                            Path::new(quarantine_path),
                        )?;
                        let (d_state, d_id) = wal
                            .quarantine_states
                            .get(&norm_q)
                            .copied()
                            .unwrap_or((None, None));
                        match d_state {
                            Some(
                                crate::brain::archive::QuarantineDetachState::Failed
                                | crate::brain::archive::QuarantineDetachState::Disposed,
                            ) => {}
                            Some(
                                crate::brain::archive::QuarantineDetachState::Detached
                                | crate::brain::archive::QuarantineDetachState::DetachedGuarded
                                | crate::brain::archive::QuarantineDetachState::Unlinking,
                            ) => {
                                quarantine_owned_to_verify_absent.push((
                                    Path::new(quarantine_path),
                                    target,
                                    d_id.map(|id| (id, false)),
                                ));
                            }
                            Some(
                                crate::brain::archive::QuarantineDetachState::LegacyDetachFailed,
                            ) => {
                                quarantine_owned_to_verify_absent.push((
                                    Path::new(quarantine_path),
                                    target,
                                    Some((*expected_dev_ino, true)),
                                ));
                            }
                            None
                            | Some(
                                crate::brain::archive::QuarantineDetachState::LegacyDetachedUnpinned,
                            ) => {
                                quarantine_owned_to_verify_absent.push((
                                    Path::new(quarantine_path),
                                    target,
                                    None,
                                ));
                            }
                        }
                    }
                }
                CodexCompWalRecord::SecondaryDetach {
                    target_path,
                    quarantine_path,
                    expected_dev_ino,
                    ..
                } => {
                    if !quarantine_path.is_empty() {
                        let norm_q = crate::brain::archive::normalize_quarantine_key_path(
                            Path::new(quarantine_path),
                        )?;
                        let (d_state, d_id) = wal
                            .quarantine_states
                            .get(&norm_q)
                            .copied()
                            .unwrap_or((None, None));
                        match d_state {
                            Some(
                                crate::brain::archive::QuarantineDetachState::Failed
                                | crate::brain::archive::QuarantineDetachState::Disposed,
                            ) => {}
                            Some(
                                crate::brain::archive::QuarantineDetachState::Detached
                                | crate::brain::archive::QuarantineDetachState::DetachedGuarded
                                | crate::brain::archive::QuarantineDetachState::Unlinking,
                            ) => {
                                quarantine_owned_to_verify_absent.push((
                                    Path::new(quarantine_path),
                                    Path::new(target_path),
                                    d_id.map(|id| (id, false)),
                                ));
                            }
                            Some(
                                crate::brain::archive::QuarantineDetachState::LegacyDetachFailed,
                            ) => {
                                quarantine_owned_to_verify_absent.push((
                                    Path::new(quarantine_path),
                                    Path::new(target_path),
                                    Some((*expected_dev_ino, true)),
                                ));
                            }
                            None
                            | Some(
                                crate::brain::archive::QuarantineDetachState::LegacyDetachedUnpinned,
                            ) => {
                                quarantine_owned_to_verify_absent.push((
                                    Path::new(quarantine_path),
                                    Path::new(target_path),
                                    None,
                                ));
                            }
                        }
                    }
                }
                CodexCompWalRecord::QuarantineDetachOutcome { .. }
                | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. } => {}
                CodexCompWalRecord::ExchangeDisplacedObserved { swap_path, .. }
                | CodexCompWalRecord::ExchangeDisplacedVerified { swap_path, .. } => {
                    if !swap_path.is_empty() {
                        siblings_to_verify_absent.push(Path::new(swap_path));
                    }
                }
                CodexCompWalRecord::Committed { .. }
                | CodexCompWalRecord::CompactionStaging { .. }
                | CodexCompWalRecord::Compacted { .. } => {}
            }
        }
        // Pass B: verify EVERY journaled sibling (and `.iso`) is absent AFTER all target hashes!
        for sib in siblings_to_verify_absent {
            if crate::brain::archive::sibling_or_iso_exists_strict(sib)? {
                return Ok(false);
            }
        }
        // R32 P0-01 / P0-04 / P1-01 / P1-04: For `.rm-*` quarantine entries (excluding terminal
        // `Failed`/`Disposed`):
        // - `Detached` (`Some(did)`): verify single authoritative `did` no longer occupies `.rm-*`,
        //   `.rm-*.iso`, OR `.rm-*.iso2` (without wedging on unrelated independent occupants).
        // - Ambiguous `None` or `LegacyDetachedUnpinned` (`None`): fail closed if ANY occupant
        //   exists at `.rm-*`, `.rm-*.iso`, OR `.rm-*.iso2` so an unknown occupant is NEVER stranded!
        for (qp, target_p, pinned_mode) in quarantine_owned_to_verify_absent {
            if let Some((did, legacy_alias_only)) = pinned_mode {
                if legacy_alias_only
                    && !crate::brain::archive::path_holds_any_dev_ino_strict(target_p, &[did])?
                {
                    continue;
                }
                if crate::brain::archive::path_holds_any_dev_ino_strict(qp, &[did])? {
                    return Ok(false);
                }
                if let Some(iso) = crate::brain::archive::iso_sibling_path_for(qp)
                    && iso != qp
                    && crate::brain::archive::path_holds_any_dev_ino_strict(&iso, &[did])?
                {
                    return Ok(false);
                }
                if let Some(iso2) = crate::brain::archive::iso2_sibling_path_for(qp)
                    && iso2 != qp
                    && crate::brain::archive::path_holds_any_dev_ino_strict(&iso2, &[did])?
                {
                    return Ok(false);
                }
            } else {
                if crate::brain::archive::sibling_or_iso_exists_strict(qp)? {
                    return Ok(false);
                }
                if let Some(iso2) = crate::brain::archive::iso2_sibling_path_for(qp)
                    && iso2 != qp
                    && crate::brain::unpack::symlink_metadata_opt_strict(&iso2)?.is_some()
                {
                    return Ok(false);
                }
            }
        }
        // For create-only staging paths (both `CreateOnlyStaging` and legacy `.tmp-*` `Swap`):
        // confirm our own staged inode (and `.iso`) no longer exists, while allowing an unrelated
        // independent replacement `C` preserved untouched at that name!
        for (sp, st_id) in staging_owned_to_verify_absent {
            if let Some(exp_id) = st_id {
                if crate::brain::archive::path_holds_any_dev_ino_strict(sp, &[exp_id])? {
                    return Ok(false);
                }
                if let Some(iso) = crate::brain::archive::iso_sibling_path_for(sp)
                    && iso != sp
                    && crate::brain::archive::path_holds_any_dev_ino_strict(&iso, &[exp_id])?
                {
                    return Ok(false);
                }
            } else if crate::brain::archive::sibling_or_iso_exists_strict(sp)? {
                return Ok(false);
            }
        }
        if let Some(hook) = after_pass_b_hook {
            hook();
        }
        // Pass C (`R23` §2.1 Failure C & `R26` §3.8): Fast O(1) stat re-verification AFTER all
        // targets & siblings have been checked, rejecting any target drift immediately before
        // committing (verifying `(len, modified)` on non-Unix too)!
        for (target, exp_stat, exp_non_unix, exp_absent) in targets_to_restat {
            let cur_meta = crate::brain::unpack::symlink_metadata_opt_strict(target)?;
            if exp_absent {
                if cur_meta.is_some() {
                    return Ok(false);
                }
                continue;
            }
            let Some(m) = cur_meta else {
                return Ok(false);
            };
            if m.file_type().is_symlink() || !m.is_file() {
                return Ok(false);
            }
            #[cfg(unix)]
            {
                let _ = exp_non_unix;
                if let Some((ed, ei, es, em, emn)) = exp_stat {
                    use std::os::unix::fs::MetadataExt;
                    if (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec())
                        != (ed, ei, es, em, emn)
                    {
                        return Ok(false);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = exp_stat;
                if let Some((exp_len, exp_mt)) = exp_non_unix
                    && (m.len() != exp_len
                        || (exp_mt.is_some() && m.modified().ok() != exp_mt))
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    };

    // R21/R22 §2.1: Establish a WAL-generation-pinned durable retirement commit point strictly
    // BEFORE any destructive `.bak` deletion (and re-sync an already-committed WAL on restart!):
    let (final_lines, final_wal_dev_ino, final_wal_sha256) = if initial_wal.is_committed {
        resync_pinned_committed_codex_wal(
            codex_home,
            wal_path,
            initial_wal.dev_ino,
            &initial_wal.sha256,
        )?;
        (initial_wal.lines, initial_wal.dev_ino, initial_wal.sha256)
    } else {
        if !verify_live_postconditions(&initial_wal)? {
            bail!(
                "Codex compensation final postcondition failed for thread `{id}` (target absent, non-regular, holds failed publication, or journaled sibling survives); preserving durable backup and WAL (R16–R22 Blocker #1)"
            );
        }
        if let Some(cb) = pre_commit_backup_hook {
            cb();
        }
        let committed_sha = append_committed_marker_to_pinned_wal(
            codex_home,
            id,
            wal_path,
            initial_wal.dev_ino,
            &initial_wal.sha256,
            || verify_live_postconditions(&initial_wal),
        )?;
        (initial_wal.lines, initial_wal.dev_ino, committed_sha)
    };

    let mut backups_to_clean: Vec<CodexBackupCleanup> = Vec::new();
    let mut seen_backup_paths: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for line in &final_lines {
        if let CodexCompWalRecord::Swap {
            replacement_sha256,
            backup_path: Some(bp),
            ..
        }
        | CodexCompWalRecord::CreateOnlyStaging {
            replacement_sha256,
            backup_path: Some(bp),
            ..
        } = &line.record
            && seen_backup_paths.insert(bp.clone())
        {
            // R21/R22 §2.2 & §4: ONLY backups with an explicit creation-time `backup_dev_ino`
            // are authorized for automatic deletion! Un-pinned backups (legacy Unix OR non-Unix)
            // are preserved untouched and never block future reuse (unique backup names).
            let authorized = line.backup_dev_ino.is_some();
            backups_to_clean.push(CodexBackupCleanup {
                path: PathBuf::from(bp),
                dev_ino: line.backup_dev_ino,
                sha256: replacement_sha256.clone(),
                authorized_for_unlink: authorized,
            });
        }
    }

    for bak in backups_to_clean {
        if !bak.authorized_for_unlink
            || !is_valid_codex_comp_backup_path_for_thread(&bak.path, codex_home, id, true)
        {
            continue;
        }
        match crate::brain::archive::unlink_regular_if_owned_held_fd_gated(
            &bak.path,
            bak.dev_ino,
            &bak.sha256,
            None,
        )? {
            crate::brain::archive::VerifiedUnlinkStatus::Unlinked
            | crate::brain::archive::VerifiedUnlinkStatus::AlreadyAbsent
            | crate::brain::archive::VerifiedUnlinkStatus::DifferentInode => {}
            crate::brain::archive::VerifiedUnlinkStatus::OwnershipMismatch
            | crate::brain::archive::VerifiedUnlinkStatus::AbortedByGate => {
                bail!(
                    "durable Codex preimage backup {} failed single-link/content ownership verification during committed cleanup; preserving committed WAL (R20/R22 Blocker #3)",
                    bak.path.display()
                );
            }
        }
    }

    match crate::brain::archive::unlink_regular_if_owned_held_fd_with_hooks(
        wal_path,
        final_wal_dev_ino,
        &final_wal_sha256,
        None,
        None,
        post_commit_wal_hook,
    )? {
        crate::brain::archive::VerifiedUnlinkStatus::Unlinked => Ok(()),
        status => {
            bail!(
                "Codex compensation WAL {} could not be verified and retired ({status:?}); refusing to report clean reconciliation (R20/R22 Blocker #3)",
                wal_path.display()
            );
        }
    }
}

/// Best-effort orphan WAL sweep wrapper used at BOTH wholesale carry AND append-refresh Codex
/// entry points (`R18` Finding #5): propagates fatal directory/lock I/O errors immediately and
/// reports any unresolved per-thread WAL errors to `stderr` rather than discarding them silently.
fn sweep_pending_codex_comp_wals_best_effort(codex_home: &Path) -> Result<()> {
    for (stem, err) in reconcile_all_pending_codex_comp_wals(codex_home)? {
        eprintln!(
            "warning: unresolved Codex compensation WAL for thread `{stem}` preserved on disk: {err:#}"
        );
    }
    Ok(())
}

/// Sweep `$CODEX_HOME/thread-writer-locks/` for ANY orphaned `.constant-comp-*.jsonl`
/// compensation WALs from prior failed fresh or reused carries (`R17`/`R18` Blocker #1): acquires
/// each thread's non-blocking exclusive writer lock (skipping ONLY threads actively held by a live
/// peer) and reconciles its WAL so a failed fresh carry's orphaned thread UUID is automatically
/// cleaned up on the next carry!
///
/// Propagates directory-level containment/I/O errors immediately; returns any per-thread
/// unresolved reconciliation failures `(stem, err)` without letting one blocked thread starve
/// other unlocked threads (unresolved threads ALWAYS keep their WAL + backup intact on disk).
pub(crate) fn reconcile_all_pending_codex_comp_wals(
    codex_home: &Path,
) -> Result<Vec<(String, anyhow::Error)>> {
    let locks_dir = codex_home.join("thread-writer-locks");
    match fs::symlink_metadata(&locks_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            bail!(
                "refusing non-directory or symlink Codex thread-writer-locks {}",
                locks_dir.display()
            );
        }
        Ok(_) => {}
    }
    let mut stems: Vec<String> = Vec::new();
    for entry in fs::read_dir(&locks_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix(".constant-comp-")
            .and_then(|s| {
                s.strip_suffix(".jsonl.compact")
                    .or_else(|| s.strip_suffix(".jsonl.iso"))
                    .or_else(|| s.strip_suffix(".jsonl"))
            })
            && !stem.is_empty()
            && !stems.iter().any(|existing| existing == stem)
        {
            stems.push(stem.to_string());
        }
    }
    stems.sort();
    let mut unresolved: Vec<(String, anyhow::Error)> = Vec::new();
    for stem in stems {
        // R19 Blocker #6: Reject stray `.` / `..` / slash stems per-entry into `unresolved`
        // instead of aborting the entire orphan sweep!
        if stem == "." || stem == ".." || stem.contains('/') || stem.contains('\\') {
            unresolved.push((
                stem.clone(),
                anyhow::anyhow!(
                    "ignoring invalid Codex compensation WAL stem `{stem}` (R19 Blocker #6)"
                ),
            ));
            continue;
        }
        // Non-blocking lock: skip ONLY threads actively locked by another live process!
        let Some(wl) = try_acquire_codex_thread_writer_lock(codex_home, &stem)? else {
            continue;
        };
        if let Err(err) = reconcile_codex_compensation_wal_for_thread(codex_home, &stem, &wl) {
            unresolved.push((stem, err));
        }
    }
    Ok(unresolved)
}

fn try_acquire_codex_thread_writer_lock(codex_home: &Path, id: &str) -> Result<Option<fs::File>> {
    if id.is_empty() || id == "." || id == ".." || id.contains('/') || id.contains('\\') {
        bail!("invalid Codex thread id `{id}` for writer lock");
    }
    let stem = codex_thread_safe_stem(id);
    let locks_dir = codex_home.join("thread-writer-locks");
    let lock_name = format!("{stem}.lock");
    #[cfg(unix)]
    let file = crate::brain::archive::open_lock_file_contained(&locks_dir, &lock_name)?;
    #[cfg(not(unix))]
    let file = {
        fs::create_dir_all(&locks_dir)?;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(locks_dir.join(&lock_name))?
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e).with_context(|| {
            format!("failed to acquire advisory lock for Codex thread `{id}` (R18 Finding #5)")
        }),
    }
}

/// Always create `$CODEX_HOME/thread-writer-locks` (`0o700`) and acquire an exclusive non-blocking
/// advisory lock on `<stem>.lock` (`R10-04` & Blocker #4), holding the descriptor across reuse
/// validation, WAL reconciliation, rollout write, SQLite upsert, index append, and compensation!
fn acquire_codex_thread_writer_lock(codex_home: &Path, id: &str) -> Result<fs::File> {
    try_acquire_codex_thread_writer_lock(codex_home, id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "Codex thread `{id}` is actively locked by a live writer; refusing concurrent mutation/compensation (R10-04)"
        )
    })
}

fn compensate_codex_rollout(
    codex_home: &Path,
    id: &str,
    held_lock: &fs::File,
    rollout_path: &Path,
    prior_rollout_bytes: Option<&[u8]>,
    published_rollout_sha256: &str,
    published_rollout_stat: Option<crate::brain::archive::UnixFileStatTuple>,
) -> Result<()> {
    reconcile_codex_compensation_wal_for_thread(codex_home, id, held_lock)?;
    let wal_path = codex_thread_comp_wal_path(codex_home, id);
    match prior_rollout_bytes {
        Some(prior) => {
            let prior_sha = sha256::hex_bytes(prior);
            let exp_disp_dev_ino = published_rollout_stat.map(|(d, i, _, _, _)| (d, i));
            // R12/R20/R21 Blocker #2 & §6.1: Publish durable `0o600` preimage backup of original `A`
            // at a fresh PER-ATTEMPT UNIQUE backup path STRICTLY NON-REPLACING so any surviving
            // unrelated occupant `D` from an earlier backup path is NEVER overwritten AND NEVER
            // collides with or defeats subsequent compensation on thread reuse!
            let backup_path = codex_thread_comp_backup_path_unique(codex_home, id);
            #[cfg(unix)]
            {
                let locks_dir = codex_home.join("thread-writer-locks");
                let _ = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
            }
            let Some(created_backup_dev_ino) =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &backup_path,
                    prior,
                    0o600,
                    |_, _| Ok(()),
                )?
            else {
                bail!(
                    "refusing to overwrite existing unrelated occupant at durable Codex preimage backup path {} (R20 Blocker #2)",
                    backup_path.display()
                );
            };
            #[cfg(unix)]
            let created_bak_id = Some(created_backup_dev_ino);
            #[cfg(not(unix))]
            let created_bak_id = {
                let _ = created_backup_dev_ino;
                None
            };
            let backup_path_str = backup_path.display().to_string();
            append_codex_comp_wal_for_thread_with_backup_id(
                codex_home,
                id,
                created_bak_id,
                &CodexCompWalRecord::Swap {
                    target_path: rollout_path.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: prior_sha.clone(),
                    expected_displaced_sha256: published_rollout_sha256.to_string(),
                    expected_displaced_dev_ino: exp_disp_dev_ino,
                    backup_path: Some(backup_path_str.clone()),
                    paired_swap_path: None,
                },
            )?;
            let mut originating_swap_path: Option<String> = None;
            let res = crate::brain::archive::replace_atomic_checked_preimage_mode_with_full_wal(
                rollout_path,
                prior,
                0o600,
                published_rollout_stat,
                Some(published_rollout_sha256),
                |staging_dev_ino, sp| {
                    if let Some(sp) = sp {
                        let sp_str = sp.display().to_string();
                        let paired_swap_path = if is_codex_fallback_quarantine_name(&sp) {
                            originating_swap_path.clone()
                        } else {
                            originating_swap_path = Some(sp_str.clone());
                            None
                        };
                        append_codex_comp_wal_for_thread_with_backup_id(
                            codex_home,
                            id,
                            created_bak_id,
                            &CodexCompWalRecord::Swap {
                                target_path: rollout_path.display().to_string(),
                                swap_path: sp_str,
                                staging_dev_ino,
                                replacement_sha256: prior_sha.clone(),
                                expected_displaced_sha256: published_rollout_sha256.to_string(),
                                expected_displaced_dev_ino: exp_disp_dev_ino,
                                backup_path: Some(backup_path_str.clone()),
                                paired_swap_path,
                            },
                        )?;
                    }
                    Ok(())
                },
                |staging_dev_ino, sp, obs_id| {
                    append_codex_comp_wal_for_thread_with_class(
                        codex_home,
                        id,
                        created_bak_id,
                        &CodexCompWalRecord::ExchangeDisplacedObserved {
                            target_path: rollout_path.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino,
                            displaced_dev_ino: obs_id,
                            preimage_verified: true,
                        },
                        CodexWalWriteClass::RecoveryDisposition,
                    )
                },
                |staging_dev_ino, sp| {
                    append_codex_comp_wal_for_thread_with_class(
                        codex_home,
                        id,
                        created_bak_id,
                        &CodexCompWalRecord::ExchangeDisplacedVerified {
                            target_path: rollout_path.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino,
                        },
                        CodexWalWriteClass::RecoveryDisposition,
                    )
                },
            )?;
            // R16–R19 Blocker #1/#4/#6: Apply the SINGLE SHARED destination probe AND unified
            // ownership-verified WAL/backup retirement (`retire_verified_codex_wal_and_backups`)
            // across BOTH `Replaced` AND `PreimageDrifted` so live compensation NEVER unlinks a
            // replaced `wal_path` or retires while an orphaned swap/quarantine sibling survives!
            let probe = probe_codex_target(rollout_path)?;
            let regular_non_b_proven = codex_target_proven_replaced(
                &probe,
                published_rollout_sha256,
                exp_disp_dev_ino,
            );
            if res == crate::brain::archive::CheckedReplaceResult::Replaced {
                if !regular_non_b_proven {
                    bail!(
                        "Codex compensation reported Replaced for {} but post-check could not prove a regular non-failed destination; preserving durable backup {} and compensation WAL (R16 Blocker #1)",
                        rollout_path.display(),
                        backup_path.display()
                    );
                }
                retire_verified_codex_wal_and_backups(codex_home, id, &wal_path)?;
                return Ok(());
            }
            if regular_non_b_proven {
                retire_verified_codex_wal_and_backups(codex_home, id, &wal_path)?;
                bail!(
                    "Codex rollout {} was modified concurrently by an independent writer before compensation; preserving concurrent rollout (R9-10)",
                    rollout_path.display()
                );
            }
            bail!(
                "Codex compensation for {} could not prove failed publication was independently replaced (target absent, non-regular, unreadable, or still matches failed publication); preserving durable backup {} and compensation WAL (R16 Blocker #1)",
                rollout_path.display(),
                backup_path.display()
            );
        }
        None => {
            match fs::symlink_metadata(rollout_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // R27 §4 / R28 P1-07: Even when a fresh rollout is already absent (e.g., retry
                    // after a non-Unix `remove_file` interrupted before parent sync), durably
                    // synchronize its parent directory if present and propagate non-NotFound errors!
                    let parent = rollout_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    match fs::symlink_metadata(parent) {
                        Ok(_) => crate::brain::archive::fsync_dir_strict(parent)?,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "failed to stat parent directory {} during already-absent Codex compensation retry (R28 P1-07)",
                                    parent.display()
                                )
                            });
                        }
                    }
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            #[cfg(unix)]
            {
                let Some((dev, ino, _, _, _)) = published_rollout_stat else {
                    bail!(
                        "cannot verify Codex rollout ownership for {} without staging (dev, ino) (R9-10)",
                        rollout_path.display()
                    );
                };
                // R16 Blocker #1: Persist pre-attempt fresh-removal intent BEFORE calling
                // `unlink_in_dir_fd_if_dev_ino_and_sha_with_wal` so even if an extra hard link or
                // crash interrupts removal before `renameat`, restart replay still removes failed `B`!
                append_codex_comp_wal_for_thread_with_backup_id(
                    codex_home,
                    id,
                    None,
                    &CodexCompWalRecord::QuarantineUnlink {
                        target_path: rollout_path.display().to_string(),
                        quarantine_path: String::new(),
                        expected_dev_ino: (dev, ino),
                        expected_sha256: published_rollout_sha256.to_string(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                )?;
                let _removed = crate::brain::archive::unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                    rollout_path,
                    (dev, ino),
                    Some(published_rollout_sha256),
                    |q_path, phase| {
                        append_codex_quarantine_phase_wal(
                            codex_home,
                            id,
                            rollout_path,
                            q_path,
                            (dev, ino),
                            published_rollout_sha256,
                            false,
                            phase,
                        )
                    },
                )?;
                // R16 Blocker #1: ALWAYS evaluate the shared destination probe BEFORE retiring the
                // fresh-publication WAL! If failed `B` still occupies `rollout_path` (e.g. a second
                // hard link caused held-FD removal to refuse and restore `B`) OR `rollout_path` is
                // non-regular, PRESERVE the WAL and fail loudly!
                let probe = probe_codex_target(rollout_path)?;
                match probe {
                    CodexTargetProbe::Absent => {
                        retire_verified_codex_wal_and_backups(codex_home, id, &wal_path)?;
                    }
                    CodexTargetProbe::Regular { .. }
                        if !codex_target_matches_failed_b(
                            &probe,
                            published_rollout_sha256,
                            Some((dev, ino)),
                        ) =>
                    {
                        retire_verified_codex_wal_and_backups(codex_home, id, &wal_path)?;
                        bail!(
                            "Codex rollout {} was modified concurrently by an independent writer before compensation; preserving concurrent rollout (R9-10)",
                            rollout_path.display()
                        );
                    }
                    _ => {
                        bail!(
                            "Codex fresh-rollout compensation for {} could not remove failed publication (target is non-regular or still holds failed publication, e.g. extra hard link); preserving compensation WAL (R16 Blocker #1)",
                            rollout_path.display()
                        );
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let (cur_sha, _) =
                    crate::brain::archive::stat_and_hash_regular_file_stable_no_follow(
                        rollout_path,
                        crate::brain::archive::MAX_DRY_MASTER_BYTES,
                    )?;
                if !cur_sha.eq_ignore_ascii_case(published_rollout_sha256) {
                    bail!(
                        "Codex rollout {} was modified concurrently by an independent writer before compensation; preserving concurrent rollout (R9-10)",
                        rollout_path.display()
                    );
                }
                fs::remove_file(rollout_path)?;
                crate::brain::archive::fsync_dir_strict(
                    rollout_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new(".")),
                )?;
            }
            Ok(())
        }
    }
}

/// Conditionally compensate ANY materialized Codex projection (fresh, forced-fork, reused
/// wholesale, or append-refreshed) back to its exact captured preimage ONLY while holding
/// writer-lock ownership and ONLY when live SQLite AND rollout post-images still match what we
/// published (`R4-P1-02`, `R7-P1-03`, `R9-10`, `R10-04`, Blocker #4).
pub(crate) fn rollback_codex_materialization(receipt: &CodexRollbackReceipt) -> Result<()> {
    // R10-04 & Blocker #4: Hold the per-thread writer lock for the ENTIRE compensation
    // (reusing `receipt.writer_lock` if already held from publication, or acquiring & holding it!).
    let acquired_lock = if receipt.writer_lock.is_none() {
        Some(acquire_codex_thread_writer_lock(&receipt.codex_home, &receipt.id)?)
    } else {
        None
    };
    let held_lock = receipt
        .writer_lock
        .as_ref()
        .or(acquired_lock.as_ref())
        .expect("Codex thread writer lock must be held during compensation");

    // R10-04: Run SQLite compensation FIRST. If SQLite reports a concurrent writer conflict (or
    // any rollback error), STOP immediately WITHOUT stripping `session_index.jsonl` or touching
    // the rollout so we NEVER tear down a thread that an independent Codex writer already advanced!
    compensate_codex_thread_registration(&receipt.upsert_receipt, &receipt.id)
        .context("SQLite rollback failed (aborted index/rollout compensation to preserve concurrent thread state)")?;

    let mut errs = Vec::new();
    if let Some(ref idx_rcpt) = receipt.index_receipt
        && let Err(e) = formats::codex::remove_codex_session_index_entry(
            &receipt.id,
            &receipt.codex_home,
            Some(idx_rcpt),
        )
    {
        errs.push(format!("session_index rollback failed: {e}"));
    }
    if let Err(e) = compensate_codex_rollout(
        &receipt.codex_home,
        &receipt.id,
        held_lock,
        &receipt.rollout_path,
        receipt.prior_rollout_bytes.as_deref(),
        &receipt.published_rollout_sha256,
        receipt.published_rollout_stat,
    ) {
        errs.push(format!(
            "rollout compensation {} failed: {e}",
            receipt.rollout_path.display()
        ));
    }
    if !errs.is_empty() {
        bail!("{}", errs.join("; "));
    }
    Ok(())
}

pub fn distill_write(
    distilled: &mut Distilled,
    src: &Path,
    to: Runtime,
    reuse: Option<(&str, &Path)>,
    title: Option<&str>,
) -> Result<(String, PathBuf, Option<PathBuf>)> {
    let (id, written, cwd, _receipt) =
        distill_write_with_codex_receipt(distilled, src, to, reuse, title)?;
    Ok((id, written, cwd))
}

/// Internal [`distill_write`] returning a [`CodexRollbackReceipt`] whenever `to == Runtime::Codex`
/// so every caller (CLI, adapter, restore, MCP, ask, host) shares one atomic compensation path!
pub(crate) fn distill_write_with_codex_receipt(
    distilled: &mut Distilled,
    src: &Path,
    to: Runtime,
    reuse: Option<(&str, &Path)>,
    title: Option<&str>,
) -> Result<(String, PathBuf, Option<PathBuf>, Option<CodexRollbackReceipt>)> {
    let to_fmt = session_format(to);
    let session = &mut distilled.session;

    if let Some((_, path)) = reuse
        && same_file(src, path)
    {
        bail!("refusing to overwrite source session at {}", src.display());
    }

    if !session
        .events
        .iter()
        .any(|e| matches!(e, SessionEvent::Message(_)))
    {
        bail!("no conversation to carry yet");
    }

    if !supports_target(to) {
        bail!(
            "carrying INTO {} isn't supported yet — it works as a carry source",
            to.label()
        );
    }
    // Blocker #4 (`R10-04`): For Codex, acquire & hold `thread-writer-locks/<id>.lock` FIRST,
    // reconcile ONLY that thread's per-thread compensation WAL under the lock, and validate
    // `history_mode != "paginated"` UNDER the retained lock! If a reuse candidate is locked or
    // paginated, release it and mint a fresh v7 ID with its own held writer lock!
    let (reuse, id, codex_home_opt, codex_writer_lock) = if to_fmt == SessionFormat::Codex {
        let ch = formats::default_output_root(SessionFormat::Codex)?;
        // R17/R18 Blocker #1: Sweep ANY orphaned per-thread compensation WALs (including failed
        // fresh carries whose minted UUID was never recorded in `trail.jsonl`) BEFORE selecting
        // reuse or minting a new thread UUID!
        sweep_pending_codex_comp_wals_best_effort(&ch)?;
        let mut chosen_reuse: Option<(&str, &Path)> = None;
        let mut chosen_lock: Option<fs::File> = None;
        if let Some((cand_id, cand_path)) = reuse
            && !formats::rollout::compressed(cand_path)
            && let Some(wl) = try_acquire_codex_thread_writer_lock(&ch, cand_id)?
        {
            reconcile_codex_compensation_wal_for_thread(&ch, cand_id, &wl)?;
            if codex_history_mode_reusable(&ch, cand_id) {
                chosen_reuse = Some((cand_id, cand_path));
                chosen_lock = Some(wl);
            }
        }
        let (final_id, final_lock) = match (chosen_reuse, chosen_lock) {
            (Some((cid, _)), Some(wl)) => (cid.to_string(), wl),
            _ => {
                let fresh_id = Uuid::now_v7().to_string();
                let wl = acquire_codex_thread_writer_lock(&ch, &fresh_id)?;
                reconcile_codex_compensation_wal_for_thread(&ch, &fresh_id, &wl)?;
                (fresh_id, wl)
            }
        };
        (chosen_reuse, final_id, Some(ch), Some(final_lock))
    } else {
        let filtered_reuse = reuse
            .filter(|(id, p)| !formats::rollout::compressed(p) && projection_reusable(to, id));
        let final_id = match filtered_reuse {
            Some((id, _)) => id.to_string(),
            None => match to_fmt {
                SessionFormat::Claude => Uuid::new_v4().to_string(),
                SessionFormat::OpenCode => formats::opencode::mint_id("ses"),
                SessionFormat::Codex
                | SessionFormat::Gemini
                | SessionFormat::Antigravity
                | SessionFormat::Ir => {
                    bail!("unsupported target")
                }
            },
        };
        (filtered_reuse, final_id, None, None)
    };
    session.metadata.session_id = id.clone();

    // Stamp the target's real CLI version into session_meta so neither resume
    // rejects it (claude) nor codex's /resume backfill treats it as foreign.
    session.metadata.platform_version = Some(match to {
        Runtime::Claude => detect_claude_version().unwrap_or_else(|| "2.1.154".to_string()),
        Runtime::Codex => detect_codex_version().unwrap_or_else(|| "0.137.0".to_string()),
        Runtime::OpenCode => detect_opencode_version().unwrap_or_else(|| "1.14.48".to_string()),
        Runtime::Gemini => detect_gemini_version().unwrap_or_else(|| "0.40.0".to_string()),
        Runtime::Antigravity => {
            detect_antigravity_version().unwrap_or_else(|| "1.5.20".to_string())
        }
    });
    // OpenCode shows info.title in its picker, codex names the thread in its
    // session index — stamp the trail name in both.
    if matches!(to_fmt, SessionFormat::OpenCode | SessionFormat::Codex)
        && let Some(t) = title
    {
        session.metadata.title = Some(t.to_string());
    }

    // Capture original reused Codex rollout bytes BEFORE mutating on disk (failing
    // loudly if the preimage cannot be captured so we never overwrite blindly — P1-18).
    let prior_codex_reuse_bytes = match (reuse, to_fmt) {
        (Some((_, path)), SessionFormat::Codex) => Some(
            fs::read(path).with_context(|| {
                format!(
                    "failed to capture reused Codex rollout preimage {} before overwrite",
                    path.display()
                )
            })?,
        ),
        _ => None,
    };

    // Reuse → overwrite the SAME file in place. This is the fix for the "fork on
    // disk" bug: codex names rollouts `rollout-<ts>-<id>.jsonl`, so writing to
    // the home root each sync produced a SECOND file with the same id and a new
    // timestamp, and `/resume` then loaded the wrong (original) one. Writing
    // straight to the existing file keeps exactly one file per id.
    let (written, codex_write_receipt) = match (reuse, to_fmt) {
        (Some((_, path)), SessionFormat::Codex) => {
            let wr = formats::codex::write_with_receipt(session, path)
                .with_context(|| format!("failed to overwrite {} session", to.label()))?;
            (wr.path.clone(), Some(wr))
        }
        (None, SessionFormat::Codex) => {
            let out_root = codex_home_opt
                .as_deref()
                .expect("codex_home_opt set for Codex");
            let wr = formats::codex::write_with_receipt(session, out_root)
                .with_context(|| format!("failed to write {} session", to.label()))?;
            (wr.path.clone(), Some(wr))
        }
        (Some((_, path)), _) => (
            formats::materialize(session, to_fmt, path)
                .with_context(|| format!("failed to overwrite {} session", to.label()))?,
            None,
        ),
        // OpenCode's store is a database; the Constant-owned file artifact is
        // the cache copy, and `opencode import` (below) is the real write.
        (None, SessionFormat::OpenCode) => {
            let cache = formats::opencode_cache_path(&id)?;
            (
                formats::materialize(session, to_fmt, &cache)
                    .with_context(|| format!("failed to write {} session", to.label()))?,
                None,
            )
        }
        (None, _) => {
            let out_root = formats::default_output_root(to_fmt)?;
            (
                formats::materialize(session, to_fmt, &out_root)
                    .with_context(|| format!("failed to write {} session", to.label()))?,
                None,
            )
        }
    };

    // Stamp the target's native resume-picker name. `title` is the trail name
    // (`constant·tNN·from-…`) when carried by the harness; otherwise we fall
    // back to the conversation's first user message.
    let first_msg = first_user_text(session).unwrap_or_else(|| "carried conversation".to_string());
    let mut codex_rollback_receipt: Option<CodexRollbackReceipt> = None;
    match to_fmt {
        // Codex's picker filters on has_user_event=1 + native source, so stamp
        // our row to look native; set `title`/`preview` to the trail name.
        // Codex resume REQUIRES this registry row — if it can't be written the
        // carry has failed, loudly, instead of producing a session resume will
        // never find (the caller falls back to a fresh launch).
        SessionFormat::Codex => {
            let codex_home = codex_home_opt.expect("codex_home_opt set for Codex");
            let held_lock = codex_writer_lock
                .as_ref()
                .expect("codex_writer_lock held for Codex");
            let wr = codex_write_receipt.expect("codex_write_receipt set for Codex");
            let published_rollout_sha256 = wr.sha256;
            let published_rollout_stat = wr.stat;
            let display = title.unwrap_or(first_msg.as_str());
            let receipt = match upsert_codex_thread(session, &id, &written, display) {
                Ok(r) => r,
                Err(err) => {
                    // Never leave an unregistered orphan rollout OR mutated reused
                    // projection OR clobber a concurrent independent writer (`P1-18`, `R4-P1-02`, `R9-10`, `R10-04`)!
                    let prior_for_comp = if reuse.is_none() {
                        None
                    } else {
                        prior_codex_reuse_bytes.as_deref()
                    };
                    if let Err(ce) = compensate_codex_rollout(
                        &codex_home,
                        &id,
                        held_lock,
                        &written,
                        prior_for_comp,
                        &published_rollout_sha256,
                        published_rollout_stat,
                    ) {
                        return Err(err).context(format!(
                            "failed to register the codex session AND compensation failed ({ce})"
                        ));
                    }
                    return Err(err)
                        .context("failed to register the codex session (resume would not find it)");
                }
            };
            let mut index_receipt = None;
            if reuse.is_none() {
                match formats::codex::append_codex_session_index(session, &id, &codex_home) {
                    Ok(rcpt) => {
                        index_receipt = Some(rcpt);
                    }
                    Err(idx_err) => {
                        // Note: `append_codex_session_index` ALREADY compensated `session_index.jsonl`
                        // in-place under `CodexIndexLock` using its exact single-row receipt!
                        // Compensate SQLite FIRST; if SQLite fails (concurrent writer conflict),
                        // STOP immediately and preserve the rollout (`R10-04`)!
                        if let Err(sql_err) = compensate_codex_thread_registration(&receipt, &id) {
                            return Err(idx_err).context(format!(
                                "failed to append codex session_index.jsonl AND SQLite rollback failed ({sql_err}); preserved rollout to avoid clobbering concurrent writer"
                            ));
                        }
                        if let Err(e) = compensate_codex_rollout(
                            &codex_home,
                            &id,
                            held_lock,
                            &written,
                            None,
                            &published_rollout_sha256,
                            published_rollout_stat,
                        ) {
                            return Err(idx_err).context(format!(
                                "failed to append codex session_index.jsonl AND rollout compensation {} failed: {e}",
                                written.display()
                            ));
                        }
                        return Err(idx_err).context(
                            "failed to append codex session_index.jsonl after registration (SQLite row and rollout rolled back)",
                        );
                    }
                }
            }
            codex_rollback_receipt = Some(CodexRollbackReceipt {
                id: id.clone(),
                rollout_path: written.clone(),
                codex_home,
                upsert_receipt: receipt,
                prior_rollout_bytes: prior_codex_reuse_bytes,
                published_rollout_sha256,
                published_rollout_stat,
                index_receipt,
                writer_lock: codex_writer_lock,
            });
        }
        // Claude's `/rename` appends a `custom-title` record to the session
        // jsonl; we do the same so the projection shows the trail name in `-r`.
        SessionFormat::Claude => {
            if let Some(t) = title {
                let _ = stamp_claude_title(&written, &id, t);
            }
        }
        // OpenCode's registry step IS `opencode import` — their supported
        // door, which validates, preserves the id, and upserts on refresh.
        // Like codex's sqlite row, this is REQUIRED for resume: failure fails
        // the carry loudly (callers fall back to fresh).
        SessionFormat::OpenCode => {
            import_opencode(&written, &id, session.metadata.cwd.as_deref())
                .context("failed to register the opencode session (import)")?;
        }
        SessionFormat::Gemini | SessionFormat::Antigravity | SessionFormat::Ir => {}
    }

    Ok((id, written, session.metadata.cwd.clone(), codex_rollback_receipt))
}

/// Return-switch optimization: instead of rewriting `reuse_path` wholesale from
/// `source` (which re-distills the returning runtime's OWN earlier turns and
/// loses fidelity each round-trip), KEEP the existing projection byte-for-byte
/// and APPEND only the foreign segment — the turns added in the other runtime
/// while this one was away.
///
/// Strictly never-worse-than-today: returns `Ok(None)` whenever the boundary
/// between "already in the projection" and "new" can't be computed cleanly, and
/// the caller falls back to the wholesale [`distill_write`]. `Err` (a real IO
/// fault mid-append) is also a fallback signal — the existing file is left
/// intact by the atomic tmp+rename. `Ok(Some((id, path)))` on a clean append.
///
/// `source` MUST be the RAW distilled thread (before any paged render mutates
/// it). opencode/gemini always fall back (their stores can't append in place).
#[allow(clippy::too_many_arguments)]
pub fn append_refresh(
    source: &UniversalSession,
    target: Runtime,
    reuse_id: &str,
    reuse_path: &Path,
    title: &str,
    handle: &str,
    name: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
) -> Result<Option<(String, PathBuf)>> {
    Ok(append_refresh_with_codex_receipt(
        source, target, reuse_id, reuse_path, title, handle, name, chapter, from_label, to_label,
        anchor,
    )?
    .map(|(id, p, _)| (id, p)))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_refresh_with_codex_receipt(
    source: &UniversalSession,
    target: Runtime,
    reuse_id: &str,
    reuse_path: &Path,
    title: &str,
    handle: &str,
    name: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
) -> Result<Option<(String, PathBuf, Option<CodexRollbackReceipt>)>> {
    // Gate 1 — codec: only claude/codex can append; everything else falls back.
    // Blocker #4 (`R10-04`): For Codex, acquire & hold `thread-writer-locks/<reuse_id>.lock`
    // FIRST, reconcile its per-thread compensation WAL, and validate `history_mode != "paginated"`
    // AND full prefix equality UNDER that retained exclusive lock!
    let fmt = session_format(target);
    if !matches!(fmt, SessionFormat::Claude | SessionFormat::Codex)
        || formats::rollout::compressed(reuse_path)
    {
        return Ok(None);
    }
    let (codex_home_opt, codex_writer_lock) = if fmt == SessionFormat::Codex {
        let ch = formats::default_output_root(SessionFormat::Codex)?;
        // R18 Finding #5: Also sweep orphaned per-thread compensation WALs on append-refresh
        // carries so repeated successful append-refreshes never leave failed fresh WALs behind!
        sweep_pending_codex_comp_wals_best_effort(&ch)?;
        let Some(wl) = try_acquire_codex_thread_writer_lock(&ch, reuse_id)? else {
            return Ok(None);
        };
        reconcile_codex_compensation_wal_for_thread(&ch, reuse_id, &wl)?;
        if !codex_history_mode_reusable(&ch, reuse_id) {
            return Ok(None);
        }
        (Some(ch), Some(wl))
    } else {
        if !projection_reusable(target, reuse_id) {
            return Ok(None);
        }
        (None, None)
    };

    // Gate 2 — loadable: a torn/unreadable projection → fall back (the wholesale
    // path recreates it cleanly).
    let Ok(existing) = formats::load_session(reuse_path, SourceFormat::Auto) else {
        return Ok(None);
    };

    // Boundary: how many leading turns the projection already holds. Exclude the
    // renderer's own scaffold cards (`[constant: …]`) so a previously-paged or
    // previously-appended projection still lines up against the raw source.
    let e_clean: Vec<(usize, String, String)> = render::message_turns(&existing)
        .into_iter()
        .filter(|(_, _, text)| !is_scaffold(text))
        .collect();
    let s_turns = render::message_turns(source);
    let m = e_clean.len();
    let n = s_turns.len();

    // Gate 3 — strictly grew (and the projection isn't empty). `n == m`: nothing
    // new. `n < m`: the projection has turns the source lacks (divergence).
    if m == 0 || n <= m {
        return Ok(None);
    }

    // Gate 4 — structural alignment: the shared prefix's role sequence must
    // match. Roles survive re-distillation (which mangles text, not turn order),
    // so a mismatch means a reorder/branch — fall back rather than risk a
    // dup/drop. (This also subsumes any scaffold-tangling check: filtering
    // preserves order, so a misordered prefix trips the role compare.)
    let roles_align = s_turns[..m]
        .iter()
        .map(|(_, role, _)| role.as_str())
        .eq(e_clean.iter().map(|(_, role, _)| role.as_str()));
    if !roles_align {
        return Ok(None);
    }

    // Gate 5 — FULL historical prefix exact equality (`R7-P1-03`):
    // EVERY message in `0..m` must match both role and exact text (normalizing only CRLF -> LF,
    // NEVER collapsing code indentation or significant whitespace!), so mid-thread edits/branches
    // fall back cleanly to wholesale refresh instead of corrupting!
    let norm_eol = |t: &str| -> String { t.replace("\r\n", "\n") };
    let full_prefix_matches = s_turns[..m]
        .iter()
        .zip(e_clean.iter())
        .all(|((_, sr, st), (_, er, et))| sr == er && norm_eol(st) == norm_eol(et));
    if !full_prefix_matches {
        return Ok(None);
    }

    // Gates passed — render ONLY the foreign segment and append it in place.
    let Some(delta) =
        render::render_delta(source, m, handle, name, chapter, from_label, to_label, anchor)
    else {
        return Ok(None);
    };
    let prior_codex_bytes = if fmt == SessionFormat::Codex {
        Some(
            fs::read(reuse_path)
                .with_context(|| format!("failed to read {} before refresh", reuse_path.display()))?,
        )
    } else {
        None
    };
    let (written, codex_write_receipt) = if fmt == SessionFormat::Codex {
        let wr = formats::codex::append_with_receipt(reuse_path, &delta)?;
        (wr.path.clone(), Some(wr))
    } else {
        (formats::append(fmt, reuse_path, &delta)?, None)
    };

    // Codex orders its resume picker by the registry's `updated_at` and enforces
    // `memory_mode = 'disabled'` on Constant-owned projections; registry failure
    // is a real error (Invariant 6 / Phase 1D) and restores the prior rollout bytes (P1-18).
    let mut codex_receipt = None;
    if fmt == SessionFormat::Codex {
        let codex_home = codex_home_opt.expect("codex_home_opt set for Codex");
        let held_lock = codex_writer_lock
            .as_ref()
            .expect("codex_writer_lock held for Codex");
        let wr = codex_write_receipt.expect("codex_write_receipt set for Codex");
        let published_rollout_sha256 = wr.sha256;
        let published_rollout_stat = wr.stat;
        match upsert_codex_thread(source, reuse_id, &written, title) {
            Ok(upsert_receipt) => {
                codex_receipt = Some(CodexRollbackReceipt {
                    id: reuse_id.to_string(),
                    rollout_path: written.clone(),
                    codex_home,
                    upsert_receipt,
                    prior_rollout_bytes: prior_codex_bytes,
                    published_rollout_sha256,
                    published_rollout_stat,
                    index_receipt: None,
                    writer_lock: codex_writer_lock,
                });
            }
            Err(err) => {
                if let Some(ref prior) = prior_codex_bytes
                    && let Err(restore_err) = compensate_codex_rollout(
                        &codex_home,
                        reuse_id,
                        held_lock,
                        &written,
                        Some(prior.as_slice()),
                        &published_rollout_sha256,
                        published_rollout_stat,
                    )
                {
                    return Err(err).context(format!(
                        "codex refresh registration failed AND preimage restoration of {} failed: {restore_err}",
                        written.display()
                    ));
                }
                return Err(err);
            }
        }
    }

    Ok(Some((reuse_id.to_string(), written, codex_receipt)))
}

/// Run `opencode import` on a materialized export file and verify it landed
/// under the id we wrote (import preserves ids — verified live).
/// `opencode import` files the session under the IMPORTING process's working
/// directory (its project + directory columns), not the export's own
/// `info.directory` — so it runs from the conversation's cwd when that exists.
///
/// 2.x moved it to `opencode session import` and routes it through a shared
/// background service by default, which writes whatever store THAT service
/// was started on. `--standalone` runs a private server on the store this
/// process's environment names, so the import lands exactly where resume
/// (and an isolated test) will look.
fn import_opencode(file: &Path, expected: &str, cwd: Option<&Path>) -> Result<()> {
    let mut cmd = std::process::Command::new("opencode");
    let dir = cwd.filter(|d| d.is_dir());
    if opencode_v2() {
        cmd.args(["session", "import", "--standalone"]);
        if let Some(dir) = dir {
            cmd.arg("--directory").arg(dir);
        }
    } else {
        cmd.arg("import");
    }
    cmd.arg(file);
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    let out = cmd
        .output()
        .context("failed to run `opencode import` — is opencode on PATH?")?;
    // The confirmation line has moved between stdout and stderr across
    // releases; read both.
    let stdout = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        bail!(
            "opencode import failed: {} {}",
            stdout.trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    match stdout
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("Imported session: "))
        .map(str::trim)
    {
        Some(id) if id == expected => Ok(()),
        Some(id) => bail!("opencode import changed the session id ({id} != {expected})"),
        None => bail!("opencode import did not confirm a session id"),
    }
}

/// One-shot carry: load + distill + materialize. Returns (id, file, cwd, receipt).
/// (The interactive harness and CLI use the two-phase API to share one load;
/// this stays as the convenience entry for tests and future callers.)
#[cfg_attr(not(test), allow(dead_code))]
pub fn distill_path(
    src: &Path,
    to: Runtime,
    reuse: Option<(&str, &Path)>,
    title: Option<&str>,
) -> Result<(String, PathBuf, Option<PathBuf>, CarryReceipt)> {
    let mut distilled = distill_source(src, false)?;
    let (id, written, cwd) = distill_write(&mut distilled, src, to, reuse, title)?;
    Ok((id, written, cwd, distilled.receipt))
}

/// A runtime-generated title worth harvesting (opencode's generated titles,
/// a claude `/rename`), cleaned: never our own stamps (old `constant·…` or
/// new `… · chNN ← …` formats), never empty.
pub fn harvested_title(session: &UniversalSession) -> Option<String> {
    let t = session.metadata.title.as_deref()?.trim();
    if t.is_empty()
        || t.starts_with("constant\u{b7}")
        || t.contains(" \u{b7} ch")
        || t.contains("\u{2190}")
        || is_scaffold(t)
    {
        return None;
    }
    Some(t.chars().take(80).collect())
}

/// Re-stamp a projection's native picker title after a rename. Claude gets a
/// `custom-title` record; codex gets a registry UPDATE. OpenCode and gemini
/// pick the new name up at the next carry.
pub fn restamp_title(rt: Runtime, id: &str, path: &Path, title: &str) -> Result<()> {
    match rt {
        Runtime::Claude => stamp_claude_title(path, id, title),
        Runtime::Codex => retitle_codex(id, title),
        Runtime::OpenCode | Runtime::Gemini | Runtime::Antigravity => Ok(()),
    }
}

fn retitle_codex(id: &str, title: &str) -> Result<()> {
    use rusqlite::{Connection, params};
    let root = formats::default_output_root(SessionFormat::Codex)?;
    let db = formats::codex::codex_sqlite_home(&root).join("state_5.sqlite");
    if !db.exists() {
        return Ok(());
    }
    let conn = Connection::open(&db)?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    conn.execute(
        "UPDATE threads SET title = ?2, preview = ?2 WHERE id = ?1",
        params![id, title],
    )?;
    // Newer codex shows `name` (absent on older schemas — then nothing to do).
    let _ = conn.execute("UPDATE threads SET name = ?2 WHERE id = ?1", params![id, title]);
    Ok(())
}

/// The conversation's root handle: the first real user message in `path`,
/// sanitized the same way a carry would. Used to name the trail.
pub fn root_name(path: &Path, _from: Runtime) -> Option<String> {
    distill_source(path, false).ok().and_then(|d| d.root_name())
}

/// First user message text (for the codex thread title/preview).
fn first_user_text(session: &UniversalSession) -> Option<String> {
    session.events.iter().find_map(|event| {
        let SessionEvent::Message(message) = event else {
            return None;
        };
        if message.role != "user" {
            return None;
        }
        let text = message
            .blocks
            .iter()
            .filter_map(|b| b.text.as_deref())
            .map(unwrap_paste)
            .collect::<Vec<_>>()
            .join(" ");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.is_empty() || is_scaffold(&text) {
            None
        } else {
            Some(redact_text(&text).0.chars().take(80).collect())
        }
    })
}

/// Detect the installed Codex CLI version, e.g. "0.137.0" from "codex-cli 0.137.0".
/// Cached for the process (M2): the version can't change mid-run, so we spawn the
/// subprocess once instead of on every switch.
pub(crate) fn detect_codex_version() -> Option<String> {
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            // Isolate CODEX_HOME to an ephemeral scratch directory so Codex's
            // arg0 helper (which unpacks `tmp/arg0-macos/...` under CODEX_HOME)
            // never mutates the user's real CODEX_HOME during read-only probes.
            let probe_home =
                std::env::temp_dir().join(format!("constant-codex-ver-{}", uuid::Uuid::new_v4()));
            let _ = std::fs::create_dir_all(&probe_home);
            let output = std::process::Command::new("codex")
                .arg("--version")
                .env("CODEX_HOME", &probe_home)
                .env("HOME", &probe_home)
                .env_remove("CODEX_SQLITE_HOME")
                .output()
                .ok();
            let _ = std::fs::remove_dir_all(&probe_home);
            let output = output?;
            let text = String::from_utf8_lossy(&output.stdout);
            text.split_whitespace()
                .find(|t| {
                    t.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                })
                .map(str::to_string)
        })
        .clone()
}

/// Whether a target's existing Constant projection may be rewritten or
/// appended to in place. When it may not, the carry mints a fresh projection
/// instead and the old one is left exactly as it is (never deleted).
pub(crate) fn projection_reusable(to: Runtime, id: &str) -> bool {
    match to {
        // `opencode import` only ever inserts: re-importing a session keeps the
        // old rows and adds the new ones beside them — a duplicated
        // conversation, not a refresh.
        Runtime::OpenCode | Runtime::Antigravity => false,
        Runtime::Codex => codex_projection_reusable(id),
        Runtime::Claude | Runtime::Gemini => true,
    }
}

/// A codex thread is ours to rewrite only while codex itself isn't writing it
/// and still reads it the legacy way:
/// - a live codex holds `thread-writer-locks/<id>.lock` (an flock) for every
///   thread it has open — writing underneath a live writer races it;
/// - codex promotes threads to `paginated` history (one-way), after which it
///   indexes the rollout by byte offset and line ordinal: a rewrite desyncs
///   that index and a legacy-shaped append is skipped as ordinal-less.
fn codex_history_mode_reusable(root: &Path, id: &str) -> bool {
    match codex_history_mode(root, id) {
        Ok(mode) => mode.as_deref() != Some("paginated"),
        // Fail CLOSED on SQLITE_BUSY / IO errors when `state_5.sqlite` exists
        // so we mint a fresh projection instead of corrupting a paginated thread (F-020).
        Err(_) => false,
    }
}

fn codex_projection_reusable(id: &str) -> bool {
    let Ok(root) = formats::default_output_root(SessionFormat::Codex) else {
        return true;
    };
    if let Ok(lock) = fs::File::open(root.join("thread-writer-locks").join(format!("{id}.lock")))
        && lock.try_lock_shared().is_err()
    {
        return false;
    }
    codex_history_mode_reusable(&root, id)
}

/// A codex thread's `history_mode` (absent on codex builds that predate it).
fn codex_history_mode(root: &Path, id: &str) -> Result<Option<String>> {
    use rusqlite::{Connection, OpenFlags};
    let db = formats::codex::codex_sqlite_home(root).join("state_5.sqlite");
    if !db.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let _ = conn.busy_timeout(Duration::from_millis(5000));
    match conn.query_row(
        "SELECT history_mode FROM threads WHERE id = ?1",
        [id],
        |row| row.get::<_, String>(0),
    ) {
        Ok(mode) => Ok(Some(mode)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg)))
        | Err(rusqlite::Error::SqlInputError { ref msg, .. })
            if msg.contains("no such column") || msg.contains("no such table") =>
        {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Whether the installed codex accepts `--no-daemon` (added in 0.156.0, when
/// the shared background app-server started caching threads in memory).
pub fn codex_supports_no_daemon() -> bool {
    detect_codex_version().is_some_and(|v| !version_newer("0.156.0", &v))
}

pub(crate) struct CodexUpsertReceipt {
    db_path: PathBuf,
    /// Captured pre-mutation column snapshot if a row for `id` already existed (for
    /// transactional compensation when downstream publication fails — R4-P1-02).
    prior_row: Option<Vec<(String, rusqlite::types::Value)>>,
    /// Captured post-publication full-row snapshot immediately before commit (`R9-10`) so
    /// compensation verifies EVERY column still matches our published post-image before ever
    /// deleting or restoring the row (never clobbering a concurrent independent writer!).
    published_row: Vec<(String, rusqlite::types::Value)>,
}

fn sqlite_val_eq(a: &rusqlite::types::Value, b: &rusqlite::types::Value) -> bool {
    use rusqlite::types::Value;
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Integer(x), Value::Integer(y)) => x == y,
        (Value::Real(x), Value::Real(y)) => x.to_bits() == y.to_bits(),
        (Value::Text(x), Value::Text(y)) => x == y,
        (Value::Blob(x), Value::Blob(y)) => x == y,
        _ => false,
    }
}

/// Conditionally compensate a committed Codex SQLite `threads` upsert when a downstream step
/// (such as `session_index.jsonl` or `trail::record`) fails (`R4-P1-02` & `R9-10`).
/// Inside `BEGIN IMMEDIATE`, verifies EVERY column of the live row still equals `published_row`;
/// if an independent writer modified or deleted the row concurrently, preserves their state and
/// returns an explicit conflict error!
fn compensate_codex_thread_registration(receipt: &CodexUpsertReceipt, id: &str) -> Result<()> {
    use rusqlite::{Connection, TransactionBehavior};
    let mut conn = Connection::open(&receipt.db_path)?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !receipt.published_row.is_empty() {
        let select_cols: Vec<String> = receipt
            .published_row
            .iter()
            .map(|(c, _)| format!("\"{}\"", c.replace('"', "\"\"")))
            .collect();
        let select_sql = format!(
            "SELECT {} FROM threads WHERE id = ?1",
            select_cols.join(", ")
        );
        let live_row: Option<Vec<rusqlite::types::Value>> = match tx.query_row(&select_sql, [id], |row| {
            let mut vals = Vec::with_capacity(receipt.published_row.len());
            for idx in 0..receipt.published_row.len() {
                vals.push(row.get::<_, rusqlite::types::Value>(idx)?);
            }
            Ok(vals)
        }) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };
        match live_row {
            None => {
                if receipt.prior_row.is_none() {
                    tx.commit()?;
                    return Ok(());
                }
                bail!(
                    "Codex SQLite threads row `{id}` was deleted concurrently by an independent writer before compensation; refusing resurrection (R9-10)"
                );
            }
            Some(live_vals) => {
                for ((col, exp_val), live_val) in receipt.published_row.iter().zip(live_vals.iter())
                {
                    if !sqlite_val_eq(exp_val, live_val) {
                        bail!(
                            "Codex SQLite threads row `{id}` was modified concurrently by an independent writer before compensation (column `{col}` drifted); preserving concurrent state (R9-10)"
                        );
                    }
                }
            }
        }
    }
    match &receipt.prior_row {
        None => {
            tx.execute("DELETE FROM threads WHERE id = ?1", [id])?;
        }
        Some(cols) if !cols.is_empty() => {
            let assignments: Vec<String> = cols
                .iter()
                .enumerate()
                .map(|(i, (col, _))| format!("\"{}\" = ?{}", col.replace('"', "\"\""), i + 2))
                .collect();
            let sql = format!("UPDATE threads SET {} WHERE id = ?1", assignments.join(", "));
            let mut values: Vec<rusqlite::types::Value> = vec![id.to_string().into()];
            values.extend(cols.iter().map(|(_, v)| v.clone()));
            tx.execute(&sql, rusqlite::params_from_iter(values))?;
        }
        Some(_) => {}
    }
    tx.commit()?;
    Ok(())
}

/// Upsert a codex `threads` row atomically inside a single SQLite transaction so a
/// synthetic session looks native and appears in `codex /resume` (`has_user_event=1`,
/// `source=cli`, real provider/version). Respects Codex 0.177.3 `sqlite_home` /
/// `CODEX_SQLITE_HOME` resolution (`P1-18`) and captures prior row state for checked
/// compensation (`R4-P1-02`).
fn upsert_codex_thread(
    session: &UniversalSession,
    id: &str,
    rollout_path: &Path,
    title: &str,
) -> Result<CodexUpsertReceipt> {
    use rusqlite::{Connection, params};
    let root = formats::default_output_root(SessionFormat::Codex)?;
    let sqlite_dir = formats::codex::codex_sqlite_home(&root);
    let db = sqlite_dir.join("state_5.sqlite");
    if !db.exists() {
        // Fail loudly if Codex has already initialized a newer `state_*.sqlite` schema
        // in the effective SQLite home directory (`P1-18`).
        if let Ok(entries) = std::fs::read_dir(&sqlite_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with("state_") && name.ends_with(".sqlite") {
                    bail!(
                        "Codex registry {} is missing, but {} exists — unsupported Codex state schema",
                        db.display(),
                        name
                    );
                }
            }
        }
        // Mandatory registry invariant (Invariant 6 & P1-18): Codex resume ALWAYS
        // requires `state_5.sqlite`. Never silently return Ok(()) even for an
        // uninitialized or empty CODEX_HOME — fail loudly so the caller never
        // produces an unregistered Codex rollout that `codex resume` cannot find.
        bail!(
            "Codex registry {} is missing in effective SQLite home {}; refusing to write an unregistered Codex rollout (launch Codex once to initialize state_5.sqlite)",
            db.display(),
            sqlite_dir.display()
        );
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let created = session
        .metadata
        .created_at
        .map(|t| t.timestamp())
        .unwrap_or(now);
    let cwd = formats::codex::resolve_codex_absolute_cwd(session.metadata.cwd.as_deref())
        .display()
        .to_string();
    let (approval_mode, sandbox_val) = formats::codex::local_codex_execution_policy()?;
    let sandbox_policy = sandbox_val.to_string();
    let first_msg = first_user_text(session).unwrap_or_else(|| title.to_string());
    let has_user_event = session
        .events
        .iter()
        .any(|e| matches!(e, SessionEvent::Message(m) if m.role == "user"))
        as i64;
    let version = detect_codex_version().unwrap_or_else(|| "0.137.0".to_string());
    let mut conn = Connection::open(&db)?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let col_names: Vec<String> = {
        let mut stmt = tx.prepare("PRAGMA table_info(threads)")?;
        let mapped = stmt.query_map([], |row| row.get::<_, String>(1))?;
        mapped.filter_map(Result::ok).collect()
    };
    let columns: std::collections::HashSet<String> = col_names.iter().cloned().collect();
    let select_row_sql = if !col_names.is_empty() {
        let select_cols: Vec<String> = col_names
            .iter()
            .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
            .collect();
        Some(format!(
            "SELECT {} FROM threads WHERE id = ?1",
            select_cols.join(", ")
        ))
    } else {
        None
    };

    // Capture exact existing row snapshot BEFORE mutating inside the transaction (R4-P1-02).
    let prior_row: Option<Vec<(String, rusqlite::types::Value)>> =
        if let Some(ref select_sql) = select_row_sql {
            match tx.query_row(select_sql, [id], |row| {
                let mut vals = Vec::with_capacity(col_names.len());
                for (idx, col) in col_names.iter().enumerate() {
                    vals.push((col.clone(), row.get::<_, rusqlite::types::Value>(idx)?));
                }
                Ok(vals)
            }) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

    tx.execute(
        "INSERT INTO threads
            (id, rollout_path, created_at, updated_at, source, model_provider, cwd, title,
             sandbox_policy, approval_mode, tokens_used, has_user_event, archived,
             git_branch, cli_version, first_user_message, memory_mode, preview)
         VALUES (?1, ?2, ?3, ?4, 'cli', ?13, ?5, ?6,
             ?7, ?8, 0, ?9, 0,
             ?10, ?11, ?12, 'disabled', ?6)
         ON CONFLICT(id) DO UPDATE SET
             rollout_path = excluded.rollout_path,
             updated_at = excluded.updated_at,
             source = 'cli',
             model_provider = excluded.model_provider,
             cwd = excluded.cwd,
             sandbox_policy = excluded.sandbox_policy,
             approval_mode = excluded.approval_mode,
             has_user_event = excluded.has_user_event,
             archived = 0,
             git_branch = excluded.git_branch,
             cli_version = excluded.cli_version,
             title = excluded.title,
             first_user_message = excluded.first_user_message,
             memory_mode = 'disabled',
             preview = excluded.preview",
        params![
            id,
            rollout_path.display().to_string(),
            created,
            now,
            cwd,
            title,
            sandbox_policy,
            approval_mode,
            has_user_event,
            session.metadata.git_branch,
            version,
            first_msg,
            formats::codex::codex_default_model_provider()
        ],
    )?;

    // Columns newer codex builds read — set atomically inside the SAME transaction!
    // `history_mode` is left alone: its insert default is 'legacy', and codex's
    // promotion to 'paginated' is one-way — never downgrade it.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(now * 1000);
    let optional: [(&str, rusqlite::types::Value); 7] = [
        ("recency_at", now.into()),
        ("recency_at_ms", now_ms.into()),
        ("updated_at_ms", now_ms.into()),
        ("name", title.to_string().into()),
        ("originator", "codex-tui".to_string().into()),
        ("thread_source", "user".to_string().into()),
        (
            "model",
            session
                .metadata
                .model
                .clone()
                .filter(|m| !m.trim().is_empty())
                .map_or(rusqlite::types::Value::Null, Into::into),
        ),
    ];
    let present: Vec<&(&str, rusqlite::types::Value)> = optional
        .iter()
        .filter(|(col, value)| columns.contains(*col) && *value != rusqlite::types::Value::Null)
        .collect();
    if !present.is_empty() {
        let assignments: Vec<String> = present
            .iter()
            .enumerate()
            .map(|(i, (col, _))| format!("{col} = ?{}", i + 2))
            .collect();
        let sql = format!("UPDATE threads SET {} WHERE id = ?1", assignments.join(", "));
        let mut values: Vec<rusqlite::types::Value> = vec![id.to_string().into()];
        values.extend(present.iter().map(|(_, v)| v.clone()));
        tx.execute(&sql, rusqlite::params_from_iter(values))?;
    }
    // R9-10: Capture the exact committed full-row post-image inside the SAME transaction so
    // downstream compensation can verify zero concurrent mutations occurred before deleting/updating!
    let published_row: Vec<(String, rusqlite::types::Value)> =
        if let Some(ref select_sql) = select_row_sql {
            tx.query_row(select_sql, [id], |row| {
                let mut vals = Vec::with_capacity(col_names.len());
                for (idx, col) in col_names.iter().enumerate() {
                    vals.push((col.clone(), row.get::<_, rusqlite::types::Value>(idx)?));
                }
                Ok(vals)
            })?
        } else {
            Vec::new()
        };
    tx.commit()?;
    Ok(CodexUpsertReceipt {
        db_path: db,
        prior_row,
        published_row,
    })
}

/// Append a Claude `custom-title` record to a session jsonl — exactly what the
/// in-app `/rename` does — so the projection shows the trail name in `claude -r`.
fn stamp_claude_title(path: &Path, id: &str, title: &str) -> Result<()> {
    use std::io::Write;
    let rec = serde_json::json!({
        "type": "custom-title",
        "customTitle": title,
        "sessionId": id,
    });
    let mut f = fs::OpenOptions::new().append(true).open(path)?;
    writeln!(f, "{}", serde_json::to_string(&rec)?)?;
    Ok(())
}

/// Read a session's own id: Claude = the file stem; Codex = session_meta.id.
fn session_id_of(path: &Path, fmt: SessionFormat) -> Option<String> {
    match fmt {
        SessionFormat::Claude => path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_string),
        SessionFormat::Codex => formats::rollout::header(path).ok().map(|m| m.id),
        SessionFormat::Gemini => formats::gemini::session_id(path),
        SessionFormat::OpenCode => formats::opencode::session_id(path),
        SessionFormat::Antigravity => formats::antigravity::session_id(path),
        SessionFormat::Ir => None,
    }
}

fn session_format(runtime: Runtime) -> SessionFormat {
    match runtime {
        Runtime::Codex => SessionFormat::Codex,
        Runtime::Claude => SessionFormat::Claude,
        Runtime::Gemini => SessionFormat::Gemini,
        Runtime::OpenCode => SessionFormat::OpenCode,
        Runtime::Antigravity => SessionFormat::Antigravity,
    }
}

/// Whether a runtime can be a native carry TARGET (materializing into its own
/// session store). Gemini and Antigravity are carry sources; Antigravity also
/// supports direct headless consultation via `constant ask --to antigravity`.
pub fn supports_target(runtime: Runtime) -> bool {
    !matches!(runtime, Runtime::Gemini | Runtime::Antigravity)
}

/// True when `b` resolves to the same file as `a` — the core F1 guard: even if
/// a caller passes a bad reuse/output target, alembic refuses to materialize
/// over the donor conversation. For existing files this compares device+inode
/// (catching hard links AND symlinks, which path canonicalization alone
/// misses); for a not-yet-existing `b` it compares resolved parent + filename.
/// This is THE one implementation — used by the carry guard and `export --out`.
pub fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) {
            return a.dev() == b.dev() && a.ino() == b.ino();
        }
    }

    let Ok(a_c) = a.canonicalize() else {
        return false;
    };
    if let Ok(b_c) = b.canonicalize() {
        return a_c == b_c;
    }
    // `b` doesn't exist yet: resolve its parent dir + filename.
    match (b.parent(), b.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            parent
                .canonicalize()
                .map(|p| p.join(name) == a_c)
                .unwrap_or(false)
        }
        _ => false,
    }
}

/// Constant's taste: keep only genuine user/assistant conversation, drop runtime
/// scaffold + tool/reasoning noise, and redact secrets. This is the distillation
/// step transession does NOT do — it carries everything, cruft and credentials
/// included (which we saw leak a token into a fresh session).
///
/// The redaction invariant is enforced HERE, on the path every carry takes:
/// `block.data` payloads and per-message metadata — which the loaders preserve
/// and could carry secrets the text redactor never sees — are dropped outright,
/// exactly as the IR export does. Returns a receipt of what was done.
///
/// `keep_tools` carries tool calls/results too — every string anywhere in
/// their JSON payloads is redacted, and oversized tool outputs are capped (a
/// file dump must not ride along into the target's context). Reasoning is
/// dropped either way: it's model-internal, not conversation or tool history.
fn sanitize(session: &mut UniversalSession, keep_tools: bool) -> CarryReceipt {
    sanitize_with_cap(session, keep_tools, TOOL_OUTPUT_CAP)
}

fn sanitize_with_cap(
    session: &mut UniversalSession,
    keep_tools: bool,
    tool_cap: usize,
) -> CarryReceipt {
    let mut receipt = CarryReceipt::default();
    // Enforce Invariant #4 on session metadata as well as events (F-004):
    // loaders populate `metadata.title` and `metadata.extra` from raw Turn 1
    // before sanitization, so secrets there must never escape into snapshots,
    // `trail.jsonl`, `index.sqlite`, or carried target sessions.
    if let Some(title) = session.metadata.title.as_mut() {
        let (clean, n) = redact(title);
        *title = clean;
        receipt.redactions += n;
    }
    for (k, val) in session.metadata.extra.iter_mut() {
        if k != "constant" {
            receipt.redactions += redact_value(val);
        }
    }
    let mut kept = Vec::new();
    for event in std::mem::take(&mut session.events) {
        let message = match event {
            SessionEvent::Message(message) => message,
            SessionEvent::Reasoning(_) => {
                receipt.dropped_reasoning += 1;
                continue;
            }
            SessionEvent::ToolCall(mut call) if keep_tools => {
                call.metadata.clear();
                receipt.redactions += redact_value(&mut call.arguments);
                receipt.tools += 1;
                kept.push(SessionEvent::ToolCall(call));
                continue;
            }
            SessionEvent::ToolResult(mut result) if keep_tools => {
                result.metadata.clear();
                receipt.redactions += redact_value(&mut result.output);
                truncate_tool_output_to(&mut result.output, tool_cap);
                receipt.tools += 1;
                kept.push(SessionEvent::ToolResult(result));
                continue;
            }
            SessionEvent::ToolCall(_) | SessionEvent::ToolResult(_) => {
                receipt.dropped_tools += 1;
                continue;
            }
        };
        let mut message = message;
        // Drop developer/system scaffold messages outright, and turns the
        // runtime itself injected on the user's side (counted, not silent).
        if (message.role != "user" && message.role != "assistant")
            || message.metadata.contains_key(RUNTIME_INJECTED)
        {
            receipt.dropped_scaffold += 1;
            continue;
        }
        // Hoist the real model name before metadata is cleared, so the claude
        // writer can stamp records with the model that actually produced them.
        if message.role == "assistant"
            && !session.metadata.extra.contains_key("claude_model")
            && let Some(serde_json::Value::String(m)) = message.metadata.get("model")
            && m.starts_with("claude")
        {
            session.metadata.extra.insert(
                "claude_model".to_string(),
                serde_json::Value::String(m.clone()),
            );
        }
        message.metadata.clear();
        for block in &mut message.blocks {
            block.data = None;
            if let Some(text) = &block.text {
                let (clean, n) = redact(text);
                receipt.redactions += n;
                block.text = Some(clean);
            }
        }
        let combined: String = message
            .blocks
            .iter()
            .filter_map(|b| b.text.as_deref())
            .collect::<Vec<_>>()
            .join("\n");
        if combined.trim().is_empty() {
            continue;
        }
        // Drop user turns that are pure runtime scaffold (injected env, perms,
        // skills, memory summaries, system reminders).
        if message.role == "user" && is_scaffold(&combined) {
            receipt.dropped_scaffold += 1;
            continue;
        }
        receipt.turns += 1;
        kept.push(SessionEvent::Message(message));
    }
    session.events = pair_tool_events(kept, &mut receipt);
    receipt
}

/// Make carried tool history valid for every target API, not just the ones
/// that repair it on resume: each result sits right after its call (codex
/// logs parallel calls as call, call, output, output), and a call that never
/// got a result (a switch while a tool was still running) or a result with no
/// call is dropped and counted, never sent.
fn pair_tool_events(events: Vec<SessionEvent>, receipt: &mut CarryReceipt) -> Vec<SessionEvent> {
    use std::collections::{HashMap, VecDeque};

    let mut results: HashMap<String, VecDeque<ToolResultEvent>> = HashMap::new();
    let mut rest = Vec::with_capacity(events.len());
    let mut unpaired = 0;
    for event in events {
        match event {
            SessionEvent::ToolResult(result) if !result.call_id.is_empty() => results
                .entry(result.call_id.clone())
                .or_default()
                .push_back(result),
            SessionEvent::ToolResult(_) => unpaired += 1,
            other => rest.push(other),
        }
    }
    let mut paired = Vec::with_capacity(rest.len());
    for event in rest {
        match event {
            SessionEvent::ToolCall(call) => {
                match results.get_mut(&call.call_id).and_then(VecDeque::pop_front) {
                    Some(result) => {
                        paired.push(SessionEvent::ToolCall(call));
                        paired.push(SessionEvent::ToolResult(result));
                    }
                    None => unpaired += 1,
                }
            }
            other => paired.push(other),
        }
    }
    unpaired += results.values().map(VecDeque::len).sum::<usize>();
    receipt.tools -= unpaired;
    receipt.dropped_tools += unpaired;
    paired
}

/// Known non-secret token/usage telemetry counter key names that must NOT be
/// blindly burned by generic `token` key-value matching.
fn is_non_secret_token_key(key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "tokens"
            | "max_tokens"
            | "max_output_tokens"
            | "max_completion_tokens"
            | "max_input_tokens"
            | "input_tokens"
            | "output_tokens"
            | "total_tokens"
            | "prompt_tokens"
            | "completion_tokens"
            | "cached_tokens"
            | "cached_input_tokens"
            | "cache_read_tokens"
            | "cache_read_input_tokens"
            | "cache_creation_tokens"
            | "cache_creation_input_tokens"
            | "cache_write_tokens"
            | "reasoning_tokens"
            | "reasoning_output_tokens"
            | "uncached_input_tokens"
            | "token_count"
            | "tokens_used"
            | "num_tokens"
            | "context_tokens"
            | "budget_tokens"
            | "avg_tokens"
    ) || low.ends_with("_tokens")
        || low.ends_with("_token_count")
        || low.ends_with("-tokens")
}

/// Returns true when a JSON object property key denotes a credential/secret
/// value (so `{"password": "hunter2secret"}` in structured tool arguments or
/// outputs is ALWAYS redacted, not just flat strings).
pub(crate) fn is_secret_json_key(key: &str) -> bool {
    if is_non_secret_token_key(key) {
        return false;
    }
    let low = key.trim().to_ascii_lowercase();
    low.contains("password")
        || low.contains("passwd")
        || low.contains("secret")
        || low.contains("api_key")
        || low.contains("apikey")
        || low.contains("api-key")
        || low.contains("access_key")
        || low.contains("access-key")
        || low.contains("private_key")
        || low.contains("private-key")
        || low == "authorization"
        || low == "bearer"
        || low == "token"
        || low.ends_with("_token")
        || low.ends_with("-token")
}

/// Redact every string anywhere inside a JSON value (tool arguments/outputs
/// are arbitrary nested JSON — the text redactor must reach all of it, AND
/// JSON object keys naming credentials like `"password"` or `"api_key"` burn
/// their string values even if the value alone has no vendor prefix).
/// Returns how many secrets were burned.
fn redact_value(value: &mut serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(s) => {
            let (out, n) = redact(s);
            *s = out;
            n
        }
        serde_json::Value::Array(items) => items.iter_mut().map(redact_value).sum(),
        serde_json::Value::Object(map) => {
            let mut burned = 0usize;
            for (k, v) in map.iter_mut() {
                if is_secret_json_key(k)
                    && let serde_json::Value::String(s) = v
                {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with("[redacted") {
                        *s = "[redacted]".to_string();
                        burned += 1;
                        continue;
                    }
                }
                burned += redact_value(v);
            }
            burned
        }
        _ => 0,
    }
}

/// Cap a carried tool output on native projections. A multi-megabyte file dump
/// in one tool result would ride straight into the target runtime's context
/// window on resume — clean over comprehensive.
const TOOL_OUTPUT_CAP: usize = 10_000;

/// Generous tool-output cap for Constant's own Dry Master record on disk —
/// keeps full redacted command outputs, stack traces, and diffs recallable
/// while bounding pathological multi-megabyte dumps.
const RECORD_TOOL_OUTPUT_CAP: usize = 64_000;

#[cfg(test)]
fn truncate_tool_output(output: &mut serde_json::Value) {
    truncate_tool_output_to(output, TOOL_OUTPUT_CAP);
}

fn truncate_tool_output_to(output: &mut serde_json::Value, cap: usize) {
    let text = match &*output {
        serde_json::Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    if text.chars().count() <= cap {
        return;
    }
    let cut: String = text.chars().take(cap).collect();
    *output = serde_json::Value::String(format!(
        "{cut}\n… [truncated by constant: tool output exceeded {cap} chars]"
    ));
}

/// Message-metadata key a loader sets on a turn the RUNTIME wrote into the
/// user's side of the transcript (claude `isMeta` & co.). `sanitize` drops and
/// counts these as scaffold before per-message metadata is cleared.
pub(crate) const RUNTIME_INJECTED: &str = "runtime_injected";

/// The inner text of a `<pasted_content …>…</pasted_content>` wrapper (claude
/// 2.1.2xx wraps large pastes) — a real paste, kept, but titled by its words.
pub(crate) fn unwrap_paste(text: &str) -> &str {
    let t = text.trim();
    let Some(rest) = t.strip_prefix("<pasted_content") else {
        return text;
    };
    let Some(open_end) = rest.find('>') else {
        return text;
    };
    let inner = &rest[open_end + 1..];
    inner
        .strip_suffix("</pasted_content>")
        .unwrap_or(inner)
        .trim()
}

pub(crate) fn is_scaffold(text: &str) -> bool {
    let t = text.trim_start();
    const MARKERS: &[&str] = &[
        "<environment_context>",
        "<permissions instructions>",
        "<collaboration_mode>",
        "<apps_instructions>",
        "<skills_instructions>",
        "<plugins_instructions>",
        "<user_instructions>",
        "## Memory",
        "<system-reminder>",
        "<command-name>",
        "<command-message>",
        "<command-args>",
        "Caveat: The messages below",
        // Claude Code 2.1.2xx wrappers around local commands, shell escapes,
        // background-task notices, interrupts, skills, hooks and compaction.
        // (Flagged turns are also caught by RUNTIME_INJECTED; these prefixes
        // cover sessions written before the flags existed.) NOT
        // `<pasted_content` — that wraps a real paste.
        "<local-command-caveat>",
        "<local-command-stdout>",
        "<local-command-stderr>",
        "<task-notification>",
        "<bash-input>",
        "<bash-stdout>",
        "<bash-stderr>",
        "[Request interrupted by user",
        "Base directory for this skill",
        "Stop hook feedback",
        "Continue from where you left off",
        "This session is being continued from a previous conversation",
        "# AGENTS.md",
        // Exact Constant-emitted multi-line / structured card headers ONLY —
        // NEVER matching arbitrary user messages quoting `[constant:...]` (P1-13)!
        "[constant: index of filed turns \u{2014} retrieve verbatim with `constant recall`]",
        "[constant: pinned constraints & decisions \u{2014} preserved verbatim from earlier turns]\n",
        "[constant: earlier tool failures \u{2014} preserved verbatim for debugging continuity]\n",
        "[constant: live working tree \u{2014} trust disk state over earlier transcript claims]\n",
        "[constant:compaction-shield \u{b7} ",
        "[constant:compaction-shield] Sealed pre-compaction Dry Master ",
        "[constant:quota-cliff] Rate limit / quota cliff detected.",
        "[constant:loop-breaker] ",
        "[constant:frenzy score=",
        "[constant:anchor-pulse] ",
        "# CLAUDE.md",
        "<INSTRUCTIONS>",
        "Codebase and user instructions",
    ];
    // Match the FULL rendered arrival card structure from `render::arrival_card` so ordinary user
    // prose like `[constant: taking over]\nYou are reviewing this marker` is NEVER dropped (`P1-13`)!
    let is_arrival_card = t.starts_with("[constant: taking over]\nYou are ")
        && t.contains(", continuing the conversation \u{201c}")
        && t.contains(", taking over from ")
        && t.contains("Verify state before acting; the working tree is the source of truth.");
    let is_severed_innie_card = t.starts_with("[constant: severed innie \u{b7} ")
        && t.contains("]\nA.T. Field isolation active: ")
        && t.contains("were intentionally severed to prevent Reasoning Fixation.");
    MARKERS.iter().any(|m| t.starts_with(m))
        || is_arrival_card
        || is_severed_innie_card
        || text.contains("MEMORY_SUMMARY")
}

/// Secret/credential redactors, compiled ONCE (M1). Order matters: specific
/// token shapes first, then generic key=value, then the oai-citation noise block.
///
/// Known accepted residual (M4): the email and generic key=value patterns are
/// deliberately broad — they can black out a legitimate `a@b.com` or `token: x`
/// in prose. We accept over-redaction over under-redaction: carrying a credential
/// into another model is a real safety failure; a blacked-out word is cosmetic.
static REDACTORS: LazyLock<Vec<(regex::Regex, &'static str, bool)>> = LazyLock::new(|| {
    // (pattern, replacement, counts-as-redaction). The citation strip is
    // cosmetic noise removal, not a secret — it doesn't count in the receipt.
    let specs: &[(&str, &str, bool)] = &[
        // Database & service URLs with embedded credentials (`postgres://user:pass@host`,
        // `redis://:pass@127.0.0.1:6379` password-only URLs, including localhost / IPv4
        // hosts that email redaction misses). Must run BEFORE email redaction so host
        // shape is preserved.
        (
            r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|https?)://[^/\s:@]*:)([^/\s@]+)(@)",
            "${1}[redacted]${3}",
            true,
        ),
        (
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "[redacted-email]",
            true,
        ),
        // High-confidence vendor token shapes (OpenAI, Anthropic, Stripe, GitHub,
        // GitLab, Google API, Slack, AWS AKIA/ASIA, HuggingFace, npm, PyPI).
        (r"\bsk-[A-Za-z0-9_-]{16,}\b", "[redacted-key]", true),
        (
            r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b",
            "[redacted-key]",
            true,
        ),
        (r"\bwhsec_[A-Za-z0-9]{16,}\b", "[redacted-key]", true),
        (
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            "[redacted-token]",
            true,
        ),
        (r"\bgh[pousr]_[A-Za-z0-9]{16,}\b", "[redacted-token]", true),
        (r"\bglpat-[A-Za-z0-9_-]{16,}\b", "[redacted-token]", true),
        (r"\bAIza[0-9A-Za-z_-]{30,}\b", "[redacted-key]", true),
        (r"\bhf_[A-Za-z0-9]{20,}\b", "[redacted-token]", true),
        (r"\bnpm_[A-Za-z0-9]{20,}\b", "[redacted-token]", true),
        (r"\bpypi-[A-Za-z0-9_-]{20,}\b", "[redacted-token]", true),
        (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "[redacted-token]", true),
        // AWS access key ids (AKIA static + ASIA temporary STS).
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[redacted-aws-key]", true),
        // PEM & PGP private key blocks — redact the whole block, including a
        // torn one with no END marker (better to over-redact than leak half a key).
        (
            r"(?s)-----BEGIN (?:PGP PRIVATE KEY BLOCK|[A-Z0-9 ]*PRIVATE KEY)-----.*?(-----END (?:PGP PRIVATE KEY BLOCK|[A-Z0-9 ]*PRIVATE KEY)-----|\z)",
            "[redacted-private-key]",
            true,
        ),
        // Bare JWTs in prose (three base64url segments starting with `eyJ`).
        (
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b",
            "[redacted-jwt]",
            true,
        ),
        // Quoted JSON/object form: `"authorization": "Basic ..."` — a quote sits
        // between the key and the colon, so the plain rule below misses it. Redact
        // the quoted value (scheme + credential) and keep the quotes/structure.
        (
            r#"(?i)(["']authorization["']\s*[:=]\s*["'])[^"']*(["'])"#,
            "${1}[redacted]${2}",
            true,
        ),
        // Whole `Authorization:` value (scheme + credential, to end of line) —
        // covers Bearer, Basic, ApiKey, etc.
        (r"(?i)(\bauthorization\b\s*[:=]\s*).*", "${1}[redacted]", true),
        (r"(?s)\s*<oai-mem-citation>.*?</oai-mem-citation>\s*", "", false),
    ];
    specs
        .iter()
        .filter_map(|(p, r, c)| regex::Regex::new(p).ok().map(|re| (re, *r, *c)))
        .collect()
});

static QUOTED_SECRET_KV_DQ_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)("([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|token)[A-Za-z0-9_.-]*)"\s*[:=]\s*")((?:[^"\\]|\\.)+)(")"#,
    )
    .expect("valid double-quoted secret kv regex")
});

static QUOTED_SECRET_KV_SQ_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)('([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|token)[A-Za-z0-9_.-]*)'\s*[:=]\s*')((?:[^'\\]|\\.)+)(')",
    )
    .expect("valid single-quoted secret kv regex")
});

static GENERIC_SECRET_KV_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)\b([A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?key|secret[_-]?key|secret|token|password|passwd|authorization|bearer)[A-Za-z0-9_.-]*)(\s*[:=]\s*)(\S+)",
    )
    .expect("valid generic secret kv regex")
});

static BARE_BEARER_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\bbearer[ \t]+([A-Za-z0-9._~+/=-]+)").expect("valid bare bearer regex")
});

/// Distinguish a real bare `Bearer <credential>` from ordinary English prose
/// like `"rotate bearer tokens"` or `"use bearer auth"` (Authorization headers
/// and `bearer=...`/`bearer:...` assignments are already unconditionally
/// redacted by `REDACTORS`).
fn looks_like_bearer_secret(tok: &str) -> bool {
    if tok.len() < 4 {
        return false;
    }
    if tok
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'/' | b'=' | b'~'))
    {
        return true;
    }
    if tok.contains('-') {
        let hyphens = tok.bytes().filter(|&b| b == b'-').count();
        let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
        return tok.len() >= 16 || hyphens >= 2 || has_upper;
    }
    if tok.len() >= 20 {
        return true;
    }
    let upper_count = tok.bytes().filter(|b| b.is_ascii_uppercase()).count();
    let lower_count = tok.bytes().filter(|b| b.is_ascii_lowercase()).count();
    if upper_count == tok.len() && tok.len() >= 8 {
        return true;
    }
    if tok.len() >= 8 && upper_count > 0 && lower_count > 0 {
        let is_title = upper_count == 1 && tok.as_bytes()[0].is_ascii_uppercase();
        if !is_title {
            return true;
        }
    }
    false
}

/// Burn off secrets so we never carry credentials across a runtime boundary.
/// Returns the cleaned text and how many secrets were redacted (for the receipt).
fn redact(text: &str) -> (String, usize) {
    let mut out = text.to_string();
    let mut burned = 0usize;
    for (re, repl, counts) in REDACTORS.iter() {
        if *counts {
            burned += re.find_iter(&out).count();
        }
        out = re.replace_all(&out, *repl).into_owned();
    }
    // Quoted JSON / config key-value secrets (`"password":"..."`, `"secret_key":"..."`,
    // including escaped quotes), skipping non-secret token counters and already-burned values.
    let mut kv_burned = 0usize;
    for re in [&*QUOTED_SECRET_KV_DQ_RE, &*QUOTED_SECRET_KV_SQ_RE] {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
                let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
                let key = caps.get(2).map(|m| m.as_str()).unwrap_or_default();
                let val = caps.get(3).map(|m| m.as_str()).unwrap_or_default();
                let suffix = caps.get(4).map(|m| m.as_str()).unwrap_or_default();
                if is_non_secret_token_key(key) || val.trim().starts_with("[redacted") {
                    full.to_string()
                } else {
                    kv_burned += 1;
                    format!("{prefix}[redacted]{suffix}")
                }
            })
            .into_owned();
    }
    // Env-var & unquoted key=value secrets (`AWS_SECRET_ACCESS_KEY=...`,
    // `GITHUB_TOKEN=...`, `token: ...`), skipping non-secret token telemetry
    // counters (`max_tokens: 4096`, `input_tokens: 1200`), type annotations
    // (`token: String`), and already-redacted placeholders.
    out = GENERIC_SECRET_KV_RE
        .replace_all(&out, |caps: &regex::Captures| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
            let key = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
            let sep = caps.get(2).map(|m| m.as_str()).unwrap_or_default();
            let val = caps.get(3).map(|m| m.as_str()).unwrap_or_default();
            let val_trimmed = val.trim_matches(|c| {
                matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            });
            let is_benign_type_or_counter = key.eq_ignore_ascii_case("token")
                && matches!(
                    val_trimmed,
                    "String"
                        | "str"
                        | "&str"
                        | "usize"
                        | "u64"
                        | "i64"
                        | "u32"
                        | "i32"
                        | "bool"
                        | "string"
                        | "number"
                        | "boolean"
                        | "Option"
                        | "Token"
                        | "None"
                        | "null"
                        | "undefined"
                        | "true"
                        | "false"
                );
            if is_non_secret_token_key(key)
                || is_benign_type_or_counter
                || val_trimmed.is_empty()
                || val_trimmed.starts_with("[redacted")
            {
                full.to_string()
            } else {
                kv_burned += 1;
                format!("{key}{sep}[redacted]")
            }
        })
        .into_owned();
    burned += kv_burned;
    // Bare `Bearer <token>` outside an Authorization header, filtered so plain
    // English phrases ("bearer tokens", "bearer auth") stay intact while real
    // tokens/keys/JWTs are still burned.
    let mut bearer_burned = 0usize;
    out = BARE_BEARER_RE
        .replace_all(&out, |caps: &regex::Captures| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
            let candidate = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
            let core = candidate.trim_end_matches('.');
            let trailing_dots = &candidate[core.len()..];
            if looks_like_bearer_secret(core) {
                bearer_burned += 1;
                format!("Bearer [redacted]{trailing_dots}")
            } else {
                full.to_string()
            }
        })
        .into_owned();
    burned += bearer_burned;
    (out.trim().to_string(), burned)
}

/// Public secret-redaction helper reusing Constant's canonical redaction rules
/// for auxiliary artifacts (e.g., Cognitive Receipts and `constant relay` live
/// working-tree summaries).
pub fn redact_text(text: &str) -> (String, usize) {
    redact(text)
}

/// Detect the installed Claude CLI version (e.g. "2.1.154") for the session
/// `version` field, so resume accepts it as native. Cached per process (M2).
pub(crate) fn detect_claude_version() -> Option<String> {
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("claude")
                .arg("--version")
                .output()
                .ok()?;
            let text = String::from_utf8_lossy(&output.stdout);
            text.split_whitespace()
                .next()
                .filter(|t| {
                    t.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                })
                .map(str::to_string)
        })
        .clone()
}

/// Detect the installed gemini CLI version (e.g. "0.40.0"). Cached per process.
pub(crate) fn detect_gemini_version() -> Option<String> {
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("gemini")
                .arg("--version")
                .output()
                .ok()?;
            let text = String::from_utf8_lossy(&output.stdout);
            text.split_whitespace()
                .find(|t| t.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
                .map(str::to_string)
        })
        .clone()
}

/// Detect the installed opencode CLI version (e.g. "1.14.48"). Cached per process.
pub(crate) fn detect_opencode_version() -> Option<String> {
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("opencode")
                .arg("--version")
                .output()
                .ok()?;
            parse_opencode_version(&String::from_utf8_lossy(&output.stdout))
        })
        .clone()
}

fn detect_antigravity_version() -> Option<String> {
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("agy")
                .arg("--version")
                .output()
                .ok()?;
            let text = String::from_utf8_lossy(&output.stdout);
            text.split_whitespace()
                .find(|t| {
                    t.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                })
                .map(str::to_string)
        })
        .clone()
}

/// 1.x prints `1.18.31`, 2.x `opencode v2.0.28`.
fn parse_opencode_version(text: &str) -> Option<String> {
    text.split_whitespace()
        .map(|t| t.trim_start_matches('v'))
        .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(str::to_string)
}

/// Find the session this runtime is hosting: newest rollout under the runtime
/// store whose recorded cwd matches `host_cwd` and whose mtime is at/after the
/// child was spawned (`since`, with a small slack for filesystem timestamp
/// granularity). cwd-scoping stops us grabbing an unrelated session from
/// another directory; the spawn-time fence stops us resurrecting an OLD session
/// from this directory — or adopting a concurrent one — as the carry seed.
/// Peek the first few lines of a Claude Code `.jsonl` transcript for its
/// recorded `"cwd"` field (fallback when `host_cwd` crosses a symlink such as
/// macOS `/var` -> `/private/var` and the project directory slug differs).
fn claude_session_cwd(path: &Path) -> Option<String> {
    use std::io::{BufRead, BufReader};
    let f = fs::File::open(path).ok()?;
    for line in BufReader::new(f).lines().take(12).flatten() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            continue;
        };
        if let Some(cwd) = v.get("cwd").and_then(serde_json::Value::as_str)
            && !cwd.is_empty()
        {
            return Some(cwd.to_string());
        }
    }
    None
}

/// True when a Claude `.jsonl` file is an internal subagent sidechain
/// (`subagents/agent-*.jsonl` or `isSidechain: true`), which must NEVER hijack
/// active-session discovery for the main user conversation (F-020d).
fn is_claude_subagent_file(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("agent-"))
    {
        return true;
    }
    if path.components().any(|c| c.as_os_str() == "subagents") {
        return true;
    }
    use std::io::{BufRead, BufReader};
    if let Ok(f) = fs::File::open(path) {
        for line in BufReader::new(f).lines().take(8).flatten() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim())
                && v.get("isSidechain").and_then(serde_json::Value::as_bool) == Some(true)
            {
                return true;
            }
        }
    }
    false
}

fn find_child_session(
    from: SessionFormat,
    host_cwd: Option<&Path>,
    since: Option<SystemTime>,
) -> Option<PathBuf> {
    let root = formats::default_output_root(from).ok()?;
    let search = root.join(match from {
        SessionFormat::Codex => "sessions",
        SessionFormat::Claude => "projects",
        SessionFormat::Gemini => "tmp",
        // OpenCode is db-backed; Antigravity uses brain/<id>/.system_generated/logs.
        SessionFormat::OpenCode | SessionFormat::Antigravity | SessionFormat::Ir => return None,
    });
    let want_slug = host_cwd.map(cwd_slug);
    let want_canon_slug = host_cwd
        .and_then(|p| p.canonicalize().ok())
        .map(|p| cwd_slug(&p));
    let want_hash = host_cwd.map(|p| {
        sha256::hex(
            &p.canonicalize()
                .unwrap_or_else(|_| p.to_path_buf())
                .display()
                .to_string(),
        )
    });
    let fence = since.map(|s| s.checked_sub(Duration::from_secs(2)).unwrap_or(s));

    // Gather candidates by mtime only (cheap — no content reads), then check
    // newest-first and stop at the first match. Avoids fully reading every
    // session file on disk on every switch (F2): we typically open exactly one.
    let mut candidates: Vec<(SystemTime, PathBuf)> = Vec::new();
    let mut stack = vec![search];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // file_type() does NOT follow symlinks: a symlink cycle inside a
            // store can't hang the switch.
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                if from == SessionFormat::Claude
                    && path.file_name().and_then(|n| n.to_str()) == Some("subagents")
                {
                    continue;
                }
                stack.push(path);
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str());
            let ext_ok = match from {
                // Gemini sessions are .json (or .jsonl in newer versions) and
                // live only under chats/ (logs.json etc. must not match).
                SessionFormat::Gemini => {
                    matches!(ext, Some("json") | Some("jsonl")) && formats::under_chats(&path)
                }
                SessionFormat::Claude => ext == Some("jsonl") && !is_claude_subagent_file(&path),
                SessionFormat::Codex => formats::rollout::candidate(&path),
                _ => ext == Some("jsonl"),
            };
            if !ext_ok || !file_type.is_file() {
                continue;
            }
            let Ok(mtime) = entry.metadata().and_then(|m| m.modified()) else {
                continue;
            };
            if let Some(f) = fence
                && mtime < f
            {
                continue; // predates the hosted child: not its session
            }
            candidates.push((mtime, path));
        }
    }
    candidates.sort_by_key(|b| std::cmp::Reverse(b.0)); // newest first

    for (_, path) in candidates {
        // Cheap cwd filter before the full-content conversation check.
        let cwd_ok = match (from, host_cwd) {
            (_, None) => true,
            (SessionFormat::Codex, Some(c)) => codex_session_cwd(&path)
                .map(|rec| same_dir(&rec, c))
                .unwrap_or(false),
            (SessionFormat::Claude, Some(c)) => {
                let parent_name = path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str());
                parent_name == want_slug.as_deref()
                    || (want_canon_slug.is_some() && parent_name == want_canon_slug.as_deref())
                    || claude_session_cwd(&path)
                        .map(|rec| same_dir(&rec, c))
                        .unwrap_or(false)
            }
            // Gemini files record sha256(cwd) — scheme-independent evidence.
            (SessionFormat::Gemini, Some(_)) => {
                formats::gemini::session_project_hash(&path).as_deref() == want_hash.as_deref()
            }
            (SessionFormat::OpenCode, _)
            | (SessionFormat::Antigravity, _)
            | (SessionFormat::Ir, _) => false,
        };
        if !cwd_ok {
            continue;
        }
        if has_conversation(&path, from) {
            return Some(path);
        }
    }
    None
}

/// Does this session contain an actual user/assistant exchange (vs. a session a
/// fresh launch just opened with no real turns)? Each line is PARSED, not
/// substring-matched — embedded instruction text (an AGENTS.md inside codex's
/// session_meta, say) that merely contains `"role":"user"` must not make an
/// empty session look conversational.
fn has_conversation(path: &Path, from: SessionFormat) -> bool {
    let Ok(lines) = formats::rollout::lines(path) else {
        return false;
    };
    lines.map_while(Result::ok).any(|line| {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            return false;
        };
        match from {
            SessionFormat::Codex => {
                v.get("type").and_then(serde_json::Value::as_str) == Some("response_item")
                    && v.get("payload")
                        .map(|p| {
                            p.get("type").and_then(serde_json::Value::as_str) == Some("message")
                                && matches!(
                                    p.get("role").and_then(serde_json::Value::as_str),
                                    Some("user") | Some("assistant")
                                )
                        })
                        .unwrap_or(false)
            }
            SessionFormat::Claude => {
                matches!(
                    v.get("type").and_then(serde_json::Value::as_str),
                    Some("user") | Some("assistant")
                ) && v.get("message").is_some()
            }
            // Whole-document / dedicated-helper formats.
            SessionFormat::Gemini | SessionFormat::OpenCode | SessionFormat::Antigravity => false,
            SessionFormat::Ir => false,
        }
    }) || match from {
        // Gemini needs its log folded (re-appended ids, `$set` rebuilds,
        // rewinds) and subagent sessions excluded — the codec owns that.
        SessionFormat::Gemini => formats::gemini::has_conversation(path),
        SessionFormat::Antigravity => formats::antigravity::has_conversation(path),
        SessionFormat::OpenCode => fs::read_to_string(path)
            .ok()
            .and_then(|t| {
                let json = formats::first_json_value(&t).ok()?;
                serde_json::from_str::<serde_json::Value>(json).ok()
            })
            .and_then(|v| {
                v.get("messages")
                    .and_then(|m| m.as_array().map(|a| !a.is_empty()))
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Compare a recorded cwd string to the host cwd, tolerant of trailing slashes
/// and symlinks (L2): canonicalize both when they exist on disk, else fall back
/// to a trimmed-string match.
fn same_dir(recorded: &str, here: &Path) -> bool {
    let r = Path::new(recorded);
    if let (Ok(a), Ok(b)) = (r.canonicalize(), here.canonicalize()) {
        return a == b;
    }
    recorded.trim_end_matches('/') == here.to_string_lossy().trim_end_matches('/')
}

/// Read a Codex rollout's recorded cwd from its first-line session_meta.
pub(crate) fn codex_session_cwd(path: &Path) -> Option<String> {
    formats::rollout::header(path).ok()?.cwd
}

/// The `projects/<slug>` directory Claude files `path` under (one rule, owned
/// by the claude codec).
fn cwd_slug(path: &Path) -> String {
    formats::claude::path_to_claude_slug(path)
}

// ---- Programmatic / headless surface ----------------------------------------

/// A session discoverable in a runtime's store (for `constant sessions`).
pub struct SessionSummary {
    pub runtime: &'static str,
    pub id: String,
    pub path: PathBuf,
    pub cwd: Option<String>,
    pub mtime: SystemTime,
    /// `None` when not checked (the fast, metadata-only default — checking
    /// requires reading the file); `Some(bool)` only when titles are requested.
    pub has_conversation: Option<bool>,
    pub title: Option<String>,
}

/// List the sessions in a runtime's store, newest first, optionally scoped to a
/// working directory (the cwd the session was recorded in / Claude project slug).
///
/// Uses bounded reads (`claude_fast_meta`, registry titles for Codex/OpenCode/AGY)
/// so listing stays fast even on multi-gigabyte stores.
pub fn list_sessions(
    runtime: Runtime,
    cwd: Option<&Path>,
    with_titles: bool,
) -> Vec<SessionSummary> {
    list_sessions_inner(runtime, cwd, with_titles, true, None).0
}

/// Same as [`list_sessions`], but enriches at most the newest `limit` candidates
/// (returning the page and total discovered before truncation).
pub fn list_sessions_limited(
    runtime: Runtime,
    cwd: Option<&Path>,
    with_titles: bool,
    limit: Option<usize>,
) -> (Vec<SessionSummary>, usize) {
    list_sessions_inner(runtime, cwd, with_titles, true, limit)
}

/// The picker's first paint skips Claude title tailing. Codex headers
/// provide stable IDs even for renamed files. The caller streams further
/// enrichment afterwards ([`claude_quick_title`], [`codex_session_cwd`] per row,
/// off-thread).
pub fn list_sessions_lazy(runtime: Runtime, cwd: Option<&Path>) -> Vec<SessionSummary> {
    list_sessions_inner(runtime, cwd, false, false, None).0
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    if hay.len() < needle.len() {
        return false;
    }
    let last_start = hay.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        match hay[i..=last_start].iter().position(|&b| b == first) {
            Some(off) => {
                let pos = i + off;
                if &hay[pos + 1..pos + needle.len()] == rest {
                    return true;
                }
                i = pos + 1;
            }
            None => return false,
        }
    }
    false
}

/// Fast, streaming, zero-secret-leak body scout over an unrecorded (or recorded)
/// native session on disk. Returns the matched branch terms when any OR-branch
/// from `render::parse_search_query` has all of its terms present (case-insensitive)
/// anywhere in the session transcript — without returning raw unredacted prose.
pub fn session_body_matches(
    session: &SessionSummary,
    branches: &[Vec<String>],
) -> Option<Vec<String>> {
    scout_body(session, branches).ok().flatten()
}

fn scout_body(session: &SessionSummary, branches: &[Vec<String>]) -> Result<Option<Vec<String>>> {
    use std::io::Read;

    if branches.is_empty() {
        return Ok(None);
    }
    let compressed = formats::rollout::compressed(&session.path);
    let title_hit = session.title.as_deref().and_then(|s| {
        let title = s.to_lowercase();
        branches
            .iter()
            .find(|b| !b.is_empty() && b.iter().all(|t| title.contains(t)))
            .cloned()
    });
    if !compressed && title_hit.is_some() {
        return Ok(title_hit);
    }
    if session.path.as_os_str().is_empty() {
        if session.runtime == "opencode" {
            return opencode_body_matches(&session.id, branches);
        }
        return Ok(None);
    }

    // Finish decoding even after an early hit so a truncated Zstandard frame
    // cannot masquerade as a readable session.
    let mut seen: Vec<Vec<bool>> = branches.iter().map(|b| vec![false; b.len()]).collect();

    let all_ascii = branches.iter().all(|b| b.iter().all(|t| t.is_ascii()));

    if all_ascii {
        let mut file = formats::rollout::open(&session.path)?;
        let max_term_len = branches
            .iter()
            .flat_map(|b| b.iter())
            .map(String::len)
            .max()
            .unwrap_or(0);
        let overlap = max_term_len.saturating_sub(1).min(4096);
        const CHUNK: usize = 64 * 1024;
        let mut buf = vec![0u8; overlap + CHUNK];
        let mut carry = 0usize;

        loop {
            let n = match file.read(&mut buf[carry..carry + CHUNK]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(e.into()),
            };
            let end = carry + n;
            buf[carry..end].make_ascii_lowercase();
            let window = &buf[..end];

            for (bi, branch) in branches.iter().enumerate() {
                if branch.is_empty() {
                    continue;
                }
                let mut all_hit = true;
                for (ti, term) in branch.iter().enumerate() {
                    if !seen[bi][ti] {
                        if contains_subslice(window, term.as_bytes()) {
                            seen[bi][ti] = true;
                        } else {
                            all_hit = false;
                        }
                    }
                }
                if all_hit {
                    if compressed {
                        std::io::copy(&mut file, &mut std::io::sink())?;
                    }
                    return Ok(Some(branch.clone()));
                }
            }

            if overlap > 0 && end > overlap {
                buf.copy_within(end - overlap..end, 0);
                carry = overlap;
            } else if overlap > 0 {
                carry = end;
            } else {
                carry = 0;
            }
        }
        return Ok(title_hit);
    }

    // Unicode fallback: stream line-by-line.
    let mut hit = title_hit;
    for line in formats::rollout::lines(&session.path)? {
        let line = line?;
        if hit.is_some() {
            continue;
        }
        let lower = line.to_lowercase();
        for (bi, branch) in branches.iter().enumerate() {
            if branch.is_empty() {
                continue;
            }
            let mut all_hit = true;
            for (ti, term) in branch.iter().enumerate() {
                if !seen[bi][ti] {
                    if lower.contains(term.as_str()) {
                        seen[bi][ti] = true;
                    } else {
                        all_hit = false;
                    }
                }
            }
            if all_hit {
                if !compressed {
                    return Ok(Some(branch.clone()));
                }
                hit = Some(branch.clone());
                break;
            }
        }
    }
    Ok(hit)
}

fn opencode_body_matches(
    session_id: &str,
    branches: &[Vec<String>],
) -> Result<Option<Vec<String>>> {
    use rusqlite::{Connection, OpenFlags};
    let db = formats::opencode_data_root()?.join("opencode.db");
    if !db.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (_, msg_table) = opencode_tables(&conn);
    // 1.x stores message text in `part.data`; 2.x stores text in `session_message.data`.
    let query_sql = if msg_table == "session_message" {
        "SELECT data FROM session_message WHERE session_id = ?1"
    } else {
        "SELECT p.data FROM part p JOIN message m ON p.message_id = m.id WHERE m.session_id = ?1"
    };
    let mut stmt = conn.prepare(query_sql)?;
    let rows = stmt.query_map(rusqlite::params![session_id], |r| r.get::<_, String>(0))?;
    let mut seen: Vec<Vec<bool>> = branches.iter().map(|b| vec![false; b.len()]).collect();
    for data in rows {
        let lower = data?.to_lowercase();
        for (bi, branch) in branches.iter().enumerate() {
            if branch.is_empty() {
                continue;
            }
            let mut all_hit = true;
            for (ti, term) in branch.iter().enumerate() {
                if !seen[bi][ti] {
                    if lower.contains(term.as_str()) {
                        seen[bi][ti] = true;
                    } else {
                        all_hit = false;
                    }
                }
            }
            if all_hit {
                return Ok(Some(branch.clone()));
            }
        }
    }
    Ok(None)
}

fn list_sessions_inner(
    runtime: Runtime,
    cwd: Option<&Path>,
    with_titles: bool,
    enrich: bool,
    enrich_limit: Option<usize>,
) -> (Vec<SessionSummary>, usize) {
    inventory(
        runtime,
        cwd,
        with_titles,
        enrich,
        enrich_limit,
        false,
        &mut discovery::Inventory::default(),
    )
}

/// Strictly read-only, offline metadata inventory for a native runtime using
/// Constant's shared discovery engine (never exports OpenCode cache files,
/// never reads Codex's title SQLite when titles aren't requested).
pub(crate) fn offline_native_inventory(
    runtime: Runtime,
    include_archived: bool,
) -> (Vec<SessionSummary>, discovery::Inventory) {
    let mut stats = discovery::Inventory::default();
    let (sessions, _total) = inventory(runtime, None, false, false, None, include_archived, &mut stats);
    (sessions, stats)
}

fn inventory(
    runtime: Runtime,
    cwd: Option<&Path>,
    with_titles: bool,
    enrich: bool,
    enrich_limit: Option<usize>,
    include_archived: bool,
    stats: &mut discovery::Inventory,
) -> (Vec<SessionSummary>, usize) {
    let fmt = session_format(runtime);
    if fmt == SessionFormat::OpenCode {
        let mut rows = list_opencode_sessions(cwd, stats);
        let total = rows.len();
        if let Some(lim) = enrich_limit {
            rows.truncate(lim);
        }
        return (rows, total);
    }
    if fmt == SessionFormat::Antigravity {
        return list_antigravity_sessions(cwd, with_titles, enrich_limit, stats);
    }
    let codex_titles = if fmt == SessionFormat::Codex && (with_titles || enrich) {
        codex_registry_titles()
    } else {
        std::collections::HashMap::new()
    };
    let Ok(root) = formats::default_output_root(fmt) else {
        stats.walk_errors += 1;
        return (Vec::new(), 0);
    };
    let search = root.join(match fmt {
        SessionFormat::Codex => "sessions",
        SessionFormat::Claude => "projects",
        SessionFormat::Gemini => "tmp",
        SessionFormat::OpenCode | SessionFormat::Antigravity | SessionFormat::Ir => {
            return (Vec::new(), 0);
        }
    });
    let want_slug = cwd.map(cwd_slug);
    let want_canon_slug = cwd
        .and_then(|p| p.canonicalize().ok())
        .map(|p| cwd_slug(&p));
    let want_hash = cwd.map(|p| {
        sha256::hex(
            &p.canonicalize()
                .unwrap_or_else(|_| p.to_path_buf())
                .display()
                .to_string(),
        )
    });

    struct RawCandidate {
        id: String,
        path: PathBuf,
        mtime: SystemTime,
        len: u64,
        rec_cwd: Option<String>,
    }

    let mut candidates: Vec<RawCandidate> = Vec::new();
    let mut stack = vec![search.clone()];
    let archive = root.join("archived_sessions");
    if include_archived && fmt == SessionFormat::Codex {
        stack.push(archive.clone());
    }
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && (dir == search || dir == archive) =>
            {
                continue;
            }
            Err(_) => {
                stats.walk_errors += 1;
                continue;
            }
        };
        for item in entries {
            let Ok(entry) = item else {
                stats.walk_errors += 1;
                continue;
            };
            let path = entry.path();
            // No symlink-following on recursion (cycle safety).
            let Ok(file_type) = entry.file_type() else {
                stats.walk_errors += 1;
                continue;
            };
            if file_type.is_dir() {
                if fmt == SessionFormat::Claude {
                    let dir_name = path.file_name().and_then(|n| n.to_str());
                    // Never descend into Claude Code's internal `subagents/` sidecar dirs.
                    if dir_name == Some("subagents") {
                        continue;
                    }
                    // When scoped to a cwd, skip unrelated project slug dirs immediately.
                    if dir == search
                        && cwd.is_some()
                        && dir_name != want_slug.as_deref()
                        && dir_name != want_canon_slug.as_deref()
                    {
                        continue;
                    }
                }
                stack.push(path);
                continue;
            }
            if fmt == SessionFormat::Claude
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("agent-"))
            {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str());
            let ext_ok = match fmt {
                SessionFormat::Gemini => {
                    matches!(ext, Some("json") | Some("jsonl")) && formats::under_chats(&path)
                }
                SessionFormat::Codex => formats::rollout::candidate(&path),
                _ => ext == Some("jsonl"),
            };
            if !ext_ok || !file_type.is_file() {
                if fmt == SessionFormat::Codex
                    && path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.starts_with("rollout-") || s.contains(".jsonl."))
                {
                    stats.unsupported += 1;
                }
                continue;
            }
            if fmt == SessionFormat::Codex {
                if formats::rollout::compressed(&path) {
                    stats.zstd += 1;
                } else {
                    stats.plain += 1;
                }
                if path.starts_with(&archive) {
                    stats.archived += 1;
                }
            }
            let Ok(meta) = entry.metadata() else {
                stats.walk_errors += 1;
                continue;
            };
            let Ok(mtime) = meta.modified() else {
                stats.walk_errors += 1;
                continue;
            };
            let len = meta.len();

            // One streamed header supplies both the declared identity and cwd.
            let (id, rec_cwd) = if fmt == SessionFormat::Codex {
                let Ok(header) = formats::rollout::header(&path) else {
                    stats.unreadable_headers += 1;
                    continue;
                };
                if cwd.is_some() && header.cwd.is_none() {
                    stats.missing_cwd += 1;
                    continue;
                }
                (header.id, header.cwd)
            } else {
                (session_id_of(&path, fmt).unwrap_or_default(), None)
            };
            let cwd_ok = match (fmt, cwd) {
                (_, None) => true,
                (SessionFormat::Codex, Some(c)) => {
                    rec_cwd.as_deref().map(|r| same_dir(r, c)).unwrap_or(false)
                }
                (SessionFormat::Claude, Some(_)) => {
                    let parent_slug = path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str());
                    parent_slug == want_slug.as_deref() || parent_slug == want_canon_slug.as_deref()
                }
                (SessionFormat::Gemini, Some(_)) => {
                    formats::gemini::session_project_hash(&path).as_deref() == want_hash.as_deref()
                }
                (SessionFormat::OpenCode, _)
                | (SessionFormat::Antigravity, _)
                | (SessionFormat::Ir, _) => false,
            };
            if !cwd_ok {
                continue;
            }
            candidates.push(RawCandidate {
                id,
                path,
                mtime,
                len,
                rec_cwd,
            });
        }
    }

    candidates.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.path.cmp(&b.path)));
    // Do not drop copies of a session. A second file with the same ID
    // can contain different turns, so every physical source is searchable.
    let total = candidates.len();
    if let Some(lim) = enrich_limit {
        candidates.truncate(lim);
    }

    let mut out = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let mut rec_cwd = cand.rec_cwd;
        let (has_conversation, title) = match fmt {
            SessionFormat::Claude => {
                if enrich || with_titles {
                    let fast = claude_fast_meta(&cand.path);
                    rec_cwd = fast.cwd;
                    let has = if with_titles {
                        if fast.has_conversation || cand.len <= 96 * 1024 {
                            Some(fast.has_conversation)
                        } else {
                            Some(has_conversation(&cand.path, fmt))
                        }
                    } else {
                        None
                    };
                    (has, fast.title)
                } else {
                    (None, None)
                }
            }
            SessionFormat::Codex => {
                let reg_title = codex_titles
                    .get(&cand.id)
                    .filter(|t| !t.is_empty())
                    .cloned();
                if with_titles {
                    let (has, title) = formats::codex::preview(&cand.path);
                    (has, reg_title.or(title))
                } else {
                    (None, reg_title)
                }
            }
            _ => {
                if with_titles {
                    let has = has_conversation(&cand.path, fmt);
                    (
                        Some(has),
                        if has {
                            root_name(&cand.path, runtime)
                        } else {
                            None
                        },
                    )
                } else {
                    (None, None)
                }
            }
        };

        out.push(SessionSummary {
            runtime: runtime.label(),
            id: cand.id,
            path: cand.path,
            cwd: rec_cwd,
            mtime: cand.mtime,
            has_conversation,
            title,
        });
    }
    (out, total)
}

/// CLI versions Constant's codec is validated against. The native session
/// formats are undocumented and can drift between releases (S1); these are the
/// versions the round-trip tests exercise.
/// OpenCode session listing straight from its db (read-only) — titles come
/// from the `session.title` column, so even `--titles` costs no transcript read.
fn list_opencode_sessions(
    cwd: Option<&Path>,
    stats: &mut discovery::Inventory,
) -> Vec<SessionSummary> {
    use rusqlite::{Connection, OpenFlags};
    let Ok(root) = formats::opencode_data_root() else {
        stats.walk_errors += 1;
        return Vec::new();
    };
    let db = root.join("opencode.db");
    if matches!(db.try_exists(), Ok(false)) {
        return Vec::new();
    }
    let Ok(conn) = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        stats.walk_errors += 1;
        return Vec::new();
    };
    let cwd_s = cwd.map(|p| p.display().to_string());
    let cwd_c = cwd
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.display().to_string());
    let (sessions, messages) = opencode_tables(&conn);
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT s.id, s.directory, s.title, s.time_updated,
                EXISTS (SELECT 1 FROM {messages} m WHERE m.session_id = s.id)
         FROM {sessions} s
         WHERE (?1 IS NULL OR s.directory = ?1 OR s.directory = ?2)
         ORDER BY s.time_updated DESC"
    )) else {
        stats.walk_errors += 1;
        return Vec::new();
    };
    let rows = stmt.query_map(rusqlite::params![cwd_s, cwd_c], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, bool>(4)?,
        ))
    });
    let Ok(rows) = rows else {
        stats.walk_errors += 1;
        return Vec::new();
    };
    rows.filter_map(|row| row.map_err(|_| stats.walk_errors += 1).ok())
        .map(|(id, directory, title, updated_ms, has)| SessionSummary {
            runtime: "opencode",
            id,
            path: PathBuf::new(), // db-backed; no file until exported
            cwd: Some(directory),
            mtime: UNIX_EPOCH + Duration::from_millis(updated_ms.max(0) as u64),
            has_conversation: Some(has),
            title: (!title.is_empty()).then_some(title),
        })
        .collect()
}

/// Antigravity session discovery: scans `<root>/brain/<id>/.system_generated/logs/`
/// (preferring `transcript_full.jsonl` over `transcript.jsonl`, deduplicated per
/// conversation ID) and enriches titles, workspaces, and subagent filtering from
/// `<root>/conversation_summaries.db` (read-only).
fn list_antigravity_sessions(
    cwd: Option<&Path>,
    with_titles: bool,
    enrich_limit: Option<usize>,
    stats: &mut discovery::Inventory,
) -> (Vec<SessionSummary>, usize) {
    let Ok(root) = formats::antigravity_root() else {
        stats.walk_errors += 1;
        return (Vec::new(), 0);
    };
    let brain = root.join("brain");
    let entries = match fs::read_dir(&brain) {
        Ok(entries) => entries,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                stats.walk_errors += 1;
            }
            return (Vec::new(), 0);
        }
    };
    let summaries = formats::antigravity::load_summaries_index(&root);

    struct AgyCand {
        id: String,
        path: PathBuf,
        mtime: SystemTime,
        cwd: Option<String>,
        meta_title: Option<String>,
    }

    let mut cands = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            stats.walk_errors += 1;
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            stats.walk_errors += 1;
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let conv_dir = entry.path();
        let Some(id) = conv_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty() && !s.starts_with('.'))
            .map(str::to_string)
        else {
            continue;
        };
        let meta = summaries.get(&id);
        if meta.is_some_and(|m| m.is_subagent) {
            continue;
        }
        let Some(path) = formats::antigravity::transcript_path_for_dir(&conv_dir) else {
            continue;
        };
        let Ok(mtime) = fs::metadata(&path).and_then(|m| m.modified()) else {
            stats.walk_errors += 1;
            continue;
        };
        let rec_cwd = meta.and_then(|m| m.workspaces.first().cloned());
        if let Some(here) = cwd {
            if rec_cwd.is_none() {
                stats.missing_cwd += 1;
                continue;
            }
            let matched = meta
                .map(|m| m.workspaces.iter().any(|w| same_dir(w, here)))
                .unwrap_or(false);
            if !matched {
                continue;
            }
        }
        let meta_title = meta
            .and_then(|m| m.title.as_ref())
            .filter(|t| !t.is_empty())
            .cloned();
        cands.push(AgyCand {
            id,
            path,
            mtime,
            cwd: rec_cwd,
            meta_title,
        });
    }

    cands.sort_by_key(|b| std::cmp::Reverse(b.mtime));
    let total = cands.len();
    if let Some(lim) = enrich_limit {
        cands.truncate(lim);
    }

    let mut out = Vec::with_capacity(cands.len());
    for c in cands {
        let (has_conv, title) = if with_titles {
            let has = formats::antigravity::has_conversation(&c.path);
            let title = if c.meta_title.is_some() {
                c.meta_title
            } else if has {
                root_name(&c.path, Runtime::Antigravity)
            } else {
                None
            };
            (Some(has), title)
        } else {
            (None, c.meta_title)
        };
        out.push(SessionSummary {
            runtime: "antigravity",
            id: c.id,
            path: c.path,
            cwd: c.cwd,
            mtime: c.mtime,
            has_conversation: has_conv,
            title,
        });
    }
    (out, total)
}

fn antigravity_newest_session(
    host_cwd: Option<&Path>,
    since: Option<SystemTime>,
) -> Option<(PathBuf, String)> {
    let fence = since.map(|s| s.checked_sub(Duration::from_secs(2)).unwrap_or(s));
    for s in
        list_antigravity_sessions(host_cwd, false, None, &mut discovery::Inventory::default()).0
    {
        if let Some(f) = fence
            && s.mtime < f
        {
            continue;
        }
        if formats::antigravity::has_conversation(&s.path) {
            return Some((s.path, s.id));
        }
    }
    None
}

// The runtime versions Constant has been VALIDATED against — `doctor`/`status`
// show the installed version beside these, and a mismatch warns. Bump a pin
// ONLY after a real validation pass on that version: a version that merely runs
// is not validated (codex 0.139 bit precisely because it ran while carrying the
// wrong thread), and Constant reading back its own writes is not validation
// either — the TARGET runtime must resume the projection and answer from it.
//
// 2026-10-13 pass (each a live run, not a fixture):
// - SUPPORTED_CODEX → 0.162: a planted fact carried claude-format → codex, then
//   `codex exec resume` on 0.162.1 answered it; after a claude → codex return
//   carry refreshed the same thread in place, it still did.
// - SUPPORTED_CLAUDE stays 2.1, revalidated on 2.1.289: the codex thread above
//   (with codex's own turns) carried → claude, `claude -p -r --fork-session`
//   answered the planted fact.
// - SUPPORTED_OPENCODE → 1.18: carries into an isolated store through the real
//   `opencode import` (1.18.31) — order preserved, one copy per projection,
//   tool parts accepted; the reader exports real 4–6 MB sessions.
// - SUPPORTED_GEMINI → 0.50: the reader folds real 0.50 `.jsonl` session logs
//   (was: detected as claude, 0 messages). Gemini stays a carry SOURCE.
//
// 2026-10-27 pass:
// - SUPPORTED_OPENCODE → 2.0 (2.0.28 rewrote the session shape, commands and
//   tables; the 1.x codec stays behind the version gate). In an isolated store:
//   a claude seed with tools (one failed) carried in through the real `session
//   import --standalone`; deepseek, resumed through opencode's own background
//   service, answered the planted fact, the tool output and the failure. A real
//   2.0 session (reasoning + tools) carried OUT → claude; `claude -p -r
//   --fork-session` answered its planted fact and file contents.
//
// 2026-10-28 pass:
// - SUPPORTED_CODEX → 0.164 (0.164.0). Its new records are scaffold
//   (`world_state`, `additional_tools`) or subagent traffic (`agent_message`,
//   only in spawned subagent threads); none carry the conversation. In an
//   isolated CODEX_HOME: a claude seed with tools (one failed) carried in;
//   `codex exec resume` answered the planted fact, the tool output and the
//   failure. A return carry with a changed fact refreshed the same thread and
//   it answered the new fact (0.164's thread_history store does not shadow
//   the rollout). The codex-written thread exported back in order. A real
//   0.164 rollout with freeform tools carried → claude and was answered.
//
// 2026-10-28 pass, later the same day:
// - SUPPORTED_CODEX → 0.165 (0.165.0). No new record types. Same isolated
//   checks: carry in with tools (planted fact, tool output and failure
//   answered), refresh carry (new fact answered), codex-written turns
//   exported back in order, and a real 0.165 rollout with freeform tools
//   carried → claude (object tool inputs, answered). Note: 0.165's `codex
//   exec` reads extra input from stdin until EOF, so scripted runs need
//   `</dev/null`; Constant's host gives the child a PTY and is unaffected.
//
// 2026-11-10 pass (codex and opencode on deepseek in isolated homes; claude
// through `claude -p -r --no-session-persistence` in an isolated config dir):
// - SUPPORTED_CODEX → 0.167 (0.167.0). 0.167 refuses to resume a thread whose
//   session_meta names a provider other than the one in use, and Constant
//   stamped every carried thread "openai": on any other provider the resume
//   failed. The rollout now names no provider (the check is skipped). After
//   that: a claude seed with tools (one failed) carried in and `codex exec
//   resume` answered the planted fact, the tool output and the failure; a
//   return carry with a changed fact refreshed the same thread and it
//   answered the new fact; codex-written turns exported back in order. Two
//   real 0.167 rollouts carried → claude (freeform tools as object inputs;
//   0.167's client-side tool outputs with no call id dropped and declared)
//   and claude 2.1.321 loaded both.
// - SUPPORTED_CLAUDE stays 2.1, revalidated on 2.1.321 (its new `api-request`
//   records are skipped): the codex thread above, with codex's own turns,
//   carried → claude and it answered the current fact, the retired one and
//   the tool failure.
// - SUPPORTED_OPENCODE → 2 (2.2.6, with 2.0.28 from the earlier pass). In an
//   isolated store: a claude seed with tools carried in through `session
//   import --standalone` and deepseek answered the planted fact, the tool
//   output and the failure; the session exported back in order. A session
//   2.2.6 wrote itself (reasoning + tools, one failed) carried → codex and →
//   claude, and both answered its planted fact.
// - SUPPORTED_GEMINI stays 0.50. 0.67 was read from its package source, not
//   run: its one new record (`$patch`, a history sync sent as a diff) is
//   folded and covered by a fixture, but no real 0.67 session was exported.
pub const SUPPORTED_CODEX: &str = "0.167";
pub const SUPPORTED_CLAUDE: &str = "2.1";
pub const SUPPORTED_GEMINI: &str = "0.50";
pub const SUPPORTED_OPENCODE: &str = "2";
pub const SUPPORTED_ANTIGRAVITY: &str = "1.5";

/// Is this installed version one the codec was validated against?
/// (Prefix match on the validated release line: "0.137" accepts "0.137.4".)
pub fn version_validated(version: &str, supported: &str) -> bool {
    version == supported
        || version
            .strip_prefix(supported)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// The newest released Constant version (e.g. "0.3.1"), live from GitHub's
/// release API via the system `curl` (one standard GET, nothing sent).
/// Quietly None when offline, curl is missing, opted out
/// (CONSTANT_NO_UPDATE_CHECK), or anything else goes wrong. On success the
/// result is cached (~/.constant/update-check.json) so `host` can show an
/// update line INSTANTLY at startup without any network call.
pub fn latest_release_version() -> Option<String> {
    if std::env::var_os("CONSTANT_NO_UPDATE_CHECK").is_some() {
        return None;
    }
    let out = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "3",
            "https://api.github.com/repos/kennykankush/constant/releases/latest",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let tag = v.get("tag_name")?.as_str()?;
    let version = tag.trim_start_matches('v').trim();
    if version.is_empty() {
        return None;
    }
    write_update_cache(version);
    Some(version.to_string())
}

fn update_cache_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".constant").join("update-check.json"))
}

fn write_update_cache(version: &str) {
    let Some(path) = update_cache_path() else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let body = serde_json::json!({ "checked_at": now, "latest": version }).to_string();
    let _ = fs::write(&path, body);
}

/// Cache-only read of the last release check (instant, offline-safe, no TTL —
/// for the host's startup line). None when never checked or opted out.
pub fn cached_release_version() -> Option<String> {
    if std::env::var_os("CONSTANT_NO_UPDATE_CHECK").is_some() {
        return None;
    }
    let text = fs::read_to_string(update_cache_path()?).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("latest")?.as_str().map(str::to_string)
}

/// The release check the host's background sweep uses: the cache when it's
/// fresh (under ~20h old), a live refresh otherwise — so a machine that hosts
/// constantly still asks GitHub at most about once a day.
pub fn latest_release_refreshed() -> Option<String> {
    if std::env::var_os("CONSTANT_NO_UPDATE_CHECK").is_some() {
        return None;
    }
    if let Ok(text) = fs::read_to_string(update_cache_path()?)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
        && let (Some(at), Some(latest)) = (
            v.get("checked_at").and_then(serde_json::Value::as_u64),
            v.get("latest").and_then(serde_json::Value::as_str),
        )
    {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now.saturating_sub(at) < 20 * 60 * 60 {
            return Some(latest.to_string());
        }
    }
    latest_release_version()
}

/// Is `latest` strictly newer than `current`? Numeric dot-segment compare;
/// a malformed segment counts as 0 (never panics on weird tags).
pub fn version_newer(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.split('.')
            .map(|p| p.trim().parse().unwrap_or(0))
            .collect()
    };
    let (l, c) = (parse(latest), parse(current));
    for i in 0..l.len().max(c.len()) {
        let a = l.get(i).copied().unwrap_or(0);
        let b = c.get(i).copied().unwrap_or(0);
        if a != b {
            return a > b;
        }
    }
    false
}

/// Installed-version preflight for one runtime: (version, validated).
/// Runs the CLI's `--version` (subprocess) — call off the hot path.
pub fn version_status(rt: Runtime) -> Option<(String, bool)> {
    let (version, supported) = match rt {
        Runtime::Codex => (detect_codex_version()?, SUPPORTED_CODEX),
        Runtime::Claude => (detect_claude_version()?, SUPPORTED_CLAUDE),
        Runtime::Gemini => (detect_gemini_version()?, SUPPORTED_GEMINI),
        Runtime::OpenCode => (detect_opencode_version()?, SUPPORTED_OPENCODE),
        Runtime::Antigravity => (detect_antigravity_version()?, SUPPORTED_ANTIGRAVITY),
    };
    let ok = version_validated(&version, supported);
    Some((version, ok))
}

/// Environment preflight (for `constant doctor`).
pub struct DoctorReport {
    pub codex_version: Option<String>,
    pub claude_version: Option<String>,
    pub gemini_version: Option<String>,
    pub opencode_version: Option<String>,
    pub antigravity_version: Option<String>,
    pub codex_store: bool,
    pub claude_store: bool,
    pub gemini_store: bool,
    pub opencode_db: bool,
    pub codex_db: bool,
    pub antigravity_store: bool,
}

/// Probe the local environment: which CLIs are installed, their versions, and
/// whether their session stores are present.
pub fn doctor() -> DoctorReport {
    let codex_root = formats::default_output_root(SessionFormat::Codex).ok();
    let claude_root = formats::default_output_root(SessionFormat::Claude).ok();
    let gemini_root = formats::default_output_root(SessionFormat::Gemini).ok();
    let opencode_root = formats::default_output_root(SessionFormat::OpenCode).ok();
    let agy_root = formats::default_output_root(SessionFormat::Antigravity).ok();
    DoctorReport {
        codex_version: detect_codex_version(),
        claude_version: detect_claude_version(),
        gemini_version: detect_gemini_version(),
        opencode_version: detect_opencode_version(),
        antigravity_version: detect_antigravity_version(),
        codex_store: codex_root
            .as_ref()
            .map(|r| r.join("sessions").exists())
            .unwrap_or(false),
        claude_store: claude_root
            .as_ref()
            .map(|r| r.join("projects").exists())
            .unwrap_or(false),
        gemini_store: gemini_root
            .as_ref()
            .map(|r| r.join("tmp").exists())
            .unwrap_or(false),
        opencode_db: opencode_root
            .as_ref()
            .map(|r| r.join("opencode.db").exists())
            .unwrap_or(false),
        codex_db: codex_root
            .as_ref()
            .map(|r| formats::codex::codex_sqlite_home(r).join("state_5.sqlite").exists())
            .unwrap_or(false),
        antigravity_store: agy_root
            .as_ref()
            .map(|r| r.join("brain").exists())
            .unwrap_or(false),
    }
}

/// Export a source session to the neutral IR — the portable, runtime-agnostic
/// "master copy" of a conversation. Sanitized + redacted (the same distilled
/// payload a carry produces), so it never contains secrets. Returns the pretty
/// JSON plus the message count.
pub fn export_ir(src: &Path) -> Result<(String, usize)> {
    let mut session = formats::load_session(src, SourceFormat::Auto)
        .with_context(|| format!("failed to read {}", src.display()))?;
    let _ = sanitize(&mut session, false);
    // Defense in depth: `sanitize` already drops nested `block.data` payloads
    // and per-message metadata (the redaction invariant on every path), but a
    // master file is the artifact people share — strip again explicitly.
    for event in &mut session.events {
        if let SessionEvent::Message(message) = event {
            message.metadata.clear();
            for block in &mut message.blocks {
                block.data = None;
            }
        }
    }
    // A portable master is the *conversation*, not the runtime's scaffold: drop
    // the runtime-specific metadata blobs (system prompt, sandbox/approval config,
    // collaboration mode) that ride in `extra`, and give it a clean human title
    // from the first real user message instead of the injected AGENTS.md preamble.
    session.metadata.title = first_user_text(&session);
    session.metadata.extra.clear();
    let messages = session
        .events
        .iter()
        .filter(|e| matches!(e, SessionEvent::Message(_)))
        .count();
    let json = serde_json::to_string_pretty(&session).context("failed to encode IR")?;
    Ok((json, messages))
}

#[cfg(test)]
mod tests {
    use super::ir::{ContentBlock, MessageEvent};
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU32, Ordering};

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

    fn unique_tmp() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "constant-test-{}-{}-{}",
            std::process::id(),
            nanos,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn sess(events: Vec<SessionEvent>) -> UniversalSession {
        let mut s = UniversalSession::new("append-test-0001".to_string());
        s.events = events;
        s
    }

    // --- append-refresh (return-switch: keep own turns, append the foreign tail) ---
    // Codex's append path is covered by the isolated CLI integration test (it can
    // touch state_5.sqlite via the registry bump); these stay on claude, which has
    // no sqlite side effect, so they never reach a real store.

    #[test]
    fn append_refresh_falls_back_for_non_appendable_targets() {
        // OpenCode (whole-session import) and Gemini (source-only) are gated out
        // BEFORE any file is touched, so a bogus path is fine.
        let source = sess(vec![msg("user", "hi"), msg("assistant", "yo"), msg("user", "more")]);
        for rt in [Runtime::OpenCode, Runtime::Gemini] {
            let got = append_refresh(
                &source, rt, "id", Path::new("/nonexistent/x"), "t", "h", "n", 1, "codex", "x", None,
            )
            .unwrap();
            assert!(got.is_none(), "{rt:?} must fall back, never append");
        }
    }

    #[test]
    fn append_refresh_appends_only_the_new_segment_preserving_the_prefix() {
        let dir = unique_tmp();
        let proj = dir.join("p.jsonl");
        let mut existing = sess(vec![msg("user", "root question"), msg("assistant", "first answer")]);
        existing.metadata.cwd = Some(dir.clone());
        formats::materialize(&existing, SessionFormat::Claude, &proj).unwrap();
        let before = fs::read_to_string(&proj).unwrap();

        // Same conversation, grown by one foreign turn while we were away.
        let source = sess(vec![
            msg("user", "root question"),
            msg("assistant", "first answer"),
            msg("assistant", "FRESH_FOREIGN_TURN"),
        ]);
        let got = append_refresh(
            &source, Runtime::Claude, "claude-id", &proj, "title", "iris-19", "thread", 2, "codex",
            "claude", None,
        )
        .unwrap();
        assert!(got.is_some(), "append should have fired");

        let after = fs::read_to_string(&proj).unwrap();
        assert!(
            after.starts_with(&before),
            "the existing projection's own lines were NOT preserved byte-for-byte"
        );
        assert!(after.contains("FRESH_FOREIGN_TURN"), "the new turn was not appended");

        let reloaded = formats::load_session(&proj, SourceFormat::Auto).unwrap();
        let texts: Vec<String> = render::message_turns(&reloaded)
            .iter()
            .map(|(_, _, t)| t.clone())
            .collect();
        assert!(texts.iter().any(|t| t == "root question"), "lost the root turn");
        assert_eq!(
            texts.iter().filter(|t| t.contains("FRESH_FOREIGN_TURN")).count(),
            1,
            "the foreign turn was duplicated or dropped"
        );
    }

    #[test]
    fn append_refresh_falls_back_when_nothing_new_or_diverged() {
        let dir = unique_tmp();
        let proj = dir.join("p.jsonl");
        let mut existing = sess(vec![msg("user", "root"), msg("assistant", "ans")]);
        existing.metadata.cwd = Some(dir.clone());
        formats::materialize(&existing, SessionFormat::Claude, &proj).unwrap();

        // n == m: nothing new → fall back (let the wholesale path pick up edits).
        let same = sess(vec![msg("user", "root"), msg("assistant", "ans")]);
        assert!(
            append_refresh(&same, Runtime::Claude, "id", &proj, "t", "h", "n", 1, "codex", "claude", None)
                .unwrap()
                .is_none(),
            "no growth must fall back"
        );

        // Role sequence diverges from the projection's prefix → fall back.
        let diverged = sess(vec![
            msg("assistant", "root"),
            msg("user", "ans"),
            msg("user", "new"),
        ]);
        assert!(
            append_refresh(&diverged, Runtime::Claude, "id", &proj, "t", "h", "n", 1, "codex", "claude", None)
                .unwrap()
                .is_none(),
            "a divergent prefix must fall back, never splice"
        );
    }

    // --- redaction (M4 residual is accepted: over-redaction beats leakage) ---

    fn r(text: &str) -> String {
        redact(text).0
    }

    #[test]
    fn redact_burns_secrets() {
        let (out, burned) =
            redact("key sk-ABCDEFGHIJKLMNOPqrstuvwx, mail a@b.com, token: hunter2value");
        assert!(out.contains("[redacted-key]"), "{out}");
        assert!(out.contains("[redacted-email]"), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
        assert!(!out.contains("sk-ABCDEFGHIJKLMNOP"), "{out}");
        assert!(!out.contains("hunter2value"), "{out}");
        assert!(burned >= 3, "receipt undercounted: {burned}");
    }

    #[test]
    fn redact_burns_authorization_headers() {
        // Every common Authorization scheme must lose its credential.
        let bearer = r("Authorization: Bearer eyJhbG.ciOiJIUz.I1NiIsInR5cCI6Ik");
        assert!(!bearer.contains("eyJhbG"), "bearer leaked: {bearer}");
        let basic = r("Authorization: Basic dXNlcjpwYXNzd29yZA==");
        assert!(!basic.contains("dXNlcjpwYXNz"), "basic leaked: {basic}");
        let apikey = r("Authorization: ApiKey supersecretvalue123");
        assert!(
            !apikey.contains("supersecretvalue123"),
            "apikey leaked: {apikey}"
        );
        // Bare bearer scheme outside a header.
        let bare = r("bearer abcDEF123.456_tok-en");
        assert!(!bare.contains("abcDEF123"), "bare bearer leaked: {bare}");
        // Quoted JSON/header-object forms.
        let json_basic = r(r#"{"Authorization":"Basic dXNlcjpwYXNzd29yZA=="}"#);
        assert!(
            !json_basic.contains("dXNlcjpwYXNz"),
            "quoted basic leaked: {json_basic}"
        );
        let json_api = r(r#"{"authorization": "ApiKey supersecretvalue123"}"#);
        assert!(
            !json_api.contains("supersecretvalue123"),
            "quoted apikey leaked: {json_api}"
        );
    }

    #[test]
    fn redact_burns_aws_jwt_and_private_keys() {
        let aws = r("creds AKIAIOSFODNN7EXAMPLE here");
        assert!(!aws.contains("AKIAIOSFODNN7"), "aws key leaked: {aws}");
        let jwt = r("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4");
        assert!(!jwt.contains("SflKxwRJ"), "jwt leaked: {jwt}");
        let pem = r("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----");
        assert!(!pem.contains("MIIEowIBAAKCAQEA"), "private key leaked: {pem}");
        // A torn block with no END marker still burns to the end of text.
        let torn = r("-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqh");
        assert!(!torn.contains("MIIEvAIBADAN"), "torn key leaked: {torn}");
    }

    #[test]
    fn redact_keeps_plain_prose() {
        let (out, burned) = redact("just a normal sentence about cats");
        assert_eq!(out, "just a normal sentence about cats");
        assert_eq!(burned, 0);
    }

    #[test]
    fn redact_bare_bearer_preserves_prose_and_burns_real_tokens() {
        // Plain English prose about bearer authentication must survive verbatim.
        for prose in [
            "Never log bearer tokens.",
            "Rotate bearer auth every 15 minutes.",
            "Require Bearer Credentials and Bearer OAuth for admin routes.",
            "Issue bearer short-lived sessions only.",
            "Validate Bearer JWT signatures.",
        ] {
            let (out, burned) = redact(prose);
            assert_eq!(out, prose, "plain prose falsely redacted: {out}");
            assert_eq!(burned, 0, "expected 0 redactions for prose: {prose}");
        }

        // Real bare tokens, headers, and assignments must still be burned.
        for (secret_line, leaked) in [
            ("bearer abcDEF123.456_tok-en", "abcDEF123"),
            ("Use Bearer aBcDeFgHiJ right now.", "aBcDeFgHiJ"),
            ("Bearer SUPERSECRETTOKEN", "SUPERSECRETTOKEN"),
            ("Bearer tok_secret", "tok_secret"),
            ("Bearer dG9rZW4=", "dG9rZW4"),
            ("Use Bearer tok1234.", "tok1234"),
            ("Authorization: Bearer short", "short"),
            ("bearer=short", "short"),
        ] {
            let (out, burned) = redact(secret_line);
            assert!(!out.contains(leaked), "secret leaked in {out}");
            assert!(burned >= 1, "expected redaction count >= 1 for {secret_line}");
        }
        // Sentence punctuation after a real bare token stays intact.
        assert_eq!(redact("Use Bearer tok1234.").0, "Use Bearer [redacted].");
    }

    #[test]
    fn redact_handles_json_keys_redis_password_and_preserves_token_counters() {
        // Structured JSON tool arguments burn secret-named keys directly
        let mut obj = serde_json::json!({
            "password": "hunter2secret",
            "nested": { "secret_key": "raw-unprefixed-secret" },
            "max_tokens": "4096",
            "input_tokens": "1200"
        });
        let n = redact_value(&mut obj);
        assert!(n >= 2, "expected >= 2 redactions, got {n}");
        assert_eq!(obj["password"], "[redacted]");
        assert_eq!(obj["nested"]["secret_key"], "[redacted]");
        assert_eq!(obj["max_tokens"], "4096");
        assert_eq!(obj["input_tokens"], "1200");

        // Password-only Redis URL & suffixed quoted JSON keys are burned
        let (redis, rb) = redact("redis://:mysecretpass@127.0.0.1:6379/0");
        assert!(!redis.contains("mysecretpass"), "{redis}");
        assert!(rb >= 1);

        let (quoted, qb) = redact(r#"{"db_password_prod": "abc\"def"}"#);
        assert!(!quoted.contains("abc"), "{quoted}");
        assert!(qb >= 1);

        // Telemetry counters & Rust type signatures are NOT corrupted
        for safe in [
            "max_tokens: 4096",
            "input_tokens: 1200, output_tokens: 300",
            "token_count = 512",
            "fn parse(token: String) -> usize",
        ] {
            let (out, burned) = redact(safe);
            assert_eq!(out, safe, "over-redacted safe text: {out}");
            assert_eq!(burned, 0);
        }
    }

    // --- the carry path enforces the redaction invariant on nested payloads ---

    #[test]
    fn sanitize_strips_block_data_and_metadata_and_reports() {
        let mut user = match msg("user", "hello sk-ABCDEFGHIJKLMNOPqrst") {
            SessionEvent::Message(m) => m,
            _ => unreachable!(),
        };
        user.blocks.push(ir::ContentBlock {
            kind: "data".to_string(),
            text: Some("attachment".to_string()),
            data: Some(serde_json::json!({"leak": "sk-DATALEAK1234567890abcd"})),
        });
        user.metadata.insert(
            "leakmeta".to_string(),
            serde_json::json!("sk-METALEAK1234567890abcd"),
        );
        let mut session = UniversalSession::new("s-0001".to_string());
        session.events.push(SessionEvent::Message(user));
        session.events.push(msg("assistant", "hi"));
        session.events.push(SessionEvent::Reasoning(ir::ReasoningEvent {
            id: None,
            parent_id: None,
            timestamp: None,
            summary: vec!["thinking".to_string()],
            metadata: BTreeMap::new(),
        }));

        let receipt = sanitize(&mut session, false);
        let json = serde_json::to_string(&session.events).unwrap();
        assert!(!json.contains("sk-DATALEAK"), "block.data leaked: {json}");
        assert!(!json.contains("sk-METALEAK"), "metadata leaked: {json}");
        assert!(!json.contains("sk-ABCDEFGHIJKLMNOP"), "text leaked: {json}");
        assert_eq!(receipt.turns, 2);
        assert_eq!(receipt.dropped_reasoning, 1);
        assert_eq!(receipt.redactions, 1);
    }

    // --- with-tools: tool events carried, recursively redacted, size-capped ---

    fn tool_session() -> UniversalSession {
        let mut session = UniversalSession::new("t-0001".to_string());
        session.events.push(msg("user", "run the deploy"));
        session.events.push(SessionEvent::ToolCall(ir::ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "c1".to_string(),
            name: "bash".to_string(),
            timestamp: None,
            arguments: serde_json::json!({
                "command": "curl -H 'Authorization: Bearer sk-ARGLEAK1234567890abcd'"
            }),
            metadata: BTreeMap::new(),
        }));
        session.events.push(SessionEvent::ToolResult(ir::ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "c1".to_string(),
            timestamp: None,
            output: serde_json::json!({"stdout": "token: sk-OUTLEAK1234567890abcd ok"}),
            is_error: false,
            metadata: BTreeMap::new(),
        }));
        session.events.push(msg("assistant", "deployed"));
        session
    }

    #[test]
    fn sanitize_with_tools_keeps_and_redacts_tool_events() {
        let mut session = tool_session();
        let receipt = sanitize(&mut session, true);
        assert_eq!(receipt.turns, 2);
        assert_eq!(receipt.tools, 2);
        assert_eq!(receipt.dropped_tools, 0);
        assert!(receipt.redactions >= 2, "receipt: {receipt:?}");
        let json = serde_json::to_string(&session.events).unwrap();
        assert!(json.contains("tool_call"), "tool call lost: {json}");
        assert!(json.contains("tool_result"), "tool result lost: {json}");
        assert!(!json.contains("sk-ARGLEAK"), "argument secret leaked: {json}");
        assert!(!json.contains("sk-OUTLEAK"), "output secret leaked: {json}");
    }

    #[test]
    fn sanitize_pairs_parallel_calls_and_counts_unanswered_ones() {
        let call = |id: &str| {
            SessionEvent::ToolCall(ir::ToolCallEvent {
                id: None,
                parent_id: None,
                call_id: id.to_string(),
                name: "read".to_string(),
                timestamp: None,
                arguments: serde_json::json!({}),
                metadata: BTreeMap::new(),
            })
        };
        let result = |id: &str| {
            SessionEvent::ToolResult(ir::ToolResultEvent {
                id: None,
                parent_id: None,
                call_id: id.to_string(),
                timestamp: None,
                output: serde_json::json!("ok"),
                is_error: false,
                metadata: BTreeMap::new(),
            })
        };
        let mut session = UniversalSession::new("t-0002".to_string());
        session.events = vec![
            msg("user", "read a and b"),
            call("a"),
            call("b"),
            result("a"),
            result("b"),
            result("stray"),
            msg("assistant", "done"),
            call("tail"),
        ];
        let receipt = sanitize(&mut session, true);
        assert_eq!(receipt.tools, 4, "{receipt:?}");
        assert_eq!(receipt.dropped_tools, 2, "{receipt:?}");
        let order: Vec<String> = session
            .events
            .iter()
            .map(|e| match e {
                SessionEvent::ToolCall(c) => format!("call:{}", c.call_id),
                SessionEvent::ToolResult(r) => format!("result:{}", r.call_id),
                SessionEvent::Message(m) => format!("msg:{}", m.role),
                SessionEvent::Reasoning(_) => "reasoning".to_string(),
            })
            .collect();
        assert_eq!(
            order,
            [
                "msg:user",
                "call:a",
                "result:a",
                "call:b",
                "result:b",
                "msg:assistant"
            ]
        );
    }

    #[test]
    fn sanitize_without_tools_still_drops_them() {
        let mut session = tool_session();
        let receipt = sanitize(&mut session, false);
        assert_eq!(receipt.tools, 0);
        assert_eq!(receipt.dropped_tools, 2);
        let json = serde_json::to_string(&session.events).unwrap();
        assert!(!json.contains("tool_call"), "tools should be dropped: {json}");
    }

    #[test]
    fn oversized_tool_output_is_capped() {
        let mut output = serde_json::Value::String("x".repeat(TOOL_OUTPUT_CAP * 3));
        truncate_tool_output(&mut output);
        let text = output.as_str().unwrap();
        assert!(text.len() < TOOL_OUTPUT_CAP + 200, "not capped: {}", text.len());
        assert!(text.contains("[truncated by constant"), "no marker");
        // Small outputs pass through untouched.
        let mut small = serde_json::json!({"stdout": "ok"});
        truncate_tool_output(&mut small);
        assert_eq!(small, serde_json::json!({"stdout": "ok"}));
        // Multi-byte CJK under TOOL_OUTPUT_CAP chars (but > TOOL_OUTPUT_CAP bytes)
        // must NOT be falsely truncated (F-024e).
        let cjk = "漢".repeat(4_000);
        assert!(cjk.len() > TOOL_OUTPUT_CAP && cjk.chars().count() < TOOL_OUTPUT_CAP);
        let mut cjk_val = serde_json::Value::String(cjk.clone());
        truncate_tool_output(&mut cjk_val);
        assert_eq!(cjk_val.as_str().unwrap(), cjk);
    }

    // --- scaffold detection ---

    #[test]
    fn scaffold_is_recognized() {
        assert!(is_scaffold("<system-reminder>do x</system-reminder>"));
        assert!(is_scaffold("## Memory\nstuff"));
        assert!(is_scaffold("<environment_context> ..."));
        assert!(!is_scaffold("can you help me with this bug"));
    }

    // --- cwd slug + dir comparison ---

    #[test]
    fn cwd_slug_matches_claude_convention() {
        assert_eq!(
            cwd_slug(Path::new("/Users/x/dev/constant")),
            "-Users-x-dev-constant"
        );
    }

    #[test]
    fn cwd_slug_follows_claudes_long_path_and_utf16_rules() {
        // Over 200 chars: cut to 200 + "-" + base36(|32-bit hash|) — the value
        // below comes from an independent simulation of Claude's JS rule.
        let long = format!("/Users/x/{}project", "deeply-nested-folder/".repeat(12));
        let slug = cwd_slug(Path::new(&long));
        assert_eq!(slug.len(), 207);
        assert!(slug.ends_with("-de-hbs0qc"), "{slug}");
        // A character outside the BMP is two UTF-16 units → two dashes.
        assert_eq!(cwd_slug(Path::new("/tmp/\u{1F600}x")), "-tmp---x");
    }

    #[test]
    fn same_dir_tolerates_trailing_slash() {
        let here = std::env::temp_dir();
        let with_slash = format!("{}/", here.display());
        assert!(same_dir(&with_slash, &here));
        assert!(!same_dir("/definitely/not/here", &here));
    }

    // --- codec round-trip / drift guard (F3 + S1): carry the conversation
    //     through each native format and back; if a CLI's format drifts under us
    //     this fails loudly instead of silently dropping the thread. ---

    fn roundtrip(target: SessionFormat) {
        let mut session = UniversalSession::new("rt000000-0000-0000-0000-000000000001".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/constant-rt"));
        session.metadata.platform_version = Some("0.0.0".to_string());
        session.metadata.created_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
        session.metadata.updated_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
        session.events.push(msg("user", "carry me across please"));
        session.events.push(msg("assistant", "carried, here I am"));

        let out = unique_tmp();
        let written =
            formats::materialize(&session, target, &out).expect("materialize to native format");
        let reloaded =
            formats::load_session(&written, SourceFormat::Auto).expect("reload native format");

        let text: String = reloaded
            .events
            .iter()
            .filter_map(|e| match e {
                SessionEvent::Message(m) => Some(
                    m.blocks
                        .iter()
                        .filter_map(|b| b.text.clone())
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");

        assert!(
            text.contains("carry me across please"),
            "{target:?} lost user turn: {text}"
        );
        assert!(
            text.contains("carried, here I am"),
            "{target:?} lost assistant turn: {text}"
        );
    }

    #[test]
    fn roundtrip_claude() {
        roundtrip(SessionFormat::Claude);
    }

    // --- B6: a torn FINAL line (child killed mid-flush) must not void the
    //     conversation; corruption mid-file must still fail loudly. ---

    #[test]
    fn loader_tolerates_torn_tail_but_not_mid_file_corruption() {
        let dir = unique_tmp();
        let mut session =
            UniversalSession::new("22222222-2222-2222-2222-222222222222".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
        session.metadata.platform_version = Some("2.1.0".to_string());
        session.events.push(msg("user", "hello"));
        session.events.push(msg("assistant", "hi"));
        let written =
            formats::materialize(&session, SessionFormat::Claude, &dir).expect("materialize");

        // Torn tail: half a JSON object, no closing — the kill-mid-flush shape.
        let mut text = fs::read_to_string(&written).unwrap();
        text.push_str("{\"type\":\"assistant\",\"mess");
        fs::write(&written, &text).unwrap();
        let reloaded =
            formats::load_session(&written, SourceFormat::Auto).expect("torn tail tolerated");
        assert!(
            reloaded
                .events
                .iter()
                .any(|e| matches!(e, SessionEvent::Message(_))),
            "conversation lost"
        );

        // A bad line FOLLOWED by valid data is real corruption: fail.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(1, "{\"type\":\"user\",\"mess");
        fs::write(&written, lines.join("\n")).unwrap();
        assert!(
            formats::load_session(&written, SourceFormat::Auto).is_err(),
            "mid-file corruption was silently swallowed"
        );
    }

    // --- B1: a FAILED overwrite must leave the existing projection intact
    //     (write goes to a tmp sibling and renames only on success). ---

    #[test]
    #[cfg(unix)]
    fn failed_overwrite_leaves_existing_projection_intact() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_tmp();
        let out = dir.join("proj.jsonl");
        let mut session =
            UniversalSession::new("33333333-3333-3333-3333-333333333333".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
        session.events.push(msg("user", "keep me"));
        session.events.push(msg("assistant", "ok"));
        formats::materialize(&session, SessionFormat::Claude, &out).expect("first write");
        let before = fs::read(&out).unwrap();

        // No tmp debris after a successful write.
        let debris = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().to_string_lossy().contains("constant-tmp"))
            .count();
        assert_eq!(debris, 0, "tmp sibling left behind after success");

        // Make the directory unwritable so the next write fails mid-flight.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let result = formats::materialize(&session, SessionFormat::Claude, &out);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err(), "write into read-only dir should fail");
        assert_eq!(
            before,
            fs::read(&out).unwrap(),
            "a failed write damaged the existing projection"
        );
    }

    fn with_isolated_codex_home<F: FnOnce(&Path)>(f: F) {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = unique_tmp();
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_trans = std::env::var_os("TRANSESSION_CODEX_HOME");
        let old_sqlite = std::env::var_os("CODEX_SQLITE_HOME");
        unsafe {
            std::env::set_var("CODEX_HOME", &dir);
            std::env::remove_var("TRANSESSION_CODEX_HOME");
            std::env::remove_var("CODEX_SQLITE_HOME");
        }
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&dir)));
        match old_codex {
            Some(v) => unsafe { std::env::set_var("CODEX_HOME", v) },
            None => unsafe { std::env::remove_var("CODEX_HOME") },
        }
        match old_trans {
            Some(v) => unsafe { std::env::set_var("TRANSESSION_CODEX_HOME", v) },
            None => unsafe { std::env::remove_var("TRANSESSION_CODEX_HOME") },
        }
        match old_sqlite {
            Some(v) => unsafe { std::env::set_var("CODEX_SQLITE_HOME", v) },
            None => unsafe { std::env::remove_var("CODEX_SQLITE_HOME") },
        }
        if let Err(payload) = res {
            std::panic::resume_unwind(payload);
        }
    }

    #[test]
    fn roundtrip_codex() {
        with_isolated_codex_home(|_| roundtrip(SessionFormat::Codex));
    }

    // --- codex loader: torn tail tolerated, mid-file corruption fails ---

    #[test]
    fn codex_loader_tolerates_torn_tail_but_not_mid_file_corruption() {
        with_isolated_codex_home(|_| {
            let dir = unique_tmp();
            let mut session =
                UniversalSession::new("01970000-0000-7000-8000-000000000001".to_string());
            session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
            session.metadata.platform_version = Some("0.137.0".to_string());
            session.metadata.created_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
            session.events.push(msg("user", "hello codex"));
            session.events.push(msg("assistant", "hi"));
            let written =
                formats::materialize(&session, SessionFormat::Codex, &dir).expect("materialize");

            let mut text = fs::read_to_string(&written).unwrap();
            text.push_str("{\"type\":\"response_item\",\"payl");
            fs::write(&written, &text).unwrap();
            let reloaded =
                formats::load_session(&written, SourceFormat::Auto).expect("torn tail tolerated");
            assert!(
                reloaded
                    .events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::Message(_))),
                "conversation lost"
            );

            let mut lines: Vec<&str> = text.lines().collect();
            lines.insert(1, "{\"type\":\"resp");
            fs::write(&written, lines.join("\n")).unwrap();
            assert!(
                formats::load_session(&written, SourceFormat::Auto).is_err(),
                "mid-file corruption swallowed"
            );
        });
    }

    // --- symlink attack: a reuse target that LINKS to the source is refused ---

    #[test]
    #[cfg(unix)]
    fn carry_refuses_symlinked_reuse_target_pointing_at_source() {
        let dir = unique_tmp();
        let src = dir.join("source.json");
        let mut session = UniversalSession::new("sym-0001".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
        session.events.push(msg("user", "keep me intact"));
        session.events.push(msg("assistant", "ok"));
        formats::write_ir(&session, &src).expect("write IR source");
        let before = fs::read(&src).unwrap();

        let link = dir.join("sneaky-link.jsonl");
        std::os::unix::fs::symlink(&src, &link).unwrap();
        let err = distill_path(&src, Runtime::Claude, Some(("sneaky", &link)), None)
            .expect_err("symlinked reuse target must be refused");
        assert!(
            format!("{err:#}").contains("refusing to overwrite source"),
            "unexpected error: {err:#}"
        );
        assert_eq!(before, fs::read(&src).unwrap(), "source was modified");
    }

    // --- gemini loader: messages, thoughts, tool calls map to the IR ---

    #[test]
    fn claude_runtime_injected_turns_are_dropped_and_counted_and_queued_prompts_carry() {
        // Claude Code 2.1.2xx writes its own turns onto the user's side: the
        // /model caveat + command + stdout triple, skill bodies, background-task
        // notices, compaction summaries. None of it is the user talking — and
        // the caveat must never become the title. Prompts typed mid-turn arrive
        // as `queued_command` attachments and ARE the user talking.
        let dir = unique_tmp();
        let path = dir.join("4d1c0a5e-0000-4000-8000-000000000001.jsonl");
        let sid = "4d1c0a5e-0000-4000-8000-000000000001";
        let rec = |extra: &str| format!(r#"{{"sessionId":"{sid}","cwd":"/tmp/p","timestamp":"2026-09-30T01:00:00.000Z",{extra}}}"#);
        let lines = [
            rec(r#""type":"permission-mode","permissionMode":"default""#),
            rec(r#""type":"user","isMeta":true,"uuid":"u1","message":{"role":"user","content":"<local-command-caveat>Caveat: The messages below were generated by the user while running local commands.</local-command-caveat>"}"#),
            rec(r#""type":"user","uuid":"u2","message":{"role":"user","content":"<command-name>/model</command-name>\n<command-message>model</command-message>"}"#),
            rec(r#""type":"user","uuid":"u3","message":{"role":"user","content":"<local-command-stdout>Set model to Opus</local-command-stdout>"}"#),
            rec(r#""type":"user","uuid":"u4","origin":{"kind":"human"},"message":{"role":"user","content":"real first question"}"#),
            rec(r#""type":"assistant","uuid":"a1","message":{"role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"an answer"}]}"#),
            rec(r#""type":"user","uuid":"u5","origin":{"kind":"human"},"message":{"role":"user","content":"second question"}"#),
            rec(r#""type":"user","isMeta":true,"uuid":"u6","message":{"role":"user","content":[{"type":"text","text":"Base directory for this skill: /x"}]}"#),
            rec(r#""type":"attachment","uuid":"q1","attachment":{"type":"queued_command","prompt":"second question","commandMode":"prompt","humanTurn":true,"origin":{"kind":"human"}}"#),
            rec(r#""type":"attachment","uuid":"q2","attachment":{"type":"queued_command","prompt":"third thought","commandMode":"prompt","humanTurn":true,"origin":{"kind":"human"}}"#),
            rec(r#""type":"attachment","uuid":"q3","attachment":{"type":"queued_command","prompt":"<task-notification>done</task-notification>","commandMode":"task-notification"}"#),
            rec(r#""type":"user","uuid":"u7","origin":{"kind":"task-notification"},"message":{"role":"user","content":"<task-notification>agent finished</task-notification>"}"#),
            rec(r#""type":"user","isCompactSummary":true,"isVisibleInTranscriptOnly":true,"uuid":"u8","message":{"role":"user","content":"This session is being continued from a previous conversation that ran out of context."}"#),
            rec(r#""type":"user","uuid":"u9","message":{"role":"user","content":[{"type":"text","text":"[Request interrupted by user]"}]}"#),
            rec(r#""type":"ai-title","aiTitle":"Model routing chat""#),
        ];
        fs::write(&path, lines.join("\n")).unwrap();

        let d = distill_source(&path, false).expect("claude load");
        let users: Vec<String> = d
            .session
            .events
            .iter()
            .filter_map(|e| match e {
                SessionEvent::Message(m) if m.role == "user" => Some(
                    m.blocks.iter().filter_map(|b| b.text.clone()).collect::<String>(),
                ),
                _ => None,
            })
            .collect();
        assert_eq!(
            users,
            vec!["real first question", "second question", "third thought"],
            "only the user's own words, the queued repeat folded away"
        );
        assert_eq!(d.receipt.turns, 4, "{:?}", d.receipt);
        assert_eq!(d.receipt.dropped_scaffold, 7, "every injected turn is declared: {:?}", d.receipt);
        assert_eq!(d.session.metadata.title.as_deref(), Some("Model routing chat"));
        assert!(unwrap_paste(r#"<pasted_content id="p1">the words</pasted_content>"#) == "the words");
    }

    #[test]
    fn gemini_log_folds_like_gemini_but_never_shreds_filed_turns() {
        // The 0.39+ `.jsonl` log: header line, then records. Re-appended ids
        // update in place; `$set.messages` (a history rebuild) does NOT delete
        // turns already read; `$rewindTo` (the user undoing) does; gemini's
        // injected preamble and slash commands are not conversation.
        let dir = unique_tmp();
        let path = dir.join("session-2026-09-16T17-43-2629e105.jsonl");
        let lines = [
            r#"{"sessionId":"2629e105-0000-0000-0000-000000000001","projectHash":"deadbeef","startTime":"2026-09-16T17:43:00.000Z","lastUpdated":"2026-09-16T17:43:00.000Z","kind":"main"}"#,
            r#"{"$set":{"messages":[{"id":"ctx","timestamp":"2026-09-16T17:43:00.000Z","type":"user","content":[{"text":"<session_context>\nOS: darwin"}]}]}}"#,
            r#"{"id":"m1","timestamp":"2026-09-16T17:43:01.000Z","type":"user","content":[{"text":"draft"}]}"#,
            r#"{"id":"m2","timestamp":"2026-09-16T17:43:05.000Z","type":"gemini","content":"the reply","toolCalls":[{"id":"t1","name":"shell","args":{"command":"ls"},"status":"error","result":[{"functionResponse":{"response":{"error":"denied"}}}]}],"model":"gemini-3-pro"}"#,
            r#"{"id":"m1","timestamp":"2026-09-16T17:43:01.000Z","type":"user","content":[{"text":"first question"}]}"#,
            r#"{"$set":{"messages":[{"id":"s1","timestamp":"2026-09-16T17:50:00.000Z","type":"user","content":[{"text":"summary of earlier work"}]}],"lastUpdated":"2026-09-16T17:50:00.000Z"}}"#,
            r#"{"id":"m3","timestamp":"2026-09-16T17:51:00.000Z","type":"user","content":[{"text":"later question"},{"text":"hidden","thought":true}]}"#,
            r#"{"id":"m4","timestamp":"2026-09-16T17:51:10.000Z","type":"user","content":[{"text":"/stats"}]}"#,
            r#"{"id":"m5","timestamp":"2026-09-16T17:52:00.000Z","type":"user","content":[{"text":"taken back"}]}"#,
            r#"{"$rewindTo":"m5"}"#,
            r#"{"id":"m6","timestamp":"2026-09-16T17:53:"#,
        ];
        fs::write(&path, lines.join("\n")).unwrap();

        assert_eq!(
            formats::detect_format(&path).unwrap(),
            SessionFormat::Gemini,
            "a gemini log header must not be mistaken for claude"
        );
        assert!(formats::gemini::has_conversation(&path));
        let d = distill_source(&path, true).expect("gemini log load");
        let users: Vec<String> = d
            .session
            .events
            .iter()
            .filter_map(|e| match e {
                SessionEvent::Message(m) if m.role == "user" => Some(
                    m.blocks.iter().filter_map(|b| b.text.clone()).collect::<String>(),
                ),
                _ => None,
            })
            .collect();
        assert_eq!(
            users,
            vec!["first question", "summary of earlier work", "later question"],
            "updated in place, rebuild kept filed turns, preamble/slash/rewound dropped"
        );
        assert_eq!(d.receipt.turns, 4, "{:?}", d.receipt);
        let errored = d.session.events.iter().any(|e| {
            matches!(e, SessionEvent::ToolResult(r) if r.is_error)
        });
        assert!(errored, "status=error must mark the tool result as an error");
        assert_eq!(
            d.session.metadata.updated_at.map(|t| t.to_rfc3339()),
            Some("2026-09-16T17:50:00+00:00".to_string()),
            "$set.lastUpdated patches the header"
        );
    }

    #[test]
    fn gemini_patch_records_update_in_place_and_never_shred_filed_turns() {
        // 0.67 sends a history sync as `$patch`: `updates` change content and
        // fill in tool results; `removeIds` is gemini trimming its own view.
        let dir = unique_tmp();
        let path = dir.join("session-2026-11-09T10-00-67aa0001.jsonl");
        let lines = [
            r#"{"sessionId":"67aa0001-0000-0000-0000-000000000001","projectHash":"deadbeef","startTime":"2026-11-09T10:00:00.000Z","lastUpdated":"2026-11-09T10:00:00.000Z","kind":"main"}"#,
            r#"{"id":"m1","timestamp":"2026-11-09T10:00:01.000Z","type":"user","content":[{"text":"first question"}]}"#,
            r#"{"id":"m2","timestamp":"2026-11-09T10:00:05.000Z","type":"gemini","content":"working","toolCalls":[{"id":"t1","name":"shell","args":{"command":"ls"}}],"model":"gemini-3-pro"}"#,
            r#"{"id":"m3","timestamp":"2026-11-09T10:00:09.000Z","type":"user","content":[{"text":"second question"}]}"#,
            r#"{"$patch":{"id":"m2","content":"the reply"}}"#,
            r#"{"$patch":{"updates":[{"id":"m2","toolCalls":[{"id":"t1","result":[{"functionResponse":{"response":{"output":"notes.txt"}}}]}]},{"id":"never-read","content":"x"}],"removeIds":["m1"],"orderIds":["m2","m3"]}}"#,
        ];
        fs::write(&path, lines.join("\n")).unwrap();

        let d = distill_source(&path, true).expect("gemini 0.67 log load");
        let texts: Vec<(String, String)> = d
            .session
            .events
            .iter()
            .filter_map(|e| match e {
                SessionEvent::Message(m) => Some((
                    m.role.clone(),
                    m.blocks.iter().filter_map(|b| b.text.clone()).collect::<String>(),
                )),
                _ => None,
            })
            .collect();
        assert_eq!(
            texts,
            vec![
                ("user".to_string(), "first question".to_string()),
                ("assistant".to_string(), "the reply".to_string()),
                ("user".to_string(), "second question".to_string()),
            ],
            "content patched in place; the removed turn stays filed; order kept"
        );
        let results = d
            .session
            .events
            .iter()
            .filter(|e| matches!(e, SessionEvent::ToolResult(_)))
            .count();
        assert_eq!(results, 1, "the patched-in tool result is carried");
        assert_eq!(
            d.session.metadata.extra.get("gemini_history_rebuilds"),
            Some(&serde_json::Value::from(1)),
            "the trim is declared"
        );
    }

    #[test]
    fn gemini_loader_maps_the_full_shape() {
        let dir = unique_tmp();
        let path = dir.join("gem.json");
        fs::write(
            &path,
            r#"{
  "sessionId": "abc12345-0000-0000-0000-000000000001",
  "projectHash": "deadbeef", "startTime": "2026-06-01T10:00:00.000Z",
  "lastUpdated": "2026-06-01T10:05:00.000Z", "kind": "main",
  "messages": [
    {"id":"m1","timestamp":"2026-06-01T10:00:01.000Z","type":"user",
     "content":[{"text":"part one"},{"text":"part two"}]},
    {"id":"m2","timestamp":"2026-06-01T10:00:05.000Z","type":"gemini",
     "content":"the reply",
     "thoughts":[{"subject":"S","description":"D"}],
     "toolCalls":[{"id":"t1","name":"shell","args":{"command":"ls"},"result":[{"ok":true}]}],
     "model":"gemini-3-pro"},
    {"id":"m3","timestamp":"2026-06-01T10:01:00.000Z","type":"info","content":"notice"}
  ]
}"#,
        )
        .unwrap();

        let d = distill_source(&path, true).expect("gemini load");
        assert_eq!(d.receipt.turns, 2, "{:?}", d.receipt);
        assert_eq!(d.receipt.tools, 2, "{:?}", d.receipt);
        assert_eq!(d.receipt.dropped_reasoning, 1, "{:?}", d.receipt);
        assert_eq!(d.session.metadata.model.as_deref(), Some("gemini-3-pro"));
        let user_text = d
            .session
            .events
            .iter()
            .find_map(|e| match e {
                SessionEvent::Message(m) if m.role == "user" => Some(
                    m.blocks
                        .iter()
                        .filter_map(|b| b.text.clone())
                        .collect::<Vec<_>>()
                        .join("|"),
                ),
                _ => None,
            })
            .unwrap();
        assert_eq!(user_text, "part one|part two");
    }

    // --- opencode export parser: tolerates the trailing status line ---

    // --- opencode 2.x: the session shape, commands and tables changed ---

    #[test]
    fn opencode_version_parses_both_lines_and_gates_v2() {
        assert_eq!(parse_opencode_version("1.18.31\n").as_deref(), Some("1.18.31"));
        assert_eq!(parse_opencode_version("opencode v2.0.28\n").as_deref(), Some("2.0.28"));
        assert!(!formats::opencode::is_v2(Some("1.18.31")));
        assert!(formats::opencode::is_v2(Some("2.0.28")));
        assert!(formats::opencode::is_v2(Some("10.1.0")));
        assert!(!formats::opencode::is_v2(None));
    }

    #[test]
    fn opencode_tables_prefer_the_2x_tables_when_present() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE session (id TEXT); CREATE TABLE message (id TEXT);")
            .unwrap();
        assert_eq!(opencode_tables(&conn), ("session", "message"));
        // 2.x keeps the 1.x tables as a frozen pre-migration copy.
        conn.execute_batch("CREATE TABLE session_v2 (id TEXT); CREATE TABLE session_message (id TEXT);")
            .unwrap();
        assert_eq!(opencode_tables(&conn), ("session_v2", "session_message"));
    }

    /// Trimmed from a real `opencode session export` (2.0.28).
    const OPENCODE_V2_EXPORT: &str = r#"{
  "info": {"id": "ses_e86620576ffehaJ8ApjmnJ2H74", "projectID": "46f1e74d",
    "model": {"id": "deepseek-v4.1-flash-free", "providerID": "opencode", "variant": "default"},
    "cost": 0, "tokens": {"input": 1, "output": 1, "reasoning": 0, "cache": {"read": 0, "write": 0}},
    "outcome": "succeeded",
    "time": {"created": 1793041758961, "updated": 1793041766142, "idle": 1793041766143},
    "title": "codec probe", "location": {"directory": "/tmp/oc2/proj"}},
  "messages": [
    {"id": "msg_1", "time": {"created": 1793041759010}, "text": "Remember PELICAN-12. Run cat notes.txt.", "files": [], "type": "user"},
    {"id": "msg_2", "time": {"created": 1793041759021}, "type": "assistant", "agent": "build",
     "model": {"id": "deepseek-v4.1-flash-free", "providerID": "opencode", "variant": "default"},
     "content": [
       {"type": "reasoning", "text": "Let me read it.", "state": {"reasoningField": "reasoning_content"}},
       {"type": "tool", "id": "call_00_a", "name": "shell", "executed": false,
        "state": {"status": "completed", "input": {"command": "cat notes.txt"},
                  "content": [{"type": "text", "text": "alpha\n"}],
                  "metadata": {"status": "completed", "truncated": false, "exit": 0}},
        "time": {"created": 1793041761232}}
     ], "finish": "tool-calls"},
    {"id": "msg_3", "time": {"created": 1793041761521}, "type": "assistant", "agent": "build",
     "model": {"id": "deepseek-v4.1-flash-free", "providerID": "opencode"},
     "content": [
       {"type": "tool", "id": "call_00_b", "name": "shell",
        "state": {"status": "error", "input": {"command": "false"},
                  "error": {"type": "tool", "message": "exit 1"}},
        "time": {"created": 1793041763853}},
       {"type": "tool", "id": "call_00_c", "name": "shell",
        "state": {"status": "running", "input": {"command": "sleep 9"}, "metadata": {}},
        "time": {"created": 1793041763900}}
     ]},
    {"id": "msg_4", "time": {"created": 1793041764246}, "type": "assistant", "agent": "build",
     "model": {"id": "deepseek-v4.1-flash-free", "providerID": "opencode"},
     "content": [{"type": "text", "text": "The file says alpha."}], "finish": "stop"},
    {"id": "msg_5", "time": {"created": 1793041766143}, "type": "idle", "outcome": "succeeded"}
  ]
}
"#;

    #[test]
    fn opencode_v2_export_loads() {
        let session = formats::opencode::parse_export(OPENCODE_V2_EXPORT).expect("parse v2");
        assert_eq!(session.metadata.cwd, Some(PathBuf::from("/tmp/oc2/proj")));
        assert_eq!(session.metadata.model.as_deref(), Some("deepseek-v4.1-flash-free"));
        let kinds: Vec<String> = session
            .events
            .iter()
            .map(|e| match e {
                SessionEvent::Message(m) => format!("msg:{}", m.role),
                SessionEvent::ToolCall(c) => format!("call:{}", c.call_id),
                SessionEvent::ToolResult(r) => format!("result:{}:{}", r.call_id, r.is_error),
                SessionEvent::Reasoning(_) => "reasoning".to_string(),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "msg:user",
                "reasoning",
                "call:call_00_a",
                "result:call_00_a:false",
                "call:call_00_b",
                "result:call_00_b:true",
                // Still running at export time: a call with no result yet.
                "call:call_00_c",
                "msg:assistant",
            ]
        );
        let output = session.events.iter().find_map(|e| match e {
            SessionEvent::ToolResult(r) if r.call_id == "call_00_a" => Some(r.output.clone()),
            _ => None,
        });
        assert_eq!(output, Some(serde_json::json!("alpha\n")));
    }

    #[test]
    fn codex_0_164_scaffold_and_subagent_records_stay_out_of_the_thread() {
        // Shapes trimmed from real 0.164.0 rollouts: `world_state` holds
        // AGENTS.md and skill bodies, `additional_tools` the tool catalog, and
        // `agent_message` is subagent traffic. None of it is conversation.
        let path = unique_tmp()
            .join("rollout-2026-10-28T03-00-00-01a181e1-d3dc-7c60-93f3-1077e621789c.jsonl");
        let lines = [
            r#"{"timestamp":"2026-10-28T03:00:00.000Z","type":"session_meta","payload":{"id":"01a181e1-d3dc-7c60-93f3-1077e621789c","timestamp":"2026-10-28T03:00:00.000Z","cwd":"/tmp/c164","originator":"codex_exec","cli_version":"0.164.0","source":"exec"}}"#,
            r#"{"timestamp":"2026-10-28T03:00:00.100Z","type":"world_state","payload":{"full":true,"state":{"agents_md":{"directory":"/tmp/c164","text":"SECRET-ISH AGENTS BODY"},"host_skills":{"body":"skill list","includeInstructions":true},"model":"deepseek-flash"}}}"#,
            r#"{"timestamp":"2026-10-28T03:00:00.200Z","type":"response_item","payload":{"type":"additional_tools","id":"at_1","role":"developer","tools":[{"type":"namespace","name":"mcp","description":"","tools":[]}]}}"#,
            r#"{"timestamp":"2026-10-28T03:00:01.000Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"the codeword is HERON-41"}]}}"#,
            r#"{"timestamp":"2026-10-28T03:00:01.500Z","type":"inter_agent_communication_metadata","payload":{"trigger_turn":false}}"#,
            r#"{"timestamp":"2026-10-28T03:00:02.000Z","type":"response_item","payload":{"type":"agent_message","id":"am_1","author":"/root","recipient":"/root/helper","content":[{"type":"input_text","text":"SUBAGENT BRIEF"}]}}"#,
            r#"{"timestamp":"2026-10-28T03:00:03.000Z","type":"response_item","payload":{"type":"custom_tool_call","call_id":"call_x","name":"exec","input":"cat notes.txt"}}"#,
            r#"{"timestamp":"2026-10-28T03:00:04.000Z","type":"response_item","payload":{"type":"custom_tool_call_output","call_id":"call_x","output":"alpha"}}"#,
            r#"{"timestamp":"2026-10-28T03:00:05.000Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"noted HERON-41; notes.txt says alpha"}]}}"#,
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let session = formats::load_session(&path, SourceFormat::Auto).expect("load 0.164");
        let kinds: Vec<String> = session
            .events
            .iter()
            .map(|e| match e {
                SessionEvent::Message(m) => format!("msg:{}", m.role),
                SessionEvent::ToolCall(c) => format!("call:{}", c.call_id),
                SessionEvent::ToolResult(r) => format!("result:{}", r.call_id),
                SessionEvent::Reasoning(_) => "reasoning".to_string(),
            })
            .collect();
        assert_eq!(
            kinds,
            ["msg:user", "call:call_x", "result:call_x", "msg:assistant"]
        );
        let dump = serde_json::to_string(&session.events).unwrap();
        assert!(!dump.contains("SUBAGENT BRIEF"), "subagent traffic leaked");
        assert!(!dump.contains("AGENTS BODY"), "world_state leaked");
    }

    #[test]
    fn opencode_v2_writer_emits_the_2x_shape_and_round_trips() {
        let mut session = UniversalSession::new("ses_0123456789abcdef01234567".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/constant-oc2"));
        session.metadata.platform_version = Some("2.0.28".to_string());
        session.events = vec![
            msg("user", "list the files"),
            SessionEvent::ToolCall(ir::ToolCallEvent {
                id: None,
                parent_id: None,
                call_id: "call_free".to_string(),
                name: "exec".to_string(),
                timestamp: None,
                arguments: serde_json::json!("ls -la"),
                metadata: BTreeMap::new(),
            }),
            SessionEvent::ToolResult(ir::ToolResultEvent {
                id: None,
                parent_id: None,
                call_id: "call_free".to_string(),
                timestamp: None,
                output: serde_json::json!("permission denied"),
                is_error: true,
                metadata: BTreeMap::new(),
            }),
            msg("assistant", "could not list them"),
        ];
        let out = unique_tmp().join("ses_0123456789abcdef01234567.json");
        let written = formats::materialize(&session, SessionFormat::OpenCode, &out).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&written).unwrap()).unwrap();

        let info = &doc["info"];
        assert_eq!(info["location"]["directory"], "/tmp/constant-oc2");
        assert!(info["cost"].is_number() && info["tokens"]["cache"].is_object(), "{info}");
        let types: Vec<&str> = doc["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["type"].as_str().unwrap())
            .collect();
        assert_eq!(types, ["user", "assistant", "assistant"]);
        let tool = &doc["messages"][1]["content"][0];
        assert_eq!(tool["type"], "tool");
        assert_eq!(tool["state"]["status"], "error");
        assert_eq!(tool["state"]["input"], serde_json::json!({"input": "ls -la"}));
        assert_eq!(tool["state"]["error"]["message"], "permission denied");

        let back = formats::load_session(&written, SourceFormat::Auto).unwrap();
        let turns = back
            .events
            .iter()
            .filter(|e| matches!(e, SessionEvent::Message(_)))
            .count();
        let tools = back
            .events
            .iter()
            .filter(|e| matches!(e, SessionEvent::ToolCall(_) | SessionEvent::ToolResult(_)))
            .count();
        assert_eq!((turns, tools), (2, 2));
    }

    #[test]
    fn opencode_parse_export_tolerates_status_trailer() {
        let text = r#"{"info":{"id":"ses_x1","directory":"/tmp/p","title":"t","version":"1.14.48",
"time":{"created":1700000000000,"updated":1700000001000}},
"messages":[{"info":{"id":"msg_1","role":"user","time":{"created":1700000000100}},
"parts":[{"type":"text","text":"hi there"}]}]}
Exporting session: ses_x1"#;
        let session = formats::opencode::parse_export(text).expect("trailer tolerated");
        assert_eq!(session.metadata.session_id, "ses_x1");
        assert_eq!(session.events.len(), 1);
    }

    // --- IR forward-compat: unknown fields in future IR files are ignored ---

    #[test]
    fn ir_with_unknown_future_fields_still_loads() {
        let text = r#"{
  "ir_version": "transession/v1",
  "some_future_top_field": {"x": 1},
  "metadata": {"session_id": "f-1", "future_meta": true},
  "events": [
    {"kind": "message", "role": "user", "future_event_field": 7,
     "blocks": [{"kind": "text", "text": "hello", "future_block_field": []}]}
  ]
}"#;
        let session: UniversalSession =
            serde_json::from_str(text).expect("unknown fields must not break old readers");
        assert_eq!(session.events.len(), 1);
    }

    // --- F1: a carry must NEVER modify the source session (data-loss guard) ---

    #[test]
    fn carry_never_modifies_source() {
        let dir = unique_tmp();
        let src = dir.join("source.json");
        let mut session = UniversalSession::new("src-0000".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
        session.events.push(msg("user", "keep me intact"));
        session.events.push(msg("assistant", "ok"));
        formats::write_ir(&session, &src).expect("write IR source");
        let before = fs::read(&src).expect("read source before");

        // Carry it, directing output to a tempdir file (reuse) so the test never
        // touches the real ~/.claude store.
        let out = dir.join("claude-out.jsonl");
        let _ = distill_path(&src, Runtime::Claude, Some(("dummy-claude-id", &out)), None)
            .expect("carry");

        let after = fs::read(&src).expect("read source after");
        assert_eq!(
            before, after,
            "carry modified the source file — F1 violation"
        );
        assert!(out.exists(), "carry did not write the target");
    }

    #[test]
    fn carry_refuses_to_reuse_the_source_as_target() {
        let dir = unique_tmp();
        let src = dir.join("source.jsonl");
        let mut session = UniversalSession::new("src-0000".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
        session.events.push(msg("user", "keep me intact"));
        session.events.push(msg("assistant", "ok"));
        formats::write_ir(&session, &src).expect("write IR source");
        let before = fs::read(&src).expect("read source before");

        let err = distill_path(
            &src,
            Runtime::Claude,
            Some(("bad-reuse-target", &src)),
            None,
        )
        .expect_err("source reuse should be refused");

        assert!(
            format!("{err:#}").contains("refusing to overwrite source session"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            before,
            fs::read(&src).expect("read source after"),
            "refused carry still modified the source"
        );
    }

    // --- the fields Claude's resume parser requires (guards "Failed to resume") ---

    #[test]
    fn claude_output_has_resume_schema() {
        let dir = unique_tmp();
        let mut session = UniversalSession::new("11111111-1111-1111-1111-111111111111".to_string());
        session.metadata.cwd = Some(PathBuf::from("/tmp/x"));
        session.metadata.platform_version = Some("2.1.0".to_string());
        session.metadata.created_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
        session.events.push(msg("user", "hello"));
        session.events.push(msg("assistant", "hi"));
        let written =
            formats::materialize(&session, SessionFormat::Claude, &dir).expect("materialize");
        let text = fs::read_to_string(&written).expect("read claude output");
        for needle in [
            "\"sessionId\"",
            "\"version\"",
            "\"type\":\"user\"",
            "\"type\":\"assistant\"",
        ] {
            assert!(text.contains(needle), "claude output missing {needle}");
        }
    }

    // --- export master: strips nested data/metadata/extra AND redacts text ---

    #[test]
    fn export_ir_strips_and_redacts() {
        let dir = unique_tmp();
        let src = dir.join("src.json");
        let mut user = match msg("user", "my key sk-ABCDEFGHIJKLMNOPqrst") {
            SessionEvent::Message(m) => m,
            _ => unreachable!(),
        };
        user.blocks.push(ir::ContentBlock {
            kind: "data".to_string(),
            text: None,
            data: Some(serde_json::json!({"leak": "sk-DATALEAK1234567890abcd"})),
        });
        user.metadata.insert(
            "leakmeta".to_string(),
            serde_json::json!("sk-METALEAK1234567890abcd"),
        );
        let mut session = UniversalSession::new("e-0000".to_string());
        session.events.push(SessionEvent::Message(user));
        session.metadata.extra.insert(
            "scaffold".to_string(),
            serde_json::json!("sk-EXTRALEAK1234567890abcd"),
        );
        formats::write_ir(&session, &src).expect("write IR source");

        let (json, _n) = export_ir(&src).expect("export");
        assert!(
            !json.contains("sk-ABCDEFGHIJKLMNOP"),
            "text key leaked: {json}"
        );
        assert!(!json.contains("sk-DATALEAK"), "block.data leaked");
        assert!(!json.contains("sk-METALEAK"), "message metadata leaked");
        assert!(!json.contains("sk-EXTRALEAK"), "metadata.extra leaked");
        assert!(json.contains("[redacted-key]"), "text not redacted");
    }

    #[test]
    fn version_validated_is_a_release_line_prefix() {
        assert!(version_validated("0.137.0", "0.137"));
        assert!(version_validated("0.137", "0.137"));
        assert!(version_validated("2.1.170", "2.1"));
        // 0.139 is NOT on the 0.137 line — this is the drift that bit on
        // 2026-06-11 (codex 0.139 resume/format changes).
        assert!(!version_validated("0.139.0", "0.137"));
        // Naive starts_with would wrongly accept these:
        assert!(!version_validated("0.1370.0", "0.137"));
        assert!(!version_validated("2.10.0", "2.1"));
    }

    #[test]
    fn version_newer_compares_numerically() {
        assert!(version_newer("0.3.1", "0.3.0"));
        assert!(version_newer("0.10.0", "0.9.9"));
        assert!(version_newer("1.0.0", "0.99.99"));
        assert!(!version_newer("0.3.1", "0.3.1"));
        assert!(!version_newer("0.3.0", "0.3.1"));
        // Length differences and junk segments never panic.
        assert!(version_newer("0.3.0.1", "0.3"));
        assert!(!version_newer("x.y", "0.0.1"));
    }

    #[test]
    fn harvested_title_rejects_scaffold() {
        let mut session = UniversalSession::new("h-0001".to_string());
        session.metadata.title = Some(
            "# AGENTS.md instructions for /tmp/x <INSTRUCTIONS> # Constant".to_string(),
        );
        assert_eq!(harvested_title(&session), None, "scaffold harvested as a name");
        session.metadata.title = Some("ship the cli release".to_string());
        assert_eq!(harvested_title(&session).as_deref(), Some("ship the cli release"));
    }

    /// Codex 0.139 prepends AGENTS.md as a plain user message; the title (and
    /// so the conversation's birth name) must come from the first REAL message,
    /// and neither the scaffold nor developer-role messages may be carried.
    #[test]
    fn codex_0139_scaffold_never_becomes_the_title() {
        let dir = std::env::temp_dir().join(format!("constant-0139-title-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rollout-2026-06-11T03-29-19-019eb302-b44a-7f52-b183-8fe0add5af27.jsonl");
        let line = |role: &str, text: &str| {
            format!(
                "{{\"timestamp\":\"2026-06-11T03:29:19.000Z\",\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"{role}\",\"content\":[{{\"type\":\"input_text\",\"text\":\"{text}\"}}]}}}}\n"
            )
        };
        let mut body = String::from(
            "{\"timestamp\":\"2026-06-11T03:29:19.000Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019eb302-b44a-7f52-b183-8fe0add5af27\",\"timestamp\":\"2026-06-11T03:29:19.000Z\",\"cwd\":\"/tmp/x\",\"originator\":\"codex-tui\",\"cli_version\":\"0.139.0\",\"source\":\"cli\"}}\n",
        );
        body.push_str(&line("user", "# AGENTS.md instructions for /tmp/x <INSTRUCTIONS> # Constant repo rules"));
        body.push_str(&line("developer", "# Collaboration Mode: Default"));
        body.push_str(&line("user", "ship the cli release"));
        fs::write(&path, body).unwrap();

        let distilled = distill_source(&path, false).unwrap();
        assert_eq!(
            distilled.root_name().as_deref(),
            Some("ship the cli release"),
            "title harvested from scaffold: {:?}",
            distilled.session.metadata.title
        );
        let json = serde_json::to_string(&distilled.session).unwrap();
        assert!(!json.contains("AGENTS.md instructions"), "scaffold carried");
        assert!(!json.contains("Collaboration Mode"), "developer message carried");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The logs oracle: a SILENT /resume-away (no new turn — nothing written
    /// to any session store) must still be seen, because codex logs the
    /// thread/resume event. Foreign-cwd and conversationless candidates are
    /// skipped even when their log rows are newer.
    #[test]
    fn codex_logs_oracle_sees_a_silent_resume_away() {
        let dir = std::env::temp_dir().join(format!("constant-logs-oracle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let meta = |cwd: &str| {
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"x\",\"cwd\":\"{cwd}\"}}}}\n"
            )
        };
        let convo = r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}}"#;
        // The resumed conversation: an OLD rollout (untouched since long ago).
        let resumed = dir.join("resumed.jsonl");
        fs::write(&resumed, format!("{}{convo}\n", meta(&dir.display().to_string()))).unwrap();
        // A concurrent codex in another directory, logging newer events.
        let foreign = dir.join("foreign.jsonl");
        fs::write(&foreign, format!("{}{convo}\n", meta("/somewhere/else"))).unwrap();
        // The hosted child's own fresh thread: no conversation anywhere yet.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let db = dir.join("logs_2.sqlite");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL, thread_id TEXT
            )",
        )
        .unwrap();
        let log = |ts: i64, id: &str| {
            conn.execute(
                "INSERT INTO logs (ts, thread_id) VALUES (?1, ?2)",
                rusqlite::params![ts, id],
            )
            .unwrap();
        };
        log(now - 3600, "ancient"); // before the fence
        log(now - 1, "fresh-stub"); // the child's own thread/start (no file)
        log(now, "resumed-id");     // the /resume event — should win
        log(now, "foreign-id");     // newer row, wrong cwd — skipped

        let fence = SystemTime::now() - Duration::from_secs(60);
        let got = codex_thread_from_logs_in(&db, Some(&dir), Some(fence), |id| match id {
            "resumed-id" => Some(resumed.clone()),
            "foreign-id" => Some(foreign.clone()),
            _ => None,
        });
        let (path, id) = got.expect("silent resume-away not seen");
        assert_eq!(id, "resumed-id");
        assert_eq!(path, resumed);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The codex registry oracle: newest cwd-matching thread inside the spawn
    /// fence wins; threads without a user turn, archived threads, and threads
    /// last touched before the fence are invisible.
    #[test]
    fn registry_titles_never_surface_desk_furniture() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_sqlite = std::env::var_os("CODEX_SQLITE_HOME");
        unsafe {
            std::env::remove_var("CODEX_SQLITE_HOME");
        }
        // Codex's backfill can adopt a paged projection's first user message
        // (the index scaffold) as the thread's registry title — seen live on
        // 0.139 after a native resume of a paged projection. The display
        // reader must drop it, whatever wrote it.
        let dir = std::env::temp_dir().join(format!(
            "constant-titles-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let conn = rusqlite::Connection::open(dir.join("state_5.sqlite")).unwrap();
        conn.execute_batch("CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT)")
            .unwrap();
        for (id, title) in [
            ("real", "WED 2"),
            (
                "paged",
                "[constant: index of filed turns \u{2014} retrieve verbatim with `constant recall`]",
            ),
            ("blank", ""),
        ] {
            conn.execute("INSERT INTO threads VALUES (?1, ?2)", rusqlite::params![id, title])
                .unwrap();
        }
        drop(conn);
        let titles = codex_registry_titles_in(&dir);
        let _ = fs::remove_dir_all(&dir);
        unsafe {
            match old_sqlite {
                Some(v) => std::env::set_var("CODEX_SQLITE_HOME", v),
                None => std::env::remove_var("CODEX_SQLITE_HOME"),
            }
        }
        assert_eq!(titles.get("real").map(String::as_str), Some("WED 2"));
        assert!(
            !titles.contains_key("paged"),
            "desk furniture leaked as a display title"
        );
        assert!(!titles.contains_key("blank"));
    }

    #[test]
    fn codex_registry_oracle_respects_fence_cwd_and_user_turns() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_sqlite = std::env::var_os("CODEX_SQLITE_HOME");
        unsafe {
            std::env::remove_var("CODEX_SQLITE_HOME");
        }
        let dir = std::env::temp_dir().join(format!("constant-oracle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state_5.sqlite");
        let old_rollout = dir.join("old.jsonl");
        let live_rollout = dir.join("live.jsonl");
        let stub_rollout = dir.join("stub.jsonl");
        // Real conversational shape — the oracle validates the file, not just
        // the registry row.
        let convo_line = r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}}"#;
        for f in [&old_rollout, &live_rollout] {
            fs::write(f, format!("{convo_line}\n")).unwrap();
        }
        // The stub's rollout holds no conversation at all.
        fs::write(&stub_rollout, "{}\n").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            // Mirrors the real 0.139 registry: has_user_event exists but is
            // DEAD (always 0) — the oracle must not lean on it.
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, cwd TEXT NOT NULL,
                updated_at INTEGER NOT NULL, has_user_event INTEGER NOT NULL DEFAULT 0,
                first_user_message TEXT NOT NULL DEFAULT '',
                archived INTEGER NOT NULL DEFAULT 0
            )",
        )
        .unwrap();
        let insert = |id: &str, path: &Path, cwd: &str, updated: i64, first: &str, archived: i64| {
            conn.execute(
                "INSERT INTO threads VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
                rusqlite::params![id, path.display().to_string(), cwd, updated, first, archived],
            )
            .unwrap();
        };
        let cwd = dir.display().to_string();
        // Old conversation in this cwd: BEFORE the fence — invisible.
        insert("old", &old_rollout, &cwd, now - 3600, "hi", 0);
        // Resumed-away conversation the user talked in just now: wins.
        insert("live", &live_rollout, &cwd, now, "hi", 0);
        // Newer but messageless stub, and a newer archived thread: invisible.
        insert("stub", &stub_rollout, &cwd, now + 1, "", 0);
        insert("arch", &stub_rollout, &cwd, now + 1, "hi", 1);
        // Newest of all, wrong cwd: invisible.
        insert("elsewhere", &live_rollout, "/somewhere/else", now + 2, "hi", 0);
        // Newer registry row whose rollout file has NO conversation in it
        // (0.139 lazy writes): the oracle must skip past it to `live`.
        insert("hollow", &stub_rollout, &cwd, now + 1, "hi", 0);

        let fence = SystemTime::now() - Duration::from_secs(60);
        let got = codex_newest_thread_in(&db_path, Some(&dir), Some(fence));
        assert_eq!(got.as_deref(), Some(live_rollout.as_path()));

        // Nothing inside the fence: the oracle stays silent (file scan takes over).
        let tight = SystemTime::now() + Duration::from_secs(120);
        assert_eq!(codex_newest_thread_in(&db_path, Some(&dir), Some(tight)), None);
        let _ = fs::remove_dir_all(&dir);
        unsafe {
            match old_sqlite {
                Some(v) => std::env::set_var("CODEX_SQLITE_HOME", v),
                None => std::env::remove_var("CODEX_SQLITE_HOME"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn r10_conditional_codex_compensation_preserves_independent_writer() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("constant-r10-codex-comp-{}", uuid::Uuid::new_v4()));
        let codex_home = dir.join(".codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        let db_path = codex_home.join("state_5.sqlite");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                rollout_path TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                source TEXT NOT NULL,
                model_provider TEXT NOT NULL,
                cwd TEXT NOT NULL,
                title TEXT NOT NULL,
                sandbox_policy TEXT NOT NULL,
                approval_mode TEXT NOT NULL,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                has_user_event INTEGER NOT NULL DEFAULT 0,
                archived INTEGER NOT NULL DEFAULT 0,
                git_branch TEXT,
                cli_version TEXT NOT NULL,
                first_user_message TEXT NOT NULL,
                memory_mode TEXT NOT NULL DEFAULT 'enabled',
                preview TEXT NOT NULL DEFAULT '',
                history_mode TEXT NOT NULL DEFAULT 'legacy'
            )",
            [],
        )
        .unwrap();
        drop(conn);

        let old_home = std::env::var_os("HOME");
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_sqlite = std::env::var_os("CODEX_SQLITE_HOME");
        unsafe {
            std::env::set_var("HOME", &dir);
            std::env::set_var("CODEX_HOME", &codex_home);
            std::env::remove_var("CODEX_SQLITE_HOME");
        }

        let make_session = |sid: &str| {
            let mut s = ir::UniversalSession::new(sid.to_string());
            s.metadata.cwd = Some(dir.clone());
            s.events.push(ir::SessionEvent::Message(ir::MessageEvent {
                id: None,
                parent_id: None,
                role: "user".to_string(),
                timestamp: None,
                blocks: vec![ir::ContentBlock::text("text", "hello codex")],
                metadata: std::collections::BTreeMap::new(),
            }));
            s
        };

        // 1. REAL `distill_write_with_codex_receipt` + held `thread-writer-locks/<id>.lock` +
        //    SQLite concurrent conflict -> rollback MUST stop at SQLite and preserve BOTH
        //    `session_index.jsonl` AND the untouched rollout (`R10-04`)!
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();
        let src_seed = dir.join("source-seed.json");
        fs::write(&src_seed, b"{}").unwrap();
        let mut d1 = Distilled {
            session: make_session("src-1"),
            receipt: CarryReceipt::default(),
        };
        let (real_id, real_rollout, _, real_rcpt_opt) = distill_write_with_codex_receipt(
            &mut d1,
            &src_seed,
            Runtime::Codex,
            None,
            Some("Constant Carried Thread"),
        )
        .unwrap();
        let real_rcpt = real_rcpt_opt.expect("Codex materialization must return rollback receipt");
        assert!(
            real_rcpt.writer_lock.is_some(),
            "R10-04: writer lock handle must stay held on CodexRollbackReceipt when thread-writer-locks exists"
        );
        // Verify another process trying to acquire an exclusive lock on `thread-writer-locks/<id>.lock`
        // is blocked while Constant holds `real_rcpt`!
        {
            let probe = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(
                    codex_home
                        .join("thread-writer-locks")
                        .join(format!("{real_id}.lock")),
                )
                .unwrap();
            assert!(
                probe.try_lock().is_err(),
                "R10-04: held writer lock on CodexRollbackReceipt must block competing exclusive writers"
            );
        }
        // Independent Codex writer advances SQLite (while rollout itself is untouched!):
        {
            let c = rusqlite::Connection::open(&db_path).unwrap();
            c.execute(
                "UPDATE threads SET title = 'independent sqlite writer', tokens_used = 99 WHERE id = ?1",
                [real_id.as_str()],
            )
            .unwrap();
        }
        let sql_conflict_err = rollback_codex_materialization(&real_rcpt).unwrap_err();
        let sql_msg = format!("{sql_conflict_err:#}");
        assert!(
            sql_msg.contains("modified concurrently"),
            "R10-04: SQLite conflict must abort rollback loudly: {sql_msg}"
        );
        assert!(
            real_rollout.is_file(),
            "R10-04: SQLite conflict MUST abort before unlinking the rollout!"
        );
        let idx_after_sql_conflict =
            fs::read_to_string(codex_home.join("session_index.jsonl")).unwrap();
        assert!(
            idx_after_sql_conflict.contains(&real_id),
            "R10-04: SQLite conflict MUST abort before stripping session_index.jsonl!"
        );
        drop(real_rcpt);

        // 2. REAL `distill_write_with_codex_receipt` + independent `session_index.jsonl` line
        //    sharing the SAME `session_id` + uncontended rollback -> Constant removes ONLY its own
        //    exact index line, removes rollout + SQLite row, and preserves the independent index row!
        let mut d2 = Distilled {
            session: make_session("src-2"),
            receipt: CarryReceipt::default(),
        };
        let (idx_id, idx_rollout, _, idx_rcpt_opt) = distill_write_with_codex_receipt(
            &mut d2,
            &src_seed,
            Runtime::Codex,
            None,
            Some("Constant Original Index Row"),
        )
        .unwrap();
        let idx_rcpt = idx_rcpt_opt.unwrap();
        let indep_idx_row = format!(
            r#"{{"id":"{idx_id}","thread_name":"Independent Codex Row","updated_at":"2026-12-16T11:00:00.000Z"}}"#
        );
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(codex_home.join("session_index.jsonl"))
                .unwrap();
            writeln!(f, "{indep_idx_row}").unwrap();
        }
        rollback_codex_materialization(&idx_rcpt).unwrap();
        assert!(!idx_rollout.exists());
        let idx_after_exact = fs::read_to_string(codex_home.join("session_index.jsonl")).unwrap();
        assert!(!idx_after_exact.contains("Constant Original Index Row"));
        assert!(
            idx_after_exact.contains(&indep_idx_row),
            "R10-04: rollback MUST preserve independently appended session_index.jsonl entry sharing session_id!"
        );
        drop(idx_rcpt);

        // 3. REAL `distill_write_with_codex_receipt` (reused rollout) + independent rollout edit
        //    after publication -> staging-FD receipt catches mismatch and preserves independent rollout!
        let mut d3 = Distilled {
            session: make_session("src-3"),
            receipt: CarryReceipt::default(),
        };
        let (reuse_id, reuse_rollout, _, seed_rcpt) = distill_write_with_codex_receipt(
            &mut d3,
            &src_seed,
            Runtime::Codex,
            None,
            Some("Seed Reused Thread"),
        )
        .unwrap();
        drop(seed_rcpt);
        let mut d3_update = Distilled {
            session: make_session("src-3-upd"),
            receipt: CarryReceipt::default(),
        };
        let (_, _, _, reuse_rcpt_opt) = distill_write_with_codex_receipt(
            &mut d3_update,
            &src_seed,
            Runtime::Codex,
            Some((reuse_id.as_str(), reuse_rollout.as_path())),
            Some("Updated Reused Title"),
        )
        .unwrap();
        let reuse_rcpt = reuse_rcpt_opt.unwrap();
        // Independent writer replaces rollout before compensation!
        fs::write(&reuse_rollout, b"{\"published\":\"independent-v3\"}\n").unwrap();
        let reuse_err = rollback_codex_materialization(&reuse_rcpt).unwrap_err();
        assert!(
            format!("{reuse_err:#}").contains("modified concurrently"),
            "R10-04: reused rollout conflict must be reported: {reuse_err:#}"
        );
        assert_eq!(
            fs::read_to_string(&reuse_rollout).unwrap(),
            "{\"published\":\"independent-v3\"}\n",
            "R10-04: reused rollout rollback MUST NOT clobber independent writer!"
        );
        drop(reuse_rcpt);

        // 4. Interrupted per-thread Codex compensation WAL (`thread-writer-locks/.constant-comp-<id>.jsonl`):
        //    4a. QuarantineUnlink cleanup under held thread lock (`R10-04`):
        let wal_tid = "codex-wal-thread-1";
        let wal_target = codex_home.join("sessions").join("rollout-wal-reconcile.jsonl");
        let wal_q = codex_home
            .join("sessions")
            .join(".rollout-wal-reconcile.jsonl.rm-r10");
        fs::write(&wal_q, b"{\"stale\":\"quarantined\"}\n").unwrap();
        let q_sha = sha256::hex_bytes(b"{\"stale\":\"quarantined\"}\n");
        let q_id = crate::brain::archive::stat_dev_ino_no_follow(&wal_q).unwrap();
        let wl1 = acquire_codex_thread_writer_lock(&codex_home, wal_tid).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            wal_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: wal_target.display().to_string(),
                quarantine_path: wal_q.display().to_string(),
                expected_dev_ino: q_id,
                expected_sha256: q_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();

        //    4b. Blocker #4: Pre-exchange interrupted Swap compensation (`swap_path` holds staged
        //    original rollout `A`, `target_path` STILL holds failed publication `B`) on a SECOND
        //    thread `wal_tid_swap`! Reconciling `wal_tid` MUST NOT touch `wal_tid_swap`'s WAL,
        //    and reconciling `wal_tid_swap` MUST COMPLETE restoring original `A` over failed `B`
        //    (NEVER discarding `A` and leaving failed `B` behind!)!
        let wal_tid_swap = "codex-wal-thread-2";
        let pre_swap_target = codex_home.join("sessions").join("rollout-preswap.jsonl");
        let pre_swap_stage = codex_home
            .join("sessions")
            .join(".rollout-preswap.jsonl.swap-r12");
        let orig_a = b"{\"original\":\"rollout-A-keep\"}\n";
        let failed_b = b"{\"failed\":\"rollout-B-remove\"}\n";
        fs::write(&pre_swap_target, failed_b).unwrap();
        fs::write(&pre_swap_stage, orig_a).unwrap();
        let a_sha = sha256::hex_bytes(orig_a);
        let b_sha = sha256::hex_bytes(failed_b);
        let a_id = crate::brain::archive::stat_dev_ino_no_follow(&pre_swap_stage).unwrap();
        let b_id = crate::brain::archive::stat_dev_ino_no_follow(&pre_swap_target).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            wal_tid_swap,
            &CodexCompWalRecord::Swap {
                target_path: pre_swap_target.display().to_string(),
                swap_path: pre_swap_stage.display().to_string(),
                staging_dev_ino: Some(a_id),
                replacement_sha256: a_sha,
                expected_displaced_sha256: b_sha,
                expected_displaced_dev_ino: Some(b_id),
                backup_path: None,
                paired_swap_path: None,
            },
        )
        .unwrap();

        // Reconcile thread 1 first: thread 2's WAL and staged `A` MUST remain completely untouched!
        reconcile_codex_compensation_wal_for_thread(&codex_home, wal_tid, &wl1).unwrap();
        assert!(
            !wal_q.exists(),
            "R10-04: Codex compensation WAL reconciliation must remove verified leftover quarantine"
        );
        assert!(!codex_thread_comp_wal_path(&codex_home, wal_tid).exists());
        assert!(
            codex_thread_comp_wal_path(&codex_home, wal_tid_swap).exists(),
            "Blocker #4: reconciling thread 1 MUST NOT consume or delete thread 2's active WAL!"
        );
        drop(wl1);

        // Now reconcile thread 2 under its own lock: MUST restore original `A` over failed `B`!
        let wl2 = acquire_codex_thread_writer_lock(&codex_home, wal_tid_swap).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, wal_tid_swap, &wl2).unwrap();
        assert_eq!(
            fs::read(&pre_swap_target).unwrap(),
            orig_a,
            "Blocker #4: pre-exchange interrupted Codex swap compensation MUST restore original rollout A over failed B!"
        );
        assert!(
            !pre_swap_stage.exists(),
            "Blocker #4: failed B displaced into swap sibling must be unlinked after restoring A"
        );
        assert!(!codex_thread_comp_wal_path(&codex_home, wal_tid_swap).exists());
        drop(wl2);

        //    4c. Blocker #4: Mandatory writer lock blocks concurrent writer EVEN when
        //    `thread-writer-locks/` did not exist beforehand (created automatically!).
        let fresh_lock_home = dir.join("codex-fresh-lock-dir");
        fs::create_dir_all(&fresh_lock_home).unwrap();
        assert!(!fresh_lock_home.join("thread-writer-locks").exists());
        let first_lock = acquire_codex_thread_writer_lock(&fresh_lock_home, "tid-fresh").unwrap();
        assert!(
            fresh_lock_home.join("thread-writer-locks").is_dir(),
            "Blocker #4: thread-writer-locks/ MUST be created automatically, never skipped!"
        );
        assert!(
            acquire_codex_thread_writer_lock(&fresh_lock_home, "tid-fresh").is_err(),
            "Blocker #4: second concurrent writer for the same thread MUST be blocked!"
        );
        drop(first_lock);

        //    4d. R12 Blocker #1: Contention during `compensate_codex_rollout` while a separate
        //    reader holds failed rollout `B` open MUST preserve original `A` durably on disk and
        //    retain the compensation WAL so restart reconciliation after the reader closes `B`
        //    restores original `A` over failed `B`!
        let cont_tid = "codex-wal-thread-contention";
        let cont_target = codex_home.join("sessions").join("rollout-cont.jsonl");
        let cont_orig_a = b"{\"original\":\"rollout-A-durable-preimage\"}\n";
        let cont_failed_b = b"{\"failed\":\"rollout-B-contended\"}\n";
        fs::write(&cont_target, cont_failed_b).unwrap();
        let (cont_b_sha, cont_b_stat) =
            crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &cont_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
        let cont_lock = acquire_codex_thread_writer_lock(&codex_home, cont_tid).unwrap();
        let open_reader = fs::File::open(&cont_target).unwrap();
        let comp_err = compensate_codex_rollout(
            &codex_home,
            cont_tid,
            &cont_lock,
            &cont_target,
            Some(cont_orig_a),
            &cont_b_sha,
            cont_b_stat,
        );
        assert!(
            comp_err.is_err(),
            "R12 Blocker #1: compensation must fail retryably while reader holds failed B open"
        );
        assert!(
            codex_thread_comp_wal_path(&codex_home, cont_tid).exists(),
            "R12 Blocker #1: compensation WAL MUST remain durable after contention error"
        );
        let has_any_thread_backup = |tid: &str| -> bool {
            let locks_dir = codex_home.join("thread-writer-locks");
            let legacy_name = format!(".constant-comp-preimage-{}.bak", codex_thread_safe_stem(tid));
            let unique_pfx = format!(".constant-comp-preimage-{}-", codex_thread_safe_stem(tid));
            fs::read_dir(&locks_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| {
                    e.file_name().to_str().is_some_and(|n| {
                        n == legacy_name || (n.starts_with(&unique_pfx) && n.ends_with(".bak"))
                    })
                })
        };
        assert!(
            has_any_thread_backup(cont_tid),
            "R12 Blocker #1: durable preimage backup of A MUST remain on disk after contention error"
        );
        assert_eq!(fs::read(&cont_target).unwrap(), cont_failed_b);
        drop(open_reader);
        drop(cont_lock);

        // Simulate CLI exit & fresh restart reconciliation (no in-memory copy of `A`!):
        let cont_lock2 = acquire_codex_thread_writer_lock(&codex_home, cont_tid).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, cont_tid, &cont_lock2).unwrap();
        assert_eq!(
            fs::read(&cont_target).unwrap(),
            cont_orig_a,
            "R12 Blocker #1: restart WAL reconciliation MUST restore original A from durable backup over failed B!"
        );
        assert!(!codex_thread_comp_wal_path(&codex_home, cont_tid).exists());
        assert!(!has_any_thread_backup(cont_tid));
        drop(cont_lock2);

        //    4e. R12 Blocker #1: Missing `swap_path` AND missing `backup_path` while failed `B`
        //    still sits at `target_path` MUST fail loudly and NEVER delete the WAL!
        let missing_tid = "codex-wal-thread-missing-bak";
        let missing_target = codex_home.join("sessions").join("rollout-missing.jsonl");
        fs::write(&missing_target, cont_failed_b).unwrap();
        let (miss_b_sha, miss_b_stat) =
            crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &missing_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            missing_tid,
            &CodexCompWalRecord::Swap {
                target_path: missing_target.display().to_string(),
                swap_path: codex_home
                    .join("sessions")
                    .join(".rollout-missing.jsonl.swap-gone")
                    .display()
                    .to_string(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: miss_b_sha,
                expected_displaced_dev_ino: miss_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: None,
                paired_swap_path: None,
            },
        )
        .unwrap();
        let miss_lock = acquire_codex_thread_writer_lock(&codex_home, missing_tid).unwrap();
        let miss_err =
            reconcile_codex_compensation_wal_for_thread(&codex_home, missing_tid, &miss_lock);
        assert!(
            miss_err.is_err(),
            "R12 Blocker #1: reconciliation MUST refuse to retire WAL when swap+backup are missing while B remains installed!"
        );
        assert!(
            codex_thread_comp_wal_path(&codex_home, missing_tid).exists(),
            "R12 Blocker #1: WAL MUST remain intact when failed B could not be rolled back!"
        );
        drop(miss_lock);

        //    4f. R14 Blocker #1: Malformed/torn WAL line MUST fail closed and NEVER delete WAL!
        let torn_tid = "codex-wal-thread-torn";
        let torn_wal = codex_thread_comp_wal_path(&codex_home, torn_tid);
        fs::write(&torn_wal, b"{\"kind\":\"swap\",\"target_path\":\"/trunc\n").unwrap();
        let torn_lock = acquire_codex_thread_writer_lock(&codex_home, torn_tid).unwrap();
        assert!(
            reconcile_codex_compensation_wal_for_thread(&codex_home, torn_tid, &torn_lock).is_err(),
            "R14 Blocker #1: torn/malformed Codex compensation WAL must fail loudly!"
        );
        assert!(
            torn_wal.exists(),
            "R14 Blocker #1: torn/malformed WAL must be preserved on disk!"
        );
        drop(torn_lock);

        //    4g. R14 Blocker #1: `PreimageDrifted` caused by absent `rollout_path` MUST preserve
        //    durable `.bak` + WAL so restart reconciliation restores original `A`!
        let abs_tid = "codex-wal-thread-absent-drift";
        let abs_target = codex_home.join("sessions").join("rollout-absent.jsonl");
        let abs_lock = acquire_codex_thread_writer_lock(&codex_home, abs_tid).unwrap();
        let abs_err = compensate_codex_rollout(
            &codex_home,
            abs_tid,
            &abs_lock,
            &abs_target,
            Some(cont_orig_a),
            &cont_b_sha,
            cont_b_stat,
        );
        assert!(abs_err.is_err());
        assert!(
            codex_thread_comp_wal_path(&codex_home, abs_tid).exists(),
            "R14 Blocker #1: absent target on PreimageDrifted MUST preserve WAL!"
        );
        assert!(
            has_any_thread_backup(abs_tid),
            "R14 Blocker #1: absent target on PreimageDrifted MUST preserve durable backup A!"
        );
        reconcile_codex_compensation_wal_for_thread(&codex_home, abs_tid, &abs_lock).unwrap();
        assert_eq!(
            fs::read(&abs_target).unwrap(),
            cont_orig_a,
            "R14 Blocker #1: restart reconciliation MUST restore original A into absent target!"
        );
        assert!(!codex_thread_comp_wal_path(&codex_home, abs_tid).exists());
        assert!(!has_any_thread_backup(abs_tid));
        drop(abs_lock);

        //    4h. R14 Blocker #1: Legacy single-record WAL where displaced failed `B` sits in
        //    `swap_path` and `target` is absent MUST unlink failed `B`, NEVER restore failed `B`,
        //    and fail closed preserving WAL when no backup of `A` exists!
        let disp_b_tid = "codex-wal-thread-displaced-b";
        let disp_b_target = codex_home.join("sessions").join("rollout-disp-b.jsonl");
        let disp_b_swap = codex_home
            .join("sessions")
            .join(".rollout-disp-b.jsonl.swap-r14");
        fs::write(&disp_b_swap, cont_failed_b).unwrap();
        let (db_sha, db_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &disp_b_swap,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            disp_b_tid,
            &CodexCompWalRecord::Swap {
                target_path: disp_b_target.display().to_string(),
                swap_path: disp_b_swap.display().to_string(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: db_sha,
                expected_displaced_dev_ino: db_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: None,
                paired_swap_path: None,
            },
        )
        .unwrap();
        let disp_b_lock = acquire_codex_thread_writer_lock(&codex_home, disp_b_tid).unwrap();
        assert!(
            reconcile_codex_compensation_wal_for_thread(&codex_home, disp_b_tid, &disp_b_lock)
                .is_err(),
            "R14 Blocker #1: absent target with only displaced failed B must fail closed preserving WAL!"
        );
        assert!(
            !disp_b_target.exists(),
            "R14 Blocker #1: reconciliation must NEVER restore failed B into absent target!"
        );
        assert!(!disp_b_swap.exists());
        assert!(codex_thread_comp_wal_path(&codex_home, disp_b_tid).exists());
        drop(disp_b_lock);

        //    4i. R15 Blocker #1: Non-regular (symlink) target during restart reconciliation MUST
        //    NOT satisfy the final postcondition or retire `.bak` + WAL!
        #[cfg(unix)]
        {
            let sym_tid = "codex-wal-thread-nonregular-sym";
            let sym_target = codex_home.join("sessions").join("rollout-sym.jsonl");
            let sym_dest = codex_home.join("sessions").join("rollout-sym-real.jsonl");
            fs::write(&sym_dest, b"{\"other\":true}\n").unwrap();
            std::os::unix::fs::symlink(&sym_dest, &sym_target).unwrap();
            let sym_bak = codex_thread_comp_backup_path(&codex_home, sym_tid);
            fs::write(&sym_bak, cont_orig_a).unwrap();
            append_codex_comp_wal_for_thread(
                &codex_home,
                sym_tid,
                &CodexCompWalRecord::Swap {
                    target_path: sym_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(sym_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let sym_lock = acquire_codex_thread_writer_lock(&codex_home, sym_tid).unwrap();
            assert!(
                reconcile_codex_compensation_wal_for_thread(&codex_home, sym_tid, &sym_lock)
                    .is_err(),
                "R15 Blocker #1: non-regular symlink target MUST NOT retire durable backup or WAL!"
            );
            assert!(
                sym_bak.exists(),
                "R15 Blocker #1: durable preimage backup MUST remain on disk when target is symlink!"
            );
            assert!(
                codex_thread_comp_wal_path(&codex_home, sym_tid).exists(),
                "R15 Blocker #1: WAL MUST remain on disk when target is symlink!"
            );
            drop(sym_lock);
        }

        //    4j. R15 Blocker #1: Fresh-publication `QuarantineUnlink` WAL after crash BEFORE
        //    `renameat` (missing quarantine sibling while failed `B` still sits at `target`) MUST
        //    complete removing failed `B` before retiring WAL (and refuse if extra-hard-linked)!
        let qu_tid = "codex-wal-thread-qu-pre-rename";
        let qu_target = codex_home.join("sessions").join("rollout-qu-fresh.jsonl");
        fs::write(&qu_target, cont_failed_b).unwrap();
        let (qu_b_sha, qu_b_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &qu_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        let qu_b_id = qu_b_stat.map(|(d, i, _, _, _)| (d, i)).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            qu_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: qu_target.display().to_string(),
                quarantine_path: codex_home
                    .join("sessions")
                    .join(".rollout-qu-fresh.jsonl.rm-never-renamed")
                    .display()
                    .to_string(),
                expected_dev_ino: qu_b_id,
                expected_sha256: qu_b_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        let qu_lock = acquire_codex_thread_writer_lock(&codex_home, qu_tid).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, qu_tid, &qu_lock).unwrap();
        assert!(
            !qu_target.exists(),
            "R15 Blocker #1: QuarantineUnlink replay MUST remove failed fresh rollout when crash preceded renameat!"
        );
        assert!(!codex_thread_comp_wal_path(&codex_home, qu_tid).exists());
        drop(qu_lock);

        //    4k. R16 Blocker #1: Mixed-intent `Swap` + `SecondaryDetach` replay (after A is
        //    restored at target and C was removed from displaced sibling, while SecondaryDetach
        //    carries A's inode + SHA and absent quarantine path) MUST preserve A intact and NOT
        //    delete A!
        let mix_tid = "codex-wal-thread-mixed-secondary-detach";
        let mix_target = codex_home.join("sessions").join("rollout-mix-a.jsonl");
        fs::write(&mix_target, cont_orig_a).unwrap();
        let (mix_a_sha, mix_a_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &mix_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        let mix_a_id = mix_a_stat.map(|(d, i, _, _, _)| (d, i)).unwrap();
        let mix_bak = codex_thread_comp_backup_path(&codex_home, mix_tid);
        fs::write(&mix_bak, cont_orig_a).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            mix_tid,
            &CodexCompWalRecord::Swap {
                target_path: mix_target.display().to_string(),
                swap_path: codex_home
                    .join("sessions")
                    .join(".rollout-mix-a.jsonl.swap-gone")
                    .display()
                    .to_string(),
                staging_dev_ino: Some(mix_a_id),
                replacement_sha256: mix_a_sha.clone(),
                expected_displaced_sha256: cont_b_sha.clone(),
                expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: Some(mix_bak.display().to_string()),
                paired_swap_path: None,
            },
        )
        .unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            mix_tid,
            &CodexCompWalRecord::SecondaryDetach {
                target_path: mix_target.display().to_string(),
                quarantine_path: codex_home
                    .join("sessions")
                    .join(".rollout-mix-a.jsonl.rm-never-renamed")
                    .display()
                    .to_string(),
                expected_dev_ino: mix_a_id,
                expected_sha256: mix_a_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        let mix_lock = acquire_codex_thread_writer_lock(&codex_home, mix_tid).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, mix_tid, &mix_lock).unwrap();
        assert_eq!(
            fs::read(&mix_target).unwrap(),
            cont_orig_a,
            "R16 Blocker #1: SecondaryDetach replay MUST preserve restored original A intact!"
        );
        assert!(!codex_thread_comp_wal_path(&codex_home, mix_tid).exists());
        drop(mix_lock);

        //    4l. R16 Blocker #1: Fresh live compensation with a second hard link on unchanged B
        //    (`st_nlink == 2`) MUST NOT retire the WAL while failed B remains installed!
        let hl_tid = "codex-wal-thread-fresh-hardlink";
        let hl_target = codex_home.join("sessions").join("rollout-fresh-hl.jsonl");
        let hl_extra = codex_home.join("sessions").join("rollout-fresh-hl-alias.jsonl");
        fs::write(&hl_target, cont_failed_b).unwrap();
        fs::hard_link(&hl_target, &hl_extra).unwrap();
        let (hl_sha, hl_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &hl_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        let hl_lock = acquire_codex_thread_writer_lock(&codex_home, hl_tid).unwrap();
        let hl_res = compensate_codex_rollout(
            &codex_home,
            hl_tid,
            &hl_lock,
            &hl_target,
            None,
            &hl_sha,
            hl_stat,
        );
        assert!(
            hl_res.is_err(),
            "R16 Blocker #1: fresh live compensation with hard-linked unchanged B MUST fail!"
        );
        assert!(
            hl_target.exists(),
            "R16 Blocker #1: hard-linked B must remain untouched when held-FD check refuses"
        );
        assert!(
            codex_thread_comp_wal_path(&codex_home, hl_tid).exists(),
            "R16 Blocker #1: WAL MUST be preserved when fresh live compensation leaves failed B installed!"
        );
        let _ = fs::remove_file(&hl_extra);
        // Once the extra hard link is removed, restart replay completes removal cleanly!
        reconcile_codex_compensation_wal_for_thread(&codex_home, hl_tid, &hl_lock).unwrap();
        assert!(!hl_target.exists());
        assert!(!codex_thread_comp_wal_path(&codex_home, hl_tid).exists());
        drop(hl_lock);

        //    4m. R17 Blocker #1: Orphaned fresh-carry WAL automatic discovery via
        //    `reconcile_all_pending_codex_comp_wals` (WITHOUT caller supplying the failed thread
        //    UUID!), while cleanly skipping another thread actively held by a live peer lock!
        let orphan_tid = "codex-orphan-fresh-uuid-r17";
        let orphan_target = codex_home.join("sessions").join("rollout-orphan-r17.jsonl");
        let orphan_extra = codex_home
            .join("sessions")
            .join("rollout-orphan-r17-alias.jsonl");
        fs::write(&orphan_target, cont_failed_b).unwrap();
        fs::hard_link(&orphan_target, &orphan_extra).unwrap();
        let (orph_sha, orph_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &orphan_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        {
            let orphan_lock = acquire_codex_thread_writer_lock(&codex_home, orphan_tid).unwrap();
            assert!(
                compensate_codex_rollout(
                    &codex_home,
                    orphan_tid,
                    &orphan_lock,
                    &orphan_target,
                    None,
                    &orph_sha,
                    orph_stat,
                )
                .is_err()
            );
        }
        assert!(codex_thread_comp_wal_path(&codex_home, orphan_tid).exists());

        // Seed a second thread whose lock is actively held by a live peer!
        let busy_tid = "codex-busy-peer-uuid-r17";
        let busy_target = codex_home.join("sessions").join("rollout-busy-r17.jsonl");
        fs::write(&busy_target, cont_failed_b).unwrap();
        let (busy_sha, busy_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &busy_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        let busy_lock = acquire_codex_thread_writer_lock(&codex_home, busy_tid).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            busy_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: busy_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: busy_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: busy_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();

        // Remove the extra hard link on `orphan_target` and run the blind sweep WITHOUT passing
        // `orphan_tid`!
        let _ = fs::remove_file(&orphan_extra);
        let unresolved1 = reconcile_all_pending_codex_comp_wals(&codex_home).expect(
            "R17 Blocker #1: blind sweep MUST discover and reconcile orphaned fresh-carry WAL while skipping live-locked peer!",
        );
        assert!(
            !unresolved1.iter().any(|(s, _)| s == orphan_tid || s == busy_tid),
            "R17 Blocker #1: orphan_tid must reconcile and busy_tid must be skipped cleanly: {unresolved1:?}"
        );
        assert!(
            !orphan_target.exists(),
            "R17 Blocker #1: orphaned failed rollout B MUST be removed by blind sweep!"
        );
        assert!(
            !codex_thread_comp_wal_path(&codex_home, orphan_tid).exists(),
            "R17 Blocker #1: orphaned fresh-carry WAL MUST be retired after cleanup!"
        );
        assert!(
            busy_target.exists() && codex_thread_comp_wal_path(&codex_home, busy_tid).exists(),
            "R17 Blocker #1: actively locked peer thread MUST be skipped untouched!"
        );
        drop(busy_lock);
        // Once peer releases its lock, next blind sweep cleans it too!
        let unresolved2 = reconcile_all_pending_codex_comp_wals(&codex_home).unwrap();
        assert!(!unresolved2.iter().any(|(s, _)| s == busy_tid));
        assert!(!busy_target.exists());
        assert!(!codex_thread_comp_wal_path(&codex_home, busy_tid).exists());

        //    4n. R17 Blocker #1: Post-WAL-callback hard-link race on fresh compensation (adding a
        //    2nd hard link INSIDE the WAL callback right BEFORE `renameat` MUST refuse unlink,
        //    preserve the WAL on disk, fail reconciliation while linked, and succeed once unlinked!)
        let race_tid = "codex-fresh-post-wal-race-r17";
        let race_target = codex_home.join("sessions").join("rollout-race-r17.jsonl");
        let race_extra = codex_home
            .join("sessions")
            .join("rollout-race-r17-alias.jsonl");
        fs::write(&race_target, cont_failed_b).unwrap();
        let (race_sha, race_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &race_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        let race_ino = race_stat.map(|(d, i, _, _, _)| (d, i)).unwrap();
        let race_removed = crate::brain::archive::unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
            &race_target,
            race_ino,
            Some(race_sha.as_str()),
            |q_path| {
                append_codex_comp_wal_for_thread(
                    &codex_home,
                    race_tid,
                    &CodexCompWalRecord::QuarantineUnlink {
                        target_path: race_target.display().to_string(),
                        quarantine_path: q_path.display().to_string(),
                        expected_dev_ino: race_ino,
                        expected_sha256: race_sha.clone(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                )?;
                // Inject concurrent 2nd hard link AFTER WAL callback and BEFORE `renameat`!
                fs::hard_link(&race_target, &race_extra)?;
                Ok(())
            },
        )
        .unwrap();
        assert!(
            !race_removed,
            "R17 #1: post-WAL-callback 2nd hard link MUST refuse unlink!"
        );
        assert!(race_target.exists());
        assert!(codex_thread_comp_wal_path(&codex_home, race_tid).exists());
        let unresolved_linked = reconcile_all_pending_codex_comp_wals(&codex_home).unwrap();
        assert!(
            unresolved_linked.iter().any(|(s, _)| s == race_tid),
            "R17 #1: sweep MUST report unresolved error and preserve WAL while post-WAL hard link remains!"
        );
        assert!(codex_thread_comp_wal_path(&codex_home, race_tid).exists());
        let _ = fs::remove_file(&race_extra);
        let unresolved_clean = reconcile_all_pending_codex_comp_wals(&codex_home).unwrap();
        assert!(!unresolved_clean.iter().any(|(s, _)| s == race_tid));
        assert!(!race_target.exists());
        assert!(!codex_thread_comp_wal_path(&codex_home, race_tid).exists());

        //    4o. R18 Finding #6 (Cross-thread WAL copy under wrong lock MUST be rejected without
        //    touching the locked thread's rollout OR retiring the copied WAL!):
        let locked_f_tid = "codex-locked-f-r18";
        let forged_g_tid = "codex-forged-g-r18";
        let f_target = codex_home.join("sessions").join("rollout-locked-f-r18.jsonl");
        fs::write(&f_target, cont_failed_b).unwrap();
        let (f_sha, f_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &f_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        let f_lock = acquire_codex_thread_writer_lock(&codex_home, locked_f_tid).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            locked_f_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: f_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: f_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: f_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        let f_wal = codex_thread_comp_wal_path(&codex_home, locked_f_tid);
        let g_wal = codex_thread_comp_wal_path(&codex_home, forged_g_tid);
        fs::copy(&f_wal, &g_wal).unwrap();
        let unresolved_copy = reconcile_all_pending_codex_comp_wals(&codex_home).unwrap();
        assert!(
            unresolved_copy.iter().any(|(s, e)| {
                s == forged_g_tid && format!("{e:#}").contains("refusing cross-thread replay")
            }),
            "R18 #6: copied WAL under wrong thread lock G MUST be rejected! got {unresolved_copy:?}"
        );
        assert!(
            f_target.is_file(),
            "R18 #6: locked thread F's rollout MUST remain completely untouched!"
        );
        assert!(
            g_wal.is_file(),
            "R18 #6: rejected cross-thread WAL MUST NOT be retired!"
        );
        let _ = fs::remove_file(&g_wal);
        drop(f_lock);
        let _ = reconcile_all_pending_codex_comp_wals(&codex_home).unwrap();
        assert!(!f_target.exists());
        assert!(!f_wal.exists());

        //    4p. R18 Finding #6 (Independent file D replacing a pending Swap WAL's `.bak` MUST
        //    survive untouched when reconciliation retires the WAL over valid target C!):
        let bak_tid = "codex-bak-replaced-r18";
        let bak_target = codex_home.join("sessions").join("rollout-bak-r18.jsonl");
        let bak_path = codex_thread_comp_backup_path(&codex_home, bak_tid);
        fs::write(&bak_path, cont_orig_a).unwrap();
        fs::write(&bak_target, b"VALID_CONCURRENT_C_R18").unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            bak_tid,
            &CodexCompWalRecord::Swap {
                target_path: bak_target.display().to_string(),
                swap_path: String::new(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: cont_b_sha.clone(),
                expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: Some(bak_path.display().to_string()),
                paired_swap_path: None,
            },
        )
        .unwrap();
        // Independently replace `.bak` with file D!
        let d_tmp = codex_home.join("thread-writer-locks").join("indep-d.tmp");
        fs::write(&d_tmp, b"INDEPENDENT_USER_FILE_D").unwrap();
        fs::rename(&d_tmp, &bak_path).unwrap();
        let bak_lock = acquire_codex_thread_writer_lock(&codex_home, bak_tid).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, bak_tid, &bak_lock).unwrap();
        assert!(
            !codex_thread_comp_wal_path(&codex_home, bak_tid).exists(),
            "R18 #6: WAL should retire cleanly once target C is verified"
        );
        assert_eq!(
            fs::read(&bak_path).unwrap(),
            b"INDEPENDENT_USER_FILE_D",
            "R18 #6: independent replacement D at .bak path MUST survive untouched!"
        );
        drop(bak_lock);

        //    4q. R18 Finding #8 (Codex 3-link edited `.swap-*` aliasing target MUST fail closed
        //    instead of renaming `.swap-*` into `.recovered-conflict-codex-comp` and retiring WAL!):
        let c3_tid = "codex-3link-swap-r18";
        let c3_target = codex_home.join("sessions").join("rollout-3link-r18.jsonl");
        let c3_swap = codex_home
            .join("sessions")
            .join(".rollout-3link-r18.jsonl.swap-r18");
        let c3_ext = codex_home.join("sessions").join("rollout-3link-ext-r18.jsonl");
        let c3_bak = codex_thread_comp_backup_path(&codex_home, c3_tid);
        fs::write(&c3_bak, cont_orig_a).unwrap();
        fs::write(&c3_target, b"EDITED_3LINK_SHARED_CODEX").unwrap();
        fs::hard_link(&c3_target, &c3_swap).unwrap();
        fs::hard_link(&c3_target, &c3_ext).unwrap();
        let c3_ino = crate::brain::archive::stat_dev_ino_no_follow(&c3_target).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            c3_tid,
            &CodexCompWalRecord::Swap {
                target_path: c3_target.display().to_string(),
                swap_path: c3_swap.display().to_string(),
                staging_dev_ino: Some(c3_ino),
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: cont_b_sha.clone(),
                expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: Some(c3_bak.display().to_string()),
                paired_swap_path: None,
            },
        )
        .unwrap();
        let c3_lock = acquire_codex_thread_writer_lock(&codex_home, c3_tid).unwrap();
        let c3_err = reconcile_codex_compensation_wal_for_thread(&codex_home, c3_tid, &c3_lock)
            .expect_err("R18 #8: 3-link edited Codex .swap-* aliasing target MUST fail closed!");
        assert!(
            format!("{c3_err:#}").contains("st_nlink != 2"),
            "unexpected Codex #8 error: {c3_err:#}"
        );
        assert!(c3_swap.is_file());
        assert!(codex_thread_comp_wal_path(&codex_home, c3_tid).is_file());
        assert!(
            !codex_home
                .join("sessions")
                .join(".rollout-3link-r18.jsonl.recovered-conflict-codex-comp")
                .exists(),
            "R18 #8: Codex MUST NOT create .recovered-conflict-codex-comp while target has st_nlink == 3!"
        );
        // Once the external 3rd link is removed, recovery cleanly drops `.swap-*` (`nlink 2 -> 1`)!
        let _ = fs::remove_file(&c3_ext);
        reconcile_codex_compensation_wal_for_thread(&codex_home, c3_tid, &c3_lock).unwrap();
        assert!(!c3_swap.exists());
        assert_eq!(fs::read(&c3_target).unwrap(), b"EDITED_3LINK_SHARED_CODEX");
        assert!(!codex_thread_comp_wal_path(&codex_home, c3_tid).exists());
        drop(c3_lock);

        //    4r. R18 Finding #5 (Actual production `append_refresh_with_codex_receipt` dispatch
        //    MUST run the orphan WAL sweep so repeated successful append-refreshes clean up
        //    orphaned failed fresh-carry WALs!):
        let app_orphan_tid = "codex-orphan-for-append-r18";
        let app_orphan_target = codex_home
            .join("sessions")
            .join("rollout-orphan-append-r18.jsonl");
        fs::write(&app_orphan_target, cont_failed_b).unwrap();
        let (ao_sha, ao_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &app_orphan_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            app_orphan_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: app_orphan_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: ao_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: ao_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        // Prepare a reusable Codex projection R and grow source by 1 turn so append-refresh runs!
        let mut r_session = sess(vec![msg("user", "turn one"), msg("assistant", "reply one")]);
        r_session.metadata.cwd = Some(dir.clone());
        let r_id = Uuid::now_v7().to_string();
        let r_rollout = codex_home
            .join("sessions")
            .join(format!("rollout-2026-12-16T00-00-00-{r_id}.jsonl"));
        formats::materialize(&r_session, SessionFormat::Codex, &r_rollout).unwrap();
        let mut r_grown = sess(vec![
            msg("user", "turn one"),
            msg("assistant", "reply one"),
            msg("user", "turn two appended"),
        ]);
        r_grown.metadata.cwd = Some(dir.clone());
        let app_res = append_refresh_with_codex_receipt(
            &r_grown,
            Runtime::Codex,
            &r_id,
            &r_rollout,
            "Append Test",
            "h-app",
            "Append Test",
            2,
            "claude",
            "codex",
            None,
        )
        .unwrap();
        assert!(
            app_res.is_some(),
            "R18 #5: production append-refresh on valid grown Codex projection MUST succeed!"
        );
        assert!(
            !app_orphan_target.exists(),
            "R18 #5: successful append-refresh MUST have swept and removed orphaned failed rollout!"
        );
        assert!(
            !codex_thread_comp_wal_path(&codex_home, app_orphan_tid).exists(),
            "R18 #5: successful append-refresh MUST have retired orphaned fresh-carry WAL!"
        );

        //    4s. R19 Blocker #6a/#6b: Non-ASCII `rollout-*.jsonl` basename MUST NOT panic on UTF-8
        //    slicing, AND `..` traversal inside `target_path` MUST be rejected!
        let utf8_tid = "codex-utf8-r19";
        let utf8_target = codex_home
            .join("sessions")
            .join("rollout-2026-ééééééééééééééééééé.jsonl");
        fs::write(&utf8_target, b"VALID_UTF8_TARGET").unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            utf8_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: utf8_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: (0, 0),
                expected_sha256: cont_b_sha.clone(),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        let utf8_lock = acquire_codex_thread_writer_lock(&codex_home, utf8_tid).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, utf8_tid, &utf8_lock)
            .expect("R19 #6a: non-ASCII rollout basename MUST validate without UTF-8 slice panic!");
        drop(utf8_lock);

        let dotdot_tid = "codex-dotdot-r19";
        let escaping_target = format!("{}/nonexistent/../../../outside/escape.jsonl", codex_home.display());
        append_codex_comp_wal_for_thread(
            &codex_home,
            dotdot_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: escaping_target,
                quarantine_path: String::new(),
                expected_dev_ino: (0, 0),
                expected_sha256: cont_b_sha.clone(),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        let dotdot_lock = acquire_codex_thread_writer_lock(&codex_home, dotdot_tid).unwrap();
        let dotdot_err =
            reconcile_codex_compensation_wal_for_thread(&codex_home, dotdot_tid, &dotdot_lock)
                .expect_err("R19 #6b: `..` traversal in WAL target_path MUST be rejected!");
        assert!(format!("{dotdot_err:#}").contains(".."));
        let _ = fs::remove_file(codex_thread_comp_wal_path(&codex_home, dotdot_tid));
        drop(dotdot_lock);

        //    4t. R19 Blocker #6c: Stray `.constant-comp-...jsonl` (`stem == ".."`) MUST report a
        //    per-entry unresolved error WITHOUT aborting the orphan sweep for other valid WALs!
        let stray_dotdot_wal = codex_home
            .join("thread-writer-locks")
            .join(".constant-comp-...jsonl");
        fs::write(&stray_dotdot_wal, b"{}\n").unwrap();
        let sweep_ok_tid = "codex-sweep-alongside-dotdot-r19";
        let sweep_ok_target = codex_home.join("sessions").join("rollout-sweep-ok-r19.jsonl");
        fs::write(&sweep_ok_target, cont_failed_b).unwrap();
        let (so_sha, so_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
            &sweep_ok_target,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            sweep_ok_tid,
            &CodexCompWalRecord::QuarantineUnlink {
                target_path: sweep_ok_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: so_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: so_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            },
        )
        .unwrap();
        let unresolved_dotdot = reconcile_all_pending_codex_comp_wals(&codex_home)
            .expect("R19 #6c: stray .. WAL stem MUST NOT abort entire orphan sweep!");
        assert!(unresolved_dotdot.iter().any(|(s, _)| s == ".."));
        assert!(!sweep_ok_target.exists(), "R19 #6c: valid orphan WAL must still clean up!");
        let _ = fs::remove_file(&stray_dotdot_wal);

        //    4u. R19 Blocker #6d: Frozen `0400` `.jsonl.iso` WAL MUST recover back to writable
        //    `0600` so subsequent `append_codex_comp_wal_for_thread` never fails with `EACCES`!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let iso_wal_tid = "codex-frozen-wal-iso-r19";
            let iso_wal_target = codex_home.join("sessions").join("rollout-iso-wal-r19.jsonl");
            let iso_wal_ext = codex_home
                .join("sessions")
                .join("rollout-iso-wal-ext-r19.jsonl");
            fs::write(&iso_wal_target, cont_failed_b).unwrap();
            fs::hard_link(&iso_wal_target, &iso_wal_ext).unwrap();
            let (iw_sha, iw_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &iso_wal_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            append_codex_comp_wal_for_thread(
                &codex_home,
                iso_wal_tid,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: iso_wal_target.display().to_string(),
                    quarantine_path: String::new(),
                    expected_dev_ino: iw_stat.map(|(d, i, _, _, _)| (d, i)).unwrap(),
                    expected_sha256: iw_sha.clone(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let wp = codex_thread_comp_wal_path(&codex_home, iso_wal_tid);
            let wp_iso = crate::brain::archive::iso_sibling_path_for(&wp).unwrap();
            fs::rename(&wp, &wp_iso).unwrap();
            fs::set_permissions(&wp_iso, fs::Permissions::from_mode(0o400)).unwrap();
            let iw_lock = acquire_codex_thread_writer_lock(&codex_home, iso_wal_tid).unwrap();
            // Fails because of extra hard link, leaving recovered WAL on disk:
            assert!(reconcile_codex_compensation_wal_for_thread(&codex_home, iso_wal_tid, &iw_lock).is_err());
            assert!(wp.is_file() && !wp_iso.exists());
            assert_eq!(
                fs::symlink_metadata(&wp).unwrap().permissions().mode() & 0o777,
                0o600,
                "R19 #6d: recovered valid .jsonl.iso WAL MUST restore 0o600 so future appends succeed!"
            );
            // Prove appending to the recovered WAL works without EACCES!
            append_codex_comp_wal_for_thread(
                &codex_home,
                iso_wal_tid,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: iso_wal_target.display().to_string(),
                    quarantine_path: String::new(),
                    expected_dev_ino: iw_stat.map(|(d, i, _, _, _)| (d, i)).unwrap(),
                    expected_sha256: iw_sha,
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .expect("R19 #6d: appending to recovered WAL MUST NOT fail with EACCES!");
            let _ = fs::remove_file(&iso_wal_ext);
            reconcile_codex_compensation_wal_for_thread(&codex_home, iso_wal_tid, &iw_lock).unwrap();
            drop(iw_lock);
        }

        //    4v. R19 Blocker #5: Interrupted Codex Pass 1 conflict preservation (`linkat(sp, K)`
        //    before `unlinkat(sp)` when `target` was replaced by `C`) MUST drop `sp` cleanly!
        let cp_tid = "codex-conflict-alias-r19";
        let cp_target = codex_home.join("sessions").join("rollout-cp-r19.jsonl");
        let cp_swap = codex_home
            .join("sessions")
            .join(".rollout-cp-r19.jsonl.swap-r19");
        let cp_keep = codex_home
            .join("sessions")
            .join(".rollout-cp-r19.jsonl.recovered-conflict-codex-comp-finish");
        fs::write(&cp_target, b"INDEPENDENT_C_AT_TARGET").unwrap();
        fs::write(&cp_swap, cont_orig_a).unwrap();
        fs::hard_link(&cp_swap, &cp_keep).unwrap();
        let cp_a_ino = crate::brain::archive::stat_dev_ino_no_follow(&cp_swap).unwrap();
        append_codex_comp_wal_for_thread(
            &codex_home,
            cp_tid,
            &CodexCompWalRecord::Swap {
                target_path: cp_target.display().to_string(),
                swap_path: cp_swap.display().to_string(),
                staging_dev_ino: Some(cp_a_ino),
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: cont_b_sha.clone(),
                expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: None,
                paired_swap_path: None,
            },
        )
        .unwrap();
        let cp_lock = acquire_codex_thread_writer_lock(&codex_home, cp_tid).unwrap();
        reconcile_codex_compensation_wal_for_thread(&codex_home, cp_tid, &cp_lock)
            .expect("R19 #5: interrupted Codex conflict preservation MUST recover instead of wedging!");
        assert!(!cp_swap.exists());
        assert_eq!(fs::read(&cp_keep).unwrap(), cont_orig_a);
        assert_eq!(fs::read(&cp_target).unwrap(), b"INDEPENDENT_C_AT_TARGET");
        assert!(!codex_thread_comp_wal_path(&codex_home, cp_tid).exists());
        drop(cp_lock);

        //    4w. R20/R21 §2.1 & §2.3:
        //    (a) Failed publication `B` returning BEFORE durable `Committed` commit point aborts
        //        loudly while retaining BOTH durable backup `A` (`0600`) AND uncommitted WAL so
        //        retry restores `A` over `B` cleanly!
        //    (b) Crash AFTER durable `Committed` is persisted and `.bak` is ALREADY unlinked
        //        (even if `B` later reappears!) MUST finish WAL retirement cleanly on restart
        //        without wedging on the already-cleaned backup!
        //    (c) A live replacement WAL recreated at `wal_path` AFTER isolation during retirement
        //        MUST return `Err` instead of falsely reporting clean `Ok(())`!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // (a) Pre-commit `B` return retains BOTH backup & uncommitted WAL, retry restores `A`:
            let r21_tid = "codex-retire-precommit-r21";
            let r21_target = codex_home
                .join("sessions")
                .join("rollout-retire-precommit-r21.jsonl");
            let r21_b_aside = codex_home
                .join("sessions")
                .join("aside-b-precommit-r21.jsonl");
            let r21_bak = codex_thread_comp_backup_path_unique(&codex_home, r21_tid);
            fs::write(&r21_bak, cont_orig_a).unwrap();
            fs::set_permissions(&r21_bak, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&r21_b_aside, cont_failed_b).unwrap();
            let (b_sha, b_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &r21_b_aside,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            fs::write(&r21_target, b"VALID_C_BEFORE_COMMIT_POINT").unwrap();
            let orig_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&r21_bak);
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                r21_tid,
                orig_bak_ino,
                &CodexCompWalRecord::Swap {
                    target_path: r21_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(r21_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let r21_wal = codex_thread_comp_wal_path(&codex_home, r21_tid);
            let move_b_back = || {
                let _ = fs::rename(&r21_b_aside, &r21_target);
            };
            let retire_err = retire_verified_codex_wal_and_backups_with_hooks(
                &codex_home,
                r21_tid,
                &r21_wal,
                Some(&move_b_back),
                None,
            )
            .expect_err("R21 §2.1: failed B returning before Committed MUST abort retirement!");
            assert!(
                format!("{retire_err:#}").contains("before durable retirement commit"),
                "unexpected R21 §2.1 pre-commit error: {retire_err:#}"
            );
            assert!(r21_bak.is_file(), "R21 §2.1: durable backup MUST be retained!");
            assert_eq!(
                fs::symlink_metadata(&r21_bak).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(r21_wal.is_file(), "R21 §2.1: uncommitted WAL MUST be retained!");
            let r21_lock = acquire_codex_thread_writer_lock(&codex_home, r21_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, r21_tid, &r21_lock).unwrap();
            assert_eq!(fs::read(&r21_target).unwrap(), cont_orig_a);
            assert!(!r21_bak.exists());
            assert!(!r21_wal.exists());
            drop(r21_lock);

            // (b) Crash AFTER durable `Committed` + `.bak` deletion (even if `B` returns)
            // MUST finish committed cleanup cleanly instead of wedging on missing `.bak`!
            let com_tid = "codex-retire-committed-r21";
            let com_target = codex_home
                .join("sessions")
                .join("rollout-retire-committed-r21.jsonl");
            let com_bak = codex_thread_comp_backup_path_unique(&codex_home, com_tid);
            fs::write(&com_target, cont_failed_b).unwrap();
            let (cb_sha, cb_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &com_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                com_tid,
                Some((123, 456)),
                &CodexCompWalRecord::Swap {
                    target_path: com_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cb_sha,
                    expected_displaced_dev_ino: cb_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(com_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let com_wal = codex_thread_comp_wal_path(&codex_home, com_tid);
            let pre_com_sha = sha256::hex_bytes(&fs::read(&com_wal).unwrap());
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                com_tid,
                None,
                &CodexCompWalRecord::Committed {
                    wal_sha256: Some(pre_com_sha),
                },
            )
            .unwrap();
            assert!(!com_bak.exists());
            let com_lock = acquire_codex_thread_writer_lock(&codex_home, com_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, com_tid, &com_lock)
                .expect("R21 §2.1: committed WAL after backup deletion MUST finish retiring cleanly!");
            assert!(!com_wal.exists());
            drop(com_lock);

            // (d) R22 §2.1: WAL swap `W1 -> W2` before `Committed` append MUST be rejected via
            // pinned FD `(dev, ino)` + `sha256` without writing `Committed` into `W2` or deleting
            // `W2`'s backup!
            let sw_tid = "codex-retire-wal-swap-r22";
            let sw_target1 = codex_home.join("sessions").join("rollout-sw1-r22.jsonl");
            let sw_target2 = codex_home.join("sessions").join("rollout-sw2-r22.jsonl");
            let sw_bak2 = codex_thread_comp_backup_path_unique(&codex_home, sw_tid);
            fs::write(&sw_target1, b"VALID_C_SW1").unwrap();
            fs::write(&sw_target2, cont_failed_b).unwrap();
            fs::write(&sw_bak2, cont_orig_a).unwrap();
            let sw_bak2_ino = crate::brain::archive::stat_dev_ino_no_follow(&sw_bak2).unwrap();
            let (sw2_sha, sw2_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &sw_target2,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                sw_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: sw_target1.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let sw_wal = codex_thread_comp_wal_path(&codex_home, sw_tid);
            let w2_tmp = codex_home.join("thread-writer-locks").join("w2-swap.tmp");
            let w2_line = CodexCompWalLine {
                thread_id: Some(sw_tid.to_string()),
                backup_dev_ino: Some(sw_bak2_ino),
                record: CodexCompWalRecord::Swap {
                    target_path: sw_target2.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: sw2_sha,
                    expected_displaced_dev_ino: sw2_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(sw_bak2.display().to_string()),
                    paired_swap_path: None,
                },
            };
            let w2_bytes = format!("{}\n", serde_json::to_string(&w2_line).unwrap()).into_bytes();
            fs::write(&w2_tmp, &w2_bytes).unwrap();
            let swap_w1_to_w2 = || {
                let _ = fs::rename(&w2_tmp, &sw_wal);
            };
            let sw_err = retire_verified_codex_wal_and_backups_with_hooks(
                &codex_home,
                sw_tid,
                &sw_wal,
                Some(&swap_w1_to_w2),
                None,
            )
            .expect_err("R22 §2.1: replacing W1 with W2 before Committed MUST fail closed!");
            assert!(
                format!("{sw_err:#}").contains("replaced or modified before durable retirement commit"),
                "unexpected R22 §2.1 WAL swap error: {sw_err:#}"
            );
            assert_eq!(
                fs::read(&sw_wal).unwrap(),
                w2_bytes,
                "R22 §2.1: W2 MUST NOT have Committed appended!"
            );
            assert!(
                sw_bak2.is_file(),
                "R22 §2.1: W2's backup MUST NOT be deleted!"
            );
            let _ = fs::remove_file(&sw_wal);
            let _ = fs::remove_file(&sw_bak2);

            // (e) R22 §2.1: Non-final `Committed` record (Swap after Committed) AND mismatched
            // `Committed.wal_sha256` MUST both fail validation loudly!
            let nf_tid = "codex-nonfinal-commit-r22";
            let nf_wal = codex_thread_comp_wal_path(&codex_home, nf_tid);
            let nf_target = codex_home.join("sessions").join("rollout-nf-r22.jsonl");
            fs::write(&nf_target, b"VALID_C_NF").unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                nf_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: nf_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let nf_pre_sha = sha256::hex_bytes(&fs::read(&nf_wal).unwrap());
            // First check mismatched digest:
            let bad_wal = codex_home.join("thread-writer-locks").join("bad-digest.jsonl");
            let mut bad_bytes = fs::read(&nf_wal).unwrap();
            bad_bytes.extend_from_slice(
                format!(
                    "{}\n",
                    serde_json::to_string(&CodexCompWalLine {
                        thread_id: Some(nf_tid.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::Committed {
                            wal_sha256: Some("0".repeat(64)),
                        },
                    })
                    .unwrap()
                )
                .as_bytes(),
            );
            fs::write(&bad_wal, &bad_bytes).unwrap();
            assert!(
                read_and_validate_codex_comp_wal(&codex_home, nf_tid, &bad_wal).is_err(),
                "R22 §2.1: Committed with mismatched wal_sha256 MUST fail validation!"
            );
            let _ = fs::remove_file(&bad_wal);
            // Now append valid Committed followed by another Swap -> MUST fail validation!
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                nf_tid,
                None,
                &CodexCompWalRecord::Committed {
                    wal_sha256: Some(nf_pre_sha),
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                nf_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: nf_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            assert!(
                read_and_validate_codex_comp_wal(&codex_home, nf_tid, &nf_wal).is_err(),
                "R22 §2.1: record appearing AFTER Committed MUST fail validation!"
            );
            let _ = fs::remove_file(&nf_wal);

            // (f) R22 §2.1: Torn non-newline-terminated `Committed` tail after a valid Swap line
            // MUST auto-truncate back to the valid boundary, re-verify, and retire cleanly!
            let torn_c_tid = "codex-torn-commit-tail-r22";
            let torn_c_target = codex_home.join("sessions").join("rollout-torn-c-r22.jsonl");
            fs::write(&torn_c_target, b"VALID_C_TORN_COMMIT").unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                torn_c_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: torn_c_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let torn_c_wal = codex_thread_comp_wal_path(&codex_home, torn_c_tid);
            {
                use std::io::Write as _;
                let mut f = fs::OpenOptions::new().append(true).open(&torn_c_wal).unwrap();
                f.write_all(b"{\"thread_id\":\"codex-torn-commit-tail-r22\",\"kind\":\"committed")
                    .unwrap();
            }
            let tc_lock = acquire_codex_thread_writer_lock(&codex_home, torn_c_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, torn_c_tid, &tc_lock)
                .expect("R22 §2.1: torn non-NL Committed tail MUST recover & retire cleanly!");
            assert!(!torn_c_wal.exists());
            drop(tc_lock);

            // (c) R21 §2.3: Replacement WAL recreated at `wal_path` AFTER isolation during
            // retirement MUST return `Err` instead of falsely reporting clean `Ok(())`!
            let repl_tid = "codex-retire-repl-wal-r21";
            let repl_target = codex_home
                .join("sessions")
                .join("rollout-retire-repl-wal-r21.jsonl");
            fs::write(&repl_target, b"VALID_C_REPL_WAL").unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                repl_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: repl_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: b_sha,
                    expected_displaced_dev_ino: b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let repl_wal = codex_thread_comp_wal_path(&codex_home, repl_tid);
            let recreate_wal = || {
                let _ = fs::write(&repl_wal, b"NEW_CONCURRENT_WAL_CONTENT\n");
            };
            let repl_err = retire_verified_codex_wal_and_backups_with_hooks(
                &codex_home,
                repl_tid,
                &repl_wal,
                None,
                Some(&recreate_wal),
            )
            .expect_err("R21 §2.3: replacement WAL created after isolation MUST NOT report Ok(())!");
            assert!(
                format!("{repl_err:#}").contains("replacement entry appeared"),
                "unexpected R21 §2.3 replacement WAL error: {repl_err:#}"
            );
            assert_eq!(fs::read(&repl_wal).unwrap(), b"NEW_CONCURRENT_WAL_CONTENT\n");
            let _ = fs::remove_file(&repl_wal);
        }

        //    4x. R20/R21 Blocker #2 & §6.1: Same-content independent replacement `D` of backup `A`
        //    followed by Pass-2 restoration and WAL append MUST NEVER adopt or delete `D`, AND a
        //    real subsequent `compensate_codex_rollout` over a newly failed publication `B2` MUST
        //    SUCCEED via a fresh per-attempt unique backup path while leaving `D` 100% untouched!
        #[cfg(unix)]
        {
            let d_tid = "codex-same-bytes-bak-d-r20";
            let d_target = codex_home.join("sessions").join("rollout-same-bytes-d.jsonl");
            let d_bak = codex_thread_comp_backup_path(&codex_home, d_tid);
            fs::write(&d_target, cont_failed_b).unwrap();
            let (db_sha, db_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &d_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            fs::write(&d_bak, cont_orig_a).unwrap();
            let orig_a_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&d_bak).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                d_tid,
                Some(orig_a_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: d_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: db_sha,
                    expected_displaced_dev_ino: db_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(d_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            // Replace backup A with independent inode D containing IDENTICAL bytes!
            let d_tmp = codex_home.join("thread-writer-locks").join("indep-d-same.tmp");
            fs::write(&d_tmp, cont_orig_a).unwrap();
            fs::rename(&d_tmp, &d_bak).unwrap();
            let d_ino = crate::brain::archive::stat_dev_ino_no_follow(&d_bak).unwrap();
            assert_ne!(orig_a_bak_ino, d_ino);

            let d_lock = acquire_codex_thread_writer_lock(&codex_home, d_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, d_tid, &d_lock).unwrap();
            assert_eq!(
                fs::read(&d_target).unwrap(),
                cont_orig_a,
                "R20 #2: Pass 2 must still restore original A over failed B!"
            );
            assert!(
                !codex_thread_comp_wal_path(&codex_home, d_tid).exists(),
                "R20 #2: WAL retires once target is safely restored"
            );
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&d_bak),
                Some(d_ino),
                "R20 #2: independent same-content backup occupant D MUST NOT be adopted or deleted!"
            );
            // R21 §6.1: Real subsequent thread reuse writes newly failed publication `B2` and runs
            // `compensate_codex_rollout` -> MUST SUCCEED using a fresh per-attempt unique backup
            // path, restore `A` over `B2`, clean up its own unique backup + WAL, AND leave `D` untouched!
            let b2_bytes = b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"b2-failed\"}}\n";
            fs::write(&d_target, b2_bytes).unwrap();
            let (b2_sha, b2_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &d_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            compensate_codex_rollout(
                &codex_home,
                d_tid,
                &d_lock,
                &d_target,
                Some(cont_orig_a),
                &b2_sha,
                b2_stat,
            )
            .expect("R21 §6.1: subsequent thread-reuse compensation MUST succeed with unique backup path despite surviving D!");
            assert_eq!(
                fs::read(&d_target).unwrap(),
                cont_orig_a,
                "R21 §6.1: subsequent compensation must restore A over newly failed B2!"
            );
            assert!(!codex_thread_comp_wal_path(&codex_home, d_tid).exists());
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&d_bak),
                Some(d_ino),
                "R21 §6.1: unrelated occupant D MUST remain completely untouched!"
            );
            let _ = fs::remove_file(&d_bak);
            drop(d_lock);
        }

        //    4y. R20 Blocker #3: Extra hard link (`st_nlink == 2`) on the WAL itself MUST cause
        //    reconciliation to FAIL CLOSED (`Err`) instead of returning `Ok(())` with WAL surviving!
        #[cfg(unix)]
        {
            let wl_tid = "codex-wal-nlink2-r20";
            let wl_target = codex_home.join("sessions").join("rollout-wal-nlink2.jsonl");
            fs::write(&wl_target, b"VALID_TARGET_C").unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                wl_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: wl_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let wl_path = codex_thread_comp_wal_path(&codex_home, wl_tid);
            let wl_ext = codex_home.join("thread-writer-locks").join("wal-ext-link.jsonl");
            fs::hard_link(&wl_path, &wl_ext).unwrap();
            let wl_lock = acquire_codex_thread_writer_lock(&codex_home, wl_tid).unwrap();
            let err = reconcile_codex_compensation_wal_for_thread(&codex_home, wl_tid, &wl_lock)
                .expect_err("R20 #3: WAL with st_nlink == 2 MUST fail closed, never return Ok(())!");
            let err_msg = format!("{err:#}");
            assert!(
                err_msg.contains("refusing to commit unverified WAL")
                    || err_msg.contains("could not be verified and retired"),
                "unexpected R20 #3 error: {err_msg}"
            );
            assert!(wl_path.is_file());
            let _ = fs::remove_file(&wl_ext);
            reconcile_codex_compensation_wal_for_thread(&codex_home, wl_tid, &wl_lock).unwrap();
            assert!(!wl_path.exists());
            drop(wl_lock);
        }

        //    4z. R20 Blocker #5: Primary conflict alias (`sp` hard-linked to
        //    `.recovered-conflict-codex-comp-finish`) when `target` subsequently became VACANT
        //    MUST unlink `sp` FIRST (NOT reinstall a 2-link hardlink into `target`)!
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let vac_tid = "codex-vacant-conflict-r20";
            let vac_target = codex_home.join("sessions").join("rollout-vac-r20.jsonl");
            let vac_swap = codex_home.join("sessions").join(".rollout-vac-r20.jsonl.swap-r20");
            let vac_keep = codex_home
                .join("sessions")
                .join(".rollout-vac-r20.jsonl.recovered-conflict-codex-comp-finish");
            fs::write(&vac_swap, cont_orig_a).unwrap();
            fs::hard_link(&vac_swap, &vac_keep).unwrap();
            let vac_ino = crate::brain::archive::stat_dev_ino_no_follow(&vac_swap).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                vac_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: vac_target.display().to_string(),
                    swap_path: vac_swap.display().to_string(),
                    staging_dev_ino: Some(vac_ino),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let vac_lock = acquire_codex_thread_writer_lock(&codex_home, vac_tid).unwrap();
            // `vac_target` is absent with no backup, so retirement fails closed, BUT Pass 1 MUST
            // drop `vac_swap` cleanly WITHOUT reinstalling it into `vac_target` as a hardlink!
            let _ = reconcile_codex_compensation_wal_for_thread(&codex_home, vac_tid, &vac_lock);
            assert!(
                !vac_target.exists(),
                "R20 #5: vacant target MUST NOT receive a hardlink coupled to .recovered-conflict-*!"
            );
            assert!(!vac_swap.exists(), "R20 #5: redundant swap alias must be unlinked!");
            assert_eq!(fs::read(&vac_keep).unwrap(), cont_orig_a);
            assert_eq!(fs::symlink_metadata(&vac_keep).unwrap().nlink(), 1);
            let _ = fs::remove_file(codex_thread_comp_wal_path(&codex_home, vac_tid));
            drop(vac_lock);
        }

        //    4aa. R21 §2.2 & §3.2: Legacy Round-17 bare WAL automatic recovery & ownership safety:
        //    (a) Native UUID-matching Round-17 WAL auto-verifies & reconciles under its own lock,
        //        while copying it to another thread's WAL is STILL rejected!
        //    (b) Genuine Round-17 multi-record WAL with `Swap` (backup-proven) + private-swap
        //        `QuarantineUnlink` (`target_path` = private `.swap-*`) recovers automatically
        //        through production `reconcile_codex_compensation_wal_for_thread` AND on Unix
        //        preserves any un-pinned legacy `.bak` untouched (never deleting same-content `D`!).
        //    (c) Bare legacy `QuarantineUnlink` with zero ownership proof is STILL refused!
        {
            let leg_uuid = "11111111-2222-3333-4444-555555555555";
            let other_uuid = "66666666-7777-8888-9999-aaaaaaaaaaaa";
            let leg_target = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-16-{leg_uuid}.jsonl"));
            fs::write(&leg_target, cont_failed_b).unwrap();
            let (lb_sha, lb_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &leg_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            let leg_rec = CodexCompWalRecord::QuarantineUnlink {
                target_path: leg_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: lb_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: lb_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            };
            let bare_r17_line = format!("{}\n", serde_json::to_string(&leg_rec).unwrap());
            let leg_wal = codex_thread_comp_wal_path(&codex_home, leg_uuid);
            let forged_leg_wal = codex_thread_comp_wal_path(&codex_home, other_uuid);
            fs::write(&leg_wal, &bare_r17_line).unwrap();
            fs::write(&forged_leg_wal, &bare_r17_line).unwrap();
            let other_lock = acquire_codex_thread_writer_lock(&codex_home, other_uuid).unwrap();
            assert!(
                reconcile_codex_compensation_wal_for_thread(&codex_home, other_uuid, &other_lock)
                    .is_err(),
                "R21 §3.2: copied bare Round-17 WAL MUST STILL be rejected under wrong thread lock!"
            );
            assert!(leg_target.is_file());
            let _ = fs::remove_file(&forged_leg_wal);
            drop(other_lock);
            let leg_lock = acquire_codex_thread_writer_lock(&codex_home, leg_uuid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, leg_uuid, &leg_lock)
                .expect("R21 §3.2: genuine UUID-matched Round-17 WAL must auto-reconcile!");
            assert!(!leg_target.exists());
            assert!(!leg_wal.exists());
            drop(leg_lock);

            // (b) Round-17 multi-record WAL with private swap `QuarantineUnlink` + un-pinned `.bak`:
            let pswap_tid = "codex-r17-priv-swap-r21";
            let pswap_target = codex_home.join("sessions").join("rollout-custom-r17.jsonl");
            let pswap_sib = codex_home
                .join("sessions")
                .join(".rcust.swap-r17-truncated");
            let pswap_rm = codex_home.join("sessions").join(".rcust.rm-r17-priv");
            let pswap_bak = codex_thread_comp_backup_path(&codex_home, pswap_tid);
            fs::write(&pswap_target, b"INDEPENDENT_C_ALREADY_INSTALLED").unwrap();
            fs::write(&pswap_rm, cont_orig_a).unwrap();
            fs::write(&pswap_bak, cont_orig_a).unwrap();
            let (rm_sha, rm_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &pswap_rm,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            #[cfg(unix)]
            let bak_ino_before = crate::brain::archive::stat_dev_ino_no_follow(&pswap_bak);
            let r17_swap = CodexCompWalRecord::Swap {
                target_path: pswap_target.display().to_string(),
                swap_path: pswap_sib.display().to_string(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: cont_b_sha.clone(),
                expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: Some(pswap_bak.display().to_string()),
                paired_swap_path: None,
            };
            let r17_priv_qu = CodexCompWalRecord::QuarantineUnlink {
                target_path: pswap_sib.display().to_string(),
                quarantine_path: pswap_rm.display().to_string(),
                expected_dev_ino: rm_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: rm_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            };
            let pswap_wal = codex_thread_comp_wal_path(&codex_home, pswap_tid);
            fs::write(
                &pswap_wal,
                format!(
                    "{}\n{}\n",
                    serde_json::to_string(&r17_swap).unwrap(),
                    serde_json::to_string(&r17_priv_qu).unwrap()
                ),
            )
            .unwrap();
            let pswap_lock = acquire_codex_thread_writer_lock(&codex_home, pswap_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, pswap_tid, &pswap_lock)
                .expect("R21 §3.2: Round-17 WAL with private-swap QuarantineUnlink MUST recover automatically!");
            assert!(!pswap_rm.exists(), "R21 §3.2: private swap quarantine must be cleaned up!");
            assert!(!pswap_wal.exists(), "R21 §3.2: legacy WAL must retire cleanly!");
            #[cfg(unix)]
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&pswap_bak),
                bak_ino_before,
                "R21 §2.2: un-pinned legacy Round-17 backup MUST NEVER be deleted on Unix!"
            );
            let _ = fs::remove_file(&pswap_bak);
            drop(pswap_lock);

            // (b2) R22 §3.2: Round-17 backup-proven custom rollout `Swap` followed by
            // `QuarantineUnlink` AND `SecondaryDetach` targeting the original custom rollout path
            // MUST recover automatically, AND mixed-format legacy restoration + retry preserves
            // independent same-content backup `D` untouched on Unix (`R22` §2.2)!
            let fb_tid = "codex-r17-custom-fallback-r22";
            let fb_target = codex_home.join("sessions").join("rollout-custom-fb-r22.jsonl");
            let fb_bak = codex_thread_comp_backup_path(&codex_home, fb_tid);
            let fb_rm = codex_home.join("sessions").join(".rollout-custom-fb-r22.rm-1");
            let fb_sec = codex_home.join("sessions").join(".rollout-custom-fb-r22.rm-2");
            fs::write(&fb_target, cont_failed_b).unwrap();
            fs::write(&fb_bak, cont_orig_a).unwrap();
            let fb_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&fb_bak).unwrap();
            let (fb_b_sha, fb_b_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &fb_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            let fb_swap = CodexCompWalRecord::Swap {
                target_path: fb_target.display().to_string(),
                swap_path: String::new(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: fb_b_sha.clone(),
                expected_displaced_dev_ino: fb_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: Some(fb_bak.display().to_string()),
                paired_swap_path: None,
            };
            let fb_qu = CodexCompWalRecord::QuarantineUnlink {
                target_path: fb_target.display().to_string(),
                quarantine_path: fb_rm.display().to_string(),
                expected_dev_ino: fb_b_stat.map(|(d, i, _, _, _)| (d, i)).unwrap(),
                expected_sha256: fb_b_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            };
            let fb_sd = CodexCompWalRecord::SecondaryDetach {
                target_path: fb_target.display().to_string(),
                quarantine_path: fb_sec.display().to_string(),
                expected_dev_ino: (1, 1),
                expected_sha256: sha256::hex_bytes(cont_orig_a),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            };
            let fb_wal = codex_thread_comp_wal_path(&codex_home, fb_tid);
            fs::write(
                &fb_wal,
                format!(
                    "{}\n{}\n{}\n",
                    serde_json::to_string(&fb_swap).unwrap(),
                    serde_json::to_string(&fb_qu).unwrap(),
                    serde_json::to_string(&fb_sd).unwrap()
                ),
            )
            .unwrap();
            let fb_lock = acquire_codex_thread_writer_lock(&codex_home, fb_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, fb_tid, &fb_lock).expect(
                "R22 §3.2: Round-17 backup-proven custom rollout QuarantineUnlink/SecondaryDetach MUST recover!",
            );
            assert_eq!(fs::read(&fb_target).unwrap(), cont_orig_a);
            assert!(!fb_wal.exists());
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&fb_bak),
                Some(fb_bak_ino),
                "R22 §2.2: mixed-format legacy restoration MUST preserve un-pinned backup untouched on Unix!"
            );
            let _ = fs::remove_file(&fb_bak);
            drop(fb_lock);

            // (d) R22 §3.2: Legacy Round-17 backup naming ambiguity guard: thread `x` MUST NOT
            // receive ownership proof from a Round-17 deterministic backup belonging to `x-<uuid>`!
            let amb_x = "codex-ambig-x";
            let amb_x_uuid = "codex-ambig-x-11111111-2222-3333-4444-555555555555";
            let amb_bak = codex_thread_comp_backup_path(&codex_home, amb_x_uuid);
            let amb_target = codex_home.join("sessions").join("rollout-ambig-custom.jsonl");
            fs::write(&amb_target, cont_failed_b).unwrap();
            let amb_swap = CodexCompWalRecord::Swap {
                target_path: amb_target.display().to_string(),
                swap_path: String::new(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(cont_orig_a),
                expected_displaced_sha256: cont_b_sha.clone(),
                expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                backup_path: Some(amb_bak.display().to_string()),
                paired_swap_path: None,
            };
            let amb_wal = codex_thread_comp_wal_path(&codex_home, amb_x);
            fs::write(
                &amb_wal,
                format!("{}\n", serde_json::to_string(&amb_swap).unwrap()),
            )
            .unwrap();
            let amb_lock = acquire_codex_thread_writer_lock(&codex_home, amb_x).unwrap();
            assert!(
                reconcile_codex_compensation_wal_for_thread(&codex_home, amb_x, &amb_lock).is_err(),
                "R22 §3.2: legacy thread `x` MUST NOT claim ownership proof from `x-<uuid>.bak`!"
            );
            let _ = fs::remove_file(&amb_wal);
            drop(amb_lock);

            // (c) Zero-proof bare Round-17 `QuarantineUnlink` with custom non-UUID target fails closed:
            let cust_tid = "codex-custom-legacy-r17";
            let cust_target = codex_home.join("sessions").join("rollout-custom-legacy.jsonl");
            fs::write(&cust_target, cont_failed_b).unwrap();
            let (cb_sha, cb_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &cust_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            let cust_rec = CodexCompWalRecord::QuarantineUnlink {
                target_path: cust_target.display().to_string(),
                quarantine_path: String::new(),
                expected_dev_ino: cb_stat.map(|(d, i, _, _, _)| (d, i)).unwrap_or((0, 0)),
                expected_sha256: cb_sha,
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            };
            let cust_wal = codex_thread_comp_wal_path(&codex_home, cust_tid);
            fs::write(
                &cust_wal,
                format!("{}\n", serde_json::to_string(&cust_rec).unwrap()),
            )
            .unwrap();
            let cust_lock = acquire_codex_thread_writer_lock(&codex_home, cust_tid).unwrap();
            let auto_err =
                reconcile_codex_compensation_wal_for_thread(&codex_home, cust_tid, &cust_lock)
                    .expect_err("R21 §3.2: zero-proof bare legacy WAL must refuse automatic replay!");
            assert!(
                format!("{auto_err:#}").contains("no independent ownership proof"),
                "unexpected legacy error: {auto_err:#}"
            );
            assert!(cust_target.is_file());
            assert!(cust_wal.is_file());
            let _ = fs::remove_file(&cust_wal);
            drop(cust_lock);
        }

        //    4ab. R20 Test Gap #7: Non-ASCII rollout suffix slicing across an ACTUAL mid-codepoint
        //    UTF-8 byte offset (`!stem_no_ext.is_char_boundary(len - 36)`) MUST NOT panic!
        {
            // "rollout-" (8 bytes) + 12 three-byte CJK chars (36 bytes) = 44 bytes:
            // `tail_start = 44 - 36 = 8` is a boundary; add 1 ASCII byte -> 45 bytes:
            // `tail_start = 45 - 36 = 9`, which lands INSIDE the first 3-byte char at bytes 8..11!
            let misaligned_stem = "rollout-あいうえおかきくけこさしX";
            assert!(!misaligned_stem.is_char_boundary(misaligned_stem.len() - 36));
            let misaligned_path = codex_home
                .join("sessions")
                .join(format!("{misaligned_stem}.jsonl"));
            assert!(extract_codex_rollout_filename_uuid(&misaligned_path.display().to_string()).is_none());
            let ma_tid = "codex-nonascii-misaligned-r20";
            let ma_line = CodexCompWalLine {
                thread_id: Some(ma_tid.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: misaligned_path.display().to_string(),
                    quarantine_path: String::new(),
                    expected_dev_ino: (1, 1),
                    expected_sha256: cont_b_sha.clone(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            };
            validate_codex_comp_wal_line_binding(
                &codex_home,
                ma_tid,
                &ma_line,
                &codex_thread_comp_wal_path(&codex_home, ma_tid),
                false,
                &std::collections::BTreeSet::new(),
            )
            .expect("R20: mid-UTF-8-codepoint tail_start MUST validate cleanly without panicking!");
        }

        //    4ac. R21/R22 §2.5: Edited shared conflict copy (`sp` hard-linked to
        //    `.recovered-conflict-codex-comp-finish`, then EDITED IN PLACE so content no longer
        //    matches `replacement_sha256`!) when `target` is VACANT MUST drop ONLY `sp`, restore
        //    original `A` cleanly from durable `.bak`, preserve edited `.recovered-conflict-*` at
        //    `nlink == 1`, and retire the WAL cleanly!
        {
            use std::os::unix::fs::MetadataExt;
            let ed_tid = "codex-edited-vacant-conflict-r21";
            let ed_target = codex_home.join("sessions").join("rollout-ed-vac-r21.jsonl");
            let ed_swap = codex_home
                .join("sessions")
                .join(".rollout-ed-vac-r21.jsonl.swap-r21");
            let ed_keep = codex_home
                .join("sessions")
                .join(".rollout-ed-vac-r21.jsonl.recovered-conflict-codex-comp-finish");
            let ed_bak = codex_thread_comp_backup_path_unique(&codex_home, ed_tid);
            fs::write(&ed_bak, cont_orig_a).unwrap();
            let ed_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&ed_bak).unwrap();
            let edited_bytes = b"USER_EDITED_CONFLICT_COPY_DIFFERS_FROM_ORIG_A";
            fs::write(&ed_swap, edited_bytes).unwrap();
            fs::hard_link(&ed_swap, &ed_keep).unwrap();
            let ed_ino = crate::brain::archive::stat_dev_ino_no_follow(&ed_swap).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                ed_tid,
                Some(ed_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: ed_target.display().to_string(),
                    swap_path: ed_swap.display().to_string(),
                    staging_dev_ino: Some(ed_ino),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(ed_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let ed_lock = acquire_codex_thread_writer_lock(&codex_home, ed_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, ed_tid, &ed_lock).expect(
                "R22 §2.5: edited conflict alias MUST drop `sp`, restore A from backup, and retire WAL!",
            );
            assert_eq!(
                fs::read(&ed_target).unwrap(),
                cont_orig_a,
                "R22 §2.5: target must receive original A from backup (NOT edited conflict copy)!"
            );
            assert!(!ed_swap.exists(), "R21 §2.5: redundant swap alias must be unlinked!");
            assert_eq!(fs::read(&ed_keep).unwrap(), edited_bytes);
            assert_eq!(fs::symlink_metadata(&ed_keep).unwrap().nlink(), 1);
            assert!(!codex_thread_comp_wal_path(&codex_home, ed_tid).exists());
            assert!(!ed_bak.exists());
            drop(ed_lock);
        }

        //    4ad. R22 §2.5: 3-link edited conflict copy (`sp` + `.recovered-conflict-*` + `ext`,
        //    `st_nlink == 3`) with VACANT `target` MUST FAIL CLOSED (`Err`) instead of falling
        //    through and installing the conflict inode into `target`!
        {
            let c3k_tid = "codex-3link-conflict-vacant-r22";
            let c3k_target = codex_home.join("sessions").join("rollout-3lk-vac-r22.jsonl");
            let c3k_swap = codex_home
                .join("sessions")
                .join(".rollout-3lk-vac-r22.jsonl.swap-r22");
            let c3k_keep = codex_home
                .join("sessions")
                .join(".rollout-3lk-vac-r22.jsonl.recovered-conflict-codex-comp-finish");
            let c3k_ext = codex_home.join("sessions").join("rollout-3lk-ext-r22.jsonl");
            fs::write(&c3k_swap, b"EDITED_3LINK_CONFLICT_INODE").unwrap();
            fs::hard_link(&c3k_swap, &c3k_keep).unwrap();
            fs::hard_link(&c3k_swap, &c3k_ext).unwrap();
            let c3k_ino = crate::brain::archive::stat_dev_ino_no_follow(&c3k_swap).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                c3k_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: c3k_target.display().to_string(),
                    swap_path: c3k_swap.display().to_string(),
                    staging_dev_ino: Some(c3k_ino),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let c3k_lock = acquire_codex_thread_writer_lock(&codex_home, c3k_tid).unwrap();
            let c3k_err =
                reconcile_codex_compensation_wal_for_thread(&codex_home, c3k_tid, &c3k_lock)
                    .expect_err("R22 §2.5: 3-link conflict copy MUST fail closed, never install into vacant target!");
            assert!(
                format!("{c3k_err:#}").contains("st_nlink != 2"),
                "unexpected R22 §2.5 3-link conflict error: {c3k_err:#}"
            );
            assert!(
                !c3k_target.exists(),
                "R22 §2.5: vacant target MUST remain vacant when 3-link conflict fails closed!"
            );
            let _ = fs::remove_file(codex_thread_comp_wal_path(&codex_home, c3k_tid));
            drop(c3k_lock);
        }

        //    4ae. R22 §6.2: Codex create-only `.tmp-*` staging replacement `C` rejected during
        //    `before_publish` MUST NOT be treated as unexpected displaced content or renamed into
        //    vacant `target` on retry! Retry MUST preserve `C` untouched at `.tmp-*`, restore
        //    original `A` from durable `.bak` into `target`, and retire the WAL cleanly!
        {
            let co_tid = "codex-create-only-staging-repl-r22";
            let co_target = codex_home.join("sessions").join("rollout-co-r22.jsonl");
            let co_tmp = codex_home
                .join("sessions")
                .join(".rollout-co-r22.jsonl.tmp-rejected-r22");
            let co_bak = codex_thread_comp_backup_path_unique(&codex_home, co_tid);
            fs::write(&co_bak, cont_orig_a).unwrap();
            let co_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&co_bak).unwrap();
            let indep_c = b"INDEPENDENT_REPLACED_STAGING_C_NEVER_PUBLISH";
            fs::write(&co_tmp, indep_c).unwrap();
            let indep_c_ino = crate::brain::archive::stat_dev_ino_no_follow(&co_tmp).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                co_tid,
                Some(co_bak_ino),
                &CodexCompWalRecord::CreateOnlyStaging {
                    target_path: co_target.display().to_string(),
                    staging_path: co_tmp.display().to_string(),
                    staging_dev_ino: Some((999_999, 888_888)),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(co_bak.display().to_string()),
                },
            )
            .unwrap();
            let co_lock = acquire_codex_thread_writer_lock(&codex_home, co_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, co_tid, &co_lock).expect(
                "R22 §6.2: retry after rejected CreateOnlyStaging replacement MUST restore A and preserve C!",
            );
            assert_eq!(
                fs::read(&co_target).unwrap(),
                cont_orig_a,
                "R22 §6.2: vacant rollout MUST receive original A from backup, NEVER rejected staging C!"
            );
            assert_eq!(
                fs::read(&co_tmp).unwrap(),
                indep_c,
                "R22 §6.2: independent replacement C at .tmp-* MUST remain untouched!"
            );
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&co_tmp),
                Some(indep_c_ino)
            );
            assert!(!co_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, co_tid).exists());
            drop(co_lock);
        }

        //    4af. R23 §2.1 Failures A, B, D:
        //    (a) Pinned torn-tail repair refuses to overwrite a newer replacement WAL `W2`!
        //    (b) Syntactically complete `Committed` JSON missing `\n` is truncated off (NOT promoted)!
        //    (c) Valid 1st `Swap` record missing `\n` is repaired in-place on its pinned FD!
        //    (d) Round-21 legacy unit `{"rec":"committed"}` (no `wal_sha256`) recovers cleanly when
        //        `target == A` & `.bak` already deleted, and FAILS CLOSED when `target == B`!
        {
            // (a) Torn-tail repair on swapped WAL `W1 -> W2` MUST fail and preserve `W2`:
            let tr_tid = "codex-r23-pinned-repair-swap";
            let tr_target = codex_home.join("sessions").join("rollout-tr-r23.jsonl");
            fs::write(&tr_target, cont_orig_a).unwrap();
            let tr_wal = codex_thread_comp_wal_path(&codex_home, tr_tid);
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tr_tid,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: tr_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let mut w1_bytes = fs::read(&tr_wal).unwrap();
            w1_bytes.extend_from_slice(b"{\"thread_id\":\"torn");
            fs::write(&tr_wal, &w1_bytes).unwrap();
            let parsed_w1 = read_and_validate_codex_comp_wal(&codex_home, tr_tid, &tr_wal).unwrap();
            let rep_bytes = parsed_w1.torn_tail_repaired.as_deref().unwrap();
            // Swap `W1 -> W2` before calling `repair_pinned_codex_wal_in_place`:
            let w2_tmp = codex_home.join("thread-writer-locks").join("w2-r23.tmp");
            let w2_content = format!(
                "{}\n",
                serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(tr_tid.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::Swap {
                        target_path: tr_target.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(b"NEWER_W2_PREIMAGE"),
                        expected_displaced_sha256: cont_b_sha.clone(),
                        expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                        backup_path: None,
                        paired_swap_path: None,
                    },
                })
                .unwrap()
            );
            fs::write(&w2_tmp, &w2_content).unwrap();
            fs::rename(&w2_tmp, &tr_wal).unwrap();
            let rep_err = repair_pinned_codex_wal_in_place(
                &codex_home,
                &tr_wal,
                parsed_w1.dev_ino,
                &parsed_w1.sha256,
                rep_bytes,
            )
            .expect_err("R23 §2.1 A: pinned torn-tail repair MUST fail on replaced WAL W2!");
            assert!(format!("{rep_err:#}").contains("refusing to overwrite newer WAL"));
            assert_eq!(
                fs::read_to_string(&tr_wal).unwrap(),
                w2_content,
                "R23 §2.1 A: replacement WAL W2 MUST remain completely untouched!"
            );
            let _ = fs::remove_file(&tr_wal);

            // (b) Syntactically complete `Committed` JSON missing `\n` MUST be truncated (NOT promoted):
            let uc_tid = "codex-r23-unterm-commit";
            let uc_target = codex_home.join("sessions").join("rollout-uc-r23.jsonl");
            fs::write(&uc_target, cont_failed_b).unwrap(); // Still failed B!
            let uc_bak = codex_thread_comp_backup_path_unique(&codex_home, uc_tid);
            fs::write(&uc_bak, cont_orig_a).unwrap();
            let uc_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&uc_bak).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                uc_tid,
                Some(uc_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: uc_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(uc_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let uc_wal = codex_thread_comp_wal_path(&codex_home, uc_tid);
            let uc_prefix = fs::read(&uc_wal).unwrap();
            let uc_prefix_sha = sha256::hex_bytes(&uc_prefix);
            let mut uc_raw = uc_prefix.clone();
            uc_raw.extend_from_slice(
                serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(uc_tid.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::Committed {
                        wal_sha256: Some(uc_prefix_sha),
                    },
                })
                .unwrap()
                .as_bytes(), // Intentionally NO trailing `\n`!
            );
            fs::write(&uc_wal, &uc_raw).unwrap();
            let uc_parsed = read_and_validate_codex_comp_wal(&codex_home, uc_tid, &uc_wal).unwrap();
            assert!(!uc_parsed.is_committed);
            assert_eq!(
                uc_parsed.torn_tail_repaired.as_deref(),
                Some(uc_prefix.as_slice()),
                "R23 §2.1 B: unterminated complete Committed JSON MUST be truncated back to prefix!"
            );
            let uc_lock = acquire_codex_thread_writer_lock(&codex_home, uc_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, uc_tid, &uc_lock).expect(
                "R23 §2.1 B: reconciliation must truncate unterminated Committed, restore A over B, and retire WAL!",
            );
            assert_eq!(
                fs::read(&uc_target).unwrap(),
                cont_orig_a,
                "R23 §2.1 B: unterminated Committed MUST NOT skip restoring A over failed B!"
            );
            assert!(!uc_wal.exists());
            drop(uc_lock);

            // (c) Valid 1st `Swap` line missing trailing `\n` repairs cleanly in-place:
            let nl1_tid = "codex-r23-unterm-first-swap";
            let nl1_target = codex_home.join("sessions").join("rollout-nl1-r23.jsonl");
            fs::write(&nl1_target, cont_orig_a).unwrap();
            let nl1_wal = codex_thread_comp_wal_path(&codex_home, nl1_tid);
            let nl1_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(nl1_tid.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Swap {
                    target_path: nl1_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            })
            .unwrap();
            fs::write(&nl1_wal, nl1_line.as_bytes()).unwrap(); // Missing `\n` on 1st record!
            let nl1_lock = acquire_codex_thread_writer_lock(&codex_home, nl1_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, nl1_tid, &nl1_lock).expect(
                "R23 §2.1 B: valid 1st Swap record missing trailing newline MUST repair in-place and retire!",
            );
            assert!(!nl1_wal.exists());
            drop(nl1_lock);

            // (d) Round-21 legacy unit `{"rec":"committed"}` migration:
            let r21_tid = "codex-r23-legacy-r21-commit";
            let r21_target = codex_home.join("sessions").join("rollout-r21-mig.jsonl");
            let r21_bak = codex_thread_comp_backup_path_unique(&codex_home, r21_tid);
            fs::write(&r21_target, cont_orig_a).unwrap(); // Restored A, `.bak` already deleted!
            let r21_wal = codex_thread_comp_wal_path(&codex_home, r21_tid);
            let r21_lines = format!(
                "{}\n{}\n",
                serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(r21_tid.to_string()),
                    backup_dev_ino: Some((11, 22)),
                    record: CodexCompWalRecord::Swap {
                        target_path: r21_target.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(cont_orig_a),
                        expected_displaced_sha256: cont_b_sha.clone(),
                        expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                        backup_path: Some(r21_bak.display().to_string()),
                        paired_swap_path: None,
                    },
                })
                .unwrap(),
                serde_json::json!({"thread_id": r21_tid, "kind": "committed"}),
            );
            fs::write(&r21_wal, &r21_lines).unwrap();
            let r21_lock = acquire_codex_thread_writer_lock(&codex_home, r21_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, r21_tid, &r21_lock).expect(
                "R23 §2.1 D: Round-21 legacy unit Committed WAL with restored A and deleted .bak MUST upgrade & retire cleanly!",
            );
            assert!(!r21_wal.exists());
            // Negative control: Round-21 unit Committed while target STILL holds failed B MUST fail closed!
            fs::write(&r21_target, cont_failed_b).unwrap();
            let r21_b_stat = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &r21_target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap()
            .1;
            let r21_bad = format!(
                "{}\n{}\n",
                serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(r21_tid.to_string()),
                    backup_dev_ino: Some((11, 22)),
                    record: CodexCompWalRecord::Swap {
                        target_path: r21_target.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(cont_orig_a),
                        expected_displaced_sha256: cont_b_sha.clone(),
                        expected_displaced_dev_ino: r21_b_stat.map(|(d, i, _, _, _)| (d, i)),
                        backup_path: None,
                        paired_swap_path: None,
                    },
                })
                .unwrap(),
                serde_json::json!({"thread_id": r21_tid, "kind": "committed"}),
            );
            fs::write(&r21_wal, &r21_bad).unwrap();
            assert!(
                reconcile_codex_compensation_wal_for_thread(&codex_home, r21_tid, &r21_lock).is_err(),
                "R23 §2.1 D: unpinned Round-21 Committed marker while target holds failed B MUST fail closed!"
            );
            assert!(r21_wal.is_file());
            let _ = fs::remove_file(&r21_wal);
            drop(r21_lock);
        }

        //    4ag. R23 §5.3: Interrupted 2-link quarantine fallback (`target` + `.quarantine-*`
        //    BOTH hard-linked to failed `B` at `st_nlink == 2` recorded as `Swap`): single call
        //    to `reconcile_codex_compensation_wal_for_thread` MUST drop `.quarantine-*`, replace
        //    `target` with original `A` from durable `.bak`, and retire the WAL cleanly!
        {
            let q2_tid = "codex-r23-2link-quarantine-fallback";
            let q2_target = codex_home.join("sessions").join("rollout-q2-r23.jsonl");
            let q2_quar = codex_home
                .join("sessions")
                .join(".rollout-q2-r23.jsonl.quarantine-r23");
            let q2_bak = codex_thread_comp_backup_path_unique(&codex_home, q2_tid);
            fs::write(&q2_bak, cont_orig_a).unwrap();
            let q2_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&q2_bak).unwrap();
            fs::write(&q2_target, cont_failed_b).unwrap();
            fs::hard_link(&q2_target, &q2_quar).unwrap();
            let q2_b_ino = crate::brain::archive::stat_dev_ino_no_follow(&q2_target).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                q2_tid,
                Some(q2_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: q2_target.display().to_string(),
                    swap_path: q2_quar.display().to_string(),
                    staging_dev_ino: Some((777_111, 777_222)),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: Some(q2_b_ino),
                    backup_path: Some(q2_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let q2_lock = acquire_codex_thread_writer_lock(&codex_home, q2_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, q2_tid, &q2_lock).expect(
                "R23 §5.3: interrupted 2-link quarantine fallback MUST reconcile cleanly in one pass!",
            );
            assert_eq!(fs::read(&q2_target).unwrap(), cont_orig_a);
            assert!(!q2_quar.exists());
            assert!(!q2_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, q2_tid).exists());
            drop(q2_lock);
        }

        //    4ah. R23 §5.4: Rejected pre-exchange `.swap-*` replacement `C` + vacant `target`
        //    MUST NEVER rename `C` into `target`! MUST preserve `C` in `.recovered-conflict-codex-comp`,
        //    restore original `A` from durable `.bak` into `target`, and retire WAL cleanly!
        {
            let rs_tid = "codex-r23-rejected-swap-staging";
            let rs_target = codex_home.join("sessions").join("rollout-rs-r23.jsonl");
            let rs_swap = codex_home
                .join("sessions")
                .join(".rollout-rs-r23.jsonl.swap-r23");
            let rs_keep = codex_home
                .join("sessions")
                .join(".rollout-rs-r23.jsonl.recovered-conflict-codex-comp");
            let rs_bak = codex_thread_comp_backup_path_unique(&codex_home, rs_tid);
            fs::write(&rs_bak, cont_orig_a).unwrap();
            let rs_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&rs_bak).unwrap();
            let rejected_c = b"REJECTED_PRE_EXCHANGE_SWAP_STAGING_C";
            fs::write(&rs_swap, rejected_c).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                rs_tid,
                Some(rs_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: rs_target.display().to_string(),
                    swap_path: rs_swap.display().to_string(),
                    staging_dev_ino: Some((888_111, 888_222)),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(rs_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let rs_lock = acquire_codex_thread_writer_lock(&codex_home, rs_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, rs_tid, &rs_lock).expect(
                "R23 §5.4: rejected pre-exchange swap staging with vacant target MUST preserve C and restore A!",
            );
            assert_eq!(
                fs::read(&rs_target).unwrap(),
                cont_orig_a,
                "R23 §5.4: vacant rollout MUST receive A from backup, NEVER rejected staging C!"
            );
            assert!(!rs_swap.exists());
            assert_eq!(
                fs::read(&rs_keep).unwrap(),
                rejected_c,
                "R23 §5.4: rejected staging occupant C MUST be preserved intact!"
            );
            assert!(!rs_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, rs_tid).exists());
            drop(rs_lock);
        }

        //    4ai. R23/R24 §5.4–5.5: Legacy Round-21 `.tmp-<uuid>` `Swap` (including a custom
        //    rollout filename prefix containing `.swap-`!) with preserved independent replacement
        //    `C` MUST NOT permanently block WAL retirement!
        {
            let lt_tid = "codex-r23-legacy-tmp-swap";
            let lt_target = codex_home
                .join("sessions")
                .join("rollout.swap-note-lt-r23.jsonl");
            let lt_tmp = codex_home
                .join("sessions")
                .join(".rollout.swap-note-lt-r23.jsonl.tmp-11111111-2222-3333-4444-555555555555");
            assert!(
                is_codex_create_only_tmp_name(&lt_tmp),
                "R24 §5.4: rollout prefix containing `.swap-` with trailing `.tmp-<uuid>` MUST classify as create-only tmp!"
            );
            let lt_bak = codex_thread_comp_backup_path_unique(&codex_home, lt_tid);
            fs::write(&lt_bak, cont_orig_a).unwrap();
            let lt_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&lt_bak).unwrap();
            let leg_c = b"LEGACY_R21_TMP_INDEPENDENT_C";
            fs::write(&lt_tmp, leg_c).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                lt_tid,
                Some(lt_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: lt_target.display().to_string(),
                    swap_path: lt_tmp.display().to_string(),
                    staging_dev_ino: Some((555_111, 555_222)),
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(lt_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let lt_lock = acquire_codex_thread_writer_lock(&codex_home, lt_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, lt_tid, &lt_lock).expect(
                "R23/R24 §5.5: legacy R21 .tmp-<uuid> Swap with preserved C MUST retire WAL cleanly!",
            );
            assert_eq!(fs::read(&lt_target).unwrap(), cont_orig_a);
            assert_eq!(fs::read(&lt_tmp).unwrap(), leg_c);
            assert!(!lt_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, lt_tid).exists());
            drop(lt_lock);
        }

        //    4aj. R23 §7.3: Real end-to-end failed-callback-to-restart `CreateOnlyStaging` sequence:
        //    actually execute `publish_atomic_no_replace_with_owner_and_staging_wal` whose callback
        //    logs `CreateOnlyStaging` and swaps `C` onto `.tmp-*`, observe rejection, then run
        //    `reconcile_codex_compensation_wal_for_thread` -> preserves `C`, restores `A`, retires WAL!
        {
            let e2e_tid = "codex-r23-create-only-e2e";
            let e2e_target = codex_home.join("sessions").join("rollout-e2e-co-r23.jsonl");
            let e2e_bak = codex_thread_comp_backup_path_unique(&codex_home, e2e_tid);
            fs::write(&e2e_bak, cont_orig_a).unwrap();
            let e2e_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&e2e_bak).unwrap();
            let e2e_c = b"LIVE_CALLBACK_REPLACED_STAGING_C";
            let mut captured_tmp: Option<PathBuf> = None;
            let pub_err = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &e2e_target,
                cont_orig_a,
                0o600,
                |stg_id, stg_path| {
                    let sp = stg_path.unwrap();
                    append_codex_comp_wal_for_thread_with_backup_id(
                        &codex_home,
                        e2e_tid,
                        Some(e2e_bak_ino),
                        &CodexCompWalRecord::CreateOnlyStaging {
                            target_path: e2e_target.display().to_string(),
                            staging_path: sp.display().to_string(),
                            staging_dev_ino: stg_id,
                            replacement_sha256: sha256::hex_bytes(cont_orig_a),
                            expected_displaced_sha256: cont_b_sha.clone(),
                            expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                            backup_path: Some(e2e_bak.display().to_string()),
                        },
                    )?;
                    let rtmp = codex_home.join("sessions").join("e2e-c-repl.tmp");
                    fs::write(&rtmp, e2e_c).unwrap();
                    fs::rename(&rtmp, &sp).unwrap();
                    captured_tmp = Some(sp);
                    Ok(())
                },
            )
            .expect_err("R23 §7.3: live staging replacement during publish callback MUST fail!");
            assert!(format!("{pub_err:#}").contains("modified or replaced concurrently"));
            assert!(!e2e_target.exists());
            let captured_tmp = captured_tmp.unwrap();
            let e2e_lock = acquire_codex_thread_writer_lock(&codex_home, e2e_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, e2e_tid, &e2e_lock).expect(
                "R23 §7.3: restart after live failed-callback CreateOnlyStaging MUST preserve C, restore A, and retire WAL!",
            );
            assert_eq!(fs::read(&e2e_target).unwrap(), cont_orig_a);
            assert_eq!(fs::read(&captured_tmp).unwrap(), e2e_c);
            assert!(!e2e_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, e2e_tid).exists());
            drop(e2e_lock);
        }

        //    4ak. R24 §3.1 / §8.2 #1: FULL production 3-record unsupported-exchange WAL:
        //    Record 0 (backup-only Swap), Record 1 (.swap-<uuid> holding staged A), Record 2
        //    (.quarantine-<uuid> hard-linked to target holding failed B at st_nlink == 2) -> ONE
        //    single reconciliation pass MUST drop the 2-link B quarantine alias FIRST, replace B
        //    with A, remove .swap-* and .bak, and retire the WAL!
        {
            let m2_tid = "codex-r24-multi-2link-quarantine";
            let m2_target = codex_home.join("sessions").join("rollout-m2-r24.jsonl");
            let m2_swap = codex_home
                .join("sessions")
                .join(".rollout-m2-r24.jsonl.swap-11111111-1111-4111-8111-111111111111");
            let m2_q = codex_home
                .join("sessions")
                .join(".rollout-m2-r24.jsonl.quarantine-22222222-2222-4222-8222-222222222222");
            let m2_bak = codex_thread_comp_backup_path_unique(&codex_home, m2_tid);
            fs::write(&m2_bak, cont_orig_a).unwrap();
            let m2_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&m2_bak).unwrap();
            let failed_b_m2 = b"FAILED_B_MULTI_2LINK_R24";
            fs::write(&m2_target, failed_b_m2).unwrap();
            fs::hard_link(&m2_target, &m2_q).unwrap();
            let m2_b_ino = crate::brain::archive::stat_dev_ino_no_follow(&m2_target).unwrap();
            let m2_b_sha = sha256::hex_bytes(failed_b_m2);
            fs::write(&m2_swap, cont_orig_a).unwrap();
            let m2_a_ino = crate::brain::archive::stat_dev_ino_no_follow(&m2_swap).unwrap();
            let a_sha = sha256::hex_bytes(cont_orig_a);
            // Record 0: backup-bearing Swap
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                m2_tid,
                Some(m2_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: m2_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: a_sha.clone(),
                    expected_displaced_sha256: m2_b_sha.clone(),
                    expected_displaced_dev_ino: Some(m2_b_ino),
                    backup_path: Some(m2_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            // Record 1: staged A at .swap-<uuid>
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                m2_tid,
                Some(m2_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: m2_target.display().to_string(),
                    swap_path: m2_swap.display().to_string(),
                    staging_dev_ino: Some(m2_a_ino),
                    replacement_sha256: a_sha.clone(),
                    expected_displaced_sha256: m2_b_sha.clone(),
                    expected_displaced_dev_ino: Some(m2_b_ino),
                    backup_path: Some(m2_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            // Record 2: 2-link quarantine B at .quarantine-<uuid>
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                m2_tid,
                Some(m2_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: m2_target.display().to_string(),
                    swap_path: m2_q.display().to_string(),
                    staging_dev_ino: Some(m2_a_ino),
                    replacement_sha256: a_sha.clone(),
                    expected_displaced_sha256: m2_b_sha,
                    expected_displaced_dev_ino: Some(m2_b_ino),
                    backup_path: Some(m2_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let m2_lock = acquire_codex_thread_writer_lock(&codex_home, m2_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, m2_tid, &m2_lock).expect(
                "R24 §3.1: multi-record 2-link quarantine WAL MUST succeed on the VERY FIRST pass!",
            );
            assert_eq!(fs::read(&m2_target).unwrap(), cont_orig_a);
            assert!(!m2_q.exists());
            assert!(!m2_swap.exists());
            assert!(!m2_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, m2_tid).exists());
            drop(m2_lock);
        }

        //    4al. R24 §3.2 / §8.2 #2: FULL multi-record fallback WAL with staged A (.swap-<uuid>)
        //    AND rejected quarantine occupant C (.quarantine-<uuid>) while target is initially
        //    vacant (Subcase A) AND while target ALREADY holds staged A (Subcase B) -> C MUST
        //    ALWAYS be preserved at `.recovered-conflict-codex-comp` and NEVER become live rollout!
        {
            let mq_tid = "codex-r24-multi-rejected-q-vacant";
            let mq_target = codex_home.join("sessions").join("rollout-mq-vac-r24.jsonl");
            let mq_swap = codex_home
                .join("sessions")
                .join(".rollout-mq-vac-r24.jsonl.swap-33333333-3333-4333-8333-333333333333");
            let mq_q = codex_home
                .join("sessions")
                .join(".rollout-mq-vac-r24.jsonl.quarantine-44444444-4444-4444-8444-444444444444");
            let mq_keep = codex_home
                .join("sessions")
                .join(".rollout-mq-vac-r24.jsonl.recovered-conflict-codex-comp");
            let mq_bak = codex_thread_comp_backup_path_unique(&codex_home, mq_tid);
            fs::write(&mq_bak, cont_orig_a).unwrap();
            let mq_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&mq_bak).unwrap();
            fs::write(&mq_swap, cont_orig_a).unwrap();
            let mq_a_ino = crate::brain::archive::stat_dev_ino_no_follow(&mq_swap).unwrap();
            let rejected_q_c = b"REJECTED_FALLBACK_QUARANTINE_C_MUST_NOT_GO_LIVE";
            fs::write(&mq_q, rejected_q_c).unwrap();
            let a_sha = sha256::hex_bytes(cont_orig_a);
            for sp_str in [
                String::new(),
                mq_swap.display().to_string(),
                mq_q.display().to_string(),
            ] {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    mq_tid,
                    Some(mq_bak_ino),
                    &CodexCompWalRecord::Swap {
                        target_path: mq_target.display().to_string(),
                        swap_path: sp_str,
                        staging_dev_ino: Some(mq_a_ino),
                        replacement_sha256: a_sha.clone(),
                        expected_displaced_sha256: cont_b_sha.clone(),
                        expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                        backup_path: Some(mq_bak.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let mq_lock = acquire_codex_thread_writer_lock(&codex_home, mq_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, mq_tid, &mq_lock).expect(
                "R24 §3.2: multi-record rejected quarantine C + vacant target MUST preserve C and install A!",
            );
            assert_eq!(
                fs::read(&mq_target).unwrap(),
                cont_orig_a,
                "R24 §3.2: target MUST receive staged A, NEVER rejected quarantine C!"
            );
            assert_eq!(fs::read(&mq_keep).unwrap(), rejected_q_c);
            assert!(!mq_swap.exists());
            assert!(!mq_q.exists());
            assert!(!mq_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, mq_tid).exists());
            drop(mq_lock);

            // Subcase B: target ALREADY holds exact staged A (`staging_dev_ino`) while
            // `.quarantine-<uuid>` holds unexpected `C` -> C STILL preserved, NEVER swapped over A!
            let mq2_tid = "codex-r24-multi-rejected-q-occupied-a";
            let mq2_target = codex_home.join("sessions").join("rollout-mq-occ-r24.jsonl");
            let mq2_q = codex_home
                .join("sessions")
                .join(".rollout-mq-occ-r24.jsonl.quarantine-55555555-5555-4555-8555-555555555555");
            let mq2_keep = codex_home
                .join("sessions")
                .join(".rollout-mq-occ-r24.jsonl.recovered-conflict-codex-comp");
            let mq2_bak = codex_thread_comp_backup_path_unique(&codex_home, mq2_tid);
            fs::write(&mq2_bak, cont_orig_a).unwrap();
            let mq2_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&mq2_bak).unwrap();
            fs::write(&mq2_target, cont_orig_a).unwrap();
            let mq2_a_ino = crate::brain::archive::stat_dev_ino_no_follow(&mq2_target).unwrap();
            let stray_q_c = b"STRAY_QUARANTINE_C_MUST_NEVER_SWAP_OVER_STAGED_A";
            fs::write(&mq2_q, stray_q_c).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                mq2_tid,
                Some(mq2_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: mq2_target.display().to_string(),
                    swap_path: mq2_q.display().to_string(),
                    staging_dev_ino: Some(mq2_a_ino),
                    replacement_sha256: a_sha,
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(mq2_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let mq2_lock = acquire_codex_thread_writer_lock(&codex_home, mq2_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, mq2_tid, &mq2_lock).unwrap();
            assert_eq!(
                fs::read(&mq2_target).unwrap(),
                cont_orig_a,
                "R24 §3.2: fallback quarantine C MUST NEVER swap over restored staged A!"
            );
            assert_eq!(fs::read(&mq2_keep).unwrap(), stray_q_c);
            assert!(!mq2_q.exists());
            assert!(!mq2_bak.exists());
            drop(mq2_lock);

            // Subcase C (`R25` §3.1): Full multi-record fallback WAL (backup -> `.swap-X` ->
            // `.quarantine-Y` sharing `(target, staging_dev_ino)`) where `target` ALREADY holds
            // restored staged `A`, `.quarantine-Y` is absent, AND independent `C` now occupies the
            // reused `.swap-X` -> attempt-level provenance MUST preserve `C` as conflict and KEEP
            // `A` intact at `target` (NEVER swapping `C` over `A`!)!
            let mq3_tid = "codex-r25-fallback-reused-swap-c";
            let mq3_target = codex_home.join("sessions").join("rollout-mq3-r25.jsonl");
            let mq3_swap = codex_home
                .join("sessions")
                .join(".rollout-mq3-r25.jsonl.swap-66666666-6666-4666-8666-666666666666");
            let mq3_q = codex_home
                .join("sessions")
                .join(".rollout-mq3-r25.jsonl.quarantine-77777777-7777-4777-8777-777777777777");
            let mq3_keep = codex_home
                .join("sessions")
                .join(".rollout-mq3-r25.jsonl.recovered-conflict-codex-comp");
            let mq3_bak = codex_thread_comp_backup_path_unique(&codex_home, mq3_tid);
            fs::write(&mq3_bak, cont_orig_a).unwrap();
            let mq3_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&mq3_bak).unwrap();
            fs::write(&mq3_target, cont_orig_a).unwrap();
            let mq3_a_ino = crate::brain::archive::stat_dev_ino_no_follow(&mq3_target).unwrap();
            let reused_swap_c = b"REUSED_FALLBACK_SWAP_C_MUST_NEVER_REPLACE_A";
            fs::write(&mq3_swap, reused_swap_c).unwrap();
            let a_sha_3 = sha256::hex_bytes(cont_orig_a);
            for sp_str in [
                String::new(),
                mq3_swap.display().to_string(),
                mq3_q.display().to_string(),
            ] {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    mq3_tid,
                    Some(mq3_bak_ino),
                    &CodexCompWalRecord::Swap {
                        target_path: mq3_target.display().to_string(),
                        swap_path: sp_str,
                        staging_dev_ino: Some(mq3_a_ino),
                        replacement_sha256: a_sha_3.clone(),
                        expected_displaced_sha256: cont_b_sha.clone(),
                        expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                        backup_path: Some(mq3_bak.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let mq3_lock = acquire_codex_thread_writer_lock(&codex_home, mq3_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, mq3_tid, &mq3_lock).expect(
                "R25 §3.1: reused fallback .swap-* occupant C MUST be preserved and NEVER overwrite restored A!",
            );
            assert_eq!(
                fs::read(&mq3_target).unwrap(),
                cont_orig_a,
                "R25 §3.1: restored staged A MUST remain live at target!"
            );
            assert_eq!(fs::read(&mq3_keep).unwrap(), reused_swap_c);
            assert!(!mq3_swap.exists());
            assert!(!mq3_bak.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, mq3_tid).exists());
            drop(mq3_lock);
        }

        //    4am. R24 §4.2, §4.3, & §8.2 #4: Reject trailing whitespace/blank lines after
        //    `Committed`, reject leading blank line before bare `Committed`, and reject FIFO at
        //    WAL pathname immediately without blocking (`O_NONBLOCK` + regular check)!
        {
            let ws_tid = "codex-r24-committed-ws";
            let ws_target = codex_home.join("sessions").join("rollout-ws-r24.jsonl");
            let ws_bak = codex_thread_comp_backup_path_unique(&codex_home, ws_tid);
            fs::write(&ws_bak, cont_orig_a).unwrap();
            let ws_wal = codex_thread_comp_wal_path(&codex_home, ws_tid);
            let swap_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(ws_tid.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Swap {
                    target_path: ws_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(ws_bak.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let prefix = format!("{swap_line}\n");
            let pinned_commit = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(ws_tid.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Committed {
                    wal_sha256: Some(sha256::hex_bytes(prefix.as_bytes())),
                },
            })
            .unwrap();
            // (a) Extra blank line after Committed:
            fs::write(&ws_wal, format!("{prefix}{pinned_commit}\n\n")).unwrap();
            let err_nl = read_and_validate_codex_comp_wal(&codex_home, ws_tid, &ws_wal)
                .expect_err("R24 §4.2: trailing blank line after Committed MUST be rejected!");
            assert!(format!("{err_nl:#}").contains("trailing whitespace"));
            // (b) Trailing spaces after Committed:
            fs::write(&ws_wal, format!("{prefix}{pinned_commit}\n   ")).unwrap();
            let err_sp = read_and_validate_codex_comp_wal(&codex_home, ws_tid, &ws_wal)
                .expect_err("R24 §4.2: trailing spaces after Committed MUST be rejected!");
            assert!(format!("{err_sp:#}").contains("trailing whitespace"));
            // (c) Leading blank line before bare Committed:
            fs::write(&ws_wal, format!("\n{pinned_commit}\n")).unwrap();
            let err_lead = read_and_validate_codex_comp_wal(&codex_home, ws_tid, &ws_wal)
                .expect_err("R24 §4.2: leading blank line before bare Committed MUST be rejected!");
            assert!(format!("{err_lead:#}").contains("bare Committed"));
            // (c2) Same-line trailing spaces/tabs before `\n` on Committed (`R25` §4.2):
            fs::write(&ws_wal, format!("{prefix}{pinned_commit} \t\n")).unwrap();
            let err_same = read_and_validate_codex_comp_wal(&codex_home, ws_tid, &ws_wal)
                .expect_err(
                    "R25 §4.2: same-line trailing whitespace before LF on Committed MUST be rejected!",
                );
            assert!(format!("{err_same:#}").contains("leading/trailing whitespace"));
            // (c3) Same-line leading space before Committed (`R25` §4.2):
            fs::write(&ws_wal, format!("{prefix} {pinned_commit}\n")).unwrap();
            let err_ls = read_and_validate_codex_comp_wal(&codex_home, ws_tid, &ws_wal)
                .expect_err("R25 §4.2: leading space on Committed line MUST be rejected!");
            assert!(format!("{err_ls:#}").contains("leading/trailing whitespace"));
            let _ = fs::remove_file(&ws_wal);
            let _ = fs::remove_file(&ws_bak);

            // (d) FIFO at WAL path MUST fail immediately without blocking (`O_NONBLOCK` — R24 §4.3):
            let fifo_tid = "codex-r24-fifo-wal";
            let fifo_wal = codex_thread_comp_wal_path(&codex_home, fifo_tid);
            let fifo_c = std::ffi::CString::new(fifo_wal.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
            let fifo_err = read_and_validate_codex_comp_wal(&codex_home, fifo_tid, &fifo_wal)
                .expect_err("R24 §4.3: FIFO at WAL path MUST fail immediately without blocking!");
            assert!(format!("{fifo_err:#}").contains("non-regular"));
            let _ = fs::remove_file(&fifo_wal);
        }

        //    4an. R24 §8.2 #5 & #12: (a) Target replacement between Pass B and Pass C MUST abort
        //    retirement before appending `Committed` or deleting `.bak`; (b) Repeated interruption
        //    of mixed Round-17 + current-format recovery MUST converge cleanly on restart!
        {
            let pc_tid = "codex-r24-pass-b-to-c-drift";
            let pc_target = codex_home.join("sessions").join("rollout-pc-r24.jsonl");
            let pc_bak = codex_thread_comp_backup_path_unique(&codex_home, pc_tid);
            fs::write(&pc_bak, cont_orig_a).unwrap();
            let pc_bak_ino = crate::brain::archive::stat_dev_ino_no_follow(&pc_bak).unwrap();
            fs::write(&pc_target, cont_orig_a).unwrap();
            let pc_wal = codex_thread_comp_wal_path(&codex_home, pc_tid);
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                pc_tid,
                Some(pc_bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: pc_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: cont_b_sha.clone(),
                    expected_displaced_dev_ino: cont_b_stat.map(|(d, i, _, _, _)| (d, i)),
                    backup_path: Some(pc_bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let pc_err = retire_verified_codex_wal_and_backups_with_all_hooks(
                &codex_home,
                pc_tid,
                &pc_wal,
                Some(&|| {
                    // Mutate target between Pass B and Pass C!
                    let tmp = codex_home.join("sessions").join("pc-drift-tmp.jsonl");
                    fs::write(&tmp, b"DRIFTED_BETWEEN_PASS_B_AND_C").unwrap();
                    fs::rename(&tmp, &pc_target).unwrap();
                }),
                None,
                None,
            )
            .expect_err("R24 §8.2 #5: target mutation between Pass B and Pass C MUST fail!");
            assert!(
                format!("{pc_err:#}").contains("final postcondition failed"),
                "unexpected Pass B->C drift error: {pc_err:#}"
            );
            assert!(
                pc_bak.exists(),
                "R24 §8.2 #5: Pass C abort MUST preserve durable backup!"
            );
            assert!(
                !fs::read_to_string(&pc_wal).unwrap().contains("committed"),
                "R24 §8.2 #5: Pass C abort MUST NOT append Committed!"
            );
            // Restoring A allows clean retirement:
            fs::write(&pc_target, cont_orig_a).unwrap();
            let pc_lock = acquire_codex_thread_writer_lock(&codex_home, pc_tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, pc_tid, &pc_lock).unwrap();
            assert!(!pc_bak.exists());
            assert!(!pc_wal.exists());
            drop(pc_lock);

            // (b) Repeated interruption of mixed Round-17 (thread_id: None) + current-format
            // (`thread_id: Some`, real surviving `SecondaryDetach` sibling) starting with FAILED B
            // at `target` (`R25` §6 #12): Pass 1 interrupts mid-reconciliation, Pass 2 interrupts
            // during retirement, Pass 3 converges restoring A over B and cleaning `.rm-swapback-*`!
            let mx_tid = "codex-r24-mixed-r17-restart";
            let mx_target = codex_home.join("sessions").join("rollout-mx-r24.jsonl");
            let mx_rm = codex_home
                .join("sessions")
                .join(".rollout-mx-r24.jsonl.rm-swapback-r24");
            let mx_bak = codex_thread_comp_backup_path(&codex_home, mx_tid);
            fs::write(&mx_bak, cont_orig_a).unwrap();
            let mx_failed_b = b"FAILED_B_MIXED_R17_RESTART_R25";
            fs::write(&mx_target, mx_failed_b).unwrap();
            let mx_b_ino = crate::brain::archive::stat_dev_ino_no_follow(&mx_target).unwrap();
            let mx_b_sha = sha256::hex_bytes(mx_failed_b);
            // Surviving SecondaryDetach sibling holding detached copy of A:
            fs::write(&mx_rm, cont_orig_a).unwrap();
            let mx_rm_ino = crate::brain::archive::stat_dev_ino_no_follow(&mx_rm).unwrap();
            let mx_wal = codex_thread_comp_wal_path(&codex_home, mx_tid);
            let r17_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: None,
                backup_dev_ino: None,
                record: CodexCompWalRecord::Swap {
                    target_path: mx_target.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(cont_orig_a),
                    expected_displaced_sha256: mx_b_sha,
                    expected_displaced_dev_ino: Some(mx_b_ino),
                    backup_path: Some(mx_bak.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let cur_detach_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(mx_tid.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::SecondaryDetach {
                    target_path: mx_target.display().to_string(),
                    quarantine_path: mx_rm.display().to_string(),
                    expected_dev_ino: mx_rm_ino,
                    expected_sha256: sha256::hex_bytes(cont_orig_a),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            fs::write(&mx_wal, format!("{r17_line}\n{cur_detach_line}\n")).unwrap();
            let mx_lock = acquire_codex_thread_writer_lock(&codex_home, mx_tid).unwrap();
            let mx_rm_iso = codex_home
                .join("sessions")
                .join(".rollout-mx-r24.jsonl.rm-swapback-r24.iso");
            // Interruption 1: dir-fsync failure immediately after quarantining `SecondaryDetach`
            // `mx_rm` to `mx_rm_iso` (while failed `B` is still at `mx_target`!):
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let pass1 = reconcile_codex_compensation_wal_for_thread(&codex_home, mx_tid, &mx_lock);
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let err1 = pass1.expect_err(
                "R24/R25 §6 #12: first injected dir-fsync interruption MUST fail loudly!",
            );
            let err1_msg = format!("{err1:#}");
            assert!(
                err1_msg.contains("after quarantining")
                    && err1_msg.contains("fsync directory (injected"),
                "R26/R27 §6 #12: pass1 error must come from SecondaryDetach quarantine dir-fsync stage, got: {err1_msg}"
            );
            assert!(mx_wal.exists());
            assert!(
                !mx_rm.exists() && mx_rm_iso.exists(),
                "R27 §6 #12: Pass 1 quarantined mx_rm to mx_rm_iso before injected dir-fsync abort!"
            );
            assert_eq!(
                fs::read(&mx_target).unwrap(),
                mx_failed_b,
                "R27 §6 #12: Pass 1 aborted before Pass 2 replaced failed B at mx_target!"
            );
            // Interruption 2: second consecutive dir-fsync failure aborts strictly BEFORE
            // `unlinkat(mx_rm_iso)` (at `DetachSucceeded`/`PreUnlink` WAL sync — `R33` P0-04) and
            // strictly BEFORE Pass 2 mutates `mx_target`!
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let pass2 = reconcile_codex_compensation_wal_for_thread(&codex_home, mx_tid, &mx_lock);
            crate::brain::archive::TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let err2 = pass2.expect_err(
                "R24/R25 §6 #12: second injected dir-fsync interruption MUST fail loudly!",
            );
            assert!(
                format!("{err2:#}").contains("fsync directory (injected"),
                "R26/R27 §6 #12: pass2 error must come from injected dir-fsync stage, got: {err2:#}"
            );
            assert!(mx_wal.exists());
            assert!(
                !mx_rm.exists() && mx_rm_iso.exists(),
                "R33 P0-04: Pass 2 aborted at PreUnlink/DetachSucceeded WAL dir-fsync strictly before unlinking mx_rm_iso!"
            );
            assert_eq!(
                fs::read(&mx_target).unwrap(),
                mx_failed_b,
                "R27 §6 #12: Pass 2 aborted before Pass 2 backup restoration mutated mx_target!"
            );
            // Pass 3 resumes idempotently and finishes cleanly:
            reconcile_codex_compensation_wal_for_thread(&codex_home, mx_tid, &mx_lock).expect(
                "R24/R25 §6 #12: third pass after repeated interruptions of mixed Round-17 + current WAL MUST succeed!",
            );
            assert_eq!(fs::read(&mx_target).unwrap(), cont_orig_a);
            assert!(!mx_rm.exists() && !mx_rm_iso.exists(), "SecondaryDetach sibling and iso MUST be removed!");
            assert!(
                mx_bak.exists(),
                "R22 §2.2: unpinned legacy Round-17 backup without backup_dev_ino MUST be preserved untouched!"
            );
            assert!(!mx_wal.exists());
            drop(mx_lock);
        }

        let _ = fs::remove_dir_all(&dir);
        unsafe {
            match old_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match old_codex {
                Some(v) => std::env::set_var("CODEX_HOME", v),
                None => std::env::remove_var("CODEX_HOME"),
            }
            match old_sqlite {
                Some(v) => std::env::set_var("CODEX_SQLITE_HOME", v),
                None => std::env::remove_var("CODEX_SQLITE_HOME"),
            }
        }
    }

    #[test]
    fn codex_wal_validation_cross_platform_controls() {
        let dir = std::env::temp_dir().join(format!("constant-codex-xplat-{}", Uuid::new_v4()));
        let codex_home = dir.join(".codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();

        // Non-ASCII misaligned UTF-8 suffix never panics:
        let misaligned_stem = "rollout-あいうえおかきくけこさしX";
        assert!(!misaligned_stem.is_char_boundary(misaligned_stem.len() - 36));
        let misaligned_path = codex_home
            .join("sessions")
            .join(format!("{misaligned_stem}.jsonl"));
        assert!(extract_codex_rollout_filename_uuid(&misaligned_path.display().to_string()).is_none());

        // Legacy backup grammar refuses `x-<uuid>.bak` under thread `x`:
        let bak_x_uuid = codex_thread_comp_backup_path(
            &codex_home,
            "thread-x-11111111-2222-3333-4444-555555555555",
        );
        assert!(!is_valid_codex_comp_backup_path_for_thread(
            &bak_x_uuid,
            &codex_home,
            "thread-x",
            false
        ));
        assert!(is_valid_codex_comp_backup_path_for_thread(
            &bak_x_uuid,
            &codex_home,
            "thread-x",
            true
        ));

        // R23 §4: Cross-platform content-verified replacement (`expected_stat: None` +
        // `expected_preimage_sha256: Some(sha)`) MUST replace matching existing rollout `B`
        // (never misclassifying it as create-only!) and return `PreimageDrifted` on mismatch:
        let xtarget = codex_home.join("sessions").join("rollout-xplat.jsonl");
        let bytes_b = b"FAILED_ROLLOUT_B_XPLAT";
        let bytes_a = b"ORIGINAL_ROLLOUT_A_XPLAT";
        fs::write(&xtarget, bytes_b).unwrap();
        let sha_b = sha256::hex_bytes(bytes_b);
        let res_ok = crate::brain::archive::replace_atomic_checked_preimage_mode_with_swap_wal(
            &xtarget,
            bytes_a,
            0o600,
            None,
            Some(&sha_b),
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(
            res_ok,
            crate::brain::archive::CheckedReplaceResult::Replaced,
            "R23 §4: content-verified replacement with expected_stat: None MUST replace matching B!"
        );
        assert_eq!(fs::read(&xtarget).unwrap(), bytes_a);
        let res_drift = crate::brain::archive::replace_atomic_checked_preimage_mode_with_swap_wal(
            &xtarget,
            b"SHOULD_NOT_OVERWRITE",
            0o600,
            None,
            Some(&sha_b),
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(
            res_drift,
            crate::brain::archive::CheckedReplaceResult::PreimageDrifted,
            "R23 §4: content-verified replacement MUST return PreimageDrifted once target no longer matches B!"
        );
        assert_eq!(fs::read(&xtarget).unwrap(), bytes_a);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn r26_codex_completed_exchange_reused_swap_and_wal_nonblock_uid_controls() {
        let dir = std::env::temp_dir().join(format!("constant-codex-r26-{}", Uuid::new_v4()));
        let codex_home = dir.join(".codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();

        // 1. R26 §3.1: Real production Codex compensation exchange via
        //    `replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal` installs A, logs
        //    `ExchangeDisplacedVerified`, unlinks displaced B from `.swap-X`, then crashes BEFORE
        //    WAL retirement. Later an independent occupant C creates `.swap-X`. Recovery MUST
        //    preserve C at `.recovered-conflict-codex-comp`, keep A intact at target (NEVER
        //    promoting C over A!), and cleanly retire WAL & pinned `.bak`!
        {
            let tid = "codex-r26-completed-ex-reused";
            let target = codex_home.join("sessions").join("rollout-r26-ex.jsonl");
            let orig_a = b"ORIGINAL_A_CODEX_R26_EX";
            let failed_b = b"FAILED_B_CODEX_R26_EX";
            let indep_c = b"INDEPENDENT_C_OCCUPYING_VACATED_SWAP_R26";
            fs::write(&target, failed_b).unwrap();
            let (sha_b, stat_b) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            let b_ino = stat_b.map(|(d, i, _, _, _)| (d, i));
            let sha_a = sha256::hex_bytes(orig_a);
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let bak_ino = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            let mut recorded_swap: Option<PathBuf> = None;
            let res = crate::brain::archive::replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &target,
                orig_a,
                0o600,
                stat_b,
                Some(&sha_b),
                |stg_id, sp| {
                    if let Some(sp) = sp {
                        recorded_swap = Some(sp.to_path_buf());
                        append_codex_comp_wal_for_thread_with_backup_id(
                            &codex_home,
                            tid,
                            Some(bak_ino),
                            &CodexCompWalRecord::Swap {
                                target_path: target.display().to_string(),
                                swap_path: sp.display().to_string(),
                                staging_dev_ino: stg_id,
                                replacement_sha256: sha_a.clone(),
                                expected_displaced_sha256: sha_b.clone(),
                                expected_displaced_dev_ino: b_ino,
                                backup_path: Some(bak.display().to_string()),
                                paired_swap_path: None,
                            },
                        )?;
                    }
                    Ok(())
                },
                |stg_id, sp| {
                    append_codex_comp_wal_for_thread_with_backup_id(
                        &codex_home,
                        tid,
                        Some(bak_ino),
                        &CodexCompWalRecord::ExchangeDisplacedVerified {
                            target_path: target.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino: stg_id,
                        },
                    )
                },
            )
            .unwrap();
            assert_eq!(res, crate::brain::archive::CheckedReplaceResult::Replaced);
            let swap_p = recorded_swap.expect("exchange must record swap path");
            assert!(!swap_p.exists(), "verified displaced B must be unlinked");
            assert_eq!(fs::read(&target).unwrap(), orig_a);
            let wal_p = codex_thread_comp_wal_path(&codex_home, tid);
            assert!(
                fs::read_to_string(&wal_p)
                    .unwrap()
                    .contains("exchange_displaced_verified"),
                "R26 §3.1: ExchangeDisplacedVerified MUST be durably recorded in Codex WAL!"
            );

            // Crash before WAL retirement -> independent C now occupies vacated `swap_p`!
            fs::write(&swap_p, indep_c).unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock).expect(
                "R26 §3.1: recovery MUST preserve C as conflict, keep A at target, and retire WAL!",
            );
            assert_eq!(
                fs::read(&target).unwrap(),
                orig_a,
                "R26 §3.1: restored A at target MUST NOT be overwritten by reused swap occupant C!"
            );
            assert!(!swap_p.exists());
            let conflict_p = codex_home
                .join("sessions")
                .join(".rollout-r26-ex.jsonl.recovered-conflict-codex-comp");
            assert_eq!(
                fs::read(&conflict_p).unwrap(),
                indep_c,
                "R26 §3.1: independent occupant C MUST be preserved safely at conflict path!"
            );
            assert!(!bak.exists());
            assert!(!wal_p.exists());
            drop(lock);
        }

        // 2. R26 §3.8: Nonblocking FIFO rejection on `append_codex_comp_wal_for_thread_with_backup_id`
        //    AND `repair_pinned_codex_wal_in_place` + UID ownership-drift predicate!
        {
            use std::ffi::CString;
            assert!(codex_wal_uid_matches(501, 501));
            assert!(codex_wal_uid_matches(501, 0));
            assert!(!codex_wal_uid_matches(502, 501));

            let fifo_tid = "codex-r26-fifo-append";
            let fifo_wal = codex_thread_comp_wal_path(&codex_home, fifo_tid);
            let fifo_c = CString::new(fifo_wal.to_string_lossy().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
            let fifo_ino = crate::brain::archive::stat_dev_ino_no_follow(&fifo_wal).unwrap();

            // `append_codex_comp_wal_for_thread_with_backup_id` MUST fail immediately (`ENXIO` or
            // non-regular rejection) without blocking!
            let app_err = append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                fifo_tid,
                None,
                &CodexCompWalRecord::Committed { wal_sha256: None },
            )
            .expect_err("R26 §3.8: FIFO WAL append MUST fail immediately without blocking!");
            let app_msg = format!("{app_err:#}");
            assert!(
                app_msg.contains("non-regular")
                    || app_msg.contains("failed to open Codex per-thread compensation WAL"),
                "unexpected FIFO WAL append error: {app_msg}"
            );

            // `repair_pinned_codex_wal_in_place` MUST ALSO reject FIFO without blocking!
            let rep_err = repair_pinned_codex_wal_in_place(
                &codex_home,
                &fifo_wal,
                Some(fifo_ino),
                &sha256::hex_bytes(b""),
                b"",
            )
            .expect_err("R26 §3.8: FIFO WAL pinned tail repair MUST fail immediately without blocking!");
            let rep_msg = format!("{rep_err:#}");
            assert!(
                rep_msg.contains("R23/R26 §3.8")
                    || rep_msg.contains("failed to open pinned Codex WAL"),
                "unexpected FIFO WAL pinned repair error: {rep_msg}"
            );

            // R27 §4: Hard-linked WAL (`st_nlink == 2`) MUST be rejected by ordinary append too!
            let hl_tid = "codex-r27-hardlink-wal";
            let hl_wal = codex_thread_comp_wal_path(&codex_home, hl_tid);
            let hl_alias = codex_home.join("thread-writer-locks").join("hl-alias.jsonl");
            fs::write(&hl_wal, "").unwrap();
            fs::hard_link(&hl_wal, &hl_alias).unwrap();
            let hl_err = append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                hl_tid,
                None,
                &CodexCompWalRecord::Committed { wal_sha256: None },
            )
            .expect_err("R27 §4: hard-linked Codex WAL MUST be rejected by ordinary append!");
            assert!(
                format!("{hl_err:#}").contains("hard-linked"),
                "expected hard-linked WAL rejection diagnostic, got: {hl_err:#}"
            );
        }

        // 3. R27 §3.1 & §5 (Repeated recovery interruption + reused swap!):
        //    Compensation records staged A at `.swap-X` with failed B at `target`, then crashes
        //    BEFORE exchange. Recovery #1 finishes installing A via
        //    `swap_back_displaced_if_dest_owned_with_wal_and_disposition` (writing
        //    `ExchangeDisplacedVerified` before unlinking B), then aborts BEFORE WAL retirement!
        //    Independent C now occupies vacated `.swap-X`. Recovery #2 MUST preserve C at
        //    `.recovered-conflict-codex-comp`, keep restored A at `target` (NEVER swapping C over
        //    A!), and cleanly retire WAL & pinned `.bak`!
        {
            let tid = "codex-r27-repeated-recovery-reused-swap";
            let target = codex_home.join("sessions").join("rollout-r27-rep.jsonl");
            let swap_p = codex_home
                .join("sessions")
                .join(".rollout-r27-rep.jsonl.swap-r27-rep");
            let orig_a = b"ORIGINAL_A_CODEX_R27_REPEATED";
            let failed_b = b"FAILED_B_CODEX_R27_REPEATED";
            let indep_c = b"INDEPENDENT_C_AFTER_RECOVERY_EXCHANGE_R27";
            fs::write(&target, failed_b).unwrap();
            fs::write(&swap_p, orig_a).unwrap();
            let b_ino = crate::brain::archive::stat_dev_ino_no_follow(&target).unwrap();
            let a_stg_ino = crate::brain::archive::stat_dev_ino_no_follow(&swap_p).unwrap();
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let bak_ino = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: swap_p.display().to_string(),
                    staging_dev_ino: Some(a_stg_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(b_ino),
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();

            // Recovery #1: REAL `reconcile_codex_compensation_wal_for_thread` installs staged A
            // over B, logs `ExchangeDisplacedVerified` before unlinking B, then aborts right
            // BEFORE WAL retirement!
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(true);
            let rec1_err = reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect_err("R27 §3.1: simulated crash before WAL retirement MUST abort!");
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(false);
            assert!(
                format!("{rec1_err:#}").contains("R27 §3.1"),
                "unexpected Recovery #1 abort error: {rec1_err:#}"
            );
            assert_eq!(fs::read(&target).unwrap(), orig_a);
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&target),
                Some(a_stg_ino)
            );
            assert!(!swap_p.exists());
            let wal_p = codex_thread_comp_wal_path(&codex_home, tid);
            assert!(
                fs::read_to_string(&wal_p)
                    .unwrap()
                    .contains("exchange_displaced_verified"),
                "R27 §3.1: production recovery exchange MUST persist ExchangeDisplacedVerified!"
            );

            // Second interruption before WAL retirement -> independent C now occupies `.swap-X`!
            fs::write(&swap_p, indep_c).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock).expect(
                "R27 §3.1: second recovery MUST preserve C as conflict, keep A at target, and retire WAL!",
            );
            assert_eq!(
                fs::read(&target).unwrap(),
                orig_a,
                "R27 §3.1: second recovery MUST NEVER promote C over recovery-installed A!"
            );
            assert!(!swap_p.exists());
            let conflict_p = codex_home
                .join("sessions")
                .join(".rollout-r27-rep.jsonl.recovered-conflict-codex-comp");
            assert_eq!(fs::read(&conflict_p).unwrap(), indep_c);
            assert!(!bak.exists());
            assert!(!wal_p.exists());
            drop(lock);
        }

        // 4. R28 P0-01: Vacant-destination Codex recovery MUST persist `ExchangeDisplacedVerified`
        //    STRICTLY BEFORE vacating `.swap-X -> target` so crashing before WAL retirement +
        //    reusing `.swap-X` for `C` preserves `C` and keeps `A` intact at `target`!
        {
            let tid = "codex-r28-vacant-restore-reused-swap";
            let target = codex_home.join("sessions").join("rollout-r28-vac.jsonl");
            let swap_p = codex_home
                .join("sessions")
                .join(".rollout-r28-vac.jsonl.swap-r28-vac");
            let orig_a = b"ORIGINAL_A_CODEX_R28_VACANT";
            let failed_b = b"FAILED_B_CODEX_R28_VACANT";
            let indep_c = b"INDEPENDENT_C_AFTER_VACANT_RESTORE_R28";
            // `target` is ABSENT (failed B already disappeared); `.swap-X` holds staged A!
            fs::write(&swap_p, orig_a).unwrap();
            let a_stg_ino = crate::brain::archive::stat_dev_ino_no_follow(&swap_p).unwrap();
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let bak_ino = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: swap_p.display().to_string(),
                    staging_dev_ino: Some(a_stg_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(true);
            let err1 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect_err("R28 P0-01: Recovery #1 must abort before WAL retirement!");
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(false);
            assert!(format!("{err1:#}").contains("R27 §3.1"));
            assert_eq!(fs::read(&target).unwrap(), orig_a);
            assert!(!swap_p.exists());
            let wal_p = codex_thread_comp_wal_path(&codex_home, tid);
            assert!(
                fs::read_to_string(&wal_p)
                    .unwrap()
                    .contains("exchange_displaced_verified"),
                "R28 P0-01: vacant restore MUST persist ExchangeDisplacedVerified before vacating swap!"
            );
            // Independent C squats on vacated `.swap-X`:
            fs::write(&swap_p, indep_c).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect("R28 P0-01: Recovery #2 must preserve C, keep A at target, and retire WAL!");
            assert_eq!(fs::read(&target).unwrap(), orig_a);
            assert!(!swap_p.exists());
            let conflict_p = codex_home
                .join("sessions")
                .join(".rollout-r28-vac.jsonl.recovered-conflict-codex-comp");
            assert_eq!(fs::read(&conflict_p).unwrap(), indep_c);
            assert!(!bak.exists());
            assert!(!wal_p.exists());
            drop(lock);
        }

        // 5. R28 P0-02: Restored-staging hard-link alias removal (`A` hard-linked at BOTH `target`
        //    and `.swap-X`) MUST persist `ExchangeDisplacedVerified` strictly BEFORE unlinking
        //    `.swap-X`, so crashing + reusing `.swap-X` for `C` preserves `C` and keeps `A`!
        {
            let tid = "codex-r28-restored-alias-reused-swap";
            let target = codex_home.join("sessions").join("rollout-r28-hl.jsonl");
            let swap_p = codex_home
                .join("sessions")
                .join(".rollout-r28-hl.jsonl.swap-r28-hl");
            let orig_a = b"ORIGINAL_A_CODEX_R28_HARDLINK_ALIAS";
            let failed_b = b"FAILED_B_CODEX_R28_HARDLINK_ALIAS";
            let indep_c = b"INDEPENDENT_C_AFTER_HARDLINK_ALIAS_R28";
            fs::write(&target, orig_a).unwrap();
            fs::hard_link(&target, &swap_p).unwrap();
            let a_stg_ino = crate::brain::archive::stat_dev_ino_no_follow(&swap_p).unwrap();
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let bak_ino = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: swap_p.display().to_string(),
                    staging_dev_ino: Some(a_stg_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(true);
            let err1 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect_err("R28 P0-02: Recovery #1 must abort before WAL retirement!");
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(false);
            assert!(format!("{err1:#}").contains("R27 §3.1"));
            assert_eq!(fs::read(&target).unwrap(), orig_a);
            assert!(!swap_p.exists());
            let wal_p = codex_thread_comp_wal_path(&codex_home, tid);
            assert!(
                fs::read_to_string(&wal_p)
                    .unwrap()
                    .contains("exchange_displaced_verified"),
                "R28 P0-02: restored hard-link alias unlink MUST persist ExchangeDisplacedVerified!"
            );
            fs::write(&swap_p, indep_c).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect("R28 P0-02: Recovery #2 must preserve C, keep A at target, and retire WAL!");
            assert_eq!(fs::read(&target).unwrap(), orig_a);
            assert!(!swap_p.exists());
            let conflict_p = codex_home
                .join("sessions")
                .join(".rollout-r28-hl.jsonl.recovered-conflict-codex-comp");
            assert_eq!(fs::read(&conflict_p).unwrap(), indep_c);
            assert!(!bak.exists());
            assert!(!wal_p.exists());
            drop(lock);
        }

        // 6. R28 P1-06: Exact 3-tuple `(target_path, swap_path, staging_dev_ino)` disposition
        //    matching — an `ExchangeDisplacedVerified` for a DIFFERENT `swap_path` (even with the
        //    same `target_path` & reused `staging_dev_ino`!) MUST NOT suppress genuine exchange
        //    swap-back of a displaced 3rd-party writer `C` at the current attempt's `swap_path`!
        {
            let tid = "codex-r28-exact-tuple-disposition";
            let target = codex_home.join("sessions").join("rollout-r28-tup.jsonl");
            let old_swap = codex_home
                .join("sessions")
                .join(".rollout-r28-tup.jsonl.swap-r28-old");
            let cur_swap = codex_home
                .join("sessions")
                .join(".rollout-r28-tup.jsonl.swap-r28-cur");
            let orig_a = b"ORIGINAL_A_CODEX_R28_TUPLE";
            let failed_b = b"FAILED_B_CODEX_R28_TUPLE";
            let disp_c = b"DISPLACED_3RD_PARTY_C_R28_TUPLE";
            // Current attempt exchanged staged A into `target` and displaced 3rd-party C into `cur_swap`!
            fs::write(&target, orig_a).unwrap();
            fs::write(&cur_swap, disp_c).unwrap();
            let a_ino = crate::brain::archive::stat_dev_ino_no_follow(&target).unwrap();
            let c_ino = crate::brain::archive::stat_dev_ino_no_follow(&cur_swap).unwrap();
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let bak_ino = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            // Prior unrelated record had `ExchangeDisplacedVerified` for `old_swap` with same `(target, a_ino)`:
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::ExchangeDisplacedVerified {
                    target_path: target.display().to_string(),
                    swap_path: old_swap.display().to_string(),
                    staging_dev_ino: Some(a_ino),
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: cur_swap.display().to_string(),
                    staging_dev_ino: Some(a_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(c_ino),
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::ExchangeDisplacedObserved {
                    target_path: target.display().to_string(),
                    swap_path: cur_swap.display().to_string(),
                    staging_dev_ino: Some(a_ino),
                    displaced_dev_ino: c_ino,
                    preimage_verified: true,
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect("R28 P1-06: genuine displaced C on cur_swap must be restored over A!");
            assert_eq!(
                fs::read(&target).unwrap(),
                disp_c,
                "R28 P1-06: unrelated old_swap disposition MUST NOT block restoring genuine displaced C at cur_swap!"
            );
            assert!(!cur_swap.exists());
            drop(lock);
        }

        // 7. R29 Control #9b (P1-F): Explicit `paired_swap_path` fallback attempt binding —
        //    an earlier fallback `.quarantine-OLD` with `paired_swap_path: Some(".swap-OLD")` and
        //    reused `(target_path, staging_dev_ino)` MUST NOT misclassify a later distinct attempt
        //    `.swap-NEW` as non-exchange (restoring genuine displaced `C` to `target`), WHILE a
        //    later occupant `C` sitting at the paired `.swap-OLD` IS still preserved as a conflict!
        {
            // (a) Positive control: unrelated later `.swap-NEW` restores genuine displaced C over A!
            let tid = "codex-r29-paired-fb-reuse-pos";
            let target = codex_home.join("sessions").join("rollout-r29-p1f.jsonl");
            let old_swap = codex_home
                .join("sessions")
                .join(".rollout-r29-p1f.jsonl.swap-old-fb");
            let old_quar = codex_home.join("sessions").join(format!(
                ".rollout-r29-p1f.jsonl.quarantine-{}",
                uuid::Uuid::new_v4()
            ));
            let new_swap = codex_home
                .join("sessions")
                .join(".rollout-r29-p1f.jsonl.swap-new-exch");
            let orig_a = b"ORIGINAL_A_CODEX_R29_P1F";
            let failed_b = b"FAILED_B_CODEX_R29_P1F";
            let disp_c = b"DISPLACED_C_CODEX_R29_P1F";
            fs::write(&target, orig_a).unwrap();
            fs::write(&new_swap, disp_c).unwrap();
            let reused_ino = crate::brain::archive::stat_dev_ino_no_follow(&target).unwrap();
            let disp_c_ino = crate::brain::archive::stat_dev_ino_no_follow(&new_swap).unwrap();
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let bak_ino = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: old_quar.display().to_string(),
                    staging_dev_ino: Some(reused_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: Some(old_swap.display().to_string()),
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: new_swap.display().to_string(),
                    staging_dev_ino: Some(reused_ino),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(disp_c_ino),
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_ino),
                &CodexCompWalRecord::ExchangeDisplacedObserved {
                    target_path: target.display().to_string(),
                    swap_path: new_swap.display().to_string(),
                    staging_dev_ino: Some(reused_ino),
                    displaced_dev_ino: disp_c_ino,
                    preimage_verified: true,
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect("R29 P1-F: genuine displaced C on new_swap must be restored over A!");
            assert_eq!(
                fs::read(&target).unwrap(),
                disp_c,
                "R29 P1-F: earlier paired fallback on old_swap MUST NOT poison distinct new_swap!"
            );
            assert!(!new_swap.exists());
            drop(lock);

            // (b) Negative control: occupant C sitting at the PAIRED `old_swap` IS preserved as
            //     conflict while restored `A` stays untouched at `target`!
            let tid2 = "codex-r29-paired-fb-reuse-neg";
            let target2 = codex_home.join("sessions").join("rollout-r29-p1f-neg.jsonl");
            let old_swap2 = codex_home
                .join("sessions")
                .join(".rollout-r29-p1f-neg.jsonl.swap-old-fb");
            let old_quar2 = codex_home.join("sessions").join(format!(
                ".rollout-r29-p1f-neg.jsonl.quarantine-{}",
                uuid::Uuid::new_v4()
            ));
            fs::write(&target2, orig_a).unwrap();
            fs::write(&old_swap2, disp_c).unwrap();
            let reused_ino2 = crate::brain::archive::stat_dev_ino_no_follow(&target2).unwrap();
            let bak2 = codex_thread_comp_backup_path_unique(&codex_home, tid2);
            let bak_ino2 = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak2,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid2,
                Some(bak_ino2),
                &CodexCompWalRecord::Swap {
                    target_path: target2.display().to_string(),
                    swap_path: old_swap2.display().to_string(),
                    staging_dev_ino: Some(reused_ino2),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak2.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid2,
                Some(bak_ino2),
                &CodexCompWalRecord::Swap {
                    target_path: target2.display().to_string(),
                    swap_path: old_quar2.display().to_string(),
                    staging_dev_ino: Some(reused_ino2),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak2.display().to_string()),
                    paired_swap_path: Some(old_swap2.display().to_string()),
                },
            )
            .unwrap();
            let lock2 = acquire_codex_thread_writer_lock(&codex_home, tid2).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid2, &lock2)
                .expect("R29 P1-F: paired old_swap must be classified non-exchange & preserved!");
            assert_eq!(
                fs::read(&target2).unwrap(),
                orig_a,
                "R29 P1-F: occupant at paired old_swap MUST NOT overwrite restored A!"
            );
            assert!(!old_swap2.exists());
            let conflict_p2 = codex_home
                .join("sessions")
                .join(".rollout-r29-p1f-neg.jsonl.recovered-conflict-codex-comp");
            assert_eq!(fs::read(&conflict_p2).unwrap(), disp_c);
            drop(lock2);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r31_codex_wal_quarantine_detach_failed_and_ambiguous_controls() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r31-codex-p0b-{}-{nanos}",
            std::process::id()
        ));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();

        // 1. Confirmed failed detach (`QuarantineDetachOutcome { detached: false }`) with
        //    independent occupant `OCC` at `q_path` and VACANT rollout target:
        //    Recovery MUST NOT promote `OCC` into the vacant target AND MUST retire the WAL cleanly!
        {
            let tid = "019a0000-0000-7000-8000-000000000311";
            let target = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid}.jsonl"));
            let q_path = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid}.rm-r31-failed"));
            let occ = b"INDEPENDENT_OCCUPANT_CODEX_WAL_R31_P0B";
            fs::write(&q_path, occ).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target.display().to_string(),
                    quarantine_path: q_path.display().to_string(),
                    expected_dev_ino: (888_111, 888_222),
                    expected_sha256: sha256::hex_bytes(b"FAILED_ROLLOUT_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target.display().to_string(),
                    quarantine_path: q_path.display().to_string(),
                    expected_dev_ino: (888_111, 888_222),
                    state: crate::brain::archive::QuarantineDetachState::Failed,
                    detached_dev_ino: None,
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect("R31 P0-B: confirmed failed Codex quarantine detach must recover cleanly!");
            assert!(
                !target.exists(),
                "R31 P0-B: confirmed failed detach MUST NOT promote unrelated occupant into rollout target!"
            );
            assert_eq!(fs::read(&q_path).unwrap(), occ);
            assert!(
                !codex_thread_comp_wal_path(&codex_home, tid).exists(),
                "R31 P0-B: WAL should retire once target is clean and our inode is absent!"
            );
            drop(lock);
        }

        // 2. Ambiguous crash (ONLY `QuarantineUnlink`, NO `QuarantineDetachOutcome`) with
        //    unmatched-inode `OCC` at `q_path` and VACANT target:
        //    Recovery MUST preserve `OCC` untouched without promoting it into `target`!
        {
            let tid = "019a0000-0000-7000-8000-000000000312";
            let target = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid}.jsonl"));
            let q_path = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid}.rm-r31-amb"));
            let occ = b"AMBIGUOUS_OCCUPANT_CODEX_WAL_R31_P0B";
            fs::write(&q_path, occ).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target.display().to_string(),
                    quarantine_path: q_path.display().to_string(),
                    expected_dev_ino: (888_333, 888_444),
                    expected_sha256: sha256::hex_bytes(b"FAILED_ROLLOUT_B_AMB"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            let err_amb = reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect_err(
                    "R32 P0-04: ambiguous Codex quarantine with unknown occupant MUST fail closed preserving WAL!",
                );
            assert!(
                format!("{err_amb:#}").contains("R32 P0-04"),
                "expected R32 P0-04 fail-closed error, got: {err_amb:#}"
            );
            assert!(
                !target.exists(),
                "R31 P0-B / R32 P0-04: ambiguous unmatched occupant MUST NOT be promoted into vacant rollout target!"
            );
            assert_eq!(fs::read(&q_path).unwrap(), occ);
            assert!(
                codex_thread_comp_wal_path(&codex_home, tid).exists(),
                "R32 P0-04: ambiguous unknown occupant MUST retain Codex WAL instead of silently retiring!"
            );
            drop(lock);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r32_codex_wal_reoccupation_dual_iso_validation_and_cap_controls() {
        use std::os::unix::fs::PermissionsExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r32-codex-{}-{nanos}",
            std::process::id()
        ));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();

        // 1. R32 P0-01: Confirmed `Detached { detached_dev_ino: stale_b_id }` with unrelated
        //    re-occupant `X` at `.rm-*` and vacant target MUST NOT promote `X` AND MUST retire WAL!
        {
            let tid = "019a0000-0000-7000-8000-000000000321";
            let target = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid}.jsonl"));
            let q_path = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid}.rm-r32-reocc"));
            let x_bytes = b"UNRELATED_X_CODEX_REOCC_R32";
            fs::write(&q_path, x_bytes).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target.display().to_string(),
                    quarantine_path: q_path.display().to_string(),
                    expected_dev_ino: (888_401, 888_402),
                    expected_sha256: sha256::hex_bytes(b"FAILED_ROLLOUT_B_321"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target.display().to_string(),
                    quarantine_path: q_path.display().to_string(),
                    expected_dev_ino: (888_401, 888_402),
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some((888_401, 888_402)),
                },
            )
            .unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                .expect("R32 P0-01: Codex WAL with reoccupied .rm-* must recover without wedging!");
            assert!(!target.exists(), "R32 P0-01: X MUST NOT be promoted into rollout target!");
            assert_eq!(fs::read(&q_path).unwrap(), x_bytes);
            assert!(
                !codex_thread_comp_wal_path(&codex_home, tid).exists(),
                "R32 P0-01: WAL must retire when our inode is absent!"
            );
            drop(lock);
        }

        // 2. R32 P1-01: (a) Unrelated `.rm-*.iso` after `Failed` MUST NOT wedge WAL retirement;
        //    (b) Dual distinct `.rm-*` (unrelated `X`) + `.rm-*.iso` (frozen `0o400` verified `B`)
        //    MUST unlink `.rm-*.iso`, leave `X` untouched, and retire the WAL cleanly!
        {
            let tid_a = "019a0000-0000-7000-8000-000000000322";
            let target_a = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_a}.jsonl"));
            let q_a = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_a}.rm-r32-failed-iso"));
            let iso_a = crate::brain::archive::iso_sibling_path_for(&q_a).unwrap();
            let x_iso = b"UNRELATED_ISO_AFTER_FAILED_DETACH_R32";
            fs::write(&iso_a, x_iso).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_a,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_a.display().to_string(),
                    quarantine_path: q_a.display().to_string(),
                    expected_dev_ino: (888_501, 888_502),
                    expected_sha256: sha256::hex_bytes(b"FAILED_ROLLOUT_322"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_a,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_a.display().to_string(),
                    quarantine_path: q_a.display().to_string(),
                    expected_dev_ino: (888_501, 888_502),
                    state: crate::brain::archive::QuarantineDetachState::Failed,
                    detached_dev_ino: None,
                },
            )
            .unwrap();
            let lock_a = acquire_codex_thread_writer_lock(&codex_home, tid_a).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_a, &lock_a)
                .expect("R32 P1-01: unrelated .iso after Failed detach must NOT wedge retirement!");
            assert!(!codex_thread_comp_wal_path(&codex_home, tid_a).exists());
            assert_eq!(fs::read(&iso_a).unwrap(), x_iso);
            drop(lock_a);

            let tid_b = "019a0000-0000-7000-8000-000000000323";
            let target_b = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_b}.jsonl"));
            let q_b = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_b}.rm-r32-dual"));
            let iso_b = crate::brain::archive::iso_sibling_path_for(&q_b).unwrap();
            let b_bytes = b"VERIFIED_FROZEN_B_CODEX_DUAL_R32";
            let x_rm = b"UNRELATED_X_AT_RM_CODEX_DUAL_R32";
            fs::write(&iso_b, b_bytes).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&iso_b).unwrap();
            fs::set_permissions(&iso_b, fs::Permissions::from_mode(0o400)).unwrap();
            fs::write(&q_b, x_rm).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_b,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_b.display().to_string(),
                    quarantine_path: q_b.display().to_string(),
                    expected_dev_ino: b_id,
                    expected_sha256: sha256::hex_bytes(b_bytes),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_b,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_b.display().to_string(),
                    quarantine_path: q_b.display().to_string(),
                    expected_dev_ino: b_id,
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some(b_id),
                },
            )
            .unwrap();
            let lock_b = acquire_codex_thread_writer_lock(&codex_home, tid_b).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_b, &lock_b)
                .expect("R32 P1-01: dual .rm-* + .rm-*.iso Codex WAL must recover cleanly!");
            assert!(!iso_b.exists(), "verified B at .rm-*.iso must be unlinked");
            assert!(!target_b.exists());
            assert_eq!(fs::read(&q_b).unwrap(), x_rm);
            assert!(!codex_thread_comp_wal_path(&codex_home, tid_b).exists());
            drop(lock_b);
        }

        // 3. R32 P1-02: Orphan outcome, contradictory `Failed -> Detached`, and cross-parent
        //    `quarantine_path` in Codex WAL MUST ALL fail closed!
        {
            // (a) Orphan QuarantineDetachOutcome:
            let tid_o = "019a0000-0000-7000-8000-000000000324";
            let target_o = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_o}.jsonl"));
            let q_o = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_o}.rm-r32-orphan"));
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_o,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_o.display().to_string(),
                    quarantine_path: q_o.display().to_string(),
                    expected_dev_ino: (888_601, 888_602),
                    state: crate::brain::archive::QuarantineDetachState::Failed,
                    detached_dev_ino: None,
                },
            )
            .unwrap();
            let lock_o = acquire_codex_thread_writer_lock(&codex_home, tid_o).unwrap();
            let err_o = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_o, &lock_o)
                .expect_err("R32 P1-02: orphan Codex QuarantineDetachOutcome must fail closed!");
            assert!(
                format!("{err_o:#}").contains("R32 P1-02"),
                "expected R32 P1-02 orphan error, got: {err_o:#}"
            );
            drop(lock_o);

            // (b) Contradictory Failed -> Detached:
            let tid_c = "019a0000-0000-7000-8000-000000000325";
            let target_c = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_c}.jsonl"));
            let q_c = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_c}.rm-r32-contra"));
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_c,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_c.display().to_string(),
                    quarantine_path: q_c.display().to_string(),
                    expected_dev_ino: (888_701, 888_702),
                    expected_sha256: sha256::hex_bytes(b"CONTRA_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_c,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_c.display().to_string(),
                    quarantine_path: q_c.display().to_string(),
                    expected_dev_ino: (888_701, 888_702),
                    state: crate::brain::archive::QuarantineDetachState::Failed,
                    detached_dev_ino: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_c,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_c.display().to_string(),
                    quarantine_path: q_c.display().to_string(),
                    expected_dev_ino: (888_701, 888_702),
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some((888_701, 888_702)),
                },
            )
            .unwrap();
            let lock_c = acquire_codex_thread_writer_lock(&codex_home, tid_c).unwrap();
            let err_c = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_c, &lock_c)
                .expect_err("R32 P1-02: contradictory Failed -> Detached must fail closed!");
            assert!(
                format!("{err_c:#}").contains("R32 P1-02"),
                "expected R32 P1-02 transition error, got: {err_c:#}"
            );
            drop(lock_c);

            // (c) Cross-parent quarantine_path:
            let tid_x = "019a0000-0000-7000-8000-000000000326";
            let other_dir = codex_home.join("sessions").join("nested");
            fs::create_dir_all(&other_dir).unwrap();
            let target_x = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_x}.jsonl"));
            let q_x = other_dir.join(format!(".rollout-{tid_x}.rm-r32-xp"));
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_x,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_x.display().to_string(),
                    quarantine_path: q_x.display().to_string(),
                    expected_dev_ino: (888_801, 888_802),
                    expected_sha256: sha256::hex_bytes(b"XP_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let lock_x = acquire_codex_thread_writer_lock(&codex_home, tid_x).unwrap();
            let err_x = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_x, &lock_x)
                .expect_err("R32 P1-02: cross-parent Codex quarantine_path must fail closed!");
            assert!(
                format!("{err_x:#}").contains("R32 P1-02"),
                "expected R32 P1-02 cross-parent error, got: {err_x:#}"
            );
            drop(lock_x);
        }

        // 4. R32 §6: `append_codex_comp_wal_for_thread_with_backup_id` MUST enforce the 16 MiB
        //    (`MAX_CODEX_COMP_WAL_BYTES`) cap before writing!
        {
            let tid_cap = "019a0000-0000-7000-8000-000000000327";
            let wal_p = codex_thread_comp_wal_path(&codex_home, tid_cap);
            fs::create_dir_all(wal_p.parent().unwrap()).unwrap();
            let f = fs::File::create(&wal_p).unwrap();
            f.set_len(MAX_CODEX_COMP_WAL_BYTES as u64).unwrap();
            drop(f);
            let target_cap = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_cap}.jsonl"));
            let err_cap = append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_cap,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_cap.display().to_string(),
                    quarantine_path: String::new(),
                    expected_dev_ino: (1, 2),
                    expected_sha256: sha256::hex_bytes(b"CAP"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .expect_err("R32 §6: WAL append beyond 16 MiB cap MUST fail loudly!");
            assert!(
                format!("{err_cap:#}").contains("hard recovery limit"),
                "expected hard recovery limit diagnostic, got: {err_cap:#}"
            );
            assert_eq!(
                fs::metadata(&wal_p).unwrap().len(),
                MAX_CODEX_COMP_WAL_BYTES as u64,
                "R32 §6: refused WAL append must NOT grow WAL past 16 MiB!"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r33_codex_wal_exchange_replay_pass0_legacy_r31_and_near_limit_controls() {
        use std::os::unix::fs::MetadataExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r33-codex-{}-{nanos}",
            std::process::id()
        ));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();

        // 1. R32 P0-01 END-TO-END: Live Codex `replace_atomic_checked_preimage_mode_with_full_wal`
        //    with `X` replacing `.swap-*` immediately after `RENAME_SWAP`, followed by FULL
        //    `reconcile_codex_compensation_wal_for_thread` (BOTH full live refusal AND crash-after-
        //    `ExchangeDisplacedObserved` only!): `X` MUST NEVER be swapped over restored `A`!
        {
            let tid = "019a0000-0000-7000-8000-000000000331";
            let target = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid}.jsonl"));
            let orig_a = b"{\"role\":\"user\",\"content\":\"ORIG_A_CODEX_R33\"}\n";
            let failed_b = b"{\"role\":\"user\",\"content\":\"FAILED_B_CODEX_R33\"}\n";
            let indep_x = b"{\"role\":\"user\",\"content\":\"INDEP_X_SWAP_CODEX_R33\"}\n";
            fs::write(&target, failed_b).unwrap();
            let (b_sha, b_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                &target,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )
            .unwrap();
            let b_id = b_stat.map(|(d, i, _, _, _)| (d, i));
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            fs::create_dir_all(bak.parent().unwrap()).unwrap();
            let bak_id = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            let hook_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired_cb = hook_fired.clone();
            let sess_dir_cb = codex_home.join("sessions");
            crate::brain::archive::TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    hook_fired_cb.set(true);
                    let tmp_x = sess_dir_cb.join(".r33-codex-p001-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let live_res = crate::brain::archive::replace_atomic_checked_preimage_mode_with_full_wal(
                &target,
                orig_a,
                0o600,
                b_stat,
                Some(b_sha.as_str()),
                |st_id, sp| {
                    if let Some(sp) = sp {
                        append_codex_comp_wal_for_thread_with_backup_id(
                            &codex_home,
                            tid,
                            Some(bak_id),
                            &CodexCompWalRecord::Swap {
                                target_path: target.display().to_string(),
                                swap_path: sp.display().to_string(),
                                staging_dev_ino: st_id,
                                replacement_sha256: sha256::hex_bytes(orig_a),
                                expected_displaced_sha256: b_sha.clone(),
                                expected_displaced_dev_ino: b_id,
                                backup_path: Some(bak.display().to_string()),
                                paired_swap_path: None,
                            },
                        )?;
                    }
                    Ok(())
                },
                |st_id, sp, obs_id| {
                    append_codex_comp_wal_for_thread_with_backup_id(
                        &codex_home,
                        tid,
                        Some(bak_id),
                        &CodexCompWalRecord::ExchangeDisplacedObserved {
                            target_path: target.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino: st_id,
                            displaced_dev_ino: obs_id,
                            preimage_verified: true,
                        },
                    )
                },
                |st_id, sp| {
                    append_codex_comp_wal_for_thread_with_backup_id(
                        &codex_home,
                        tid,
                        Some(bak_id),
                        &CodexCompWalRecord::ExchangeDisplacedVerified {
                            target_path: target.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino: st_id,
                        },
                    )
                },
            );
            crate::brain::archive::TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            if hook_fired.get() {
                live_res.expect_err("R32 P0-01: live Codex exchange must reject replaced swap!");
                assert_eq!(fs::read(&target).unwrap(), orig_a);
                let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
                reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                    .expect("R32 P0-01: Codex recovery after refused exchange must succeed!");
                assert_eq!(
                    fs::read(&target).unwrap(),
                    orig_a,
                    "R32 P0-01: Codex recovery MUST keep restored A (NEVER swap X into target!)"
                );
                let conflict_p = fs::read_dir(codex_home.join("sessions"))
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .find(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.contains(".recovered-conflict-codex-comp"))
                    })
                    .expect("R32 P0-01: preserved conflict sibling for X MUST exist!");
                assert_eq!(fs::read(&conflict_p).unwrap(), indep_x);
                assert!(!codex_thread_comp_wal_path(&codex_home, tid).exists());
                assert!(!bak.exists());
                drop(lock);
            }

            // (b) Crash-after-`ExchangeDisplacedObserved` ONLY (NO `ExchangeDisplacedVerified` line):
            let tid_obs = "019a0000-0000-7000-8000-000000000332";
            let target_obs = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-01-{tid_obs}.jsonl"));
            let swap_obs = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_obs}.swap-obs1"));
            let bak_obs = codex_thread_comp_backup_path_unique(&codex_home, tid_obs);
            fs::write(&target_obs, orig_a).unwrap();
            let a_id_obs = crate::brain::archive::stat_dev_ino_no_follow(&target_obs).unwrap();
            fs::write(&swap_obs, indep_x).unwrap();
            let bak_id_obs =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_obs,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_obs,
                Some(bak_id_obs),
                &CodexCompWalRecord::Swap {
                    target_path: target_obs.display().to_string(),
                    swap_path: swap_obs.display().to_string(),
                    staging_dev_ino: Some(a_id_obs),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some((901_001, 901_002)),
                    backup_path: Some(bak_obs.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_obs,
                Some(bak_id_obs),
                &CodexCompWalRecord::ExchangeDisplacedObserved {
                    target_path: target_obs.display().to_string(),
                    swap_path: swap_obs.display().to_string(),
                    staging_dev_ino: Some(a_id_obs),
                    displaced_dev_ino: (901_001, 901_002),
                    preimage_verified: true,
                },
            )
            .unwrap();
            let lock_obs = acquire_codex_thread_writer_lock(&codex_home, tid_obs).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_obs, &lock_obs).unwrap();
            assert_eq!(
                fs::read(&target_obs).unwrap(),
                orig_a,
                "R32 P0-01(b): ExchangeDisplacedObserved alone MUST refuse swapping X over A!"
            );
            assert!(!swap_obs.exists());
            assert!(!codex_thread_comp_wal_path(&codex_home, tid_obs).exists());
            drop(lock_obs);
        }

        // 2. R32 P0-06 END-TO-END: Mixed Codex WAL with `Swap` (target holds independent `C`,
        //    unused staging `sp` holds `A`) FOLLOWED BY `QuarantineUnlink` where `(sp, q)` survive
        //    as a 2-link hard-link pair from a partial `linkat` fallback! Pass 0a MUST drop `q`
        //    (`st_nlink: 2 -> 1`) BEFORE Pass 1b unlinks `sp` and retires the WAL cleanly!
        {
            let tid_p6 = "019a0000-0000-7000-8000-000000000333";
            let target_p6 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_p6}.jsonl"));
            let sp_p6 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_p6}.swap-unused-a"));
            let q_p6 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_p6}.rm-partial-link"));
            let orig_a = b"{\"role\":\"user\",\"content\":\"UNUSED_STAGED_A_P006\"}\n";
            let failed_b = b"{\"role\":\"user\",\"content\":\"FAILED_B_P006\"}\n";
            let indep_c = b"{\"role\":\"user\",\"content\":\"LIVE_INDEPENDENT_C_P006\"}\n";
            fs::write(&target_p6, indep_c).unwrap();
            fs::write(&sp_p6, orig_a).unwrap();
            fs::hard_link(&sp_p6, &q_p6).unwrap();
            let a_id = crate::brain::archive::stat_dev_ino_no_follow(&sp_p6).unwrap();
            assert_eq!(fs::symlink_metadata(&sp_p6).unwrap().nlink(), 2);

            // Earlier `Swap` record precedes later `QuarantineUnlink` record (exact R32 P0-06 order!):
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_p6,
                None,
                &CodexCompWalRecord::Swap {
                    target_path: target_p6.display().to_string(),
                    swap_path: sp_p6.display().to_string(),
                    staging_dev_ino: Some(a_id),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some((902_001, 902_002)),
                    backup_path: None,
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_p6,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: sp_p6.display().to_string(),
                    quarantine_path: q_p6.display().to_string(),
                    expected_dev_ino: a_id,
                    expected_sha256: sha256::hex_bytes(orig_a),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let lock_p6 = acquire_codex_thread_writer_lock(&codex_home, tid_p6).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_p6, &lock_p6)
                .expect("R32 P0-06: Pass 0a must drop 2-link quarantine alias BEFORE Pass 1b Swap!");
            assert!(!q_p6.exists(), "R32 P0-06: 2-link quarantine alias q must be removed!");
            assert!(!sp_p6.exists(), "R32 P0-06: unused staging sp must be removed!");
            assert_eq!(fs::read(&target_p6).unwrap(), indep_c);
            assert!(!codex_thread_comp_wal_path(&codex_home, tid_p6).exists());
            drop(lock_p6);
        }

        // 3. R32 P1-01: Reversed dual occupancy (Row 2: `.rm-*` = owned B, `.rm-*.iso` = foreign X;
        //    Row 3: `.rm-*` absent, `.rm-*.iso` = foreign X; Row 4: shared unrelated inode X at both)
        //    through FULL `reconcile_codex_compensation_wal_for_thread`!
        {
            let tid_d = "019a0000-0000-7000-8000-000000000334";
            let target_d = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_d}.jsonl"));
            // Row 2: `.rm-*` = owned B, `.rm-*.iso` = foreign X2
            let q2 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_d}.rm-row2"));
            let iso2 = crate::brain::archive::iso_sibling_path_for(&q2).unwrap();
            let b2 = b"CODEX_ROW2_OWNED_B";
            let x2 = b"CODEX_ROW2_FOREIGN_X";
            fs::write(&q2, b2).unwrap();
            let b2_id = crate::brain::archive::stat_dev_ino_no_follow(&q2).unwrap();
            fs::write(&iso2, x2).unwrap();
            // Row 3: `.rm-*` absent, `.rm-*.iso` = foreign X3
            let q3 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_d}.rm-row3"));
            let iso3 = crate::brain::archive::iso_sibling_path_for(&q3).unwrap();
            fs::write(&iso3, b"CODEX_ROW3_FOREIGN_X").unwrap();
            // Row 4: `.rm-*` & `.rm-*.iso` = shared unrelated inode X4 (`nlink == 2`)
            let q4 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_d}.rm-row4"));
            let iso4 = crate::brain::archive::iso_sibling_path_for(&q4).unwrap();
            fs::write(&q4, b"CODEX_ROW4_SHARED_X").unwrap();
            fs::hard_link(&q4, &iso4).unwrap();

            for (qp, exp_id, exp_sha, det_id) in [
                (&q2, b2_id, sha256::hex_bytes(b2), b2_id),
                (&q3, (903_001, 903_002), sha256::hex_bytes(b"R3_OLD"), (903_001, 903_002)),
                (&q4, (903_003, 903_004), sha256::hex_bytes(b"R4_OLD"), (903_003, 903_004)),
            ] {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_d,
                    None,
                    &CodexCompWalRecord::QuarantineUnlink {
                        target_path: target_d.display().to_string(),
                        quarantine_path: qp.display().to_string(),
                        expected_dev_ino: exp_id,
                        expected_sha256: exp_sha,
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                )
                .unwrap();
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_d,
                    None,
                    &CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: target_d.display().to_string(),
                        quarantine_path: qp.display().to_string(),
                        expected_dev_ino: exp_id,
                        state: crate::brain::archive::QuarantineDetachState::Detached,
                        detached_dev_ino: Some(det_id),
                    },
                )
                .unwrap();
            }
            let lock_d = acquire_codex_thread_writer_lock(&codex_home, tid_d).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_d, &lock_d)
                .expect("R32 P1-01: all reversed/unowned/shared dual-occupancy rows MUST converge!");
            assert!(!q2.exists() && fs::read(&iso2).unwrap() == x2);
            assert!(!q3.exists() && fs::read(&iso3).unwrap() == b"CODEX_ROW3_FOREIGN_X");
            assert_eq!(fs::symlink_metadata(&q4).unwrap().nlink(), 2);
            assert!(!codex_thread_comp_wal_path(&codex_home, tid_d).exists());
            drop(lock_d);
        }

        // 4. R32 P1-04: Exact Round 31 Codex WAL `QuarantineDetachOutcome` fixtures (unterminated!):
        {
            // (a) Unterminated `"detached": false` -> decodes cleanly WITHOUT stripping, preserves X, retires WAL!
            let tid_f = "019a0000-0000-7000-8000-000000000335";
            let target_f = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_f}.jsonl"));
            let q_f = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_f}.rm-r31-leg-false"));
            fs::write(&q_f, b"R31_CODEX_LEG_FALSE_X").unwrap();
            let wal_f = codex_thread_comp_wal_path(&codex_home, tid_f);
            fs::create_dir_all(wal_f.parent().unwrap()).unwrap();
            let l1 = serde_json::json!({
                "thread_id": tid_f,
                "kind": "quarantine_unlink",
                "target_path": target_f.display().to_string(),
                "quarantine_path": q_f.display().to_string(),
                "expected_dev_ino": [904_001, 904_002],
                "expected_sha256": sha256::hex_bytes(b"LEG_F_B")
            });
            let l2 = serde_json::json!({
                "thread_id": tid_f,
                "kind": "quarantine_detach_outcome",
                "target_path": target_f.display().to_string(),
                "quarantine_path": q_f.display().to_string(),
                "detached": false
            });
            fs::write(&wal_f, format!("{l1}\n{l2}")).unwrap();
            let lock_f = acquire_codex_thread_writer_lock(&codex_home, tid_f).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_f, &lock_f)
                .expect("R32 P1-04: Round 31 Codex detached:false must decode & retire cleanly!");
            assert!(!target_f.exists() && fs::read(&q_f).unwrap() == b"R31_CODEX_LEG_FALSE_X");
            assert!(!wal_f.exists());
            drop(lock_f);

            // (b) Unterminated `"detached": true` + unknown occupant `X` -> FAILS CLOSED preserving `X` AND WAL!
            let tid_t = "019a0000-0000-7000-8000-000000000336";
            let target_t = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_t}.jsonl"));
            let q_t = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_t}.rm-r31-leg-true"));
            fs::write(&q_t, b"R31_CODEX_LEG_TRUE_X").unwrap();
            let wal_t = codex_thread_comp_wal_path(&codex_home, tid_t);
            let lt1 = serde_json::json!({
                "thread_id": tid_t,
                "kind": "quarantine_unlink",
                "target_path": target_t.display().to_string(),
                "quarantine_path": q_t.display().to_string(),
                "expected_dev_ino": [904_003, 904_004],
                "expected_sha256": sha256::hex_bytes(b"LEG_T_B")
            });
            let lt2 = serde_json::json!({
                "thread_id": tid_t,
                "kind": "quarantine_detach_outcome",
                "target_path": target_t.display().to_string(),
                "quarantine_path": q_t.display().to_string(),
                "detached": true
            });
            fs::write(&wal_t, format!("{lt1}\n{lt2}")).unwrap();
            let lock_t = acquire_codex_thread_writer_lock(&codex_home, tid_t).unwrap();
            let err_t = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_t, &lock_t)
                .expect_err("R32 P1-04: Round 31 Codex detached:true with unknown X MUST fail closed!");
            assert!(
                format!("{err_t:#}").contains("R32 P0-04"),
                "expected R32 P0-04 fail-closed error, got: {err_t:#}"
            );
            assert!(!target_t.exists() && fs::read(&q_t).unwrap() == b"R31_CODEX_LEG_TRUE_X");
            assert!(wal_t.exists());
            assert!(
                fs::read_to_string(&wal_t).unwrap().contains("\"detached\":true"),
                "R32 P1-04: valid unterminated Round 31 Codex outcome MUST NOT be stripped!"
            );
            drop(lock_t);
        }

        // 5. R32 P1-05 & R33 P1-04 & §5 (deterministic, path-length-independent!):
        //    (a) Exact ordinary equality (`cur_len + next_ord == limit_ordinary`) SUCCEEDS, while
        //        one-byte-over (`cur_len + next_ord == limit_ordinary + 1`) FAILS with `R32 P1-05`
        //        without modifying the WAL!
        //    (b) Active `Detached` quarantine record right AT `limit_ordinary` (unterminated,
        //        missing final `\n`, with owned file on disk): ordinary append fails, while real
        //        `reconcile_codex_compensation_wal_for_thread` repairs `\n` (+1), unlinks owned
        //        file, appends `PreUnlink` + `Disposed` within `RecoveryDisposition` headroom,
        //        appends pinned `Committed` within `CommitOrRepair` headroom, stays `<= 16 MiB`,
        //        and retires the WAL cleanly!
        //    (c) Crafted exact `16 MiB` unterminated WAL (`len == MAX_CODEX_COMP_WAL_BYTES`)
        //        refuses `+1` newline repair cleanly with `R32 P1-05`!
        //    (d) Interrupted/torn `Committed` marker (truncated mid-line without `\n`) strips torn
        //        tail, re-verifies postconditions, writes fresh pinned `Committed`, and retires WAL!
        {
            // Helper building a valid Codex JSONL WAL of an EXACT byte length (independent of temp
            // directory path length!) by inserting one exact-width blank line before the final record.
            let build_exact_len_wal =
                |base_line: &str, pad_line: &str, final_line: &str, exact_len: usize, trailing_nl: bool| -> Vec<u8> {
                    let tail_len = final_line.len() + usize::from(trailing_nl);
                    let mut buf = Vec::with_capacity(exact_len);
                    buf.extend_from_slice(base_line.as_bytes());
                    buf.push(b'\n');
                    while buf.len() + pad_line.len() + 1 + tail_len < exact_len {
                        buf.extend_from_slice(pad_line.as_bytes());
                        buf.push(b'\n');
                    }
                    let blank_needed = exact_len - buf.len() - tail_len;
                    assert!(
                        blank_needed >= 1,
                        "build_exact_len_wal invariant: need >= 1 byte for blank separator, got {blank_needed}"
                    );
                    buf.extend(std::iter::repeat_n(b' ', blank_needed - 1));
                    buf.push(b'\n');
                    buf.extend_from_slice(final_line.as_bytes());
                    if trailing_nl {
                        buf.push(b'\n');
                    }
                    assert_eq!(buf.len(), exact_len);
                    buf
                };

            let limit_ordinary = MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_ORDINARY_HEADROOM_BYTES;

            // (a) Deterministic exact equality (`== limit_ordinary`) vs 1 byte over (`limit_ordinary + 1`):
            let tid_eq = "019a0000-0000-7000-8000-000000000337";
            let target_eq = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_eq}.jsonl"));
            let q_eq = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_eq}.rm-eq-test"));
            let wal_eq = codex_thread_comp_wal_path(&codex_home, tid_eq);
            fs::create_dir_all(wal_eq.parent().unwrap()).unwrap();
            let eq_base = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_eq.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_eq.display().to_string(),
                    quarantine_path: q_eq.display().to_string(),
                    expected_dev_ino: (905_001, 905_002),
                    expected_sha256: sha256::hex_bytes(b"EQ_LIMIT_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let eq_rec = CodexCompWalRecord::QuarantineDetachOutcome {
                target_path: target_eq.display().to_string(),
                quarantine_path: q_eq.display().to_string(),
                expected_dev_ino: (905_001, 905_002),
                state: crate::brain::archive::QuarantineDetachState::Failed,
                detached_dev_ino: None,
            };
            let eq_pad = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_eq.to_string()),
                backup_dev_ino: None,
                record: eq_rec.clone(),
            })
            .unwrap();
            let one_append_len = eq_pad.len() + 1;
            // Exact `limit_ordinary - one_append_len`: appending `eq_rec` lands at EXACT `limit_ordinary` -> MUST SUCCEED!
            let buf_eq = build_exact_len_wal(
                &eq_base,
                &eq_pad,
                &eq_pad,
                limit_ordinary - one_append_len,
                true,
            );
            fs::write(&wal_eq, &buf_eq).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(&codex_home, tid_eq, None, &eq_rec)
                .expect("R33 §5: exact equality (resulting == limit_ordinary) MUST succeed!");
            assert_eq!(
                fs::metadata(&wal_eq).unwrap().len(),
                limit_ordinary as u64,
                "R33 §5: WAL must now sit at exact limit_ordinary"
            );
            // Now test exact `limit_ordinary - one_append_len + 1`: appending `eq_rec` lands at `limit_ordinary + 1` -> MUST FAIL!
            let buf_over1 = build_exact_len_wal(
                &eq_base,
                &eq_pad,
                &eq_pad,
                limit_ordinary - one_append_len + 1,
                true,
            );
            fs::write(&wal_eq, &buf_over1).unwrap();
            let err_over1 =
                append_codex_comp_wal_for_thread_with_backup_id(&codex_home, tid_eq, None, &eq_rec)
                    .expect_err("R33 §5: limit_ordinary + 1 byte MUST fail loudly!");
            assert!(
                format!("{err_over1:#}").contains("R32 P1-05"),
                "expected R32 P1-05 headroom error, got: {err_over1:#}"
            );
            assert_eq!(
                fs::metadata(&wal_eq).unwrap().len(),
                (limit_ordinary - one_append_len + 1) as u64,
                "R33 §5: rejected overflow append MUST leave WAL size unchanged!"
            );
            fs::remove_file(&wal_eq).unwrap();

            // (b) R33-P1-04: Active `Detached` quarantine record at EXACT `limit_ordinary` (unterminated!)
            //     with owned file on disk -> recovery repairs `\n`, unlinks file, appends `PreUnlink`
            //     + `Disposed` (RecoveryDisposition headroom), appends `Committed`, and retires WAL!
            let tid_act = "019a0000-0000-7000-8000-00000000033b";
            let target_act = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_act}.jsonl"));
            let q_act = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_act}.rm-active-limit"));
            let wal_act = codex_thread_comp_wal_path(&codex_home, tid_act);
            let act_bytes = b"ACTIVE_DETACHED_AT_LIMIT_R34";
            fs::write(&q_act, act_bytes).unwrap();
            let act_id = crate::brain::archive::stat_dev_ino_no_follow(&q_act).unwrap();
            let act_base = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_act.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_act.display().to_string(),
                    quarantine_path: q_act.display().to_string(),
                    expected_dev_ino: act_id,
                    expected_sha256: sha256::hex_bytes(act_bytes),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let act_det = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_act.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_act.display().to_string(),
                    quarantine_path: q_act.display().to_string(),
                    expected_dev_ino: act_id,
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some(act_id),
                },
            })
            .unwrap();
            let buf_act = build_exact_len_wal(&act_base, &act_det, &act_det, limit_ordinary, false);
            fs::write(&wal_act, &buf_act).unwrap();
            // Ordinary append at exact `limit_ordinary` MUST fail loudly:
            let err_act_ord = append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_act,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_act.display().to_string(),
                    quarantine_path: q_act.display().to_string(),
                    expected_dev_ino: act_id,
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some(act_id),
                },
            )
            .expect_err("R33 P1-04: ordinary append past limit_ordinary MUST fail!");
            assert!(format!("{err_act_ord:#}").contains("R32 P1-05"));
            // Real recovery MUST unlink `q_act`, write `PreUnlink` + `Disposed` + `Committed`, and retire WAL!
            let lock_act = acquire_codex_thread_writer_lock(&codex_home, tid_act).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_act, &lock_act).expect(
                "R33 P1-04: active Detached WAL at exact limit_ordinary MUST dispose + commit + retire!",
            );
            assert!(!q_act.exists() && !target_act.exists());
            assert!(!wal_act.exists(), "R33 P1-04: active near-limit WAL MUST retire cleanly!");
            drop(lock_act);

            // (c) Exact 16 MiB unterminated WAL refuses +1 newline repair (never grows past 16 MiB!):
            let tid_exact = "019a0000-0000-7000-8000-000000000338";
            let target_ex = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_exact}.jsonl"));
            let q_ex = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_exact}.rm-exact16m"));
            let wal_ex = codex_thread_comp_wal_path(&codex_home, tid_exact);
            let ex_base = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_exact.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_ex.display().to_string(),
                    quarantine_path: q_ex.display().to_string(),
                    expected_dev_ino: (905_003, 905_004),
                    expected_sha256: sha256::hex_bytes(b"EXACT16M_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let ex_pad = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_exact.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_ex.display().to_string(),
                    quarantine_path: q_ex.display().to_string(),
                    expected_dev_ino: (905_003, 905_004),
                    state: crate::brain::archive::QuarantineDetachState::Failed,
                    detached_dev_ino: None,
                },
            })
            .unwrap();
            let ex_buf =
                build_exact_len_wal(&ex_base, &ex_pad, &ex_pad, MAX_CODEX_COMP_WAL_BYTES, false);
            assert!(!ex_buf.ends_with(b"\n"));
            fs::write(&wal_ex, &ex_buf).unwrap();
            let lock_ex = acquire_codex_thread_writer_lock(&codex_home, tid_exact).unwrap();
            let err_ex = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_exact, &lock_ex)
                .expect_err("R32 P1-05(c): exact 16 MiB unterminated WAL MUST refuse +1 newline repair!");
            assert!(
                format!("{err_ex:#}").contains("R32 P1-05"),
                "expected R32 P1-05 cap refusal, got: {err_ex:#}"
            );
            assert_eq!(
                fs::metadata(&wal_ex).unwrap().len(),
                MAX_CODEX_COMP_WAL_BYTES as u64
            );
            drop(lock_ex);

            // (d) Interrupted/torn `Committed` marker at EOF (truncated mid-JSON, no `\n`) WITH a
            //     real durable backup file (`bak_tc`) + `Swap` record (R34 §6C #7): recovery strips
            //     the torn marker, independently verifies target postcondition (`orig_a`), writes a
            //     fresh pinned `Committed`, deletes the durable backup, AND retires the WAL cleanly!
            let tid_tc = "019a0000-0000-7000-8000-00000000033c";
            let target_tc = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_tc}.jsonl"));
            let sp_tc = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_tc}.swap-torn-commit"));
            let q_tc = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_tc}.rm-torn-commit"));
            let bak_tc = codex_thread_comp_backup_path_unique(&codex_home, tid_tc);
            let orig_tc = b"ORIG_A_TORN_COMMIT_BACKUP_R35";
            let failed_tc = b"FAILED_B_TORN_COMMIT_R35";
            fs::write(&target_tc, orig_tc).unwrap();
            let tc_tgt_id = crate::brain::archive::stat_dev_ino_no_follow(&target_tc).unwrap();
            let bak_tc_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_tc,
                    orig_tc,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let wal_tc = codex_thread_comp_wal_path(&codex_home, tid_tc);
            let tc_swap = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_tc.to_string()),
                backup_dev_ino: Some(bak_tc_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_tc.display().to_string(),
                    swap_path: sp_tc.display().to_string(),
                    staging_dev_ino: Some(tc_tgt_id),
                    replacement_sha256: sha256::hex_bytes(orig_tc),
                    expected_displaced_sha256: sha256::hex_bytes(failed_tc),
                    expected_displaced_dev_ino: Some((905_009, 905_010)),
                    backup_path: Some(bak_tc.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let tc_l1 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_tc.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_tc.display().to_string(),
                    quarantine_path: q_tc.display().to_string(),
                    expected_dev_ino: (905_005, 905_006),
                    expected_sha256: sha256::hex_bytes(b"TORN_COMMIT_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let tc_l2 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_tc.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_tc.display().to_string(),
                    quarantine_path: q_tc.display().to_string(),
                    expected_dev_ino: (905_005, 905_006),
                    state: crate::brain::archive::QuarantineDetachState::Failed,
                    detached_dev_ino: None,
                },
            })
            .unwrap();
            let torn_commit = format!(r#"{{"thread_id":"{tid_tc}","kind":"committ"#);
            fs::write(&wal_tc, format!("{tc_swap}\n{tc_l1}\n{tc_l2}\n{torn_commit}")).unwrap();
            let lock_tc = acquire_codex_thread_writer_lock(&codex_home, tid_tc).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_tc, &lock_tc)
                .expect("R33 §6C #7 / R34 §6C #7: torn Committed marker with real backup must repair, re-verify, retire backup, commit, and retire WAL!");
            assert_eq!(
                fs::read(&target_tc).unwrap(),
                orig_tc,
                "R34 §6C #7: restored target postcondition must remain intact!"
            );
            assert!(
                !bak_tc.exists(),
                "R34 §6C #7: durable backup MUST be retired once postconditions verify and commit completes!"
            );
            assert!(!wal_tc.exists());
            drop(lock_tc);
        }

        // 6. R32 P1-02 / R34 §6: Normalized path collision (`/sessions/./.rm` vs `/sessions/.rm`)
        //    AND `.iso` primary suffix in Codex WAL MUST fail closed leaving target, sibling, AND
        //    WAL byte-identical!
        {
            let tid_n = "019a0000-0000-7000-8000-000000000339";
            let target_n = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_n}.jsonl"));
            let q_n1 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_n}.rm-norm"));
            let q_n2 = format!(
                "{}/sessions/./.rollout-{tid_n}.rm-norm",
                codex_home.display()
            );
            fs::write(&target_n, b"NORM_TARGET_UNTOUCHED").unwrap();
            fs::write(&q_n1, b"NORM_SIBLING_UNTOUCHED").unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_n,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_n.display().to_string(),
                    quarantine_path: q_n1.display().to_string(),
                    expected_dev_ino: (906_001, 906_002),
                    expected_sha256: sha256::hex_bytes(b"NORM_A"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_n,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_n.display().to_string(),
                    quarantine_path: q_n2,
                    expected_dev_ino: (906_001, 906_999),
                    expected_sha256: sha256::hex_bytes(b"NORM_B"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let wal_n = codex_thread_comp_wal_path(&codex_home, tid_n);
            let wal_n_before = fs::read(&wal_n).unwrap();
            let lock_n = acquire_codex_thread_writer_lock(&codex_home, tid_n).unwrap();
            let err_n = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_n, &lock_n)
                .expect_err("R32 P1-02: normalized conflicting Codex quarantine_path must fail!");
            assert!(
                format!("{err_n:#}").contains("R32 P1-02"),
                "expected R32 P1-02 normalized conflict error, got: {err_n:#}"
            );
            assert_eq!(fs::read(&target_n).unwrap(), b"NORM_TARGET_UNTOUCHED");
            assert_eq!(fs::read(&q_n1).unwrap(), b"NORM_SIBLING_UNTOUCHED");
            assert_eq!(fs::read(&wal_n).unwrap(), wal_n_before);
            drop(lock_n);

            let tid_iso = "019a0000-0000-7000-8000-00000000033a";
            let target_iso = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_iso}.jsonl"));
            let q_iso = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_iso}.rm-bad.iso"));
            fs::write(&target_iso, b"ISO_TARGET_UNTOUCHED").unwrap();
            fs::write(&q_iso, b"ISO_SIBLING_UNTOUCHED").unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_iso,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_iso.display().to_string(),
                    quarantine_path: q_iso.display().to_string(),
                    expected_dev_ino: (906_003, 906_004),
                    expected_sha256: sha256::hex_bytes(b"BAD_ISO"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let wal_iso = codex_thread_comp_wal_path(&codex_home, tid_iso);
            let wal_iso_before = fs::read(&wal_iso).unwrap();
            let lock_iso = acquire_codex_thread_writer_lock(&codex_home, tid_iso).unwrap();
            let err_iso =
                reconcile_codex_compensation_wal_for_thread(&codex_home, tid_iso, &lock_iso)
                    .expect_err("R32 P1-02: primary Codex quarantine_path ending .iso must fail!");
            assert!(
                format!("{err_iso:#}").contains("R32 P1-02"),
                "expected R32 P1-02 companion-collision error, got: {err_iso:#}"
            );
            assert_eq!(fs::read(&target_iso).unwrap(), b"ISO_TARGET_UNTOUCHED");
            assert_eq!(fs::read(&q_iso).unwrap(), b"ISO_SIBLING_UNTOUCHED");
            assert_eq!(fs::read(&wal_iso).unwrap(), wal_iso_before);
            drop(lock_iso);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// Round-34 closure suite (`R33-P0-01`, `R33-P0-06`, `R33-P1-01`, `R33-P1-02`, §6B, §6C) in `alembic/mod.rs`.
    #[test]
    #[cfg(unix)]
    fn r34_codex_unobserved_legacy_three_link_and_validation_controls() {
        use std::os::unix::fs::MetadataExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r34-codex-{}-{nanos}",
            std::process::id(),
        ));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();

        // 1. R33-P0-01 (§6C #1): Native Codex exchange interrupted BEFORE `ExchangeDisplacedObserved`
        //    + independent `X` replaces `.swap-*` -> Codex recovery FAILS CLOSED preserving `target`,
        //    `swap`, durable backup `A`, and WAL untouched, AND a second pass repeats fail-closed!
        {
            let tid = "019a0000-0000-7000-8000-000000000341";
            let target = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid}.jsonl"));
            let swap_p = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid}.swap-unobs"));
            let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
            let orig_a = b"ORIG_A_CODEX_UNOBS_R34";
            let failed_b = b"FAILED_B_CODEX_UNOBS_R34";
            let indep_x = b"INDEP_X_CODEX_UNOBS_SWAP_R34";
            fs::write(&target, orig_a).unwrap();
            let a_id = crate::brain::archive::stat_dev_ino_no_follow(&target).unwrap();
            fs::write(&swap_p, indep_x).unwrap();
            let bak_id = crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                &bak,
                orig_a,
                0o600,
                |_, _| Ok(()),
            )
            .unwrap()
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid,
                Some(bak_id),
                &CodexCompWalRecord::Swap {
                    target_path: target.display().to_string(),
                    swap_path: swap_p.display().to_string(),
                    staging_dev_ino: Some(a_id),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some((911_001, 911_002)),
                    backup_path: Some(bak.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let wal_p = codex_thread_comp_wal_path(&codex_home, tid);
            let wal_before = fs::read(&wal_p).unwrap();
            let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
            for pass in 1..=2 {
                let err = reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                    .expect_err("R33 P0-01: unobserved Codex exchange with X MUST fail closed!");
                assert!(
                    format!("{err:#}").contains("R33 P0-01"),
                    "pass {pass}: expected R33 P0-01 error, got: {err:#}"
                );
                assert_eq!(fs::read(&target).unwrap(), orig_a);
                assert_eq!(fs::read(&swap_p).unwrap(), indep_x);
                assert_eq!(fs::read(&bak).unwrap(), orig_a);
                assert_eq!(fs::read(&wal_p).unwrap(), wal_before);
            }
            drop(lock);
        }

        // 2. R33-P0-06 & §6B & R34 §6C #5:
        //    (a) Round 31 Codex WAL with `Swap` (target=indep C, sp=A) + `QuarantineUnlink` with
        //        surviving 2-link pair `(sp, q)` + Round 31 `"detached": false` -> Pass 0a drops
        //        `q` (`2 -> 1`), Pass 1b unlinks `sp`, target stays `C`, WAL retires cleanly!
        //    (b) Historically faithful Round 31 `SecondaryDetach` geometry (`3945faa0:alembic/mod.rs:2996`
        //        + `archive.rs:10604`): live rollout `target` and `.rm-swapback-*` share the owned
        //        inode `A` (`nlink == 2`), while original unexpected occupant `X` remains at `.swap-*`!
        //        Verifies (b1) alias `.rm-swapback-*` is dropped (`2 -> 1`) while ambiguous `X` at
        //        `.swap-*` fails closed across repeated recovery passes preserving `target`, `X`, and
        //        backup, AND (b2) when `.swap-*` is already verified-disposed, alias cleanup + WAL
        //        retirement converges cleanly and repeats idempotently!
        //    (c) Positive control: Round 31 `"detached": true` (`LegacyDetachedUnpinned`) with
        //        matching owned inode -> unlinks owned file and retires WAL cleanly!
        {
            // (a) Ordinary Round 31 `quarantine_unlink` (`target_path = sp`, `quarantine_path = q`):
            let tid_q = "019a0000-0000-7000-8000-000000000342";
            let target_q = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_q}.jsonl"));
            let sp_q = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_q}.swap-r31-alias"));
            let q_q = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_q}.rm-r31-alias"));
            let bak_q = codex_thread_comp_backup_path_unique(&codex_home, tid_q);
            let orig_a = b"ORIG_A_R31_DETACH_FALSE_2LINK";
            let failed_b = b"FAILED_B_R31_DETACH_FALSE";
            let indep_c = b"INDEPENDENT_C_AT_TARGET_R31";
            fs::write(&target_q, indep_c).unwrap();
            fs::write(&sp_q, orig_a).unwrap();
            fs::hard_link(&sp_q, &q_q).unwrap();
            let a_id_q = crate::brain::archive::stat_dev_ino_no_follow(&sp_q).unwrap();
            assert_eq!(fs::symlink_metadata(&sp_q).unwrap().nlink(), 2);
            let bak_id_q =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_q,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let wal_q = codex_thread_comp_wal_path(&codex_home, tid_q);
            fs::create_dir_all(wal_q.parent().unwrap()).unwrap();
            let l_swap = serde_json::json!({
                "thread_id": tid_q,
                "backup_dev_ino": [bak_id_q.0, bak_id_q.1],
                "kind": "swap",
                "target_path": target_q.display().to_string(),
                "swap_path": sp_q.display().to_string(),
                "staging_dev_ino": [a_id_q.0, a_id_q.1],
                "replacement_sha256": sha256::hex_bytes(orig_a),
                "expected_displaced_sha256": sha256::hex_bytes(failed_b),
                "backup_path": bak_q.display().to_string()
            });
            let l_q = serde_json::json!({
                "thread_id": tid_q,
                "kind": "quarantine_unlink",
                "target_path": sp_q.display().to_string(),
                "quarantine_path": q_q.display().to_string(),
                "expected_dev_ino": [a_id_q.0, a_id_q.1],
                "expected_sha256": sha256::hex_bytes(orig_a)
            });
            let l_r31_false = serde_json::json!({
                "thread_id": tid_q,
                "kind": "quarantine_detach_outcome",
                "target_path": sp_q.display().to_string(),
                "quarantine_path": q_q.display().to_string(),
                "detached": false
            });
            fs::write(&wal_q, format!("{l_swap}\n{l_q}\n{l_r31_false}\n")).unwrap();
            let lock_q = acquire_codex_thread_writer_lock(&codex_home, tid_q).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_q, &lock_q).expect(
                "R33 P0-06: Round 31 detached:false with surviving 2-link pair MUST converge!",
            );
            assert_eq!(fs::read(&target_q).unwrap(), indep_c);
            assert!(!sp_q.exists() && !q_q.exists() && !bak_q.exists() && !wal_q.exists());
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_q, &lock_q).unwrap();
            drop(lock_q);

            // (b1) Historically faithful Round 31 `secondary_detach` with ambiguous `.swap-*`:
            //      live rollout `target_s` & `.rm-swapback-*` share owned `A` (`nlink == 2`),
            //      while unexpected occupant `X` remains at `.swap-*`!
            let tid_s = "019a0000-0000-7000-8000-000000000343";
            let target_s = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_s}.jsonl"));
            let sp_s = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_s}.swap-r31-sec"));
            let rm_sb_s = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_s}.rm-swapback-r31"));
            let bak_s = codex_thread_comp_backup_path_unique(&codex_home, tid_s);
            let unexpected_x = b"UNEXPECTED_OCCUPANT_X_AT_SWAP_R31_SEC";
            fs::write(&target_s, orig_a).unwrap();
            fs::hard_link(&target_s, &rm_sb_s).unwrap();
            fs::write(&sp_s, unexpected_x).unwrap();
            let a_id_s = crate::brain::archive::stat_dev_ino_no_follow(&target_s).unwrap();
            assert_eq!(fs::symlink_metadata(&target_s).unwrap().nlink(), 2);
            let bak_id_s =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_s,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let wal_s = codex_thread_comp_wal_path(&codex_home, tid_s);
            let ls_swap = serde_json::json!({
                "thread_id": tid_s,
                "backup_dev_ino": [bak_id_s.0, bak_id_s.1],
                "kind": "swap",
                "target_path": target_s.display().to_string(),
                "swap_path": sp_s.display().to_string(),
                "staging_dev_ino": [a_id_s.0, a_id_s.1],
                "replacement_sha256": sha256::hex_bytes(orig_a),
                "expected_displaced_sha256": sha256::hex_bytes(failed_b),
                "expected_displaced_dev_ino": [912_001, 912_002],
                "backup_path": bak_s.display().to_string()
            });
            let ls_sec = serde_json::json!({
                "thread_id": tid_s,
                "kind": "secondary_detach",
                "target_path": target_s.display().to_string(),
                "quarantine_path": rm_sb_s.display().to_string(),
                "expected_dev_ino": [a_id_s.0, a_id_s.1],
                "expected_sha256": sha256::hex_bytes(orig_a)
            });
            let ls_r31_false = serde_json::json!({
                "thread_id": tid_s,
                "kind": "quarantine_detach_outcome",
                "target_path": target_s.display().to_string(),
                "quarantine_path": rm_sb_s.display().to_string(),
                "detached": false
            });
            fs::write(&wal_s, format!("{ls_swap}\n{ls_sec}\n{ls_r31_false}\n")).unwrap();
            let lock_s = acquire_codex_thread_writer_lock(&codex_home, tid_s).unwrap();
            // Pass 1 drops `.rm-swapback-r31` (`2 -> 1`), then fails closed preserving ambiguous `X`!
            let err_s1 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_s, &lock_s)
                .expect_err("R34 §6C #5: faithful secondary_detach with unobserved X at swap must fail closed after alias cleanup!");
            assert!(
                format!("{err_s1:#}").contains("R33 P0-01"),
                "expected R33 P0-01 fail-closed on ambiguous swap X, got: {err_s1:#}"
            );
            assert!(!rm_sb_s.exists(), "R34 §6C #5: surviving .rm-swapback-* alias MUST be cleaned up!");
            assert_eq!(fs::symlink_metadata(&target_s).unwrap().nlink(), 1);
            assert_eq!(fs::read(&target_s).unwrap(), orig_a);
            assert_eq!(fs::read(&sp_s).unwrap(), unexpected_x);
            assert_eq!(fs::read(&bak_s).unwrap(), orig_a);
            assert!(wal_s.exists());
            // Pass 2 (repeated recovery): alias stays gone, ambiguous displacement + backup preserved!
            let err_s2 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_s, &lock_s)
                .expect_err("R34 §6C #5: Pass 2 must continue preserving ambiguous swap X cleanly!");
            assert!(format!("{err_s2:#}").contains("R33 P0-01"));
            assert_eq!(fs::read(&target_s).unwrap(), orig_a);
            assert_eq!(fs::read(&sp_s).unwrap(), unexpected_x);
            assert_eq!(fs::read(&bak_s).unwrap(), orig_a);
            drop(lock_s);

            // (b2) Faithful Round 31 `secondary_detach` where `sp` was already verified-disposed:
            //      Pass 0a cleans `.rm-swapback-*` (`2 -> 1`), target stays `orig_a`, backup & WAL retire!
            let tid_s2 = "019a0000-0000-7000-8000-000000000348";
            let target_s2 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_s2}.jsonl"));
            let sp_s2 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_s2}.swap-r31-sec2"));
            let rm_sb_s2 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_s2}.rm-swapback-r31-2"));
            let bak_s2 = codex_thread_comp_backup_path_unique(&codex_home, tid_s2);
            fs::write(&target_s2, orig_a).unwrap();
            fs::hard_link(&target_s2, &rm_sb_s2).unwrap();
            fs::write(&sp_s2, unexpected_x).unwrap();
            let a_id_s2 = crate::brain::archive::stat_dev_ino_no_follow(&target_s2).unwrap();
            let bak_id_s2 =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_s2,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let wal_s2 = codex_thread_comp_wal_path(&codex_home, tid_s2);
            let ls2_swap = serde_json::json!({
                "thread_id": tid_s2,
                "backup_dev_ino": [bak_id_s2.0, bak_id_s2.1],
                "kind": "swap",
                "target_path": target_s2.display().to_string(),
                "swap_path": sp_s2.display().to_string(),
                "staging_dev_ino": [a_id_s2.0, a_id_s2.1],
                "replacement_sha256": sha256::hex_bytes(orig_a),
                "expected_displaced_sha256": sha256::hex_bytes(failed_b),
                "backup_path": bak_s2.display().to_string()
            });
            let ls2_ver = serde_json::json!({
                "thread_id": tid_s2,
                "kind": "exchange_displaced_verified",
                "target_path": target_s2.display().to_string(),
                "swap_path": sp_s2.display().to_string(),
                "staging_dev_ino": [a_id_s2.0, a_id_s2.1]
            });
            let ls2_sec = serde_json::json!({
                "thread_id": tid_s2,
                "kind": "secondary_detach",
                "target_path": target_s2.display().to_string(),
                "quarantine_path": rm_sb_s2.display().to_string(),
                "expected_dev_ino": [a_id_s2.0, a_id_s2.1],
                "expected_sha256": sha256::hex_bytes(orig_a)
            });
            let ls2_false = serde_json::json!({
                "thread_id": tid_s2,
                "kind": "quarantine_detach_outcome",
                "target_path": target_s2.display().to_string(),
                "quarantine_path": rm_sb_s2.display().to_string(),
                "detached": false
            });
            fs::write(
                &wal_s2,
                format!("{ls2_swap}\n{ls2_ver}\n{ls2_sec}\n{ls2_false}\n"),
            )
            .unwrap();
            let lock_s2 = acquire_codex_thread_writer_lock(&codex_home, tid_s2).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_s2, &lock_s2)
                .expect("R34 §6C #5(b2): faithful secondary_detach with verified swap must converge!");
            assert!(!rm_sb_s2.exists() && !sp_s2.exists() && !bak_s2.exists() && !wal_s2.exists());
            assert_eq!(fs::symlink_metadata(&target_s2).unwrap().nlink(), 1);
            assert_eq!(fs::read(&target_s2).unwrap(), orig_a);
            let conflict_s2 = fs::read_dir(codex_home.join("sessions"))
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| {
                            n.ends_with(".recovered-conflict-codex-comp")
                                && fs::read(p).ok().as_deref() == Some(unexpected_x.as_slice())
                        })
                })
                .expect("R34 §6C #5(b2): unexpected occupant X at already-verified swap MUST be preserved non-replacing as .recovered-conflict-codex-comp!");
            assert_eq!(fs::read(&conflict_s2).unwrap(), unexpected_x);
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_s2, &lock_s2).unwrap();
            drop(lock_s2);

            // (c) Positive control: Round 31 `detached: true` with matching owned inode:
            let tid_pos = "019a0000-0000-7000-8000-000000000344";
            let target_pos = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_pos}.jsonl"));
            let q_pos = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_pos}.rm-r31-true-pos"));
            let owned_pos = b"R31_CODEX_TRUE_MATCHING_OWNED_B";
            fs::write(&q_pos, owned_pos).unwrap();
            let pos_id = crate::brain::archive::stat_dev_ino_no_follow(&q_pos).unwrap();
            let wal_pos = codex_thread_comp_wal_path(&codex_home, tid_pos);
            let lp1 = serde_json::json!({
                "thread_id": tid_pos,
                "kind": "quarantine_unlink",
                "target_path": target_pos.display().to_string(),
                "quarantine_path": q_pos.display().to_string(),
                "expected_dev_ino": [pos_id.0, pos_id.1],
                "expected_sha256": sha256::hex_bytes(owned_pos)
            });
            let lp2 = serde_json::json!({
                "thread_id": tid_pos,
                "kind": "quarantine_detach_outcome",
                "target_path": target_pos.display().to_string(),
                "quarantine_path": q_pos.display().to_string(),
                "detached": true
            });
            fs::write(&wal_pos, format!("{lp1}\n{lp2}\n")).unwrap();
            let lock_pos = acquire_codex_thread_writer_lock(&codex_home, tid_pos).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_pos, &lock_pos)
                .expect("R33 §6B: Round 31 detached:true with matching owned inode MUST converge!");
            assert!(!q_pos.exists() && !target_pos.exists() && !wal_pos.exists());
            drop(lock_pos);
        }

        // 3. R33-P1-01 (§6C #6): Interrupted `.iso2` fallback leaving 3 owned hard links
        //    `(sp, q, q.iso2)` with `q.iso = foreign X` inside a mixed Codex WAL -> converges!
        {
            let tid_3 = "019a0000-0000-7000-8000-000000000345";
            let target_3 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_3}.jsonl"));
            let sp_3 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_3}.swap-3link"));
            let q_3 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_3}.rm-3link"));
            let iso_3 = crate::brain::archive::iso_sibling_path_for(&q_3).unwrap();
            let iso2_3 = crate::brain::archive::iso2_sibling_path_for(&q_3).unwrap();
            let bak_3 = codex_thread_comp_backup_path_unique(&codex_home, tid_3);
            let orig_a = b"ORIG_A_CODEX_THREE_LINK_R34";
            let failed_b = b"FAILED_B_CODEX_THREE_LINK_R34";
            let indep_c = b"INDEP_C_CODEX_THREE_LINK_R34";
            let foreign_x = b"FOREIGN_X_AT_Q_ISO_CODEX_R34";
            fs::write(&target_3, indep_c).unwrap();
            fs::write(&sp_3, orig_a).unwrap();
            fs::hard_link(&sp_3, &q_3).unwrap();
            fs::hard_link(&q_3, &iso2_3).unwrap();
            fs::write(&iso_3, foreign_x).unwrap();
            let a_id = crate::brain::archive::stat_dev_ino_no_follow(&sp_3).unwrap();
            assert_eq!(fs::symlink_metadata(&sp_3).unwrap().nlink(), 3);
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_3,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_3,
                Some(bak_id),
                &CodexCompWalRecord::Swap {
                    target_path: target_3.display().to_string(),
                    swap_path: sp_3.display().to_string(),
                    staging_dev_ino: Some(a_id),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak_3.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_3,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: sp_3.display().to_string(),
                    quarantine_path: q_3.display().to_string(),
                    expected_dev_ino: a_id,
                    expected_sha256: sha256::hex_bytes(orig_a),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let lock_3 = acquire_codex_thread_writer_lock(&codex_home, tid_3).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_3, &lock_3).expect(
                "R33 P1-01: mixed Codex WAL with 3-link (sp, q, q.iso2) + foreign q.iso MUST converge!",
            );
            assert_eq!(fs::read(&target_3).unwrap(), indep_c);
            assert!(!sp_3.exists() && !q_3.exists() && !iso2_3.exists() && !bak_3.exists());
            assert_eq!(fs::read(&iso_3).unwrap(), foreign_x);
            assert!(!codex_thread_comp_wal_path(&codex_home, tid_3).exists());
            // R34 §6C #6: Second Codex recovery pass is an idempotent clean no-op!
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_3, &lock_3).unwrap();
            drop(lock_3);
        }

        // 4. R33-P1-02: Malformed Codex `expected_sha256` on BOTH `QuarantineUnlink` and
        //    `SecondaryDetach` fails closed leaving target, sibling, and WAL completely untouched!
        {
            for (idx, is_sec) in [(0, false), (1, true)] {
                let tid_bad = if idx == 0 {
                    "019a0000-0000-7000-8000-000000000346"
                } else {
                    "019a0000-0000-7000-8000-000000000347"
                };
                let target_b = codex_home
                    .join("sessions")
                    .join(format!("rollout-2026-12-17T00-00-00-{tid_bad}.jsonl"));
                let q_b = codex_home
                    .join("sessions")
                    .join(format!(".rollout-{tid_bad}.rm-badsha"));
                fs::write(&target_b, b"TARGET_UNTOUCHED_BADSHA").unwrap();
                fs::write(&q_b, b"SIBLING_UNTOUCHED_BADSHA").unwrap();
                let q_id = crate::brain::archive::stat_dev_ino_no_follow(&q_b).unwrap();
                let rec = if is_sec {
                    CodexCompWalRecord::SecondaryDetach {
                        target_path: target_b.display().to_string(),
                        quarantine_path: q_b.display().to_string(),
                        expected_dev_ino: q_id,
                        expected_sha256: "not-a-64-hex-sha".to_string(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    }
                } else {
                    CodexCompWalRecord::QuarantineUnlink {
                        target_path: target_b.display().to_string(),
                        quarantine_path: q_b.display().to_string(),
                        expected_dev_ino: q_id,
                        expected_sha256: "not-a-64-hex-sha".to_string(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    }
                };
                append_codex_comp_wal_for_thread_with_backup_id(&codex_home, tid_bad, None, &rec)
                    .unwrap();
                let wal_b = codex_thread_comp_wal_path(&codex_home, tid_bad);
                let wal_before = fs::read(&wal_b).unwrap();
                let lock_b = acquire_codex_thread_writer_lock(&codex_home, tid_bad).unwrap();
                let err_b =
                    reconcile_codex_compensation_wal_for_thread(&codex_home, tid_bad, &lock_b)
                        .expect_err("R33 P1-02: malformed Codex expected_sha256 MUST fail closed!");
                assert!(
                    format!("{err_b:#}").contains("R33 P1-02"),
                    "expected R33 P1-02 error, got: {err_b:#}"
                );
                assert_eq!(fs::read(&target_b).unwrap(), b"TARGET_UNTOUCHED_BADSHA");
                assert_eq!(fs::read(&q_b).unwrap(), b"SIBLING_UNTOUCHED_BADSHA");
                assert_eq!(fs::read(&wal_b).unwrap(), wal_before);
                drop(lock_b);
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// Round-35 closure suite (`R34-P0-01`, `R34-P0-04`, `R34-P1-01`, `R34-P1-02`, `R34-P1-03`,
    /// `R34-P1-04`, and §6C #6/#7) in `alembic/mod.rs`.
    #[test]
    #[cfg(unix)]
    fn r35_codex_closure_all_blocking_and_high_controls() {
        use std::os::unix::fs::MetadataExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r35-codex-{}-{nanos}",
            std::process::id(),
        ));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();

        let build_exact_len_wal =
            |base_line: &str, pad_line: &str, tail_line: &str, exact_len: usize, trailing_nl: bool| -> Vec<u8> {
                let mut out = Vec::with_capacity(exact_len);
                out.extend_from_slice(base_line.as_bytes());
                out.push(b'\n');
                let tail_bytes = tail_line.len() + usize::from(trailing_nl);
                assert!(out.len() + tail_bytes <= exact_len);
                let pad_unit = pad_line.len() + 1;
                while out.len() + pad_unit + tail_bytes <= exact_len {
                    out.extend_from_slice(pad_line.as_bytes());
                    out.push(b'\n');
                }
                while out.len() + tail_bytes < exact_len {
                    out.push(b'\n');
                }
                out.extend_from_slice(tail_line.as_bytes());
                if trailing_nl {
                    out.push(b'\n');
                }
                assert_eq!(out.len(), exact_len);
                out
            };

        // 1. R34-P0-01: Historical Round-33 `ExchangeDisplacedObserved` (omitting `preimage_verified`
        //    -> `false`), contradictory `expected_displaced_dev_ino != observed`, and missing
        //    `expected_displaced_dev_ino: None` MUST ALL fail closed preserving `target`, `swap`,
        //    durable backup `A`, and byte-identical WAL across 2 passes!
        {
            let orig_a = b"ORIG_A_CODEX_R35_P001";
            let failed_b = b"FAILED_B_CODEX_R35_P001";
            let rogue_x = b"ROGUE_X_CODEX_R35_P001";
            for (idx, tid) in [
                (0, "019a0000-0000-7000-8000-000000000351"),
                (1, "019a0000-0000-7000-8000-000000000352"),
                (2, "019a0000-0000-7000-8000-000000000353"),
            ] {
                let target = codex_home
                    .join("sessions")
                    .join(format!("rollout-2026-12-17T00-00-00-{tid}.jsonl"));
                let sp = codex_home
                    .join("sessions")
                    .join(format!(".rollout-{tid}.swap-p001"));
                let bak = codex_thread_comp_backup_path_unique(&codex_home, tid);
                fs::write(&target, orig_a).unwrap();
                let a_id = crate::brain::archive::stat_dev_ino_no_follow(&target).unwrap();
                fs::write(&sp, rogue_x).unwrap();
                let x_id = crate::brain::archive::stat_dev_ino_no_follow(&sp).unwrap();
                let bak_id =
                    crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                        &bak,
                        orig_a,
                        0o600,
                        |_, _| Ok(()),
                    )
                    .unwrap()
                    .unwrap();
                let exp_disp = match idx {
                    0 => Some(x_id),           // Legacy R33 record without `preimage_verified`!
                    1 => Some((935_101, 102)), // Contradicts observed `x_id`!
                    _ => None,                 // Missing expected displaced identity!
                };
                let wal_p = codex_thread_comp_wal_path(&codex_home, tid);
                fs::create_dir_all(wal_p.parent().unwrap()).unwrap();
                let swap_line = serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(tid.to_string()),
                    backup_dev_ino: Some(bak_id),
                    record: CodexCompWalRecord::Swap {
                        target_path: target.display().to_string(),
                        swap_path: sp.display().to_string(),
                        staging_dev_ino: Some(a_id),
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: sha256::hex_bytes(failed_b),
                        expected_displaced_dev_ino: exp_disp,
                        backup_path: Some(bak.display().to_string()),
                        paired_swap_path: None,
                    },
                })
                .unwrap();
                let obs_line = if idx == 0 {
                    // Exact Round-33 wire format omitting `preimage_verified`!
                    serde_json::json!({
                        "thread_id": tid,
                        "kind": "exchange_displaced_observed",
                        "target_path": target.display().to_string(),
                        "swap_path": sp.display().to_string(),
                        "staging_dev_ino": [a_id.0, a_id.1],
                        "displaced_dev_ino": [x_id.0, x_id.1]
                    })
                    .to_string()
                } else {
                    serde_json::to_string(&CodexCompWalLine {
                        thread_id: Some(tid.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::ExchangeDisplacedObserved {
                            target_path: target.display().to_string(),
                            swap_path: sp.display().to_string(),
                            staging_dev_ino: Some(a_id),
                            displaced_dev_ino: x_id,
                            preimage_verified: true,
                        },
                    })
                    .unwrap()
                };
                fs::write(&wal_p, format!("{swap_line}\n{obs_line}\n")).unwrap();
                let wal_before = fs::read(&wal_p).unwrap();
                let lock = acquire_codex_thread_writer_lock(&codex_home, tid).unwrap();
                for pass in 1..=2 {
                    let err = reconcile_codex_compensation_wal_for_thread(&codex_home, tid, &lock)
                        .expect_err("R34 P0-01: unverified/contradictory Codex observation MUST fail closed!");
                    assert!(
                        format!("{err:#}").contains("R33 P0-01"),
                        "case {idx} pass {pass}: expected R33 P0-01 error, got: {err:#}"
                    );
                    assert_eq!(fs::read(&target).unwrap(), orig_a);
                    assert_eq!(fs::read(&sp).unwrap(), rogue_x);
                    assert_eq!(fs::read(&bak).unwrap(), orig_a);
                    assert_eq!(fs::read(&wal_p).unwrap(), wal_before);
                }
                drop(lock);
            }
        }

        // 2. R34-P0-04: Historical `Detached` with mismatched digest refuses restoration into
        //    vacant target; Round-32 contradictory `detached_dev_ino != expected_dev_ino` rejects
        //    BEFORE mutating surviving 2-link alias!
        {
            let tid_h = "019a0000-0000-7000-8000-000000000354";
            let target_h = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_h}.jsonl"));
            let q_h = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_h}.rm-hist-det"));
            let reused = b"REUSED_INODE_CODEX_HIST_DETACHED";
            fs::write(&q_h, reused).unwrap();
            let q_h_id = crate::brain::archive::stat_dev_ino_no_follow(&q_h).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_h,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_h.display().to_string(),
                    quarantine_path: q_h.display().to_string(),
                    expected_dev_ino: q_h_id,
                    expected_sha256: sha256::hex_bytes(b"ORIG_UNLINKED_R33_CODEX"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_h,
                None,
                &CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_h.display().to_string(),
                    quarantine_path: q_h.display().to_string(),
                    expected_dev_ino: q_h_id,
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some(q_h_id),
                },
            )
            .unwrap();
            let wal_h = codex_thread_comp_wal_path(&codex_home, tid_h);
            let wal_h_before = fs::read(&wal_h).unwrap();
            let lock_h = acquire_codex_thread_writer_lock(&codex_home, tid_h).unwrap();
            let err_h = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_h, &lock_h)
                .expect_err("R34 P0-04: historical Detached mismatch MUST fail closed in Codex!");
            assert!(format!("{err_h:#}").contains("R34 P0-04"));
            assert!(!target_h.exists() && fs::read(&q_h).unwrap() == reused);
            assert_eq!(fs::read(&wal_h).unwrap(), wal_h_before);
            drop(lock_h);

            // Round-32 contradictory `detached_dev_ino != expected_dev_ino` rejected BEFORE alias drop:
            let tid_c = "019a0000-0000-7000-8000-000000000355";
            let target_c = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_c}.jsonl"));
            let q_c = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_c}.rm-contra"));
            fs::write(&target_c, b"CODEX_CONTRA_ALIAS_2LINK").unwrap();
            fs::hard_link(&target_c, &q_c).unwrap();
            let c_id = crate::brain::archive::stat_dev_ino_no_follow(&target_c).unwrap();
            let wal_c = codex_thread_comp_wal_path(&codex_home, tid_c);
            let lc1 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_c.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_c.display().to_string(),
                    quarantine_path: q_c.display().to_string(),
                    expected_dev_ino: c_id,
                    expected_sha256: sha256::hex_bytes(b"CODEX_CONTRA_ALIAS_2LINK"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let lc2 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_c.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_c.display().to_string(),
                    quarantine_path: q_c.display().to_string(),
                    expected_dev_ino: c_id,
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some((c_id.0, c_id.1.wrapping_add(55))),
                },
            })
            .unwrap();
            fs::write(&wal_c, format!("{lc1}\n{lc2}\n")).unwrap();
            let wal_c_before = fs::read(&wal_c).unwrap();
            let lock_c = acquire_codex_thread_writer_lock(&codex_home, tid_c).unwrap();
            let err_c = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_c, &lock_c)
                .expect_err("R34 P0-04: contradictory detached_dev_ino MUST fail before alias mutation!");
            assert!(format!("{err_c:#}").contains("R34 P0-04"));
            assert_eq!(fs::symlink_metadata(&target_c).unwrap().nlink(), 2);
            assert!(q_c.exists());
            assert_eq!(fs::read(&wal_c).unwrap(), wal_c_before);
            drop(lock_c);
        }

        // 3. R34-P1-01 (§6C #6): Crash strictly AFTER alias unlink and BEFORE `Disposed` on the
        //    3-link `(sp, q, q.iso2)` + foreign `q.iso` geometry inside Codex WAL -> Pass 1
        //    persists `DetachedGuarded` BEFORE unlinking alias, then aborts before `Disposed`;
        //    Pass 2 restarts, converges cleanly without wedging on foreign `q.iso`, and retires
        //    WAL; Pass 3 is a clean idempotent no-op!
        {
            let tid_3 = "019a0000-0000-7000-8000-000000000356";
            let target_3 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_3}.jsonl"));
            let sp_3 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_3}.swap-p101-crash"));
            let q_3 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_3}.rm-p101-crash"));
            let iso_3 = crate::brain::archive::iso_sibling_path_for(&q_3).unwrap();
            let iso2_3 = crate::brain::archive::iso2_sibling_path_for(&q_3).unwrap();
            let bak_3 = codex_thread_comp_backup_path_unique(&codex_home, tid_3);
            let orig_a = b"ORIG_A_CODEX_P101_CRASH_R35";
            let failed_b = b"FAILED_B_CODEX_P101_CRASH_R35";
            let indep_c = b"INDEP_C_CODEX_P101_CRASH_R35";
            let foreign_x = b"FOREIGN_X_CODEX_P101_CRASH_R35";
            fs::write(&target_3, indep_c).unwrap();
            fs::write(&sp_3, orig_a).unwrap();
            fs::hard_link(&sp_3, &q_3).unwrap();
            fs::hard_link(&q_3, &iso2_3).unwrap();
            fs::write(&iso_3, foreign_x).unwrap();
            let a_id = crate::brain::archive::stat_dev_ino_no_follow(&sp_3).unwrap();
            assert_eq!(fs::symlink_metadata(&sp_3).unwrap().nlink(), 3);
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_3,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_3,
                Some(bak_id),
                &CodexCompWalRecord::Swap {
                    target_path: target_3.display().to_string(),
                    swap_path: sp_3.display().to_string(),
                    staging_dev_ino: Some(a_id),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak_3.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_3,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: sp_3.display().to_string(),
                    quarantine_path: q_3.display().to_string(),
                    expected_dev_ino: a_id,
                    expected_sha256: sha256::hex_bytes(orig_a),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let wal_3 = codex_thread_comp_wal_path(&codex_home, tid_3);
            let lock_3 = acquire_codex_thread_writer_lock(&codex_home, tid_3).unwrap();

            // Pass 1: aborts strictly AFTER alias removal and BEFORE `Disposed`!
            TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(true);
            let err_ab = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_3, &lock_3)
                .expect_err("R34 P1-01: Pass 1 must abort after alias removal before Disposed!");
            TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(false);
            assert!(
                format!("{err_ab:#}").contains("R34 P1-01"),
                "expected R34 P1-01 abort, got: {err_ab:#}"
            );
            assert!(!q_3.exists() && !iso2_3.exists());
            assert_eq!(fs::symlink_metadata(&sp_3).unwrap().nlink(), 1);
            assert_eq!(fs::read(&iso_3).unwrap(), foreign_x);
            let wal_mid = fs::read_to_string(&wal_3).unwrap();
            assert!(
                wal_mid.contains("detached_guarded")
                    && wal_mid.contains("\"unlinking\"")
                    && !wal_mid.contains("\"disposed\""),
                "R34 P1-01 / R35 P0-04: DetachedGuarded + Unlinking must be durable before alias removal (and Disposed absent), got: {wal_mid}"
            );

            // Pass 2: converges cleanly, removes `sp_3` and `bak_3`, keeps `target_3` & `iso_3`!
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_3, &lock_3)
                .expect("R34 P1-01: Pass 2 after mid-alias-retirement crash MUST converge cleanly!");
            assert_eq!(fs::read(&target_3).unwrap(), indep_c);
            assert!(!sp_3.exists() && !q_3.exists() && !iso2_3.exists() && !bak_3.exists());
            assert_eq!(fs::read(&iso_3).unwrap(), foreign_x);
            assert!(!wal_3.exists());
            // Pass 3: idempotent clean no-op!
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_3, &lock_3).unwrap();
            drop(lock_3);
        }

        // 4. R34-P1-02 (§6C #7):
        //    (a) Valid historical Round-33 boundary WAL at EXACT `16,776,704` bytes (`MAX - 512`)
        //        ending in active `Detached` with owned file on disk -> compacts atomically,
        //        disposes owned file, commits, and retires WAL!
        //    (b) Current Round-34 ordinary boundary WAL at EXACT `16,769,024` bytes (`MAX - 8192`)
        //        with `Swap` + empty `quarantine_path` requiring Pass 2b `BeforeDetach` /
        //        `DetachSucceeded` / `PreUnlink` / `Disposed` -> compacts + uses
        //        `RecoveryDisposition`, cleans up, commits, and retires WAL!
        {
            // (a) Historical Round 33 boundary (exact 16,776,704 bytes):
            let r33_boundary = MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES;
            assert_eq!(r33_boundary, 16_776_704);
            let tid_b33 = "019a0000-0000-7000-8000-000000000357";
            let target_b33 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_b33}.jsonl"));
            let q_b33 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_b33}.rm-r33-boundary"));
            let owned_b33 = b"OWNED_FILE_AT_R33_BOUNDARY_16776704";
            fs::write(&q_b33, owned_b33).unwrap();
            let b33_id = crate::brain::archive::stat_dev_ino_no_follow(&q_b33).unwrap();
            let b33_base = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_b33.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_b33.display().to_string(),
                    quarantine_path: q_b33.display().to_string(),
                    expected_dev_ino: b33_id,
                    expected_sha256: sha256::hex_bytes(owned_b33),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let b33_det = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_b33.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_b33.display().to_string(),
                    quarantine_path: q_b33.display().to_string(),
                    expected_dev_ino: b33_id,
                    state: crate::brain::archive::QuarantineDetachState::Detached,
                    detached_dev_ino: Some(b33_id),
                },
            })
            .unwrap();
            let wal_b33 = codex_thread_comp_wal_path(&codex_home, tid_b33);
            let buf_b33 = build_exact_len_wal(&b33_base, &b33_det, &b33_det, r33_boundary, true);
            fs::write(&wal_b33, &buf_b33).unwrap();
            let lock_b33 = acquire_codex_thread_writer_lock(&codex_home, tid_b33).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_b33, &lock_b33).expect(
                "R34 P1-02: exact 16,776,704-byte Round-33 boundary WAL MUST compact, dispose, commit, and retire!",
            );
            assert!(!q_b33.exists() && !target_b33.exists() && !wal_b33.exists());
            drop(lock_b33);

            // (b) Round-34 ordinary boundary (exact 16,769,024 bytes) needing Pass 2b `BeforeDetach`:
            let r34_ord_boundary =
                MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_ORDINARY_HEADROOM_BYTES;
            assert_eq!(r34_ord_boundary, 16_769_024);
            let tid_b34 = "019a0000-0000-7000-8000-000000000358";
            let target_b34 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_b34}.jsonl"));
            let owned_b34 = b"OWNED_EMPTY_Q_PASS2B_AT_ORD_LIMIT";
            fs::write(&target_b34, owned_b34).unwrap();
            let b34_id = crate::brain::archive::stat_dev_ino_no_follow(&target_b34).unwrap();
            let b34_intent = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_b34.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_b34.display().to_string(),
                    quarantine_path: String::new(), // Forces Pass 2b fresh `BeforeDetach` + full phases!
                    expected_dev_ino: b34_id,
                    expected_sha256: sha256::hex_bytes(owned_b34),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let wal_b34 = codex_thread_comp_wal_path(&codex_home, tid_b34);
            let buf_b34 =
                build_exact_len_wal(&b34_intent, &b34_intent, &b34_intent, r34_ord_boundary, true);
            fs::write(&wal_b34, &buf_b34).unwrap();
            let lock_b34 = acquire_codex_thread_writer_lock(&codex_home, tid_b34).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_b34, &lock_b34).expect(
                "R34 P1-02: exact 16,769,024-byte WAL needing Pass 2b BeforeDetach MUST compact, unlink, commit, and retire!",
            );
            assert!(!target_b34.exists() && !wal_b34.exists());
            drop(lock_b34);
        }

        // 5. R34-P1-03: Direct append onto an unterminated partial-tail Codex WAL (well below cap)
        //    MUST fail closed (`R34 P1-03`) without gluing a second JSON object onto the partial tail!
        {
            let tid_pt = "019a0000-0000-7000-8000-000000000359";
            let wal_pt = codex_thread_comp_wal_path(&codex_home, tid_pt);
            fs::create_dir_all(wal_pt.parent().unwrap()).unwrap();
            let partial = "{\"thread_id\":\"partial_tail";
            fs::write(&wal_pt, partial).unwrap();
            let target_pt = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_pt}.jsonl"));
            let err_pt = append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_pt,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_pt.display().to_string(),
                    quarantine_path: String::new(),
                    expected_dev_ino: (1, 2),
                    expected_sha256: sha256::hex_bytes(b"PT"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .expect_err("R34 P1-03: appending onto unterminated Codex WAL tail MUST fail closed!");
            assert!(format!("{err_pt:#}").contains("R34 P1-03"));
            assert_eq!(fs::read_to_string(&wal_pt).unwrap(), partial);
        }

        // 6. R34-P1-04: Malformed `expected_displaced_sha256` on backup-only `Swap` (holding genuine
        //    failed `B` at `target` and durable backup `A`), AND malformed `replacement_sha256` on
        //    `Swap` & `CreateOnlyStaging` MUST fail closed (`R34 P1-04`) BEFORE replacement
        //    classification or backup retirement, preserving target, backup, and byte-identical WAL!
        {
            // (a) Backup-only `Swap` with malformed `expected_displaced_sha256`:
            let tid_m1 = "019a0000-0000-7000-8000-00000000035a";
            let target_m1 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_m1}.jsonl"));
            let bak_m1 = codex_thread_comp_backup_path_unique(&codex_home, tid_m1);
            let orig_a = b"ORIG_A_BACKUP_ONLY_R35_P104";
            let failed_b = b"GENUINE_FAILED_B_AT_TARGET_R35_P104";
            fs::write(&target_m1, failed_b).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_m1,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_m1,
                Some(bak_id),
                &CodexCompWalRecord::Swap {
                    target_path: target_m1.display().to_string(),
                    swap_path: String::new(), // Backup-only Swap!
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: "malformed-not-64-hex!".to_string(),
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak_m1.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let wal_m1 = codex_thread_comp_wal_path(&codex_home, tid_m1);
            let wal_m1_before = fs::read(&wal_m1).unwrap();
            let lock_m1 = acquire_codex_thread_writer_lock(&codex_home, tid_m1).unwrap();
            let err_m1 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_m1, &lock_m1)
                .expect_err("R34 P1-04: malformed expected_displaced_sha256 on backup-only Swap MUST fail closed!");
            assert!(
                format!("{err_m1:#}").contains("R34 P1-04"),
                "expected R34 P1-04 error, got: {err_m1:#}"
            );
            assert_eq!(fs::read(&target_m1).unwrap(), failed_b);
            assert_eq!(fs::read(&bak_m1).unwrap(), orig_a);
            assert_eq!(fs::read(&wal_m1).unwrap(), wal_m1_before);
            drop(lock_m1);

            // (b) `Swap` with malformed `replacement_sha256` & `CreateOnlyStaging` with malformed `replacement_sha256`:
            for (idx, tid_m) in [
                (0, "019a0000-0000-7000-8000-00000000035b"),
                (1, "019a0000-0000-7000-8000-00000000035c"),
            ] {
                let target_m = codex_home
                    .join("sessions")
                    .join(format!("rollout-2026-12-17T00-00-00-{tid_m}.jsonl"));
                fs::write(&target_m, b"UNTOUCHED_MALFORMED_REPL_R35").unwrap();
                let rec = if idx == 0 {
                    CodexCompWalRecord::Swap {
                        target_path: target_m.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: "bad-repl-sha".to_string(),
                        expected_displaced_sha256: sha256::hex_bytes(b"OK_DISP"),
                        expected_displaced_dev_ino: None,
                        backup_path: None,
                        paired_swap_path: None,
                    }
                } else {
                    CodexCompWalRecord::CreateOnlyStaging {
                        target_path: target_m.display().to_string(),
                        staging_path: codex_home
                            .join("sessions")
                            .join(format!(".rollout-{tid_m}.tmp-bad"))
                            .display()
                            .to_string(),
                        staging_dev_ino: Some((1, 2)),
                        replacement_sha256: "bad-create-sha".to_string(),
                        expected_displaced_sha256: sha256::hex_bytes(b"OK_DISP_CREATE"),
                        expected_displaced_dev_ino: None,
                        backup_path: None,
                    }
                };
                append_codex_comp_wal_for_thread_with_backup_id(&codex_home, tid_m, None, &rec)
                    .unwrap();
                let wal_m = codex_thread_comp_wal_path(&codex_home, tid_m);
                let wal_m_before = fs::read(&wal_m).unwrap();
                let lock_m = acquire_codex_thread_writer_lock(&codex_home, tid_m).unwrap();
                let err_m =
                    reconcile_codex_compensation_wal_for_thread(&codex_home, tid_m, &lock_m)
                        .expect_err("R34 P1-04: malformed replacement_sha256 MUST fail closed!");
                assert!(
                    format!("{err_m:#}").contains("R34 P1-04"),
                    "case {idx}: expected R34 P1-04 error, got: {err_m:#}"
                );
                assert_eq!(fs::read(&target_m).unwrap(), b"UNTOUCHED_MALFORMED_REPL_R35");
                assert_eq!(fs::read(&wal_m).unwrap(), wal_m_before);
                drop(lock_m);
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 36 closure controls for Codex compensation WAL (`R35-P0-02`, `R35-P0-03`, `R35-P0-04`,
    /// `R35-P1-01`, `R35-P1-02`, `R35-P1-04`, `R35-P1-05`, plus §5 #2 irreducible distinct-UUID
    /// ~16 MiB WAL and §5 #3 negative interrupted-commit test where failed `B` is still live!).
    #[cfg(unix)]
    #[test]
    fn r36_codex_closure_all_blocking_and_high_controls() {
        use std::os::unix::fs::MetadataExt;

        let dir = std::env::temp_dir().join(format!("constant-r36-codex-{}", Uuid::new_v4()));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();

        // 1. R35-P0-02: Crash-safe recoverable WAL compaction under forced `ENOSYS` exchange
        //    fallback:
        //    (a) Crash strictly after syncing deterministic `.compact` and BEFORE `renameat` ->
        //        zero random `.quarantine-*` WAL siblings exist, both canonical WAL and `.compact`
        //        are discoverable, and restart cleans stale `.compact`, restores `A` over failed
        //        `B`, commits, and retires WAL + backup!
        //    (b) Canonical WAL absent while deterministic `.compact` survives -> recovery MUST NOT
        //        treat missing canonical WAL as done; promotes `.compact -> wal_path`, restores
        //        `A` over failed `B`, commits, and retires!
        //    (c) Corrupt `.compact` with missing canonical WAL -> FAILS CLOSED preserving target
        //        and backup!
        {
            // (a) Forced ENOSYS + crash before renameat + restart:
            let tid_a = "019a0000-0000-7000-8000-000000000361";
            let target_a = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_a}.jsonl"));
            let bak_a = codex_thread_comp_backup_path_unique(&codex_home, tid_a);
            let orig_a = b"ORIG_A_COMPACT_CRASH_R36_P002";
            let failed_b = b"FAILED_B_COMPACT_CRASH_R36_P002";
            fs::write(&target_a, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_a).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_a,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            for _ in 0..3 {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_a,
                    Some(bak_id),
                    &CodexCompWalRecord::Swap {
                        target_path: target_a.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: sha256::hex_bytes(failed_b),
                        expected_displaced_dev_ino: Some(b_id),
                        backup_path: Some(bak_a.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let wal_a = codex_thread_comp_wal_path(&codex_home, tid_a);
            let compact_a = codex_thread_comp_wal_compact_path(&codex_home, tid_a);
            let lock_a = acquire_codex_thread_writer_lock(&codex_home, tid_a).unwrap();

            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(16);
            TEST_FORCE_CODEX_COMPACT_ONCE.set(true);
            TEST_CODEX_COMPACT_ABORT_BEFORE_RENAME_ONCE.set(true);
            let err_c1 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_a, &lock_a)
                .expect_err("R35 P0-02: injected compaction crash before renameat must abort!");
            TEST_FORCE_CODEX_COMPACT_ONCE.set(false);
            TEST_CODEX_COMPACT_ABORT_BEFORE_RENAME_ONCE.set(false);
            assert!(
                format!("{err_c1:#}").contains("R35 P0-02"),
                "expected R35 P0-02 abort, got: {err_c1:#}"
            );
            assert!(
                wal_a.exists() && compact_a.exists(),
                "R35 P0-02: canonical WAL and deterministic .compact must BOTH exist on crash before renameat!"
            );
            // Assert ZERO random `.quarantine-*` siblings in `thread-writer-locks`:
            let random_q: Vec<_> = fs::read_dir(codex_home.join("thread-writer-locks"))
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(".quarantine-"))
                .collect();
            assert!(
                random_q.is_empty(),
                "R35 P0-02: WAL compaction MUST NEVER create random unrecoverable .quarantine-* siblings: {random_q:?}"
            );

            // Restart under continued forced ENOSYS: cleans `.compact`, restores `orig_a`, retires!
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_a, &lock_a)
                .expect("R35 P0-02: restart after compaction crash under ENOSYS must converge cleanly!");
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(0);
            assert_eq!(fs::read(&target_a).unwrap(), orig_a);
            assert!(!wal_a.exists() && !compact_a.exists() && !bak_a.exists());
            drop(lock_a);

            // (b) Missing canonical WAL while valid deterministic `.compact` survives:
            let tid_b = "019a0000-0000-7000-8000-000000000362";
            let target_b = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_b}.jsonl"));
            let bak_b = codex_thread_comp_backup_path_unique(&codex_home, tid_b);
            fs::write(&target_b, failed_b).unwrap();
            let b2_id = crate::brain::archive::stat_dev_ino_no_follow(&target_b).unwrap();
            let bak2_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_b,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let compact_b = codex_thread_comp_wal_compact_path(&codex_home, tid_b);
            let wal_b = codex_thread_comp_wal_path(&codex_home, tid_b);
            let line_b = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_b.to_string()),
                backup_dev_ino: Some(bak2_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_b.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(b2_id),
                    backup_path: Some(bak_b.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let body_b = format!("{line_b}\n");
            let seal_b = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_b.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Compacted {
                    wal_sha256: sha256::hex_bytes(body_b.as_bytes()),
                    replaced_wal_sha256: None,
                    replaced_wal_dev_ino: None,
                },
            })
            .unwrap();
            fs::write(&compact_b, format!("{body_b}{seal_b}\n")).unwrap();
            assert!(!wal_b.exists() && compact_b.exists());
            let lock_b = acquire_codex_thread_writer_lock(&codex_home, tid_b).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_b, &lock_b)
                .expect("R35 P0-02: surviving .compact with missing canonical WAL must promote and recover!");
            assert_eq!(
                fs::read(&target_b).unwrap(),
                orig_a,
                "R35 P0-02: MUST NOT treat missing canonical WAL as complete while .compact survives!"
            );
            assert!(!wal_b.exists() && !compact_b.exists() && !bak_b.exists());
            drop(lock_b);

            // (c) Corrupt `.compact` with missing canonical WAL fails closed!
            let tid_c = "019a0000-0000-7000-8000-000000000363";
            let compact_c = codex_thread_comp_wal_compact_path(&codex_home, tid_c);
            fs::write(&compact_c, b"NOT_VALID_JSON_COMPACT\n").unwrap();
            let lock_c = acquire_codex_thread_writer_lock(&codex_home, tid_c).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_c, &lock_c)
                .expect_err("R35 P0-02: corrupt .compact with missing canonical WAL MUST fail closed!");
            assert!(compact_c.exists());
            drop(lock_c);
        }

        // 2. R35-P1-01 & §5 #2: Irreducible-looking ~16 MiB WAL filled with thousands of DISTINCT
        //    UUID `CreateOnlyStaging` attempts (ZERO duplicate lines, ZERO blank lines!) + vacant
        //    `target` (exercising `C:4369` `RecoveryDisposition`) + durable backup `A` -> compacts
        //    superseded attempts while preserving `orig_backup_identities`, restores `A`, commits,
        //    and retires BOTH WAL AND backup!
        {
            let tid_irr = "019a0000-0000-7000-8000-000000000364";
            let target_irr = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_irr}.jsonl"));
            let bak_irr = codex_thread_comp_backup_path_unique(&codex_home, tid_irr);
            let orig_a = b"ORIG_A_IRREDUCIBLE_DISTINCT_UUID_WAL_R36";
            let failed_b = b"FAILED_B_IRREDUCIBLE_DISTINCT_UUID_WAL_R36";
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_irr,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let a_sha = sha256::hex_bytes(orig_a);
            let b_sha = sha256::hex_bytes(failed_b);
            let wal_irr = codex_thread_comp_wal_path(&codex_home, tid_irr);
            let mut raw = Vec::with_capacity(MAX_CODEX_COMP_WAL_BYTES);
            // Line 0: original backup-owning `Swap` (pins `orig_backup_identities[bak_irr] = bak_id`)
            let l0 = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(tid_irr.to_string()),
                backup_dev_ino: Some(bak_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_irr.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: a_sha.clone(),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: Some((11, 22)),
                    backup_path: Some(bak_irr.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            raw.extend_from_slice(&l0);
            raw.push(b'\n');
            // Fill to > 16,755,000 bytes with DISTINCT UUID `CreateOnlyStaging` lines (NO duplicates,
            // NO blank lines!) whose `.tmp-<uuid>` files were already cleaned up on disk:
            let mut attempt_no: u64 = 0;
            while raw.len() < MAX_CODEX_COMP_WAL_BYTES - 16 * 1024 {
                attempt_no += 1;
                let stg_path = codex_home.join("sessions").join(format!(
                    ".rollout-{tid_irr}.tmp-{:08x}-0000-7000-8000-{:012x}",
                    (attempt_no >> 32) as u32,
                    attempt_no & 0xffff_ffff_ffff
                ));
                let l = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_irr.to_string()),
                    backup_dev_ino: Some(bak_id),
                    record: CodexCompWalRecord::CreateOnlyStaging {
                        target_path: target_irr.display().to_string(),
                        staging_path: stg_path.display().to_string(),
                        staging_dev_ino: Some((100, attempt_no)),
                        replacement_sha256: a_sha.clone(),
                        expected_displaced_sha256: b_sha.clone(),
                        expected_displaced_dev_ino: Some((11, 22)),
                        backup_path: Some(bak_irr.display().to_string()),
                    },
                })
                .unwrap();
                if raw.len() + l.len() + 1 > MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES
                {
                    break;
                }
                raw.extend_from_slice(&l);
                raw.push(b'\n');
            }
            assert!(
                attempt_no > 10_000 && raw.len() > MAX_CODEX_COMP_WAL_BYTES - 32 * 1024,
                "fixture must contain >10k distinct UUID CreateOnlyStaging records near 16 MiB (got {attempt_no} lines, {} bytes)",
                raw.len()
            );
            fs::write(&wal_irr, &raw).unwrap();
            assert!(!target_irr.exists(), "target starts vacant exercising C:4369 RecoveryDisposition");
            let lock_irr = acquire_codex_thread_writer_lock(&codex_home, tid_irr).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_irr, &lock_irr).expect(
                "R35 P1-01: distinct-UUID ~16 MiB WAL MUST compact, restore A into vacant target, commit, and retire!",
            );
            assert_eq!(fs::read(&target_irr).unwrap(), orig_a);
            assert!(!bak_irr.exists(), "R35 P1-01: orig_backup_identities MUST survive compaction so backup retires cleanly!");
            assert!(!wal_irr.exists());
            drop(lock_irr);

            // Also verify lone historical `Disposed` with `det_id == None` survives compaction
            // (emitting `LegacyQuarantineDetachOutcome { detached: false }` predecessor!):
            let tid_ld = "019a0000-0000-7000-8000-000000000365";
            let target_ld = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_ld}.jsonl"));
            let q_ld = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_ld}.rm-lone-disp"));
            let wal_ld = codex_thread_comp_wal_path(&codex_home, tid_ld);
            let ld1 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_ld.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_ld.display().to_string(),
                    quarantine_path: q_ld.display().to_string(),
                    expected_dev_ino: (55, 66),
                    expected_sha256: sha256::hex_bytes(b"LONE_HIST_DISP"),
                    pre_unlink_guarded: false,
                    strict_pre_unlink_fenced: false,
                },
            })
            .unwrap();
            let ld2 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_ld.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::LegacyQuarantineDetachOutcome {
                    target_path: target_ld.display().to_string(),
                    quarantine_path: q_ld.display().to_string(),
                    detached: false,
                },
            })
            .unwrap();
            let ld3 = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_ld.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_ld.display().to_string(),
                    quarantine_path: q_ld.display().to_string(),
                    expected_dev_ino: (55, 66),
                    state: crate::brain::archive::QuarantineDetachState::Disposed,
                    detached_dev_ino: None,
                },
            })
            .unwrap();
            fs::write(&wal_ld, format!("{ld1}\n{ld2}\n{ld3}\n\n\n")).unwrap();
            let lock_ld = acquire_codex_thread_writer_lock(&codex_home, tid_ld).unwrap();
            TEST_FORCE_CODEX_COMPACT_ONCE.set(true);
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ld, &lock_ld)
                .expect("R35 P1-01: lone historical Disposed without det_id MUST emit legacy predecessor during compaction!");
            TEST_FORCE_CODEX_COMPACT_ONCE.set(false);
            assert!(!wal_ld.exists());
            drop(lock_ld);
        }

        // 3. §5 #3: Negative interrupted-commit test where `target` STILL holds failed `B` alongside
        //    a torn/unterminated `Committed` marker + durable backup `A`! Recovery MUST strip the
        //    torn `Committed` marker, RE-VERIFY live postconditions, REPLACE failed `B` with
        //    `orig_a` from backup `A`, commit, and retire BOTH backup and WAL!
        {
            let tid_tc = "019a0000-0000-7000-8000-000000000366";
            let target_tc = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_tc}.jsonl"));
            let bak_tc = codex_thread_comp_backup_path_unique(&codex_home, tid_tc);
            let orig_a = b"ORIG_A_TORN_COMMIT_NEGATIVE_R36";
            let failed_b = b"FAILED_B_STILL_LIVE_UNDER_TORN_COMMIT_R36";
            fs::write(&target_tc, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_tc).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_tc,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let wal_tc = codex_thread_comp_wal_path(&codex_home, tid_tc);
            let l_swap = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_tc.to_string()),
                backup_dev_ino: Some(bak_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_tc.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(b_id),
                    backup_path: Some(bak_tc.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let prefix = format!("{l_swap}\n");
            let prefix_sha = sha256::hex_bytes(prefix.as_bytes());
            let torn_committed = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_tc.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Committed {
                    wal_sha256: Some(prefix_sha),
                },
            })
            .unwrap();
            // Intentionally omit trailing `\n` on `Committed` while `target_tc` STILL holds `failed_b`!
            fs::write(&wal_tc, format!("{prefix}{torn_committed}")).unwrap();
            let lock_tc = acquire_codex_thread_writer_lock(&codex_home, tid_tc).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_tc, &lock_tc).expect(
                "R35 §5: torn Committed with failed B still live MUST re-verify, restore A, commit, and retire!",
            );
            assert_eq!(
                fs::read(&target_tc).unwrap(),
                orig_a,
                "R35 §5: recovery MUST replace live failed B with orig_a before retiring backup!"
            );
            assert!(!bak_tc.exists() && !wal_tc.exists());
            drop(lock_tc);
        }

        // 4. R35-P0-03 & R35-P0-04: Historical Round-33 intent-only Codex record fails closed on
        //    digest mismatch; Pass 0a crash after alias unlink persists `Unlinking` so subsequent
        //    target deletion + inode reuse at `Q` FAILS CLOSED refusing restoration!
        {
            let tid_hi = "019a0000-0000-7000-8000-000000000367";
            let target_hi = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_hi}.jsonl"));
            let q_hi = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_hi}.rm-r33-intent"));
            let reused = b"REUSED_INODE_UNDER_R33_CODEX_INTENT";
            fs::write(&q_hi, reused).unwrap();
            let q_id = crate::brain::archive::stat_dev_ino_no_follow(&q_hi).unwrap();
            let wal_hi = codex_thread_comp_wal_path(&codex_home, tid_hi);
            // Raw Round-33 JSON omitting `pre_unlink_guarded`:
            let raw_r33 = serde_json::json!({
                "thread_id": tid_hi,
                "kind": "quarantine_unlink",
                "target_path": target_hi.display().to_string(),
                "quarantine_path": q_hi.display().to_string(),
                "expected_dev_ino": [q_id.0, q_id.1],
                "expected_sha256": sha256::hex_bytes(b"ORIG_BEFORE_R33_CODEX_UNLINK")
            });
            fs::write(&wal_hi, format!("{raw_r33}\n")).unwrap();
            let lock_hi = acquire_codex_thread_writer_lock(&codex_home, tid_hi).unwrap();
            let err_hi = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_hi, &lock_hi)
                .expect_err("R35 P0-03: historical Round-33 intent-only mismatch MUST fail closed in Codex!");
            assert!(
                format!("{err_hi:#}").contains("R35 P0-03"),
                "expected R35 P0-03 error, got: {err_hi:#}"
            );
            assert!(!target_hi.exists() && fs::read(&q_hi).unwrap() == reused);
            drop(lock_hi);

            // R35-P0-04: Pass 0a crash after alias unlink -> delete target + reuse inode at Q -> fail closed!
            let tid_ru = "019a0000-0000-7000-8000-000000000368";
            let target_ru = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_ru}.jsonl"));
            let q_ru = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_ru}.rm-pass0a-reuse"));
            let orig_ru = b"ORIG_CODEX_PASS0A_ALIAS_R36";
            let indep_u = b"INDEP_REUSED_U_AFTER_PASS0A_R36";
            fs::write(&target_ru, orig_ru).unwrap();
            fs::hard_link(&target_ru, &q_ru).unwrap();
            let id_orig = crate::brain::archive::stat_dev_ino_no_follow(&target_ru).unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_ru,
                None,
                &CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_ru.display().to_string(),
                    quarantine_path: q_ru.display().to_string(),
                    expected_dev_ino: id_orig,
                    expected_sha256: sha256::hex_bytes(orig_ru),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            )
            .unwrap();
            let wal_ru = codex_thread_comp_wal_path(&codex_home, tid_ru);
            let lock_ru = acquire_codex_thread_writer_lock(&codex_home, tid_ru).unwrap();
            TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(true);
            let _ = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ru, &lock_ru)
                .expect_err("R35 P0-04: injected crash after Pass 0a alias unlink must abort!");
            TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.set(false);
            assert!(!q_ru.exists() && fs::symlink_metadata(&target_ru).unwrap().nlink() == 1);
            let wal_mid = fs::read_to_string(&wal_ru).unwrap();
            assert!(
                wal_mid.contains("\"unlinking\"") && !wal_mid.contains("\"disposed\""),
                "R35 P0-04: Pass 0a MUST persist Unlinking before unlinking alias, got: {wal_mid}"
            );
            fs::remove_file(&target_ru).unwrap();
            fs::write(&q_ru, indep_u).unwrap();
            let id_reused = crate::brain::archive::stat_dev_ino_no_follow(&q_ru).unwrap();
            let wal_rewritten = wal_mid.replace(
                &format!("[{},{}]", id_orig.0, id_orig.1),
                &format!("[{},{}]", id_reused.0, id_reused.1),
            );
            fs::write(&wal_ru, &wal_rewritten).unwrap();
            let err_ru = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ru, &lock_ru)
                .expect_err("R35 P0-04: post-Pass-0a-unlink inode reuse MUST fail closed!");
            assert!(
                format!("{err_ru:#}").contains("R33 P0-04")
                    || format!("{err_ru:#}").contains("R35 P0-03"),
                "expected post-unlink reuse rejection, got: {err_ru:#}"
            );
            assert!(!target_ru.exists() && fs::read(&q_ru).unwrap() == indep_u);
            drop(lock_ru);
        }

        // 5. R35-P1-02: Standalone `CreateOnlyStaging` with VALID `replacement_sha256`, MALFORMED
        //    `expected_displaced_sha256`, real durable backup `A`, and genuine failed `B` at
        //    `target` MUST fail closed (`R35 P1-02`) preserving `target == B`, backup `A`, and
        //    byte-identical WAL!
        {
            let tid_cs = "019a0000-0000-7000-8000-000000000369";
            let target_cs = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_cs}.jsonl"));
            let bak_cs = codex_thread_comp_backup_path_unique(&codex_home, tid_cs);
            let orig_a = b"ORIG_A_CREATE_ONLY_BAD_DISP_R36";
            let failed_b = b"FAILED_B_LIVE_CREATE_ONLY_BAD_DISP_R36";
            fs::write(&target_cs, failed_b).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_cs,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_cs,
                Some(bak_id),
                &CodexCompWalRecord::CreateOnlyStaging {
                    target_path: target_cs.display().to_string(),
                    staging_path: codex_home
                        .join("sessions")
                        .join(format!(".rollout-{tid_cs}.tmp-absent"))
                        .display()
                        .to_string(),
                    staging_dev_ino: Some((77, 88)),
                    replacement_sha256: sha256::hex_bytes(orig_a), // VALID 64-hex!
                    expected_displaced_sha256: "not-valid-hex-digest!".to_string(), // MALFORMED!
                    expected_displaced_dev_ino: None,
                    backup_path: Some(bak_cs.display().to_string()),
                },
            )
            .unwrap();
            let wal_cs = codex_thread_comp_wal_path(&codex_home, tid_cs);
            let wal_cs_before = fs::read(&wal_cs).unwrap();
            let lock_cs = acquire_codex_thread_writer_lock(&codex_home, tid_cs).unwrap();
            let err_cs = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_cs, &lock_cs)
                .expect_err("R35 P1-02: CreateOnlyStaging with malformed expected_displaced_sha256 MUST fail closed!");
            assert!(
                format!("{err_cs:#}").contains("R35 P1-02"),
                "expected R35 P1-02 error, got: {err_cs:#}"
            );
            assert_eq!(fs::read(&target_cs).unwrap(), failed_b);
            assert_eq!(fs::read(&bak_cs).unwrap(), orig_a);
            assert_eq!(fs::read(&wal_cs).unwrap(), wal_cs_before);
            drop(lock_cs);
        }

        // 6. R35-P1-04: Codex Pass 2 backup replay on a historical `Swap` with
        //    `expected_displaced_dev_ino: None` MUST serialize fresh `live_stat`'s `(dev, ino)` in
        //    the newly appended replay `Swap` record so `ExchangeDisplacedObserved` agrees on
        //    restart!
        {
            let tid_p104 = "019a0000-0000-7000-8000-00000000036a";
            let target_p104 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_p104}.jsonl"));
            let bak_p104 = codex_thread_comp_backup_path_unique(&codex_home, tid_p104);
            let orig_a = b"ORIG_A_PASS2_PINNED_LIVE_STAT_R36";
            let failed_b = b"FAILED_B_PASS2_PINNED_LIVE_STAT_R36";
            fs::write(&target_p104, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_p104).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_p104,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_p104,
                Some(bak_id),
                &CodexCompWalRecord::Swap {
                    target_path: target_p104.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: None, // Historical None!
                    backup_path: Some(bak_p104.display().to_string()),
                    paired_swap_path: None,
                },
            )
            .unwrap();
            let wal_p104 = codex_thread_comp_wal_path(&codex_home, tid_p104);
            let lock_p104 = acquire_codex_thread_writer_lock(&codex_home, tid_p104).unwrap();
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(true);
            let _ = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_p104, &lock_p104)
                .expect_err("expected injected abort before retire");
            TEST_ABORT_CODEX_RECONCILE_BEFORE_RETIRE_ONCE.set(false);
            let parsed = read_and_validate_codex_comp_wal(&codex_home, tid_p104, &wal_p104).unwrap();
            let saw_pinned_replay_swap = parsed.lines.iter().any(|l| {
                matches!(
                    &l.record,
                    CodexCompWalRecord::Swap {
                        swap_path,
                        expected_displaced_dev_ino,
                        ..
                    } if !swap_path.is_empty() && *expected_displaced_dev_ino == Some(b_id)
                )
            });
            assert!(
                saw_pinned_replay_swap,
                "R35 P1-04: Pass 2 replay Swap MUST serialize fresh live_stat dev_ino {b_id:?} instead of historical None!"
            );
            // Finish retiring cleanly:
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_p104, &lock_p104).unwrap();
            assert_eq!(fs::read(&target_p104).unwrap(), orig_a);
            assert!(!wal_p104.exists() && !bak_p104.exists());
            drop(lock_p104);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r37_codex_closure_all_blocking_and_high_controls() {
        use std::os::unix::fs::MetadataExt;

        let dir = std::env::temp_dir().join(format!("constant-r37-codex-{}", Uuid::new_v4()));
        let codex_home = dir.join("codex");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();

        let orig_a = b"ORIG_ROLLOUT_A_R37_CODEX\n";
        let failed_b = b"FAILED_ROLLOUT_B_R37_CODEX\n";

        let write_sealed_compact = |tid: &str, body_lines: &str| {
            let compact_p = codex_thread_comp_wal_compact_path(&codex_home, tid);
            let seal = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Compacted {
                    wal_sha256: sha256::hex_bytes(body_lines.as_bytes()),
                    replaced_wal_sha256: None,
                    replaced_wal_dev_ino: None,
                },
            })
            .unwrap();
            fs::write(&compact_p, format!("{body_lines}{seal}\n")).unwrap();
            compact_p
        };

        // 1. R36-P0-04 #1: Global sweep `reconcile_all_pending_codex_comp_wals` discovers a
        //    standalone sealed `.jsonl.compact` (canonical `.jsonl` absent!), promotes it,
        //    restores `orig_a` over `failed_b`, commits, and retires!
        {
            let tid_gs = "019a0000-0000-7000-8000-000000000371";
            let target_gs = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_gs}.jsonl"));
            let bak_gs = codex_thread_comp_backup_path_unique(&codex_home, tid_gs);
            fs::write(&target_gs, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_gs).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_gs,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let swap_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_gs.to_string()),
                backup_dev_ino: Some(bak_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_gs.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(b_id),
                    backup_path: Some(bak_gs.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let compact_gs = write_sealed_compact(tid_gs, &format!("{swap_line}\n"));
            let wal_gs = codex_thread_comp_wal_path(&codex_home, tid_gs);
            assert!(!wal_gs.exists() && compact_gs.exists());

            let unresolved = reconcile_all_pending_codex_comp_wals(&codex_home).unwrap();
            assert!(
                unresolved.is_empty(),
                "R36 P0-04 #1: global sweep must discover & reconcile standalone .compact cleanly, got: {unresolved:?}"
            );
            assert_eq!(fs::read(&target_gs).unwrap(), orig_a);
            assert!(!wal_gs.exists() && !compact_gs.exists() && !bak_gs.exists());
        }

        // 2. R36-P0-04 #2: Interrupted fallback promotion leaving an EXACT 2-link
        //    `(wal_path, compact_path)` pair (`st_nlink == 2`) recovers cleanly on restart;
        //    negative control: `.compact` hard-linked to an UNRELATED 3rd file MUST fail closed!
        {
            let tid_2l = "019a0000-0000-7000-8000-000000000372";
            let target_2l = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_2l}.jsonl"));
            let bak_2l = codex_thread_comp_backup_path_unique(&codex_home, tid_2l);
            fs::write(&target_2l, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_2l).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_2l,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let swap_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_2l.to_string()),
                backup_dev_ino: Some(bak_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_2l.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(b_id),
                    backup_path: Some(bak_2l.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let compact_2l = write_sealed_compact(tid_2l, &format!("{swap_line}\n"));
            let wal_2l = codex_thread_comp_wal_path(&codex_home, tid_2l);
            // Simulate crash strictly between fallback `linkat(compact -> wal)` and `unlinkat(compact)`:
            fs::hard_link(&compact_2l, &wal_2l).unwrap();
            assert_eq!(fs::symlink_metadata(&wal_2l).unwrap().nlink(), 2);
            assert_eq!(fs::symlink_metadata(&compact_2l).unwrap().nlink(), 2);
            let lock_2l = acquire_codex_thread_writer_lock(&codex_home, tid_2l).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_2l, &lock_2l)
                .expect("R36 P0-04 #2: exact 2-link (wal, compact) promotion pair MUST recover cleanly!");
            assert_eq!(fs::read(&target_2l).unwrap(), orig_a);
            assert!(!wal_2l.exists() && !compact_2l.exists() && !bak_2l.exists());
            drop(lock_2l);

            // Negative control: `.compact` hard-linked to an UNRELATED 3rd file -> MUST fail closed!
            let tid_ext = "019a0000-0000-7000-8000-000000000373";
            let target_ext = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_ext}.jsonl"));
            let bak_ext = codex_thread_comp_backup_path_unique(&codex_home, tid_ext);
            fs::write(&target_ext, failed_b).unwrap();
            let be_id = crate::brain::archive::stat_dev_ino_no_follow(&target_ext).unwrap();
            let bake_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_ext,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let line_ext = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_ext.to_string()),
                backup_dev_ino: Some(bake_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_ext.display().to_string(),
                    swap_path: String::new(),
                    staging_dev_ino: None,
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(be_id),
                    backup_path: Some(bak_ext.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let wal_ext = codex_thread_comp_wal_path(&codex_home, tid_ext);
            fs::write(&wal_ext, format!("{line_ext}\n")).unwrap();
            let compact_ext = write_sealed_compact(tid_ext, &format!("{line_ext}\n"));
            let ext_link = codex_home.join("thread-writer-locks").join("external-hardlink.dat");
            fs::hard_link(&compact_ext, &ext_link).unwrap();
            let lock_ext = acquire_codex_thread_writer_lock(&codex_home, tid_ext).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ext, &lock_ext)
                .expect_err("R36 P0-04 #2 negative control: externally hard-linked .compact MUST fail closed!");
            assert!(compact_ext.exists() && ext_link.exists());
            let _ = fs::remove_file(&ext_link);
            let _ = fs::remove_file(&compact_ext);
            let _ = fs::remove_file(&wal_ext);
            let _ = fs::remove_file(&bak_ext);
            drop(lock_ext);
        }

        // 3. R36-P0-04 #3: Parseable-but-UNSEALED `.compact` (newline-terminated prefix missing
        //    `Compacted { wal_sha256 }`), tampered seal digest, AND torn tail on `.compact` MUST
        //    ALL FAIL CLOSED (`R36 P0-04`) when canonical WAL is absent!
        {
            let tid_us = "019a0000-0000-7000-8000-000000000374";
            let target_us = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_us}.jsonl"));
            let q_us = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_us}.rm-unsealed"));
            let compact_us = codex_thread_comp_wal_compact_path(&codex_home, tid_us);
            let wal_us = codex_thread_comp_wal_path(&codex_home, tid_us);
            let intent_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_us.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_us.display().to_string(),
                    quarantine_path: q_us.display().to_string(),
                    expected_dev_ino: (99, 99),
                    expected_sha256: sha256::hex_bytes(b"ORIG_UNSEALED_R37"),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            let lock_us = acquire_codex_thread_writer_lock(&codex_home, tid_us).unwrap();

            // (a) Valid newline-terminated intent missing `Compacted` seal:
            fs::write(&compact_us, format!("{intent_line}\n")).unwrap();
            let err_us = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_us, &lock_us)
                .expect_err("R36 P0-04 #3: unsealed .compact prefix MUST NOT be promoted!");
            assert!(
                format!("{err_us:#}").contains("R36 P0-04"),
                "expected R36 P0-04 unsealed error, got: {err_us:#}"
            );
            assert!(!wal_us.exists() && compact_us.exists());

            // (b) Tampered `Compacted { wal_sha256 }` digest:
            let bad_seal = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_us.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Compacted {
                    wal_sha256: "0".repeat(64),
                    replaced_wal_sha256: None,
                    replaced_wal_dev_ino: None,
                },
            })
            .unwrap();
            fs::write(&compact_us, format!("{intent_line}\n{bad_seal}\n")).unwrap();
            let err_bad = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_us, &lock_us)
                .expect_err("R36 P0-04 #3: mismatched Compacted digest MUST fail closed!");
            assert!(
                format!("{err_bad:#}").contains("R36 P0-04"),
                "expected R36 P0-04 tampered digest error, got: {err_bad:#}"
            );
            assert!(!wal_us.exists() && compact_us.exists());

            // (c) Torn unterminated tail after valid intent:
            fs::write(&compact_us, format!("{intent_line}\n{{\"thread_id\":\"{tid_us}\",\"torn")).unwrap();
            let err_torn = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_us, &lock_us)
                .expect_err("R36 P0-04 #3: torn .compact tail MUST fail closed!");
            assert!(
                format!("{err_torn:#}").contains("R36 P0-04"),
                "expected R36 P0-04 torn error, got: {err_torn:#}"
            );
            assert!(!wal_us.exists() && compact_us.exists());
            let _ = fs::remove_file(&compact_us);
            drop(lock_us);
        }

        // 4. R36-P0-04 #4: Post-install pre-fsync crash recovery (`TEST_CODEX_COMPACT_ABORT_AFTER_INSTALL_BEFORE_SYNC_ONCE`)!
        {
            let tid_ps = "019a0000-0000-7000-8000-000000000375";
            let target_ps = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_ps}.jsonl"));
            let bak_ps = codex_thread_comp_backup_path_unique(&codex_home, tid_ps);
            fs::write(&target_ps, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_ps).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_ps,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            for _ in 0..3 {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_ps,
                    Some(bak_id),
                    &CodexCompWalRecord::Swap {
                        target_path: target_ps.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: sha256::hex_bytes(failed_b),
                        expected_displaced_dev_ino: Some(b_id),
                        backup_path: Some(bak_ps.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let wal_ps = codex_thread_comp_wal_path(&codex_home, tid_ps);
            let compact_ps = codex_thread_comp_wal_compact_path(&codex_home, tid_ps);
            let lock_ps = acquire_codex_thread_writer_lock(&codex_home, tid_ps).unwrap();
            TEST_FORCE_CODEX_COMPACT_ONCE.set(true);
            TEST_CODEX_COMPACT_ABORT_AFTER_INSTALL_BEFORE_SYNC_ONCE.set(true);
            let err_ps = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ps, &lock_ps)
                .expect_err("R36 P0-04 #4: injected post-install pre-fsync crash must abort!");
            TEST_FORCE_CODEX_COMPACT_ONCE.set(false);
            TEST_CODEX_COMPACT_ABORT_AFTER_INSTALL_BEFORE_SYNC_ONCE.set(false);
            assert!(format!("{err_ps:#}").contains("R36 P0-04"));
            assert!(wal_ps.exists());
            let mid_parsed = read_and_validate_codex_comp_wal(&codex_home, tid_ps, &wal_ps).unwrap();
            assert!(
                mid_parsed.is_compaction_sealed,
                "R36 P0-04 #4: newly installed WAL must already carry valid Compacted seal!"
            );
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ps, &lock_ps)
                .expect("R36 P0-04 #4: restart after post-install pre-fsync crash must converge cleanly!");
            assert_eq!(fs::read(&target_ps).unwrap(), orig_a);
            assert!(!wal_ps.exists() && !compact_ps.exists() && !bak_ps.exists());
            drop(lock_ps);
        }

        // 5. R36-P0-05: (a) Repeated interrupted intent-only `QuarantineUnlink` WAL at EXACT
        //    `16,776,704` bytes (`MAX - 512`) with thousands of distinct `.rm-*` UUIDs + live
        //    failed `B` at `target` compacts to O(1), unlinks failed `B`, commits, and retires!
        //    (b) True IRREDUCIBLE near-cap WAL negative control (`16,776,704` bytes) fails closed
        //    leaving the canonical WAL byte-identically intact!
        {
            let cap_boundary = MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES;
            assert_eq!(cap_boundary, 16_776_704);

            // (a) Reducible repeated interrupted intent-only `QuarantineUnlink` WAL at EXACT 16,776,704 bytes:
            let tid_qcap = "019a0000-0000-7000-8000-000000000376";
            let target_qcap = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_qcap}.jsonl"));
            fs::write(&target_qcap, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_qcap).unwrap();
            let b_sha = sha256::hex_bytes(failed_b);

            let make_q_line = |q_path: String| -> Vec<u8> {
                let mut v = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_qcap.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineUnlink {
                        target_path: target_qcap.display().to_string(),
                        quarantine_path: q_path,
                        expected_dev_ino: b_id,
                        expected_sha256: b_sha.clone(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                })
                .unwrap();
                v.push(b'\n');
                v
            };

            let base_line = make_q_line(String::new());
            let sample_fixed = make_q_line(
                codex_home
                    .join("sessions")
                    .join(".rollout-r37.rm-00000000")
                    .display()
                    .to_string(),
            );
            let sample_min = make_q_line(
                codex_home
                    .join("sessions")
                    .join(".rollout-r37.rm-00")
                    .display()
                    .to_string(),
            );
            let fixed_len = sample_fixed.len();
            let min_len = sample_min.len();
            let pad_slots = (fixed_len / 80).max(4);
            let mut n_fixed = (cap_boundary - base_line.len() - pad_slots * min_len) / fixed_len;
            while cap_boundary - base_line.len() - n_fixed * fixed_len < pad_slots * min_len {
                n_fixed -= 1;
            }
            let rem = cap_boundary - base_line.len() - n_fixed * fixed_len;
            let extra = rem - pad_slots * min_len;

            let mut wal_bytes = Vec::with_capacity(cap_boundary);
            wal_bytes.extend_from_slice(&base_line);
            for i in 0..n_fixed {
                wal_bytes.extend_from_slice(&make_q_line(
                    codex_home
                        .join("sessions")
                        .join(format!(".rollout-r37.rm-{i:08}"))
                        .display()
                        .to_string(),
                ));
            }
            for s in 0..pad_slots {
                let p_len = extra / pad_slots + usize::from(s < (extra % pad_slots));
                let fname = format!(".rollout-r37.rm-{s:02}{}", "p".repeat(p_len));
                assert!(
                    fname.len() <= 200,
                    "R37 §5: padding basename must stay well below 255-byte NAME_MAX (got {})",
                    fname.len()
                );
                wal_bytes.extend_from_slice(&make_q_line(
                    codex_home
                        .join("sessions")
                        .join(&fname)
                        .display()
                        .to_string(),
                ));
            }
            assert_eq!(
                wal_bytes.len(),
                cap_boundary,
                "R36 P0-05: WAL fixture must be EXACTLY 16,776,704 bytes!"
            );
            let wal_qcap = codex_thread_comp_wal_path(&codex_home, tid_qcap);
            fs::write(&wal_qcap, &wal_bytes).unwrap();
            let lock_qcap = acquire_codex_thread_writer_lock(&codex_home, tid_qcap).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_qcap, &lock_qcap)
                .expect("R36 P0-05: exact 16,776,704-byte repeated intent-only WAL MUST compact, unlink failed B, commit, and retire!");
            assert!(!target_qcap.exists(), "R36 P0-05: failed B must be cleanly unlinked!");
            assert!(!wal_qcap.exists(), "R36 P0-05: WAL must retire cleanly!");
            drop(lock_qcap);

            // (b) True IRREDUCIBLE near-cap WAL negative control: distinct non-collapsible
            //     `(target, (777, idx), sha)` authorization records filling WAL to exact
            //     `16,776,704` bytes -> compaction CANNOT shrink it, mandatory `BeforeDetach`
            //     append MUST fail closed preserving canonical WAL byte-identically!
            let tid_irr = "019a0000-0000-7000-8000-000000000377";
            let target_irr = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_irr}.jsonl"));
            fs::write(&target_irr, failed_b).unwrap();
            let bi_id = crate::brain::archive::stat_dev_ino_no_follow(&target_irr).unwrap();
            let make_irr_line = |dev_ino: (u64, u64), q_path: String| -> Vec<u8> {
                let mut v = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_irr.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineUnlink {
                        target_path: target_irr.display().to_string(),
                        quarantine_path: q_path,
                        expected_dev_ino: dev_ino,
                        expected_sha256: b_sha.clone(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                })
                .unwrap();
                v.push(b'\n');
                v
            };
            let first_live = make_irr_line(bi_id, String::new());
            let fixed_irr = make_irr_line((777_000_000, 10_000_000), String::new());
            let min_irr_q = make_irr_line(
                (777_000_001, 10),
                codex_home
                    .join("sessions")
                    .join(".rollout-irr.rm-00")
                    .display()
                    .to_string(),
            );
            let f_len = fixed_irr.len();
            let m_len = min_irr_q.len();
            let pad_slots_i = (f_len / 80).max(4);
            let mut n_irr = (cap_boundary - first_live.len() - pad_slots_i * m_len) / f_len;
            while cap_boundary - first_live.len() - n_irr * f_len < pad_slots_i * m_len {
                n_irr -= 1;
            }
            let rem_i = cap_boundary - first_live.len() - n_irr * f_len;
            let extra_i = rem_i - pad_slots_i * m_len;

            let mut irr_bytes = Vec::with_capacity(cap_boundary);
            irr_bytes.extend_from_slice(&first_live);
            for i in 0..n_irr {
                irr_bytes.extend_from_slice(&make_irr_line(
                    (777_000_000, 10_000_000 + i as u64),
                    String::new(),
                ));
            }
            for s in 0..pad_slots_i {
                let p_len = extra_i / pad_slots_i + usize::from(s < (extra_i % pad_slots_i));
                let fname = format!(".rollout-irr.rm-{s:02}{}", "p".repeat(p_len));
                assert!(
                    fname.len() <= 200,
                    "R37 §5: irreducible padding basename must stay well below 255-byte NAME_MAX (got {})",
                    fname.len()
                );
                irr_bytes.extend_from_slice(&make_irr_line(
                    (777_000_001, 10 + s as u64),
                    codex_home
                        .join("sessions")
                        .join(&fname)
                        .display()
                        .to_string(),
                ));
            }
            assert_eq!(irr_bytes.len(), cap_boundary);
            let irr_sha_before = sha256::hex_bytes(&irr_bytes);
            let wal_irr = codex_thread_comp_wal_path(&codex_home, tid_irr);
            fs::write(&wal_irr, &irr_bytes).unwrap();
            let lock_irr = acquire_codex_thread_writer_lock(&codex_home, tid_irr).unwrap();
            let err_irr = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_irr, &lock_irr)
                .expect_err("R36 P0-05 negative control: true irreducible 16,776,704-byte WAL MUST fail closed!");
            assert!(
                format!("{err_irr:#}").contains("R32 P1-05")
                    || format!("{err_irr:#}").contains("R33 P1-04"),
                "expected cap-limit error on irreducible WAL, got: {err_irr:#}"
            );
            assert_eq!(
                sha256::hex_bytes(&fs::read(&wal_irr).unwrap()),
                irr_sha_before,
                "R36 P0-05 negative control: failed irreducible compaction/write MUST leave canonical WAL byte-identically intact!"
            );
            assert_eq!(fs::read(&target_irr).unwrap(), failed_b);
            let _ = fs::remove_file(&wal_irr);
            drop(lock_irr);
        }

        // 6. R36-P0-01: Raw Round-35 Codex `DetachedGuarded` WAL (omitting `pre_unlink_guarded`)
        //    with reused-inode occupant at `Q` and vacant `target` MUST FAIL CLOSED (`R36 P0-01`)!
        {
            let tid_r35 = "019a0000-0000-7000-8000-000000000378";
            let target_r35 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_r35}.jsonl"));
            let q_r35 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_r35}.rm-r35-dg"));
            let reused = b"REUSED_INODE_UNDER_R35_CODEX_DG";
            fs::write(&q_r35, reused).unwrap();
            let q_id = crate::brain::archive::stat_dev_ino_no_follow(&q_r35).unwrap();
            let raw_intent = serde_json::json!({
                "thread_id": tid_r35,
                "kind": "quarantine_unlink",
                "target_path": target_r35.display().to_string(),
                "quarantine_path": q_r35.display().to_string(),
                "expected_dev_ino": [q_id.0, q_id.1],
                "expected_sha256": sha256::hex_bytes(b"ORIG_BEFORE_R35_CODEX_ALIAS_DROP")
            });
            let raw_dg = serde_json::json!({
                "thread_id": tid_r35,
                "kind": "quarantine_detach_outcome",
                "target_path": target_r35.display().to_string(),
                "quarantine_path": q_r35.display().to_string(),
                "expected_dev_ino": [q_id.0, q_id.1],
                "state": "detached_guarded",
                "detached_dev_ino": [q_id.0, q_id.1]
            });
            let wal_r35 = codex_thread_comp_wal_path(&codex_home, tid_r35);
            fs::write(&wal_r35, format!("{raw_intent}\n{raw_dg}\n")).unwrap();
            let lock_r35 = acquire_codex_thread_writer_lock(&codex_home, tid_r35).unwrap();
            let err_r35 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_r35, &lock_r35)
                .expect_err("R36 P0-01: raw Round-35 Codex DetachedGuarded WAL MUST fail closed on digest mismatch!");
            assert!(
                format!("{err_r35:#}").contains("R36 P0-01"),
                "expected R36 P0-01 rejection, got: {err_r35:#}"
            );
            assert!(!target_r35.exists() && fs::read(&q_r35).unwrap() == reused);
            drop(lock_r35);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r38_codex_closure_all_blocking_and_high_controls() {
        let dir = std::env::temp_dir().join(format!("constant-r38-codex-{}", Uuid::new_v4()));
        let codex_home = dir.join("codex-home");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();
        let orig_a = b"{\"role\":\"user\",\"content\":\"ORIG_A_R38_CODEX\"}\n";
        let failed_b = b"{\"role\":\"user\",\"content\":\"FAILED_B_R38_CODEX\"}\n";

        // 1. R37-P0-02: Raw Round-36 Codex WAL carrying `"pre_unlink_guarded": true` (omitting
        //    `"strict_pre_unlink_fenced"`) + `detached_guarded` with digest-mismatched reused
        //    inode at `Q` and vacant `target` MUST FAIL CLOSED (`R36 P0-01`)!
        {
            let tid_r36 = "019a0000-0000-7000-8000-000000000381";
            let target_r36 = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_r36}.jsonl"));
            let q_r36 = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_r36}.rm-r36-dg"));
            let reused = b"REUSED_INODE_UNDER_R36_CODEX_DG";
            fs::write(&q_r36, reused).unwrap();
            let q_id = crate::brain::archive::stat_dev_ino_no_follow(&q_r36).unwrap();
            let raw_intent = serde_json::json!({
                "thread_id": tid_r36,
                "kind": "quarantine_unlink",
                "target_path": target_r36.display().to_string(),
                "quarantine_path": q_r36.display().to_string(),
                "expected_dev_ino": [q_id.0, q_id.1],
                "expected_sha256": sha256::hex_bytes(b"ORIG_BEFORE_R36_CODEX_ALIAS_DROP"),
                "pre_unlink_guarded": true
            });
            let raw_dg = serde_json::json!({
                "thread_id": tid_r36,
                "kind": "quarantine_detach_outcome",
                "target_path": target_r36.display().to_string(),
                "quarantine_path": q_r36.display().to_string(),
                "expected_dev_ino": [q_id.0, q_id.1],
                "state": "detached_guarded",
                "detached_dev_ino": [q_id.0, q_id.1]
            });
            let wal_r36 = codex_thread_comp_wal_path(&codex_home, tid_r36);
            fs::write(&wal_r36, format!("{raw_intent}\n{raw_dg}\n")).unwrap();
            let lock_r36 = acquire_codex_thread_writer_lock(&codex_home, tid_r36).unwrap();
            let err_r36 = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_r36, &lock_r36)
                .expect_err("R37 P0-02: raw Round-36 Codex DetachedGuarded WAL MUST fail closed on digest mismatch!");
            assert!(
                format!("{err_r36:#}").contains("R36 P0-01"),
                "expected R36 P0-01 rejection, got: {err_r36:#}"
            );
            assert!(!target_r36.exists() && fs::read(&q_r36).unwrap() == reused);
            let _ = fs::remove_file(&wal_r36);
            drop(lock_r36);
        }

        // 2. R37-P0-05:
        //    (a) Crash strictly AFTER compaction exchange and BEFORE displaced `.compact` unlink:
        //        both sealed canonical `wal_path` AND displaced predecessor `.compact` exist on
        //        disk -> restart authenticates displaced predecessor via `replaced_wal_*`, unlinks
        //        `.compact`, restores `orig_a`, commits, and retires cleanly!
        //    (b) Negative control: sealed canonical `wal_path` alongside an UNRELATED valid
        //        replacement WAL `X` at `.compact` (not matching `replaced_wal_*`) -> restart MUST
        //        FAIL CLOSED (`R37 P0-05`) preserving BOTH `wal_path` and `X` untouched!
        //    (c) Forced non-exchange `renameat` fallback (`TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT`)
        //        MUST actually be consulted & consumed to 0 and install cleanly!
        {
            // (a) Post-exchange pre-displaced-unlink crash recovery:
            let tid_pe = "019a0000-0000-7000-8000-000000000382";
            let target_pe = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_pe}.jsonl"));
            let bak_pe = codex_thread_comp_backup_path_unique(&codex_home, tid_pe);
            fs::write(&target_pe, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_pe).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_pe,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            for _ in 0..3 {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_pe,
                    Some(bak_id),
                    &CodexCompWalRecord::Swap {
                        target_path: target_pe.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: sha256::hex_bytes(failed_b),
                        expected_displaced_dev_ino: Some(b_id),
                        backup_path: Some(bak_pe.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let wal_pe = codex_thread_comp_wal_path(&codex_home, tid_pe);
            let compact_pe = codex_thread_comp_wal_compact_path(&codex_home, tid_pe);
            let orig_wal_bytes = fs::read(&wal_pe).unwrap();
            let orig_wal_id = crate::brain::archive::stat_dev_ino_no_follow(&wal_pe).unwrap();
            let lock_pe = acquire_codex_thread_writer_lock(&codex_home, tid_pe).unwrap();
            TEST_FORCE_CODEX_COMPACT_ONCE.set(true);
            TEST_CODEX_COMPACT_ABORT_AFTER_EXCHANGE_BEFORE_DISPLACED_UNLINK_ONCE.set(true);
            let err_pe = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_pe, &lock_pe)
                .expect_err("R37 P0-05(a): injected crash after exchange before displaced unlink must abort!");
            TEST_FORCE_CODEX_COMPACT_ONCE.set(false);
            TEST_CODEX_COMPACT_ABORT_AFTER_EXCHANGE_BEFORE_DISPLACED_UNLINK_ONCE.set(false);
            assert!(format!("{err_pe:#}").contains("R37 P0-05"));
            assert!(wal_pe.exists() && compact_pe.exists());
            assert_eq!(
                fs::read(&compact_pe).unwrap(),
                orig_wal_bytes,
                "R37 P0-05(a): displaced predecessor must reside at .compact before unlink!"
            );
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&compact_pe).unwrap(),
                orig_wal_id
            );
            let mid_wal = read_and_validate_codex_comp_wal(&codex_home, tid_pe, &wal_pe).unwrap();
            assert!(mid_wal.is_compaction_sealed);
            assert_eq!(
                mid_wal.compaction_replaced_wal,
                Some((Some(sha256::hex_bytes(&orig_wal_bytes)), Some(orig_wal_id)))
            );

            // (b) Negative control: BEFORE letting restart retire `.compact`, temporarily replace
            //     `.compact` with an UNRELATED valid replacement WAL `X` -> MUST FAIL CLOSED
            //     preserving `X` byte-identically intact!
            let foreign_x_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_pe.to_string()),
                backup_dev_ino: Some(bak_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_pe.display().to_string(),
                    swap_path: codex_home
                        .join("sessions")
                        .join(".rollout-foreign-x.swap-0001")
                        .display()
                        .to_string(),
                    staging_dev_ino: Some((888, 999)),
                    replacement_sha256: sha256::hex_bytes(b"FOREIGN_WAL_X_REPLACEMENT"),
                    expected_displaced_sha256: sha256::hex_bytes(failed_b),
                    expected_displaced_dev_ino: Some(b_id),
                    backup_path: Some(bak_pe.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            let foreign_x_bytes = format!("{foreign_x_line}\n").into_bytes();
            let saved_disp = dir.join("saved-displaced-predecessor.wal");
            fs::rename(&compact_pe, &saved_disp).unwrap();
            fs::write(&compact_pe, &foreign_x_bytes).unwrap();
            let err_fx = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_pe, &lock_pe)
                .expect_err("R37 P0-05(b) negative control: unauthenticated displaced replacement WAL X at .compact MUST fail closed!");
            assert!(
                format!("{err_fx:#}").contains("R37 P0-05"),
                "expected R37 P0-05 refusal, got: {err_fx:#}"
            );
            assert_eq!(
                fs::read(&compact_pe).unwrap(),
                foreign_x_bytes,
                "R37 P0-05(b) negative control: independent replacement WAL X at .compact MUST be preserved untouched!"
            );
            // Restore genuine displaced predecessor (same inode `orig_wal_id`!) and confirm clean convergence!
            fs::remove_file(&compact_pe).unwrap();
            fs::rename(&saved_disp, &compact_pe).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_pe, &lock_pe)
                .expect("R37 P0-05(a): restart with authenticated displaced predecessor must converge cleanly!");
            assert_eq!(fs::read(&target_pe).unwrap(), orig_a);
            assert!(!wal_pe.exists() && !compact_pe.exists() && !bak_pe.exists());
            drop(lock_pe);

            // (c) Forced non-exchange `renameat` compaction fallback actually consumes override!
            let tid_fb = "019a0000-0000-7000-8000-000000000383";
            let target_fb = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_fb}.jsonl"));
            let bak_fb = codex_thread_comp_backup_path_unique(&codex_home, tid_fb);
            fs::write(&target_fb, failed_b).unwrap();
            let bfb_id = crate::brain::archive::stat_dev_ino_no_follow(&target_fb).unwrap();
            let bakfb_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_fb,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            for _ in 0..3 {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_fb,
                    Some(bakfb_id),
                    &CodexCompWalRecord::Swap {
                        target_path: target_fb.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: sha256::hex_bytes(failed_b),
                        expected_displaced_dev_ino: Some(bfb_id),
                        backup_path: Some(bak_fb.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let wal_fb = codex_thread_comp_wal_path(&codex_home, tid_fb);
            let compact_fb = codex_thread_comp_wal_compact_path(&codex_home, tid_fb);
            let lock_fb = acquire_codex_thread_writer_lock(&codex_home, tid_fb).unwrap();
            TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT.set(0);
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(1);
            TEST_FORCE_CODEX_COMPACT_ONCE.set(true);
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_fb, &lock_fb)
                .expect("R37 P0-05(c): forced renameat compaction fallback must converge cleanly!");
            assert_eq!(
                TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT.get(),
                1,
                "R38 §5: compaction itself MUST have executed the renameat fallback branch!"
            );
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(0);
            TEST_FORCE_CODEX_COMPACT_ONCE.set(false);
            assert_eq!(fs::read(&target_fb).unwrap(), orig_a);
            assert!(!wal_fb.exists() && !compact_fb.exists() && !bak_fb.exists());
            drop(lock_fb);
        }

        // 3. R37-P0-06: Complete-lifecycle capacity preflight on irreducible near-cap WALs:
        //    (a) Space for `BeforeDetach` alone (NOT full `BeforeDetach..Disposed`) -> MUST fail
        //        closed strictly BEFORE detaching `target` (target intact, WAL unchanged)!
        //    (b) Active `DetachedGuarded` with space for `PreUnlink` alone (NOT `PreUnlink +
        //        Disposed`) -> MUST fail closed strictly BEFORE unlinking `q` (`q` intact, WAL
        //        unchanged — NEVER physically deleting `q` and wedging in `Unlinking`)!
        {
            let cap_boundary = MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES;
            let b_sha = sha256::hex_bytes(failed_b);

            let build_irreducible_to_len = |tid: &str,
                                            target_p: &Path,
                                            prefix: &[u8],
                                            desired_total: usize|
             -> Vec<u8> {
                let make_pad_line = |dev_ino: (u64, u64), q_path: String| -> Vec<u8> {
                    let mut v = serde_json::to_vec(&CodexCompWalLine {
                        thread_id: Some(tid.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::QuarantineUnlink {
                            target_path: target_p.display().to_string(),
                            quarantine_path: q_path,
                            expected_dev_ino: dev_ino,
                            expected_sha256: b_sha.clone(),
                            pre_unlink_guarded: true,
                            strict_pre_unlink_fenced: true,
                        },
                    })
                    .unwrap();
                    v.push(b'\n');
                    v
                };
                let fixed_l = make_pad_line((777_000_000, 10_000_000), String::new());
                let min_l = make_pad_line(
                    (777_000_001, 10),
                    codex_home
                        .join("sessions")
                        .join(".rollout-r38p.rm-00")
                        .display()
                        .to_string(),
                );
                let f_len = fixed_l.len();
                let m_len = min_l.len();
                let pad_slots = (f_len / 80).max(4);
                let mut n_fix = (desired_total - prefix.len() - pad_slots * m_len) / f_len;
                while desired_total - prefix.len() - n_fix * f_len < pad_slots * m_len {
                    n_fix -= 1;
                }
                let rem = desired_total - prefix.len() - n_fix * f_len;
                let extra = rem - pad_slots * m_len;
                let mut out = Vec::with_capacity(desired_total);
                out.extend_from_slice(prefix);
                for i in 0..n_fix {
                    out.extend_from_slice(&make_pad_line(
                        (777_000_000, 10_000_000 + i as u64),
                        String::new(),
                    ));
                }
                for s in 0..pad_slots {
                    let p_len = extra / pad_slots + usize::from(s < (extra % pad_slots));
                    let fname = format!(".rollout-r38p.rm-{s:02}{}", "p".repeat(p_len));
                    assert!(fname.len() <= 200);
                    out.extend_from_slice(&make_pad_line(
                        (777_000_001, 10 + s as u64),
                        codex_home
                            .join("sessions")
                            .join(&fname)
                            .display()
                            .to_string(),
                    ));
                }
                assert_eq!(out.len(), desired_total);
                out
            };

            // (a) `BeforeDetach` fits alone, complete lifecycle does NOT fit:
            let tid_bd = "019a0000-0000-7000-8000-000000000384";
            let target_bd = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_bd}.jsonl"));
            fs::write(&target_bd, failed_b).unwrap();
            let bd_id = crate::brain::archive::stat_dev_ino_no_follow(&target_bd).unwrap();
            let first_bd = {
                let mut v = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_bd.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineUnlink {
                        target_path: target_bd.display().to_string(),
                        quarantine_path: String::new(),
                        expected_dev_ino: bd_id,
                        expected_sha256: b_sha.clone(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                })
                .unwrap();
                v.push(b'\n');
                v
            };
            let sample_bd_len = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(tid_bd.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_bd.display().to_string(),
                    quarantine_path: codex_home
                        .join("sessions")
                        .join(format!(".rollout-{tid_bd}.rm-{}", Uuid::new_v4()))
                        .display()
                        .to_string(),
                    expected_dev_ino: bd_id,
                    expected_sha256: b_sha.clone(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap()
            .len()
                + 1;
            let bd_wal_bytes = build_irreducible_to_len(
                tid_bd,
                &target_bd,
                &first_bd,
                cap_boundary - sample_bd_len - 32,
            );
            let bd_wal_sha = sha256::hex_bytes(&bd_wal_bytes);
            let wal_bd = codex_thread_comp_wal_path(&codex_home, tid_bd);
            fs::write(&wal_bd, &bd_wal_bytes).unwrap();
            let lock_bd = acquire_codex_thread_writer_lock(&codex_home, tid_bd).unwrap();
            let err_bd = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_bd, &lock_bd)
                .expect_err("R37 P0-06(a): BeforeDetach without full lifecycle headroom MUST fail closed before mutating target!");
            assert!(
                format!("{err_bd:#}").contains("R32 P1-05")
                    || format!("{err_bd:#}").contains("R33 P1-04"),
                "expected cap-limit error, got: {err_bd:#}"
            );
            assert_eq!(fs::read(&target_bd).unwrap(), failed_b);
            assert_eq!(
                crate::brain::archive::stat_dev_ino_no_follow(&target_bd).unwrap(),
                bd_id
            );
            assert_eq!(
                sha256::hex_bytes(&fs::read(&wal_bd).unwrap()),
                bd_wal_sha,
                "R37 P0-06(a): WAL MUST remain byte-identically intact when BeforeDetach lacks complete-lifecycle headroom!"
            );
            let _ = fs::remove_file(&wal_bd);
            drop(lock_bd);

            // (b) Active `DetachedGuarded` where `PreUnlink` alone fits, `PreUnlink + Disposed` does NOT:
            let tid_pu = "019a0000-0000-7000-8000-000000000385";
            let target_pu = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_pu}.jsonl"));
            let q_pu = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_pu}.rm-preunlink-cap"));
            fs::write(&q_pu, failed_b).unwrap();
            let qpu_id = crate::brain::archive::stat_dev_ino_no_follow(&q_pu).unwrap();
            let mut prefix_pu = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(tid_pu.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_pu.display().to_string(),
                    quarantine_path: q_pu.display().to_string(),
                    expected_dev_ino: qpu_id,
                    expected_sha256: b_sha.clone(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            prefix_pu.push(b'\n');
            prefix_pu.extend_from_slice(
                &serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_pu.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: target_pu.display().to_string(),
                        quarantine_path: q_pu.display().to_string(),
                        expected_dev_ino: qpu_id,
                        state: crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                        detached_dev_ino: Some(qpu_id),
                    },
                })
                .unwrap(),
            );
            prefix_pu.push(b'\n');
            let pre_line_len = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(tid_pu.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineDetachOutcome {
                    target_path: target_pu.display().to_string(),
                    quarantine_path: q_pu.display().to_string(),
                    expected_dev_ino: qpu_id,
                    state: crate::brain::archive::QuarantineDetachState::Unlinking,
                    detached_dev_ino: Some(qpu_id),
                },
            })
            .unwrap()
            .len()
                + 1;
            let pu_wal_bytes = build_irreducible_to_len(
                tid_pu,
                &target_pu,
                &prefix_pu,
                cap_boundary - pre_line_len - 32,
            );
            let pu_wal_sha = sha256::hex_bytes(&pu_wal_bytes);
            let wal_pu = codex_thread_comp_wal_path(&codex_home, tid_pu);
            fs::write(&wal_pu, &pu_wal_bytes).unwrap();
            let lock_pu = acquire_codex_thread_writer_lock(&codex_home, tid_pu).unwrap();
            let err_pu = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_pu, &lock_pu)
                .expect_err("R37 P0-06(b): PreUnlink lacking Disposed headroom MUST fail closed before physically unlinking q!");
            assert!(
                format!("{err_pu:#}").contains("R32 P1-05")
                    || format!("{err_pu:#}").contains("R33 P1-04"),
                "expected cap-limit error, got: {err_pu:#}"
            );
            assert!(
                q_pu.exists() && fs::read(&q_pu).unwrap() == failed_b,
                "R37 P0-06(b): q_pu MUST remain preserved untouched (NEVER physically unlinked without Disposed headroom!)"
            );
            assert_eq!(
                sha256::hex_bytes(&fs::read(&wal_pu).unwrap()),
                pu_wal_sha,
                "R37 P0-06(b): WAL MUST remain byte-identically intact when PreUnlink lacks Disposed headroom!"
            );
            let _ = fs::remove_file(&wal_pu);
            drop(lock_pu);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r39_codex_closure_all_blocking_and_high_controls() {
        let dir = std::env::temp_dir().join(format!("constant-r39-codex-{}", Uuid::new_v4()));
        let codex_home = dir.join("codex-home");
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();
        let orig_a = b"{\"role\":\"user\",\"content\":\"ORIG_A_R39_CODEX\"}\n";
        let failed_b = b"{\"role\":\"user\",\"content\":\"FAILED_B_R39_CODEX\"}\n";
        let b_sha = sha256::hex_bytes(failed_b);

        // 1. R37-P0-05 / R38-P0-05 (a): Immediate post-exchange crash BEFORE displaced
        //    verification or directory sync (`TEST_CODEX_COMPACT_ABORT_IMMEDIATELY_AFTER_EXCHANGE_ONCE`)
        //    converges cleanly on restart!
        {
            let tid_im = "019a0000-0000-7000-8000-000000000391";
            let target_im = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_im}.jsonl"));
            let bak_im = codex_thread_comp_backup_path_unique(&codex_home, tid_im);
            fs::write(&target_im, failed_b).unwrap();
            let b_id = crate::brain::archive::stat_dev_ino_no_follow(&target_im).unwrap();
            let bak_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_im,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            for _ in 0..3 {
                append_codex_comp_wal_for_thread_with_backup_id(
                    &codex_home,
                    tid_im,
                    Some(bak_id),
                    &CodexCompWalRecord::Swap {
                        target_path: target_im.display().to_string(),
                        swap_path: String::new(),
                        staging_dev_ino: None,
                        replacement_sha256: sha256::hex_bytes(orig_a),
                        expected_displaced_sha256: b_sha.clone(),
                        expected_displaced_dev_ino: Some(b_id),
                        backup_path: Some(bak_im.display().to_string()),
                        paired_swap_path: None,
                    },
                )
                .unwrap();
            }
            let wal_im = codex_thread_comp_wal_path(&codex_home, tid_im);
            let compact_im = codex_thread_comp_wal_compact_path(&codex_home, tid_im);
            let lock_im = acquire_codex_thread_writer_lock(&codex_home, tid_im).unwrap();
            TEST_FORCE_CODEX_COMPACT_ONCE.set(true);
            TEST_CODEX_COMPACT_ABORT_IMMEDIATELY_AFTER_EXCHANGE_ONCE.set(true);
            let err_im = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_im, &lock_im)
                .expect_err("R38 P0-05(a): immediate post-exchange abort must fail!");
            TEST_FORCE_CODEX_COMPACT_ONCE.set(false);
            TEST_CODEX_COMPACT_ABORT_IMMEDIATELY_AFTER_EXCHANGE_ONCE.set(false);
            assert!(format!("{err_im:#}").contains("R38 P0-05"));
            assert!(wal_im.exists() && compact_im.exists());

            // (b) Negative control (`R38 P0-05`): append a valid record AFTER the installed
            //     `Compacted` seal on `wal_im` (clearing `is_compaction_sealed`!) AND place a
            //     foreign valid unsealed WAL `X` at `compact_im` -> MUST FAIL CLOSED preserving `X`!
            let saved_disp = dir.join("saved-disp-r39.wal");
            fs::rename(&compact_im, &saved_disp).unwrap();
            let extra_rec = CodexCompWalRecord::QuarantineUnlink {
                target_path: target_im.display().to_string(),
                quarantine_path: codex_home
                    .join("sessions")
                    .join(format!(".rollout-{tid_im}.rm-postseal"))
                    .display()
                    .to_string(),
                expected_dev_ino: b_id,
                expected_sha256: b_sha.clone(),
                pre_unlink_guarded: true,
                strict_pre_unlink_fenced: true,
            };
            append_codex_comp_wal_for_thread_with_backup_id(&codex_home, tid_im, None, &extra_rec)
                .unwrap();
            let post_append_parsed =
                read_and_validate_codex_comp_wal(&codex_home, tid_im, &wal_im).unwrap();
            assert!(
                !post_append_parsed.is_compaction_sealed
                    && post_append_parsed.compaction_replaced_wal.is_some(),
                "R38 P0-05(b): appended record clears is_compaction_sealed while retaining compaction_replaced_wal!"
            );
            let foreign_x = format!(
                "{}\n",
                serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(tid_im.to_string()),
                    backup_dev_ino: Some(bak_id),
                    record: CodexCompWalRecord::Swap {
                        target_path: target_im.display().to_string(),
                        swap_path: codex_home
                            .join("sessions")
                            .join(".rollout-foreign-x-r39.swap-0001")
                            .display()
                            .to_string(),
                        staging_dev_ino: Some((707, 808)),
                        replacement_sha256: sha256::hex_bytes(b"FOREIGN_WAL_X_POST_APPEND_R39"),
                        expected_displaced_sha256: b_sha.clone(),
                        expected_displaced_dev_ino: Some(b_id),
                        backup_path: Some(bak_im.display().to_string()),
                        paired_swap_path: None,
                    },
                })
                .unwrap()
            );
            fs::write(&compact_im, &foreign_x).unwrap();
            let err_fx = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_im, &lock_im)
                .expect_err("R38 P0-05(b): foreign WAL X at .compact MUST fail closed even after appending records to compacted WAL!");
            assert!(format!("{err_fx:#}").contains("R38 P0-05"));
            assert_eq!(fs::read_to_string(&compact_im).unwrap(), foreign_x);

            // Restore authenticated displaced predecessor -> restart MUST still recognize it via
            // `compaction_replaced_wal`, unlink `.compact`, restore `orig_a`, commit, and retire!
            fs::remove_file(&compact_im).unwrap();
            fs::rename(&saved_disp, &compact_im).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_im, &lock_im)
                .expect("R38 P0-05(a): restart with authenticated displaced predecessor must converge cleanly!");
            assert_eq!(fs::read(&target_im).unwrap(), orig_a);
            assert!(!wal_im.exists() && !compact_im.exists() && !bak_im.exists());
            drop(lock_im);
        }

        // 2. R38-P0-05 (c)/(d): Uncompacted canonical WAL alongside:
        //    - Unauthenticated valid unsealed WAL `X` at `.compact` (no `CompactionStaging` header) -> FAILS CLOSED!
        //    - Truncated Round-38+ staging (Line 1 `CompactionStaging` matching `wal` + partial Line 2) -> UNLINKS `.compact` & CONVERGES!
        //    - Genuine Round-37 upgrade sealed `.compact` (no `replaced_wal_*`, subset of `wal`) -> UNLINKS `.compact` & CONVERGES!
        {
            let tid_st = "019a0000-0000-7000-8000-000000000392";
            let target_st = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_st}.jsonl"));
            let bak_st = codex_thread_comp_backup_path_unique(&codex_home, tid_st);
            fs::write(&target_st, failed_b).unwrap();
            let bst_id = crate::brain::archive::stat_dev_ino_no_follow(&target_st).unwrap();
            let bakst_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_st,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let swap_rec = CodexCompWalRecord::Swap {
                target_path: target_st.display().to_string(),
                swap_path: String::new(),
                staging_dev_ino: None,
                replacement_sha256: sha256::hex_bytes(orig_a),
                expected_displaced_sha256: b_sha.clone(),
                expected_displaced_dev_ino: Some(bst_id),
                backup_path: Some(bak_st.display().to_string()),
                paired_swap_path: None,
            };
            append_codex_comp_wal_for_thread_with_backup_id(
                &codex_home,
                tid_st,
                Some(bakst_id),
                &swap_rec,
            )
            .unwrap();
            let wal_st = codex_thread_comp_wal_path(&codex_home, tid_st);
            let compact_st = codex_thread_comp_wal_compact_path(&codex_home, tid_st);
            let wal_st_bytes = fs::read(&wal_st).unwrap();
            let wal_st_sha = sha256::hex_bytes(&wal_st_bytes);
            let wal_st_id = crate::brain::archive::stat_dev_ino_no_follow(&wal_st).unwrap();
            let lock_st = acquire_codex_thread_writer_lock(&codex_home, tid_st).unwrap();

            // (c) Unauthenticated valid unsealed WAL at `.compact` (no Line-1 CompactionStaging) -> FAILS CLOSED!
            let unauth_wal = format!(
                "{}\n",
                serde_json::to_string(&CodexCompWalLine {
                    thread_id: Some(tid_st.to_string()),
                    backup_dev_ino: Some(bakst_id),
                    record: swap_rec.clone(),
                })
                .unwrap()
            );
            fs::write(&compact_st, &unauth_wal).unwrap();
            let err_un = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_st, &lock_st)
                .expect_err("R38 P0-05(c): unauthenticated valid unsealed WAL at .compact MUST fail closed!");
            assert!(format!("{err_un:#}").contains("R38 P0-05"));
            assert_eq!(fs::read_to_string(&compact_st).unwrap(), unauth_wal);

            // (d.1) Positive Round-38+ truncated staging (Line-1 CompactionStaging + partial Line 2):
            let hdr_line = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_st.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::CompactionStaging {
                    target_wal_sha256: wal_st_sha,
                    target_wal_dev_ino: Some(wal_st_id),
                },
            })
            .unwrap();
            fs::write(&compact_st, format!("{hdr_line}\n{{\"partial_truncated_line2")).unwrap();
            recover_codex_comp_wal_compact_sibling(&codex_home, tid_st, &wal_st)
                .expect("R38 P0-05(d.1): positive CompactionStaging truncated staging must clean up!");
            assert!(!compact_st.exists() && wal_st.exists());

            // (d.2) Genuine Round-37 upgrade sealed `.compact` (subset of `wal`, lacking `replaced_wal_*`):
            let r37_seal = serde_json::to_string(&CodexCompWalLine {
                thread_id: Some(tid_st.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::Compacted {
                    wal_sha256: sha256::hex_bytes(unauth_wal.as_bytes()),
                    replaced_wal_sha256: None,
                    replaced_wal_dev_ino: None,
                },
            })
            .unwrap();
            fs::write(&compact_st, format!("{unauth_wal}{r37_seal}\n")).unwrap();
            reconcile_codex_compensation_wal_for_thread(&codex_home, tid_st, &lock_st)
                .expect("R38 P0-05(d.2): genuine Round-37 upgrade sealed .compact must clean up and converge!");
            assert_eq!(fs::read(&target_st).unwrap(), orig_a);
            assert!(!wal_st.exists() && !compact_st.exists() && !bak_st.exists());
            drop(lock_st);
        }

        // 3. R37-P0-06 / R38-P0-06:
        //    (a) Already-persisted `Unlinking` on exact `16,776,704`-byte irreducible WAL -> MUST
        //        FAIL CLOSED strictly BEFORE physically unlinking `q_ul`!
        //    (b) Intervening `ExchangeDisplacedVerified` during fallback swap-back on irreducible
        //        WAL -> MUST FAIL CLOSED strictly BEFORE detaching `target_iv`!
        {
            let cap_boundary = MAX_CODEX_COMP_WAL_BYTES - CODEX_COMP_WAL_COMMIT_HEADROOM_BYTES;
            let build_irreducible_to_len = |tid: &str,
                                            target_p: &Path,
                                            prefix: &[u8],
                                            desired_total: usize|
             -> Vec<u8> {
                let make_pad_line = |dev_ino: (u64, u64), q_path: String| -> Vec<u8> {
                    let mut v = serde_json::to_vec(&CodexCompWalLine {
                        thread_id: Some(tid.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::QuarantineUnlink {
                            target_path: target_p.display().to_string(),
                            quarantine_path: q_path,
                            expected_dev_ino: dev_ino,
                            expected_sha256: b_sha.clone(),
                            pre_unlink_guarded: true,
                            strict_pre_unlink_fenced: true,
                        },
                    })
                    .unwrap();
                    v.push(b'\n');
                    v
                };
                let fixed_l = make_pad_line((777_000_000, 10_000_000), String::new());
                let min_l = make_pad_line(
                    (777_000_001, 10),
                    codex_home
                        .join("sessions")
                        .join(".rollout-r39p.rm-00")
                        .display()
                        .to_string(),
                );
                let f_len = fixed_l.len();
                let m_len = min_l.len();
                let pad_slots = (f_len / 80).max(4);
                let mut n_fix = (desired_total - prefix.len() - pad_slots * m_len) / f_len;
                while desired_total - prefix.len() - n_fix * f_len < pad_slots * m_len {
                    n_fix -= 1;
                }
                let rem = desired_total - prefix.len() - n_fix * f_len;
                let extra = rem - pad_slots * m_len;
                let mut out = Vec::with_capacity(desired_total);
                out.extend_from_slice(prefix);
                for i in 0..n_fix {
                    out.extend_from_slice(&make_pad_line(
                        (777_000_000, 10_000_000 + i as u64),
                        String::new(),
                    ));
                }
                for s in 0..pad_slots {
                    let p_len = extra / pad_slots + usize::from(s < (extra % pad_slots));
                    let fname = format!(".rollout-r39p.rm-{s:02}{}", "p".repeat(p_len));
                    assert!(fname.len() <= 200);
                    out.extend_from_slice(&make_pad_line(
                        (777_000_001, 10 + s as u64),
                        codex_home
                            .join("sessions")
                            .join(&fname)
                            .display()
                            .to_string(),
                    ));
                }
                assert_eq!(out.len(), desired_total);
                out
            };

            // (a) Resumed `Unlinking` at exact `16,776,704` bytes:
            let tid_ul = "019a0000-0000-7000-8000-000000000393";
            let target_ul = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_ul}.jsonl"));
            let q_ul = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_ul}.rm-already-unlinking"));
            fs::write(&q_ul, failed_b).unwrap();
            let qul_id = crate::brain::archive::stat_dev_ino_no_follow(&q_ul).unwrap();
            let mut prefix_ul = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(tid_ul.to_string()),
                backup_dev_ino: None,
                record: CodexCompWalRecord::QuarantineUnlink {
                    target_path: target_ul.display().to_string(),
                    quarantine_path: q_ul.display().to_string(),
                    expected_dev_ino: qul_id,
                    expected_sha256: b_sha.clone(),
                    pre_unlink_guarded: true,
                    strict_pre_unlink_fenced: true,
                },
            })
            .unwrap();
            prefix_ul.push(b'\n');
            for st in [
                crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                crate::brain::archive::QuarantineDetachState::Unlinking,
            ] {
                prefix_ul.extend_from_slice(
                    &serde_json::to_vec(&CodexCompWalLine {
                        thread_id: Some(tid_ul.to_string()),
                        backup_dev_ino: None,
                        record: CodexCompWalRecord::QuarantineDetachOutcome {
                            target_path: target_ul.display().to_string(),
                            quarantine_path: q_ul.display().to_string(),
                            expected_dev_ino: qul_id,
                            state: st,
                            detached_dev_ino: Some(qul_id),
                        },
                    })
                    .unwrap(),
                );
                prefix_ul.push(b'\n');
            }
            let ul_wal_bytes =
                build_irreducible_to_len(tid_ul, &target_ul, &prefix_ul, cap_boundary);
            let ul_wal_sha = sha256::hex_bytes(&ul_wal_bytes);
            let wal_ul = codex_thread_comp_wal_path(&codex_home, tid_ul);
            fs::write(&wal_ul, &ul_wal_bytes).unwrap();
            let lock_ul = acquire_codex_thread_writer_lock(&codex_home, tid_ul).unwrap();
            let err_ul = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_ul, &lock_ul)
                .expect_err("R38 P0-06(a): resumed Unlinking at exact 16,776,704 bytes MUST fail closed before physically unlinking q!");
            assert!(
                format!("{err_ul:#}").contains("R38 P0-06")
                    || format!("{err_ul:#}").contains("R32 P1-05"),
                "expected R38 P0-06 capacity error, got: {err_ul:#}"
            );
            assert!(
                q_ul.exists() && fs::read(&q_ul).unwrap() == failed_b,
                "R38 P0-06(a): q_ul MUST remain untouched on disk when Disposed cannot fit!"
            );
            assert_eq!(sha256::hex_bytes(&fs::read(&wal_ul).unwrap()), ul_wal_sha);
            let _ = fs::remove_file(&wal_ul);
            drop(lock_ul);

            // (b) Intervening `ExchangeDisplacedVerified` during fallback swap-back (`Swap` with
            //     `sp` holding staged `orig_a` and `target` holding `failed_b` under forced ENOSYS):
            //     size WAL so 4 quarantine records ALONE fit, while 4 quarantine + ExchangeDisplacedVerified
            //     exceed `cap_boundary` -> MUST FAIL CLOSED before detaching `target`!
            let tid_iv = "019a0000-0000-7000-8000-000000000394";
            let target_iv = codex_home
                .join("sessions")
                .join(format!("rollout-2026-12-17T00-00-00-{tid_iv}.jsonl"));
            let sp_iv = codex_home
                .join("sessions")
                .join(format!(".rollout-{tid_iv}.swap-0001"));
            let bak_iv = codex_thread_comp_backup_path_unique(&codex_home, tid_iv);
            fs::write(&target_iv, failed_b).unwrap();
            fs::write(&sp_iv, orig_a).unwrap();
            let biv_id = crate::brain::archive::stat_dev_ino_no_follow(&target_iv).unwrap();
            let spiv_id = crate::brain::archive::stat_dev_ino_no_follow(&sp_iv).unwrap();
            let bakiv_id =
                crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                    &bak_iv,
                    orig_a,
                    0o600,
                    |_, _| Ok(()),
                )
                .unwrap()
                .unwrap();
            let mut prefix_iv = serde_json::to_vec(&CodexCompWalLine {
                thread_id: Some(tid_iv.to_string()),
                backup_dev_ino: Some(bakiv_id),
                record: CodexCompWalRecord::Swap {
                    target_path: target_iv.display().to_string(),
                    swap_path: sp_iv.display().to_string(),
                    staging_dev_ino: Some(spiv_id),
                    replacement_sha256: sha256::hex_bytes(orig_a),
                    expected_displaced_sha256: b_sha.clone(),
                    expected_displaced_dev_ino: Some(biv_id),
                    backup_path: Some(bak_iv.display().to_string()),
                    paired_swap_path: None,
                },
            })
            .unwrap();
            prefix_iv.push(b'\n');
            // Compute exact 4-phase quarantine total for a typical `.rm-swapback-<uuid>` path:
            let sample_rm = codex_home
                .join("sessions")
                .join(format!(".rollout-2026-12-17.rm-swapback-{}", Uuid::new_v4()))
                .display()
                .to_string();
            let q4_bytes = {
                let l1 = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_iv.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineUnlink {
                        target_path: target_iv.display().to_string(),
                        quarantine_path: sample_rm.clone(),
                        expected_dev_ino: biv_id,
                        expected_sha256: b_sha.clone(),
                        pre_unlink_guarded: true,
                        strict_pre_unlink_fenced: true,
                    },
                })
                .unwrap()
                .len()
                    + 1;
                let l2 = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_iv.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: target_iv.display().to_string(),
                        quarantine_path: sample_rm.clone(),
                        expected_dev_ino: biv_id,
                        state: crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                        detached_dev_ino: Some((u64::MAX, u64::MAX)),
                    },
                })
                .unwrap()
                .len()
                    + 1;
                let l3 = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_iv.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: target_iv.display().to_string(),
                        quarantine_path: sample_rm.clone(),
                        expected_dev_ino: biv_id,
                        state: crate::brain::archive::QuarantineDetachState::Unlinking,
                        detached_dev_ino: Some((u64::MAX, u64::MAX)),
                    },
                })
                .unwrap()
                .len()
                    + 1;
                let l4 = serde_json::to_vec(&CodexCompWalLine {
                    thread_id: Some(tid_iv.to_string()),
                    backup_dev_ino: None,
                    record: CodexCompWalRecord::QuarantineDetachOutcome {
                        target_path: target_iv.display().to_string(),
                        quarantine_path: sample_rm,
                        expected_dev_ino: biv_id,
                        state: crate::brain::archive::QuarantineDetachState::Disposed,
                        detached_dev_ino: None,
                    },
                })
                .unwrap()
                .len()
                    + 1;
                l1 + l2 + l3 + l4
            };
            // Leave room for q4_bytes + 64 (enough for 4 quarantine records alone, NOT enough for
            // q4_bytes + ExchangeDisplacedVerified (~300+ bytes)!):
            let iv_wal_bytes = build_irreducible_to_len(
                tid_iv,
                &target_iv,
                &prefix_iv,
                cap_boundary - q4_bytes - 64,
            );
            let iv_wal_sha = sha256::hex_bytes(&iv_wal_bytes);
            let wal_iv = codex_thread_comp_wal_path(&codex_home, tid_iv);
            fs::write(&wal_iv, &iv_wal_bytes).unwrap();
            let lock_iv = acquire_codex_thread_writer_lock(&codex_home, tid_iv).unwrap();
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(8);
            let err_iv = reconcile_codex_compensation_wal_for_thread(&codex_home, tid_iv, &lock_iv)
                .expect_err("R38 P0-06(b): fallback swap-back lacking intervening ExchangeDisplacedVerified headroom MUST fail closed before mutating target!");
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(0);
            assert!(
                format!("{err_iv:#}").contains("R32 P1-05")
                    || format!("{err_iv:#}").contains("R33 P1-04"),
                "expected cap-limit error, got: {err_iv:#}"
            );
            assert_eq!(fs::read(&target_iv).unwrap(), failed_b);
            assert_eq!(fs::read(&sp_iv).unwrap(), orig_a);
            assert_eq!(
                sha256::hex_bytes(&fs::read(&wal_iv).unwrap()),
                iv_wal_sha,
                "R38 P0-06(b): WAL MUST remain byte-identically intact before mutating target!"
            );
            let _ = fs::remove_file(&wal_iv);
            drop(lock_iv);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
