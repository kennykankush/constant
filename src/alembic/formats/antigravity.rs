//! Antigravity (`agy`) session codec — native reader + discovery.
//!
//! Real local format verified against Antigravity CLI `1.5.20`:
//! - Store root: `~/.gemini/antigravity-cli` (overridable via
//!   `CONSTANT_ANTIGRAVITY_HOME` or `ANTIGRAVITY_HOME`).
//! - Per-conversation transcripts live at
//!   `<root>/brain/<conversation_id>/.system_generated/logs/transcript_full.jsonl`
//!   (with compact sibling `transcript.jsonl` as fallback).
//! - Metadata index lives in `<root>/conversation_summaries.db`
//!   (`conversation_summaries` table: `conversation_id`, `title`, `preview`,
//!   `workspace_uris`, `parent_conversation_id`, `nesting_depth`). Opened
//!   strictly read-only so Constant never locks or mutates Antigravity's DB.
//! - Each JSONL line carries `step_index`, `source`, `type`, `status`,
//!   `created_at`, and type-specific payload:
//!   - `USER_INPUT`: user turn (`content`)
//!   - `PLANNER_RESPONSE`: assistant turn (`content`), optional reasoning
//!     (`thinking` — emitted as `Reasoning` so Alembic drops & accounts for it),
//!     optional `model`, and optional `tool_calls` (`[{name, args}]`)
//!   - `GENERIC` (`source == "MODEL"`): tool execution result paired 1:1 in
//!     order with preceding `PLANNER_RESPONSE.tool_calls` (`content`, optional
//!     `error`, `status == "ERROR"`)
//!   - `SYSTEM_MESSAGE` / `CHECKPOINT`: internal runtime scaffold (skipped)
//!
//! Writing directly into Antigravity's binary protobuf store is intentionally
//! unsupported; consultations into Antigravity run headlessly through
//! `agy --input-format stream-json --output-format stream-json`, which lets
//! Antigravity create and own its own resumable conversation cleanly.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::alembic::ir::{
    ContentBlock, MessageEvent, ReasoningEvent, SessionEvent, SessionFormat, ToolCallEvent,
    ToolResultEvent, UniversalSession,
};

/// Read-only metadata row harvested from `conversation_summaries.db`.
#[derive(Clone, Debug, Default)]
pub(crate) struct SummaryMeta {
    pub title: Option<String>,
    pub workspaces: Vec<String>,
    pub is_subagent: bool,
}

/// True when a parsed first JSONL object looks like an Antigravity transcript step.
pub(crate) fn looks_like_antigravity_line(value: &Value) -> bool {
    value.get("step_index").is_some()
        && matches!(
            value.get("type").and_then(Value::as_str),
            Some(
                "USER_INPUT"
                    | "PLANNER_RESPONSE"
                    | "GENERIC"
                    | "SYSTEM_MESSAGE"
                    | "CHECKPOINT"
            )
        )
}

/// Extract the conversation UUID from
/// `<root>/brain/<id>/.system_generated/logs/transcript[_full].jsonl`,
/// or fall back to the filename stem when a standalone transcript file is given.
pub(crate) fn session_id(path: &Path) -> Option<String> {
    let mut anc = path.parent();
    while let Some(dir) = anc {
        if let Some(parent) = dir.parent()
            && parent.file_name().and_then(|n| n.to_str()) == Some("brain")
        {
            return dir
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        anc = dir.parent();
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Find the Antigravity store root owning `path` (the parent of `brain/`), if any.
fn root_from_transcript_path(path: &Path) -> Option<PathBuf> {
    let mut anc = path.parent();
    while let Some(dir) = anc {
        if dir.file_name().and_then(|n| n.to_str()) == Some("brain") {
            return dir.parent().map(Path::to_path_buf);
        }
        anc = dir.parent();
    }
    super::antigravity_root().ok()
}

/// Prefer `transcript_full.jsonl` inside a brain conversation directory; fall
/// back to compact `transcript.jsonl` when full logs are absent.
pub(crate) fn transcript_path_for_dir(conv_dir: &Path) -> Option<PathBuf> {
    let logs = conv_dir.join(".system_generated").join("logs");
    let full = logs.join("transcript_full.jsonl");
    if full.is_file() {
        return Some(full);
    }
    let compact = logs.join("transcript.jsonl");
    if compact.is_file() {
        return Some(compact);
    }
    None
}

/// Resolve an Antigravity conversation ID under `<root>/brain/<id>/...`.
pub(crate) fn resolve_session_id(session_id: &str) -> Result<PathBuf> {
    if session_id.is_empty()
        || session_id.contains('/')
        || session_id.contains('\\')
        || session_id == "."
        || session_id == ".."
    {
        bail!("invalid Antigravity conversation id `{session_id}`");
    }
    let root = super::antigravity_root()?;
    let conv_dir = root.join("brain").join(session_id);
    transcript_path_for_dir(&conv_dir).with_context(|| {
        format!(
            "could not find Antigravity session {session_id} under {}",
            root.join("brain").display()
        )
    })
}

/// Decode a `file:///...` URI from `workspace_uris` into a local path string.
pub(crate) fn parse_workspace_uri(uri: &str) -> Option<String> {
    let raw = uri.trim();
    if raw.is_empty() {
        return None;
    }
    let stripped = if let Some(rest) = raw.strip_prefix("file://localhost") {
        rest
    } else if let Some(rest) = raw.strip_prefix("file://") {
        rest
    } else if raw.starts_with('/') {
        raw
    } else {
        return None;
    };
    let decoded = percent_decode(stripped);
    (!decoded.is_empty()).then_some(decoded)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_workspace_uris_json(raw: &str) -> Vec<String> {
    if let Ok(arr) = serde_json::from_str::<Vec<String>>(raw) {
        return arr
            .into_iter()
            .filter_map(|u| parse_workspace_uri(&u))
            .collect();
    }
    parse_workspace_uri(raw).into_iter().collect()
}

/// Load the read-only conversation summary index from `<root>/conversation_summaries.db`.
/// Missing or unreadable DB returns an empty map so pure-filesystem discovery still works.
pub(crate) fn load_summaries_index(root: &Path) -> HashMap<String, SummaryMeta> {
    use rusqlite::{Connection, OpenFlags};

    let db = root.join("conversation_summaries.db");
    if !db.is_file() {
        return HashMap::new();
    }
    let Ok(conn) = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return HashMap::new();
    };
    let _ = conn.busy_timeout(std::time::Duration::from_millis(2_000));
    let Ok(mut stmt) = conn.prepare(
        "SELECT conversation_id, title, preview, workspace_uris, parent_conversation_id, nesting_depth
         FROM conversation_summaries",
    ) else {
        return HashMap::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, String>(2).unwrap_or_default(),
            r.get::<_, String>(3).unwrap_or_default(),
            r.get::<_, String>(4).unwrap_or_default(),
            r.get::<_, i64>(5).unwrap_or(0),
        ))
    }) else {
        return HashMap::new();
    };

    let mut out = HashMap::new();
    for (id, title, preview, ws_raw, parent_id, depth) in rows.flatten() {
        let chosen_title = if !title.trim().is_empty() {
            Some(title.trim().to_string())
        } else if !preview.trim().is_empty() {
            Some(preview.trim().to_string())
        } else {
            None
        };
        let workspaces = parse_workspace_uris_json(&ws_raw);
        let is_subagent = depth > 0 || !parent_id.trim().is_empty();
        out.insert(
            id,
            SummaryMeta {
                title: chosen_title,
                workspaces,
                is_subagent,
            },
        );
    }
    out
}

/// Fast streaming check: true when the transcript contains at least one
/// non-empty user input or planner text response.
pub(crate) fn has_conversation(path: &Path) -> bool {
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    BufReader::new(file).lines().map_while(Result::ok).any(|line| {
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            return false;
        };
        match v.get("type").and_then(Value::as_str) {
            Some("USER_INPUT") | Some("PLANNER_RESPONSE") => v
                .get("content")
                .and_then(Value::as_str)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            _ => false,
        }
    })
}

/// Load an Antigravity `transcript_full.jsonl` (or `transcript.jsonl`) into
/// Constant's neutral IR, preserving full turn order, paired tool calls and
/// results, errors, model metadata, and reasoning blocks (for declared dropping).
pub(crate) fn load(path: &Path) -> Result<UniversalSession> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read Antigravity transcript {}", path.display()))?;
    let id = session_id(path).unwrap_or_else(|| "antigravity-session".to_string());
    let mut session = UniversalSession::new(id.clone());
    session.metadata.source_format = Some(SessionFormat::Antigravity);
    session.metadata.original_session_id = Some(id.clone());

    if let Some(root) = root_from_transcript_path(path) {
        let summaries = load_summaries_index(&root);
        if let Some(meta) = summaries.get(&id) {
            if let Some(title) = &meta.title {
                session.metadata.title = Some(title.clone());
            }
            if let Some(ws) = meta.workspaces.first() {
                session.metadata.cwd = Some(PathBuf::from(ws));
            }
        }
    }

    let mut pending_calls: VecDeque<String> = VecDeque::new();
    let mut saw_any_valid = false;
    let mut created_at: Option<DateTime<Utc>> = None;
    let mut updated_at: Option<DateTime<Utc>> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Tolerate a torn trailing line while Antigravity is mid-write.
        let Ok(obj) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if !looks_like_antigravity_line(&obj) {
            continue;
        }
        saw_any_valid = true;

        let step_index = obj
            .get("step_index")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ts = obj
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        if let Some(t) = ts {
            if created_at.is_none() {
                created_at = Some(t);
            }
            updated_at = Some(t);
        }

        match obj.get("type").and_then(Value::as_str) {
            Some("USER_INPUT") => {
                // Any leftover unpaired tool calls belong to a prior turn.
                pending_calls.clear();
                let content = obj
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !content.trim().is_empty() {
                    session.events.push(SessionEvent::Message(MessageEvent {
                        id: Some(format!("agy-s{step_index}")),
                        parent_id: None,
                        role: "user".to_string(),
                        timestamp: ts,
                        blocks: vec![ContentBlock::text("text", content)],
                        metadata: BTreeMap::new(),
                    }));
                }
            }
            Some("PLANNER_RESPONSE") => {
                if let Some(model) = obj
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                {
                    session.metadata.model = Some(model.to_string());
                }
                if let Some(thinking) = obj
                    .get("thinking")
                    .and_then(Value::as_str)
                    .filter(|t| !t.trim().is_empty())
                {
                    session.events.push(SessionEvent::Reasoning(ReasoningEvent {
                        id: Some(format!("agy-s{step_index}-think")),
                        parent_id: None,
                        timestamp: ts,
                        summary: vec![thinking.to_string()],
                        metadata: BTreeMap::new(),
                    }));
                }
                if let Some(content) = obj
                    .get("content")
                    .and_then(Value::as_str)
                    .filter(|c| !c.trim().is_empty())
                {
                    session.events.push(SessionEvent::Message(MessageEvent {
                        id: Some(format!("agy-s{step_index}")),
                        parent_id: None,
                        role: "assistant".to_string(),
                        timestamp: ts,
                        blocks: vec![ContentBlock::text("text", content)],
                        metadata: BTreeMap::new(),
                    }));
                }
                if let Some(calls) = obj.get("tool_calls").and_then(Value::as_array) {
                    for (idx, tc) in calls.iter().enumerate() {
                        let name = tc
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("tool")
                            .to_string();
                        let arguments = tc
                            .get("args")
                            .cloned()
                            .unwrap_or_else(|| Value::Object(Map::new()));
                        let call_id = format!("agy-s{step_index}-{idx}");
                        pending_calls.push_back(call_id.clone());
                        session.events.push(SessionEvent::ToolCall(ToolCallEvent {
                            id: Some(call_id.clone()),
                            parent_id: None,
                            call_id,
                            name,
                            timestamp: ts,
                            arguments,
                            metadata: BTreeMap::new(),
                        }));
                    }
                }
            }
            Some("GENERIC") => {
                // Only `source == "MODEL"` GENERIC steps carry tool outputs.
                if obj.get("source").and_then(Value::as_str) != Some("MODEL") {
                    continue;
                }
                let call_id = pending_calls
                    .pop_front()
                    .unwrap_or_else(|| format!("agy-s{step_index}"));
                let content = obj
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let err_field = obj
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let is_error = obj
                    .get("status")
                    .and_then(Value::as_str)
                    .map(|s| s.eq_ignore_ascii_case("ERROR"))
                    .unwrap_or(false)
                    || err_field.is_some();

                let combined = match (err_field, content.trim().is_empty()) {
                    (Some(err), true) => err.to_string(),
                    (Some(err), false) if !content.contains(err) => format!("{err}\n{content}"),
                    _ => content.to_string(),
                };
                // Preserve empty passing tool results so paired ToolCalls are
                // never falsely dropped as unpaired by `pair_tool_events` (F-024b).
                session.events.push(SessionEvent::ToolResult(ToolResultEvent {
                    id: Some(format!("agy-s{step_index}-res")),
                    parent_id: None,
                    call_id,
                    timestamp: ts,
                    output: Value::String(combined),
                    is_error,
                    metadata: BTreeMap::new(),
                }));
            }
            // SYSTEM_MESSAGE and CHECKPOINT are runtime-internal scaffold.
            _ => {}
        }
    }

    if !saw_any_valid {
        bail!(
            "{} is not an Antigravity transcript (no valid step records)",
            path.display()
        );
    }

    session.metadata.created_at = created_at;
    session.metadata.updated_at = updated_at;
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "constant-agy-{tag}-{}-{}-{}",
            std::process::id(),
            nanos,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn loads_dummy_transcript_with_paired_tools_errors_and_reasoning() {
        let root = tmp_dir("load");
        let conv_id = "11111111-2222-3333-4444-555555555555";
        let logs = root
            .join("brain")
            .join(conv_id)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs).unwrap();

        // Populate a dummy conversation_summaries.db (isolated in tempdir).
        let db_path = root.join("conversation_summaries.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id text PRIMARY KEY,
                title text NOT NULL DEFAULT '',
                preview text NOT NULL DEFAULT '',
                workspace_uris text NOT NULL DEFAULT '[]',
                parent_conversation_id text NOT NULL DEFAULT '',
                nesting_depth integer NOT NULL DEFAULT 0
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, '', ?3, '', 0)",
            rusqlite::params![
                conv_id,
                "Dummy Auth Fix",
                r#"["file:///tmp/my%20project"]"#
            ],
        )
        .unwrap();
        drop(conn);

        let transcript = logs.join("transcript_full.jsonl");
        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-03T18:00:00Z","content":"Check auth timeout in src/auth.rs"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T18:00:02Z","model":"gemini-3-pro","thinking":"private chain of thought","tool_calls":[{"name":"read_file","args":{"Path":"src/auth.rs"}},{"name":"run_command","args":{"CommandLine":"cargo test"}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-12-03T18:00:03Z","content":"fn auth() { /* ok */ }"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"ERROR","error":"exit code 101","created_at":"2026-12-03T18:00:04Z","content":"FAILED: ECONNRESET on port 5432"}"#,
            r#"{"step_index":4,"source":"SYSTEM","type":"CHECKPOINT","status":"DONE","created_at":"2026-12-03T18:00:05Z","content":"internal checkpoint blob"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T18:00:06Z","model":"gemini-3-pro","content":"Pool drain resets sockets on port 5432."}"#,
            r#"{"step_index":6,"torn json"#,
        ];
        fs::write(&transcript, lines.join("\n")).unwrap();

        let session = load(&transcript).unwrap();
        assert_eq!(session.metadata.session_id, conv_id);
        assert_eq!(session.metadata.source_format, Some(SessionFormat::Antigravity));
        assert_eq!(session.metadata.title.as_deref(), Some("Dummy Auth Fix"));
        assert_eq!(
            session.metadata.cwd.as_deref(),
            Some(Path::new("/tmp/my project"))
        );
        assert_eq!(session.metadata.model.as_deref(), Some("gemini-3-pro"));

        // Verify event sequence: User -> Reasoning -> 2 ToolCalls -> 2 ToolResults -> Assistant
        assert_eq!(session.events.len(), 7);
        assert!(matches!(&session.events[0], SessionEvent::Message(m) if m.role == "user"));
        assert!(matches!(&session.events[1], SessionEvent::Reasoning(_)));
        assert!(
            matches!(&session.events[2], SessionEvent::ToolCall(tc) if tc.call_id == "agy-s1-0" && tc.name == "read_file")
        );
        assert!(
            matches!(&session.events[3], SessionEvent::ToolCall(tc) if tc.call_id == "agy-s1-1" && tc.name == "run_command")
        );
        assert!(
            matches!(&session.events[4], SessionEvent::ToolResult(tr) if tr.call_id == "agy-s1-0" && !tr.is_error)
        );
        assert!(
            matches!(&session.events[5], SessionEvent::ToolResult(tr) if tr.call_id == "agy-s1-1" && tr.is_error)
        );
        assert!(matches!(&session.events[6], SessionEvent::Message(m) if m.role == "assistant"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_file_uris_with_spaces_and_localhost() {
        assert_eq!(
            parse_workspace_uri("file:///Users/dev/my%20repo").as_deref(),
            Some("/Users/dev/my repo")
        );
        assert_eq!(
            parse_workspace_uri("file://localhost/tmp/work").as_deref(),
            Some("/tmp/work")
        );
        assert_eq!(parse_workspace_uri("https://example.com"), None);
    }
}
