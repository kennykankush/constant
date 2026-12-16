use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Datelike, Local, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::alembic::ir::{
    ContentBlock, MessageEvent, ReasoningEvent, SessionEvent, SessionFormat, SessionMetadata,
    ToolCallEvent, ToolResultEvent, UniversalSession,
};

pub struct CodexMaterialization {
    pub session_file: PathBuf,
}

/// Published Codex rollout identity captured directly from Constant's own synced staging
/// descriptor BEFORE `fs::rename` (`R10-04`), eliminating any post-rename race or fallible
/// reopen window!
pub(crate) struct CodexRolloutWriteReceipt {
    pub path: PathBuf,
    pub sha256: String,
    pub stat: Option<crate::brain::archive::UnixFileStatTuple>,
}

fn capture_staging_fd_receipt(
    file: &mut File,
    final_path: PathBuf,
) -> Result<CodexRolloutWriteReceipt> {
    file.sync_all()
        .with_context(|| format!("failed to flush staging file for {}", final_path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat staging file for {}", final_path.display()))?;
    #[cfg(unix)]
    let stat = {
        use std::os::unix::fs::MetadataExt;
        Some((
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ))
    };
    #[cfg(not(unix))]
    let stat = None;

    file.seek(SeekFrom::Start(0))?;
    let mut hasher = crate::alembic::sha256::Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(CodexRolloutWriteReceipt {
        path: final_path,
        sha256: hasher.finalize(),
        stat,
    })
}

struct ActiveTurn {
    turn_id: String,
    last_agent_message: Option<String>,
    last_timestamp: Option<DateTime<Utc>>,
}

pub fn load(path: &Path) -> Result<UniversalSession> {
    let reader = super::rollout::lines(path)
        .with_context(|| format!("failed to open Codex session {}", path.display()))?;

    let mut session = UniversalSession::new(Uuid::now_v7().to_string());
    session.metadata.source_format = Some(SessionFormat::Codex);

    // A torn FINAL line (a child killed mid-flush) must not void the whole
    // conversation: tolerate it. A bad line FOLLOWED by valid data is real
    // corruption and still fails loudly.
    let mut torn: Option<anyhow::Error> = None;
    for line in reader {
        let line = line.with_context(|| format!("failed to read {}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }

        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(e) => {
                torn = Some(anyhow::anyhow!("invalid JSONL in {}: {e}", path.display()));
                continue;
            }
        };
        if let Some(e) = torn.take() {
            return Err(e.context("corrupt line followed by valid data"));
        }

        let timestamp = value
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(parse_datetime);
        update_time_bounds(&mut session.metadata, timestamp);

        match value.get("type").and_then(Value::as_str) {
            Some("session_meta") => import_session_meta(&mut session.metadata, &value),
            Some("turn_context") => import_turn_context(&mut session.metadata, &value),
            Some("response_item") => import_response_item(&mut session.events, &value),
            _ => {}
        }
    }

    if super::rollout::compressed(path) {
        if let Some(err) = torn {
            return Err(err.context("invalid final line in compressed Codex rollout"));
        }
        anyhow::ensure!(
            session
                .metadata
                .original_session_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty()),
            "compressed Codex rollout lacks a session ID"
        );
    }
    if session.metadata.title.is_none() {
        session.metadata.title = derive_title(&session);
    }

    Ok(session)
}

/// Read only the beginning of a rollout for a picker title. An inconclusive
/// prefix is unknown, not proof that a long session is empty.
pub(crate) fn preview(path: &Path) -> (Option<bool>, Option<String>) {
    let Ok(lines) = super::rollout::lines(path) else {
        return (None, None);
    };
    let mut session = UniversalSession::new(String::new());
    let mut has = None;
    let mut bytes = 0;
    for line in lines {
        let Ok(line) = line else { return (None, None) };
        bytes += line.len();
        if bytes > 2 * 1024 * 1024 {
            return (has, None);
        }
        if !line.contains("response_item") {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if row["type"] != "response_item" || row["payload"]["type"] != "message" {
            continue;
        }
        if row["payload"]["role"] == "assistant" {
            has = Some(true);
        }
        if row["payload"]["role"] != "user" {
            continue;
        }
        session.events.clear();
        import_response_item(&mut session.events, &row);
        if let Some(title) = crate::alembic::first_user_text(&session) {
            return (Some(true), Some(title));
        }
    }
    (Some(has.unwrap_or(false)), None)
}

fn import_session_meta(metadata: &mut SessionMetadata, value: &Value) {
    let payload = value.get("payload").and_then(Value::as_object);
    let Some(payload) = payload else {
        return;
    };

    if let Some(id) = payload.get("id").and_then(Value::as_str) {
        metadata.session_id = id.to_string();
    }
    metadata.original_session_id = Some(metadata.session_id.clone());
    metadata.source_format = Some(SessionFormat::Codex);
    metadata.created_at = payload
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_datetime)
        .or(metadata.created_at);
    metadata.cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .or_else(|| metadata.cwd.clone());
    // `model_provider` is the provider ("openai"), not the model — the model
    // lives on each turn_context.
    if let Some(provider) = payload.get("model_provider") {
        metadata
            .extra
            .insert("codex_model_provider".to_string(), provider.clone());
    }
    metadata.platform_version = payload
        .get("cli_version")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| metadata.platform_version.clone());

    if let Some(source) = payload.get("source") {
        metadata
            .extra
            .insert("codex_source".to_string(), source.clone());
    }
    if let Some(originator) = payload.get("originator") {
        metadata
            .extra
            .insert("codex_originator".to_string(), originator.clone());
    }
    if let Some(base_instructions) = payload
        .get("base_instructions")
        .and_then(|value| value.get("text"))
    {
        metadata.extra.insert(
            "codex_base_instructions".to_string(),
            base_instructions.clone(),
        );
    }
}

fn import_turn_context(metadata: &mut SessionMetadata, value: &Value) {
    let payload = value.get("payload").and_then(Value::as_object);
    let Some(payload) = payload else {
        return;
    };

    metadata.cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .or_else(|| metadata.cwd.clone());

    // Latest turn wins: the model can change mid-thread.
    if let Some(model) = payload.get("model").and_then(Value::as_str) {
        metadata.model = Some(model.to_string());
    }

    if let Some(personality) = payload.get("personality") {
        metadata
            .extra
            .insert("codex_personality".to_string(), personality.clone());
    }
    copy_if_present(
        payload,
        metadata,
        "approval_policy",
        "codex_approval_policy",
    );
    copy_if_present(payload, metadata, "sandbox_policy", "codex_sandbox_policy");
    copy_if_present(
        payload,
        metadata,
        "collaboration_mode",
        "codex_collaboration_mode",
    );
    copy_if_present(
        payload,
        metadata,
        "user_instructions",
        "codex_user_instructions",
    );
    copy_if_present(payload, metadata, "timezone", "codex_timezone");
    copy_if_present(payload, metadata, "current_date", "codex_current_date");
}

fn import_response_item(events: &mut Vec<SessionEvent>, value: &Value) {
    let payload = value.get("payload").cloned().unwrap_or(Value::Null);
    let Some(payload_type) = payload.get("type").and_then(Value::as_str) else {
        return;
    };
    let timestamp = value
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_datetime);

    match payload_type {
        "message" => import_message(events, payload, timestamp),
        "reasoning" => import_reasoning(events, payload, timestamp),
        // `custom_tool_call` is codex's own freeform tool (the `exec` shell
        // tool): same shape, raw-string `input`, array-of-text output.
        "function_call" | "custom_tool_call" => import_tool_call(events, payload, timestamp),
        "function_call_output" | "custom_tool_call_output" => {
            import_tool_result(events, payload, timestamp)
        }
        _ => {}
    }
}

fn import_message(
    events: &mut Vec<SessionEvent>,
    payload: Value,
    timestamp: Option<DateTime<Utc>>,
) {
    let Some(payload_object) = payload.as_object() else {
        return;
    };

    let role = payload_object
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("assistant")
        .to_string();
    let blocks: Vec<ContentBlock> = payload_object
        .get("content")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(normalize_block).collect())
        .unwrap_or_default();

    if blocks.is_empty() {
        return;
    }

    events.push(SessionEvent::Message(MessageEvent {
        id: payload_object
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string),
        parent_id: None,
        role,
        timestamp,
        blocks,
        metadata: BTreeMap::new(),
    }));
}

fn import_reasoning(
    events: &mut Vec<SessionEvent>,
    payload: Value,
    timestamp: Option<DateTime<Utc>>,
) {
    let Some(payload_object) = payload.as_object() else {
        return;
    };

    let summary: Vec<String> = payload_object
        .get("summary")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if summary.is_empty() {
        return;
    }

    events.push(SessionEvent::Reasoning(ReasoningEvent {
        id: payload_object
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string),
        parent_id: None,
        timestamp,
        summary,
        metadata: BTreeMap::new(),
    }));
}

fn import_tool_call(
    events: &mut Vec<SessionEvent>,
    payload: Value,
    timestamp: Option<DateTime<Utc>>,
) {
    let Some(payload_object) = payload.as_object() else {
        return;
    };

    let arguments = payload_object
        .get("arguments")
        .and_then(Value::as_str)
        .map(parse_jsonish)
        .or_else(|| payload_object.get("input").cloned())
        .unwrap_or(Value::Null);

    events.push(SessionEvent::ToolCall(ToolCallEvent {
        id: payload_object
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string),
        parent_id: None,
        call_id: payload_object
            .get("call_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        name: payload_object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        timestamp,
        arguments,
        metadata: BTreeMap::new(),
    }));
}

fn import_tool_result(
    events: &mut Vec<SessionEvent>,
    payload: Value,
    timestamp: Option<DateTime<Utc>>,
) {
    let Some(payload_object) = payload.as_object() else {
        return;
    };

    // A custom tool's output is an array of `{type, text}` parts.
    let output = match payload_object.get("output") {
        Some(Value::Array(parts)) => Value::String(
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Some(other) => other.clone(),
        None => Value::String(String::new()),
    };

    let is_error = codex_tool_output_is_error(payload_object, &output);

    events.push(SessionEvent::ToolResult(ToolResultEvent {
        id: None,
        parent_id: None,
        call_id: payload_object
            .get("call_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        timestamp,
        output,
        is_error,
        metadata: BTreeMap::new(),
    }));
}

/// Detect real Codex tool failures (non-zero `Exit code: N`, structured JSON
/// `exit_code != 0`, explicit `is_error: true`, or panic/failure lines) rather
/// than hardcoding `is_error = false` on all Codex rollouts (F-014a).
fn codex_tool_output_is_error(payload_object: &Map<String, Value>, output: &Value) -> bool {
    if payload_object.get("is_error").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if payload_object
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "error" | "failed"))
    {
        return true;
    }
    if let Some(code) = output
        .get("exit_code")
        .or_else(|| output.get("metadata").and_then(|m| m.get("exit_code")))
        .and_then(Value::as_i64)
    {
        return code != 0;
    }
    let Some(text) = output.as_str() else {
        return false;
    };
    // Codex shell outputs frequently serialize JSON `{"output": "...", "metadata": {"exit_code": 1}}`.
    if text.trim_start().starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<Value>(text)
        && let Some(code) = parsed
            .get("exit_code")
            .or_else(|| parsed.get("metadata").and_then(|m| m.get("exit_code")))
            .and_then(Value::as_i64)
    {
        return code != 0;
    }
    // Check explicit exit-code header/trailer lines first (`Exit code: 101`,
    // `Process exited with code 1`, `Command exited with code 2`).
    for line in text.lines().take(12).chain(text.lines().rev().take(6)) {
        let trimmed = line.trim();
        for prefix in [
            "Exit code:",
            "Process exited with code ",
            "Command exited with code ",
            "exit status:",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let num_str: String = rest
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '-')
                    .collect();
                if let Ok(code) = num_str.parse::<i64>() {
                    return code != 0;
                }
            }
        }
    }
    let first_line = text.lines().next().unwrap_or("").trim();
    if first_line.starts_with("Error:")
        || first_line.starts_with("Command failed")
        || first_line.starts_with("error[E")
    {
        return true;
    }
    text.lines().any(|line| {
        let t = line.trim_start();
        (t.starts_with("thread '") && t.contains("' panicked at "))
            || t == "Traceback (most recent call last):"
    })
}

pub fn write(session: &UniversalSession, output: &Path) -> Result<PathBuf> {
    Ok(write_with_receipt(session, output)?.path)
}

pub(crate) fn write_with_receipt(
    session: &UniversalSession,
    output: &Path,
) -> Result<CodexRolloutWriteReceipt> {
    anyhow::ensure!(
        !super::rollout::compressed(output),
        "compressed Codex sessions are read-only"
    );
    let materialization = plan_output(session, output);
    if let Some(parent) = materialization.session_file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    // Atomic materialization (B1 & R10-04): the projection may be the only copy of the
    // conversation's newest turns, so never truncate it in place. Write a private read-write
    // sibling tmp file (`O_EXCL`), fsync, capture `(sha256, dev/ino/size/mtime)` directly from
    // Constant's own staging descriptor BEFORE rename, then rename over the target!
    let tmp_path = super::tmp_sibling(&materialization.session_file);
    let mut tmp_guard = super::TmpCleanup::new(&tmp_path);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| {
            format!(
                "failed to create Codex session file {}",
                materialization.session_file.display()
            )
        })?;

    let session_id = codex_session_id(&session.metadata.session_id);
    let created_at = session
        .metadata
        .created_at
        .or_else(|| {
            session
                .events
                .iter()
                .filter_map(SessionEvent::timestamp)
                .min()
        })
        .unwrap_or_else(Utc::now);
    let updated_at = session
        .metadata
        .updated_at
        .or_else(|| {
            session
                .events
                .iter()
                .filter_map(SessionEvent::timestamp)
                .max()
        })
        .unwrap_or(created_at);
    let cwd = resolve_codex_absolute_cwd(session.metadata.cwd.as_deref());

    let mut session_meta_payload = Map::new();
    session_meta_payload.insert("id".to_string(), Value::String(session_id.clone()));
    session_meta_payload.insert(
        "timestamp".to_string(),
        Value::String(created_at.to_rfc3339_opts(SecondsFormat::Millis, true)),
    );
    session_meta_payload.insert("cwd".to_string(), Value::String(cwd.display().to_string()));
    // A projection is resumed interactively: it is a TUI thread, whatever the
    // source was (an `exec` source would contradict the registry's `cli`).
    session_meta_payload.insert("originator".to_string(), "codex-tui".into());
    session_meta_payload.insert(
        "cli_version".to_string(),
        codex_cli_version(&session.metadata).into(),
    );
    session_meta_payload.insert("source".to_string(), "cli".into());
    // Constant writes codex's legacy event shape; say so explicitly rather than
    // leaning on the default. (Paginated threads are never rewritten — see
    // alembic::codex_projection_reusable.)
    session_meta_payload.insert("history_mode".to_string(), "legacy".into());
    // Codex 0.177.3 rollout reconciliation restores `memory_mode` from `session_meta`
    // for legacy threads (defaulting absent to `"enabled"`). Declare `"disabled"`
    // directly in `session_meta` so synthetic projections stay excluded from Codex
    // memory generation even after native reconciliation or backfill (P1-18).
    session_meta_payload.insert("memory_mode".to_string(), "disabled".into());
    // No `model_provider` here. Codex 0.167 refuses to resume a thread whose
    // session_meta names a provider other than the one in use ("This chat uses
    // openai, but your current provider is deepseek"), and a carried thread
    // was never any provider's. Left out, the check is skipped and the thread
    // resumes on whichever provider the user is running.
    // Only a codex source has real base instructions to carry. Anything else
    // gets none, so codex falls back to its own for the model — a placeholder
    // here would be resumed as the system prompt.
    if let Some(text) = extra_string(&session.metadata, "codex_base_instructions") {
        session_meta_payload.insert("base_instructions".to_string(), json!({ "text": text }));
    }

    write_json_line(
        &mut file,
        &json!({
            "timestamp": created_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            "type": "session_meta",
            "payload": session_meta_payload,
        }),
    )?;

    emit_events(&mut file, &session.events, &session.metadata, &cwd, updated_at)?;

    let write_receipt =
        capture_staging_fd_receipt(&mut file, materialization.session_file.clone())?;
    drop(file);
    fs::rename(&tmp_path, &materialization.session_file).with_context(|| {
        format!(
            "failed to move session into place at {}",
            materialization.session_file.display()
        )
    })?;
    tmp_guard.keep();

    // Note: `session_index.jsonl` is appended ONLY AFTER `upsert_codex_thread` succeeds
    // in `alembic::distill_write` (via `append_codex_session_index`), so a failed Codex
    // registry write never leaves an orphaned index entry on disk (P1-18).
    Ok(write_receipt)
}

/// Exclusive advisory `flock` serializing all Constant reads/writes to `$CODEX_HOME/session_index.jsonl`
/// so concurrent writers or compensating rollbacks NEVER drop each other's entries (`R6-P1-01`).
/// Also stores an optional separator-provenance marker (`sep:<orig_len>:<orig_sha256>\n`) inside the
/// exclusively locked regular file so even overlapping failed appends on an originally unterminated
/// index restore exact original bytes (`R7-P1-03`).
struct CodexIndexLock {
    #[cfg(unix)]
    file: File,
}

impl CodexIndexLock {
    fn acquire(codex_home: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = crate::brain::archive::open_lock_file_contained(
                codex_home,
                ".constant-session-index.lock",
            )?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(codex_home)?;
            Ok(Self {})
        }
    }

    /// Read any active injected-separator provenance `(orig_len, orig_sha256)` stored in the lock file.
    fn read_pending_separator(&mut self) -> Option<(usize, String)> {
        #[cfg(unix)]
        {
            use std::io::{Read, Seek, SeekFrom};
            let _ = self.file.seek(SeekFrom::Start(0));
            let mut text = String::new();
            let _ = std::io::Read::by_ref(&mut self.file)
                .take(256)
                .read_to_string(&mut text);
            let trimmed = text.trim();
            let rest = trimmed.strip_prefix("sep:")?;
            let (len_s, sha_s) = rest.split_once(':')?;
            let orig_len = len_s.parse::<usize>().ok()?;
            if sha_s.len() == 64 && sha_s.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some((orig_len, sha_s.to_string()))
            } else {
                None
            }
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    fn write_pending_separator(&mut self, orig_len: usize, orig_sha256: &str) -> Result<()> {
        #[cfg(unix)]
        {
            use std::io::{Seek, SeekFrom};
            self.file.set_len(0)?;
            self.file.seek(SeekFrom::Start(0))?;
            self.file
                .write_all(format!("sep:{orig_len}:{orig_sha256}\n").as_bytes())?;
            self.file.sync_all()?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (orig_len, orig_sha256);
            Ok(())
        }
    }

    fn clear_pending_separator(&mut self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::io::{Seek, SeekFrom};
            self.file.set_len(0)?;
            self.file.seek(SeekFrom::Start(0))?;
            self.file.sync_all()?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }
}

pub(crate) const MAX_CODEX_SESSION_INDEX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodexIndexAppendReceipt {
    pub existed_before: bool,
    pub added_separator_nl: bool,
    /// Exact JSONL line bytes (without trailing `\n`) appended by this operation (`R10-04`),
    /// so compensation removes ONLY this single exact row and never strips independently appended
    /// entries sharing `session_id`!
    pub appended_line: String,
    /// 0-based count of identical lines already present in `session_index.jsonl` BEFORE our
    /// append under `CodexIndexLock` (Blocker #4), so `[A_ours, U, A_later]` removes `A_ours`
    /// leaving `[U, A_later]` instead of removing `A_later`!
    pub occurrence_index: usize,
}

/// Append a thread entry to `<codex_home>/session_index.jsonl` ONLY after the mandatory
/// SQLite `threads` registry upsert has succeeded, coordinated under `CodexIndexLock`
/// via atomic temp+fsync+rename (`P1-18`, `R4-P1-02`, `R6-P1-01`, `R7-P1-03`).
/// Enforces `MAX_CODEX_SESSION_INDEX_BYTES` BEFORE publication so compensation can never fail
/// reading back an oversized index, and compensates in-place under the already-held lock if
/// publication or post-rename sync reports an error so receipt fidelity is never lost!
pub(crate) fn append_codex_session_index(
    session: &UniversalSession,
    session_id: &str,
    codex_home: &Path,
) -> Result<CodexIndexAppendReceipt> {
    append_codex_session_index_with_after_publish_hook(session, session_id, codex_home, None)
}

pub(crate) fn append_codex_session_index_with_after_publish_hook(
    session: &UniversalSession,
    session_id: &str,
    codex_home: &Path,
    after_publish_hook: Option<&dyn Fn() -> Result<()>>,
) -> Result<CodexIndexAppendReceipt> {
    let created_at = session
        .metadata
        .created_at
        .or_else(|| {
            session
                .events
                .iter()
                .filter_map(SessionEvent::timestamp)
                .min()
        })
        .unwrap_or_else(Utc::now);
    let updated_at = session
        .metadata
        .updated_at
        .or_else(|| {
            session
                .events
                .iter()
                .filter_map(SessionEvent::timestamp)
                .max()
        })
        .unwrap_or(created_at);
    let thread_name = exported_codex_thread_name(session, session_id);
    let mut idx_lock = CodexIndexLock::acquire(codex_home)?;
    let session_index = codex_home.join("session_index.jsonl");
    let (mut buf, existed_before) = match fs::symlink_metadata(&session_index) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                bail!(
                    "refusing non-regular codex session index {}",
                    session_index.display()
                );
            }
            let bytes = crate::brain::archive::read_regular_bounded_no_follow(
                &session_index,
                MAX_CODEX_SESSION_INDEX_BYTES as u64,
            )
            .with_context(|| format!("failed to read {}", session_index.display()))?;
            (bytes, true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), false),
        Err(e) => {
            return Err(e).with_context(|| format!("failed to stat {}", session_index.display()));
        }
    };
    let added_separator_nl = !buf.is_empty() && !buf.ends_with(b"\n");
    let orig_sep_info = if added_separator_nl {
        Some((buf.len(), crate::alembic::sha256::hex_bytes(&buf)))
    } else {
        None
    };
    if added_separator_nl {
        buf.push(b'\n');
    }
    let line = serde_json::to_vec(&json!({
        "id": session_id,
        "thread_name": thread_name,
        "updated_at": updated_at.to_rfc3339_opts(SecondsFormat::Millis, true),
    }))
    .context("failed to encode codex session_index JSONL line")?;
    let appended_line = String::from_utf8(line.clone())
        .context("codex session_index JSONL line is not valid UTF-8")?;
    let occurrence_index = buf
        .split_inclusive(|&b| b == b'\n')
        .filter(|chunk| std::str::from_utf8(chunk).is_ok_and(|s| s.trim() == appended_line))
        .count();
    buf.extend_from_slice(&line);
    buf.push(b'\n');
    if buf.len() > MAX_CODEX_SESSION_INDEX_BYTES {
        bail!(
            "codex session index {} ({} bytes) would exceed hard {MAX_CODEX_SESSION_INDEX_BYTES}-byte readable bound; refusing append (R7-P1-03)",
            session_index.display(),
            buf.len()
        );
    }
    if let Some((orig_len, ref orig_sha)) = orig_sep_info {
        idx_lock.write_pending_separator(orig_len, orig_sha)?;
    }
    let receipt = CodexIndexAppendReceipt {
        existed_before,
        added_separator_nl,
        appended_line,
        occurrence_index,
    };
    let pub_res = crate::brain::archive::write_atomic_file_mode(&session_index, &buf, 0o600, true)
        .with_context(|| format!("failed to atomically update {}", session_index.display()))
        .and_then(|()| {
            if let Some(hook) = after_publish_hook {
                hook()?;
            }
            Ok(())
        });
    if let Err(pub_err) = pub_res {
        // R7-P1-03: Compensate IN-PLACE while STILL holding `CodexIndexLock` using the EXACT
        // `receipt` (never discarding `existed_before` / `added_separator_nl` on post-rename EIO)!
        if let Err(comp_err) = remove_codex_session_index_entry_locked(
            &mut idx_lock,
            session_id,
            codex_home,
            Some(&receipt),
        ) {
            return Err(pub_err).context(format!(
                "post-publication session_index compensation also failed ({comp_err})"
            ));
        }
        // If publication failed BEFORE rename, clear any separator marker we just wrote.
        if orig_sep_info.is_some()
            && !session_index
                .is_file()
                .then(|| fs::read(&session_index).ok())
                .flatten()
                .is_some_and(|raw| raw.ends_with(b"\n"))
        {
            let _ = idx_lock.clear_pending_separator();
        }
        return Err(pub_err);
    }
    Ok(receipt)
}

/// Remove a freshly appended `session_id` entry from `session_index.jsonl` under `CodexIndexLock`,
/// preserving ALL other lines (including independently appended rows sharing `session_id` — `R10-04`)
/// byte-for-byte verbatim, and restoring an originally unterminated index across BOTH single and
/// overlapping failed appends (`R4-P1-02`, `R6-P1-01`, `R7-P1-03`).
pub(crate) fn remove_codex_session_index_entry(
    session_id: &str,
    codex_home: &Path,
    receipt: Option<&CodexIndexAppendReceipt>,
) -> Result<()> {
    let mut idx_lock = CodexIndexLock::acquire(codex_home)?;
    remove_codex_session_index_entry_locked(&mut idx_lock, session_id, codex_home, receipt)
}

fn remove_codex_session_index_entry_locked(
    idx_lock: &mut CodexIndexLock,
    session_id: &str,
    codex_home: &Path,
    receipt: Option<&CodexIndexAppendReceipt>,
) -> Result<()> {
    let session_index = codex_home.join("session_index.jsonl");
    match fs::symlink_metadata(&session_index) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let raw = crate::brain::archive::read_regular_bounded_no_follow(
        &session_index,
        MAX_CODEX_SESSION_INDEX_BYTES as u64,
    )?;
    let chunks: Vec<&[u8]> = raw.split_inclusive(|&b| b == b'\n').collect();
    // R10-04 & Blocker #4: Remove AT MOST ONE exact matching row. When `receipt` is present,
    // use `receipt.occurrence_index` (the 0-based count of identical lines present BEFORE our
    // append under `CodexIndexLock`) so `[A_ours, U, A_later]` removes `A_ours` leaving
    // `[U, A_later]` rather than stripping the later independent duplicate!
    let target_idx = if let Some(rcpt) = receipt {
        let matching_indices: Vec<usize> = chunks
            .iter()
            .enumerate()
            .filter_map(|(i, chunk)| {
                let trimmed = std::str::from_utf8(chunk).ok()?.trim();
                (!trimmed.is_empty() && trimmed == rcpt.appended_line).then_some(i)
            })
            .collect();
        matching_indices
            .get(rcpt.occurrence_index)
            .copied()
            .or_else(|| matching_indices.first().copied())
    } else {
        chunks.iter().rposition(|chunk| {
            let trimmed = match std::str::from_utf8(chunk) {
                Ok(s) => s.trim(),
                Err(_) => return false,
            };
            if trimmed.is_empty() {
                return false;
            }
            serde_json::from_str::<Value>(trimmed)
                .ok()
                .and_then(|v| v.get("id").and_then(Value::as_str).map(|s| s == session_id))
                .unwrap_or(false)
        })
    };
    let Some(rm_idx) = target_idx else {
        return Ok(());
    };
    let removed_was_last = rm_idx + 1 == chunks.len();
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        if idx != rm_idx {
            out.extend_from_slice(chunk);
        }
    }
    if let Some(rcpt) = receipt
        && !rcpt.existed_before
        && out.is_empty()
    {
        let _ = crate::brain::archive::unlink_in_dir_fd(&session_index)?;
        let _ = idx_lock.clear_pending_separator();
        return Ok(());
    }
    // R7-P1-03: Check lock-coordinated separator provenance FIRST so even overlapping failed
    // appends A & B in any rollback order restore the exact original unterminated bytes `X`!
    let mut stripped_via_marker = false;
    if let Some((orig_len, orig_sha)) = idx_lock.read_pending_separator()
        && out.len() == orig_len.saturating_add(1)
        && out.ends_with(b"\n")
        && crate::alembic::sha256::hex_bytes(&out[..orig_len]) == orig_sha
    {
        out.pop();
        let _ = idx_lock.clear_pending_separator();
        stripped_via_marker = true;
    }
    if !stripped_via_marker
        && let Some(rcpt) = receipt
        && rcpt.added_separator_nl
        && removed_was_last
        && out.ends_with(b"\n")
    {
        out.pop();
        let _ = idx_lock.clear_pending_separator();
    }
    crate::brain::archive::write_atomic_file_mode(&session_index, &out, 0o600, true)?;
    Ok(())
}

/// Emit the IR `events` as Codex rollout turn frames (no `session_meta` — that
/// is the file head's, written once). Factored out of `write` so `append`
/// reuses the exact same turn framing and can't drift from it.
fn emit_events(
    mut file: &mut File,
    events: &[SessionEvent],
    metadata: &SessionMetadata,
    cwd: &Path,
    updated_at: DateTime<Utc>,
) -> Result<()> {
    let mut active_turn: Option<ActiveTurn> = None;

    for event in events {
        match event {
            SessionEvent::Message(message) => {
                let timestamp = message.timestamp.unwrap_or(updated_at);
                let rendered_text = render_message_text(message);

                if message.role == "user" {
                    close_turn(&mut file, &mut active_turn, updated_at)?;
                    active_turn = Some(start_turn(&mut file, metadata, cwd, timestamp)?);
                    write_message_response_item(&mut file, message, updated_at)?;
                    if let Some(text) = rendered_text {
                        write_json_line(
                            &mut file,
                            &json!({
                                "timestamp": event_timestamp(message.timestamp, updated_at),
                                "type": "event_msg",
                                "payload": {
                                    "type": "user_message",
                                    "message": text,
                                    "images": [],
                                    "local_images": [],
                                    "text_elements": [],
                                }
                            }),
                        )?;
                    }
                    if let Some(turn) = &mut active_turn {
                        turn.last_timestamp = Some(timestamp);
                    }
                    continue;
                }

                if message.role != "developer" && active_turn.is_none() {
                    active_turn = Some(start_turn(&mut file, metadata, cwd, timestamp)?);
                }

                if message.role == "assistant"
                    && let Some(text) = rendered_text.clone()
                {
                    write_json_line(
                        &mut file,
                        &json!({
                            "timestamp": event_timestamp(message.timestamp, updated_at),
                            "type": "event_msg",
                            "payload": {
                                "type": "agent_message",
                                "message": text,
                                "phase": "commentary",
                            }
                        }),
                    )?;
                    if let Some(turn) = &mut active_turn {
                        turn.last_agent_message = rendered_text;
                    }
                }

                write_message_response_item(&mut file, message, updated_at)?;
                if let Some(turn) = &mut active_turn {
                    turn.last_timestamp = Some(timestamp);
                }
            }
            SessionEvent::Reasoning(reasoning) => {
                let timestamp = reasoning.timestamp.unwrap_or(updated_at);
                if active_turn.is_none() {
                    active_turn = Some(start_turn(&mut file, metadata, cwd, timestamp)?);
                }

                let summary_text = render_reasoning_text(reasoning);
                if !summary_text.is_empty() {
                    write_json_line(
                        &mut file,
                        &json!({
                            "timestamp": event_timestamp(reasoning.timestamp, updated_at),
                            "type": "event_msg",
                            "payload": {
                                "type": "agent_reasoning",
                                "text": summary_text,
                            }
                        }),
                    )?;
                }

                write_json_line(
                    &mut file,
                    &json!({
                        "timestamp": event_timestamp(reasoning.timestamp, updated_at),
                        "type": "response_item",
                        "payload": {
                            "type": "reasoning",
                            "summary": reasoning
                                .summary
                                .iter()
                                .map(|text| json!({ "type": "summary_text", "text": text }))
                                .collect::<Vec<_>>(),
                        }
                    }),
                )?;
                if let Some(turn) = &mut active_turn {
                    turn.last_timestamp = Some(timestamp);
                }
            }
            SessionEvent::ToolCall(call) => {
                let timestamp = call.timestamp.unwrap_or(updated_at);
                if active_turn.is_none() {
                    active_turn = Some(start_turn(&mut file, metadata, cwd, timestamp)?);
                }
                write_json_line(
                    &mut file,
                    &json!({
                        "timestamp": event_timestamp(call.timestamp, updated_at),
                        "type": "response_item",
                        "payload": {
                            "type": "function_call",
                            "id": call.id.clone().unwrap_or_else(|| Uuid::now_v7().to_string()),
                            "name": call.name,
                            "call_id": call.call_id,
                            "arguments": json_to_string(&call.arguments),
                        }
                    }),
                )?;
                if let Some(turn) = &mut active_turn {
                    turn.last_timestamp = Some(timestamp);
                }
            }
            SessionEvent::ToolResult(result) => {
                let timestamp = result.timestamp.unwrap_or(updated_at);
                if active_turn.is_none() {
                    active_turn = Some(start_turn(&mut file, metadata, cwd, timestamp)?);
                }
                write_json_line(
                    &mut file,
                    &json!({
                        "timestamp": event_timestamp(result.timestamp, updated_at),
                        "type": "response_item",
                        "payload": {
                            "type": "function_call_output",
                            "call_id": result.call_id,
                            "output": json_to_string(&result.output),
                        }
                    }),
                )?;
                if let Some(turn) = &mut active_turn {
                    turn.last_timestamp = Some(timestamp);
                }
            }
        }
    }

    close_turn(&mut file, &mut active_turn, updated_at)?;
    Ok(())
}

/// Append `delta`'s events to an existing Codex rollout, preserving every
/// existing line byte-for-byte (the return-switch append-refresh path). Codex
/// turns are self-framed (`task_started` … `task_complete`) and `write` already
/// closes the last turn at EOF, so the delta's new turns concatenate cleanly.
/// The existing session's metadata/cwd frame the new turns; `session_meta` is
/// NOT re-emitted. Atomic (tmp + rename). The sqlite registry bump is the
/// caller's job (`alembic::append_refresh`), matching the normal
/// write→`distill_write` split where the codec writes the file and the
/// orchestrator registers it.
pub fn append(existing: &Path, delta: &UniversalSession) -> Result<PathBuf> {
    Ok(append_with_receipt(existing, delta)?.path)
}

pub(crate) fn append_with_receipt(
    existing: &Path,
    delta: &UniversalSession,
) -> Result<CodexRolloutWriteReceipt> {
    anyhow::ensure!(
        !super::rollout::compressed(existing),
        "compressed Codex sessions are read-only"
    );
    let body = fs::read_to_string(existing)
        .with_context(|| format!("failed to read Codex session {}", existing.display()))?;
    let loaded = load(existing)
        .with_context(|| format!("failed to parse Codex session {}", existing.display()))?;
    let cwd = resolve_codex_absolute_cwd(loaded.metadata.cwd.as_deref());
    let updated_at = delta
        .events
        .iter()
        .filter_map(SessionEvent::timestamp)
        .max()
        .unwrap_or_else(Utc::now);

    // Atomic append: copy the existing lines verbatim EXCEPT repair missing
    // `session_meta.payload.memory_mode = "disabled"` on legacy pre-hardening projections
    // so Codex 0.177.3 reconciliation never re-enables memory generation on refresh (P1-18).
    // Capture `(sha256, dev/ino/size/mtime)` directly from our synced staging FD BEFORE rename
    // (`R10-04`)!
    let repaired_body = repair_legacy_session_meta_memory_mode(&body);
    let tmp_path = super::tmp_sibling(existing);
    let mut tmp_guard = super::TmpCleanup::new(&tmp_path);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("failed to create {}", tmp_path.display()))?;
    file.write_all(repaired_body.as_bytes())
        .with_context(|| format!("failed to write {}", tmp_path.display()))?;
    if !repaired_body.ends_with('\n') {
        file.write_all(b"\n")?;
    }
    emit_events(&mut file, &delta.events, &loaded.metadata, &cwd, updated_at)?;
    let write_receipt = capture_staging_fd_receipt(&mut file, existing.to_path_buf())?;
    drop(file);
    fs::rename(&tmp_path, existing).with_context(|| {
        format!("failed to move session into place at {}", existing.display())
    })?;
    tmp_guard.keep();
    Ok(write_receipt)
}

fn plan_output(session: &UniversalSession, output: &Path) -> CodexMaterialization {
    if output.extension().and_then(|ext| ext.to_str()) == Some("jsonl") {
        return CodexMaterialization {
            session_file: output.to_path_buf(),
        };
    }

    let created_at = session
        .metadata
        .created_at
        .unwrap_or_else(Utc::now)
        .with_timezone(&Local);
    let session_id = codex_session_id(&session.metadata.session_id);
    let relative = PathBuf::from("sessions")
        .join(format!("{:04}", created_at.year()))
        .join(format!("{:02}", created_at.month()))
        .join(format!("{:02}", created_at.day()))
        .join(format!(
            "rollout-{}-{}.jsonl",
            created_at.format("%Y-%m-%dT%H-%M-%S"),
            session_id
        ));

    CodexMaterialization {
        session_file: output.join(relative),
    }
}

fn normalize_block(value: &Value) -> ContentBlock {
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("text")
        .to_string();
    let text = ["text", "thinking", "content"]
        .iter()
        .find_map(|key| value.get(key).and_then(Value::as_str))
        .map(str::to_string);

    let mut object = value.as_object().cloned().unwrap_or_default();
    object.remove("type");
    object.remove("text");
    object.remove("thinking");
    object.remove("content");
    let data = (!object.is_empty()).then_some(Value::Object(object));

    ContentBlock { kind, text, data }
}

fn parse_datetime(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn parse_jsonish(value: &str) -> Value {
    serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.to_string()))
}

fn json_to_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| other.to_string()),
    }
}

fn event_timestamp(timestamp: Option<DateTime<Utc>>, fallback: DateTime<Utc>) -> String {
    timestamp
        .unwrap_or(fallback)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn write_json_line(file: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *file, value).context("failed to encode JSONL line")?;
    file.write_all(b"\n").context("failed to write newline")
}

fn update_time_bounds(metadata: &mut SessionMetadata, timestamp: Option<DateTime<Utc>>) {
    let Some(timestamp) = timestamp else {
        return;
    };
    metadata.created_at = Some(match metadata.created_at {
        Some(current) => current.min(timestamp),
        None => timestamp,
    });
    metadata.updated_at = Some(match metadata.updated_at {
        Some(current) => current.max(timestamp),
        None => timestamp,
    });
}

fn derive_title(session: &UniversalSession) -> Option<String> {
    if let Some(title) = &session.metadata.title {
        return Some(title.clone());
    }

    session.events.iter().find_map(|event| {
        let SessionEvent::Message(message) = event else {
            return None;
        };
        if message.role != "user" {
            return None;
        }
        // Skip injected scaffold (codex 0.139 prepends AGENTS.md as a plain
        // user message: "# AGENTS.md instructions for <dir> <INSTRUCTIONS> …")
        // so the title comes from the first REAL user message.
        message
            .blocks
            .iter()
            .filter_map(|block| block.text.as_deref())
            .filter(|text| !crate::alembic::is_scaffold(text))
            .map(collapse_whitespace)
            .find(|text| !text.is_empty())
    })
}

fn collapse_whitespace(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(80).collect()
}

fn copy_if_present(
    payload: &serde_json::Map<String, Value>,
    metadata: &mut SessionMetadata,
    input_key: &str,
    output_key: &str,
) {
    if let Some(value) = payload.get(input_key) {
        metadata.extra.insert(output_key.to_string(), value.clone());
    }
}

fn extra_string(metadata: &SessionMetadata, key: &str) -> Option<String> {
    metadata
        .extra
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn codex_session_id(candidate: &str) -> String {
    if Uuid::parse_str(candidate).is_ok() {
        candidate.to_string()
    } else {
        Uuid::now_v7().to_string()
    }
}

fn codex_cli_version(metadata: &SessionMetadata) -> String {
    // Prefer the real installed codex version (alembic sets platform_version),
    // so session_meta looks native and codex's /resume backfill keeps it.
    metadata
        .platform_version
        .clone()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

fn local_timezone_name_or_offset() -> String {
    std::env::var("TZ").unwrap_or_else(|_| Local::now().offset().to_string())
}

/// The thread's display name in `session_index.jsonl` (what `codex resume
/// <name>` matches): the carried title — the trail name when Constant stamps
/// one — else the first real prompt, else the id.
fn exported_codex_thread_name(session: &UniversalSession, session_id: &str) -> String {
    derive_title(session).unwrap_or_else(|| session_id.to_string())
}

/// The provider the user's codex runs on by default: the top-level
/// `model_provider` in `config.toml`, else codex's own default. Used for the
/// registry row only (the column is NOT NULL); the rollout names no provider.
pub(crate) fn codex_default_model_provider() -> String {
    let configured = super::codex_root()
        .ok()
        .and_then(|root| std::fs::read_to_string(root.join("config.toml")).ok())
        .and_then(|config| top_level_model_provider(&config));
    configured.unwrap_or_else(|| "openai".to_string())
}

/// `model_provider = "name"` from the part of a config.toml before its first
/// table header. Keys inside `[tables]` (profiles, provider definitions) are
/// not the default.
fn top_level_model_provider(config: &str) -> Option<String> {
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            return None;
        }
        let Some(rest) = line.strip_prefix("model_provider") else {
            continue;
        };
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = value.split('#').next().unwrap_or("").trim();
        let value = value.trim_matches(|c| c == '"' || c == '\'');
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

/// Repair a legacy Constant-created Codex projection whose first-line `session_meta`
/// predates `memory_mode = "disabled"` so Codex 0.177.3 reconciliation keeps synthetic
/// projections excluded from memory generation (P1-18).
fn repair_legacy_session_meta_memory_mode(body: &str) -> String {
    let Some(first_nl) = body.find('\n') else {
        return repair_single_session_meta_line(body).unwrap_or_else(|| body.to_string());
    };
    let first = &body[..first_nl];
    if let Some(updated) = repair_single_session_meta_line(first) {
        let mut out = String::with_capacity(body.len() + 32);
        out.push_str(&updated);
        out.push_str(&body[first_nl..]);
        out
    } else {
        body.to_string()
    }
}

fn repair_single_session_meta_line(line: &str) -> Option<String> {
    let mut val: Value = serde_json::from_str(line).ok()?;
    if val.get("type").and_then(Value::as_str) != Some("session_meta") {
        return None;
    }
    let payload = val.get_mut("payload")?.as_object_mut()?;
    if payload.get("memory_mode").and_then(Value::as_str) == Some("disabled") {
        return None;
    }
    payload.insert("memory_mode".to_string(), Value::String("disabled".to_string()));
    serde_json::to_string(&val).ok()
}

/// Complete Codex 0.177.3 `CollaborationMode` object (`mode` + required `settings`)
/// matching `codex-rs/protocol/src/config_types.rs` so `TurnContextItem` deserializes
/// cleanly instead of being discarded by Codex's rollout reader (P1-19).
fn exported_codex_collaboration_mode(model: &str) -> Value {
    json!({
        "mode": "default",
        "settings": {
            "model": model,
            "reasoning_effort": Value::Null,
            "developer_instructions": Value::Null
        }
    })
}

fn resolve_codex_turn_model(metadata: &SessionMetadata) -> String {
    metadata
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(local_codex_default_model)
        .unwrap_or_else(|| "gpt-5.4".to_string())
}

fn start_turn(
    file: &mut impl Write,
    metadata: &SessionMetadata,
    cwd: &Path,
    timestamp: DateTime<Utc>,
) -> Result<ActiveTurn> {
    let turn_id = Uuid::now_v7().to_string();
    let rendered_timestamp = timestamp.to_rfc3339_opts(SecondsFormat::Millis, true);
    let model = resolve_codex_turn_model(metadata);
    let collaboration_mode = exported_codex_collaboration_mode(&model);
    let collaboration_mode_kind = collaboration_mode
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("default");

    write_json_line(
        file,
        &json!({
            "timestamp": rendered_timestamp,
            "type": "event_msg",
            "payload": {
                "type": "task_started",
                "turn_id": turn_id,
                "model_context_window": 950000,
                "collaboration_mode_kind": collaboration_mode_kind,
            }
        }),
    )?;
    let turn_context_payload = build_turn_context_payload(metadata, cwd, &turn_id, timestamp)?;
    write_json_line(
        file,
        &json!({
            "timestamp": rendered_timestamp,
            "type": "turn_context",
            "payload": turn_context_payload,
        }),
    )?;

    Ok(ActiveTurn {
        turn_id,
        last_agent_message: None,
        last_timestamp: Some(timestamp),
    })
}

fn close_turn(
    file: &mut impl Write,
    active_turn: &mut Option<ActiveTurn>,
    fallback: DateTime<Utc>,
) -> Result<()> {
    let Some(turn) = active_turn.take() else {
        return Ok(());
    };

    write_json_line(
        file,
        &json!({
            "timestamp": event_timestamp(turn.last_timestamp, fallback),
            "type": "event_msg",
            "payload": {
                "type": "task_complete",
                "turn_id": turn.turn_id,
                "last_agent_message": turn.last_agent_message.unwrap_or_default(),
            }
        }),
    )
}

/// Resolve a guaranteed absolute working directory for Codex 0.177.3 `TurnContextItem`
/// and `SessionMetaLine`, whose `cwd` field deserializes into `AbsolutePathBuf` and
/// rejects relative paths like `"."` (P1-19).
pub(crate) fn resolve_codex_absolute_cwd(cwd: Option<&Path>) -> PathBuf {
    if let Some(p) = cwd {
        if p.is_absolute() {
            return p.to_path_buf();
        }
        if !p.as_os_str().is_empty()
            && p != Path::new(".")
            && let Ok(cur) = std::env::current_dir()
            && cur.is_absolute()
        {
            return cur.join(p);
        }
    }
    if let Ok(cur) = std::env::current_dir()
        && cur.is_absolute()
    {
        return cur;
    }
    if let Some(home) = std::env::var_os("HOME") {
        let hp = PathBuf::from(home);
        if hp.is_absolute() {
            return hp;
        }
    }
    PathBuf::from("/")
}

fn build_turn_context_payload(
    metadata: &SessionMetadata,
    cwd: &Path,
    turn_id: &str,
    timestamp: DateTime<Utc>,
) -> Result<Map<String, Value>> {
    let abs_cwd = resolve_codex_absolute_cwd(Some(cwd));
    let mut turn_context_payload = Map::new();
    turn_context_payload.insert("turn_id".to_string(), Value::String(turn_id.to_string()));
    turn_context_payload.insert(
        "cwd".to_string(),
        Value::String(abs_cwd.display().to_string()),
    );
    turn_context_payload.insert(
        "current_date".to_string(),
        extra_string(metadata, "codex_current_date")
            .unwrap_or_else(|| {
                timestamp
                    .with_timezone(&Local)
                    .format("%Y-%m-%d")
                    .to_string()
            })
            .into(),
    );
    turn_context_payload.insert(
        "timezone".to_string(),
        extra_string(metadata, "codex_timezone")
            .unwrap_or_else(local_timezone_name_or_offset)
            .into(),
    );
    let (local_approval_val, _local_approval_str, local_sandbox) =
        local_codex_execution_policy_v2()?;
    turn_context_payload.insert("approval_policy".to_string(), local_approval_val);
    turn_context_payload.insert("sandbox_policy".to_string(), local_sandbox);
    // Codex 0.177.3 `TurnContextItem` requires non-empty `model: String` AND full
    // `CollaborationMode { mode, settings }` when `collaboration_mode` is supplied (P1-19).
    let model = resolve_codex_turn_model(metadata);
    turn_context_payload.insert("model".to_string(), Value::String(model.clone()));
    turn_context_payload.insert(
        "personality".to_string(),
        metadata
            .extra
            .get("codex_personality")
            .cloned()
            .unwrap_or_else(|| Value::String("pragmatic".to_string())),
    );
    turn_context_payload.insert(
        "collaboration_mode".to_string(),
        exported_codex_collaboration_mode(&model),
    );
    if let Some(user_instructions) = metadata.extra.get("codex_user_instructions") {
        turn_context_payload.insert("user_instructions".to_string(), user_instructions.clone());
    }
    Ok(turn_context_payload)
}

/// Read the destination machine's approved Codex execution policy from local
/// `$CODEX_HOME/config.toml` (falling back strictly to safe defaults `"on-request"`
/// and `{"type": "workspace-write"}` ONLY when `config.toml` does not exist, and
/// explicitly refusing corrupt configs or unrepresentable fine-grained permission
/// profiles — Phase 1D / P1-19).
pub(crate) fn local_codex_execution_policy() -> Result<(String, Value)> {
    let (_approval_val, approval_str, sandbox) = local_codex_execution_policy_v2()?;
    Ok((approval_str, sandbox))
}

/// Shared expansion helper for Codex `sqlite_home` / `CODEX_SQLITE_HOME` (`P1-18`):
/// trims surrounding whitespace, expands leading `~/`, and resolves relative paths against
/// `base_dir` identically across `codex.rs` and `ask.rs`!
pub(crate) fn expand_codex_sqlite_home_value(raw: &str, base_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty())
    {
        return Some(PathBuf::from(home).join(rest));
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(base_dir.join(p))
    }
}

/// Resolve Codex 0.177.3's active SQLite storage directory matching
/// `codex-rs/core/src/config/mod.rs#L292-L301` and `#L4377-L4394` (`P1-18`):
/// 1. `sqlite_home` in `$CODEX_HOME/config.toml` (relative paths resolve against `codex_root`),
/// 2. `CODEX_SQLITE_HOME` environment variable (relative paths resolve against effective
///    working directory `std::env::current_dir()`, matching native Codex!),
/// 3. Fallback to `codex_root` (`$CODEX_HOME`).
pub(crate) fn codex_sqlite_home(codex_root: &Path) -> PathBuf {
    if let Ok(raw) = fs::read_to_string(codex_root.join("config.toml"))
        && let Ok(doc) = raw.parse::<toml_edit::DocumentMut>()
        && let Some(sh) = doc.get("sqlite_home").and_then(|v| v.as_str())
        && let Some(resolved) = expand_codex_sqlite_home_value(sh, codex_root)
    {
        return resolved;
    }
    if let Some(env_sh) = std::env::var_os("CODEX_SQLITE_HOME")
        .and_then(|v| v.into_string().ok())
    {
        let cwd = std::env::current_dir().unwrap_or_else(|_| codex_root.to_path_buf());
        if let Some(resolved) = expand_codex_sqlite_home_value(&env_sh, &cwd) {
            return resolved;
        }
    }
    codex_root.to_path_buf()
}

/// Parse `$CODEX_HOME/config.toml` via `toml_edit::DocumentMut` to support Codex 0.177.3
/// top-level string or `AskForApproval::Granular` table `approval_policy`, `sandbox_mode`,
/// `[sandbox_workspace_write]` settings (`writable_roots`, `network_access`,
/// `exclude_tmpdir_env_var`, `exclude_slash_tmp`), and colon-prefixed built-in / named
/// `default_permissions` / `[permissions.<profile>]` profiles without ever silently
/// escalating execution authority or emitting undecodable wire shapes (P1-19).
pub(crate) fn local_codex_execution_policy_v2() -> Result<(Value, String, Value)> {
    let root = crate::alembic::formats::codex_root().ok();
    local_codex_execution_policy_in(root.as_deref())
}

fn local_codex_execution_policy_in(root: Option<&Path>) -> Result<(Value, String, Value)> {
    let mut approval_val = Value::String("on-request".to_string());
    let mut approval_str = "on-request".to_string();
    let mut sandbox_type = "workspace-write".to_string();
    let mut ws_writable_roots: Option<Vec<String>> = None;
    let mut ws_network_access: Option<bool> = None;
    let mut ws_exclude_tmpdir: Option<bool> = None;
    let mut ws_exclude_slash_tmp: Option<bool> = None;

    if let Some(root) = root {
        let cfg_path = root.join("config.toml");
        let cfg_doc_opt = match fs::symlink_metadata(&cfg_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                bail!(
                    "refusing Codex materialization: unable to stat {}: {e}",
                    cfg_path.display()
                );
            }
            Ok(_) => {
                let raw = fs::read_to_string(&cfg_path).with_context(|| {
                    format!(
                        "refusing Codex materialization: unable to read {}",
                        cfg_path.display()
                    )
                })?;
                let doc = raw.parse::<toml_edit::DocumentMut>().with_context(|| {
                    format!(
                        "refusing Codex materialization: invalid TOML in {}",
                        cfg_path.display()
                    )
                })?;
                Some(doc)
            }
        };
        if let Some(doc) = cfg_doc_opt {
            if let Some(ap) = doc.get("approval_policy") {
                if let Some(s) = ap.as_str() {
                    if matches!(s, "untrusted" | "on-failure" | "on-request" | "never") {
                        approval_val = Value::String(s.to_string());
                        approval_str = s.to_string();
                    } else {
                        bail!(
                            "refusing Codex materialization: unsupported approval_policy `{s}` in {}",
                            cfg_path.display()
                        );
                    }
                } else if let Some(json_ap) = toml_item_to_json(ap)
                    && let Some(obj) = json_ap.as_object()
                    && obj.len() == 1
                    && let Some(g) = obj.get("granular").and_then(Value::as_object)
                {
                    // P1-19: Strict type + key check on `[approval_policy.granular]` — NEVER
                    // coerce non-boolean values into `false` or silently drop unknown keys!
                    const ALLOWED_GRANULAR_KEYS: [&str; 5] = [
                        "sandbox_approval",
                        "rules",
                        "skill_approval",
                        "request_permissions",
                        "mcp_elicitations",
                    ];
                    for (k, v) in g {
                        if !ALLOWED_GRANULAR_KEYS.contains(&k.as_str()) {
                            bail!(
                                "refusing Codex materialization: unsupported granular approval_policy field `{k}` in {}",
                                cfg_path.display()
                            );
                        }
                        if !v.is_boolean() {
                            bail!(
                                "refusing Codex materialization: non-boolean granular approval_policy field `{k}` in {}",
                                cfg_path.display()
                            );
                        }
                    }
                    let req_bool = |k: &str| -> bool {
                        g.get(k).and_then(Value::as_bool).unwrap_or(false)
                    };
                    let normalized = json!({
                        "granular": {
                            "sandbox_approval": req_bool("sandbox_approval"),
                            "rules": req_bool("rules"),
                            "skill_approval": req_bool("skill_approval"),
                            "request_permissions": req_bool("request_permissions"),
                            "mcp_elicitations": req_bool("mcp_elicitations"),
                        }
                    });
                    approval_str = normalized.to_string();
                    approval_val = normalized;
                } else {
                    bail!(
                        "refusing Codex materialization: unsupported structured approval_policy in {}",
                        cfg_path.display()
                    );
                }
            }

            // Evaluate BOTH `sandbox_mode` and `default_permissions` (and `[sandbox_workspace_write]`)
            // so `sandbox_mode` can NEVER silently bypass an unrepresentable or stricter
            // `default_permissions` profile (e.g. `:minimal`), and conflicting legacy/profile
            // combinations explicitly fail closed (`P1-19`)!
            let sm_resolved = if let Some(sm_item) = doc.get("sandbox_mode") {
                let Some(sm) = sm_item.as_str() else {
                    bail!(
                        "refusing Codex materialization: non-string sandbox_mode in {}",
                        cfg_path.display()
                    );
                };
                if matches!(sm, "read-only" | "workspace-write" | "danger-full-access") {
                    Some(sm.to_string())
                } else {
                    bail!(
                        "refusing Codex materialization: unsupported sandbox_mode `{sm}` in {}",
                        cfg_path.display()
                    );
                }
            } else {
                None
            };
            let prof_resolved = if let Some(prof_item) = doc.get("default_permissions") {
                let Some(profile) = prof_item.as_str() else {
                    bail!(
                        "refusing Codex materialization: non-string default_permissions in {}",
                        cfg_path.display()
                    );
                };
                let resolved_prof =
                    resolve_codex_permission_profile_full(&doc, profile).with_context(|| {
                        format!(
                            "refusing Codex materialization: permission profile `{profile}` in {} cannot be faithfully represented in Codex rollout sandbox_policy",
                            cfg_path.display()
                        )
                    })?;
                Some((profile.to_string(), resolved_prof))
            } else {
                None
            };

            let has_legacy_ws_table = doc.get("sandbox_workspace_write").is_some();
            if let (Some(sm), Some((prof_name, resolved_prof))) = (&sm_resolved, &prof_resolved)
                && *sm != resolved_prof.sandbox_type
            {
                bail!(
                    "refusing Codex materialization: conflicting sandbox_mode `{sm}` and default_permissions `{prof_name}` (resolved `{}`) in {}",
                    resolved_prof.sandbox_type,
                    cfg_path.display()
                );
            }
            if let Some((prof_name, _)) = &prof_resolved
                && has_legacy_ws_table
            {
                bail!(
                    "refusing Codex materialization: conflicting default_permissions `{prof_name}` combined with legacy [sandbox_workspace_write] table in {}",
                    cfg_path.display()
                );
            }

            let mut used_named_profile = false;
            if let Some((_, resolved_prof)) = prof_resolved {
                used_named_profile = true;
                sandbox_type = resolved_prof.sandbox_type;
                if resolved_prof.writable_roots.is_some() {
                    ws_writable_roots = resolved_prof.writable_roots;
                }
                if resolved_prof.network_access.is_some() {
                    ws_network_access = resolved_prof.network_access;
                }
            } else if let Some(sm) = sm_resolved {
                sandbox_type = sm;
            }

            // Legacy `[sandbox_workspace_write]` settings apply ONLY when not superseded by a
            // resolved named `default_permissions` profile (`P1-19`)! Validate every field type
            // strictly rather than silently dropping mistyped values or unknown keys!
            if !used_named_profile
                && let Some(ws_item) = doc.get("sandbox_workspace_write")
            {
                let Some(ws_tbl) = ws_item.as_table_like() else {
                    bail!(
                        "refusing Codex materialization: non-table sandbox_workspace_write in {}",
                        cfg_path.display()
                    );
                };
                for (k, v) in ws_tbl.iter() {
                    match k {
                        "writable_roots" => {
                            let Some(arr) = v.as_array() else {
                                bail!(
                                    "refusing Codex materialization: non-array sandbox_workspace_write.writable_roots in {}",
                                    cfg_path.display()
                                );
                            };
                            let mut roots = Vec::new();
                            for item in arr.iter() {
                                let Some(s) = item.as_str() else {
                                    bail!(
                                        "refusing Codex materialization: non-string entry in sandbox_workspace_write.writable_roots in {}",
                                        cfg_path.display()
                                    );
                                };
                                let p = Path::new(s);
                                let abs = if p.is_absolute() {
                                    s.to_string()
                                } else {
                                    resolve_codex_absolute_cwd(Some(p)).display().to_string()
                                };
                                roots.push(abs);
                            }
                            if sandbox_type == "workspace-write" && !roots.is_empty() {
                                ws_writable_roots = Some(roots);
                            }
                        }
                        "network_access" => {
                            let Some(b) = v.as_bool() else {
                                bail!(
                                    "refusing Codex materialization: non-boolean sandbox_workspace_write.network_access in {}",
                                    cfg_path.display()
                                );
                            };
                            if sandbox_type == "workspace-write" {
                                ws_network_access = Some(b);
                            }
                        }
                        "exclude_tmpdir_env_var" => {
                            let Some(b) = v.as_bool() else {
                                bail!(
                                    "refusing Codex materialization: non-boolean sandbox_workspace_write.exclude_tmpdir_env_var in {}",
                                    cfg_path.display()
                                );
                            };
                            if sandbox_type == "workspace-write" {
                                ws_exclude_tmpdir = Some(b);
                            }
                        }
                        "exclude_slash_tmp" => {
                            let Some(b) = v.as_bool() else {
                                bail!(
                                    "refusing Codex materialization: non-boolean sandbox_workspace_write.exclude_slash_tmp in {}",
                                    cfg_path.display()
                                );
                            };
                            if sandbox_type == "workspace-write" {
                                ws_exclude_slash_tmp = Some(b);
                            }
                        }
                        other => {
                            bail!(
                                "refusing Codex materialization: unsupported sandbox_workspace_write field `{other}` in {}",
                                cfg_path.display()
                            );
                        }
                    }
                }
            }
        }
    }

    let mut sandbox_obj = serde_json::Map::new();
    sandbox_obj.insert("type".to_string(), Value::String(sandbox_type.clone()));
    if sandbox_type == "workspace-write" {
        if let Some(roots) = ws_writable_roots {
            sandbox_obj.insert("writable_roots".to_string(), json!(roots));
        }
        if let Some(net) = ws_network_access {
            sandbox_obj.insert("network_access".to_string(), Value::Bool(net));
        }
        if let Some(ex) = ws_exclude_tmpdir {
            sandbox_obj.insert("exclude_tmpdir_env_var".to_string(), Value::Bool(ex));
        }
        if let Some(ex) = ws_exclude_slash_tmp {
            sandbox_obj.insert("exclude_slash_tmp".to_string(), Value::Bool(ex));
        }
    } else if sandbox_type == "read-only"
        && let Some(net) = ws_network_access
    {
        sandbox_obj.insert("network_access".to_string(), Value::Bool(net));
    }

    Ok((approval_val, approval_str, Value::Object(sandbox_obj)))
}

struct ResolvedCodexFsPolicy {
    base_sandbox: &'static str,
    fs_overrides: BTreeMap<String, String>,
    network_enabled: Option<bool>,
    has_custom_network_rules: bool,
    opaque_restricted: bool,
}

struct ResolvedCodexSandboxPolicy {
    sandbox_type: String,
    writable_roots: Option<Vec<String>>,
    network_access: Option<bool>,
}

fn resolve_codex_permission_profile_full(
    doc: &toml_edit::DocumentMut,
    profile: &str,
) -> Result<ResolvedCodexSandboxPolicy> {
    let mut visited = HashSet::new();
    let Some(resolved) = resolve_codex_profile_recursive(doc, profile, 0, &mut visited) else {
        bail!("unknown profile, inheritance cycle, or unsupported built-in profile `{profile}`");
    };
    if resolved.opaque_restricted {
        bail!("profile `{profile}` contains opaque or non-portable permission rules");
    }
    if resolved.has_custom_network_rules {
        bail!("profile `{profile}` contains scoped network domain/proxy rules not representable in rollout sandbox_policy");
    }
    let mut sandbox = resolved.base_sandbox;
    let mut workspace_write = sandbox == "workspace-write";
    let mut full_root_write = sandbox == "danger-full-access";
    let mut extra_writable_roots: Vec<String> = Vec::new();
    for (k, v) in &resolved.fs_overrides {
        let val = v.as_str();
        // Scoped subpath restrictions (`deny`/`none`/`read`/`read-only`) cannot be faithfully
        // represented by generic `read-only` (which allows full-disk reads) or `workspace-write`
        // -> explicitly refuse rather than silently altering the represented policy (P1-19)!
        if matches!(val, "read" | "read-only" | "deny" | "none") {
            bail!(
                "profile `{profile}` has scoped filesystem restriction `{k} = {val}` not faithfully representable in rollout sandbox_policy"
            );
        } else if k == "/" && val == "write" {
            full_root_write = true;
        } else if matches!(k.as_str(), "." | ":project_roots" | ":workspace") && val == "write" {
            workspace_write = true;
        } else if val == "write" && !k.starts_with(':') && !k.contains('*') {
            let p = Path::new(k);
            let abs = if p.is_absolute() {
                k.clone()
            } else {
                resolve_codex_absolute_cwd(Some(p)).display().to_string()
            };
            if !extra_writable_roots.contains(&abs) {
                extra_writable_roots.push(abs);
            }
        } else {
            bail!(
                "profile `{profile}` has unrepresentable filesystem rule `{k} = {val}`"
            );
        }
    }
    if full_root_write {
        if resolved.network_enabled == Some(false) {
            bail!("profile `{profile}` combines full-disk write with network.enabled=false, which danger-full-access cannot represent");
        }
        return Ok(ResolvedCodexSandboxPolicy {
            sandbox_type: "danger-full-access".to_string(),
            writable_roots: None,
            network_access: None,
        });
    }
    if !workspace_write && !extra_writable_roots.is_empty() {
        bail!("profile `{profile}` defines additive writable_roots on a read-only base without workspace-write");
    }
    if workspace_write {
        sandbox = "workspace-write";
    }
    if sandbox == "workspace-write" {
        return Ok(ResolvedCodexSandboxPolicy {
            sandbox_type: "workspace-write".to_string(),
            writable_roots: (!extra_writable_roots.is_empty()).then_some(extra_writable_roots),
            network_access: resolved.network_enabled,
        });
    }
    Ok(ResolvedCodexSandboxPolicy {
        sandbox_type: "read-only".to_string(),
        writable_roots: None,
        network_access: resolved.network_enabled,
    })
}

/// Resolve Codex 0.177.3 permission profiles matching `codex-rs/config/src/permissions_toml.rs`:
/// - ONLY colon-prefixed identifiers (`:read-only`, `:minimal`, `:workspace`,
///   `:danger-full-access`, `:full-access`) are built-in profiles (`config.schema.json#L8368-L8371`).
/// - Unprefixed names ALWAYS resolve against `[permissions.<name>]` so user-defined profiles
///   (e.g., `[permissions.read_only]`) are NEVER shadowed by built-in aliases (P1-19).
/// - Multi-level `extends` inheritance chains are resolved recursively (up to depth 16 with
///   cycle detection), preserving `filesystem` overrides AND `[permissions.<name>.network]`
///   semantics while failing safe to `"read-only"` on any unrepresentable rule!
fn resolve_codex_profile_recursive(
    doc: &toml_edit::DocumentMut,
    profile: &str,
    depth: usize,
    visited: &mut HashSet<String>,
) -> Option<ResolvedCodexFsPolicy> {
    const MAX_EXTENDS_DEPTH: usize = 16;
    if depth > MAX_EXTENDS_DEPTH {
        return None;
    }
    let trimmed = profile.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with(':') {
        let builtin = map_builtin_codex_profile(&trimmed.to_ascii_lowercase())?;
        return Some(ResolvedCodexFsPolicy {
            base_sandbox: builtin,
            fs_overrides: BTreeMap::new(),
            network_enabled: None,
            has_custom_network_rules: false,
            opaque_restricted: false,
        });
    }
    if !visited.insert(trimmed.to_string()) {
        // Inheritance cycle -> fail safe to read-only!
        return None;
    }
    let prof_tbl = doc
        .get("permissions")
        .and_then(|p| p.as_table_like())
        .and_then(|p| p.get(trimmed))
        .and_then(|prof| prof.as_table_like())?;

    let mut policy = if let Some(ext_item) = prof_tbl.get("extends") {
        let ext = ext_item.as_str()?;
        resolve_codex_profile_recursive(doc, ext, depth + 1, visited)?
    } else {
        ResolvedCodexFsPolicy {
            base_sandbox: "read-only",
            fs_overrides: BTreeMap::new(),
            network_enabled: None,
            has_custom_network_rules: false,
            opaque_restricted: false,
        }
    };

    // Flag any unrecognized top-level permission keys on the profile (e.g. `macos`, `exec`)
    // conservatively so we never drop an unrepresentable restriction (`P1-19`)!
    for (k, _) in prof_tbl.iter() {
        if !matches!(k, "extends" | "filesystem" | "network") {
            policy.opaque_restricted = true;
        }
    }

    if let Some(fs_item) = prof_tbl.get("filesystem") {
        if let Some(s) = fs_item.as_str() {
            let fs_low = s.trim().to_ascii_lowercase();
            policy.fs_overrides.clear();
            match fs_low.as_str() {
                "read" | "read-only" | "read_only" => policy.base_sandbox = "read-only",
                "write" | "workspace-write" | "workspace_write" => {
                    policy.base_sandbox = "workspace-write"
                }
                "danger-full-access" | "full-access" => {
                    policy.base_sandbox = "danger-full-access"
                }
                _ => {
                    // Fail closed on any unrecognized scalar filesystem string (`P1-19`)!
                    policy.opaque_restricted = true;
                }
            }
        } else if let Some(fs_tbl) = fs_item.as_table_like() {
            for (k, v) in fs_tbl.iter() {
                if let Some(val_str) = v.as_str() {
                    policy
                        .fs_overrides
                        .insert(k.to_string(), val_str.trim().to_ascii_lowercase());
                } else {
                    // Unrecognized structured sub-table rule -> conservatively restrict.
                    policy.opaque_restricted = true;
                }
            }
        } else {
            policy.opaque_restricted = true;
        }
    }

    // Parse `[permissions.<name>.network]` (`enabled` boolean vs scoped domain/proxy rules — P1-19).
    if let Some(net_item) = prof_tbl.get("network") {
        if let Some(b) = net_item.as_bool() {
            policy.network_enabled = Some(b);
            policy.has_custom_network_rules = false;
        } else if let Some(net_tbl) = net_item.as_table_like() {
            for (nk, nv) in net_tbl.iter() {
                if nk == "enabled" {
                    if let Some(b) = nv.as_bool() {
                        policy.network_enabled = Some(b);
                    } else {
                        policy.has_custom_network_rules = true;
                    }
                } else {
                    // Any domain allowlist/denylist, proxy, or local-binding rule is custom!
                    policy.has_custom_network_rules = true;
                }
            }
        } else {
            policy.has_custom_network_rules = true;
        }
    }

    visited.remove(trimmed);
    Some(policy)
}

fn map_builtin_codex_profile(lower: &str) -> Option<&'static str> {
    match lower {
        ":read-only" => Some("read-only"),
        ":workspace" => Some("workspace-write"),
        ":danger-full-access" | ":full-access" => Some("danger-full-access"),
        // `:minimal` restricts reads beyond generic `read-only` -> explicitly refuse (P1-19).
        _ => None,
    }
}

/// Pinned Codex 0.177.3 native rollout validator (`#[serde(deny_unknown_fields)]`) matching
/// `openai/codex@rust-v0.177.3` `codex-rs/protocol/src/protocol.rs` and
/// `codex-rs/rollout/src/lib.rs` (P1-19 & Weak Test D).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Codex0177RolloutSummary {
    pub line_count: usize,
    pub session_meta_count: usize,
    pub turn_context_count: usize,
    pub session_id: String,
    pub memory_mode: Option<String>,
    pub cwds: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177RolloutLine {
    #[allow(dead_code)]
    timestamp: String,
    #[serde(flatten)]
    item: Codex0177RolloutItem,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
enum Codex0177RolloutItem {
    SessionMeta(Codex0177SessionMetaLine),
    TurnContext(Codex0177TurnContextItem),
    #[allow(dead_code)]
    EventMsg(Codex0177EventMsg),
    #[allow(dead_code)]
    ResponseItem(Codex0177ResponseItem),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Codex0177SessionSource {
    Cli,
    #[serde(rename = "vscode")]
    VsCode,
    Exec,
    Mcp,
    Unknown,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Codex0177HistoryMode {
    Legacy,
    Paginated,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177SessionMetaLine {
    id: String,
    #[allow(dead_code)]
    timestamp: String,
    cwd: String,
    #[allow(dead_code)]
    originator: String,
    #[allow(dead_code)]
    cli_version: String,
    #[allow(dead_code)]
    source: Codex0177SessionSource,
    #[allow(dead_code)]
    #[serde(default)]
    history_mode: Option<Codex0177HistoryMode>,
    #[serde(default)]
    memory_mode: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    model_provider: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    base_instructions: Option<Codex0177BaseInstructions>,
    #[allow(dead_code)]
    #[serde(default)]
    git: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177BaseInstructions {
    #[allow(dead_code)]
    text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177TurnContextItem {
    #[allow(dead_code)]
    #[serde(default)]
    turn_id: Option<String>,
    cwd: String,
    #[allow(dead_code)]
    #[serde(default)]
    current_date: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    timezone: Option<String>,
    #[allow(dead_code)]
    approval_policy: Codex0177AskForApproval,
    #[allow(dead_code)]
    sandbox_policy: Codex0177SandboxPolicy,
    model: String,
    #[allow(dead_code)]
    #[serde(default)]
    personality: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    collaboration_mode: Option<Codex0177CollaborationMode>,
    #[allow(dead_code)]
    #[serde(default)]
    user_instructions: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Codex0177AskForApproval {
    Untrusted,
    OnFailure,
    OnRequest,
    Never,
    #[allow(dead_code)]
    Granular(Codex0177GranularApprovalConfig),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177GranularApprovalConfig {
    #[allow(dead_code)]
    sandbox_approval: bool,
    #[allow(dead_code)]
    rules: bool,
    #[allow(dead_code)]
    skill_approval: bool,
    #[allow(dead_code)]
    request_permissions: bool,
    #[allow(dead_code)]
    mcp_elicitations: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum Codex0177SandboxPolicy {
    DangerFullAccess,
    ReadOnly {
        #[allow(dead_code)]
        #[serde(default)]
        network_access: bool,
    },
    WorkspaceWrite {
        #[allow(dead_code)]
        #[serde(default)]
        writable_roots: Vec<String>,
        #[allow(dead_code)]
        #[serde(default)]
        network_access: bool,
        #[allow(dead_code)]
        #[serde(default)]
        exclude_tmpdir_env_var: bool,
        #[allow(dead_code)]
        #[serde(default)]
        exclude_slash_tmp: bool,
    },
    ExternalSandbox {},
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177CollaborationMode {
    #[allow(dead_code)]
    mode: Codex0177ModeKind,
    settings: Codex0177CollaborationSettings,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Codex0177ModeKind {
    Plan,
    Default,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Codex0177CollaborationSettings {
    model: String,
    #[allow(dead_code)]
    reasoning_effort: Option<String>,
    #[allow(dead_code)]
    developer_instructions: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Codex0177EventMsg {
    TaskStarted {
        #[allow(dead_code)]
        #[serde(default)]
        turn_id: Option<String>,
        #[allow(dead_code)]
        #[serde(default)]
        model_context_window: Option<u64>,
        #[allow(dead_code)]
        #[serde(default)]
        collaboration_mode_kind: Option<Codex0177ModeKind>,
    },
    TaskComplete {
        #[allow(dead_code)]
        #[serde(default)]
        turn_id: Option<String>,
        #[allow(dead_code)]
        #[serde(default)]
        last_agent_message: Option<String>,
    },
    UserMessage {
        #[allow(dead_code)]
        message: String,
        #[allow(dead_code)]
        #[serde(default)]
        images: Option<Vec<Value>>,
        #[allow(dead_code)]
        #[serde(default)]
        local_images: Vec<String>,
        #[allow(dead_code)]
        #[serde(default)]
        text_elements: Vec<Value>,
    },
    AgentMessage {
        #[allow(dead_code)]
        message: String,
        #[allow(dead_code)]
        #[serde(default)]
        phase: Option<String>,
    },
    AgentReasoning {
        #[allow(dead_code)]
        text: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Codex0177ResponseItem {
    Message {
        #[allow(dead_code)]
        #[serde(default)]
        id: Option<String>,
        #[allow(dead_code)]
        role: String,
        #[allow(dead_code)]
        content: Vec<Codex0177ContentItem>,
        #[allow(dead_code)]
        #[serde(default)]
        phase: Option<String>,
        #[allow(dead_code)]
        #[serde(default)]
        end_turn: Option<bool>,
    },
    Reasoning {
        #[allow(dead_code)]
        #[serde(default)]
        id: Option<String>,
        #[allow(dead_code)]
        summary: Vec<Codex0177SummaryItem>,
        #[allow(dead_code)]
        #[serde(default)]
        content: Option<Value>,
        #[allow(dead_code)]
        #[serde(default)]
        encrypted_content: Option<String>,
    },
    FunctionCall {
        #[allow(dead_code)]
        #[serde(default)]
        id: Option<String>,
        #[allow(dead_code)]
        name: String,
        #[allow(dead_code)]
        arguments: String,
        #[allow(dead_code)]
        call_id: String,
    },
    FunctionCallOutput {
        #[allow(dead_code)]
        call_id: String,
        #[allow(dead_code)]
        output: Value,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Codex0177ContentItem {
    InputText {
        #[allow(dead_code)]
        text: String,
    },
    OutputText {
        #[allow(dead_code)]
        text: String,
    },
    InputImage {
        #[allow(dead_code)]
        image_url: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Codex0177SummaryItem {
    SummaryText {
        #[allow(dead_code)]
        text: String,
    },
}

/// Strictly decode EVERY line of a Codex rollout JSONL file against the pinned Codex
/// `0.177.3` `RolloutLine` / `SessionMetaLine` / `TurnContextItem` / `AbsolutePathBuf` /
/// `AskForApproval` / `CollaborationMode` wire contract (P1-19 & Weak Test D).
pub fn validate_codex_0_177_rollout(path: &Path) -> Result<Codex0177RolloutSummary> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read Codex rollout {}", path.display()))?;
    validate_codex_0_177_rollout_str(&raw)
}

pub fn validate_codex_0_177_rollout_str(raw: &str) -> Result<Codex0177RolloutSummary> {
    let mut line_count = 0usize;
    let mut session_meta_count = 0usize;
    let mut turn_context_count = 0usize;
    let mut session_id = String::new();
    let mut memory_mode = None;
    let mut cwds = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        line_count += 1;
        // Classify record safely without echoing raw transcript text or serde field values
        // into returned error messages (redaction invariant — R4-P1-03)!
        let parsed: Codex0177RolloutLine = match serde_json::from_str(trimmed) {
            Ok(p) => p,
            Err(_) => {
                let record_category = match serde_json::from_str::<Value>(trimmed) {
                    Ok(v) => match v.get("type").and_then(Value::as_str) {
                        Some("session_meta") => "session_meta",
                        Some("turn_context") => "turn_context",
                        Some("event_msg") => "event_msg",
                        Some("response_item") => "response_item",
                        Some(_) => "unknown_record_type",
                        None => "missing_record_type",
                    },
                    Err(_) => "malformed_json",
                };
                bail!(
                    "Codex 0.177.3 strict rollout decode failed at line {} (category: `{record_category}`; line content redacted)",
                    idx + 1
                );
            }
        };
        match parsed.item {
            Codex0177RolloutItem::SessionMeta(meta) => {
                session_meta_count += 1;
                if Uuid::parse_str(&meta.id).is_err() {
                    bail!(
                        "Codex 0.177.3 session_meta.id at line {} is not a valid UUID (value redacted)",
                        idx + 1
                    );
                }
                if !Path::new(&meta.cwd).is_absolute() {
                    bail!(
                        "Codex 0.177.3 session_meta.cwd at line {} is not an AbsolutePathBuf (value redacted)",
                        idx + 1
                    );
                }
                session_id = meta.id;
                memory_mode = meta.memory_mode;
                cwds.push(meta.cwd);
            }
            Codex0177RolloutItem::TurnContext(tc) => {
                turn_context_count += 1;
                if !Path::new(&tc.cwd).is_absolute() {
                    bail!(
                        "Codex 0.177.3 turn_context.cwd at line {} is not an AbsolutePathBuf (value redacted)",
                        idx + 1
                    );
                }
                if tc.model.trim().is_empty() {
                    bail!(
                        "Codex 0.177.3 turn_context.model at line {} is empty",
                        idx + 1
                    );
                }
                if let Some(ref cm) = tc.collaboration_mode
                    && cm.settings.model.trim().is_empty()
                {
                    bail!(
                        "Codex 0.177.3 turn_context.collaboration_mode.settings.model at line {} is empty",
                        idx + 1
                    );
                }
                cwds.push(tc.cwd);
            }
            Codex0177RolloutItem::EventMsg(_) | Codex0177RolloutItem::ResponseItem(_) => {}
        }
    }
    if session_meta_count == 0 {
        bail!("Codex 0.177.3 rollout missing mandatory session_meta line");
    }
    Ok(Codex0177RolloutSummary {
        line_count,
        session_meta_count,
        turn_context_count,
        session_id,
        memory_mode,
        cwds,
    })
}

fn local_codex_default_model() -> Option<String> {
    let root = crate::alembic::formats::codex_root().ok()?;
    let raw = fs::read_to_string(root.join("config.toml")).ok()?;
    let doc = raw.parse::<toml_edit::DocumentMut>().ok()?;
    doc.get("model")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn toml_item_to_json(item: &toml_edit::Item) -> Option<Value> {
    match item {
        toml_edit::Item::Value(v) => toml_value_to_json(v),
        toml_edit::Item::Table(t) => {
            let mut map = Map::new();
            for (k, v) in t.iter() {
                if let Some(jv) = toml_item_to_json(v) {
                    map.insert(k.to_string(), jv);
                }
            }
            Some(Value::Object(map))
        }
        _ => None,
    }
}

fn toml_value_to_json(val: &toml_edit::Value) -> Option<Value> {
    match val {
        toml_edit::Value::String(s) => Some(Value::String(s.value().clone())),
        toml_edit::Value::Integer(i) => Some(json!(*i.value())),
        toml_edit::Value::Float(f) => Some(json!(*f.value())),
        toml_edit::Value::Boolean(b) => Some(Value::Bool(*b.value())),
        toml_edit::Value::Array(arr) => Some(Value::Array(
            arr.iter().filter_map(toml_value_to_json).collect(),
        )),
        toml_edit::Value::InlineTable(tbl) => {
            let mut map = Map::new();
            for (k, v) in tbl.iter() {
                if let Some(jv) = toml_value_to_json(v) {
                    map.insert(k.to_string(), jv);
                }
            }
            Some(Value::Object(map))
        }
        toml_edit::Value::Datetime(dt) => Some(Value::String(dt.value().to_string())),
    }
}

fn write_message_response_item(
    file: &mut impl Write,
    message: &MessageEvent,
    fallback: DateTime<Utc>,
) -> Result<()> {
    let blocks = message
        .blocks
        .iter()
        .filter_map(|block| {
            let text = block.text.clone()?;
            let mapped_kind = codex_block_kind(&message.role, &block.kind);
            let mut object = Map::new();
            object.insert("type".to_string(), Value::String(mapped_kind.to_string()));
            object.insert("text".to_string(), Value::String(text));
            if let Some(Value::Object(extra)) = &block.data {
                object.extend(extra.clone());
            }
            Some(Value::Object(object))
        })
        .collect::<Vec<_>>();

    if blocks.is_empty() {
        return Ok(());
    }

    write_json_line(
        file,
        &json!({
            "timestamp": event_timestamp(message.timestamp, fallback),
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": message.role,
                "content": blocks,
            }
        }),
    )
}

fn render_message_text(message: &MessageEvent) -> Option<String> {
    let text = message
        .blocks
        .iter()
        .filter_map(|block| block.text.as_deref())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    (!text.is_empty()).then_some(text)
}

fn render_reasoning_text(reasoning: &ReasoningEvent) -> String {
    reasoning
        .summary
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn codex_block_kind(role: &str, original_kind: &str) -> &'static str {
    match original_kind {
        "input_text" => "input_text",
        "output_text" => "output_text",
        _ => {
            if role == "assistant" {
                "output_text"
            } else {
                "input_text"
            }
        }
    }
}


#[cfg(test)]
mod provider_tests {
    use super::top_level_model_provider;

    #[test]
    fn default_provider_is_the_top_level_key_only() {
        let config = "model = \"x\"\nmodel_provider = \"deepseek\" # mine\n\n[model_providers.deepseek]\nname = \"DeepSeek\"\n";
        assert_eq!(top_level_model_provider(config).as_deref(), Some("deepseek"));
        // A provider named only inside a table (a profile) is not the default.
        let profile_only = "model = \"x\"\n\n[profiles.ds]\nmodel_provider = \"deepseek\"\n";
        assert_eq!(top_level_model_provider(profile_only), None);
        assert_eq!(top_level_model_provider("model_providers = 1\n"), None);
    }

    #[test]
    fn codex_0177_policy_supports_granular_approval_and_permissions_profiles() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "constant-codex-pol-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_trans = std::env::var_os("TRANSESSION_CODEX_HOME");
        let old_sqlite = std::env::var_os("CODEX_SQLITE_HOME");
        unsafe {
            std::env::remove_var("TRANSESSION_CODEX_HOME");
            std::env::remove_var("CODEX_SQLITE_HOME");
            std::env::set_var("CODEX_HOME", &tmp);
        }

        std::fs::write(
            tmp.join("config.toml"),
            r#"
model = "gpt-5.4-codex"
approval_policy = { granular = { sandbox_approval = true, rules = false, mcp_elicitations = true } }
default_permissions = "readonly_profile"

[permissions.readonly_profile]
# comment mentioning write MUST NOT escalate filesystem capability!
filesystem = "read"
"#,
        )
        .unwrap();

        let (ap_val, ap_str, sb_val) = super::local_codex_execution_policy_v2().unwrap();
        let model = super::local_codex_default_model();

        // Invalid legacy `{ reject = ... }` shape MUST explicitly refuse (never emit undecodable JSON)!
        std::fs::write(
            tmp.join("config.toml"),
            "approval_policy = { reject = { sandbox_approval = true } }\ndefault_permissions = \":workspace\"\n",
        )
        .unwrap();
        let ap_legacy_res = super::local_codex_execution_policy_v2();

        // Corrupt/unparsable config.toml MUST explicitly refuse (never silently default to workspace-write)!
        std::fs::write(tmp.join("config.toml"), "approval_policy = [unclosed\n").unwrap();
        let corrupt_cfg_res = super::local_codex_execution_policy_v2();

        // Combining modern `default_permissions` with legacy `[sandbox_workspace_write]` MUST
        // explicitly refuse rather than silently ignoring legacy settings (`P1-19`)!
        std::fs::write(
            tmp.join("config.toml"),
            concat!(
                "default_permissions = \":workspace\"\n",
                "[sandbox_workspace_write]\n",
                "writable_roots = [\"/tmp/legacy-should-not-apply\"]\n",
                "network_access = true\n",
            ),
        )
        .unwrap();
        let sb_named_plus_legacy_res = super::local_codex_execution_policy_v2();

        // `sandbox_mode` MUST NOT bypass an unrepresentable `:minimal` or conflicting `default_permissions` (`P1-19`)!
        std::fs::write(
            tmp.join("config.toml"),
            "sandbox_mode = \"workspace-write\"\ndefault_permissions = \":minimal\"\n",
        )
        .unwrap();
        let sb_bypass_minimal_res = super::local_codex_execution_policy_v2();
        std::fs::write(
            tmp.join("config.toml"),
            "sandbox_mode = \"workspace-write\"\ndefault_permissions = \":read-only\"\n",
        )
        .unwrap();
        let sb_conflict_pair_res = super::local_codex_execution_policy_v2();

        // Unknown scalar `filesystem` string MUST explicitly refuse instead of collapsing to read-only (`P1-19`)!
        std::fs::write(
            tmp.join("config.toml"),
            "default_permissions = \"opaque_fs\"\n[permissions.opaque_fs]\nfilesystem = \"custom-opaque-mode\"\n",
        )
        .unwrap();
        let sb_unknown_scalar_fs_res = super::local_codex_execution_policy_v2();

        // Built-in `:danger-full-access` and workspace-write with `[sandbox_workspace_write]` settings:
        std::fs::write(
            tmp.join("config.toml"),
            "default_permissions = \":danger-full-access\"\n",
        )
        .unwrap();
        let (_, _, sb_dfa) = super::local_codex_execution_policy_v2().unwrap();

        // Inherited `:workspace` WITH narrower sub-path `"**/.env" = "deny"` cannot be faithfully
        // represented in rollout sandbox_policy -> MUST explicitly refuse (P1-19)!
        std::fs::write(
            tmp.join("config.toml"),
            "default_permissions = \"custom_ws\"\n[permissions.custom_ws]\nextends = \":workspace\"\n[permissions.custom_ws.filesystem]\n\"**/.env\" = \"deny\"\n",
        )
        .unwrap();
        let sb_ext_restricted_res = super::local_codex_execution_policy_v2();

        // Inherited `:workspace` WITHOUT narrower restrictions + `[sandbox_workspace_write]` fields:
        std::fs::write(
            tmp.join("config.toml"),
            "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nwritable_roots = [\"/tmp/work\"]\nnetwork_access = true\nexclude_tmpdir_env_var = true\nexclude_slash_tmp = false\n",
        )
        .unwrap();
        let (_, _, sb_ws_full) = super::local_codex_execution_policy_v2().unwrap();

        // Absolute cwd resolution NEVER emits relative `"."` (P1-19):
        let abs_from_none = super::resolve_codex_absolute_cwd(None);
        let abs_from_dot = super::resolve_codex_absolute_cwd(Some(std::path::Path::new(".")));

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
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(model.as_deref(), Some("gpt-5.4-codex"));
        assert_eq!(
            ap_val,
            serde_json::json!({
                "granular": {
                    "sandbox_approval": true,
                    "rules": false,
                    "skill_approval": false,
                    "request_permissions": false,
                    "mcp_elicitations": true
                }
            })
        );
        assert!(ap_str.contains("\"granular\""));
        assert_eq!(sb_val["type"].as_str(), Some("read-only"));
        assert!(ap_legacy_res.is_err(), "legacy reject approval_policy must explicitly refuse");
        assert!(corrupt_cfg_res.is_err(), "corrupt config.toml must explicitly refuse");
        assert!(
            sb_named_plus_legacy_res.is_err(),
            "combining default_permissions with legacy [sandbox_workspace_write] must explicitly refuse (P1-19)"
        );
        assert!(
            sb_bypass_minimal_res.is_err(),
            "sandbox_mode must not bypass default_permissions = :minimal (P1-19)"
        );
        assert!(
            sb_conflict_pair_res.is_err(),
            "conflicting sandbox_mode + default_permissions must explicitly refuse (P1-19)"
        );
        assert!(
            sb_unknown_scalar_fs_res.is_err(),
            "unrecognized scalar filesystem string must explicitly refuse (P1-19)"
        );
        assert_eq!(sb_dfa["type"].as_str(), Some("danger-full-access"));
        assert!(
            sb_ext_restricted_res.is_err(),
            "scoped subpath deny must explicitly refuse rather than collapse to generic read-only"
        );
        assert_eq!(sb_ws_full["type"].as_str(), Some("workspace-write"));
        assert_eq!(sb_ws_full["writable_roots"], serde_json::json!(["/tmp/work"]));
        assert_eq!(sb_ws_full["network_access"].as_bool(), Some(true));
        assert_eq!(sb_ws_full["exclude_tmpdir_env_var"].as_bool(), Some(true));
        assert_eq!(sb_ws_full["exclude_slash_tmp"].as_bool(), Some(false));
        assert!(abs_from_none.is_absolute() && abs_from_none != std::path::Path::new("."));
        assert!(abs_from_dot.is_absolute() && abs_from_dot != std::path::Path::new("."));
    }

    #[test]
    fn codex_0177_builtin_profiles_unknown_fail_safe_and_legacy_append_repairs_memory_mode() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "constant-codex-p118-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let old_codex = std::env::var_os("CODEX_HOME");
        let old_trans = std::env::var_os("TRANSESSION_CODEX_HOME");
        let old_sqlite = std::env::var_os("CODEX_SQLITE_HOME");
        unsafe {
            std::env::remove_var("TRANSESSION_CODEX_HOME");
            std::env::remove_var("CODEX_SQLITE_HOME");
            std::env::set_var("CODEX_HOME", &tmp);
        }

        // Built-in `:read-only` profile resolves faithfully to read-only sandbox (P1-19).
        std::fs::write(tmp.join("config.toml"), "default_permissions = \":read-only\"\n").unwrap();
        let (_, _, sb_ro) = super::local_codex_execution_policy_v2().unwrap();
        assert_eq!(sb_ro["type"].as_str(), Some("read-only"));

        // Built-in `:minimal` profile restricts reads beyond generic `read-only` -> explicitly refuses!
        std::fs::write(tmp.join("config.toml"), "default_permissions = \":minimal\"\n").unwrap();
        assert!(super::local_codex_execution_policy_v2().is_err());

        // Unknown/unrecognized `default_permissions` profile explicitly refuses (P1-19).
        std::fs::write(
            tmp.join("config.toml"),
            "default_permissions = \"nonexistent_profile\"\n",
        )
        .unwrap();
        assert!(super::local_codex_execution_policy_v2().is_err());

        // Complete Codex 0.177.3 CollaborationMode struct shape (P1-19).
        let cm = super::exported_codex_collaboration_mode("gpt-5.4");
        assert_eq!(cm["mode"].as_str(), Some("default"));
        assert_eq!(cm["settings"]["model"].as_str(), Some("gpt-5.4"));
        assert!(cm["settings"]["reasoning_effort"].is_null());
        assert!(cm["settings"]["developer_instructions"].is_null());

        // Legacy rollout lacking `session_meta.payload.memory_mode` is repaired on `append()` (P1-18).
        // Use a clean representable config before appending.
        std::fs::write(tmp.join("config.toml"), "default_permissions = \":workspace\"\n").unwrap();
        let legacy_rollout = tmp.join("rollout-legacy.jsonl");
        let legacy_lines = concat!(
            "{\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"00000000-0000-7000-8000-000000000001\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"cwd\":\"/tmp\",\"originator\":\"codex_cli_rs\",\"cli_version\":\"0.137.0\",\"source\":\"cli\"}}\n",
            "{\"timestamp\":\"2026-12-01T00:00:01.000Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"Turn 1\"}}\n"
        );
        std::fs::write(&legacy_rollout, legacy_lines).unwrap();
        let mut delta = crate::alembic::ir::UniversalSession::new("00000000-0000-7000-8000-000000000001".to_string());
        delta.events.push(crate::alembic::ir::SessionEvent::Message(
            crate::alembic::ir::MessageEvent {
                id: None,
                parent_id: None,
                role: "user".to_string(),
                timestamp: None,
                blocks: vec![crate::alembic::ir::ContentBlock {
                    kind: "text".to_string(),
                    text: Some("Turn 2 refresh".to_string()),
                    data: None,
                }],
                metadata: std::collections::BTreeMap::new(),
            },
        ));
        super::append(&legacy_rollout, &delta).unwrap();
        let after = std::fs::read_to_string(&legacy_rollout).unwrap();
        let first: serde_json::Value =
            serde_json::from_str(after.lines().next().unwrap()).unwrap();
        assert_eq!(
            first["payload"]["memory_mode"].as_str(),
            Some("disabled"),
            "legacy Codex projection refresh must repair missing memory_mode=disabled (P1-18): {first}"
        );

        // User-defined `[permissions.read_only]` is NEVER shadowed by non-colon aliases (P1-19).
        std::fs::write(
            tmp.join("config.toml"),
            "default_permissions = \"read_only\"\n[permissions.read_only]\nextends = \":workspace\"\n",
        )
        .unwrap();
        let (_, _, sb_user_ro) = super::local_codex_execution_policy_v2().unwrap();
        assert_eq!(sb_user_ro["type"].as_str(), Some("workspace-write"));

        // Multi-level recursive `extends` chain (`leaf -> mid -> :workspace`) with scoped subpath
        // restriction explicitly refuses rather than collapsing to generic read-only (P1-19).
        std::fs::write(
            tmp.join("config.toml"),
            concat!(
                "default_permissions = \"leaf_restricted\"\n",
                "[permissions.mid]\n",
                "extends = \":workspace\"\n",
                "[permissions.leaf_restricted]\n",
                "extends = \"mid\"\n",
                "[permissions.leaf_restricted.filesystem]\n",
                "\".\" = \"read\"\n",
            ),
        )
        .unwrap();
        assert!(super::local_codex_execution_policy_v2().is_err());

        std::fs::write(
            tmp.join("config.toml"),
            concat!(
                "default_permissions = \"leaf_write\"\n",
                "[permissions.base_ro]\n",
                "extends = \":read-only\"\n",
                "[permissions.mid_ro]\n",
                "extends = \"base_ro\"\n",
                "[permissions.leaf_write]\n",
                "extends = \"mid_ro\"\n",
                "[permissions.leaf_write.filesystem]\n",
                "\":project_roots\" = \"write\"\n",
            ),
        )
        .unwrap();
        let (_, _, sb_chain_ws) = super::local_codex_execution_policy_v2().unwrap();
        assert_eq!(sb_chain_ws["type"].as_str(), Some("workspace-write"));

        std::fs::write(
            tmp.join("config.toml"),
            concat!(
                "default_permissions = \"cyc_a\"\n",
                "[permissions.cyc_a]\n",
                "extends = \"cyc_b\"\n",
                "[permissions.cyc_b]\n",
                "extends = \"cyc_a\"\n",
            ),
        )
        .unwrap();
        assert!(super::local_codex_execution_policy_v2().is_err());

        // P1-19: Named profile extending `:workspace` with additive writable root + `network.enabled = false`
        // preserves `workspace-write`, `writable_roots`, and `network_access: false`!
        let extra_root = tmp.join("extra-writable-dir");
        std::fs::create_dir_all(&extra_root).unwrap();
        std::fs::write(
            tmp.join("config.toml"),
            format!(
                concat!(
                    "default_permissions = \"ws_net\"\n",
                    "[permissions.ws_net]\n",
                    "extends = \":workspace\"\n",
                    "[permissions.ws_net.filesystem]\n",
                    "\"{}\" = \"write\"\n",
                    "[permissions.ws_net.network]\n",
                    "enabled = false\n",
                ),
                extra_root.display()
            ),
        )
        .unwrap();
        let (_, _, sb_ws_net) = super::local_codex_execution_policy_v2().unwrap();
        assert_eq!(sb_ws_net["type"].as_str(), Some("workspace-write"));
        assert_eq!(sb_ws_net["network_access"].as_bool(), Some(false));
        assert!(
            sb_ws_net["writable_roots"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(&extra_root.display().to_string()))),
            "named profile additive writable root must be preserved (P1-19): {sb_ws_net}"
        );

        // P1-19: Named profile with fine-grained network policy (`allowed_domains`) cannot be
        // losslessly represented as a boolean -> MUST explicitly refuse!
        std::fs::write(
            tmp.join("config.toml"),
            concat!(
                "default_permissions = \"custom_net\"\n",
                "[permissions.custom_net]\n",
                "extends = \":workspace\"\n",
                "[permissions.custom_net.network]\n",
                "enabled = true\n",
                "allowed_domains = [\"example.com\"]\n",
            ),
        )
        .unwrap();
        assert!(
            super::local_codex_execution_policy_v2().is_err(),
            "fine-grained network rule in named profile must explicitly refuse (P1-19)"
        );

        // P1-19: Named profile with scoped deny/read subpath under workspace explicitly refuses!
        std::fs::write(
            tmp.join("config.toml"),
            concat!(
                "default_permissions = \"scoped_deny\"\n",
                "[permissions.scoped_deny]\n",
                "extends = \":workspace\"\n",
                "[permissions.scoped_deny.filesystem]\n",
                "\"secrets/keys\" = \"none\"\n",
            ),
        )
        .unwrap();
        assert!(
            super::local_codex_execution_policy_v2().is_err(),
            "scoped subpath deny in named profile must explicitly refuse (P1-19)"
        );

        // Switch back to representable profile before validating written rollout!
        std::fs::write(tmp.join("config.toml"), "default_permissions = \":workspace\"\n").unwrap();

        // Strict Codex 0.177.3 native rollout decoder positive & negative controls (P1-19 / Weak Test D).
        let valid_out = super::write(&delta, &tmp).unwrap();
        let summary = super::validate_codex_0_177_rollout(&valid_out).unwrap();
        assert_eq!(summary.session_meta_count, 1);
        assert!(summary.turn_context_count >= 1);
        assert_eq!(summary.memory_mode.as_deref(), Some("disabled"));
        assert!(
            summary
                .cwds
                .iter()
                .all(|c| std::path::Path::new(c).is_absolute())
        );

        let bad_rel_cwd = "{\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"00000000-0000-7000-8000-000000000001\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"cwd\":\".\",\"originator\":\"codex-tui\",\"cli_version\":\"0.177.3\",\"source\":\"cli\",\"memory_mode\":\"disabled\"}}\n";
        assert!(super::validate_codex_0_177_rollout_str(bad_rel_cwd).is_err());

        let bad_legacy_approval = concat!(
            "{\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"00000000-0000-7000-8000-000000000001\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"cwd\":\"/tmp\",\"originator\":\"codex-tui\",\"cli_version\":\"0.177.3\",\"source\":\"cli\",\"memory_mode\":\"disabled\"}}\n",
            "{\"timestamp\":\"2026-12-01T00:00:01.000Z\",\"type\":\"turn_context\",\"payload\":{\"cwd\":\"/tmp\",\"approval_policy\":{\"reject\":{\"sandbox_approval\":true}},\"sandbox_policy\":{\"type\":\"read-only\"},\"model\":\"gpt-5.4\"}}\n"
        );
        assert!(super::validate_codex_0_177_rollout_str(bad_legacy_approval).is_err());

        let bad_collab_shape = concat!(
            "{\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"00000000-0000-7000-8000-000000000001\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"cwd\":\"/tmp\",\"originator\":\"codex-tui\",\"cli_version\":\"0.177.3\",\"source\":\"cli\",\"memory_mode\":\"disabled\"}}\n",
            "{\"timestamp\":\"2026-12-01T00:00:01.000Z\",\"type\":\"turn_context\",\"payload\":{\"cwd\":\"/tmp\",\"approval_policy\":\"on-request\",\"sandbox_policy\":{\"type\":\"read-only\"},\"model\":\"gpt-5.4\",\"collaboration_mode\":{\"mode\":\"default\"}}}\n"
        );
        assert!(super::validate_codex_0_177_rollout_str(bad_collab_shape).is_err());

        // Closed `history_mode` enum rejects unsupported values (`P1-19`), AND error messages
        // NEVER echo raw conversation content or secrets (`R4-P1-03`)!
        let bad_history_secret = "{\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"00000000-0000-7000-8000-000000000001\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"cwd\":\"/tmp\",\"originator\":\"codex-tui\",\"cli_version\":\"0.177.3\",\"source\":\"cli\",\"history_mode\":\"unsupported_secret_SENTINEL_9911\"}}\n";
        let err_msg = super::validate_codex_0_177_rollout_str(bad_history_secret)
            .unwrap_err()
            .to_string();
        assert!(
            !err_msg.contains("SENTINEL_9911"),
            "R4-P1-03: validator error MUST NOT echo raw rollout content: {err_msg}"
        );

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
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn r6_p1_01_concurrent_codex_session_index_and_verbatim_compensation() {
        let tmp = std::env::temp_dir().join(format!(
            "constant-codex-r6p101-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let idx_file = tmp.join("session_index.jsonl");
        let orig_line = "{\"id\":\"keep-orig\",\"thread_name\":\"verbatim  spaces\"}\n";
        std::fs::write(&idx_file, orig_line).unwrap();

        let mut handles = Vec::new();
        for t in 0..8usize {
            let dir_c = tmp.clone();
            handles.push(std::thread::spawn(move || {
                let mut sess = crate::alembic::ir::UniversalSession::new(format!("conc-id-{t}"));
                sess.metadata.title = Some(format!("Title {t}"));
                super::append_codex_session_index(&sess, &format!("conc-id-{t}"), &dir_c).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let after_conc = std::fs::read_to_string(&idx_file).unwrap();
        assert!(after_conc.contains(orig_line));
        for t in 0..8usize {
            assert!(
                after_conc.contains(&format!("\"conc-id-{t}\"")),
                "R6-P1-01: concurrent append_codex_session_index lost entry conc-id-{t}: {after_conc}"
            );
        }
        // Concurrent appends + concurrent compensating removals must never drop unrelated lines!
        let mut comp_handles = Vec::new();
        for t in 0..4usize {
            let dir_c = tmp.clone();
            comp_handles.push(std::thread::spawn(move || {
                super::remove_codex_session_index_entry(&format!("conc-id-{t}"), &dir_c, None)
                    .unwrap();
            }));
        }
        for t in 8..12usize {
            let dir_c = tmp.clone();
            comp_handles.push(std::thread::spawn(move || {
                let mut sess = crate::alembic::ir::UniversalSession::new(format!("conc-id-{t}"));
                sess.metadata.title = Some(format!("Title {t}"));
                super::append_codex_session_index(&sess, &format!("conc-id-{t}"), &dir_c).unwrap();
            }));
        }
        for h in comp_handles {
            h.join().unwrap();
        }
        let after_rm = std::fs::read_to_string(&idx_file).unwrap();
        for t in 0..4usize {
            assert!(!after_rm.contains(&format!("\"conc-id-{t}\"")));
        }
        for t in 4..12usize {
            assert!(
                after_rm.contains(&format!("\"conc-id-{t}\"")),
                "R7-P1-03: concurrent append+compensation dropped surviving conc-id-{t}: {after_rm}"
            );
        }
        assert!(
            after_rm.contains(orig_line),
            "R6-P1-01: compensation must preserve unrelated lines byte-for-byte verbatim: {after_rm}"
        );

        // R7-P1-03: Unterminated prior index MUST be restored byte-for-byte (no stray trailing `\n`)!
        let unterminated = b"{\"id\":\"unterm-orig\",\"thread_name\":\"no trailing nl\"}";
        std::fs::write(&idx_file, unterminated).unwrap();
        let mut sess_u = crate::alembic::ir::UniversalSession::new("unterm-new".to_string());
        sess_u.metadata.title = Some("Unterm".to_string());
        let rcpt = super::append_codex_session_index(&sess_u, "unterm-new", &tmp).unwrap();
        assert!(rcpt.existed_before && rcpt.added_separator_nl);
        super::remove_codex_session_index_entry("unterm-new", &tmp, Some(&rcpt)).unwrap();
        assert_eq!(
            std::fs::read(&idx_file).unwrap(),
            unterminated,
            "R7-P1-03: compensating append onto unterminated session_index.jsonl must restore exact prior bytes"
        );

        // R7-P1-03 (A): Overlapping failed appends A + B on originally unterminated `X`!
        // A appends (`X\nA\n`), B appends (`X\nA\nB\n`), A compensates (`X\nB\n`), B compensates ->
        // lock-coordinated separator provenance MUST restore exact original `X` (NO stray `\n`)!
        let mut sess_a = crate::alembic::ir::UniversalSession::new("ov-a".to_string());
        sess_a.metadata.title = Some("Overlap A".to_string());
        let mut sess_b = crate::alembic::ir::UniversalSession::new("ov-b".to_string());
        sess_b.metadata.title = Some("Overlap B".to_string());
        let rcpt_a = super::append_codex_session_index(&sess_a, "ov-a", &tmp).unwrap();
        assert!(rcpt_a.added_separator_nl);
        let rcpt_b = super::append_codex_session_index(&sess_b, "ov-b", &tmp).unwrap();
        assert!(!rcpt_b.added_separator_nl);
        // A rolls back FIRST while B is still present, then B rolls back SECOND!
        super::remove_codex_session_index_entry("ov-a", &tmp, Some(&rcpt_a)).unwrap();
        super::remove_codex_session_index_entry("ov-b", &tmp, Some(&rcpt_b)).unwrap();
        assert_eq!(
            std::fs::read(&idx_file).unwrap(),
            unterminated,
            "R7-P1-03: overlapping failed appends A+B on unterminated index MUST restore exact prior bytes `X`"
        );

        // R10-04: Independently appended entry sharing the SAME `session_id` MUST survive
        // verbatim when Constant rolls back ONLY its own exact appended line!
        let mut sess_dup = crate::alembic::ir::UniversalSession::new("dup-sid".to_string());
        sess_dup.metadata.title = Some("Constant Title".to_string());
        let rcpt_dup = super::append_codex_session_index(&sess_dup, "dup-sid", &tmp).unwrap();
        let indep_line = r#"{"id":"dup-sid","thread_name":"Independent Codex Rename","updated_at":"2026-12-16T09:00:00.000Z"}"#;
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&idx_file)
                .unwrap();
            writeln!(f, "{indep_line}").unwrap();
        }
        super::remove_codex_session_index_entry("dup-sid", &tmp, Some(&rcpt_dup)).unwrap();
        let after_dup = std::fs::read_to_string(&idx_file).unwrap();
        assert!(
            !after_dup.contains("Constant Title"),
            "R10-04: Constant's exact index row must be removed: {after_dup}"
        );
        assert!(
            after_dup.contains(indep_line),
            "R10-04: independently appended row sharing session_id MUST survive rollback verbatim: {after_dup}"
        );

        // Blocker #4: Identical duplicate order (`A_ours, U, A_later`) MUST remove `A_ours`
        // (index 0) and preserve `[U, A_later]` in exact order!
        std::fs::remove_file(&idx_file).unwrap();
        let rcpt_ord = super::append_codex_session_index(&sess_dup, "dup-sid", &tmp).unwrap();
        assert_eq!(rcpt_ord.occurrence_index, 0);
        let unrelated_u = r#"{"id":"unrelated-u","thread_name":"Unrelated U","updated_at":"2026-12-16T09:05:00.000Z"}"#;
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&idx_file)
                .unwrap();
            writeln!(f, "{unrelated_u}").unwrap();
            writeln!(f, "{}", rcpt_ord.appended_line).unwrap();
        }
        super::remove_codex_session_index_entry("dup-sid", &tmp, Some(&rcpt_ord)).unwrap();
        let ord_lines: Vec<String> = std::fs::read_to_string(&idx_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            ord_lines,
            vec![unrelated_u.to_string(), rcpt_ord.appended_line.clone()],
            "Blocker #4: rolling back `[A, U, A]` MUST remove Constant's occurrence (A_ours) leaving `[U, A]`!"
        );
        std::fs::write(&idx_file, unterminated).unwrap();

        // R7-P1-03 (B): Post-rename failure inside `append_codex_session_index` compensates
        // IN-PLACE under the held lock with exact receipt (both unterminated `X` AND absent file)!
        let post_err = super::append_codex_session_index_with_after_publish_hook(
            &sess_a,
            "post-rename-fail-u",
            &tmp,
            Some(&|| anyhow::bail!("simulated post-rename dir fsync EIO")),
        );
        assert!(post_err.is_err());
        assert_eq!(
            std::fs::read(&idx_file).unwrap(),
            unterminated,
            "R7-P1-03: post-rename failure MUST compensate in-place restoring exact unterminated `X`"
        );
        std::fs::remove_file(&idx_file).unwrap();
        let post_err_absent = super::append_codex_session_index_with_after_publish_hook(
            &sess_a,
            "post-rename-fail-absent",
            &tmp,
            Some(&|| anyhow::bail!("simulated post-rename EIO on absent index")),
        );
        assert!(post_err_absent.is_err());
        assert!(
            !idx_file.exists(),
            "R7-P1-03: post-rename failure on originally absent index MUST unlink session_index.jsonl"
        );

        // R7-P1-03 (C): Boundary-size index refusal at exact `MAX_CODEX_SESSION_INDEX_BYTES`!
        let near_cap = vec![b' '; super::MAX_CODEX_SESSION_INDEX_BYTES - 8];
        std::fs::write(&idx_file, &near_cap).unwrap();
        let cap_err = super::append_codex_session_index(&sess_a, "over-cap-id", &tmp);
        assert!(
            cap_err.is_err(),
            "R7-P1-03: append pushing session_index.jsonl over MAX_CODEX_SESSION_INDEX_BYTES MUST fail closed"
        );
        assert_eq!(
            std::fs::metadata(&idx_file).unwrap().len() as usize,
            near_cap.len(),
            "R7-P1-03: refused over-cap append must leave existing index untouched"
        );

        // P1-19: Strict type validation on `[approval_policy.granular]` and `[sandbox_workspace_write]`!
        let cfg_bad_granular = tmp.join("bad-granular");
        std::fs::create_dir_all(&cfg_bad_granular).unwrap();
        std::fs::write(
            cfg_bad_granular.join("config.toml"),
            "[approval_policy.granular]\nsandbox_approval = \"yes\"\n",
        )
        .unwrap();
        assert!(
            super::local_codex_execution_policy_in(Some(&cfg_bad_granular)).is_err(),
            "P1-19: non-boolean granular approval field MUST fail closed instead of coercing to false"
        );
        std::fs::write(
            cfg_bad_granular.join("config.toml"),
            "[approval_policy.granular]\nsandbox_approval = true\nunknown_gate = true\n",
        )
        .unwrap();
        assert!(
            super::local_codex_execution_policy_in(Some(&cfg_bad_granular)).is_err(),
            "P1-19: unknown granular approval field MUST fail closed"
        );
        std::fs::write(
            cfg_bad_granular.join("config.toml"),
            "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nnetwork_access = \"true\"\n",
        )
        .unwrap();
        assert!(
            super::local_codex_execution_policy_in(Some(&cfg_bad_granular)).is_err(),
            "P1-19: non-boolean sandbox_workspace_write.network_access MUST fail closed"
        );
        std::fs::write(
            cfg_bad_granular.join("config.toml"),
            "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nwritable_roots = [123]\n",
        )
        .unwrap();
        assert!(
            super::local_codex_execution_policy_in(Some(&cfg_bad_granular)).is_err(),
            "P1-19: non-string entry in sandbox_workspace_write.writable_roots MUST fail closed"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
