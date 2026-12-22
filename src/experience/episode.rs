use super::check::{self, Check, ResultKind};
use crate::alembic::{
    self,
    ir::{SessionEvent, UniversalSession},
    sha256,
};
use crate::engram;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// The neutral IR moves results next to calls. Capture original ordering as
/// ordinal pairs only, so re-pairing cannot manufacture temporal evidence.
/// The second ordinal counts how many calls had started when a result arrived.
pub(crate) fn timing(session: &UniversalSession) -> HashMap<String, [usize; 2]> {
    let mut order = HashMap::new();
    let mut n = 0;
    for event in &session.events {
        match event {
            SessionEvent::ToolCall(call) => {
                n += 1;
                order
                    .entry(call.call_id.clone())
                    .and_modify(|v| *v = [0, 0])
                    .or_insert([n, 0]);
            }
            SessionEvent::ToolResult(r) => {
                let end = order.entry(r.call_id.clone()).or_insert([0, 0]);
                if end[1] != 0 || end[0] == 0 {
                    *end = [0, 0];
                } else {
                    end[1] = n;
                }
            }
            _ => {}
        }
    }
    order
}

pub(crate) fn sequence(
    session: &UniversalSession,
    order: &HashMap<String, [usize; 2]>,
) -> Vec<[usize; 2]> {
    session
        .events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::ToolCall(call) => {
                Some(order.get(&call.call_id).copied().unwrap_or_default())
            }
            _ => None,
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Task {
    Inspect,
    Change,
    Migrate,
    #[default]
    Unknown,
}
impl Task {
    pub(crate) fn from_prompt(raw: &str) -> Self {
        let low = raw.to_ascii_lowercase();
        if low.contains("read-only") || low.contains("read only") || low.contains("do not edit") {
            return Self::Inspect;
        }
        for word in low.split(|c: char| !c.is_alphabetic()) {
            match word {
                "migrate" | "migration" | "upgrade" => return Self::Migrate,
                "inspect" | "explain" | "review" | "audit" | "investigate" => return Self::Inspect,
                "fix" | "repair" | "implement" | "patch" | "edit" | "update" | "change" => {
                    return Self::Change;
                }
                _ => {}
            }
        }
        Self::Unknown
    }
}

/// Address of both halves of a paired tool in the sealed IR, 1-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRef {
    pub turn: usize,
    pub call_event: usize,
    pub result_event: usize,
    pub started: usize,
    pub completed_after: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edit {
    pub event: EventRef,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
}

pub const MAX_EVIDENCE_CONSTRAINT_TURNS: usize = 4_096;

fn deserialize_bounded_constraint_turns<'de, D>(deserializer: D) -> Result<Vec<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    check::deserialize_bounded_vec::<D, usize, MAX_EVIDENCE_CONSTRAINT_TURNS>(deserializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub failure: EventRef,
    pub edit: Option<Edit>,
    pub recheck: Option<EventRef>,
    #[serde(default)]
    pub initial_tests: check::Tests,
    #[serde(default)]
    pub recheck_tests: Option<check::Tests>,
    pub check_sha256: String,
    pub failure_sha256: String,
    #[serde(default)]
    pub artifact_cited: bool,
    pub objective_turn: usize,
    pub task: Task,
    #[serde(default, deserialize_with = "deserialize_bounded_constraint_turns")]
    pub constraint_turns: Vec<usize>,
    pub attempts: usize,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Unresolved,
    NoRelevantEdit,
    FailedEdit,
    UnknownCheck,
    NoTests,
    OrderUnknown,
    CoverageUnknown,
    ArtifactUnknown,
    Conflicting,
    Overlapping,
    Matched,
    Superseded,
}

#[derive(Debug, Serialize)]
pub(crate) struct Episode {
    pub check: Check,
    pub evidence: Evidence,
    pub artifacts: Vec<String>,
    pub diagnostic: &'static str,
    #[serde(skip)]
    pub summary: String,
    #[serde(skip)]
    pub fix_summary: Option<String>,
    #[serde(skip)]
    pub symbol: Option<String>,
    #[serde(skip)]
    pub inferred_edit_paths: Vec<String>,
    #[serde(skip)]
    pub cited_only_tests: bool,
    #[serde(skip)]
    pub cited_none: bool,
}

#[derive(Default)]
pub(crate) struct Analysis {
    pub episodes: Vec<Episode>,
    pub rejections: Vec<(usize, String, Vec<String>)>,
    pub ignored_pairs: usize,
}

fn reported_hash(output: &Value, key: &str) -> Option<String> {
    let h = output.get(key)?.as_str()?;
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
}

fn clip_inline_snippet(raw: &str, max_chars: usize) -> Option<String> {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (redacted, hits) = alembic::redact_text(trimmed);
    if hits > 0 || redacted.contains("[redacted") {
        return None;
    }
    if redacted.chars().count() <= max_chars {
        Some(redacted)
    } else {
        let mut s: String = redacted.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('\u{2026}');
        Some(s)
    }
}

fn diff_summary_pair(old_s: &str, new_s: &str) -> Option<String> {
    let old_lines: Vec<&str> = old_s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let new_lines: Vec<&str> = new_s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let mut first_old: Option<&str> = None;
    let mut first_new: Option<&str> = None;
    let max_len = old_lines.len().max(new_lines.len());
    for idx in 0..max_len {
        let o = old_lines.get(idx).copied();
        let n = new_lines.get(idx).copied();
        if o != n {
            first_old = o;
            first_new = n;
            break;
        }
    }
    match (
        first_old.and_then(|s| clip_inline_snippet(s, 36)),
        first_new.and_then(|s| clip_inline_snippet(s, 36)),
    ) {
        (Some(o), Some(n)) => Some(format!("'{o}' -> '{n}'")),
        (None, Some(n)) => Some(format!("added '{n}'")),
        (Some(o), None) => Some(format!("removed '{o}'")),
        (None, None) => None,
    }
}

/// Extract a concise, redacted summary of what changed in a mutating tool call
/// so harvested scars tell the next agent what edit actually resolved the failure.
fn summarize_edit_call(name: &str, args: &Value) -> Option<String> {
    let low = name.to_ascii_lowercase();
    if let Some(obj) = args.as_object() {
        // Direct old->new fields across Claude Code `Edit`, `edit_file`, `replace_file_content`.
        let old_s = ["old_string", "oldString", "Target", "TargetContent", "old_text"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str));
        let new_s = [
            "new_string",
            "newString",
            "Replacement",
            "ReplacementContent",
            "new_text",
        ]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str));
        if old_s.is_some() || new_s.is_some() {
            return diff_summary_pair(old_s.unwrap_or(""), new_s.unwrap_or(""));
        }

        // Batch edits (`MultiEdit`, `multi_replace_file_content`).
        for arr_key in ["edits", "ReplacementChunks"] {
            if let Some(arr) = obj.get(arr_key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = summarize_edit_call("edit", item) {
                        return Some(s);
                    }
                }
            }
        }

        // Unified / Codex `apply_patch` payloads.
        if low == "apply_patch" || low == "patch" {
            for key in ["input", "patch", "raw", "diff"] {
                if let Some(patch_text) = obj.get(key).and_then(Value::as_str)
                    && let Some(s) = summarize_patch_text(patch_text)
                {
                    return Some(s);
                }
            }
        }
    } else if let Some(raw) = args.as_str() {
        return summarize_patch_text(raw);
    }
    None
}

fn summarize_patch_text(patch: &str) -> Option<String> {
    let mut removed: Option<&str> = None;
    let mut added: Option<&str> = None;
    for line in patch.lines() {
        if line.starts_with("--- ") || line.starts_with("+++ ") || line.starts_with("*** ") {
            continue;
        }
        if removed.is_none()
            && let Some(rest) = line.strip_prefix('-')
            && !rest.trim().is_empty()
        {
            removed = Some(rest.trim());
        } else if added.is_none()
            && let Some(rest) = line.strip_prefix('+')
            && !rest.trim().is_empty()
        {
            added = Some(rest.trim());
        }
        if removed.is_some() && added.is_some() {
            break;
        }
    }
    match (
        removed.and_then(|s| clip_inline_snippet(s, 36)),
        added.and_then(|s| clip_inline_snippet(s, 36)),
    ) {
        (Some(o), Some(n)) => Some(format!("'{o}' -> '{n}'")),
        (None, Some(n)) => Some(format!("added '{n}'")),
        (Some(o), None) => Some(format!("removed '{o}'")),
        (None, None) => None,
    }
}

fn edit_evidence(event: EventRef, value: &Value) -> Edit {
    Edit {
        event,
        before_sha256: reported_hash(value, "before_sha256"),
        after_sha256: reported_hash(value, "after_sha256"),
    }
}

/// Current configuration is a delivery guard, never evidence of an earlier
/// workspace. Hash only recognized, bounded regular files inside this repo.
pub(crate) fn config_digest(root: &Path) -> Option<String> {
    let mut items = Vec::new();
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "package.json",
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "go.mod",
        "go.sum",
        "pyproject.toml",
        "uv.lock",
        "requirements.txt",
        "tsconfig.json",
    ] {
        if root.join(name).symlink_metadata().is_err() {
            continue;
        }
        let path = engram::resolve_contained_dep_path(root, name)?;
        if path.metadata().ok()?.len() > 2 * 1024 * 1024 {
            return None;
        }
        items.push((name, sha256::hex_file(&path).ok()?));
    }
    Some(sha256::hex_bytes(&serde_json::to_vec(&items).ok()?))
}

/// Extract once for both the read-only inspector and the scar harvester.
/// Pending checks never cross a user goal boundary.
pub(crate) fn analyze(session: &UniversalSession, cwd: &Path, root: &Path) -> Analysis {
    let mut out = Analysis::default();
    let mut recent: Vec<String> = Vec::new();
    let mut pending = BTreeMap::<String, usize>::new();
    let mut calls = HashMap::new();
    let mut turn = 0;
    let mut goal = 0;
    let mut task = Task::Unknown;
    let mut constraints = Vec::new();
    let meta = session.metadata.extra.get("constant");
    let recorded = meta
        .and_then(|m| m.get("call_sequence"))
        .and_then(|s| serde_json::from_value::<Vec<[usize; 2]>>(s.clone()).ok());
    let order_known = meta.is_none() || recorded.is_some();
    let raw = timing(session);
    let mut ordinal = 0;
    for (i, ev) in session.events.iter().enumerate() {
        match ev {
            SessionEvent::Message(m) => {
                turn += 1;
                if m.role != "user" {
                    continue;
                }
                let text = m
                    .blocks
                    .iter()
                    .filter_map(|b| b.text.as_deref())
                    .collect::<Vec<_>>()
                    .join("\n");
                if order_known && !recent.is_empty() && engram::is_user_rejection(&text) {
                    out.rejections
                        .push((turn, alembic::redact_text(&text).0, recent.clone()));
                }
                recent.clear();
                pending.clear();
                calls.clear();
                goal = turn;
                task = Task::from_prompt(&text);
                if alembic::render::is_constraint_turn(turn, "user", &text) {
                    constraints.push(turn);
                    if constraints.len() > 8 {
                        constraints.remove(0);
                    }
                }
            }
            SessionEvent::ToolCall(c) => {
                let offset = ordinal;
                ordinal += 1;
                let local = raw.get(&c.call_id).copied().unwrap_or_default();
                let pair = recorded
                    .as_ref()
                    .and_then(|seq| seq.get(offset))
                    .copied()
                    .unwrap_or(if recorded.is_none() { local } else { [0, 0] });
                if c.call_id.is_empty() || local[0] == 0 || pair[0] == 0 || pair[1] < pair[0] {
                    out.ignored_pairs += 1;
                    continue;
                }
                calls.insert(
                    &c.call_id,
                    (
                        c,
                        EventRef {
                            turn: turn.max(1),
                            call_event: i + 1,
                            result_event: 0,
                            started: pair[0],
                            completed_after: pair[1],
                        },
                    ),
                );
            }
            SessionEvent::ToolResult(r) => {
                let Some((c, mut event)) = calls.remove(&r.call_id) else {
                    continue;
                };
                event.result_event = i + 1;
                if engram::is_mutating_tool_name(&c.name) {
                    let paths = engram::extract_paths_from_tool(&c.name, &c.arguments, cwd, root);
                    let edit = edit_evidence(event, &r.output);
                    let fix_hint = summarize_edit_call(&c.name, &c.arguments);
                    let success = check::edit_succeeded(r.is_error, &r.output)
                        && !(edit.before_sha256.is_some()
                            && edit.before_sha256 == edit.after_sha256);
                    for path in paths.into_iter().filter(|p| check::safe_path(p)) {
                        if success && !recent.contains(&path) {
                            recent.push(path.clone());
                            if recent.len() > 4 {
                                recent.remove(0);
                            }
                        }
                        for idx in pending.values() {
                            let ep = &mut out.episodes[*idx];
                            let direct_match = ep.artifacts.contains(&path);
                            // Ordinary test-driven fix: failure output only cited the test file
                            // (or cited no file path at all), and the agent edited a single
                            // implementation file before re-running the exact same check.
                            let inferred_impl_match = !direct_match
                                && (ep.cited_only_tests || ep.cited_none)
                                && !crate::runs::is_default_test_path(&path);
                            if !direct_match && !inferred_impl_match {
                                continue;
                            }
                            if !success {
                                ep.evidence.status = Status::FailedEdit;
                                ep.evidence.edit = None;
                                ep.fix_summary = None;
                                continue;
                            }
                            if direct_match {
                                ep.artifacts.retain(|p| p == &path);
                                ep.evidence.edit = Some(edit.clone());
                                ep.evidence.status = Status::Unresolved;
                                ep.fix_summary = fix_hint.clone();
                            } else {
                                if !ep.inferred_edit_paths.contains(&path) {
                                    ep.inferred_edit_paths.push(path.clone());
                                }
                                if ep.inferred_edit_paths.len() == 1 {
                                    ep.artifacts = vec![path.clone()];
                                    ep.evidence.artifact_cited = true;
                                    ep.evidence.edit = Some(edit.clone());
                                    ep.evidence.status = Status::Unresolved;
                                    ep.fix_summary = fix_hint.clone();
                                } else {
                                    // Ambiguous multi-file edit when the error did not cite a
                                    // specific source file: refuse attribution rather than guess.
                                    ep.evidence.edit = None;
                                    ep.fix_summary = None;
                                }
                            }
                        }
                    }
                    continue;
                }
                let Some(verifier) = check::check(&c.name, &c.arguments, cwd) else {
                    continue;
                };
                let result = check::classify(&verifier, r.is_error, &r.output);
                if result == ResultKind::Failed {
                    let text = check::output_text(&r.output);
                    let mut files = engram::extract_paths_from_error(&text, cwd, root);
                    let artifact_cited = !files.is_empty();
                    let cited_none = files.is_empty();
                    let cited_only_tests = !files.is_empty()
                        && files.iter().all(|f| crate::runs::is_default_test_path(f));
                    if files.is_empty() && recent.len() == 1 {
                        files = recent.clone();
                    }
                    files.retain(|f| check::safe_path(f));
                    let summary =
                        alembic::redact_text(&engram::first_meaningful_error_line(&text, root)).0;
                    let failure_sha256 = sha256::hex(&summary);
                    let mut attempts = 1;
                    if let Some(idx) =
                        pending.insert(verifier.fingerprint.clone(), out.episodes.len())
                    {
                        let last = &mut out.episodes[idx];
                        if last.evidence.failure_sha256 == failure_sha256 && last.artifacts == files
                        {
                            attempts += last.evidence.attempts;
                        }
                        last.evidence.status = Status::Superseded;
                    }
                    let evidence = Evidence {
                        failure: event,
                        edit: None,
                        recheck: None,
                        initial_tests: check::Tests::parse(&r.output, &[]),
                        artifact_cited,
                        recheck_tests: None,
                        check_sha256: verifier.fingerprint.clone(),
                        failure_sha256,
                        objective_turn: goal,
                        task,
                        constraint_turns: constraints.clone(),
                        attempts,
                        status: Status::Unresolved,
                        config_sha256: None,
                    };
                    out.episodes.push(Episode {
                        check: verifier,
                        evidence,
                        artifacts: files,
                        summary,
                        fix_summary: None,
                        symbol: engram::extract_symbol_hint(&text),
                        diagnostic: "attribution",
                        inferred_edit_paths: Vec::new(),
                        cited_only_tests,
                        cited_none,
                    });
                } else if let Some(idx) = pending.remove(&verifier.fingerprint) {
                    let e = &mut out.episodes[idx].evidence;
                    e.recheck = Some(event);
                    let tests = check::Tests::parse(&r.output, &e.initial_tests.failed_ids);
                    let covered = tests.covers(&e.initial_tests);
                    // Cargo often also prints an empty doc-test suite. It
                    // cannot overshadow a named failure that actually reran.
                    let result = if result == ResultKind::NoTests
                        && covered
                        && !e.initial_tests.failed_ids.is_empty()
                        && tests.passed.is_some_and(|n| n > 0)
                    {
                        ResultKind::Passed
                    } else {
                        result
                    };
                    e.recheck_tests = Some(tests);
                    e.status = match result {
                        ResultKind::Unknown => Status::UnknownCheck,
                        ResultKind::NoTests => Status::NoTests,
                        ResultKind::Conflicting => Status::Conflicting,
                        ResultKind::Passed if !order_known => Status::OrderUnknown,
                        ResultKind::Passed if !covered => Status::CoverageUnknown,
                        ResultKind::Passed => match &e.edit {
                            None if e.status == Status::FailedEdit => Status::FailedEdit,
                            None => Status::NoRelevantEdit,
                            Some(edit)
                                if e.failure.completed_after >= edit.event.started
                                    || edit.event.completed_after >= event.started =>
                            {
                                Status::Overlapping
                            }
                            Some(_) if !e.artifact_cited => Status::ArtifactUnknown,
                            Some(_) => Status::Matched,
                        },
                        ResultKind::Failed => unreachable!(),
                    };
                }
            }
            SessionEvent::Reasoning(_) => {}
        }
    }
    out
}
