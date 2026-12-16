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
    pub symbol: Option<String>,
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
                            if !ep.artifacts.contains(&path) {
                                continue;
                            }
                            if !success {
                                ep.evidence.status = Status::FailedEdit;
                                ep.evidence.edit = None;
                                continue;
                            }
                            ep.artifacts.retain(|p| p == &path);
                            ep.evidence.edit = Some(edit.clone());
                            ep.evidence.status = Status::Unresolved;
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
                        symbol: engram::extract_symbol_hint(&text),
                        diagnostic: "attribution",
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
