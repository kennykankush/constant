//! Opt-in, repo-scoped measurement. No prompts, raw paths, file contents,
//! commands, outputs, user IDs or instructions enter these bounded receipts.
use super::*;
use crate::experience::{
    Task,
    check::{self, ResultKind},
};

const LIMIT: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Off,
    Shadow,
    Audit,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Observation {
    #[serde(default)]
    observation_id: String,
    mode: Mode,
    at_unix: i64,
    runtime: String,
    session_sha256: String,
    source_handle_sha256: Option<String>,
    lesson_sha256: String,
    path_sha256: String,
    task: Task,
    intended_action: String,
    selected: bool,
    decision: String,
    dispatch: String,
    // A transport emission gives no evidence that a model read or used it.
    model_received: Option<bool>,
    causal_effect: Option<bool>,
    next_tool_after_emission: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_started_after_emission: Option<String>,
    matching_check: Option<ResultKind>,
    check_after_emission: Option<bool>,
    independent_outcome: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_verifier_sha256: Option<String>,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    edit_reported_success: Option<bool>,
    tool_id_sha256: Option<String>,
    check_sha256: Option<String>,
    queued_message_sha256: Option<String>,
    closed: bool,
}

fn log_path(root: &Path) -> Result<PathBuf> {
    state_file_for_key("observations", &root.to_string_lossy())
}

fn read(path: &Path) -> Result<Vec<Observation>> {
    match fs::read(path) {
        Ok(data) => Ok(serde_json::from_slice(&data)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Optional, read-only join against a separate evaluator's observations.
/// These receipts are caller-supplied, never input to Dream or a live hook.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalOutcome {
    observation_id: String,
    artifact_sha256: String,
    verifier_sha256: String,
    exit_code: i32,
    timed_out: bool,
    tampered: bool,
}

pub(crate) fn report(root: &Path, limit: usize, external: Option<&Value>) -> Result<Value> {
    let mut rows = read(&log_path(root)?)?;
    let total = rows.len();
    let mut matched = 0;
    if let Some(data) = external {
        let list: Vec<ExternalOutcome> = serde_json::from_value(data.clone())
            .context("expected an array of external outcomes")?;
        let mut supplied = BTreeSet::new();
        for label in list {
            if !supplied.insert(label.observation_id.clone()) || label.observation_id.is_empty() {
                bail!("missing or duplicate observation identity");
            }
            if label.verifier_sha256.len() != 64
                || !label.verifier_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            {
                bail!("invalid external verifier hash");
            }
            let row = rows
                .iter_mut()
                .find(|r| r.observation_id == label.observation_id)
                .context("unknown observation for this repository")?;
            if row.after_sha256.as_ref() != Some(&label.artifact_sha256)
                || row.edit_reported_success != Some(true)
            {
                bail!("external result requires the exact observed post-edit artifact");
            }
            if label.timed_out || label.tampered || !(0..=125).contains(&label.exit_code) {
                continue;
            }
            row.independent_outcome = Some(label.exit_code == 0);
            row.external_verifier_sha256 = Some(label.verifier_sha256);
            matched += 1;
        }
    }
    rows.reverse();
    rows.truncate(limit.min(LIMIT));
    Ok(
        json!({"schema":"constant-observations/v1","mode":load_global_policy().observe,
        "caller_supplied_outcomes":matched,"total":total,"shown":rows.len(),"observations":rows}),
    )
}

pub(crate) fn purge(handles: &BTreeSet<String>) -> Result<()> {
    let dir = hook_state_dir()?;
    if handles.is_empty() || !dir.is_dir() {
        return Ok(());
    }
    let hashes: BTreeSet<_> = handles.iter().map(|h| sha256::hex(h)).collect();
    let _lock = HookFileLock::acquire("observations")?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("observations-")
            || !name.ends_with(".json")
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        let mut rows = read(&entry.path())?;
        let original = rows.len();
        rows.retain(|r| {
            r.source_handle_sha256
                .as_ref()
                .is_none_or(|h| !hashes.contains(h))
        });
        if original != rows.len() {
            write_json_atomic(&entry.path(), &rows)?;
        }
    }
    Ok(())
}

/// Remove observations tied to specific pruned engram lesson IDs (used on volume-only
/// `--match-sha` / `--older-than` purges so surviving chapters' observations remain intact — P1-23).
pub(crate) fn purge_lessons(engram_ids: &[String]) -> Result<()> {
    let dir = hook_state_dir()?;
    if engram_ids.is_empty() || !dir.is_dir() {
        return Ok(());
    }
    let lesson_hashes: BTreeSet<_> = engram_ids.iter().map(|id| sha256::hex(id)).collect();
    let _lock = HookFileLock::acquire("observations")?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("observations-")
            || !name.ends_with(".json")
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        let mut rows = read(&entry.path())?;
        let original = rows.len();
        rows.retain(|r| !lesson_hashes.contains(&r.lesson_sha256));
        if original != rows.len() {
            write_json_atomic(&entry.path(), &rows)?;
        }
    }
    Ok(())
}

fn file_digest(root: &Path, rel: &str) -> Option<String> {
    let path = crate::engram::resolve_contained_dep_path(root, rel)?;
    if path.metadata().ok()?.len() > 2 * 1024 * 1024 {
        return None;
    }
    sha256::hex_file(&path).ok()
}

impl Observation {
    pub(super) fn candidate(
        input: &HookInput,
        mode: Mode,
        task: Task,
        root: &Path,
        path: &str,
        hit: &crate::engram::Engram,
        decision: &str,
    ) -> Self {
        let selected = decision == "selected";
        let action = if input
            .tool_name
            .as_ref()
            .is_some_and(|t| crate::engram::is_mutating_tool_name(t))
        {
            "edit"
        } else {
            "touch"
        };
        Self {
            observation_id: uuid::Uuid::new_v4().to_string(),
            mode,
            at_unix: Utc::now().timestamp(),
            runtime: input.harness.label().to_owned(),
            session_sha256: sha256::hex(&session_key_for(input)),
            source_handle_sha256: hit.provenance.as_ref().map(|p| sha256::hex(&p.handle)),
            lesson_sha256: sha256::hex(&hit.id),
            path_sha256: sha256::hex(path),
            task,
            intended_action: action.into(),
            selected,
            decision: decision.to_string(),
            dispatch: if !selected {
                "withheld"
            } else if mode == Mode::Shadow {
                "shadow"
            } else if input.harness == HookHarness::Agy {
                "queued"
            } else {
                "emitted"
            }
            .to_string(),
            model_received: None,
            causal_effect: None,
            next_tool_after_emission: false,
            check_started_after_emission: None,
            matching_check: None,
            check_after_emission: None,
            independent_outcome: None,
            external_verifier_sha256: None,
            before_sha256: if action == "edit" {
                file_digest(root, path)
            } else {
                None
            },
            after_sha256: None,
            edit_reported_success: None,
            tool_id_sha256: input.tool_id_sha256.clone(),
            check_sha256: hit
                .provenance
                .as_ref()
                .and_then(|p| p.evidence.as_ref())
                .map(|ev| sha256::hex(&ev.check_sha256)),
            queued_message_sha256: None,
            closed: false,
        }
    }
}

pub(super) fn record(root: &Path, mut batch: Vec<Observation>, msg: &str) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let path = log_path(root)?;
    let _lock = HookFileLock::acquire("observations")?;
    let mut rows = read(&path)?;
    for r in &mut batch {
        if r.dispatch == "queued" {
            r.queued_message_sha256 = Some(sha256::hex(msg));
        }
    }
    rows.extend(batch);
    rows.drain(..rows.len().saturating_sub(LIMIT));
    write_json_atomic(&path, &rows)
}

/// Match a check to its full input and an edit to its tool ID and path.
/// The rows intentionally leave actual model receipt and causality unknown.
pub(super) fn follow(
    input: &HookInput,
    event: HookEvent,
    mode: Mode,
    action: &HookAction,
) -> Result<()> {
    let Some(cwd) = input.cwd.as_deref() else {
        return Ok(());
    };
    let root = find_repo_root(cwd);
    let path = log_path(&root)?;
    if !path.is_file() {
        return Ok(());
    }
    let session = sha256::hex(&session_key_for(input));
    let is_post = matches!(event, HookEvent::PostToolUse | HookEvent::PostToolFailure);
    let name = input.tool_name.as_deref().unwrap_or_default();
    let emitted = if matches!(event, HookEvent::PreInvocation | HookEvent::PostInvocation) {
        action
            .stdout
            .as_ref()
            .and_then(|v| serde_json::from_str::<Value>(v).ok())
            .and_then(|v| {
                v.pointer("/injectSteps/0/systemMessage/systemMessage")?
                    .as_str()
                    .map(|s| s.split("\n\n").map(sha256::hex).collect::<Vec<_>>())
            })
    } else {
        None
    };
    let failed = event == HookEvent::PostToolFailure || input.error.is_some();
    let verifier = if is_post || event == HookEvent::PreToolUse {
        check::check(name, &input.tool_input, cwd)
    } else {
        None
    };
    let edits = if is_post && crate::engram::is_mutating_tool_name(name) {
        crate::engram::extract_paths_from_tool(name, &input.tool_input, cwd, &root)
    } else {
        Vec::new()
    };
    let _lock = HookFileLock::acquire("observations")?;
    let mut rows = read(&path)?;
    let mut changed = false;
    for row in rows
        .iter_mut()
        .filter(|r| !r.closed && r.session_sha256 == session)
    {
        if row.mode != mode || matches!(event, HookEvent::UserPromptSubmit | HookEvent::Stop) {
            row.closed = true;
            changed = true;
            continue;
        }
        if let Some(messages) = &emitted
            && row.dispatch == "queued"
            && row
                .queued_message_sha256
                .as_ref()
                .is_some_and(|key| messages.contains(key))
        {
            row.dispatch = "emitted".into();
            changed = true;
        }
        if event == HookEvent::PreToolUse
            && row.dispatch == "emitted"
            && !row.next_tool_after_emission
        {
            row.next_tool_after_emission = true;
            changed = true;
        }
        if is_post
            && row.intended_action == "edit"
            && row.tool_id_sha256.is_some()
            && row.tool_id_sha256 == input.tool_id_sha256
            && row.edit_reported_success.is_none()
            && let Some(path) = edits.iter().find(|p| sha256::hex(p) == row.path_sha256)
        {
            row.after_sha256 = file_digest(&root, path);
            row.edit_reported_success = if failed {
                Some(false)
            } else if check::edit_succeeded(false, &input.tool_response) {
                Some(true)
            } else {
                None
            };
            row.tool_id_sha256 = None;
            changed = true;
        }
        if let Some(v) = &verifier
            && row.matching_check.is_none()
            && row
                .check_sha256
                .as_ref()
                .is_some_and(|h| *h == sha256::hex(&v.fingerprint))
        {
            if event == HookEvent::PreToolUse {
                if row.dispatch == "emitted" {
                    row.check_started_after_emission = input.tool_id_sha256.clone();
                }
            } else {
                row.matching_check = Some(check::classify(v, failed, &input.tool_response));
                row.check_after_emission = match row.dispatch.as_str() {
                    "emitted" => row
                        .check_started_after_emission
                        .as_ref()
                        .zip(input.tool_id_sha256.as_ref())
                        .and_then(|(start, end)| (start == end).then_some(true)),
                    _ => Some(false),
                };
            }
            changed = true;
        }
    }
    if changed {
        write_json_atomic(&path, &rows)?;
    }
    Ok(())
}
