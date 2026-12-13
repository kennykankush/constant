use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::alembic::{
    self,
    ir::{SessionEvent, UniversalSession},
    sha256,
};
use crate::ask;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TurnSelection {
    Auto,
    Exact(usize),
}

impl TurnSelection {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        if raw.trim().eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        let k: usize = raw
            .trim()
            .parse()
            .with_context(|| format!("--turn must be `auto` or a positive integer, got `{raw}`"))?;
        if k == 0 {
            bail!("--turn must be >= 1 or `auto`");
        }
        Ok(Self::Exact(k))
    }

    pub(crate) fn label(self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Exact(k) => k.to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SlicedCase {
    pub(crate) truncated: UniversalSession,
    pub(crate) total_turns: usize,
    pub(crate) kept_turns: usize,
    pub(crate) question: String,
    pub(crate) baseline_answer: Option<String>,
}

/// Truncate a Dry Master session at the requested turn and determine the
/// counterfactual question + optional original baseline answer.
pub(crate) fn slice_for_replay(
    session: &UniversalSession,
    turn: TurnSelection,
    explicit_question: Option<&str>,
) -> Result<SlicedCase> {
    let msg_positions: Vec<(usize, String, String)> = session
        .events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| match ev {
            SessionEvent::Message(m) => {
                let text = m
                    .blocks
                    .iter()
                    .filter_map(|b| b.text.as_deref())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .trim()
                    .to_string();
                Some((idx, m.role.clone(), text))
            }
            _ => None,
        })
        .collect();
    let total_turns = msg_positions.len();
    if total_turns == 0 {
        bail!("session holds no conversational turns");
    }

    let (kept_turns, question, baseline_answer) = match (turn, explicit_question) {
        (TurnSelection::Auto, replacement) => {
            let last_user_idx = msg_positions
                .iter()
                .rposition(|(_, role, text)| role == "user" && !text.is_empty())
                .context(
                    "no user turn found to replay automatically (use --turn K and --question)",
                )?;
            let baseline = msg_positions
                .get(last_user_idx + 1)
                .filter(|(_, role, _)| role == "assistant")
                .map(|(_, _, text)| text.clone());
            if last_user_idx == 0 {
                (
                    1,
                    replacement
                        .unwrap_or("Provide your complete response to the user's request above.")
                        .to_owned(),
                    baseline,
                )
            } else {
                (
                    last_user_idx,
                    replacement
                        .unwrap_or(&msg_positions[last_user_idx].2)
                        .to_owned(),
                    baseline,
                )
            }
        }
        (TurnSelection::Exact(k), Some(q)) => {
            if k > total_turns {
                bail!("--turn {k} exceeds conversation length ({total_turns} turns)");
            }
            (k, q.to_string(), None)
        }
        (TurnSelection::Exact(k), None) => {
            if k > total_turns {
                bail!("--turn {k} exceeds conversation length ({total_turns} turns)");
            }
            if let Some((_, role, text)) = msg_positions.get(k)
                && role == "user"
                && !text.is_empty()
            {
                let baseline = msg_positions
                    .get(k + 1)
                    .filter(|(_, r, _)| r == "assistant")
                    .map(|(_, _, t)| t.clone());
                (k, text.clone(), baseline)
            } else if msg_positions[k - 1].1 == "user" {
                let baseline = msg_positions
                    .get(k)
                    .filter(|(_, r, _)| r == "assistant")
                    .map(|(_, _, t)| t.clone());
                if k == 1 {
                    (
                        1,
                        "Provide your complete response to the user's request above.".to_owned(),
                        baseline,
                    )
                } else {
                    (k - 1, msg_positions[k - 1].2.clone(), baseline)
                }
            } else {
                bail!(
                    "turn {} is not followed by a user prompt; pass `--question TEXT`",
                    k
                );
            }
        }
    };

    // A tool result after a retained user prompt already belongs to the
    // action being evaluated. Only retain paired tools after assistant turns.
    let (last_event, role, _) = &msg_positions[kept_turns - 1];
    let event_cutoff = if role == "user" {
        last_event + 1
    } else {
        msg_positions
            .get(kept_turns)
            .map(|(idx, _, _)| *idx)
            .unwrap_or(session.events.len())
    };

    let mut truncated = session.clone();
    truncated.events.truncate(event_cutoff);
    // Titles, derived summaries and arbitrary runtime extras can contain the
    // answer, even when every future event has already been cut.
    truncated.metadata.title = None;
    truncated.metadata.extra.clear();
    truncated.metadata.original_session_id = None;
    truncated.metadata.git_branch = None;
    truncated.metadata.updated_at = None;
    let question = alembic::redact_text(&question).0;

    Ok(SlicedCase {
        truncated,
        total_turns,
        kept_turns,
        question,
        baseline_answer,
    })
}

/// A private, immutable input for every treatment of one task. Drop removes
/// only the generated prefix. The original and its ledger are never written.
pub(crate) struct FrozenCase {
    pub sliced: SlicedCase,
    pub path: PathBuf,
    pub original_runtime: Option<String>,
    pub original_model: Option<String>,
    pub source_sha256: Option<String>,
    pub base: Option<String>,
    pub patch: Option<Vec<u8>>,
    pub fingerprint: String,
    pub receipt: Value,
}

impl Drop for FrozenCase {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() {
            let _ = fs::remove_dir(dir);
        }
    }
}

impl FrozenCase {
    pub fn prepare(
        src: &Path,
        turn: TurnSelection,
        question: Option<&str>,
        worktree: bool,
        pin: bool,
        decision_commit: Option<&str>,
    ) -> Result<Self> {
        let session = alembic::experiment_source(src)?;
        let record = alembic::dry_record_meta(&session);
        let source_sha256 = record.as_ref().and_then(|m| m.source_sha256.clone());
        let meta = record.map(|m| m.subconscious);
        let original_runtime = meta.as_ref().map(|m| m.runtime.clone()).or_else(|| {
            session
                .metadata
                .source_format
                .map(|f| format!("{f:?}").to_lowercase())
        });
        let original_model = meta
            .as_ref()
            .and_then(|m| m.model.clone())
            .or(session.metadata.model.clone());
        let mut sliced = slice_for_replay(&session, turn, question)?;
        let mut base = None;
        let mut patch = None;
        let mut workspace = "uncontrolled";
        if worktree {
            let cwd = match &session.metadata.cwd {
                Some(dir) => dir.canonicalize().with_context(|| {
                    format!("experiment workspace unavailable: {}", dir.display())
                })?,
                None => std::env::current_dir()?,
            };
            let revision = if let Some(commit) = decision_commit {
                workspace = "declared_decision_commit";
                Some(commit)
            } else if pin {
                workspace = "recorded_commit";
                Some(
                    meta.as_ref()
                        .and_then(|m| m.git_commit.as_deref())
                        .context(
                            "--pin-commit requires a recorded commit; cannot substitute live HEAD",
                        )?,
                )
            } else {
                workspace = "live_tracked";
                None
            };
            if let Some(sha) = revision
                && (!(7..=64).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                bail!("experiment commit must be a hexadecimal Git object ID");
            }
            let resolved = Command::new("git")
                .current_dir(&cwd)
                .args([
                    "rev-parse",
                    "--verify",
                    &format!("{}^{{commit}}", revision.unwrap_or("HEAD")),
                ])
                .output()
                .context("resolve experiment base")?;
            if !resolved.status.success() {
                bail!("cannot reconstruct experiment base in {}", cwd.display());
            }
            let commit = String::from_utf8(resolved.stdout)?.trim().to_owned();
            if revision.is_none() {
                patch = ask::capture_patch_against(&cwd, &commit)?;
            }
            base = Some(commit);
            sliced.truncated.metadata.cwd = Some(cwd);
        }
        // Hash only the decision context, never a later answer or a temporary path.
        let prefix = sha256::hex_bytes(&serde_json::to_vec(&sliced.truncated.events)?);
        let prompt = sha256::hex(&sliced.question);
        let patch_sha = patch.as_deref().map(sha256::hex_bytes);
        let fingerprint = sha256::hex_bytes(&serde_json::to_vec(&(
            &prefix,
            &prompt,
            &base,
            &patch_sha,
            &sliced.truncated.metadata.cwd,
        ))?);
        // Avoid resolving a replay pointer to the complete original via the
        // source session ID. Preserve the origin only in the outer report.
        sliced.truncated.metadata.session_id = format!("case-{fingerprint}");
        let receipt = json!({
            "case_sha256": fingerprint, "prefix_sha256": prefix, "question_sha256": prompt,
            "total_turns": sliced.total_turns, "kept_turns": sliced.kept_turns,
            "workspace": workspace, "base_commit": base, "tracked_patch_sha256": patch_sha,
            "historical_state_verified": false,
        });
        let dir = std::env::temp_dir().join(format!("constant-case-{}", uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        let case = Self {
            sliced,
            path: dir.join("prefix.ir.json"),
            original_runtime,
            original_model,
            source_sha256,
            base,
            patch,
            fingerprint,
            receipt,
        };
        alembic::write_snapshot(&case.sliced.truncated, &case.path)?;
        Ok(case)
    }
}
