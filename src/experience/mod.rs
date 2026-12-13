//! Local, observational evidence. No command execution, automatic advice
//! generation or model invocation belongs in this layer.
pub(crate) mod check;
pub(crate) mod diagnostic;
pub(crate) mod episode;
pub(crate) use episode::{Evidence, Task};

use crate::{alembic, engram};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::Path;

pub(crate) fn episodes(handle: &str, chapter: Option<u32>, scope: Option<&Path>) -> Result<Value> {
    let conv = crate::resolve_trail_conversation(handle)?;
    let (number, volume) = crate::resolve_record_volume(&conv, chapter)?;
    let session: alembic::ir::UniversalSession =
        serde_json::from_str(&std::fs::read_to_string(&volume)?)?;
    let cwd = session
        .metadata
        .cwd
        .as_deref()
        .context("episode source lacks a workspace")?;
    if !cwd.is_absolute() || !cwd.is_dir() {
        bail!("episode workspace unavailable")
    }
    let root = engram::canonical_repo_root(cwd);
    if scope.is_some_and(|repo| repo != root) {
        bail!("episode belongs to a different repository")
    }
    let analysis = episode::analyze(&session, cwd, &root);
    let meta = alembic::dry_record_meta(&session);
    let mut rows = Vec::new();
    for ep in analysis.episodes {
        let level = if ep.evidence.status == episode::Status::Matched {
            "L1"
        } else {
            "L0"
        };
        let mut row = serde_json::to_value(ep)?;
        row["level"] = json!(level);
        rows.push(row);
    }
    Ok(json!({
        "schema":"constant-episodes/v1","handle":conv.handle,"chapter":number,
        "recorded_commit":meta.as_ref().and_then(|m|m.subconscious.git_commit.as_deref()),
        "source_sha256":meta.and_then(|m|m.source_sha256),
        "ignored_pairs":analysis.ignored_pairs,"episodes":rows,"count":rows.len(),
        "event_index":"1-based sealed IR", "causal_claim":false
    }))
}

pub(crate) fn inspect_cli(action: &str, args: &[String]) -> Result<()> {
    let mut key = None;
    let mut chapter = None;
    let mut facts = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => {}
            "--facts" if action == "diagnostics" => {
                facts = Some(serde_json::from_str(
                    args.next().context("--facts needs a JSON object")?,
                )?)
            }
            s if s.starts_with("ch") && key.is_some() && action == "episodes" => {
                chapter = Some(s[2..].parse()?)
            }
            s if !s.starts_with('-') && key.is_none() => key = Some(s),
            _ => bail!("unexpected argument for {action}"),
        }
    }
    let value = match action {
        "episodes" => episodes(key.context("episodes requires a handle")?, chapter, None)?,
        "diagnostics" => diagnostic::inspect(key, facts.as_ref())?,
        _ => bail!("unknown experience action"),
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
