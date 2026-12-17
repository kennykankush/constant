//! Serialized capture coordinator (`SourceIdentityV1` / `CaptureRevisionV1`)
//! and historical bulk reconciliation (`constant record --sync`).
//!
//! Guarantees:
//! - One shared capture path across CLI `record`, `record --sync`, and MCP `constant_record`.
//! - Holds `trail::LedgerLock` across suppression re-check, idempotency check,
//!   chapter allocation, immutable snapshot publication, and ledger commit.
//! - Verifies source byte stability across read (`unstable_source` error if modified mid-read).
//! - Enforces durable `TombstoneV1` suppression so purged conversations NEVER resurrect.
//! - Historical mode (`record --sync`) never queries live Git or harvests present-day
//!   engrams from old threads, and batches derived FTS5 indexing once per sync run.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::alembic::{self, CarryReceipt, DryRecordMeta};
use crate::brain::tombstone::{self, TombstoneIndex};
use crate::runtime::Runtime;
use crate::{engram, index, trail};

#[derive(Clone, Debug, Serialize)]
pub struct SourceIdentityV1 {
    pub origin_id: String,
    pub runtime: String,
    pub native_session_id: String,
    pub physical_source_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaptureRevisionV1 {
    pub source_identity: SourceIdentityV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_sha256: Option<String>,
    pub conversation_id: String,
    pub handle: String,
    pub name: String,
    pub chapter: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lineage_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_node_ids: Vec<String>,
    pub snapshot_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_relative_path: Option<String>,
    pub capture_state: String,
    pub unchanged: bool,
    pub receipt: CarryReceipt,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<DryRecordMeta>,
}

#[derive(Clone, Debug)]
pub struct CaptureOptions {
    /// Historical bulk-sync mode: skips live Git queries and runtime `--version` probes.
    pub historical: bool,
    /// Force a new chapter even when `source_sha256` / `logical_source_sha256` matches latest.
    pub force: bool,
    /// Harvest live True-Name engrams (true for live `record` / MCP, ALWAYS false for historical sync!).
    pub harvest_engrams: bool,
    /// Sync FTS5 index immediately (true for single `record`, false during batched `--sync`).
    pub sync_fts: bool,
    /// Honor `TombstoneIndex` suppression (true for `--sync`; single explicit `record --force` can override).
    pub enforce_tombstones: bool,
    /// Skip untouched Constant-owned projections during bulk sync while keeping divergent continuations.
    pub skip_untouched_projections: bool,
    /// Fallback CWD when session metadata lacks one (live CLI/MCP only; `None` in historical mode).
    pub fallback_cwd: Option<PathBuf>,
}

impl CaptureOptions {
    pub fn live(force: bool, fallback_cwd: Option<PathBuf>) -> Self {
        Self {
            historical: false,
            force,
            harvest_engrams: true,
            sync_fts: true,
            enforce_tombstones: !force,
            skip_untouched_projections: false,
            fallback_cwd,
        }
    }

    pub fn historical_sync() -> Self {
        Self {
            historical: true,
            force: false,
            harvest_engrams: false,
            sync_fts: false,
            enforce_tombstones: true,
            skip_untouched_projections: true,
            fallback_cwd: None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum CaptureOutcome {
    Recorded(Box<CaptureRevisionV1>),
    Unchanged(Box<CaptureRevisionV1>),
    Suppressed {
        runtime: String,
        native_id: String,
        path: String,
        reason: String,
    },
    SkippedProjection {
        runtime: String,
        native_id: String,
        path: String,
        conversation_id: String,
    },
    Empty {
        runtime: String,
        native_id: String,
        path: String,
    },
}

/// Shared serialized capture coordinator for a single physical source file.
pub fn capture_source(
    src_path: &Path,
    src_id: &str,
    from_rt: Runtime,
    opts: &CaptureOptions,
) -> Result<CaptureOutcome> {
    let rt_label = from_rt.label();
    let pre_tomb = if opts.enforce_tombstones {
        TombstoneIndex::load()?
    } else {
        TombstoneIndex::default()
    };
    if opts.enforce_tombstones && pre_tomb.is_source_suppressed(rt_label, src_id, None, None) {
        return Ok(CaptureOutcome::Suppressed {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
            reason: "suppressed by durable purge tombstone".to_string(),
        });
    }

    // Read + sanitize + verify byte stability BEFORE acquiring the ledger lock
    // so slow transcript parses don't starve concurrent hooks/writers.
    let dry = alembic::distill_dry_with_mode(src_path, Some(from_rt), opts.historical)?;
    if !dry
        .session
        .events
        .iter()
        .any(|e| matches!(e, alembic::ir::SessionEvent::Message(_)))
    {
        return Ok(CaptureOutcome::Empty {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
        });
    }

    let meta = alembic::dry_record_meta(&dry.session);
    let cur_sha = meta.as_ref().and_then(|m| m.source_sha256.clone());
    let cur_logical_sha = meta.as_ref().and_then(|m| m.logical_source_sha256.clone());
    let root = dry.root_name();
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&dry.session);
    let cwd_owned = dry
        .session
        .metadata
        .cwd
        .clone()
        .or_else(|| opts.fallback_cwd.clone());
    let origin_id = tombstone::ensure_origin_id()?;
    let physical_source_id = alembic::sha256::hex(
        &std::path::absolute(src_path)
            .unwrap_or_else(|_| src_path.to_path_buf())
            .display()
            .to_string(),
    )
    .chars()
    .take(16)
    .collect::<String>();

    let source_identity = SourceIdentityV1 {
        origin_id: origin_id.clone(),
        runtime: rt_label.to_string(),
        native_session_id: src_id.to_string(),
        physical_source_id,
    };

    // Acquire exclusive LedgerLock across suppression re-check, projection check,
    // idempotency check, chapter allocation, immutable snapshot publish, and trail commit.
    let outcome = {
        let _lock = trail::LedgerLock::acquire()?;

        let ledger = trail::CaptureTrail::load()?;
        let conv_id = ledger.conversation(src_path, src_id);
        let last_n = ledger.last_chapter(&conv_id);
        let naming = ledger.naming(&conv_id, &slug, harvested.as_deref());
        let tomb = if opts.enforce_tombstones {
            let tomb = TombstoneIndex::load()?;
            if tomb.is_source_suppressed(rt_label, src_id, Some(&conv_id), Some(&naming.handle))
                || tomb.is_volume_suppressed(
                    None,
                    cur_sha.as_deref(),
                    Some(&conv_id),
                    Some(&naming.handle),
                )
                || tomb.is_volume_suppressed(
                    None,
                    cur_logical_sha.as_deref(),
                    Some(&conv_id),
                    Some(&naming.handle),
                )
            {
                return Ok(CaptureOutcome::Suppressed {
                    runtime: rt_label.to_string(),
                    native_id: src_id.to_string(),
                    path: src_path.display().to_string(),
                    reason: "suppressed by durable purge tombstone".to_string(),
                });
            }
            Some(tomb)
        } else {
            // Explicit force can capture a new chapter. Without readable tombstones
            // no earlier snapshot is eligible for reuse or parent attribution.
            TombstoneIndex::load().ok()
        };

        // Skip untouched Constant projections during bulk sync while capturing genuine continuations.
        let proj_info = ledger.projection_parent(from_rt, src_id, src_path);
        if opts.skip_untouched_projections
            && let Some(ref pinfo) = proj_info
            && is_untouched_projection(src_path, &dry.session, cur_sha.as_deref(), pinfo)
        {
            return Ok(CaptureOutcome::SkippedProjection {
                runtime: rt_label.to_string(),
                native_id: src_id.to_string(),
                path: src_path.display().to_string(),
                conversation_id: pinfo.conv_id.clone(),
            });
        }

        // Physical-source-aware idempotency check under lock (P1-14):
        // 1. Find the latest surviving chapter recorded from THIS exact physical source path:
        //    - If its raw `source_sha256` matches -> `Unchanged`.
        //    - If it differs -> capture (so a genuine source revert `v1 -> v2 -> v1` IS captured!).
        // 2. If THIS physical path has never been recorded yet:
        //    - In bulk `--sync` (`opts.historical`) on a compressed `.zst` rollover whose
        //      `logical_source_sha256` matches an existing surviving chapter -> `Unchanged`
        //      (recompression creates zero duplicate captures in bulk sync!).
        //    - Otherwise capture once (subsequent syncs hit rule #1 -> zero oscillation across
        //      divergent physical duplicates sharing a native ID!).
        let existing_entries = tomb
            .as_ref()
            .map_or_else(Vec::new, |t| ledger.snapshots(&conv_id, t));
        let cur_canon = std::fs::canonicalize(src_path).unwrap_or_else(|_| src_path.to_path_buf());
        let same_physical_latest = existing_entries.iter().find(|(_, _, _, sp)| {
            sp.as_deref().is_some_and(|s| {
                let p = Path::new(s);
                p == src_path || std::fs::canonicalize(p).is_ok_and(|c| c == cur_canon)
            })
        });
        let is_compressed_src = alembic::formats::rollout::compressed(src_path);
        if !opts.force {
            let matched = if let Some((prev_n, prev_path, prev_node, _)) = same_physical_latest {
                if let Ok(prev_text) = std::fs::read_to_string(prev_path)
                    && let Ok(prev_session) =
                        serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text)
                    && let Some(prev_meta) = alembic::dry_record_meta(&prev_session)
                    && digests_match(
                        cur_sha.as_deref(),
                        cur_logical_sha.as_deref(),
                        prev_meta.source_sha256.as_deref(),
                        prev_meta.logical_source_sha256.as_deref(),
                        is_compressed_src,
                    )
                {
                    Some((*prev_n, prev_path.clone(), prev_node.clone()))
                } else {
                    None
                }
            } else if opts.historical && is_compressed_src {
                existing_entries
                    .iter()
                    .find_map(|(prev_n, prev_path, prev_node, _)| {
                        let prev_text = std::fs::read_to_string(prev_path).ok()?;
                        let prev_session =
                            serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text)
                                .ok()?;
                        let prev_meta = alembic::dry_record_meta(&prev_session)?;
                        digests_match(
                            cur_sha.as_deref(),
                            cur_logical_sha.as_deref(),
                            prev_meta.source_sha256.as_deref(),
                            prev_meta.logical_source_sha256.as_deref(),
                            true,
                        )
                        .then(|| (*prev_n, prev_path.clone(), prev_node.clone()))
                    })
            } else {
                None
            };
            if let Some((prev_n, prev_path, prev_node)) = matched {
                let vol_sha = alembic::sha256::hex_file(&prev_path).ok();
                let rel = trail::vault_relative_snapshot(&prev_path);
                return Ok(CaptureOutcome::Unchanged(Box::new(CaptureRevisionV1 {
                    source_identity,
                    source_sha256: cur_sha,
                    logical_source_sha256: cur_logical_sha,
                    volume_sha256: vol_sha,
                    conversation_id: conv_id,
                    handle: naming.handle,
                    name: naming.name,
                    chapter: prev_n,
                    lineage_node_id: prev_node,
                    parent_node_ids: Vec::new(),
                    snapshot_path: prev_path.display().to_string(),
                    vault_relative_path: rel,
                    capture_state: "unchanged".to_string(),
                    unchanged: true,
                    receipt: dry.receipt,
                    meta,
                })));
            }
        }

        let n = last_n + 1;
        let snap_path = alembic::write_snapshot_unique(&dry.session, &conv_id, n, from_rt)?;
        let volume_sha256 = alembic::sha256::hex_file(&snap_path)
            .with_context(|| format!("failed to digest snapshot {}", snap_path.display()))?;
        let rel_path = trail::vault_relative_snapshot(&snap_path);
        // Anchor lineage parent strictly to:
        // 1. the matching physical source's latest chapter, OR
        // 2. an exact in-place `.zst` rollover of the same uncompressed file (`<prev>.zst`) whose
        //    uncompressed digest matches `cur_logical_sha`, OR
        // 3. an authenticated Constant-owned carry projection parent, OR
        // 4. a unique surviving head whose distilled event sequence is a STRICT prefix (`<`)
        //    of this capture (proving linear continuation across renamed/new session files
        //    while NEVER inventing an unverified parent across genuinely divergent sources — P1-12)!
        let zst_rollover_parent = if is_compressed_src && let Some(ref cur_log) = cur_logical_sha {
            let cur_s = cur_canon.display().to_string();
            let raw_s = src_path.display().to_string();
            existing_entries
                .iter()
                .find_map(|(_, prev_path, prev_node, sp)| {
                    let prev_sp = sp.as_deref()?;
                    let zst_of_prev = format!("{prev_sp}.zst");
                    let same_stem = zst_of_prev == raw_s
                        || zst_of_prev == cur_s
                        || std::fs::canonicalize(Path::new(&zst_of_prev))
                            .is_ok_and(|c| c == cur_canon);
                    if !same_stem {
                        return None;
                    }
                    let prev_text = std::fs::read_to_string(prev_path).ok()?;
                    let prev_session =
                        serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text).ok()?;
                    let prev_meta = alembic::dry_record_meta(&prev_session)?;
                    let log_matches = prev_meta.logical_source_sha256.as_deref()
                        == Some(cur_log.as_str())
                        || prev_meta.source_sha256.as_deref() == Some(cur_log.as_str());
                    log_matches.then(|| prev_node.clone()).flatten()
                })
        } else {
            None
        };
        let parent_node_ids: Vec<String> = same_physical_latest
            .and_then(|(_, _, node, _)| node.clone())
            .or(zst_rollover_parent)
            .or_else(|| proj_info.as_ref().and_then(|p| p.lineage_node_id.clone()))
            .or_else(|| infer_strict_prefix_parent(&conv_id, &dry.session))
            .into_iter()
            .collect();
        let event_id = uuid::Uuid::new_v4().to_string();
        let lineage_node_id = volume_sha256.clone();

        // Historical sync must not attribute old conversations to today's checkout.
        let (live_repo_key, live_repo_subdir) = cwd_owned
            .as_deref()
            .filter(|p| !opts.historical && p.is_dir())
            .and_then(crate::brain::bindings::recorded_location)
            .map_or((None, None), |(key, sub)| (Some(key), sub));

        let portable = trail::PortableRecordMeta {
            event_id,
            origin_id: origin_id.clone(),
            volume_sha256: volume_sha256.clone(),
            lineage_node_id: lineage_node_id.clone(),
            parent_node_ids: parent_node_ids.clone(),
            vault_relative_path: rel_path.clone(),
            repo_key: live_repo_key,
            cwd_relative: cwd_relative_to_home(cwd_owned.as_deref()),
            repo_subdir: live_repo_subdir,
        };

        trail::record_snapshot_locked(
            &trail::RecordRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd_owned.as_deref(),
                source_id: src_id,
                source_path: src_path,
                from: from_rt,
                snapshot: &snap_path,
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            },
            Some(&portable),
        )?;

        CaptureRevisionV1 {
            source_identity,
            source_sha256: cur_sha,
            logical_source_sha256: cur_logical_sha,
            volume_sha256: Some(volume_sha256),
            conversation_id: conv_id,
            handle: naming.handle,
            name: naming.name,
            chapter: n,
            lineage_node_id: Some(lineage_node_id),
            parent_node_ids,
            snapshot_path: snap_path.display().to_string(),
            vault_relative_path: rel_path,
            capture_state: "recorded".to_string(),
            unchanged: false,
            receipt: dry.receipt,
            meta,
        }
    };

    // Derived work happens strictly AFTER releasing LedgerLock and NEVER in historical mode
    // for engrams (avoiding manufacturing present-day repo evidence from old threads).
    if opts.harvest_engrams {
        let _ = engram::harvest_engrams_from_session(
            &dry.session,
            &outcome.handle,
            outcome.chapter,
            outcome.source_sha256.as_deref(),
            cwd_owned.as_deref(),
        );
    }
    if opts.sync_fts {
        let _ = index::sync_index(false);
    }

    Ok(CaptureOutcome::Recorded(Box::new(outcome)))
}

fn digests_match(
    cur_raw: Option<&str>,
    cur_logical: Option<&str>,
    prev_raw: Option<&str>,
    prev_logical: Option<&str>,
    allow_logical: bool,
) -> bool {
    let raw_hit = matches!((cur_raw, prev_raw), (Some(a), Some(b)) if !a.is_empty() && a == b);
    let logical_hit = allow_logical
        && matches!((cur_logical, prev_logical), (Some(a), Some(b)) if !a.is_empty() && a == b);
    raw_hit || logical_hit
}

fn normalized_message_text(m: &alembic::ir::MessageEvent) -> String {
    m.blocks
        .iter()
        .filter_map(|b| b.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// Exact event fingerprints WITHOUT prefix stripping (`P1-13`): hashes EVERY message,
/// tool call, and tool result in the distilled Dry Master so user messages starting with
/// `[constant:...]` are NEVER discarded in legacy comparisons or prefix ancestry proofs!
fn session_event_fingerprints(session: &alembic::ir::UniversalSession) -> Vec<String> {
    raw_session_event_fingerprints(session)
}

/// Raw event fingerprints WITHOUT scaffold stripping (`P1-13`): hashes EVERY message,
/// tool call, and tool result in the loaded native projection so even a user message
/// starting with a recognized `[constant:...]` card prefix is NEVER dropped before comparison!
fn raw_session_event_fingerprints(session: &alembic::ir::UniversalSession) -> Vec<String> {
    let mut out = Vec::new();
    for ev in &session.events {
        match ev {
            alembic::ir::SessionEvent::Message(m) => {
                let txt = normalized_message_text(m);
                if !txt.is_empty() {
                    let d = alembic::sha256::hex_bytes(txt.as_bytes());
                    out.push(format!("M:{}:{d}", m.role));
                }
            }
            alembic::ir::SessionEvent::ToolCall(tc) => {
                let args_s = serde_json::to_string(&tc.arguments).unwrap_or_default();
                let d = alembic::sha256::hex_bytes(args_s.as_bytes());
                out.push(format!("TC:{}:{d}", tc.name));
            }
            alembic::ir::SessionEvent::ToolResult(tr) => {
                let out_s = serde_json::to_string(&tr.output).unwrap_or_default();
                let d = alembic::sha256::hex_bytes(out_s.as_bytes());
                out.push(format!("TR:{}:{d}", tr.is_error));
            }
            _ => {}
        }
    }
    out
}

fn hash_event_fingerprints(fps: &[String]) -> String {
    let mut hasher = alembic::sha256::Sha256Hasher::new();
    hasher.update(b"constant-proj-events/v2\0");
    for fp in fps {
        hasher.update(fp.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize()
}

/// Compute an authenticated SHA-256 fingerprint of a newly materialized projection's
/// RAW unsanitized native events (`P1-13`), persisted on the trail row at carry time so
/// subsequent user turns — even starting with recognized `[constant:...]` prefixes — ALWAYS
/// break equality!
pub(crate) fn compute_projection_events_sha256(
    path: &Path,
    _runtime_label: &str,
) -> Option<String> {
    let raw = alembic::formats::load_session(path, alembic::ir::SourceFormat::Auto).ok()?;
    let fps = raw_session_event_fingerprints(&raw);
    Some(hash_event_fingerprints(&fps))
}

fn is_untouched_projection(
    src_path: &Path,
    cur: &alembic::ir::UniversalSession,
    cur_raw_sha: Option<&str>,
    parent_info: &trail::ProjectionParentInfo,
) -> bool {
    // Primary path (P1-13): compare strictly against the authenticated projection
    // fingerprints persisted when Constant materialized this projection — hashing RAW
    // native events BEFORE `sanitize`/`is_scaffold` so NO user turn can ever be dropped!
    if parent_info.projection_file_sha256.is_some()
        || parent_info.projection_events_sha256.is_some()
    {
        if let (Some(cur_sha), Some(expected_file_sha)) =
            (cur_raw_sha, parent_info.projection_file_sha256.as_deref())
            && !cur_sha.is_empty()
            && cur_sha == expected_file_sha
        {
            return true;
        }
        if let Some(expected_events_sha) = parent_info.projection_events_sha256.as_deref()
            && let Ok(raw_session) =
                alembic::formats::load_session(src_path, alembic::ir::SourceFormat::Auto)
        {
            let cur_raw_fps = raw_session_event_fingerprints(&raw_session);
            if hash_event_fingerprints(&cur_raw_fps) == expected_events_sha {
                return true;
            }
        }
        return false;
    }

    // Legacy fallback for pre-hardening trail rows without persisted projection fingerprints:
    // require EXACT event sequence equality (NEVER an arbitrary suffix or subsequence — P1-13)!
    let cur_fps = session_event_fingerprints(cur);
    let Some(parent_path) = parent_info.snapshot.as_deref() else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(parent_path) else {
        return false;
    };
    let Ok(parent) = serde_json::from_str::<alembic::ir::UniversalSession>(&text) else {
        return false;
    };

    let parent_fps = session_event_fingerprints(&parent);
    !cur_fps.is_empty() && cur_fps == parent_fps
}

/// Verify that `parent_snap` is a content prefix of (or equal to) `child_snap` (`P1-12`).
pub(crate) fn snapshot_is_prefix_or_equal(parent_snap: &Path, child_snap: &Path) -> bool {
    let (Ok(pt), Ok(ct)) = (
        std::fs::read_to_string(parent_snap),
        std::fs::read_to_string(child_snap),
    ) else {
        return false;
    };
    let (Ok(ps), Ok(cs)) = (
        serde_json::from_str::<alembic::ir::UniversalSession>(&pt),
        serde_json::from_str::<alembic::ir::UniversalSession>(&ct),
    ) else {
        return false;
    };
    let p_fps = session_event_fingerprints(&ps);
    let c_fps = session_event_fingerprints(&cs);
    !p_fps.is_empty() && p_fps.len() <= c_fps.len() && c_fps.starts_with(&p_fps)
}

/// Prove whether a new session captured from a distinct physical source is a strict
/// linear prefix-extension of a UNIQUE surviving lineage head for `conv_id` (`P1-12`).
/// Returns `None` when zero heads are a strict prefix (genuine divergence!) or when
/// multiple heads match (ambiguous ancestry — never invent an unverified parent!).
pub(crate) fn infer_strict_prefix_parent(
    conv_id: &str,
    session: &alembic::ir::UniversalSession,
) -> Option<String> {
    let cur_fps = session_event_fingerprints(session);
    if cur_fps.is_empty() {
        return None;
    }
    let heads = trail::snapshot_heads_for_conversation(conv_id);
    let mut matched: Option<String> = None;
    for head in heads {
        let Some(ref nid) = head.lineage_node_id else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&head.path) else {
            continue;
        };
        let Ok(prev) = serde_json::from_str::<alembic::ir::UniversalSession>(&text) else {
            continue;
        };
        let prev_fps = session_event_fingerprints(&prev);
        if !prev_fps.is_empty() && prev_fps.len() < cur_fps.len() && cur_fps.starts_with(&prev_fps)
        {
            if matched.is_some() {
                return None;
            }
            matched = Some(nid.clone());
        }
    }
    matched
}

fn cwd_relative_to_home(cwd: Option<&Path>) -> Option<String> {
    let cwd = cwd?;
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)?;
    cwd.strip_prefix(&home)
        .ok()
        .map(|rel| format!("~/{}", rel.to_string_lossy().replace('\\', "/")))
}

// ---------------------------------------------------------------------------
// Bulk Historical Reconciliation (`constant record --sync`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SyncOptions {
    pub dry_run: bool,
    pub runtimes: Vec<Runtime>,
    pub include_archived: bool,
    pub limit: Option<usize>,
    pub json: bool,
    pub quiet: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncItemReport {
    pub runtime: String,
    pub native_id: String,
    pub path: String,
    pub disposition: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chapter: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SyncCounts {
    pub examined: usize,
    pub recorded: usize,
    pub would_record: usize,
    pub unchanged: usize,
    pub suppressed: usize,
    pub skipped_projection: usize,
    pub empty: usize,
    pub unstable: usize,
    pub errors: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncReport {
    pub schema: String,
    pub dry_run: bool,
    pub include_archived: bool,
    pub runtimes: Vec<String>,
    pub fts_synced: bool,
    pub counts: SyncCounts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub items: Vec<SyncItemReport>,
}

/// Run bulk historical capture reconciliation (`constant record --sync`).
/// On `--dry-run`, writes ZERO bytes to disk and reports every source's disposition.
pub fn run_sync(opts: &SyncOptions) -> Result<SyncReport> {
    let tomb = TombstoneIndex::load()?;
    let mut items = Vec::new();
    let mut counts = SyncCounts::default();
    let mut notes = Vec::new();
    let mut remaining = opts.limit;
    // A preview is read-only. Load lazily so an empty native store skips parsing `trail.jsonl`,
    // while populated stores parse once. Real sync must reload inside each locked capture.
    let mut preview: Option<trail::CaptureTrail> = None;

    for &rt in &opts.runtimes {
        if rt == Runtime::OpenCode {
            notes.push(
                "opencode sync skipped in bulk mode (use `constant record --from opencode` or `--session <id>` explicitly to avoid background export cache writes)"
                    .to_string(),
            );
            continue;
        }
        let (sessions, inv) = alembic::offline_native_inventory(rt, opts.include_archived);
        let inv_errs = inv.walk_errors + inv.unreadable_headers + inv.unsupported;
        if inv_errs > 0 {
            notes.push(format!(
                "{}: {} inventory read/header error(s) encountered during discovery",
                rt.label(),
                inv_errs
            ));
        }

        for sess in sessions {
            if let Some(0) = remaining {
                break;
            }
            if let Some(ref mut r) = remaining {
                *r -= 1;
            }
            counts.examined += 1;

            if sess.path.as_os_str().is_empty() || !sess.path.is_file() {
                counts.errors += 1;
                items.push(SyncItemReport {
                    runtime: rt.label().to_string(),
                    native_id: sess.id,
                    path: sess.path.display().to_string(),
                    disposition: "error".to_string(),
                    handle: None,
                    chapter: None,
                    volume_sha256: None,
                    detail: Some("source path missing or not a file".to_string()),
                });
                continue;
            }

            if opts.dry_run {
                let ledger = match preview.as_ref() {
                    Some(l) => l,
                    None => preview.insert(trail::CaptureTrail::load()?),
                };
                let item = preview_sync_source(&sess.path, &sess.id, rt, &tomb, ledger);
                match item.disposition.as_str() {
                    "would_record" => counts.would_record += 1,
                    "unchanged" => counts.unchanged += 1,
                    "suppressed" => counts.suppressed += 1,
                    "skipped_projection" => counts.skipped_projection += 1,
                    "empty" => counts.empty += 1,
                    "unstable" => counts.unstable += 1,
                    _ => counts.errors += 1,
                }
                items.push(item);
                continue;
            }

            let cap_opts = CaptureOptions::historical_sync();
            match capture_source(&sess.path, &sess.id, rt, &cap_opts) {
                Ok(CaptureOutcome::Recorded(rev)) => {
                    counts.recorded += 1;
                    items.push(SyncItemReport {
                        runtime: rt.label().to_string(),
                        native_id: sess.id,
                        path: sess.path.display().to_string(),
                        disposition: "recorded".to_string(),
                        handle: Some(rev.handle),
                        chapter: Some(rev.chapter),
                        volume_sha256: rev.volume_sha256,
                        detail: None,
                    });
                }
                Ok(CaptureOutcome::Unchanged(rev)) => {
                    counts.unchanged += 1;
                    items.push(SyncItemReport {
                        runtime: rt.label().to_string(),
                        native_id: sess.id,
                        path: sess.path.display().to_string(),
                        disposition: "unchanged".to_string(),
                        handle: Some(rev.handle),
                        chapter: Some(rev.chapter),
                        volume_sha256: rev.volume_sha256,
                        detail: None,
                    });
                }
                Ok(CaptureOutcome::Suppressed { reason, .. }) => {
                    counts.suppressed += 1;
                    items.push(SyncItemReport {
                        runtime: rt.label().to_string(),
                        native_id: sess.id,
                        path: sess.path.display().to_string(),
                        disposition: "suppressed".to_string(),
                        handle: None,
                        chapter: None,
                        volume_sha256: None,
                        detail: Some(reason),
                    });
                }
                Ok(CaptureOutcome::SkippedProjection {
                    conversation_id, ..
                }) => {
                    counts.skipped_projection += 1;
                    items.push(SyncItemReport {
                        runtime: rt.label().to_string(),
                        native_id: sess.id,
                        path: sess.path.display().to_string(),
                        disposition: "skipped_projection".to_string(),
                        handle: None,
                        chapter: None,
                        volume_sha256: None,
                        detail: Some(format!("untouched projection of {conversation_id}")),
                    });
                }
                Ok(CaptureOutcome::Empty { .. }) => {
                    counts.empty += 1;
                    items.push(SyncItemReport {
                        runtime: rt.label().to_string(),
                        native_id: sess.id,
                        path: sess.path.display().to_string(),
                        disposition: "empty".to_string(),
                        handle: None,
                        chapter: None,
                        volume_sha256: None,
                        detail: None,
                    });
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg.contains("unstable_source") {
                        counts.unstable += 1;
                        items.push(SyncItemReport {
                            runtime: rt.label().to_string(),
                            native_id: sess.id,
                            path: sess.path.display().to_string(),
                            disposition: "unstable".to_string(),
                            handle: None,
                            chapter: None,
                            volume_sha256: None,
                            detail: Some(msg),
                        });
                    } else {
                        counts.errors += 1;
                        items.push(SyncItemReport {
                            runtime: rt.label().to_string(),
                            native_id: sess.id,
                            path: sess.path.display().to_string(),
                            disposition: "error".to_string(),
                            handle: None,
                            chapter: None,
                            volume_sha256: None,
                            detail: Some(msg),
                        });
                    }
                }
            }
        }
    }

    // Batch derived FTS5 sync ONCE at the end of a live sync run (never per record!).
    let fts_synced = if !opts.dry_run && counts.recorded > 0 {
        index::sync_index(false).is_ok()
    } else {
        false
    };

    Ok(SyncReport {
        schema: "constant-record-sync/v1".to_string(),
        dry_run: opts.dry_run,
        include_archived: opts.include_archived,
        runtimes: opts
            .runtimes
            .iter()
            .map(|r| r.label().to_string())
            .collect(),
        fts_synced,
        counts,
        notes,
        items,
    })
}

/// Strictly read-only dry-run classifier for one physical source file (writes ZERO bytes!).
fn preview_sync_source(
    src_path: &Path,
    src_id: &str,
    from_rt: Runtime,
    tomb: &TombstoneIndex,
    ledger: &trail::CaptureTrail,
) -> SyncItemReport {
    let rt_label = from_rt.label();
    let conv_id = ledger.conversation(src_path, src_id);
    if tomb.is_source_suppressed(rt_label, src_id, Some(&conv_id), None) {
        return SyncItemReport {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
            disposition: "suppressed".to_string(),
            handle: None,
            chapter: None,
            volume_sha256: None,
            detail: Some("suppressed by durable purge tombstone".to_string()),
        };
    }

    let dry = match alembic::distill_dry_with_mode(src_path, Some(from_rt), true) {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("{e:#}");
            let disp = if msg.contains("unstable_source") {
                "unstable"
            } else {
                "error"
            };
            return SyncItemReport {
                runtime: rt_label.to_string(),
                native_id: src_id.to_string(),
                path: src_path.display().to_string(),
                disposition: disp.to_string(),
                handle: None,
                chapter: None,
                volume_sha256: None,
                detail: Some(msg),
            };
        }
    };

    if !dry
        .session
        .events
        .iter()
        .any(|e| matches!(e, alembic::ir::SessionEvent::Message(_)))
    {
        return SyncItemReport {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
            disposition: "empty".to_string(),
            handle: None,
            chapter: None,
            volume_sha256: None,
            detail: None,
        };
    }

    let meta = alembic::dry_record_meta(&dry.session);
    let cur_sha = meta.as_ref().and_then(|m| m.source_sha256.as_deref());
    let cur_logical = meta
        .as_ref()
        .and_then(|m| m.logical_source_sha256.as_deref());
    let slug = trail::slug(
        &dry.root_name()
            .unwrap_or_else(|| "conversation".to_string()),
    );
    let harvested = alembic::harvested_title(&dry.session);
    let naming = ledger.naming(&conv_id, &slug, harvested.as_deref());

    if tomb.is_source_suppressed(rt_label, src_id, Some(&conv_id), Some(&naming.handle))
        || tomb.is_volume_suppressed(None, cur_sha, Some(&conv_id), Some(&naming.handle))
        || tomb.is_volume_suppressed(None, cur_logical, Some(&conv_id), Some(&naming.handle))
    {
        return SyncItemReport {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
            disposition: "suppressed".to_string(),
            handle: Some(naming.handle),
            chapter: None,
            volume_sha256: None,
            detail: Some("suppressed by durable purge tombstone".to_string()),
        };
    }

    if let Some(proj_info) = ledger.projection_parent(from_rt, src_id, src_path)
        && is_untouched_projection(src_path, &dry.session, cur_sha, &proj_info)
    {
        return SyncItemReport {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
            disposition: "skipped_projection".to_string(),
            handle: Some(naming.handle),
            chapter: None,
            volume_sha256: None,
            detail: Some(format!("untouched projection of {}", proj_info.conv_id)),
        };
    }

    let existing_entries = ledger.snapshots(&conv_id, tomb);
    let cur_canon = std::fs::canonicalize(src_path).unwrap_or_else(|_| src_path.to_path_buf());
    let same_physical_latest = existing_entries.iter().find(|(_, _, _, sp)| {
        sp.as_deref().is_some_and(|s| {
            let p = Path::new(s);
            p == src_path || std::fs::canonicalize(p).is_ok_and(|c| c == cur_canon)
        })
    });
    let is_compressed_src = alembic::formats::rollout::compressed(src_path);
    let matched_preview = if let Some((prev_n, prev_path, _, _)) = same_physical_latest {
        if let Ok(prev_text) = std::fs::read_to_string(prev_path)
            && let Ok(prev_session) =
                serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text)
            && let Some(prev_meta) = alembic::dry_record_meta(&prev_session)
            && digests_match(
                cur_sha,
                cur_logical,
                prev_meta.source_sha256.as_deref(),
                prev_meta.logical_source_sha256.as_deref(),
                is_compressed_src,
            )
        {
            Some((*prev_n, prev_path.clone()))
        } else {
            None
        }
    } else if is_compressed_src {
        existing_entries
            .iter()
            .find_map(|(prev_n, prev_path, _, _)| {
                let prev_text = std::fs::read_to_string(prev_path).ok()?;
                let prev_session =
                    serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text).ok()?;
                let prev_meta = alembic::dry_record_meta(&prev_session)?;
                digests_match(
                    cur_sha,
                    cur_logical,
                    prev_meta.source_sha256.as_deref(),
                    prev_meta.logical_source_sha256.as_deref(),
                    true,
                )
                .then(|| (*prev_n, prev_path.clone()))
            })
    } else {
        None
    };
    if let Some((prev_n, prev_path)) = matched_preview {
        return SyncItemReport {
            runtime: rt_label.to_string(),
            native_id: src_id.to_string(),
            path: src_path.display().to_string(),
            disposition: "unchanged".to_string(),
            handle: Some(naming.handle),
            chapter: Some(prev_n),
            volume_sha256: alembic::sha256::hex_file(&prev_path).ok(),
            detail: None,
        };
    }

    SyncItemReport {
        runtime: rt_label.to_string(),
        native_id: src_id.to_string(),
        path: src_path.display().to_string(),
        disposition: "would_record".to_string(),
        handle: Some(naming.handle),
        chapter: None,
        volume_sha256: None,
        detail: None,
    }
}

/// Format a single-capture result into the backward-compatible CLI/MCP JSON payload.
pub fn revision_to_json(rev: &CaptureRevisionV1) -> serde_json::Value {
    serde_json::json!({
        "handle": rev.handle,
        "name": rev.name,
        "conversation": rev.conversation_id,
        "chapter": rev.chapter,
        "from": rev.source_identity.runtime,
        "snapshot": rev.snapshot_path,
        "vault_relative_path": rev.vault_relative_path,
        "source_sha256": rev.source_sha256,
        "logical_source_sha256": rev.logical_source_sha256,
        "volume_sha256": rev.volume_sha256,
        "unchanged": rev.unchanged,
        "receipt": rev.receipt,
        "subconscious": rev.meta.as_ref().map(|m| &m.subconscious),
    })
}

/// Helper used by CLI/MCP single-record invocations when returning errors on Empty/Suppressed.
pub fn expect_single_revision(outcome: CaptureOutcome) -> Result<CaptureRevisionV1> {
    match outcome {
        CaptureOutcome::Recorded(r) | CaptureOutcome::Unchanged(r) => Ok(*r),
        CaptureOutcome::Empty { .. } => bail!("no conversation to record yet"),
        CaptureOutcome::Suppressed { reason, .. } => {
            bail!("{reason} (pass --force to explicitly re-record)")
        }
        CaptureOutcome::SkippedProjection { .. } => bail!("source is an untouched projection"),
    }
}
