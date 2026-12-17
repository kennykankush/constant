//! A point-in-time ledger view for one capture or one bulk preview.
//! Writers create it after acquiring the ledger lock. Never reuse it after
//! appending a row or make a write decision from an earlier preview.
use super::{
    Naming, ProjectionParentInfo, Runtime, TrailEntry, is_entry_suppressed, is_non_projection_mode,
    is_snapshot_row, ledger_path, naming_from_entries, parse_entry, read_ledger_text_no_follow,
    source_conversation, volume_records_from_rows,
};
use crate::brain::tombstone::TombstoneIndex;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) struct CaptureTrail {
    rows: Vec<TrailEntry>,
}

impl CaptureTrail {
    pub(crate) fn load() -> anyhow::Result<Self> {
        let text = match ledger_path() {
            Some(path) => read_ledger_text_no_follow(&path, true)?.unwrap_or_default(),
            None => String::new(),
        };
        Ok(Self {
            rows: text.lines().filter_map(parse_entry).collect(),
        })
    }

    pub(crate) fn conversation(&self, path: &Path, native_id: &str) -> String {
        source_conversation(&self.rows, &path.to_string_lossy(), native_id)
    }

    pub(crate) fn last_chapter(&self, conversation: &str) -> u32 {
        self.rows
            .iter()
            .filter(|e| e.conversation == conversation)
            .map(|e| e.n)
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn naming(&self, conversation: &str, slug: &str, title: Option<&str>) -> Naming {
        naming_from_entries(&self.rows, conversation, slug, title)
    }
    /// Return ALL surviving `(chapter_n, path, lineage_node_id_or_volume_sha, source_path)` entries
    /// for a conversation (newest first), excluding projection-only `restore` rows and respecting
    /// durable purge tombstones (P1-14 / P1-16 / R10-06).
    pub(crate) fn snapshots(
        &self,
        conv_id: &str,
        tomb: &TombstoneIndex,
    ) -> Vec<(u32, PathBuf, Option<String>, Option<String>)> {
        let rows = self
            .rows
            .iter()
            .filter(|row| {
                row.conversation == conv_id
                    && is_snapshot_row(row)
                    && !is_entry_suppressed(tomb, row)
            })
            .collect();
        volume_records_from_rows(rows)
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

    /// Returns `Some(ProjectionParentInfo)` when `(runtime, native_id, path)` matches
    /// an existing Constant-owned projection recorded in `trail.jsonl` (including its
    /// authenticated projection fingerprints so `record --sync` verifies untouched
    /// projections cryptographically — `P1-13`!).
    pub(crate) fn projection_parent(
        &self,
        runtime: Runtime,
        native_id: &str,
        path: &Path,
    ) -> Option<ProjectionParentInfo> {
        let label = runtime.label();
        let canon_path = fs::canonicalize(path).ok();
        for e in self.rows.iter().rev() {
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
                    conv_id: e.conversation.clone(),
                    snapshot: e.snapshot.as_ref().map(PathBuf::from),
                    lineage_node_id: e
                        .lineage_node_id
                        .clone()
                        .or_else(|| e.volume_sha256.clone()),
                    projection_file_sha256: e.projection_file_sha256.clone(),
                    projection_events_sha256: e.projection_events_sha256.clone(),
                });
            }
        }
        None
    }
}
