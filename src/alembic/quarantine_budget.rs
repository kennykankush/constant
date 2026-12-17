//! Space owed to one Codex file operation. Capacity is measured on the
//! serialized journal, including line endings. New and resumed operations
//! must leave room for the same transitions.

use super::{CodexCompWalLine, CodexCompWalRecord};
use crate::brain::archive::{self, QuarantineDetachState as State};
use anyhow::Result;
use std::path::Path;

pub(super) struct QuarantineBudget<'a> {
    id: &'a str,
    target: &'a str,
    quarantine: &'a str,
    inode: (u64, u64),
}

impl<'a> QuarantineBudget<'a> {
    pub(super) fn new(
        id: &'a str,
        target: &'a str,
        quarantine: &'a str,
        inode: (u64, u64),
    ) -> Self {
        Self {
            id,
            target,
            quarantine,
            inode,
        }
    }

    fn encoded(&self, record: CodexCompWalRecord) -> Result<u64> {
        let line = CodexCompWalLine {
            thread_id: Some(self.id.to_owned()),
            backup_dev_ino: None,
            record,
        };
        Ok(serde_json::to_vec(&line)?.len() as u64 + 1)
    }

    pub(super) fn outcome(
        &self,
        state: State,
        detached_dev_ino: Option<(u64, u64)>,
    ) -> Result<u64> {
        self.encoded(CodexCompWalRecord::QuarantineDetachOutcome {
            target_path: self.target.to_owned(),
            quarantine_path: self.quarantine.to_owned(),
            expected_dev_ino: self.inode,
            state,
            detached_dev_ino,
        })
    }

    pub(super) fn disposition(&self) -> Result<u64> {
        self.outcome(State::Disposed, None)
    }

    /// A concurrent edit can require a durable association after the unlink
    /// intent is recorded. Reserve one such entry before that transition.
    /// The generated name is a bounded prefix plus a fixed ASCII suffix.
    pub(super) fn rescue(&self) -> Result<u64> {
        let source = Path::new(self.quarantine)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        // Use the longest source companion and the maximum escaped size of
        // a 48-byte sibling prefix plus 64 ASCII bytes of tag and UUID.
        self.encoded(CodexCompWalRecord::QuarantineCopyRescue {
            target_path: self.target.to_owned(),
            quarantine_path: self.quarantine.to_owned(),
            source_name: format!("{source}.iso2"),
            source_dev_ino: self.inode,
            source_size: u64::MAX,
            source_sha256: "0".repeat(64),
            expected_orig_sha256: "0".repeat(64),
            rescue_name: "x".repeat(archive::MAX_SIBLING_PREFIX_BYTES * 6 + 64),
            rescue_dev_ino: (u64::MAX, u64::MAX),
        })
    }

    /// An operation that never took ownership has no further writes. Once it
    /// owns a file, account for the remaining phases before doing more I/O.
    pub(super) fn remaining(
        &self,
        state: Option<State>,
        detached: Option<(u64, u64)>,
    ) -> Result<u64> {
        if matches!(state, Some(State::Disposed | State::Failed)) {
            return Ok(0);
        }
        let disposed = self.disposition()?;
        if state == Some(State::Unlinking) {
            return Ok(disposed);
        }
        let owned = detached.unwrap_or(self.inode);
        let companion =
            archive::quarantine_has_owned_companion_strict(Path::new(self.quarantine), owned)?;
        if !companion {
            return Ok(if matches!(state, None | Some(State::LegacyDetachFailed)) {
                0
            } else {
                disposed
            });
        }
        if state == Some(State::LegacyDetachFailed)
            && !archive::path_matches_dev_ino_no_follow_strict(Path::new(self.target), self.inode)?
        {
            return Ok(0);
        }
        let detach = if state.is_none() {
            self.outcome(State::DetachedGuarded, Some(owned))?
        } else {
            0
        };
        Ok(detach
            .saturating_add(self.outcome(State::Unlinking, Some(owned))?)
            .saturating_add(self.rescue()?)
            .saturating_add(disposed))
    }
}

/// Pending journal bytes, keyed by normalized quarantine identity. Accumulate
/// in a wider type so removing an entry after a saturated read is exact.
#[derive(Default)]
pub(super) struct Reservations {
    by_path: std::collections::HashMap<String, u64>,
    bytes: u128,
}

impl Reservations {
    pub(super) fn reserve_max(&mut self, path: String, bytes: u64) {
        if self.by_path.get(&path).is_none_or(|&prior| prior < bytes) {
            self.insert(path, bytes);
        }
    }

    pub(super) fn insert(&mut self, path: String, bytes: u64) {
        let previous = self.by_path.insert(path, bytes).unwrap_or(0);
        self.bytes = self.bytes - u128::from(previous) + u128::from(bytes);
    }

    pub(super) fn remove(&mut self, path: &str) {
        if let Some(previous) = self.by_path.remove(path) {
            self.bytes -= u128::from(previous);
        }
    }

    pub(super) fn excluding(&self, path: Option<&str>) -> u64 {
        let own = path.and_then(|p| self.by_path.get(p)).copied().unwrap_or(0);
        u64::try_from(self.bytes - u128::from(own)).unwrap_or(u64::MAX)
    }
}
