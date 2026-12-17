//! Quarantine record semantics shared by import, calibration and Codex rollback.
//! Serialized names remain stable across versions. A legacy record can lack
//! evidence about the prior unlink even when its recorded inode still matches.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Durable lifecycle state for a `.rm-*` / `.rm-swapback-*` quarantine unlink WAL record
/// (`R32` P0-01 / P1-02 / P1-04, `R33` P0-04 / P0-06, `R34` P0-04).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineDetachState {
    /// Non-replacing `rename(target -> quarantine_path)` failed strictly BEFORE mutating the
    /// directory (never emitted on post-`linkat` partial fallback failures!).
    Failed,
    /// Legacy Round-31 `detach_confirmed: false` / `detached: false` record (`R33` P0-06):
    /// Round 31 could emit `detached: false` after a partial `linkat`-only fallback failure
    /// leaving a surviving 2-link alias pair! Recovery reconciles ONLY a positively verified
    /// surviving hard-link alias sharing `expected_dev_ino` with `target` (never promoting or
    /// wedging on unrelated occupants).
    LegacyDetachFailed,
    /// Historical Round-32–34 `detached` record (`R34` P0-04): detached with pinned
    /// `detached_dev_ino`, but produced by a writer that did NOT guarantee persisting `Unlinking`
    /// (`PreUnlink`) before `unlinkat`! Recovery unlinks matching content safely, and fails closed
    /// on mismatched content (refusing to restore a potentially reused inode into a vacant target).
    Detached,
    /// Modern Round-35+ `detached_guarded` record (`R34` P0-04): non-replacing
    /// `rename(target -> quarantine_path)` succeeded, pinned `detached_dev_ino == expected_dev_ino`,
    /// AND the writer strictly persists `Unlinking` (`PreUnlink`) BEFORE any destructive
    /// `unlinkat` — so a mismatched surviving occupant at `detached_dev_ino` is guaranteed to be
    /// an un-unlinked edited original safe to restore into a vacant target!
    DetachedGuarded,
    /// Verified unchanged object entered final `unlinkat` (`R33` P0-04): prevents a subsequent
    /// post-unlink inode reuse after failed `Disposed` persistence from ever promoting an
    /// unrelated reused-inode occupant into a vacant live target!
    Unlinking,
    /// Legacy Round-31 `detach_confirmed: true` / `detached: true` record decoded without a
    /// pinned `detached_dev_ino` (`R32` P1-04 / `R34` P0-04): conservatively reconciles ONLY
    /// matching `expected_dev_ino` or retires when absent, refuses mismatched restoration (no
    /// `PreUnlink` guarantee), and fails closed if an unknown occupant remains!
    LegacyDetachedUnpinned,
    /// The pinned detached object was verified-unlinked, restored to target, or preserved at its
    /// final conflict name (terminal disposition of this quarantine path).
    Disposed,
}
/// Explicit lifecycle phases for `.rm-*` / `.rm-swapback-*` quarantine detachment WAL records
/// (`R31` P0-B / `R32` P0-01 & P0-02) so restart recovery distinguishes:
/// - `BeforeDetach`: pre-detach intent,
/// - `DetachSucceeded { detached_dev_ino }`: non-replacing rename succeeded and pinned the exact
///   moved inode identity,
/// - `DetachFailed`: non-replacing rename failed strictly BEFORE mutating the directory (never
///   emitted on post-`linkat` partial fallback failures!),
/// - `Disposed`: the pinned detached object was verified-unlinked, restored, or preserved.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuarantineDetachPhase {
    /// Persisted strictly BEFORE attempting non-replacing `rename(target -> quarantine_path)`.
    BeforeDetach,
    /// Persisted strictly AFTER `rename(target -> quarantine_path)` succeeded and pinned `detached_dev_ino`.
    DetachSucceeded { detached_dev_ino: (u64, u64) },
    /// Persisted strictly AFTER verifying the detached object matches expected identity/digest and
    /// strictly BEFORE final `unlinkat` destroys the inode (`R33` P0-04).
    PreUnlink { detached_dev_ino: (u64, u64) },
    /// Persisted strictly AFTER `rename(target -> quarantine_path)` failed strictly before mutation.
    DetachFailed,
    /// Persisted strictly AFTER the pinned detached object was unlinked, restored, or conflict-preserved.
    Disposed,
}

/// Validate a persisted quarantine state + `detached_dev_ino` pair against `expected_dev_ino`
/// (`R32` P1-02 / P1-04, `R33` P0-04 / P0-06, `R34` P0-04):
/// - `None` (pre-detach intent), `Some(Failed)`, `Some(LegacyDetachFailed)`,
///   `Some(LegacyDetachedUnpinned)`: requires `detached_dev_ino.is_none()`.
/// - `Some(Detached | DetachedGuarded | Unlinking)`: on Unix requires `detached_dev_ino.is_some()`
///   AND equality with `expected_dev_ino` whenever supplied (rejecting Round 32 mismatched
///   post-move identities before any alias or quarantine mutation!).
/// - `Some(Disposed)`: allows `None` or the pinned `detached_dev_ino` (matching `expected_dev_ino`
///   whenever both are present).
pub(crate) fn validate_quarantine_state_fields(
    state: Option<QuarantineDetachState>,
    detached_dev_ino: Option<(u64, u64)>,
    expected_dev_ino: Option<(u64, u64)>,
    context_label: &str,
) -> Result<()> {
    match state {
        None
        | Some(QuarantineDetachState::Failed)
        | Some(QuarantineDetachState::LegacyDetachFailed)
        | Some(QuarantineDetachState::LegacyDetachedUnpinned) => {
            if detached_dev_ino.is_some() {
                bail!(
                    "{context_label}: state {state:?} cannot carry detached_dev_ino {detached_dev_ino:?} (R32 P1-02)"
                );
            }
        }
        Some(
            QuarantineDetachState::Detached
            | QuarantineDetachState::DetachedGuarded
            | QuarantineDetachState::Unlinking,
        ) => {
            #[cfg(unix)]
            {
                let Some(det_id) = detached_dev_ino else {
                    bail!(
                        "{context_label}: {state:?} state requires explicit Unix detached_dev_ino (R32 P0-01 / P1-02 / R33 P0-04)"
                    );
                };
                if let Some(exp_id) = expected_dev_ino
                    && det_id != exp_id
                {
                    bail!(
                        "{context_label}: {state:?} detached_dev_ino {det_id:?} contradicts expected_dev_ino {exp_id:?} (R34 P0-04)"
                    );
                }
            }
            #[cfg(not(unix))]
            let _ = (detached_dev_ino, expected_dev_ino);
        }
        Some(QuarantineDetachState::Disposed) => {
            #[cfg(unix)]
            if let (Some(det_id), Some(exp_id)) = (detached_dev_ino, expected_dev_ino)
                && det_id != exp_id
            {
                bail!(
                    "{context_label}: Disposed detached_dev_ino {det_id:?} contradicts expected_dev_ino {exp_id:?} (R34 P0-04)"
                );
            }
            #[cfg(not(unix))]
            let _ = (detached_dev_ino, expected_dev_ino);
        }
    }
    Ok(())
}

/// Validate and apply one quarantine outcome transition `(cur_state, cur_id) -> (next_state, next_id)`
/// (`R32` P1-02 / P1-04, `R33` P0-04 / P0-06, `R34` P0-04), rejecting contradictory transitions
/// and mismatched `detached_dev_ino != expected_dev_ino`!
pub(crate) fn apply_quarantine_state_transition(
    cur_state: Option<QuarantineDetachState>,
    cur_id: Option<(u64, u64)>,
    next_state: QuarantineDetachState,
    next_id: Option<(u64, u64)>,
    expected_dev_ino: Option<(u64, u64)>,
    context_label: &str,
) -> Result<(QuarantineDetachState, Option<(u64, u64)>)> {
    validate_quarantine_state_fields(Some(next_state), next_id, expected_dev_ino, context_label)?;
    match (cur_state, next_state) {
        // Exact idempotent replay:
        (Some(QuarantineDetachState::Failed), QuarantineDetachState::Failed) => {
            Ok((QuarantineDetachState::Failed, None))
        }
        (
            Some(QuarantineDetachState::LegacyDetachFailed),
            QuarantineDetachState::LegacyDetachFailed,
        ) => Ok((QuarantineDetachState::LegacyDetachFailed, None)),
        (
            Some(QuarantineDetachState::LegacyDetachedUnpinned),
            QuarantineDetachState::LegacyDetachedUnpinned,
        ) => Ok((QuarantineDetachState::LegacyDetachedUnpinned, None)),
        (Some(QuarantineDetachState::Detached), QuarantineDetachState::Detached) => {
            if cur_id != next_id {
                bail!(
                    "{context_label}: conflicting Detached identities ({cur_id:?} vs {next_id:?}) (R32 P1-02)"
                );
            }
            Ok((QuarantineDetachState::Detached, cur_id))
        }
        (Some(QuarantineDetachState::DetachedGuarded), QuarantineDetachState::DetachedGuarded) => {
            if cur_id != next_id {
                bail!(
                    "{context_label}: conflicting DetachedGuarded identities ({cur_id:?} vs {next_id:?}) (R34 P0-04)"
                );
            }
            Ok((QuarantineDetachState::DetachedGuarded, cur_id))
        }
        (Some(QuarantineDetachState::Unlinking), QuarantineDetachState::Unlinking) => {
            if cur_id != next_id {
                bail!(
                    "{context_label}: conflicting Unlinking identities ({cur_id:?} vs {next_id:?}) (R33 P0-04)"
                );
            }
            Ok((QuarantineDetachState::Unlinking, cur_id))
        }
        (Some(QuarantineDetachState::Disposed), QuarantineDetachState::Disposed) => {
            if let (Some(a), Some(b)) = (cur_id, next_id)
                && a != b
            {
                bail!(
                    "{context_label}: conflicting Disposed identities ({a:?} vs {b:?}) (R32 P1-02)"
                );
            }
            Ok((QuarantineDetachState::Disposed, cur_id.or(next_id)))
        }
        // Valid forward transitions:
        (None, QuarantineDetachState::Failed) => Ok((QuarantineDetachState::Failed, None)),
        (None, QuarantineDetachState::LegacyDetachFailed) => {
            Ok((QuarantineDetachState::LegacyDetachFailed, None))
        }
        (None, QuarantineDetachState::Detached) => Ok((QuarantineDetachState::Detached, next_id)),
        (None, QuarantineDetachState::DetachedGuarded) => {
            Ok((QuarantineDetachState::DetachedGuarded, next_id))
        }
        (None, QuarantineDetachState::LegacyDetachedUnpinned) => {
            Ok((QuarantineDetachState::LegacyDetachedUnpinned, None))
        }
        (Some(QuarantineDetachState::LegacyDetachFailed), QuarantineDetachState::Unlinking) => {
            Ok((QuarantineDetachState::Unlinking, next_id))
        }
        (Some(QuarantineDetachState::LegacyDetachFailed), QuarantineDetachState::Disposed) => {
            Ok((QuarantineDetachState::Disposed, None))
        }
        (Some(QuarantineDetachState::LegacyDetachedUnpinned), QuarantineDetachState::Unlinking) => {
            Ok((QuarantineDetachState::Unlinking, next_id))
        }
        (Some(QuarantineDetachState::LegacyDetachedUnpinned), QuarantineDetachState::Disposed) => {
            Ok((QuarantineDetachState::Disposed, None))
        }
        (
            Some(QuarantineDetachState::Detached | QuarantineDetachState::DetachedGuarded),
            QuarantineDetachState::Unlinking,
        ) => {
            if let (Some(a), Some(b)) = (cur_id, next_id)
                && a != b
            {
                bail!(
                    "{context_label}: Unlinking identity {b:?} contradicts Detached identity {a:?} (R33 P0-04)"
                );
            }
            Ok((QuarantineDetachState::Unlinking, cur_id.or(next_id)))
        }
        (
            Some(
                QuarantineDetachState::Detached
                | QuarantineDetachState::DetachedGuarded
                | QuarantineDetachState::Unlinking,
            ),
            QuarantineDetachState::Disposed,
        ) => {
            if let (Some(a), Some(b)) = (cur_id, next_id)
                && a != b
            {
                bail!(
                    "{context_label}: Disposed identity {b:?} contradicts pinned identity {a:?} (R32 P1-02)"
                );
            }
            Ok((QuarantineDetachState::Disposed, cur_id.or(next_id)))
        }
        // Reject EVERY contradictory or skipped transition:
        _ => bail!(
            "{context_label}: illegal quarantine state transition {cur_state:?} -> {next_state:?} (R32 P1-02)"
        ),
    }
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum PriorUnlink {
    Excluded,
    Possible,
}

#[cfg(unix)]
impl PriorUnlink {
    fn from_intent(guarded: bool) -> Self {
        if guarded {
            Self::Excluded
        } else {
            Self::Possible
        }
    }
}

/// A saved identity and a guess from the intent allow different decisions
/// when a new occupant is found at the same pathname.
#[cfg(unix)]
pub(super) struct RecoveryIdentity {
    pub(super) inode: (u64, u64),
    pinned: bool,
    prior: PriorUnlink,
}

#[cfg(unix)]
impl RecoveryIdentity {
    pub(super) fn resolve(
        state: Option<QuarantineDetachState>,
        expected: (u64, u64),
        detached: Option<(u64, u64)>,
        guarded: bool,
        path: &std::path::Path,
    ) -> Result<Self> {
        use QuarantineDetachState::*;
        let pinned = |name: &str, version: &str, prior| {
            let inode = detached.ok_or_else(|| {
                anyhow::anyhow!(
                    "{name} quarantine {} missing Unix detached_dev_ino ({version})",
                    path.display()
                )
            })?;
            Ok(Self {
                inode,
                pinned: true,
                prior,
            })
        };
        match state {
            Some(DetachedGuarded) => pinned(
                "DetachedGuarded",
                "R34 P0-04",
                PriorUnlink::from_intent(guarded),
            ),
            Some(Detached) => pinned("Detached", "R32 P0-01", PriorUnlink::Possible),
            Some(Unlinking) => pinned("Unlinking", "R33 P0-04", PriorUnlink::Possible),
            Some(LegacyDetachedUnpinned) => Ok(Self {
                inode: expected,
                pinned: false,
                prior: PriorUnlink::Possible,
            }),
            None => Ok(Self {
                inode: expected,
                pinned: false,
                prior: PriorUnlink::from_intent(guarded),
            }),
            Some(Failed | LegacyDetachFailed | Disposed) => bail!(
                "cannot derive recovery ownership for a completed or failed detach at {}",
                path.display()
            ),
        }
    }

    pub(super) fn may_have_unlinked(&self, current: Option<QuarantineDetachState>) -> bool {
        matches!(self.prior, PriorUnlink::Possible)
            || current == Some(QuarantineDetachState::Unlinking)
    }

    pub(super) fn needs_occupant_proof(&self) -> bool {
        !self.pinned
    }
}

/// Crash-restartable 3-step relinquishing of a quarantined entry `entry_c` into `dst_c`
/// (`R36` P0-02 / `R37` P0-03):
/// `linkat(entry_c -> dst_c)` + `fsync_dir` -> `emit_pre_unlink_once()` -> re-verify exact
/// 2-link pair -> `unlinkat(entry_c)` + `fsync_dir`, with `EOPNOTSUPP` fallback through
/// `emit_pre_unlink_once()` + `atomic_rename_noreplace_in_dir_fd` + post-restore identity check.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(super) fn relinquish_quarantined_entry(
    dir_fd: libc::c_int,
    entry_c: &std::ffi::CString,
    entry_path: &std::path::Path,
    dst_c: &std::ffi::CString,
    dst_display: &std::path::Path,
    owned_id: (u64, u64),
    single_link: bool,
    is_symlink_entry: bool,
    emit_pre_unlink_once: impl Fn() -> Result<()>,
    stat_entry_id: impl Fn(&std::ffi::CString, &std::path::Path) -> Result<Option<(u64, u64)>>,
) -> std::result::Result<(), std::io::Error> {
    use super::{
        atomic_rename_noreplace_in_dir_fd, bracketed_same_inode_nlink_check_strict,
        bracketed_same_symlink_nlink_check_strict, fsync_dir_fd_strict, is_linkat_unsupported_err,
        unlinkat_checked,
    };

    let link_rc = if single_link {
        unsafe { libc::linkat(dir_fd, entry_c.as_ptr(), dir_fd, dst_c.as_ptr(), 0) }
    } else {
        -1
    };
    if link_rc == 0 {
        fsync_dir_fd_strict(dir_fd).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        emit_pre_unlink_once().map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        let pair_ok = if is_symlink_entry {
            bracketed_same_symlink_nlink_check_strict(dir_fd, entry_c, dst_c, owned_id, 2)
                .map_err(|e| std::io::Error::other(format!("{e:#}")))?
        } else {
            bracketed_same_inode_nlink_check_strict(
                dir_fd,
                entry_c,
                dst_c,
                false,
                Some(owned_id),
                Some(2),
                2,
            )
            .map_err(|e| std::io::Error::other(format!("{e:#}")))?
            .is_some()
        };
        if !pair_ok {
            return Err(std::io::Error::other(format!(
                "restored 2-link pair ({}, {}) drifted during PreUnlink (R36 P0-02)",
                entry_path.display(),
                dst_display.display()
            )));
        }
        unlinkat_checked(
            dir_fd,
            entry_c,
            &format!("relinquished quarantine alias {}", entry_path.display()),
        )
        .map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        fsync_dir_fd_strict(dir_fd).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        Ok(())
    } else {
        let le = if single_link {
            std::io::Error::last_os_error()
        } else {
            std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)
        };
        if is_linkat_unsupported_err(&le) {
            emit_pre_unlink_once().map_err(|e| std::io::Error::other(format!("{e:#}")))?;
            let post_st = stat_entry_id(entry_c, entry_path)
                .map_err(|e| std::io::Error::other(format!("{e:#}")))?;
            if post_st != Some(owned_id) {
                return Err(std::io::Error::other(format!(
                    "quarantine {} drifted during fallback PreUnlink before moving to {} (R36 P0-02)",
                    entry_path.display(),
                    dst_display.display()
                )));
            }
            atomic_rename_noreplace_in_dir_fd(dir_fd, entry_c, dst_c)?;
            let pub_id = stat_entry_id(dst_c, dst_display)
                .map_err(|e| std::io::Error::other(format!("{e:#}")))?;
            if pub_id != Some(owned_id) {
                return Err(std::io::Error::other(format!(
                    "post-fallback-restore identity check failed on {} (got {pub_id:?}, expected {owned_id:?}; R37 P0-03)",
                    dst_display.display()
                )));
            }
            fsync_dir_fd_strict(dir_fd).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
            Ok(())
        } else {
            Err(le)
        }
    }
}
