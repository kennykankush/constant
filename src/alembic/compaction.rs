//! Recovery journal compaction. Select the surviving operations before
//! serializing them. Installation only accepts a complete sealed generation.
//! The original stays pinned until the replacement has been synchronized.

use super::*;

pub(super) struct Generation {
    bytes: Vec<u8>,
    digest: String,
}

pub(super) fn prepare(
    id: &str,
    wal_path: &Path,
    initial_wal: &ParsedCodexCompWal,
    cur_wal_len: u64,
    force_compact: bool,
) -> Result<Option<Generation>> {
    let compacted_lines = retained_records(id, wal_path, initial_wal)?;
    if compacted_lines.is_empty() {
        return Ok(None);
    }
    let mut compacted_bytes = Vec::new();
    // R38 P0-05: Emit leading `CompactionStaging` header as LINE 1 binding `.compact` to the exact
    // canonical WAL `(sha256, dev_ino)` so even a mid-write crash after Line 1 carries positive
    // cryptographic staging provenance on restart!
    let staging_header = CodexCompWalLine {
        thread_id: Some(id.to_string()),
        backup_dev_ino: None,
        record: CodexCompWalRecord::CompactionStaging {
            target_wal_sha256: initial_wal.sha256.clone(),
            target_wal_dev_ino: initial_wal.dev_ino,
        },
    };
    serde_json::to_writer(&mut compacted_bytes, &staging_header)?;
    compacted_bytes.push(b'\n');
    for l in &compacted_lines {
        serde_json::to_writer(&mut compacted_bytes, l)?;
        compacted_bytes.push(b'\n');
    }
    // R36 P0-04 / R37 P0-05: Cryptographically seal `.compact` covering ALL preceding bytes AND
    // embedding the authenticated predecessor WAL identity/digest so restart recovery distinguishes
    // our displaced predecessor from any concurrently displaced replacement WAL!
    let seal_line = CodexCompWalLine {
        thread_id: Some(id.to_string()),
        backup_dev_ino: None,
        record: CodexCompWalRecord::Compacted {
            wal_sha256: sha256::hex_bytes(&compacted_bytes),
            replaced_wal_sha256: Some(initial_wal.sha256.clone()),
            replaced_wal_dev_ino: initial_wal.dev_ino,
        },
    };
    serde_json::to_writer(&mut compacted_bytes, &seal_line)?;
    compacted_bytes.push(b'\n');
    if !force_compact && (compacted_bytes.len() as u64) >= cur_wal_len {
        return Ok(None);
    }
    if compacted_bytes.len() > MAX_CODEX_COMP_WAL_BYTES {
        return Ok(None);
    }
    let compacted_sha = sha256::hex_bytes(&compacted_bytes);

    Ok(Some(Generation {
        bytes: compacted_bytes,
        digest: compacted_sha,
    }))
}

fn retained_records(
    id: &str,
    wal_path: &Path,
    initial_wal: &ParsedCodexCompWal,
) -> Result<Vec<CodexCompWalLine>> {
    let path_exists_strict = |p: &Path| -> Result<bool> {
        match fs::symlink_metadata(p) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| {
                format!(
                    "failed inspecting {} during Codex WAL compaction (R35 P1-01)",
                    p.display()
                )
            }),
        }
    };
    let sibling_or_iso_exists_strict = crate::brain::archive::sibling_or_iso_exists_strict;

    // Phase 1 (`R35` P1-01 / `R36` P0-05): Determine kept quarantine records (strict disk probes
    // — NEVER conflate inspection errors with absence!). Sync every parent directory of absent
    // non-empty quarantine siblings BEFORE collapsing superseded absent-sibling intent-only /
    // failed / disposed attempts per `(is_secondary, norm_target, expected_dev_ino, expected_sha256)`,
    // so repeated interrupted `BeforeDetach` retries stay O(1) while preserving target authorization!
    let is_codex_private_target_name = |p: &Path| -> bool {
        p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with('.')
                && (n.contains(".swap-") || n.contains(".quarantine-") || n.contains(".tmp-"))
        })
    };
    let mut dirs_to_sync: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    for line in &initial_wal.lines {
        if let CodexCompWalRecord::QuarantineUnlink {
            quarantine_path, ..
        }
        | CodexCompWalRecord::SecondaryDetach {
            quarantine_path, ..
        } = &line.record
            && !quarantine_path.is_empty()
        {
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let state_opt = initial_wal
                .quarantine_states
                .get(&norm_q)
                .map(|(s, _)| *s)
                .unwrap_or(None);
            if matches!(
                state_opt,
                None | Some(
                    crate::brain::archive::QuarantineDetachState::Disposed
                        | crate::brain::archive::QuarantineDetachState::Failed
                )
            ) && !sibling_or_iso_exists_strict(Path::new(quarantine_path))?
                && let Some(parent) = Path::new(quarantine_path).parent()
                && !parent.as_os_str().is_empty()
                && path_exists_strict(parent)?
            {
                dirs_to_sync.insert(parent.to_path_buf());
            }
        }
    }
    for dir in &dirs_to_sync {
        crate::brain::archive::fsync_dir_strict(dir)?;
    }

    type QuarantineAuthKey = (bool, String, (u64, u64), String);
    struct QuarantineAuthGroup {
        empty_path_idx: Option<usize>,
        latest_idx: usize,
        conservative_guarded: bool,
    }
    let mut absent_q_groups: std::collections::HashMap<QuarantineAuthKey, QuarantineAuthGroup> =
        std::collections::HashMap::new();
    let mut kept_quarantine_indices: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut kept_quarantine_targets: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut collapsed_pre_unlink_guarded: std::collections::HashMap<usize, bool> =
        std::collections::HashMap::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        let (
            is_secondary,
            target_path,
            quarantine_path,
            expected_dev_ino,
            expected_sha256,
            guarded,
        ) = match &line.record {
            CodexCompWalRecord::QuarantineUnlink {
                target_path,
                quarantine_path,
                expected_dev_ino,
                expected_sha256,
                pre_unlink_guarded,
                strict_pre_unlink_fenced,
            } => (
                false,
                target_path,
                quarantine_path,
                *expected_dev_ino,
                expected_sha256,
                *pre_unlink_guarded && *strict_pre_unlink_fenced,
            ),
            CodexCompWalRecord::SecondaryDetach {
                target_path,
                quarantine_path,
                expected_dev_ino,
                expected_sha256,
                pre_unlink_guarded,
                strict_pre_unlink_fenced,
            } => (
                true,
                target_path,
                quarantine_path,
                *expected_dev_ino,
                expected_sha256,
                *pre_unlink_guarded && *strict_pre_unlink_fenced,
            ),
            _ => continue,
        };
        let (state_opt, norm_q_opt) = if quarantine_path.is_empty() {
            (None, None)
        } else {
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let st = initial_wal
                .quarantine_states
                .get(&norm_q)
                .map(|(s, _)| *s)
                .unwrap_or(None);
            (st, Some(norm_q))
        };
        let any_q_exists = !quarantine_path.is_empty()
            && sibling_or_iso_exists_strict(Path::new(quarantine_path))?;
        let active_detached = matches!(
            state_opt,
            Some(
                crate::brain::archive::QuarantineDetachState::Detached
                    | crate::brain::archive::QuarantineDetachState::DetachedGuarded
                    | crate::brain::archive::QuarantineDetachState::Unlinking
                    | crate::brain::archive::QuarantineDetachState::LegacyDetachedUnpinned
                    | crate::brain::archive::QuarantineDetachState::LegacyDetachFailed
            )
        );
        if any_q_exists || active_detached {
            kept_quarantine_indices.insert(idx);
            if !target_path.is_empty() {
                kept_quarantine_targets.insert(target_path.clone());
            }
            continue;
        }
        // Sibling is strictly absent on disk (post-dir-fsync) AND state is `None | Failed | Disposed`:
        let target_holds_exp = crate::brain::archive::path_holds_any_dev_ino_strict(
            Path::new(target_path),
            &[expected_dev_ino],
        )?;
        if matches!(
            state_opt,
            Some(
                crate::brain::archive::QuarantineDetachState::Disposed
                    | crate::brain::archive::QuarantineDetachState::Failed
            )
        ) && !target_holds_exp
        {
            continue;
        }
        if is_secondary {
            if matches!(
                state_opt,
                Some(
                    crate::brain::archive::QuarantineDetachState::Disposed
                        | crate::brain::archive::QuarantineDetachState::Failed
                )
            ) {
                continue;
            }
            let norm_t =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(target_path))?;
            let eff_guard = norm_q_opt
                .as_deref()
                .and_then(|nq| initial_wal.quarantine_pre_unlink_guarded.get(nq).copied())
                .unwrap_or(guarded);
            let key = (true, norm_t, expected_dev_ino, expected_sha256.clone());
            absent_q_groups
                .entry(key)
                .and_modify(|g| {
                    g.latest_idx = idx;
                    g.conservative_guarded &= eff_guard;
                })
                .or_insert(QuarantineAuthGroup {
                    empty_path_idx: None,
                    latest_idx: idx,
                    conservative_guarded: eff_guard,
                });
            continue;
        }
        if is_codex_private_target_name(Path::new(target_path))
            && !target_holds_exp
            && !sibling_or_iso_exists_strict(Path::new(target_path))?
        {
            continue;
        }
        let norm_t = crate::brain::archive::normalize_quarantine_key_path(Path::new(target_path))?;
        let eff_guard = norm_q_opt
            .as_deref()
            .and_then(|nq| initial_wal.quarantine_pre_unlink_guarded.get(nq).copied())
            .unwrap_or(guarded);
        let key = (false, norm_t, expected_dev_ino, expected_sha256.clone());
        absent_q_groups
            .entry(key)
            .and_modify(|g| {
                if quarantine_path.is_empty() && g.empty_path_idx.is_none() {
                    g.empty_path_idx = Some(idx);
                }
                g.latest_idx = idx;
                g.conservative_guarded &= eff_guard;
            })
            .or_insert(QuarantineAuthGroup {
                empty_path_idx: if quarantine_path.is_empty() {
                    Some(idx)
                } else {
                    None
                },
                latest_idx: idx,
                conservative_guarded: eff_guard,
            });
    }
    for group in absent_q_groups.values() {
        let rep_idx = group.empty_path_idx.unwrap_or(group.latest_idx);
        kept_quarantine_indices.insert(rep_idx);
        collapsed_pre_unlink_guarded.insert(rep_idx, group.conservative_guarded);
        if let CodexCompWalRecord::QuarantineUnlink { target_path, .. }
        | CodexCompWalRecord::SecondaryDetach { target_path, .. } =
            &initial_wal.lines[rep_idx].record
            && !target_path.is_empty()
        {
            kept_quarantine_targets.insert(target_path.clone());
        }
    }

    // Phase 2: Determine kept `Swap` and `CreateOnlyStaging` records (`R35` P1-01): bound
    // superseded distinct-UUID attempts while strictly preserving backup ownership, live siblings,
    // latest attempt per restoration contract, and cross-record references!
    type RestorationContractKey = (
        bool, // is_create_only
        String,
        String,
        String,
        Option<(u64, u64)>,
        Option<String>,
    );
    let mut first_backup_owner_idx: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut latest_restoration_idx: std::collections::HashMap<RestorationContractKey, usize> =
        std::collections::HashMap::new();
    let mut live_sibling_indices: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut referenced_by_live_fallback: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut live_swap_targets: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        match &line.record {
            CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                paired_swap_path,
                ..
            } => {
                if let Some(bp) = backup_path {
                    first_backup_owner_idx.entry(bp.clone()).or_insert(idx);
                }
                latest_restoration_idx.insert(
                    (
                        false,
                        target_path.clone(),
                        replacement_sha256.clone(),
                        expected_displaced_sha256.clone(),
                        *expected_displaced_dev_ino,
                        backup_path.clone(),
                    ),
                    idx,
                );
                if !swap_path.is_empty() && sibling_or_iso_exists_strict(Path::new(swap_path))? {
                    live_sibling_indices.insert(idx);
                    live_swap_targets.insert(target_path.clone());
                    if let Some(psp) = paired_swap_path {
                        referenced_by_live_fallback.insert(psp.clone());
                    }
                }
            }
            CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                staging_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } => {
                if let Some(bp) = backup_path {
                    first_backup_owner_idx.entry(bp.clone()).or_insert(idx);
                }
                latest_restoration_idx.insert(
                    (
                        true,
                        target_path.clone(),
                        replacement_sha256.clone(),
                        expected_displaced_sha256.clone(),
                        *expected_displaced_dev_ino,
                        backup_path.clone(),
                    ),
                    idx,
                );
                if !staging_path.is_empty()
                    && sibling_or_iso_exists_strict(Path::new(staging_path))?
                {
                    live_sibling_indices.insert(idx);
                }
            }
            _ => {}
        }
    }

    let mut kept_swap_or_staging_indices: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut kept_swap_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut kept_swap_targets_and_ids: std::collections::HashSet<(String, Option<(u64, u64)>)> =
        std::collections::HashSet::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        match &line.record {
            CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                staging_dev_ino,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } => {
                let key = (
                    false,
                    target_path.clone(),
                    replacement_sha256.clone(),
                    expected_displaced_sha256.clone(),
                    *expected_displaced_dev_ino,
                    backup_path.clone(),
                );
                let is_first_bak = backup_path
                    .as_ref()
                    .is_some_and(|bp| first_backup_owner_idx.get(bp) == Some(&idx));
                let is_latest = latest_restoration_idx.get(&key) == Some(&idx);
                let is_referenced = !swap_path.is_empty()
                    && (kept_quarantine_targets.contains(swap_path)
                        || referenced_by_live_fallback.contains(swap_path));
                if live_sibling_indices.contains(&idx) || is_first_bak || is_latest || is_referenced
                {
                    kept_swap_or_staging_indices.insert(idx);
                    if !swap_path.is_empty() {
                        kept_swap_paths.insert(swap_path.clone());
                    }
                    kept_swap_targets_and_ids.insert((target_path.clone(), *staging_dev_ino));
                }
            }
            CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                staging_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } => {
                let key = (
                    true,
                    target_path.clone(),
                    replacement_sha256.clone(),
                    expected_displaced_sha256.clone(),
                    *expected_displaced_dev_ino,
                    backup_path.clone(),
                );
                let is_first_bak = backup_path
                    .as_ref()
                    .is_some_and(|bp| first_backup_owner_idx.get(bp) == Some(&idx));
                let is_latest = latest_restoration_idx.get(&key) == Some(&idx);
                let is_referenced =
                    !staging_path.is_empty() && kept_quarantine_targets.contains(staging_path);
                if live_sibling_indices.contains(&idx) || is_first_bak || is_latest || is_referenced
                {
                    kept_swap_or_staging_indices.insert(idx);
                }
            }
            _ => {}
        }
    }
    // Second pass: keep fallback `Swap` correlation records whose paired or legacy target/attempt is kept!
    for (idx, line) in initial_wal.lines.iter().enumerate() {
        if let CodexCompWalRecord::Swap {
            target_path,
            swap_path,
            staging_dev_ino,
            paired_swap_path,
            ..
        } = &line.record
            && !swap_path.is_empty()
            && is_codex_fallback_quarantine_name(Path::new(swap_path))
        {
            let needed = if let Some(psp) = paired_swap_path {
                kept_swap_paths.contains(psp)
            } else {
                live_swap_targets.contains(target_path)
                    || kept_swap_targets_and_ids.contains(&(target_path.clone(), *staging_dev_ino))
                    || staging_dev_ino.is_none()
            };
            if needed {
                kept_swap_or_staging_indices.insert(idx);
                kept_swap_paths.insert(swap_path.clone());
            }
        }
    }

    // Phase 3 (`R36` P0-04 / `R40` P0-05): Assemble compacted lines emitting each kept quarantine
    // intent's outcome transitions IMMEDIATELY after that intent via shared
    // `push_compacted_quarantine_state_lines`, strip prior `Compacted` seals, validate, and append
    // a single cryptographic `CodexCompWalRecord::Compacted { wal_sha256 }` seal!
    let mut compacted_lines: Vec<CodexCompWalLine> = Vec::new();
    let mut seen_serialized: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut emitted_q_keys: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (idx, line) in initial_wal.lines.iter().enumerate() {
        match &line.record {
            CodexCompWalRecord::QuarantineDetachOutcome { .. }
            | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. }
            | CodexCompWalRecord::CompactionStaging { .. }
            | CodexCompWalRecord::Compacted { .. } => continue,
            CodexCompWalRecord::QuarantineUnlink {
                target_path,
                quarantine_path,
                expected_dev_ino,
                ..
            }
            | CodexCompWalRecord::SecondaryDetach {
                target_path,
                quarantine_path,
                expected_dev_ino,
                ..
            } => {
                if !kept_quarantine_indices.contains(&idx) {
                    continue;
                }
                let mut adjusted = line.clone();
                if let Some(&cons_guard) = collapsed_pre_unlink_guarded.get(&idx) {
                    match &mut adjusted.record {
                        CodexCompWalRecord::QuarantineUnlink {
                            pre_unlink_guarded,
                            strict_pre_unlink_fenced,
                            ..
                        }
                        | CodexCompWalRecord::SecondaryDetach {
                            pre_unlink_guarded,
                            strict_pre_unlink_fenced,
                            ..
                        } => {
                            *pre_unlink_guarded &= cons_guard;
                            *strict_pre_unlink_fenced &= cons_guard;
                        }
                        _ => {}
                    }
                }
                let ser = serde_json::to_vec(&adjusted)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(adjusted);
                    if !quarantine_path.is_empty() {
                        let norm_q = crate::brain::archive::normalize_quarantine_key_path(
                            Path::new(quarantine_path),
                        )?;
                        if emitted_q_keys.insert(norm_q.clone()) {
                            let (st_opt, det_id) = initial_wal
                                .quarantine_states
                                .get(&norm_q)
                                .copied()
                                .unwrap_or((None, None));
                            push_compacted_quarantine_state_lines(
                                &mut compacted_lines,
                                id,
                                target_path.clone(),
                                quarantine_path.clone(),
                                *expected_dev_ino,
                                st_opt,
                                det_id,
                            );
                        }
                    }
                }
            }
            CodexCompWalRecord::Swap { .. } | CodexCompWalRecord::CreateOnlyStaging { .. } => {
                if !kept_swap_or_staging_indices.contains(&idx) {
                    continue;
                }
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
            CodexCompWalRecord::ExchangeDisplacedObserved { swap_path, .. }
            | CodexCompWalRecord::ExchangeDisplacedVerified { swap_path, .. } => {
                let needed = kept_swap_paths.contains(swap_path)
                    || (!swap_path.is_empty()
                        && sibling_or_iso_exists_strict(Path::new(swap_path))?);
                if !needed {
                    continue;
                }
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
            CodexCompWalRecord::QuarantineCopyRescue {
                quarantine_path, ..
            } => {
                let needed = !quarantine_path.is_empty()
                    && crate::brain::archive::normalize_quarantine_key_path(Path::new(
                        quarantine_path,
                    ))
                    .ok()
                    .is_some_and(|nq| {
                        let st = initial_wal
                            .quarantine_states
                            .get(&nq)
                            .map(|(s, _)| *s)
                            .unwrap_or(None);
                        !matches!(
                            st,
                            Some(
                                crate::brain::archive::QuarantineDetachState::Disposed
                                    | crate::brain::archive::QuarantineDetachState::Failed
                            )
                        )
                    });
                if !needed {
                    continue;
                }
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
            CodexCompWalRecord::Committed { .. } => {
                let ser = serde_json::to_vec(line)?;
                if seen_serialized.insert(ser) {
                    compacted_lines.push(line.clone());
                }
            }
        }
    }

    if compacted_lines.is_empty()
        && let Some(first_non_outcome) = initial_wal.lines.iter().find(|l| {
            !matches!(
                l.record,
                CodexCompWalRecord::QuarantineDetachOutcome { .. }
                    | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. }
                    | CodexCompWalRecord::CompactionStaging { .. }
                    | CodexCompWalRecord::Compacted { .. }
            )
        })
    {
        compacted_lines.push(first_non_outcome.clone());
        if let CodexCompWalRecord::QuarantineUnlink {
            target_path,
            quarantine_path,
            expected_dev_ino,
            ..
        }
        | CodexCompWalRecord::SecondaryDetach {
            target_path,
            quarantine_path,
            expected_dev_ino,
            ..
        } = &first_non_outcome.record
            && !quarantine_path.is_empty()
            && let Ok(norm_q) =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))
            && let Some((st_opt, det_id)) = initial_wal.quarantine_states.get(&norm_q).copied()
        {
            push_compacted_quarantine_state_lines(
                &mut compacted_lines,
                id,
                target_path.clone(),
                quarantine_path.clone(),
                *expected_dev_ino,
                st_opt,
                det_id,
            );
        }
    }

    // Self-validate compacted quarantine state machine before serializing!
    let _ = resolve_codex_quarantine_states(&compacted_lines, wal_path)?;

    Ok(compacted_lines)
}

impl Generation {
    pub(super) fn install(
        self,
        codex_home: &Path,
        id: &str,
        wal_path: &Path,
        initial_wal: &mut ParsedCodexCompWal,
        cur_wal_len: u64,
    ) -> Result<()> {
        let Self {
            bytes: compacted_bytes,
            digest: compacted_sha,
        } = self;
        let locks_dir = codex_home.join("thread-writer-locks");
        let compact_path = codex_thread_comp_wal_compact_path(codex_home, id);

        // Phase 4 (`R35` P0-02 / `R36` P0-04): Write sealed deterministic `.compact` sibling, validate
        // it through the full WAL parser (requiring `is_compaction_sealed && torn_tail_repaired.is_none()`),
        // bracket canonical WAL verification AFTER hashing, and install via atomic `RENAME_EXCHANGE`
        // while holding `wal_fd` (proving exact displaced inode == `orig_wal_id`, with reverse-exchange
        // protection on concurrent replacement) or bracketed single-syscall POSIX `renameat` fallback!
        use std::ffi::CString;
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let orig_wal_id = initial_wal.dev_ino.ok_or_else(|| {
            anyhow::anyhow!(
                "missing Unix inode pin for Codex WAL compaction on {} (R35 P0-02)",
                wal_path.display()
            )
        })?;
        let dir_fd = crate::brain::archive::open_dir_fd_contained(&locks_dir, Some(0o700), false)?;
        let wal_c = CString::new(codex_thread_comp_wal_name(id).as_bytes())?;
        let compact_c = CString::new(codex_thread_comp_wal_compact_name(id).as_bytes())?;
        let euid = unsafe { libc::geteuid() };

        // Pin open canonical WAL descriptor and verify BOTH `(dev, ino)` AND exact SHA-256,
        // re-checking BOTH `fstat(f)` AND `fstatat(wal_c)` STRICTLY AFTER hashing (`R36` P0-04)!
        let wal_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                wal_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if wal_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed opening canonical Codex WAL {} for pinned compaction (R35 P0-02)",
                    wal_path.display()
                )
            });
        }
        let mut wal_fd = unsafe { fs::File::from_raw_fd(wal_raw) };
        let mut orig_wal_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(wal_fd.as_raw_fd(), &mut orig_wal_st) } != 0 {
            return Err(std::io::Error::last_os_error()).context(
                "failed initial fstat on canonical Codex WAL during compaction (R38 P0-05)",
            );
        }
        let check_wal_identity_at = |f: &fs::File,
                                     name_c: &CString,
                                     expected_st: &libc::stat,
                                     check_ctime: bool|
         -> Result<libc::stat> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstat on canonical Codex WAL during compaction (R35 P0-02)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (st.st_nlink as u64) != 1
                || (st.st_dev as u64, st.st_ino as u64) != orig_wal_id
                || !codex_wal_uid_matches(st.st_uid, euid)
                || (st.st_size as u64) != cur_wal_len
                || st.st_mtime != expected_st.st_mtime
                || st.st_mtime_nsec != expected_st.st_mtime_nsec
                || (check_ctime
                    && (st.st_ctime != expected_st.st_ctime
                        || st.st_ctime_nsec != expected_st.st_ctime_nsec))
            {
                bail!(
                    "Codex compensation WAL {} changed inode, links, size, timestamps, or owner during compaction (R35 P0-02 / R36 P0-04 / R38 P0-05)",
                    wal_path.display()
                );
            }
            let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut dir_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error()).context(
                    "failed fstatat on canonical Codex WAL during compaction (R35 P0-02)",
                );
            }
            #[allow(clippy::unnecessary_cast)]
            if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (dir_st.st_dev as u64, dir_st.st_ino as u64) != orig_wal_id
                || (dir_st.st_nlink as u64) != 1
                || (dir_st.st_size as u64) != cur_wal_len
                || dir_st.st_mtime != st.st_mtime
                || dir_st.st_mtime_nsec != st.st_mtime_nsec
                || dir_st.st_ctime != st.st_ctime
                || dir_st.st_ctime_nsec != st.st_ctime_nsec
            {
                bail!(
                    "Codex compensation WAL {} was concurrently replaced or modified during compaction (R35 P0-02 / R36 P0-04 / R38 P0-05)",
                    wal_path.display()
                );
            }
            Ok(st)
        };
        let verify_wal_pinned_at = |f: &mut fs::File,
                                    name_c: &CString,
                                    expected_st: &libc::stat,
                                    check_ctime: bool|
         -> Result<libc::stat> {
            let st_pre = check_wal_identity_at(f, name_c, expected_st, check_ctime)?;
            f.seek(SeekFrom::Start(0))?;
            let mut buf = Vec::new();
            f.take((MAX_CODEX_COMP_WAL_BYTES as u64).saturating_add(1))
                .read_to_end(&mut buf)?;
            if buf.len() > MAX_CODEX_COMP_WAL_BYTES
                || (buf.len() as u64) != cur_wal_len
                || !sha256::hex_bytes(&buf).eq_ignore_ascii_case(&initial_wal.sha256)
            {
                bail!(
                    "Codex compensation WAL {} drifted in content during compaction (R35 P0-02 / R38 P0-05)",
                    wal_path.display()
                );
            }
            // R36 P0-04 / R38 P0-05: Re-verify BOTH pinned FD and directory entry strictly AFTER
            // hashing (including `st_ctime` stability across the hash)!
            check_wal_identity_at(f, name_c, &st_pre, true)
        };
        orig_wal_st = verify_wal_pinned_at(&mut wal_fd, &wal_c, &orig_wal_st, true)?;

        let c_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                compact_c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if c_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed creating deterministic Codex WAL compaction sibling {} (R35 P0-02)",
                    compact_path.display()
                )
            });
        }
        let mut compact_fd = unsafe { fs::File::from_raw_fd(c_raw) };
        compact_fd.write_all(&compacted_bytes)?;
        compact_fd.sync_all()?;
        crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        let mut compact_sealed_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(compact_fd.as_raw_fd(), &mut compact_sealed_st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed fstat on synced Codex WAL compaction sibling (R35 P0-02)");
        }
        #[allow(clippy::unnecessary_cast)]
        let compact_id = (
            compact_sealed_st.st_dev as u64,
            compact_sealed_st.st_ino as u64,
        );

        // Full round-trip validation of sealed `.compact` through `read_and_validate_codex_comp_wal`
        // BEFORE atomically installing it onto `wal_path`!
        let parsed_compact = read_and_validate_codex_comp_wal(codex_home, id, &compact_path)?;
        if parsed_compact.dev_ino != Some(compact_id)
            || !parsed_compact.sha256.eq_ignore_ascii_case(&compacted_sha)
            || !parsed_compact.is_compaction_sealed
            || parsed_compact.is_committed
            || parsed_compact.torn_tail_repaired.is_some()
        {
            bail!(
                "Codex WAL compaction sibling {} failed pre-install self-validation (R35 P0-02 / R36 P0-04)",
                compact_path.display()
            );
        }

        #[cfg(test)]
        if TEST_CODEX_COMPACT_ABORT_BEFORE_RENAME_ONCE.replace(false) {
            bail!(
                "simulated crash after syncing deterministic Codex WAL compaction sibling {} and before atomic renameat (R35 P0-02)",
                compact_path.display()
            );
        }

        // R36 P0-04 / R37 P0-05 / R38 P0-05: Full descriptor-pinned verification of `.compact`
        // checking `fstat` + `fstatat` (`size + mtime + ctime`) before AND after SHA-256!
        let check_compact_identity_at = |f: &fs::File,
                                         name_c: &CString,
                                         expected_st: &libc::stat,
                                         check_ctime: bool|
         -> Result<libc::stat> {
            let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstat on Codex WAL compaction sibling (R37 P0-05)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (f_st.st_dev as u64, f_st.st_ino as u64) != compact_id
                || (f_st.st_nlink as u64) != 1
                || !codex_wal_uid_matches(f_st.st_uid, euid)
                || (f_st.st_size as usize) != compacted_bytes.len()
                || f_st.st_mtime != expected_st.st_mtime
                || f_st.st_mtime_nsec != expected_st.st_mtime_nsec
                || (check_ctime
                    && (f_st.st_ctime != expected_st.st_ctime
                        || f_st.st_ctime_nsec != expected_st.st_ctime_nsec))
            {
                bail!(
                    "Codex WAL compaction sibling {} changed inode, links, owner, size, or timestamps (R37 P0-05 / R38 P0-05)",
                    compact_path.display()
                );
            }
            let mut c_dir_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut c_dir_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("failed fstatat on Codex WAL compaction sibling (R37 P0-05)");
            }
            #[allow(clippy::unnecessary_cast)]
            if (c_dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (c_dir_st.st_dev as u64, c_dir_st.st_ino as u64) != compact_id
                || (c_dir_st.st_nlink as u64) != 1
                || (c_dir_st.st_size as usize) != compacted_bytes.len()
                || c_dir_st.st_mtime != f_st.st_mtime
                || c_dir_st.st_mtime_nsec != f_st.st_mtime_nsec
                || c_dir_st.st_ctime != f_st.st_ctime
                || c_dir_st.st_ctime_nsec != f_st.st_ctime_nsec
            {
                bail!(
                    "Codex WAL compaction sibling {} drifted before/after install (R35 P0-02 / R36 P0-04 / R37 P0-05 / R38 P0-05)",
                    compact_path.display()
                );
            }
            Ok(f_st)
        };
        let verify_compact_pinned_at = |f: &mut fs::File,
                                        name_c: &CString,
                                        expected_st: &libc::stat,
                                        check_ctime: bool|
         -> Result<libc::stat> {
            let st_pre = check_compact_identity_at(f, name_c, expected_st, check_ctime)?;
            f.seek(SeekFrom::Start(0))?;
            let mut buf = Vec::new();
            f.take((MAX_CODEX_COMP_WAL_BYTES as u64).saturating_add(1))
                .read_to_end(&mut buf)?;
            if buf.len() != compacted_bytes.len()
                || !sha256::hex_bytes(&buf).eq_ignore_ascii_case(&compacted_sha)
            {
                bail!(
                    "Codex WAL compaction sibling {} drifted in content (same-size edit caught; R37 P0-05)",
                    compact_path.display()
                );
            }
            check_compact_identity_at(f, name_c, &st_pre, true)
        };
        verify_wal_pinned_at(&mut wal_fd, &wal_c, &orig_wal_st, true)?;
        verify_compact_pinned_at(&mut compact_fd, &compact_c, &compact_sealed_st, true)?;
        check_wal_identity_at(&wal_fd, &wal_c, &orig_wal_st, true)?;
        check_compact_identity_at(&compact_fd, &compact_c, &compact_sealed_st, true)?;

        // Prefer atomic `RENAME_EXCHANGE` while STILL holding BOTH `wal_fd` and `compact_fd` so
        // BOTH installed (`wal_c == compact_id`) AND displaced (`compact_c == orig_wal_id`) objects
        // are identity+content verified before AND after `fsync_dir` strictly before retiring
        // displaced `compact_c` (`R37` P0-05 / `R38` P0-05)!
        #[cfg(test)]
        let forced_exchange_unsupported =
            crate::brain::archive::TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.with(|c| {
                let n = c.get();
                if n > 0 {
                    c.set(n - 1);
                    true
                } else {
                    false
                }
            });
        #[cfg(not(test))]
        let forced_exchange_unsupported = false;
        let exchange_res = if forced_exchange_unsupported {
            Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
        } else {
            crate::brain::archive::atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), &compact_c, &wal_c)
        };
        match exchange_res {
            Ok(()) => {
                #[cfg(test)]
                if TEST_CODEX_COMPACT_ABORT_IMMEDIATELY_AFTER_EXCHANGE_ONCE.replace(false) {
                    drop(compact_fd);
                    drop(wal_fd);
                    bail!(
                        "simulated crash immediately after compaction exchange before displaced verification or dir sync (R38 P0-05)"
                    );
                }
                let mut disp_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        &mut disp_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    let st_err = std::io::Error::last_os_error();
                    drop(compact_fd);
                    drop(wal_fd);
                    return Err(st_err).with_context(|| {
                format!(
                    "failed verifying displaced Codex WAL at {} after compaction exchange (R36 P0-04 / R37 P0-05)",
                    compact_path.display()
                )
            });
                }
                #[allow(clippy::unnecessary_cast)]
                let displaced_id = (disp_st.st_dev as u64, disp_st.st_ino as u64);
                if displaced_id != orig_wal_id {
                    // Concurrent independent writer replaced `wal_c`! Restore it via reverse
                    // exchange ONLY if both paths still hold our exact swapped inodes, propagating
                    // EVERY reverse-exchange and dir-fsync failure loudly (`R37` P0-05)!
                    let mut cur_w_st: libc::stat = unsafe { std::mem::zeroed() };
                    #[allow(clippy::unnecessary_cast)]
                    let can_reverse = unsafe {
                        libc::fstatat(
                            dir_fd.as_raw_fd(),
                            wal_c.as_ptr(),
                            &mut cur_w_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } == 0
                        && (cur_w_st.st_dev as u64, cur_w_st.st_ino as u64) == compact_id;
                    let reverse_note = if can_reverse {
                        match crate::brain::archive::atomic_exchange_in_dir_fd(
                            dir_fd.as_raw_fd(),
                            &compact_c,
                            &wal_c,
                        ) {
                            Ok(()) => String::new(),
                            Err(re) => format!("; AND reverse exchange failed ({re})"),
                        }
                    } else {
                        "; reverse exchange skipped because canonical WAL already moved".to_string()
                    };
                    drop(compact_fd);
                    drop(wal_fd);
                    let sync_note =
                        match crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                            Ok(()) => String::new(),
                            Err(se) => format!("; AND directory fsync failed ({se})"),
                        };
                    bail!(
                        "concurrent replacement of Codex WAL {} detected during compaction exchange (displaced {displaced_id:?} != pinned {orig_wal_id:?}; R36 P0-04 / R37 P0-05){reverse_note}{sync_note}",
                        wal_path.display()
                    );
                }
                // R37 P0-05 / R38 P0-05: Validate BOTH installed `wal_c` (`compact_fd` ==
                // `compacted_sha`) AND displaced `compact_c` (`wal_fd` == `initial_wal.sha256`),
                // sync the parent directory, AND re-verify BOTH pinned participants (including
                // post-exchange `mtime + ctime` AND full SHA-256!) STRICTLY BEFORE unlinking
                // displaced predecessor `compact_c`!
                let installed_post_ex_st =
                    verify_compact_pinned_at(&mut compact_fd, &wal_c, &compact_sealed_st, false)?;
                let displaced_post_ex_st =
                    verify_wal_pinned_at(&mut wal_fd, &compact_c, &orig_wal_st, false)?;
                crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                #[cfg(test)]
                if TEST_CODEX_COMPACT_ABORT_AFTER_EXCHANGE_BEFORE_DISPLACED_UNLINK_ONCE
                    .replace(false)
                {
                    drop(compact_fd);
                    drop(wal_fd);
                    bail!(
                        "simulated crash after compaction exchange and before unlinking displaced predecessor {} (R37 P0-05)",
                        compact_path.display()
                    );
                }
                // Post-sync full + O(1) revalidation of BOTH installed `wal_c` AND displaced
                // `compact_c` strictly before retiring displaced `compact_c` (`R38` P0-05)!
                verify_compact_pinned_at(&mut compact_fd, &wal_c, &installed_post_ex_st, true)?;
                verify_wal_pinned_at(&mut wal_fd, &compact_c, &displaced_post_ex_st, true)?;
                check_compact_identity_at(&compact_fd, &wal_c, &installed_post_ex_st, true)?;
                check_wal_identity_at(&wal_fd, &compact_c, &displaced_post_ex_st, true)?;
                if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), compact_c.as_ptr(), 0) } != 0 {
                    let u_err = std::io::Error::last_os_error();
                    if u_err.raw_os_error() != Some(libc::ENOENT) {
                        drop(compact_fd);
                        drop(wal_fd);
                        return Err(u_err).with_context(|| {
                    format!(
                        "failed unlinking displaced predecessor Codex WAL {} after compaction exchange (R37 P0-05)",
                        compact_path.display()
                    )
                });
                    }
                }
            }
            Err(ex_err) if crate::brain::archive::is_unsupported_rename_err(&ex_err) => {
                #[cfg(test)]
                TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT.set(
                    TEST_CODEX_COMPACT_USED_RENAMEAT_FALLBACK_COUNT
                        .get()
                        .saturating_add(1),
                );
                // R38 P0-05: Run FULL pinned verification on canonical `wal_fd` (catching any
                // same-size edit during staging hash!) AND O(1) timestamp-checked verification on
                // BOTH entries immediately before `renameat`!
                verify_wal_pinned_at(&mut wal_fd, &wal_c, &orig_wal_st, true)?;
                check_compact_identity_at(&compact_fd, &compact_c, &compact_sealed_st, true)?;
                check_wal_identity_at(&wal_fd, &wal_c, &orig_wal_st, true)?;
                if unsafe {
                    libc::renameat(
                        dir_fd.as_raw_fd(),
                        compact_c.as_ptr(),
                        dir_fd.as_raw_fd(),
                        wal_c.as_ptr(),
                    )
                } != 0
                {
                    let rename_err = std::io::Error::last_os_error();
                    drop(compact_fd);
                    drop(wal_fd);
                    return Err(rename_err).with_context(|| {
                format!(
                    "atomic renameat failed installing Codex WAL compaction sibling {} onto {} (canonical WAL intact; R35 P0-02)",
                    compact_path.display(),
                    wal_path.display()
                )
            });
                }
                verify_compact_pinned_at(&mut compact_fd, &wal_c, &compact_sealed_st, false)?;
            }
            Err(ex_err) => {
                drop(compact_fd);
                drop(wal_fd);
                return Err(ex_err).with_context(|| {
            format!(
                "atomic exchange failed installing Codex WAL compaction sibling {} onto {} (canonical WAL intact; R36 P0-04)",
                compact_path.display(),
                wal_path.display()
            )
        });
            }
        }
        drop(compact_fd);
        drop(wal_fd);
        #[cfg(test)]
        if TEST_CODEX_COMPACT_ABORT_AFTER_INSTALL_BEFORE_SYNC_ONCE.replace(false) {
            bail!(
                "simulated crash after installing compacted Codex WAL {} and before directory fsync (R36 P0-04)",
                wal_path.display()
            );
        }
        crate::brain::archive::fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        let reloaded = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
        if !reloaded.sha256.eq_ignore_ascii_case(&compacted_sha) {
            bail!(
                "reloaded compacted Codex WAL {} digest mismatch after atomic install (R35 P0-02)",
                wal_path.display()
            );
        }

        *initial_wal = reloaded;
        Ok(())
    }
}
