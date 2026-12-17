//! Roll back an interrupted import. Each phase owns the decisions for one
//! kind of artifact. Keep this order: persisted rollback evidence can change how
//! the original file operations are interpreted.

use super::*;
use std::cell::RefCell;
use std::collections::HashSet;

/// A fallback must match the same attempt. Only older records lack a paired
/// path. Keep their staging identity, including an explicitly absent identity.
#[derive(PartialEq, Eq, Hash)]
struct Attempt<'a> {
    target: &'a str,
    swap: Option<&'a str>,
    staged: Option<(u64, u64)>,
}

struct FallbackAttempts<'a>(HashSet<Attempt<'a>>);

impl<'a> FallbackAttempts<'a> {
    fn collect(swaps: impl Iterator<Item = &'a TxRollbackSwap>) -> Self {
        Self(
            swaps
                .filter(|s| s.is_fallback_quarantine == Some(true))
                .map(|s| Attempt {
                    target: &s.target_path,
                    swap: s.paired_swap_path.as_deref(),
                    staged: s.staging_dev_ino,
                })
                .collect(),
        )
    }

    fn contains(&self, target: &str, swap: Option<&str>, staged: Option<(u64, u64)>) -> bool {
        self.0.contains(&Attempt {
            target,
            swap,
            staged,
        }) || (swap.is_some()
            && self.0.contains(&Attempt {
                target,
                swap: None,
                staged,
            }))
    }
}

struct RollbackEvidence {
    preserved: BTreeSet<String>,
    displaced: RefCell<VerifiedDisplacedSwaps>,
}

pub(super) fn resume_applying(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    tx_dir: &Path,
    ev_path: &Path,
    ev_repaired_bytes: Option<&[u8]>,
) -> Result<()> {
    validate_and_reconcile_detaches(journal, constant_home, tx_dir, ev_path, ev_repaired_bytes)?;
    let evidence = resolve_prior_swaps(journal, constant_home, tx_dir)?;
    restore_file_operations(journal, constant_home, tx_dir, &evidence)?;
    let changed = remove_created_artifacts(journal, constant_home)?;
    let vault_rolled_back =
        restore_private_state(journal, constant_home, tx_dir, &evidence, changed)?;
    // 6. Reconcile any remaining journaled rollback swaps / quarantine unlinks
    //    created during this or prior interrupted rollback attempts (`R7-P0-01`).
    reconcile_terminal_journal_artifacts(journal, constant_home)?;

    if vault_rolled_back {
        let active_home = RuntimePaths::discover().ok().map(|p| p.constant_home);
        let same_home = active_home
            .as_deref()
            .is_some_and(|ah| fs::canonicalize(ah).ok() == fs::canonicalize(constant_home).ok());
        if same_home {
            let _ = crate::index::sync_index(true);
        } else {
            for suffix in ["index.sqlite", "index.sqlite-wal", "index.sqlite-shm"] {
                let _ = fs::remove_file(constant_home.join(suffix));
            }
        }
    }

    Ok(())
}

fn validate_and_reconcile_detaches(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    tx_dir: &Path,
    ev_path: &Path,
    ev_repaired_bytes: Option<&[u8]>,
) -> Result<()> {
    // R4-P0-01 & R6-P0-01: Explicit schema-version dispatch BEFORE performing ANY reversal!
    // Both `constant-brain-transaction/v1` (Round 2/3) and `constant-brain-transaction/v2`
    // (Round 4/5, which did not record `StateBackupMutated` or overwrite `staging_dev_ino`)
    // lack complete ownership proof — refuse automatic rollback, preserve the entire
    // transaction directory intact, and NEVER mark `ROLLED_BACK`!
    if journal.schema != TRANSACTION_SCHEMA {
        bail!(
            "incomplete legacy transaction {} uses legacy recovery schema `{}` (current `{}`); historical mutation/ownership ordering makes completeness unknowable — refusing automatic rollback and preserving {} for manual reconciliation",
            journal.transfer_id,
            journal.schema,
            TRANSACTION_SCHEMA,
            tx_dir.display()
        );
    }

    // Defense-in-depth guard in case a v3 journal carries unverified legacy records.
    let has_legacy_unverified_creations = journal
        .created_vault_snapshots
        .iter()
        .any(|s| s.legacy_unverified)
        || journal
            .created_skill_links
            .iter()
            .any(|s| s.legacy_unverified);
    let has_legacy_whole_ledger_backup = journal
        .state_backups
        .iter()
        .any(|sb| is_shared_ledger_path(Path::new(&sb.target_path), constant_home));
    let has_legacy_r3_engram_rollback = journal.engram_rollbacks.iter().any(|rb| {
        rb.mutation_id.trim().is_empty() || rb.merge_ts.is_some() || !rb.merged_preimages.is_empty()
    });
    if has_legacy_unverified_creations
        || has_legacy_whole_ledger_backup
        || has_legacy_r3_engram_rollback
    {
        bail!(
            "incomplete transaction {} ({}) contains unverified legacy recovery records (legacy_creations={has_legacy_unverified_creations}, whole_ledger_backup={has_legacy_whole_ledger_backup}, legacy_inline_engrams={has_legacy_r3_engram_rollback}); refusing partial or destructive rollback and preserving {} for manual inspection",
            journal.transfer_id,
            journal.schema,
            tx_dir.display()
        );
    }

    // 0. Parse `journal.cleanup.jsonl` READ-ONLY and validate COMPLETE ownership/direction
    //    metadata BEFORE writing ANY WAL tail repair or mutating a single byte of `tx_dir`
    //    (`R10-03` & Blocker #6)!
    let (mut prior_cleanup_qus, cleanup_repaired_bytes) = parse_cleanup_wal_readonly(tx_dir)?;
    let (_pending_modes_pre, pending_modes_repaired_bytes) =
        parse_pending_modes_wal_readonly(tx_dir)?;
    validate_recovery_record_completeness(journal, &prior_cleanup_qus, tx_dir)?;
    if let Some(repaired) = ev_repaired_bytes {
        write_atomic_file_mode(ev_path, repaired, 0o600, true)?;
    }
    write_repaired_cleanup_wal_if_needed(tx_dir, cleanup_repaired_bytes.as_deref())?;
    write_repaired_pending_modes_wal_if_needed(tx_dir, pending_modes_repaired_bytes.as_deref())?;
    // 0.25 (`R10-01`, `R12` Blocker #4, `R24` §3.4): Run mode-aware hard-link alias
    //      reconciliation (including `prior_cleanup_qus`!) BEFORE generic quarantine
    //      reconciliation so any surviving 2-link frozen (`0400`) preimage alias persists
    //      `pending_modes.jsonl` intent and restores `original_mode` BEFORE the alias
    //      is removed!
    reconcile_all_hardlink_aliases(
        constant_home,
        tx_dir,
        journal,
        &mut prior_cleanup_qus,
        false,
    )?;

    let rm_conflict_tag = format!("{}-rm", journal.transfer_id);
    for qu in &prior_cleanup_qus {
        reconcile_quarantine_unlink_full_with_guard_and_symlink_target(
            Path::new(&qu.target_path),
            Path::new(&qu.quarantine_path),
            qu.expected_dev_ino,
            qu.expected_sha256.as_deref(),
            qu.is_symlink.unwrap_or(false),
            qu.expected_symlink_target_sha256.as_deref(),
            &[rm_conflict_tag.as_str()],
            qu.detach_state,
            qu.detached_dev_ino,
            qu.pre_unlink_guarded && qu.strict_pre_unlink_fenced,
            |phase| {
                record_quarantine_phase_to_cleanup_wal(
                    tx_dir,
                    Path::new(&qu.target_path),
                    Path::new(&qu.quarantine_path),
                    qu.expected_dev_ino,
                    qu.expected_sha256.as_deref(),
                    qu.is_symlink.unwrap_or(false),
                    qu.expected_symlink_target_sha256.as_deref(),
                    phase,
                )
            },
        )?;
    }
    let prior_qus = journal.quarantine_unlinks.clone();
    for qu in &prior_qus {
        reconcile_quarantine_unlink_full_with_guard_and_symlink_target(
            Path::new(&qu.target_path),
            Path::new(&qu.quarantine_path),
            qu.expected_dev_ino,
            qu.expected_sha256.as_deref(),
            qu.is_symlink.unwrap_or(false),
            qu.expected_symlink_target_sha256.as_deref(),
            &[rm_conflict_tag.as_str()],
            qu.detach_state,
            qu.detached_dev_ino,
            qu.pre_unlink_guarded && qu.strict_pre_unlink_fenced,
            |phase| {
                #[cfg(all(test, unix))]
                if matches!(phase, QuarantineDetachPhase::Disposed)
                    && TEST_UNPACK_QUARANTINE_DISPOSED_FAIL_ONCE.replace(false)
                {
                    bail!("injected R35 §6C #3 unpack quarantine Disposed persistence failure");
                }
                record_quarantine_phase_to_journal(
                    journal,
                    constant_home,
                    Path::new(&qu.target_path),
                    Path::new(&qu.quarantine_path),
                    qu.expected_dev_ino,
                    qu.expected_sha256.as_deref(),
                    qu.is_symlink.unwrap_or(false),
                    qu.expected_symlink_target_sha256.as_deref(),
                    phase,
                )
            },
        )?;
    }

    Ok(())
}

fn resolve_prior_swaps(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    tx_dir: &Path,
) -> Result<RollbackEvidence> {
    // 0.5. Reconcile rollback-direction swap/quarantine siblings (`direction == Rollback`)
    //      created by a prior interrupted rollback attempt BEFORE step 1 inspects `ops`
    //      (`R8-P0-01`, `R10-03`):
    //      - If rollback quarantined our `B` and crashed leaving `dest` vacant, restore `B`
    //        non-replacing into `dest` and DO NOT block step 1 / step 5 so backup-`A`
    //        restoration immediately finishes!
    //      - If rollback displaced an unexpected 3rd-party `C`, restore or preserve `C`
    //        and record `rs.target_path` in `preserved_unexpected_dests` so step 1 / step 5
    //        NEVER overwrites `C` with backup `A`!
    let mut preserved_unexpected_dests: BTreeSet<String> = BTreeSet::new();
    let transfer_id_str = journal.transfer_id.clone();
    let prior_rollback_direction_swaps: Vec<TxRollbackSwap> = journal
        .rollback_swaps
        .iter()
        .rev()
        .filter(|rs| {
            rs.direction == Some(SwapDirection::Rollback) && rs.is_rollback_op == Some(true)
        })
        .cloned()
        .collect();
    let verified_displaced_swaps = std::cell::RefCell::new(load_verified_displaced_swaps(tx_dir)?);

    let fallback = FallbackAttempts::collect(prior_rollback_direction_swaps.iter());
    for rs in &prior_rollback_direction_swaps {
        let p = Path::new(&rs.swap_path);
        if !is_journaled_swap_or_quarantine_name(p) {
            continue;
        }
        let target = Path::new(&rs.target_path);
        // R21 §2.5 & R29 P0-A: Conflict alias check MUST precede content-dependent
        // classification AND persist durable disposition inside the primitive!
        if let Some(cur_ino) = stat_dev_ino_no_follow_strict(p)?
            && unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                target,
                p,
                &transfer_id_str,
                cur_ino,
                || {
                    append_and_track_verified_displaced_swap(
                        tx_dir,
                        Some(&verified_displaced_swaps),
                        VerifiedDisplacedSwapRecord {
                            target_path: rs.target_path.clone(),
                            swap_path: rs.swap_path.clone(),
                            staging_dev_ino: rs.staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )
                },
            )?
        {
            continue;
        }
        match classify_swap_artifact(
            p,
            rs.staging_dev_ino,
            &rs.replacement_sha256,
            rs.expected_displaced_sha256.as_deref(),
            rs.expected_displaced_dev_ino,
        )? {
            SwapArtifactKind::Absent => {}
            SwapArtifactKind::OurStaging { dev_ino } => {
                // R28 P0-02 / R29 P0-A: Persist durable disposition STRICTLY BEFORE
                // unlinking unused Step 0.5 staging sibling & update in-memory view!
                append_and_track_verified_displaced_swap(
                    tx_dir,
                    Some(&verified_displaced_swaps),
                    VerifiedDisplacedSwapRecord {
                        target_path: rs.target_path.clone(),
                        swap_path: rs.swap_path.clone(),
                        staging_dev_ino: rs.staging_dev_ino.or(Some(dev_ino)),
                        observed_displaced_dev_ino: None,
                        preimage_verified: false,
                    },
                )?;
                let removed = unlink_owned_with_journal_wal(
                    journal,
                    constant_home,
                    p,
                    dev_ino,
                    Some(&rs.replacement_sha256),
                )?;
                ensure_owned_alias_removed(
                    removed,
                    p,
                    Some(target),
                    dev_ino,
                    Some(&rs.replacement_sha256),
                )?;
            }
            SwapArtifactKind::ExpectedPreimage { dev_ino } => {
                // R20 Blocker #5 & R29 P0-A: Reconcile interrupted conflict publication
                // FIRST BEFORE checking whether `target` is vacant!
                if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    target,
                    p,
                    &transfer_id_str,
                    dev_ino,
                    || {
                        append_and_track_verified_displaced_swap(
                            tx_dir,
                            Some(&verified_displaced_swaps),
                            VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    continue;
                }
                // `p` holds our transaction-owned `B` displaced by a prior rollback attempt.
                if symlink_metadata_opt_strict(target)?.is_none() {
                    // Rollback crashed after quarantining `B` leaving `dest` vacant!
                    // Restore `B` into vacant `dest` with explicit known `expected_swap_sha`
                    // (enabling 2-pass confirmation hashing — `R29` P1-A!) and record
                    // durable disposition right before moving `p` -> `target`!
                    let outcome = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                        target,
                        p,
                        rs.staging_dev_ino,
                        &rs.replacement_sha256,
                        dev_ino,
                        rs.expected_displaced_sha256.as_deref(),
                        None,
                        &transfer_id_str,
                        |rm_path, exp_id, phase| {
                            record_quarantine_phase_to_journal(
                                journal,
                                constant_home,
                                target,
                                rm_path,
                                exp_id,
                                Some(&rs.replacement_sha256),
                                false,
                                None,
                                phase,
                            )
                        },
                        || {
                            append_and_track_verified_displaced_swap(
                                tx_dir,
                                Some(&verified_displaced_swaps),
                                VerifiedDisplacedSwapRecord {
                                    target_path: target.display().to_string(),
                                    swap_path: p.display().to_string(),
                                    staging_dev_ino: rs.staging_dev_ino,
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?;
                    if outcome == SwapBackOutcome::PreservedConflict {
                        verify_dest_drifted_after_swap_conflict(
                            target,
                            rs.staging_dev_ino,
                            &rs.replacement_sha256,
                        )?;
                    }
                } else {
                    // R27 §3.1 / R29 P0-A: `dest` is already occupied (backup `A` was
                    // installed or a newer writer replaced it) and `p` holds verified
                    // displaced `B`! Persist durable exchange disposition STRICTLY
                    // BEFORE unlinking `B` & update in-memory view!
                    append_and_track_verified_displaced_swap(
                        tx_dir,
                        Some(&verified_displaced_swaps),
                        VerifiedDisplacedSwapRecord {
                            target_path: target.display().to_string(),
                            swap_path: p.display().to_string(),
                            staging_dev_ino: rs.staging_dev_ino,
                            observed_displaced_dev_ino: None,
                            preimage_verified: false,
                        },
                    )?;
                    let removed = unlink_owned_with_journal_wal(
                        journal,
                        constant_home,
                        p,
                        dev_ino,
                        rs.expected_displaced_sha256.as_deref(),
                    )?;
                    ensure_owned_alias_removed(
                        removed,
                        p,
                        Some(target),
                        dev_ino,
                        rs.expected_displaced_sha256.as_deref(),
                    )?;
                }
            }
            SwapArtifactKind::UnexpectedDisplaced { dev_ino } => {
                if unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    target,
                    p,
                    &transfer_id_str,
                    dev_ino,
                    || {
                        append_and_track_verified_displaced_swap(
                            tx_dir,
                            Some(&verified_displaced_swaps),
                            VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    continue;
                }
                if !unlink_same_inode_private_alias_if_nlink2_with_disposition(
                    p,
                    target,
                    Some(dev_ino),
                    || {
                        append_and_track_verified_displaced_swap(
                            tx_dir,
                            Some(&verified_displaced_swaps),
                            VerifiedDisplacedSwapRecord {
                                target_path: rs.target_path.clone(),
                                swap_path: rs.swap_path.clone(),
                                staging_dev_ino: rs.staging_dev_ino,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )? {
                    refuse_if_alias_still_shares_dest_inode(p, target)?;
                    let target_meta = symlink_metadata_opt_strict(target)?;
                    let dest_is_our_backup = if target_meta
                        .as_ref()
                        .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
                    {
                        let (cur_sha, cur_stat) =
                            stat_and_hash_regular_file_no_follow(target, MAX_DRY_MASTER_BYTES)?;
                        let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                        cur_sha.eq_ignore_ascii_case(&rs.replacement_sha256)
                            && rs.staging_dev_ino.is_none_or(|e| cur_dev_ino == Some(e))
                    } else {
                        false
                    };
                    let is_rb_non_exchange_structural = rs.is_fallback_quarantine == Some(true)
                        || fallback.contains(
                            &rs.target_path,
                            Some(&rs.swap_path),
                            rs.staging_dev_ino,
                        );
                    let rb_unexpected_disp = verified_displaced_swaps
                        .borrow()
                        .classify_unexpected_occupant(
                            &rs.target_path,
                            &rs.swap_path,
                            rs.staging_dev_ino,
                            rs.expected_displaced_dev_ino,
                            dev_ino,
                        );
                    if !is_rb_non_exchange_structural && dest_is_our_backup {
                        match rb_unexpected_disp {
                            SwapUnexpectedDisposition::AffirmativelyObserved => {
                                let outcome =
                                        swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
                                            target,
                                            p,
                                            rs.staging_dev_ino,
                                            &rs.replacement_sha256,
                                            dev_ino,
                                            None,
                                            &transfer_id_str,
                                            |rm_path, exp_id, phase| {
                                                record_quarantine_phase_to_journal(
                                                    journal,
                                                    constant_home,
                                                    target,
                                                    rm_path,
                                                    exp_id,
                                                    Some(&rs.replacement_sha256),
                                                    false,
                                                    None,
                                                    phase,
                                                )
                                            },
                                            || {
                                                append_and_track_verified_displaced_swap(
                                                    tx_dir,
                                                    Some(&verified_displaced_swaps),
                                                    VerifiedDisplacedSwapRecord {
                                                        target_path: target
                                                            .display()
                                                            .to_string(),
                                                        swap_path: p.display().to_string(),
                                                        staging_dev_ino: rs.staging_dev_ino,
                                                        observed_displaced_dev_ino: None,
preimage_verified: false,
                                                    },
                                                )
                                            },
                                        )?;
                                if outcome == SwapBackOutcome::PreservedConflict {
                                    verify_dest_drifted_after_swap_conflict(
                                        target,
                                        rs.staging_dev_ino,
                                        &rs.replacement_sha256,
                                    )?;
                                }
                            }
                            SwapUnexpectedDisposition::Contradicted => {
                                let _ = preserve_unexpected_displaced_noreplace_with_disposition(
                                    target,
                                    p,
                                    &transfer_id_str,
                                    Some(dev_ino),
                                    || {
                                        append_and_track_verified_displaced_swap(
                                            tx_dir,
                                            Some(&verified_displaced_swaps),
                                            VerifiedDisplacedSwapRecord {
                                                target_path: rs.target_path.clone(),
                                                swap_path: rs.swap_path.clone(),
                                                staging_dev_ino: rs.staging_dev_ino,
                                                observed_displaced_dev_ino: None,
                                                preimage_verified: false,
                                            },
                                        )
                                    },
                                )?;
                            }
                            SwapUnexpectedDisposition::Unobserved => {
                                bail!(
                                    "unobserved rollback exchange swap sibling {} holds unexpected occupant {:?} while destination {} holds restored backup without durable post-exchange observation; refusing unverified promotion and preserving destination, swap sibling, backup, and Applying journal (R33 P0-01)",
                                    p.display(),
                                    dev_ino,
                                    target.display()
                                );
                            }
                        }
                    } else {
                        let _ = preserve_unexpected_displaced_noreplace_with_disposition(
                            target,
                            p,
                            &transfer_id_str,
                            Some(dev_ino),
                            || {
                                append_and_track_verified_displaced_swap(
                                    tx_dir,
                                    Some(&verified_displaced_swaps),
                                    VerifiedDisplacedSwapRecord {
                                        target_path: rs.target_path.clone(),
                                        swap_path: rs.swap_path.clone(),
                                        staging_dev_ino: rs.staging_dev_ino,
                                        observed_displaced_dev_ino: None,
                                        preimage_verified: false,
                                    },
                                )
                            },
                        )?;
                    }
                }
                // R14 Blocker #4 & R27 §3.3: Single-observation verified live-file
                // check — ONLY add `target` to `preserved_unexpected_dests` when
                // `target` is a PRESENT verified regular file differing from every
                // transaction-owned publication (never absent, non-regular, or `B`!).
                if dest_has_verified_independent_live_file(journal, target)? {
                    preserved_unexpected_dests.insert(rs.target_path.clone());
                }
            }
        }
    }

    Ok(RollbackEvidence {
        preserved: preserved_unexpected_dests,
        displaced: verified_displaced_swaps,
    })
}

fn restore_file_operations(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    tx_dir: &Path,
    evidence: &RollbackEvidence,
) -> Result<()> {
    let RollbackEvidence {
        preserved: preserved_unexpected_dests,
        displaced: verified_displaced_swaps,
    } = evidence;
    // 1. Roll back file ops in reverse order with ownership-aware displaced-object
    //    reconciliation (`R7-P0-01`, `R8-P0-01`, `R8-P0-02`, `P0-03`, `P0-08`):
    //    - Reconcile `op.swap_path` (and any forward fallback `.quarantine-*`) BEFORE
    //      backup-A restore so an unexpected 3rd-party displaced object `C` is restored
    //      back to `dest` (or preserved non-replacing) and NEVER deleted or overwritten!
    let ops_rev: Vec<TxFileOp> = journal.ops.iter().rev().cloned().collect();
    let initial_rswaps: Vec<TxRollbackSwap> = journal.rollback_swaps.clone();

    let fallback = FallbackAttempts::collect(initial_rswaps.iter().filter(|rs| {
        rs.direction == Some(SwapDirection::Forward) && rs.is_rollback_op == Some(false)
    }));
    for op in &ops_rev {
        if preserved_unexpected_dests.contains(&op.dest_path) {
            continue;
        }
        let dest = PathBuf::from(&op.dest_path);
        let dest_meta = symlink_metadata_opt_strict(&dest)?;
        let dest_exists = dest_meta.is_some();
        let dest_probe = if dest_meta
            .as_ref()
            .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            // R26 §3.5: Use stable pathname-reverified hashing so a stale open-FD
            // observation of `A` after `A` disappeared/changed can NEVER satisfy
            // `check_digest_only_in_progress_rollback_guard` and retire backup `A`!
            let (cur_sha, cur_stat) =
                stat_and_hash_regular_file_stable_no_follow(&dest, MAX_DRY_MASTER_BYTES)?;
            let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
            #[cfg(unix)]
            let owns_dest = cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                && op
                    .staging_dev_ino
                    .is_some_and(|exp_id| cur_dev_ino == Some(exp_id));
            #[cfg(not(unix))]
            let owns_dest = cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                && if let Some(exp_id) = op.staging_dev_ino {
                    cur_dev_ino == Some(exp_id)
                } else {
                    op.completed
                };
            Some((cur_sha, cur_stat, owns_dest))
        } else {
            None
        };
        let dest_is_ours = dest_probe.as_ref().is_some_and(|(_, _, owns)| *owns);

        // R31 P0-A: Detect contradictory positive transaction ownership on refused
        // backup-backed operations STRICTLY BEFORE any destination-changing sibling
        // swap reconciliation so Step 1 can NEVER install an unrelated swap occupant
        // over `dest`, unlink transaction-owned `B`, and let Step 6b retire backup `A`!
        if op.refused && !op.create_only && op.backup_path.is_some() {
            let matches_preimage = dest_probe.as_ref().is_some_and(|(cur_sha, _, _)| {
                op.expected_preimage_sha256
                    .as_deref()
                    .is_some_and(|exp| cur_sha.eq_ignore_ascii_case(exp))
            });
            if dest_is_ours && !matches_preimage {
                bail!(
                    "refused backup-backed op {} destination {} still holds positive transaction-owned mutation; refusing swap reconciliation and preserving backup, destination, and swap sibling in transaction {} (R30 P0-A)",
                    op.op_index,
                    dest.display(),
                    journal.transfer_id
                );
            }
        }

        let mut handled_by_swap_reconcile = false;

        let op_used_forward_fallback =
            fallback.contains(&op.dest_path, op.swap_path.as_deref(), op.staging_dev_ino);
        if let Some(ref sp) = op.swap_path
            && reconcile_swap_sibling_during_rollback(
                journal,
                constant_home,
                &dest,
                Path::new(sp),
                op.staging_dev_ino,
                &op.proposed_native_sha256,
                op.expected_preimage_sha256.as_deref(),
                op.expected_preimage_dev_ino,
                op.original_mode,
                dest_is_ours && !op.refused,
                dest_exists,
                !op.completed && !op.refused,
                !op.completed
                    && !op.refused
                    && !op_used_forward_fallback
                    && !verified_displaced_swaps.borrow().matches(
                        &op.dest_path,
                        sp,
                        op.staging_dev_ino,
                    ),
                Some(verified_displaced_swaps),
            )?
        {
            handled_by_swap_reconcile = true;
        }
        // Also reconcile any forward unsupported-FS fallback `.quarantine-*` for this
        // `dest` (`direction == Forward`) before considering backup-`A` restore!
        for rs in initial_rswaps.iter().filter(|rs| {
            rs.is_fallback_quarantine == Some(true)
                && rs.direction == Some(SwapDirection::Forward)
                && rs.is_rollback_op == Some(false)
                && rs.target_path == op.dest_path
        }) {
            let dest_exists_now = symlink_metadata_opt_strict(&dest)?.is_some();
            if reconcile_swap_sibling_during_rollback(
                journal,
                constant_home,
                &dest,
                Path::new(&rs.swap_path),
                rs.staging_dev_ino,
                &rs.replacement_sha256,
                rs.expected_displaced_sha256.as_deref(),
                rs.expected_displaced_dev_ino,
                op.original_mode,
                dest_is_ours && !handled_by_swap_reconcile && !op.refused,
                dest_exists_now,
                !op.refused,
                false,
                Some(verified_displaced_swaps),
            )? {
                handled_by_swap_reconcile = true;
            }
        }

        if handled_by_swap_reconcile || op.refused || (!op.completed && !op.in_progress) {
            continue;
        }
        // R25 §3.3: Enforce the interrupted digest-only rollback guard BEFORE gating
        // on `cur_sha == proposed_native_sha256` so ANY uncertain destination (B, C,
        // non-regular, or absent) after an interrupted digest-only replacement preserves
        // backup `A` and keeps recovery unresolved!
        check_digest_only_in_progress_rollback_guard(
            op,
            dest_exists,
            dest_probe.as_ref().map(|(sha, _, _)| sha.as_str()),
            &journal.transfer_id,
        )?;
        // R26 §3.2 / R28 P0-04: NEVER discard preimage backup `A` and mark `ROLLED_BACK`
        // while a replacement destination is ABSENT or NON-REGULAR (directory/symlink/FIFO)!
        if !op.create_only && op.backup_path.is_some() {
            match symlink_metadata_opt_strict(&dest)? {
                None => bail!(
                    "rollback destination {} is absent while replacement op {} retains preimage backup; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R26 §3.2 / R28 P0-04)",
                    dest.display(),
                    op.op_index,
                    journal.transfer_id
                ),
                Some(m) if m.file_type().is_symlink() || !m.is_file() => bail!(
                    "rollback destination {} is non-regular while replacement op {} retains preimage backup; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R28 P0-04)",
                    dest.display(),
                    op.op_index,
                    journal.transfer_id
                ),
                Some(_) => {}
            }
        }
        if let Some((cur_sha, cur_stat, owns_dest)) = dest_probe
            && cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
        {
            if op.create_only {
                if let Some(exp_id) = op.staging_dev_ino {
                    let removed = unlink_owned_with_journal_wal(
                        journal,
                        constant_home,
                        &dest,
                        exp_id,
                        Some(&op.proposed_native_sha256),
                    )
                    .with_context(|| format!("rollback failed removing {}", dest.display()))?;
                    // R10-01: Never reach ROLLED_BACK if an unchanged transaction-owned
                    // native file is still sitting on disk!
                    if !removed
                        && symlink_metadata_opt_strict(&dest)?.is_some()
                        && stat_dev_ino_no_follow_strict(&dest)? == Some(exp_id)
                        && stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES)
                            .with_context(|| {
                                format!("rollback failed re-verifying {}", dest.display())
                            })?
                            .0
                            .eq_ignore_ascii_case(&op.proposed_native_sha256)
                    {
                        bail!(
                            "rollback could not remove unchanged transaction-owned native file {} (refusing to mark ROLLED_BACK)",
                            dest.display()
                        );
                    }
                } else if op.completed {
                    let removed = unlink_in_dir_fd(&dest)
                        .with_context(|| format!("rollback failed removing {}", dest.display()))?;
                    if !removed
                        && symlink_metadata_opt_strict(&dest)?.is_some()
                        && stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES)
                            .with_context(|| {
                                format!("rollback failed re-verifying {}", dest.display())
                            })?
                            .0
                            .eq_ignore_ascii_case(&op.proposed_native_sha256)
                    {
                        bail!(
                            "rollback could not remove unchanged transaction-owned native file {} (refusing to mark ROLLED_BACK)",
                            dest.display()
                        );
                    }
                }
            } else if owns_dest {
                let Some(ref bpath) = op.backup_path else {
                    bail!(
                        "rollback cannot restore owned replacement {} without a recorded backup_path or surviving swap artifact; refusing to mark ROLLED_BACK (R14 Blocker #6)",
                        dest.display()
                    );
                };
                let backup_bytes =
                    read_regular_bounded_no_follow(Path::new(bpath), 64 * 1024 * 1024)?;
                let bak_sha = sha256::hex_bytes(&backup_bytes);
                let expected = op
                .expected_preimage_sha256
                .as_deref()
                .filter(|s| is_hex_sha256(s))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "rollback backup for {} lacks a valid 64-hex expected_preimage_sha256; refusing unverified reinstall (R15 Blocker #4)",
                        dest.display()
                    )
                })?;
                if !bak_sha.eq_ignore_ascii_case(expected) {
                    bail!(
                        "rollback backup integrity mismatch for {}: expected {}, got {}",
                        dest.display(),
                        expected,
                        bak_sha
                    );
                }
                #[cfg(unix)]
            let restore_mode = op.original_mode.ok_or_else(|| {
                anyhow::anyhow!(
                    "rollback backup for {} lacks recorded Unix original_mode; refusing permission-guessing restore (R15 Blocker #4)",
                    dest.display()
                )
            })? & 0o777;
                #[cfg(not(unix))]
                let restore_mode = op.original_mode.unwrap_or(0o600) & 0o777;
                let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                #[cfg(all(test, unix))]
                TEST_STEP1_BEFORE_BACKUP_REPLACE_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb();
                    }
                });
                // Conditional restore journaling rollback swap artifact BEFORE swap (`R7-P0-01`, `R8-P0-01`, `P0-08`, `R10-03`, Blocker #3, `R26` §3.1, `R29` P1-F)!
                let mut originating_swap_path: Option<String> = None;
                let rep_res = replace_atomic_checked_preimage_mode_with_full_wal(
                    &dest,
                    &backup_bytes,
                    restore_mode,
                    cur_stat,
                    Some(&cur_sha),
                    |staging_id, sp| {
                        if let Some(sp) = sp {
                            let is_q = is_fallback_quarantine_sibling_name(&sp);
                            let sp_str = sp.display().to_string();
                            let paired_swap_path = if is_q {
                                originating_swap_path.clone()
                            } else {
                                originating_swap_path = Some(sp_str.clone());
                                None
                            };
                            journal.append_event(
                                constant_home,
                                TxJournalEvent::RollbackSwapRecorded(TxRollbackSwap {
                                    target_path: dest.display().to_string(),
                                    swap_path: sp_str,
                                    staging_dev_ino: staging_id,
                                    replacement_sha256: bak_sha.clone(),
                                    expected_displaced_sha256: Some(cur_sha.clone()),
                                    expected_displaced_dev_ino: cur_dev_ino,
                                    is_fallback_quarantine: Some(is_q),
                                    direction: Some(SwapDirection::Rollback),
                                    is_rollback_op: Some(true),
                                    paired_swap_path,
                                }),
                            )?;
                        }
                        Ok(())
                    },
                    |staging_id, sp, obs_id| {
                        append_and_track_verified_displaced_swap(
                            tx_dir,
                            Some(verified_displaced_swaps),
                            VerifiedDisplacedSwapRecord {
                                target_path: dest.display().to_string(),
                                swap_path: sp.display().to_string(),
                                staging_dev_ino: staging_id,
                                observed_displaced_dev_ino: Some(obs_id),
                                preimage_verified: true,
                            },
                        )
                    },
                    |staging_id, sp| {
                        append_and_track_verified_displaced_swap(
                            tx_dir,
                            Some(verified_displaced_swaps),
                            VerifiedDisplacedSwapRecord {
                                target_path: dest.display().to_string(),
                                swap_path: sp.display().to_string(),
                                staging_dev_ino: staging_id,
                                observed_displaced_dev_ino: None,
                                preimage_verified: false,
                            },
                        )
                    },
                )
                .with_context(|| format!("rollback failed restoring {}", dest.display()))?;
                if rep_res == CheckedReplaceResult::PreimageDrifted {
                    // R27 §3.3: Late disappearance (or non-regular replacement!) during
                    // backup restoration returns `PreimageDrifted` on `ENOENT`. ONLY
                    // accept `PreimageDrifted` when `dest` is affirmatively verified as
                    // a PRESENT regular file differing from our proposed `B`; otherwise
                    // fail closed preserving backup `A`!
                    match symlink_metadata_opt_strict(&dest)? {
                        None => bail!(
                            "rollback replace of {} returned PreimageDrifted and destination is now absent; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                            dest.display(),
                            journal.transfer_id
                        ),
                        Some(m) if m.file_type().is_symlink() || !m.is_file() => bail!(
                            "rollback replace of {} returned PreimageDrifted and destination is non-regular; preserving backup A and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                            dest.display(),
                            journal.transfer_id
                        ),
                        Some(_) => {
                            let (after_sha, after_stat) =
                                stat_and_hash_regular_file_stable_no_follow(
                                    &dest,
                                    MAX_DRY_MASTER_BYTES,
                                )
                                .with_context(|| {
                                    format!("rollback failed re-verifying {}", dest.display())
                                })?;
                            let after_dev_ino = after_stat.map(|(d, i, _, _, _)| (d, i));
                            if after_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
                                && op
                                    .staging_dev_ino
                                    .is_none_or(|exp| after_dev_ino == Some(exp))
                            {
                                bail!(
                                    "rollback replace of {} returned PreimageDrifted while unchanged transaction-owned content remains installed (refusing to mark ROLLED_BACK)",
                                    dest.display()
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn remove_created_artifacts(
    journal: &mut TransactionJournal,
    constant_home: &Path,
) -> Result<bool> {
    // 2. Remove freshly created skill symlinks ONLY when ownership is proven
    //    (using WAL-journaled quarantine-rename unlink inside the verified parent
    //    `dir_fd` when `staging_dev_ino` is known — closing P0-08 & R7-P0-01!).
    let skill_links_rev: Vec<TxCreatedSkillLink> =
        journal.created_skill_links.iter().rev().cloned().collect();
    for sl in &skill_links_rev {
        let p = Path::new(&sl.path);
        if let Some(meta) = symlink_metadata_opt_strict(p)?
            && meta.file_type().is_symlink()
            && fs::read_link(p)
                .with_context(|| format!("rollback failed reading skill symlink {}", p.display()))?
                == Path::new(&sl.expected_target)
        {
            if let Some(exp_id) = sl.staging_dev_ino {
                let target_sha = sha256::hex_bytes(sl.expected_target.as_bytes());
                unlink_symlink_owned_with_journal_wal(
                    journal,
                    constant_home,
                    p,
                    exp_id,
                    &target_sha,
                )
                .with_context(|| {
                    format!("rollback failed removing skill symlink {}", p.display())
                })?;
            } else if sl.published {
                unlink_in_dir_fd(p).with_context(|| {
                    format!("rollback failed removing skill symlink {}", p.display())
                })?;
            }
        }
    }

    // 3. Remove freshly created vault snapshots strictly inside `constant_home/snapshots/`
    //    ONLY when ownership is proven AND on-disk SHA-256 matches `expected_sha256`.
    //    Fail loudly (`R9-02`) if verification errors OR an unchanged transaction-owned
    //    volume fails removal so it can NEVER survive a supposedly `ROLLED_BACK` tx!
    let snaps_canon = fs::canonicalize(constant_home.join("snapshots")).ok();
    let mut vault_rolled_back = false;
    let snaps_rev: Vec<TxCreatedSnapshot> = journal
        .created_vault_snapshots
        .iter()
        .rev()
        .cloned()
        .collect();
    for snap in &snaps_rev {
        let p = Path::new(&snap.path);
        let meta = match fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("rollback failed stating vault snapshot {}", p.display())
                });
            }
            Ok(m) => m,
        };
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to roll back symlinked vault snapshot {}",
                p.display()
            );
        }
        if !meta.is_file() {
            continue;
        }
        let Some(ref sc) = snaps_canon else {
            bail!(
                "cannot verify vault containment for rollback snapshot {}",
                p.display()
            );
        };
        let pc = fs::canonicalize(p).with_context(|| {
            format!(
                "rollback failed canonicalizing vault snapshot {}",
                p.display()
            )
        })?;
        if !pc.starts_with(sc) {
            bail!(
                "refusing to roll back vault snapshot outside snapshots root: {}",
                p.display()
            );
        }
        if let Some(exp_id) = snap.staging_dev_ino {
            let removed = unlink_owned_with_journal_wal(
                journal,
                constant_home,
                p,
                exp_id,
                Some(&snap.expected_sha256),
            )
            .with_context(|| format!("rollback failed removing vault snapshot {}", p.display()))?;
            if removed {
                vault_rolled_back = true;
            } else if symlink_metadata_opt_strict(p)?.is_some()
                && stat_dev_ino_no_follow_strict(p)? == Some(exp_id)
                && hash_regular_file_no_follow(p)
                    .with_context(|| {
                        format!(
                            "rollback failed re-verifying vault snapshot {}",
                            p.display()
                        )
                    })?
                    .0
                    .eq_ignore_ascii_case(&snap.expected_sha256)
            {
                bail!(
                    "rollback could not remove unchanged transaction-owned vault snapshot {} (refusing to mark ROLLED_BACK)",
                    p.display()
                );
            }
        } else if snap.published {
            let (actual_sha, _) = hash_regular_file_no_follow(p).with_context(|| {
                format!("rollback failed hashing vault snapshot {}", p.display())
            })?;
            if actual_sha.eq_ignore_ascii_case(&snap.expected_sha256) {
                let removed = unlink_in_dir_fd(p).with_context(|| {
                    format!("rollback failed removing vault snapshot {}", p.display())
                })?;
                if removed {
                    vault_rolled_back = true;
                } else if symlink_metadata_opt_strict(p)?.is_some()
                    && hash_regular_file_no_follow(p)
                        .with_context(|| {
                            format!(
                                "rollback failed re-verifying vault snapshot {}",
                                p.display()
                            )
                        })?
                        .0
                        .eq_ignore_ascii_case(&snap.expected_sha256)
                {
                    bail!(
                        "rollback could not remove unchanged transaction-owned vault snapshot {} (refusing to mark ROLLED_BACK)",
                        p.display()
                    );
                }
            }
        }
    }

    // 4. Surgical shared-ledger rollbacks under their own normal locks so concurrent
    //    commits from `record` / `purge` / `engrams` NEVER disappear (P0-07)!
    if !journal.added_trail_event_ids.is_empty()
        && trail::rollback_imported_event_ids(constant_home, &journal.added_trail_event_ids)? > 0
    {
        vault_rolled_back = true;
    }
    for rb in journal.engram_rollbacks.iter().rev() {
        let preimages: Vec<Engram> = match (&rb.preimages_path, &rb.preimages_sha256) {
            (Some(pp), Some(expected_sha)) => {
                let raw_pre =
                    read_regular_bounded_no_follow(Path::new(pp), MAX_JOURNAL_BYTES as u64)?;
                let got = sha256::hex_bytes(&raw_pre);
                if got != *expected_sha {
                    bail!(
                        "engram rollback preimage file corrupted ({pp}): expected {expected_sha}, got {got}"
                    );
                }
                serde_json::from_slice(&raw_pre)
                    .with_context(|| format!("invalid engram preimage JSON at {pp}"))?
            }
            _ => Vec::new(),
        };
        if engram::rollback_portable_engrams(
            constant_home,
            &rb.inserted_ids,
            &preimages,
            &rb.mutation_id,
        )? > 0
        {
            vault_rolled_back = true;
        }
    }
    if !journal.added_tombstone_event_ids.is_empty()
        && rollback_tombstone_event_ids(constant_home, &journal.added_tombstone_event_ids)? > 0
    {
        vault_rolled_back = true;
    }

    Ok(vault_rolled_back)
}

fn restore_private_state(
    journal: &mut TransactionJournal,
    constant_home: &Path,
    tx_dir: &Path,
    evidence: &RollbackEvidence,
    mut vault_rolled_back: bool,
) -> Result<bool> {
    let RollbackEvidence {
        preserved: preserved_unexpected_dests,
        displaced: verified_displaced_swaps,
    } = evidence;
    // 5. Restore (or remove if freshly created) Brain-exclusive state files ONLY
    //    after verifying containment under `constant_home`, non-symlink target, and
    //    ownership when recorded (`written_sha256` / `staging_dev_ino` — P0-02/P0-06).
    let const_canon = fs::canonicalize(constant_home).ok();
    let state_backups_rev: Vec<TxStateBackup> =
        journal.state_backups.iter().rev().cloned().collect();
    for sb in &state_backups_rev {
        if preserved_unexpected_dests.contains(&sb.target_path) {
            continue;
        }
        let target = Path::new(&sb.target_path);
        if is_shared_ledger_path(target, constant_home) {
            continue;
        }
        let target_meta_opt = symlink_metadata_opt_strict(target)?;
        if target_meta_opt
            .as_ref()
            .is_some_and(|m| m.file_type().is_symlink())
        {
            bail!(
                "refusing to roll back symlinked state file {}",
                target.display()
            );
        }
        if let Some(ref cc) = const_canon
            && let Some(parent) = target.parent()
            && let Ok(pc) = fs::canonicalize(parent)
            && !pc.starts_with(cc)
        {
            bail!(
                "refusing to roll back state file outside constant_home: {}",
                target.display()
            );
        }
        let mut owned_versions: Vec<TxStateVersion> = sb.published_versions.clone();
        if let Some(ref wsha) = sb.written_sha256 {
            let v = TxStateVersion {
                written_sha256: wsha.clone(),
                staging_dev_ino: sb.staging_dev_ino,
            };
            if !owned_versions.contains(&v) {
                owned_versions.push(v);
            }
        }
        let live_owned_state = if target_meta_opt
            .as_ref()
            .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
            && !owned_versions.is_empty()
        {
            let (cur_sha, cur_stat) =
                stat_and_hash_regular_file_stable_no_follow(target, MAX_DRY_MASTER_BYTES)?;
            let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
            let matched_ver = owned_versions.iter().find(|v| {
                #[cfg(unix)]
                {
                    v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                        && v.staging_dev_ino
                            .is_some_and(|exp| cur_dev_ino == Some(exp))
                }
                #[cfg(not(unix))]
                {
                    v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                        && (v.staging_dev_ino.is_none() || v.staging_dev_ino == cur_dev_ino)
                }
            });
            matched_ver.map(|v| (cur_sha, cur_stat, v.staging_dev_ino))
        } else {
            None
        };
        let deleted_and_absent = sb.deleted && target_meta_opt.is_none();
        match sb.backup_path {
            Some(ref bpath) => {
                let bbytes =
                    read_regular_bounded_no_follow(Path::new(bpath), MAX_JOURNAL_BYTES as u64)?;
                let bbytes_sha = sha256::hex_bytes(&bbytes);
                let exp = sb
                .backup_sha256
                .as_deref()
                .filter(|s| is_hex_sha256(s))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "rollback state backup for {} lacks valid 64-hex backup_sha256; refusing unverified reinstall (R15 Blocker #4)",
                        target.display()
                    )
                })?;
                if !bbytes_sha.eq_ignore_ascii_case(exp) {
                    bail!(
                        "rollback state backup corrupted for {}: expected {}, got {}",
                        target.display(),
                        exp,
                        bbytes_sha
                    );
                }
                if deleted_and_absent {
                    #[cfg(all(test, unix))]
                    TEST_STEP5_BEFORE_NO_REPLACE_RESTORE_HOOK.with(|cell| {
                        if let Some(cb) = cell.borrow_mut().as_mut() {
                            cb();
                        }
                    });
                    // R14 Blocker #5 & R28 P0-05: Journal the private staging `.tmp-*`
                    // pathname BEFORE `linkat(tmp -> target)` AND explicitly verify the
                    // `Option` returned by `publish_atomic_no_replace_with_owner_and_staging_wal`!
                    // If `target` became occupied (e.g., symlink/directory/competing file)
                    // between the absence probe and publication, NEVER discard the backup!
                    let published = publish_atomic_no_replace_with_owner_and_staging_wal(
                        target,
                        &bbytes,
                        0o600,
                        |staging_id, staging_path| {
                            if let Some(sp) = staging_path {
                                journal.append_event(
                                    constant_home,
                                    TxJournalEvent::RollbackSwapRecorded(TxRollbackSwap {
                                        target_path: target.display().to_string(),
                                        swap_path: sp.display().to_string(),
                                        staging_dev_ino: staging_id,
                                        replacement_sha256: bbytes_sha.clone(),
                                        expected_displaced_sha256: Some(bbytes_sha.clone()),
                                        expected_displaced_dev_ino: staging_id,
                                        is_fallback_quarantine: Some(false),
                                        direction: Some(SwapDirection::Rollback),
                                        is_rollback_op: Some(true),
                                        paired_swap_path: None,
                                    }),
                                )?;
                            }
                            Ok(())
                        },
                    )?;
                    if published.is_some() {
                        vault_rolled_back = true;
                    } else {
                        match symlink_metadata_opt_strict(target)? {
                            Some(m) if !m.file_type().is_symlink() && m.is_file() => {
                                let (after_sha, after_stat) =
                                    stat_and_hash_regular_file_stable_no_follow(
                                        target,
                                        MAX_DRY_MASTER_BYTES,
                                    )?;
                                let after_dev_ino = after_stat.map(|(d, i, _, _, _)| (d, i));
                                let still_owned = owned_versions.iter().any(|v| {
                                    v.written_sha256.eq_ignore_ascii_case(&after_sha)
                                        && v.staging_dev_ino
                                            .is_none_or(|exp| after_dev_ino == Some(exp))
                                });
                                if after_sha.eq_ignore_ascii_case(&bbytes_sha) {
                                    vault_rolled_back = true;
                                } else if still_owned {
                                    bail!(
                                        "rollback no-replace restore of state file {} raced with transaction-owned publication; preserving backup in transaction {} (R28 P0-05)",
                                        target.display(),
                                        journal.transfer_id
                                    );
                                }
                            }
                            _ => bail!(
                                "rollback no-replace restore of state file {} failed because target became occupied by non-regular entry or disappeared; preserving backup in transaction {} (R28 P0-05)",
                                target.display(),
                                journal.transfer_id
                            ),
                        }
                    }
                } else if let Some((cur_sha, cur_stat, _)) = live_owned_state {
                    if sb
                        .backup_sha256
                        .as_deref()
                        .is_some_and(|exp| exp.eq_ignore_ascii_case(&cur_sha))
                    {
                        continue;
                    }
                    let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
                    let mut originating_swap_path: Option<String> = None;
                    let res = replace_atomic_checked_preimage_mode_with_full_wal(
                        target,
                        &bbytes,
                        0o600,
                        cur_stat,
                        Some(&cur_sha),
                        |staging_id, sp| {
                            if let Some(sp) = sp {
                                let is_q = is_fallback_quarantine_sibling_name(&sp);
                                let sp_str = sp.display().to_string();
                                let paired_swap_path = if is_q {
                                    originating_swap_path.clone()
                                } else {
                                    originating_swap_path = Some(sp_str.clone());
                                    None
                                };
                                journal.append_event(
                                    constant_home,
                                    TxJournalEvent::RollbackSwapRecorded(TxRollbackSwap {
                                        target_path: target.display().to_string(),
                                        swap_path: sp_str,
                                        staging_dev_ino: staging_id,
                                        replacement_sha256: bbytes_sha.clone(),
                                        expected_displaced_sha256: Some(cur_sha.clone()),
                                        expected_displaced_dev_ino: cur_dev_ino,
                                        is_fallback_quarantine: Some(is_q),
                                        direction: Some(SwapDirection::Rollback),
                                        is_rollback_op: Some(true),
                                        paired_swap_path,
                                    }),
                                )?;
                            }
                            Ok(())
                        },
                        |staging_id, sp, obs_id| {
                            append_and_track_verified_displaced_swap(
                                tx_dir,
                                Some(verified_displaced_swaps),
                                VerifiedDisplacedSwapRecord {
                                    target_path: target.display().to_string(),
                                    swap_path: sp.display().to_string(),
                                    staging_dev_ino: staging_id,
                                    observed_displaced_dev_ino: Some(obs_id),
                                    preimage_verified: true,
                                },
                            )
                        },
                        |staging_id, sp| {
                            append_and_track_verified_displaced_swap(
                                tx_dir,
                                Some(verified_displaced_swaps),
                                VerifiedDisplacedSwapRecord {
                                    target_path: target.display().to_string(),
                                    swap_path: sp.display().to_string(),
                                    staging_dev_ino: staging_id,
                                    observed_displaced_dev_ino: None,
                                    preimage_verified: false,
                                },
                            )
                        },
                    )?;
                    if res == CheckedReplaceResult::Replaced {
                        vault_rolled_back = true;
                    } else if res == CheckedReplaceResult::PreimageDrifted {
                        // R27 §3.3: Require conclusive live regular-file disposition on
                        // `PreimageDrifted` (failing closed preserving state backup if
                        // target disappeared, became non-regular, or still holds an
                        // owned version)!
                        match symlink_metadata_opt_strict(target)? {
                            None => bail!(
                                "rollback replace of state file {} returned PreimageDrifted and target is now absent; preserving backup and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                                target.display(),
                                journal.transfer_id
                            ),
                            Some(m) if m.file_type().is_symlink() || !m.is_file() => {
                                bail!(
                                    "rollback replace of state file {} returned PreimageDrifted and target is non-regular; preserving backup and refusing to mark ROLLED_BACK in transaction {} (R27 §3.3)",
                                    target.display(),
                                    journal.transfer_id
                                )
                            }
                            Some(_) => {
                                let (after_sha, after_stat) =
                                    stat_and_hash_regular_file_stable_no_follow(
                                        target,
                                        MAX_DRY_MASTER_BYTES,
                                    )
                                    .with_context(|| {
                                        format!(
                                            "rollback failed re-verifying state file {}",
                                            target.display()
                                        )
                                    })?;
                                let after_dev_ino = after_stat.map(|(d, i, _, _, _)| (d, i));
                                let still_owned = owned_versions.iter().any(|v| {
                                    v.written_sha256.eq_ignore_ascii_case(&after_sha)
                                        && v.staging_dev_ino
                                            .is_none_or(|exp| after_dev_ino == Some(exp))
                                });
                                if still_owned {
                                    bail!(
                                        "rollback replace of state file {} returned PreimageDrifted while unchanged transaction-owned version remains installed (refusing to mark ROLLED_BACK)",
                                        target.display()
                                    );
                                }
                            }
                        }
                    }
                } else if target_meta_opt.as_ref().is_none_or(|m| !m.is_file()) {
                    bail!(
                        "rollback state target {} is absent or non-regular while backup exists and delete was not recorded; preserving backup and refusing to mark ROLLED_BACK in transaction {} (R26 §3.2)",
                        target.display(),
                        journal.transfer_id
                    );
                }
            }
            None => {
                if let Some((cur_sha, cur_stat, matched_dev_ino)) = live_owned_state {
                    #[cfg(unix)]
                    let exp_id = {
                        let _ = cur_stat;
                        Some(matched_dev_ino.ok_or_else(|| {
                        anyhow::anyhow!(
                            "cannot remove state file {} without explicit Unix staging (dev, ino) (R12 Blocker #5)",
                            target.display()
                        )
                    })?)
                    };
                    #[cfg(not(unix))]
                    let exp_id = matched_dev_ino.or_else(|| cur_stat.map(|(d, i, _, _, _)| (d, i)));
                    let removed = if let Some(id) = exp_id {
                        unlink_owned_with_journal_wal(
                            journal,
                            constant_home,
                            target,
                            id,
                            Some(&cur_sha),
                        )
                        .with_context(|| {
                            format!(
                                "rollback failed removing freshly created state file {}",
                                target.display()
                            )
                        })?
                    } else {
                        unlink_in_dir_fd(target).with_context(|| {
                            format!(
                                "rollback failed removing freshly created state file {}",
                                target.display()
                            )
                        })?
                    };
                    if removed {
                        vault_rolled_back = true;
                    } else if symlink_metadata_opt_strict(target)?.is_some()
                        && {
                            let cur_id = stat_dev_ino_no_follow_strict(target)?;
                            exp_id.is_none_or(|id| cur_id == Some(id))
                        }
                        && stat_and_hash_regular_file_no_follow(target, MAX_DRY_MASTER_BYTES)
                            .with_context(|| {
                                format!(
                                    "rollback failed re-verifying state file {}",
                                    target.display()
                                )
                            })?
                            .0
                            .eq_ignore_ascii_case(&cur_sha)
                    {
                        bail!(
                            "rollback could not remove unchanged transaction-owned state file {} (refusing to mark ROLLED_BACK)",
                            target.display()
                        );
                    }
                }
            }
        }
    }

    Ok(vault_rolled_back)
}

/// Finish both content and metadata checks before retiring the rollback records.
pub(super) fn verify_destinations(
    journal: &TransactionJournal,
    constant_home: &Path,
) -> Result<()> {
    type VerifiedDestMetaEntry = (
        PathBuf,
        Option<crate::brain::archive::UnixFileStatTuple>,
        Option<NonUnixFileMeta>,
    );
    let mut verified_dest_stats: Vec<VerifiedDestMetaEntry> = Vec::new();
    for op in &journal.ops {
        if op.create_only || op.backup_path.is_none() {
            continue;
        }
        let dest = Path::new(&op.dest_path);
        let Some(m) = symlink_metadata_opt_strict(dest)? else {
            bail!(
                "pre-retirement verification failed: native destination {} is absent while op {} retains preimage backup; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                dest.display(),
                op.op_index,
                journal.transfer_id
            );
        };
        if m.file_type().is_symlink() || !m.is_file() {
            bail!(
                "pre-retirement verification failed: native destination {} is non-regular while op {} retains preimage backup; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                dest.display(),
                op.op_index,
                journal.transfer_id
            );
        }
        let (cur_sha, cur_stat, cur_non_unix_meta) =
            stat_and_hash_regular_file_stable_with_meta_no_follow(dest, MAX_DRY_MASTER_BYTES)?;
        let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
        let matches_preimage = op
            .expected_preimage_sha256
            .as_deref()
            .is_some_and(|exp| cur_sha.eq_ignore_ascii_case(exp));
        // R30 P0-01: Preserve preimage backup whenever positive transaction-ownership
        // evidence contradicts retirement, INCLUDING refused ops (`op.refused == true`),
        // while still permitting independently modified destinations (distinct inode)!
        #[cfg(unix)]
        let still_tx_owned = !matches_preimage
            && cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
            && op
                .staging_dev_ino
                .is_some_and(|exp| cur_dev_ino == Some(exp));
        #[cfg(not(unix))]
        let still_tx_owned = !matches_preimage
            && cur_sha.eq_ignore_ascii_case(&op.proposed_native_sha256)
            && op
                .staging_dev_ino
                .map_or(op.completed, |exp| cur_dev_ino == Some(exp));
        if still_tx_owned {
            bail!(
                "pre-retirement verification failed: native destination {} still holds transaction-owned mutation for op {}; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                dest.display(),
                op.op_index,
                journal.transfer_id
            );
        }
        verified_dest_stats.push((dest.to_path_buf(), cur_stat, cur_non_unix_meta));
    }
    for sb in &journal.state_backups {
        if sb.backup_path.is_none() {
            continue;
        }
        let target = Path::new(&sb.target_path);
        if is_shared_ledger_path(target, constant_home) {
            continue;
        }
        let Some(m) = symlink_metadata_opt_strict(target)? else {
            bail!(
                "pre-retirement verification failed: state destination {} is absent while backup exists; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                target.display(),
                journal.transfer_id
            );
        };
        if m.file_type().is_symlink() || !m.is_file() {
            bail!(
                "pre-retirement verification failed: state destination {} is non-regular while backup exists; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                target.display(),
                journal.transfer_id
            );
        }
        let (cur_sha, cur_stat, cur_non_unix_meta) =
            stat_and_hash_regular_file_stable_with_meta_no_follow(target, MAX_DRY_MASTER_BYTES)?;
        let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
        let matches_backup = sb
            .backup_sha256
            .as_deref()
            .is_some_and(|exp| cur_sha.eq_ignore_ascii_case(exp));
        let mut owned_versions: Vec<TxStateVersion> = sb.published_versions.clone();
        if let Some(ref wsha) = sb.written_sha256 {
            owned_versions.push(TxStateVersion {
                written_sha256: wsha.clone(),
                staging_dev_ino: sb.staging_dev_ino,
            });
        }
        let still_tx_owned = !matches_backup
            && owned_versions.iter().any(|v| {
                #[cfg(unix)]
                {
                    v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                        && v.staging_dev_ino
                            .is_some_and(|exp| cur_dev_ino == Some(exp))
                }
                #[cfg(not(unix))]
                {
                    v.written_sha256.eq_ignore_ascii_case(&cur_sha)
                        && v.staging_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp))
                }
            });
        if still_tx_owned {
            bail!(
                "pre-retirement verification failed: state destination {} still holds transaction-owned mutation; preserving backups in transaction {} (R28 P0-04 / R29 P0-C)",
                target.display(),
                journal.transfer_id
            );
        }
        verified_dest_stats.push((target.to_path_buf(), cur_stat, cur_non_unix_meta));
    }
    #[cfg(all(test, unix))]
    TEST_STEP6B_BEFORE_FINAL_STAT_HOOK.with(|cell| {
        if let Some(cb) = cell.borrow_mut().as_mut() {
            cb();
        }
    });
    for (p, exp_unix_stat, exp_non_unix_meta) in &verified_dest_stats {
        let Some(m) = symlink_metadata_opt_strict(p)? else {
            bail!(
                "pre-retirement final metadata check failed: destination {} disappeared before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                p.display(),
                journal.transfer_id
            );
        };
        if m.file_type().is_symlink() || !m.is_file() {
            bail!(
                "pre-retirement final metadata check failed: destination {} became non-regular before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                p.display(),
                journal.transfer_id
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = exp_non_unix_meta;
            let cur = (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
            if *exp_unix_stat != Some(cur) {
                bail!(
                    "pre-retirement final metadata check failed: destination {} metadata changed concurrently before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                    p.display(),
                    journal.transfer_id
                );
            }
        }
        #[cfg(not(unix))]
        {
            let _ = exp_unix_stat;
            let cur: NonUnixFileMeta = (m.len(), m.modified().ok());
            if *exp_non_unix_meta != Some(cur) {
                bail!(
                    "pre-retirement final metadata check failed: destination {} metadata changed concurrently before persisting ROLLED_BACK in transaction {} (R29 P0-D)",
                    p.display(),
                    journal.transfer_id
                );
            }
        }
    }

    Ok(())
}
