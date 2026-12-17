//! Recovery of one Codex thread while its writer lock is held.
//! All phases share the same decoded records. Journal writes precede updates
//! to the in-memory disposition and ownership maps.

use super::*;
use quarantine_budget::Reservations;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

type Inode = (u64, u64);
type Attempt = (String, String, Option<Inode>);
type Observation = (Inode, bool);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodexSwapUnexpectedDisposition {
    AffirmativelyObserved,
    Contradicted,
    Unobserved,
}

struct Recovery<'a> {
    codex_home: &'a Path,
    id: &'a str,
    records: Vec<CodexCompWalRecord>,
    owned: RefCell<CodexQuarantineStateMap>,
    guarded: HashMap<String, bool>,
    paired: HashSet<Attempt>,
    legacy: HashSet<(String, Option<Inode>)>,
    verified: RefCell<HashSet<Attempt>>,
    observed: RefCell<HashMap<Attempt, Observation>>,
    copies: HashMap<String, Vec<crate::brain::archive::CopyEditRescueBinding>>,
    obligations: RefCell<Reservations>,
}

/// The caller owns the lock, reconstructs disk state and retires the journal
/// after all phases succeed. Never reorder an absent swap ahead of a live one.
pub(super) fn reconcile(
    codex_home: &Path,
    id: &str,
    wal_path: &Path,
    initial_wal: ParsedCodexCompWal,
    backups: &BTreeMap<String, Option<Inode>>,
) -> Result<()> {
    let recovery = Recovery::load(codex_home, id, wal_path, initial_wal)?;
    recovery.reconcile_aliases()?;
    recovery.classify_siblings()?;
    recovery.reconcile_quarantines()?;
    let absent = recovery.reconcile_present_swaps()?;
    if !absent.is_empty() {
        recovery.compact_if_needed(wal_path)?;
        recovery.reconcile_absent_swaps(absent, backups)?;
    }
    recovery.compact_if_needed(wal_path)?;
    recovery.finish_removals()
}

impl<'a> Recovery<'a> {
    fn load(
        codex_home: &'a Path,
        id: &'a str,
        wal_path: &Path,
        initial_wal: ParsedCodexCompWal,
    ) -> Result<Self> {
        let quarantine_states = initial_wal.quarantine_states;
        let quarantine_pre_unlink_guarded = initial_wal.quarantine_pre_unlink_guarded;
        let records: Vec<CodexCompWalRecord> =
            initial_wal.lines.into_iter().map(|l| l.record).collect();
        // R25 §3.1 & R29 P1-F: Correlate fallback attempts across ALL `Swap` records in this WAL
        // BEFORE classifying siblings! Bind modern fallback `.quarantine-<uuid>` records strictly by
        // `(target_path, paired_swap_path, staging_dev_ino)` so an earlier fallback record NEVER
        // aliases a later distinct `.swap-*` attempt after inode reuse; keep legacy 2-field
        // correlation ONLY for pre-R29 records lacking `paired_swap_path`.

        let mut fallback_paired = HashSet::new();
        let mut fallback_legacy_attempts = HashSet::new();
        let verified_displaced_tuples = RefCell::new(HashSet::new());
        let observed_displaced_map = RefCell::new(HashMap::new());
        for rec in &records {
            match rec {
                CodexCompWalRecord::Swap {
                    target_path,
                    swap_path,
                    staging_dev_ino,
                    paired_swap_path,
                    ..
                } if !swap_path.is_empty()
                    && is_codex_fallback_quarantine_name(Path::new(swap_path)) =>
                {
                    if let Some(psp) = paired_swap_path {
                        fallback_paired.insert((
                            target_path.clone(),
                            psp.clone(),
                            *staging_dev_ino,
                        ));
                    } else {
                        fallback_legacy_attempts.insert((target_path.clone(), *staging_dev_ino));
                    }
                }
                CodexCompWalRecord::ExchangeDisplacedObserved {
                    target_path,
                    swap_path,
                    staging_dev_ino,
                    displaced_dev_ino,
                    preimage_verified,
                } => {
                    if !target_path.is_empty() && !swap_path.is_empty() {
                        let key = (target_path.clone(), swap_path.clone(), *staging_dev_ino);
                        let mut obs_map = observed_displaced_map.borrow_mut();
                        if let Some(&(prev_id, prev_v)) = obs_map.get(&key) {
                            if prev_id != *displaced_dev_ino {
                                bail!(
                                    "Codex compensation WAL {} contains conflicting ExchangeDisplacedObserved records for {} ({prev_id:?} vs {:?}) (R33 P0-01)",
                                    wal_path.display(),
                                    swap_path,
                                    displaced_dev_ino
                                );
                            }
                            // Conservative join: if ANY observation for this key lacked
                            // `preimage_verified` (historical Round-33 record!), preserve `false`!
                            obs_map.insert(key, (prev_id, prev_v && *preimage_verified));
                        } else {
                            obs_map.insert(key, (*displaced_dev_ino, *preimage_verified));
                        }
                    }
                }
                CodexCompWalRecord::ExchangeDisplacedVerified {
                    target_path,
                    swap_path,
                    staging_dev_ino,
                } => {
                    if !target_path.is_empty() && !swap_path.is_empty() {
                        verified_displaced_tuples.borrow_mut().insert((
                            target_path.clone(),
                            swap_path.clone(),
                            *staging_dev_ino,
                        ));
                    }
                }
                _ => {}
            }
        }
        // R43 P1-01: Collect durable WAL-backed `QuarantineCopyRescue` bindings keyed by normalized
        // quarantine path so late edits after ordinary `PreUnlink` remain 100% restartable even when
        // target-directory receipt slots are exhausted, substituted, or hit staging I/O errors!
        let mut quarantine_copy_rescues: std::collections::HashMap<
            String,
            Vec<crate::brain::archive::CopyEditRescueBinding>,
        > = std::collections::HashMap::new();
        for rec in &records {
            if let CodexCompWalRecord::QuarantineCopyRescue {
                quarantine_path,
                source_name,
                source_dev_ino,
                source_size,
                source_sha256,
                expected_orig_sha256,
                rescue_name,
                rescue_dev_ino,
                ..
            } = rec
                && !quarantine_path.is_empty()
            {
                let norm_q = crate::brain::archive::normalize_quarantine_key_path(Path::new(
                    quarantine_path,
                ))?;
                let binding = crate::brain::archive::CopyEditRescueBinding {
                    source_name: source_name.clone(),
                    source_dev_ino: *source_dev_ino,
                    source_size: *source_size,
                    source_sha256: source_sha256.clone(),
                    expected_orig_sha256: expected_orig_sha256.clone(),
                    rescue_name: rescue_name.clone(),
                    rescue_dev_ino: *rescue_dev_ino,
                };
                let entry = quarantine_copy_rescues.entry(norm_q).or_default();
                if !entry.contains(&binding) {
                    entry.push(binding);
                }
            }
        }
        // R41 P1-02 / R42 P1-04 / R43 P1-02: Reconstruct ALL outstanding mandatory quarantine WAL
        // terminal obligations directly from durable `records` + `quarantine_states` (deduplicated by
        // normalized `norm_q`) STRICTLY BEFORE Pass 0a, Pass 0 (`record_exchange_observed` /
        // `record_exchange_disposition`), Pass 1a, or Pass 1b performs ANY recovery append, so repeated
        // reconciliation attempts across crashes NEVER drop outstanding terminal reservations!

        let mut obligations = Reservations::default();
        for rec in &records {
            let (target_path, quarantine_path, expected_dev_ino) = match rec {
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
                } => (
                    target_path.as_str(),
                    quarantine_path.as_str(),
                    *expected_dev_ino,
                ),
                _ => continue,
            };
            if quarantine_path.is_empty() {
                continue;
            }
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let (d_state, d_id) = quarantine_states
                .get(&norm_q)
                .copied()
                .unwrap_or((None, None));
            let rem = QuarantineBudget::new(id, target_path, quarantine_path, expected_dev_ino)
                .remaining(d_state, d_id)?;
            if rem > 0 {
                obligations.reserve_max(norm_q, rem);
            }
        }

        Ok(Self {
            codex_home,
            id,
            records,
            owned: RefCell::new(quarantine_states),
            guarded: quarantine_pre_unlink_guarded,
            paired: fallback_paired,
            legacy: fallback_legacy_attempts,
            verified: verified_displaced_tuples,
            observed: observed_displaced_map,
            copies: quarantine_copy_rescues,
            obligations: RefCell::new(obligations),
        })
    }

    fn reserve(&self, except: Option<&str>) -> u64 {
        self.obligations.borrow().excluding(except)
    }

    fn record_observation(
        &self,
        t_path: &Path,
        s_path: &Path,
        st_dev_ino: Option<Inode>,
        disp_dev_ino: Inode,
    ) -> Result<()> {
        let (id, codex_home, observed_displaced_map) = (self.id, self.codex_home, &self.observed);
        let t_str = t_path.display().to_string();
        let s_str = s_path.display().to_string();
        let key = (t_str.clone(), s_str.clone(), st_dev_ino);
        if observed_displaced_map.borrow().get(&key).copied() == Some((disp_dev_ino, true)) {
            return Ok(());
        }
        append_codex_comp_wal_for_thread_with_class_and_reserve(
            codex_home,
            id,
            None,
            &CodexCompWalRecord::ExchangeDisplacedObserved {
                target_path: t_str,
                swap_path: s_str,
                staging_dev_ino: st_dev_ino,
                displaced_dev_ino: disp_dev_ino,
                preimage_verified: true,
            },
            CodexWalWriteClass::RecoveryDisposition,
            self.reserve(None),
        )?;
        observed_displaced_map
            .borrow_mut()
            .insert(key, (disp_dev_ino, true));
        Ok(())
    }
    fn record_disposition(
        &self,
        t_path: &Path,
        s_path: &Path,
        st_dev_ino: Option<Inode>,
    ) -> Result<()> {
        let (id, codex_home, verified_displaced_tuples) =
            (self.id, self.codex_home, &self.verified);
        let t_str = t_path.display().to_string();
        let s_str = s_path.display().to_string();
        let key = (t_str.clone(), s_str.clone(), st_dev_ino);
        if verified_displaced_tuples.borrow().contains(&key) {
            return Ok(());
        }
        append_codex_comp_wal_for_thread_with_class_and_reserve(
            codex_home,
            id,
            None,
            &CodexCompWalRecord::ExchangeDisplacedVerified {
                target_path: t_str,
                swap_path: s_str,
                staging_dev_ino: st_dev_ino,
            },
            CodexWalWriteClass::RecoveryDisposition,
            self.reserve(None),
        )?;
        verified_displaced_tuples.borrow_mut().insert(key);
        Ok(())
    }

    fn classify_swap(
        &self,
        target_path: &str,
        sp: &Path,
        staging_dev_ino: Option<Inode>,
        expected_displaced_dev_ino: Option<Inode>,
        cur_swap_dev_ino: Option<Inode>,
    ) -> CodexSwapUnexpectedDisposition {
        let sp_str = sp.display().to_string();
        let key = (target_path.to_string(), sp_str, staging_dev_ino);
        if is_codex_fallback_quarantine_name(sp)
            || self.paired.contains(&key)
            || self
                .legacy
                .contains(&(target_path.to_owned(), staging_dev_ino))
            || self.verified.borrow().contains(&key)
        {
            return CodexSwapUnexpectedDisposition::Contradicted;
        }
        // R33 P0-01 / R34 P0-01: Require agreement among `expected_displaced_dev_ino`, a
        // preimage-verified observation (`preimage_verified == true`), AND `cur_swap_dev_ino`!
        // Legacy unverified (`preimage_verified == false`) or contradictory observations fail
        // closed (`Unobserved`) preserving target, swap sibling, backup, and WAL!
        match self.observed.borrow().get(&key).copied() {
            Some((obs_id, true)) if expected_displaced_dev_ino == Some(obs_id) => {
                if cur_swap_dev_ino == Some(obs_id) {
                    CodexSwapUnexpectedDisposition::AffirmativelyObserved
                } else {
                    CodexSwapUnexpectedDisposition::Contradicted
                }
            }
            Some(_) | None => CodexSwapUnexpectedDisposition::Unobserved,
        }
    }

    fn reconcile_aliases(&self) -> Result<()> {
        let (id, codex_home, records) = (self.id, self.codex_home, &self.records);
        let mut quarantine_states = self.owned.borrow_mut();
        let deferred_quarantine_obligations = &self.obligations;
        // Pass 0a (`R32` P0-06 / `R33` P0-06 / `R34` P1-01 / `R35` P0-04 & P1-02): Reconcile verified
        // surviving 2-link / 3-link quarantine alias pairs STRICTLY BEFORE Pass 0 / Pass 1 processes
        // enclosing `Swap` records that require `st_nlink == 1`!
        // 1. Validate actual disk kind (`is_file() && !is_symlink()`) on EVERY owned entry (`qp`, `.iso`,
        //    `.iso2`) STRICTLY BEFORE mutating any alias (`R35` P1-02).
        // 2. Inside `before_unlink`, durably establish `Unlinking` (`None -> DetachedGuarded ->
        //    Unlinking`, or existing detached/legacy state -> `Unlinking`) under `RecoveryDisposition`
        //    STRICTLY BEFORE removing ANY 3-link companion or final 2-link alias (`R35` P0-04)!
        // 3. Track any Pass 0a record whose callback ran without reaching `Disposed` (`R41` P1-02 /
        //    `R42` P1-04) in the shared `deferred_quarantine_obligations` map so NO later Pass 0a,
        //    Pass 0 (`ExchangeDisplacedObserved`/`ExchangeDisplacedVerified`), or Pass 1a append can
        //    consume its reserved terminal `Disposed` capacity!
        for rec in records {
            let (is_secondary, target_path, quarantine_path, expected_dev_ino, expected_sha256) =
                match rec {
                    CodexCompWalRecord::QuarantineUnlink {
                        target_path,
                        quarantine_path,
                        expected_dev_ino,
                        expected_sha256,
                        ..
                    } => (
                        false,
                        target_path.as_str(),
                        quarantine_path.as_str(),
                        *expected_dev_ino,
                        expected_sha256.as_str(),
                    ),
                    CodexCompWalRecord::SecondaryDetach {
                        target_path,
                        quarantine_path,
                        expected_dev_ino,
                        expected_sha256,
                        ..
                    } => (
                        true,
                        target_path.as_str(),
                        quarantine_path.as_str(),
                        *expected_dev_ino,
                        expected_sha256.as_str(),
                    ),
                    _ => continue,
                };
            if quarantine_path.is_empty() {
                continue;
            }
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let (d_state, d_id) = quarantine_states
                .get(&norm_q)
                .copied()
                .unwrap_or((None, None));
            if matches!(
                d_state,
                Some(
                    crate::brain::archive::QuarantineDetachState::Failed
                        | crate::brain::archive::QuarantineDetachState::Disposed
                )
            ) {
                continue;
            }
            let owned_id = match d_state {
                Some(
                    crate::brain::archive::QuarantineDetachState::Detached
                    | crate::brain::archive::QuarantineDetachState::DetachedGuarded
                    | crate::brain::archive::QuarantineDetachState::Unlinking,
                ) => d_id.unwrap_or(expected_dev_ino),
                _ => expected_dev_ino,
            };
            let qp = Path::new(quarantine_path);
            let qdest = Path::new(target_path);
            // R35 P1-02: Validate actual disk kind (must be regular non-symlink) on EVERY owned entry
            // (`qp`, `.iso`, `.iso2`) strictly before any alias/iso unlink!
            let iso_opt = crate::brain::archive::iso_sibling_path_for(qp);
            let iso2_opt = crate::brain::archive::iso2_sibling_path_for(qp);
            for cand_opt in [Some(qp), iso_opt.as_deref(), iso2_opt.as_deref()] {
                if let Some(cp) = cand_opt
                    && crate::brain::archive::stat_dev_ino_no_follow_strict(cp)? == Some(owned_id)
                {
                    let meta = fs::symlink_metadata(cp).with_context(|| {
                format!(
                    "failed inspecting owned Codex quarantine entry {} before Pass 0a alias cleanup (R35 P1-02)",
                    cp.display()
                )
            })?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        bail!(
                            "Codex quarantine entry {} holding owned inode {owned_id:?} is non-regular (symlink/dir); refusing alias mutation (R35 P1-02)",
                            cp.display()
                        );
                    }
                }
            }
            // R40 P0-06: Skip Pass 0a unless BOTH live `qdest` AND at least one quarantine companion
            // (`qp`, `.iso`, `.iso2`) actually hold `owned_id`. When both do, preflight the EXACT
            // remaining mandatory WAL records (`DetachSucceeded`/`Unlinking`/`Disposed`) STRICTLY
            // BEFORE entering `unlink_restored_hardlink_alias_if_same_as_dest_with_disposition` so
            // 2-link, 3-link, 4-link, AND isolation-only (`target + q.iso`) arrangements NEVER mutate
            // the namespace before capacity is established!
            let dest_is_owned =
                crate::brain::archive::path_matches_dev_ino_no_follow_strict(qdest, owned_id)?;
            let has_owned_comp =
                crate::brain::archive::quarantine_has_owned_companion_strict(qp, owned_id)?;
            if !dest_is_owned || !has_owned_comp {
                continue;
            }
            let mut cur_d_state = d_state;
            let budget = QuarantineBudget::new(id, target_path, quarantine_path, expected_dev_ino);
            let pass0a_disp_len = budget.disposition()?;
            let pass0a_required_bytes = budget.remaining(d_state, Some(owned_id))?;
            let other_deferred_obligations = self.reserve(Some(norm_q.as_str()));
            let pass0a_total_reserve =
                pass0a_required_bytes.saturating_add(other_deferred_obligations);
            if pass0a_total_reserve > 0 {
                preflight_codex_wal_capacity(
                    codex_home,
                    id,
                    pass0a_total_reserve,
                    CodexWalWriteClass::RecoveryDisposition,
                    "Pass 0a alias/isolation capacity preflight (R37 P0-06 / R39 P0-06 / R40 P0-06 / R41 P1-02)",
                )?;
            }
            let mut pass0a_cb_ran = false;
            if crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
        qp,
        qdest,
        owned_id,
        expected_sha256,
        None,
        || {
            if cur_d_state.is_none() {
                append_codex_quarantine_phase_wal_with_class_and_extra(
                    codex_home,
                    id,
                    qdest,
                    qp,
                    expected_dev_ino,
                    expected_sha256,
                    is_secondary,
                    crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                        detached_dev_ino: owned_id,
                    },
                    CodexWalWriteClass::RecoveryDisposition,
                    other_deferred_obligations,
                )?;
                cur_d_state =
                    Some(crate::brain::archive::QuarantineDetachState::DetachedGuarded);
                quarantine_states.insert(norm_q.clone(), (cur_d_state, Some(owned_id)));
                let remaining = budget.remaining(cur_d_state, Some(owned_id))?;
                deferred_quarantine_obligations
                    .borrow_mut()
                    .insert(norm_q.clone(), remaining);
            }
            if cur_d_state != Some(crate::brain::archive::QuarantineDetachState::Unlinking) {
                append_codex_quarantine_phase_wal_with_class_and_extra(
                    codex_home,
                    id,
                    qdest,
                    qp,
                    expected_dev_ino,
                    expected_sha256,
                    is_secondary,
                    crate::brain::archive::QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino: owned_id,
                    },
                    CodexWalWriteClass::RecoveryDisposition,
                    other_deferred_obligations,
                )?;
                cur_d_state = Some(crate::brain::archive::QuarantineDetachState::Unlinking);
                quarantine_states.insert(norm_q.clone(), (cur_d_state, Some(owned_id)));
                deferred_quarantine_obligations
                    .borrow_mut()
                    .insert(norm_q.clone(), pass0a_disp_len);
            } else {
                preflight_codex_wal_capacity(
                    codex_home,
                    id,
                    pass0a_disp_len.saturating_add(other_deferred_obligations),
                    CodexWalWriteClass::RecoveryDisposition,
                    "Pass 0a already-Unlinking alias Disposed capacity preflight (R37 P0-06 / R39 P0-06 / R41 P1-02)",
                )?;
            }
            pass0a_cb_ran = true;
            Ok(())
        },
    )? {
        #[cfg(all(test, unix))]
        if TEST_CODEX_ABORT_AFTER_ALIAS_UNLINK_BEFORE_DISPOSED_ONCE.replace(false) {
            bail!(
                "simulated crash immediately after Pass 0a alias unlink for {} and before Disposed WAL (R34 P1-01)",
                qp.display()
            );
        }
        if cur_d_state.is_none() {
            append_codex_quarantine_phase_wal_with_class_and_extra(
                codex_home,
                id,
                qdest,
                qp,
                expected_dev_ino,
                expected_sha256,
                is_secondary,
                crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                    detached_dev_ino: owned_id,
                },
                CodexWalWriteClass::RecoveryDisposition,
                other_deferred_obligations,
            )?;
        }
        append_codex_quarantine_phase_wal_with_class_and_extra(
            codex_home,
            id,
            qdest,
            qp,
            expected_dev_ino,
            expected_sha256,
            is_secondary,
            crate::brain::archive::QuarantineDetachPhase::Disposed,
            CodexWalWriteClass::RecoveryDisposition,
            other_deferred_obligations,
        )?;
        quarantine_states.insert(
            norm_q.clone(),
            (
                Some(crate::brain::archive::QuarantineDetachState::Disposed),
                Some(owned_id),
            ),
        );
        deferred_quarantine_obligations.borrow_mut().remove(&norm_q);
    } else if pass0a_cb_ran {
        // Preserve this mutated/transitioned record's remaining terminal `Disposed` obligation
        // so NO later record in Pass 0a, Pass 0, or Pass 1a can consume its reserved WAL space
        // (`R41` P1-02 / `R42` P1-04)!
        deferred_quarantine_obligations
            .borrow_mut()
            .insert(norm_q, pass0a_disp_len);
    }
        }

        Ok(())
    }
    fn classify_siblings(&self) -> Result<()> {
        let records = &self.records;
        // Pass 0 (`R24`/`R25` §3.1 & §3.2): Pre-mutation sibling classification & dependency ordering
        // over ALL `Swap` records BEFORE Pass 1 installs any staged `A` into `target`!
        // 1. Drop redundant conflict aliases (`codex-comp-finish` / `codex-comp`).
        // 2. Drop interrupted 2-link quarantine fallback aliases sharing failed `B`'s inode with
        //    `target` (`st_nlink == 2 -> 1`) FIRST, so an earlier staged-`A` `.swap-*` record in the
        //    same WAL immediately succeeds replacing single-link `B` in Pass 1!
        // 3. Classify any unexpected 3rd-party `C` (at `.swap-*` or `.quarantine-*`, excluding
        //    create-only `.tmp-*`) against the INITIAL `target` state BEFORE Pass 1 mutates `target`:
        //    if `target` does NOT already hold our staged `A` (`staging_dev_ino`), `C` CANNOT be
        //    proven displaced from `target` (e.g., rejected pre-exchange or quarantine `EEXIST`
        //    occupant) — immediately preserve `C` safely as `.recovered-conflict-codex-comp` so Pass 1
        //    never mistakes newly installed `A` for a prior exchange that displaced `C`!
        for rec in records {
            let CodexCompWalRecord::Swap {
                target_path,
                swap_path,
                staging_dev_ino,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                ..
            } = rec
            else {
                continue;
            };
            if swap_path.is_empty() {
                continue;
            }
            let sp = Path::new(swap_path);
            let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
            if let Some(st_id) = staging_dev_ino {
                iso_modes.push((*st_id, replacement_sha256.as_str(), 0o600));
            }
            if let Some(d_id) = expected_displaced_dev_ino {
                iso_modes.push((*d_id, expected_displaced_sha256.as_str(), 0o600));
            }
            crate::brain::archive::recover_interrupted_iso_sibling(sp, &iso_modes)?;
            match fs::symlink_metadata(sp) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            let (cur_sha, cur_stat) = crate::brain::archive::stat_and_hash_regular_file_no_follow(
                sp,
                crate::brain::archive::MAX_DRY_MASTER_BYTES,
            )?;
            let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));
            let target = Path::new(target_path);
            if let Some(c_id) = cur_dev_ino
        && (crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
            target,
            sp,
            "codex-comp-finish",
            c_id,
            || self.record_disposition(target, sp, *staging_dev_ino),
        )? || crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
            target,
            sp,
            "codex-comp",
            c_id,
            || self.record_disposition(target, sp, *staging_dev_ino),
        )?)
    {
        continue;
    }
            let target_probe = probe_codex_target(target)?;
            let target_dev_ino = match &target_probe {
                CodexTargetProbe::Regular { stat, .. } => stat.map(|(d, i, _, _, _)| (d, i)),
                _ => None,
            };
            let is_staged_a = cur_sha.eq_ignore_ascii_case(replacement_sha256)
                && staging_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp));
            let is_failed_b = cur_sha.eq_ignore_ascii_case(expected_displaced_sha256)
                && expected_displaced_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp));
            if is_failed_b {
                if let Some(b_dev_ino) = cur_dev_ino
                    && target_dev_ino == Some(b_dev_ino)
                {
                    // R28 P0-02 / R29 P0-A: Persist durable disposition strictly INSIDE the primitive
                    // immediately before unlinking the failed-B hard-link alias & update in-memory view!
                    let unlinked_pair =
                crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                    sp,
                    target,
                    b_dev_ino,
                    expected_displaced_sha256,
                    None,
                    || self.record_disposition(target, sp, *staging_dev_ino),
                )?;
                    if !unlinked_pair {
                        match fs::symlink_metadata(sp) {
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.into()),
                            Ok(_) => {
                                bail!(
                                    "failed to drop interrupted 2-link quarantine alias {} sharing inode with failed Codex publication {} (preserving WAL; R23/R24 §3.1)",
                                    sp.display(),
                                    target.display()
                                );
                            }
                        }
                    }
                }
            } else if !is_staged_a && cur_dev_ino.is_some() && !is_codex_create_only_tmp_name(sp) {
                let target_already_holds_our_staged_a = matches!(
                    &target_probe,
                    CodexTargetProbe::Regular { sha, stat, .. }
                        if sha.eq_ignore_ascii_case(replacement_sha256)
                            && staging_dev_ino
                                .is_some_and(|exp| stat.map(|(d, i, _, _, _)| (d, i)) == Some(exp))
                );
                let unexpected_disp = self.classify_swap(
                    target_path,
                    sp,
                    *staging_dev_ino,
                    *expected_displaced_dev_ino,
                    cur_dev_ino,
                );
                if target_already_holds_our_staged_a
                    && unexpected_disp == CodexSwapUnexpectedDisposition::Unobserved
                    && cur_dev_ino != target_dev_ino
                {
                    // R33 P0-01: Native exchange interrupted BEFORE durable observation + unexpected
                    // occupant at `sp` while `target` holds our staged `A` — cannot distinguish
                    // displaced writer from an independent post-exchange replacement `X`! Fail closed
                    // preserving `target`, `sp`, durable backup, and Codex WAL untouched!
                    bail!(
                        "unobserved Codex exchange swap sibling {} holds unexpected occupant {:?} while target {} holds staged backup without durable ExchangeDisplacedObserved record; refusing unverified promotion and preserving target, swap sibling, backup, and WAL (R33 P0-01)",
                        sp.display(),
                        cur_dev_ino,
                        target.display()
                    );
                }
                if !target_already_holds_our_staged_a
                    || unexpected_disp == CodexSwapUnexpectedDisposition::Contradicted
                {
                    if cur_dev_ino == target_dev_ino {
                        if !crate::brain::archive::unlink_same_inode_private_alias_if_nlink2_with_disposition(
                    sp,
                    target,
                    cur_dev_ino,
                    || self.record_disposition(target, sp, *staging_dev_ino),
                )? {
                    bail!(
                        "refusing to preserve or unlink Codex sibling {} sharing inode with target {} while st_nlink != 2 (R18 #8)",
                        sp.display(),
                        target.display()
                    );
                }
                    } else {
                        let _ = crate::brain::archive::preserve_unexpected_displaced_noreplace_with_disposition(
                    target,
                    sp,
                    "codex-comp",
                    cur_dev_ino,
                    || self.record_disposition(target, sp, *staging_dev_ino),
                )?;
                    }
                }
            }
        }

        Ok(())
    }

    fn reconcile_quarantines(&self) -> Result<()> {
        let (id, codex_home, records) = (self.id, self.codex_home, &self.records);
        let mut quarantine_states = self.owned.borrow_mut();
        let (quarantine_pre_unlink_guarded, quarantine_copy_rescues) =
            (&self.guarded, &self.copies);
        let deferred_quarantine_obligations = &self.obligations;
        // Pass 1a (`R32` P0-03 & P0-06 / `R33` P0-03, P0-04, P0-06, P1-04): Reconcile ALL
        // `QuarantineUnlink` and `SecondaryDetach` records FIRST (strictly before any `Swap` record
        // requires single-link ownership!) and durably record `PreUnlink` / `Disposed` within
        // `RecoveryDisposition` headroom!
        for rec in records {
            let (is_secondary, target_path, quarantine_path, expected_dev_ino, expected_sha256) =
                match rec {
                    CodexCompWalRecord::QuarantineUnlink {
                        target_path,
                        quarantine_path,
                        expected_dev_ino,
                        expected_sha256,
                        ..
                    } => (
                        false,
                        target_path.as_str(),
                        quarantine_path.as_str(),
                        *expected_dev_ino,
                        expected_sha256.as_str(),
                    ),
                    CodexCompWalRecord::SecondaryDetach {
                        target_path,
                        quarantine_path,
                        expected_dev_ino,
                        expected_sha256,
                        ..
                    } => (
                        true,
                        target_path.as_str(),
                        quarantine_path.as_str(),
                        *expected_dev_ino,
                        expected_sha256.as_str(),
                    ),
                    _ => continue,
                };
            if quarantine_path.is_empty() {
                continue;
            }
            let norm_q =
                crate::brain::archive::normalize_quarantine_key_path(Path::new(quarantine_path))?;
            let (d_state, d_id) = quarantine_states
                .get(&norm_q)
                .copied()
                .unwrap_or((None, None));
            let intent_pre_unlink_guarded = quarantine_pre_unlink_guarded
                .get(&norm_q)
                .copied()
                .unwrap_or(false);
            let mut cur_s = d_state;
            let mut cur_id = d_id;
            // R37 P0-06 / R38 P0-06 / R39 P0-06: Preflight exact remaining mandatory WAL capacity
            // strictly BEFORE resuming reconciliation — including already-persisted `Unlinking` AND
            // companion-present transitions — while NEVER demanding disposition capacity from a
            // genuinely read-only intent-only (`None`) record whose quarantine companions are absent!
            let budget = QuarantineBudget::new(id, target_path, quarantine_path, expected_dev_ino);
            let disp_line_len = budget.disposition()?;
            let required_preflight_bytes = budget.remaining(d_state, d_id)?;
            let other_deferred_obligations = self.reserve(Some(norm_q.as_str()));
            let total_preflight_bytes =
                required_preflight_bytes.saturating_add(other_deferred_obligations);
            if total_preflight_bytes > 0 {
                preflight_codex_wal_capacity(
                    codex_home,
                    id,
                    total_preflight_bytes,
                    CodexWalWriteClass::RecoveryDisposition,
                    "resumed Codex quarantine capacity preflight (R37 P0-06 / R38 P0-06 / R39 P0-06 / R41 P1-02)",
                )?;
            }
            let wal_bindings_for_q: Vec<crate::brain::archive::CopyEditRescueBinding> =
                quarantine_copy_rescues
                    .get(&norm_q)
                    .cloned()
                    .unwrap_or_default();
            let on_copy_rescue_bind =
                |binding: &crate::brain::archive::CopyEditRescueBinding| -> Result<()> {
                    append_codex_quarantine_copy_rescue_wal(
                        codex_home,
                        id,
                        Path::new(target_path),
                        Path::new(quarantine_path),
                        binding,
                        other_deferred_obligations,
                    )
                };
            crate::brain::archive::reconcile_quarantine_unlink_full_with_guard_and_bindings(
                Path::new(target_path),
                Path::new(quarantine_path),
                expected_dev_ino,
                Some(expected_sha256),
                false,
                None,
                &["codex-comp-rm", "codex-comp-finish-rm"],
                d_state,
                d_id,
                intent_pre_unlink_guarded,
                &wal_bindings_for_q,
                |phase| {
                    // R34 P1-02: Deduplicate repeated recovery phase appends in memory so retries never
                    // waste recovery WAL budget!
                    let already_recorded = match phase {
                        crate::brain::archive::QuarantineDetachPhase::BeforeDetach => false,
                        crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                            detached_dev_ino,
                        } => {
                            cur_s
                                == Some(
                                    crate::brain::archive::QuarantineDetachState::DetachedGuarded,
                                )
                                && cur_id == Some(detached_dev_ino)
                        }
                        crate::brain::archive::QuarantineDetachPhase::PreUnlink {
                            detached_dev_ino,
                        } => {
                            cur_s == Some(crate::brain::archive::QuarantineDetachState::Unlinking)
                                && cur_id == Some(detached_dev_ino)
                        }
                        crate::brain::archive::QuarantineDetachPhase::DetachFailed => {
                            cur_s == Some(crate::brain::archive::QuarantineDetachState::Failed)
                        }
                        crate::brain::archive::QuarantineDetachPhase::Disposed => {
                            cur_s == Some(crate::brain::archive::QuarantineDetachState::Disposed)
                        }
                    };
                    if already_recorded {
                        if matches!(
                            phase,
                            crate::brain::archive::QuarantineDetachPhase::PreUnlink { .. }
                        ) {
                            preflight_codex_wal_capacity(
                                codex_home,
                                id,
                                disp_line_len.saturating_add(other_deferred_obligations),
                                CodexWalWriteClass::RecoveryDisposition,
                                "already-persisted Unlinking Disposed capacity preflight (R37 P0-06 / R38 P0-06 / R41 P1-02)",
                            )?;
                        }
                        return Ok(());
                    }
                    append_codex_quarantine_phase_wal_with_class_and_extra(
                        codex_home,
                        id,
                        Path::new(target_path),
                        Path::new(quarantine_path),
                        expected_dev_ino,
                        expected_sha256,
                        is_secondary,
                        phase,
                        CodexWalWriteClass::RecoveryDisposition,
                        other_deferred_obligations,
                    )?;
                    match phase {
                        crate::brain::archive::QuarantineDetachPhase::BeforeDetach => {}
                        crate::brain::archive::QuarantineDetachPhase::DetachSucceeded {
                            detached_dev_ino,
                        } => {
                            cur_s =
                                Some(crate::brain::archive::QuarantineDetachState::DetachedGuarded);
                            cur_id = Some(detached_dev_ino);
                            let remaining = budget.remaining(cur_s, cur_id)?;
                            deferred_quarantine_obligations
                                .borrow_mut()
                                .insert(norm_q.clone(), remaining);
                        }
                        crate::brain::archive::QuarantineDetachPhase::PreUnlink {
                            detached_dev_ino,
                        } => {
                            cur_s = Some(crate::brain::archive::QuarantineDetachState::Unlinking);
                            cur_id = Some(detached_dev_ino);
                            deferred_quarantine_obligations
                                .borrow_mut()
                                .insert(norm_q.clone(), disp_line_len);
                        }
                        crate::brain::archive::QuarantineDetachPhase::DetachFailed => {
                            cur_s = Some(crate::brain::archive::QuarantineDetachState::Failed);
                            cur_id = None;
                            deferred_quarantine_obligations.borrow_mut().remove(&norm_q);
                        }
                        crate::brain::archive::QuarantineDetachPhase::Disposed => {
                            cur_s = Some(crate::brain::archive::QuarantineDetachState::Disposed);
                            deferred_quarantine_obligations.borrow_mut().remove(&norm_q);
                        }
                    }
                    Ok(())
                },
                Some(&on_copy_rescue_bind),
            )?;
            if matches!(
                cur_s,
                None | Some(
                    crate::brain::archive::QuarantineDetachState::Disposed
                        | crate::brain::archive::QuarantineDetachState::Failed
                        | crate::brain::archive::QuarantineDetachState::LegacyDetachFailed
                )
            ) {
                deferred_quarantine_obligations.borrow_mut().remove(&norm_q);
            }
            quarantine_states.insert(norm_q, (cur_s, cur_id));
        }

        Ok(())
    }
    fn reconcile_present_swaps(&self) -> Result<Vec<usize>> {
        let (id, codex_home, records) = (self.id, self.codex_home, &self.records);
        let verified_displaced_tuples = &self.verified;
        // Pass 1b: reconcile `Swap` and `CreateOnlyStaging` records whose `swap_path` still exists on
        // disk FIRST (so any displaced 3rd-party writer `C` in `swap_path` is restored before Pass 2
        // evaluates absent-`swap_path` fallback records).
        let mut deferred_absent_swaps: Vec<usize> = Vec::new();
        for (idx, rec) in records.iter().enumerate() {
            match rec {
                CodexCompWalRecord::QuarantineUnlink { .. }
                | CodexCompWalRecord::SecondaryDetach { .. } => {}
                CodexCompWalRecord::Swap {
                    target_path,
                    swap_path,
                    staging_dev_ino,
                    replacement_sha256,
                    expected_displaced_sha256,
                    expected_displaced_dev_ino,
                    ..
                } => {
                    if swap_path.is_empty() {
                        deferred_absent_swaps.push(idx);
                        continue;
                    }
                    let sp = Path::new(swap_path);
                    let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
                    if let Some(id) = staging_dev_ino {
                        iso_modes.push((*id, replacement_sha256.as_str(), 0o600));
                    }
                    if let Some(id) = expected_displaced_dev_ino {
                        iso_modes.push((*id, expected_displaced_sha256.as_str(), 0o600));
                    }
                    crate::brain::archive::recover_interrupted_iso_sibling(sp, &iso_modes)?;
                    match fs::symlink_metadata(sp) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            deferred_absent_swaps.push(idx);
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                        Ok(_) => {}
                    }
                    let (cur_sha, cur_stat) =
                        crate::brain::archive::stat_and_hash_regular_file_no_follow(
                            sp,
                            crate::brain::archive::MAX_DRY_MASTER_BYTES,
                        )?;
                    let cur_dev_ino = cur_stat.map(|(d, i, _, _, _)| (d, i));

                    let target = Path::new(target_path);
                    // R21 §2.5 & R29 P0-A: Conflict alias recognition MUST precede content-dependent
                    // branch selection AND persist durable disposition strictly before unlinking!
                    if let Some(c_id) = cur_dev_ino
                && (crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    target,
                    sp,
                    "codex-comp-finish",
                    c_id,
                    || self.record_disposition(target, sp, *staging_dev_ino),
                )? || crate::brain::archive::unlink_interrupted_conflict_alias_if_preserved_with_disposition(
                    target,
                    sp,
                    "codex-comp",
                    c_id,
                    || self.record_disposition(target, sp, *staging_dev_ino),
                )?)
            {
                deferred_absent_swaps.push(idx);
                continue;
            }
                    let target_probe = probe_codex_target(target)?;
                    let target_is_absent = matches!(target_probe, CodexTargetProbe::Absent);
                    let target_dev_ino = match &target_probe {
                        CodexTargetProbe::Regular { stat, .. } => {
                            stat.map(|(d, i, _, _, _)| (d, i))
                        }
                        _ => None,
                    };
                    let target_is_failed_b = codex_target_matches_failed_b(
                        &target_probe,
                        expected_displaced_sha256,
                        *expected_displaced_dev_ino,
                    );
                    let target_is_already_a_same_inode = matches!(
                        &target_probe,
                        CodexTargetProbe::Regular { sha, stat, .. }
                            if sha.eq_ignore_ascii_case(replacement_sha256)
                                && cur_dev_ino.is_some()
                                && stat.map(|(d, i, _, _, _)| (d, i)) == cur_dev_ino
                    );

                    if cur_sha.eq_ignore_ascii_case(replacement_sha256)
                        && staging_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp))
                    {
                        // `swap_path` holds our staged original preimage `A`!
                        if let Some(a_dev_ino) = cur_dev_ino {
                            if target_is_failed_b || target_is_absent {
                                // Blocker #4 & R27 §3.1 / R29 P1-A: Crashed BEFORE exchange (or after
                                // fallback quarantine of `B` leaving `target` absent) — COMPLETE
                                // restoring `A` over `B` with 2-pass confirmation hashing and durable
                                // `ExchangeDisplacedVerified` strictly BEFORE vacating `sp`!
                                // R37 P0-06 / R38 P0-06: Include intervening `ExchangeDisplacedVerified`
                                // record length inside the secondary-quarantine capacity budget so
                                // `BeforeDetach -> DetachSucceeded -> ExchangeDisplacedVerified ->
                                // PreUnlink -> Disposed` ALL fit strictly before mutating `target`!
                                let ex_ver_key = (
                                    target.display().to_string(),
                                    sp.display().to_string(),
                                    *staging_dev_ino,
                                );
                                let ex_ver_len =
                                    if verified_displaced_tuples.borrow().contains(&ex_ver_key) {
                                        0u64
                                    } else {
                                        serde_json::to_vec(&CodexCompWalLine {
                                            thread_id: Some(id.to_string()),
                                            backup_dev_ino: None,
                                            record: CodexCompWalRecord::ExchangeDisplacedVerified {
                                                target_path: ex_ver_key.0.clone(),
                                                swap_path: ex_ver_key.1.clone(),
                                                staging_dev_ino: *staging_dev_ino,
                                            },
                                        })?
                                        .len() as u64
                                            + 1
                                    };
                                // R37 P0-06 / R39 P0-06: Preflight mandatory `ExchangeDisplacedVerified`
                                // headroom strictly BEFORE entering swap-back so native `RENAME_EXCHANGE`
                                // (which bypasses `secondary_detach_wal`) NEVER mutates the namespace
                                // without room for its mandatory disposition append!
                                let pending_q_reserve = self.reserve(None);
                                if ex_ver_len > 0 || pending_q_reserve > 0 {
                                    preflight_codex_wal_capacity(
                                        codex_home,
                                        id,
                                        ex_ver_len.saturating_add(pending_q_reserve),
                                        CodexWalWriteClass::RecoveryDisposition,
                                        "native swap-back ExchangeDisplacedVerified capacity preflight (R37 P0-06 / R39 P0-06)",
                                    )?;
                                }
                                let outcome = restore_codex_swap(
                                    codex_home,
                                    id,
                                    crate::brain::archive::SwapBackRequest {
                                        dest: target,
                                        swap_path: sp,
                                        expected_dest_dev_ino: *expected_displaced_dev_ino,
                                        expected_dest_sha: expected_displaced_sha256,
                                        expected_swap_dev_ino: a_dev_ino,
                                        expected_swap_sha: Some(replacement_sha256.as_str()),
                                        restore_mode: Some((replacement_sha256.as_str(), 0o600)),
                                        preserve_tag: "codex-comp-finish",
                                        allow_exchange: true,
                                        allow_vacant_dest: true,
                                    },
                                    false,
                                    || {
                                        let extra = if verified_displaced_tuples
                                            .borrow()
                                            .contains(&ex_ver_key)
                                        {
                                            0
                                        } else {
                                            ex_ver_len
                                        };
                                        extra.saturating_add(self.reserve(None))
                                    },
                                    || self.record_disposition(target, sp, *staging_dev_ino),
                                )?;
                                if outcome
                                    == crate::brain::archive::SwapBackOutcome::PreservedConflict
                                {
                                    let after = probe_codex_target(target)?;
                                    if !codex_target_proven_replaced(
                                        &after,
                                        expected_displaced_sha256,
                                        *expected_displaced_dev_ino,
                                    ) {
                                        bail!(
                                            "Codex compensation swap-back preserved conflict while target {} is absent, non-regular, or still holds failed publication (preserving WAL; R15 Blocker #1)",
                                            target.display()
                                        );
                                    }
                                }
                            } else if target_is_already_a_same_inode {
                                // R28 P0-02 / R29 P0-A: Fallback `linkat(sp -> target)` completed
                                // before crash prior to `unlinkat(sp)` (`st_nlink == 2`): persist
                                // durable `ExchangeDisplacedVerified` strictly INSIDE the primitive!
                                let unlinked = crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                            sp,
                            target,
                            a_dev_ino,
                            replacement_sha256,
                            Some(0o600),
                            || self.record_disposition(target, sp, *staging_dev_ino),
                        )?;
                                if !unlinked {
                                    match fs::symlink_metadata(sp) {
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                        Err(e) => return Err(e.into()),
                                        Ok(_) => {
                                            bail!(
                                                "failed to unlink restored Codex swap hard-link alias {} (preserving WAL)",
                                                sp.display()
                                            );
                                        }
                                    }
                                }
                            } else if matches!(target_probe, CodexTargetProbe::NonRegular) {
                                bail!(
                                    "Codex compensation target {} is non-regular (symlink/dir); preserving staged preimage {} and WAL (R15 Blocker #1)",
                                    target.display(),
                                    sp.display()
                                );
                            } else {
                                // `target` already holds `A` (different inode) or an independent
                                // newer regular writer `C`: record durable disposition strictly BEFORE
                                // unlinking unused staging `A` (`R27` §3.1 / `R29` P0-A)!
                                self.record_disposition(target, sp, *staging_dev_ino)?;
                                let removed = crate::brain::archive::unlink_with_rescue_journal(
                                    sp,
                                    a_dev_ino,
                                    Some(replacement_sha256.as_str()),
                                    |q, phase| {
                                        append_codex_quarantine_phase_wal_with_class_and_extra(
                                            codex_home,
                                            id,
                                            sp,
                                            q,
                                            a_dev_ino,
                                            replacement_sha256,
                                            false,
                                            phase,
                                            CodexWalWriteClass::RecoveryDisposition,
                                            self.reserve(None),
                                        )
                                    },
                                    &|q, binding| {
                                        append_codex_quarantine_copy_rescue_wal(
                                            codex_home,
                                            id,
                                            sp,
                                            q,
                                            binding,
                                            self.reserve(None),
                                        )
                                    },
                                )?;
                                if !removed {
                                    match fs::symlink_metadata(sp) {
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                        Err(e) => return Err(e.into()),
                                        Ok(_) => {
                                            bail!(
                                                "failed to unlink unused Codex staging file {} (preserving WAL)",
                                                sp.display()
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    } else if cur_sha.eq_ignore_ascii_case(expected_displaced_sha256)
                        && expected_displaced_dev_ino.is_none_or(|exp| cur_dev_ino == Some(exp))
                    {
                        // R14 Blocker #1 & R23 §5.3: `swap_path` holds displaced FAILED publication `B`!
                        if let Some(b_dev_ino) = cur_dev_ino {
                            if target_dev_ino == Some(b_dev_ino) {
                                // R28 P0-02 / R29 P0-A: Persist durable `ExchangeDisplacedVerified`
                                // strictly INSIDE the primitive before unlinking the 2-link alias `sp`!
                                let unlinked_pair = crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                            sp,
                            target,
                            b_dev_ino,
                            expected_displaced_sha256,
                            None,
                            || self.record_disposition(target, sp, *staging_dev_ino),
                        )?;
                                if !unlinked_pair {
                                    match fs::symlink_metadata(sp) {
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                        Err(e) => return Err(e.into()),
                                        Ok(_) => {
                                            bail!(
                                                "failed to drop interrupted 2-link quarantine alias {} sharing inode with failed Codex publication {} (preserving WAL; R23 §5.3)",
                                                sp.display(),
                                                target.display()
                                            );
                                        }
                                    }
                                }
                                deferred_absent_swaps.push(idx);
                                continue;
                            }
                            // R27 §3.1 / R29 P0-A: `sp` holds verified displaced failed `B` — durably
                            // record `ExchangeDisplacedVerified` STRICTLY BEFORE unlinking `B`!
                            self.record_disposition(target, sp, *staging_dev_ino)?;
                            let removed = crate::brain::archive::unlink_with_rescue_journal(
                                sp,
                                b_dev_ino,
                                Some(expected_displaced_sha256.as_str()),
                                |q, phase| {
                                    append_codex_quarantine_phase_wal_with_class_and_extra(
                                        codex_home,
                                        id,
                                        sp,
                                        q,
                                        b_dev_ino,
                                        expected_displaced_sha256,
                                        false,
                                        phase,
                                        CodexWalWriteClass::RecoveryDisposition,
                                        self.reserve(None),
                                    )
                                },
                                &|q, binding| {
                                    append_codex_quarantine_copy_rescue_wal(
                                        codex_home,
                                        id,
                                        sp,
                                        q,
                                        binding,
                                        self.reserve(None),
                                    )
                                },
                            )?;
                            if !removed {
                                match fs::symlink_metadata(sp) {
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => return Err(e.into()),
                                    Ok(_) => {
                                        bail!(
                                            "failed to unlink displaced failed Codex publication {} (preserving WAL; R14 Blocker #1)",
                                            sp.display()
                                        );
                                    }
                                }
                            }
                        }
                        if target_is_absent || target_is_failed_b {
                            deferred_absent_swaps.push(idx);
                        }
                    } else if let Some(c_dev_ino) = cur_dev_ino {
                        // R22/R23 §6.2: A create-only `.tmp-*` staging filename was NEVER exchanged with
                        // `target` and can NEVER hold a displaced object from `target` — preserve any
                        // independent replacement `C` untouched without renaming `C` into `target`!
                        if is_codex_create_only_tmp_name(sp) {
                            deferred_absent_swaps.push(idx);
                            continue;
                        }
                        // R23/R24 §3.2 & §5.4 / R29 P0-A / R33 P0-01:
                        // - If `target` is VACANT OR exchange provenance is `Contradicted`, persist
                        //   durable disposition strictly BEFORE unlinking/preserving `sp`!
                        // - If `target` is occupied AND provenance is `Unobserved` (and not a same-inode
                        //   2-link alias), fail closed preserving `target`, `sp`, backup, and WAL!
                        let unexpected_disp = self.classify_swap(
                            target_path,
                            sp,
                            *staging_dev_ino,
                            *expected_displaced_dev_ino,
                            cur_dev_ino,
                        );
                        if target_is_absent
                            || unexpected_disp == CodexSwapUnexpectedDisposition::Contradicted
                        {
                            if cur_dev_ino == target_dev_ino {
                                if !crate::brain::archive::unlink_same_inode_private_alias_if_nlink2_with_disposition(
                            sp,
                            target,
                            cur_dev_ino,
                            || self.record_disposition(target, sp, *staging_dev_ino),
                        )? {
                            bail!(
                                "refusing to preserve or unlink Codex fallback sibling {} sharing inode with target {} while st_nlink != 2 (R18 #8)",
                                sp.display(),
                                target.display()
                            );
                        }
                            } else {
                                let _ = crate::brain::archive::preserve_unexpected_displaced_noreplace_with_disposition(
                            target,
                            sp,
                            "codex-comp",
                            cur_dev_ino,
                            || self.record_disposition(target, sp, *staging_dev_ino),
                        )?;
                            }
                            deferred_absent_swaps.push(idx);
                            continue;
                        }
                        // `swap_path` holds an unexpected 3rd-party writer `C` while `target` is
                        // occupied: drop any already-restored 2-link alias (persisting disposition
                        // strictly before unlink — `R29` P0-A!) before swapping `C` back or failing closed!
                        if !crate::brain::archive::unlink_same_inode_private_alias_if_nlink2_with_disposition(
                    sp,
                    target,
                    cur_dev_ino,
                    || self.record_disposition(target, sp, *staging_dev_ino),
                )? {
                    if unexpected_disp == CodexSwapUnexpectedDisposition::Unobserved {
                        bail!(
                            "unobserved Codex exchange swap sibling {} holds unexpected occupant {:?} while target {} is occupied without durable ExchangeDisplacedObserved record; refusing unverified promotion and preserving target, swap sibling, backup, and WAL (R33 P0-01)",
                            sp.display(),
                            c_dev_ino,
                            target.display()
                        );
                    }
                    let ex_ver_key = (
                        target.display().to_string(),
                        sp.display().to_string(),
                        *staging_dev_ino,
                    );
                    let ex_ver_len = if verified_displaced_tuples.borrow().contains(&ex_ver_key) {
                        0u64
                    } else {
                        serde_json::to_vec(&CodexCompWalLine {
                            thread_id: Some(id.to_string()),
                            backup_dev_ino: None,
                            record: CodexCompWalRecord::ExchangeDisplacedVerified {
                                target_path: ex_ver_key.0.clone(),
                                swap_path: ex_ver_key.1.clone(),
                                staging_dev_ino: *staging_dev_ino,
                            },
                        })?
                        .len() as u64
                            + 1
                    };
                    // R37 P0-06 / R39 P0-06: Preflight mandatory `ExchangeDisplacedVerified`
                    // headroom strictly BEFORE entering strict-occupied swap-back so native
                    // `RENAME_EXCHANGE` NEVER mutates the namespace without room for it!
                    let pending_q_reserve = self.reserve(None);
                    if ex_ver_len > 0 || pending_q_reserve > 0 {
                        preflight_codex_wal_capacity(
                            codex_home,
                            id,
                            ex_ver_len.saturating_add(pending_q_reserve),
                            CodexWalWriteClass::RecoveryDisposition,
                            "strict-occupied swap-back ExchangeDisplacedVerified capacity preflight (R37 P0-06 / R39 P0-06)",
                        )?;
                    }
                    let outcome =
                        restore_codex_swap(
                            codex_home,
                            id,
                            crate::brain::archive::SwapBackRequest {
                                dest: target,
                                swap_path: sp,
                                expected_dest_dev_ino: *staging_dev_ino,
                                expected_dest_sha: replacement_sha256,
                                expected_swap_dev_ino: c_dev_ino,
                                expected_swap_sha: None,
                                restore_mode: None,
                                preserve_tag: "codex-comp",
                                allow_exchange: true,
                                allow_vacant_dest: false,
                            },
                            true,
                            || {
                                let extra = if verified_displaced_tuples.borrow().contains(&ex_ver_key) {
                                    0
                                } else {
                                    ex_ver_len
                                };
                                extra.saturating_add(self.reserve(None))
                            },
                            || self.record_disposition(target, sp, *staging_dev_ino),
                        )?;
                    if outcome == crate::brain::archive::SwapBackOutcome::PreservedConflict {
                        let after = probe_codex_target(target)?;
                        if !codex_target_proven_replaced(
                            &after,
                            expected_displaced_sha256,
                            *expected_displaced_dev_ino,
                        ) {
                            deferred_absent_swaps.push(idx);
                        }
                    }
                }
                    }
                }
                CodexCompWalRecord::CreateOnlyStaging {
                    target_path,
                    staging_path,
                    staging_dev_ino,
                    replacement_sha256,
                    ..
                } => {
                    // R22 §6.2: Create-only `.tmp-*` staging has distinct recovery semantics from
                    // exchanged `.swap-*`: it NEVER displaced anything from `target_path`!
                    // - If `staging_path` holds our exact staged `A`, drop the redundant alias (or
                    //   unused temp) cleanly;
                    // - If `staging_path` holds an independent replacement `C` (e.g., rejected during
                    //   `before_publish`), LEAVE `C` COMPLETELY UNTOUCHED (NEVER rename `C` into a
                    //   vacant `target_path` and NEVER delete `C`!) and defer to Pass 2 to restore `A`
                    //   from durable `.bak`!
                    if !staging_path.is_empty() {
                        let sp = Path::new(staging_path);
                        let target = Path::new(target_path);
                        let mut iso_modes: Vec<((u64, u64), &str, u32)> = Vec::new();
                        if let Some(st_id) = staging_dev_ino {
                            iso_modes.push((*st_id, replacement_sha256.as_str(), 0o600));
                            crate::brain::archive::recover_interrupted_iso_sibling_if_owned(
                                sp, *st_id, &iso_modes,
                            )?;
                        } else {
                            crate::brain::archive::recover_interrupted_iso_sibling(sp, &iso_modes)?;
                        }
                        if let Some(st_id) = staging_dev_ino
                            && fs::symlink_metadata(sp).is_ok()
                        {
                            let unlinked_alias =
                        crate::brain::archive::unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                            sp,
                            target,
                            *st_id,
                            replacement_sha256,
                            Some(0o600),
                            || Ok(()),
                        )?;
                            if !unlinked_alias && fs::symlink_metadata(sp).is_ok() {
                                // Unlink ONLY if `sp` still holds our exact `(st_id, replacement_sha256)`;
                                // if an independent file `C` replaced `sp`, `DifferentInode` preserves `C`!
                                let _ =
                                    crate::brain::archive::unlink_regular_if_owned_held_fd_gated(
                                        sp,
                                        Some(*st_id),
                                        replacement_sha256,
                                        None,
                                    )?;
                            }
                        }
                    }
                    deferred_absent_swaps.push(idx);
                }
                CodexCompWalRecord::QuarantineDetachOutcome { .. }
                | CodexCompWalRecord::LegacyQuarantineDetachOutcome { .. }
                | CodexCompWalRecord::QuarantineCopyRescue { .. }
                | CodexCompWalRecord::ExchangeDisplacedObserved { .. }
                | CodexCompWalRecord::ExchangeDisplacedVerified { .. }
                | CodexCompWalRecord::Committed { .. }
                | CodexCompWalRecord::CompactionStaging { .. }
                | CodexCompWalRecord::Compacted { .. } => {}
            }
        }

        Ok(deferred_absent_swaps)
    }

    fn compact_if_needed(&self, wal_path: &Path) -> Result<()> {
        let (id, codex_home) = (self.id, self.codex_home);
        if fs::symlink_metadata(wal_path)?.len() > (MAX_CODEX_COMP_WAL_BYTES - 64 * 1024) as u64 {
            let mut live_wal = read_and_validate_codex_comp_wal(codex_home, id, wal_path)?;
            if !live_wal.is_committed {
                compact_codex_comp_wal_if_near_cap(codex_home, id, wal_path, &mut live_wal)?;
            }
        }

        Ok(())
    }
    fn reconcile_absent_swaps(
        &self,
        deferred_absent_swaps: Vec<usize>,
        orig_backup_identities: &BTreeMap<String, Option<Inode>>,
    ) -> Result<()> {
        let (id, codex_home, records) = (self.id, self.codex_home, &self.records);
        // Pass 2 (`R12` Blocker #1 & `R15` Blocker #1): for any `Swap` / `CreateOnlyStaging` record
        // whose restoration is still pending, require AFFIRMATIVE proof of a regular-file replacement
        // differing from failed `B` before skipping!
        for idx in deferred_absent_swaps {
            if let CodexCompWalRecord::Swap {
                target_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            }
            | CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                replacement_sha256,
                expected_displaced_sha256,
                expected_displaced_dev_ino,
                backup_path,
                ..
            } = &records[idx]
            {
                let target = Path::new(target_path);
                let target_probe = probe_codex_target(target)?;
                if codex_target_proven_replaced(
                    &target_probe,
                    expected_displaced_sha256,
                    *expected_displaced_dev_ino,
                ) {
                    continue;
                }
                if matches!(target_probe, CodexTargetProbe::NonRegular) {
                    bail!(
                        "Codex compensation target {} is non-regular (symlink/dir); refusing to retire durable backup or WAL (R15 Blocker #1)",
                        target.display()
                    );
                }
                let target_is_absent = matches!(target_probe, CodexTargetProbe::Absent);
                let Some(bak_str) = backup_path.as_deref() else {
                    bail!(
                        "Codex compensation for {} is incomplete (target still holds failed publication or is absent) and no durable preimage backup exists; refusing to retire compensation WAL (R12 Blocker #1)",
                        target.display()
                    );
                };
                let bak = Path::new(bak_str);
                let backup_bytes = crate::brain::archive::read_regular_bounded_no_follow(
            bak,
            crate::brain::archive::MAX_DRY_MASTER_BYTES,
        )
        .with_context(|| {
            format!(
                "failed to read durable Codex preimage backup {} while failed publication remains at {} (preserving WAL; R12 Blocker #1)",
                bak.display(),
                target.display()
            )
        })?;
                let bak_sha = sha256::hex_bytes(&backup_bytes);
                if !bak_sha.eq_ignore_ascii_case(replacement_sha256) {
                    bail!(
                        "durable Codex preimage backup {} digest mismatch ({bak_sha} != {replacement_sha256}); refusing to overwrite {} or retire WAL",
                        bak.display(),
                        target.display()
                    );
                }
                let orig_bak_id = orig_backup_identities.get(bak_str).copied().flatten();
                if target_is_absent {
                    if crate::brain::archive::publish_atomic_no_replace_with_owner_and_staging_wal(
                        target,
                        &backup_bytes,
                        0o600,
                        |stg_id, stg_path| {
                            if let Some(sp) = stg_path {
                                // R20 Blocker #2 / R35 P1-01: Propagate ONLY creation-time
                                // `orig_bak_id` AND classify this mandatory recovery restoration write
                                // under `RecoveryDisposition`!
                                append_codex_comp_wal_for_thread_with_class(
                                    codex_home,
                                    id,
                                    orig_bak_id,
                                    &CodexCompWalRecord::CreateOnlyStaging {
                                        target_path: target.display().to_string(),
                                        staging_path: sp.display().to_string(),
                                        staging_dev_ino: stg_id,
                                        replacement_sha256: replacement_sha256.clone(),
                                        expected_displaced_sha256: expected_displaced_sha256
                                            .clone(),
                                        expected_displaced_dev_ino: *expected_displaced_dev_ino,
                                        backup_path: Some(bak_str.to_string()),
                                    },
                                    CodexWalWriteClass::RecoveryDisposition,
                                )?;
                            }
                            Ok(())
                        },
                    )?
                    .is_none()
                    {
                        bail!(
                            "Codex rollout {} reappeared concurrently during durable-backup compensation; retry reconciliation",
                            target.display()
                        );
                    }
                } else {
                    let live_stat = match target_probe {
                        CodexTargetProbe::Regular { stat, .. } => stat,
                        _ => None,
                    };
                    // R35 P1-04: Pin the replay `Swap` record's `expected_displaced_dev_ino` to the
                    // freshly verified `live_stat` identity (falling back to `*expected_displaced_dev_ino`
                    // on non-Unix) so `ExchangeDisplacedObserved { preimage_verified: true }` agrees on
                    // restart even when the historical record had `expected_displaced_dev_ino: None`!
                    let replay_expected_displaced_dev_ino = live_stat
                        .map(|(d, i, _, _, _)| (d, i))
                        .or(*expected_displaced_dev_ino);
                    let mut originating_swap_path: Option<String> = None;
                    let res =
                        crate::brain::archive::replace_atomic_checked_preimage_mode_with_full_wal(
                            target,
                            &backup_bytes,
                            0o600,
                            live_stat,
                            Some(expected_displaced_sha256.as_str()),
                            |stg_id, sp| {
                                if let Some(sp) = sp {
                                    let sp_str = sp.display().to_string();
                                    let paired_swap_path = if is_codex_fallback_quarantine_name(&sp)
                                    {
                                        originating_swap_path.clone()
                                    } else {
                                        originating_swap_path = Some(sp_str.clone());
                                        None
                                    };
                                    append_codex_comp_wal_for_thread_with_class(
                                        codex_home,
                                        id,
                                        orig_bak_id,
                                        &CodexCompWalRecord::Swap {
                                            target_path: target.display().to_string(),
                                            swap_path: sp_str,
                                            staging_dev_ino: stg_id,
                                            replacement_sha256: replacement_sha256.clone(),
                                            expected_displaced_sha256: expected_displaced_sha256
                                                .clone(),
                                            expected_displaced_dev_ino:
                                                replay_expected_displaced_dev_ino,
                                            backup_path: Some(bak_str.to_string()),
                                            paired_swap_path,
                                        },
                                        CodexWalWriteClass::RecoveryDisposition,
                                    )?;
                                }
                                Ok(())
                            },
                            |stg_id, sp, obs_id| {
                                self.record_observation(target, sp, stg_id, obs_id)
                            },
                            |stg_id, sp| self.record_disposition(target, sp, stg_id),
                        )?;
                    if res != crate::brain::archive::CheckedReplaceResult::Replaced {
                        let after = probe_codex_target(target)?;
                        if !codex_target_proven_replaced(
                            &after,
                            expected_displaced_sha256,
                            *expected_displaced_dev_ino,
                        ) {
                            bail!(
                                "Codex durable-backup compensation did not establish a valid regular-file replacement at {} (preserving WAL; R15 Blocker #1)",
                                target.display()
                            );
                        }
                    }
                }
            }
        }

        Ok(())
    }
    fn finish_removals(&self) -> Result<()> {
        let (id, codex_home, records) = (self.id, self.codex_home, &self.records);
        for rec in records {
            if let CodexCompWalRecord::QuarantineUnlink {
                target_path,
                expected_dev_ino,
                expected_sha256,
                ..
            } = rec
            {
                let target = Path::new(target_path);
                let before = probe_codex_target(target)?;
                if codex_target_matches_failed_b(&before, expected_sha256, Some(*expected_dev_ino))
                {
                    let _ = crate::brain::archive::unlink_with_rescue_journal(
                        target,
                        *expected_dev_ino,
                        Some(expected_sha256.as_str()),
                        |q, phase| {
                            append_codex_quarantine_phase_wal_with_class(
                                codex_home,
                                id,
                                target,
                                q,
                                *expected_dev_ino,
                                expected_sha256,
                                false,
                                phase,
                                CodexWalWriteClass::RecoveryDisposition,
                            )
                        },
                        &|q, binding| {
                            append_codex_quarantine_copy_rescue_wal(
                                codex_home, id, target, q, binding, 0,
                            )
                        },
                    )?;
                }
            }
        }

        // R20 Blocker #7: If a prior crash happened AFTER unlinking a restored Codex swap hard-link
        // alias and BEFORE `fchmod(0o600)`, finish restoring `0o600` on our verified single-link
        // restored target BEFORE retiring the WAL!
        for rec in records {
            if let CodexCompWalRecord::Swap {
                target_path,
                staging_dev_ino: Some(a_id),
                replacement_sha256,
                ..
            }
            | CodexCompWalRecord::CreateOnlyStaging {
                target_path,
                staging_dev_ino: Some(a_id),
                replacement_sha256,
                ..
            } = rec
            {
                crate::brain::archive::restore_frozen_single_link_mode_if_verified(
                    Path::new(target_path),
                    &[(*a_id, replacement_sha256.as_str(), 0o600)],
                )?;
            }
        }

        Ok(())
    }
}
