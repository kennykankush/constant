//! Reconcile private edit copies before an interrupted removal can complete.
//! With a source, authenticate both files before unlinking. Once the source
//! is absent, preserve the last readable descriptor through receipt cleanup.

use super::*;
use std::cell::RefCell;
use std::ffi::CString;
use std::os::unix::io::{AsRawFd, OwnedFd};

type ReceiptHandle = (String, CString, File);

pub(super) struct CopyRecovery<'a> {
    pub dir_fd: &'a OwnedFd,
    pub quarantine_path: &'a Path,
    pub parent: &'a Path,
    pub pfx: &'a str,
    pub allowed_src_names: [&'a str; 3],
    pub owned_id: (u64, u64),
    pub wal_copy_rescue_bindings: &'a [CopyEditRescueBinding],
    pub on_copy_rescue_bind: Option<CopyRescueBindGate<'a>>,
    pub replacement_bindings: &'a RefCell<Vec<CopyEditRescueBinding>>,
    pub rescued_notes: &'a RefCell<Vec<String>>,
}

struct SourceReplayCandidate {
    rcpt: CopyEditRescueReceipt,
    rcpt_pin: Option<(String, CString, File, libc::stat)>,
    rescue_file: File,
    res_st: libc::stat,
}

struct OrphanRescueItem {
    source_name: String,
    rescue_name: String,
    rescue_id: (u64, u64),
    rescue_sha: String,
    rescue_len: u64,
    rescue_file: File,
    res_st: libc::stat,
    active_rcpt: Option<ReceiptHandle>,
}

struct ReplaySource<'a> {
    path: &'a Path,
    name: &'a str,
    mode: libc::mode_t,
    receipt: &'a CopyEditRescueReceipt,
}

impl CopyRecovery<'_> {
    // Both paths must visit the same slots in deterministic order.
    fn receipt_names(&self) -> Vec<String> {
        let Self {
            pfx,
            allowed_src_names,
            ..
        } = *self;
        let mut rcpt_candidates: Vec<String> = Vec::new();
        for src_nm in allowed_src_names {
            let src_pfx = short_sibling_prefix(src_nm);
            for cand_pfx in [pfx, src_pfx] {
                for rslot in 0..DETERMINISTIC_EDIT_RESCUE_SLOTS {
                    let cand_rn =
                        deterministic_copy_rescue_receipt_name_slot(cand_pfx, src_nm, rslot);
                    if !rcpt_candidates.contains(&cand_rn) {
                        rcpt_candidates.push(cand_rn);
                    }
                }
            }
        }

        rcpt_candidates
    }

    fn candidates(
        &self,
        entry_fname: &str,
        exp_orig_sha: &str,
    ) -> Result<Vec<SourceReplayCandidate>> {
        let Self {
            dir_fd,
            owned_id,
            wal_copy_rescue_bindings,
            ..
        } = *self;
        let rcpt_candidates = self.receipt_names();
        let mut replay_candidates: Vec<SourceReplayCandidate> = Vec::new();
        for cand_rn in &rcpt_candidates {
            let rcpt_c = CString::new(cand_rn.as_bytes())?;
            match read_verified_copy_rescue_receipt_in_dir_fd(
                dir_fd.as_raw_fd(),
                &rcpt_c,
                RescueRead::Source(entry_fname),
                owned_id,
                exp_orig_sha,
            )? {
                CopyRescueReceiptLookup::Verified(v) => {
                    let VerifiedCopyRescueReceipt {
                        rcpt,
                        rcpt_file,
                        rcpt_st,
                        rescue_file,
                        res_st,
                    } = *v;
                    replay_candidates.push(SourceReplayCandidate {
                        rcpt,
                        rcpt_pin: Some((cand_rn.clone(), rcpt_c, rcpt_file, rcpt_st)),
                        rescue_file,
                        res_st,
                    });
                }
                CopyRescueReceiptLookup::NotApplicable
                | CopyRescueReceiptLookup::DamagedMatchingReceipt { .. }
                | CopyRescueReceiptLookup::InconclusiveReceipt { .. } => {}
            }
        }
        for wb in wal_copy_rescue_bindings {
            if let Some((rescue_file, res_st)) = verify_copy_rescue_binding_in_dir_fd(
                dir_fd.as_raw_fd(),
                wb,
                RescueRead::Source(entry_fname),
                owned_id,
                exp_orig_sha,
            )? {
                replay_candidates.push(SourceReplayCandidate {
                    rcpt: CopyEditRescueReceipt {
                        schema: COPY_EDIT_RESCUE_RECEIPT_SCHEMA.to_string(),
                        source_name: wb.source_name.clone(),
                        source_dev_ino: wb.source_dev_ino,
                        source_size: wb.source_size,
                        source_sha256: wb.source_sha256.clone(),
                        expected_orig_sha256: wb.expected_orig_sha256.clone(),
                        rescue_name: wb.rescue_name.clone(),
                        rescue_dev_ino: wb.rescue_dev_ino,
                        supersedes_rescue_name: None,
                        supersedes_rcpt_names: Vec::new(),
                    },
                    rcpt_pin: None,
                    rescue_file,
                    res_st,
                });
            }
        }

        Ok(replay_candidates)
    }

    pub(super) fn replay_source(
        &self,
        entry_c: &CString,
        entry_path: &Path,
        entry_fname: &str,
        exp_orig_sha: &str,
        emit_pre_unlink_once: impl Fn() -> Result<()>,
    ) -> Result<bool> {
        let Self {
            dir_fd,
            owned_id,
            rescued_notes,
            ..
        } = *self;
        let replay_candidates = self.candidates(entry_fname, exp_orig_sha)?;
        for cand in replay_candidates {
            let SourceReplayCandidate {
                rcpt,
                mut rcpt_pin,
                mut rescue_file,
                res_st,
            } = cand;
            let entry_raw = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    entry_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if entry_raw < 0 {
                continue;
            }
            use std::os::unix::io::FromRawFd as _;
            let entry_file = unsafe { File::from_raw_fd(entry_raw) };
            let mut entry_st: libc::stat = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)]
            if unsafe { libc::fstat(entry_file.as_raw_fd(), &mut entry_st) } != 0
                || (entry_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (entry_st.st_dev as u64, entry_st.st_ino as u64) != owned_id
                || (entry_st.st_nlink as u64) < 1
                || (entry_st.st_size as u64) != rcpt.source_size
            {
                continue;
            }
            #[allow(clippy::unnecessary_cast)]
            let entry_nlink = entry_st.st_nlink as u64;
            let entry_orig_mode = entry_st.st_mode & 0o7777;
            let mut entry_held = HeldExclusiveFile {
                file: entry_file,
                flock_active: false,
                #[cfg(target_os = "linux")]
                lease_active: false,
                restore_mode: None,
            };
            #[cfg(test)]
            let skip_open_fd_replay = TEST_RECONCILE_SKIP_OPEN_FD_CHECK_ONCE.get();
            #[cfg(not(test))]
            let skip_open_fd_replay = false;
            if let Err(reason) =
                acquire_exclusive_fd_guard_in_place(&mut entry_held, &entry_st, skip_open_fd_replay)
            {
                bail!(
                    "retryable contention acquiring exclusive guard on copy-rescued quarantine {} during restart replay: {reason} (R41 P0-03)",
                    entry_path.display()
                );
            }
            let mut entry_hash_ok = true;
            for _ in 0..2 {
                match stream_hash_file_bounded(&mut entry_held.file, MAX_DRY_MASTER_BYTES) {
                    Ok((sha, len))
                        if len == rcpt.source_size
                            && sha.eq_ignore_ascii_case(&rcpt.source_sha256) => {}
                    _ => {
                        entry_hash_ok = false;
                        break;
                    }
                }
            }
            if !entry_hash_ok {
                continue;
            }
            let rescue_c = CString::new(rcpt.rescue_name.as_bytes())?;
            let check_replay_pair_pinned = |src_fd: libc::c_int,
                                            rpin: &Option<(String, CString, File, libc::stat)>|
             -> Result<bool> {
                if let Some((_, rcpt_c, rcpt_file, rcpt_st)) = rpin {
                    #[allow(clippy::unnecessary_cast)]
                    let rcpt_id = (rcpt_st.st_dev as u64, rcpt_st.st_ino as u64);
                    let mut cur_rcpt: libc::stat = unsafe { std::mem::zeroed() };
                    let rcpt_ok = verify_published_entry_matches_id(
                        dir_fd.as_raw_fd(),
                        rcpt_c,
                        rcpt_id,
                        rcpt_file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        && unsafe { libc::fstat(rcpt_file.as_raw_fd(), &mut cur_rcpt) } == 0
                        && cur_rcpt.st_size == rcpt_st.st_size
                        && cur_rcpt.st_mtime == rcpt_st.st_mtime
                        && cur_rcpt.st_mtime_nsec == rcpt_st.st_mtime_nsec
                        && cur_rcpt.st_ctime == rcpt_st.st_ctime
                        && cur_rcpt.st_ctime_nsec == rcpt_st.st_ctime_nsec;
                    if !rcpt_ok {
                        return Ok(false);
                    }
                }
                let mut cur_r: libc::stat = unsafe { std::mem::zeroed() };
                let r_ok = verify_published_entry_matches_id(
                    dir_fd.as_raw_fd(),
                    &rescue_c,
                    rcpt.rescue_dev_ino,
                    rescue_file.as_raw_fd(),
                )
                .unwrap_or(false)
                    && unsafe { libc::fstat(rescue_file.as_raw_fd(), &mut cur_r) } == 0
                    && cur_r.st_size == res_st.st_size
                    && cur_r.st_mtime == res_st.st_mtime
                    && cur_r.st_mtime_nsec == res_st.st_mtime_nsec
                    && cur_r.st_ctime == res_st.st_ctime
                    && cur_r.st_ctime_nsec == res_st.st_ctime_nsec;
                if !r_ok {
                    return Ok(false);
                }
                let mut cur_ed: libc::stat = unsafe { std::mem::zeroed() };
                let mut cur_ef: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                let e_ok = unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        entry_c.as_ptr(),
                        &mut cur_ed,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                    && unsafe { libc::fstat(src_fd, &mut cur_ef) } == 0
                    && (cur_ed.st_mode & libc::S_IFMT) == libc::S_IFREG
                    && (cur_ed.st_dev as u64, cur_ed.st_ino as u64) == owned_id
                    && (cur_ef.st_dev as u64, cur_ef.st_ino as u64) == owned_id
                    && (cur_ef.st_nlink as u64) == entry_nlink
                    && cur_ed.st_size == entry_st.st_size
                    && cur_ed.st_mtime == entry_st.st_mtime
                    && cur_ed.st_mtime_nsec == entry_st.st_mtime_nsec
                    && cur_ed.st_ctime == entry_st.st_ctime
                    && cur_ed.st_ctime_nsec == entry_st.st_ctime_nsec
                    && cur_ef.st_size == entry_st.st_size
                    && cur_ef.st_mtime == entry_st.st_mtime
                    && cur_ef.st_mtime_nsec == entry_st.st_mtime_nsec
                    && cur_ef.st_ctime == entry_st.st_ctime
                    && cur_ef.st_ctime_nsec == entry_st.st_ctime_nsec;
                Ok(e_ok)
            };
            let recheck_replay_exclusive = |eh: &HeldExclusiveFile| -> Option<String> {
                #[cfg(test)]
                if TEST_COPY_RESCUE_INJECT_REPLAY_LEASE_ERRNO_ONCE.replace(false) {
                    return ExclusiveFdRecheck::LeaseQueryError {
                        reason: "F_GETLEASE syscall query failed (lease state unknown)",
                        errno: Some(libc::EBADF),
                    }
                    .detailed_reason();
                }
                recheck_exclusive_fd_before_unlink(eh, &entry_st, skip_open_fd_replay)
                    .detailed_reason()
            };
            if let Some(reason) = recheck_replay_exclusive(&entry_held) {
                bail!(
                    "exclusive guard lost on copy-rescued quarantine {} before PreUnlink: {reason} (R41 P0-03 / R42 R37-P1-05)",
                    entry_path.display()
                );
            }
            if !check_replay_pair_pinned(entry_held.file.as_raw_fd(), &rcpt_pin)? {
                continue;
            }
            emit_pre_unlink_once()?;
            if let Some(reason) = recheck_replay_exclusive(&entry_held) {
                bail!(
                    "exclusive guard lost on copy-rescued quarantine {} during PreUnlink: {reason} (R41 P0-03 / R42 R37-P1-05)",
                    entry_path.display()
                );
            }
            if !check_replay_pair_pinned(entry_held.file.as_raw_fd(), &rcpt_pin)? {
                bail!(
                    "copy-rescue pair ({}, {}) drifted during PreUnlink callback; preserving both (R40 P1-02 / R41 P0-03)",
                    entry_path.display(),
                    rcpt.rescue_name
                );
            }
            unlinkat_checked(
                dir_fd.as_raw_fd(),
                entry_c,
                &format!("copy-rescued quarantine alias {}", entry_path.display()),
            )?;
            // R41 P0-03 / R42 P0-02 A & B / R42 P1-03 / R43 P1-03:
            // KEEP `entry_held`, `rescue_file`, and `rcpt_open` ALL OPEN through EVERY
            // terminal `fsync_dir_fd_strict` AND post-hash joint revalidation!
            let mut rcpt_open: Option<(String, CString, File)> =
                rcpt_pin.take().map(|(rn, rc, rf, _)| (rn, rc, rf));
            let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            #[cfg(test)]
            TEST_COPY_RESCUE_REPLAY_AFTER_SYNC_HOOK.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb(Path::new(&rcpt.rescue_name));
                }
            });
            let verify_replay_pair_joint_intact =
                |rf: &mut File, sf: &mut File, fire_final_hook: bool| -> bool {
                    let mut r_pre: libc::stat = unsafe { std::mem::zeroed() };
                    if !verify_published_entry_matches_id(
                        dir_fd.as_raw_fd(),
                        &rescue_c,
                        rcpt.rescue_dev_ino,
                        rf.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        || unsafe { libc::fstat(rf.as_raw_fd(), &mut r_pre) } != 0
                        || r_pre.st_size != res_st.st_size
                        || r_pre.st_mtime != res_st.st_mtime
                        || r_pre.st_mtime_nsec != res_st.st_mtime_nsec
                        || r_pre.st_ctime != res_st.st_ctime
                        || r_pre.st_ctime_nsec != res_st.st_ctime_nsec
                    {
                        return false;
                    }
                    if !matches!(
                        stream_hash_file_bounded(rf, MAX_DRY_MASTER_BYTES),
                        Ok((sha, len))
                            if len == rcpt.source_size
                                && sha.eq_ignore_ascii_case(&rcpt.source_sha256)
                    ) {
                        return false;
                    }
                    let mut s_pre: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(sf.as_raw_fd(), &mut s_pre) } != 0
                        || s_pre.st_size != entry_st.st_size
                        || s_pre.st_mtime != entry_st.st_mtime
                        || s_pre.st_mtime_nsec != entry_st.st_mtime_nsec
                    {
                        return false;
                    }
                    if !matches!(
                        stream_hash_file_bounded(sf, MAX_DRY_MASTER_BYTES),
                        Ok((sha, len))
                            if len == rcpt.source_size
                                && sha.eq_ignore_ascii_case(&rcpt.source_sha256)
                    ) {
                        return false;
                    }
                    #[cfg(test)]
                    if fire_final_hook {
                        TEST_COPY_RESCUE_REPLAY_DURING_FINAL_SOURCE_HASH_HOOK.with(|cell| {
                            if let Some(cb) = cell.borrow_mut().as_mut() {
                                cb(Path::new(&rcpt.rescue_name));
                            }
                        });
                    }
                    #[cfg(not(test))]
                    let _ = fire_final_hook;
                    // R42 P0-02 A: Final O(1) JOINT REVALIDATION strictly AFTER ALL streamed
                    // reads verifying BOTH `rescue_c`/`rf` AND `sf` (`size + mtime + ctime`)!
                    let mut r_post: libc::stat = unsafe { std::mem::zeroed() };
                    let mut s_post: libc::stat = unsafe { std::mem::zeroed() };
                    verify_published_entry_matches_id(
                        dir_fd.as_raw_fd(),
                        &rescue_c,
                        rcpt.rescue_dev_ino,
                        rf.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        && unsafe { libc::fstat(rf.as_raw_fd(), &mut r_post) } == 0
                        && r_post.st_size == res_st.st_size
                        && r_post.st_mtime == res_st.st_mtime
                        && r_post.st_mtime_nsec == res_st.st_mtime_nsec
                        && r_post.st_ctime == res_st.st_ctime
                        && r_post.st_ctime_nsec == res_st.st_ctime_nsec
                        && unsafe { libc::fstat(sf.as_raw_fd(), &mut s_post) } == 0
                        && s_post.st_size == s_pre.st_size
                        && s_post.st_mtime == s_pre.st_mtime
                        && s_post.st_mtime_nsec == s_pre.st_mtime_nsec
                        && s_post.st_ctime == s_pre.st_ctime
                        && s_post.st_ctime_nsec == s_pre.st_ctime_nsec
                };

            let source = ReplaySource {
                name: entry_fname,
                path: entry_path,
                mode: entry_orig_mode,
                receipt: &rcpt,
            };
            if !verify_replay_pair_joint_intact(&mut rescue_file, &mut entry_held.file, false) {
                let mut prior_errs = Vec::new();
                if let Err(se) = sync_res {
                    prior_errs.push(format!("initial directory fsync failed ({se})"));
                }
                let fresh_res = self.republish(
                    &source,
                    exp_orig_sha,
                    &mut entry_held,
                    &mut rcpt_open,
                    prior_errs,
                );
                drop(rcpt_open);
                drop(entry_held);
                drop(rescue_file);
                let fresh_name = fresh_res?;
                rescued_notes.borrow_mut().push(fresh_name);
                return Ok(true);
            }
            if let Err(se) = sync_res {
                let rcpt_lbl = rcpt_open
                    .as_ref()
                    .map(|(rn, _, _)| rn.clone())
                    .unwrap_or_else(|| "<wal-binding>".to_string());
                drop(rcpt_open);
                drop(entry_held);
                drop(rescue_file);
                return Err(se).context(format!(
            "copy-rescue {} verified after unlink of {} BUT directory fsync failed; preserving receipt {rcpt_lbl} (R41 P0-03)",
            rcpt.rescue_name,
            entry_path.display()
        ));
            }
            // Durable unlink + intact rescue verified: NOW retire the receipt strictly
            // while STILL keeping `entry_held` and `rescue_file` open through the
            // receipt-cleanup sync AND final post-hash joint revalidation (`R42` P0-02)!
            let rcpt_retire_err = if let Some((rn, rc, rf_rcpt)) = rcpt_open.take() {
                let r = retire_open_copy_rescue_receipt_strict(
                    dir_fd.as_raw_fd(),
                    &rc,
                    &rf_rcpt,
                    owned_id,
                    exp_orig_sha,
                    &rn,
                );
                if r.is_err() {
                    rcpt_open = Some((rn, rc, rf_rcpt));
                } else {
                    drop(rf_rcpt);
                }
                r.err()
            } else {
                None
            };
            let final_sync = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            let final_r_ok =
                verify_replay_pair_joint_intact(&mut rescue_file, &mut entry_held.file, true);
            if !final_r_ok {
                let mut prior_errs = Vec::new();
                if let Some(re) = rcpt_retire_err {
                    prior_errs.push(format!("receipt retirement failed ({re:#})"));
                }
                if let Err(se) = final_sync {
                    prior_errs.push(format!(
                        "final receipt-cleanup directory fsync failed ({se})"
                    ));
                }
                let fresh_res = self.republish(
                    &source,
                    exp_orig_sha,
                    &mut entry_held,
                    &mut rcpt_open,
                    prior_errs,
                );
                drop(rcpt_open);
                drop(entry_held);
                drop(rescue_file);
                let fresh_name = fresh_res?;
                rescued_notes.borrow_mut().push(fresh_name);
                return Ok(true);
            }
            drop(rcpt_open);
            drop(entry_held);
            drop(rescue_file);
            let mut final_errs = Vec::new();
            if let Some(re) = rcpt_retire_err {
                final_errs.push(format!("receipt retirement failed ({re:#})"));
            }
            if let Err(se) = final_sync {
                final_errs.push(format!("final directory fsync failed ({se})"));
            }
            if !final_errs.is_empty() {
                bail!(
                    "copy-rescue {} verified for {} BUT {} (R41 P0-03 / R42 P1-03)",
                    rcpt.rescue_name,
                    entry_path.display(),
                    final_errs.join("; AND ")
                );
            }
            rescued_notes.borrow_mut().push(rcpt.rescue_name);
            return Ok(true);
        }

        Ok(false)
    }

    fn republish(
        &self,
        source: &ReplaySource<'_>,
        exp_orig_sha: &str,
        eh: &mut HeldExclusiveFile,
        rcpt_slot: &mut Option<ReceiptHandle>,
        prior_errs: Vec<String>,
    ) -> Result<String> {
        let Self {
            dir_fd,
            owned_id,
            pfx,
            on_copy_rescue_bind,
            replacement_bindings,
            wal_copy_rescue_bindings,
            ..
        } = *self;
        let ReplaySource {
            path: entry_path,
            name: entry_fname,
            mode: entry_orig_mode,
            receipt: rcpt,
        } = *source;
        const MAX_REPLAY_RETRY_ROUNDS: u8 = 4;
        let mut issues = prior_errs;
        let mut superseded_name = rcpt.rescue_name.clone();
        let format_issues = |errs: &[String]| -> String {
            if errs.is_empty() {
                String::new()
            } else {
                format!("; AND {}", errs.join("; AND "))
            }
        };
        for retry_round in 0..MAX_REPLAY_RETRY_ROUNDS {
            let retry_res = rescue_held_fd_if_changed_returning_handle_in_dir_fd(
                dir_fd.as_raw_fd(),
                eh,
                entry_orig_mode,
                None,
                exp_orig_sha,
                None,
                pfx,
                entry_fname,
                entry_fname,
                false,
                None,
                false,
            );
            let mut fresh = match retry_res {
                Ok(Ok(handle)) => handle,
                Ok(Err(other_out)) => {
                    let extra = format_issues(&issues);
                    bail!(
                        "copy-rescue {} drifted during restart sync for {} and retry preservation did not publish fresh copy ({other_out:?}) (R41 P0-03 / R42 P0-02 / R43 P2){extra}",
                        rcpt.rescue_name,
                        entry_path.display()
                    );
                }
                Err(re) => {
                    let extra = format_issues(&issues);
                    return Err(re).context(format!(
                    "copy-rescue {} drifted during restart sync for {} AND retry preservation from held source failed (R41 P0-03 / R42 P0-02 / R43 P2){extra}",
                    rcpt.rescue_name,
                    entry_path.display()
                ));
                }
            };
            let fresh_c = CString::new(fresh.name.as_bytes())?;
            let verify_fresh_and_held_pinned =
                |fh: &mut VerifiedPublishedRescueHandle, src: &mut HeldExclusiveFile| -> bool {
                    let mut sf_pre: libc::stat = unsafe { std::mem::zeroed() };
                    if !verify_published_entry_matches_id(
                        dir_fd.as_raw_fd(),
                        &fresh_c,
                        fh.id,
                        fh.file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        || unsafe { libc::fstat(src.file.as_raw_fd(), &mut sf_pre) } != 0
                    {
                        return false;
                    }
                    let Ok((f_sha, f_len)) =
                        stream_hash_file_bounded(&mut fh.file, MAX_DRY_MASTER_BYTES)
                    else {
                        return false;
                    };
                    let Ok((s_sha, s_len)) =
                        stream_hash_file_bounded(&mut src.file, MAX_DRY_MASTER_BYTES)
                    else {
                        return false;
                    };
                    if f_len != fh.len
                        || f_len != s_len
                        || !f_sha.eq_ignore_ascii_case(&fh.sha256)
                        || !f_sha.eq_ignore_ascii_case(&s_sha)
                        || f_sha.eq_ignore_ascii_case(exp_orig_sha)
                    {
                        return false;
                    }
                    let mut ff_post: libc::stat = unsafe { std::mem::zeroed() };
                    let mut sf_post: libc::stat = unsafe { std::mem::zeroed() };
                    verify_published_entry_matches_id(
                        dir_fd.as_raw_fd(),
                        &fresh_c,
                        fh.id,
                        fh.file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        && unsafe { libc::fstat(fh.file.as_raw_fd(), &mut ff_post) } == 0
                        && ff_post.st_size == fh.st.st_size
                        && ff_post.st_mtime == fh.st.st_mtime
                        && ff_post.st_mtime_nsec == fh.st.st_mtime_nsec
                        && ff_post.st_ctime == fh.st.st_ctime
                        && ff_post.st_ctime_nsec == fh.st.st_ctime_nsec
                        && unsafe { libc::fstat(src.file.as_raw_fd(), &mut sf_post) } == 0
                        && sf_post.st_size == sf_pre.st_size
                        && sf_post.st_mtime == sf_pre.st_mtime
                        && sf_post.st_mtime_nsec == sf_pre.st_mtime_nsec
                        && sf_post.st_ctime == sf_pre.st_ctime
                        && sf_post.st_ctime_nsec == sf_pre.st_ctime_nsec
                };

            // The old source may already be absent. Both receipt-based and
            // journal-only replays need a durable pointer to the new copy.
            let mut fresh_auth_rcpt: Option<AuthenticatedCopyReceipt> = None;
            let mut replacement_durable = false;
            {
                let sup_rcpt = CopyEditRescueReceipt {
                    schema: COPY_EDIT_RESCUE_RECEIPT_SCHEMA.to_string(),
                    source_name: rcpt.source_name.clone(),
                    source_dev_ino: owned_id,
                    source_size: fresh.len,
                    source_sha256: fresh.sha256.clone(),
                    expected_orig_sha256: exp_orig_sha.to_string(),
                    rescue_name: fresh.name.clone(),
                    rescue_dev_ino: fresh.id,
                    supersedes_rescue_name: Some(superseded_name.clone()),
                    supersedes_rcpt_names: Vec::new(),
                };
                match publish_and_authenticate_copy_rescue_receipt_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    pfx,
                    entry_fname,
                    &sup_rcpt,
                    0,
                ) {
                    Ok(Some((_, ar))) => {
                        fresh_auth_rcpt = Some(ar);
                    }
                    Ok(None) => {}
                    Err(pe) => {
                        issues.push(format!("superseding receipt publication failed ({pe:#})"));
                    }
                }
                if fresh_auth_rcpt.is_some() {
                    replacement_durable = true;
                }
                if (!replacement_durable || !wal_copy_rescue_bindings.is_empty())
                    && let Some(bind) = on_copy_rescue_bind
                {
                    let binding = sup_rcpt.binding();
                    match bind(&binding) {
                        Ok(()) => {
                            replacement_bindings.borrow_mut().push(binding);
                            replacement_durable = true;
                        }
                        Err(e) => issues.push(format!("replacement journal append failed ({e:#})")),
                    }
                }
            }
            if !replacement_durable {
                issues.push(format!(
                    "could not record the surviving copy at {}",
                    fresh.name
                ));
            }
            let mut old_rcpt_retire_failed = false;
            if replacement_durable && let Some((old_rn, old_rc, old_rf)) = rcpt_slot.take() {
                if let Err(re) = retire_open_copy_rescue_receipt_strict(
                    dir_fd.as_raw_fd(),
                    &old_rc,
                    &old_rf,
                    owned_id,
                    exp_orig_sha,
                    &old_rn,
                ) {
                    issues.push(format!("receipt retirement failed ({re:#})"));
                    old_rcpt_retire_failed = true;
                    // Retain `old_rf` open slot handle if we retry another round,
                    // AND keep `fresh_auth_rcpt` durably on disk!
                    *rcpt_slot = Some((old_rn, old_rc, old_rf));
                } else {
                    drop(old_rf);
                }
            }
            // Only retire `fresh_auth_rcpt` if obsolete receipt retirement succeeded!
            if !old_rcpt_retire_failed
                && wal_copy_rescue_bindings.is_empty()
                && let Some(ar) = fresh_auth_rcpt.take()
            {
                if let Err(re) = retire_open_copy_rescue_receipt_strict(
                    dir_fd.as_raw_fd(),
                    &ar.rcpt_c,
                    &ar.rcpt_f,
                    owned_id,
                    exp_orig_sha,
                    &ar.rcpt_name,
                ) {
                    issues.push(format!("superseding receipt retirement failed ({re:#})"));
                }
                drop(ar);
            }
            let r_sync = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            #[cfg(test)]
            TEST_COPY_RESCUE_REPLAY_RETRY_AFTER_SYNC_HOOK.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb(Path::new(&fresh.name));
                }
            });
            let fresh_survives = verify_fresh_and_held_pinned(&mut fresh, eh);
            if let Err(se) = r_sync {
                issues.push(format!("directory fsync failed ({se})"));
            }
            if fresh_survives {
                let fresh_name = fresh.name.clone();
                drop(fresh);
                drop(fresh_auth_rcpt);
                if !issues.is_empty() {
                    bail!(
                        "copy-rescue {} drifted during restart sync for {}; fresh edit copy verified at {fresh_name} BUT {} (R41 P0-03 / R42 P0-02 / R43 P1-03)",
                        rcpt.rescue_name,
                        entry_path.display(),
                        issues.join("; AND ")
                    );
                }
                return Ok(fresh_name);
            }
            superseded_name = fresh.name.clone();
            drop(fresh);
            drop(fresh_auth_rcpt);
            if retry_round + 1 == MAX_REPLAY_RETRY_ROUNDS {
                let extra = format_issues(&issues);
                bail!(
                    "copy-rescue retry publication {superseded_name} for {} drifted during post-sync verification across {MAX_REPLAY_RETRY_ROUNDS} rounds (R42 P0-02){extra}",
                    entry_path.display()
                );
            }
        }
        unreachable!()
    }

    /// Collect and authenticate all slots before deciding which damaged receipts
    /// are superseded. A replacement can sort after the receipt it supersedes.
    pub(super) fn reconcile_orphans(
        &self,
        exp_orig_sha: &str,
        disposed_any: bool,
        stat_entry_id: impl Fn(&CString, &Path) -> Result<Option<(u64, u64)>>,
    ) -> Result<()> {
        let Self {
            dir_fd,
            parent,
            quarantine_path,
            owned_id,
            allowed_src_names,
            wal_copy_rescue_bindings,
            replacement_bindings,
            ..
        } = *self;
        let rcpt_candidates = self.receipt_names();
        let mut inconclusive_slots: Vec<(String, String)> = Vec::new();
        let mut verified_slots: Vec<(String, CString, VerifiedCopyRescueReceipt)> = Vec::new();
        let mut damaged_slots: Vec<(String, CString, CopyEditRescueReceipt, Option<File>, String)> =
            Vec::new();
        for cand_rn in &rcpt_candidates {
            let rcpt_c = CString::new(cand_rn.as_bytes())?;
            match read_verified_copy_rescue_receipt_in_dir_fd(
                dir_fd.as_raw_fd(),
                &rcpt_c,
                RescueRead::Orphan,
                owned_id,
                exp_orig_sha,
            )? {
                CopyRescueReceiptLookup::NotApplicable => {}
                CopyRescueReceiptLookup::InconclusiveReceipt { reason } => {
                    inconclusive_slots.push((cand_rn.clone(), reason));
                }
                CopyRescueReceiptLookup::DamagedMatchingReceipt {
                    rcpt,
                    rcpt_file,
                    reason,
                } => {
                    if allowed_src_names.contains(&rcpt.source_name.as_str()) {
                        damaged_slots.push((cand_rn.clone(), rcpt_c, *rcpt, rcpt_file, reason));
                    }
                }
                CopyRescueReceiptLookup::Verified(v) => {
                    if allowed_src_names.contains(&v.rcpt.source_name.as_str()) {
                        verified_slots.push((cand_rn.clone(), rcpt_c, *v));
                    }
                }
            }
        }

        // Compute transitive superseding chains anchored in `verified_slots` (`R43` P1-01 / P1-03).
        let mut superseded_rescue_names: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        let mut superseded_rcpt_names: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for (_, _, v) in &verified_slots {
            if let Some(ref sup_r) = v.rcpt.supersedes_rescue_name {
                superseded_rescue_names.insert((v.rcpt.source_name.clone(), sup_r.clone()));
            }
            for sr in &v.rcpt.supersedes_rcpt_names {
                superseded_rcpt_names.insert(sr.clone());
            }
        }
        loop {
            let before_len = superseded_rescue_names.len() + superseded_rcpt_names.len();
            for (_, _, d_rcpt, d_file_opt, _) in &damaged_slots {
                if d_file_opt.is_some()
                    && superseded_rescue_names
                        .contains(&(d_rcpt.source_name.clone(), d_rcpt.rescue_name.clone()))
                {
                    if let Some(ref prev_r) = d_rcpt.supersedes_rescue_name {
                        superseded_rescue_names
                            .insert((d_rcpt.source_name.clone(), prev_r.clone()));
                    }
                    for sr in &d_rcpt.supersedes_rcpt_names {
                        superseded_rcpt_names.insert(sr.clone());
                    }
                }
            }
            if superseded_rescue_names.len() + superseded_rcpt_names.len() == before_len {
                break;
            }
        }

        let mut superseded_damaged_rcpts: Vec<(String, CString, File)> = Vec::new();
        for (cand_rn, rcpt_c, d_rcpt, d_file_opt, reason) in damaged_slots {
            let is_superseded = d_file_opt.is_some()
                && superseded_rescue_names
                    .contains(&(d_rcpt.source_name.clone(), d_rcpt.rescue_name.clone()));
            if is_superseded && let Some(df) = d_file_opt {
                superseded_damaged_rcpts.push((cand_rn, rcpt_c, df));
            } else {
                bail!(
                    "matching copy-rescue receipt {cand_rn} for {} references missing or damaged rescue copy {} ({reason}); refusing silent Disposed and preserving evidence (R41 P1-01 / R42 P1-03 / R43 P1-03)",
                    quarantine_path.display(),
                    d_rcpt.rescue_name
                );
            }
        }

        // Authenticate WAL-backed `CopyEditRescueBinding`s whose source is already absent!
        let mut wal_verified_orphans: Vec<(CopyEditRescueBinding, File, libc::stat)> = Vec::new();
        let mut wal_unverified_missing_orphan: Option<String> = None;
        for wb in wal_copy_rescue_bindings
            .iter()
            .chain(replacement_bindings.borrow().iter())
        {
            if wb.source_dev_ino != owned_id
                || !wb.expected_orig_sha256.eq_ignore_ascii_case(exp_orig_sha)
                || !allowed_src_names.contains(&wb.source_name.as_str())
            {
                continue;
            }
            let src_c = CString::new(wb.source_name.as_bytes())?;
            if stat_entry_id(&src_c, &parent.join(&wb.source_name))? == Some(owned_id) {
                continue;
            }
            if let Some((rf, rst)) = verify_copy_rescue_binding_in_dir_fd(
                dir_fd.as_raw_fd(),
                wb,
                RescueRead::Orphan,
                owned_id,
                exp_orig_sha,
            )? {
                wal_verified_orphans.push((wb.clone(), rf, rst));
            } else if wal_unverified_missing_orphan.is_none() {
                wal_unverified_missing_orphan = Some(wb.rescue_name.clone());
            }
        }
        if wal_verified_orphans.is_empty()
            && verified_slots.is_empty()
            && let Some(missing_rn) = wal_unverified_missing_orphan
        {
            bail!(
                "WAL copy-rescue binding for {} references missing or damaged rescue copy {missing_rn}; refusing silent Disposed and preserving evidence (R43 P1-01)",
                quarantine_path.display()
            );
        }

        let wal_authenticated_any = !wal_verified_orphans.is_empty();
        for (cand_rn, reason) in &inconclusive_slots {
            if !superseded_rcpt_names.contains(cand_rn) && !disposed_any && !wal_authenticated_any {
                bail!(
                    "inconclusive copy-rescue receipt {cand_rn} for {} ({reason}); refusing silent Disposed and preserving evidence (R42 P1-03)",
                    quarantine_path.display()
                );
            }
        }

        let mut orphan_items: Vec<OrphanRescueItem> = Vec::new();
        let mut covered_rescue_names: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for (cand_rn, rcpt_c, v) in verified_slots {
            let VerifiedCopyRescueReceipt {
                rcpt,
                rcpt_file,
                rcpt_st: _,
                rescue_file,
                res_st,
            } = v;
            let src_c = CString::new(rcpt.source_name.as_bytes())?;
            if stat_entry_id(&src_c, &parent.join(&rcpt.source_name))? != Some(owned_id) {
                covered_rescue_names.insert(rcpt.rescue_name.clone());
                orphan_items.push(OrphanRescueItem {
                    source_name: rcpt.source_name,
                    rescue_name: rcpt.rescue_name,
                    rescue_id: rcpt.rescue_dev_ino,
                    rescue_sha: rcpt.source_sha256,
                    rescue_len: rcpt.source_size,
                    rescue_file,
                    res_st,
                    active_rcpt: Some((cand_rn, rcpt_c, rcpt_file)),
                });
            }
        }
        for (wb, rf, rst) in wal_verified_orphans {
            if !covered_rescue_names.contains(&wb.rescue_name) {
                covered_rescue_names.insert(wb.rescue_name.clone());
                orphan_items.push(OrphanRescueItem {
                    source_name: wb.source_name,
                    rescue_name: wb.rescue_name,
                    rescue_id: wb.rescue_dev_ino,
                    rescue_sha: wb.source_sha256,
                    rescue_len: wb.source_size,
                    rescue_file: rf,
                    res_st: rst,
                    active_rcpt: None,
                });
            }
        }

        let mut pending_superseded = superseded_damaged_rcpts;
        for item in orphan_items {
            self.preserve_orphan(item, exp_orig_sha, &mut pending_superseded)?;
        }
        if !pending_superseded.is_empty() {
            let names: Vec<String> = pending_superseded
                .iter()
                .map(|(n, _, _)| n.clone())
                .collect();
            drop(pending_superseded);
            bail!(
                "superseded copy-rescue receipts [{}] could not be retired for {}; refusing silent Disposed (R43 P1-03)",
                names.join(", "),
                quarantine_path.display()
            );
        }

        Ok(())
    }

    fn preserve_orphan(
        &self,
        item: OrphanRescueItem,
        exp_orig_sha: &str,
        pending_superseded: &mut Vec<ReceiptHandle>,
    ) -> Result<()> {
        let Self {
            dir_fd,
            quarantine_path,
            owned_id,
            pfx,
            on_copy_rescue_bind,
            rescued_notes,
            ..
        } = *self;
        const MAX_ORPHAN_PRESERVE_ROUNDS: u8 = 4;
        let mut rescue_held = HeldExclusiveFile {
            file: item.rescue_file,
            flock_active: false,
            #[cfg(target_os = "linux")]
            lease_active: false,
            restore_mode: None,
        };
        let mut cur_rescue_name = item.rescue_name;
        let mut cur_rescue_c = CString::new(cur_rescue_name.as_bytes())?;
        let mut cur_rescue_id = item.rescue_id;
        let mut cur_res_st = item.res_st;
        let mut cur_rescue_sha = item.rescue_sha;
        let mut cur_rescue_len = item.rescue_len;
        let mut cur_active_rcpt = item.active_rcpt;
        let mut orphan_issues: Vec<String> = Vec::new();
        let mut orphan_preserved_name: Option<String> = None;

        let check_orphan_rescue_intact = |rc: &CString,
                                          rid: (u64, u64),
                                          rf: &mut File,
                                          rst: &libc::stat,
                                          rsha: &str,
                                          rlen: u64|
         -> bool {
            let mut cur_r: libc::stat = unsafe { std::mem::zeroed() };
            if !verify_published_entry_matches_id(dir_fd.as_raw_fd(), rc, rid, rf.as_raw_fd())
                .unwrap_or(false)
                || unsafe { libc::fstat(rf.as_raw_fd(), &mut cur_r) } != 0
                || cur_r.st_size != rst.st_size
                || cur_r.st_mtime != rst.st_mtime
                || cur_r.st_mtime_nsec != rst.st_mtime_nsec
                || cur_r.st_ctime != rst.st_ctime
                || cur_r.st_ctime_nsec != rst.st_ctime_nsec
            {
                return false;
            }
            if !matches!(
                stream_hash_file_bounded(rf, MAX_DRY_MASTER_BYTES),
                Ok((sha, len)) if len == rlen && sha.eq_ignore_ascii_case(rsha)
            ) {
                return false;
            }
            let mut post_r: libc::stat = unsafe { std::mem::zeroed() };
            verify_published_entry_matches_id(dir_fd.as_raw_fd(), rc, rid, rf.as_raw_fd())
                .unwrap_or(false)
                && unsafe { libc::fstat(rf.as_raw_fd(), &mut post_r) } == 0
                && post_r.st_size == rst.st_size
                && post_r.st_mtime == rst.st_mtime
                && post_r.st_mtime_nsec == rst.st_mtime_nsec
                && post_r.st_ctime == rst.st_ctime
                && post_r.st_ctime_nsec == rst.st_ctime_nsec
        };

        for round in 0..MAX_ORPHAN_PRESERVE_ROUNDS {
            let pre_sync = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            #[cfg(test)]
            if round == 0 {
                TEST_ORPHAN_RESCUE_BEFORE_RETIRE_SYNC_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb(Path::new(&cur_rescue_name));
                    }
                });
            }
            let still_intact = check_orphan_rescue_intact(
                &cur_rescue_c,
                cur_rescue_id,
                &mut rescue_held.file,
                &cur_res_st,
                &cur_rescue_sha,
                cur_rescue_len,
            );
            if still_intact {
                if let Err(se) = pre_sync {
                    drop(cur_active_rcpt);
                    drop(rescue_held);
                    return Err(se).with_context(|| {
                format!(
                    "copy-rescue {cur_rescue_name} verified for {} BUT directory fsync failed; preserving receipt (R43 P0-01)",
                    quarantine_path.display()
                )
            });
                }
                // Retire superseded obsolete receipts strictly BEFORE retiring `cur_active_rcpt`!
                let mut superseded_retire_err: Option<anyhow::Error> = None;
                let mut remaining_superseded: Vec<(String, CString, File)> = Vec::new();
                for (sr_name, sr_c, sr_f) in pending_superseded.drain(..) {
                    if let Err(re) = retire_open_copy_rescue_receipt_strict(
                        dir_fd.as_raw_fd(),
                        &sr_c,
                        &sr_f,
                        owned_id,
                        exp_orig_sha,
                        &sr_name,
                    ) {
                        if superseded_retire_err.is_none() {
                            superseded_retire_err = Some(re);
                        }
                        remaining_superseded.push((sr_name, sr_c, sr_f));
                    } else {
                        drop(sr_f);
                    }
                }
                *pending_superseded = remaining_superseded;
                if let Some(sre) = superseded_retire_err {
                    // Keep `cur_active_rcpt` durably on disk so next restart still sees it!
                    drop(cur_active_rcpt);
                    drop(rescue_held);
                    return Err(sre).with_context(|| {
                format!(
                    "copy-rescue {cur_rescue_name} verified for {} BUT retiring superseded copy-rescue receipt failed (R43 P1-03)",
                    quarantine_path.display()
                )
            });
                }
                let retire_res = if let Some((rn, rc, rf_rcpt)) = cur_active_rcpt.take() {
                    let r = retire_open_copy_rescue_receipt_strict(
                        dir_fd.as_raw_fd(),
                        &rc,
                        &rf_rcpt,
                        owned_id,
                        exp_orig_sha,
                        &rn,
                    );
                    if r.is_err() {
                        cur_active_rcpt = Some((rn, rc, rf_rcpt));
                    } else {
                        drop(rf_rcpt);
                    }
                    r
                } else {
                    Ok(())
                };
                let post_retire_sync = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                #[cfg(test)]
                TEST_ORPHAN_RESCUE_AFTER_RETIRE_SYNC_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb(Path::new(&cur_rescue_name));
                    }
                });
                let still_intact_after = check_orphan_rescue_intact(
                    &cur_rescue_c,
                    cur_rescue_id,
                    &mut rescue_held.file,
                    &cur_res_st,
                    &cur_rescue_sha,
                    cur_rescue_len,
                );
                if still_intact_after {
                    drop(cur_active_rcpt);
                    drop(rescue_held);
                    if let Err(re) = retire_res {
                        orphan_issues.push(format!("receipt retirement failed ({re:#})"));
                    }
                    if let Err(se) = post_retire_sync {
                        orphan_issues.push(format!(
                            "directory fsync after receipt retirement failed ({se})"
                        ));
                    }
                    if !orphan_issues.is_empty() {
                        bail!(
                            "copy-rescue {cur_rescue_name} verified for {} BUT {} (R42 P1-03 / R43 P0-01)",
                            quarantine_path.display(),
                            orphan_issues.join("; AND ")
                        );
                    }
                    orphan_preserved_name = Some(cur_rescue_name);
                    break;
                }
                if let Err(re) = retire_res {
                    orphan_issues.push(format!("receipt retirement failed ({re:#})"));
                }
                if let Err(se) = post_retire_sync {
                    orphan_issues.push(format!("post-retirement directory fsync failed ({se})"));
                }
            } else if let Err(se) = pre_sync {
                orphan_issues.push(format!("pre-retirement directory fsync failed ({se})"));
            }

            // R43 P0-01: The orphan rescue pathname disappeared or drifted while
            // `rescue_held.file` is STILL OPEN! Republish verified bytes from
            // `rescue_held.file` and establish durable recovery evidence BEFORE closing!
            if round + 1 == MAX_ORPHAN_PRESERVE_ROUNDS {
                drop(cur_active_rcpt);
                drop(rescue_held);
                let extra = if orphan_issues.is_empty() {
                    String::new()
                } else {
                    format!("; AND {}", orphan_issues.join("; AND "))
                };
                bail!(
                    "orphan copy-rescue {cur_rescue_name} for {} drifted across {MAX_ORPHAN_PRESERVE_ROUNDS} recovery rounds (R43 P0-01){extra}",
                    quarantine_path.display()
                );
            }
            let rescue_mode = cur_res_st.st_mode & 0o7777;
            let fresh_res = rescue_held_fd_if_changed_returning_handle_in_dir_fd(
                dir_fd.as_raw_fd(),
                &mut rescue_held,
                rescue_mode,
                None,
                exp_orig_sha,
                None,
                pfx,
                &item.source_name,
                &item.source_name,
                false,
                None,
                false,
            );
            let fresh = match fresh_res {
                Ok(Ok(h)) => h,
                Ok(Err(other_out)) => {
                    drop(cur_active_rcpt);
                    drop(rescue_held);
                    bail!(
                        "orphan copy-rescue {cur_rescue_name} disappeared for {} and republication did not produce a rescue ({other_out:?}) (R43 P0-01); prior issues: {}",
                        quarantine_path.display(),
                        orphan_issues.join("; ")
                    );
                }
                Err(re) => {
                    drop(cur_active_rcpt);
                    drop(rescue_held);
                    return Err(re).with_context(|| {
                format!(
                    "orphan copy-rescue {cur_rescue_name} disappeared for {} AND republication from open rescue descriptor failed (R43 P0-01); prior issues: {}",
                    quarantine_path.display(), orphan_issues.join("; ")
                )
            });
                }
            };
            // Publish durable recovery evidence pointing to `fresh` strictly BEFORE
            // dropping the previous open rescue descriptor or retiring any old receipt!
            let rep_rcpt = CopyEditRescueReceipt {
                schema: COPY_EDIT_RESCUE_RECEIPT_SCHEMA.to_string(),
                source_name: item.source_name.clone(),
                source_dev_ino: owned_id,
                source_size: fresh.len,
                source_sha256: fresh.sha256.clone(),
                expected_orig_sha256: exp_orig_sha.to_string(),
                rescue_name: fresh.name.clone(),
                rescue_dev_ino: fresh.id,
                supersedes_rescue_name: Some(cur_rescue_name.clone()),
                supersedes_rcpt_names: Vec::new(),
            };
            let mut durable_rcpt: Option<(String, CString, File)> = None;
            let mut rcpt_pub_err: Option<anyhow::Error> = None;
            match publish_and_authenticate_copy_rescue_receipt_in_dir_fd(
                dir_fd.as_raw_fd(),
                pfx,
                &item.source_name,
                &rep_rcpt,
                0,
            ) {
                Ok(Some((_, ar))) => {
                    durable_rcpt = Some((ar.rcpt_name, ar.rcpt_c, ar.rcpt_f));
                }
                Ok(None) => {}
                Err(pe) => rcpt_pub_err = Some(pe),
            }
            let wal_rebound_ok = match on_copy_rescue_bind {
                Some(bind) => match bind(&rep_rcpt.binding()) {
                    Ok(()) => true,
                    Err(e) => {
                        orphan_issues
                            .push(format!("persisting replacement binding failed ({e:#})"));
                        false
                    }
                },
                None => false,
            };
            if durable_rcpt.is_none() && !wal_rebound_ok {
                let sync_err_note = fsync_dir_fd_strict(dir_fd.as_raw_fd())
                    .err()
                    .map(|se| format!("; AND directory fsync failed ({se})"))
                    .unwrap_or_default();
                let fresh_nm = fresh.name.clone();
                drop(fresh);
                drop(cur_active_rcpt);
                drop(rescue_held);
                let pe_note = rcpt_pub_err
                    .map(|e| format!(" ({e:#})"))
                    .unwrap_or_default();
                bail!(
                    "orphan copy-rescue {cur_rescue_name} republished to {fresh_nm} for {} BUT durable replacement receipt could not be established{pe_note}{sync_err_note}; refusing silent Disposed (R43 P0-01); prior issues: {}",
                    quarantine_path.display(),
                    orphan_issues.join("; ")
                );
            }
            if let Some(old_ar) = cur_active_rcpt.take() {
                pending_superseded.push(old_ar);
            }
            cur_rescue_name = fresh.name;
            cur_rescue_c = CString::new(cur_rescue_name.as_bytes())?;
            cur_rescue_id = fresh.id;
            cur_res_st = fresh.st;
            cur_rescue_sha = fresh.sha256;
            cur_rescue_len = fresh.len;
            cur_active_rcpt = durable_rcpt;
            // Switch `rescue_held` to the freshly verified open descriptor ONLY AFTER
            // `fresh` is synced, content-verified, and durably referenced on disk!
            rescue_held.file = fresh.file;
        }
        if let Some(saved_nm) = orphan_preserved_name {
            rescued_notes.borrow_mut().push(saved_nm);
        }

        Ok(())
    }
}
