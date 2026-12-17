//! Swap-back decisions. The journal owner opens and checks both files before
//! choosing a path. Each path consumes the pinned swap descriptor exactly once.

use super::*;
use std::ffi::CString;
use std::os::unix::io::{AsRawFd, OwnedFd};

pub(super) struct SwapNames<'a> {
    pub request: SwapBackRequest<'a>,
    pub dir_fd: &'a OwnedFd,
    pub target_c: &'a CString,
    pub swap_c: &'a CString,
    pub pfx: &'a str,
    pub parent: &'a Path,
    pub s_st: libc::stat,
    pub effective_swap_sha: Option<&'a str>,
    pub record_disposition: &'a dyn Fn() -> Result<()>,
}

impl SwapNames<'_> {
    pub(super) fn preserve_conflict(&self) -> Result<SwapBackOutcome> {
        let Self {
            dir_fd,
            swap_c,
            pfx,
            parent,
            record_disposition,
            ..
        } = *self;
        let SwapBackRequest {
            preserve_tag,
            swap_path,
            expected_swap_dev_ino,
            ..
        } = self.request;
        let keep_name = format!(".{pfx}.recovered-conflict-{preserve_tag}");
        let keep_path = parent.join(&keep_name);
        let keep_c = CString::new(keep_name.as_bytes())?;
        preserve_conflict_noreplace_in_dir_fd_with_disposition(
            dir_fd.as_raw_fd(),
            swap_c,
            &keep_c,
            swap_path,
            &keep_path,
            Some(expected_swap_dev_ino),
            record_disposition,
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(SwapBackOutcome::PreservedConflict)
    }

    /// An existing hard link to the same inode requires separate disposition.
    /// A failed identity query must never select the ordinary conflict path.
    pub(super) fn same_inode(
        &self,
        target_recheck_errno: Option<i32>,
    ) -> Result<Option<SwapBackOutcome>> {
        let Self {
            dir_fd,
            target_c,
            swap_c,
            s_st,
            effective_swap_sha,
            record_disposition,
            ..
        } = *self;
        let SwapBackRequest {
            dest,
            swap_path,
            expected_swap_dev_ino,
            restore_mode,
            ..
        } = self.request;
        let mut cur_t: libc::stat = unsafe { std::mem::zeroed() };
        let recheck_err = if let Some(injected_errno) = target_recheck_errno {
            Some(std::io::Error::from_raw_os_error(injected_errno))
        } else if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut cur_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        if let Some(err) = recheck_err {
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(err).with_context(|| {
        format!(
            "failed to re-stat destination {} for same-inode identity guard (R20 Blocker #6)",
            dest.display()
        )
    });
        }
        if !matches!(cur_t.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFLNK)
            || cur_t.st_dev != s_st.st_dev
            || cur_t.st_ino != s_st.st_ino
        {
            return Ok(None);
        }
        if bracketed_same_inode_nlink_check_strict(
            dir_fd.as_raw_fd(),
            swap_c,
            target_c,
            true,
            Some(expected_swap_dev_ino),
            Some(2),
            2,
        )?
        .is_some()
        {
            let alias_is_reg = (cur_t.st_mode & libc::S_IFMT) == libc::S_IFREG;
            // R40 P1-04: Pin open FD + pre-disposition stat + verified content digest on the
            // shared inode STRICTLY BEFORE `record_disposition()`, verify no same-inode edit
            // occurred during `record_disposition()`, and re-verify pinned destination + bytes
            // strictly AFTER `unlinkat` + `fsync_dir` + mode restore before returning `Restored`!
            let mut alias_pinned: Option<(File, libc::stat, Option<String>)> = if alias_is_reg {
                let raw = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        target_c.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    )
                };
                if raw < 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed pinning shared destination {} before same-inode alias cleanup (R40 P1-04)",
                    dest.display()
                )
            });
                }
                use std::os::unix::io::FromRawFd as _;
                let mut f = unsafe { File::from_raw_fd(raw) };
                let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                if unsafe { libc::fstat(f.as_raw_fd(), &mut pre_st) } != 0
                    || (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (pre_st.st_dev as u64, pre_st.st_ino as u64) != expected_swap_dev_ino
                    || (pre_st.st_nlink as u64) != 2
                {
                    bail!(
                        "shared destination {} drifted while pinning before same-inode alias cleanup (R40 P1-04)",
                        dest.display()
                    );
                }
                let pinned_sha = if let Some(exp_sha) = effective_swap_sha {
                    let (s1, l1) = stream_hash_file_bounded(&mut f, MAX_DRY_MASTER_BYTES)?;
                    #[allow(clippy::unnecessary_cast)]
                    if l1 != (pre_st.st_size as u64) || !s1.eq_ignore_ascii_case(exp_sha) {
                        bail!(
                            "shared destination {} content disagrees with expected preimage before same-inode alias cleanup (R40 P1-04)",
                            dest.display()
                        );
                    }
                    Some(exp_sha.to_string())
                } else {
                    #[allow(clippy::unnecessary_cast)]
                    if (pre_st.st_size as u64) <= MAX_DRY_MASTER_BYTES {
                        let (s1, l1) = stream_hash_file_bounded(&mut f, MAX_DRY_MASTER_BYTES)?;
                        #[allow(clippy::unnecessary_cast)]
                        if l1 != (pre_st.st_size as u64) {
                            bail!(
                                "shared destination {} changed size during pre-disposition hash (R40 P1-04)",
                                dest.display()
                            );
                        }
                        Some(s1)
                    } else {
                        None
                    }
                };
                let mut after_pre_hash: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                if unsafe { libc::fstat(f.as_raw_fd(), &mut after_pre_hash) } != 0
                    || (after_pre_hash.st_nlink as u64) != 2
                    || after_pre_hash.st_size != pre_st.st_size
                    || after_pre_hash.st_mtime != pre_st.st_mtime
                    || after_pre_hash.st_mtime_nsec != pre_st.st_mtime_nsec
                    || after_pre_hash.st_ctime != pre_st.st_ctime
                    || after_pre_hash.st_ctime_nsec != pre_st.st_ctime_nsec
                {
                    bail!(
                        "shared destination {} drifted during pre-disposition hash before same-inode alias cleanup (R40 P1-04)",
                        dest.display()
                    );
                }
                Some((f, pre_st, pinned_sha))
            } else {
                None
            };
            let pre_symlink_sha = if !alias_is_reg {
                Some(readlink_target_sha256_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    target_c,
                )?)
            } else {
                None
            };

            // R28 P0-02 / R40 P1-04: Persist durable disposition STRICTLY BEFORE unlinking the
            // shared same-inode alias `swap_c`, then re-verify `st_nlink == 2` + same inode +
            // unchanged pre-unlink stat & bytes!
            record_disposition()?;
            if bracketed_same_inode_nlink_check_strict(
                dir_fd.as_raw_fd(),
                swap_c,
                target_c,
                true,
                Some(expected_swap_dev_ino),
                Some(2),
                2,
            )?
            .is_none()
            {
                bail!(
                    "private swap alias {} drifted during disposition callback before same-inode alias unlink for {}; preserving both (R28 P0-02)",
                    swap_path.display(),
                    dest.display()
                );
            }
            if let Some((ref mut f, ref pre_st, ref exp_sha_opt)) = alias_pinned {
                let mut post_disp_st: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                let meta_ok = unsafe { libc::fstat(f.as_raw_fd(), &mut post_disp_st) } == 0
                    && (post_disp_st.st_nlink as u64) == 2
                    && post_disp_st.st_size == pre_st.st_size
                    && post_disp_st.st_mtime == pre_st.st_mtime
                    && post_disp_st.st_mtime_nsec == pre_st.st_mtime_nsec
                    && post_disp_st.st_ctime == pre_st.st_ctime
                    && post_disp_st.st_ctime_nsec == pre_st.st_ctime_nsec;
                if !meta_ok {
                    bail!(
                        "shared destination {} changed metadata/content during disposition callback before same-inode alias unlink for {}; preserving both (R40 P1-04)",
                        dest.display(),
                        swap_path.display()
                    );
                }
                if let Some(exp_sha) = exp_sha_opt.as_deref() {
                    let (s2, l2) = stream_hash_file_bounded(f, MAX_DRY_MASTER_BYTES)?;
                    #[allow(clippy::unnecessary_cast)]
                    if l2 != (pre_st.st_size as u64) || !s2.eq_ignore_ascii_case(exp_sha) {
                        bail!(
                            "shared destination {} bytes changed during disposition callback before same-inode alias unlink for {}; preserving both (R40 P1-04)",
                            dest.display(),
                            swap_path.display()
                        );
                    }
                }
            } else if let Some(ref exp_sym) = pre_symlink_sha {
                let cur_sym = readlink_target_sha256_in_dir_fd(dir_fd.as_raw_fd(), target_c)?;
                if !cur_sym.eq_ignore_ascii_case(exp_sym) {
                    bail!(
                        "shared symlink destination {} changed target during disposition callback before same-inode alias unlink (R40 P1-04)",
                        dest.display()
                    );
                }
            }
            #[cfg(test)]
            TEST_SWAP_BACK_ALIAS_AFTER_HASH_BEFORE_UNLINK_HOOK.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb(swap_path);
                }
            });
            // R41 P0-01: Renew bracketed pathname identity + link-count verification (and O(1)
            // pinned descriptor stability) STRICTLY AFTER content hashing / `readlinkat` and
            // IMMEDIATELY BEFORE `unlinkat(swap_c)` so a concurrent swap-alias replacement
            // installed during hashing is NEVER deleted!
            if bracketed_same_inode_nlink_check_strict(
                dir_fd.as_raw_fd(),
                swap_c,
                target_c,
                true,
                Some(expected_swap_dev_ino),
                Some(2),
                2,
            )?
            .is_none()
            {
                bail!(
                    "private swap alias {} drifted after post-disposition verification before same-inode alias unlink for {}; refusing unverified unlink and preserving both (R41 P0-01)",
                    swap_path.display(),
                    dest.display()
                );
            }
            if let Some((ref f, ref pre_st, _)) = alias_pinned {
                let mut final_pre_unlink_st: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                let still_pinned = unsafe { libc::fstat(f.as_raw_fd(), &mut final_pre_unlink_st) }
                    == 0
                    && (final_pre_unlink_st.st_nlink as u64) == 2
                    && final_pre_unlink_st.st_size == pre_st.st_size
                    && final_pre_unlink_st.st_mtime == pre_st.st_mtime
                    && final_pre_unlink_st.st_mtime_nsec == pre_st.st_mtime_nsec
                    && final_pre_unlink_st.st_ctime == pre_st.st_ctime
                    && final_pre_unlink_st.st_ctime_nsec == pre_st.st_ctime_nsec;
                if !still_pinned {
                    bail!(
                        "shared destination {} changed metadata/content after post-disposition hash before same-inode alias unlink for {}; refusing unverified unlink (R41 P0-01)",
                        dest.display(),
                        swap_path.display()
                    );
                }
            }
            unlinkat_checked(
                dir_fd.as_raw_fd(),
                swap_c,
                &format!("restored swap hard-link alias {}", swap_path.display()),
            )?;
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            if let Some((exp_swap_sha, mode_bits)) = restore_mode {
                restore_frozen_single_link_mode_if_verified_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    target_c,
                    &[(expected_swap_dev_ino, exp_swap_sha, mode_bits)],
                )?;
            }
            #[cfg(test)]
            TEST_SWAP_BACK_ALIAS_AFTER_SYNC_HOOK.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb(dest);
                }
            });
            if let Some((mut f, pre_st, exp_sha_opt)) = alias_pinned {
                let ok = verify_restored_regular_dest_after_sync(
                    dir_fd.as_raw_fd(),
                    target_c,
                    &mut f,
                    expected_swap_dev_ino,
                    &pre_st,
                    exp_sha_opt.as_deref(),
                )?;
                drop(f);
                if !ok {
                    bail!(
                        "live destination {} drifted during same-inode alias swap-back; refusing silent Restored (R40 P1-04)",
                        dest.display()
                    );
                }
            } else if let Some(ref exp_sym) = pre_symlink_sha {
                let mut final_sym: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                let sym_ok = unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        target_c.as_ptr(),
                        &mut final_sym,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                    && (final_sym.st_mode & libc::S_IFMT) == libc::S_IFLNK
                    && (final_sym.st_dev as u64, final_sym.st_ino as u64) == expected_swap_dev_ino
                    && readlink_target_sha256_in_dir_fd(dir_fd.as_raw_fd(), target_c)
                        .is_ok_and(|s| s.eq_ignore_ascii_case(exp_sym));
                if !sym_ok {
                    bail!(
                        "live symlink destination {} drifted during same-inode alias swap-back; refusing silent Restored (R40 P1-04)",
                        dest.display()
                    );
                }
            }
            return Ok(Some(SwapBackOutcome::Restored));
        }
        bail!(
            "private swap alias {} still shares the exact same inode as destination {} with st_nlink != 2 (or drifted concurrently); refusing to rename into conflict file or retire recovery metadata (R18/R19 Finding #8)",
            swap_path.display(),
            dest.display()
        );
    }

    pub(super) fn still_matches(&self) -> Result<bool> {
        let Self {
            dir_fd,
            swap_c,
            s_st,
            effective_swap_sha,
            ..
        } = *self;
        let expected_swap_dev_ino = self.request.expected_swap_dev_ino;
        if let Some(exp_swap_sha) = effective_swap_sha {
            // Note: `require_single_link = false` permits legitimate multi-linked user preimages
            // (`st_nlink >= 2`, preserving frozen `0o400` in `pending_modes.jsonl` per R18 #7),
            // while `confirm_second_pass = true` enforces full two-pass SHA confirmation!
            return Ok(verify_dir_entry_matches_dev_ino_and_sha_inner(
                dir_fd.as_raw_fd(),
                swap_c,
                Some(expected_swap_dev_ino),
                Some(exp_swap_sha),
                MAX_DRY_MASTER_BYTES,
                false,
                true,
                None,
            )? == DirEntryOwnership::Matches);
        }
        let mut recheck_swap_st: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        let ok = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                swap_c.as_ptr(),
                &mut recheck_swap_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (recheck_swap_st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (recheck_swap_st.st_dev as u64, recheck_swap_st.st_ino as u64)
                == expected_swap_dev_ino
            && recheck_swap_st.st_size == s_st.st_size
            && recheck_swap_st.st_mtime == s_st.st_mtime
            && recheck_swap_st.st_mtime_nsec == s_st.st_mtime_nsec
            && recheck_swap_st.st_ctime == s_st.st_ctime
            && recheck_swap_st.st_ctime_nsec == s_st.st_ctime_nsec;
        Ok(ok)
    }
}

/// Keeps the verified sibling open throughout exchange, recovery and cleanup.
pub(super) struct PinnedSwap<'a> {
    pub names: SwapNames<'a>,
    pub swap_file: File,
    pub swap_st_pinned: libc::stat,
    pub observed_swap_sha: Option<String>,
}

impl PinnedSwap<'_> {
    pub(super) fn finish_exchange(
        self,
        held_destination: HeldExclusiveFile,
        pinned_dest_id: (u64, u64),
    ) -> Result<SwapBackOutcome> {
        let SwapNames {
            dir_fd,
            target_c,
            swap_c,
            pfx,
            effective_swap_sha,
            record_disposition,
            ..
        } = self.names;
        let SwapBackRequest {
            dest,
            swap_path,
            expected_dest_dev_ino,
            expected_dest_sha,
            expected_swap_dev_ino,
            ..
        } = self.names.request;
        let Self {
            mut swap_file,
            swap_st_pinned,
            observed_swap_sha,
            ..
        } = self;
        // On early errors release the destination guard before the sibling descriptor.
        let dest_held = held_destination;
        let swap_identity = SwapIdentity(expected_swap_dev_ino);
        #[cfg(test)]
        TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(swap_path);
            }
        });
        // R32 P0-04 / R33 P0-02 / R34 P0-02 / R35 P1-04: Pin the exact `(dev, ino)` of
        // the displaced object now at `swap_c` WHILE `dest_held` STILL pins
        // `pinned_dest_id` (preventing inode reuse across the exchange!) and
        // UNCONDITIONALLY verify equality BEFORE dropping `dest_held` or entering ANY
        // verification / reverse-exchange path!
        let mut disp_sw_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                swap_c.as_ptr(),
                &mut disp_sw_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let st_err = std::io::Error::last_os_error();
            drop(dest_held);
            drop(swap_file);
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            return Err(st_err).context(format!(
        "failed pinning displaced recovery swap identity at {} for {} (preserving both; R32 P0-04){sync_note}",
        swap_path.display(),
        dest.display()
    ));
        }
        #[allow(clippy::unnecessary_cast)]
        let displaced_swap_id: (u64, u64) = (disp_sw_st.st_dev as u64, disp_sw_st.st_ino as u64);
        drop(dest_held);
        if displaced_swap_id != pinned_dest_id {
            drop(swap_file);
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "post-recovery-exchange swap {} holds unverified inode {displaced_swap_id:?} != pre-exchange verified destination {pinned_dest_id:?} for {}; refusing unverified reverse exchange (preserving both; R33 P0-02 / R34 P0-02){sync_note}",
                swap_path.display(),
                dest.display()
            );
        }
        // R36 P1-03 / R37 P1-04 / R38 P1-04: Keep `swap_file` (the pinned open FD of the
        // newly installed destination!) OPEN ALL THE WAY THROUGH `pre_unlink_gate` and
        // `swap_c` disposition so the kernel can NEVER reuse `expected_swap_dev_ino` while
        // we verify live `target_c`!
        let installed_verified_st: Option<libc::stat> = (|| -> Result<Option<libc::stat>> {
            let mut pre_t: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    &mut pre_t,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(None);
                }
                return Err(e).context(format!(
            "failed re-stating live destination {} after recovery exchange (R32 P0-02 / R37 P1-04)",
            dest.display()
        ));
            }
            #[allow(clippy::unnecessary_cast)]
            if (pre_t.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (pre_t.st_dev as u64, pre_t.st_ino as u64) != expected_swap_dev_ino
            {
                return Ok(None);
            }
            let mut post_ex_sw: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut post_ex_sw) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed post-exchange fstat on installed preimage for {} (R36 P1-03)",
                        dest.display()
                    )
                });
            }
            if !swap_identity.after_exchange(&swap_st_pinned, &post_ex_sw) {
                return Ok(None);
            }
            let mut final_sw_st = post_ex_sw;
            if let Some(exp_sw_sha) = effective_swap_sha.or(observed_swap_sha.as_deref()) {
                let (ps, pl) = swap_digest(&mut swap_file)?;
                let mut post_hash_sw: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut post_hash_sw) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed post-exchange re-hash fstat on installed preimage for {} (R36 P1-03)",
                    dest.display()
                )
            });
                }
                #[allow(clippy::unnecessary_cast)]
                if pl != (swap_st_pinned.st_size as u64)
                    || !ps.eq_ignore_ascii_case(exp_sw_sha)
                    || !swap_identity.after_exchange(&swap_st_pinned, &post_hash_sw)
                {
                    return Ok(None);
                }
                final_sw_st = post_hash_sw;
            }
            let mut post_t: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    &mut post_t,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(None);
                }
                return Err(e).context(format!(
            "failed post-hash fstatat on live destination {} after recovery exchange (R37 P1-04)",
            dest.display()
        ));
            }
            #[allow(clippy::unnecessary_cast)]
            if (post_t.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (post_t.st_dev as u64, post_t.st_ino as u64) != expected_swap_dev_ino
                || post_t.st_size != final_sw_st.st_size
                || post_t.st_mtime != final_sw_st.st_mtime
                || post_t.st_mtime_nsec != final_sw_st.st_mtime_nsec
                || post_t.st_ctime != final_sw_st.st_ctime
                || post_t.st_ctime_nsec != final_sw_st.st_ctime_nsec
            {
                return Ok(None);
            }
            Ok(Some(final_sw_st))
        })()?;
        let Some(installed_st) = installed_verified_st else {
            drop(swap_file);
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "installed recovery preimage at {} drifted or was replaced across exchange; refusing to dispose of displaced original at {} (R36 P1-03 / R37 P1-04){sync_note}",
                dest.display(),
                swap_path.display()
            );
        };
        let target_still_holds_restored = || -> Result<bool> {
            let mut cur_t: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    &mut cur_t,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(false);
                }
                return Err(e).context(format!(
            "failed re-stating live destination {} after recovery exchange (R32 P0-02 / R37 P1-04)",
            dest.display()
        ));
            }
            let mut cur_f: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut cur_f) } != 0 {
                return Err(std::io::Error::last_os_error()).context(format!(
                    "failed re-stating pinned destination FD for {} (R38 P1-04)",
                    dest.display()
                ));
            }
            #[allow(clippy::unnecessary_cast)]
            Ok((cur_t.st_mode & libc::S_IFMT) == libc::S_IFREG
                && (cur_t.st_dev as u64, cur_t.st_ino as u64) == expected_swap_dev_ino
                && (cur_f.st_nlink as u64) >= 1
                && swap_identity.before_exchange(&installed_st, &cur_t)
                && swap_identity.before_exchange(&installed_st, &cur_f))
        };
        #[cfg(test)]
        TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(dest);
            }
        });
        let swap_still_pinned = || -> Result<bool> {
            let mut cur_sw: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    swap_c.as_ptr(),
                    &mut cur_sw,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(false);
                }
                return Err(e).context(format!(
            "failed re-stating displaced recovery swap {} before reverse exchange (R32 P0-04)",
            swap_path.display()
        ));
            }
            #[allow(clippy::unnecessary_cast)]
            Ok((cur_sw.st_dev as u64, cur_sw.st_ino as u64) == pinned_dest_id)
        };
        // R27 §3.1 & §3.2 / R28 P0-03 / R37 P1-04 / R38 P1-04: Confirm pinned live
        // `target_c` STILL matches BOTH before AND after `record_disposition()` while
        // `swap_file` remains open, strictly BEFORE `swap_c` is unlinked!
        let gate_logged = std::cell::Cell::new(false);
        let pre_unlink_gate = || -> Result<bool> {
            if !target_still_holds_restored()? {
                bail!(
                    "live destination {} no longer names pinned restored preimage {expected_swap_dev_ino:?} before disposing of displaced {} (R37 P1-04 / R38 P1-04)",
                    dest.display(),
                    swap_path.display()
                );
            }
            if !gate_logged.replace(true) {
                record_disposition()?;
                if !target_still_holds_restored()? {
                    bail!(
                        "live destination {} drifted during recovery disposition callback before unlinking displaced {} (R37 P1-04 / R38 P1-04)",
                        dest.display(),
                        swap_path.display()
                    );
                }
            }
            Ok(true)
        };
        // Verify & unlink `swap_c` under held-FD + exclusive-FD guard (`R10-02` / `R34`
        // P0-02: ALWAYS pass `Some(pinned_dest_id)` so even historical digest-only records
        // reject an unverified replacement `X` BEFORE acquiring flock/lease!)
        match verify_and_unlink_regular_held_fd_inner(
            dir_fd.as_raw_fd(),
            swap_c,
            None,
            pfx,
            Some(pinned_dest_id),
            None,
            expected_dest_sha,
            MAX_DRY_MASTER_BYTES,
            1,
            VerifyUnlinkHooks {
                pre_commit_gate: Some(&pre_unlink_gate),
                ..Default::default()
            },
        )? {
            VerifyUnlinkOutcome::Unlinked => {
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                #[cfg(test)]
                TEST_AFTER_NATIVE_SWAP_BACK_SYNC_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb(dest);
                    }
                });
                let still_live = target_still_holds_restored()?;
                drop(swap_file);
                if !still_live {
                    bail!(
                        "live destination {} drifted during final recovery swap-back unlink or sync of {}; refusing silent Restored (R37 P1-04 / R38 P1-04 / R39 P1-04)",
                        dest.display(),
                        swap_path.display()
                    );
                }
                return Ok(SwapBackOutcome::Restored);
            }
            VerifyUnlinkOutcome::AlreadyAbsent => {
                if gate_logged.get() {
                    drop(swap_file);
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    bail!(
                        "displaced file at {} disappeared after recovery disposition callback for {}; refusing silent completion (R28 P0-03)",
                        swap_path.display(),
                        dest.display()
                    );
                }
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                let still_live = target_still_holds_restored()?;
                drop(swap_file);
                if !still_live {
                    bail!(
                        "live destination {} drifted while recovery swap {} was absent; refusing silent Restored (R37 P1-04 / R38 P1-04 / R39 P1-04)",
                        dest.display(),
                        swap_path.display()
                    );
                }
                return Ok(SwapBackOutcome::Restored);
            }
            VerifyUnlinkOutcome::BusyRetryable(reason) => {
                if gate_logged.get() {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    bail!(
                        "retryable contention during recovery swap-back unlink for {} after verified displacement ({reason}); preserving live target and swap sibling (R27 §3.2 / R28 P0-03)",
                        dest.display()
                    );
                }
                // R32 P0-02: Revalidate BOTH `swap_c` AND `target_c` before reverse
                // exchange, fail closed on probe errors, and NEVER discard reverse-exchange
                // or directory-sync errors!
                let rev_note = match (swap_still_pinned(), target_still_holds_restored()) {
            (Ok(true), Ok(true)) => {
                match atomic_exchange_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    swap_c,
                    target_c,
                ) {
                    Ok(()) => String::new(),
                    Err(re) => format!("; AND reverse exchange failed ({re})"),
                }
            }
            (Ok(false), _) => {
                "; reverse exchange refused because displaced swap no longer holds pinned inode (R32 P0-02)".to_string()
            }
            (_, Ok(false)) => {
                "; reverse exchange refused because live destination was concurrently replaced (R32 P0-02)".to_string()
            }
            (Err(se), _) => {
                format!("; AND failed re-stating swap before reverse exchange ({se:#})")
            }
            (_, Err(te)) => {
                format!("; AND failed re-stating target before reverse exchange ({te:#})")
            }
        };
                let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                    Ok(()) => String::new(),
                    Err(se) => format!("; AND directory fsync failed ({se})"),
                };
                bail!(
                    "retryable contention during recovery swap-back unlink for {}: {reason}{rev_note}{sync_note}",
                    dest.display()
                );
            }
            VerifyUnlinkOutcome::RescuedConcurrentEdit {
                rescued_name,
                lease_broken,
            } => {
                let lease_note = if lease_broken {
                    "; AND exclusive kernel write lease was broken"
                } else {
                    ""
                };
                bail!(
                    "concurrent open-FD edit detected during recovery swap-back unlink for {}; edit rescued to {rescued_name}{lease_note} (R10-02 / R33 P1-03)",
                    dest.display()
                );
            }
            VerifyUnlinkOutcome::DifferentInode
            | VerifyUnlinkOutcome::MismatchBeforeUnlink
            | VerifyUnlinkOutcome::AbortedByGate => {
                if gate_logged.get() {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    bail!(
                        "displaced file at {} changed concurrently during recovery disposition callback for {}; refusing reverse exchange to preserve live destination (R27 §3.2)",
                        swap_path.display(),
                        dest.display()
                    );
                }
            }
        }
        if expected_dest_dev_ino.is_none() {
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "recovery swap-back for {} has no pinned expected_dest_dev_ino for displaced {} ({displaced_swap_id:?}); refusing unverified reverse exchange (preserving both; R33 P0-02){sync_note}",
                dest.display(),
                swap_path.display()
            );
        }
        if !swap_still_pinned()? {
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "displaced recovery swap {} no longer holds pinned displaced inode {displaced_swap_id:?} for {}; refusing reverse exchange to avoid promoting unrelated occupant (R32 P0-04){sync_note}",
                swap_path.display(),
                dest.display()
            );
        }
        if !target_still_holds_restored()? {
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "live destination {} no longer holds restored inode {expected_swap_dev_ino:?}; refusing reverse exchange to avoid displacing concurrent destination writer (preserving displaced {} at {}; R32 P0-02){sync_note}",
                dest.display(),
                displaced_swap_id.1,
                swap_path.display()
            );
        }
        // A 4th concurrent writer D replaced `dest` (or `dest` had `st_nlink > 1`)!
        // Swap `dest` back, then preserve `swap_c` non-replacing and report `PreservedConflict`!
        atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), swap_c, target_c).with_context(|| {
            format!(
                "concurrent 4th writer raced recovery swap-back for {} and re-swap failed",
                dest.display()
            )
        })?;
        self.names.preserve_conflict()
    }

    pub(super) fn destination_disappeared(self) -> Result<SwapBackOutcome> {
        let SwapNames {
            dir_fd,
            target_c,
            swap_c,
            effective_swap_sha,
            record_disposition,
            ..
        } = self.names;
        let SwapBackRequest {
            dest,
            swap_path,
            expected_swap_dev_ino,
            allow_vacant_dest,
            ..
        } = self.names.request;
        let Self {
            mut swap_file,
            swap_st_pinned,
            observed_swap_sha,
            ..
        } = self;
        let swap_identity = SwapIdentity(expected_swap_dev_ino);
        if !allow_vacant_dest {
            drop(swap_file);
            return self.names.preserve_conflict();
        }
        let pinned_swap_sha = effective_swap_sha.or(observed_swap_sha.as_deref());
        // R28 P0-01 / R40 P1-04: Keep `swap_file` pinned across disposition + rename +
        // `fsync_dir`, revalidate pinned swap pre-rename, and verify pinned destination +
        // bytes strictly AFTER `fsync_dir` before returning `Restored`!
        record_disposition()?;
        let pre_pub_ok = (|| -> Result<bool> {
            if !self.names.still_matches()? {
                return Ok(false);
            }
            let mut cur_sf: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut cur_sf) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed fstat on pinned swap descriptor {} before ENOENT vacant restore (R40 P1-04)",
                swap_path.display()
            )
        });
            }
            if !swap_identity.before_exchange(&swap_st_pinned, &cur_sf) {
                return Ok(false);
            }
            if let Some(exp_sha) = pinned_swap_sha {
                let (s1, l1) = swap_digest(&mut swap_file)?;
                let (s2, l2) = swap_digest(&mut swap_file)?;
                let mut post_sf: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut post_sf) } != 0 {
                    return Err(std::io::Error::last_os_error()).context(
                "failed post-hash fstat on pinned swap descriptor before ENOENT vacant restore (R40 P1-04)",
            );
                }
                #[allow(clippy::unnecessary_cast)]
                if l1 != l2
                    || l1 != (swap_st_pinned.st_size as u64)
                    || !s1.eq_ignore_ascii_case(exp_sha)
                    || !s2.eq_ignore_ascii_case(exp_sha)
                    || !swap_identity.before_exchange(&swap_st_pinned, &post_sf)
                {
                    return Ok(false);
                }
            }
            let mut post_dir_sw: libc::stat = unsafe { std::mem::zeroed() };
            Ok(unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    swap_c.as_ptr(),
                    &mut post_dir_sw,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && swap_identity.before_exchange(&swap_st_pinned, &post_dir_sw))
        })()?;
        if !pre_pub_ok {
            drop(swap_file);
            bail!(
                "swap sibling {} changed concurrently before vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01 / R40 P1-04)",
                swap_path.display(),
                dest.display()
            );
        }
        atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), swap_c, target_c).with_context(
            || {
                format!(
                    "failed to restore unexpected displaced object {} into vacant {}",
                    swap_path.display(),
                    dest.display()
                )
            },
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        #[cfg(test)]
        TEST_AFTER_NATIVE_SWAP_BACK_SYNC_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(dest);
            }
        });
        let ok = verify_restored_regular_dest_after_sync(
            dir_fd.as_raw_fd(),
            target_c,
            &mut swap_file,
            expected_swap_dev_ino,
            &swap_st_pinned,
            pinned_swap_sha,
        )?;
        drop(swap_file);
        if !ok {
            bail!(
                "live destination {} drifted during post-ENOENT vacant-destination restore; refusing silent Restored (R40 P1-04)",
                dest.display()
            );
        }
        Ok(SwapBackOutcome::Restored)
    }

    pub(super) fn fallback<F>(
        self,
        secondary_detach_wal: &mut F,
        after_fallback_publish_hook: Option<&dyn Fn(&Path)>,
        bind: Option<BindQuarantineCopy<'_>>,
    ) -> Result<SwapBackOutcome>
    where
        F: FnMut(&Path, (u64, u64), QuarantineDetachPhase) -> Result<()>,
    {
        let SwapNames {
            dir_fd,
            target_c,
            swap_c,
            effective_swap_sha,
            record_disposition,
            parent,
            pfx,
            ..
        } = self.names;
        let SwapBackRequest {
            dest,
            swap_path,
            expected_dest_dev_ino,
            expected_dest_sha,
            expected_swap_dev_ino,
            allow_vacant_dest,
            preserve_tag,
            ..
        } = self.names.request;
        let Self {
            mut swap_file,
            swap_st_pinned,
            observed_swap_sha,
            ..
        } = self;
        let swap_identity = SwapIdentity(expected_swap_dev_ino);
        // R39 P1-04: Retain the original pinned `swap_file` descriptor AND `observed_swap_sha`
        // evidence through the ENTIRE unsupported-FS fallback (detachment, publication,
        // directory sync, and terminal `Disposed` callback) so an intervening same-inode
        // edit OR post-sync/post-Disposed destination drift can NEVER return `Restored`!
        let pinned_swap_sha = effective_swap_sha.or(observed_swap_sha.as_deref());
        let verify_pinned_swap_before_publish = |sf: &mut File| -> Result<bool> {
            if !self.names.still_matches()? {
                return Ok(false);
            }
            let mut cur_sf: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(sf.as_raw_fd(), &mut cur_sf) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed fstat on pinned swap descriptor {} before fallback publish (R39 P1-04)",
                swap_path.display()
            )
        });
            }
            #[allow(clippy::unnecessary_cast)]
            if (cur_sf.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (cur_sf.st_dev as u64, cur_sf.st_ino as u64) != expected_swap_dev_ino
                || !swap_identity.before_exchange(&swap_st_pinned, &cur_sf)
            {
                return Ok(false);
            }
            if let Some(exp_sha) = pinned_swap_sha {
                let (s1, l1) = swap_digest(sf)?;
                let (s2, l2) = swap_digest(sf)?;
                let mut post_sf: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(sf.as_raw_fd(), &mut post_sf) } != 0 {
                    return Err(std::io::Error::last_os_error()).context(
                "failed post-hash fstat on pinned swap descriptor before fallback publish (R39 P1-04)",
            );
                }
                #[allow(clippy::unnecessary_cast)]
                if l1 != l2
                    || l1 != (swap_st_pinned.st_size as u64)
                    || !s1.eq_ignore_ascii_case(exp_sha)
                    || !s2.eq_ignore_ascii_case(exp_sha)
                    || !swap_identity.before_exchange(&swap_st_pinned, &post_sf)
                {
                    return Ok(false);
                }
            }
            let mut post_dir_sw: libc::stat = unsafe { std::mem::zeroed() };
            Ok(unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    swap_c.as_ptr(),
                    &mut post_dir_sw,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && swap_identity.before_exchange(&swap_st_pinned, &post_dir_sw))
        };
        // Unsupported-exchange filesystem fallback for occupied `dest` (`R8-P0-01`, `R9-04`, `R10-02`, `R10-09`):
        // 0. Establish non-replacing rename/link capability BEFORE detaching `dest`!
        probe_noreplace_capability_in_dir_fd(dir_fd.as_raw_fd())?;
        // 1. Verify `dest` still holds our transaction-owned B (inode + nlink == 1 + SHA).
        //    If not, preserve `swap_path` non-replacing without touching `dest`!
        let mut cur_t_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut cur_t_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                if !allow_vacant_dest {
                    drop(swap_file);
                    return self.names.preserve_conflict();
                }
                record_disposition()?;
                if !verify_pinned_swap_before_publish(&mut swap_file)? {
                    drop(swap_file);
                    bail!(
                        "swap sibling {} changed concurrently before unsupported-FS vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01 / R39 P1-04)",
                        swap_path.display(),
                        dest.display()
                    );
                }
                atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), swap_c, target_c)?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                let ok = verify_restored_regular_dest_after_sync(
                    dir_fd.as_raw_fd(),
                    target_c,
                    &mut swap_file,
                    expected_swap_dev_ino,
                    &swap_st_pinned,
                    pinned_swap_sha,
                )?;
                drop(swap_file);
                if !ok {
                    bail!(
                        "live destination {} drifted during unsupported-FS vacant-destination restore; refusing silent Restored (R39 P1-04 / R40 P1-04)",
                        dest.display()
                    );
                }
                return Ok(SwapBackOutcome::Restored);
            }
            drop(swap_file);
            return Err(err.into());
        }
        #[allow(clippy::unnecessary_cast)]
        let live_dest_id = (cur_t_st.st_dev as u64, cur_t_st.st_ino as u64);
        let det_exp_id = expected_dest_dev_ino.unwrap_or(live_dest_id);
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            target_c,
            Some(det_exp_id),
            Some(expected_dest_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            true,
            None,
        )? != DirEntryOwnership::Matches
        {
            drop(swap_file);
            return self.names.preserve_conflict();
        }
        // 2. Journal bounded `.rm-swapback-*` BEFORE detaching `dest` (`R9-04`, `R10-09`,
        //    `R29` §6 #2, `R31` P0-B: strictly non-replacing detach with explicit detach
        //    outcome confirmation so an independent occupant at `rm_c` is never overwritten
        //    or promoted on restart)!
        let rm_name = format!(".{pfx}.rm-swapback-{}", Uuid::new_v4());
        let rm_path = parent.join(&rm_name);
        secondary_detach_wal(&rm_path, det_exp_id, QuarantineDetachPhase::BeforeDetach)?;
        // R32 P0-04: Re-verify `target_c` STILL holds `det_exp_id` immediately AFTER the
        // `BeforeDetach` WAL callback and BEFORE `rename_noreplace(target_c -> rm_c)` so a
        // concurrent destination replacement during WAL I/O is NEVER detached!
        let mut pre_det_t: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut pre_det_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let st_err = std::io::Error::last_os_error();
            let wal_res =
                secondary_detach_wal(&rm_path, det_exp_id, QuarantineDetachPhase::DetachFailed);
            if st_err.raw_os_error() == Some(libc::ENOENT) {
                wal_res?;
                if !allow_vacant_dest {
                    drop(swap_file);
                    return self.names.preserve_conflict();
                }
                record_disposition()?;
                if !verify_pinned_swap_before_publish(&mut swap_file)? {
                    drop(swap_file);
                    bail!(
                        "swap sibling {} changed concurrently after secondary-detach pre-check before vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01 / R39 P1-04)",
                        swap_path.display(),
                        dest.display()
                    );
                }
                atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), swap_c, target_c)?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                let ok = verify_restored_regular_dest_after_sync(
                    dir_fd.as_raw_fd(),
                    target_c,
                    &mut swap_file,
                    expected_swap_dev_ino,
                    &swap_st_pinned,
                    pinned_swap_sha,
                )?;
                drop(swap_file);
                if !ok {
                    bail!(
                        "live destination {} drifted during unsupported-FS vacant-destination restore; refusing silent Restored (R39 P1-04 / R40 P1-04)",
                        dest.display()
                    );
                }
                return Ok(SwapBackOutcome::Restored);
            }
            drop(swap_file);
            let wal_note = match wal_res {
                Ok(()) => String::new(),
                Err(we) => format!("; AND failed recording detach-failed WAL ({we:#})"),
            };
            return Err(st_err).with_context(|| {
        format!(
            "failed pre-detach fstatat on {} after secondary BeforeDetach WAL (R32 P0-04){wal_note}",
            dest.display()
        )
    });
        }
        #[allow(clippy::unnecessary_cast)]
        if (pre_det_t.st_dev as u64, pre_det_t.st_ino as u64) != det_exp_id {
            drop(swap_file);
            secondary_detach_wal(&rm_path, det_exp_id, QuarantineDetachPhase::DetachFailed)?;
            return self.names.preserve_conflict();
        }
        let rm_c = CString::new(rm_name.as_bytes())?;
        if let Err(rename_err) =
            atomic_rename_noreplace_in_dir_fd_outcome(dir_fd.as_raw_fd(), target_c, &rm_c)
        {
            match rename_err {
                NoreplaceRenameErr::BeforeMutation(mv_err) => {
                    let wal_res = secondary_detach_wal(
                        &rm_path,
                        det_exp_id,
                        QuarantineDetachPhase::DetachFailed,
                    );
                    if mv_err.raw_os_error() == Some(libc::ENOENT) {
                        wal_res?;
                        if !allow_vacant_dest {
                            drop(swap_file);
                            return self.names.preserve_conflict();
                        }
                        record_disposition()?;
                        if !verify_pinned_swap_before_publish(&mut swap_file)? {
                            drop(swap_file);
                            bail!(
                                "swap sibling {} changed concurrently after secondary-detach callback before vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01 / R39 P1-04)",
                                swap_path.display(),
                                dest.display()
                            );
                        }
                        atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), swap_c, target_c)?;
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        let ok = verify_restored_regular_dest_after_sync(
                            dir_fd.as_raw_fd(),
                            target_c,
                            &mut swap_file,
                            expected_swap_dev_ino,
                            &swap_st_pinned,
                            pinned_swap_sha,
                        )?;
                        drop(swap_file);
                        if !ok {
                            bail!(
                                "live destination {} drifted during unsupported-FS vacant-destination restore; refusing silent Restored (R39 P1-04 / R40 P1-04)",
                                dest.display()
                            );
                        }
                        return Ok(SwapBackOutcome::Restored);
                    }
                    let wal_note = match wal_res {
                        Ok(()) => String::new(),
                        Err(we) => {
                            format!("; AND failed recording detach-failed WAL ({we:#})")
                        }
                    };
                    return Err(mv_err).with_context(|| {
                format!(
                    "unsupported-FS recovery fallback failed non-replacing detach of {} -> {} (preserving {}; R29 §6 #2 / R31 P0-B){wal_note}",
                    dest.display(),
                    rm_path.display(),
                    swap_path.display()
                )
            });
                }
                NoreplaceRenameErr::PartialAfterLink(mv_err) => {
                    // R32 P0-02: Fallback `linkat(target -> rm)` succeeded before failing;
                    // leave WAL ambiguous so recovery cleans up the 2-link alias!
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    return Err(mv_err).with_context(|| {
                format!(
                    "unsupported-FS recovery fallback partial hard-link detach of {} -> {} (leaving WAL ambiguous for alias recovery; R32 P0-02){sync_note}",
                    dest.display(),
                    rm_path.display()
                )
            });
                }
            }
        }
        // R31 P0-C / R32 P0-01: Pin detached object's `(dev, ino)` at `rm_c` BEFORE
        // recording `DetachSucceeded`. If `fstatat` fails, leave WAL ambiguous!
        let mut det_rm_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                rm_c.as_ptr(),
                &mut det_rm_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let st_err = std::io::Error::last_os_error();
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; directory fsync failed ({se})"),
            };
            return Err(st_err).with_context(|| {
        format!(
            "failed to pin detached object identity at {} during unsupported-FS recovery for {} (leaving WAL ambiguous and refusing unverified restore; R31 P0-C / R32 P0-01){sync_note}",
            rm_path.display(),
            dest.display()
        )
    });
        }
        #[allow(clippy::unnecessary_cast)]
        let detached_rm_id: (u64, u64) = (det_rm_st.st_dev as u64, det_rm_st.st_ino as u64);
        if detached_rm_id != det_exp_id {
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "secondary quarantine pathname {} holds unexpected inode {detached_rm_id:?} != expected {det_exp_id:?} immediately after detaching {}; leaving WAL ambiguous and refusing unverified promotion (R32 P0-04){sync_note}",
                rm_path.display(),
                dest.display()
            );
        }
        let restore_rm_by_id = |persist_pre_unlink: bool,
                                wal_cb: &mut F|
         -> std::result::Result<(), String> {
            let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    rm_c.as_ptr(),
                    &mut cur_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                return Err(format!(
                    "failed to re-stat {} before restoring to {} ({e}); refusing unverified restore (R31 P0-C)",
                    rm_path.display(),
                    dest.display()
                ));
            }
            #[allow(clippy::unnecessary_cast)]
            let cur_id = (cur_st.st_dev as u64, cur_st.st_ino as u64);
            if cur_id != detached_rm_id {
                return Err(format!(
                    "quarantine pathname {} now holds a different object ({cur_id:?} != detached {detached_rm_id:?}); refusing to promote unrelated occupant into {} (R31 P0-C)",
                    rm_path.display(),
                    dest.display()
                ));
            }
            // R36 P0-02: Crash-restartable 3-step `linkat(rm_c -> target_c)` + `fsync_dir`
            // -> `PreUnlink` -> recheck 2-link -> `unlinkat(rm_c)` so relinquishing `rm_c`
            // is ALWAYS covered by durable `Unlinking` evidence!
            let src_is_symlink = (cur_st.st_mode & libc::S_IFMT) == libc::S_IFLNK;
            #[allow(clippy::unnecessary_cast)]
            let src_single_link = (cur_st.st_nlink as u64) == 1;
            let link_rc = if src_single_link {
                unsafe {
                    libc::linkat(
                        dir_fd.as_raw_fd(),
                        rm_c.as_ptr(),
                        dir_fd.as_raw_fd(),
                        target_c.as_ptr(),
                        0,
                    )
                }
            } else {
                -1
            };
            if link_rc == 0 {
                if let Err(se) = fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                    return Err(format!(
                        "linked {} back to {} BUT directory fsync failed ({se}) (R36 P0-02)",
                        rm_path.display(),
                        dest.display()
                    ));
                }
                if !persist_pre_unlink {
                    // R37 P0-02: Mandatory WAL persistence already failed — live target has
                    // been linked back while retaining private alias `rm_c` (`nlink == 2`)
                    // so NO private name is relinquished without durable `PreUnlink`!
                    return Err(format!(
                        "restored live {} via hard link while retaining private alias {} because mandatory WAL persistence failed (R37 P0-02)",
                        dest.display(),
                        rm_path.display()
                    ));
                }
                if let Err(we) = wal_cb(
                    &rm_path,
                    det_exp_id,
                    QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino: detached_rm_id,
                    },
                ) {
                    return Err(format!(
                        "linked {} back to {} BUT failed persisting PreUnlink ({we:#}) (R36 P0-02)",
                        rm_path.display(),
                        dest.display()
                    ));
                }
                let pair_ok = if src_is_symlink {
                    bracketed_same_symlink_nlink_check_strict(
                        dir_fd.as_raw_fd(),
                        &rm_c,
                        target_c,
                        detached_rm_id,
                        2,
                    )
                    .map_err(|e| {
                        format!("failed re-verifying restored symlink 2-link pair ({e:#})")
                    })?
                } else {
                    bracketed_same_inode_nlink_check_strict(
                        dir_fd.as_raw_fd(),
                        &rm_c,
                        target_c,
                        false,
                        Some(detached_rm_id),
                        Some(2),
                        2,
                    )
                    .map_err(|e| format!("failed re-verifying restored 2-link pair ({e:#})"))?
                    .is_some()
                };
                if !pair_ok {
                    return Err(format!(
                        "restored 2-link pair ({}, {}) drifted before alias removal (R36 P0-02)",
                        rm_path.display(),
                        dest.display()
                    ));
                }
                unlinkat_checked(
                    dir_fd.as_raw_fd(),
                    &rm_c,
                    &format!("restored secondary quarantine alias {}", rm_path.display()),
                )
                .map_err(|ue| {
                    format!(
                        "linked {} back to {} BUT unlinking alias failed ({ue:#}) (R36 P0-02)",
                        rm_path.display(),
                        dest.display()
                    )
                })
            } else {
                let le = if src_single_link {
                    std::io::Error::last_os_error()
                } else {
                    std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)
                };
                if is_linkat_unsupported_err(&le) {
                    if !persist_pre_unlink {
                        return Err(format!(
                            "refusing to relinquish {} via fallback rename after mandatory WAL failure (preserved on disk; R37 P0-02)",
                            rm_path.display()
                        ));
                    }
                    if let Err(we) = wal_cb(
                        &rm_path,
                        det_exp_id,
                        QuarantineDetachPhase::PreUnlink {
                            detached_dev_ino: detached_rm_id,
                        },
                    ) {
                        return Err(format!(
                            "failed persisting PreUnlink before fallback restore to {} ({we:#}) (R36 P0-02)",
                            dest.display()
                        ));
                    }
                    // R37 P0-03: Revalidate `rm_c` ownership & kind IMMEDIATELY AFTER
                    // `PreUnlink` WAL callback and BEFORE `atomic_rename_noreplace_in_dir_fd`!
                    let mut post_cb_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(
                            dir_fd.as_raw_fd(),
                            rm_c.as_ptr(),
                            &mut post_cb_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                    {
                        let e = std::io::Error::last_os_error();
                        return Err(format!(
                            "failed re-stating {} after PreUnlink before fallback restore to {} ({e}; R37 P0-03)",
                            rm_path.display(),
                            dest.display()
                        ));
                    }
                    #[allow(clippy::unnecessary_cast)]
                    let post_cb_id = (post_cb_st.st_dev as u64, post_cb_st.st_ino as u64);
                    if post_cb_id != detached_rm_id
                        || (post_cb_st.st_mode & libc::S_IFMT) != (cur_st.st_mode & libc::S_IFMT)
                    {
                        return Err(format!(
                            "{} drifted during PreUnlink callback ({post_cb_id:?} != {detached_rm_id:?}); refusing unverified fallback restore to {} (R37 P0-03)",
                            rm_path.display(),
                            dest.display()
                        ));
                    }
                    atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &rm_c, target_c)
                        .map_err(|re| format!("{re}"))?;
                    let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
                    #[allow(clippy::unnecessary_cast)]
                    let pub_ok = unsafe {
                        libc::fstatat(
                            dir_fd.as_raw_fd(),
                            target_c.as_ptr(),
                            &mut pub_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } == 0
                        && (pub_st.st_dev as u64, pub_st.st_ino as u64) == detached_rm_id
                        && (pub_st.st_mode & libc::S_IFMT) == (cur_st.st_mode & libc::S_IFMT);
                    if !pub_ok {
                        return Err(format!(
                            "post-fallback-restore identity verification failed on {} (expected {detached_rm_id:?}; R37 P0-03)",
                            dest.display()
                        ));
                    }
                    Ok(())
                } else {
                    Err(format!("{le}"))
                }
            }
        };
        // Helper preserving BOTH detached-target restoration error AND parent sync error
        // (`R28` P1-01 / `R29` P1-B / `R31` P0-C / `R32` P0-03): ALWAYS fsyncs `dir_fd`
        // strictly BEFORE recording terminal `Disposed`!
        let restore_detached_and_bail = |reason: String,
                                         detach_logged: bool,
                                         wal_cb: &mut F|
         -> Result<SwapBackOutcome> {
            let restore_res = restore_rm_by_id(detach_logged, wal_cb);
            let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            let disp_res = if restore_res.is_ok() && sync_res.is_ok() && detach_logged {
                wal_cb(&rm_path, det_exp_id, QuarantineDetachPhase::Disposed)
            } else {
                Ok(())
            };
            let disp_note = match disp_res {
                Ok(()) => String::new(),
                Err(de) => format!("; AND failed recording disposed WAL ({de:#})"),
            };
            match (restore_res, sync_res) {
                (Ok(()), Ok(())) => bail!(
                    "{reason} (restored detached target and preserved both{disp_note}; R26/R27 §3.4 / R28 P1-01 / R29 P1-B / R32 P0-03)"
                ),
                (Ok(()), Err(se)) => bail!(
                    "{reason} (restored detached target; Disposed not recorded) AND failed syncing parent dir: {se:#} (R26/R27 §3.4 / R28 P1-01 / R29 P1-B / R32 P0-03)"
                ),
                (Err(re), Ok(())) => bail!(
                    "{reason} AND failed to restore detached target from {}: {re} (preserved both; R26/R27 §3.4 / R28 P1-01 / R29 P1-B)",
                    rm_path.display()
                ),
                (Err(re), Err(se)) => bail!(
                    "{reason} AND failed to restore detached target from {}: {re} AND failed syncing parent dir: {se:#} (R26/R27 §3.4 / R28 P1-01 / R29 P1-B)",
                    rm_path.display()
                ),
            }
        };
        if let Err(wal_err) = secondary_detach_wal(
            &rm_path,
            det_exp_id,
            QuarantineDetachPhase::DetachSucceeded {
                detached_dev_ino: detached_rm_id,
            },
        ) {
            return restore_detached_and_bail(
                format!(
                    "failed recording secondary detach-succeeded WAL for {} -> {}: {wal_err:#} (R31 P0-B / R32 P0-01)",
                    dest.display(),
                    rm_path.display()
                ),
                false,
                &mut *secondary_detach_wal,
            );
        }
        // R29 P1-B: Route detached-target verification errors through
        // `restore_detached_and_bail` instead of bypassing restoration with `?`!
        let detached_is_ours = match verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &rm_c,
            Some(det_exp_id),
            Some(expected_dest_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            true,
            None,
        ) {
            Ok(DirEntryOwnership::Matches) => true,
            Ok(_) => false,
            Err(ve) => {
                return restore_detached_and_bail(
                    format!(
                        "failed verifying detached target {} during unsupported-FS recovery for {}: {ve:#}",
                        rm_path.display(),
                        dest.display()
                    ),
                    true,
                    &mut *secondary_detach_wal,
                );
            }
        };
        if !detached_is_ours {
            // 4th writer raced between pre-check and detach: put pinned 4th writer back!
            // R32 P0-03 / P1-03 / R36 P0-02: Persist `PreUnlink` strictly before
            // relinquishing `rm_c`, ALWAYS fsync `dir_fd` strictly BEFORE recording
            // `Disposed`, and NEVER discard `disp_res`!
            let restore_res = restore_rm_by_id(true, &mut *secondary_detach_wal);
            let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            let disp_res = if restore_res.is_ok() && sync_res.is_ok() {
                secondary_detach_wal(&rm_path, det_exp_id, QuarantineDetachPhase::Disposed)
            } else {
                Ok(())
            };
            match (restore_res, sync_res, disp_res) {
                (Ok(()), Ok(()), Ok(())) => return self.names.preserve_conflict(),
                (Ok(()), Ok(()), Err(de)) => {
                    return Err(de).context(format!(
                "4th writer raced unsupported-FS recovery for {} (restored target) AND failed recording disposed WAL (R32 P0-01 / P1-03)",
                dest.display()
            ));
                }
                (Ok(()), Err(se), _) => {
                    return Err(se).context(format!(
                "4th writer raced unsupported-FS recovery for {} (restored target; Disposed not recorded) AND failed syncing parent dir (R29 P1-B / R32 P0-03)",
                dest.display()
            ));
                }
                (Err(re), Ok(()), _) => {
                    bail!(
                        "4th writer raced unsupported-FS recovery for {} and restore failed: {re} (preserved at {})",
                        dest.display(),
                        rm_path.display()
                    );
                }
                (Err(re), Err(se), _) => {
                    bail!(
                        "4th writer raced unsupported-FS recovery for {} and restore failed: {re} (preserved at {}) AND failed syncing parent dir: {se:#} (R29 P1-B)",
                        dest.display(),
                        rm_path.display()
                    );
                }
            }
        }
        // R28 P0-01: Persist durable disposition STRICTLY BEFORE `swap_c -> target_c`
        // vacates `swap_c`, then revalidate `swap_c` (catching inode or in-place content
        // drift OR verification I/O errors during `before_secondary_detach`, `rm_c` hashing,
        // OR disposition WAL I/O)!
        if let Err(disp_err) = record_disposition() {
            return restore_detached_and_bail(
                format!(
                    "failed recording disposition before unsupported-FS fallback publication for {}: {disp_err:#}",
                    dest.display()
                ),
                true,
                &mut *secondary_detach_wal,
            );
        }
        match verify_pinned_swap_before_publish(&mut swap_file) {
            Ok(true) => {}
            Ok(false) => {
                drop(swap_file);
                return restore_detached_and_bail(
                    format!(
                        "swap sibling {} changed concurrently before unsupported-FS fallback publication for {} (R39 P1-04)",
                        swap_path.display(),
                        dest.display()
                    ),
                    true,
                    &mut *secondary_detach_wal,
                );
            }
            Err(ve) => {
                drop(swap_file);
                return restore_detached_and_bail(
                    format!(
                        "failed revalidating swap sibling {} before unsupported-FS fallback publication for {}: {ve:#}",
                        swap_path.display(),
                        dest.display()
                    ),
                    true,
                    &mut *secondary_detach_wal,
                );
            }
        }
        match atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), swap_c, target_c) {
            Ok(()) => {
                // R26 §3.4 / R28 P1-01 / R29 P1-A / R38 P1-04 / R39 P1-04: Retain the
                // ALREADY-PINNED `swap_file` descriptor across publication, two-pass
                // confirmed content check (covering BOTH explicit `effective_swap_sha` AND
                // opaque-recovery `observed_swap_sha`!), `after_fallback_publish_hook`,
                // `sec_pre_unlink_gate`, `fsync_dir_fd_strict`, AND terminal `Disposed`
                // callback, revalidating immediately before returning `Restored`!
                let mut installed_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut installed_st) } != 0 {
                    let fe = std::io::Error::last_os_error();
                    drop(swap_file);
                    let _ = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                    return Err(fe).with_context(|| {
                format!(
                    "failed fstat on pinned installed destination {} after unsupported-FS fallback publish (R38 P1-04 / R39 P1-04)",
                    dest.display()
                )
            });
                }
                #[allow(clippy::unnecessary_cast)]
                let mut target_received_swap = (installed_st.st_mode & libc::S_IFMT)
                    == libc::S_IFREG
                    && (installed_st.st_dev as u64, installed_st.st_ino as u64)
                        == expected_swap_dev_ino
                    && (installed_st.st_nlink as u64) >= 1
                    && swap_identity.after_exchange(&swap_st_pinned, &installed_st);
                if target_received_swap && let Some(exp_swap_sha) = pinned_swap_sha {
                    let (sha_a, len_a) = swap_digest(&mut swap_file)?;
                    let (sha_b, len_b) = swap_digest(&mut swap_file)?;
                    let mut post_h_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut post_h_st) } != 0 {
                        let fe = std::io::Error::last_os_error();
                        drop(swap_file);
                        let _ = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                        return Err(fe).context(
                    "failed post-hash fstat on pinned fallback destination (R38 P1-04 / R39 P1-04)",
                );
                    }
                    #[allow(clippy::unnecessary_cast)]
                    let hash_ok = len_a == len_b
                        && len_a == (installed_st.st_size as u64)
                        && sha_a.eq_ignore_ascii_case(exp_swap_sha)
                        && sha_b.eq_ignore_ascii_case(exp_swap_sha)
                        && swap_identity.before_exchange(&installed_st, &post_h_st);
                    target_received_swap = hash_ok;
                }
                let fallback_target_still_pinned = || -> Result<bool> {
                    let mut cur_t: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(
                            dir_fd.as_raw_fd(),
                            target_c.as_ptr(),
                            &mut cur_t,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                    {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() == Some(libc::ENOENT) {
                            return Ok(false);
                        }
                        return Err(e).with_context(|| {
                    format!(
                        "failed re-stating live destination {} during fallback cleanup (R38 P1-04)",
                        dest.display()
                    )
                });
                    }
                    let mut cur_f: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(swap_file.as_raw_fd(), &mut cur_f) } != 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed re-stating pinned fallback destination FD for {} (R38 P1-04)",
                        dest.display()
                    )
                });
                    }
                    #[allow(clippy::unnecessary_cast)]
                    Ok((cur_t.st_mode & libc::S_IFMT) == libc::S_IFREG
                        && (cur_t.st_dev as u64, cur_t.st_ino as u64) == expected_swap_dev_ino
                        && (cur_f.st_nlink as u64) >= 1
                        && swap_identity.before_exchange(&installed_st, &cur_t)
                        && swap_identity.before_exchange(&installed_st, &cur_f))
                };
                if !target_received_swap || !fallback_target_still_pinned()? {
                    drop(swap_file);
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    bail!(
                        "destination {} did not hold expected restored content after unsupported-FS fallback publish; preserving detached file at {} (R26 §3.4 / R28 P1-01 / R38 P1-04 / R39 P1-04)",
                        dest.display(),
                        rm_path.display()
                    );
                }
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                if let Some(cb) = after_fallback_publish_hook {
                    cb(&rm_path);
                }
                if !fallback_target_still_pinned()? {
                    drop(swap_file);
                    bail!(
                        "live destination {} drifted or disappeared after unsupported-FS fallback publish; preserving detached file at {} (R37 P1-04 / R38 P1-04 / R39 P1-04)",
                        dest.display(),
                        rm_path.display()
                    );
                }
                // R10-02 / R33 P0-04 / R38 P1-04 / R39 P1-04: Re-verify & unlink `rm_c`
                // under held-FD guard while original `swap_file` stays pinned, confirming
                // live `target_c` BEFORE `PreUnlink`, AFTER `PreUnlink`, AND AFTER
                // `fsync_dir_fd_strict` + terminal `Disposed` callback!
                let sec_unlink_res = {
                    let sec_pre_unlink_logged = std::cell::Cell::new(false);
                    let sec_wal_cell = std::cell::RefCell::new(&mut *secondary_detach_wal);
                    let sec_pre_unlink_gate = || -> Result<bool> {
                        if !fallback_target_still_pinned()? {
                            bail!(
                                "live destination {} no longer names pinned restored preimage {expected_swap_dev_ino:?} before secondary cleanup of {} (R37 P1-04 / R38 P1-04 / R39 P1-04)",
                                dest.display(),
                                rm_path.display()
                            );
                        }
                        if !sec_pre_unlink_logged.replace(true) {
                            (sec_wal_cell.borrow_mut())(
                                &rm_path,
                                det_exp_id,
                                QuarantineDetachPhase::PreUnlink {
                                    detached_dev_ino: detached_rm_id,
                                },
                            )?;
                            if !fallback_target_still_pinned()? {
                                bail!(
                                    "live destination {} drifted during secondary PreUnlink callback before unlinking {} (R37 P1-04 / R38 P1-04 / R39 P1-04)",
                                    dest.display(),
                                    rm_path.display()
                                );
                            }
                        }
                        Ok(true)
                    };
                    let persist = |binding: &CopyEditRescueBinding| {
                        bind.context("missing secondary recovery journal")?(&rm_path, binding)
                    };
                    verify_and_unlink_regular_held_fd_inner(
                        dir_fd.as_raw_fd(),
                        &rm_c,
                        None,
                        pfx,
                        Some(det_exp_id),
                        None,
                        expected_dest_sha,
                        MAX_DRY_MASTER_BYTES,
                        1,
                        VerifyUnlinkHooks {
                            post_iso_pre_unlink_gate: Some(&sec_pre_unlink_gate),
                            copy_rescue_bind_gate: bind.map(|_| &persist as CopyRescueBindGate<'_>),
                            ..Default::default()
                        },
                    )
                };
                match sec_unlink_res? {
                    VerifyUnlinkOutcome::Unlinked | VerifyUnlinkOutcome::AlreadyAbsent => {
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        secondary_detach_wal(
                            &rm_path,
                            det_exp_id,
                            QuarantineDetachPhase::Disposed,
                        )?;
                        let dest_ok_after = fallback_target_still_pinned()?;
                        drop(swap_file);
                        if !dest_ok_after {
                            bail!(
                                "live destination {} drifted during final unsupported-FS fallback cleanup, sync, or Disposed callback for {}; refusing silent Restored (R37 P1-04 / R38 P1-04 / R39 P1-04)",
                                dest.display(),
                                rm_path.display()
                            );
                        }
                        Ok(SwapBackOutcome::Restored)
                    }
                    VerifyUnlinkOutcome::BusyRetryable(reason) => {
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        bail!(
                            "retryable contention on detached {} during unsupported-FS fallback cleanup ({reason}); preserved at {}",
                            dest.display(),
                            rm_path.display()
                        );
                    }
                    VerifyUnlinkOutcome::DifferentInode
                    | VerifyUnlinkOutcome::MismatchBeforeUnlink
                    | VerifyUnlinkOutcome::AbortedByGate => {
                        let keep_name = format!(".{pfx}.recovered-conflict-{preserve_tag}-rm");
                        let keep_path = parent.join(&keep_name);
                        let keep_c = CString::new(keep_name.as_bytes())?;
                        // R37 P0-02: Require a real durable `PreUnlink` callback before
                        // relinquishing `rm_c` into `keep_c` (NEVER `|| Ok(())`!)!
                        preserve_conflict_noreplace_in_dir_fd_with_disposition(
                            dir_fd.as_raw_fd(),
                            &rm_c,
                            &keep_c,
                            &rm_path,
                            &keep_path,
                            Some(detached_rm_id),
                            || {
                                secondary_detach_wal(
                                    &rm_path,
                                    det_exp_id,
                                    QuarantineDetachPhase::PreUnlink {
                                        detached_dev_ino: detached_rm_id,
                                    },
                                )
                            },
                        )?;
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        let disp_note = match secondary_detach_wal(
                            &rm_path,
                            det_exp_id,
                            QuarantineDetachPhase::Disposed,
                        ) {
                            Ok(()) => String::new(),
                            Err(de) => {
                                format!("; AND failed recording disposed WAL ({de:#})")
                            }
                        };
                        bail!(
                            "concurrent modification detected on detached {} during unsupported-FS fallback publication; preserved at {}{disp_note} (R10-02 / R32 P0-03)",
                            dest.display(),
                            keep_path.display()
                        );
                    }
                    VerifyUnlinkOutcome::RescuedConcurrentEdit {
                        rescued_name,
                        lease_broken,
                    } => {
                        let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                        let disp_note = if sync_res.is_ok() {
                            match secondary_detach_wal(
                                &rm_path,
                                det_exp_id,
                                QuarantineDetachPhase::Disposed,
                            ) {
                                Ok(()) => String::new(),
                                Err(de) => {
                                    format!("; AND failed recording disposed WAL ({de:#})")
                                }
                            }
                        } else {
                            String::new()
                        };
                        let sync_note = match sync_res {
                            Ok(()) => String::new(),
                            Err(se) => format!("; AND directory fsync failed ({se})"),
                        };
                        let lease_note = if lease_broken {
                            "; AND exclusive kernel write lease was broken"
                        } else {
                            ""
                        };
                        bail!(
                            "concurrent open-FD edit detected on detached {} during unsupported-FS fallback unlink; rescued to {rescued_name}{lease_note}{disp_note}{sync_note} (R10-02 / R32 P0-03 / R33 P1-03)",
                            dest.display()
                        );
                    }
                }
            }
            Err(pub_err) => restore_detached_and_bail(
                format!(
                    "unsupported-FS recovery fallback failed restoring {} -> {}: {pub_err}",
                    swap_path.display(),
                    dest.display()
                ),
                true,
                &mut *secondary_detach_wal,
            ),
        }
    }
}
