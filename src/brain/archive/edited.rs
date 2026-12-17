//! Preservation of a concurrent edit after its original name was isolated.
//! The caller retains the source descriptor and owns the last-link finalizer.
//! On filesystems without links we publish, record, then relinquish ownership.

use super::*;
use std::ffi::CString;
use std::io::SeekFrom;
use std::os::unix::io::{AsRawFd, FromRawFd};

#[derive(Clone, Copy)]
pub(super) struct IsolatedEdit<'a> {
    pub dir_fd: libc::c_int,
    pub name_str: &'a str,
    pub pfx: &'a str,
    pub iso_name: &'a str,
    pub iso_c: &'a CString,
    pub actual_id: (u64, u64),
    #[cfg(target_os = "linux")]
    pub restore_c: Option<&'a CString>,
    pub orig_mode: libc::mode_t,
    pub max_bytes: u64,
    pub expected_sha256: &'a str,
    pub hooks: VerifyUnlinkHooks<'a>,
}

pub(super) enum EditStage {
    AfterVerification,
    BeforeGate,
    AfterHash,
}

struct Recovery<'a> {
    edit: IsolatedEdit<'a>,
    stage_label: &'static str,
    lease_broken_now: bool,
    lease_query_err_note: &'a str,
    lease_note: String,
    already_pre_unlinked: bool,
}

struct PublishedCopyRescue {
    rescue_name: String,
    rescue_c: CString,
    rf: File,
    rf_id: (u64, u64),
    pub_st: libc::stat,
    src_st: libc::stat,
    copied_sha: String,
    copied_len: u64,
}

/// Keeping both handles alive until the caller rechecks the pair is essential.
/// A published copy alone cannot justify removing the isolated name.
struct RecordedCopy {
    copy: PublishedCopyRescue,
    proof: CopyProof,
}

// Keep the receipt descriptor inline, as it was in the original recovery path.
#[allow(clippy::large_enum_variant)]
enum CopyProof {
    Receipt(AuthenticatedCopyReceipt),
    Journal,
}

impl CopyProof {
    fn is_current(&self, dir_fd: libc::c_int) -> bool {
        let ar = match self {
            Self::Journal => return true,
            Self::Receipt(receipt) => receipt,
        };
        let mut rcpt_now: libc::stat = unsafe { std::mem::zeroed() };
        verify_published_entry_matches_id(dir_fd, &ar.rcpt_c, ar.rcpt_id, ar.rcpt_f.as_raw_fd())
            .unwrap_or(false)
            && unsafe { libc::fstat(ar.rcpt_f.as_raw_fd(), &mut rcpt_now) } == 0
            && rcpt_now.st_size == ar.rcpt_pub_st.st_size
            && rcpt_now.st_mtime == ar.rcpt_pub_st.st_mtime
            && rcpt_now.st_mtime_nsec == ar.rcpt_pub_st.st_mtime_nsec
            && rcpt_now.st_ctime == ar.rcpt_pub_st.st_ctime
            && rcpt_now.st_ctime_nsec == ar.rcpt_pub_st.st_ctime_nsec
    }
}

fn cleanup_open_staging(dir_fd: libc::c_int, tmp_c: &CString, tmp_name: &str, f: &File) {
    #[cfg(test)]
    TEST_COPY_RESCUE_BEFORE_STAGING_CLEANUP_HOOK.with(|cell| {
        if let Some(cb) = cell.borrow_mut().as_mut() {
            cb(Path::new(tmp_name));
        }
    });
    let _ = unlink_still_open_staging_if_same_inode(dir_fd, tmp_c, f, tmp_name);
}

impl IsolatedEdit<'_> {
    pub(super) fn still_owned(&self) -> std::io::Result<bool> {
        let Self {
            dir_fd,
            iso_c,
            actual_id,
            ..
        } = *self;
        let mut cur_iso_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd,
                iso_c.as_ptr(),
                &mut cur_iso_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(e);
        }
        #[allow(clippy::unnecessary_cast)]
        Ok((cur_iso_st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (cur_iso_st.st_dev as u64, cur_iso_st.st_ino as u64) == actual_id)
    }

    pub(super) fn preserve(
        &self,
        held: &mut HeldExclusiveFile,
        location: &mut VerifyUnlinkLocation,
        finalized: &mut bool,
        stage: EditStage,
        lease_broken_now: bool,
        lease_query_err_note: &str,
    ) -> Result<VerifyUnlinkOutcome> {
        let (stage_label, already_pre_unlinked) = match stage {
            EditStage::AfterVerification => ("post-verification", false),
            EditStage::BeforeGate => ("pre-gate", false),
            EditStage::AfterHash => ("post-hash", self.hooks.post_iso_pre_unlink_gate.is_some()),
        };
        let lease_note = if lease_broken_now {
            format!("; AND exclusive kernel write lease was broken{lease_query_err_note}")
        } else {
            lease_query_err_note.to_string()
        };

        Recovery {
            edit: *self,
            stage_label,
            lease_broken_now,
            lease_query_err_note,
            lease_note,
            already_pre_unlinked,
        }
        .preserve(held, location, finalized)
    }
}

impl Recovery<'_> {
    fn before_unlink(&self, ctx_detail: &str) -> Result<()> {
        let IsolatedEdit {
            hooks, iso_name, ..
        } = self.edit;
        let Self {
            stage_label,
            lease_note,
            ..
        } = self;
        if let Some(gate) = hooks.post_iso_pre_unlink_gate {
            match gate() {
        Ok(true) => Ok(()),
        Ok(false) => bail!(
            "post-isolation pre-unlink gate declined relinquishing {iso_name} during {stage_label} edit recovery ({ctx_detail}; R36 P0-02){lease_note}"
        ),
        Err(ge) => Err(ge).context(format!(
            "post-isolation pre-unlink gate failed before relinquishing {iso_name} during {stage_label} edit recovery ({ctx_detail}; R36 P0-02 / P1-05){lease_note}"
        )),
    }
        } else {
            Ok(())
        }
    }

    fn preserve(
        &self,
        held_ref: &mut HeldExclusiveFile,
        loc_ref: &mut VerifyUnlinkLocation,
        zero_link_finalized_ref: &mut bool,
    ) -> Result<VerifyUnlinkOutcome> {
        let IsolatedEdit {
            dir_fd,
            name_str,
            pfx,
            iso_name,
            iso_c,
            actual_id,
            ..
        } = self.edit;
        #[cfg(target_os = "linux")]
        let restore_c = self.edit.restore_c;
        let Self {
            stage_label,
            lease_note,
            lease_query_err_note,
            ..
        } = self;
        let lease_broken_now = self.lease_broken_now;
        held_ref.restore_mode_strict().with_context(|| {
    format!(
        "failed restoring mode on {iso_name} during {stage_label} edit recovery (R37 P1-05){lease_note}"
    )
})?;
        held_ref.file.sync_all().with_context(|| {
    format!(
        "failed syncing edited {iso_name} during {stage_label} edit recovery (R37 P1-05){lease_note}"
    )
})?;
        if !self.edit.still_owned().with_context(|| {
    format!(
        "failed re-stating {iso_name} before {stage_label} edit restore (R32 P0-03){lease_note}"
    )
})? {
    *loc_ref = VerifyUnlinkLocation::AlreadyDisposed;
    if is_held_zero_link(held_ref)? {
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    let sync_note = match fsync_dir_fd_strict(dir_fd) {
        Ok(()) => String::new(),
        Err(se) => format!("; AND directory fsync failed ({se})"),
    };
    bail!(
        "isolated sibling {iso_name} no longer holds pinned inode {actual_id:?} during {stage_label} edit recovery; refusing to promote unrelated occupant into destination (R32 P0-03){lease_note}{sync_note}"
    );
}
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut published_live: Option<String> = None;
        #[cfg(target_os = "linux")]
        if let Some(dest_c) = restore_c {
            let dest_name = dest_c.to_string_lossy().into_owned();
            let proc_fd = CString::new(format!("/proc/self/fd/{}", held_ref.file.as_raw_fd()))?;
            let link_rc = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    proc_fd.as_ptr(),
                    dir_fd,
                    dest_c.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            if link_rc == 0 {
                match verify_published_entry_matches_id(
                    dir_fd,
                    dest_c,
                    actual_id,
                    held_ref.file.as_raw_fd(),
                ) {
                    Ok(true) => {
                        let pair_before = bracketed_same_inode_nlink_check_strict(
                    dir_fd,
                    iso_c,
                    dest_c,
                    false,
                    Some(actual_id),
                    Some(2),
                    2,
                )
                .map_err(|pe| {
                    *loc_ref =
                        VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    pe.context(format!(
                        "edited content FD-linked to {dest_name} BUT failed verifying 2-link alias pair with {iso_name} (R36 P0-02 / P1-05){lease_note}"
                    ))
                })?;
                        if pair_before.is_none() {
                            *loc_ref =
                                VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "edited content FD-linked to {dest_name} BUT ({iso_name}, {dest_name}) is no longer an exact 2-link pair for {actual_id:?}; preserving alias without declaring disposal (R36 P0-02 / P1-05){lease_note}{sync_note}"
                            );
                        }
                        if let Err(se) = fsync_dir_fd_strict(dir_fd) {
                            *loc_ref =
                                VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                            return Err(se).context(format!(
                        "edited content rescued to {dest_name} (FD-linked) BUT directory fsync failed before PreUnlink for {iso_name} (R36 P0-02 / P1-05){lease_note}"
                    ));
                        }
                        if let Err(ge) = self.before_unlink(&format!("FD-linked to {dest_name}")) {
                            *loc_ref =
                                VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                            return Err(ge);
                        }
                        let pair_after = bracketed_same_inode_nlink_check_strict(
                    dir_fd,
                    iso_c,
                    dest_c,
                    false,
                    Some(actual_id),
                    Some(2),
                    2,
                )
                .map_err(|pe| {
                    *loc_ref =
                        VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    pe.context(format!(
                        "edited content FD-linked to {dest_name} BUT failed post-PreUnlink 2-link verification for {iso_name} (R36 P0-02 / P1-05){lease_note}"
                    ))
                })?;
                        if pair_after.is_none() {
                            *loc_ref =
                                VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "edited content FD-linked to {dest_name} BUT ({iso_name}, {dest_name}) drifted during PreUnlink callback; preserving alias without declaring disposal (R36 P0-02 / P1-05){lease_note}{sync_note}"
                            );
                        }
                        if let Err(ue) = unlinkat_checked(
                            dir_fd,
                            iso_c,
                            &format!("linked-edit isolated alias {iso_name}"),
                        ) {
                            *loc_ref =
                                VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            return Err(ue).context(format!(
                        "edited content FD-linked to {dest_name} BUT unlinking isolated alias {iso_name} failed (R36 P0-02 / P1-05){lease_note}{sync_note}"
                    ));
                        }
                        *loc_ref = VerifyUnlinkLocation::AlreadyDisposed;
                        published_live = Some(dest_name);
                    }
                    Ok(false) => {
                        *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                        bail!(
                            "post-publication FD-link identity check failed restoring {stage_label} edit of {name_str} to {dest_name}: destination does not hold pinned inode {actual_id:?} (R33 P0-05 / R35 P0-05){lease_note}"
                        );
                    }
                    Err(st_err) => {
                        *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                        return Err(st_err).context(format!(
                    "post-publication FD-link identity probe failed restoring {stage_label} edit of {name_str} to {dest_name} (R34 P1-05 / R35 P0-05){lease_note}"
                ));
                    }
                }
            }
        }
        let published_name = if let Some(p) = published_live {
            p
        } else {
            // R37 P1-02 / R38 P1-02: Prefer crash-restartable 3-step `linkat(iso_c -> rescue_c)`
            // across deterministic slots `0..DETERMINISTIC_EDIT_RESCUE_SLOTS` bound to
            // `(pfx, name_str)` so repeated rescues AND crashes between `linkat + PreUnlink`
            // and `unlinkat(iso_c)` remain 100% deterministically discoverable and recoverable
            // on restart! Fall back to `PreUnlink` + `atomic_rename_noreplace_in_dir_fd` only
            // if `linkat` is unsupported, `st_nlink != 1`, or all deterministic slots are busy.
            let mut cur_iso_st: libc::stat = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)]
            let iso_single_link = unsafe {
                libc::fstatat(
                    dir_fd,
                    iso_c.as_ptr(),
                    &mut cur_iso_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && (cur_iso_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && (cur_iso_st.st_dev as u64, cur_iso_st.st_ino as u64) == actual_id
                && (cur_iso_st.st_nlink as u64) == 1;
            let mut linked_slot: Option<(String, CString)> = None;
            if iso_single_link {
                for slot in 0..DETERMINISTIC_EDIT_RESCUE_SLOTS {
                    let cand_name = deterministic_recovered_edit_name_slot(pfx, name_str, slot);
                    let cand_c = CString::new(cand_name.as_bytes())?;
                    #[cfg(test)]
                    let forced_errno = TEST_FORCE_EDIT_RESCUE_LINKAT_ERRNO.get();
                    #[cfg(not(test))]
                    let forced_errno = 0;
                    let (rc, le_opt) = if forced_errno != 0 {
                        (-1, Some(std::io::Error::from_raw_os_error(forced_errno)))
                    } else {
                        let r = unsafe {
                            libc::linkat(dir_fd, iso_c.as_ptr(), dir_fd, cand_c.as_ptr(), 0)
                        };
                        if r == 0 {
                            (0, None)
                        } else {
                            (-1, Some(std::io::Error::last_os_error()))
                        }
                    };
                    if rc == 0 {
                        linked_slot = Some((cand_name, cand_c));
                        break;
                    }
                    let le = le_opt.unwrap_or_else(std::io::Error::last_os_error);
                    if le.raw_os_error() == Some(libc::EEXIST) {
                        continue;
                    }
                    // R37 P1-02 / R39 P1-02: Only fall back to copy-before-PreUnlink on
                    // recognized hard-link unsupported errnos; propagate unexpected I/O errors
                    // (`EIO`, `ENOSPC`, `EROFS`, etc.) immediately without persisting PreUnlink!
                    if is_linkat_unsupported_err(&le) {
                        break;
                    }
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    return Err(le).context(format!(
                "failed hard-linking edited isolated sibling {iso_name} to deterministic rescue {cand_name} (preserving {iso_name} untouched without PreUnlink; R37 P1-02 / R39 P1-02){lease_note}"
            ));
                }
            }
            if let Some((rescue_name, rescue_c)) = linked_slot {
                if let Err(se) = fsync_dir_fd_strict(dir_fd) {
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    return Err(se).context(format!(
                "concurrent {stage_label} edit rescued to {rescue_name} (linked) BUT directory fsync failed before PreUnlink for {iso_name} (R36 P0-02 / P1-05){lease_note}"
            ));
                }
                let pair_before = bracketed_same_inode_nlink_check_strict(
            dir_fd,
            iso_c,
            &rescue_c,
            false,
            Some(actual_id),
            Some(2),
            2,
        )
        .map_err(|pe| {
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            pe.context(format!(
                "concurrent {stage_label} edit linked to {rescue_name} BUT failed verifying 2-link pair with {iso_name} (R36 P0-02 / P1-05){lease_note}"
            ))
        })?;
                if pair_before.is_none() {
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    bail!(
                        "concurrent {stage_label} edit linked to {rescue_name} BUT ({iso_name}, {rescue_name}) is no longer an exact 2-link pair for {actual_id:?}; preserving alias without declaring disposal (R36 P0-02 / P1-05){lease_note}"
                    );
                }
                if let Err(ge) = self.before_unlink(&format!("private rescue {rescue_name}")) {
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    return Err(ge);
                }
                let pair_after = bracketed_same_inode_nlink_check_strict(
            dir_fd,
            iso_c,
            &rescue_c,
            false,
            Some(actual_id),
            Some(2),
            2,
        )
        .map_err(|pe| {
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            pe.context(format!(
                "concurrent {stage_label} edit linked to {rescue_name} BUT failed post-PreUnlink 2-link verification with {iso_name} (R36 P0-02 / P1-05){lease_note}"
            ))
        })?;
                if pair_after.is_none() {
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    bail!(
                        "concurrent {stage_label} edit linked to {rescue_name} BUT ({iso_name}, {rescue_name}) drifted during PreUnlink; preserving alias without declaring disposal (R36 P0-02 / P1-05){lease_note}"
                    );
                }
                if let Err(ue) = unlinkat_checked(
                    dir_fd,
                    iso_c,
                    &format!("linked-edit isolated alias {iso_name}"),
                ) {
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    return Err(ue).context(format!(
                "concurrent {stage_label} edit preserved at {rescue_name} BUT unlinking isolated alias {iso_name} failed (R36 P0-02 / P1-05){lease_note}{sync_note}"
            ));
                }
                *loc_ref = VerifyUnlinkLocation::AlreadyDisposed;
                match verify_published_entry_matches_id(
                    dir_fd,
                    &rescue_c,
                    actual_id,
                    held_ref.file.as_raw_fd(),
                ) {
                    Ok(true) => rescue_name,
                    Ok(false) => {
                        bail!(
                            "post-publication identity check failed preserving {stage_label} edit of {name_str} at {rescue_name}: published path does not hold pinned inode {actual_id:?} (R34 P1-05 / R35 P0-05){lease_note}"
                        );
                    }
                    Err(st_err) => {
                        return Err(st_err).context(format!(
                    "post-publication identity probe failed preserving {stage_label} edit of {name_str} at {rescue_name} (R34 P1-05 / R35 P0-05){lease_note}"
                ));
                    }
                }
            } else {
                let copy = self.publish_copy(held_ref, loc_ref)?;
                let evidence = self.record_copy(copy, loc_ref)?;
                return self.finish_copy(evidence, held_ref, loc_ref, zero_link_finalized_ref);
            }
        };
        if let Err(sync_err) = fsync_dir_fd_strict(dir_fd) {
            bail!(
                "concurrent {stage_label} edit rescued to {published_name} for {name_str} BUT directory fsync failed ({sync_err}) (R34 P1-05){lease_note}"
            );
        }
        if !lease_query_err_note.is_empty() {
            bail!(
                "concurrent {stage_label} edit rescued to {published_name} for {name_str} BUT kernel lease verification failed (R37 P1-05){lease_note}"
            );
        }
        Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit {
            rescued_name: published_name,
            lease_broken: lease_broken_now,
        })
    }

    // A bounded copy is the fallback after both live and private link attempts.
    fn publish_copy(
        &self,
        held_ref: &mut HeldExclusiveFile,
        loc_ref: &mut VerifyUnlinkLocation,
    ) -> Result<PublishedCopyRescue> {
        let IsolatedEdit {
            dir_fd,
            iso_name,
            name_str,
            pfx,
            orig_mode,
            actual_id,
            max_bytes,
            ..
        } = self.edit;
        let Self {
            stage_label,
            lease_note,
            ..
        } = self;
        let stream_hash =
            |file: &mut File, hook: Option<&dyn Fn()>| ownership_digest(file, max_bytes, hook);
        const MAX_FALLBACK_COPY_ATTEMPTS: u8 = 4;
        let mut published_copy: Option<PublishedCopyRescue> = None;
        for copy_attempt in 0..MAX_FALLBACK_COPY_ATTEMPTS {
            let mut src_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(held_ref.file.as_raw_fd(), &mut src_st) } != 0 {
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(std::io::Error::last_os_error()).context(format!(
            "failed fstat on edited isolated sibling {iso_name} before private rescue copy (R39 P1-02){lease_note}"
        ));
            }
            #[allow(clippy::unnecessary_cast)]
            if (src_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (src_st.st_dev as u64, src_st.st_ino as u64) != actual_id
            {
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                bail!(
                    "edited isolated sibling {iso_name} changed identity before private rescue copy (R39 P1-02){lease_note}"
                );
            }
            let tmp_name = format!(".{pfx}.recovered-edit-tmp-{}", Uuid::new_v4());
            let tmp_c = CString::new(tmp_name.as_bytes())?;
            #[allow(clippy::unnecessary_cast)]
            let tmp_raw = unsafe {
                libc::openat(
                    dir_fd,
                    tmp_c.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    (orig_mode & 0o777) as libc::c_uint,
                )
            };
            if tmp_raw < 0 {
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(std::io::Error::last_os_error()).context(format!(
            "failed creating private rescue staging file for edited {iso_name} (preserving {iso_name} untouched; R39 P1-02){lease_note}"
        ));
            }
            let mut rf = unsafe { File::from_raw_fd(tmp_raw) };
            let mut rf_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(rf.as_raw_fd(), &mut rf_st) } != 0 {
                let e = std::io::Error::last_os_error();
                cleanup_open_staging(dir_fd, &tmp_c, &tmp_name, &rf);
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(e).context(format!(
            "failed fstat on private rescue staging file for {iso_name} (R39 P1-02){lease_note}"
        ));
            }
            #[allow(clippy::unnecessary_cast)]
            let rf_id = (rf_st.st_dev as u64, rf_st.st_ino as u64);
            let copy_res: Result<(String, u64)> = (|| {
                held_ref.file.seek(SeekFrom::Start(0))?;
                let mut hasher = Sha256Hasher::new();
                let mut total: u64 = 0;
                let mut buf = [0u8; STREAM_BUF_BYTES];
                loop {
                    let n = held_ref.file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    total = total.saturating_add(n as u64);
                    rf.write_all(&buf[..n])?;
                }
                rf.sync_all()?;
                #[cfg(test)]
                if TEST_COPY_RESCUE_INJECT_STAGING_ERR_ONCE.replace(false) {
                    bail!(
                        "injected copy-rescue staging failure for ownership-aware cleanup test (R40 New P0)"
                    );
                }
                Ok((hasher.finalize(), total))
            })();
            let (copied_sha, copied_len) = match copy_res {
                Ok(v) => v,
                Err(ce) => {
                    cleanup_open_staging(dir_fd, &tmp_c, &tmp_name, &rf);
                    drop(rf);
                    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                    return Err(ce).context(format!(
                "failed copying edited isolated sibling {iso_name} to private rescue staging (preserving {iso_name} untouched; R39 P1-02){lease_note}"
            ));
                }
            };
            let mut src_post: libc::stat = unsafe { std::mem::zeroed() };
            let src_stable = unsafe { libc::fstat(held_ref.file.as_raw_fd(), &mut src_post) } == 0
                && src_post.st_size == src_st.st_size
                && (src_post.st_size as u64) == copied_len
                && src_post.st_mtime == src_st.st_mtime
                && src_post.st_mtime_nsec == src_st.st_mtime_nsec
                && src_post.st_ctime == src_st.st_ctime
                && src_post.st_ctime_nsec == src_st.st_ctime_nsec;
            if !src_stable {
                cleanup_open_staging(dir_fd, &tmp_c, &tmp_name, &rf);
                drop(rf);
                if copy_attempt + 1 < MAX_FALLBACK_COPY_ATTEMPTS {
                    continue;
                }
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                bail!(
                    "edited isolated sibling {iso_name} kept changing during private rescue copy across {MAX_FALLBACK_COPY_ATTEMPTS} attempts; preserving {iso_name} without PreUnlink (R39 P1-02){lease_note}"
                );
            }
            let mut published_pair: Option<(String, CString)> = None;
            for slot in 0..DETERMINISTIC_EDIT_RESCUE_SLOTS {
                let cand_name = deterministic_recovered_edit_name_slot(pfx, name_str, slot);
                let cand_c = CString::new(cand_name.as_bytes())?;
                match atomic_rename_noreplace_in_dir_fd(dir_fd, &tmp_c, &cand_c) {
                    Ok(()) => {
                        published_pair = Some((cand_name, cand_c));
                        break;
                    }
                    Err(pe) if pe.raw_os_error() == Some(libc::EEXIST) => continue,
                    Err(pe) => {
                        cleanup_open_staging(dir_fd, &tmp_c, &tmp_name, &rf);
                        drop(rf);
                        *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                        return Err(pe).context(format!(
                    "failed publishing private rescue copy to {cand_name} for {iso_name} (preserving {iso_name} untouched without PreUnlink; R39 P1-02){lease_note}"
                ));
                    }
                }
            }
            let (rescue_name, rescue_c) = match published_pair {
                Some(p) => p,
                None => {
                    let uniq_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
                    let uniq_c = CString::new(uniq_name.as_bytes())?;
                    if let Err(pe) = atomic_rename_noreplace_in_dir_fd(dir_fd, &tmp_c, &uniq_c) {
                        cleanup_open_staging(dir_fd, &tmp_c, &tmp_name, &rf);
                        drop(rf);
                        *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                        return Err(pe).context(format!(
                    "failed publishing unique private rescue copy {uniq_name} for {iso_name} (preserving {iso_name} untouched without PreUnlink; R39 P1-02){lease_note}"
                ));
                    }
                    (uniq_name, uniq_c)
                }
            };
            if let Err(se) = fsync_dir_fd_strict(dir_fd) {
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(se).context(format!(
            "concurrent {stage_label} edit copied to {rescue_name} BUT directory fsync failed before PreUnlink for {iso_name} (R39 P1-02){lease_note}"
        ));
            }
            let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
            let pub_verified =
                verify_published_entry_matches_id(dir_fd, &rescue_c, rf_id, rf.as_raw_fd())
                    .unwrap_or(false)
                    && unsafe { libc::fstat(rf.as_raw_fd(), &mut pub_st) } == 0
                    && (pub_st.st_size as u64) == copied_len
                    && rf.seek(SeekFrom::Start(0)).is_ok()
                    && stream_hash(&mut rf, None).ok().is_some_and(|(s, l)| {
                        l == copied_len && s.eq_ignore_ascii_case(&copied_sha)
                    });
            if !pub_verified {
                drop(rf);
                if copy_attempt + 1 < MAX_FALLBACK_COPY_ATTEMPTS {
                    continue;
                }
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                bail!(
                    "post-publish verification failed on private rescue copy {rescue_name} for {iso_name} across {MAX_FALLBACK_COPY_ATTEMPTS} attempts (preserving {iso_name} without PreUnlink; R39 P1-02){lease_note}"
                );
            }
            published_copy = Some(PublishedCopyRescue {
                rescue_name,
                rescue_c,
                rf,
                rf_id,
                pub_st,
                src_st,
                copied_sha,
                copied_len,
            });
            break;
        }
        published_copy.ok_or_else(|| {
    *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
    anyhow!(
        "failed stabilizing private rescue copy for {iso_name} without PreUnlink (R39 P1-02){lease_note}"
    )
})
    }

    // The receipt and journal are independent sources of durable association.
    fn record_copy(
        &self,
        copy: PublishedCopyRescue,
        loc_ref: &mut VerifyUnlinkLocation,
    ) -> Result<RecordedCopy> {
        let IsolatedEdit {
            dir_fd,
            name_str,
            pfx,
            iso_name,
            actual_id,
            expected_sha256,
            hooks,
            ..
        } = self.edit;
        let Self {
            stage_label,
            lease_note,
            ..
        } = self;
        let already_pre_unlinked = self.already_pre_unlinked;
        let PublishedCopyRescue {
            rescue_name,
            rescue_c,
            rf,
            rf_id,
            pub_st,
            src_st,
            copied_sha,
            copied_len,
        } = copy;
        let binding = CopyEditRescueBinding {
            source_name: iso_name.to_owned(),
            source_dev_ino: actual_id,
            source_size: copied_len,
            source_sha256: copied_sha.clone(),
            expected_orig_sha256: expected_sha256.to_string(),
            rescue_name: rescue_name.clone(),
            rescue_dev_ino: rf_id,
        };
        let mut auth_rcpt: Option<AuthenticatedCopyReceipt> = None;
        let mut rcpt_fail_reason: Option<String> = None;
        let mut skipped_bad_rcpt_names: Vec<String> = Vec::new();
        let max_rcpt_attempts = if already_pre_unlinked {
            DETERMINISTIC_EDIT_RESCUE_SLOTS
        } else {
            1
        };
        let mut start_slot: usize = 0;
        for _rcpt_attempt in 0..max_rcpt_attempts {
            if start_slot >= DETERMINISTIC_EDIT_RESCUE_SLOTS {
                if rcpt_fail_reason.is_none() {
                    rcpt_fail_reason =
                        Some("all deterministic copy-rescue receipt slots occupied".to_string());
                }
                break;
            }
            let rcpt = CopyEditRescueReceipt {
                schema: COPY_EDIT_RESCUE_RECEIPT_SCHEMA.to_string(),
                source_name: iso_name.to_owned(),
                source_dev_ino: actual_id,
                source_size: copied_len,
                source_sha256: copied_sha.clone(),
                expected_orig_sha256: expected_sha256.to_string(),
                rescue_name: rescue_name.clone(),
                rescue_dev_ino: rf_id,
                supersedes_rescue_name: None,
                supersedes_rcpt_names: skipped_bad_rcpt_names.clone(),
            };
            let rcpt_bytes = serde_json::to_vec(&rcpt)?;
            let rcpt_tmp_name = format!(".{pfx}.recovered-edit-rcpt-tmp-{}.json", Uuid::new_v4());
            let rcpt_tmp_c = CString::new(rcpt_tmp_name.as_bytes())?;
            #[cfg(test)]
            let inject_open_err = TEST_COPY_RESCUE_INJECT_RECEIPT_OPEN_ERR_ONCE.replace(false);
            #[cfg(not(test))]
            let inject_open_err = false;
            #[allow(clippy::unnecessary_cast)]
            let rcpt_raw = if inject_open_err {
                -1
            } else {
                unsafe {
                    libc::openat(
                        dir_fd,
                        rcpt_tmp_c.as_ptr(),
                        libc::O_RDWR
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600 as libc::c_uint,
                    )
                }
            };
            if rcpt_raw < 0 {
                let oe = if inject_open_err {
                    std::io::Error::from_raw_os_error(libc::EIO)
                } else {
                    std::io::Error::last_os_error()
                };
                if already_pre_unlinked {
                    rcpt_fail_reason = Some(format!("receipt staging creation failed ({oe})"));
                    break;
                }
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(oe).context(format!(
            "failed creating copy-rescue receipt staging for {iso_name} (copy preserved at {rescue_name}; R40 P1-02){lease_note}"
        ));
            }
            let mut rcpt_f = unsafe { File::from_raw_fd(rcpt_raw) };
            let mut rcpt_st: libc::stat = unsafe { std::mem::zeroed() };
            if let Err(we) = (|| -> Result<()> {
                rcpt_f.write_all(&rcpt_bytes)?;
                rcpt_f.sync_all()?;
                if unsafe { libc::fstat(rcpt_f.as_raw_fd(), &mut rcpt_st) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                Ok(())
            })() {
                cleanup_open_staging(dir_fd, &rcpt_tmp_c, &rcpt_tmp_name, &rcpt_f);
                drop(rcpt_f);
                if already_pre_unlinked {
                    rcpt_fail_reason = Some(format!("receipt write/sync failed ({we:#})"));
                    break;
                }
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(we).context(format!(
            "failed writing copy-rescue receipt for {iso_name} (copy preserved at {rescue_name}; R40 P1-02){lease_note}"
        ));
            }
            #[allow(clippy::unnecessary_cast)]
            let rcpt_id = (rcpt_st.st_dev as u64, rcpt_st.st_ino as u64);
            let mut rcpt_published: Option<(usize, String, CString)> = None;
            for rslot in start_slot..DETERMINISTIC_EDIT_RESCUE_SLOTS {
                let cand_rn = deterministic_copy_rescue_receipt_name_slot(pfx, name_str, rslot);
                let cand_rc = CString::new(cand_rn.as_bytes())?;
                match atomic_rename_noreplace_in_dir_fd(dir_fd, &rcpt_tmp_c, &cand_rc) {
                    Ok(()) => {
                        rcpt_published = Some((rslot, cand_rn, cand_rc));
                        break;
                    }
                    Err(pe) if pe.raw_os_error() == Some(libc::EEXIST) => continue,
                    Err(pe) => {
                        if already_pre_unlinked {
                            rcpt_fail_reason =
                                Some(format!("receipt publication {cand_rn} failed ({pe})"));
                            break;
                        }
                        cleanup_open_staging(dir_fd, &rcpt_tmp_c, &rcpt_tmp_name, &rcpt_f);
                        drop(rcpt_f);
                        drop(rf);
                        *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                        return Err(pe).context(format!(
                    "failed publishing copy-rescue receipt {cand_rn} for {iso_name} (copy preserved at {rescue_name}; R40 P1-02){lease_note}"
                ));
                    }
                }
            }
            let Some((used_slot, rcpt_name, rcpt_c)) = rcpt_published else {
                cleanup_open_staging(dir_fd, &rcpt_tmp_c, &rcpt_tmp_name, &rcpt_f);
                drop(rcpt_f);
                if already_pre_unlinked {
                    if rcpt_fail_reason.is_none() {
                        rcpt_fail_reason = Some(
                            "all deterministic copy-rescue receipt slots occupied".to_string(),
                        );
                    }
                    break;
                }
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                bail!(
                    "all deterministic copy-rescue receipt slots occupied for {iso_name} (copy preserved at {rescue_name} without PreUnlink; R40 P1-02){lease_note}"
                );
            };
            start_slot = used_slot + 1;
            if let Err(se) = fsync_dir_fd_strict(dir_fd) {
                drop(rcpt_f);
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                return Err(se).context(format!(
            "concurrent {stage_label} edit copied to {rescue_name} with receipt {rcpt_name} BUT directory fsync failed before PreUnlink for {iso_name} (R40 P1-02){lease_note}"
        ));
            }
            #[cfg(test)]
            TEST_COPY_RESCUE_AFTER_RCPT_PUBLISH_BEFORE_PREUNLINK_HOOK.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb(Path::new(&rcpt_name));
                }
            });
            // R41 P1-01: Authenticate published receipt pathname binding + exact
            // serialized bytes strictly BEFORE `PreUnlink`!
            let rcpt_pub_st_opt = verification::receipt_stat(
                dir_fd,
                &rcpt_c,
                rcpt_id,
                &mut rcpt_f,
                &rcpt_st,
                &rcpt_bytes,
            );
            if let Some(rcpt_pub_st) = rcpt_pub_st_opt {
                auth_rcpt = Some(AuthenticatedCopyReceipt {
                    rcpt_name,
                    rcpt_c,
                    rcpt_f,
                    rcpt_id,
                    rcpt_pub_st,
                });
                break;
            }
            drop(rcpt_f);
            if !already_pre_unlinked {
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                bail!(
                    "copy-rescue receipt {rcpt_name}, rescue copy {rescue_name}, or source {iso_name} drifted before PreUnlink; refusing PreUnlink and preserving all (R41 P1-01){lease_note}"
                );
            }
            skipped_bad_rcpt_names.push(rcpt_name.clone());
            rcpt_fail_reason = Some(format!(
                "copy-rescue receipt {rcpt_name} failed authentication"
            ));
        }
        // R43 P1-01: When `already_pre_unlinked == true`, ALSO persist the durable WAL
        // `CopyEditRescueBinding` (when provided by the caller) AND strictly require at
        // least one authenticated durable association (`auth_rcpt.is_some() || wal_bound_ok`)
        // BEFORE `unlinkat(iso_c)` so late edits after `PreUnlink` NEVER unlink without
        // restart-verifiable provenance!
        let mut wal_bound_ok = false;
        let mut wal_bind_err: Option<anyhow::Error> = None;
        if already_pre_unlinked && let Some(bind_gate) = hooks.copy_rescue_bind_gate {
            match bind_gate(&binding) {
                Ok(()) => wal_bound_ok = true,
                Err(be) => wal_bind_err = Some(be),
            }
        }
        let proof = match auth_rcpt {
            Some(receipt) => CopyProof::Receipt(receipt),
            None if wal_bound_ok => CopyProof::Journal,
            None => {
                drop(rf);
                *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
                let mut detail = rcpt_fail_reason
                    .unwrap_or_else(|| "no authenticated copy-rescue receipt".to_string());
                if let Some(be) = wal_bind_err {
                    detail.push_str(&format!("; AND durable WAL binding failed ({be:#})"));
                }
                bail!(
                    "late edit after PreUnlink on {iso_name} copied to {rescue_name} BUT no durable authenticated association could be persisted ({detail}); refusing unassociated unlink and preserving both (R43 P1-01){lease_note}"
                );
            }
        };

        Ok(RecordedCopy {
            copy: PublishedCopyRescue {
                rescue_name,
                rescue_c,
                rf,
                rf_id,
                pub_st,
                src_st,
                copied_sha,
                copied_len,
            },
            proof,
        })
    }

    // Only a recorded copy reaches the final checks and unlink.
    fn finish_copy(
        &self,
        evidence: RecordedCopy,
        held_ref: &mut HeldExclusiveFile,
        loc_ref: &mut VerifyUnlinkLocation,
        zero_link_finalized_ref: &mut bool,
    ) -> Result<VerifyUnlinkOutcome> {
        let IsolatedEdit {
            dir_fd,
            iso_name,
            name_str,
            iso_c,
            actual_id,
            expected_sha256,
            max_bytes,
            ..
        } = self.edit;
        let Self {
            stage_label,
            lease_note,
            lease_query_err_note,
            ..
        } = self;
        let lease_broken_now = self.lease_broken_now;
        let already_pre_unlinked = self.already_pre_unlinked;
        let stream_hash =
            |file: &mut File, hook: Option<&dyn Fn()>| ownership_digest(file, max_bytes, hook);
        let RecordedCopy { copy, proof } = evidence;
        let PublishedCopyRescue {
            rescue_name,
            rescue_c,
            rf,
            rf_id,
            pub_st,
            src_st,
            copied_sha,
            copied_len,
        } = copy;
        let check_copy_participants_pinned = |src_fd: libc::c_int| -> Result<bool> {
            let mut rf_cur: libc::stat = unsafe { std::mem::zeroed() };
            let pub_ok =
                verify_published_entry_matches_id(dir_fd, &rescue_c, rf_id, rf.as_raw_fd())
                    .unwrap_or(false)
                    && unsafe { libc::fstat(rf.as_raw_fd(), &mut rf_cur) } == 0
                    && rf_cur.st_size == pub_st.st_size
                    && rf_cur.st_mtime == pub_st.st_mtime
                    && rf_cur.st_mtime_nsec == pub_st.st_mtime_nsec
                    && rf_cur.st_ctime == pub_st.st_ctime
                    && rf_cur.st_ctime_nsec == pub_st.st_ctime_nsec;
            if !pub_ok {
                return Ok(false);
            }
            let mut iso_dir_st: libc::stat = unsafe { std::mem::zeroed() };
            let mut src_fd_st: libc::stat = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)]
            let iso_ok = unsafe {
                libc::fstatat(
                    dir_fd,
                    iso_c.as_ptr(),
                    &mut iso_dir_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && unsafe { libc::fstat(src_fd, &mut src_fd_st) } == 0
                && (iso_dir_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && (iso_dir_st.st_dev as u64, iso_dir_st.st_ino as u64) == actual_id
                && (src_fd_st.st_dev as u64, src_fd_st.st_ino as u64) == actual_id
                && iso_dir_st.st_size == src_st.st_size
                && iso_dir_st.st_mtime == src_st.st_mtime
                && iso_dir_st.st_mtime_nsec == src_st.st_mtime_nsec
                && iso_dir_st.st_ctime == src_st.st_ctime
                && iso_dir_st.st_ctime_nsec == src_st.st_ctime_nsec
                && src_fd_st.st_size == src_st.st_size
                && src_fd_st.st_mtime == src_st.st_mtime
                && src_fd_st.st_mtime_nsec == src_st.st_mtime_nsec
                && src_fd_st.st_ctime == src_st.st_ctime
                && src_fd_st.st_ctime_nsec == src_st.st_ctime_nsec;
            Ok(iso_ok)
        };
        if !check_copy_participants_pinned(held_ref.file.as_raw_fd())? {
            drop(proof);
            drop(rf);
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            bail!(
                "copy-rescue rescue copy {rescue_name} or source {iso_name} drifted before PreUnlink; refusing PreUnlink and preserving all (R41 P1-01){lease_note}"
            );
        }
        // Verified, `fsync`ed rescue copy + authenticated receipt now durably exist on
        // disk STRICTLY BEFORE `PreUnlink` is persisted (`R39` P1-02 / `R40` P1-02 / `R41` P1-01)!
        if !already_pre_unlinked
            && let Err(ge) = self.before_unlink(&format!("private rescue {rescue_name}"))
        {
            drop(proof);
            drop(rf);
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            return Err(ge);
        }
        #[cfg(test)]
        if TEST_COPY_RESCUE_ABORT_AFTER_PREUNLINK_BEFORE_UNLINK_ONCE.replace(false) {
            drop(proof);
            drop(rf);
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            bail!(
                "simulated crash after copy-rescue PreUnlink and before unlinkat({iso_name}) (R40 P1-02)"
            );
        }
        if !proof.is_current(dir_fd) || !check_copy_participants_pinned(held_ref.file.as_raw_fd())?
        {
            drop(proof);
            drop(rf);
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            bail!(
                "copy-rescue participants ({iso_name} / {rescue_name}) drifted during PreUnlink; preserving all (R39 P1-02 / R40 P0 / R41 P1-01){lease_note}"
            );
        }
        let src_hash_ok = held_ref.file.seek(SeekFrom::Start(0)).is_ok()
            && stream_hash(&mut held_ref.file, None)
                .ok()
                .is_some_and(|(s, l)| l == copied_len && s.eq_ignore_ascii_case(&copied_sha));
        #[cfg(test)]
        TEST_COPY_RESCUE_AFTER_SOURCE_HASH_BEFORE_UNLINK_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(Path::new(iso_name));
            }
        });
        // R40 New P0 / R41 P1-01: Revalidate ALL THREE (`iso_c`/`held_ref.file`,
        // `rescue_c`/`rf`, AND `rcpt_c`/`rcpt_f`) STRICTLY AFTER the final streamed
        // hash and IMMEDIATELY BEFORE `unlinkat` so an independent replacement at
        // `iso_c` or `rcpt_c` during hashing is NEVER unlinked!
        if !src_hash_ok
            || !proof.is_current(dir_fd)
            || !check_copy_participants_pinned(held_ref.file.as_raw_fd())?
        {
            drop(proof);
            drop(rf);
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            bail!(
                "isolated sibling {iso_name} or private rescue {rescue_name} drifted during final post-PreUnlink verification; refusing unverified unlink and preserving both (R39 P1-02 / R40 P0){lease_note}"
            );
        }
        if let Err(ue) = unlinkat_checked(
            dir_fd,
            iso_c,
            &format!("copied-edit isolated alias {iso_name}"),
        ) {
            drop(proof);
            drop(rf);
            *loc_ref = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.to_owned());
            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            return Err(ue).context(format!(
        "concurrent {stage_label} edit preserved at {rescue_name} BUT unlinking isolated alias {iso_name} failed (R39 P1-02){lease_note}{sync_note}"
    ));
        }
        let mut auth_rcpt = match proof {
            CopyProof::Receipt(receipt) => Some(receipt),
            CopyProof::Journal => None,
        };
        *loc_ref = VerifyUnlinkLocation::AlreadyDisposed;
        #[cfg(test)]
        if TEST_COPY_RESCUE_ABORT_AFTER_UNLINK_BEFORE_RECEIPT_CLEANUP_ONCE.replace(false) {
            let rn_lbl = auth_rcpt
                .as_ref()
                .map(|a| a.rcpt_name.clone())
                .unwrap_or_else(|| "<none>".to_string());
            drop(auth_rcpt);
            drop(rf);
            *zero_link_finalized_ref = true;
            bail!(
                "simulated crash after unlinking {iso_name} and before cleaning up copy-rescue receipt {rn_lbl} (R40 P1-02)"
            );
        }
        if let Err(sync_err) = fsync_dir_fd_strict(dir_fd) {
            drop(auth_rcpt);
            drop(rf);
            bail!(
                "concurrent {stage_label} edit rescued to {rescue_name} for {name_str} BUT directory fsync after unlink failed ({sync_err}) (R34 P1-05 / R40 P1-02){lease_note}"
            );
        }
        #[cfg(test)]
        TEST_COPY_RESCUE_AFTER_UNLINK_BEFORE_FINALIZE_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(Path::new(iso_name));
            }
        });
        // R40 P1-02 / R41 P0-02 / R42 P0-01: Confirm BOTH `rescue_c`/`rf` STILL holds
        // intact `(rf_id, pub_st)` AND still-open `held_ref.file` STILL matches
        // `(copied_sha, copied_len)`, followed by an immediate O(1) JOINT REVALIDATION
        // of BOTH `rescue_c`/`rf` AND `held_ref.file` STRICTLY AFTER streamed source
        // hashing (and BEFORE dropping `rf` or setting `*zero_link_finalized_ref = true`)!
        let check_rescue_intact = || -> bool {
            let mut rf_cur: libc::stat = unsafe { std::mem::zeroed() };
            verify_published_entry_matches_id(dir_fd, &rescue_c, rf_id, rf.as_raw_fd())
                .unwrap_or(false)
                && unsafe { libc::fstat(rf.as_raw_fd(), &mut rf_cur) } == 0
                && rf_cur.st_size == pub_st.st_size
                && rf_cur.st_mtime == pub_st.st_mtime
                && rf_cur.st_mtime_nsec == pub_st.st_mtime_nsec
                && rf_cur.st_ctime == pub_st.st_ctime
                && rf_cur.st_ctime_nsec == pub_st.st_ctime_nsec
        };
        let check_pair_joint_after_source_hash =
            |hf: &mut File, fire_final_hook: bool| -> (bool, bool) {
                let mut st_pre_h: libc::stat = unsafe { std::mem::zeroed() };
                let held_pre_ok = unsafe { libc::fstat(hf.as_raw_fd(), &mut st_pre_h) } == 0
                    && st_pre_h.st_size == src_st.st_size
                    && st_pre_h.st_mtime == src_st.st_mtime
                    && st_pre_h.st_mtime_nsec == src_st.st_mtime_nsec;
                let held_hash_ok = held_pre_ok
                    && hf.seek(SeekFrom::Start(0)).is_ok()
                    && stream_hash(hf, None).ok().is_some_and(|(s, l)| {
                        l == copied_len && s.eq_ignore_ascii_case(&copied_sha)
                    });
                #[cfg(test)]
                if fire_final_hook {
                    TEST_COPY_RESCUE_DURING_FINAL_SOURCE_HASH_HOOK.with(|cell| {
                        if let Some(cb) = cell.borrow_mut().as_mut() {
                            cb(Path::new(&rescue_name));
                        }
                    });
                }
                #[cfg(not(test))]
                let _ = fire_final_hook;
                let mut st_post_h: libc::stat = unsafe { std::mem::zeroed() };
                let held_stable = held_hash_ok
                    && unsafe { libc::fstat(hf.as_raw_fd(), &mut st_post_h) } == 0
                    && st_post_h.st_size == st_pre_h.st_size
                    && st_post_h.st_mtime == st_pre_h.st_mtime
                    && st_post_h.st_mtime_nsec == st_pre_h.st_mtime_nsec
                    && st_post_h.st_ctime == st_pre_h.st_ctime
                    && st_post_h.st_ctime_nsec == st_pre_h.st_ctime_nsec;
                // O(1) rescue check STRICTLY AFTER streamed source hashing (`R42` P0-01)!
                let rescue_still_ok = check_rescue_intact();
                (rescue_still_ok, held_stable)
            };
        let (rescue_ok_1, held_ok_1) =
            check_pair_joint_after_source_hash(&mut held_ref.file, false);
        if !rescue_ok_1 {
            drop(auth_rcpt);
            drop(rf);
            // Leave `*zero_link_finalized_ref = false` so outer zero-link finalizer
            // still preserves bytes from `held_ref.file`!
            bail!(
                "private rescue copy {rescue_name} drifted during final sync for {name_str}; delegating to zero-link finalizer (R40 P1-02 / R41 P0-02 / R42 P0-01){lease_note}"
            );
        }
        if !held_ok_1 {
            let rcpt_err = if let Some(ar) = auth_rcpt.take() {
                let r = retire_open_copy_rescue_receipt_strict(
                    dir_fd,
                    &ar.rcpt_c,
                    &ar.rcpt_f,
                    actual_id,
                    expected_sha256,
                    &ar.rcpt_name,
                );
                drop(ar);
                r.err()
            } else {
                None
            };
            drop(rf);
            let post_rcpt_sync_err = fsync_dir_fd_strict(dir_fd).err();
            let mut extra_note = String::new();
            if let Some(ref e) = rcpt_err {
                extra_note.push_str(&format!("; AND receipt retirement failed ({e:#})"));
            }
            if let Some(ref se) = post_rcpt_sync_err {
                extra_note.push_str(&format!(
                    "; AND receipt-cleanup directory fsync failed ({se:#})"
                ));
            }
            // Leave `*zero_link_finalized_ref = false` so outer zero-link finalizer
            // rescues the newer V3 edit from `held_ref.file` alongside V2 at `rescue_name`!
            bail!(
                "held zero-link original {name_str} received a newer concurrent edit after copy-rescue {rescue_name} was published; delegating latest bytes to zero-link finalizer (R41 P0-02 / R43 P2){extra_note}{lease_note}"
            );
        }
        let rcpt_retire_err = if let Some(ar) = auth_rcpt.take() {
            let r = retire_open_copy_rescue_receipt_strict(
                dir_fd,
                &ar.rcpt_c,
                &ar.rcpt_f,
                actual_id,
                expected_sha256,
                &ar.rcpt_name,
            );
            drop(ar);
            r.err()
        } else {
            None
        };
        if let Err(sync_err) = fsync_dir_fd_strict(dir_fd) {
            drop(rf);
            let rcpt_note = rcpt_retire_err
                .as_ref()
                .map(|e| format!("; AND receipt retirement failed ({e:#})"))
                .unwrap_or_default();
            bail!(
                "concurrent {stage_label} edit rescued to {rescue_name} for {name_str} BUT final directory fsync after receipt cleanup failed ({sync_err}){rcpt_note} (R34 P1-05 / R40 P1-02 / R42 P1-03){lease_note}"
            );
        }
        // R42 P0-01: Final joint check runs `stream_hash(held)` FIRST, then fires the
        // late-removal hook, then performs O(1) `fstat(held)` + `check_rescue_intact()`
        // STRICTLY BEFORE dropping `rf` or setting `*zero_link_finalized_ref = true`!
        let (final_rescue_ok, final_held_ok) =
            check_pair_joint_after_source_hash(&mut held_ref.file, true);
        drop(rf);
        if !final_rescue_ok || !final_held_ok {
            let rcpt_note = rcpt_retire_err
                .as_ref()
                .map(|e| format!("; AND receipt retirement failed ({e:#})"))
                .unwrap_or_default();
            bail!(
                "private rescue copy {rescue_name} or held original drifted during receipt-cleanup sync for {name_str}; delegating to zero-link finalizer (R40 P1-02 / R41 P0-02 / R42 P0-01){rcpt_note}{lease_note}"
            );
        }
        *zero_link_finalized_ref = true;
        if let Some(re) = rcpt_retire_err {
            return Err(re).context(format!(
        "concurrent {stage_label} edit rescued and verified at {rescue_name} for {name_str} BUT retiring copy-rescue receipt failed (R42 P1-03){lease_note}"
    ));
        }
        if !lease_query_err_note.is_empty() {
            bail!(
                "concurrent {stage_label} edit rescued to {rescue_name} for {name_str} BUT kernel lease verification failed (R37 P1-05 / R40 P1-05){lease_note}"
            );
        }
        Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit {
            rescued_name: rescue_name,
            lease_broken: lease_broken_now,
        })
    }
}
