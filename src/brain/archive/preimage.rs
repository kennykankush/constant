//! Verify the preimage at the point of replacement. The digest-only path
//! has no portable inode identity and must keep its separate staging policy.

use super::*;

pub(super) fn replace_by_digest<F>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    exp_sha: &str,
    before_replace_wal: &mut F,
) -> Result<CheckedReplaceResult>
where
    F: FnMut(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    // R23 §4: Cross-platform / non-Unix content-verified replacement when OS stat tuples
    // are unavailable: verify `dest` is a regular non-symlink matching `exp_sha` before
    // replacing (NEVER misclassify an existing-file replacement as create-only!).
    let meta = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CheckedReplaceResult::PreimageDrifted);
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(CheckedReplaceResult::PreimageDrifted);
    }
    let (cur_sha, _) = stat_and_hash_regular_file_no_follow(dest, MAX_DRY_MASTER_BYTES)?;
    if !cur_sha.eq_ignore_ascii_case(exp_sha) {
        return Ok(CheckedReplaceResult::PreimageDrifted);
    }
    // R24/R25 §3.3: Pre-stage and fsync the replacement temp file BEFORE `before_replace_wal`
    // and the final destination stability check; verify the staged temp file STILL belongs to
    // us across the callback (NEVER publishing or deleting an independent occupant `C` that
    // replaced `&tmp`!), AND verify destination pathname stability before `fs::rename`!
    let staged_sha = sha256::hex_bytes(bytes);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", dest.display()))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".{fname}.tmp-{}", Uuid::new_v4()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode & 0o777);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let mut f = opts.open(&tmp)?;
    let remove_staging_if_owned = |open_file: fs::File| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let own_id = open_file.metadata().ok().map(|m| (m.dev(), m.ino()));
            drop(open_file);
            if let Some(exp) = own_id
                && let Ok(m) = fs::symlink_metadata(&tmp)
                && !m.file_type().is_symlink()
                && m.is_file()
                && (m.dev(), m.ino()) == exp
            {
                let _ = fs::remove_file(&tmp);
            }
        }
        #[cfg(not(unix))]
        {
            let own_meta = open_file
                .metadata()
                .ok()
                .map(|m| (m.len(), m.modified().ok()));
            drop(open_file);
            if let Some((exp_len, exp_mt)) = own_meta
                && let Ok(m) = fs::symlink_metadata(&tmp)
                && !m.file_type().is_symlink()
                && m.is_file()
                && m.len() == exp_len
                && (exp_mt.is_none() || m.modified().ok() == exp_mt)
            {
                let _ = fs::remove_file(&tmp);
            }
        }
    };
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        remove_staging_if_owned(f);
        return Err(e.into());
    }
    #[cfg(unix)]
    if let Err(e) = fchmod_exact_unix(&f, mode & 0o777)
        .map_err(anyhow::Error::from)
        .and_then(|()| {
            f.sync_all()
                .context("failed to fsync staged digest-only temp file after chmod")
        })
    {
        remove_staging_if_owned(f);
        return Err(e);
    }
    let staged_md = f.metadata()?;
    #[cfg(unix)]
    let staged_id = {
        use std::os::unix::fs::MetadataExt;
        Some((staged_md.dev(), staged_md.ino()))
    };
    #[cfg(not(unix))]
    let staged_id: Option<(u64, u64)> = None;
    #[cfg(not(unix))]
    let staged_mtime = staged_md.modified().ok();
    drop(f);
    let verify_owned_tmp = || -> Result<bool> {
        let m = match fs::symlink_metadata(&tmp) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        if m.file_type().is_symlink() || !m.is_file() {
            return Ok(false);
        }
        let (t_sha, t_stat) =
            stat_and_hash_regular_file_stable_no_follow(&tmp, MAX_DRY_MASTER_BYTES)?;
        if !t_sha.eq_ignore_ascii_case(&staged_sha) {
            return Ok(false);
        }
        if let Some(exp_id) = staged_id
            && t_stat.map(|(d, i, _, _, _)| (d, i)) != Some(exp_id)
        {
            return Ok(false);
        }
        Ok(true)
    };
    let cleanup_owned_tmp = || {
        if verify_owned_tmp().unwrap_or(false) {
            let _ = fs::remove_file(&tmp);
        }
    };
    if let Err(e) = before_replace_wal(None, None) {
        cleanup_owned_tmp();
        return Err(e);
    }
    #[cfg(test)]
    TEST_DIGEST_ONLY_CALLBACK_TMP_HOOK.with(|cell| {
        if let Some(cb) = cell.borrow_mut().as_mut() {
            cb(&tmp);
        }
    });
    // R25 §3.3: Verify `&tmp` STILL holds our exact staged bytes/inode AFTER callback;
    // if an independent `C` replaced `&tmp`, fail closed preserving BOTH `dest` and `C`!
    if !verify_owned_tmp()? {
        bail!(
            "digest-only staged replacement {} for {} was modified or replaced concurrently during WAL callback; preserving both staged occupant and destination (R25 §3.3)",
            tmp.display(),
            dest.display()
        );
    }
    let meta2 = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            cleanup_owned_tmp();
            return Ok(CheckedReplaceResult::PreimageDrifted);
        }
        Err(e) => {
            cleanup_owned_tmp();
            return Err(e.into());
        }
    };
    if meta2.file_type().is_symlink() || !meta2.is_file() {
        cleanup_owned_tmp();
        return Ok(CheckedReplaceResult::PreimageDrifted);
    }
    let (cur_sha2, _) =
        match stat_and_hash_regular_file_stable_no_follow(dest, MAX_DRY_MASTER_BYTES) {
            Ok(v) => v,
            Err(e) => {
                cleanup_owned_tmp();
                return Err(e);
            }
        };
    if !cur_sha2.eq_ignore_ascii_case(exp_sha) {
        cleanup_owned_tmp();
        return Ok(CheckedReplaceResult::PreimageDrifted);
    }
    // R26 §3.5: O(1) post-dest-check metadata verification on `&tmp` (avoiding a full
    // second streamed hash window after checking `dest`!) confirming `&tmp` is still a
    // regular non-symlink matching our staged size (and inode on Unix) right before rename!
    let tmp_pre_rename_ok = match fs::symlink_metadata(&tmp) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() && m.len() == bytes.len() as u64 => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                staged_id.is_none_or(|exp| (m.dev(), m.ino()) == exp)
            }
            #[cfg(not(unix))]
            {
                staged_mtime.is_none() || m.modified().ok() == staged_mtime
            }
        }
        _ => false,
    };
    if !tmp_pre_rename_ok {
        bail!(
            "digest-only staged replacement {} for {} changed before publication; preserving both staged occupant and destination (R25/R26 §3.5)",
            tmp.display(),
            dest.display()
        );
    }
    fs::rename(&tmp, dest)?;
    fsync_dir_strict(parent)?;
    Ok(CheckedReplaceResult::Replaced)
}

#[cfg(unix)]
pub(super) fn displaced_matches(
    dir_fd: &std::os::unix::io::OwnedFd,
    name_c: &std::ffi::CString,
    stat_matches: impl Fn(&libc::stat) -> bool,
    expected_preimage_sha256: Option<&str>,
    exp_size: u64,
) -> Result<bool> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let disp_raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if disp_raw < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
        ) {
            return Ok(false);
        }
        return Err(err).context("failed to open displaced preimage for verification");
    }
    let mut disp_file = unsafe { File::from_raw_fd(disp_raw) };
    let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(disp_file.as_raw_fd(), &mut f_st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to fstat displaced preimage");
    }
    if !stat_matches(&f_st) {
        return Ok(false);
    }
    if let Some(exp_sha) = expected_preimage_sha256 {
        let stream_pass = |file: &mut File| -> Result<bool> {
            Ok(matches!(
                digest_from_cursor(file, exp_size, None)?,
                DigestRead::Complete(digest, size) if size == exp_size && digest == exp_sha
            ))
        };
        let same_inode_meta =
            |a: &libc::stat, b: &libc::stat| unchanged(a, b, LinkRequirement::Single);
        if !stream_pass(&mut disp_file)? {
            return Ok(false);
        }
        let mut f_st_after1: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(disp_file.as_raw_fd(), &mut f_st_after1) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to post-fstat displaced preimage");
        }
        if !same_inode_meta(&f_st, &f_st_after1) {
            return Ok(false);
        }
        if exp_size > 0 {
            use std::io::{Seek, SeekFrom};
            disp_file.seek(SeekFrom::Start(0))?;
            if !stream_pass(&mut disp_file)? {
                return Ok(false);
            }
            let mut f_st_after2: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(disp_file.as_raw_fd(), &mut f_st_after2) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to confirm-fstat displaced preimage");
            }
            if !same_inode_meta(&f_st, &f_st_after2) {
                return Ok(false);
            }
        }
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
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(err).context("failed to fstatat displaced preimage");
    }
    if dir_st.st_dev != f_st.st_dev || dir_st.st_ino != f_st.st_ino {
        return Ok(false);
    }
    Ok(true)
}

/// Non-replacing 2-phase quarantine fallback used on Unix filesystems that do not support
/// `RENAME_SWAP` / `RENAME_EXCHANGE` (`R9-04`, `R10-02`, `R18`–`R33`).
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(super) fn replace_without_exchange<F>(
    dir_fd: &std::os::unix::io::OwnedFd,
    parent: &Path,
    dest: &Path,
    target_c: &std::ffi::CString,
    swap_c: &std::ffi::CString,
    pfx: &str,
    staging_id: (u64, u64),
    staged_sha: &str,
    exp_id: (u64, u64),
    exp_meta: (u64, i64, i64),
    expected_preimage_sha256: Option<&str>,
    before_replace_wal: &mut F,
    verify_displaced_in_dir: impl Fn(&std::ffi::CString) -> Result<bool>,
) -> Result<CheckedReplaceResult>
where
    F: FnMut(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;

    let (exp_dev, exp_ino) = exp_id;
    let (exp_size, exp_mt, exp_mtn) = exp_meta;

    // R18/R19/R20 Finding #1/#4: NEVER blindly unlink `swap_c` AND never silently discard
    // contention/error outcomes on `Ok(PreimageDrifted)` returns!
    let cleanup_owned_swap = || -> Result<()> {
        cleanup_owned_staging_in_dir_fd(
            dir_fd.as_raw_fd(),
            swap_c,
            pfx,
            staging_id,
            staged_sha,
            &format!("unused fallback staging sibling for {}", dest.display()),
        )
    };
    // Filesystem without RENAME_SWAP/RENAME_EXCHANGE: first verify the destination filesystem
    // actually supports a non-replacing publish/restore primitive BEFORE detaching the live
    // destination (`R9-04` & `R10-09`)!
    if let Err(cap_err) = probe_noreplace_capability_in_dir_fd(dir_fd.as_raw_fd()) {
        let _ = cleanup_owned_swap();
        return Err(cap_err);
    }
    // Strict 2-phase non-replacing quarantine fallback (`renameat(target -> q)` -> verify `q`
    // -> `RENAME_EXCL`/`linkat` -> held-FD re-verify & unlink `q`!).
    let q_name = format!(".{pfx}.quarantine-{}", Uuid::new_v4());
    let q_path = parent.join(&q_name);
    if let Err(wal_err) = before_replace_wal(Some(staging_id), Some(q_path.clone())) {
        let _ = cleanup_owned_swap();
        return Err(wal_err);
    }
    // R21 §6.2 / R31 P1-A: Re-verify `swap_c` STILL holds our exact single-link
    // `(staging_id, staged_sha)` with two-pass confirmation hashing AFTER the fallback WAL
    // callback and BEFORE detaching `target_c -> q_c`!
    if verify_dir_entry_matches_dev_ino_and_sha_inner(
        dir_fd.as_raw_fd(),
        swap_c,
        Some(staging_id),
        Some(staged_sha),
        MAX_DRY_MASTER_BYTES,
        true,
        true,
        None,
    )? != DirEntryOwnership::Matches
    {
        bail!(
            "fallback staging swap file for {} was modified or replaced concurrently during WAL callback; refusing to replace (R21 §6.2)",
            dest.display()
        );
    }
    let q_c = CString::new(q_name.as_bytes())?;
    // R32 P0-04: Re-verify `target_c` STILL holds `(exp_dev, exp_ino)` immediately after
    // `before_replace_wal` and BEFORE detaching `target_c -> q_c` so a writer that replaced
    // `target_c` during WAL I/O is NEVER detached!
    let mut pre_q_t_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            target_c.as_ptr(),
            &mut pre_q_t_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            cleanup_owned_swap()?;
            return Ok(CheckedReplaceResult::PreimageDrifted);
        }
        let _ = cleanup_owned_swap();
        return Err(err).with_context(|| {
            format!(
                "failed pre-detach fstatat on {} before fallback quarantine move (R32 P0-04)",
                dest.display()
            )
        });
    }
    #[allow(clippy::unnecessary_cast)]
    if (pre_q_t_st.st_dev as u64, pre_q_t_st.st_ino as u64) != (exp_dev, exp_ino) {
        cleanup_owned_swap()?;
        return Ok(CheckedReplaceResult::PreimageDrifted);
    }
    // R22 §6.2: Move `target_c -> q_c` STRICTLY NON-REPLACING so an independent object installed
    // at `q_path` during `before_replace_wal` can NEVER be overwritten!
    if let Err(q_err) = atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), target_c, &q_c) {
        if q_err.raw_os_error() == Some(libc::ENOENT) {
            cleanup_owned_swap()?;
            return Ok(CheckedReplaceResult::PreimageDrifted);
        }
        let _ = cleanup_owned_swap();
        return Err(q_err).with_context(|| {
            format!(
                "failed non-replacing quarantine move of {} to {} (R22 §6.2)",
                dest.display(),
                q_path.display()
            )
        });
    }
    #[cfg(test)]
    TEST_AFTER_FALLBACK_QUARANTINE_BEFORE_STAT_HOOK.with(|cell| {
        if let Some(cb) = cell.borrow_mut().as_mut() {
            cb(&q_path);
        }
    });
    // R32 P0-04 / R33 P0-04: Pin the exact `(dev, ino)` of the literal quarantined object at
    // `q_c` immediately after `target_c -> q_c` and REQUIRE exact match with `(exp_dev, exp_ino)`!
    let mut det_q_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            q_c.as_ptr(),
            &mut det_q_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let st_err = std::io::Error::last_os_error();
        let _ = cleanup_owned_swap();
        let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
            Ok(()) => String::new(),
            Err(se) => format!("; AND directory fsync failed ({se})"),
        };
        return Err(st_err).context(format!(
            "failed pinning quarantined object identity at {} for {} (refusing unverified restore; R32 P0-04){sync_note}",
            q_path.display(),
            dest.display()
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    let detached_q_id: (u64, u64) = (det_q_st.st_dev as u64, det_q_st.st_ino as u64);
    if detached_q_id != (exp_dev, exp_ino) {
        let _ = cleanup_owned_swap();
        let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
            Ok(()) => String::new(),
            Err(se) => format!("; AND directory fsync failed ({se})"),
        };
        bail!(
            "fallback quarantine pathname {} holds unexpected inode {detached_q_id:?} != expected preimage {:?} immediately after detaching {}; refusing unverified restoration into vacant destination (preserving ambiguous occupant and transaction evidence; R33 P0-04){sync_note}",
            q_path.display(),
            (exp_dev, exp_ino),
            dest.display()
        );
    }
    #[cfg(test)]
    TEST_AFTER_FALLBACK_QUARANTINE_HOOK.with(|cell| {
        if let Some(cb) = cell.borrow_mut().as_mut() {
            cb(&q_path);
        }
    });
    let restore_q_by_id = || -> std::result::Result<(), String> {
        let mut cur_q: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                q_c.as_ptr(),
                &mut cur_q,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            return Err(format!(
                "failed re-stating {} before restoring to {} ({e}); refusing unverified restore (R32 P0-04)",
                q_path.display(),
                dest.display()
            ));
        }
        #[allow(clippy::unnecessary_cast)]
        let cur_q_id = (cur_q.st_dev as u64, cur_q.st_ino as u64);
        if cur_q_id != detached_q_id {
            return Err(format!(
                "quarantined pathname {} now holds unrelated object ({cur_q_id:?} != pinned {detached_q_id:?}); refusing to promote unrelated occupant into {} (R32 P0-04)",
                q_path.display(),
                dest.display()
            ));
        }
        atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &q_c, target_c)
            .map_err(|re| format!("{re}"))
    };
    let restore_q_and_bail = |reason: String| -> Result<CheckedReplaceResult> {
        let restore_res = restore_q_by_id();
        let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
        match (restore_res, sync_res) {
            (Ok(()), Ok(())) => bail!(
                "{reason}; restored preimage to {} and preserved both (R27 §3.4 / R28 P1-01 / R29 P1-B)",
                dest.display()
            ),
            (Ok(()), Err(se)) => bail!(
                "{reason}; restored preimage to {} AND failed syncing parent dir: {se:#} (R28 P1-01 / R29 P1-B)",
                dest.display()
            ),
            (Err(re), Ok(())) => bail!(
                "{reason} AND failed restoring quarantined preimage {} -> {}: {re} (R27 §3.4 / R28 P1-01 / R29 P1-B / R32 P0-04)",
                q_path.display(),
                dest.display()
            ),
            (Err(re), Err(se)) => bail!(
                "{reason} AND failed restoring quarantined preimage {} -> {}: {re} AND failed syncing parent dir: {se:#} (R28 P1-01 / R29 P1-B / R32 P0-04)",
                q_path.display(),
                dest.display()
            ),
        }
    };
    let preserve_modified_preimage = || -> Result<CheckedReplaceResult> {
        let keep_name = format!(".{pfx}.conflict-preserved-{}", Uuid::new_v4());
        let keep_path = parent.join(&keep_name);
        let keep_c = CString::new(keep_name.as_bytes())?;
        preserve_conflict_noreplace_in_dir_fd_with_disposition(
            dir_fd.as_raw_fd(),
            &q_c,
            &keep_c,
            &q_path,
            &keep_path,
            Some(detached_q_id),
            || Ok(()),
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        bail!(
            "concurrent modification detected on quarantined preimage of {} during fallback publication; preserved at {} (R10-02)",
            dest.display(),
            keep_path.display()
        );
    };
    // R29 P1-B: Route ANY post-detach verification error through `restore_q_and_bail` so a
    // verification I/O error never strands the live destination vacant!
    let q_verified = match verify_displaced_in_dir(&q_c) {
        Ok(v) => v,
        Err(ve) => {
            return restore_q_and_bail(format!(
                "failed verifying quarantined preimage {} for {}: {ve:#}",
                q_path.display(),
                dest.display()
            ));
        }
    };
    // R27 §3.4 / R28 P1-01 / R29 P1-A/B: Revalidate `swap_c` STILL holds single-link
    // `(staging_id, staged_sha)` with two-pass confirmation immediately BEFORE fallback
    // publication (`swap_c -> target_c`) after `verify_displaced_in_dir(&q_c)`, routing both
    // mismatch AND verification I/O errors through `restore_q_and_bail`!
    let pub_res = if q_verified {
        let swap_still_ours = match verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            swap_c,
            Some(staging_id),
            Some(staged_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            true,
            None,
        ) {
            Ok(DirEntryOwnership::Matches) => true,
            Ok(_) => false,
            Err(ve) => {
                return restore_q_and_bail(format!(
                    "failed revalidating fallback staging swap file for {}: {ve:#}",
                    dest.display()
                ));
            }
        };
        if !swap_still_ours {
            return restore_q_and_bail(format!(
                "fallback staging swap file for {} changed concurrently during quarantine verification",
                dest.display()
            ));
        }
        Some(atomic_rename_noreplace_in_dir_fd(
            dir_fd.as_raw_fd(),
            swap_c,
            target_c,
        ))
    } else {
        None
    };
    if matches!(pub_res, Some(Ok(()))) {
        // R21 §6.2 / R28 P1-01 / R29 P1-A: Confirm `target_c` actually received single-link
        // `(staging_id, staged_sha)` with two-pass confirmation BEFORE deleting quarantined
        // preimage `q_c`!
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            target_c,
            Some(staging_id),
            Some(staged_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            true,
            None,
        )? != DirEntryOwnership::Matches
        {
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            bail!(
                "destination {} did not hold expected single-link staged content after fallback publish; preserving quarantined preimage {} (R21 §6.2 / R28 P1-01)",
                dest.display(),
                q_path.display()
            );
        }
        // R10-02: Re-verify `q_c` AFTER the intervening `swap_c -> target_c` publication via
        // held-FD verify+unlink! If an open-FD writer modified `q_c` during publication, preserve
        // it non-replacing and report loudly!
        if let Some(exp_sha) = expected_preimage_sha256 {
            match verify_and_unlink_regular_held_fd_inner(
                dir_fd.as_raw_fd(),
                &q_c,
                None,
                pfx,
                Some((exp_dev, exp_ino)),
                Some((exp_size, exp_mt, exp_mtn)),
                exp_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks::default(),
            )? {
                VerifyUnlinkOutcome::Unlinked | VerifyUnlinkOutcome::AlreadyAbsent => {}
                VerifyUnlinkOutcome::BusyRetryable(reason) => {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    bail!(
                        "retryable contention on quarantined preimage {} of {}: {reason}",
                        q_path.display(),
                        dest.display()
                    );
                }
                VerifyUnlinkOutcome::DifferentInode
                | VerifyUnlinkOutcome::MismatchBeforeUnlink
                | VerifyUnlinkOutcome::AbortedByGate => {
                    return preserve_modified_preimage();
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
                        "concurrent open-FD edit detected on quarantined preimage of {} during fallback unlink; rescued to {rescued_name}{lease_note} (R10-02 / R33 P1-03)",
                        dest.display()
                    );
                }
            }
        } else if verify_displaced_in_dir(&q_c)? {
            unlinkat_checked(dir_fd.as_raw_fd(), &q_c, "quarantined preimage")?;
        } else {
            return preserve_modified_preimage();
        }
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        return Ok(CheckedReplaceResult::Replaced);
    }
    // Restore `q_c` strictly by pinned `detached_q_id` non-replacing so we NEVER overwrite a
    // concurrent writer OR promote an independent replacement at `q_c`!
    // R29 P1-B / R32 P0-04: Preserve BOTH restoration error AND directory-sync error!
    if let Err(restore_msg) = restore_q_by_id() {
        let _ = cleanup_owned_swap();
        let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
        match sync_res {
            Ok(()) => {
                bail!(
                    "non-replacing fallback failed for {} and could not restore quarantined preimage {}: {restore_msg} (preserved on disk; R29 P1-B / R32 P0-04)",
                    dest.display(),
                    q_path.display()
                );
            }
            Err(se) => {
                bail!(
                    "non-replacing fallback failed for {} and could not restore quarantined preimage {}: {restore_msg} (preserved on disk) AND failed syncing parent dir: {se:#} (R29 P1-B / R32 P0-04)",
                    dest.display(),
                    q_path.display()
                );
            }
        }
    }
    if let Some(Err(pub_err)) = pub_res {
        let _ = cleanup_owned_swap();
        let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
            Ok(()) => String::new(),
            Err(se) => format!("; AND failed syncing parent dir: {se:#}"),
        };
        return Err(pub_err).with_context(|| {
            format!(
                "non-replacing fallback publish failed for {} (restored preimage; R18 Finding #1){sync_note}",
                dest.display()
            )
        });
    }
    cleanup_owned_swap()?;
    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
    Ok(CheckedReplaceResult::PreimageDrifted)
}
