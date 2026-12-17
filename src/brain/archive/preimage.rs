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
