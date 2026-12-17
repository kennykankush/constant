//! Single-pass observations of open files. The caller owns the descriptor,
//! sets the read position and decides how many independent passes it needs.

use super::{MAX_DRY_MASTER_BYTES, STREAM_BUF_BYTES, Sha256Hasher};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{Read, Seek};
use std::os::unix::io::AsRawFd;

pub(super) enum DigestRead {
    Complete(String, u64),
    OverLimit(u64),
}

/// Consume the current cursor. Never produce a digest of a partial file.
pub(super) fn digest_from_cursor(
    file: &mut File,
    limit: u64,
    mut after_first_chunk: Option<&dyn Fn()>,
) -> std::io::Result<DigestRead> {
    let mut hasher = Sha256Hasher::new();
    let mut total = 0u64;
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(DigestRead::Complete(hasher.finalize(), total));
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Ok(DigestRead::OverLimit(total));
        }
        hasher.update(&buf[..n]);
        if let Some(callback) = after_first_chunk.take() {
            callback();
        }
    }
}

pub(super) fn ownership_digest(
    file: &mut File,
    limit: u64,
    hook: Option<&dyn Fn()>,
) -> Result<(String, u64)> {
    match digest_from_cursor(file, limit, hook)? {
        DigestRead::Complete(digest, bytes) => Ok((digest, bytes)),
        DigestRead::OverLimit(_) => {
            bail!("file grew past ownership verification bound ({limit} bytes)")
        }
    }
}

pub(super) fn stream_hash_file_bounded(file: &mut File, limit: u64) -> Result<(String, u64)> {
    file.rewind()?;
    match digest_from_cursor(file, limit, None)? {
        DigestRead::Complete(digest, bytes) => Ok((digest, bytes)),
        DigestRead::OverLimit(_) => bail!("file grew past verification bound ({limit} bytes)"),
    }
}

/// During swap-back an over-limit file is a conflict. Preserve the existing
/// mismatch result and let the caller take its non-destructive recovery path.
pub(super) fn swap_digest(file: &mut File) -> Result<(String, u64)> {
    file.rewind()?;
    match digest_from_cursor(file, MAX_DRY_MASTER_BYTES, None)? {
        DigestRead::Complete(digest, bytes) => Ok((digest, bytes)),
        DigestRead::OverLimit(bytes) => Ok((String::new(), bytes)),
    }
}

#[derive(Clone, Copy)]
pub(super) enum LinkRequirement {
    Any,
    Single,
    Unchanged,
}

fn same_size_and_mtime(before: &libc::stat, after: &libc::stat) -> bool {
    before.st_size == after.st_size
        && before.st_mtime == after.st_mtime
        && before.st_mtime_nsec == after.st_mtime_nsec
}

fn same_ctime(before: &libc::stat, after: &libc::stat) -> bool {
    before.st_ctime == after.st_ctime && before.st_ctime_nsec == after.st_ctime_nsec
}

pub(super) fn unchanged(before: &libc::stat, after: &libc::stat, links: LinkRequirement) -> bool {
    before.st_dev == after.st_dev
        && before.st_ino == after.st_ino
        && same_size_and_mtime(before, after)
        && same_ctime(before, after)
        && match links {
            LinkRequirement::Any => true,
            LinkRequirement::Single => after.st_nlink == 1,
            LinkRequirement::Unchanged => after.st_nlink == before.st_nlink,
        }
}

/// Preserve the different link-count rules and I/O diagnostics of directory
/// ownership probes and removal under an exclusive file guard.
pub(super) enum Verification<'a> {
    Entry {
        single_link: bool,
        confirm: bool,
        mid_read: Option<&'a dyn Fn()>,
    },
    Held {
        first: Option<&'a dyn Fn()>,
        second: Option<&'a dyn Fn()>,
    },
}

impl Verification<'_> {
    /// Start at the caller's current position on a freshly opened descriptor.
    /// Check identity immediately after each digest, including for empty files.
    pub(super) fn matches(
        self,
        file: &mut File,
        initial: &libc::stat,
        expected: &str,
        limit: u64,
    ) -> Result<bool> {
        let (links, confirm, callbacks, messages) = match self {
            Self::Entry {
                single_link,
                confirm,
                mid_read,
            } => (
                if single_link {
                    LinkRequirement::Single
                } else {
                    LinkRequirement::Any
                },
                confirm,
                [mid_read, None],
                [
                    "failed to post-fstat entry during ownership verification",
                    "failed to confirm-fstat entry during ownership verification",
                ],
            ),
            Self::Held { first, second } => (
                LinkRequirement::Unchanged,
                true,
                [first, second],
                [
                    "failed to post-pass-1 fstat during held-FD verification",
                    "failed to post-pass-2 fstat during held-FD verification",
                ],
            ),
        };
        for (pass, callback) in callbacks.into_iter().enumerate() {
            if pass != 0 {
                if !confirm || initial.st_size == 0 {
                    break;
                }
                file.rewind()?;
            }
            let (digest, bytes) = ownership_digest(file, limit, callback)?;
            if bytes != initial.st_size as u64 || !digest.eq_ignore_ascii_case(expected) {
                return Ok(false);
            }
            let mut after: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file.as_raw_fd(), &mut after) } != 0 {
                return Err(std::io::Error::last_os_error()).context(messages[pass]);
            }
            if !unchanged(initial, &after, links) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(super) struct SwapIdentity(pub(super) (u64, u64));

impl SwapIdentity {
    /// An exchange may update ctime. After exchange, callers also verify
    /// the destination name and rehash the open file when a digest is known.
    #[allow(clippy::unnecessary_cast)]
    pub(super) fn after_exchange(&self, before: &libc::stat, after: &libc::stat) -> bool {
        (after.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (after.st_dev as u64, after.st_ino as u64) == self.0
            && same_size_and_mtime(before, after)
    }

    pub(super) fn before_exchange(&self, before: &libc::stat, after: &libc::stat) -> bool {
        self.after_exchange(before, after) && same_ctime(before, after)
    }
}

/// A receipt only describes this copy if its directory entry and serialized
/// bytes still agree with the staged file. Retry policy belongs to the caller.
pub(super) fn receipt_stat(
    dir: libc::c_int,
    name: &std::ffi::CString,
    id: (u64, u64),
    file: &mut File,
    staged: &libc::stat,
    expected: &[u8],
) -> Option<libc::stat> {
    use super::{MAX_COPY_EDIT_RESCUE_RECEIPT_BYTES, verify_published_entry_matches_id};
    if !verify_published_entry_matches_id(dir, name, id, file.as_raw_fd()).ok()? {
        return None;
    }
    let mut before: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut before) } != 0
        || (before.st_mode & libc::S_IFMT) != libc::S_IFREG
        || before.st_nlink != 1
        || !same_size_and_mtime(staged, &before)
    {
        return None;
    }
    file.rewind().ok()?;
    let mut bytes = Vec::new();
    (&mut *file)
        .take(MAX_COPY_EDIT_RESCUE_RECEIPT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes != expected {
        return None;
    }
    let mut after: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut after) } != 0
        || !same_size_and_mtime(&before, &after)
        || !same_ctime(&before, &after)
    {
        return None;
    }
    verify_published_entry_matches_id(dir, name, id, file.as_raw_fd())
        .ok()?
        .then_some(after)
}
