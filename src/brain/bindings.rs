//! Machine-independent repository fingerprinting (`RepoFingerprintV1`) and
//! local checkout routing bindings (`~/.constant/bindings.json`).
//!
//! Security & calibration invariants:
//! - Fingerprints are matching evidence, NOT proof of repository ownership.
//!   First binding on a new machine always requires local explicit approval;
//!   once approved in `bindings.json`, unchanged fingerprints reuse automatically.
//! - Uses strictly read-only local Git inspection (`--no-replace-objects`,
//!   `GIT_TERMINAL_PROMPT=0`, zero network fetches).
//! - Explicit `[remote "origin"]` only (never silently falls back to an unrelated
//!   first remote); shallow clones, missing origins, and unmapped SSH aliases stay
//!   explicitly marked so calibration parks them safely instead of mis-binding.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::alembic::sha256;
use crate::brain::RepoAnchorKind;
use crate::brain::scan::normalize_git_remote_checked;
use crate::brain::tombstone::{constant_dir, write_atomic_owner_only};

pub const BINDINGS_SCHEMA: &str = "constant-bindings/v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFingerprintV1 {
    pub repo_key: String,
    pub object_format: String,
    #[serde(default)]
    pub root_commits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_origin: Option<String>,
    /// `"resolved" | "alias_unresolved" | "missing"`
    pub origin_resolution: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_head: Option<String>,
    pub shallow: bool,
    pub history_complete: bool,
    /// Relative subdirectory inside the Git repository (`""` when at repo root).
    #[serde(default)]
    pub workspace_subdir: String,
    pub anchor_kind: RepoAnchorKind,
    pub fingerprint_sha256: String,
}

impl RepoFingerprintV1 {
    /// True when this fingerprint carries high-confidence cryptographic Git identity
    /// (complete non-shallow root commits + resolved canonical `origin`).
    pub fn is_high_confidence_git(&self) -> bool {
        self.anchor_kind == RepoAnchorKind::GitRemote
            && self.history_complete
            && !self.shallow
            && !self.root_commits.is_empty()
            && self.origin_resolution == "resolved"
            && self.canonical_origin.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoBinding {
    pub repo_key: String,
    pub checkout: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_common_dir: Option<String>,
    #[serde(default)]
    pub workspace_subdir: String,
    pub fingerprint_sha256: String,
    /// `"explicit"` (always locally authorized on first bind).
    pub approval: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_memory_destination: Option<String>,
    pub binding_revision: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingsStore {
    pub schema: String,
    #[serde(default)]
    pub bindings: Vec<RepoBinding>,
    /// Explicit local SSH host alias mappings (e.g., `"github-work" -> "github.com"`).
    #[serde(default)]
    pub remote_aliases: BTreeMap<String, String>,
}

impl Default for BindingsStore {
    fn default() -> Self {
        Self {
            schema: BINDINGS_SCHEMA.to_string(),
            bindings: Vec::new(),
            remote_aliases: BTreeMap::new(),
        }
    }
}

pub const MAX_LOCAL_BINDINGS_BYTES: u64 = 16 * 1024 * 1024;

impl BindingsStore {
    pub fn path_readonly() -> Option<PathBuf> {
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
        Some(PathBuf::from(home).join(".constant").join("bindings.json"))
    }

    /// Non-creating load of `~/.constant/bindings.json`.
    pub fn load() -> Result<Self> {
        let Some(path) = Self::path_readonly() else {
            return Ok(Self::default());
        };
        Self::load_from(&path)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e).with_context(|| format!("failed to stat {}", path.display()));
            }
        }
        let raw = crate::brain::archive::read_regular_owned_single_link_bounded_no_follow(
            path,
            MAX_LOCAL_BINDINGS_BYTES,
        )
        .with_context(|| format!("failed to read {}", path.display()))?;
        let mut store: Self = serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        if store.schema.is_empty() {
            store.schema = BINDINGS_SCHEMA.to_string();
        }
        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        let path = constant_dir()?.join("bindings.json");
        self.save_to(&path)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > MAX_LOCAL_BINDINGS_BYTES {
            anyhow::bail!(
                "serialized bindings.json ({} bytes) exceeds local readable bound ({MAX_LOCAL_BINDINGS_BYTES} bytes) (R6-P0-03)",
                bytes.len()
            );
        }
        write_atomic_owner_only(path, &bytes)
    }

    pub fn find_by_repo_key(&self, repo_key: &str) -> Option<&RepoBinding> {
        self.bindings.iter().find(|b| b.repo_key == repo_key)
    }

    pub fn find_by_checkout(&self, checkout: &Path) -> Option<&RepoBinding> {
        let raw = checkout.display().to_string();
        let canon = fs::canonicalize(checkout).ok();
        self.bindings.iter().find(|b| {
            b.checkout == raw
                || canon
                    .as_ref()
                    .is_some_and(|c| fs::canonicalize(&b.checkout).ok().as_ref() == Some(c))
        })
    }

    pub fn upsert_binding(&mut self, mut binding: RepoBinding) {
        if let Some(existing) = self.bindings.iter_mut().find(|b| {
            b.repo_key == binding.repo_key && b.workspace_subdir == binding.workspace_subdir
        }) {
            binding.binding_revision = existing.binding_revision.saturating_add(1);
            *existing = binding;
        } else {
            if binding.binding_revision == 0 {
                binding.binding_revision = 1;
            }
            self.bindings.push(binding);
        }
    }
}

fn len_prefixed(h: &mut sha256::Sha256Hasher, part: &str) {
    let bytes = part.as_bytes();
    h.update(&(bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// Capture a repository location without resolving an SSH host on another machine.
/// A provisional key hashes the literal alias together with the object format and roots.
/// It is never a binding. Only an approved checkout plus an explicit host map can resolve it.
pub(crate) fn recorded_location(cwd: &Path) -> Option<(String, Option<String>)> {
    let home = std::env::var_os("HOME")?;
    let store = BindingsStore::load().ok()?;
    let fp = fingerprint_repo(cwd, Path::new(&home), &store.remote_aliases).ok()?;
    let key = if fp.is_high_confidence_git() {
        fp.repo_key
    } else if fp.anchor_kind == RepoAnchorKind::GitRemoteAlias
        && fp.origin_resolution == "alias_unresolved"
        && fp.history_complete
        && !fp.shallow
        && !fp.root_commits.is_empty()
    {
        alias_record_key(&fp, fp.canonical_origin.as_deref()?)
    } else {
        return None;
    };
    let subdir = (!fp.workspace_subdir.is_empty()).then_some(fp.workspace_subdir);
    Some((key, subdir))
}

fn alias_record_key(fp: &RepoFingerprintV1, origin: &str) -> String {
    format!(
        "alias-{}",
        compute_git_repo_key(&fp.object_format, origin, &fp.root_commits)
    )
}

/// Git normalizes host case, but preserves repository path case. Older local
/// settings may have multiple spellings of a host. Conflicting values are
/// ambiguous until a new explicit alias choice replaces them.
fn alias_target<'a>(aliases: &'a BTreeMap<String, String>, host: &str) -> Option<&'a str> {
    let mut values = aliases
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(host))
        .map(|(_, value)| value.as_str());
    let first = values.next()?;
    (!first.is_empty() && values.all(|value| value.eq_ignore_ascii_case(first))).then_some(first)
}

fn mapped_origin(aliases: &BTreeMap<String, String>, raw: &str) -> Option<String> {
    let (alias, path) = raw.split_once('/')?;
    let target = alias_target(aliases, alias)?;
    Some(format!("{}/{path}", target.to_ascii_lowercase()))
}

/// Return (scope id, conversation key) pairs supported by an explicit local alias map.
/// The checkout must independently match the original repository path and Git roots.
pub(crate) fn mapped_locations(
    fp: &RepoFingerprintV1,
    aliases: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    if !fp.is_high_confidence_git() {
        return Vec::new();
    }
    let Some((host, path)) = fp
        .canonical_origin
        .as_deref()
        .and_then(|o| o.split_once('/'))
    else {
        return Vec::new();
    };
    aliases
        .keys()
        .map(|alias| alias.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|alias| {
            alias_target(aliases, alias).is_some_and(|mapped| mapped.eq_ignore_ascii_case(host))
        })
        .map(|alias| {
            let origin = format!("{alias}/{path}");
            (format!("git-alias:{origin}"), alias_record_key(fp, &origin))
        })
        .collect()
}

impl BindingsStore {
    /// Never use a dotless host or the repo name alone as an approval.
    pub(crate) fn snapshot_checkout(
        &self,
        paths: &crate::brain::pack::RuntimePaths,
        key: &str,
    ) -> Option<&RepoBinding> {
        if !key.starts_with("alias-sha256:") {
            let mut choices = self
                .bindings
                .iter()
                .filter(|binding| binding.repo_key == key);
            let binding = choices.next()?;
            return (choices.next().is_none()
                && crate::brain::unpack::validate_binding_live(paths, self, binding))
            .then_some(binding);
        }
        let mut matches = self.bindings.iter().filter(|b| {
            let Some(raw) = b.repo_key.strip_prefix("git-alias:") else {
                return false;
            };
            let Some(origin) = mapped_origin(&self.remote_aliases, raw) else {
                return false;
            };
            let Ok(fp) =
                fingerprint_repo(Path::new(&b.checkout), &paths.home, &self.remote_aliases)
            else {
                return false;
            };
            fp.is_high_confidence_git()
                && fp.fingerprint_sha256 == b.fingerprint_sha256
                && fp.canonical_origin.as_deref() == Some(origin.as_str())
                && alias_record_key(&fp, raw) == key
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }
}

/// Compute the deterministic `constant-repo/v1` `repo_key` for a complete Git repo.
pub fn compute_git_repo_key(
    object_format: &str,
    canonical_origin: &str,
    sorted_roots: &[String],
) -> String {
    let mut h = sha256::Sha256Hasher::new();
    len_prefixed(&mut h, "constant-repo/v1");
    len_prefixed(&mut h, object_format);
    len_prefixed(&mut h, canonical_origin);
    let roots_joined = sorted_roots.join("\n");
    len_prefixed(&mut h, &roots_joined);
    format!("sha256:{}", h.finalize())
}

fn compute_fingerprint_digest(
    repo_key: &str,
    object_format: &str,
    sorted_roots: &[String],
    canonical_origin: Option<&str>,
    shallow: bool,
    workspace_subdir: &str,
) -> String {
    let mut h = sha256::Sha256Hasher::new();
    len_prefixed(&mut h, "constant-fingerprint/v1");
    len_prefixed(&mut h, repo_key);
    len_prefixed(&mut h, object_format);
    len_prefixed(&mut h, canonical_origin.unwrap_or(""));
    len_prefixed(&mut h, &sorted_roots.join("\n"));
    len_prefixed(&mut h, if shallow { "1" } else { "0" });
    len_prefixed(&mut h, workspace_subdir);
    h.finalize()
}

fn git_readonly(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("--no-replace-objects")
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Compute a strictly read-only `RepoFingerprintV1` for `dir`, resolving linked
/// worktrees via `--git-common-dir`, checking shallow state, collecting ALL root
/// commits reachable from `HEAD`, and applying explicit local `remote_aliases` only.
pub fn fingerprint_repo(
    dir: &Path,
    home: &Path,
    remote_aliases: &BTreeMap<String, String>,
) -> Result<RepoFingerprintV1> {
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());

    // Check if inside a Git working tree.
    let toplevel = git_readonly(&canon_dir, &["rev-parse", "--show-toplevel"]);
    if let Some(top_raw) = toplevel.filter(|s| !s.is_empty()) {
        let top_canon = fs::canonicalize(&top_raw).unwrap_or_else(|_| PathBuf::from(&top_raw));
        let workspace_subdir = canon_dir
            .strip_prefix(&top_canon)
            .ok()
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        let object_format = git_readonly(&top_canon, &["rev-parse", "--show-object-format"])
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "sha1".to_string());
        let shallow = git_readonly(&top_canon, &["rev-parse", "--is-shallow-repository"])
            .is_some_and(|s| s == "true");
        let captured_head =
            git_readonly(&top_canon, &["rev-parse", "--verify", "HEAD"]).filter(|s| !s.is_empty());

        let mut root_commits = Vec::new();
        let history_complete = if !shallow && captured_head.is_some() {
            if let Some(roots_raw) =
                git_readonly(&top_canon, &["rev-list", "--max-parents=0", "HEAD"])
            {
                root_commits = roots_raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect();
                root_commits.sort();
                root_commits.dedup();
                !root_commits.is_empty()
            } else {
                false
            }
        } else {
            false
        };

        // Explicit `origin` remote ONLY (never fall back to arbitrary first remote for binding!).
        let origin_raw = git_readonly(&top_canon, &["config", "--get", "remote.origin.url"])
            .filter(|s| !s.is_empty());

        let (canonical_origin, origin_resolution, anchor_kind) = match origin_raw {
            Some(raw) => {
                let norm = normalize_git_remote_checked(&raw);
                if norm.redacted {
                    (None, "redacted".to_string(), RepoAnchorKind::GitRemoteAlias)
                } else if norm.is_alias {
                    // Check explicit local alias mapping (e.g. `github-work` -> `github.com`).
                    if let Some(mapped) = mapped_origin(remote_aliases, &norm.canonical) {
                        (
                            Some(mapped),
                            "resolved".to_string(),
                            RepoAnchorKind::GitRemote,
                        )
                    } else {
                        (
                            Some(norm.canonical),
                            "alias_unresolved".to_string(),
                            RepoAnchorKind::GitRemoteAlias,
                        )
                    }
                } else {
                    (
                        Some(norm.canonical),
                        "resolved".to_string(),
                        RepoAnchorKind::GitRemote,
                    )
                }
            }
            None => (None, "missing".to_string(), RepoAnchorKind::HomeRelative),
        };

        let repo_key = if anchor_kind == RepoAnchorKind::GitRemote
            && history_complete
            && let Some(ref origin) = canonical_origin
        {
            compute_git_repo_key(&object_format, origin, &root_commits)
        } else if let Some(ref origin) = canonical_origin {
            if anchor_kind == RepoAnchorKind::GitRemoteAlias {
                format!("git-alias:{origin}")
            } else {
                format!("git-partial:{origin}")
            }
        } else if !root_commits.is_empty() {
            format!("git-local:{}", root_commits[0])
        } else if let Ok(rel) = top_canon.strip_prefix(&home_canon) {
            format!("path:~/{}", rel.to_string_lossy().replace('\\', "/"))
        } else {
            format!("ext-path:{}", top_canon.display())
        };

        let fingerprint_sha256 = compute_fingerprint_digest(
            &repo_key,
            &object_format,
            &root_commits,
            canonical_origin.as_deref(),
            shallow,
            &workspace_subdir,
        );

        return Ok(RepoFingerprintV1 {
            repo_key,
            object_format,
            root_commits,
            canonical_origin,
            origin_resolution,
            captured_head,
            shallow,
            history_complete,
            workspace_subdir,
            anchor_kind,
            fingerprint_sha256,
        });
    }

    // Non-git directory
    let (repo_key, anchor_kind) = if let Ok(rel) = canon_dir.strip_prefix(&home_canon) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        let k = if rel_s.is_empty() {
            "path:~".to_string()
        } else {
            format!("path:~/{rel_s}")
        };
        (k, RepoAnchorKind::HomeRelative)
    } else {
        (
            format!("ext-path:{}", canon_dir.display()),
            RepoAnchorKind::ExternalPath,
        )
    };
    let fingerprint_sha256 = compute_fingerprint_digest(&repo_key, "none", &[], None, false, "");

    Ok(RepoFingerprintV1 {
        repo_key,
        object_format: "none".to_string(),
        root_commits: Vec::new(),
        canonical_origin: None,
        origin_resolution: "missing".to_string(),
        captured_head: None,
        shallow: false,
        history_complete: false,
        workspace_subdir: String::new(),
        anchor_kind,
        fingerprint_sha256,
    })
}

/// Resolve the Git common directory for a repo/worktree (strictly read-only).
pub fn git_common_dir(dir: &Path) -> Option<PathBuf> {
    let raw = git_readonly(dir, &["rev-parse", "--git-common-dir"])?;
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(&raw);
    let abs = if p.is_absolute() { p } else { dir.join(p) };
    Some(fs::canonicalize(&abs).unwrap_or(abs))
}

/// Match classification between a packed repo fingerprint and a local checkout candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingMatchKind {
    /// Previously approved binding in `bindings.json` with identical fingerprint.
    ApprovedReuse,
    /// Complete roots + exact canonical origin match; requires first local approval.
    HighConfidenceCandidate,
    /// Shared root commit(s) but different origin (possible fork — manual only!).
    PossibleFork,
    /// Same origin but different root commit(s) (rewritten/unrelated history — manual only!).
    RewrittenHistory,
    /// Shallow clone, missing origin, or unmapped SSH alias — stays pending!
    PendingIncomplete,
    /// No match.
    NoMatch,
}

/// Apply explicit local SSH host alias mappings to an already-captured `RepoFingerprintV1`
/// (e.g., an incoming pending scope whose source machine used `git@work-gh:owner/repo.git`
/// while the destination machine registered `--alias work-gh github.com`).
pub fn resolve_fingerprint_with_aliases(
    fp: &RepoFingerprintV1,
    remote_aliases: &BTreeMap<String, String>,
) -> RepoFingerprintV1 {
    if fp.origin_resolution == "alias_unresolved"
        && fp.anchor_kind == RepoAnchorKind::GitRemoteAlias
        && let Some(ref raw_origin) = fp.canonical_origin
        && let Some(mapped_origin) = mapped_origin(remote_aliases, raw_origin)
    {
        let repo_key = if fp.history_complete && !fp.shallow && !fp.root_commits.is_empty() {
            compute_git_repo_key(&fp.object_format, &mapped_origin, &fp.root_commits)
        } else {
            format!("git-partial:{mapped_origin}")
        };
        let fingerprint_sha256 = compute_fingerprint_digest(
            &repo_key,
            &fp.object_format,
            &fp.root_commits,
            Some(&mapped_origin),
            fp.shallow,
            &fp.workspace_subdir,
        );
        return RepoFingerprintV1 {
            repo_key,
            object_format: fp.object_format.clone(),
            root_commits: fp.root_commits.clone(),
            canonical_origin: Some(mapped_origin),
            origin_resolution: "resolved".to_string(),
            captured_head: fp.captured_head.clone(),
            shallow: fp.shallow,
            history_complete: fp.history_complete,
            workspace_subdir: fp.workspace_subdir.clone(),
            anchor_kind: RepoAnchorKind::GitRemote,
            fingerprint_sha256,
        };
    }
    fp.clone()
}

/// Compare an incoming packed `RepoFingerprintV1` against a local checkout's fingerprint.
pub fn classify_binding_match(
    incoming: &RepoFingerprintV1,
    local: &RepoFingerprintV1,
    existing_binding: Option<&RepoBinding>,
) -> BindingMatchKind {
    if incoming.shallow
        || local.shallow
        || !incoming.history_complete
        || !local.history_complete
        || incoming.origin_resolution != "resolved"
        || local.origin_resolution != "resolved"
    {
        return BindingMatchKind::PendingIncomplete;
    }
    let same_roots =
        !incoming.root_commits.is_empty() && incoming.root_commits == local.root_commits;
    let same_origin =
        incoming.canonical_origin.is_some() && incoming.canonical_origin == local.canonical_origin;

    match (same_roots, same_origin) {
        (true, true) if incoming.object_format != local.object_format => BindingMatchKind::NoMatch,
        (true, true)
            if existing_binding.is_some_and(|binding| {
                binding.repo_key == incoming.repo_key
                    && binding.fingerprint_sha256 == local.fingerprint_sha256
            }) =>
        {
            BindingMatchKind::ApprovedReuse
        }
        (true, true) => BindingMatchKind::HighConfidenceCandidate,
        (true, false) => BindingMatchKind::PossibleFork,
        (false, true) => BindingMatchKind::RewrittenHistory,
        (false, false) => BindingMatchKind::NoMatch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_git_repo(dir: &Path, origin: Option<&str>) {
        fs::create_dir_all(dir).unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init", "-q"]);
        fs::write(dir.join("README.md"), "# demo\n").unwrap();
        run(&["add", "README.md"]);
        run(&["commit", "-q", "-m", "init"]);
        if let Some(url) = origin {
            run(&["remote", "add", "origin", url]);
        }
    }

    #[test]
    fn fingerprint_distinguishes_exact_match_fork_and_ssh_alias_mapping() {
        let tmp = std::env::temp_dir().join(format!(
            "constant-fp-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mac_repo = tmp.join("mac").join("app");
        init_git_repo(&mac_repo, Some("git@github.com:Acme/App.git"));

        // Clone onto Linux path with HTTPS origin -> IDENTICAL `repo_key`!
        let linux_repo = tmp.join("linux").join("renamed-dir");
        let cloned = Command::new("git")
            .args([
                "clone",
                "-q",
                mac_repo.to_str().unwrap(),
                linux_repo.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(cloned.success());
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    linux_repo.to_str().unwrap(),
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/Acme/App.git"
                ])
                .status()
                .unwrap()
                .success()
        );

        let aliases = BTreeMap::new();
        let fp_mac = fingerprint_repo(&mac_repo, &tmp, &aliases).unwrap();
        let fp_linux = fingerprint_repo(&linux_repo, &tmp, &aliases).unwrap();
        assert!(fp_mac.is_high_confidence_git());
        assert_eq!(fp_mac.repo_key, fp_linux.repo_key);
        assert_eq!(
            classify_binding_match(&fp_mac, &fp_linux, None),
            BindingMatchKind::HighConfidenceCandidate
        );

        // Fork with same root commit but DIFFERENT origin -> PossibleFork (manual only!)
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    linux_repo.to_str().unwrap(),
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/ForkUser/App.git"
                ])
                .status()
                .unwrap()
                .success()
        );
        let fp_fork = fingerprint_repo(&linux_repo, &tmp, &aliases).unwrap();
        assert_ne!(fp_mac.repo_key, fp_fork.repo_key);
        assert_eq!(
            classify_binding_match(&fp_mac, &fp_fork, None),
            BindingMatchKind::PossibleFork
        );

        // Dotless SSH alias stays PendingIncomplete without explicit mapping, resolves WITH mapping!
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    linux_repo.to_str().unwrap(),
                    "remote",
                    "set-url",
                    "origin",
                    "git@github-work:Acme/App.git"
                ])
                .status()
                .unwrap()
                .success()
        );
        let fp_unmapped = fingerprint_repo(&linux_repo, &tmp, &aliases).unwrap();
        assert_eq!(fp_unmapped.origin_resolution, "alias_unresolved");
        assert_eq!(
            classify_binding_match(&fp_mac, &fp_unmapped, None),
            BindingMatchKind::PendingIncomplete
        );
        let mut mapped_aliases = BTreeMap::new();
        mapped_aliases.insert("github-work".to_string(), "github.com".to_string());
        let fp_mapped = fingerprint_repo(&linux_repo, &tmp, &mapped_aliases).unwrap();
        assert_eq!(fp_mapped.repo_key, fp_mac.repo_key);
        assert_eq!(
            classify_binding_match(&fp_mac, &fp_mapped, None),
            BindingMatchKind::HighConfidenceCandidate
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
