//! Portable Brain substrate audit, repo-identity anchoring, and future pack/calibrate
//! foundations.
//!
//! Phase 1A (`scan`): strictly read-only, strictly offline X-ray of all native
//! agent substrates across Claude Code, Codex, Antigravity (`agy`), OpenCode,
//! universal skills (`~/.agents`), and Constant's own vault (`~/.constant`).
//! Never writes to disk, never spawns network calls, and never outputs secret values.

pub mod bindings;
pub mod capture;
pub mod scan;
pub mod tombstone;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Portability & activation tier for a discovered native agent substrate item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackTier {
    /// Passive memories, Dry Masters, tombstones, and global/local prose guidance.
    Core,
    /// Native generated runtime configs (MCPs, hooks, rules, settings, skills);
    /// carried sanitized with `${CONSTANT_SECRET_*}` and explicitly activated on unpack.
    Wiring,
    /// Raw native transcripts or derived indexes; never packed raw (reprinted/rebuilt locally).
    ReprintOnly,
    /// Credentials, OAuth vaults, SQLite worker leases, raw FTS leaks, or disposable caches.
    NeverPack,
    /// Workstation dotfiles/daemons audited for visibility but outside core brain packs.
    Residual,
}

/// Address-calibration confidence tier for a project/repository on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoAnchorKind {
    /// Matched via normalized Git remote URL with an explicit host (FQDN/localhost).
    GitRemote,
    /// Git remote uses a dotless SSH host alias (e.g., `github-work`) whose real host
    /// is unresolved without local SSH mapping — kept explicit instead of collapsing.
    GitRemoteAlias,
    /// Matched via non-git logical path relative to `$HOME`.
    HomeRelative,
    /// Non-git directory located outside `$HOME` (machine-local path candidate).
    ExternalPath,
    /// Orphaned directory whose local checkout is absent on disk.
    Unbound,
}

/// Machine-independent identity tag for a project directory (read-only barcode
/// derived from `.git/config`, never committing any agent file into Git).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAnchor {
    pub key: String,
    pub kind: RepoAnchorKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_url: Option<String>,
}

/// `constant brain <subcommand> [FLAGS]`
pub fn run(rest: &[String]) -> Result<()> {
    match rest.first().map(String::as_str) {
        Some("scan") => run_scan_cli(&rest[1..]),
        Some("-h") | Some("--help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => {
            bail!("unknown `constant brain` subcommand: {other} (available: scan)")
        }
    }
}

/// `constant doctor --substrate [--workspace-root PATH] [--json]`
/// Strictly offline and read-only (never touches network or update caches).
pub fn run_doctor_substrate(workspace_root: Option<PathBuf>, json: bool) -> Result<()> {
    let report = scan::scan_substrate(workspace_root.as_deref())?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", scan::render_human(&report));
    }
    Ok(())
}

fn run_scan_cli(rest: &[String]) -> Result<()> {
    let mut workspace_root: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--workspace-root" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--workspace-root needs a path")?;
                workspace_root = Some(PathBuf::from(val));
                i += 2;
            }
            other => bail!("unknown flag for `constant brain scan`: {other}"),
        }
    }
    run_doctor_substrate(workspace_root, json)
}

fn print_help() {
    println!(
        "\
constant brain \u{2014} portable native agent substrate audit and foundations

USAGE
  constant brain scan [--workspace-root PATH] [--json]
  constant doctor --substrate [--workspace-root PATH] [--json]

WHAT `scan` DOES (100% READ-ONLY & OFFLINE)
  Audits native memories, generated runtime configs (.claude, .codex, .gemini,
  opencode, ~/.agents), Constant vault completeness & engram provenance,
  gitignored repo overrides, cross-CLI memory skew, and secret-field counts
  without modifying any files, printing any secrets, or making network calls.
"
    );
}
