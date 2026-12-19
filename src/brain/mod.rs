//! Portable Brain substrate audit, repo-identity anchoring, encrypted `.cbrain`
//! pack/unpack, Day-7 conflict reconciliation, and Day-14 address calibration.
//!
//! Subcommands:
//! - `constant brain scan` / `constant doctor --substrate` (Phase 1A — read-only X-ray)
//! - `constant brain keygen` (generate post-quantum `age1pq...` identity keypair)
//! - `constant brain pack` (Phase 2 — strictly read-only encrypted `.cbrain` export)
//! - `constant brain unpack` (Phase 2 — verified staging, Core activation, two-step `--apply-wiring`)
//! - `constant brain calibrate` (Phase 2 — Day-14 checkout matching & explicit binding)
//! - `constant brain status` (read-only summary of bindings, pending scopes, conflicts)
//! - `constant brain sync` (Phase 3 M1 — four-runtime instruction preview & reversible global sync)
//! - `constant brain select` (Phase 3 M2 — read-only shadow-mode conditional selection & exceptions)

pub mod archive;
pub mod bindings;
pub mod calibrate;
pub mod capture;
pub mod pack;
pub mod scan;
pub mod select;
pub mod sync;
pub mod tombstone;
pub mod unpack;
pub mod wiring;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::brain::archive::{
    DEFAULT_SCRYPT_LOG_N, DecryptKey, EncryptTarget, MAX_SCRYPT_LOG_N, load_identity_file,
    load_passphrase_env, load_passphrase_file, load_recipient_file, prompt_existing_passphrase,
    prompt_new_passphrase, write_keypair_files,
};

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
        Some("keygen") => run_keygen_cli(&rest[1..]),
        Some("pack") => run_pack_cli(&rest[1..]),
        Some("unpack") => run_unpack_cli(&rest[1..]),
        Some("calibrate") => run_calibrate_cli(&rest[1..]),
        Some("status") => run_status_cli(&rest[1..]),
        Some("sync") => run_sync_cli(&rest[1..]),
        Some("select") => run_select_cli(&rest[1..]),
        Some("-h") | Some("--help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => {
            bail!(
                "unknown `constant brain` subcommand: {other} (available: scan, keygen, pack, unpack, calibrate, status, sync, select)"
            )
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

fn run_keygen_cli(rest: &[String]) -> Result<()> {
    let mut out_path: Option<PathBuf> = None;
    let mut force = false;
    let mut json = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--out" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--out needs a path")?;
                out_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant brain keygen`: {other}"),
        }
    }
    let key_path = match out_path {
        Some(p) => p,
        None => {
            let paths = pack::RuntimePaths::discover()?;
            paths.constant_home.join("brain").join("identity.key")
        }
    };
    let (kp, pubp, pubkey) = write_keypair_files(&key_path, force)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema": "constant-brain-keygen/v1",
                "identity_path": kp.display().to_string(),
                "recipient_path": pubp.display().to_string(),
                "public_key": pubkey,
            }))?
        );
    } else {
        println!("Generated post-quantum age identity:");
        println!("  secret identity (0600): {}", kp.display());
        println!("  public recipient:       {}", pubp.display());
        println!("  public key:             {pubkey}");
    }
    Ok(())
}

fn run_pack_cli(rest: &[String]) -> Result<()> {
    let mut out_path: Option<PathBuf> = None;
    let mut recipient_file: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut base_receipt: Option<PathBuf> = None;
    let mut base_identity: Option<PathBuf> = None;
    let mut workspace_roots: Vec<PathBuf> = Vec::new();
    let mut no_snapshots = false;
    let mut allow_partial = false;
    let mut approved_script_sha256s: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut force = false;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--out" | "-o" => {
                let val = rest.get(i + 1).context("--out needs a file path")?;
                out_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--recipient-file" => {
                let val = rest.get(i + 1).context("--recipient-file needs a path")?;
                recipient_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--passphrase-file" => {
                let val = rest.get(i + 1).context("--passphrase-file needs a path")?;
                passphrase_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--passphrase-env" => {
                let val = rest
                    .get(i + 1)
                    .context("--passphrase-env needs an env var name")?;
                passphrase_env = Some(val.clone());
                i += 2;
            }
            "--passphrase" => {
                bail!(
                    "refusing `--passphrase` via CLI argument (leaks to argv/ps); use interactive prompt, `--passphrase-file`, `--passphrase-env`, or `--recipient-file`"
                );
            }
            "--base" => {
                let val = rest
                    .get(i + 1)
                    .context("--base needs a receipt file path")?;
                base_receipt = Some(PathBuf::from(val));
                i += 2;
            }
            "--base-identity" | "--identity" => {
                let val = rest
                    .get(i + 1)
                    .context("--base-identity needs a key path")?;
                base_identity = Some(PathBuf::from(val));
                i += 2;
            }
            "--workspace-root" => {
                let val = rest.get(i + 1).context("--workspace-root needs a path")?;
                workspace_roots.push(PathBuf::from(val));
                i += 2;
            }
            "--no-snapshots" => {
                no_snapshots = true;
                i += 1;
            }
            "--allow-partial" => {
                allow_partial = true;
                i += 1;
            }
            "--approve-script-sha256" => {
                let val = rest
                    .get(i + 1)
                    .context("--approve-script-sha256 needs a 64-char hex SHA-256 digest")?;
                let norm = val.trim().to_ascii_lowercase();
                if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!(
                        "invalid --approve-script-sha256 digest `{val}` (expected 64-char hex SHA-256)"
                    );
                }
                approved_script_sha256s.insert(norm);
                i += 2;
            }
            "--include-scripts" => {
                bail!(
                    "blanket `--include-scripts` is disabled for security (P0-04); inspect omitted script digests first and pass `--approve-script-sha256 <SHA256>` per reviewed script"
                );
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant brain pack`: {other}"),
        }
    }

    let out_path = out_path.context("`constant brain pack` requires `--out <FILE.cbrain>`")?;

    let target = resolve_encrypt_target(
        recipient_file.as_deref(),
        passphrase_file.as_deref(),
        passphrase_env.as_deref(),
    )?;

    let base = if let Some(rpath) = base_receipt {
        let rkey = if let Some(id_path) = base_identity.as_deref() {
            load_identity_file(id_path)?
        } else if let Some(pf) = passphrase_file.as_deref() {
            DecryptKey::Passphrase {
                passphrase: load_passphrase_file(pf)?,
                max_work_factor: MAX_SCRYPT_LOG_N,
            }
        } else if let Some(pe) = passphrase_env.as_deref() {
            DecryptKey::Passphrase {
                passphrase: load_passphrase_env(pe)?,
                max_work_factor: MAX_SCRYPT_LOG_N,
            }
        } else {
            DecryptKey::Passphrase {
                passphrase: prompt_existing_passphrase()?,
                max_work_factor: MAX_SCRYPT_LOG_N,
            }
        };
        Some((rpath, rkey))
    } else {
        None
    };

    let report = pack::run_pack(
        &pack::PackOptions {
            out_path,
            workspace_roots,
            no_snapshots,
            base_receipt: base,
            allow_partial,
            approved_script_sha256s,
            force,
        },
        &target,
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Packed portable brain ({}) -> {}",
            report.mode.label(),
            report.archive_path
        );
        println!("  archive sha256:  {}", report.archive_sha256);
        println!("  ciphertext size: {} bytes", report.ciphertext_bytes);
        println!(
            "  vault snapshots: {} included · {} referenced by base · {} omitted",
            report.summary.snapshots_included,
            report.summary.snapshots_referenced_by_base,
            report.summary.snapshots_omitted_without_snapshots
        );
        println!(
            "  native items:    {} core · {} wiring · {} skill files · {} skill links",
            report.summary.core_files_included,
            report.summary.wiring_files_included,
            report.summary.skill_files_included,
            report.summary.skill_links_recorded
        );
        println!(
            "  safety:          {} secret slots replaced · {} omissions · {} tombstones",
            report.summary.secret_slots_replaced,
            report.summary.omissions_count,
            report.summary.tombstones_count
        );
    }
    Ok(())
}

fn run_unpack_cli(rest: &[String]) -> Result<()> {
    let mut archive_path: Option<PathBuf> = None;
    let mut identity_file: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut dry_run = false;
    let mut trust = false;
    let mut expected_sha256: Option<String> = None;
    let mut apply_wiring = false;
    let mut approve_plan: Option<String> = None;
    let mut receipt_out: Option<PathBuf> = None;
    let mut receipt_recipient_file: Option<PathBuf> = None;
    let mut force_receipt = false;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--identity" => {
                let val = rest
                    .get(i + 1)
                    .context("--identity needs a key file path")?;
                identity_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--passphrase-file" => {
                let val = rest.get(i + 1).context("--passphrase-file needs a path")?;
                passphrase_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--passphrase-env" => {
                let val = rest
                    .get(i + 1)
                    .context("--passphrase-env needs an env var name")?;
                passphrase_env = Some(val.clone());
                i += 2;
            }
            "--passphrase" => {
                bail!(
                    "refusing `--passphrase` via CLI argument (leaks to argv/ps); use interactive prompt, `--passphrase-file`, `--passphrase-env`, or `--identity`"
                );
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--trust" => {
                trust = true;
                i += 1;
            }
            "--expected-sha256" => {
                let val = rest
                    .get(i + 1)
                    .context("--expected-sha256 needs a 64-char hex digest")?;
                expected_sha256 = Some(val.clone());
                i += 2;
            }
            "--apply-wiring" => {
                apply_wiring = true;
                i += 1;
            }
            "--approve-plan" => {
                let val = rest
                    .get(i + 1)
                    .context("--approve-plan needs the plan_sha256 from --dry-run")?;
                approve_plan = Some(val.clone());
                i += 2;
            }
            "--receipt-out" => {
                let val = rest.get(i + 1).context("--receipt-out needs a file path")?;
                receipt_out = Some(PathBuf::from(val));
                i += 2;
            }
            "--receipt-recipient-file" => {
                let val = rest
                    .get(i + 1)
                    .context("--receipt-recipient-file needs a public key path")?;
                receipt_recipient_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--force-receipt" => {
                force_receipt = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other if !other.starts_with('-') && archive_path.is_none() => {
                archive_path = Some(PathBuf::from(other));
                i += 1;
            }
            other => bail!("unknown flag or argument for `constant brain unpack`: {other}"),
        }
    }

    let archive_path =
        archive_path.context("`constant brain unpack` requires an archive path `<FILE.cbrain>`")?;

    let key = resolve_decrypt_key(
        identity_file.as_deref(),
        passphrase_file.as_deref(),
        passphrase_env.as_deref(),
    )?;

    let receipt = if let Some(rpath) = receipt_out {
        let rtarget = if let Some(pubp) = receipt_recipient_file.as_deref() {
            load_recipient_file(pubp)?
        } else {
            resolve_encrypt_target(None, passphrase_file.as_deref(), passphrase_env.as_deref())?
        };
        Some((rpath, rtarget))
    } else {
        None
    };

    let report = unpack::run_unpack(
        &unpack::UnpackOptions {
            archive_path,
            dry_run,
            trust,
            expected_sha256,
            apply_wiring,
            approve_plan,
            receipt_out: receipt,
            force_receipt,
        },
        &key,
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let verb = if report.dry_run {
            "Dry-run preview"
        } else {
            "Unpacked"
        };
        println!(
            "{verb} ({}) — archive {}",
            report.mode.label(),
            report.archive_sha256
        );
        println!(
            "  vault:   {} Dry Masters installed · {} already present · {} base-verified · {} suppressed · {} trail rows · {} engrams · fts={}",
            report.dry_masters_installed,
            report.dry_masters_already_present,
            report.dry_masters_verified_from_base,
            report.dry_masters_suppressed,
            report.trail_rows_added,
            report.engrams_merged,
            report.fts_rebuilt
        );
        println!(
            "  core:    {} installed · {} fast-forwarded · {} converged · {} kept local · {} deletions preserved · {} pending scopes",
            report.core_installed,
            report.core_fast_forwarded,
            report.core_noop_converged,
            report.core_kept_local,
            report.core_preserved_deletions,
            report.core_parked_pending_scopes.len()
        );
        if !report.conflicts.is_empty() {
            println!(
                "  conflicts parked (outside native discovery): {}",
                report.conflicts.len()
            );
        }
        println!(
            "  wiring:  applied={} · plan_sha256={} · {} ops · {} skill links created ({} broken preserved)",
            report.wiring_applied,
            report.wiring_plan.plan_sha256,
            report.wiring_plan.ops.len(),
            report.skill_links_created,
            report.skill_links_broken_preserved
        );
        if !report.wiring_applied && !report.wiring_plan.ops.is_empty() {
            println!(
                "  next:    constant brain unpack <file> --trust --apply-wiring --approve-plan {}",
                report.wiring_plan.plan_sha256
            );
        }
    }
    Ok(())
}

fn run_calibrate_cli(rest: &[String]) -> Result<()> {
    let mut scan_dir: Option<PathBuf> = None;
    let mut approve = false;
    let mut bind_args: Option<(String, PathBuf)> = None;
    let mut peer_filter: Option<String> = None;
    let mut alias_args: Option<(String, String)> = None;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--scan" => {
                let val = rest.get(i + 1).context("--scan needs a directory path")?;
                scan_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--approve" => {
                approve = true;
                i += 1;
            }
            "--bind" => {
                let scope = rest
                    .get(i + 1)
                    .context("--bind needs <SCOPE_OR_REPO_KEY> <PATH>")?;
                let path = rest
                    .get(i + 2)
                    .context("--bind needs <SCOPE_OR_REPO_KEY> <PATH>")?;
                bind_args = Some((scope.clone(), PathBuf::from(path)));
                i += 3;
            }
            "--peer" => {
                let peer = rest.get(i + 1).context("--peer needs <PEER_ID>")?;
                peer_filter = Some(peer.clone());
                i += 2;
            }
            "--alias" => {
                let alias = rest
                    .get(i + 1)
                    .context("--alias needs <SSH_ALIAS> <CANONICAL_HOST>")?;
                let host = rest
                    .get(i + 2)
                    .context("--alias needs <SSH_ALIAS> <CANONICAL_HOST>")?;
                alias_args = Some((alias.clone(), host.clone()));
                i += 3;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant brain calibrate`: {other}"),
        }
    }

    if let Some((alias, host)) = alias_args {
        let store = calibrate::run_calibrate_alias(&alias, &host)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&store)?);
        } else {
            println!("Saved SSH host alias mapping: `{alias}` -> `{host}`");
        }
        return Ok(());
    }

    if let Some((scope, path)) = bind_args {
        let report = calibrate::run_calibrate_bind(&scope, &path, peer_filter.as_deref())?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "Bound `{scope}` -> {}: {} files installed, {} engrams activated ({} remaining pending)",
                path.display(),
                report.files_installed,
                report.engrams_activated,
                report.remaining_pending_scopes
            );
        }
        return Ok(());
    }

    if let Some(dir) = scan_dir {
        let report = calibrate::run_calibrate_scan(&dir, approve, peer_filter.as_deref())?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "Calibration ({}): {} approved · {} installed · {} engrams activated · {} remaining pending",
                report.action,
                report.approved_count,
                report.files_installed,
                report.engrams_activated,
                report.remaining_pending_scopes
            );
            for c in &report.candidates {
                println!(
                    "  [{}] {} ({}) -> {} — {}",
                    c.match_kind,
                    c.display_name,
                    c.scope_id,
                    c.matched_checkout.as_deref().unwrap_or("unmatched"),
                    c.reason
                );
            }
        }
        return Ok(());
    }

    bail!(
        "`constant brain calibrate` requires `--scan <DIR>`, `--bind <KEY> <PATH>`, or `--alias <ALIAS> <HOST>`"
    )
}

fn run_status_cli(rest: &[String]) -> Result<()> {
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--json" => json = true,
            other => bail!("unknown flag for `constant brain status`: {other}"),
        }
    }
    let st = calibrate::run_brain_status()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&st)?);
    } else {
        println!("Constant Portable Brain status:");
        println!("  approved repo bindings: {}", st.bindings_count);
        println!("  SSH remote aliases:     {}", st.remote_aliases_count);
        println!("  accepted baselines:     {}", st.baselines_count);
        println!("  parked pending scopes:  {}", st.pending_scopes.len());
        println!("  parked conflict runs:   {}", st.conflict_transfers.len());
        println!("  reauth checklist slots: {}", st.reauth_checklist_count);
    }
    Ok(())
}

fn run_sync_cli(rest: &[String]) -> Result<()> {
    let mut source: Option<String> = None;
    let mut targets: Vec<sync::SyncRuntime> = Vec::new();
    let mut cwd: Option<PathBuf> = None;
    let mut remove = false;
    let mut apply = false;
    let mut dry_run_explicit = false;
    let mut approve_plan: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--source" | "--from" => {
                let val = rest.get(i + 1).filter(|v| !v.starts_with("--")).context(
                    "--source needs a runtime (`claude|codex|antigravity|opencode`) or file path",
                )?;
                source = Some(val.clone());
                i += 2;
            }
            "--target" | "--targets" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--target needs one or more comma-separated runtimes")?;
                for part in val.split(',') {
                    if !part.trim().is_empty() {
                        targets.push(sync::SyncRuntime::parse(part)?);
                    }
                }
                i += 2;
            }
            "--cwd" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--cwd needs a directory path")?;
                cwd = Some(PathBuf::from(val));
                i += 2;
            }
            "--remove" => {
                remove = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run_explicit = true;
                i += 1;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            "--approve-plan" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--approve-plan needs a 64-hex plan_sha256")?;
                approve_plan = Some(val.clone());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant brain sync`: {other}"),
        }
    }

    if apply && dry_run_explicit {
        bail!("cannot combine `--apply` with `--dry-run`");
    }
    if remove && source.is_some() {
        bail!("cannot combine `--remove` with `--source`");
    }

    let opts = sync::SyncOptions {
        source,
        targets,
        cwd,
        remove,
        apply,
        approve_plan,
    };
    let report = sync::run_brain_sync(&opts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", sync::render_human(&report));
    }
    Ok(())
}

fn run_select_cli(rest: &[String]) -> Result<()> {
    let mut rules_file: Option<PathBuf> = None;
    let mut source_md: Option<PathBuf> = None;
    let mut targets: Vec<sync::SyncRuntime> = Vec::new();
    let mut cwd: Option<PathBuf> = None;
    let mut task: Option<String> = None;
    let mut target_paths: Vec<String> = Vec::new();
    let mut why = false;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--shadow" => {
                i += 1;
            }
            "--apply" | "--emit" | "--inject" | "--auto-apply" => {
                bail!(
                    "`{}` is disabled in Phase 3 Milestone 2: `constant brain select` runs strictly in read-only `--shadow` mode (no automatic application or hook injection)",
                    rest[i]
                );
            }
            "--rules" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--rules needs a path to a constant-brain-rules/v1 JSON file")?;
                rules_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--source-md" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--source-md needs a path to a Markdown rules file")?;
                source_md = Some(PathBuf::from(val));
                i += 2;
            }
            "--target" | "--targets" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--target needs one or more comma-separated runtimes")?;
                for part in val.split(',') {
                    if !part.trim().is_empty() {
                        targets.push(sync::SyncRuntime::parse(part)?);
                    }
                }
                i += 2;
            }
            "--cwd" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--cwd needs a directory path")?;
                cwd = Some(PathBuf::from(val));
                i += 2;
            }
            "--task" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--task needs a task or prompt description")?;
                task = Some(val.clone());
                i += 2;
            }
            "--path" => {
                let val = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--path needs a relative file path")?;
                target_paths.push(val.clone());
                i += 2;
            }
            "--why" => {
                why = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant brain select`: {other}"),
        }
    }

    let opts = select::ShadowSelectOptions {
        rules_file,
        source_md,
        targets,
        cwd,
        task,
        target_paths,
        why,
    };
    let report = select::run_shadow_select(&opts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", select::render_human(&report, opts.why));
    }
    Ok(())
}

fn resolve_encrypt_target(
    recipient_file: Option<&std::path::Path>,
    passphrase_file: Option<&std::path::Path>,
    passphrase_env: Option<&str>,
) -> Result<EncryptTarget> {
    if let Some(rf) = recipient_file {
        return load_recipient_file(rf);
    }
    let work_factor = std::env::var("CONSTANT_BRAIN_SCRYPT_LOG_N")
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
        .filter(|&n| (10..=MAX_SCRYPT_LOG_N).contains(&n))
        .unwrap_or(DEFAULT_SCRYPT_LOG_N);
    let passphrase = if let Some(pf) = passphrase_file {
        load_passphrase_file(pf)?
    } else if let Some(pe) = passphrase_env {
        load_passphrase_env(pe)?
    } else {
        prompt_new_passphrase()?
    };
    Ok(EncryptTarget::Passphrase {
        passphrase,
        work_factor,
    })
}

fn resolve_decrypt_key(
    identity_file: Option<&std::path::Path>,
    passphrase_file: Option<&std::path::Path>,
    passphrase_env: Option<&str>,
) -> Result<DecryptKey> {
    if let Some(id) = identity_file {
        return load_identity_file(id);
    }
    let passphrase = if let Some(pf) = passphrase_file {
        load_passphrase_file(pf)?
    } else if let Some(pe) = passphrase_env {
        load_passphrase_env(pe)?
    } else {
        prompt_existing_passphrase()?
    };
    Ok(DecryptKey::Passphrase {
        passphrase,
        max_work_factor: MAX_SCRYPT_LOG_N,
    })
}

fn print_help() {
    println!(
        "\
constant brain \u{2014} encrypted portable brain transport, reconciliation & address calibration

USAGE
  constant brain scan [--workspace-root PATH] [--json]
  constant brain keygen [--out KEY_FILE] [--force] [--json]
  constant brain pack --out FILE.cbrain [--recipient-file PUB | --passphrase-file FILE | --passphrase-env VAR]
                      [--no-snapshots] [--base RECEIPT --base-identity KEY] [--workspace-root PATH]
                      [--allow-partial] [--force] [--json]
  constant brain unpack FILE.cbrain [--identity KEY | --passphrase-file FILE | --passphrase-env VAR]
                        [--dry-run] [--trust | --expected-sha256 HEX]
                        [--apply-wiring --approve-plan SHA256]
                        [--receipt-out FILE --receipt-recipient-file PUB] [--json]
  constant brain calibrate --scan DIR [--approve] [--peer PEER_ID] [--json]
  constant brain calibrate --bind SCOPE_ID PATH [--peer PEER_ID] [--json]
  constant brain calibrate --alias SSH_ALIAS CANONICAL_HOST [--json]
  constant brain status [--json]
  constant brain sync [--source claude|codex|antigravity|opencode|PATH] [--target LIST] [--cwd PATH] [--dry-run] [--json]
  constant brain sync [--source ...] [--target LIST] [--cwd PATH] --apply --approve-plan SHA256 [--json]
  constant brain sync --remove [--target LIST] [--dry-run | --apply --approve-plan SHA256] [--json]
  constant brain select --shadow [--rules PATH] [--source-md PATH] [--target LIST]
                        [--cwd PATH] [--task TEXT] [--path REL_PATH]... [--why] [--json]
  constant doctor --substrate [--workspace-root PATH] [--json]

SECURITY & PORTABILITY GUARANTEES
  \u{2022} `pack` is 100% read-only on your source machine (zero writes, zero locks, zero secret leaks).
  \u{2022} Encrypted with age v1 (post-quantum `age1pq...` or scrypt passphrase) + zstd single frame.
  \u{2022} Tier 2 Wiring NEVER applies without `--apply-wiring --approve-plan <plan_sha256>`.
  \u{2022} Day-7 conflicts park under `~/.constant/brain/conflicts/`; uncloned repos wait in `pending/`.
"
    );
}
