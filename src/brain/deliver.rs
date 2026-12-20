//! Phase 3 Milestone 3 (M3-C): Opt-in governed single-route delivery boundary with offline
//! qualification sink, atomic claim-before-send deduplication, separate content-free measurement
//! receipts, warm-session residual exposure reporting, and anti-self-ingestion provenance fencing.
//!
//! Guarantees:
//! - `constant brain select --shadow` remains 100% read-only with ZERO writes and ZERO emissions.
//! - Delivery is STRICTLY opt-in (`--opt-in` required); no default hook installation.
//! - Route ownership is keyed by `(runtime, root_session_id, rule_id, revision_id)` (stored via
//!   SHA-256 digests in minimal `~/.constant/brain/delivery-state.json`).
//! - Native coverage wins (`AlreadyCovered` is NEVER emitted).
//! - Final handoff rechecks authority, live checkout binding, exceptions, overlapping/local/
//!   cross-candidate conflicts, source pins, purge tombstones, current causal heads, withdrawals,
//!   and bundle pairing suspension under an exclusive `flock` (`.delivery.lock`).
//! - Atomic two-phase claim-before-send (`Claimed` -> `Emitted`): prevents duplicates on racing
//!   hooks AND refuses blind retries after an uncertain crash (`suppressed_uncertain_prior_attempt`).
//! - Withheld candidates are NEVER permanently claimed and remain reconsiderable when context changes.
//! - Minimal dedup state (`delivery-state.json`) is strictly separated from optional content-free
//!   measurement receipts (`delivery-receipts.jsonl`), which keep `selected`, `attempted`,
//!   `emitted`, `observed_in_context`, and `applied_correctly` separate (`None` when unknown).
//! - Withdrawals stop future emissions immediately and explicitly report `residual_session_exposure`
//!   for warm sessions that previously received the rule.
//! - Emitted payloads carry `<!-- constant:start delivery v1 -->` + provenance fences so generated
//!   blocks, reprints, and quoted echoes are excluded from new authored rule authority.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::alembic::sha256;
use crate::brain::archive::{
    create_private_dir_0700, open_lock_file_contained, read_regular_bounded_no_follow,
    write_atomic_file_mode,
};
use crate::brain::pack::RuntimePaths;
use crate::brain::rules::{
    BrainRulesLock, check_rules_delivery_suspension, rules_store_generation_sha256,
};
use crate::brain::select::{
    RuleSelectionDecision, SelectionDisposition, ShadowSelectOptions, nearest_enclosing_git_root,
    observe_file_state_tag, run_shadow_select_with_pin_observations,
};
use crate::brain::sync::{SyncRuntime, inspect_runtime_native_dependency_fingerprint};

pub const DELIVERY_STATE_SCHEMA: &str = "constant-brain-delivery-state/v1";
pub const DELIVERY_RECEIPT_SCHEMA: &str = "constant-brain-delivery-receipt/v1";
pub const DELIVERY_REPORT_SCHEMA: &str = "constant-brain-deliver/v1";
pub const DELIVERY_START_MARKER: &str = "<!-- constant:start delivery v1 -->";
pub const DELIVERY_END_MARKER: &str = "<!-- constant:end -->";
const MAX_DELIVERY_STATE_BYTES: u64 = 16 * 1024 * 1024;

pub fn delivery_state_path(constant_home: &Path) -> PathBuf {
    constant_home.join("brain").join("delivery-state.json")
}

pub fn delivery_receipts_path(constant_home: &Path) -> PathBuf {
    constant_home.join("brain").join("delivery-receipts.jsonl")
}

/// Exclusive process-wide lock (`~/.constant/brain/.delivery.lock`) serializing racing delivery
/// attempts across hooks/processes so atomic claim-before-send can never emit duplicates.
pub struct BrainDeliveryLock {
    _file: fs::File,
}

impl BrainDeliveryLock {
    pub fn acquire(constant_home: &Path) -> Result<Self> {
        let brain_dir = constant_home.join("brain");
        let file = open_lock_file_contained(&brain_dir, ".delivery.lock")?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                bail!(
                    "failed to acquire exclusive delivery lock in {}",
                    brain_dir.display()
                );
            }
        }
        #[cfg(not(unix))]
        {
            file.lock().with_context(|| {
                format!(
                    "failed to acquire exclusive delivery lock in {}",
                    brain_dir.display()
                )
            })?;
        }
        Ok(Self { _file: file })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteDeliveryStatus {
    /// Atomically claimed BEFORE invoking the sink; if a crash occurred before `Emitted` was
    /// committed, subsequent runs MUST NOT blindly retry!
    Claimed,
    /// Sink completed and emission was durably committed.
    Emitted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDedupEntry {
    pub runtime: SyncRuntime,
    pub root_session_sha256: String,
    pub rule_id_sha256: String,
    pub revision_id_sha256: String,
    pub revision_digest: String,
    pub scope_digest: String,
    pub status: RouteDeliveryStatus,
    pub updated_at: String,
}

/// Minimal content-free route deduplication state (`~/.constant/brain/delivery-state.json`),
/// strictly separated from optional measurement telemetry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryStateV1 {
    pub schema: String,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteDedupEntry>,
}

impl Default for DeliveryStateV1 {
    fn default() -> Self {
        Self {
            schema: DELIVERY_STATE_SCHEMA.to_string(),
            routes: BTreeMap::new(),
        }
    }
}

/// Optional content-free measurement receipt (`~/.constant/brain/delivery-receipts.jsonl`).
/// Records `selected`, `attempted`, `emitted`, `observed_in_context`, and `applied_correctly`
/// separately, leaving unknown fields strictly `None` (`null` in JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryMeasurementReceipt {
    pub schema: String,
    pub runtime: SyncRuntime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    pub root_session_sha256: String,
    pub rule_id_sha256: String,
    pub rule_revision_sha256: String,
    pub scope_digest: String,
    pub selected: bool,
    pub attempted: bool,
    pub emitted: bool,
    pub observed_in_context: Option<bool>,
    pub applied_correctly: Option<bool>,
    pub residual_session_exposure: bool,
    pub disposition: SelectionDisposition,
    pub outcome: String,
    pub reason_code: String,
    pub payload_bytes: usize,
    pub elapsed_us: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRuleOutcome {
    pub rule_id: String,
    pub revision_id: String,
    pub disposition: SelectionDisposition,
    pub selected: bool,
    pub attempted: bool,
    pub emitted: bool,
    pub observed_in_context: Option<bool>,
    pub applied_correctly: Option<bool>,
    pub residual_session_exposure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_note: Option<String>,
    pub outcome: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emitted_envelope: Option<String>,
    pub receipt: DeliveryMeasurementReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GovernedDeliveryReport {
    pub schema: String,
    pub opt_in: bool,
    pub sink_kind: String,
    pub runtime: SyncRuntime,
    pub root_session_sha256: String,
    pub measurement_recorded: bool,
    pub delivery_suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension_reason: Option<String>,
    pub emitted_count: usize,
    pub suppressed_count: usize,
    pub residual_exposure_count: usize,
    pub outcomes: Vec<DeliveryRuleOutcome>,
}

/// Fault-injection hook strictly for deterministic crash-boundary & race qualification tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryFaultHook {
    /// Abort immediately AFTER atomically committing `Claimed` and BEFORE invoking the sink.
    CrashAfterClaimBeforeSink,
    /// Abort immediately AFTER invoking the sink and BEFORE committing `Emitted`.
    CrashAfterSinkBeforeCommit,
}

/// Optional deterministic callback invoked strictly in tests right before a candidate acquires
/// `.rules.lock` to claim/dispatch, enabling deterministic mid-batch withdrawal testing.
pub type BeforeClaimCallback = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Clone)]
pub struct GovernedDeliveryOptions {
    /// Explicit opt-in gate; MUST be `true` or delivery refuses fail-closed.
    pub opt_in: bool,
    pub runtime: SyncRuntime,
    pub root_session_id: String,
    pub select: ShadowSelectOptions,
    /// Offline sink destination file (optional; in-memory offline sink when `None`).
    pub sink_file: Option<PathBuf>,
    /// Opt-in content-free measurement receipt persistence (`delivery-receipts.jsonl`).
    pub measure: bool,
    /// Optional deterministic crash fault hook (always `None` from CLI).
    pub fault_hook: Option<DeliveryFaultHook>,
    /// Optional deterministic pre-claim hook (always `None` from CLI).
    pub before_claim_hook: Option<BeforeClaimCallback>,
}

/// Deterministic content-free composite key for `(runtime, root_session_id, rule_id, revision_id)`.
pub fn route_ownership_key(
    runtime: SyncRuntime,
    root_session_id: &str,
    rule_id: &str,
    revision_id: &str,
) -> (String, String, String, String) {
    let sess_sha = sha256::hex_bytes(root_session_id.as_bytes());
    let rule_sha = sha256::hex_bytes(rule_id.as_bytes());
    let rev_sha = sha256::hex_bytes(revision_id.as_bytes());
    let key = format!("{}:{sess_sha}:{rule_sha}:{rev_sha}", runtime.as_str());
    (key, sess_sha, rule_sha, rev_sha)
}

/// Render an atomic rule unit wrapped in an explicit Constant delivery & provenance fence so
/// generated blocks, reprints, and quoted echoes can NEVER re-enter as authored rule authority.
pub fn render_governed_delivery_envelope(
    rule_id_sha256: &str,
    revision_digest: &str,
    scope_digest: &str,
    atomic_unit: &str,
) -> String {
    format!(
        "{DELIVERY_START_MARKER}\n<!-- constant:provenance rule_id_sha256={rule_id_sha256} revision_digest={revision_digest} scope_digest={scope_digest} -->\n{}\n{DELIVERY_END_MARKER}\n",
        atomic_unit.trim()
    )
}

pub fn load_delivery_state_readonly(constant_home: &Path) -> Result<DeliveryStateV1> {
    let p = delivery_state_path(constant_home);
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DeliveryStateV1::default()),
        Err(e) => Err(e).with_context(|| format!("failed to stat {}", p.display())),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular delivery state {}",
                    p.display()
                );
            }
            let raw = read_regular_bounded_no_follow(&p, MAX_DELIVERY_STATE_BYTES)?;
            let state: DeliveryStateV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", p.display()))?;
            if state.schema != DELIVERY_STATE_SCHEMA {
                bail!("unexpected delivery state schema `{}`", state.schema);
            }
            Ok(state)
        }
    }
}

fn save_delivery_state_locked(constant_home: &Path, state: &DeliveryStateV1) -> Result<()> {
    create_private_dir_0700(&constant_home.join("brain"))?;
    let bytes = serde_json::to_vec_pretty(state)?;
    write_atomic_file_mode(&delivery_state_path(constant_home), &bytes, 0o600, true)?;
    Ok(())
}

fn append_measurement_receipts_locked(
    constant_home: &Path,
    receipts: &[DeliveryMeasurementReceipt],
) -> Result<()> {
    if receipts.is_empty() {
        return Ok(());
    }
    create_private_dir_0700(&constant_home.join("brain"))?;
    let p = delivery_receipts_path(constant_home);
    if let Ok(m) = fs::symlink_metadata(&p)
        && (m.file_type().is_symlink() || !m.is_file())
    {
        bail!(
            "refusing symlinked or non-regular delivery receipts log {}",
            p.display()
        );
    }
    let mut f = OpenOptions::new().create(true).append(true).open(&p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    }
    for r in receipts {
        let line = serde_json::to_string(r)?;
        writeln!(f, "{line}")?;
    }
    f.sync_all()?;
    Ok(())
}

fn write_offline_sink(sink_file: &Path, envelope: &str) -> Result<()> {
    if let Some(parent) = sink_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if let Ok(m) = fs::symlink_metadata(sink_file)
        && (m.file_type().is_symlink() || !m.is_file())
    {
        bail!(
            "refusing symlinked or non-regular offline delivery sink {}",
            sink_file.display()
        );
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(sink_file)?;
    f.write_all(envelope.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

const MAX_CONSISTENT_SNAPSHOT_ATTEMPTS: usize = 3;

struct DeliveryInputsFingerprint {
    non_pin_digest: String,
    pin_states: BTreeMap<PathBuf, String>,
    full_digest: String,
    indeterminate_reason: Option<String>,
}

struct ConsistentDeliverySnapshot {
    inputs_digest: String,
    indeterminate_reason: Option<String>,
    suspension_reason: Option<String>,
    tracked_pin_paths: BTreeSet<PathBuf>,
    detected_version: Option<String>,
    decisions: Vec<RuleSelectionDecision>,
}

fn observe_git_boundary_fingerprint(cwd_canon: &Path) -> String {
    let Some(git_root) = nearest_enclosing_git_root(cwd_canon) else {
        return format!("git:none:{}", cwd_canon.to_string_lossy());
    };
    let mut mat = format!(
        "git:root:{}\0cwd:{}\n",
        git_root.to_string_lossy(),
        cwd_canon.to_string_lossy()
    );
    let dot_git = git_root.join(".git");
    let git_dir: Option<PathBuf> = match fs::symlink_metadata(&dot_git) {
        Ok(m) if m.is_dir() => {
            mat.push_str("dot_git:dir\n");
            Some(dot_git)
        }
        Ok(m) if m.is_file() => {
            mat.push_str(&format!(
                "dot_git:file:{}\n",
                observe_file_state_tag(&dot_git)
            ));
            fs::read_to_string(&dot_git)
                .ok()
                .and_then(|s| {
                    s.trim()
                        .strip_prefix("gitdir:")
                        .map(|r| r.trim().to_string())
                })
                .map(|raw| {
                    let p = PathBuf::from(raw);
                    if p.is_absolute() { p } else { git_root.join(p) }
                })
        }
        Ok(m) if m.file_type().is_symlink() => {
            let target = fs::read_link(&dot_git)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "readlink_err".to_string());
            mat.push_str(&format!("dot_git:symlink:{target}\n"));
            Some(dot_git)
        }
        Ok(_) => {
            mat.push_str("dot_git:other\n");
            None
        }
        Err(e) => {
            mat.push_str(&format!("dot_git:err:{:?}\n", e.kind()));
            None
        }
    };

    if let Some(gdir) = git_dir {
        for rel in ["HEAD", "config", "shallow", "packed-refs", "commondir"] {
            let p = gdir.join(rel);
            mat.push_str(&format!("{rel}:{}\n", observe_file_state_tag(&p)));
        }
        if let Ok(head_txt) = fs::read_to_string(gdir.join("HEAD"))
            && let Some(ref_rel) = head_txt.trim().strip_prefix("ref:")
        {
            let ref_p = gdir.join(ref_rel.trim());
            mat.push_str(&format!("head_ref:{}\n", observe_file_state_tag(&ref_p)));
        }
        if let Ok(common_raw) = fs::read_to_string(gdir.join("commondir")) {
            let raw = common_raw.trim();
            if !raw.is_empty() {
                let cpath = {
                    let p = PathBuf::from(raw);
                    if p.is_absolute() { p } else { gdir.join(p) }
                };
                for rel in ["config", "shallow", "packed-refs"] {
                    let p = cpath.join(rel);
                    mat.push_str(&format!("common:{rel}:{}\n", observe_file_state_tag(&p)));
                }
            }
        }
    }
    sha256::hex_bytes(mat.as_bytes())
}

/// Compute a live, strictly read-only digest over EVERY mutable input that can affect delivery
/// eligibility even when `rules.json` itself has not changed:
/// - canonical rules store (`rules.json` + legacy state) or explicit `--rules` file
/// - supplemental `--source-md` file
/// - purge tombstones (`tombstones.jsonl`)
/// - repo bindings (`bindings.json`)
/// - `--cwd` canonical directory + nearest enclosing Git repository boundary/config/HEAD
/// - runtime native instruction files (and whether any native dependency is indeterminate)
/// - every tracked `source_pin` file
fn compute_delivery_inputs_fingerprint(
    paths: &RuntimePaths,
    select_opts: &ShadowSelectOptions,
    runtime: SyncRuntime,
    tracked_pin_paths: &BTreeSet<PathBuf>,
) -> Result<DeliveryInputsFingerprint> {
    let mut non_pin_mat = String::new();
    let mut indeterminate_reason: Option<String> = None;

    match select_opts.rules_file.as_deref() {
        None => {
            let gen_sha = rules_store_generation_sha256(&paths.constant_home)?;
            non_pin_mat.push_str(&format!("rules:canonical:{gen_sha}\n"));
        }
        Some(p) => {
            let tag = observe_file_state_tag(p);
            if !tag.starts_with("regular:") {
                indeterminate_reason = Some(format!(
                    "explicit rules file `{}` is unavailable or non-regular ({tag})",
                    p.display()
                ));
            }
            non_pin_mat.push_str(&format!("rules:explicit:{}:{tag}\n", p.to_string_lossy()));
        }
    }

    if let Some(md_p) = select_opts.source_md.as_deref() {
        let tag = observe_file_state_tag(md_p);
        if !tag.starts_with("regular:") && indeterminate_reason.is_none() {
            indeterminate_reason = Some(format!(
                "source markdown dependency `{}` is unavailable or non-regular ({tag})",
                md_p.display()
            ));
        }
        non_pin_mat.push_str(&format!("source_md:{}:{tag}\n", md_p.to_string_lossy()));
    } else {
        non_pin_mat.push_str("source_md:none\n");
    }

    let tomb_tag = observe_file_state_tag(&paths.constant_home.join("tombstones.jsonl"));
    if tomb_tag != "missing" && !tomb_tag.starts_with("regular:") && indeterminate_reason.is_none()
    {
        indeterminate_reason = Some(format!(
            "tombstones dependency is unreadable or non-regular ({tomb_tag})"
        ));
    }
    non_pin_mat.push_str(&format!("tombstones:{tomb_tag}\n"));

    let bind_tag = observe_file_state_tag(&paths.constant_home.join("bindings.json"));
    if bind_tag != "missing" && !bind_tag.starts_with("regular:") && indeterminate_reason.is_none()
    {
        indeterminate_reason = Some(format!(
            "bindings dependency is unreadable or non-regular ({bind_tag})"
        ));
    }
    non_pin_mat.push_str(&format!("bindings:{bind_tag}\n"));

    let cwd_canon: Option<PathBuf> = match select_opts.cwd.as_deref() {
        Some(c) => match fs::canonicalize(c) {
            Ok(canon) if canon.is_dir() => {
                let git_fp = observe_git_boundary_fingerprint(&canon);
                non_pin_mat.push_str(&format!("cwd:{}:{git_fp}\n", canon.to_string_lossy()));
                Some(canon)
            }
            _ => {
                if indeterminate_reason.is_none() {
                    indeterminate_reason = Some(format!(
                        "working directory `{}` is no longer resolvable",
                        c.display()
                    ));
                }
                non_pin_mat.push_str(&format!("cwd:unresolvable:{}\n", c.to_string_lossy()));
                None
            }
        },
        None => {
            non_pin_mat.push_str("cwd:none\n");
            None
        }
    };

    let (native_fp, native_indet) =
        inspect_runtime_native_dependency_fingerprint(runtime, paths, cwd_canon.as_deref());
    if let Some(why) = native_indet
        && indeterminate_reason.is_none()
    {
        indeterminate_reason = Some(why);
    }
    non_pin_mat.push_str(&format!("native:{native_fp}\n"));

    let non_pin_digest = sha256::hex_bytes(non_pin_mat.as_bytes());
    let mut pin_states = BTreeMap::new();
    let mut full_mat = format!("non_pin:{non_pin_digest}\n");
    for pin_p in tracked_pin_paths {
        let tag = observe_file_state_tag(pin_p);
        full_mat.push_str(&format!("pin:{}:{tag}\n", pin_p.to_string_lossy()));
        pin_states.insert(pin_p.clone(), tag);
    }
    let full_digest = sha256::hex_bytes(full_mat.as_bytes());

    Ok(DeliveryInputsFingerprint {
        non_pin_digest,
        pin_states,
        full_digest,
        indeterminate_reason,
    })
}

/// Evaluate a consistent delivery snapshot while holding `.rules.lock`.
/// Guarantees that every mutable input (non-pin files + all `source_pin` files) had identical
/// bytes before and after selection; if external inputs remain indeterminate or keep changing
/// across bounded attempts, returns a snapshot flagged `indeterminate_reason = Some(...)` so
/// delivery withholds without consuming a claim.
fn evaluate_consistent_delivery_snapshot(
    paths: &RuntimePaths,
    select_opts: &ShadowSelectOptions,
    runtime: SyncRuntime,
    loads_canonical_store: bool,
    initial_pins: Option<&BTreeSet<PathBuf>>,
) -> Result<ConsistentDeliverySnapshot> {
    let mut tracked_pins: BTreeSet<PathBuf> = initial_pins.cloned().unwrap_or_default();
    let mut last_report: Option<(Option<String>, Option<String>, Vec<RuleSelectionDecision>)> =
        None;
    let mut last_digest = String::new();

    for _attempt in 0..MAX_CONSISTENT_SNAPSHOT_ATTEMPTS {
        let pre = compute_delivery_inputs_fingerprint(paths, select_opts, runtime, &tracked_pins)?;
        let susp = if loads_canonical_store {
            check_rules_delivery_suspension(&paths.constant_home)?
        } else {
            None
        };
        let (shadow_report, observed_pin_states) =
            run_shadow_select_with_pin_observations(paths, select_opts)?;
        let observed_pin_paths: BTreeSet<PathBuf> = observed_pin_states.keys().cloned().collect();
        let post =
            compute_delivery_inputs_fingerprint(paths, select_opts, runtime, &observed_pin_paths)?;
        let rep = shadow_report
            .runtimes
            .into_iter()
            .next()
            .context("shadow selector returned no runtime report")?;

        if let Some(why) = pre.indeterminate_reason.or(post.indeterminate_reason) {
            return Ok(ConsistentDeliverySnapshot {
                inputs_digest: post.full_digest,
                indeterminate_reason: Some(why),
                suspension_reason: susp,
                tracked_pin_paths: observed_pin_paths,
                detected_version: rep.detected_version,
                decisions: rep.decisions,
            });
        }

        if pre.non_pin_digest == post.non_pin_digest && observed_pin_states == post.pin_states {
            return Ok(ConsistentDeliverySnapshot {
                inputs_digest: post.full_digest,
                indeterminate_reason: None,
                suspension_reason: susp,
                tracked_pin_paths: observed_pin_paths,
                detected_version: rep.detected_version,
                decisions: rep.decisions,
            });
        }

        tracked_pins = observed_pin_paths;
        last_digest = post.full_digest;
        last_report = Some((susp, rep.detected_version, rep.decisions));
    }

    let (susp, detected_version, decisions) = last_report.unwrap_or((None, None, Vec::new()));
    Ok(ConsistentDeliverySnapshot {
        inputs_digest: last_digest,
        indeterminate_reason: Some(
            "live delivery dependencies changed continuously during revalidation; withholding without claim"
                .to_string(),
        ),
        suspension_reason: susp,
        tracked_pin_paths: tracked_pins,
        detected_version,
        decisions,
    })
}

/// Execute ONE opt-in governed single-route delivery evaluation and (if eligible and unclaimed)
/// atomic claim-before-send emission to the offline sink.
pub fn run_governed_delivery(opts: &GovernedDeliveryOptions) -> Result<GovernedDeliveryReport> {
    let paths = RuntimePaths::discover()?;
    run_governed_delivery_with_paths(&paths, opts)
}

pub(crate) fn run_governed_delivery_with_paths(
    paths: &RuntimePaths,
    opts: &GovernedDeliveryOptions,
) -> Result<GovernedDeliveryReport> {
    if !opts.opt_in {
        bail!(
            "governed rule delivery is disabled by default; pass `--opt-in` explicitly to run the offline delivery boundary"
        );
    }
    if opts.root_session_id.trim().is_empty() {
        bail!("governed delivery requires a non-empty `--session <root-session-id>`");
    }

    // Fixed global lock order: ALWAYS acquire `.delivery.lock` BEFORE `.rules.lock` (never reverse).
    let _delivery_lock = BrainDeliveryLock::acquire(&paths.constant_home)?;

    let mut state = load_delivery_state_readonly(&paths.constant_home)?;
    let root_session_sha256 = sha256::hex_bytes(opts.root_session_id.as_bytes());

    // Gate canonical pairing suspension strictly on whether canonical rules are actually loaded
    // (`rules_file.is_none()`), even if `--source-md` supplements the query!
    let loads_canonical_store = opts.select.rules_file.is_none();

    let mut select_opts = opts.select.clone();
    select_opts.targets = vec![opts.runtime];

    // Initial evaluation under `.rules.lock` to capture an exact consistent `(inputs_digest,
    // tracked_pin_paths, decisions)` snapshot, then release `.rules.lock` so concurrent
    // withdrawals never stall on the entire batch and each candidate revalidates ALL mutable
    // dependencies atomically under `.rules.lock` right before `Claimed` commit!
    let initial_snapshot = {
        let _rules_lock = BrainRulesLock::acquire(&paths.constant_home)?;
        evaluate_consistent_delivery_snapshot(
            paths,
            &select_opts,
            opts.runtime,
            loads_canonical_store,
            None,
        )?
    };
    let mut current_inputs_digest = initial_snapshot.inputs_digest;
    let mut snapshot_indeterminate = initial_snapshot.indeterminate_reason;
    let mut suspension_reason = initial_snapshot.suspension_reason;
    let mut tracked_pin_paths = initial_snapshot.tracked_pin_paths;
    let detected_version = initial_snapshot.detected_version;

    let mut live_decisions_cache: Option<BTreeMap<(String, String), RuleSelectionDecision>> = None;
    let mut outcomes = Vec::with_capacity(initial_snapshot.decisions.len());
    let mut receipts_to_log: Vec<DeliveryMeasurementReceipt> = Vec::new();

    for mut dec in initial_snapshot.decisions {
        let t0 = Instant::now();
        let (rkey, sess_sha, rule_sha, rev_sha) = route_ownership_key(
            opts.runtime,
            &opts.root_session_id,
            &dec.rule_id,
            &dec.revision_id,
        );

        // If a test callback wants to inject a deterministic concurrent mutation right before
        // this candidate's final claim check, fire it outside `.rules.lock`.
        if dec.disposition == SelectionDisposition::EligibleShadow
            && let Some(ref cb) = opts.before_claim_hook
        {
            cb(&dec.rule_id, &dec.revision_id);
        }

        // Per-candidate serialized final handoff check + atomic `Claimed` commit under `.rules.lock`!
        // Revalidates ALL mutable decision inputs (rules store, `--rules`/`--source-md`, purge
        // tombstones, repo bindings & Git boundary, runtime native instruction files, AND every
        // `source_pin` file) even when `rules_store_generation_sha256` itself is unchanged.
        // Releases `.rules.lock` strictly BEFORE offline sink I/O and `Emitted` commit.
        let mut claimed_for_send = false;
        let mut pre_existing_entry = state.routes.get(&rkey).cloned();

        if dec.disposition == SelectionDisposition::EligibleShadow
            || loads_canonical_store
            || pre_existing_entry.is_some()
        {
            let _rules_lock = BrainRulesLock::acquire(&paths.constant_home)?;
            let live_fp = compute_delivery_inputs_fingerprint(
                paths,
                &select_opts,
                opts.runtime,
                &tracked_pin_paths,
            )?;

            let mut candidate_indeterminate = live_fp.indeterminate_reason.clone();
            if candidate_indeterminate.is_none()
                && (live_fp.full_digest != current_inputs_digest
                    || snapshot_indeterminate.is_some())
            {
                let fresh = evaluate_consistent_delivery_snapshot(
                    paths,
                    &select_opts,
                    opts.runtime,
                    loads_canonical_store,
                    Some(&tracked_pin_paths),
                )?;
                current_inputs_digest = fresh.inputs_digest;
                tracked_pin_paths = fresh.tracked_pin_paths;
                suspension_reason = fresh.suspension_reason;
                snapshot_indeterminate = fresh.indeterminate_reason;
                let mut refreshed_map = BTreeMap::new();
                for d in fresh.decisions {
                    refreshed_map.insert((d.rule_id.clone(), d.revision_id.clone()), d);
                }
                live_decisions_cache = Some(refreshed_map);
            }
            if candidate_indeterminate.is_none() {
                candidate_indeterminate = snapshot_indeterminate.clone();
            }

            if let Some(ref refreshed_map) = live_decisions_cache {
                let dkey = (dec.rule_id.clone(), dec.revision_id.clone());
                if let Some(fresh_dec) = refreshed_map.get(&dkey) {
                    dec = fresh_dec.clone();
                } else {
                    dec.disposition = SelectionDisposition::WithheldWithdrawn;
                    dec.reason_code = "removed_before_dispatch".to_string();
                }
            }

            if candidate_indeterminate.is_some()
                && dec.disposition == SelectionDisposition::EligibleShadow
            {
                dec.disposition = SelectionDisposition::WaitForSignal;
                dec.reason_code = "indeterminate_live_dependency".to_string();
            }

            // Re-read dedup state entry & claim atomically WHILE STILL HOLDING `.rules.lock`!
            pre_existing_entry = state.routes.get(&rkey).cloned();
            if dec.disposition == SelectionDisposition::EligibleShadow
                && pre_existing_entry.is_none()
                && candidate_indeterminate.is_none()
            {
                let claim_entry = RouteDedupEntry {
                    runtime: opts.runtime,
                    root_session_sha256: sess_sha.clone(),
                    rule_id_sha256: rule_sha.clone(),
                    revision_id_sha256: rev_sha.clone(),
                    revision_digest: dec.revision_digest.clone(),
                    scope_digest: dec.scope_digest.clone(),
                    status: RouteDeliveryStatus::Claimed,
                    updated_at: Utc::now().to_rfc3339(),
                };
                state.routes.insert(rkey.clone(), claim_entry);
                save_delivery_state_locked(&paths.constant_home, &state)?;
                claimed_for_send = true;
            }
        }

        let prior_exposed = pre_existing_entry.is_some();
        let revoked_or_purged = matches!(
            dec.disposition,
            SelectionDisposition::WithheldWithdrawn | SelectionDisposition::WithheldEvidencePurged
        );

        let (
            selected,
            attempted,
            emitted,
            outcome_code,
            emitted_envelope,
            residual_exposure,
            residual_note,
        ) = if claimed_for_send {
            if opts.fault_hook == Some(DeliveryFaultHook::CrashAfterClaimBeforeSink) {
                bail!(
                    "injected crash fault after atomic claim before sink for `{}@{}`",
                    dec.rule_id,
                    dec.revision_id
                );
            }

            let envelope = render_governed_delivery_envelope(
                &rule_sha,
                &dec.revision_digest,
                &dec.scope_digest,
                &dec.atomic_unit,
            );
            if let Some(ref sink_p) = opts.sink_file {
                write_offline_sink(sink_p, &envelope)?;
            }

            if opts.fault_hook == Some(DeliveryFaultHook::CrashAfterSinkBeforeCommit) {
                bail!(
                    "injected crash fault after offline sink write before emitted commit for `{}@{}`",
                    dec.rule_id,
                    dec.revision_id
                );
            }

            // Phase 2: Atomically commit `Emitted`.
            if let Some(entry) = state.routes.get_mut(&rkey) {
                entry.status = RouteDeliveryStatus::Emitted;
                entry.updated_at = Utc::now().to_rfc3339();
            }
            save_delivery_state_locked(&paths.constant_home, &state)?;

            (
                true,
                true,
                true,
                "emitted_offline_sink".to_string(),
                Some(envelope),
                false,
                None,
            )
        } else if dec.disposition == SelectionDisposition::WithheldPairingSuspended {
            (
                false,
                false,
                false,
                "suspended_pairing_mismatch".to_string(),
                None,
                prior_exposed,
                prior_exposed.then(|| {
                    "Previously emitted in this warm session before bundle pairing suspension; start a fresh session to clear residual context.".to_string()
                }),
            )
        } else if dec.disposition != SelectionDisposition::EligibleShadow {
            let (res_exp, res_note) = if revoked_or_purged && prior_exposed {
                (
                    true,
                    Some(
                        "Rule was previously emitted in this warm session; future emissions are stopped immediately, but start a fresh session to clear residual context."
                            .to_string(),
                    ),
                )
            } else {
                (false, None)
            };
            let code = if dec.disposition == SelectionDisposition::AlreadyCovered {
                "native_coverage_wins".to_string()
            } else {
                dec.disposition.as_str().to_string()
            };
            (false, false, false, code, None, res_exp, res_note)
        } else {
            match pre_existing_entry.map(|e| e.status) {
                Some(RouteDeliveryStatus::Emitted) => (
                    true,
                    false,
                    false,
                    "already_emitted_in_session".to_string(),
                    None,
                    false,
                    None,
                ),
                Some(RouteDeliveryStatus::Claimed) => (
                    true,
                    false,
                    false,
                    "suppressed_uncertain_prior_attempt".to_string(),
                    None,
                    true,
                    Some(
                        "Prior delivery attempt crashed in `claimed` state before commit; refusing blind retry to prevent duplicate injection."
                            .to_string(),
                    ),
                ),
                None => unreachable!("unclaimed eligible candidate must have been claimed under lock"),
            }
        };

        let payload_bytes = emitted_envelope.as_ref().map_or(0, String::len);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let receipt = DeliveryMeasurementReceipt {
            schema: DELIVERY_RECEIPT_SCHEMA.to_string(),
            runtime: opts.runtime,
            detected_version: detected_version.clone(),
            root_session_sha256: sess_sha,
            rule_id_sha256: rule_sha,
            rule_revision_sha256: dec.revision_digest.clone(),
            scope_digest: dec.scope_digest.clone(),
            selected,
            attempted,
            emitted,
            observed_in_context: None,
            applied_correctly: None,
            residual_session_exposure: residual_exposure,
            disposition: dec.disposition,
            outcome: outcome_code.clone(),
            reason_code: dec.reason_code.clone(),
            payload_bytes,
            elapsed_us,
        };
        if opts.measure {
            receipts_to_log.push(receipt.clone());
        }
        outcomes.push(DeliveryRuleOutcome {
            rule_id: dec.rule_id,
            revision_id: dec.revision_id,
            disposition: dec.disposition,
            selected,
            attempted,
            emitted,
            observed_in_context: None,
            applied_correctly: None,
            residual_session_exposure: residual_exposure,
            residual_note,
            outcome: outcome_code,
            reason_code: dec.reason_code,
            emitted_envelope,
            receipt,
        });
    }

    if opts.measure {
        append_measurement_receipts_locked(&paths.constant_home, &receipts_to_log)?;
    }

    let emitted_count = outcomes.iter().filter(|o| o.emitted).count();
    let suppressed_count = outcomes.len() - emitted_count;
    let residual_exposure_count = outcomes
        .iter()
        .filter(|o| o.residual_session_exposure)
        .count();

    Ok(GovernedDeliveryReport {
        schema: DELIVERY_REPORT_SCHEMA.to_string(),
        opt_in: true,
        sink_kind: if opts.sink_file.is_some() {
            "offline_file".to_string()
        } else {
            "offline_memory".to_string()
        },
        runtime: opts.runtime,
        root_session_sha256,
        measurement_recorded: opts.measure,
        delivery_suspended: suspension_reason.is_some(),
        suspension_reason,
        emitted_count,
        suppressed_count,
        residual_exposure_count,
        outcomes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brain::sync::strip_generated_and_quoted_delivery_authority;

    #[test]
    fn delivery_envelope_and_quoted_echoes_are_stripped_from_authored_authority() {
        let env = render_governed_delivery_envelope(
            "aaaa",
            "bbbb",
            "cccc",
            "## Invoices\n- Use half-even rounding.\n  - Exception: legacy exports",
        );
        let stripped = strip_generated_and_quoted_delivery_authority(&env).unwrap();
        assert!(
            stripped.trim().is_empty(),
            "delivery envelope must strip completely from authored input: `{stripped}`"
        );

        // Quoted echo of the delivery envelope inside a transcript/reply MUST also strip!
        let quoted = env
            .lines()
            .map(|l| format!("> {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        let combined = format!("User authored rule.\n{quoted}\n");
        let stripped_q = strip_generated_and_quoted_delivery_authority(&combined).unwrap();
        assert!(stripped_q.contains("User authored rule."));
        assert!(
            !stripped_q.contains("half-even"),
            "quoted delivery echo must never leak as authored rule authority: `{stripped_q}`"
        );
    }

    #[test]
    fn crash_after_claim_and_crash_after_sink_refuse_blind_retry() {
        let root =
            std::env::temp_dir().join(format!("constant-deliver-fault-{}", uuid::Uuid::new_v4()));
        let home = root.join("home");
        fs::create_dir_all(home.join(".constant/brain")).unwrap();
        let paths = RuntimePaths {
            home: home.clone(),
            claude_home: home.join(".claude"),
            claude_global_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_home: home.join(".gemini"),
            antigravity_home: home.join(".gemini/antigravity"),
            opencode_config_home: home.join(".config/opencode"),
            agents_home: home.join(".agents"),
            skills_hub: home.join(".agents/skills"),
            constant_home: home.join(".constant"),
        };
        let rules_p = root.join("rules.json");
        fs::write(
            &rules_p,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "constant-brain-rules/v1",
                "rules": [{
                    "rule_id": "inv-round",
                    "revision_id": "v1",
                    "authority": "accepted",
                    "status": "active",
                    "statement": "Use half-even rounding.",
                    "scope": { "kind": "global" }
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        // Case 1: Crash AFTER atomic claim, BEFORE sink write -> sink stays empty, retry MUST NOT blindly re-send!
        let sink_1 = root.join("sink1.md");
        let opts_1 = GovernedDeliveryOptions {
            opt_in: true,
            runtime: SyncRuntime::Claude,
            root_session_id: "sess-crash-pre-sink".to_string(),
            select: ShadowSelectOptions {
                rules_file: Some(rules_p.clone()),
                targets: vec![SyncRuntime::Claude],
                ..Default::default()
            },
            sink_file: Some(sink_1.clone()),
            measure: false,
            fault_hook: Some(DeliveryFaultHook::CrashAfterClaimBeforeSink),
            before_claim_hook: None,
        };
        assert!(run_governed_delivery_with_paths(&paths, &opts_1).is_err());
        assert!(!sink_1.exists());
        let retry_1 = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                fault_hook: None,
                ..opts_1
            },
        )
        .unwrap();
        assert_eq!(retry_1.emitted_count, 0);
        assert_eq!(
            retry_1.outcomes[0].outcome,
            "suppressed_uncertain_prior_attempt"
        );
        assert!(!sink_1.exists());

        // Case 2: Crash AFTER sink write, BEFORE Emitted commit -> sink has 1 envelope, retry MUST NOT emit a 2nd!
        let sink_2 = root.join("sink2.md");
        let opts_2 = GovernedDeliveryOptions {
            opt_in: true,
            runtime: SyncRuntime::Codex,
            root_session_id: "sess-crash-post-sink".to_string(),
            select: ShadowSelectOptions {
                rules_file: Some(rules_p),
                targets: vec![SyncRuntime::Codex],
                ..Default::default()
            },
            sink_file: Some(sink_2.clone()),
            measure: false,
            fault_hook: Some(DeliveryFaultHook::CrashAfterSinkBeforeCommit),
            before_claim_hook: None,
        };
        assert!(run_governed_delivery_with_paths(&paths, &opts_2).is_err());
        assert_eq!(
            fs::read_to_string(&sink_2)
                .unwrap()
                .matches(DELIVERY_START_MARKER)
                .count(),
            1
        );
        let retry_2 = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                fault_hook: None,
                ..opts_2
            },
        )
        .unwrap();
        assert_eq!(retry_2.emitted_count, 0);
        assert_eq!(
            retry_2.outcomes[0].outcome,
            "suppressed_uncertain_prior_attempt"
        );
        assert_eq!(
            fs::read_to_string(&sink_2)
                .unwrap()
                .matches(DELIVERY_START_MARKER)
                .count(),
            1,
            "uncertain post-sink crash MUST NOT cause duplicate emission on retry!"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deterministic_mid_batch_withdrawal_before_last_claim_prevents_emission() {
        let root = std::env::temp_dir().join(format!(
            "constant-deliver-mid-batch-wd-{}",
            uuid::Uuid::new_v4()
        ));
        let home = root.join("home");
        fs::create_dir_all(home.join(".constant/brain")).unwrap();
        let paths = RuntimePaths {
            home: home.clone(),
            claude_home: home.join(".claude"),
            claude_global_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_home: home.join(".gemini"),
            antigravity_home: home.join(".gemini/antigravity"),
            opencode_config_home: home.join(".config/opencode"),
            agents_home: home.join(".agents"),
            skills_hub: home.join(".agents/skills"),
            constant_home: home.join(".constant"),
        };
        let canonical = crate::brain::rules::canonical_rules_path(&paths.constant_home);
        fs::write(
            &canonical,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "constant-brain-rules/v1",
                "rules": [
                    {
                        "rule_id": "first-rule",
                        "revision_id": "v1",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep commit messages short.",
                        "scope": { "kind": "global" }
                    },
                    {
                        "rule_id": "briefing",
                        "revision_id": "final",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Retain the new briefing format.",
                        "scope": { "kind": "global" }
                    }
                ],
                "withdrawals": []
            }))
            .unwrap(),
        )
        .unwrap();

        let sink = root.join("sink.md");
        let ch_clone = paths.constant_home.clone();
        let hook: BeforeClaimCallback = Arc::new(move |rule_id, rev_id| {
            if rule_id == "briefing" && rev_id == "final" {
                crate::brain::rules::withdraw_local_rule_at(
                    &ch_clone,
                    "briefing",
                    vec!["final".to_string()],
                    Some("withdrawn mid-batch before claim".to_string()),
                )
                .expect("mid-batch withdrawal must succeed cleanly");
            }
        });

        let report = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-mid-batch".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: Some(hook),
            },
        )
        .unwrap();

        assert_eq!(
            report.emitted_count, 1,
            "only first-rule may emit: {report:?}"
        );
        let briefing_out = report
            .outcomes
            .iter()
            .find(|o| o.rule_id == "briefing")
            .unwrap();
        assert_eq!(
            briefing_out.disposition,
            SelectionDisposition::WithheldWithdrawn
        );
        assert!(!briefing_out.emitted);
        assert!(!briefing_out.residual_session_exposure);

        let sink_body = fs::read_to_string(&sink).unwrap();
        assert!(sink_body.contains("Keep commit messages short."));
        assert!(
            !sink_body.contains("Retain the new briefing format."),
            "withdrawn target MUST NEVER enter offline sink!"
        );
        let dedup = load_delivery_state_readonly(&paths.constant_home).unwrap();
        let (b_key, _, _, _) =
            route_ownership_key(SyncRuntime::Claude, "sess-mid-batch", "briefing", "final");
        assert!(
            !dedup.routes.contains_key(&b_key),
            "withdrawn target MUST NOT have a claimed route entry!"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deterministic_mid_batch_source_pin_drift_prevents_claim_and_allows_reconsideration() {
        let root = std::env::temp_dir().join(format!(
            "constant-deliver-mid-batch-pin-{}",
            uuid::Uuid::new_v4()
        ));
        let home = root.join("home");
        fs::create_dir_all(home.join(".constant/brain")).unwrap();
        let paths = RuntimePaths {
            home: home.clone(),
            claude_home: home.join(".claude"),
            claude_global_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_home: home.join(".gemini"),
            antigravity_home: home.join(".gemini/antigravity"),
            opencode_config_home: home.join(".config/opencode"),
            agents_home: home.join(".agents"),
            skills_hub: home.join(".agents/skills"),
            constant_home: home.join(".constant"),
        };
        let witness = root.join("approved-policy.md");
        let approved_bytes = b"Approved policy v1.\n";
        fs::write(&witness, approved_bytes).unwrap();
        let witness_sha = sha256::hex_bytes(approved_bytes);

        let canonical = crate::brain::rules::canonical_rules_path(&paths.constant_home);
        fs::write(
            &canonical,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "constant-brain-rules/v1",
                "rules": [
                    {
                        "rule_id": "first-rule",
                        "revision_id": "v1",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep commit messages short.",
                        "scope": { "kind": "global" }
                    },
                    {
                        "rule_id": "last-rule",
                        "revision_id": "final",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep invoice totals in integer cents.",
                        "scope": { "kind": "global" },
                        "source_pin": {
                            "path": witness.to_string_lossy(),
                            "expected_sha256": witness_sha
                        }
                    }
                ],
                "withdrawals": []
            }))
            .unwrap(),
        )
        .unwrap();

        let sink = root.join("sink.md");
        let witness_clone = witness.clone();
        let hook: BeforeClaimCallback = Arc::new(move |rule_id, rev_id| {
            if rule_id == "last-rule" && rev_id == "final" {
                // Mutate ONLY the pinned file while `rules.json` remains byte-identical!
                fs::write(&witness_clone, b"Policy revised mid-batch.\n")
                    .expect("mid-batch pin mutation must succeed");
            }
        });

        let report = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-pin-drift".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: Some(hook),
            },
        )
        .unwrap();

        assert_eq!(
            report.emitted_count, 1,
            "only first-rule may emit: {report:?}"
        );
        let last_out = report
            .outcomes
            .iter()
            .find(|o| o.rule_id == "last-rule")
            .unwrap();
        assert_eq!(
            last_out.disposition,
            SelectionDisposition::WithheldSourceDrifted
        );
        assert_eq!(last_out.outcome, "withheld_source_drifted");
        assert!(!last_out.emitted);

        let sink_body = fs::read_to_string(&sink).unwrap();
        assert!(sink_body.contains("Keep commit messages short."));
        assert!(
            !sink_body.contains("Keep invoice totals in integer cents."),
            "drifted pinned rule MUST NEVER enter offline sink!"
        );
        let dedup = load_delivery_state_readonly(&paths.constant_home).unwrap();
        let (last_key, _, _, _) =
            route_ownership_key(SyncRuntime::Claude, "sess-pin-drift", "last-rule", "final");
        assert!(
            !dedup.routes.contains_key(&last_key),
            "withheld pinned rule MUST NOT consume a claim!"
        );

        // Restoring the pinned file MUST allow reconsideration and clean single emission!
        fs::write(&witness, approved_bytes).unwrap();
        let retry = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-pin-drift".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: None,
            },
        )
        .unwrap();
        assert_eq!(retry.emitted_count, 1);
        let retry_last = retry
            .outcomes
            .iter()
            .find(|o| o.rule_id == "last-rule")
            .unwrap();
        assert_eq!(retry_last.outcome, "emitted_offline_sink");
        assert!(retry_last.emitted);
        let sink_after = fs::read_to_string(&sink).unwrap();
        assert_eq!(
            sink_after
                .matches("Keep invoice totals in integer cents.")
                .count(),
            1
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deterministic_mid_batch_native_coverage_prevents_claim_and_allows_reconsideration() {
        let root = std::env::temp_dir().join(format!(
            "constant-deliver-mid-batch-cov-{}",
            uuid::Uuid::new_v4()
        ));
        let home = root.join("home");
        fs::create_dir_all(home.join(".constant/brain")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        let paths = RuntimePaths {
            home: home.clone(),
            claude_home: home.join(".claude"),
            claude_global_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_home: home.join(".gemini"),
            antigravity_home: home.join(".gemini/antigravity"),
            opencode_config_home: home.join(".config/opencode"),
            agents_home: home.join(".agents"),
            skills_hub: home.join(".agents/skills"),
            constant_home: home.join(".constant"),
        };

        let canonical = crate::brain::rules::canonical_rules_path(&paths.constant_home);
        fs::write(
            &canonical,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "constant-brain-rules/v1",
                "rules": [
                    {
                        "rule_id": "first-rule",
                        "revision_id": "v1",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep commit messages short.",
                        "scope": { "kind": "global" }
                    },
                    {
                        "rule_id": "last-rule",
                        "revision_id": "final",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep invoice totals in integer cents.",
                        "scope": { "kind": "global" }
                    }
                ],
                "withdrawals": []
            }))
            .unwrap(),
        )
        .unwrap();

        let claude_md = paths.claude_home.join("CLAUDE.md");
        let claude_md_clone = claude_md.clone();
        let sink = root.join("sink.md");
        let hook: BeforeClaimCallback = Arc::new(move |rule_id, rev_id| {
            if rule_id == "last-rule" && rev_id == "final" {
                // Install equivalent native coverage while `rules.json` remains byte-identical!
                fs::write(
                    &claude_md_clone,
                    "- Keep invoice totals in integer cents.\n",
                )
                .expect("mid-batch native coverage write must succeed");
            }
        });

        let report = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-native-cov".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: Some(hook),
            },
        )
        .unwrap();

        assert_eq!(
            report.emitted_count, 1,
            "only first-rule may emit: {report:?}"
        );
        let last_out = report
            .outcomes
            .iter()
            .find(|o| o.rule_id == "last-rule")
            .unwrap();
        assert_eq!(last_out.disposition, SelectionDisposition::AlreadyCovered);
        assert_eq!(last_out.outcome, "native_coverage_wins");
        assert!(!last_out.emitted);

        let sink_body = fs::read_to_string(&sink).unwrap();
        assert!(sink_body.contains("Keep commit messages short."));
        assert!(
            !sink_body.contains("Keep invoice totals in integer cents."),
            "natively covered target MUST NEVER enter offline sink!"
        );
        let dedup = load_delivery_state_readonly(&paths.constant_home).unwrap();
        let (last_key, _, _, _) =
            route_ownership_key(SyncRuntime::Claude, "sess-native-cov", "last-rule", "final");
        assert!(
            !dedup.routes.contains_key(&last_key),
            "natively covered target MUST NOT consume a claim!"
        );

        // Removing the local native coverage MUST allow reconsideration and single emission!
        fs::remove_file(&claude_md).unwrap();
        let retry = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-native-cov".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: None,
            },
        )
        .unwrap();
        assert_eq!(retry.emitted_count, 1);
        let retry_last = retry
            .outcomes
            .iter()
            .find(|o| o.rule_id == "last-rule")
            .unwrap();
        assert_eq!(retry_last.outcome, "emitted_offline_sink");
        assert!(retry_last.emitted);
        let sink_after = fs::read_to_string(&sink).unwrap();
        assert_eq!(
            sink_after
                .matches("Keep invoice totals in integer cents.")
                .count(),
            1
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn deterministic_mid_batch_indeterminate_native_file_prevents_claim_and_allows_reconsideration()
    {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "constant-deliver-mid-batch-indet-{}",
            uuid::Uuid::new_v4()
        ));
        let home = root.join("home");
        fs::create_dir_all(home.join(".constant/brain")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        let paths = RuntimePaths {
            home: home.clone(),
            claude_home: home.join(".claude"),
            claude_global_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_home: home.join(".gemini"),
            antigravity_home: home.join(".gemini/antigravity"),
            opencode_config_home: home.join(".config/opencode"),
            agents_home: home.join(".agents"),
            skills_hub: home.join(".agents/skills"),
            constant_home: home.join(".constant"),
        };

        let canonical = crate::brain::rules::canonical_rules_path(&paths.constant_home);
        fs::write(
            &canonical,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "constant-brain-rules/v1",
                "rules": [
                    {
                        "rule_id": "first-rule",
                        "revision_id": "v1",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep commit messages short.",
                        "scope": { "kind": "global" }
                    },
                    {
                        "rule_id": "last-rule",
                        "revision_id": "final",
                        "authority": "accepted",
                        "status": "active",
                        "statement": "Keep invoice totals in integer cents.",
                        "scope": { "kind": "global" }
                    }
                ],
                "withdrawals": []
            }))
            .unwrap(),
        )
        .unwrap();

        let outside = root.join("outside.md");
        fs::write(&outside, "- Keep invoice totals in integer cents.\n").unwrap();
        let claude_md = paths.claude_home.join("CLAUDE.md");
        let claude_md_clone = claude_md.clone();
        let outside_clone = outside.clone();
        let sink = root.join("sink.md");

        let hook: BeforeClaimCallback = Arc::new(move |rule_id, rev_id| {
            if rule_id == "last-rule" && rev_id == "final" {
                symlink(&outside_clone, &claude_md_clone)
                    .expect("mid-batch symlink creation must succeed");
            }
        });

        let report = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-indet-native".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: Some(hook),
            },
        )
        .unwrap();

        assert_eq!(report.emitted_count, 1);
        let last_out = report
            .outcomes
            .iter()
            .find(|o| o.rule_id == "last-rule")
            .unwrap();
        assert_eq!(last_out.disposition, SelectionDisposition::WaitForSignal);
        assert_eq!(last_out.reason_code, "indeterminate_live_dependency");
        assert!(!last_out.emitted);
        let dedup = load_delivery_state_readonly(&paths.constant_home).unwrap();
        let (last_key, _, _, _) = route_ownership_key(
            SyncRuntime::Claude,
            "sess-indet-native",
            "last-rule",
            "final",
        );
        assert!(!dedup.routes.contains_key(&last_key));
        assert!(
            !fs::read_to_string(&sink)
                .unwrap()
                .contains("Keep invoice totals in integer cents.")
        );

        // Removing the symlink MUST allow reconsideration and single emission!
        fs::remove_file(&claude_md).unwrap();
        let retry = run_governed_delivery_with_paths(
            &paths,
            &GovernedDeliveryOptions {
                opt_in: true,
                runtime: SyncRuntime::Claude,
                root_session_id: "sess-indet-native".to_string(),
                select: ShadowSelectOptions {
                    targets: vec![SyncRuntime::Claude],
                    ..Default::default()
                },
                sink_file: Some(sink.clone()),
                measure: false,
                fault_hook: None,
                before_claim_hook: None,
            },
        )
        .unwrap();
        assert_eq!(retry.emitted_count, 1);
        let retry_last = retry
            .outcomes
            .iter()
            .find(|o| o.rule_id == "last-rule")
            .unwrap();
        assert_eq!(retry_last.outcome, "emitted_offline_sink");
        assert!(retry_last.emitted);

        let _ = fs::remove_dir_all(&root);
    }
}
